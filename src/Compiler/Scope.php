<?php

namespace Aot\Compiler;

/**
 * Per-function symbol scope. Maps variable names to stack slots relative to RBP
 * and manages unique labels for control flow. Also tracks the inferred class
 * name of variables (used for static dispatch of property/method access) and
 * reserves scratch slots used by expression compilation (closures etc.).
 */
final class Scope
{
    /** @var array<string,int> name => negative RBP offset (e.g. -8, -16) */
    private $vars = [];

    /** @var array<string,bool> variables that have been assigned at least once */
    private $assignedVars = [];

    /** @var array<string,string|null> name => inferred class name (or null) */
    private $types = [];

    /** @var array<string,string|null> name => inferred element class for arrays */
    private $elemTypes = [];

    /** @var array<string,string|null> name => return class of callable held by variable */
    private $callableReturns = [];

    /** @var array<string,bool> variable known to hold a closure/callable object */
    private $closureVars = [];

    /** @var array<string,array> known by-reference parameter positions for closure variables */
    private $callableByRef = [];

    /** @var array<string,bool> closure variables whose body is a generator */
    private $generatorClosures = [];

    /**
     * Variables currently known to hold a compile-time constant string.
     * Used to resolve dynamic names (functions, methods, classes, properties)
     * and variable variables without runtime name tables. Any write that is
     * not a constant string clears the entry.
     *
     * @var array<string,string>
     */
    private $constStrings = [];

    /**
     * Constant string-array facts for variables holding literal arrays of
     * strings. Used to resolve dynamic names of the form $arr[0]. Unknown
     * elements are stored as null. Cleared at control-flow merge points.
     *
     * @var array<string,array<int,?string>>
     */
    private $constArrays = [];

    /** Constant integer facts for variables, used for dynamic-name array indexes. */
    private $constInts = [];

    /** Variables proven to contain the null value. */
    private $constNulls = [];

    /** @var array<string,array<int|string,string>> array name => key => referenced variable */
    private $constArrayRefVars = [];

    /** @var array<string,array<string,bool>> reference-alias groups for array facts */
    private $constRefAliasGroups = [];

    /** @var array<string,string> variable name => data label for global-backed storage */
    private $globalAliases = [];

    /**
     * Variables boxed into a shared heap cell because they participate in a
     * PHP reference (`$b = &$a`, `use (&$x)`, ...). Keyed by storage identity:
     * "s:<slot>" for stack slots, "g:<label>" for global/static cells.
     *
     * @var array<string,bool>
     */
    private $boxedStorage = [];

    /**
     * Variables eagerly boxed by preboxByRefVars whose box has not yet been
     * linked to another alias. Rebinding such a variable may safely release
     * the old box payload because no other alias observes it.
     *
     * @var array<string,bool>
     */
    private $preboxedUnique = [];

    /** @var array<int,bool> temp slots aliased by synthetic names but not owned by this frame */
    private $borrowedSlots = [];

    /** @var int next stack slot offset (starts at -8) */
    private $nextSlot = -8;

    /** @var int base offset of the 96-byte stack-resident exception handler node */
    private $frameHandlerOffset;

    /** @var int base offset of the 24-byte GC frame descriptor (prev, rbp, meta) */
    private $frameGcOffset;

    /** @var array<int,bool> compiler temporary slots that own a GC-tracked reference while active */
    private $gcTempSlots = [];

    /** @var int label counter */
    private $labelCounter = 0;

    /** @var string|null current function name (for unique labels) */
    private $prefix;

    /** @var array<int,bool> scratch slots that hold managed frame-owned PHP values */
    private $ownedScratchSlots = [];

    /** @var array<string,int> compiler temporary slots reserved before frame sizing */
    private $tempSlots = [];

    /** @var int number of scratch slots reserved for temporary expression values */
    const SCRATCH_SLOTS = 321;

    /**
     * Scratch slots 160..223 are a frame-local temporary-owner stack. Slot
     * 224 is the raw runtime watermark (number of active owners); owners are
     * addressed relative to the runtime watermark, so conditional branches
     * never expose stale slots. Slots 225..288 store per-statement runtime
     * watermarks, and 289..320 store per-expression marks.
     */
    const TEMP_OWNER_BASE = 160;
    const TEMP_OWNER_SLOTS = 64;
    const TEMP_WATERMARK_SLOT = 224;
    const TEMP_BASE_BASE = 225;
    const TEMP_BASE_SLOTS = 64;
    const TEMP_MARK_BASE = 289;
    const TEMP_MARK_SLOTS = 32;

    public function __construct(string $prefix = 'fn')
    {
        $this->prefix = $prefix;
        // Reserve scratch slots before user variables so they are always at
        // stable, known offsets. Used for closure creation temporaries.
        for ($i = 0; $i < self::SCRATCH_SLOTS; $i++) {
            $this->vars['__scratch' . $i] = $this->nextSlot;
            $this->nextSlot -= 8;
        }
        // Temporary-owner slots are cleaned through the frame watermark by
        // rt_temp_cleanup rather than as individual owned frame slots.
        // Keep a private handler node outside the compiler's expression scratch area.
        $this->frameHandlerOffset = $this->nextSlot - 96;
        // Leave the next slot below the handler block so user locals cannot
        // alias its first qword when they are declared after construction.
        $this->nextSlot -= 104;
        // Frame descriptor consumed by suspended-generator cycle attribution:
        // [previous descriptor][frame RBP][root-slot metadata pointer].
        $this->frameGcOffset = $this->nextSlot - 24;
        $this->nextSlot -= 32;
    }

    public function declare(string $name): int
    {
        if (!isset($this->vars[$name])) {
            $this->vars[$name] = $this->nextSlot;
            $this->nextSlot -= 8;
        }
        return $this->vars[$name];
    }

    /**
     * Reserve a unique anonymous frame slot for compiler-generated state.
     * Unlike fixed scratch slots, this slot cannot alias another nested
     * construct emitted while the current construct is suspended.
     */
    public function reserveTempSlot(string $key): int
    {
        if (isset($this->tempSlots[$key])) return $this->tempSlots[$key];
        $slot = $this->nextSlot;
        $this->nextSlot -= 8;
        $this->tempSlots[$key] = $slot;
        return $slot;
    }

    /** Return a compiler temporary slot reserved before frame sizing. */
    public function tempSlot(string $key): int
    {
        if (!isset($this->tempSlots[$key])) {
            throw new \RuntimeException("Temporary frame slot was not reserved: {$key}");
        }
        return $this->tempSlots[$key];
    }

    public function slot(string $name): int
    {
        if (!isset($this->vars[$name])) {
            // Implicit declaration (PHP allows using undefined vars; treat as null).
            return $this->declare($name);
        }
        return $this->vars[$name];
    }

    /** Base RBP-relative offset of this frame's private handler node. */
    public function frameHandlerOffset(): int
    {
        return $this->frameHandlerOffset;
    }

    /** Base RBP-relative offset of this frame's GC root descriptor. */
    public function frameGcOffset(): int
    {
        return $this->frameGcOffset;
    }

    /** Mark a reserved compiler temp slot as holding a counted owner while active. */
    public function markGcTempSlot(int $slot): void
    {
        $this->gcTempSlots[$slot] = true;
    }

    /** All compiler temp slots reserved for this frame (cleared at frame entry). */
    public function tempSlotOffsets(): array
    {
        return array_values($this->tempSlots);
    }

    /**
     * RBP-relative offsets of frame slots that own counted managed values.
     * Used as static root-slot metadata for suspended-generator frame
     * attribution in trial-deletion cycle collection.
     */
    public function gcRootSlots(?array $releaseSlots = null): array
    {
        $out = [];
        $seen = [];
        foreach (($releaseSlots ?? $this->releaseSlots()) as $entry) {
            $slot = $entry[0];
            if (!isset($seen[$slot])) {
                $seen[$slot] = true;
                $out[] = $slot;
            }
        }
        foreach (array_keys($this->gcTempSlots) as $slot) {
            if (!isset($seen[$slot])) {
                $seen[$slot] = true;
                $out[] = $slot;
            }
        }
        sort($out);
        return $out;
    }

    public function scratch(int $index): int
    {
        if ($index < 0 || $index >= self::SCRATCH_SLOTS) {
            throw new \RuntimeException("scratch slot out of range: {$index}");
        }
        return $this->vars['__scratch' . $index];
    }

    /** Mark a scratch slot as a managed PHP-value owner for frame cleanup. */
    public function reserveOwnedScratch(int $index): void
    {
        $this->scratch($index);
        $this->ownedScratchSlots[$index] = true;
    }

    public function setType(string $name, ?string $class): void
    {
        foreach ($this->refAliasNames($name) as $alias) $this->types[$alias] = $class;
    }

    public function getType(string $name): ?string
    {
        return $this->types[$name] ?? null;
    }

    public function setElemType(string $name, ?string $class): void
    {
        foreach ($this->refAliasNames($name) as $alias) $this->elemTypes[$alias] = $class;
    }

    public function getElemType(string $name): ?string
    {
        return $this->elemTypes[$name] ?? null;
    }

    public function setCallableReturn(string $name, ?string $class): void
    {
        foreach ($this->refAliasNames($name) as $alias) $this->callableReturns[$alias] = $class;
    }

    public function getCallableReturn(string $name): ?string
    {
        return $this->callableReturns[$name] ?? null;
    }

    public function setClosureVar(string $name, bool $isClosure): void
    {
        foreach ($this->refAliasNames($name) as $alias) {
            if ($isClosure) $this->closureVars[$alias] = true;
            else unset($this->closureVars[$alias]);
        }
    }

    public function isClosureVar(string $name): bool
    {
        return !empty($this->closureVars[$name]);
    }

    /** Record the by-reference argument positions for a known closure variable. */
    public function setCallableByRef(string $name, ?array $byRef): void
    {
        foreach ($this->refAliasNames($name) as $alias) {
            if ($byRef === null || empty($byRef)) unset($this->callableByRef[$alias]);
            else $this->callableByRef[$alias] = $byRef;
        }
    }

    /** Record whether a closure variable refers to a generator closure. */
    public function setGeneratorClosureVar(string $name, bool $isGenerator): void
    {
        foreach ($this->refAliasNames($name) as $alias) {
            if ($isGenerator) $this->generatorClosures[$alias] = true;
            else unset($this->generatorClosures[$alias]);
        }
    }

    public function isGeneratorClosureVar(string $name): bool
    {
        return !empty($this->generatorClosures[$name]);
    }

    /** Return known by-reference argument positions for an unboxed closure variable. */
    public function getCallableByRef(string $name): ?array
    {
        // A reference-backed variable can be replaced through another alias
        // or by a by-reference callee. Its compile-time signature is therefore
        // not authoritative; dynamic calls can read the closure's runtime mask.
        if ($this->isBoxed($name) || count($this->getConstRefAliases($name)) > 1) return null;
        return $this->callableByRef[$name] ?? null;
    }

    /** Record (or clear, with null) the constant string held by a variable. */
    public function setConstString(string $name, ?string $value): void
    {
        foreach ($this->refAliasNames($name) as $alias) {
            if ($value === null) unset($this->constStrings[$alias]);
            else $this->constStrings[$alias] = $value;
        }
    }

    /** Constant string value of a variable, or null when unknown. */
    public function getConstString(string $name): ?string
    {
        // Global/static backed variables can be mutated outside this scope.
        if (isset($this->globalAliases[$name])) return null;
        if (!array_key_exists($name, $this->constStrings)) return null;
        return $this->constStrings[$name];
    }

    /** Record (or clear, with null) the constant string-array held by a variable. */
    public function setConstArray(string $name, ?array $values): void
    {
        foreach ($this->refAliasNames($name) as $alias) {
            if ($values === null) unset($this->constArrays[$alias], $this->constArrayRefVars[$alias]);
            else $this->constArrays[$alias] = $values;
        }
    }

    /** Constant string-array value of a variable, or null when unknown. */
    public function getConstArray(string $name): ?array
    {
        if (isset($this->globalAliases[$name])) return null;
        return $this->constArrays[$name] ?? null;
    }

    /** Track array elements that alias simple variables by reference. */
    public function setConstArrayRefVars(string $name, array $refs): void
    {
        foreach ($this->refAliasNames($name) as $alias) {
            if (empty($refs) || isset($this->globalAliases[$alias])) unset($this->constArrayRefVars[$alias]);
            else $this->constArrayRefVars[$alias] = $refs;
        }
    }

    /** Return the variable aliased by a known array key, if any. */
    public function getConstArrayRefVar(string $name, $key): ?string
    {
        if (isset($this->globalAliases[$name])) return null;
        return $this->constArrayRefVars[$name][$key] ?? null;
    }

    public function clearConstArrayRefVars(string $name): void
    {
        foreach ($this->refAliasNames($name) as $alias) unset($this->constArrayRefVars[$alias]);
    }

    /** Link two variable names that share storage through a PHP reference. */
    public function linkConstRefAliases(string $left, string $right): void
    {
        $group = [$left => true, $right => true];
        foreach ([$left, $right] as $name) {
            foreach (($this->constRefAliasGroups[$name] ?? []) as $alias => $_) {
                $group[$alias] = true;
            }
        }
        foreach ($group as $name => $_) $this->constRefAliasGroups[$name] = $group;
    }

    /** Remove a name from its previous reference-alias group before rebinding it. */
    public function unlinkConstRefAlias(string $name): void
    {
        $oldGroup = $this->constRefAliasGroups[$name] ?? [];
        unset($oldGroup[$name], $this->constRefAliasGroups[$name]);
        if (empty($oldGroup)) return;

        foreach ($oldGroup as $alias => $_) {
            $this->constRefAliasGroups[$alias] = $oldGroup;
        }
    }

    /** Names that share the same reference-backed storage, including self. */
    public function getConstRefAliases(string $name): array
    {
        return array_keys($this->constRefAliasGroups[$name] ?? [$name => true]);
    }

    /** Names whose runtime value changes together with this variable. */
    private function refAliasNames(string $name): array
    {
        return $this->getConstRefAliases($name);
    }

    /** Record (or clear, with null) the constant integer held by a variable. */
    public function setConstInt(string $name, ?int $value): void
    {
        foreach ($this->refAliasNames($name) as $alias) {
            if ($value === null) unset($this->constInts[$alias]);
            else $this->constInts[$alias] = $value;
        }
    }

    /** Constant integer value of a variable, or null when unknown. */
    public function getConstInt(string $name): ?int
    {
        if (isset($this->globalAliases[$name])) return null;
        return $this->constInts[$name] ?? null;
    }

    /** Record whether a variable is definitely null. */
    public function setConstNull(string $name, bool $isNull): void
    {
        foreach ($this->refAliasNames($name) as $alias) {
            if ($isNull && !isset($this->globalAliases[$alias])) $this->constNulls[$alias] = true;
            else unset($this->constNulls[$alias]);
        }
    }

    /** Whether a variable is statically known to contain null. */
    public function isConstNull(string $name): bool
    {
        if (isset($this->globalAliases[$name]) || empty($this->constNulls[$name])) return false;
        // Reference-backed storage may be changed through another alias, so
        // a previously observed null value is not a stable compile-time fact.
        return !$this->isBoxed($name) && count($this->getConstRefAliases($name)) === 1;
    }

    /** Drop all constant-string facts (at control-flow merge points). */
    public function clearConstStrings(): void
    {
        $this->constStrings = [];
        $this->constArrays = [];
        $this->constArrayRefVars = [];
        $this->constInts = [];
        $this->constNulls = [];
    }

    /** Bind a variable name to a writable global data label (static local). */
    public function aliasGlobal(string $name, string $label): void
    {
        $this->globalAliases[$name] = $label;
        if (!isset($this->vars[$name])) {
            $this->vars[$name] = $this->nextSlot;
            $this->nextSlot -= 8;
        }
    }

    public function getGlobalAlias(string $name): ?string
    {
        return $this->globalAliases[$name] ?? null;
    }

    /** @return string[] user-visible local variable names in declaration order */
    public function markAssigned(string $name): void
    {
        $this->assignedVars[$name] = true;
    }

    public function definedVarNames(): array
    {
        $names = [];
        foreach ($this->vars as $name => $slot) {
            if (!isset($this->assignedVars[$name])) continue;
            if (strlen($name) >= 2 && $name[0] === '_' && $name[1] === '_') continue;
            if ($name === 'this') continue;
            $names[] = $name;
        }
        return $names;
    }

    public function has(string $name): bool
    {
        return isset($this->vars[$name]);
    }

    /** Storage identity key used to track boxing/reference status. */
    private function storageKey(string $name): string
    {
        $label = $this->globalAliases[$name] ?? null;
        if ($label !== null) return 'g:' . $label;
        return 's:' . $this->slot($name);
    }

    /** True when the variable's storage holds a pointer to a shared box. */
    public function isBoxed(string $name): bool
    {
        return !empty($this->boxedStorage[$this->storageKey($name)]);
    }

    /** Mark a variable's storage as holding a box pointer (call after emitBoxVar). */
    public function markBoxed(string $name): void
    {
        $this->boxedStorage[$this->storageKey($name)] = true;
    }

    /** Remember that a preboxed variable's box is still exclusive to it. */
    public function markPreboxedUnique(string $name): void
    {
        $this->preboxedUnique[$name] = true;
    }

    public function isPreboxedUnique(string $name): bool
    {
        return !empty($this->preboxedUnique[$name]);
    }

    public function clearPreboxedUnique(string $name): void
    {
        unset($this->preboxedUnique[$name]);
    }

    /** Map an extra name onto an already-reserved slot (no new allocation). */
    public function aliasSlot(string $name, int $slot): void
    {
        $this->vars[$name] = $slot;
    }

    /**
     * Map a synthetic name onto a borrowed temp slot. The slot holds a value
     * owned by someone else (e.g. a method receiver), so frame cleanup must
     * not release it through this alias.
     */
    public function aliasBorrowedSlot(string $name, int $slot): void
    {
        $this->vars[$name] = $slot;
        $this->borrowedSlots[$slot] = true;
    }

    /**
     * Frame-owned storage slots (excluding scratch slots and global aliases),
     * as [slotOffset, isBoxed] pairs with duplicates removed.
     */
    public function releaseSlots(): array
    {
        $seen = [];
        $out = [];
        foreach ($this->vars as $name => $slot) {
            $isScratch = strpos($name, '__scratch') === 0;
            if ($isScratch) {
                $index = (int) substr($name, strlen('__scratch'));
                if (!isset($this->ownedScratchSlots[$index])) continue;
            } elseif (isset($this->globalAliases[$name])) {
                continue;
            }
            if (isset($seen[$slot])) continue;
            if (isset($this->borrowedSlots[$slot])) continue;
            $seen[$slot] = true;
            $out[] = [$slot, !$isScratch && !empty($this->boxedStorage['s:' . $slot])];
        }
        return $out;
    }

    /** Stack offsets of all user-visible variables (excluding scratch slots). */
    public function userSlots(): array
    {
        $out = [];
        $seen = [];
        foreach ($this->vars as $name => $slot) {
            $isScratch = strpos($name, '__scratch') === 0;
            if ($isScratch) {
                $index = (int) substr($name, strlen('__scratch'));
                if (!isset($this->ownedScratchSlots[$index])) continue;
            }
            if (isset($seen[$slot])) continue;
            $seen[$slot] = true;
            $out[] = $slot;
        }
        return $out;
    }

    public function frameSize(): int
    {
        // 32-byte shadow space + local slots, rounded up to 16 for alignment.
        $locals = (-$this->nextSlot);
        $raw = 32 + $locals;
        return (intdiv($raw + 15, 16)) * 16;
    }

    public function label(string $hint): string
    {
        return $this->prefix . '_' . $hint . '_' . ($this->labelCounter++);
    }
}
