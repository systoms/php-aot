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

    /** @var int next stack slot offset (starts at -8) */
    private $nextSlot = -8;

    /** @var int base offset of the 96-byte stack-resident exception handler node */
    private $frameHandlerOffset;

    /** @var int label counter */
    private $labelCounter = 0;

    /** @var string|null current function name (for unique labels) */
    private $prefix;

    /** @var array<int,bool> scratch slots that hold managed frame-owned PHP values */
    private $ownedScratchSlots = [];

    /** @var array<string,int> compiler temporary slots reserved before frame sizing */
    private $tempSlots = [];

    /** @var int number of scratch slots reserved for temporary expression values */
    const SCRATCH_SLOTS = 160;

    public function __construct(string $prefix = 'fn')
    {
        $this->prefix = $prefix;
        // Reserve scratch slots before user variables so they are always at
        // stable, known offsets. Used for closure creation temporaries.
        for ($i = 0; $i < self::SCRATCH_SLOTS; $i++) {
            $this->vars['__scratch' . $i] = $this->nextSlot;
            $this->nextSlot -= 8;
        }
        // Keep a private handler node outside the compiler's expression scratch area.
        $this->frameHandlerOffset = $this->nextSlot - 96;
        // Leave the next slot below the handler block so user locals cannot
        // alias its first qword when they are declared after construction.
        $this->nextSlot -= 104;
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
        $this->types[$name] = $class;
    }

    public function getType(string $name): ?string
    {
        return $this->types[$name] ?? null;
    }

    public function setElemType(string $name, ?string $class): void
    {
        $this->elemTypes[$name] = $class;
    }

    public function getElemType(string $name): ?string
    {
        return $this->elemTypes[$name] ?? null;
    }

    public function setCallableReturn(string $name, ?string $class): void
    {
        $this->callableReturns[$name] = $class;
    }

    public function getCallableReturn(string $name): ?string
    {
        return $this->callableReturns[$name] ?? null;
    }

    public function setClosureVar(string $name, bool $isClosure): void
    {
        if ($isClosure) $this->closureVars[$name] = true;
        else unset($this->closureVars[$name]);
    }

    public function isClosureVar(string $name): bool
    {
        return !empty($this->closureVars[$name]);
    }

    /** Record the by-reference argument positions for a known closure variable. */
    public function setCallableByRef(string $name, ?array $byRef): void
    {
        if ($byRef === null || empty($byRef)) unset($this->callableByRef[$name]);
        else $this->callableByRef[$name] = $byRef;
    }

    /** Return known by-reference argument positions for a closure variable. */
    public function getCallableByRef(string $name): ?array
    {
        return $this->callableByRef[$name] ?? null;
    }

    /** Record (or clear, with null) the constant string held by a variable. */
    public function setConstString(string $name, ?string $value): void
    {
        if ($value === null) {
            unset($this->constStrings[$name]);
            return;
        }
        $this->constStrings[$name] = $value;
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
        if ($values === null) {
            unset($this->constArrays[$name], $this->constArrayRefVars[$name]);
            return;
        }
        $this->constArrays[$name] = $values;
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
        if (empty($refs) || isset($this->globalAliases[$name])) {
            unset($this->constArrayRefVars[$name]);
            return;
        }
        $this->constArrayRefVars[$name] = $refs;
    }

    /** Return the variable aliased by a known array key, if any. */
    public function getConstArrayRefVar(string $name, $key): ?string
    {
        if (isset($this->globalAliases[$name])) return null;
        return $this->constArrayRefVars[$name][$key] ?? null;
    }

    public function clearConstArrayRefVars(string $name): void
    {
        unset($this->constArrayRefVars[$name]);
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

    /** Record (or clear, with null) the constant integer held by a variable. */
    public function setConstInt(string $name, ?int $value): void
    {
        if ($value === null) {
            unset($this->constInts[$name]);
            return;
        }
        $this->constInts[$name] = $value;
    }

    /** Constant integer value of a variable, or null when unknown. */
    public function getConstInt(string $name): ?int
    {
        if (isset($this->globalAliases[$name])) return null;
        return $this->constInts[$name] ?? null;
    }

    /** Drop all constant-string facts (at control-flow merge points). */
    public function clearConstStrings(): void
    {
        $this->constStrings = [];
        $this->constArrays = [];
        $this->constArrayRefVars = [];
        $this->constInts = [];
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

    /** Map an extra name onto an already-reserved slot (no new allocation). */
    public function aliasSlot(string $name, int $slot): void
    {
        $this->vars[$name] = $slot;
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
