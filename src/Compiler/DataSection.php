<?php

namespace Aot\Compiler;

/**
 * Builder for the .rdata section: string literals, format strings and other
 * byte blobs. Each blob is addressable by a symbolic label; the linker maps
 * those labels to real RVAs once total code size is known.
 *
 * Internally labels/blobs/offsets are kept in parallel integer-indexed lists
 * plus a small open-addressing hash: in the AOT runtime a string-keyed PHP
 * array assignment is a linear duplicate scan, and add() is called tens of
 * thousands of times during compilation.
 */
final class DataSection
{
    /** @var array<int,string> label names (id = index) */
    private $names = [];

    /** @var array<int,string> raw bytes, parallel to $names */
    private $datas = [];

    /** @var array<int,int> offset of each blob, parallel to $names */
    private $offs = [];

    /** @var array<int,int> hash slots: index+1 into names, 0 = empty */
    private $slots = [];

    /** @var int */
    private $mask = -1;

    /** @var int */
    private $cursor = 0;

    /** @var int counter for anonymous labels */
    private $anon = 0;

    /** @var string|null cached concatenated data blob; invalidated by add() */
    private $blobCache = null;

    private static function hashStr(string $s): int
    {
        $h = 5381;
        $n = strlen($s);
        for ($i = 0; $i < $n; $i++) {
            $h = (($h * 33) + ord($s[$i])) & 0x3FFFFFFF;
        }
        return $h;
    }

    private function rehash(int $cap): void
    {
        $slots = [];
        for ($i = 0; $i < $cap; $i++) {
            $slots[$i] = 0;
        }
        $mask = $cap - 1;
        $n = count($this->names);
        for ($j = 0; $j < $n; $j++) {
            $h = self::hashStr($this->names[$j]) & $mask;
            while ($slots[$h] !== 0) {
                $h = ($h + 1) & $mask;
            }
            $slots[$h] = $j + 1;
        }
        $this->slots = $slots;
        $this->mask = $mask;
    }

    /**
     * Append a blob and return its label.
     */
    public function add(string $bytes, ?string $label = null): string
    {
        if ($label === null) {
            $label = '__data_' . ($this->anon++);
        }
        if ($this->mask < 0) {
            $this->rehash(1024);
        }
        if (count($this->names) * 10 >= ($this->mask + 1) * 6) {
            $this->rehash(($this->mask + 1) * 2);
        }
        $h = self::hashStr($label) & $this->mask;
        while (true) {
            $si = $this->slots[$h];
            if ($si === 0) {
                break;
            }
            if ($this->names[$si - 1] === $label) {
                throw new \RuntimeException("Duplicate data label: {$label}");
            }
            $h = ($h + 1) & $this->mask;
        }
        $this->names[] = $label;
        $this->datas[] = $bytes;
        $this->offs[] = $this->cursor;
        $this->slots[$h] = count($this->names);
        $this->cursor += strlen($bytes);
        $this->blobCache = null;
        return $label;
    }

    public function addCString(string $s, ?string $label = null): string
    {
        return $this->add($s . "\0", $label);
    }

    /** Whether a label has already been added. */
    public function has(string $label): bool
    {
        if ($this->mask < 0) return false;
        $h = self::hashStr($label) & $this->mask;
        while (true) {
            $si = $this->slots[$h];
            if ($si === 0) return false;
            if ($this->names[$si - 1] === $label) return true;
            $h = ($h + 1) & $this->mask;
        }
    }

    /** Offset of a label within the assembled data blob. */
    public function offset(string $label): int
    {
        if ($this->mask >= 0) {
            $h = self::hashStr($label) & $this->mask;
            while (true) {
                $si = $this->slots[$h];
                if ($si === 0) {
                    break;
                }
                if ($this->names[$si - 1] === $label) {
                    return $this->offs[$si - 1];
                }
                $h = ($h + 1) & $this->mask;
            }
        }
        throw new \RuntimeException("Unknown data label: {$label}");
    }

    /**
     * All label => offset entries. Host-side helper: building/writing this
     * map is O(n^2) in the AOT runtime, so native code should use
     * labelNames()/labelOffsetList() instead.
     */
    public function offsets(): array
    {
        $out = [];
        $n = count($this->names);
        for ($i = 0; $i < $n; $i++) {
            $out[$this->names[$i]] = $this->offs[$i];
        }
        return $out;
    }

    /** @return array<int,string> labels in insertion order */
    public function labelNames(): array
    {
        return $this->names;
    }

    /** @return array<int,int> offsets parallel to labelNames() */
    public function labelOffsetList(): array
    {
        return $this->offs;
    }

    public function blob(): string
    {
        if ($this->blobCache !== null) return $this->blobCache;

        // Keep the growing string on an object property: the native runtime
        // can append uniquely-owned property strings in place via rt_append2.
        // A local .= would allocate and copy the whole accumulated blob for
        // every entry. add() invalidates this cache whenever data changes.
        $this->blobCache = '';
        $n = count($this->datas);
        for ($i = 0; $i < $n; $i++) {
            $this->blobCache .= $this->datas[$i];
        }
        return $this->blobCache;
    }

    public function size(): int
    {
        return $this->cursor;
    }
}
