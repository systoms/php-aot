<?php

namespace Aot\Backend;

/**
 * A growable byte buffer with little-endian helpers.
 * Pure PHP, no dependencies. Used to assemble raw machine code and file images.
 */
final class Buffer
{
    /** @var string */
    private $bytes = '';

    /** @var int */
    private $cursor = 0;

    public function __construct(string $initial = '')
    {
        $this->bytes = $initial;
        $this->cursor = strlen($initial);
    }

    public function size(): int
    {
        return strlen($this->bytes);
    }

    public function append(string $raw): self
    {
        $this->bytes .= $raw;
        $this->cursor = strlen($this->bytes);
        return $this;
    }

    public function byte(int $v): self
    {
        $this->bytes .= chr($v & 0xFF);
        $this->cursor = strlen($this->bytes);
        return $this;
    }

    public function bytes(array $values): self
    {
        foreach ($values as $v) {
            $this->bytes .= chr($v & 0xFF);
        }
        $this->cursor = strlen($this->bytes);
        return $this;
    }

    /** Append a little-endian unsigned 16-bit integer. */
    public function u16(int $v): self
    {
        $this->bytes .= pack('v', $v & 0xFFFF);
        $this->cursor = strlen($this->bytes);
        return $this;
    }

    /** Append a little-endian unsigned 32-bit integer. */
    public function u32(int $v): self
    {
        $this->bytes .= pack('V', $v & 0xFFFFFFFF);
        $this->cursor = strlen($this->bytes);
        return $this;
    }

    /** Append a little-endian unsigned 64-bit integer. */
    public function u64(int $v): self
    {
        $this->bytes .= pack('P', $v);
        $this->cursor = strlen($this->bytes);
        return $this;
    }

    /** Append a signed 32-bit integer (two's complement). */
    public function i32(int $v): self
    {
        return $this->u32($v);
    }

    /** Current offset (== size). */
    public function offset(): int
    {
        return $this->cursor;
    }

    /** Write bytes at an absolute offset, growing with NULs if needed. */
    public function patch(int $offset, string $raw): self
    {
        $len = strlen($raw);
        $need = $offset + $len;
        $cur = strlen($this->bytes);
        if ($need > $cur) {
            $this->bytes .= str_repeat("\0", $need - $cur);
        }
        $this->bytes = substr_replace($this->bytes, $raw, $offset, $len);
        $this->cursor = strlen($this->bytes);
        return $this;
    }

    public function patchU32(int $offset, int $v): self
    {
        return $this->patchI32($offset, $v);
    }

    public function patchI32(int $offset, int $v): self
    {
        // In-place 4-byte write. The old substr_replace() path allocated a
        // fresh copy of the whole code buffer on every relocation: native
        // stage1 has thousands of fixups, so that O(n^2) heap traffic crashed
        // inside X64::link(). The compiler lowers this static call to a
        // machine-code helper; this PHP body is the host-side fallback.
        $this->bytes = \Aot\Backend\Buffer::patchI32Native($this->bytes, $offset, $v);
        $this->cursor = strlen($this->bytes);
        return $this;
    }

    /** Host fallback; native code emits rt_patch_i32 for this call. */
    public static function patchI32Native(string $bytes, int $offset, int $v): string
    {
        return substr_replace($bytes, pack('V', $v & 0xFFFFFFFF), $offset, 4);
    }

    public function raw(): string
    {
        return $this->bytes;
    }

    /** Pad to an alignment boundary with NUL bytes. */
    public function align(int $alignment): self
    {
        $mod = strlen($this->bytes) % $alignment;
        if ($mod !== 0) {
            $this->bytes .= str_repeat("\0", $alignment - $mod);
            $this->cursor = strlen($this->bytes);
        }
        return $this;
    }

    /** NUL-terminated C string. */
    public function cstring(string $s): self
    {
        return $this->append($s . "\0");
    }
}
