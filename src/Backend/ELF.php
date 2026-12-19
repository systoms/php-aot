<?php

namespace Aot\Backend;

/**
 * Minimal ELF64 (AMD64) executable writer, in pure PHP.
 *
 * Produces a static, non-PIE ET_EXEC for Linux x86-64 from raw machine code
 * plus a data blob. No linker, libc or C toolchain is involved — the image is
 * written byte by byte. The runtime uses raw `syscall` instructions and never
 * links against a dynamic loader, so the file needs a single RWX PT_LOAD
 * segment and no section headers.
 *
 * The machine code is position-independent within the image (all internal
 * branches and `leaRip` data accesses use rel32), so it links against the same
 * relative offsets as the PE backend: code at file offset 0x1000, data labels
 * resolved at dataFileOffset + labelOffset.
 */
final class ELF
{
    const BASE     = 0x400000;   // ET_EXEC load address (non-PIE)
    const TEXT_OFF = 0x1000;     // code file offset / vaddr offset
    const PAGE     = 0x1000;

    /** @param array<string,string> $imports (unused: static image, no IAT) */
    public static function layout(array $imports, int $codeSize, int $dataSize = 0): array
    {
        $dataFileOff = self::alignUp(self::TEXT_OFF + max($codeSize, 1), 16);
        return [
            'textFileOff'  => self::TEXT_OFF,
            'dataFileOff'  => $dataFileOff,
            'totalSize'    => $dataFileOff + $dataSize,
            'entryBase'    => self::BASE + self::TEXT_OFF,
        ];
    }

    /**
     * Assemble a complete ELF64 image.
     *
     * @param string $code       raw machine code (position-independent)
     * @param array  $imports    ignored (no dynamic imports in a static image)
     * @param string $data       data-section blob (static strings + writables)
     * @param int    $entryOffset offset of `_start` inside $code
     */
    public static function build(string $code, array $imports, string $data, int $entryOffset): string
    {
        $layout = self::layout($imports, strlen($code), strlen($data));
        $dataFileOff = $layout['dataFileOff'];

        $b = new Buffer();

        // ---- ELF64 header (64 bytes) ----
        $b->bytes([0x7F, 0x45, 0x4C, 0x46]); // "\x7fELF"
        $b->bytes([2, 1, 1, 0]);             // ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ELFOSABI_SYSV
        $b->append(str_repeat("\0", 8));     // EI_PAD
        $b->u16(2);                          // e_type = ET_EXEC
        $b->u16(0x3E);                       // e_machine = EM_X86_64
        $b->u32(1);                          // e_version = EV_CURRENT
        $b->u64(self::BASE + self::TEXT_OFF + $entryOffset); // e_entry
        $b->u64(64);                         // e_phoff
        $b->u64(0);                          // e_shoff
        $b->u32(0);                          // e_flags
        $b->u16(64);                         // e_ehsize
        $b->u16(56);                         // e_phentsize
        $b->u16(1);                          // e_phnum
        $b->u16(64);                         // e_shentsize
        $b->u16(0);                          // e_shnum
        $b->u16(0);                          // e_shstrndx

        // ---- Program header: a single RWX PT_LOAD ----
        $b->u32(1);                          // p_type = PT_LOAD
        $b->u32(7);                          // p_flags = R|W|X
        $b->u64(0);                          // p_offset
        $b->u64(self::BASE);                 // p_vaddr
        $b->u64(self::BASE);                 // p_paddr
        $b->u64($layout['totalSize']);       // p_filesz
        $b->u64($layout['totalSize']);       // p_memsz
        $b->u64(self::PAGE);                 // p_align

        // Pad headers up to the code offset.
        $b->align(self::TEXT_OFF);
        $b->append($code);
        // Pad code to the data offset.
        while ($b->size() < $dataFileOff) {
            $b->byte(0);
        }
        $b->append($data);

        return $b->raw();
    }

    public static function alignUp(int $v, int $align): int
    {
        $m = $v % $align;
        return $m === 0 ? $v : $v + ($align - $m);
    }
}
