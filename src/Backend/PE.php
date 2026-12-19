<?php

namespace Aot\Backend;

/**
 * Minimal PE32+ (AMD64) executable writer, in pure PHP.
 *
 * Produces a valid Windows executable from raw machine code plus a set of
 * imported functions (resolved through a small import table). No linker or
 * C toolchain is involved — the file headers are emitted byte by byte.
 */
final class PE
{
    const IMAGE_BASE   = 0x140000000;
    const SECTION_ALIGN = 0x1000;
    const FILE_ALIGN    = 0x200;

    /**
     * Compute the complete RVA layout for a given set of imports and code size.
     * Shared by build() and the compiler so relative branches can be patched
     * against the exact same addresses the file will use.
     *
     * @param array<string,string> $imports functionName => dllName
     * @return array<string,mixed>
     */
    public static function layout(array $imports, int $codeSize): array
    {
        $textRva  = 0x1000;
        $rdataRva = $textRva + self::alignUp(max($codeSize, 1), self::SECTION_ALIGN);

        $dlls = [];
        foreach ($imports as $fn => $dll) {
            $dlls[$dll][] = $fn;
        }
        $dllNames = array_keys($dlls);
        $numDlls = count($dllNames);

        $descSize = 20;
        $descriptorsOffset = 0;
        $lookupOffset = $descriptorsOffset + ($numDlls + 1) * $descSize;

        // Lookup tables then IATs, each null-terminated array of 8-byte slots.
        $lookupTables = [];
        $cur = $lookupOffset;
        foreach ($dllNames as $dll) {
            $lookupTables[$dll] = $cur;
            $cur += (count($dlls[$dll]) + 1) * 8;
        }
        $iatOffsets = [];
        foreach ($dllNames as $dll) {
            $iatOffsets[$dll] = $cur;
            $cur += (count($dlls[$dll]) + 1) * 8;
        }

        // Hint/name entries: WORD hint + NUL-terminated name, word-aligned.
        $hintNameOffsets = [];
        $namesSize = 0;
        foreach ($dllNames as $dll) {
            foreach ($dlls[$dll] as $fn) {
                $hintNameOffsets[$fn] = $cur + $namesSize;
                $namesSize += 2 + strlen($fn) + 1;
                if ($namesSize % 2 !== 0) $namesSize++;
            }
        }
        // DLL name strings.
        $dllNameOffsets = [];
        foreach ($dllNames as $dll) {
            $dllNameOffsets[$dll] = $cur + $namesSize;
            $namesSize += strlen($dll) + 1;
            if ($namesSize % 2 !== 0) $namesSize++;
        }

        // Align the user-data area to 16 bytes: tagged heap pointers are
        // checked with `& 0xF` by rt_type_of/rt_dim_get, and static string
        // objects placed here must satisfy the same invariant.
        $userDataOffset = self::alignUp($cur + $namesSize, 16);

        // Absolute RVAs for each IAT slot (order matches import list).
        $iatRvas = [];
        foreach ($dllNames as $dll) {
            $slot = $cur = $iatOffsets[$dll];
            foreach ($dlls[$dll] as $fn) {
                $iatRvas[$fn] = $rdataRva + $slot;
                $slot += 8;
            }
        }

        return [
            'textRva' => $textRva,
            'rdataRva' => $rdataRva,
            'dlls' => $dlls,
            'dllNames' => $dllNames,
            'numDlls' => $numDlls,
            'descSize' => $descSize,
            'descriptorsOffset' => $descriptorsOffset,
            'lookupOffset' => $lookupOffset,
            'lookupTables' => $lookupTables,
            'iatOffsets' => $iatOffsets,
            'hintNameOffsets' => $hintNameOffsets,
            'dllNameOffsets' => $dllNameOffsets,
            'namesSize' => $namesSize,
            'userDataOffset' => $userDataOffset,
            'iatRvas' => $iatRvas,
        ];
    }

    /**
     * @param string               $code        machine code for .text
     * @param array<string,string> $imports     functionName => dllName
     * @param string               $data        initialised data blob for .rdata
     * @param array<string,int>    $iatRvas     functionName => RVA of its IAT slot
     * @param int                  $entryOffset offset of the entry point inside $code
     * @return string the complete PE image
     */
    public static function build(string $code, array $imports, string $data, array $iatRvas, int $entryOffset = 0): string
    {
        $L = self::layout($imports, strlen($code));
        $rdataRva = $L['rdataRva'];
        $dllNames = $L['dllNames'];
        $dlls = $L['dlls'];
        $numDlls = $L['numDlls'];
        $descSize = $L['descSize'];
        // Must come from the layout: an undefined local would be NULL in the
        // host but UNDEF_ in native code, shifting the import directory RVA.
        $descriptorsOffset = $L['descriptorsOffset'];

        $rdata = new Buffer();

        // Import descriptors.
        for ($i = 0; $i < $numDlls; $i++) {
            $dll = $dllNames[$i];
            $rdata->u32($rdataRva + $L['lookupTables'][$dll])
                  ->u32(0)
                  ->u32(0)
                  ->u32($rdataRva + $L['dllNameOffsets'][$dll])
                  ->u32($rdataRva + $L['iatOffsets'][$dll]);
        }
        $rdata->append(str_repeat("\0", $descSize)); // null descriptor

        // ILT then IAT: RVAs to hint/name entries.
        foreach ($dllNames as $dll) {
            foreach ($dlls[$dll] as $fn) {
                $rdata->u64($rdataRva + $L['hintNameOffsets'][$fn]);
            }
            $rdata->u64(0);
        }
        foreach ($dllNames as $dll) {
            foreach ($dlls[$dll] as $fn) {
                $rdata->u64($rdataRva + $L['hintNameOffsets'][$fn]);
            }
            $rdata->u64(0);
        }

        // Hint/name entries + DLL names.
        foreach ($dllNames as $dll) {
            foreach ($dlls[$dll] as $fn) {
                $rdata->u16(0)->cstring($fn);
                if ($rdata->size() % 2 !== 0) $rdata->byte(0);
            }
        }
        foreach ($dllNames as $dll) {
            $rdata->cstring($dll);
            if ($rdata->size() % 2 !== 0) $rdata->byte(0);
        }

        // Sanity check: our assembled import structures must match the
        // offset the layout promised for user data.
        $expectedUserData = $L['userDataOffset'];
        if ($rdata->size() < $expectedUserData) {
            $rdata->append(str_repeat("\0", $expectedUserData - $rdata->size()));
        }
        $actualUserData = $rdata->size();
        if ($actualUserData !== $expectedUserData) {
            throw new \RuntimeException(
                "PE layout mismatch: expected user data at {$expectedUserData}, got {$actualUserData}"
            );
        }

        $rdata->append($data);
        $rdataBytes = $rdata->raw();

        // ---- File layout ---------------------------------------------------
        $textRawSize = self::alignUp(max(strlen($code), 1), self::FILE_ALIGN);
        $rdataRawSize = self::alignUp(max(strlen($rdataBytes), 1), self::FILE_ALIGN);
        $sizeOfHeaders = self::alignUp(0x40 + 4 + 20 + 0xF0 + 2 * 40, self::FILE_ALIGN);
        $textFileOff = $sizeOfHeaders;
        $rdataFileOff = $textFileOff + $textRawSize;
        $sizeOfImage = self::alignUp($rdataRva + $rdataRawSize, self::SECTION_ALIGN);

        $characteristics = 0x0002 | 0x0020; // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

        // DOS header.
        $dos = new Buffer();
        $dos->append('MZ')->append(str_repeat("\0", 0x3C - 2))->u32(0x40);

        // PE signature + COFF header.
        $pe = new Buffer();
        $pe->append("PE\0\0")
           ->u16(0x8664)->u16(2)->u32(0)->u32(0)->u32(0)
           ->u16(0xF0)->u16($characteristics);

        // Optional header PE32+.
        $opt = new Buffer();
        $opt->u16(0x20B)->byte(0)->byte(0)
            ->u32($textRawSize)->u32($rdataRawSize)->u32(0)
            ->u32(0x1000 + $entryOffset)->u32(0x1000)
            ->u64(self::IMAGE_BASE)
            ->u32(self::SECTION_ALIGN)->u32(self::FILE_ALIGN)
            ->u16(6)->u16(0)->u16(0)->u16(0)->u16(6)->u16(0)
            ->u32(0)
            ->u32($sizeOfImage)->u32($sizeOfHeaders)->u32(0)
            ->u16(3)->u16(0)
            ->u64(0x100000)->u64(0x1000)->u64(0x100000)->u64(0x1000)
            ->u32(0)->u32(16);

        for ($i = 0; $i < 16; $i++) {
            if ($i === 1) {
                $opt->u32($rdataRva + $descriptorsOffset)->u32($descSize * ($numDlls + 1));
            } else {
                $opt->u32(0)->u32(0);
            }
        }

        // Section headers.
        $sections = new Buffer();
        $sections->append(".text\0\0\0")
                 ->u32(strlen($code))->u32(0x1000)->u32($textRawSize)->u32($textFileOff)
                 ->u32(0)->u32(0)->u16(0)->u16(0)->u32(0x60000020);
        // The user-data area (also holding runtime globals such as the active
        // exception handler chain) must be writable, hence READ|WRITE.
        $sections->append(".rdata\0\0")
                 ->u32(strlen($rdataBytes))->u32($rdataRva)->u32($rdataRawSize)->u32($rdataFileOff)
                 ->u32(0)->u32(0)->u16(0)->u16(0)->u32(0xC0000040);

        // Assemble.
        $file = new Buffer();
        $file->append($dos->raw())->append($pe->raw())->append($opt->raw())->append($sections->raw());
        if ($file->size() < $sizeOfHeaders) {
            $file->append(str_repeat("\0", $sizeOfHeaders - $file->size()));
        }
        $file->append($code);
        if ($file->size() < $textFileOff + $textRawSize) {
            $file->append(str_repeat("\0", $textFileOff + $textRawSize - $file->size()));
        }
        $file->append($rdataBytes);
        if ($file->size() < $rdataFileOff + $rdataRawSize) {
            $file->append(str_repeat("\0", $rdataFileOff + $rdataRawSize - $file->size()));
        }

        return $file->raw();
    }

    public static function alignUp(int $n, int $align): int
    {
        return intdiv($n + $align - 1, $align) * $align;
    }

    /** RVA where a string literal placed at byte offset $off in user data will live. */
    public static function dataRva(int $codeSize, array $imports, int $off): int
    {
        $L = self::layout($imports, $codeSize);
        return $L['rdataRva'] + $L['userDataOffset'] + $off;
    }
}
