<?php

namespace Aot\Backend;

/**
 * Host-only fast linker.
 *
 * X64::link() must stay Reflection-free because it is compiled into the
 * self-hosted binary, where the native Buffer::patchI32() is lowered to the
 * in-place rt_patch_i32 machine-code helper (O(1) per fixup). On the host,
 * however, that same PHP body falls back to substr_replace(), which copies the
 * whole code buffer on every relocation — O(n^2) and ~5 minutes for a full
 * self-host compile.
 *
 * This class is only required by the host-side CLI (bin/aot) and is never
 * referenced by tests/_stage1_full.php, so it is never compiled to native code.
 * It reaches X64's fixup list via Reflection and applies every relocation in a
 * single monotonic pass: fixups are appended in emission order, so `at` is
 * non-decreasing and one linear concatenation is O(n).
 */
final class HostLink
{
    /**
     * Resolve and apply relocations, returning the fully-patched code bytes.
     *
     * @param array<string,int> $rvaOverrides name => RVA (IAT entries and data
     *        labels, merged by the caller); takes priority over internal labels.
     */
    public static function linkFast(X64 $asm, array $rvaOverrides, int $codeBaseRva = 0x1000): string
    {
        $rc = new \ReflectionClass($asm);
        $pFix = $rc->getProperty('fixups');
        $pFix->setAccessible(true);
        $fixups = $pFix->getValue($asm);
        $labels = $asm->labels();

        $code = $asm->code();
        $len = strlen($code);
        $out = '';
        $prev = 0;
        foreach ($fixups as $f) {
            $name = $f['name'];
            if (isset($rvaOverrides[$name])) {
                $target = $rvaOverrides[$name];
            } elseif (isset($labels[$name])) {
                $target = $codeBaseRva + $labels[$name];
            } else {
                throw new \RuntimeException("Unresolved label: {$name}");
            }
            $disp = $target - ($codeBaseRva + $f['at'] + 4);
            $at = $f['at'];
            if ($at > $prev) {
                $out .= substr($code, $prev, $at - $prev);
            }
            $out .= pack('V', $disp & 0xFFFFFFFF);
            $prev = $at + 4;
        }
        if ($prev < $len) {
            $out .= substr($code, $prev);
        }
        return $out;
    }
}
