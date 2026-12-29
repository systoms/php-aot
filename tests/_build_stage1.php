<?php
// Host-only fast builder for the stage1 compiler binary.
// Compiles tests/_stage1_full.php like its embedded main program, but applies
// X64 relocation patches in a single linear pass (host PHP's Buffer::patchI32
// fallback copies the whole code string per fixup = O(n^2)).
require 'E:/study/aot/vendor/autoload.php';
require 'E:/study/aot/src/Backend/Buffer.php';
require 'E:/study/aot/src/Backend/X64.php';
require 'E:/study/aot/src/Backend/PE.php';
require 'E:/study/aot/src/Backend/ELF.php';
require 'E:/study/aot/src/Compiler/Runtime.php';
require 'E:/study/aot/src/Compiler/GeneratorRuntime.php';
require 'E:/study/aot/src/Compiler/AsyncRuntime.php';
require 'E:/study/aot/src/Compiler/ThreadRuntime.php';
require 'E:/study/aot/src/Compiler/Stdlib.php';
require 'E:/study/aot/src/Compiler/Compiler.php';

$os = 'pe';
$pos = [];
foreach (array_slice($argv, 1) as $a) {
    if ($a === '--target=linux' || $a === '--target=elf') { $os = 'elf'; continue; }
    if ($a === '--target=pe' || $a === '--target=windows') { $os = 'pe'; continue; }
    $pos[] = $a;
}
$input = $pos[0] ?? 'tests/_stage1_full.php';
$out = $pos[1] ?? ($os === 'elf' ? 'tests/_stage2_linux' : 'tests/_stage2.exe');
$t0 = microtime(true);

$code = file_get_contents('E:/study/aot/' . $input);
if ($code === false) { fwrite(STDERR, "NOINPUT\n"); exit(1); }
$lexer = new \PhpParser\Lexer([]);
$parser = new \PhpParser\Parser\Php8($lexer);
$ast = $parser->parse($code);
if ($ast === null) { fwrite(STDERR, "PARSEFAIL\n"); exit(1); }
$asm = new \Aot\Backend\X64();
$data = new \Aot\Compiler\DataSection();
$compiler = new \Aot\Compiler\Compiler($asm, $data, $os);
$compiler->setBaseDir('E:/study/aot/tests', 'E:/study/aot/' . $input);
$compiler->compileProgram($ast);
$imports = \Aot\Compiler\Runtime::imports($os);
$code2 = $asm->code();
if ($os === 'elf') {
    $layout = \Aot\Backend\ELF::layout($imports, strlen($code2), strlen($data->blob()));
    $ov = [];
    $dataBase = $layout['dataFileOff'];
    foreach ($data->offsets() as $label => $off) $ov[$label] = $dataBase + $off;
} else {
    $layout = \Aot\Backend\PE::layout($imports, strlen($code2));
    $ov = $layout['iatRvas'];
    $dataBase = $layout['rdataRva'] + $layout['userDataOffset'];
    foreach ($data->offsets() as $label => $off) $ov[$label] = $dataBase + $off;
}

$rc = new ReflectionClass($asm);
$pNames = $rc->getProperty('fixupNames'); $pNames->setAccessible(true);
$pOffsets = $rc->getProperty('fixupOffsets'); $pOffsets->setAccessible(true);
$fixupNames = $pNames->getValue($asm);
$fixupOffsets = $pOffsets->getValue($asm);
$labels = $asm->labels();
$outCode = '';
$prev = 0;
$len = strlen($code2);
$fixupCount = count($fixupNames);
for ($i = 0; $i < $fixupCount; $i++) {
    $name = $fixupNames[$i];
    $at = $fixupOffsets[$i];
    if (isset($ov[$name])) {
        $target = $ov[$name];
    } elseif (isset($labels[$name])) {
        $target = 0x1000 + $labels[$name];
    } else {
        fwrite(STDERR, "Unresolved label: $name\n"); exit(1);
    }
    $disp = $target - (0x1000 + $at + 4);
    if ($at < $prev) { fwrite(STDERR, "overlapping patch at $at\n"); exit(1); }
    if ($at > $prev) $outCode .= substr($code2, $prev, $at - $prev);
    $outCode .= pack('V', $disp & 0xFFFFFFFF);
    $prev = $at + 4;
}
if ($prev < $len) $outCode .= substr($code2, $prev);
if ($os === 'elf') {
    $exe = \Aot\Backend\ELF::build($outCode, $imports, $data->blob(), $labels['_start']);
} else {
    $exe = \Aot\Backend\PE::build($outCode, $imports, $data->blob(), $layout['iatRvas'], $labels['_start']);
}
file_put_contents('E:/study/aot/' . $out, $exe);
fprintf(STDERR, "BUILT %s bytes=%d fixups=%d time=%.1fs\n", $out, strlen($exe), $fixupCount, microtime(true) - $t0);
