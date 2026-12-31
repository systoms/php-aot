<?php
require __DIR__ . '/../../vendor/autoload.php';
use Aot\Backend\X64;
use Aot\Backend\HostLink;
use Aot\Backend\PE;
use Aot\Backend\ELF;
use Aot\Compiler\Compiler;
use Aot\Compiler\DataSection;
use Aot\Compiler\Runtime;
use PhpParser\ParserFactory;

$file = $argv[1];
$target = $argv[2] ?? 'pe';
$src = file_get_contents($file);
$parser = (new ParserFactory())->createForNewestSupportedVersion();
$ast = $parser->parse($src);
$asm = new X64();
$data = new DataSection();
$compiler = new Compiler($asm, $data, $target);
$compiler->setBaseDir(dirname($file));
$compiler->compileProgram($ast);
$imports = Runtime::imports($target);
$code = $asm->code();
$offsets = $data->offsets();
if ($target === 'elf') {
    $layout = ELF::layout($imports, strlen($code), strlen($data->blob()));
    $ov = [];
    $base = $layout['dataFileOff'];
    foreach ($offsets as $label => $off) $ov[$label] = $base + $off;
    $code = HostLink::linkFast($asm, $ov, 0x1000);
    $binary = ELF::build($code, $imports, $data->blob(), $asm->labels()['_start']);
    $exe = sys_get_temp_dir() . '/aot_probe.bin';
} else {
    $layout = PE::layout($imports, strlen($code));
    $ov = $layout['iatRvas'];
    foreach ($imports as $fn => $dll) {
        if (isset($layout['iatRvas'][$fn])) $ov[$fn] = $layout['iatRvas'][$fn];
    }
    $base = $layout['rdataRva'] + $layout['userDataOffset'];
    foreach ($offsets as $label => $off) $ov[$label] = $base + $off;
    $code = HostLink::linkFast($asm, $ov, 0x1000);
    $binary = PE::build($code, $imports, $data->blob(), $layout['iatRvas'], $asm->labels()['_start']);
    $exe = sys_get_temp_dir() . '/aot_probe.exe';
}
file_put_contents($exe, $binary);
function runCmd(array $cmd): array {
    $outFile = tempnam(sys_get_temp_dir(), 'aotp-');
    $h = fopen($outFile, 'wb');
    $p = proc_open($cmd, [0 => ['pipe','r'], 1 => $h, 2 => $h], $pipes);
    fclose($pipes[0]);
    $deadline = microtime(true) + 20;
    $code = null;
    while (true) {
        $st = proc_get_status($p);
        if (!$st['running']) { $code = $st['exitcode']; break; }
        if (microtime(true) > $deadline) { proc_terminate($p, 9); $code = -1; break; }
        usleep(5000);
    }
    proc_close($p);
    fclose($h);
    $out = file_get_contents($outFile);
    unlink($outFile);
    return [str_replace("\r\n", "\n", $out), $code];
}
[$nativeOut, $nativeCode] = runCmd([PHP_BINARY, $file]);
[$aotOut, $aotCode] = runCmd([$exe]);
echo "=== NATIVE (code=$nativeCode) ===\n$nativeOut\n=== AOT (code=$aotCode) ===\n$aotOut\n";
echo "=== " . ($nativeOut === $aotOut && $nativeCode === $aotCode ? "MATCH" : "DIFF") . " ===\n";
