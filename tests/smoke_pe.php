<?php
/**
 * Smoke test: hand-assemble a tiny PE that calls ExitProcess(code).
 * Verifies the Buffer + X64 + PE layers produce a runnable executable.
 */
require __DIR__ . '/../vendor/autoload.php';

use Aot\Backend\X64;
use Aot\Backend\PE;

$imports = ['ExitProcess' => 'kernel32.dll'];

$asm = new X64();
// Windows x64: first arg in ECX.
$asm->movImm(X64::RCX, 37);          // exit code 37
$asm->byte(0x48)->byte(0x83)->byte(0xEC)->byte(0x28); // sub rsp, 40 (shadow + align)
$asm->callIndirectRip('ExitProcess');
$asm->ret();

$code = $asm->code();
$L = PE::layout($imports, strlen($code));
$asm->link(0x1000, $L['iatRvas']);
$code = $asm->code();

$exe = PE::build($code, $imports, '', $L['iatRvas']);
$out = __DIR__ . '/fixtures/smoke_exit.exe';
file_put_contents($out, $exe);

echo "wrote {$out} (" . strlen($exe) . " bytes)\n";
echo "run: \"{$out}\" & echo EXIT=%ERRORLEVEL%\n";
