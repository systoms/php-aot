<?php
require 'E:/study/aot/vendor/autoload.php';
require 'E:/study/aot/src/Backend/Buffer.php';
require 'E:/study/aot/src/Backend/X64.php';
require 'E:/study/aot/src/Backend/PE.php';
require 'E:/study/aot/src/Compiler/Runtime.php';
require 'E:/study/aot/src/Compiler/GeneratorRuntime.php';
require 'E:/study/aot/src/Compiler/Stdlib.php';
require 'E:/study/aot/src/Compiler/Compiler.php';
$code = file_get_contents('E:/study/aot/tests/_stage1_full.php');
$lexer = new \PhpParser\Lexer([]);
$parser = new \PhpParser\Parser\Php8($lexer);
$ast = $parser->parse($code);
$asm = new \Aot\Backend\X64();
$data = new \Aot\Compiler\DataSection();
$compiler = new \Aot\Compiler\Compiler($asm, $data);
$compiler->setBaseDir('E:/study/aot/tests', 'E:/study/aot/tests/_stage1_full.php');
$compiler->compileProgram($ast);
$labels = $asm->labels();
$lines = [];
foreach ($labels as $name => $off) { $lines[] = [$off, $name]; }
usort($lines, function ($a, $b) { if ($a[0] === $b[0]) return 0; return $a[0] < $b[0] ? -1 : 1; });
$out = '';
foreach ($lines as $l) { $out .= $l[0] . ' ' . $l[1] . "\n"; }
file_put_contents('E:/study/aot/tests/_labels.txt', $out);
echo count($lines), ' labels, codeLen=', strlen($asm->code()), "\n";
