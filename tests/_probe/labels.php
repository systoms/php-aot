<?php
require __DIR__ . '/../../vendor/autoload.php';
use Aot\Backend\X64;
use Aot\Compiler\Compiler;
use Aot\Compiler\DataSection;
use Aot\Compiler\Runtime;
use PhpParser\ParserFactory;

$file = $argv[1];
$src = file_get_contents($file);
$parser = (new ParserFactory())->createForNewestSupportedVersion();
$ast = $parser->parse($src);
$asm = new X64();
$data = new DataSection();
$compiler = new Compiler($asm, $data, 'pe');
$compiler->setBaseDir(dirname($file));
$compiler->compileProgram($ast);
$labels = $asm->labels();
$targets = array_map('hexdec', array_slice($argv, 2));
foreach ($labels as $name => $off) {
    foreach ($targets as $t) {
        if (abs($off - $t) < 0x400) {
            printf("0x%X  %s (delta %+d from 0x%X)\n", $off, $name, $off - $t, $t);
        }
    }
}
