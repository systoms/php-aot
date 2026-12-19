<?php
/**
 * Repeatable compiler-only benchmark.
 *
 * Usage:
 *   php tests/bench_compile.php [iterations] [fixture.php ...]
 *
 * Measures parsing + compileProgram + code/data materialization (not native
 * linking or execution). Run the same command on two revisions with the same
 * PHP build and machine to compare elapsed time and peak memory.
 */
require __DIR__ . '/../vendor/autoload.php';

use Aot\Backend\X64;
use Aot\Compiler\Compiler;
use Aot\Compiler\DataSection;
use PhpParser\ParserFactory;

$iterations = isset($argv[1]) && ctype_digit($argv[1]) ? max(1, (int) $argv[1]) : 5;
$paths = array_slice($argv, 2);
if (!$paths) {
    $paths = glob(__DIR__ . '/fixtures/*.php') ?: [];
}
if (!$paths) {
    fwrite(STDERR, "No PHP fixtures found.\n");
    exit(2);
}

$parser = (new ParserFactory())->createForNewestSupportedVersion();
$results = [];
$allTimes = [];
$startedMemory = memory_get_usage(true);

foreach ($paths as $path) {
    if (!is_file($path)) {
        fwrite(STDERR, "Fixture not found: {$path}\n");
        exit(2);
    }
    $samples = [];
    $codeBytes = 0;
    $dataBytes = 0;

    // One warm-up pass, excluded from the timing samples.
    for ($run = -1; $run < $iterations; $run++) {
        $source = file_get_contents($path);
        $ast = $parser->parse($source);
        $asm = new X64();
        $data = new DataSection();
        $compiler = new Compiler($asm, $data);
        $compiler->setBaseDir(dirname(realpath($path)), realpath($path));

        $start = microtime(true);
        $compiler->compileProgram($ast ?: []);
        $code = $asm->code();
        $blob = $data->blob();
        $elapsed = (microtime(true) - $start) * 1000;

        if ($run >= 0) {
            $samples[] = $elapsed;
            $allTimes[] = $elapsed;
            $codeBytes = strlen($code);
            $dataBytes = strlen($blob);
        }
        unset($compiler, $asm, $data, $ast, $source, $code, $blob);
    }

    sort($samples);
    $count = count($samples);
    $results[] = [
        'fixture' => basename($path),
        'iterations' => $count,
        'median_ms' => round($samples[(int) floor(($count - 1) / 2)], 3),
        'min_ms' => round($samples[0], 3),
        'max_ms' => round($samples[$count - 1], 3),
        'code_bytes' => $codeBytes,
        'data_bytes' => $dataBytes,
    ];
}

sort($allTimes);
$total = array_sum($allTimes);
echo json_encode([
    'php' => PHP_VERSION,
    'iterations' => $iterations,
    'fixtures' => count($results),
    'total_compile_ms' => round($total, 3),
    'peak_memory_bytes' => memory_get_peak_usage(true),
    'starting_memory_bytes' => $startedMemory,
    'results' => $results,
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), PHP_EOL;
