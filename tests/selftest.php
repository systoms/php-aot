<?php
/**
 * Self-test suite: compile each fixture to native code, execute it, and
 * compare stdout and exit code against expectations.
 */
require __DIR__ . '/../vendor/autoload.php';

use Aot\Backend\X64;
use Aot\Backend\HostLink;
use Aot\Backend\PE;
use Aot\Backend\ELF;
use Aot\Compiler\Compiler;
use Aot\Compiler\DataSection;
use Aot\Compiler\Runtime;
use Aot\Compiler\Stdlib;
use Aot\Compiler\Value;
use PhpParser\ParserFactory;

// Parse execution options before running one-time suite invariants. Sharded
// workers must not repeat these compiler/backend probes sixteen times.
$selftestTarget = 'pe';
$selftestShard = 0;
$selftestShardCount = 1;
$selftestShardExplicit = false;
$selftestTimingEnabled = getenv('AOT_SELFTEST_TIMINGS') === '1';
$selftestStartedAt = microtime(true);
$selftestTimings = [];
$selftestPhaseTimings = [];
$selftestMethodTimings = [];
$selftestMethodPhaseTimings = [];
$selftestMethodStatementTimings = [];
$selftestExpressionCounts = [];
$selftestExpressionTimings = [];
$t = '';
for ($i = 1; $i < $argc; $i++) {
    if ($argv[$i] === '--target' && isset($argv[$i + 1])) {
        $t = strtolower($argv[++$i]);
    } elseif (strncmp($argv[$i], '--target=', 9) === 0) {
        $t = strtolower(substr($argv[$i], 9));
    } elseif (strncmp($argv[$i], '--shard=', 8) === 0) {
        $selftestShardExplicit = true;
        $parts = explode('/', substr($argv[$i], 8), 2);
        if (count($parts) !== 2 || !ctype_digit($parts[0]) || !ctype_digit($parts[1])) {
            fwrite(STDERR, "ERROR: invalid --shard value; expected INDEX/COUNT\\n");
            exit(2);
        }
        $selftestShard = (int) $parts[0];
        $selftestShardCount = (int) $parts[1];
        if ($selftestShardCount < 1 || $selftestShard >= $selftestShardCount) {
            fwrite(STDERR, "ERROR: --shard index must be between 0 and COUNT-1\\n");
            exit(2);
        }
    }
    if ($t === 'linux' || $t === 'elf') $selftestTarget = 'elf';
}

// Full-suite runs shard themselves across independent PHP workers by default.
// Each fixture compiles and launches its own executable, so serial execution
// wastes most of the available CPU. Explicit --shard= workers (CI) and
// AOT_SELFTEST_SHARDS=1 bypass this dispatcher to avoid recursion.
if (!$selftestShardExplicit) {
    $shardsEnv = getenv('AOT_SELFTEST_SHARDS');
    if ($shardsEnv === false || $shardsEnv === '') {
        $cpuCount = (int) (getenv('NUMBER_OF_PROCESSORS') ?: 0);
        if ($cpuCount < 1) {
            $cpuInfo = @file_get_contents('/proc/cpuinfo');
            $cpuCount = $cpuInfo !== false ? max(1, substr_count($cpuInfo, "processor\t:")) : 4;
        }
        $shardCount = min(8, max(1, $cpuCount));
    } else {
        $shardCount = min(32, max(1, (int) $shardsEnv));
    }
    $tmpDir = $shardCount > 1
        ? sys_get_temp_dir() . '/aot_selftest_' . getmypid()
        : null;
    if ($shardCount > 1 && !@mkdir($tmpDir, 0700, true)) {
        $shardCount = 1;
        $tmpDir = null;
    }
    if ($shardCount > 1) {
        $childArgs = [PHP_BINARY, '-d', 'memory_limit=2048M', __FILE__];
        for ($i = 1; $i < $argc; $i++) {
            if ($argv[$i] === '--target' && isset($argv[$i + 1])) {
                $childArgs[] = '--target';
                $childArgs[] = $argv[$i + 1];
                $i++;
            } elseif (strncmp($argv[$i], '--target=', 9) === 0) {
                $childArgs[] = $argv[$i];
            }
        }
        $parallelStartedAt = microtime(true);
        $workers = [];
        $parallelUnavailable = false;
        for ($i = 0; $i < $shardCount; $i++) {
            $cmd = $childArgs;
            $cmd[] = '--shard=' . $i . '/' . $shardCount;
            $stdoutPath = $tmpDir . '/shard-' . $i . '.out';
            $stderrPath = $tmpDir . '/shard-' . $i . '.err';
            $desc = [
                0 => ['pipe', 'r'],
                1 => ['file', $stdoutPath, 'w'],
                2 => ['file', $stderrPath, 'w'],
            ];
            $pipes = [];
            $proc = @proc_open($cmd, $desc, $pipes);
            if (!is_resource($proc)) {
                if ($i === 0) {
                    // PHP_BINARY may not be directly launchable (e.g. a wrapper
                    // around the dynamic loader). Fall back to a serial run.
                    $parallelUnavailable = true;
                    break;
                }
                fwrite(STDERR, "ERROR: could not start selftest shard " . ($i + 1) . "/{$shardCount}\n");
                foreach ($workers as $started) {
                    proc_terminate($started['proc']);
                    proc_close($started['proc']);
                    @unlink($started['out']);
                    @unlink($started['err']);
                }
                @rmdir($tmpDir);
                exit(1);
            }
            fclose($pipes[0]);
            $workers[] = [
                'proc' => $proc,
                'index' => $i,
                'out' => $stdoutPath,
                'err' => $stderrPath,
            ];
        }
        if ($parallelUnavailable) {
            @rmdir($tmpDir);
        } else {
            $failed = 0;
            foreach ($workers as $worker) {
                $code = proc_close($worker['proc']);
                $out = is_file($worker['out']) ? file_get_contents($worker['out']) : '';
                $err = is_file($worker['err']) ? file_get_contents($worker['err']) : '';
                echo "=== Self-test shard " . ($worker['index'] + 1) . "/{$shardCount} ===\n";
                if ($out !== '') echo $out;
                if ($err !== '') fwrite(STDERR, $err);
                if ($code !== 0) $failed = 1;
                @unlink($worker['out']);
                @unlink($worker['err']);
            }
            @rmdir($tmpDir);
            echo sprintf("SELFTEST_PARALLEL shards=%d elapsed=%.3fs\n",
                $shardCount, microtime(true) - $parallelStartedAt);
            exit($failed);
        }
    }
}

if ($selftestShard === 0) {
// runExe must preserve normal exit status/output and terminate a hung child.
$runExeProbe = runExe(PHP_BINARY, 'pe', ['-r', 'fwrite(STDOUT, "runexe-ok"); exit(7);'], 5.0);
if ($runExeProbe['out'] !== 'runexe-ok' || $runExeProbe['code'] !== 7) {
    throw new RuntimeException('runExe normal child exit/output mismatch');
}
$runExeTimedOut = false;
try {
    runExe(PHP_BINARY, 'pe', ['-r', 'usleep(3000000);'], 0.2);
} catch (\RuntimeException $runExeTimeoutException) {
    $runExeTimedOut = strpos($runExeTimeoutException->getMessage(), 'timed out') !== false;
}
if (!$runExeTimedOut) {
    throw new RuntimeException('runExe did not enforce its child-process timeout');
}
unset($runExeProbe, $runExeTimeoutException);

// Lazy stdlib extraction must return the exact indexed function chunk, including
// functions near the end of the embedded source, and cache the parsed node.
$stdlibEarly = Stdlib::getFunction('is_null');
$stdlibLate = Stdlib::getFunction('stream_socket_client');
if (!($stdlibEarly instanceof \PhpParser\Node\Stmt\Function_)
    || $stdlibEarly->name->toString() !== 'is_null'
    || !($stdlibLate instanceof \PhpParser\Node\Stmt\Function_)
    || strtolower($stdlibLate->name->toString()) !== 'stream_socket_client'
    || Stdlib::getFunction('stream_socket_client') !== $stdlibLate
    || Stdlib::getFunction('__aot_missing_test_function') !== null) {
    throw new RuntimeException('Stdlib lazy function index lookup mismatch');
}

// DataSection::blob() must preserve every packed entry in insertion order.
$bulkData = new DataSection();
$bulkDataExpected = '';
for ($bulkDataIndex = 0; $bulkDataIndex < 4096; $bulkDataIndex++) {
    $bulkDataValue = chr(65 + ($bulkDataIndex % 26)) . str_repeat(
        chr(97 + ($bulkDataIndex % 26)),
        1 + ($bulkDataIndex % 17)
    );
    $bulkData->add($bulkDataValue, 'bulk_data_' . $bulkDataIndex);
    $bulkDataExpected .= $bulkDataValue;
}
$bulkDataBlob = $bulkData->blob();
if ($bulkDataBlob !== $bulkDataExpected || $bulkData->size() !== strlen($bulkDataExpected)) {
    throw new RuntimeException('DataSection bulk blob order or size mismatch');
}
if ($bulkData->blob() !== $bulkDataBlob) {
    throw new RuntimeException('DataSection cached blob changed on repeated read');
}
$bulkData->add('tail', 'bulk_data_tail');
$bulkDataExpected .= 'tail';
if ($bulkDataBlob !== substr($bulkDataExpected, 0, -4)
    || $bulkData->blob() !== $bulkDataExpected
    || $bulkData->size() !== strlen($bulkDataExpected)) {
    throw new RuntimeException('DataSection blob cache was not invalidated after add');
}

// Group-1 immediate instructions use ModRM.reg as an opcode extension.
// Verify REX.R stays clear for every register, including R8-R15.
foreach ([
    ['addImm', 0xC0], ['subImm', 0xE8], ['orImm', 0xC8],
    ['andImm', 0xE0], ['cmpImm', 0xF8],
] as [$group1Method, $group1Modrm]) {
    for ($group1Reg = 0; $group1Reg < 16; $group1Reg++) {
        $group1Asm = new X64();
        $group1Asm->{$group1Method}($group1Reg, 1);
        $group1Expected = chr(0x48 | (($group1Reg >> 3) & 1)) . "\x81" .
            chr($group1Modrm | ($group1Reg & 7)) . pack('V', 1);
        if ($group1Asm->code() !== $group1Expected) {
            throw new RuntimeException('X64 ' . $group1Method . ' immediate encoding mismatch for register ' . $group1Reg);
        }
    }
}

// Group-2 shifts and unary operations use ModRM.reg as an opcode
// extension. REX.R must stay clear for every register, including R8-R15.
foreach ([
    ['shlCL', 0xD3, 0xE0, false], ['sarCL', 0xD3, 0xF8, false],
    ['shrCL', 0xD3, 0xE8, false], ['shlImm', 0xC1, 0xE0, true],
    ['sarImm', 0xC1, 0xF8, true], ['dec', 0xFF, 0xC8, false],
    ['neg', 0xF7, 0xD8, false], ['not', 0xF7, 0xD0, false],
    ['idiv', 0xF7, 0xF8, false],
] as [$group2Method, $group2Opcode, $group2Modrm, $group2Immediate]) {
    for ($group2Reg = 0; $group2Reg < 16; $group2Reg++) {
        $group2Asm = new X64();
        if ($group2Immediate) {
            $group2Asm->{$group2Method}($group2Reg, 3);
        } else {
            $group2Asm->{$group2Method}($group2Reg);
        }
        $group2Expected = chr(0x48 | (($group2Reg >> 3) & 1)) .
            chr($group2Opcode) . chr($group2Modrm | ($group2Reg & 7));
        if ($group2Immediate) $group2Expected .= "\x03";
        if ($group2Asm->code() !== $group2Expected) {
            throw new RuntimeException('X64 ' . $group2Method . ' encoding mismatch for register ' . $group2Reg);
        }
    }
}


// Exercise X64's label hash across its growth threshold and duplicate-label
// updates. A duplicate must update the existing offset without losing other
// entries or breaking subsequent fixup resolution.
$labelAsm = new X64();
$labelAsm->label('duplicate_label');
$labelAsm->buf->byte(0x90);
$labelAsm->label('duplicate_label');
if ($labelAsm->labelOffset('duplicate_label') !== 1) {
    throw new RuntimeException('X64 duplicate label did not update its offset');
}
for ($labelIndex = 0; $labelIndex < 700; $labelIndex++) {
    $labelAsm->label('bulk_label_' . $labelIndex);
}
$labelAsm->buf->byte(0x90);
$labelAsm->label('bulk_label_0');
if ($labelAsm->labelOffset('bulk_label_0') !== 2) {
    throw new RuntimeException('X64 duplicate label update failed after hash growth');
}
for ($labelIndex = 1; $labelIndex < 700; $labelIndex++) {
    if ($labelAsm->labelOffset('bulk_label_' . $labelIndex) !== 1) {
        throw new RuntimeException('X64 label hash lost an entry during growth');
    }
}
$labelAsm->leaRip(X64::RAX, 'late_fixup_label');
$labelAsm->label('late_fixup_label');
$labelAsm->link(0x1000);

// HostLink must resolve internal labels through X64's index without building
// a second name => offset map, while preserving override precedence.
$hostLinkAsm = new X64();
$hostLinkAsm->leaRip(X64::RAX, 'host_link_target');
$hostLinkAsm->label('host_link_target');
$hostLinkAsm->buf->byte(0x90);
$hostLinked = HostLink::linkFast($hostLinkAsm, [], 0x1000);
$expectedLinkAsm = new X64();
$expectedLinkAsm->leaRip(X64::RAX, 'host_link_target');
$expectedLinkAsm->label('host_link_target');
$expectedLinkAsm->buf->byte(0x90);
$expectedLinkAsm->link(0x1000);
if ($hostLinked !== $expectedLinkAsm->code()) {
    throw new RuntimeException('HostLink internal label resolution mismatch');
}
$overrideAsm = new X64();
$overrideAsm->leaRip(X64::RAX, 'host_link_target');
$overrideAsm->label('host_link_target');
$overrideAsm->buf->byte(0x90);
$overrideCode = HostLink::linkFast($overrideAsm, ['host_link_target' => 0x3000], 0x1000);
$expectedOverrideAsm = new X64();
$expectedOverrideAsm->leaRip(X64::RAX, 'host_link_target');
$expectedOverrideAsm->label('host_link_target');
$expectedOverrideAsm->buf->byte(0x90);
$expectedOverrideAsm->link(0x1000, ['host_link_target' => 0x3000]);
if ($overrideCode !== $expectedOverrideAsm->code()) {
    throw new RuntimeException('HostLink override priority mismatch');
}

// X64::link() is intentionally repeatable: each call must rebuild its
// external-symbol index from the new inputs, not reuse stale RVAs.
$linkReuseAsm = new X64();
$linkReuseAsm->leaRip(X64::RAX, 'mutable_external');
$linkReuseAsm->link(0x1000, ['mutable_external' => 0x3000]);
$linkFirstDisp = unpack('V', substr($linkReuseAsm->code(), 3, 4))[1];
$linkReuseAsm->link(0x1000, ['mutable_external' => 0x5000]);
$linkSecondDisp = unpack('V', substr($linkReuseAsm->code(), 3, 4))[1];
if (($linkSecondDisp - $linkFirstDisp) !== 0x2000) {
    throw new RuntimeException('X64 repeated link reused a stale external RVA');
}
// Data labels deliberately override same-name explicit overrides.
$linkReuseAsm->link(0x1000, ['mutable_external' => 0x3000], ['mutable_external'], [0x100], 0x6000);
$linkDataDisp = unpack('V', substr($linkReuseAsm->code(), 3, 4))[1];
if ($linkDataDisp !== (0x6100 - (0x1000 + 7))) {
    throw new RuntimeException('X64 repeated link lost data-label override precedence');
}
$linkMismatchRejected = false;
try {
    $linkReuseAsm->link(0x1000, [], ['bad_parallel_vector'], []);
} catch (InvalidArgumentException $e) {
    $linkMismatchRejected = true;
}
if (!$linkMismatchRejected) {
    throw new RuntimeException('X64 link accepted mismatched data relocation vectors');
}

// A completed compile must not retain AST-bearing metadata through the
// Compiler object. Keep diagnostic summaries available, but drop descriptors,
// closure queues, and the original main AST.
$cleanupAst = (new ParserFactory())->createForNewestSupportedVersion()->parse(
    '<?php class CleanupProbe { function run() { $f = function () { return 7; }; return $f(); } } ' .
    'function cleanup_try() { try { return 1; } finally { echo ""; } }'
);
$cleanupCompiler = new Compiler(new X64(), new DataSection());
$cleanupCompiler->compileProgram($cleanupAst);
foreach (['classes', 'rawClasses', 'functions', 'functionParamTypes', 'pendingClosures',
          'anonClassNodes', 'mainAst', 'finallyByDepth'] as $cleanupProperty) {
    $cleanupReflection = new \ReflectionProperty(Compiler::class, $cleanupProperty);
    $cleanupReflection->setAccessible(true);
    $cleanupValue = $cleanupReflection->getValue($cleanupCompiler);
    if (is_array($cleanupValue) && count($cleanupValue) !== 0) {
        throw new RuntimeException('Compiler retained post-emission metadata: ' . $cleanupProperty);
    }
}
unset($cleanupAst, $cleanupCompiler, $cleanupReflection, $cleanupValue);

// Nested statement profiling must charge each interval exactly once.
$statementTimingStack = [];
$statementTimingTotals = [];
recordSelftestStatementTiming('ST+PhpParser\\Node\\Stmt\\If_', 'Probe::nested', 1.0, $statementTimingStack, $statementTimingTotals);
recordSelftestStatementTiming('ST+PhpParser\\Node\\Stmt\\Expression', 'Probe::nested', 2.0, $statementTimingStack, $statementTimingTotals);
recordSelftestStatementTiming('ST-', 'Probe::nested', 5.0, $statementTimingStack, $statementTimingTotals);
recordSelftestStatementTiming('ST-', 'Probe::nested', 10.0, $statementTimingStack, $statementTimingTotals);
if ($statementTimingStack !== []
    || abs($statementTimingTotals['Probe::nested|Expression']['seconds'] - 3.0) > 0.000001
    || $statementTimingTotals['Probe::nested|Expression']['count'] !== 1
    || abs($statementTimingTotals['Probe::nested|If_']['seconds'] - 6.0) > 0.000001
    || $statementTimingTotals['Probe::nested|If_']['count'] !== 1) {
    throw new RuntimeException('Nested statement profiler did not report exclusive timings');
}

// A failed statement emission still closes its profiling frame.
recordSelftestStatementTiming('ST+PhpParser\\Node\\Stmt\\TryCatch', 'Probe::exception', 20.0, $statementTimingStack, $statementTimingTotals);
try {
    throw new RuntimeException('profiling exception probe');
} catch (RuntimeException $statementTimingException) {
    recordSelftestStatementTiming('ST-', 'Probe::exception', 23.0, $statementTimingStack, $statementTimingTotals);
}
if ($statementTimingStack !== []
    || abs($statementTimingTotals['Probe::exception|TryCatch']['seconds'] - 3.0) > 0.000001) {
    throw new RuntimeException('Statement profiler retained a frame after exceptional exit');
}
unset($statementTimingStack, $statementTimingTotals, $statementTimingException);

// Phase-only tracing must not enable the per-expression trace callback.
$phaseTraceCompiler = new Compiler(new X64(), new DataSection());
$phaseTraceMarkers = [];
$phaseTraceCompiler->phaseTraceCb = function (string $event) use (&$phaseTraceMarkers): void {
    $phaseTraceMarkers[] = $event;
};
$phaseTraceAst = (new ParserFactory())->createForNewestSupportedVersion()->parse('<?php $phaseProbe = 1;');
$phaseTraceCompiler->compileProgram($phaseTraceAst);
if ($phaseTraceCompiler->traceCb !== null
    || $phaseTraceMarkers !== ['P0', 'P1', 'P2', 'P3', 'P3g', 'P4', 'P5', 'P6', 'P7', 'P8', 'P9', 'P10', 'P11', 'P12']) {
    throw new RuntimeException('Phase-only compiler tracing enabled expression tracing or missed a phase');
}
unset($phaseTraceCompiler, $phaseTraceMarkers, $phaseTraceAst);

// By-reference returns compile through the reference-result ABI.
foreach ([
    '<?php function &referenceFunction() { $value = 1; return $value; }',
    '<?php class ReferenceMethod { function &value() { $value = 1; return $value; } }',
    '<?php $callback = function &() { $value = 1; return $value; };',
] as $referenceReturnSource) {
    $referenceReturnAst = (new ParserFactory())->createForNewestSupportedVersion()->parse($referenceReturnSource);
    $referenceReturnCompiler = new Compiler(new X64(), new DataSection());
    $referenceReturnCompiler->compileProgram($referenceReturnAst);
}

}

function recordSelftestPhase(string $phase, float $startedAt): void
{
    global $selftestTimingEnabled, $selftestPhaseTimings;
    if (!$selftestTimingEnabled) return;
    if (!isset($selftestPhaseTimings[$phase])) {
        $selftestPhaseTimings[$phase] = ['seconds' => 0.0, 'count' => 0];
    }
    $selftestPhaseTimings[$phase]['seconds'] += microtime(true) - $startedAt;
    $selftestPhaseTimings[$phase]['count']++;
}

/**
 * Record statement timings using exclusive wall time. Nested statement time is
 * charged to the innermost statement only, then removed from its parent's cost.
 *
 * @param array<int,array{0:?string,1:string,2:float,3:float}> $stack
 * @param array<string,array{seconds:float,count:int}> $timings
 */
function recordSelftestStatementTiming(
    string $marker,
    ?string $activeMethod,
    float $now,
    array &$stack,
    array &$timings
): void {
    if (strncmp($marker, 'ST+', 3) === 0) {
        $stack[] = [$activeMethod, substr($marker, 3), $now, 0.0];
        return;
    }
    if ($marker !== 'ST-') return;

    $frame = array_pop($stack);
    if ($frame === null) return;
    [$method, $statementClass, $startedAt, $childSeconds] = $frame;
    $elapsed = max(0.0, $now - $startedAt);
    $exclusive = max(0.0, $elapsed - $childSeconds);

    if ($method !== null) {
        $separator = strrpos($statementClass, chr(92));
        $statementType = $separator === false
            ? $statementClass
            : substr($statementClass, $separator + 1);
        $key = $method . '|' . $statementType;
        if (!isset($timings[$key])) {
            $timings[$key] = ['seconds' => 0.0, 'count' => 0];
        }
        $timings[$key]['seconds'] += $exclusive;
        $timings[$key]['count']++;
    }

    // Propagate the child's inclusive duration, not its exclusive duration:
    // all time spent in descendants is outside the parent's own work.
    $parentIndex = count($stack) - 1;
    if ($parentIndex >= 0) {
        $stack[$parentIndex][3] += $elapsed;
    }
}

function compileSource(string $source, ?string $baseDir = null, string $target = 'pe'): string
{
    global $selftestTimingEnabled;
    // Keep parser instances isolated between fixtures. Reusing the parser can
    // retain lexer/parser state across unrelated source files.
    $phaseStartedAt = $selftestTimingEnabled ? microtime(true) : 0.0;
    $parser = (new ParserFactory())->createForNewestSupportedVersion();
    $ast = $parser->parse($source);
    recordSelftestPhase('parse', $phaseStartedAt);
    $asm = new X64();
    $data = new DataSection();
    $compiler = new Compiler($asm, $data, $target);
    if ($baseDir !== null) $compiler->setBaseDir($baseDir);
    if ($selftestTimingEnabled) {
        // Compiler already exposes stable phase markers. Time each interval
        // without changing compiler output or adding work when timing is off.
        $compilerPhaseNames = [
            'P0' => 'compiler_namespace_resolution',
            'P1' => 'compiler_include_expansion',
            'P2' => 'compiler_ast_rewrites',
            'P3' => 'compiler_ast_registration',
            'P3g' => 'compiler_declaration_collection',
            'P4' => 'compiler_constant_and_lsb_scan',
            'P5' => 'compiler_stdlib_reachability',
            'P6' => 'compiler_runtime_emission',
            'P7' => 'compiler_user_function_emission',
            'P8' => 'compiler_stdlib_function_emission',
            'P9' => 'compiler_class_method_emission',
            'P10' => 'compiler_main_emission',
            'P11' => 'compiler_closure_and_entry_emission',
        ];
        $lastCompilerPhase = null;
        $lastCompilerPhaseAt = 0.0;
        $activeMethod = null;
        $activeMethodAt = 0.0;
        $activeStatementStack = [];
        $activeExpressionStack = [];
        $lastRoutinePhase = null;
        $lastRoutinePhaseAt = 0.0;
        // Each marker starts the phase measured until the next marker.
        // R0 includes static-local collection; R1 starts variable predeclaration.
        $routinePhaseNames = [
            'R0' => 'routine_scope_and_static_local_scan',
            'R1' => 'routine_variable_predeclaration',
            'R2' => 'routine_try_finally_analysis',
            'R3' => 'routine_frame_initialization',
            'R4a' => 'routine_receiver_binding',
            'R4b' => 'routine_parameter_binding',
            'R4c' => 'routine_parameter_defaults',
            'R4d' => 'routine_byref_parameter_boxing',
            'R4e' => 'routine_byref_variable_preboxing',
            'R4f' => 'routine_generator_yield_preboxing',
            'R4g' => 'routine_returned_ref_preboxing',
            'R4' => 'routine_statement_codegen',
            'R5' => 'routine_return_path_emission',
            'R5a' => 'routine_normal_frame_cleanup',
            'R5b' => 'routine_exception_frame_cleanup',
            'R5c' => 'routine_compiler_state_restore',
            'R5d' => 'routine_gc_frame_metadata',
            'R6' => 'routine_terminal_marker',
        ];
        $compiler->traceCb = function (string $marker) use (
            &$lastCompilerPhase,
            &$lastCompilerPhaseAt,
            &$activeMethod,
            &$activeMethodAt,
            &$lastRoutinePhase,
            &$lastRoutinePhaseAt,
            &$activeStatementStack,
            &$activeExpressionStack,
            $compilerPhaseNames,
            $routinePhaseNames
        ): void {
            global $selftestMethodTimings, $selftestMethodPhaseTimings, $selftestMethodStatementTimings;
            global $selftestExpressionCounts, $selftestExpressionTimings;

            if (strncmp($marker, 'EX+:', 4) === 0) {
                $activeExpressionStack[] = [substr($marker, 4), microtime(true), 0.0];
                return;
            }
            if (strncmp($marker, 'EX-:', 4) === 0) {
                $frame = array_pop($activeExpressionStack);
                if ($frame !== null) {
                    [$expressionClass, $startedAt, $childSeconds] = $frame;
                    $elapsed = max(0.0, microtime(true) - $startedAt);
                    $exclusive = max(0.0, $elapsed - $childSeconds);
                    $separator = strrpos($expressionClass, chr(92));
                    $expressionType = $separator === false
                        ? $expressionClass
                        : substr($expressionClass, $separator + 1);
                    if (!isset($selftestExpressionTimings[$expressionType])) {
                        $selftestExpressionTimings[$expressionType] = ['seconds' => 0.0, 'count' => 0];
                    }
                    $selftestExpressionTimings[$expressionType]['seconds'] += $exclusive;
                    $selftestExpressionTimings[$expressionType]['count']++;
                    $parentIndex = count($activeExpressionStack) - 1;
                    if ($parentIndex >= 0) {
                        $activeExpressionStack[$parentIndex][2] += $elapsed;
                    }
                }
                return;
            }
            if (strncmp($marker, 'EX:', 3) === 0) {
                $expressionClass = substr($marker, 3);
                $separator = strrpos($expressionClass, chr(92));
                $expressionType = $separator === false
                    ? $expressionClass
                    : substr($expressionClass, $separator + 1);
                $selftestExpressionCounts[$expressionType] = ($selftestExpressionCounts[$expressionType] ?? 0) + 1;
                return;
            }
            $now = microtime(true);
            if (strncmp($marker, 'ST+', 3) === 0 || $marker === 'ST-') {
                recordSelftestStatementTiming(
                    $marker,
                    $activeMethod,
                    $now,
                    $activeStatementStack,
                    $selftestMethodStatementTimings
                );
                return;
            }
            if (strncmp($marker, 'M+', 2) === 0) {
                $activeMethod = substr($marker, 2);
                $activeMethodAt = $now;
                $lastRoutinePhase = null;
                return;
            }
            if ($marker === 'M-') {
                if ($activeMethod !== null) {
                    $elapsed = $now - $activeMethodAt;
                    if (!isset($selftestMethodTimings[$activeMethod])) {
                        $selftestMethodTimings[$activeMethod] = ['seconds' => 0.0, 'count' => 0];
                    }
                    $selftestMethodTimings[$activeMethod]['seconds'] += $elapsed;
                    $selftestMethodTimings[$activeMethod]['count']++;
                }
                $activeMethod = null;
                $lastRoutinePhase = null;
                return;
            }
            if (isset($routinePhaseNames[$marker])) {
                if ($activeMethod !== null) {
                    if ($lastRoutinePhase !== null) {
                        $key = $activeMethod . '|' . $lastRoutinePhase;
                        if (!isset($selftestMethodPhaseTimings[$key])) {
                            $selftestMethodPhaseTimings[$key] = ['seconds' => 0.0, 'count' => 0];
                        }
                        $selftestMethodPhaseTimings[$key]['seconds'] += $now - $lastRoutinePhaseAt;
                        $selftestMethodPhaseTimings[$key]['count']++;
                    }
                    $lastRoutinePhase = $routinePhaseNames[$marker];
                    $lastRoutinePhaseAt = $now;
                }
                return;
            }
            if (!isset($compilerPhaseNames[$marker])) return;
            if ($lastCompilerPhase !== null) {
                recordSelftestPhase($lastCompilerPhase, $lastCompilerPhaseAt);
            }
            $lastCompilerPhase = $compilerPhaseNames[$marker];
            $lastCompilerPhaseAt = $now;
        };
    }
    $phaseStartedAt = $selftestTimingEnabled ? microtime(true) : 0.0;
    $compiler->compileProgram($ast);
    recordSelftestPhase('compile_program', $phaseStartedAt);

    $imports = Runtime::imports($target);
    $code = $asm->code();
    $offsets = $data->offsets();

    if ($target === 'elf') {
        $phaseStartedAt = $selftestTimingEnabled ? microtime(true) : 0.0;
        $layout = ELF::layout($imports, strlen($code), strlen($data->blob()));
        $ov = [];
        $base = $layout['dataFileOff'];
        foreach ($offsets as $label => $off) $ov[$label] = $base + $off;
        $code = HostLink::linkFast($asm, $ov, 0x1000);
        recordSelftestPhase('layout_and_link', $phaseStartedAt);
        $phaseStartedAt = $selftestTimingEnabled ? microtime(true) : 0.0;
        $binary = ELF::build($code, $imports, $data->blob(), $asm->labels()['_start']);
        recordSelftestPhase('image_build', $phaseStartedAt);
        return $binary;
    }

    $phaseStartedAt = $selftestTimingEnabled ? microtime(true) : 0.0;
    $layout = PE::layout($imports, strlen($code));
    $ov = $layout['iatRvas'];
    foreach ($imports as $fn => $dll) {
        if (isset($layout['iatRvas'][$fn])) $ov[$fn] = $layout['iatRvas'][$fn];
    }
    $base = $layout['rdataRva'] + $layout['userDataOffset'];
    foreach ($offsets as $label => $off) $ov[$label] = $base + $off;

    $code = HostLink::linkFast($asm, $ov, 0x1000);
    recordSelftestPhase('layout_and_link', $phaseStartedAt);
    $phaseStartedAt = $selftestTimingEnabled ? microtime(true) : 0.0;
    $binary = PE::build($code, $imports, $data->blob(), $layout['iatRvas'], $asm->labels()['_start']);
    recordSelftestPhase('image_build', $phaseStartedAt);
    return $binary;
}

/** @return array{out:string,code:int} */
function runExe(
    string $exePath,
    string $target = 'pe',
    array $args = [],
    float $timeoutSeconds = 120.0
): array
{
    global $selftestTimingEnabled;
    $phaseStartedAt = $selftestTimingEnabled ? microtime(true) : 0.0;
    if ($timeoutSeconds <= 0) {
        throw new \InvalidArgumentException('runExe timeout must be greater than zero');
    }
    if ($target === 'elf') {
        @chmod($exePath, 0755);
    }
    // The executable may live in a read-only installation directory (for example,
    // /usr/bin/php8.6 on Linux). Keep captured output in the writable temp directory.
    $outFile = tempnam(sys_get_temp_dir(), 'php-aot-');
    if ($outFile === false) {
        throw new \RuntimeException('could not create temporary output file for native fixture');
    }
    // Launch directly without cmd.exe/sh: array command + one shared output
    // handle preserves the previous `> out 2>&1` semantics at lower cost.
    $cmd = [$exePath];
    foreach ($args as $arg) {
        $cmd[] = (string) $arg;
    }
    $outHandle = fopen($outFile, 'wb');
    if ($outHandle === false) {
        @unlink($outFile);
        throw new \RuntimeException("could not open output file {$outFile}");
    }
    $desc = [0 => ['pipe', 'r'], 1 => $outHandle, 2 => $outHandle];
    $pipes = [];
    $proc = proc_open($cmd, $desc, $pipes);
    if (!is_resource($proc)) {
        fclose($outHandle);
        @unlink($outFile);
        throw new \RuntimeException("could not launch {$exePath}");
    }
    fclose($pipes[0]);

    $deadline = microtime(true) + $timeoutSeconds;
    $exitCode = null;
    $timedOut = false;
    while (true) {
        $status = proc_get_status($proc);
        if (!$status['running']) {
            if (isset($status['exitcode']) && $status['exitcode'] >= 0) {
                $exitCode = $status['exitcode'];
            }
            break;
        }
        if (microtime(true) >= $deadline) {
            $timedOut = true;
            proc_terminate($proc);
            $terminateDeadline = microtime(true) + 2.0;
            do {
                usleep(10000);
                $status = proc_get_status($proc);
                if (!$status['running']) {
                    break;
                }
            } while (microtime(true) < $terminateDeadline);
            if ($status['running']) {
                proc_terminate($proc, 9);
            }
            break;
        }
        usleep(10000);
    }

    $closeCode = proc_close($proc);
    fclose($outHandle);
    $out = is_file($outFile) ? file_get_contents($outFile) : '';
    @unlink($outFile);
    if ($timedOut) {
        throw new \RuntimeException(
            sprintf('native fixture timed out after %.3fs: %s', $timeoutSeconds, $exePath)
        );
    }
    $code = $exitCode ?? $closeCode;
    // Normalize CRLF to LF for portable comparison.
    $out = str_replace("\r\n", "\n", $out);
    recordSelftestPhase('native_execution', $phaseStartedAt);
    return ['out' => $out, 'code' => $code];
}
/**
 * Execute the PE-only standalone bump allocator/free path in a tiny native
 * harness. This exercises the emitted Runtime helpers rather than only
 * checking that their machine code can be linked.
 */
function runBumpAllocatorRuntimeProbe(string $dir): void
{
    $asm = new X64();
    $data = new DataSection();
    // Runtime dispatch helpers reference these compiler-owned tables even
    // though this focused allocator probe never performs class dispatch.
    $data->add(str_repeat("\0", 8), '__aot_class_table');
    $data->add(str_repeat("\0", 8), '__aot_class_props');
    $data->add(str_repeat("\0", 4097 * 8), '__probe_chunk_ptrs');
        foreach (['__aot_class_table', '__aot_class_props', '__aot_class_ctor_meta', '__aot_ctor_slot'] as $tbl) {
            if (!$data->has($tbl)) $data->add(str_repeat("\0", 8), $tbl);
        }
        $asm->label('__aot_class_id_by_name');
        $asm->movImm(X64::RAX, 10); // Value::FALSE_
        $asm->ret();
        $asm->label('__aot_apply_prop_defaults');
        $asm->ret();
        $asm->label('__aot_call_static_by_name');
        $asm->movImm(X64::RAX, 10); // Value::NULL_
        $asm->ret();
    Runtime::emit($asm, $data, 'pe');

    $asm->label('_start');
    $asm->subImm(X64::RSP, 40); // Win64 alignment and shadow space.

    // Null is always an unsupported pointer.
    $asm->zero(X64::RCX);
    $asm->call('rt_free_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->jne('bump_probe_fail_null');

    // Small class cell: header magic/thin info, free-list reuse of the exact
    // same payload pointer, and a successful free return.
    $asm->movImm(X64::RCX, 8);
    $asm->call('rt_alloc_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('bump_probe_fail_small_alloc');
    $asm->movRR(X64::R12, X64::RAX);
    $asm->movRR(X64::R10, X64::RAX);
    $asm->subImm(X64::R10, 32);
    $asm->movR32FromMem32(X64::R11, X64::R10, 0);
    $asm->cmpImm(X64::R11, 0x42554D50);
    $asm->jne('bump_probe_fail_small_magic');
    $asm->movR32FromMem32(X64::R11, X64::R10, 4);
    $asm->cmpImm(X64::R11, 0);
    $asm->jne('bump_probe_fail_small_info');
    $asm->movRR(X64::RCX, X64::R12);
    $asm->call('rt_free_bump');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('bump_probe_fail_chunk_free');
    $asm->movImm(X64::RCX, 8);
    $asm->call('rt_alloc_bump');
    $asm->cmpRR(X64::RAX, X64::R12);
    $asm->jne('bump_probe_fail_reuse');
    $asm->movRR(X64::RCX, X64::RAX);
    $asm->call('rt_free_bump');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('bump_probe_fail_chunk_free');

    // Freeing the same chunk cell twice is rejected: the first free clears
    // the block magic, the second returns 0, and the cell is still reusable.
    $asm->movImm(X64::RCX, 8);
    $asm->call('rt_alloc_bump');
    $asm->movRR(X64::R12, X64::RAX);
    $asm->movRR(X64::RCX, X64::R12);
    $asm->call('rt_free_bump');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('bump_probe_fail_double_free_first');
    $asm->movRR(X64::RCX, X64::R12);
    $asm->call('rt_free_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->jne('bump_probe_fail_double_free_second');
    $asm->movImm(X64::RCX, 8);
    $asm->call('rt_alloc_bump');
    $asm->cmpRR(X64::RAX, X64::R12);
    $asm->jne('bump_probe_fail_double_free_reuse');
    $asm->movRR(X64::RCX, X64::RAX);
    $asm->call('rt_free_bump');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('bump_probe_fail_chunk_free');

    // A mid-size cell (16 KiB aligned) is a reusable size-class cell, not a
    // standalone allocation: info stores class index 9 in its low byte.
    $asm->movImm(X64::RCX, 16368);
    $asm->call('rt_alloc_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('bump_probe_fail_boundary_alloc');
    $asm->movRR(X64::R12, X64::RAX);
    $asm->movR32FromMem32(X64::R11, X64::R12, -28);
    $asm->andImm(X64::R11, 0xFF);
    $asm->cmpImm(X64::R11, 9);
    $asm->jne('bump_probe_fail_boundary_class');
    $asm->movRR(X64::RCX, X64::R12);
    $asm->call('rt_free_bump');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('bump_probe_fail_chunk_free');

    // Maximum reusable class (64 KiB) is still a chunk cell (class 11).
    $asm->movImm(X64::RCX, 65536);
    $asm->call('rt_alloc_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('bump_probe_fail_big_alloc');
    $asm->movRR(X64::R12, X64::RAX);
    $asm->movR32FromMem32(X64::R11, X64::R12, -28);
    $asm->andImm(X64::R11, 0xFF);
    $asm->cmpImm(X64::R11, 11);
    $asm->jne('bump_probe_fail_max_class');
    $asm->movRR(X64::RCX, X64::R12);
    $asm->call('rt_free_bump');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('bump_probe_fail_chunk_free');

    // Just above 64 KiB rounds up to 65552 and uses a PE standalone header:
    // info kind bits 0x200, size at +24, owner heap pointer at +16.
    $asm->movImm(X64::RCX, 65537);
    $asm->call('rt_alloc_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('bump_probe_fail_big_alloc');
    $asm->movRR(X64::R12, X64::RAX);
    $asm->movR32FromMem32(X64::R11, X64::R12, -32);
    $asm->cmpImm(X64::R11, 0x42554D50);
    $asm->jne('bump_probe_fail_big_magic');
    $asm->movR32FromMem32(X64::R11, X64::R12, -28);
    $asm->cmpImm(X64::R11, 0x200);
    $asm->jne('bump_probe_fail_big_kind');
    $asm->movRFromMem32(X64::R11, X64::R12, -8);
    $asm->cmpImm(X64::R11, 65552);
    $asm->jne('bump_probe_fail_big_size');
    $asm->movRFromMem32(X64::R11, X64::R12, -16);
    $asm->testRR(X64::R11, X64::R11);
    $asm->je('bump_probe_fail_big_owner');
    $asm->movRR(X64::RCX, X64::R12);
    $asm->call('rt_free_bump');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('bump_probe_fail_big_free');

    // Generator-stack-sized standalone allocation also frees via HeapFree.
    $asm->movImm(X64::RCX, 262144);
    $asm->call('rt_alloc_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('bump_probe_fail_big_alloc');
    $asm->movRR(X64::R12, X64::RAX);
    $asm->movR32FromMem32(X64::R11, X64::R12, -28);
    $asm->cmpImm(X64::R11, 0x200);
    $asm->jne('bump_probe_fail_big_kind');
    $asm->movRR(X64::RCX, X64::R12);
    $asm->call('rt_free_bump');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('bump_probe_fail_big_free');

    // Chunk reclamation: allocate 4097 class-0 cells (more than one 256 KiB
    // chunk can hold) and free them all. All but one cached chunk must return
    // to the OS, leaving the chunk count at one; a cached chunk cell still
    // rejects a double free.
    $asm->leaRip(X64::R15, '__probe_chunk_ptrs');
    $asm->zero(X64::R13);
    $asm->label('bump_probe_chunk_alloc_loop');
    $asm->cmpImm(X64::R13, 4097);
    $asm->jge('bump_probe_chunk_alloc_done');
    $asm->movImm(X64::RCX, 8);
    $asm->call('rt_alloc_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('bump_probe_fail_chunk_alloc');
    $asm->movRR(X64::R10, X64::R13);
    $asm->shlImm(X64::R10, 3);
    $asm->addRR(X64::R10, X64::R15);
    $asm->movMem0FromR(X64::R10, X64::RAX);
    $asm->addImm(X64::R13, 1);
    $asm->jmp('bump_probe_chunk_alloc_loop');
    $asm->label('bump_probe_chunk_alloc_done');
    $asm->call('rt_bump_chunks');
    $asm->cmpImm(X64::RAX, 5);
    $asm->jne('bump_probe_fail_chunk_count_alloc');
    $asm->zero(X64::R13);
    $asm->label('bump_probe_chunk_free_loop');
    $asm->cmpImm(X64::R13, 4097);
    $asm->jge('bump_probe_chunk_free_done');
    $asm->movRR(X64::R10, X64::R13);
    $asm->shlImm(X64::R10, 3);
    $asm->addRR(X64::R10, X64::R15);
    $asm->movRFromMem0(X64::RCX, X64::R10);
    $asm->call('rt_free_bump');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('bump_probe_fail_chunk_release_free');
    $asm->addImm(X64::R13, 1);
    $asm->jmp('bump_probe_chunk_free_loop');
    $asm->label('bump_probe_chunk_free_done');
    $asm->call('rt_bump_chunks');
    $asm->cmpImm(X64::RAX, 3);
    $asm->jne('bump_probe_fail_chunk_count_free');
    $asm->movImm(X64::R13, 4096);
    $asm->movRR(X64::R10, X64::R13);
    $asm->shlImm(X64::R10, 3);
    $asm->addRR(X64::R10, X64::R15);
    $asm->movRFromMem0(X64::RCX, X64::R10);
    $asm->call('rt_free_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->jne('bump_probe_fail_chunk_double_free');

    // Explicit trim returns the single cached empty chunk to the OS; a fresh
    // allocation afterwards creates a new chunk normally.
    $asm->call('rt_bump_trim');
    $asm->cmpImm(X64::RAX, 3);
    $asm->jne('bump_probe_fail_trim_release');
    $asm->call('rt_bump_chunks');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('bump_probe_fail_trim_count');
    $asm->call('rt_bump_trim');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('bump_probe_fail_trim_idle');
    $asm->movImm(X64::RCX, 8);
    $asm->call('rt_alloc_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('bump_probe_fail_trim_realloc');
    $asm->movRR(X64::R12, X64::RAX);
    $asm->call('rt_bump_chunks');
    $asm->cmpImm(X64::RAX, 3);
    $asm->jne('bump_probe_fail_trim_recount');
    $asm->movRR(X64::RCX, X64::R12);
    $asm->call('rt_free_bump');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('bump_probe_fail_trim_free');

    $asm->movImm(X64::RCX, 0);
    $asm->callIndirectRip('ExitProcess');
    $asm->byte(0xCC);

    $failures = [
        'bump_probe_fail_null' => 1,
        'bump_probe_fail_small_alloc' => 2,
        'bump_probe_fail_chunk_free' => 3,
        'bump_probe_fail_boundary_alloc' => 4,
        'bump_probe_fail_big_alloc' => 5,
        'bump_probe_fail_big_free' => 6,
        'bump_probe_fail_big_size' => 8,
        'bump_probe_fail_big_kind' => 9,
        'bump_probe_fail_big_owner' => 10,
        'bump_probe_fail_big_magic' => 16,
        'bump_probe_fail_small_magic' => 11,
        'bump_probe_fail_small_info' => 12,
        'bump_probe_fail_reuse' => 13,
        'bump_probe_fail_boundary_class' => 14,
        'bump_probe_fail_max_class' => 15,
        'bump_probe_fail_double_free_first' => 17,
        'bump_probe_fail_double_free_second' => 18,
        'bump_probe_fail_double_free_reuse' => 19,
        'bump_probe_fail_chunk_alloc' => 20,
        'bump_probe_fail_chunk_count_alloc' => 21,
        'bump_probe_fail_chunk_release_free' => 22,
        'bump_probe_fail_chunk_count_free' => 23,
        'bump_probe_fail_chunk_double_free' => 24,
        'bump_probe_fail_trim_release' => 25,
        'bump_probe_fail_trim_count' => 26,
        'bump_probe_fail_trim_idle' => 27,
        'bump_probe_fail_trim_realloc' => 28,
        'bump_probe_fail_trim_recount' => 29,
        'bump_probe_fail_trim_free' => 30,
    ];
    foreach ($failures as $label => $exitCode) {
        $asm->label($label);
        $asm->movImm(X64::RCX, $exitCode);
        $asm->callIndirectRip('ExitProcess');
        $asm->byte(0xCC);
    }

    $imports = Runtime::imports('pe');
    $code = $asm->code();
    $layout = PE::layout($imports, strlen($code));
    $overrides = $layout['iatRvas'];
    $dataBase = $layout['rdataRva'] + $layout['userDataOffset'];
    foreach ($data->offsets() as $label => $offset) {
        $overrides[$label] = $dataBase + $offset;
    }
    $asm->link(0x1000, $overrides);
    $binary = PE::build($asm->code(), $imports, $data->blob(), $layout['iatRvas'], $asm->labels()['_start']);
    $exe = $dir . '/bump_allocator_probe.exe';
    if (file_put_contents($exe, $binary) !== strlen($binary)) {
        throw new RuntimeException('could not write bump allocator probe executable');
    }
    $result = runExe($exe, 'pe');
    @unlink($exe);
    if ($result['code'] !== 0) {
        throw new RuntimeException('bump allocator runtime probe failed with exit code ' . $result['code']);
    }
}

/**
 * Exercise deterministic allocator size-overflow failures without exhausting
 * the host process. Failed realloc must leave its original allocation intact.
 */
function runAllocatorOverflowRuntimeProbe(string $dir): void
{
    $asm = new X64();
    $data = new DataSection();
    $data->add(str_repeat("\0", 8), '__aot_class_table');
    $data->add(str_repeat("\0", 8), '__aot_class_props');
        foreach (['__aot_class_table', '__aot_class_props', '__aot_class_ctor_meta', '__aot_ctor_slot'] as $tbl) {
            if (!$data->has($tbl)) $data->add(str_repeat("\0", 8), $tbl);
        }
        $asm->label('__aot_class_id_by_name');
        $asm->movImm(X64::RAX, 10); // Value::FALSE_
        $asm->ret();
        $asm->label('__aot_apply_prop_defaults');
        $asm->ret();
        $asm->label('__aot_call_static_by_name');
        $asm->movImm(X64::RAX, 10); // Value::NULL_
        $asm->ret();
    Runtime::emit($asm, $data, 'pe');

    $asm->label('_start');
    $asm->subImm(X64::RSP, 40);

    // rt_alloc must reject payload + its 32-byte header wrapping around.
    $asm->movImm(X64::RCX, -1);
    $asm->call('rt_alloc');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->jne('alloc_overflow_fail_rt_alloc');

    // The bump allocator must reject alignment rounding overflow as well.
    $asm->movImm(X64::RCX, -1);
    $asm->call('rt_alloc_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->jne('alloc_overflow_fail_bump');

    // Cumulative requested-byte accounting must saturate, not wrap, on both allocators.
    $asm->leaRip(X64::R10, '__aot_mem_total');
    $asm->movImm(X64::R11, 0x3FFFFFFFFFFFFFEF);
    $asm->movMem0FromR(X64::R10, X64::R11);
    $asm->movImm(X64::RCX, 32);
    $asm->call('rt_alloc');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('alloc_overflow_fail_counter_alloc');
    $asm->leaRip(X64::R10, '__aot_mem_total');
    $asm->movRFromMem0(X64::R11, X64::R10);
    $asm->movImm(X64::R10, 0x3FFFFFFFFFFFFFFF);
    $asm->cmpRR(X64::R11, X64::R10);
    $asm->jne('alloc_overflow_fail_counter_alloc');

    $asm->leaRip(X64::R10, '__aot_mem_total');
    $asm->movImm(X64::R11, 0x3FFFFFFFFFFFFFEF);
    $asm->movMem0FromR(X64::R10, X64::R11);
    $asm->movImm(X64::RCX, 32);
    $asm->call('rt_alloc_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('alloc_overflow_fail_counter_bump');
    $asm->leaRip(X64::R10, '__aot_mem_total');
    $asm->movRFromMem0(X64::R11, X64::R10);
    $asm->movImm(X64::R10, 0x3FFFFFFFFFFFFFFF);
    $asm->cmpRR(X64::R11, X64::R10);
    $asm->jne('alloc_overflow_fail_counter_bump');

    // COW byte and event counters must saturate at the tagged-int ceiling.
    $asm->movImm(X64::RCX, 64);
    $asm->call('rt_alloc_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('alloc_overflow_fail_cow_setup');
    $asm->movRR(X64::R12, X64::RAX);             // synthetic old array header
    $asm->movImm(X64::R10, Value::TYPE_ARRAY);
    $asm->movMem0FromR(X64::R12, X64::R10);
    $asm->zero(X64::R10);
    $asm->movMem32FromR(X64::R12, 8, X64::R10); // count = 0
    $asm->movImm(X64::R10, 2);
    $asm->movMem32FromR(X64::R12, 16, X64::R10); // capacity = 2
    $asm->zero(X64::R10);
    $asm->movMem32FromR(X64::R12, 24, X64::R10); // entries = null (count is zero)
    $asm->movMem32FromR(X64::R12, 32, X64::R10); // cursor
    $asm->movImm(X64::R10, 2);
    $asm->movMem32FromR(X64::R12, 40, X64::R10); // refs = 2, force COW
    $asm->movMem32FromR(X64::R12, 48, X64::R10); // nextKey
    $asm->leaRip(X64::R10, '__aot_cow_bytes');
    $asm->movImm(X64::R11, 0x3FFFFFFFFFFFFFEF);
    $asm->movMem0FromR(X64::R10, X64::R11);
    $asm->leaRip(X64::R10, '__aot_cow_count');
    $asm->movImm(X64::R11, 0x3FFFFFFFFFFFFFFF);
    $asm->movMem0FromR(X64::R10, X64::R11);
    $asm->movRR(X64::RCX, X64::R12);
    $asm->call('rt_array_cow');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('alloc_overflow_fail_cow_setup');
    $asm->leaRip(X64::R10, '__aot_cow_bytes');
    $asm->movRFromMem0(X64::R11, X64::R10);
    $asm->movImm(X64::R10, 0x3FFFFFFFFFFFFFFF);
    $asm->cmpRR(X64::R11, X64::R10);
    $asm->jne('alloc_overflow_fail_cow_bytes');
    $asm->leaRip(X64::R10, '__aot_cow_count');
    $asm->movRFromMem0(X64::R11, X64::R10);
    $asm->movImm(X64::R10, 0x3FFFFFFFFFFFFFFF);
    $asm->cmpRR(X64::R11, X64::R10);
    $asm->jne('alloc_overflow_fail_cow_count');

    // A failed realloc must preserve the original payload and its contents.
    $asm->movImm(X64::RCX, 16);
    $asm->call('rt_alloc');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('alloc_overflow_fail_setup');
    $asm->movRR(X64::R12, X64::RAX);
    $asm->movImm(X64::R10, 0x13579BDF);
    $asm->movMem0FromR(X64::R12, X64::R10);
    $asm->movRR(X64::RCX, X64::R12);
    $asm->movImm(X64::RDX, 16);
    $asm->movImm(X64::R8, -1);
    $asm->call('rt_realloc');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->jne('alloc_overflow_fail_realloc_result');
    $asm->movRFromMem0(X64::R10, X64::R12);
    $asm->cmpImm(X64::R10, 0x13579BDF);
    $asm->jne('alloc_overflow_fail_realloc_preserve');

    $asm->zero(X64::RCX);
    $asm->callIndirectRip('ExitProcess');
    $asm->byte(0xCC);

    $failures = [
        'alloc_overflow_fail_rt_alloc' => 31,
        'alloc_overflow_fail_bump' => 32,
        'alloc_overflow_fail_setup' => 33,
        'alloc_overflow_fail_realloc_result' => 34,
        'alloc_overflow_fail_realloc_preserve' => 35,
        'alloc_overflow_fail_counter_alloc' => 36,
        'alloc_overflow_fail_counter_bump' => 37,
        'alloc_overflow_fail_cow_setup' => 38,
        'alloc_overflow_fail_cow_bytes' => 39,
        'alloc_overflow_fail_cow_count' => 40,
    ];
    foreach ($failures as $label => $exitCode) {
        $asm->label($label);
        $asm->movImm(X64::RCX, $exitCode);
        $asm->callIndirectRip('ExitProcess');
        $asm->byte(0xCC);
    }

    $imports = Runtime::imports('pe');
    $code = $asm->code();
    $layout = PE::layout($imports, strlen($code));
    $overrides = $layout['iatRvas'];
    $dataBase = $layout['rdataRva'] + $layout['userDataOffset'];
    foreach ($data->offsets() as $label => $offset) {
        $overrides[$label] = $dataBase + $offset;
    }
    $asm->link(0x1000, $overrides);
    $binary = PE::build($asm->code(), $imports, $data->blob(), $layout['iatRvas'], $asm->labels()['_start']);
    $exe = $dir . '/allocator_overflow_probe.exe';
    if (file_put_contents($exe, $binary) !== strlen($binary)) {
        throw new RuntimeException('could not write allocator overflow probe executable');
    }
    $result = runExe($exe, 'pe');
    @unlink($exe);
    if ($result['code'] !== 0) {
        throw new RuntimeException('allocator overflow runtime probe failed with exit code ' . $result['code']);
    }
}

/**
 * Ensure object and closure element-count multiplication cannot wrap into a
 * small successful allocation. These are valid tagged positive integers.
 */
function runContainerSizeOverflowRuntimeProbe(string $dir): void
{
    foreach (['rt_object_new', 'rt_closure_new'] as $index => $entry) {
        $asm = new X64();
        $data = new DataSection();
        $data->add(str_repeat("\0", 8), '__aot_class_table');
        $data->add(str_repeat("\0", 8), '__aot_class_props');
            foreach (['__aot_class_table', '__aot_class_props', '__aot_class_ctor_meta', '__aot_ctor_slot'] as $tbl) {
                if (!$data->has($tbl)) $data->add(str_repeat("\0", 8), $tbl);
            }
            $asm->label('__aot_class_id_by_name');
            $asm->movImm(X64::RAX, 10); // Value::FALSE_
            $asm->ret();
            $asm->label('__aot_apply_prop_defaults');
            $asm->ret();
            $asm->label('__aot_call_static_by_name');
            $asm->movImm(X64::RAX, 10); // Value::NULL_
            $asm->ret();
        Runtime::emit($asm, $data, 'pe');

        $asm->label('_start');
        $asm->subImm(X64::RSP, 40);
        // Tagged 2^61: positive after untagging, but count * 8 wraps.
        $asm->movImm(X64::RCX, (1 << 62) + 1);
        $asm->call($entry);
        $asm->movImm(X64::RCX, 41 + $index);
        $asm->callIndirectRip('ExitProcess');
        $asm->byte(0xCC);

        $imports = Runtime::imports('pe');
        $code = $asm->code();
        $layout = PE::layout($imports, strlen($code));
        $overrides = $layout['iatRvas'];
        $dataBase = $layout['rdataRva'] + $layout['userDataOffset'];
        foreach ($data->offsets() as $label => $offset) {
            $overrides[$label] = $dataBase + $offset;
        }
        $asm->link(0x1000, $overrides);
        $binary = PE::build($asm->code(), $imports, $data->blob(), $layout['iatRvas'], $asm->labels()['_start']);
        $exe = $dir . '/container_size_overflow_' . $index . '.exe';
        if (file_put_contents($exe, $binary) !== strlen($binary)) {
            throw new RuntimeException('could not write container size overflow probe executable');
        }
        $result = runExe($exe, 'pe');
        @unlink($exe);
        if ($result['code'] !== 254) {
            throw new RuntimeException($entry . ' size overflow probe expected exit code 254, got ' . $result['code']);
        }
    }
}

/**
 * Verify array capacity hints and growth reject values that cannot be
 * represented by the u32 capacity field before allocation or buffer access.
 */
function runArrayCapacityOverflowRuntimeProbe(string $dir): void
{
    foreach (['new', 'set', 'append'] as $case) {
        $asm = new X64();
        $data = new DataSection();
        $data->add(str_repeat("\\0", 8), '__aot_class_table');
        $data->add(str_repeat("\\0", 8), '__aot_class_props');
            foreach (['__aot_class_table', '__aot_class_props', '__aot_class_ctor_meta', '__aot_ctor_slot'] as $tbl) {
                if (!$data->has($tbl)) $data->add(str_repeat("\0", 8), $tbl);
            }
            $asm->label('__aot_class_id_by_name');
            $asm->movImm(X64::RAX, 10); // Value::FALSE_
            $asm->ret();
            $asm->label('__aot_apply_prop_defaults');
            $asm->ret();
            $asm->label('__aot_call_static_by_name');
            $asm->movImm(X64::RAX, 10); // Value::NULL_
            $asm->ret();
        Runtime::emit($asm, $data, 'pe');

        $asm->label('_start');
        $asm->subImm(X64::RSP, 40);
        if ($case === 'new') {
            // Tagged 2^32: the decoded capacity cannot fit the u32 header.
            $asm->movImm(X64::RCX, (1 << 33) + 1);
            $asm->call('rt_array_new');
        } else {
            // Start with a valid one-slot array, then model a full array at
            // capacity 2^31. The growth path must reject before shifting or
            // touching the undersized backing buffer.
            $asm->movImm(X64::RCX, 1);
            $asm->call('rt_array_new');
            $asm->movRR(X64::R12, X64::RAX);
            $asm->movImm(X64::R11, 0x80000000);
            $asm->movMem32FromR(X64::R12, 8, X64::R11);   // count
            $asm->movMem32FromR(X64::R12, 16, X64::R11);  // capacity
            if ($case === 'set') {
                $asm->movImm(X64::R11, 0x100000001);
                $asm->movMem32FromR(X64::R12, 48, X64::R11); // nextKey
                $asm->movRR(X64::RCX, X64::R12);
                $asm->movImm(X64::RDX, 0x100000001); // tagged key = count
                $asm->movImm(X64::R8, 41);
                $asm->call('rt_array_set');
            } else {
                $asm->movRR(X64::RCX, X64::R12);
                $asm->movImm(X64::RDX, 41);
                $asm->call('rt_array_append_arr');
            }
        }
        $asm->movImm(X64::RCX, 41);
        $asm->callIndirectRip('ExitProcess');
        $asm->byte(0xCC);

        $imports = Runtime::imports('pe');
        $code = $asm->code();
        $layout = PE::layout($imports, strlen($code));
        $overrides = $layout['iatRvas'];
        $dataBase = $layout['rdataRva'] + $layout['userDataOffset'];
        foreach ($data->offsets() as $label => $offset) {
            $overrides[$label] = $dataBase + $offset;
        }
        $asm->link(0x1000, $overrides);
        $binary = PE::build($asm->code(), $imports, $data->blob(), $layout['iatRvas'], $asm->labels()['_start']);
        $exe = $dir . '/array_capacity_overflow_' . $case . '.exe';
        if (file_put_contents($exe, $binary) !== strlen($binary)) {
            throw new RuntimeException('could not write array capacity overflow probe executable');
        }
        $result = runExe($exe, 'pe');
        @unlink($exe);
        if ($result['code'] !== 254) {
            throw new RuntimeException('array capacity overflow probe (' . $case . ') expected exit code 254, got ' . $result['code']);
        }
    }
}

/**
 * Verify the Runtime's non-returning OOM path reaches the platform exit helper.
 */
function runOomRuntimeProbe(string $dir): void
{
    $asm = new X64();
    $data = new DataSection();
    $data->add(str_repeat("\0", 8), '__aot_class_table');
    $data->add(str_repeat("\0", 8), '__aot_class_props');
    $data->add(str_repeat("\0", 4097 * 8), '__probe_chunk_ptrs');
        foreach (['__aot_class_table', '__aot_class_props', '__aot_class_ctor_meta', '__aot_ctor_slot'] as $tbl) {
            if (!$data->has($tbl)) $data->add(str_repeat("\0", 8), $tbl);
        }
        $asm->label('__aot_class_id_by_name');
        $asm->movImm(X64::RAX, 10); // Value::FALSE_
        $asm->ret();
        $asm->label('__aot_apply_prop_defaults');
        $asm->ret();
        $asm->label('__aot_call_static_by_name');
        $asm->movImm(X64::RAX, 10); // Value::NULL_
        $asm->ret();
    Runtime::emit($asm, $data, 'pe');

    $asm->label('_start');
    $asm->subImm(X64::RSP, 40);
    $asm->call('rt_oom');
    $asm->byte(0xCC);

    $imports = Runtime::imports('pe');
    $code = $asm->code();
    $layout = PE::layout($imports, strlen($code));
    $overrides = $layout['iatRvas'];
    $dataBase = $layout['rdataRva'] + $layout['userDataOffset'];
    foreach ($data->offsets() as $label => $offset) {
        $overrides[$label] = $dataBase + $offset;
    }
    $asm->link(0x1000, $overrides);
    $binary = PE::build($asm->code(), $imports, $data->blob(), $layout['iatRvas'], $asm->labels()['_start']);
    $exe = $dir . '/oom_runtime_probe.exe';
    if (file_put_contents($exe, $binary) !== strlen($binary)) {
        throw new RuntimeException('could not write OOM runtime probe executable');
    }
    $result = runExe($exe, 'pe');
    @unlink($exe);
    if ($result['code'] !== 254) {
        throw new RuntimeException('OOM runtime probe expected exit code 254, got ' . $result['code']);
    }
}

/**
 * Execute the ELF OS allocator realloc path directly. This distinguishes
 * capacity-preserving in-place shrink from allocate-copy growth and verifies
 * that the old payload survives a move across size classes.
 */
function runElfOsReallocRuntimeProbe(string $dir): void
{
    $asm = new X64();
    $data = new DataSection();
    $data->add(str_repeat("\0", 8), '__aot_class_table');
    $data->add(str_repeat("\0", 8), '__aot_class_props');
    $data->add(str_repeat("\0", 256), '__probe_elf_ptrs');
        foreach (['__aot_class_table', '__aot_class_props', '__aot_class_ctor_meta', '__aot_ctor_slot'] as $tbl) {
            if (!$data->has($tbl)) $data->add(str_repeat("\0", 8), $tbl);
        }
        $asm->label('__aot_class_id_by_name');
        $asm->movImm(X64::RAX, 10); // Value::FALSE_
        $asm->ret();
        $asm->label('__aot_apply_prop_defaults');
        $asm->ret();
        $asm->label('__aot_call_static_by_name');
        $asm->movImm(X64::RAX, 10); // Value::NULL_
        $asm->ret();
    Runtime::emit($asm, $data, 'elf');

    $asm->label('_start');
    // A 32-byte block must remain in place when the requested size shrinks.
    $asm->movImm(X64::RCX, 32);
    $asm->call('rt_os_alloc');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('elf_realloc_probe_fail_alloc');
    $asm->movRR(X64::R12, X64::RAX);
    // Small allocations carved from a shared chunk must not claim a standalone mapping.
    $asm->movRR(X64::R10, X64::RAX);
    $asm->subImm(X64::R10, 32);
    $asm->movRFromMem0(X64::R11, X64::R10);
    $asm->cmpImm(X64::R11, 32);
    $asm->jne('elf_realloc_probe_fail_small_capacity');
    $asm->movRFromMem32(X64::R11, X64::R10, 8);
    $asm->testRR(X64::R11, X64::R11);
    $asm->jne('elf_realloc_probe_fail_shared_base');
    $asm->movRFromMem32(X64::R11, X64::R10, 16);
    $asm->testRR(X64::R11, X64::R11);
    $asm->jne('elf_realloc_probe_fail_shared_length');
    $asm->movRFromMem32(X64::R11, X64::R10, 24);
    $asm->testRR(X64::R11, X64::R11);
    $asm->jne('elf_realloc_probe_fail_shared_kind');
    $asm->movImm(X64::R11, 0x12345678);
    $asm->movMem0FromR(X64::RAX, X64::R11);

    // A 1 MiB size class receives a dedicated mapping with explicit provenance.
    $asm->movImm(X64::RCX, 1048576);
    $asm->call('rt_os_alloc');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('elf_realloc_probe_fail_standalone_alloc');
    $asm->movRR(X64::R10, X64::RAX);
    $asm->subImm(X64::R10, 32);
    $asm->movRFromMem0(X64::R11, X64::R10);
    $asm->cmpImm(X64::R11, 1048576);
    $asm->jne('elf_realloc_probe_fail_standalone_capacity');
    $asm->movRFromMem32(X64::R11, X64::R10, 8);
    $asm->cmpRR(X64::R11, X64::R10);
    $asm->jne('elf_realloc_probe_fail_standalone_base');
    $asm->movRFromMem32(X64::R11, X64::R10, 16);
    $asm->cmpImm(X64::R11, 1048608);
    $asm->jne('elf_realloc_probe_fail_standalone_length');
    $asm->movRFromMem32(X64::R11, X64::R10, 24);
    $asm->cmpImm(X64::R11, 1);
    $asm->jne('elf_realloc_probe_fail_standalone_kind');

    // Dedicated bump allocations may be unmapped; shared-chunk pointers may not.
    $asm->movImm(X64::RCX, 1048576);
    $asm->call('rt_alloc_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('elf_realloc_probe_fail_bump_alloc');
    $asm->movRR(X64::RCX, X64::RAX);
    $asm->call('rt_free_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('elf_realloc_probe_fail_bump_free');
    $asm->movRR(X64::RCX, X64::R12);
    $asm->call('rt_free_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->jne('elf_realloc_probe_fail_shared_free');

    $asm->movRR(X64::RCX, X64::R12);
    $asm->movImm(X64::RDX, 32);
    $asm->movImm(X64::R8, 24);
    $asm->call('rt_os_realloc');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('elf_realloc_probe_fail_shrink');
    $asm->cmpRR(X64::RAX, X64::R12);
    $asm->jne('elf_realloc_probe_fail_inplace');
    $asm->movRFromMem0(X64::R11, X64::RAX);
    $asm->cmpImm(X64::R11, 0x12345678);
    $asm->jne('elf_realloc_probe_fail_payload');

    // Growing beyond the 32-byte class must move and preserve the old bytes.
    $asm->movRR(X64::RCX, X64::RAX);
    $asm->movImm(X64::RDX, 32);
    $asm->movImm(X64::R8, 64);
    $asm->call('rt_os_realloc');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('elf_realloc_probe_fail_grow');
    $asm->cmpRR(X64::RAX, X64::R12);
    $asm->je('elf_realloc_probe_fail_move');
    $asm->movRFromMem0(X64::R11, X64::RAX);
    $asm->cmpImm(X64::R11, 0x12345678);
    $asm->jne('elf_realloc_probe_fail_payload');
    $asm->movRR(X64::R10, X64::RAX);
    $asm->subImm(X64::R10, 32);
    $asm->movRFromMem0(X64::R11, X64::R10);
    $asm->cmpImm(X64::R11, 64);
    $asm->jne('elf_realloc_probe_fail_capacity');
    $asm->movRR(X64::R12, X64::RAX);

    // Shared 1 MiB chunk reclamation: fill a second chunk with class-65536
    // blocks, free everything, and verify the extra chunk is unmapped while
    // the cached chunk recycles blocks and still rejects double frees.
    $asm->leaRip(X64::R14, '__probe_elf_ptrs');
    $asm->zero(X64::R13);
    $asm->label('elf_realloc_probe_chunk_alloc_loop');
    $asm->cmpImm(X64::R13, 18);
    $asm->jge('elf_realloc_probe_chunk_alloc_done');
    $asm->movImm(X64::RCX, 65472);           // +32 runtime header -> class 65536
    $asm->call('rt_alloc');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('elf_realloc_probe_fail_chunk_alloc');
    $asm->movRR(X64::R10, X64::R13);
    $asm->shlImm(X64::R10, 3);
    $asm->addRR(X64::R10, X64::R14);
    $asm->movMem0FromR(X64::R10, X64::RAX);
    $asm->addImm(X64::R13, 1);
    $asm->jmp('elf_realloc_probe_chunk_alloc_loop');
    $asm->label('elf_realloc_probe_chunk_alloc_done');
    $asm->leaRip(X64::R9, '__aot_linux_chunks');
    $asm->movRFromMem0(X64::R11, X64::R9);
    $asm->cmpImm(X64::R11, 2);
    $asm->jne('elf_realloc_probe_fail_chunk_count_alloc');
    $asm->zero(X64::R13);
    $asm->label('elf_realloc_probe_chunk_free_loop');
    $asm->cmpImm(X64::R13, 18);
    $asm->jge('elf_realloc_probe_chunk_free_done');
    $asm->movRR(X64::R10, X64::R13);
    $asm->shlImm(X64::R10, 3);
    $asm->addRR(X64::R10, X64::R14);
    $asm->movRFromMem0(X64::RCX, X64::R10);
    $asm->call('rt_free');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('elf_realloc_probe_fail_chunk_free');
    $asm->addImm(X64::R13, 1);
    $asm->jmp('elf_realloc_probe_chunk_free_loop');
    $asm->label('elf_realloc_probe_chunk_free_done');
    $asm->leaRip(X64::R9, '__aot_linux_chunks');
    $asm->movRFromMem0(X64::R11, X64::R9);
    $asm->cmpImm(X64::R11, 1);
    $asm->jne('elf_realloc_probe_fail_chunk_count_free');
    $asm->leaRip(X64::R9, '__probe_elf_ptrs');
    $asm->movRFromMem0(X64::RCX, X64::R9);
    $asm->call('rt_free');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->jne('elf_realloc_probe_fail_chunk_double_free');
    $asm->movImm(X64::RCX, 65472);
    $asm->call('rt_alloc');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('elf_realloc_probe_fail_chunk_reuse');
    $asm->leaRip(X64::R9, '__aot_linux_chunks');
    $asm->movRFromMem0(X64::R11, X64::R9);
    $asm->cmpImm(X64::R11, 1);
    $asm->jne('elf_realloc_probe_fail_chunk_count_reuse');
    $asm->movRR(X64::RCX, X64::RAX);
    $asm->call('rt_free');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('elf_realloc_probe_fail_chunk_free');

    // Releasing the remaining live block empties the cached chunk; trim
    // unlinks its free cells and unmaps it; a fresh allocation recreates it.
    $asm->movRR(X64::RCX, X64::R12);
    $asm->call('rt_os_release');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('elf_realloc_probe_fail_trim_release');
    $asm->call('rt_linux_trim');
    $asm->cmpImm(X64::RAX, 3);
    $asm->jne('elf_realloc_probe_fail_trim_trim');
    $asm->leaRip(X64::R9, '__aot_linux_chunks');
    $asm->movRFromMem0(X64::R11, X64::R9);
    $asm->testRR(X64::R11, X64::R11);
    $asm->jne('elf_realloc_probe_fail_trim_count');
    $asm->call('rt_linux_trim');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('elf_realloc_probe_fail_trim_idle');
    $asm->movImm(X64::RCX, 32);
    $asm->call('rt_os_alloc');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('elf_realloc_probe_fail_trim_realloc');
    $asm->leaRip(X64::R9, '__aot_linux_chunks');
    $asm->movRFromMem0(X64::R11, X64::R9);
    $asm->cmpImm(X64::R11, 1);
    $asm->jne('elf_realloc_probe_fail_trim_recount');
    $asm->movRR(X64::RCX, X64::RAX);
    $asm->call('rt_os_release');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('elf_realloc_probe_fail_trim_release');

    // ELF bump-chunk trim parity: one cached empty 256 KiB chunk can also be
    // returned to the OS explicitly.
    $asm->movImm(X64::RCX, 8);
    $asm->call('rt_alloc_bump');
    $asm->testRR(X64::RAX, X64::RAX);
    $asm->je('elf_realloc_probe_fail_bump_trim_alloc');
    $asm->movRR(X64::R12, X64::RAX);
    $asm->movRR(X64::RCX, X64::R12);
    $asm->call('rt_free_bump');
    $asm->cmpImm(X64::RAX, 1);
    $asm->jne('elf_realloc_probe_fail_bump_trim_free');
    $asm->call('rt_bump_trim');
    $asm->cmpImm(X64::RAX, 3);
    $asm->jne('elf_realloc_probe_fail_bump_trim_trim');

    $asm->movImm(X64::RCX, 0);
    $asm->call('rt_os_exit');
    $asm->byte(0xCC);

    foreach ([
        'elf_realloc_probe_fail_alloc' => 1,
        'elf_realloc_probe_fail_shrink' => 2,
        'elf_realloc_probe_fail_inplace' => 3,
        'elf_realloc_probe_fail_payload' => 4,
        'elf_realloc_probe_fail_grow' => 5,
        'elf_realloc_probe_fail_move' => 6,
        'elf_realloc_probe_fail_capacity' => 7,
        'elf_realloc_probe_fail_small_capacity' => 8,
        'elf_realloc_probe_fail_shared_base' => 9,
        'elf_realloc_probe_fail_shared_length' => 10,
        'elf_realloc_probe_fail_shared_kind' => 11,
        'elf_realloc_probe_fail_standalone_alloc' => 12,
        'elf_realloc_probe_fail_standalone_capacity' => 13,
        'elf_realloc_probe_fail_standalone_base' => 14,
        'elf_realloc_probe_fail_standalone_length' => 15,
        'elf_realloc_probe_fail_standalone_kind' => 16,
        'elf_realloc_probe_fail_bump_alloc' => 17,
        'elf_realloc_probe_fail_bump_free' => 18,
        'elf_realloc_probe_fail_shared_free' => 19,
        'elf_realloc_probe_fail_chunk_alloc' => 20,
        'elf_realloc_probe_fail_chunk_count_alloc' => 21,
        'elf_realloc_probe_fail_chunk_free' => 22,
        'elf_realloc_probe_fail_chunk_count_free' => 23,
        'elf_realloc_probe_fail_chunk_double_free' => 24,
        'elf_realloc_probe_fail_chunk_reuse' => 25,
        'elf_realloc_probe_fail_chunk_count_reuse' => 26,
        'elf_realloc_probe_fail_trim_release' => 27,
        'elf_realloc_probe_fail_trim_trim' => 28,
        'elf_realloc_probe_fail_trim_count' => 29,
        'elf_realloc_probe_fail_trim_idle' => 30,
        'elf_realloc_probe_fail_trim_realloc' => 31,
        'elf_realloc_probe_fail_trim_recount' => 32,
        'elf_realloc_probe_fail_bump_trim_alloc' => 33,
        'elf_realloc_probe_fail_bump_trim_free' => 34,
        'elf_realloc_probe_fail_bump_trim_trim' => 35,
    ] as $label => $exitCode) {
        $asm->label($label);
        $asm->movImm(X64::RCX, $exitCode);
        $asm->call('rt_os_exit');
        $asm->byte(0xCC);
    }

    $imports = Runtime::imports('elf');
    $layout = ELF::layout($imports, strlen($asm->code()), strlen($data->blob()));
    $overrides = [];
    foreach ($data->offsets() as $label => $offset) {
        $overrides[$label] = $layout['dataFileOff'] + $offset;
    }
    $asm->link(0x1000, $overrides);
    $binary = ELF::build($asm->code(), $imports, $data->blob(), $asm->labels()['_start']);
    $exe = $dir . '/elf_os_realloc_probe';
    if (file_put_contents($exe, $binary) !== strlen($binary)) {
        throw new RuntimeException('could not write ELF OS realloc probe executable');
    }
    $result = runExe($exe, 'elf');
    @unlink($exe);
    if ($result['code'] !== 0) {
        throw new RuntimeException('ELF OS realloc runtime probe failed with exit code ' . $result['code']);
    }
}

$tests = [
    'arithmetic' => ["<?php echo 40+2;", "42", 0],
    'unset_dimension_on_integer_is_safe' => [<<<'SRC'
<?php
$x = -9;
unset($x['missing']);
$x = 99;
unset($x['missing']);
echo 'ok';
SRC, "ok", 0],
    'submuldiv'  => ["<?php echo 20-3; echo 6*7; echo 100/4; echo 17%5;", "1742252", 0],
    'float_literals' => [<<<'SRC'
<?php
echo 1.5, '|', -2.25, '|', 0.0, '|', -0.0, '|', 1e20, '|', 1e-5, '|', 1.0;
SRC, "1.5|-2.25|0|-0|1.0E+20|1.0E-5|1", 0],
    'float_print_repeated' => [<<<'SRC'
<?php
ob_start();
for ($i = 0; $i < 128; $i++) echo 1.5, '|', 0.0, '|', -0.0, '|';
$out = ob_get_clean();
echo strlen($out), '|', substr($out, 0, 9), '|', substr($out, -9);
SRC, "1152|1.5|0|-0||1.5|0|-0|", 0],
    'string_cast_print_repeated' => [<<<'SRC'
<?php
ob_start();
for ($i = 0; $i < 128; $i++) echo (string) 1.5, '|';
$out = ob_get_clean();
echo strlen($out), '|', substr($out, 0, 8), '|', substr($out, -8);
SRC, "512|1.5|1.5||1.5|1.5|", 0],
    'string_cast_temporary_composition' => [<<<'SRC'
<?php
echo strlen((string) 1.5), '|', (string) 2.5 . 'x';
SRC, "3|2.5x", 0],
    'strlen_reference_scalar_coercion' => [<<<'SRC'
<?php
$v = true;
$r =& $v;
echo strlen($r), '|';
$v = false; echo strlen($r), '|';
$v = null; echo strlen($r), '|';
$v = 123; echo strlen($r), '|';
$v = 'abc'; echo strlen($r);
SRC, "1|0|0|3|3", 0],
    'strlen_zero_integer_temporary_is_released' => [<<<'SRC'
<?php
$v = 0;
$r =& $v;
for ($i = 0; $i < 5000; $i++) strlen(0);
echo strlen(0), '|', strlen($r), '|', strlen(1), '|', strlen(-1);
SRC, "1|1|1|2", 0],
    'float_arithmetic' => [<<<'SRC'
<?php
echo 1 + 2.5, '|', 2.5 + 1, '|', 5 / 2, '|', 6 / 2, '|', 2 * 1.5, '|', 3.5 - 1, '|', 0.1 + 0.2, '|', 2 ** -1, '|', 2 ** 0.5, '|', 7.5 % 2.5, '|', 5 % 2.5, '|', -7.5 % 2, '|', -1.5, '|', +2.5;
SRC, "3.5|3.5|2.5|3|3|2.5|0.3|0.5|1.4142135623731|1|1|-1|-1.5|2.5", 0],
    'float_incdec_assign' => [<<<'SRC'
<?php
$f = 1.5; $f++; $o = $f . '|';
$f--; $o .= $f . '|';
$o .= $f++ . ',' . $f . '|';
$o .= $f-- . ',' . $f . '|';
$x = 10; $x += 2.5; $o .= $x . '|';
$x -= 0.5; $o .= $x . '|';
$x *= 2; $o .= $x . '|';
$x /= 4; $o .= $x . '|';
$x %= 2; $o .= $x . '|';
$i = 5; $o .= $i++ . ',' . $i . '|';
$o .= ++$i . ',' . $i;
echo $o;
SRC, "2.5|1.5|1.5,2.5|2.5,1.5|12.5|12|24|6|0|5,6|7,7", 0],
    'float_casts_strings' => [<<<'SRC'
<?php
echo (int)3.9, '|', (int)-3.9, '|', (float)7, '|', (string)1.5, '|', (string)(0.1 + 0.2), '|', (int)'12.7abc', '|', intval('3.9'), '|', floatval('2.5xyz'), '|', (bool)0.0 ? 'T' : 'F', (bool)-0.1 ? 'T' : 'F';
echo '|', 1.5 . '', '|', 'x' . 2.5, '|', '1.5' + 1, '|', '2.5' * 2;
var_dump(intval('1e3'), intval('0x1A', 16));
SRC, "3|-3|7|1.5|0.3|12|3|2.5|FT|1.5|x2.5|2.5|5int(1000)\nint(26)\n", 0],
    'float_comparisons' => [<<<'SRC'
<?php
$o = (1.5 < 2 ? 'T' : 'F') . (2 < 1.5 ? 'T' : 'F') . (1.5 <= 1.5 ? 'T' : 'F') . (2.5 > 2 ? 'T' : 'F') . (1.5 >= 2 ? 'T' : 'F') . '|';
$o .= (1.5 == 1.5 ? 'T' : 'F') . (1.5 == '1.5' ? 'T' : 'F') . (1.5 === '1.5' ? 'T' : 'F') . (1.5 === 1.5 ? 'T' : 'F') . (0 == 0.0 ? 'T' : 'F') . (0 === 0.0 ? 'T' : 'F') . '|';
$o .= (1.5 <=> 2) . ',' . (2 <=> 1.5) . ',' . (1.5 <=> 1.5) . '|';
$o .= (NAN == NAN ? 'T' : 'F') . (NAN === NAN ? 'T' : 'F') . (NAN < 1 ? 'T' : 'F') . (NAN > 1 ? 'T' : 'F') . (NAN <= 1 ? 'T' : 'F') . (NAN >= 1 ? 'T' : 'F') . (NAN != NAN ? 'T' : 'F') . '|';
$o .= (NAN <=> 1) . ',' . (1 <=> NAN) . ',' . (NAN <=> NAN);
echo $o;
SRC, "TFTTF|TTFTTF|-1,1,0|FFFFFFT|1,1,1", 0],
    'float_math_functions' => [<<<'SRC'
<?php
echo abs(-1.5), '|', abs(-3), '|', floor(1.5), '|', floor(-1.5), '|', ceil(1.5), '|', ceil(-1.5), '|', round(1.5), '|', round(-1.5), '|', round(1.45, 1), '|', round(1234.5678, -2), '|', sqrt(4), '|', sqrt(2), '|', fmod(7.5, 2.5), '|', fmod(-7.5, 2.5), '|', min(1.5, 2), '|', max(1.5, 2), '|', pow(2, -1), '|', pow(2.0, 3);
SRC, "1.5|3|1|-2|2|-1|2|-2|1.5|1200|2|1.4142135623731|0|-0|1.5|2|0.5|8", 0],
    'float_type_checks' => [<<<'SRC'
<?php
var_dump(is_float(1.5), is_float(1), is_double(1.5), is_int(1.5), is_numeric(1.5), is_numeric('1.5'), is_numeric('abc'), is_scalar(1.5), gettype(1.5), is_nan(NAN), is_nan(1.5), is_infinite(INF), is_infinite(1.5), is_finite(1.5), is_finite(INF), is_finite(NAN));
SRC, "bool(true)\nbool(false)\nbool(true)\nbool(false)\nbool(true)\nbool(true)\nbool(false)\nbool(true)\nstring(6) \"double\"\nbool(true)\nbool(false)\nbool(true)\nbool(false)\nbool(true)\nbool(false)\nbool(false)\n", 0],
    'float_format_json' => [<<<'SRC'
<?php
echo number_format(1234.5678, 2), '|', number_format(1234.5678), '|', number_format(1234.5678, 2, ',', ' '), '|', number_format(-1234.5, 1), "\n";
echo sprintf('%f|%.2f|%.0f|%.3f|%08.2f', 1234.5678, 1234.5678, 2.5, 1.0, 12.3), "\n";
echo sprintf('%e|%.2e|%E|%.2e', 1234.5, 0.0001234, 1234.5, 1.5e-7), "\n";
echo sprintf('%g|%g|%g|%G|%.3g|%.6g|%g', 1234.5, 0.000012345, 100000.0, 1e20, 1234.56789, 1234.56789, 0.0001), "\n";
echo json_encode([1, 1.5, -2.5, 1e20, 1e-5, 0.0001]), '|', json_encode(1.5), '|', json_encode(NAN), '|', json_encode(INF), "\n";
var_dump(json_decode('[1,1.5,-2.5,1e3,1.2e-3,0]'));
echo var_export(1.5, true), '|', var_export(1.0, true), '|', var_export(-0.0, true), '|';
echo print_r(1.5, true);
SRC, "1,234.57|1,235|1 234,57|-1,234.5\n1234.567800|1234.57|2|1.000|00012.30\n1.234500e+3|1.23e-4|1.234500E+3|1.50e-7\n1234.5|1.2345e-5|100000|1.0E+20|1.23e+3|1234.57|0.0001\n[1,1.5,-2.5,1.0e+20,1.0e-5,0.0001]|1.5||\narray(6) {\n  [0]=>\n  int(1)\n  [1]=>\n  float(1.5)\n  [2]=>\n  float(-2.5)\n  [3]=>\n  float(1000)\n  [4]=>\n  float(0.0012)\n  [5]=>\n  int(0)\n}\n1.5|1.0|-0.0|1.5", 0],
    'float_var_dump' => [<<<'SRC'
<?php
var_dump(1.5, 1.0, -0.0, 1e20, 0.1 + 0.2);
var_dump([1.5, 'x' => 2.25]);
SRC, "float(1.5)\nfloat(1)\nfloat(-0)\nfloat(1.0E+20)\nfloat(0.3)\narray(2) {\n  [0]=>\n  float(1.5)\n  [\"x\"]=>\n  float(2.25)\n}\n", 0],
    'float_arrays_functions' => [<<<'SRC'
<?php
function half($x) { return $x / 2; }
echo half(3), '|';
$a = [1.5, 2.5, 3];
$sum = 0;
foreach ($a as $v) $sum = $sum + $v;
echo $sum, '|', $a[0] + $a[1], '|', max($a), '|', min($a), '|';
$s = sprintf('%.2f', 1 / 3);
echo $s;
SRC, "1.5|7|4|3|1.5|0.33", 0],
    'array_literal_static_scalar_items' => [<<<'SRC'
<?php
$a = [1, 2, 3.5, 'x', true, false, null];
$copy = $a;
$copy[0] = 9;
$b = ['k' => 1, 0 => 'a', 1 => 'b', 'k' => 2];
$c = [[1, 2], ['x', 3]];
echo count($a), '|', $a[0], '|', $a[2], '|', $a[3], '|',
    $a[4] ? 'T' : 'F', '|', $a[5] ? 'T' : 'F', '|',
    $a[6] === null ? 'N' : 'X', "\n";
echo $b['k'], '|', $b[0], '|', $b[1], '|', $copy[0], "\n";
echo $c[0][1], '|', $c[1][0], "\n";
function make_array_literal_owner() { return [4, 'r', [5, 6]]; }
$d = make_array_literal_owner();
$e = $d;
$e[2][0] = 8;
echo $d[0], '|', $d[2][0], '|', $e[2][0], "\n";
SRC, "7|1|3.5|x|T|F|N\n2|a|b|9\n2|x\n4|5|8\n", 0],
    'temp_cleanup_empty_and_owned_values' => [<<<'SRC'
<?php
$sum = 0;
for ($i = 0; $i < 32; $i++) {
    $sum += $i;
}
$a = [1, 2];
$b = $a;
$b[0] = 9;
$s = str_repeat('x', 3);
echo $sum, '|', $a[0], '|', $b[0], '|', $s, "\n";
SRC, "496|1|9|xxx\n", 0],
    'array_literal_releases_key_and_unpack_temporaries' => [<<<'SRC'
<?php
$items = [
    str_repeat('k', 1) => 1,
    str_repeat('k', 2) => 2,
    str_repeat('k', 3) => 3,
    str_repeat('k', 4) => 4,
    str_repeat('k', 5) => 5,
    str_repeat('k', 6) => 6,
    str_repeat('k', 7) => 7,
    str_repeat('k', 8) => 8,
    str_repeat('k', 9) => 9,
    str_repeat('k', 10) => 10,
    str_repeat('k', 11) => 11,
    str_repeat('k', 12) => 12,
    str_repeat('k', 13) => 13,
    str_repeat('k', 14) => 14,
    str_repeat('k', 15) => 15,
    str_repeat('k', 16) => 16,
    str_repeat('k', 17) => 17,
    str_repeat('k', 18) => 18,
    str_repeat('k', 19) => 19,
    str_repeat('k', 20) => 20,
    str_repeat('k', 21) => 21,
    str_repeat('k', 22) => 22,
    str_repeat('k', 23) => 23,
    str_repeat('k', 24) => 24,
    str_repeat('k', 25) => 25,
    str_repeat('k', 26) => 26,
    str_repeat('k', 27) => 27,
    str_repeat('k', 28) => 28,
    str_repeat('k', 29) => 29,
    str_repeat('k', 30) => 30,
    str_repeat('k', 31) => 31,
    str_repeat('k', 32) => 32,
    str_repeat('k', 33) => 33,
    str_repeat('k', 34) => 34,
    str_repeat('k', 35) => 35,
    str_repeat('k', 36) => 36,
    str_repeat('k', 37) => 37,
    str_repeat('k', 38) => 38,
    str_repeat('k', 39) => 39,
    str_repeat('k', 40) => 40,
    str_repeat('k', 41) => 41,
    str_repeat('k', 42) => 42,
    str_repeat('k', 43) => 43,
    str_repeat('k', 44) => 44,
    str_repeat('k', 45) => 45,
    str_repeat('k', 46) => 46,
    str_repeat('k', 47) => 47,
    str_repeat('k', 48) => 48,
    str_repeat('k', 49) => 49,
    str_repeat('k', 50) => 50,
    str_repeat('k', 51) => 51,
    str_repeat('k', 52) => 52,
    str_repeat('k', 53) => 53,
    str_repeat('k', 54) => 54,
    str_repeat('k', 55) => 55,
    str_repeat('k', 56) => 56,
    str_repeat('k', 57) => 57,
    str_repeat('k', 58) => 58,
    str_repeat('k', 59) => 59,
    str_repeat('k', 60) => 60,
    str_repeat('k', 61) => 61,
    str_repeat('k', 62) => 62,
    str_repeat('k', 63) => 63,
    str_repeat('k', 64) => 64,
    str_repeat('k', 65) => 65,
    str_repeat('k', 66) => 66,
    str_repeat('k', 67) => 67,
    str_repeat('k', 68) => 68,
    str_repeat('k', 69) => 69,
    str_repeat('k', 70) => 70,
    str_repeat('k', 71) => 71,
    str_repeat('k', 72) => 72,
    str_repeat('k', 73) => 73,
    str_repeat('k', 74) => 74,
    str_repeat('k', 75) => 75,
    str_repeat('k', 76) => 76,
    str_repeat('k', 77) => 77,
    str_repeat('k', 78) => 78,
    str_repeat('k', 79) => 79,
    str_repeat('k', 80) => 80,
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
    ...str_split('z'),
];
echo count($items), '|', $items['k'], '|', $items[str_repeat('k', 80)], '|', $items[0], "\n";
SRC, "160|1|80|z\n", 0],
    'expression_common_scalar_dispatch' => [<<<'SRC'
<?php
$value = 41;
echo $value + 1, '|', 7, '|', 1.5, '|', 'x', '|',
    (true ? 'T' : 'F'), (false ? 'T' : 'F'), (null === null ? 'N' : 'X'), '|',
    (__LINE__ > 0 ? 'L' : 'X'), '|', (__FILE__ !== '' ? 'F' : 'X'), "\n";
SRC, "42|7|1.5|x|TFN|L|F\n", 0],
    'float_serialize' => [<<<'SRC'
<?php
echo serialize(1.5), '|', serialize(1e20), '|', serialize(-0.0), '|', serialize(INF), '|', serialize(-INF), '|', serialize(NAN), "\n";
var_dump(unserialize('d:1.5;'), unserialize('d:-2.25;'), unserialize('d:INF;'), unserialize('d:NAN;'));
SRC, "d:1.5;|d:1.0E+20;|d:-0;|d:INF;|d:-INF;|d:NAN;\nfloat(1.5)\nfloat(-2.25)\nfloat(INF)\nfloat(NAN)\n", 0],
    'time_date' => [<<<'SRC'
<?php
date_default_timezone_set('UTC');
echo date('Y-m-d H:i:s D N S z W o t L', 1700000000), '|', gmdate('c', 1609459200), '|';
echo mktime(12, 30, 45, 2, 29, 2024), '|', gmmktime(0, 0, 0, 1, 1, 1970), '|';
echo strtotime('2024-03-05 10:20:30'), '|', strtotime('@1000000'), '|', strtotime('+2 days', 1700000000), '|';
echo date_default_timezone_set('Asia/Shanghai') ? 'Y' : 'N', date_default_timezone_get(), '|', date('Y-m-d H:i O', 1700000000), '|';
date_default_timezone_set('UTC');
echo (time() > 1700000000 ? 'T' : 'F');
SRC, "2023-11-14 22:13:20 Tue 2 th 317 46 2023 30 0|2021-01-01T00:00:00+00:00|1709209845|0|1709634030|1000000|1700172800|YAsia/Shanghai|2023-11-15 06:13 +0800|T", 0],
    'prng_rand' => [<<<'SRC'
<?php
mt_srand(123);
echo mt_rand(), ',', mt_rand(), '|', mt_rand(1, 10), '|', mt_getrandmax(), "\n";
mt_srand(42);
$o = '';
for ($i = 0; $i < 4; $i++) $o .= mt_rand(1, 100) . ',';
echo $o, '|';
$a = [1, 2, 3, 4, 5];
mt_srand(3);
shuffle($a);
echo implode(',', $a), '|', str_shuffle('abcdef'), '|', array_rand(['a' => 1, 'b' => 2, 'c' => 3]), '|';
var_dump(random_int(1, 1), strlen(random_bytes(4)));
SRC, "1495656191,1531059894|3|2147483647\n43,68,77,15,|4,3,5,1,2|dbcfae|b|int(1)\nint(4)\n", 0],
    'hash_funcs' => [<<<'SRC'
<?php
echo md5('abc'), "\n", sha1('abc'), "\n", hash('sha256', 'abc'), "\n", hash('crc32', 'abc'), '|', hash('sha1', ''), "\n";
echo md5(str_repeat('a', 80)), "\n", sha1('hello world'), "\n", hash_hmac('sha256', 'data', 'key'), "\n";
echo hash_equals('abc', 'abc') ? 'T' : 'F', hash_equals('abc', 'abd') ? 'T' : 'F', '|', bin2hex(md5('abc', true)), "\n";
SRC, "900150983cd24fb0d6963f7d28e17f72\na9993e364706816aba3e25717850c26c9cd0d89d\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n73bb8c64|da39a3ee5e6b4b0d3255bfef95601890afd80709\nb15af9cdabbaea0516866a33d8fd0f98\n2aae6c35c94fcfb415dbe95f408b9ce91ee846ed\n5031fe3d989c6d1537a013fa6e739da23463fdaec3b70137d828e36ace221bd0\nTF|900150983cd24fb0d6963f7d28e17f72\n", 0],
    'regex_match' => [<<<'SRC'
<?php
$o = '';
$cases = [
 ['/\d+/', 'abc123def', 0],
 ['/^(\w+)-(\d+)$/', 'foo-42', 0],
 ['/(cat|dog)s?/i', 'I have DOGS', 0],
 ['/a.*?b/', 'axxbxxb', 0],
 ['/(a)(b)?(c)/', 'ac', PREG_OFFSET_CAPTURE],
 ['/(a)(b)?(c)/', 'ac', PREG_UNMATCHED_AS_NULL],
 ['/\bfoo\b/', 'a foo bar', 0],
 ['/(\w+)\s+\1/', 'hi hi there', 0],
 ['/a{2,3}/', 'aaaa', 0],
 ['/^[a-z]+$/m', "x\nabc", 0],
];
foreach ($cases as $c) {
  $m = null; $r = preg_match($c[0], $c[1], $m, $c[2]);
  $o .= $r . ':' . json_encode($m) . '|';
}
echo $o, "\n";
preg_match_all('/\d+/', 'a1b22c333', $mm);
echo json_encode($mm), "\n";
preg_match_all('/(\w)(\d)/', 'a1 b2', $ms, PREG_SET_ORDER);
echo json_encode($ms), "\n";
SRC, "1:[\"123\"]|1:[\"foo-42\",\"foo\",\"42\"]|1:[\"DOGS\",\"DOG\"]|1:[\"axxb\"]|1:[[\"ac\",0],[\"a\",0],[\"\",-1],[\"c\",1]]|1:[\"ac\",\"a\",null,\"c\"]|1:[\"foo\"]|1:[\"hi hi\",\"hi\"]|1:[\"aaa\"]|1:[\"x\"]|\n[[\"1\",\"22\",\"333\"]]\n[[\"a1\",\"a\",\"1\"],[\"b2\",\"b\",\"2\"]]\n", 0],
    'regex_replace' => [<<<'SRC'
<?php
$cnt = 0;
echo preg_replace('/\d+/', '#', 'a1b22c333', -1, $cnt), '|', $cnt, "\n";
echo preg_replace('/(\w+)-(\d+)/', '$2:$1', 'foo-12 bar-34'), "\n";
echo preg_replace('/\d+/', '#', 'a1b22c333', 2), "\n";
echo preg_replace_callback('/\d+/', function($m) { return '[' . ($m[0] * 2) . ']'; }, 'a1b22'), "\n";
function mup($m) { return strtoupper($m[0]); }
echo preg_replace_callback('/[a-z]+/', 'mup', 'a1bc2'), "\n";
echo json_encode(preg_split('/[\s,]+/', 'a b, c  d')), "\n";
echo json_encode(preg_grep('/^\d+$/', ['a', '1', 'b2', '33'])), "\n";
SRC, "a#b#c#|3\n12:foo 34:bar\na#b#c333\na[2]b[44]\nA1BC2\n[\"a\",\"b\",\"c\",\"d\"]\n{\"1\":\"1\",\"3\":\"33\"}\n", 0],
    'exception_methods' => [<<<'SRC'
<?php
try { throw new Exception('boom', 7); } catch (Exception $e) { echo $e->getMessage(), '|', $e->getCode(), '|', ($e->getLine() === __LINE__ ? 'L' : 'X'), '|', ($e->getFile() === __FILE__ ? 'F' : 'X'), "\n"; }
$p = new RuntimeException('prev');
$e = new Exception('top', 0, $p);
echo $e->getPrevious()->getMessage(), '|', count($e->getTrace()), '|', $e->getTraceAsString(), "\n";
try { throw new Error('err'); } catch (Throwable $t) { echo get_class($t), ':', $t->getMessage(), "\n"; }
SRC, "boom|7|L|F\nprev|0|#0 {main}\nError:err\n", 0],
    'callable_strings' => [<<<'SRC'
<?php
var_dump(is_callable(function(){}), is_callable('strlen'), is_callable('STRLEN'), is_callable('no_such_fn_xyz'));
$f = 'trim';
var_dump(is_callable($f));
$dynamic = 'StRlEn';
echo $dynamic('abcd'), '|', $dynamic('x'), "\n";
var_dump(is_callable($dynamic));
echo implode(',', array_map('strlen', ['a', 'bb', 'ccc'])), '|', implode(',', array_map('trim', [' a ', ' b'])), '|';
echo call_user_func('strtoupper', 'abc'), '|', call_user_func('count', [1,2,3]), '|';
$a = ['b', 'a', 'c']; usort($a, 'strcmp'); echo implode('', $a), "\n";
function callable_dispatch_one($value) { return 'one:' . $value; }
function callable_dispatch_two($left, $right = 'default') { return 'two:' . $left . ':' . $right; }
function callable_dispatch_many($prefix, ...$values) { return $prefix . ':' . count($values); }
function callable_dispatch_ref(&$value) { $value .= '!'; return $value; }
$name = strtoupper('CALLABLE_DISPATCH_ONE');
echo $name('x'), '|';
$name = strtoupper('CALLABLE_DISPATCH_TWO');
echo $name('y'), '|';
$name = strtoupper('CALLABLE_DISPATCH_MANY');
echo $name('z', 1, 2), '|';
$name = strtoupper('CALLABLE_DISPATCH_REF');
$refValue = 'r';
echo $name($refValue), '|', $refValue, "\n";
SRC, "bool(true)\nbool(true)\nbool(true)\nbool(false)\nbool(true)\n4|1\nbool(true)\n1,2,3|a,b|ABC|3|abc\none:x|two:y:default|z:2|r!|r!\n", 0],
    'file_lines' => [<<<'SRC'
<?php
$p = 'tests/fixtures/_selftest_lines.tmp';
file_put_contents($p, "one\ntwo\r\n\nthree");
echo json_encode(file($p)), "\n";
echo json_encode(file($p, FILE_IGNORE_NEW_LINES)), "\n";
echo json_encode(file($p, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES)), "\n";
file_put_contents($p, "four\n", FILE_APPEND);
echo json_encode(file($p, FILE_IGNORE_NEW_LINES)), '|', filesize($p), '|', md5_file($p), "\n";
@unlink($p);
SRC, "[\"one\\n\",\"two\\r\\n\",\"\\n\",\"three\"]\n[\"one\",\"two\",\"\",\"three\"]\n[\"one\",\"two\",\"three\"]\n[\"one\",\"two\",\"\",\"threefour\"]|20|24b4f5425b295cdc6b2c24801723dcdc\n", 0],
    'math_funcs' => [<<<'SRC'
<?php
$vals = [
 ['sin', 0], ['cos', 0], ['sin', 1], ['cos', 1], ['sin', M_PI_2], ['cos', M_PI],
 ['tan', 1], ['sin', -2.5], ['cos', 100], ['atan', 1], ['atan', -0.5], ['atan', 100],
 ['atan2', 1, 2], ['atan2', -1, -2], ['atan2', 0, -1], ['asin', 0.5], ['acos', 0.5],
 ['asin', 1], ['acos', -1], ['exp', 1], ['exp', -2], ['exp', 10], ['expm1', 1.0e-8],
 ['expm1', 1], ['log', 2], ['log', M_E], ['log', 10], ['log', 8, 2], ['log10', 1000],
 ['log1p', 1.0e-10], ['sinh', 1], ['cosh', 1], ['tanh', 1], ['hypot', 3, 4],
 ['deg2rad', 180], ['rad2deg', pi()], ['fdiv', 1, 0], ['fdiv', -1, 0], ['fdiv', 0, 0],
 ['exp', 100], ['log', 0], ['log', -1], ['sqrt', -1], ['acos', 2],
];
foreach ($vals as $v) {
    $f = $v[0];
    if (count($v) === 2) echo $f, '|', $f($v[1]), "\n";
    else echo $f, '|', $f($v[1], $v[2]), "\n";
}
SRC, "sin|0\ncos|1\nsin|0.8414709848079\ncos|0.54030230586814\nsin|1\ncos|-1\ntan|1.5574077246549\nsin|-0.59847214410396\ncos|0.86231887228768\natan|0.78539816339745\natan|-0.46364760900081\natan|1.5607966601082\natan2|0.46364760900081\natan2|-2.677945044589\natan2|3.1415926535898\nasin|0.5235987755983\nacos|1.0471975511966\nasin|1.5707963267949\nacos|3.1415926535898\nexp|2.718281828459\nexp|0.13533528323661\nexp|22026.465794807\nexpm1|9.9999999392253E-9\nexpm1|1.718281828459\nlog|0.69314718055995\nlog|1\nlog|2.302585092994\nlog|3\nlog10|3\nlog1p|9.9999999995E-11\nsinh|1.1752011936438\ncosh|1.5430806348152\ntanh|0.76159415595576\nhypot|5\ndeg2rad|3.1415926535898\nrad2deg|180\nfdiv|INF\nfdiv|-INF\nfdiv|NAN\nexp|2.6881171418161E+43\nlog|-INF\nlog|NAN\nsqrt|NAN\nacos|NAN\n", 0],
    'url_util' => [<<<'SRC'
<?php
echo http_build_query(['a' => 1, 'b' => 'x y', 'c' => [1, 2, 'k' => 'v']]), "\n";
echo http_build_query([0 => 'zero', 1 => 'one', 'x' => null, 'y' => true, 'z' => false]), "\n";
echo http_build_query(['a' => 'x y'], 'n_', '&amp;', PHP_QUERY_RFC3986), "\n";
parse_str('a=1&b=two+words&c[]=x&c[]=y&d[k]=v&e[x][y]=z&f%20g=h.i&empty=', $q);
echo json_encode($q), "\n";
echo json_encode(parse_url('http://user:pass@example.com:8080/path/to?x=1&y=2#frag')), "\n";
echo json_encode(parse_url('http://[::1]:8080/a')), '|', parse_url('https://example.org', PHP_URL_HOST), '|', json_encode(parse_url('https://example.org', PHP_URL_PORT)), "\n";
echo ip2long('192.168.1.1'), '|', long2ip(3232235777), '|', bin2hex(inet_pton('::1')), '|', inet_ntop(inet_pton('2001:db8::1')), '|', inet_ntop(inet_pton('::ffff:192.0.2.1')), "\n";
echo get_debug_type(1), ',', get_debug_type(1.5), ',', get_debug_type('s'), ',', get_debug_type(true), ',', get_debug_type(null), ',', get_debug_type([1]), ',', get_debug_type(new stdClass()), ',', get_debug_type(function(){}), "\n";
echo is_iterable([1]) ? 'T' : 'F', is_iterable('x') ? 'T' : 'F', is_countable([1]) ? 'T' : 'F', is_countable('x') ? 'T' : 'F', '|';
$v = '123'; settype($v, 'integer'); echo $v, '|'; settype($v, 'double'); echo $v, '|'; settype($v, 'boolean'); echo $v, '|'; settype($v, 'array'); echo count($v), "\n";
echo strcoll('a', 'b'), '|', strcoll('b', 'a'), '|', strcoll('a', 'a'), '|', preg_last_error(), '|', preg_last_error_msg(), "\n";
SRC, "a=1&b=x+y&c%5B0%5D=1&c%5B1%5D=2&c%5Bk%5D=v\n0=zero&1=one&y=1&z=0\na=x%20y\n{\"a\":\"1\",\"b\":\"two words\",\"c\":[\"x\",\"y\"],\"d\":{\"k\":\"v\"},\"e\":{\"x\":{\"y\":\"z\"}},\"f_g\":\"h.i\",\"empty\":\"\"}\n{\"scheme\":\"http\",\"host\":\"example.com\",\"port\":8080,\"user\":\"user\",\"pass\":\"pass\",\"path\":\"\\/path\\/to\",\"query\":\"x=1&y=2\",\"fragment\":\"frag\"}\n{\"scheme\":\"http\",\"host\":\"[::1]\",\"port\":8080,\"path\":\"\\/a\"}|example.org|null\n3232235777|192.168.1.1|00000000000000000000000000000001|2001:db8::1|::ffff:192.0.2.1\nint,float,string,bool,null,array,stdClass,Closure\nTFTF|123|123|1|1\n-1|1|0|0|No error\n", 0],
    'fs_ops' => [<<<'SRC'
<?php
$d = 'tests/fixtures/_selftest_fs';
@mkdir($d, 0777, true);
$o = (is_dir($d) ? 'Y' : 'N') . (is_dir('tests/fixtures/features.php') ? 'Y' : 'N');
$f = $d . '/a.txt';
file_put_contents($f, 'hello');
$o .= (file_exists($f) ? 'Y' : 'N') . (copy($f, $d . '/b.txt') ? 'Y' : 'N') . (file_get_contents($d . '/b.txt') === 'hello' ? 'Y' : 'N');
$o .= touch($d . '/b.txt') ? 'Y' : 'N';
$o .= rename($d . '/b.txt', $d . '/c.txt') ? 'Y' : 'N';
$o .= (file_exists($d . '/b.txt') ? 'Y' : 'N') . (file_exists($d . '/c.txt') ? 'Y' : 'N') . '|';
readfile($d . '/c.txt');
$o .= '|' . (unlink($d . '/c.txt') ? 'Y' : 'N') . (file_exists($d . '/c.txt') ? 'Y' : 'N');
$o .= (unlink($f) ? 'Y' : 'N') . (rmdir($d) ? 'Y' : 'N') . (is_dir($d) ? 'Y' : 'N');
$o .= '|' . json_encode(pathinfo('a/b/c.tar.gz')) . '|' . pathinfo('a/b/c.txt', PATHINFO_EXTENSION) . '|' . pathinfo('x', PATHINFO_FILENAME);
echo $o, "\n";
SRC, "helloYNYYYYYNY||YNYYN|{\"dirname\":\"a\\/b\",\"basename\":\"c.tar.gz\",\"extension\":\"gz\",\"filename\":\"c.tar\"}|txt|x\n", 0],
    'filter_fnmatch' => [<<<'SRC'
<?php
$tests = [
 ['int', '1.5', FILTER_VALIDATE_INT, 0],
 ['int', '1', FILTER_VALIDATE_INT, 0],
 ['int', '+2', FILTER_VALIDATE_INT, 0],
 ['int', '012', FILTER_VALIDATE_INT, 0],
 ['int', '012', FILTER_VALIDATE_INT, FILTER_FLAG_ALLOW_OCTAL],
 ['int', '0x1A', FILTER_VALIDATE_INT, FILTER_FLAG_ALLOW_HEX],
 ['int', '1,234', FILTER_VALIDATE_INT, 0],
 ['int', '99999999999999999999', FILTER_VALIDATE_INT, 0],
 ['flt', '1.5', FILTER_VALIDATE_FLOAT, 0],
 ['flt', '1e3', FILTER_VALIDATE_FLOAT, 0],
 ['flt', '1,234.5', FILTER_VALIDATE_FLOAT, 0],
 ['flt', '1,234.5', FILTER_VALIDATE_FLOAT, FILTER_FLAG_ALLOW_THOUSAND],
 ['bool', 'yes', FILTER_VALIDATE_BOOLEAN, 0],
 ['bool', 'off', FILTER_VALIDATE_BOOLEAN, 0],
 ['bool', 'maybe', FILTER_VALIDATE_BOOLEAN, 0],
 ['bool', 'maybe', FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE],
 ['mail', 'a@b.com', FILTER_VALIDATE_EMAIL, 0],
 ['mail', 'bad@', FILTER_VALIDATE_EMAIL, 0],
 ['url', 'http://example.com/a', FILTER_VALIDATE_URL, 0],
 ['url', 'example.com', FILTER_VALIDATE_URL, 0],
 ['ip', '127.0.0.1', FILTER_VALIDATE_IP, 0],
 ['ip', '10.0.0.1', FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE],
 ['ip', '::1', FILTER_VALIDATE_IP, 0],
 ['ip', '999.1.1.1', FILTER_VALIDATE_IP, 0],
 ['mac', '00:1A:2b:3c:4D:5e', FILTER_VALIDATE_MAC, 0],
 ['mac', '00-1A-2B-3C-4D-5E', FILTER_VALIDATE_MAC, 0],
 ['mac', 'bad', FILTER_VALIDATE_MAC, 0],
 ['dom', 'example.com', FILTER_VALIDATE_DOMAIN, 0],
 ['dom', '-bad.com', FILTER_VALIDATE_DOMAIN, 0],
 ['semail', "a b<c>&\"x@y.com", FILTER_SANITIZE_EMAIL, 0],
 ['surl', "http://a b/c?x=1&y=2<>\"", FILTER_SANITIZE_URL, 0],
 ['sspec', "a b<c>\"&x", FILTER_SANITIZE_SPECIAL_CHARS, 0],
 ['sfull', "a b<c>\"&x", FILTER_SANITIZE_FULL_SPECIAL_CHARS, 0],
 ['sint', '+12-3a.4e', FILTER_SANITIZE_NUMBER_INT, 0],
 ['sfloat', '+12,3.4e5abc', FILTER_SANITIZE_NUMBER_FLOAT,
   FILTER_FLAG_ALLOW_FRACTION | FILTER_FLAG_ALLOW_THOUSAND | FILTER_FLAG_ALLOW_SCIENTIFIC],
];
foreach ($tests as $t) {
    $r = filter_var($t[1], $t[2], $t[3]);
    echo $t[0], ':', $t[1], '=>', var_export($r, true), "\n";
}
$rx = filter_var('abc123', FILTER_VALIDATE_REGEXP, ['options' => ['regexp' => '/^[a-z]+[0-9]+$/']]);
echo 'rx=', $rx === false ? 'F' : $rx, "\n";
$pats = [
    ['*.txt', 'a.txt', 0], ['*.txt', 'a.b.txt', 0], ['a?c', 'abc', 0],
    ['a?c', 'ac', 0], ['[a-c]*', 'bob', 0], ['[!a]*', 'bob', 0],
    ['a\\*b', 'a*b', 0], ['*.TXT', 'a.txt', 0], ['*.TXT', 'a.txt', FNM_CASEFOLD],
];
foreach ($pats as $t) {
    echo $t[0], '~', $t[1], '=', fnmatch($t[0], $t[1], $t[2]) ? 'T' : 'F', "\n";
}
SRC, "int:1.5=>false\nint:1=>1\nint:+2=>2\nint:012=>false\nint:012=>10\nint:0x1A=>26\nint:1,234=>false\nint:99999999999999999999=>false\nflt:1.5=>1.5\nflt:1e3=>1000.0\nflt:1,234.5=>false\nflt:1,234.5=>1234.5\nbool:yes=>true\nbool:off=>false\nbool:maybe=>false\nbool:maybe=>NULL\nmail:a@b.com=>'a@b.com'\nmail:bad@=>false\nurl:http://example.com/a=>'http://example.com/a'\nurl:example.com=>false\nip:127.0.0.1=>'127.0.0.1'\nip:10.0.0.1=>false\nip:::1=>'::1'\nip:999.1.1.1=>false\nmac:00:1A:2b:3c:4D:5e=>'00:1A:2b:3c:4D:5e'\nmac:00-1A-2B-3C-4D-5E=>'00-1A-2B-3C-4D-5E'\nmac:bad=>false\ndom:example.com=>'example.com'\ndom:-bad.com=>'-bad.com'\nsemail:a b<c>&\"x@y.com=>'abc&x@y.com'\nsurl:http://a b/c?x=1&y=2<>\"=>'http://ab/c?x=1&y=2<>\"'\nsspec:a b<c>\"&x=>'a b&#60;c&#62;&#34;&#38;x'\nsfull:a b<c>\"&x=>'a b&lt;c&gt;&quot;&amp;x'\nsint:+12-3a.4e=>'+12-34'\nsfloat:+12,3.4e5abc=>'+12,3.4e5'\nrx=abc123\n*.txt~a.txt=T\n*.txt~a.b.txt=T\na?c~abc=T\na?c~ac=F\n[a-c]*~bob=T\n[!a]*~bob=T\na\\*b~a*b=T\n*.TXT~a.txt=F\n*.TXT~a.txt=T\n", 0],
    'pack_unpack' => [<<<'SRC'
<?php
$b = pack('n2C*', 258, 4660, 1, 2, 255) . pack('N', 305419896) . pack('v', 4660) . pack('J', 1);
echo bin2hex($b), "\n";
echo json_encode(unpack('nfirst/nsecond/Ca/Cb/Cc', $b)), "\n";
echo json_encode(unpack('n2/C3', $b)), "\n";
echo json_encode(unpack('Na', $b, 7)), "\n";
echo json_encode(unpack('a3first/A4second/Z3third', "ab\0cd  ef\0gh")), "\n";
SRC, "010212340102ff1234567834120000000000000001\n{\"first\":258,\"second\":4660,\"a\":1,\"b\":2,\"c\":255}\n{\"1\":1,\"2\":2,\"3\":255}\n{\"a\":305419896}\n{\"first\":\"ab\\u0000\",\"second\":\"cd\",\"third\":\"ef\"}\n", 0],
    'streams_io' => [<<<'SRC'
<?php
$p = 'tests/fixtures/_ss.tmp';
$p2 = 'tests/fixtures/_ss.csv';
$px = 'tests/fixtures/_ssx.tmp';
if (file_exists($p)) unlink($p);
if (file_exists($p2)) unlink($p2);
if (file_exists($px)) unlink($px);
$h = fopen($p, 'w');
echo fwrite($h, "hello\nworld\n"), '|', ftell($h), '|';
fseek($h, 0);
echo fread($h, 5), '|';
fseek($h, 0, SEEK_END);
echo ftell($h), '|';
fclose($h);
$h = fopen($p, 'r');
while (($l = fgets($h)) !== false) echo json_encode($l), ',';
echo '|', (feof($h) ? 'E' : 'N'), '|';
fclose($h);
$h = fopen($p, 'a');
echo fwrite($h, 'more');
fclose($h);
$h = fopen($p, 'r+');
fseek($h, 2);
echo '|', fwrite($h, 'XX');
fclose($h);
echo '|', json_encode(file_get_contents($p)), '|';
$h = fopen($p, 'r');
echo fgetc($h), '|', fgets($h), '|';
rewind($h);
echo fpassthru($h), '|';
fclose($h);
$h = fopen($px, 'x');
echo $h !== false ? 'X' : 'F';
fclose($h);
unlink($px);
$h = fopen($p2, 'w');
fputcsv($h, ['a', 'b,c', 'd"e', 'x y']);
fputcsv($h, ['1', '', '3']);
fclose($h);
echo json_encode(file($p2)), '|';
$h = fopen($p2, 'r');
while (($row = fgetcsv($h)) !== false) echo json_encode($row), ',';
echo '|';
fclose($h);
$h = fopen($p2, 'r');
$st = fstat($h);
echo $st['size'], '|', (flock($h, LOCK_EX) ? 'L' : 'N'), '|', ftell($h);
fclose($h);
unlink($p);
unlink($p2);
echo "\n";
SRC, "12|12||12|\"hello\\n\",\"world\\n\",|E|4|2|\"heXXo\\nworld\\nmore\"|h|eXXo\n|heXXo\nworld\nmore16|X[\"a,\\\"b,c\\\",\\\"d\\\"\\\"e\\\",\\\"x y\\\"\\n\",\"1,,3\\n\"]|[\"a\",\"b,c\",\"d\\\"e\",\"x y\"],[\"1\",\"\",\"3\"],|26|L|0\n", 0],
    'meta_env' => [<<<'SRC'
<?php
header('X-Test: 1');
echo headers_sent() ? 'S' : 'N', '|H|';
putenv('AOT_T=hello');
echo getenv('AOT_T'), '|';
putenv('AOT_T');
echo var_export(getenv('AOT_T'), true), '|';
echo strlen(getenv('PATH')) > 0 ? 'P' : 'F', '|';
echo is_dir(sys_get_temp_dir()) ? 'D' : 'N', '|';
$cwd = getcwd();
chdir('tests');
echo basename(getcwd()), '|';
chdir($cwd);
echo basename(getcwd()), '|';
echo getmypid() > 0 ? 'P' : 'F', (memory_get_usage() > 0 ? 'M' : 'F'), (memory_get_peak_usage() > 0 ? 'Q' : 'F'), '|';
echo php_sapi_name(), '|', php_uname('s'), '|', phpversion(), '|', phpversion('json'), '|';
echo var_export(http_response_code(), true), '|', (error_reporting() > 0 ? 'R' : 'F'), '|', sleep(0), '|', var_export(usleep(100), true), "\n";
SRC, "N|H|hello|false|P|D|tests|" . basename(getcwd()) . "|PMQ|cli|"
    . ($selftestTarget === 'elf' ? 'Linux' : 'Windows NT')
    . "|7.4.3|7.4.3|false|R|0|NULL\n", 0],
    'dir_glob' => [<<<'SRC'
<?php
$d = 'tests/fixtures/_sd';
@mkdir($d);
file_put_contents($d . '/a.txt', '1');
file_put_contents($d . '/b.php', '2');
file_put_contents($d . '/.hidden', '3');
mkdir($d . '/sub');
echo json_encode(scandir($d)), "\n";
echo json_encode(scandir($d, SCANDIR_SORT_DESCENDING)), "\n";
$none = scandir($d, SCANDIR_SORT_NONE);
sort($none);
echo json_encode($none), "\n";
echo json_encode(glob($d . '/*')), "\n";
echo json_encode(glob($d . '/*.txt')), "\n";
echo json_encode(glob($d . '/.*')), "\n";
echo json_encode(glob($d . '/no*')), "\n";
echo json_encode(glob($d . '/no*', GLOB_NOCHECK)), "\n";
echo json_encode(glob($d . '/*', GLOB_ONLYDIR)), "\n";
$tf = tmpfile();
fwrite($tf, 'abc');
rewind($tf);
echo fread($tf, 3), '|';
fclose($tf);
$tn = tempnam($d, 'pre');
echo (is_file($tn) ? 'Y' : 'N') . (substr(basename($tn), 0, 3) === 'pre' ? 'P' : 'X'), '|';
unlink($tn);
unlink($d . '/a.txt');
unlink($d . '/b.php');
unlink($d . '/.hidden');
rmdir($d . '/sub');
rmdir($d);
echo "\n";
SRC, "[\".\",\"..\",\".hidden\",\"a.txt\",\"b.php\",\"sub\"]\n[\"sub\",\"b.php\",\"a.txt\",\".hidden\",\"..\",\".\"]\n[\".\",\"..\",\".hidden\",\"a.txt\",\"b.php\",\"sub\"]\n[\"tests\\/fixtures\\/_sd\\/a.txt\",\"tests\\/fixtures\\/_sd\\/b.php\",\"tests\\/fixtures\\/_sd\\/sub\"]\n[\"tests\\/fixtures\\/_sd\\/a.txt\"]\n[\"tests\\/fixtures\\/_sd\\/.\",\"tests\\/fixtures\\/_sd\\/..\",\"tests\\/fixtures\\/_sd\\/.hidden\"]\n[]\n[\"tests\\/fixtures\\/_sd\\/no*\"]\n[\"tests\\/fixtures\\/_sd\\/sub\"]\nabc|YP|\n", 0],
    'string_codecs' => [<<<'SRC'
<?php
echo htmlentities("<>&\"'"), "|";
echo htmlentities("café © € &amp;", ENT_QUOTES | ENT_HTML401), "|";
echo htmlentities("café © €", ENT_QUOTES | ENT_HTML5), "|";
echo htmlentities("&amp; &lt; &#38;", ENT_QUOTES, "UTF-8", false), "|";
echo htmlentities("é", 2, "ISO-8859-1"), "|";
echo htmlentities("x'y", ENT_COMPAT), "|";
echo htmlentities("x'y", ENT_QUOTES), "\n";
echo quoted_printable_encode("hello world"), "|", quoted_printable_encode("a=b"), "|", quoted_printable_encode("café"), "|";
$q = quoted_printable_encode(str_repeat("x", 80));
echo strlen($q), "|", json_encode($q), "|";
echo json_encode(quoted_printable_encode("a trailing space \nnext")), "|", json_encode(quoted_printable_encode("a\nb")), "\n";
$p = 0;
echo similar_text("Hello", "World", $p), ":", $p, "|";
similar_text("bafo", "bo", $p2);
echo similar_text("bafo", "bo"), ":", $p2, "|";
echo similar_text("Hello", "Hello"), "|", similar_text("", ""), "\n";
$vec = [["1.0","1.0.0"],["1.0","1.0-alpha"],["1.0","1.0-pl1"],["1.0a","1.0"],["1.0b","1.0a"],["10.0","9.9"],["1.0.0","1.0.0"],["2.0","1.0-dev"],["1.0RC1","1.0rc1"],["1.0foo","1.0bar"],["1.0f","1.0b"],["1.0z","1.0a"],["1.0aa","1.0ab"],["1.0p1","1.0pl1"],["1.0-dev","1.0-alpha"],["1.0-beta","1.0-alpha"],["1.0-RC1","1.0-beta2"],["1.0+1","1.0.1"],["1.0_dev","1.0foo"]];
foreach ($vec as $v) echo version_compare($v[0], $v[1]), ",";
echo "|", version_compare("1.0", "1.0", ">=") ? "T" : "F", version_compare("1.0", "1.1", ">=") ? "T" : "F", "|", idn_to_ascii("example.com"), "|", idn_to_ascii("café.com") === false ? "F" : "X", "\n";
SRC, "&lt;&gt;&amp;&quot;'|caf&eacute; &copy; &euro; &amp;amp;|caf&eacute; &copy; &euro;|&amp; &lt; &#38;|&Atilde;&copy;|x'y|x&#039;y\nhello world|a=3Db|caf=C3=A9|83|\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=\\r\\nxxxxx\"|\"a trailing space =0Anext\"|\"a=0Ab\"\n1:20|2:66.666666666667|5|0\n-1,1,-1,-1,1,1,0,1,0,-1,-1,-1,0,0,-1,1,1,0,1,|TF|example.com|F\n", 0],
    'metaphone_sscanf' => [<<<'SRC'
<?php
$words = ["the","thing","phone","quick","judge","nation","ship","school","psychology","write","xylophone","dumb","thumb","city","giant","yellow","one","eight","laugh","tough","gnaw","know","hour","honest","where","who","what","back","chase","echo","edge","soldier","science","machine","special","watch","father","mother","island","debt","receipt","programming","knight","Schmidt","ghost"];
foreach ($words as $w) echo $w, "=", metaphone($w), " ";
echo "\n";
echo metaphone("programming", 4), "|", metaphone("knight", 2), "|", metaphone(""), "|", metaphone("123"), "\n";
echo json_encode(sscanf("12 abc 3.5", "%d %s %f")), "\n";
$n = sscanf("2024-03-05", "%d-%d-%d", $y, $m, $d);
echo "$n:$y-$m-$d\n";
echo json_encode(sscanf("a=12,b=ff", "a=%d,b=%x")), "\n";
echo json_encode(sscanf("x 42", "%*s %d")), "\n";
echo json_encode(sscanf("0x1A 012 9", "%i %i %i")), "\n";
$r = sscanf("ab 12", "%2s %d", $s1, $i1);
echo "$r:$s1:$i1\n";
echo json_encode(sscanf("A B", "%c %c")), "|", json_encode(sscanf("z", "%c")), "\n";
SRC, "the=0 thing=0NK phone=FN quick=KK judge=JJ nation=NXN ship=XP school=SXL psychology=PSXLJ write=RT xylophone=SLFN dumb=TM thumb=0M city=ST giant=JNT yellow=YL one=ON eight=EFT laugh=LF tough=TF gnaw=N know=N hour=HR honest=HNST where=WR who=W what=WT back=BK chase=XS echo=EX edge=EJ soldier=SLTR science=SNS machine=MXN special=SPXL watch=WX father=F0R mother=M0R island=ISLNT debt=TBT receipt=RSPT programming=PRKRMNK knight=NFT Schmidt=SXMTT ghost=FST \nPRKR|NF||\n[12,\"abc\",3.5]\n3:2024-3-5\n[12,255]\n[42]\n[26,10,9]\n2:ab:12\n[\"A\",\"B\"]|[\"z\"]\n", 0],
    'introspect_datetime' => [<<<'SRC'
<?php
date_default_timezone_set('UTC');
class A { public function one(){} protected function prot(){} private function priv(){} public static function st(){} }
class B extends A { public function two(){} }
var_dump(get_class_methods('B'));
var_dump(class_parents('B'));
interface I1 {} interface I2 extends I1 {} class C implements I2 {}
var_dump(class_implements('C'));
var_dump(get_class_methods('C'));
$o = new B();
var_dump(get_class_methods($o));
$i = spl_object_id($o); $h = spl_object_hash($o);
echo is_int($i) && $i > 0 ? 'I' : 'N', strlen($h), '|';
$o2 = new B();
echo spl_object_id($o2) !== $i ? 'D' : 'S', '|', strlen(spl_object_hash($o2)) === 32 ? 'H' : 'N', '|';
$d = date_create('2024-03-05 10:20:30');
echo date_format($d, 'Y-m-d H:i'), '|', $d->format('Y-m-d'), '|', $d->getTimestamp(), '|';
$d->modify('+2 days');
echo $d->format('Y-m-d'), '|';
$d->setTimestamp(0);
echo $d->format('Y-m-d H:i:s'), "\n";
$d2 = new DateTime('2024-01-01');
echo $d2->format('Y-m-d'), '|', date_create('not a date') === false ? 'F' : 'X', "\n";
$a = 1; $b = 'two'; $c = [3, 4];
echo json_encode(compact('a', 'b')), '|', json_encode(compact(['a', 'c', 'missing'])), "\n";
extract(['x' => 10, 'y' => 'hi']);
echo $x, '|', $y, '|';
extract(['bad-key' => 1, 'z' => 5]);
echo $z, "\n";
$ar1 = [3, 1, 2]; $ar2 = ['c', 'a', 'b'];
array_multisort($ar1, $ar2);
echo json_encode($ar1), '|', json_encode($ar2), "\n";
$ar1 = [2, 1, 2]; $ar2 = ['b', 'z', 'a'];
array_multisort($ar1, SORT_DESC, $ar2, SORT_ASC);
echo json_encode($ar1), '|', json_encode($ar2), "\n";
$names = ['b', 'a', 'c']; $nums = [2, 3, 1];
array_multisort($nums, SORT_NUMERIC, $names, SORT_STRING);
echo json_encode($names), '|', json_encode($nums), "\n";
SRC, "array(3) {\n  [0]=>\n  string(3) \"two\"\n  [1]=>\n  string(3) \"one\"\n  [2]=>\n  string(2) \"st\"\n}\narray(1) {\n  [\"A\"]=>\n  string(1) \"A\"\n}\narray(2) {\n  [\"I2\"]=>\n  string(2) \"I2\"\n  [\"I1\"]=>\n  string(2) \"I1\"\n}\narray(0) {\n}\narray(3) {\n  [0]=>\n  string(3) \"two\"\n  [1]=>\n  string(3) \"one\"\n  [2]=>\n  string(2) \"st\"\n}\nI32|D|H|2024-03-05 10:20|2024-03-05|1709634030|2024-03-07|1970-01-01 00:00:00\n2024-01-01|F\n{\"a\":1,\"b\":\"two\"}|{\"a\":1,\"c\":[3,4]}\n10|hi|5\n[1,2,3]|[\"a\",\"b\",\"c\"]\n[2,2,1]|[\"a\",\"b\",\"z\"]\n[\"c\",\"b\",\"a\"]|[1,2,3]\n", 0],
    'hash_stream_ext' => [<<<'SRC'
<?php
echo implode(',', hash_algos()), "\n";
$c = hash_init('md5');
hash_update($c, 'ab'); hash_update($c, 'c');
echo hash_final($c), '|', hash_final($c) === null ? 'N' : 'X', "\n";
$c = hash_init('sha1', HASH_HMAC, 'secret');
hash_update($c, 'data');
echo hash_final($c), '|', hash_hmac('sha1', 'data', 'secret'), "\n";
$c = hash_init('sha256'); hash_update($c, 'ab'); $d = hash_copy($c);
hash_update($c, 'c'); hash_update($d, 'd');
echo hash_final($c), '|', hash_final($d), "\n";
echo bin2hex(hash_pbkdf2('sha256', 'password', 'salt', 2, 16, true)), '|',
    hash_pbkdf2('sha1', 'p', 's', 3, 20), '|', hash_pbkdf2('sha1', 'p', 's', 3, 3), "\n";
echo bin2hex(hash_hkdf('sha256', 'key', 32, 'info', 'salt')), '|',
    bin2hex(hash_hkdf('sha1', 'key', 10, '', '')), '|', bin2hex(hash_hkdf('sha256', 'key', 40)), "\n";
echo quoted_printable_decode("hello=20world=3D=0Aline=\r\ncont"), '|',
    bin2hex(quoted_printable_decode('=C3=A9')), '|', quoted_printable_decode('a=ZZb'), "\n";
SRC, "md5,sha1,sha256,sha384,sha512,crc32\n900150983cd24fb0d6963f7d28e17f72|N\n9818e3306ba5ac267b5f2679fe4abd37e6cd7b54|9818e3306ba5ac267b5f2679fe4abd37e6cd7b54\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad|a52d159f262b2c6ddb724a61840befc36eb30c88877a4030b65cbe86298449c9\nae4d0c95af6b46d32d0adff928f06dd0|00e3ddfd56f6f49cb033|00e\n9ca0d662557439e3b83365f2da4626d35da195c6d9d1779f09838cf9e408966e|1673780341338b6ebb5c|80c724c4a65d79568fc3606753c192adcc24bc263286767d4410269d8093c3723668b9759f4350c2\nhello world=\nlinecont|c3a9|a=ZZb\n", 0],
    'mb_utf8_funcs' => [<<<'SRC'
<?php
mb_internal_encoding('UTF-8');
$s = 'Héllo 世界 Привет αβγ';
echo mb_internal_encoding(), '|', mb_strlen($s), '|', mb_strlen('abc'), '|',
    bin2hex(mb_substr($s, 1, 5)), '|', mb_substr($s, -3), '|', mb_strpos($s, '世界'), '|',
    mb_strrpos('a世b世c', '世'), '|', mb_strpos($s, 'zz') === false ? 'F' : 'X', "\n";
echo mb_strtolower('HÉLLO ÄÖÜ ΣΟΦΌΣ ПРИВЕТ abc'), '|',
    mb_strtoupper('héllo äöü σοφός привет abc'), '|', mb_strtoupper('ß Œœ ſ'), "\n";
echo implode(',', mb_str_split('a世b')), '|', implode(',', mb_str_split('a世b', 2)), '|',
    mb_substr_count('ababa', 'aba'), '|', mb_substr_count('aaaa', 'aa'), '|',
    mb_substr_count('abc', '') === false ? 'F' : 'X', "\n";
echo mb_check_encoding('abc', 'UTF-8') ? 'T' : 'F', mb_check_encoding("\xff", 'UTF-8') ? 'T' : 'F',
    mb_check_encoding('abc', 'ASCII') ? 'T' : 'F', mb_check_encoding("caf\xe9", 'ISO-8859-1') ? 'T' : 'F', "\n";
echo mb_detect_encoding('hello'), '|', mb_detect_encoding('café'), '|', mb_detect_encoding('世界'), '|',
    mb_detect_encoding('café', ['ISO-8859-1', 'UTF-8']), "\n";
echo mb_convert_case('hello world', MB_CASE_TITLE), '|', mb_convert_case('hello world', MB_CASE_UPPER), '|',
    mb_convert_case('HELLO', MB_CASE_LOWER), '|', mb_convert_case('héllo wörld', MB_CASE_TITLE), "\n";
echo bin2hex(mb_convert_encoding('café', 'ISO-8859-1', 'UTF-8')), '|',
    bin2hex(mb_convert_encoding("caf\xe9", 'UTF-8', 'ISO-8859-1')), '|',
    mb_convert_encoding('café', 'ASCII', 'UTF-8'), '|',
    bin2hex(iconv('UTF-8', 'ISO-8859-1', 'café')), '|', iconv('ISO-8859-1', 'UTF-8', "caf\xe9"), "\n";
echo mb_strlen("\xff\xfe"), '|', mb_substr('abc', 5), '|', mb_substr('abc', -5, 2), '|',
    mb_substr('abc', 0, -1), '|', mb_substr('a世b', 1, 1), "\n";
echo mb_strpos('abcabc', 'bc', 2), '|', mb_strpos('abcabc', 'bc', -3), '|',
    mb_strrpos('abcabc', 'bc', 3), '|', mb_strrpos('abcabc', 'bc', -3), '|',
    mb_stripos('AbCaBc', 'bc'), '|', mb_strripos('AbCaBc', 'bc'), "\n";
SRC, "UTF-8|19|3|c3a96c6c6f20|αβγ|6|3|F\nhéllo äöü σοφός привет abc|HÉLLO ÄÖÜ ΣΟΦΌΣ ПРИВЕТ ABC|SS ŒŒ S\na,世,b|a世,b|1|2|F\nTFTT\nASCII|UTF-8|UTF-8|ISO-8859-1\nHello World|HELLO WORLD|hello|Héllo Wörld\n636166e9|636166c3a9|caf?|636166e9|café\n2||ab|ab|世\n4|4|4|1|1|4\n", 0],
    'ini_parse' => [<<<'SRC'
<?php
$ini = "; comment\n[sec]\na = 1\nb = hello world\nc = \"quoted value\"\nd = true\ne = On\nf = null\ng = 1.5\n[h]\nx = yes\narr[] = 1\narr[] = 2\npath = \"a=b; c\"\nempty =\nneg = -3\n";
echo json_encode(parse_ini_string($ini)), "\n";
echo json_encode(parse_ini_string($ini, true)), "\n";
echo json_encode(parse_ini_string($ini, true, INI_SCANNER_TYPED)), "\n";
echo json_encode(parse_ini_string("a = 1 ; comment\nb = \"x\" ; c\nc = foo;bar\nd = \"a\\\"b\"\ns = 'single'")), "\n";
echo json_encode(parse_ini_string("a.b = 1\na b = 2\nkey[sub] = v\nlist[] = 1\nlist[] = 2")), "\n";
echo json_encode(parse_ini_string("a=1\nbad line\nb=2")), '|', json_encode(parse_ini_string('bad line here')), "\n";
echo json_encode(parse_ini_string("a = true\nb = \"x y\" ; c\n[sec]\nc = 1", true, INI_SCANNER_RAW)), "\n";
foreach (['1.5', '-0.5', '1.5e3', '+2', '012', '.5', '1.', '0.0', '-0', '-3', 'TRUE', 'Yes', 'No', 'OFF', 'NULL', '123456789'] as $v) {
    $r = parse_ini_string('k=' . $v, false, INI_SCANNER_TYPED);
    echo $v, '=>', var_export($r['k'], true), ';';
}
echo "\n";
$f = 'tests/fixtures/_selftest_ini.tmp';
file_put_contents($f, "[x]\nk = v\nn = 42\n");
echo json_encode(parse_ini_file($f, true)), '|', json_encode(parse_ini_file($f)), '|',
    parse_ini_file('tests/fixtures/_no_such_ini.tmp') === false ? 'F' : 'X', "\n";
unlink($f);
SRC, "{\"a\":\"1\",\"b\":\"hello world\",\"c\":\"quoted value\",\"d\":\"1\",\"e\":\"1\",\"f\":\"\",\"g\":\"1.5\",\"x\":\"1\",\"arr\":[\"1\",\"2\"],\"path\":\"a=b; c\",\"empty\":\"\",\"neg\":\"-3\"}\n{\"sec\":{\"a\":\"1\",\"b\":\"hello world\",\"c\":\"quoted value\",\"d\":\"1\",\"e\":\"1\",\"f\":\"\",\"g\":\"1.5\"},\"h\":{\"x\":\"1\",\"arr\":[\"1\",\"2\"],\"path\":\"a=b; c\",\"empty\":\"\",\"neg\":\"-3\"}}\n{\"sec\":{\"a\":1,\"b\":\"hello world\",\"c\":\"quoted value\",\"d\":true,\"e\":true,\"f\":null,\"g\":1.5},\"h\":{\"x\":true,\"arr\":[1,2],\"path\":\"a=b; c\",\"empty\":\"\",\"neg\":-3}}\n{\"a\":\"1\",\"b\":\"x\",\"c\":\"foo\",\"d\":\"a\\\"b\",\"s\":\"single\"}\n{\"a.b\":\"1\",\"a b\":\"2\",\"key\":{\"sub\":\"v\"},\"list\":[\"1\",\"2\"]}\n{\"a\":\"1\",\"b\":\"2\"}|[]\n{\"a\":\"true\",\"b\":\"x y\",\"sec\":{\"c\":\"1\"}}\n1.5=>1.5;-0.5=>'-0.5';1.5e3=>'1.5e3';+2=>'+2';012=>12;.5=>0.5;1.=>1.0;0.0=>0.0;-0=>0;-3=>-3;TRUE=>true;Yes=>true;No=>false;OFF=>false;NULL=>NULL;123456789=>123456789;\n{\"x\":{\"k\":\"v\",\"n\":\"42\"}}|{\"k\":\"v\",\"n\":\"42\"}|F\n", 0],
    'date_parts_strftime' => [<<<'SRC'
<?php
date_default_timezone_set('UTC');
$t = 1700000000;
echo json_encode(getdate($t)), "\n";
echo json_encode(localtime($t)), "\n";
echo json_encode(localtime($t, true)), "\n";
echo strftime('%Y-%m-%d %H:%M:%S', $t), '|',
    gmstrftime('%a %A %b %B %e %j %w %u %I %p %C %D %F %R %T %V %U %W %G %g', $t), '|',
    gmstrftime('%c', $t), '|', gmstrftime('%x %X', $t), '|', gmstrftime('%n%t%%', $t), "\n";
$h1 = hrtime();
$h2 = hrtime(true);
echo is_array($h1) && count($h1) === 2 && is_int($h1[0]) && is_int($h1[1]) ? 'A' : 'X',
    is_int($h2) && $h2 >= 0 ? 'I' : 'X', "\n";
SRC, "{\"seconds\":20,\"minutes\":13,\"hours\":22,\"mday\":14,\"wday\":2,\"mon\":11,\"year\":2023,\"yday\":317,\"weekday\":\"Tuesday\",\"month\":\"November\",\"0\":1700000000}\n[20,13,22,14,10,123,2,317,0]\n{\"tm_sec\":20,\"tm_min\":13,\"tm_hour\":22,\"tm_mday\":14,\"tm_mon\":10,\"tm_year\":123,\"tm_wday\":2,\"tm_yday\":317,\"tm_isdst\":0}\n2023-11-14 22:13:20|Tue Tuesday Nov November 14 318 2 2 10 PM 20 11/14/23 2023-11-14 22:13 22:13:20 46 46 46 2023 23|Tue Nov 14 22:13:20 2023|11/14/23 22:13:20|\n	%\nAI\n", 0],
    'preg_filter_fscanf' => [<<<'SRC'
<?php
echo preg_replace_callback_array(['/a/' => function ($m) { return 'A'; }, '/b/' => function ($m) { return 'B'; }], 'aabbcc'), '|';
echo implode(',', preg_replace_callback_array(['/a/' => function ($m) { return '1'; }], ['aa', 'ba'])), "\n";
echo preg_filter('/a/', 'X', 'abc'), '|', var_export(preg_filter('/z/', 'X', 'abc'), true), '|',
    json_encode(preg_filter('/a/', 'X', ['ab', 'cd', 'ae'])), '|',
    json_encode(preg_filter('/z/', 'X', ['ab', 'cd'])), "\n";
$f = fopen('tests/fixtures/_selftest_fsc.tmp', 'w+');
fwrite($f, "12 abc 3.5\nsecond line\n");
rewind($f);
echo json_encode(fscanf($f, '%d %s %f')), "\n";
rewind($f);
$n = fscanf($f, '%d %s %f', $a, $b, $c);
echo $n, ':', $a, ':', $b, ':', $c, "\n";
echo trim(fgets($f)), "\n";
var_dump(fscanf($f, '%s', $x), $x);
fclose($f);
unlink('tests/fixtures/_selftest_fsc.tmp');
$ctx = stream_context_create(['http' => ['timeout' => 3]]);
echo is_array($ctx) ? 'A' : 'R', '|';
var_dump(extension_loaded('standard'), extension_loaded('nope'), in_array('json', get_loaded_extensions()));
echo count(headers_list()) === 0 ? 'E' : 'X', is_bool(setcookie('a', 'b')) ? 'B' : 'X',
    ignore_user_abort(), connection_status(), is_string(get_include_path()) ? 'S' : 'X', "\n";
SRC, "AABBcc|11,b1\nXbc|NULL|{\"0\":\"Xb\",\"2\":\"Xe\"}|[]\n[12,\"abc\",3.5]\n3:12:abc:3.5\nsecond line\nbool(false)\nNULL\nA|bool(true)\nbool(false)\nbool(true)\nEB00S\n", 0],
    'ob_buffering' => [<<<'SRC'
<?php
echo 'L', ob_get_level(), '|';
var_dump(ob_get_contents(), ob_get_clean(), ob_end_clean());
ob_start();
echo 'a', 12, 1.5, true ? 'T' : 'F';
echo 'B';
echo '|len=', ob_get_length(), '|lvl=', ob_get_level();
$s = ob_get_contents();
echo '|peek=', $s;
$r = ob_get_clean();
echo '|clean=', $r, '|lvl2=', ob_get_level(), "\n";
ob_start(); echo 'o1;'; ob_start(); echo 'in'; $in = ob_get_clean(); echo 'got[', $in, ']'; echo 'o2;'; ob_end_flush(); echo "|end\n";
ob_start(); echo 'x'; ob_start(); echo 'y'; ob_flush(); echo 'z'; $all = ob_get_clean(); echo 'all=[', $all, ']|lvl=', ob_get_level(), "\n";
ob_start(); var_dump(1, 's'); $d = ob_get_clean(); echo 'dump=[', trim($d), "]\n";
ob_start(); printf('%s:%d', 'n', 7); echo '|', htmlspecialchars('<a>'); $h = ob_get_clean(); echo 'fmt=[', $h, "]\n";
ob_start(); echo 'drop'; ob_clean(); echo 'keep'; echo '|', ob_get_contents(), '|'; $z = ob_end_clean(); echo $z ? 'T' : 'F', "\n";
ob_start(); echo 'A'; ob_start(); echo 'B'; echo ob_get_level(); ob_end_clean(); echo 'C', ob_get_level(); $q = ob_get_clean(); echo '|q=', $q, "\n";
$st = ob_get_status(); echo isset($st['name']) ? 'S' : 'N', '|';
ob_start(); echo 'tail-buffered';
SRC, "L0|bool(false)\nbool(false)\nbool(false)\n|clean=a121.5TB|len=13|lvl=1|peek=a121.5TB|len=13|lvl=1|lvl2=0\no1;got[in]o2;|end\nxyall=[z]|lvl=1\ndump=[int(1)\nstring(1) \"s\"]\nfmt=[n:7|&lt;a&gt;]\nT\n|q=AC2\nS|tail-buffered", 0],
    'ob_exit_flush' => [<<<'SRC'
<?php
ob_start();
echo 'bye';
exit(7);
SRC, "bye", 7],
    'file_meta_funcs' => [<<<'SRC'
<?php
$d = 'tests/fixtures/_selftest_fsm_dir'; $f = $d . '/a.txt'; $g = $d . '/b.txt';
@mkdir($d);
file_put_contents($f, 'hello'); file_put_contents($g, 'world');
echo is_dir($d) ? 'D' : 'X', is_file($f) ? 'F' : 'X', filetype($f), '|', filetype($d), '|', is_link($f) ? 'L' : 'N', "\n";
echo (fileperms($f) & 0170000) === 0100000 ? 'P' : 'X', '|',
     is_int(filemtime($f)) && filemtime($f) > 1600000000 ? 'M' : 'X', '|',
     is_int(fileowner($f)) ? 'O' : 'X', '|', is_int(filegroup($f)) ? 'G' : 'X', "\n";
echo 'RW', '|';
chmod($f, 0444);
echo 'RX', '|';
chmod($f, 0644);
echo is_writable($f) ? 'W' : 'X', '|', is_float(disk_free_space($d)) && disk_free_space($d) > 0 ? 'S' : 'X', '|',
    is_int(umask(0022)) ? 'U' : 'X', '|', disk_free_space($d) > 0 ? 'Q' : 'X', "\n";
echo var_export(filemtime('tests/fixtures/_nope_fsm_xyz'), true), '|', var_export(filetype('tests/fixtures/_nope_fsm_xyz'), true),
    '|', var_export(fileperms('tests/fixtures/_nope_fsm_xyz'), true), '|', var_export(fileowner('tests/fixtures/_nope_fsm_xyz'), true), "\n";
echo filetype($g), '|', filesize($f), '|', file_get_contents($f), "\n";
var_dump(is_bool(chown($f, 0)));
unlink($f); unlink($g); rmdir($d);
SRC, "DFfile|dir|N\nP|M|O|G\nRW|RX|W|S|U|Q\nfalse|false|false|false\nfile|5|hello\nbool(true)\n", 0],
    'iconv_locale_ext' => [<<<'SRC'
<?php
echo iconv_strlen('café'), '|', var_export(iconv_strlen("caf\xe9"), true), '|', iconv_strlen('abc', 'ASCII'), '|',
    iconv_substr('café世界', 2, 2), '|', iconv_substr('café', -2), '|', iconv_strpos('a世b世c', '世'), '|', iconv_strrpos('a世b世c', '世'), "\n";
echo setlocale(LC_ALL, 'C'), '|', setlocale(LC_ALL, 0), '|', var_export(setlocale(LC_ALL, 'xx_YY'), true), '|',
    count(localeconv()), '|', localeconv()['decimal_point'], '|', localeconv()['int_frac_digits'], '|', nl_langinfo(14), "\n";
echo money_format('%i', 12.5), '|', money_format('%.2n', 3), "\n";
$ext = get_extension_funcs('json'); echo is_array($ext) ? implode(',', $ext) : 'X', '|';
var_dump(get_extension_funcs('nope'), in_array('strlen', get_extension_funcs('core')));
echo json_encode(debug_backtrace()), '|', posix_getpid() > 0 ? 'P' : 'X', '|', var_export(pcntl_fork(), true), '|', posix_kill(1, 9) ? 'T' : 'F', "\n";
echo LC_ALL !== null ? 'L' : 'X', '|', is_string(PASSWORD_DEFAULT) ? 'P' : 'X', '|', PASSWORD_BCRYPT_DEFAULT_COST, '|', OPENSSL_RAW_DATA, "\n";
SRC, "4|false|3|fé|fé|1|3\nC|C|false|18|.|127|UTF-8\n12.50|3.00\njson_encode,json_decode,json_last_error,json_last_error_msg|bool(false)\nbool(true)\n[]|P|-1|F\nL|P|10|1\n", 0],
    'password_uuid_ext' => [<<<'SRC'
<?php
$h = password_hash('secret', PASSWORD_BCRYPT, ['cost' => 4, 'salt' => 'fixed-salt-123456']);
echo strpos($h, '$aotpbkdf2$sha256$4000$') === 0 ? 'H' : 'X', '|',
    password_verify('secret', $h) ? 'V' : 'X', password_verify('bad', $h) ? 'V' : 'X', '|',
    password_needs_rehash($h, PASSWORD_DEFAULT, ['cost' => 4]) ? 'R' : 'N',
    password_needs_rehash($h, PASSWORD_DEFAULT, ['cost' => 5]) ? 'R' : 'N', '|',
    password_get_info($h)['algoName'], '|', implode(',', password_algos()), "\n";
$u = uuid_create();
echo uuid_is_valid($u) ? 'V' : 'X', strlen($u), $u[8], $u[13], $u[18], $u[23], $u[14], '|',
    uuid_is_valid('not-a-uuid') ? 'T' : 'F', '|', uuid_compare($u, strtoupper($u)), '|', uuid_compare($u, $u), "\n";
echo is_string(uuid_create()) ? 'S' : 'X', "\n";
echo var_export(password_verify('secret', 'not-a-hash'), true), '|', password_get_info('x')['algoName'], "\n";
SRC, "H|VX|NR|aot-pbkdf2-sha256|2y,argon2i,argon2id\nV36----4|F|0|0\nS\nfalse|unknown\n", 0],
    'strip_highlight' => [<<<'SRC'
<?php
$code = "<?php\n// comment\n/* block */\nfunction f(\$a) {\n    \$x = 1;   // tail\n    return \$a + \$x;  // ret\n}\necho f(2);\n";
$f = 'tests/fixtures/_selftest_hl.tmp';
file_put_contents($f, $code);
echo php_strip_whitespace($f), "\n---\n";
echo highlight_string($code, true), "\n---\n";
echo highlight_string("<?php echo 'hi' . \"x\"; // c\n?>tail", true), "\n";
echo highlight_file($f, true) === highlight_string($code, true) ? 'HF' : 'HX', "\n";
unlink($f);
SRC, "<?php\n function f(\$a) { \$x = 1; return \$a + \$x; } echo f(2); \n---\n<code><span style=\"color: #000000\">\n<span style=\"color: #0000BB\">&lt;?php<br /></span><span style=\"color: #FF8000\">//&nbsp;comment<br />/*&nbsp;block&nbsp;*/<br /></span><span style=\"color: #007700\">function&nbsp;</span><span style=\"color: #0000BB\">f</span><span style=\"color: #007700\">(</span><span style=\"color: #0000BB\">\$a</span><span style=\"color: #007700\">)&nbsp;{<br />&nbsp;&nbsp;&nbsp;&nbsp;</span><span style=\"color: #0000BB\">\$x&nbsp;</span><span style=\"color: #007700\">=&nbsp;</span><span style=\"color: #0000BB\">1</span><span style=\"color: #007700\">;&nbsp;&nbsp;&nbsp;</span><span style=\"color: #FF8000\">//&nbsp;tail<br />&nbsp;&nbsp;&nbsp;&nbsp;</span><span style=\"color: #007700\">return&nbsp;</span><span style=\"color: #0000BB\">\$a&nbsp;</span><span style=\"color: #007700\">+&nbsp;</span><span style=\"color: #0000BB\">\$x</span><span style=\"color: #007700\">;&nbsp;&nbsp;</span><span style=\"color: #FF8000\">//&nbsp;ret<br /></span><span style=\"color: #007700\">}<br />echo&nbsp;</span><span style=\"color: #0000BB\">f</span><span style=\"color: #007700\">(</span><span style=\"color: #0000BB\">2</span><span style=\"color: #007700\">);<br /></span>\n</span>\n</code>\n---\n<code><span style=\"color: #000000\">\n<span style=\"color: #0000BB\">&lt;?php&nbsp;</span><span style=\"color: #007700\">echo&nbsp;</span><span style=\"color: #DD0000\">'hi'&nbsp;</span><span style=\"color: #007700\">.&nbsp;</span><span style=\"color: #DD0000\">\"x\"</span><span style=\"color: #007700\">;&nbsp;</span><span style=\"color: #FF8000\">//&nbsp;c<br /></span><span style=\"color: #0000BB\">?&gt;</span>tail</span>\n</code>\nHF\n", 0],
    'fsockopen_refused' => [<<<'SRC'
<?php
$f = @fsockopen('127.0.0.1', 1, $no, $ns, 0.05);
var_dump($f, is_int($no), $ns !== '');
$g = @stream_socket_client('tcp://127.0.0.1:1', $no2, $ns2, 0.05);
var_dump($g, is_int($no2), $ns2 !== '');
$b = @fsockopen('', 0, $e3, $s3, 0.05);
var_dump($b, is_int($e3), is_string($s3));
$p = @pfsockopen('', 0, $e4, $s4, 0.05);
var_dump($p, is_int($e4), is_string($s4));
SRC, "bool(false)\nbool(true)\nbool(true)\nbool(false)\nbool(true)\nbool(true)\nbool(false)\nbool(true)\nbool(true)\nbool(false)\nbool(true)\nbool(true)\n", 0],
    'get_defined_vars_fn' => [<<<'SRC'
<?php
function fdv($a, $b = 2) {
    $c = 3;
    $v = get_defined_vars();
    return json_encode($v);
}
function fdv2() {
    $x = 1;
    $y = get_defined_vars();
    return json_encode($y);
}
$z = fdv(1);
echo $z, "\n", fdv2(), "\n";
SRC, "{\"a\":1,\"b\":2,\"c\":3}\n{\"x\":1}\n", 0],
    'string_offsets' => [<<<'SRC'
<?php
$s = 'abcdef';
echo $s[1], '|', $s[-1], '|', $s[-6], '|', var_export($s[99] ?? 'N', true), '|',
    isset($s[2]) ? 'T' : 'F', isset($s[99]) ? 'T' : 'F', isset($s[-1]) ? 'T' : 'F', "\n";
$s[1] = 'XY';
echo $s, "\n";
$s[10] = 'Z';
echo '[', $s, ']', strlen($s), "\n";
$s2 = 'abc';
$s2[-1] = 'Z';
echo $s2, "\n";
$t = $s2;
$s2[0] = 'A';
echo $t, '|', $s2, "\n";
$s6 = 'abcdef';
$s6[1] = 5;
$s6[2] = 1.9;
$s6[3] = true;
echo $s6, "\n";
// Empty coercion is a no-op too; exercise the early return after conversion.
$s6[4] = '';
echo $s6, "\n";
$s7 = 'abc';
$s7['1'] = 'X';
echo $s7, "\n";
$arr = ['k' => 'hello'];
$arr['k'][0] = 'H';
$arr['k'][7] = '!';
echo $arr['k'], '|', strlen($arr['k']), "\n";
class Box { public $s = 'world'; }
$b = new Box();
$b->s[0] = 'W';
echo $b->s, "\n";
$s9 = 'abc';
$s9[1] ??= 'Z';
$s9[5] ??= 'Q';
echo $s9, "\n";
$s10 = 'xy';
echo var_export($s10[0] ?? 'no', true), '|', var_export($s10[-2] ?? 'no', true),
    '|', var_export($s10[2] ?? 'no', true), '|', var_export($s10[-3] ?? 'no', true), "\n";
// Negative offsets beyond the beginning return unchanged after value coercion.
// Repeated float conversions exercise the temporary-string cleanup path.
$s11 = 'x';
for ($i = 0; $i < 128; $i++) $s11[-2] = 1.5;
echo $s11, "\n";
SRC, "b|f|a|'N'|TFT\naXcdef\n[aXcdef    Z]11\nabZ\nabZ|AbZ\na511ef\na511ef\naXc\nHello  !|8\nWorld\nabc  Q\n'x'|'x'|'no'|'no'\nx\n", 0],
    'string_offset_cow_lifecycle' => [<<<'SRC'
<?php
function mutate_shared_offset(string $value, int $rounds): string {
    $copy = $value;
    for ($i = 0; $i < $rounds; $i++) {
        $copy[6] = chr(ord($copy[6]) ^ 1);
    }
    return $copy;
}
$original = '0123456789abcdef';
$first = $original;
$second = $first;
$first[6] = chr(ord($first[6]) ^ 1);
$second[6] = chr(ord($second[6]) ^ 1);
$third = mutate_shared_offset($original, 1);
$thirdCopy = $third;
unset($third);
$fourth = mutate_shared_offset($original, 2);
$copies = [$original, $original, $original];
$copies[0][6] = 'A';
$copies[1][6] = 'B';
$firstCopy = $first;
unset($first);
unset($second, $fourth);
echo $original, '|', $firstCopy, '|', $thirdCopy, '|', $copies[0], '|', $copies[1], '|', $copies[2], '|',
    mutate_shared_offset($original, 1), '|', mutate_shared_offset($original, 2), "\n";
SRC, "0123456789abcdef|0123457789abcdef|0123457789abcdef|012345A789abcdef|012345B789abcdef|0123456789abcdef|0123457789abcdef|0123456789abcdef\n", 0],
    'string_offset_numeric_string_reads' => [<<<'SRC'
<?php
$s = 'abcdef';
echo $s['1'], '|', $s['-1'], '|', isset($s['1']) ? 'T' : 'F', '|',
    isset($s['-1']) ? 'T' : 'F', '|', isset($s['99']) ? 'T' : 'F', '|',
    var_export($s['99'] ?? 'N', true), "\n";
$wrappedPositive = '18446744073709551617';
$tagOverflowNegative = '-9223372036854775808';
echo isset($s[$wrappedPositive]) ? 'T' : 'F', '|',
    var_export($s[$wrappedPositive] ?? 'N', true), '|',
    isset($s[$tagOverflowNegative]) ? 'T' : 'F', '|',
    var_export($s[$tagOverflowNegative] ?? 'N', true), "\n";
SRC, "b|f|T|T|F|'N'\nF|'N'|F|'N'\n", 0],
    'string_offset_allocation_failure_is_safe' => [<<<'SRC'
<?php
$s = 'x';
$s[4611686018427387903] = 1.5;
echo $s, "\\n";
SRC, "x\\n", 0],
    'round_modes' => [<<<'SRC'
<?php
$vals = [2.5, 1.5, -2.5, -1.5, 3.5, -3.5, 2.45, 2.55, 0.5, -0.5, 0.4, -0.4, 10.5, 11.5, -10.5, 1234.5678, 2.675];
foreach ([PHP_ROUND_HALF_UP, PHP_ROUND_HALF_DOWN, PHP_ROUND_HALF_EVEN, PHP_ROUND_HALF_ODD] as $m) {
    $o = $m . ': ';
    foreach ($vals as $v) $o .= round($v, 0, $m) . ',';
    echo $o, "\n";
    $o = 'p1 ' . $m . ': ';
    foreach ([1.45, 1.55, 1.25, -1.45, 1.345, 1.355, 0.285, 2.675] as $v) $o .= round($v, 1, $m) . ',';
    echo $o, "\n";
    $o = 'p2 ' . $m . ': ';
    foreach ([1.005, 1.015, 0.125, -0.125, 2.675] as $v) $o .= round($v, 2, $m) . ',';
    echo $o, "\n";
    $o = 'neg ' . $m . ': ';
    foreach ([1234.5678, 1250, 1350, -1250, -1350, 15] as $v) $o .= round($v, -2, $m) . ',';
    echo $o, "\n";
}
echo round(2.5), '|', round(2.5, 0), '|', round(1.5, 1), '|', gettype(round(2.5)),
    '|', round(5.5, 0, 99), '|', round(NAN), '|', round(INF), '|', round(-INF), "\n";
SRC, "1: 3,2,-3,-2,4,-4,2,3,1,-1,0,-0,11,12,-11,1235,3,\np1 1: 1.5,1.6,1.3,-1.5,1.3,1.4,0.3,2.7,\np2 1: 1.01,1.02,0.13,-0.13,2.68,\nneg 1: 1200,1300,1400,-1300,-1400,0,\n2: 2,1,-2,-1,3,-3,2,3,0,0,0,-0,10,11,-10,1235,3,\np1 2: 1.4,1.5,1.2,-1.4,1.3,1.4,0.3,2.7,\np2 2: 1,1.01,0.12,-0.12,2.67,\nneg 2: 1200,1200,1300,-1200,-1300,0,\n3: 2,2,-2,-2,4,-4,2,3,0,0,0,-0,10,12,-10,1235,3,\np1 3: 1.4,1.6,1.2,-1.4,1.3,1.4,0.3,2.7,\np2 3: 1,1.02,0.12,-0.12,2.68,\nneg 3: 1200,1200,1400,-1200,-1400,0,\n4: 3,1,-3,-1,3,-3,2,3,1,-1,0,-0,11,11,-11,1235,3,\np1 4: 1.5,1.5,1.3,-1.5,1.3,1.4,0.3,2.7,\np2 4: 1.01,1.01,0.13,-0.13,2.67,\nneg 4: 1200,1300,1300,-1300,-1300,0,\n3|3|1.5|double|6|NAN|INF|-INF\n", 0],
    'count_uu_unix' => [<<<'SRC'
<?php
$a = [1, [2, 3], ['x' => [4, 5, [6]]], [], -9];
echo count($a), '|', count($a, COUNT_NORMAL), '|', count($a, COUNT_RECURSIVE), "\n";
echo count([] , COUNT_RECURSIVE), '|', count([1, []], COUNT_RECURSIVE), '|', count([1, [2, [3]]], COUNT_RECURSIVE), '|';
echo COUNT_NORMAL, '|', COUNT_RECURSIVE, "\n";
class MC implements Countable { public $arr = [1, [2, 3]]; public function count(): int { return 7; } }
$o = new MC();
echo count($o), '|', count($o, COUNT_RECURSIVE), "\n";
$ref = [1, 2];
$b = [&$ref, 3];
echo count($b, COUNT_RECURSIVE), "\n";
foreach ([0, 1, 2, 4, 5, 44, 45, 46, 90, 100] as $n) {
    $s = str_repeat('A', $n);
    echo $n, ':', bin2hex(convert_uuencode($s)), ':', convert_uudecode(convert_uuencode($s)) === $s ? 'Y' : 'N', "\n";
}
$raw = "The quick brown fox jumps over the lazy dog \x00\x01\xff";
echo bin2hex(convert_uuencode($raw)), '|', convert_uudecode(convert_uuencode($raw)) === $raw ? 'Y' : 'N', "\n";
var_dump(convert_uuencode(''));
echo json_encode(convert_uudecode("`\n")), '|', var_export(convert_uudecode(" \n"), true), "\n";
$f = 'tests/fixtures/_bt1.txt';
$h = fopen($f, 'w+');
fwrite($h, 'abcdefghij');
echo ftell($h), '|';
var_dump(ftruncate($h, 4), ftell($h), file_get_contents($f));
var_dump(ftruncate($h, 7), ftell($h), file_get_contents($f), strlen(file_get_contents($f)));
rewind($h);
echo fread($h, 100), "\n";
fclose($h);
unlink($f);
$args = ["a b'c\"d\$e", '', 'x%y', 'plain'];
foreach ($args as $v) echo escapeshellarg($v), '|';
echo "\n";
$cmds = ['echo a; b && c|d`e$f\\g"h\'i', '', 'a#b?c~d<e>f^g(h)[i]{j}k' . "\n" . 'l'];
foreach ($cmds as $v) echo escapeshellcmd($v), '|';
echo "\n";
echo implode(',', filter_list()), "\n";
foreach (['int','boolean','float','validate_regexp','validate_domain','validate_url','validate_email','validate_ip','validate_mac','string','stripped','encoded','special_chars','full_special_chars','unsafe_raw','email','url','number_int','number_float','magic_quotes','add_slashes','callback','nope'] as $nm) echo $nm, '=', var_export(filter_id($nm), true), ';';
echo "\n";
SRC, "5|5|12\n0|2|5|0|1\n7|7\n4\n0::N\n1:21303060600a600a:Y\n2:22303424600a600a:Y\n4:2430342521303060600a600a:Y\n5:2530342521303424600a600a:Y\n44:4c3034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303424600a600a:Y\n45:4d3034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303425210a600a:Y\n46:4d3034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303425210a21303060600a600a:Y\n90:4d3034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303425210a4d3034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303425210a600a:Y\n100:4d3034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303425210a4d3034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303425213034252130342521303425210a2a303425213034252130342521303060600a600a:Y\n4d35264145282725553a362d4b282629523b573d4e2826394f3e22214a3d3655503c52214f3d463552282731483932214c383749592826314f395260600a22603f5c600a600a|Y\nbool(false)\n\"\"|''\n10|bool(true)\nint(10)\nstring(4) \"abcd\"\nbool(true)\nint(10)\nstring(7) \"abcd\0\0\0\"\nint(7)\nabcd\0\0\0\n\"a b'c d\$e\"|\"\"|\"x y\"|\"plain\"|\necho a^; b ^&^& c^|d^`e^\$f^\\g^\"h^'i||a^#b^?c^~d^<e^>f^^g^(h^)^[i^]^{j^}k^\nl|\nint,boolean,float,validate_regexp,validate_domain,validate_url,validate_email,validate_ip,validate_mac,string,stripped,encoded,special_chars,full_special_chars,unsafe_raw,email,url,number_int,number_float,magic_quotes,add_slashes,callback\nint=257;boolean=258;float=259;validate_regexp=272;validate_domain=277;validate_url=273;validate_email=274;validate_ip=275;validate_mac=276;string=513;stripped=513;encoded=514;special_chars=515;full_special_chars=522;unsafe_raw=516;email=517;url=518;number_int=519;number_float=520;magic_quotes=521;add_slashes=523;callback=1024;nope=false;\n", 0],
    'fstouch_opendir' => [<<<'SRC'
<?php
$d = 'tests/fixtures/_bt2_dir';
@mkdir($d);
foreach (['b.txt', 'a.txt', 'c.dat'] as $n) file_put_contents($d . '/' . $n, $n);
$f = $d . '/a.txt';
var_dump(touch($f, 1700000000));
echo filemtime($f), '|', fileatime($f), '|', (filectime($f) > 1600000000 ? 'T' : 'F'), '|',
    is_int(filemtime($f)) ? 'I' : 'X', '|', is_int(fileatime($f)) ? 'I' : 'X', "\n";
var_dump(touch($f, 1650000000, 1600000000));
clearstatcache();
echo filemtime($f), '|', fileatime($f), "\n";
$h = opendir($d);
$list = [];
while (($e = readdir($h)) !== false) $list[] = $e;
sort($list);
echo implode(',', $list), "\n";
var_dump(rewinddir($h));
sort($list);
echo count($list), '|';
$first = readdir($h);
echo $first, '|';
var_dump(closedir($h));
var_dump(@readdir($h));
echo is_float(disk_total_space($d)) ? 'F' : 'X', '|', disk_total_space($d) > 0 ? 'P' : 'X', '|',
    disk_total_space($d) >= disk_free_space($d) ? 'G' : 'X', '|', var_export(disk_total_space('tests/fixtures/_nope_dir_xyz'), true), "\n";
var_dump(clearstatcache(), clearstatcache(true, $f));
foreach (glob($d . '/*') as $g) @unlink($g);
@rmdir($d);
SRC, "bool(true)\n1700000000|1700000000|T|I|I\nbool(true)\n1650000000|1600000000\n.,..,a.txt,b.txt,c.dat\nNULL\n5|.|NULL\nbool(false)\nF|P|G|false\nNULL\nNULL\n", 0],
    'iscallable_array' => [<<<'SRC'
<?php
class A {
    public function pub() {}
    protected function prot() {}
    private function priv() {}
    public static function st() {}
}
class B {
    public function pub() {}
    public function __call($n, $a) {}
    public static function __callStatic($n, $a) {}
}
class C {
    private function priv() {}
    public static function __callStatic($n, $a) {}
}
interface I { public function iface(); }
class D implements I { public function iface() {} }
echo is_callable(['A', 'pub']) ? 'T' : 'F', is_callable(['A', 'st']) ? 'T' : 'F',
    is_callable(['A', 'prot']) ? 'T' : 'F', is_callable(['A', 'priv']) ? 'T' : 'F',
    is_callable(['A', 'missing']) ? 'T' : 'F', "\n";
echo is_callable(['B', 'missing']) ? 'T' : 'F', is_callable(['B', 'pub']) ? 'T' : 'F',
    is_callable(['C', 'missing']) ? 'T' : 'F', is_callable(['C', 'priv']) ? 'T' : 'F',
    is_callable(['NoSuch', 'm']) ? 'T' : 'F', is_callable(['D', 'iface']) ? 'T' : 'F', "\n";
$oa = new A();
$ob = new B();
echo is_callable([$oa, 'pub']) ? 'T' : 'F', is_callable([$oa, 'prot']) ? 'T' : 'F',
    is_callable([$oa, 'priv']) ? 'T' : 'F', is_callable([$oa, 'st']) ? 'T' : 'F',
    is_callable([$oa, 'missing']) ? 'T' : 'F', "\n";
echo is_callable([$ob, 'missing']) ? 'T' : 'F', is_callable([$ob, 'pub']) ? 'T' : 'F',
    is_callable([new D(), 'iface']) ? 'T' : 'F', "\n";
echo is_callable(['NoSuch', 'm'], true) ? 'T' : 'F', is_callable([1, 2], true) ? 'T' : 'F',
    is_callable(['A', 'priv'], true) ? 'T' : 'F', is_callable([$oa, 'priv'], true) ? 'T' : 'F',
    is_callable(['A', 1]) ? 'T' : 'F', is_callable(['A']) ? 'T' : 'F', "\n";
SRC, "TTFFF\nTTTTFT\nTFFTF\nTTT\nTFTTFF\n", 0],
    'global_vars' => [<<<'SRC'
<?php
$g = 10;
function bump() {
    global $g;
    $g = $g + 5;
    return $g;
}
function setg($v) {
    global $g;
    $g = $v;
}
function readg() {
    global $g;
    return $g;
}
echo bump(), '|', $g, "|\n";
echo readg(), '|';
setg(100);
echo $g, '|', readg(), "\n";
$h = 'hello';
function useh() { global $h; $h = $h . ' world'; return strlen($h); }
echo useh(), '|', $h, "\n";
class K {
    public function m() { global $g; $g = $g * 2; return $g; }
    public static function s() { global $g; return $g + 1; }
}
$k = new K();
echo $k->m(), '|', K::s(), '|', $g, "\n";
function localonly($g) { return $g + 1; }
echo localonly(5), '|', $g, "\n";
$u = 1;
function multi() { global $u, $newv; $u = 2; $newv = 3; }
multi();
echo $u, '|', $newv, "\n";
$arr = ['a' => 1];
function addto() {
    global $arr;
    $arr['b'] = 2;
    $arr[] = 3;
    return count($arr);
}
echo addto(), '|', json_encode($arr), "\n";
$cnt = 0;
function inc() { global $cnt; $cnt++; }
inc(); inc(); inc();
echo $cnt, "\n";
function closureg() {
    return function() { global $cnt; $cnt = $cnt + 10; return $cnt; };
}
$f = closureg();
echo $f(), '|', $cnt, "\n";
function setref() {
    global $cnt;
    $r = &$cnt;
    $r = 99;
    echo "in:", $cnt, '|', $r, "\n";
}
setref();
echo "out:", $cnt, "\n";
class O { public $x = 1; }
$obj = new O();
function mut() { global $obj; $obj->x = 5; }
mut();
echo "obj:", $obj->x, "\n";
SRC, "15|15|\n15|100|100\n11|hello world\n200|201|200\n6|200\n2|3\n3|{\"a\":1,\"b\":2,\"0\":3}\n3\n13|13\nin:99|99\nout:99\nobj:5\n", 0],
    'globals_superglobal' => [<<<'SRC'
<?php
$g = 1;
$arr = ['a' => 1];
function f() {
    $GLOBALS['g'] = 5;
    $GLOBALS['h'] = 7;
    $GLOBALS['arr']['b'] = 2;
    $GLOBALS['list'][] = 9;
    $GLOBALS['list'][] = 10;
}
f();
echo $g, '|', $h, '|', json_encode($arr), '|', json_encode($list), "\n";
function localg() {
    $g = 100;
    $GLOBALS['g'] += 1;
    return $g;
}
echo localg(), '|', $g, "\n";
function refg() {
    $r = &$GLOBALS['g'];
    $r = 42;
}
refg();
echo $g, "\n";
echo isset($GLOBALS['g']) ? 'T' : 'F', isset($GLOBALS['nope']) ? 'T' : 'F', '|';
var_dump($GLOBALS['missing'] ?? 'D');
$GLOBALS['created'] = 'yes';
echo $created, "\n";
function closureglob() {
    return function() { return $GLOBALS['g'] + 1; };
}
$cg = closureglob();
echo $cg(), "\n";
$GLOBALS['arr'] = ['z' => 9];
echo json_encode($arr), "\n";
SRC, "5|7|{\"a\":1,\"b\":2}|[9,10]\n100|6\n42\nTF|string(1) \"D\"\nyes\n43\n{\"z\":9}\n", 0],
    'globals_array_ops' => [<<<'SRC'
<?php
$a = 1;
$b = 'x';
$known = ['a', 'b'];
$keys = array_keys($GLOBALS);
echo implode(',', array_values(array_intersect($keys, $known))), "\n";
$seen = [];
foreach ($GLOBALS as $k => $v) {
    if (in_array($k, $known, true)) $seen[] = $k . '=' . $v;
}
echo implode(';', $seen), "\n";
$c = $GLOBALS;
$c['a'] = 9;
echo $a, '|', $c['b'], "\n";
$GLOBALS['b'] = 'y';
echo $b, "\n";
function showglobals() {
    $known = ['a', 'b'];
    $out = [];
    foreach ($GLOBALS as $k => $v) {
        if (in_array($k, $known, true)) $out[] = $k . '=' . $v;
    }
    return implode(';', $out);
}
echo showglobals(), "\n";
$GLOBALS['z'] = 42;
echo showglobals(), "\n";
echo implode(',', array_values(array_intersect(array_keys($GLOBALS), ['a', 'b', 'z']))), "\n";
echo is_array($GLOBALS) ? 'A' : 'X', '|', count($GLOBALS) >= 3 ? 'C' : 'X', '|', isset($GLOBALS['a']) ? 'T' : 'F', "\n";
$last = '';
foreach ($GLOBALS as $k => $v) { if ($k === 'z') $last = $v; }
echo 'last=', $last, "\n";
$vals = [];
foreach ($GLOBALS as $k => $v) {
    if ($k === 'z') $vals[] = $v;
}
echo implode(',', $vals), "\n";
SRC, "a,b\na=1;b=x\n9|x\ny\na=9;b=y\na=9;b=y\na,b,z\nA|C|T\nlast=42\n42\n", 0],
    'globals_foreach_ref' => [<<<'SRC'
<?php
$a = 1;
$b = 2;
foreach ($GLOBALS as $k => $v) {
    if ($k === 'a') $v = 7;
}
echo $a, "\n";
foreach ($GLOBALS as $k => &$v) {
    if ($k === 'a') $v = 8;
}
unset($v);
echo $a, "\n";
function setall() {
    foreach ($GLOBALS as $k => &$v) {
        if ($k === 'b') $v = 20;
    }
    unset($v);
}
setall();
echo $b, "\n";
$keys = [];
foreach ($GLOBALS as $k => $v) {
    if ($k === 'a' || $k === 'b') $keys[] = $k;
}
echo implode(',', $keys), "\n";
SRC, "1\n8\n20\na,b\n", 0],
    'iterator_class_introspect' => [<<<'SRC'
<?php
function gen() { yield 'a' => 1; yield 'b' => 2; yield 3; }
class NumIt implements Iterator {
    private $i = 0;
    private $d;
    public function __construct($d) { $this->d = $d; }
    public function current() { return $this->d[$this->i]; }
    public function key() { return $this->i; }
    public function next() { $this->i++; }
    public function rewind() { $this->i = 0; }
    public function valid() { return $this->i < count($this->d); }
}
echo json_encode(iterator_to_array(gen())), '|', json_encode(iterator_to_array(gen(), false)), "\n";
echo json_encode(iterator_to_array(new NumIt([5, 6, 7]))), '|', json_encode(iterator_to_array(new NumIt([5, 6, 7]), false)), "\n";
echo iterator_count(gen()), '|', iterator_count(new NumIt([1, 2, 3, 4])), "\n";
$cb = function () { static $i = 0; $i++; return $i < 3; };
echo iterator_apply(gen(), $cb), "\n";
function addone($x) { echo $x, ','; return true; }
echo iterator_apply(new NumIt([1, 2]), 'addone', [9]), "\n";
echo iterator_apply(new NumIt([1, 2]), function () { return false; }), "\n";
trait T1 { public function a() {} }
trait T2 { use T1; public function b() {} }
class P { use T2; }
class C extends P { use T1; private function priv() {} }
class U { use T1, T2; }
var_dump(class_uses('C'), class_uses('P'), class_uses('T2'), class_uses('U'), @class_uses('NoSuch'));
var_dump(class_uses(new C()), class_uses('C', false));
class Base {
    public static function who() { return get_called_class(); }
    public function inst() { return get_called_class(); }
    public static function viaSelf() { return static::who(); }
}
class Sub extends Base {}
class Sub2 extends Base {
    public static function who() { return get_called_class(); }
}
echo Base::who(), '|', Sub::who(), '|', Sub2::who(), '|', (new Sub())->inst(), '|', Base::viaSelf(), '|', Sub::viaSelf(), "\n";
echo @get_called_class() === false ? 'F' : 'X', "\n";
SRC, "{\"a\":1,\"b\":2,\"0\":3}|[1,2,3]\n[5,6,7]|[5,6,7]\n3|4\n3\n9,9,2\n1\narray(1) {\n  [\"T1\"]=>\n  string(2) \"T1\"\n}\narray(1) {\n  [\"T2\"]=>\n  string(2) \"T2\"\n}\narray(1) {\n  [\"T1\"]=>\n  string(2) \"T1\"\n}\narray(2) {\n  [\"T1\"]=>\n  string(2) \"T1\"\n  [\"T2\"]=>\n  string(2) \"T2\"\n}\nbool(false)\narray(1) {\n  [\"T1\"]=>\n  string(2) \"T1\"\n}\narray(1) {\n  [\"T1\"]=>\n  string(2) \"T1\"\n}\nBase|Sub|Sub2|Sub|Base|Sub\nF\n", 0],
    'stat_family_meta' => [<<<'SRC'
<?php
$f = sys_get_temp_dir() . '/aot_stat_' . getmypid() . '.txt';
file_put_contents($f, 'hello world');
$s = stat($f);
echo $s['size'], '|', $s[7], '|', ($s['mode'] === fileperms($f) ? 'M' : 'X'), '|', ($s['mtime'] === filemtime($f) ? 'T' : 'F'), '|', ($s['atime'] === fileatime($f) ? 'A' : 'F'), '|', count($s), "\n";
$l = lstat($f);
echo ($l['size'] === $s['size'] ? 'L' : 'X'), '|', ($s[0] === $s['dev'] && $s[1] === $s['ino'] && $s[12] === $s['blocks'] ? 'K' : 'X'), '|', (linkinfo($f) === $s['dev'] ? 'I' : 'X'), '|', is_executable($f) ? 'E' : 'n', "\n";
$d = stat(sys_get_temp_dir());
echo (($d['mode'] & 61440) === 16384 ? 'D' : 'X'), '|', (($d['mode'] & 61440) === 32768 ? 'R' : 'x'), '|', @stat($f . '.nope') === false ? 'F' : 'X', '|', @linkinfo($f . '.nope') === -1 ? 'F' : 'X', "\n";
$e = $f . '.exe';
file_put_contents($e, 'MZ');
chmod($e, 0755);
echo is_executable($e) ? 'T' : 'F', '|', is_executable($f . '.nope') ? 'T' : 'F', "\n";
unlink($e); unlink($f);
SRC, "11|11|M|T|A|26\nL|K|I|n\nD|x|F|F\nT|F\n", 0],
    'class_vars_declared' => [<<<'SRC'
<?php
include __DIR__ . '/inc_lib.php';
trait TT { public $tp = 3; }
interface II {}
class PP { public $pa = 1; protected $pb = 2; private $pc = 3; public static $ps = 's'; public $pn; }
class CC extends PP { use TT; public $ca = [1,2]; private $cc = 'x'; protected $cb = 1.5; public static $cs = 7; }
class DD {}
function my_probe_fn() {}
$v = get_class_vars('CC');
ksort($v);
var_export($v); echo "\n";
var_dump(get_class_vars('DD'), get_class_vars('stdClass'), @get_class_vars('NoSuchClass'));
echo in_array('CC', get_declared_classes()) ? 'C' : 'X';
echo in_array('stdClass', get_declared_classes()) ? 'S' : 'X';
echo in_array('II', get_declared_interfaces()) ? 'I' : 'X';
echo in_array('TT', get_declared_traits()) ? 'T' : 'X';
$fn = get_defined_functions();
echo (in_array('my_probe_fn', $fn['user']) ? 'U' : 'X'), (isset($fn['internal']) ? 'N' : 'X'), "\n";
foreach ($v as $k => $val) echo $k, '=', is_array($val) ? implode(',', $val) : var_export($val, true), ';';
echo "\n";
$fs = get_included_files();
echo count($fs), '|', basename($fs[0]), '|', basename($fs[1]), "\n";
SRC, "array (\n  'ca' => \n  array (\n    0 => 1,\n    1 => 2,\n  ),\n  'cs' => 7,\n  'pa' => 1,\n  'pn' => NULL,\n  'ps' => 's',\n  'tp' => 3,\n)\narray(0) {\n}\narray(0) {\n}\nbool(false)\nCSITUN\nca=1,2;cs=7;pa=1;pn=NULL;ps='s';tp=3;\n2|main.php|inc_lib.php\n", 0],
    'utf8_idate_ftime' => [<<<'SRC'
<?php
$f = sys_get_temp_dir() . '/aot_probe_u_' . getmypid() . '.txt';
$h = fopen($f, 'w');
echo 'fw=' . fprintf($h, "%s=%d\n", 'n', 42), '|';
echo 'vf=' . vfprintf($h, "%s|%d", ['a', 7]), '|';
fclose($h);
echo file_get_contents($f), "\n";
unlink($f);
echo bin2hex(utf8_encode("h\xE9llo")), '|', bin2hex(utf8_decode("h\xC3\xA9llo\xE4\xB8\xAD\xFF")), '|', bin2hex(utf8_decode("bad\xC3")), "\n";
date_default_timezone_set('UTC');
$ts = 1700000000;
echo idate('Y', $ts), '-', idate('m', $ts), '-', idate('d', $ts), ' ', idate('H', $ts), ':', idate('i', $ts), ':', idate('s', $ts), '|', idate('B', $ts), '|', @idate('N', $ts) === false ? 'F' : 'X', '|', idate('W', $ts), "\n";
echo filter_has_var(INPUT_GET, 'x') ? 'T' : 'F', '|', filter_input(INPUT_GET, 'x') === null ? 'N' : 'X', '|', filter_input_array(INPUT_GET) === null ? 'N' : 'X', '|', INPUT_POST, INPUT_GET, INPUT_COOKIE, INPUT_ENV, INPUT_SERVER, "\n";
$t = gettimeofday();
echo gettype($t['sec']), '|', gettype($t['usec']), '|', $t['minuteswest'], '|', $t['dsttime'], '|', gettype(gettimeofday(true)), '|', (((int)gettimeofday(true) === $t['sec']) || ((int)gettimeofday(true) === $t['sec'] + 1)) ? 'S' : 'X', "\n";
SRC, "fw=5|vf=3|n=42\na|7\n68c3a96c6c6f|68e96c6c6f3f3f|6261643f\n2023-11-14 22:13:20|967|F|46\nF|N|N|01245\ninteger|integer|0|0|double|S\n", 0],
    'bcmath_arith' => [<<<'SRC'
<?php
bcscale(0);
echo bcadd("1.234","5.678",2), '|', bcsub("1.5","2.25",2), '|', bcmul("1.234","2.5",3), "\n";
echo bcdiv("10","3",4), '|', bcdiv("-10","3",4), '|', bcmod("5.75","1.3",2), '|', bcmod("-10","3"), "\n";
echo bcpow("1.5","3",2), '|', bcpow("2","-2",3), '|', bcpowmod("4","13","497",2), '|', @bcpowmod("1.5","3","2",2), "\n";
echo bcsqrt("2",10), '|', bcsqrt("2.25",2), '|', bccomp("1.009","1.001",2), '|', bccomp("-1.009","-1.001",3), "\n";
echo bcadd("123456789012345678901234567890","987654321098765432109876543210",0), "\n";
echo bcadd("-0.00","0",2), '|', bcmul("1.2","3",4), '|', bcdiv("1","8",5), '|', bcmod("10","3",3), "\n";
echo var_export(@bcdiv("1","0",2), true), '|', var_export(@bcsqrt("-1"), true), '|', var_export(@bcpowmod("2","3","0",0), true), "\n";
bcscale(2); echo bcadd("1","2"), '|', bcdiv("1","2"), '|', bcscale(), '|', bcadd("1.2345","2",1), "\n";
SRC, "6.91|-0.75|3.085\n3.3333|-3.3333|0.55|-1\n3.37|0.250|445.00|1.00\n1.4142135623|1.50|0|-1\n1111111110111111111011111111100\n0.00|3.6000|0.12500|1.000\nNULL|NULL|false\n3.00|0.50|2|3.2\n", 0],
    'stream_hash_helpers' => [<<<'SRC'
<?php
$f = sys_get_temp_dir() . '/aot_sh_' . getmypid() . '.txt';
file_put_contents($f, "alpha,beta,gamma\ndelta\n");
$h = fopen($f, 'r');
echo stream_get_line($h, 100, ','), '|', stream_get_line($h, 100, ','), '|', stream_get_line($h, 100, "\n"), "\n";
fclose($h);
$h = fopen($f, 'r');
echo stream_get_contents($h, 5, 6), '|', stream_get_contents($h), "\n";
fclose($h);
$in = fopen($f, 'r');
$out = $f . '.out';
$o = fopen($out, 'w');
echo stream_copy_to_stream($in, $o, 11), '|';
fclose($o); fclose($in);
echo file_get_contents($out), "\n";
echo hash_hmac_file('sha256', $f, 'key'), "\n";
$ctx = hash_init('sha256');
$h = fopen($f, 'r');
echo hash_update_stream($ctx, $h, 5), '|', hash_final($ctx), "\n";
fclose($h);
$ctx2 = hash_init('md5');
var_dump(hash_update_file($ctx2, $f));
echo hash_final($ctx2), '|', md5(file_get_contents($f)), "\n";
unlink($f); unlink($out);
SRC, "alpha|beta|gamma\nbeta,|gamma\ndelta\n\n11|alpha,beta,\n66f7e35f3d356bcd1a0240748388307284006ec2d3759e3eb8e6de1fb0fd50c1\n5|8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8\nbool(true)\n00d0618e337007dfc0ce524c0116f501|00d0618e337007dfc0ce524c0116f501\n", 0],
    'getopt_cli' => [<<<'SRC'
<?php
$opts = getopt("ab:c::d", ["foo", "bar:", "baz::"], $rest);
echo json_encode($opts), '|', $rest, "\n";
SRC, "{\"a\":false,\"b\":\"val\",\"c\":false,\"foo\":false,\"bar\":\"x\",\"baz\":false}|8\n", 0, ["-a", "-b", "val", "-c", "--foo", "--bar=x", "--baz", "y", "pos1", "-a", "-d"]],
    'array_object_iterator' => [<<<'SRC'
<?php
$ao = new ArrayObject(['b' => 2, 'a' => 1]);
$ao['c'] = 3;
echo count($ao), '|', $ao['a'], '|', implode(',', $ao->getArrayCopy()), "\n";
$ks = [];
foreach ($ao as $k => $v) $ks[] = "$k=$v";
echo implode(',', $ks), "\n";
$ao->ksort();
echo implode(',', array_keys($ao->getArrayCopy())), "\n";
$ao->asort();
echo implode(',', $ao->getArrayCopy()), "\n";
unset($ao['b']);
$ao[] = 4;
echo $ao->offsetExists('b') ? 'E' : 'N', '|', json_encode($ao->getArrayCopy()), "\n";
$it = $ao->getIterator();
echo get_class($it), '|', $it->key(), '=', $it->current(), "\n";
$it->next(); echo $it->key(), '=', $it->current(), '|', $it->valid() ? 'V' : 'X', "\n";
$it->rewind(); echo $it->key(), '=', $it->current(), "\n";
$ai = new ArrayIterator(['x' => 10, 'y' => 20]);
$ai['z'] = 30;
$out = [];
foreach ($ai as $k => $v) $out[] = "$k:$v";
echo implode(',', $out), '|', count($ai), '|', json_encode(iterator_to_array($ai)), "\n";
$ai->seek(1); echo $ai->key(), '=', $ai->current(), "\n";
$copy = new ArrayObject([1,2,3]);
$copy[] = 4;
echo json_encode($copy->getArrayCopy()), '|', ($copy->offsetGet(2) ?? null), "\n";
$old = $copy->exchangeArray(['q' => 9]);
echo json_encode($old), '|', json_encode($copy->getArrayCopy()), "\n";
$ao2 = new ArrayObject([5,1,3]);
$ao2->append(2);
$ao2->asort();
echo implode(',', $ao2->getArrayCopy()), "\n";
echo ArrayObject::STD_PROP_LIST, '|', ArrayObject::ARRAY_AS_PROPS, '|', ($ao instanceof ArrayObject ? 'O' : 'X'), '|', ($ai instanceof Traversable ? 'T' : 'X'), "\n";
SRC, "3|1|2,1,3\nb=2,a=1,c=3\na,b,c\n1,2,3\nN|{\"a\":1,\"c\":3,\"0\":4}\nArrayIterator|a=1\nc=3|V\na=1\nx:10,y:20,z:30|3|{\"x\":10,\"y\":20,\"z\":30}\ny=20\n[1,2,3,4]|3\n[1,2,3,4]|{\"q\":9}\n1,2,3,5\n1|2|O|T\n", 0],
    'mb_ext_helpers' => [<<<'SRC'
<?php
echo mb_ord('A'), '|', mb_ord('é'), '|', mb_ord('中'), '|', @mb_ord('') === false ? 'F' : 'X', '|', mb_ord('😀'), "\n";
echo mb_chr(65), '|', bin2hex(mb_chr(233)), '|', mb_chr(0x4E2D), '|', @mb_chr(-1) === false ? 'F' : 'X', "\n";
echo mb_strwidth('abc'), '|', mb_strwidth('中文'), '|', mb_strwidth('a中b'), '|', mb_strwidth('é'), '|', mb_strwidth('αβ'), '|', mb_strwidth('😀'), '|', mb_strwidth("e\xCC\x81"), '|', mb_strwidth("a\nb"), "\n";
$s = "Hello中文世界";
echo mb_strimwidth($s,0,10,'...'), '|', mb_strimwidth($s,0,10,''), '|', mb_strimwidth($s,5,6,'…'), '|', mb_strimwidth($s,0,4,'..'), "\n";
echo mb_strimwidth("abcdef",2,3,'...'), '|', mb_strimwidth("中文中文",2,5,'~'), "\n";
$b = "A中Bé";
echo bin2hex(mb_strcut($b,0,2)), '|', bin2hex(mb_strcut($b,1,3)), '|', bin2hex(mb_strcut($b,1)), '|', bin2hex(mb_strcut($b,-3,2)), '|', bin2hex(mb_strcut($b,2,3)), "\n";
echo mb_strstr("a中b中c","中"), '|', mb_strstr("a中b中c","中",true), '|', mb_strstr("abc","x") === false ? 'F' : 'X', '|', mb_stristr("aBcD","bc"), '|', mb_stristr("aBcD","bc",true), "\n";
echo mb_strrchr("a中b中c","中"), '|', mb_strrchr("a中b中c","中",true), '|', mb_strrichr("aBcBd","b"), '|', mb_strrichr("aBcBd","b",true), "\n";
echo in_array('UTF-8', mb_list_encodings()) ? 'U' : 'X', '|', in_array('ASCII', mb_list_encodings()) ? 'A' : 'X', "\n";
echo json_encode(mb_encoding_aliases('UTF-8')), '|', @mb_encoding_aliases('bogus') === false ? 'F' : 'X', '|', bin2hex(mb_scrub("ok\xFFbad\xC3")), "\n";
echo mb_http_output(), '|', mb_http_output('UTF-8') ? 'T':'F', '|', mb_http_output(), "\n";
echo json_encode(mb_detect_order()), '|', mb_detect_order(['UTF-8','ASCII']) ? 'T':'F', '|', json_encode(mb_detect_order()), "\n";
echo mb_substitute_character(), '|', mb_substitute_character(0x3F) ? 'T':'F', '|', mb_substitute_character('none') ? 'T':'F', '|', mb_substitute_character(), "\n";
echo mb_language(), '|', mb_language('neutral') ? 'T':'F', '|', mb_language(), "\n";
SRC, "65|233|20013|F|128512\nA|c3a9|中|F\n3|4|4|1|2|1|2|3\nHello中...|Hello中文|中文…|He..\n...|中文\n41|e4b8ad|e4b8ad42c3a9|42|e4b8ad\n中b中c|a|F|BcD|a\n中c|a中b|Bd|aBc\nU|A\n[\"utf8\"]|F|6f6b3f6261643f\nUTF-8|T|UTF-8\n[\"ASCII\",\"UTF-8\"]|T|[\"UTF-8\",\"ASCII\"]\n63|T|T|none\nneutral|T|neutral\n", 0],
    'stream_meta_socket_server' => [<<<'SRC'
<?php
$f = sys_get_temp_dir() . '/aot_sm_' . getmypid() . '.txt';
file_put_contents($f, "ab\ncd");
$h = fopen($f, 'r');
$m = stream_get_meta_data($h);
echo $m['timed_out'] ? 'T':'F', '|', $m['blocked'] ? 'T':'F', '|', $m['eof'] ? 'T':'F', '|', $m['wrapper_type'], '|', $m['stream_type'], '|', $m['mode'], '|', $m['unread_bytes'], '|', $m['seekable'] ? 'T':'F', '|', ($m['uri'] === $f ? 'U':'X'), "\n";
echo stream_get_contents($h,2), '|';
$m2 = stream_get_meta_data($h);
echo $m2['unread_bytes'], '|', $m2['eof'] ? 'E':'N', "\n";
fclose($h);
echo is_resource($h) ? 'R':'N', '|', @get_resource_type($h) === null ? 'Z':'X', '|', is_resource(42) ? 'R':'N', "\n";
$h2 = fopen($f, 'r');
echo is_resource($h2) ? 'R':'N', '|', get_resource_type($h2), "\n";
echo stream_set_timeout($h2, 1) ? 'T':'F', '|', stream_set_blocking($h2, false) ? 'T':'F', '|', stream_isatty($h2) ? 'T':'F', "\n";
fclose($h2);
echo json_encode(stream_get_wrappers()) === '["file"]' ? 'W' : 'X', '|', json_encode(stream_get_transports()) === '["tcp"]' ? 'C' : 'X', '|', @stream_resolve_include_path('nope_xyz') === false ? 'F' : 'X', "\n";
$r = stream_resolve_include_path(__DIR__ . '/inc_lib.php');
echo is_string($r) ? basename($r) : 'N', "\n";
$ctx = stream_context_get_default();
echo is_array($ctx) ? 'A' : 'X', '|', stream_context_set_default(['http' => ['timeout' => 3]]) ? 'S' : 'X', "\n";
echo gethostbyname('127.0.0.1'), '|', gethostbyname('localhost'), '|', json_encode(gethostbynamel('127.0.0.1')), "\n";
unlink($f);
$base = 30000 + (getmypid() % 10000);
$srv = false;
$port = $base;
for ($try = 0; $try < 20; $try++) {
    $port = $base + $try * 7;
    $srv = @stream_socket_server("tcp://127.0.0.1:$port", $errno, $errstr);
    if ($srv !== false) break;
}
echo 'srv=', is_resource($srv) ? 'T':'F', '|';
$cli = fsockopen('127.0.0.1', $port, $ce, $cm, 5);
echo 'cli=', is_resource($cli) ? 'T':'F', '|';
$acc = stream_socket_accept($srv, 5);
echo 'acc=', is_resource($acc) ? 'T':'F', '|';
fwrite($cli, "ping");
echo 'got=', fread($acc, 16), '|';
fwrite($acc, "pong");
echo 'back=', fread($cli, 16), '|';
echo 'shut=', stream_socket_shutdown($cli, STREAM_SHUT_WR) ? 'T':'F', '|';
fclose($acc); fclose($cli); fclose($srv);
echo "done\n";
SRC, "F|T|F|plainfile|STDIO|r|5|T|U\nab|3|N\nN|Z|N\nR|stream\nT|T|F\nW|C|F\ninc_lib.php\nA|S\n127.0.0.1|127.0.0.1|[\"127.0.0.1\"]\nsrv=T|cli=T|acc=T|got=ping|back=pong|shut=T|done\n", 0],
    'datetime_objects_ext' => [<<<'SRC'
<?php
date_default_timezone_set('UTC');
$a = new DateTime('2024-01-31 10:20:30');
$a->add(new DateInterval('P1M'));
echo 'addM=', $a->format('Y-m-d H:i:s'), "\n";
$b = new DateTime('2024-03-01 08:00:00');
$c = new DateTime('2024-01-01 12:30:45');
$d1 = $c->diff($b);
echo 'diff=', $d1->y, ',', $d1->m, ',', $d1->d, ',', $d1->h, ',', $d1->i, ',', $d1->s, ',', $d1->days, ',', $d1->invert, "\n";
echo 'df=', $d1->format('%R%yY%mM%dD %H:%I:%S | %a | %r'), "\n";
$d2 = $b->diff($c);
echo 'diff2=', $d2->y, ',', $d2->m, ',', $d2->d, ',', $d2->h, ',', $d2->i, ',', $d2->s, ',', $d2->days, ',', $d2->invert, '|', $d2->format('%R|%r|%a'), "\n";
$i = new DateInterval('P1Y2M3DT4H5M6S');
echo 'iv=', $i->y, ',', $i->m, ',', $i->d, ',', $i->h, ',', $i->i, ',', $i->s, ',', $i->days === false ? 'F' : 'T', ',', $i->invert, "\n";
echo 'if=', $i->format('%Y|%y|%M|%m|%D|%d|%H|%h|%I|%i|%S|%s|%a|%R|%r'), "\n";
$j = new DateInterval('P2W');
echo 'iw=', $j->d, ',', $j->days === false ? 'F' : 'T', "\n";
$iv2 = DateInterval::createFromDateString('2 days');
echo 'cfs=', $iv2->d, '|', DateInterval::createFromDateString('1 month 2 days')->m, "\n";
$dt = new DateTime('2024-05-15 12:00:00');
$dt->sub(new DateInterval('P10D'));
echo 'sub=', $dt->format('Y-m-d'), '|';
$dt->setDate(2025, 2, 28); $dt->setTime(23, 59, 58);
echo 'set=', $dt->format('Y-m-d H:i:s'), '|';
$dt->modify('+2 days');
echo 'mod=', $dt->format('Y-m-d H:i:s'), '|', $dt->getOffset(), '|', $dt->getTimezone()->getName(), "\n";
$dt->setISODate(2024, 10, 3);
echo 'iso=', $dt->format('Y-m-d'), '|', $dt->format('N'), "\n";
$ny = new DateTime('2024-07-01 12:00:00', new DateTimeZone('Asia/Shanghai'));
echo 'tz=', $ny->format('Y-m-d H:i:s'), '|', $ny->getTimestamp(), '|', $ny->getOffset(), '|', $ny->getTimezone()->getName(), '|';
$ny->setTimezone(new DateTimeZone('UTC'));
echo 'utc=', $ny->format('Y-m-d H:i:s'), '|', $ny->getTimestamp(), "\n";
$imm = new DateTimeImmutable('2024-01-01 00:00:00');
$imm2 = $imm->add(new DateInterval('P2D'));
echo 'imm=', $imm->format('Y-m-d'), '|', $imm2->format('Y-m-d'), '|', ($imm === $imm2 ? 'S' : 'D'), '|';
$imm3 = $imm->setTime(5, 6, 7);
echo $imm3->format('Y-m-d H:i:s'), '|', $imm->format('H:i:s'), '|', ($imm instanceof DateTime ? 'D' : 'I'), '|', ($imm instanceof DateTimeInterface ? 'T' : 'X'), "\n";
$id = $imm->diff(new DateTimeImmutable('2024-02-01 06:07:08'));
echo 'idiff=', $id->y, ',', $id->m, ',', $id->d, ',', $id->h, ',', $id->i, ',', $id->s, ',', $id->days, "\n";
$cff = DateTime::createFromFormat('Y-m-d H:i:s', '2024-03-05 10:20:30');
echo 'cff=', $cff->format('Y-m-d H:i:s'), '|', DateTime::createFromFormat('Y-m-d', 'bad') === false ? 'F' : 'X', '|';
$cff2 = date_create_from_format('!Y/m/d', '2023/07/04');
echo $cff2->format('Y-m-d H:i:s'), '|';
$cff3 = DateTimeImmutable::createFromFormat('Y-m-d', '2024-01-02');
echo $cff3->format('Y-m-d'), '|', ($cff3 instanceof DateTimeImmutable ? 'I' : 'X'), "\n";
echo 'tzf=', timezone_name_get(new DateTimeZone('Asia/Tokyo')), '|', timezone_offset_get(new DateTimeZone('Asia/Tokyo'), new DateTime('2024-01-01')), '|', in_array('UTC', timezone_identifiers_list()) ? 'Y' : 'N', "\n";
$tz = timezone_open('+08:00');
echo 'tzs=', $tz instanceof DateTimeZone ? 'O' : 'X', '|', timezone_name_get($tz), '|', timezone_offset_get($tz, new DateTime('2024-01-01')), "\n";
$st = new DateTime('2024-01-01'); $st->setTimezone(timezone_open('America/New_York'));
echo 'ny2=', $st->format('Y-m-d H:i'), '|', $st->getOffset(), '|', $st->getTimezone()->getName(), "\n";
echo 'dd=', date_interval_format($d1, '%a'), '|', date_interval_create_from_date_string('3 days')->d, '|', date_format(date_add(new DateTime('2024-01-01'), new DateInterval('P1D')), 'Y-m-d'), '|', date_format(date_sub(new DateTime('2024-01-10'), new DateInterval('P3D')), 'Y-m-d'), "\n";
$diffx = date_diff(new DateTime('2024-01-01'), new DateTime('2024-01-05'));
echo 'ddf=', $diffx->days, '|', date_timestamp_get(new DateTime('2024-01-01 00:00:00')), '|', date_format(date_timestamp_set(new DateTime('2024-01-01'), 0), 'Y-m-d'), '|', date_format(date_date_set(new DateTime('2024-01-01'), 2025, 2, 3), 'Y-m-d'), '|', date_format(date_time_set(new DateTime('2024-01-01'), 4, 5, 6), 'H:i:s'), '|', date_format(date_modify(new DateTime('2024-01-01'), '+1 day'), 'Y-m-d'), '|', date_offset_get(new DateTime('2024-01-01', new DateTimeZone('Asia/Shanghai'))), '|', date_timezone_get(new DateTime('2024-01-01'))->getName(), '|', date_format(date_timezone_set(new DateTime('2024-01-01 00:00:00'), timezone_open('Asia/Tokyo')), 'Y-m-d H:i'), '|', date_format(date_create_immutable('2024-02-03'), 'Y-m-d'), "\n";
SRC, "addM=2024-03-02 10:20:30\ndiff=0,1,28,19,29,15,59,0\ndf=+0Y1M28D 19:29:15 | 59 | \ndiff2=0,1,30,19,29,15,59,1|-|-|59\niv=1,2,3,4,5,6,F,0\nif=01|1|02|2|03|3|04|4|05|5|06|6|(unknown)|+|\niw=14,F\ncfs=2|1\nsub=2024-05-05|set=2025-02-28 23:59:58|mod=2025-03-02 23:59:58|0|UTC\niso=2024-03-06|3\ntz=2024-07-01 12:00:00|1719806400|28800|Asia/Shanghai|utc=2024-07-01 04:00:00|1719806400\nimm=2024-01-01|2024-01-03|D|2024-01-01 05:06:07|00:00:00|I|T\nidiff=0,1,0,6,7,8,31\ncff=2024-03-05 10:20:30|F|2023-07-04 00:00:00|2024-01-02|I\ntzf=Asia/Tokyo|32400|Y\ntzs=O|+08:00|28800\nny2=2023-12-31 19:00|-18000|America/New_York\ndd=59|3|2024-01-02|2024-01-07\nddf=4|1704067200|1970-01-01|2025-02-03|04:05:06|2024-01-02|28800|UTC|2024-01-01 09:00|2024-02-03\n", 0],
    'spl_containers' => [<<<'SRC'
<?php
$fa = new SplFixedArray(3);
$fa[0] = 'a'; $fa[1] = 'b'; $fa[2] = 'c';
echo count($fa), '|', $fa->getSize(), '|', $fa[1], '|', implode(',', $fa->toArray()), "\n";
$fa->setSize(4); $fa[3] = 'd';
echo implode(',', $fa->toArray()), '|', $fa->offsetExists(2) ? 'T':'F', '|', $fa->offsetExists(9) ? 'T':'F', '|';
$fa->offsetUnset(1);
echo var_export($fa[1], true), "\n";
echo get_class($fa), '|', ($fa instanceof ArrayAccess ? 'A':'X'), '|', ($fa instanceof Countable ? 'C':'X'), '|', ($fa instanceof Iterator ? 'I':'X'), "\n";
$fa2 = SplFixedArray::fromArray(['x','y']);
echo implode(',', $fa2->toArray()), '|', count($fa2), "\n";
foreach ($fa2 as $k => $v) echo "$k=$v;"; echo "\n";

$dq = new SplDoublyLinkedList();
$dq->push('b'); $dq->push('c'); $dq->unshift('a'); $dq->push('d');
echo $dq->bottom(), '|', $dq->top(), '|', count($dq), '|';
foreach ($dq as $k => $v) echo "$k:$v,";
echo "\n";
echo $dq->pop(), '|', $dq->shift(), '|', count($dq), '|', $dq->isEmpty() ? 'E':'N', '|', $dq[0], "\n";

$st = new SplStack();
$st->push(1); $st->push(2); $st->push(3);
echo $st->top(), '|', $st->bottom(), '|';
$so = [];
foreach ($st as $k => $v) $so[] = "$k:$v";
echo implode(',', $so), '|', $st->pop(), '|', count($st), "\n";
echo get_class($st), '|', ($st instanceof SplDoublyLinkedList ? 'D':'X'), '|', ($st instanceof SplStack ? 'S':'X'), "\n";

$q = new SplQueue();
$q->enqueue(1); $q->enqueue(2); $q->enqueue(3);
echo $q->dequeue(), '|';
foreach ($q as $v) echo $v, ',';
echo '|', count($q), '|', get_class($q), '|', ($q instanceof SplQueue ? 'Q':'X'), "\n";

$h = new SplMinHeap();
foreach ([5,1,3,2,4] as $v) $h->insert($v);
$ho = [];
while (!$h->isEmpty()) $ho[] = $h->extract();
echo implode(',', $ho), '|', $h->count(), "\n";
$mh = new SplMaxHeap();
foreach ([5,1,3,2,4] as $v) $mh->insert($v);
echo $mh->top(), '|', $mh->extract(), '|', $mh->count(), '|';
$it = [];
foreach ($mh as $k => $v) $it[] = "$k=$v";
echo implode(',', $it), "\n";

$pq = new SplPriorityQueue();
$pq->insert('low', 1);
$pq->insert('high', 10);
$pq->insert('mid', 5);
echo $pq->top(), '|', $pq->count(), '|';
$pq->setExtractFlags(SplPriorityQueue::EXTR_BOTH);
$top = $pq->extract();
echo json_encode($top), '|';
$pq->setExtractFlags(SplPriorityQueue::EXTR_DATA);
$rest = [];
while (!$pq->isEmpty()) $rest[] = $pq->extract();
echo implode(',', $rest), "\n";
echo SplPriorityQueue::EXTR_DATA, '|', SplPriorityQueue::EXTR_PRIORITY, '|', SplPriorityQueue::EXTR_BOTH, '|', SplDoublyLinkedList::IT_MODE_LIFO, '|', SplDoublyLinkedList::IT_MODE_FIFO, '|', SplDoublyLinkedList::IT_MODE_KEEP, '|', SplDoublyLinkedList::IT_MODE_DELETE, "\n";
class RevHeap extends SplHeap {
    protected function compare($a, $b) {
        if ($a < $b) return 1;
        if ($a > $b) return -1;
        return 0;
    }
}
$rh = new RevHeap();
$rh->insert(2); $rh->insert(9); $rh->insert(4);
echo $rh->extract(), '|', $rh->extract(), '|', $rh->extract(), "\n";
SRC, "3|3|b|a,b,c\na,b,c,d|T|F|NULL\nSplFixedArray|A|C|I\nx,y|2\n0=x;1=y;\na|d|4|0:a,1:b,2:c,3:d,\nd|a|2|N|b\n3|1|2:3,1:2,0:1|3|2\nSplStack|D|S\n1|2,3,|2|SplQueue|Q\n1,2,3,4,5|0\n5|5|4|3=4,2=3,1=2,0=1\nhigh|3|{\"data\":\"high\",\"priority\":10}|mid,low\n1|2|3|2|0|0|1\n2|4|9\n", 0],
    'util_tokenizer_iconv_mb' => [<<<'SRC'
<?php
$s = "a,b,,c;d";
$t = strtok($s, ",;");
$o = [];
while ($t !== false) { $o[] = $t; $t = strtok(",;"); }
echo 'tok1=', implode('|', $o), "\n";
echo 'tok2=', strtok("one two three", " "), '|', strtok(" "), '|', strtok(" "), '|', strtok(" ") === false ? 'F' : 'X', "\n";
echo 'tok3=', strtok("abc", ""), '|', strtok("abc", "") === false ? 'F' : 'X', "\n";
echo 'tok4=', strtok("", ",") === false ? 'F' : 'X', "\n";
$a = ['x' => 10, 'y' => 20, 'z' => 30];
while ($e = @each($a)) { echo $e[0], '=', $e[1], ':', $e['key'], '=', $e['value'], ';'; }
echo '|', @each($a) === false ? 'F' : 'X', "\n";
$b = [5,6];
@each($b);
echo @each($b)[1], '|', @each($b) === false ? 'F' : 'X', "\n";
echo 'haa=', in_array('sha256', hash_hmac_algos()) ? 'S' : 'X', in_array('md5', hash_hmac_algos()) ? 'M' : 'X', in_array('crc32', hash_hmac_algos()) ? 'C' : 'N', "\n";
echo 'od=', openssl_digest('hello', 'sha256'), '|', bin2hex(openssl_digest('hello', 'md5', true)), "\n";
echo 'op1=', bin2hex(openssl_pbkdf2('password', 'salt', 16, 1, 'sha256')), "\n";
echo 'op2=', bin2hex(openssl_pbkdf2('password', 'salt', 20, 2, 'sha1')), "\n";
echo 'op3=', bin2hex(openssl_pbkdf2('pass', 'salt', 4, 1)), "\n";
echo 'om=', in_array('sha256', openssl_get_md_methods()) ? 'S' : 'X', '|', in_array('md5', openssl_get_md_methods(true)) ? 'M' : 'X', "\n";
echo 'ig=', iconv_get_encoding('internal_encoding'), '|', iconv_get_encoding('input_encoding'), '|', iconv_get_encoding('output_encoding'), '|', json_encode(iconv_get_encoding('all')), "\n";
echo 'is=', var_export(@iconv_set_encoding('internal_encoding', 'UTF-8'), true), '|', iconv_get_encoding('internal_encoding'), "\n";
echo 'imd=', var_export(iconv_mime_decode("Subject: =?UTF-8?B?SGVsbG8=?=\r\nFrom: a@b.com\r\n\r\nbody", 0, 'UTF-8'), true), "\n";
echo 'imd2=', var_export(iconv_mime_decode('Hello =?UTF-8?Q?Caf=C3=A9?= world', 0, 'UTF-8'), true), "\n";
echo 'imd3=', var_export(iconv_mime_decode('=?UTF-8?B?QQ==?= =?UTF-8?B?Qg==?=', 0, 'UTF-8'), true), "\n";
echo 'imd4=', var_export(iconv_mime_decode('X: one' . "\r\n" . 'Y: two', 0, 'UTF-8'), true), "\n";
$hs = iconv_mime_decode_headers("Subject: =?UTF-8?Q?Hi_=C3=A9?=\r\nX-Test: one\r\nX-Test: two\r\nReceived: from a\r\n", 0, 'UTF-8');
echo 'imdh=', json_encode($hs), "\n";
echo 'ime=', iconv_mime_encode('Subject', 'Hello 世界', ['scheme' => 'B', 'input-charset' => 'UTF-8', 'output-charset' => 'UTF-8', 'line-length' => 76]), "\n";
echo 'ime2=', iconv_mime_encode('Subject', 'Hello'), "\n";
echo 'imeQ=', iconv_mime_encode('Subject', 'Café', ['scheme' => 'Q', 'input-charset' => 'UTF-8', 'output-charset' => 'UTF-8']), "\n";
echo 'imeQsp=', iconv_mime_encode('S', 'a b', ['scheme' => 'Q', 'input-charset' => 'UTF-8', 'output-charset' => 'UTF-8']), "\n";
echo 'imd_iso=', var_export(iconv_mime_decode('=?ISO-8859-1?Q?Caf=E9?=', 0, 'UTF-8'), true), "\n";
echo 'pref=', mb_preferred_mime_name('UTF-8'), '|', mb_preferred_mime_name('ISO-8859-1'), '|', mb_preferred_mime_name('ASCII'), '|', @mb_preferred_mime_name('bogus') === false ? 'F' : 'X', "\n";
$r = null;
$ok = mb_parse_str('a=1&b=two&c[]=x&c[]=y', $r);
echo 'ps=', var_export($ok, true), '|', json_encode($r), "\n";
echo 'hi=', mb_http_input(), '|', var_export(mb_http_input('G'), true), "\n";
echo 'info=', json_encode(mb_get_info()), "\n";
echo 'oh=', var_export(mb_output_handler('abc', 0), true), "\n";
SRC, "tok1=a|b|c|d\ntok2=one|two|three|F\ntok3=abc|X\ntok4=F\nx=10:x=10;y=20:y=20;z=30:z=30;|F\n6|F\nhaa=SMN\nod=2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824|5d41402abc4b2a76b9719d911017c592\nop1=120fb6cffcf8b32c43e7225256c4f837\nop2=ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957\nop3=f8aeae12\nom=S|M\nig=UTF-8|UTF-8|UTF-8|{\"input_encoding\":\"UTF-8\",\"output_encoding\":\"UTF-8\",\"internal_encoding\":\"UTF-8\"}\nis=true|UTF-8\nimd='Subject: Hello'\nimd2='Hello Café world'\nimd3='AB'\nimd4='X: one'\nimdh={\"Subject\":\"Hi \\u00e9\",\"X-Test\":[\"one\",\"two\"],\"Received\":\"from a\"}\nime=Subject: =?UTF-8?B?SGVsbG8g5LiW55WM?=\nime2=Subject: =?UTF-8?B?SGVsbG8=?=\nimeQ=Subject: =?UTF-8?Q?Caf=C3=A9?=\nimeQsp=S: =?UTF-8?Q?a=20b?=\nimd_iso='Café'\npref=UTF-8|ISO-8859-1|US-ASCII|F\nps=true|{\"a\":\"1\",\"b\":\"two\",\"c\":[\"x\",\"y\"]}\nhi=UTF-8|false\ninfo={\"internal_encoding\":\"UTF-8\",\"http_input\":\"UTF-8\",\"http_output\":\"UTF-8\",\"http_output_conv_mimetypes\":\"^(text\\/|application\\/xhtml\\\\+xml)\",\"func_overload\":0,\"func_overload_list\":\"no overload\",\"mail_charset\":\"UTF-8\",\"mail_header_encoding\":\"BASE64\",\"mail_body_encoding\":\"BASE64\",\"illegal_chars\":0,\"encoding_translation\":\"Off\",\"language\":\"neutral\",\"detect_order\":[\"ASCII\",\"UTF-8\"],\"substitute_character\":63,\"strict_detection\":\"Off\"}\noh='abc'\n", 0],
    'date_parse_calendar_jd' => [<<<'SRC'
<?php
date_default_timezone_set('UTC');
function fmt($r) {
    $o = [];
    foreach (['year','month','day','hour','minute','second','fraction'] as $k) {
        $v = $r[$k];
        if (is_bool($v)) $o[] = $k . '=' . ($v ? 'T' : 'F');
        elseif (is_float($v)) $o[] = $k . '=' . sprintf('%.2f', $v);
        else $o[] = $k . '=' . $v;
    }
    $o[] = 'wc=' . $r['warning_count'];
    $o[] = 'ec=' . $r['error_count'];
    $o[] = 'errs=' . json_encode($r['errors']);
    $o[] = 'loc=' . ($r['is_localtime'] ? 'T' : 'F');
    foreach (['zone_type','zone','is_dst','tz_abbr','tz_id'] as $k) {
        if (array_key_exists($k, $r)) {
            $v = $r[$k];
            $o[] = $k . '=' . (is_bool($v) ? ($v ? 'T' : 'F') : $v);
        }
    }
    $o[] = 'keys=' . implode(',', array_keys($r));
    return implode(' ', $o);
}
echo 'd1=', fmt(date_parse('2024-03-05 10:20:30')), "\n";
echo 'd2=', fmt(date_parse('2024-03-05')), "\n";
echo 'd3=', fmt(date_parse('2024-03-05T10:20:30.25Z')), "\n";
echo 'd4=', fmt(date_parse('2024-03-05T10:20:30+08:00')), "\n";
echo 'd5=', fmt(date_parse('10:20:30')), "\n";
echo 'd6=', fmt(date_parse('2024/03/05')), "\n";
echo 'd7=', fmt(date_parse('2024-03-05 10:20')), "\n";
echo 'd8=', fmt(date_parse('')), "\n";
echo 'd9=', fmt(date_parse('bad')), "\n";
echo 'd10=', fmt(date_parse('2024-03-05 10:20:30 UTC')), "\n";
echo 'f1=', fmt(date_parse_from_format('Y-m-d H:i:s', '2024-03-05 10:20:30')), "\n";
echo 'f2=', fmt(date_parse_from_format('Y-m-d', '2024-03-05')), "\n";
echo 'f3=', fmt(date_parse_from_format('d/m/Y', '05/03/2024')), "\n";
echo 'f4=', fmt(date_parse_from_format('Y-m-d H:i', '2024-03-05 10:20')), "\n";
echo 'f5=', fmt(date_parse_from_format('Y-m-d H:i:s.u', '2024-03-05 10:20:30.250')), "\n";
echo 'f6=', fmt(date_parse_from_format('Y-m-d h:i A', '2024-03-05 02:20 PM')), "\n";
echo 'f7=', fmt(date_parse_from_format('Y-m-d g:i a', '2024-03-05 1:20 pm')), "\n";
echo 'f8=', fmt(date_parse_from_format('y-m-d', '24-03-05')), "\n";
echo 'f9=', fmt(date_parse_from_format('Y-m-d H:i:s', '2024-03-05')), "\n";
echo 'f10=', fmt(date_parse_from_format('Y-m-d', 'bad')), "\n";
echo 'le0=', date_get_last_errors() === false ? 'F' : 'X', "\n";
$bad = DateTime::createFromFormat('Y-m-d H:i:s', '2024-03-05');
echo 'cff0=', ($bad === false ? 'F' : 'X'), '|', json_encode(date_get_last_errors()), "\n";
$ok = DateTime::createFromFormat('!Y-m-d', '2024-03-05');
echo 'cff1=', $ok->format('Y-m-d H:i:s'), '|', json_encode(date_get_last_errors()), '|', json_encode(DateTime::getLastErrors()), "\n";
$imm = date_create_immutable_from_format('!Y-m-d H:i', '2024-03-05 10:20');
echo 'cff2=', $imm->format('Y-m-d H:i:s'), '|', ($imm instanceof DateTimeImmutable ? 'I' : 'X'), "\n";
echo 'iso=', date_format(date_isodate_set(new DateTime('2024-01-01 10:00:00'), 2024, 10, 3), 'Y-m-d H:i'), "\n";
$imi = (new DateTimeImmutable('2024-01-01 10:00:00'))->setISODate(2023, 1, 1);
echo 'iso2=', $imi->format('Y-m-d D'), "\n";
echo 'e1=', easter_days(2024), '|', easter_days(2024, 3), '|', easter_days(1990), '|', easter_days(2024, 1), '|', easter_days(2000), "\n";
echo 'e2=', date('Y-m-d', easter_date(2024)), '|', date('Y-m-d', easter_date(2024, 3)), '|', date('Y-m-d', easter_date(2000)), '|', var_export(@easter_date(2040), true), "\n";
echo 'j1=', gregoriantojd(3, 5, 2024), '|', jdtogregorian(2460375), '|', juliantojd(3, 5, 2024), '|', jdtojulian(2460375), "\n";
echo 'j2=', gregoriantojd(10, 4, 1582), '|', jdtogregorian(2299160), '|', juliantojd(10, 5, 1582), '|', jdtojulian(2299161), "\n";
echo 'j3=', gregoriantojd(1, 1, 1), '|', jdtogregorian(1721426), '|', jdtogregorian(2299161), '|', jdtojulian(2299160), "\n";
echo 'w=', jddayofweek(2460375, 0), '|', jddayofweek(2460375, 1), '|', jddayofweek(2460375, 2), '|', jddayofweek(2440588, 1), "\n";
echo 'mn=', jdmonthname(2460375, 0), '|', jdmonthname(2460375, 1), '|', jdmonthname(2460375, 2), '|', jdmonthname(2460375, 3), "\n";
echo 'u=', jdtounix(2440588), '|', jdtounix(2460375), '|', var_export(jdtounix(2440587), true), '|', unixtojd(1), '|', unixtojd(1709596800), '|', var_export(unixtojd(-1), true), "\n";
echo 'c1=', cal_days_in_month(0, 2, 2024), '|', cal_days_in_month(1, 2, 2024), '|', cal_days_in_month(0, 2, 2023), '|', cal_days_in_month(1, 2, 2100), '|', cal_days_in_month(0, 2, 2000), '|', cal_days_in_month(0, 4, 2024), "\n";
echo 'c2=', cal_to_jd(0, 3, 5, 2024), '|', cal_to_jd(1, 3, 5, 2024), "\n";
echo 'c3=', json_encode(cal_from_jd(2460375, 0)), '|', json_encode(cal_from_jd(2460375, 1)), "\n";
echo 'c4=', json_encode(cal_info(0)), '|', cal_info(1)['calname'], '|', cal_info(1)['calsymbol'], '|', implode(',', array_keys(cal_info(-1))), "\n";
echo 'k=', CAL_GREGORIAN, CAL_JULIAN, CAL_JEWISH, CAL_FRENCH, CAL_NUM_CALS, '|', CAL_EASTER_DEFAULT, CAL_EASTER_ROMAN, CAL_EASTER_ALWAYS_GREGORIAN, CAL_EASTER_ALWAYS_JULIAN, '|', CAL_DOW_DAYNO, CAL_DOW_SHORT, CAL_DOW_LONG, '|', CAL_MONTH_GREGORIAN_SHORT, CAL_MONTH_GREGORIAN_LONG, CAL_MONTH_JULIAN_SHORT, CAL_MONTH_JULIAN_LONG, "\n";
SRC, "d1=year=2024 month=3 day=5 hour=10 minute=20 second=30 fraction=0.00 wc=0 ec=0 errs=[] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nd2=year=2024 month=3 day=5 hour=F minute=F second=F fraction=F wc=0 ec=0 errs=[] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nd3=year=2024 month=3 day=5 hour=10 minute=20 second=30 fraction=0.25 wc=0 ec=0 errs=[] loc=T zone_type=2 zone=0 is_dst=F tz_abbr=Z keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime,zone_type,zone,is_dst,tz_abbr\nd4=year=2024 month=3 day=5 hour=10 minute=20 second=30 fraction=0.00 wc=0 ec=0 errs=[] loc=T zone_type=1 zone=28800 is_dst=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime,zone_type,zone,is_dst\nd5=year=F month=F day=F hour=10 minute=20 second=30 fraction=0.00 wc=0 ec=0 errs=[] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nd6=year=2024 month=3 day=5 hour=F minute=F second=F fraction=F wc=0 ec=0 errs=[] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nd7=year=2024 month=3 day=5 hour=10 minute=20 second=0 fraction=0.00 wc=0 ec=0 errs=[] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nd8=year=F month=F day=F hour=F minute=F second=F fraction=F wc=0 ec=1 errs=[\"Empty string\"] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nd9=year=F month=F day=F hour=F minute=F second=F fraction=F wc=0 ec=1 errs=[\"The timezone could not be found in the database\"] loc=T zone_type=0 keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime,zone_type\nd10=year=2024 month=3 day=5 hour=10 minute=20 second=30 fraction=0.00 wc=0 ec=0 errs=[] loc=T zone_type=3 tz_abbr=UTC tz_id=UTC keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime,zone_type,tz_abbr,tz_id\nf1=year=2024 month=3 day=5 hour=10 minute=20 second=30 fraction=0.00 wc=0 ec=0 errs=[] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nf2=year=2024 month=3 day=5 hour=F minute=F second=F fraction=F wc=0 ec=0 errs=[] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nf3=year=2024 month=3 day=5 hour=F minute=F second=F fraction=F wc=0 ec=0 errs=[] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nf4=year=2024 month=3 day=5 hour=10 minute=20 second=0 fraction=0.00 wc=0 ec=0 errs=[] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nf5=year=2024 month=3 day=5 hour=10 minute=20 second=30 fraction=0.25 wc=0 ec=0 errs=[] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nf6=year=2024 month=3 day=5 hour=14 minute=20 second=0 fraction=0.00 wc=0 ec=0 errs=[] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nf7=year=2024 month=3 day=5 hour=13 minute=20 second=0 fraction=0.00 wc=0 ec=0 errs=[] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nf8=year=2024 month=3 day=5 hour=F minute=F second=F fraction=F wc=0 ec=0 errs=[] loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nf9=year=2024 month=3 day=5 hour=F minute=F second=F fraction=F wc=0 ec=1 errs={\"10\":\"Data missing\"} loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nf10=year=F month=F day=F hour=F minute=F second=F fraction=F wc=0 ec=3 errs={\"0\":\"A four digit year could not be found\",\"3\":\"Data missing\"} loc=F keys=year,month,day,hour,minute,second,fraction,warning_count,warnings,error_count,errors,is_localtime\nle0=F\ncff0=F|{\"warning_count\":0,\"warnings\":[],\"error_count\":1,\"errors\":{\"10\":\"Data missing\"}}\ncff1=2024-03-05 00:00:00|{\"warning_count\":0,\"warnings\":[],\"error_count\":0,\"errors\":[]}|{\"warning_count\":0,\"warnings\":[],\"error_count\":0,\"errors\":[]}\ncff2=2024-03-05 10:20:00|I\niso=2024-03-06 10:00\niso2=2023-01-02 Mon\ne1=10|32|25|10|33\ne2=2024-03-31|2024-04-22|2000-04-23|false\nj1=2460375|3/5/2024|2460388|2/21/2024\nj2=2299150|10/14/1582|2299161|10/5/1582\nj3=1721426|1/1/1|10/15/1582|10/4/1582\nw=2|Tuesday|Tue|Thursday\nmn=Mar|March|Feb|February\nu=0|1709596800|false|2440588|2460375|false\nc1=29|29|28|29|29|30\nc2=2460375|2460388\nc3={\"date\":\"3\\/5\\/2024\",\"month\":3,\"day\":5,\"year\":2024,\"dow\":2,\"abbrevdayname\":\"Tue\",\"dayname\":\"Tuesday\",\"abbrevmonth\":\"Mar\",\"monthname\":\"March\"}|{\"date\":\"2\\/21\\/2024\",\"month\":2,\"day\":21,\"year\":2024,\"dow\":2,\"abbrevdayname\":\"Tue\",\"dayname\":\"Tuesday\",\"abbrevmonth\":\"Feb\",\"monthname\":\"February\"}\nc4={\"months\":{\"1\":\"January\",\"2\":\"February\",\"3\":\"March\",\"4\":\"April\",\"5\":\"May\",\"6\":\"June\",\"7\":\"July\",\"8\":\"August\",\"9\":\"September\",\"10\":\"October\",\"11\":\"November\",\"12\":\"December\"},\"abbrevmonths\":{\"1\":\"Jan\",\"2\":\"Feb\",\"3\":\"Mar\",\"4\":\"Apr\",\"5\":\"May\",\"6\":\"Jun\",\"7\":\"Jul\",\"8\":\"Aug\",\"9\":\"Sep\",\"10\":\"Oct\",\"11\":\"Nov\",\"12\":\"Dec\"},\"maxdaysinmonth\":31,\"calname\":\"Gregorian\",\"calsymbol\":\"CAL_GREGORIAN\"}|Julian|CAL_JULIAN|0,1\nk=01234|0123|021|0123\n", 0],
    'mb_kana_entity_mime' => [<<<'SRC'
<?php
function h($v){ return bin2hex($v); }
echo 'k1=', mb_convert_kana('０Ａｂギ', 'a'), '|', mb_convert_kana('0Abｷﾞ', 'A'), '|', h(mb_convert_kana('０Ａｂギ', 'a')), "\n";
echo 'k2=', h(mb_convert_kana(' 　x', 's')), '|', h(mb_convert_kana(' 　x', 'S')), "\n";
echo 'k3=', mb_convert_kana('アイガパ', 'k'), '|', h(mb_convert_kana('アイガパ', 'k')), "\n";
echo 'k4=', mb_convert_kana('ｱｲｶﾞﾊﾟ', 'K'), '|', h(mb_convert_kana('ｱｲｶﾞﾊﾟ', 'K')), "\n";
echo 'k5=', mb_convert_kana('あいがぱ', 'h'), '|', h(mb_convert_kana('あいがぱ', 'h')), "\n";
echo 'k6=', mb_convert_kana('ｱｲｶﾞﾊﾟ', 'H'), '|', h(mb_convert_kana('ｱｲｶﾞﾊﾟ', 'H')), "\n";
echo 'k7=', mb_convert_kana('アイガパ', 'c'), '|', mb_convert_kana('あいがぱ', 'C'), "\n";
echo 'k8=', mb_convert_kana('ガギグゲゴザジズゼゾダヂヅデドバビブベボパピプペポヴ', 'k'), "\n";
echo 'k9=', mb_convert_kana('ｶﾞｷﾞｸﾞｹﾞｺﾞｻﾞｼﾞｽﾞｾﾞｿﾞﾀﾞﾁﾞﾂﾞﾃﾞﾄﾞﾊﾞﾋﾞﾌﾞﾍﾞﾎﾞﾊﾟﾋﾟﾌﾟﾍﾟﾎﾟｳﾞ', 'K'), "\n";
echo 'k10=', mb_convert_kana('ァィゥェォッャュョヮヵヶ・ー', 'k'), '|', mb_convert_kana('ｧｨｩｪｫｯｬｭｮｦ･ｰ', 'K'), "\n";
echo 'k11=', mb_convert_kana('０Ａアイ', 'ak'), '|', mb_convert_kana('ｶﾀ', 'Ka'), "\n";
echo 'ne1=', mb_encode_numericentity('A中é', [0x80, 0x10FFFF, 0, 0x1FFFFF], 'UTF-8'), "\n";
echo 'ne2=', mb_encode_numericentity('中', [0x4E00, 0x9FFF, 0x1000, 0xFFFF], 'UTF-8'), "\n";
echo 'ne3=', mb_encode_numericentity('中', [0x4E00, 0x9FFF, 0, 0xFFF], 'UTF-8'), "\n";
echo 'ne4=', mb_encode_numericentity('A中B', [0, 0x7F, 0, 0xFFFFFF], 'UTF-8'), "\n";
echo 'ne5=', mb_encode_numericentity('é', [0x80, 0xFF, 0, 0xFFFFFF], 'ISO-8859-1'), "\n";
echo 'nd1=', mb_decode_numericentity('&#20013;&#x6587;&#233;', [0x80, 0x10FFFF, 0, 0x1FFFFF], 'UTF-8'), "\n";
echo 'nd2=', mb_decode_numericentity('&#20013;&#x6587;&#233;', [0, 0xFF, 0, 0xFFFFFF], 'UTF-8'), "\n";
echo 'nd3=', mb_decode_numericentity('&#x4E2D;&#20013;', [0x80, 0x10FFFF, 0, 0x1FFFFF], 'UTF-8'), "\n";
echo 'nd4=', h(mb_decode_numericentity('&#0;&#65;&#x42;', [0, 0x10FFFF, 0, 0xFFFFFF], 'UTF-8')), "\n";
$arr = ['k' => "caf\xE9", 'n' => ['x' => "na\xEFve"], 'i' => 5];
$ret = mb_convert_variables('UTF-8', 'ISO-8859-1', $arr);
echo 'cv=', var_export($ret, true), '|', h($arr['k']), '|', h($arr['n']['x']), '|', $arr['i'], "\n";
$s = "caf\xE9";
$ret2 = mb_convert_variables('UTF-8', 'ISO-8859-1', $s);
echo 'cv2=', var_export($ret2, true), '|', h($s), "\n";
$s3 = "caf\xE9";
$ret3 = mb_convert_variables('UTF-8', ['ISO-8859-1', 'ASCII'], $s3);
echo 'cv3=', var_export($ret3, true), '|', h($s3), "\n";
$x = "café";
$r = mb_convert_variables('ISO-8859-1', 'UTF-8', $x);
echo 'cv4=', var_export($r, true), '|', h($x), "\n";
echo 'mh1=', mb_encode_mimeheader('Hello 世界', 'UTF-8', 'B', "\r\n"), "\n";
echo 'mh2=', mb_encode_mimeheader('Hello 世界', 'UTF-8', 'Q', "\r\n"), "\n";
echo 'mh3=', mb_encode_mimeheader('Hello', 'UTF-8', 'B', "\r\n"), "\n";
echo 'mh5=', mb_encode_mimeheader('Café', 'ISO-8859-1', 'Q', "\r\n"), "\n";
echo 'mdh1=', mb_decode_mimeheader('=?UTF-8?B?5Lit5paH?='), "\n";
echo 'mdh2=', mb_decode_mimeheader('=?UTF-8?B?5Lit?= =?UTF-8?B?5paH?='), "\n";
echo 'mdh3=', mb_decode_mimeheader('A =?UTF-8?Q?Caf=C3=A9?= B'), "\n";
echo 'mdh4=', mb_decode_mimeheader('=?ISO-8859-1?Q?Caf=E9?='), "\n";
echo 'sp1=', json_encode(mb_split(',', 'a,b,,c')), '|', json_encode(mb_split('[,;]', 'a,b;c')), '|', json_encode(mb_split('', 'abc')), "\n";
echo 'sp2=', json_encode(mb_split('中', 'a中b中c')), '|', json_encode(mb_split('a+', 'baaacaa')), "\n";
echo 'sp3=', json_encode(mb_split(',', 'a,b,c', 2)), '|', json_encode(mb_split(',', 'a,b,c', -1)), "\n";
echo 're=', mb_regex_encoding(), '|', mb_regex_set_options(), '|', mb_regex_set_options('i'), '|', mb_regex_set_options(), '|', mb_regex_set_options(''), '|', mb_regex_set_options(), "\n";
echo 'ri=', mb_regex_encoding('ISO-8859-1') ? 'T' : 'F', '|', mb_regex_encoding(), '|', @mb_regex_encoding('bogus') ? 'T' : 'F', "\n";
echo 'ienc=', mb_internal_encoding(), "\n";
SRC, "k1=0Abギ|０Ａｂｷﾞ|304162e382ae\nk2=202078|e38080e3808078\nk3=ｱｲｶﾞﾊﾟ|efbdb1efbdb2efbdb6efbe9eefbe8aefbe9f\nk4=アイカ゛ハ゜|e382a2e382a4e382abe3829be3838fe3829c\nk5=ｱｲｶﾞﾊﾟ|efbdb1efbdb2efbdb6efbe9eefbe8aefbe9f\nk6=あいか゛は゜|e38182e38184e3818be3829be381afe3829c\nk7=あいがぱ|アイガパ\nk8=ｶﾞｷﾞｸﾞｹﾞｺﾞｻﾞｼﾞｽﾞｾﾞｿﾞﾀﾞﾁﾞﾂﾞﾃﾞﾄﾞﾊﾞﾋﾞﾌﾞﾍﾞﾎﾞﾊﾟﾋﾟﾌﾟﾍﾟﾎﾟｳﾞ\nk9=カ゛キ゛ク゛ケ゛コ゛サ゛シ゛ス゛セ゛ソ゛タ゛チ゛ツ゛テ゛ト゛ハ゛ヒ゛フ゛ヘ゛ホ゛ハ゜ヒ゜フ゜ヘ゜ホ゜ウ゛\nk10=ｧｨｩｪｫｯｬｭｮﾜヵヶ･ｰ|ァィゥェォッャュョヲ・ー\nk11=0Aｱｲ|カタ\nne1=A&#20013;&#233;\nne2=&#24109;\nne3=&#3629;\nne4=&#65;中&#66;\nne5=&#195;&#169;\nnd1=中文é\nnd2=&#20013;&#x6587;é\nnd3=中中\nnd4=004142\ncv='ISO-8859-1'|636166c3a9|6e61c3af7665|5\ncv2='ISO-8859-1'|636166c3a9\ncv3='ISO-8859-1'|636166c3a9\ncv4='UTF-8'|636166e9\nmh1=Hello =?UTF-8?B?5LiW55WM?=\nmh2=Hello =?UTF-8?Q?=E4=B8=96=E7=95=8C?=\nmh3=Hello\nmh5==?ISO-8859-1?Q?Caf=E9?=\nmdh1=中文\nmdh2=中文\nmdh3=A Café B\nmdh4=Café\nsp1=[\"a\",\"b\",\"\",\"c\"]|[\"a\",\"b\",\"c\"]|[\"abc\"]\nsp2=[\"a\",\"b\",\"c\"]|[\"b\",\"c\",\"\"]\nsp3=[\"a\",\"b,c\"]|[\"a\",\"b\",\"c\"]\nre=UTF-8|pr|ir|ir|r|r\nri=T|ISO-8859-1|F\nienc=UTF-8\n", 0],
    'proc_exec_shell' => [<<<'SRC'
<?php
echo 'se1=', preg_replace('/\s+/', ' ', trim(shell_exec('echo hello'))), "\n";
echo 'se2=', preg_replace('/\s+/', ' ', trim(shell_exec('echo a && echo b'))), "\n";
echo 'se3=', var_export(shell_exec('exit 7'), true), "\n";
$o = []; $c = -1;
$r = exec('echo a && echo b', $o, $c);
echo 'ex1=', var_export($r, true), '|', json_encode($o), '|', $c, "\n";
$o2 = []; $c2 = -1;
$r2 = exec('exit 5', $o2, $c2);
echo 'ex2=', var_export($r2, true), '|', json_encode($o2), '|', $c2, "\n";
ob_start();
$rs = system('echo hi', $cs);
$sysbuf = ob_get_clean();
echo 'sy=', (strpos($sysbuf, 'hi') !== false ? 'HI' : 'NO'), '|', var_export($rs, true), '|', $cs, "\n";
ob_start();
$rp = passthru('echo ho', $cp);
$ptbuf = ob_get_clean();
echo 'pt=', (strpos($ptbuf, 'ho') !== false ? 'HO' : 'NO'), '|', var_export($rp, true), '|', $cp, "\n";
$h = popen('echo p1 && echo p2', 'r');
echo 'po=', is_resource($h) ? preg_replace('/\s+/', ' ', trim(stream_get_contents($h))) : 'X', '|', pclose($h), "\n";
$h2 = popen('exit 4', 'r');
$d2 = stream_get_contents($h2);
echo 'po2=', var_export($d2, true), '|', pclose($h2), "\n";
$p = proc_open('echo q1 && echo q2', [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
$w = fwrite($pipes[0], "ignored\n");
fclose($pipes[0]);
$out = stream_get_contents($pipes[1]);
$err = stream_get_contents($pipes[2]);
fclose($pipes[1]);
fclose($pipes[2]);
$st = proc_get_status($p);
echo 'proc=', is_resource($p) ? 'R' : 'X', '|', $w, '|', preg_replace('/\s+/', ' ', trim($out)), '|', var_export($err, true), '|', ($st['running'] ? 'T' : 'F'), '|', $st['exitcode'], '|', proc_close($p), "\n";
$tf = sys_get_temp_dir() . '/aot_po_' . getmypid() . '.txt';
$p2 = proc_open('echo filed', [1 => ['file', $tf, 'w']], $pipes2);
$c3 = proc_close($p2);
echo 'pf=', $c3, '|', trim(file_get_contents($tf)), "\n";
unlink($tf);
$p3 = proc_open('exit 3', [1 => ['pipe', 'w']], $pp3);
$o3 = stream_get_contents($pp3[1]);
fclose($pp3[1]);
echo 'p3=', var_export($o3, true), '|', proc_close($p3), "\n";
$bt = `echo bt1 && echo bt2`;
echo 'bt=', preg_replace('/\s+/', ' ', trim($bt)), "\n";
SRC, "se1=hello\nse2=a b\nse3=NULL\nex1='b'|[\"a\",\"b\"]|0\nex2=''|[]|5\nsy=HI|'hi'|0\npt=HO|NULL|0\npo=p1 p2|0\npo2=''|4\nproc=R|8|q1 q2|''|F|0|0\npf=0|filed\np3=''|3\nbt=bt1 bt2\n", 0],
    'stream_socket_select' => [<<<'SRC'
<?php
$tf = sys_get_temp_dir() . '/aot_selall_' . getmypid() . '.txt';
file_put_contents($tf, 'abc');
$fh = fopen($tf, 'r');
echo 'loc=', var_export(stream_is_local($fh), true), '|', stream_set_chunk_size($fh, 128), '|', var_export(stream_supports_lock($fh), true), "\n";
$r = [$fh]; $w = null; $ex = null;
echo 'filesel=', var_export(stream_select($r, $w, $ex, 0, 0), true), '|', count($r), '|', fread($fh, 3), "\n";
echo 'filebuf=', var_export(@set_file_buffer($fh, 0), true), "\n";
fclose($fh);
echo 'filebuf2=', var_export(@set_file_buffer($fh, 0), true), "\n";
unlink($tf);
echo 'owr=', var_export(output_add_rewrite_var('k', 'v'), true), '|', var_export(output_reset_rewrite_vars(), true), "\n";

$port = 31000 + (getmypid() % 4000);
$srv = false;
for ($t = 0; $t < 20; $t++) {
    $p = $port + $t * 7;
    $srv = @stream_socket_server("tcp://127.0.0.1:$p", $e, $s);
    if ($srv !== false) { $port = $p; break; }
}
$cli = fsockopen('127.0.0.1', $port, $ce, $cm, 5);
$acc = stream_socket_accept($srv, 5);
echo 'srvloc=', var_export(stream_is_local($srv), true), '|', var_export(stream_supports_lock($srv), true), "\n";
echo 'cliloc=', var_export(stream_is_local($cli), true), '|', var_export(stream_supports_lock($cli), true), "\n";
echo 'sbs=', var_export(stream_set_blocking($cli, false), true), '|', var_export(stream_set_timeout($cli, 1), true), "\n";
echo 'meta=', json_encode(socket_get_status($cli)), "\n";
echo 'sce=', var_export(socket_clear_error(), true), "\n";
$r = [$cli]; $w = null; $ex = null;
echo 'empty=', var_export(stream_select($r, $w, $ex, 0, 0), true), '|', count($r), "\n";
fwrite($acc, 'ping');
$r = [$cli]; $w = [$cli]; $ex = [];
$n = stream_select($r, $w, $ex, 2, 0);
echo 'sel=', var_export($n, true), '|', count($r), '|', count($w), '|', count($ex), '|', fread($cli, 16), "\n";
fclose($acc); fclose($cli); fclose($srv);

$port2 = 35000 + (getmypid() % 4000);
$srv2 = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
$ok = false;
for ($t = 0; $t < 20; $t++) {
    $p = $port2 + $t * 7;
    if (@socket_bind($srv2, '127.0.0.1', $p) && @socket_listen($srv2)) { $port2 = $p; $ok = true; break; }
}
echo 'srv2=', $ok ? 'T' : 'F', "\n";
$cli2 = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
echo 'conn=', socket_connect($cli2, '127.0.0.1', $port2) ? 'T' : 'F', "\n";
$acc2 = socket_accept($srv2);
$r = [$cli2]; $w = null; $e = null;
$n = socket_select($r, $w, $e, 0, 0);
echo 'sempty=', var_export($n, true), '|', count($r), "\n";
socket_write($acc2, 'hi');
$r = [$cli2]; $w = [$cli2]; $e = null;
$n = socket_select($r, $w, $e, 1, 0);
echo 'ssel=', var_export($n, true), '|', count($r), '|', count($w), '|', socket_read($cli2, 8), "\n";
echo 'sbo=', var_export(socket_set_block($acc2), true), '|', var_export(socket_set_nonblock($acc2), true), '|', var_export(socket_clear_error(), true), "\n";
socket_close($acc2); socket_close($cli2); socket_close($srv2);
SRC, "loc=true|8192|true\nfilesel=1|1|abc\nfilebuf=-1\nfilebuf2=false\nowr=true|true\nsrvloc=false|false\ncliloc=false|false\nsbs=true|true\nmeta={\"timed_out\":false,\"blocked\":false,\"eof\":false,\"stream_type\":\"tcp_socket\\/ssl\",\"mode\":\"r+\",\"unread_bytes\":0,\"seekable\":false}\nsce=NULL\nempty=0|0\nsel=2|1|1|0|ping\nsrv2=T\nconn=T\nsempty=0|0\nssel=2|1|1|hi\nsbo=true|true|NULL\n", 0],
    'html_table_constants_resources' => [<<<'SRC'
<?php
echo 'hs=', json_encode(get_html_translation_table(HTML_SPECIALCHARS, ENT_COMPAT)), "\n";
echo 'hsq=', json_encode(get_html_translation_table(HTML_SPECIALCHARS, ENT_QUOTES)), "\n";
echo 'hsn=', json_encode(get_html_translation_table(HTML_SPECIALCHARS, ENT_NOQUOTES)), "\n";
$t = get_html_translation_table(HTML_ENTITIES, ENT_COMPAT, 'UTF-8');
echo 'he=', count($t), '|', json_encode(['&' => $t['&'], '"' => $t['"'], "'" => @$t["'"], ' ' => @$t[' '], 'é' => $t['é'], '€' => $t['€']]), "\n";
$t2 = get_html_translation_table(HTML_ENTITIES, ENT_QUOTES, 'UTF-8');
echo 'heq=', count($t2), '|', var_export($t2["'"], true), "\n";
$t3 = get_html_translation_table(HTML_ENTITIES, ENT_QUOTES | ENT_HTML5, 'UTF-8');
echo 'he5=', count($t3) > 200 ? 'M' : 'S', '|', var_export($t3["'"], true), "\n";
$c = get_defined_constants();
echo 'dc=', count($c) > 100 ? 'M' : 'S', '|', ($c['PHP_EOL'] === PHP_EOL ? 'E' : 'X'), '|', $c['ENT_QUOTES'], '|', $c['JSON_HEX_TAG'], '|', $c['PREG_PATTERN_ORDER'], '|', $c['CAL_GREGORIAN'], '|', $c['HTML_ENTITIES'], "\n";
$cat = get_defined_constants(true);
echo 'dck=', (isset($cat['Core']['PHP_EOL']) ? 'C' : 'x'), (isset($cat['pcre']['PREG_PATTERN_ORDER']) ? 'P' : 'x'), (isset($cat['json']['JSON_HEX_TAG']) ? 'J' : 'x'), (isset($cat['calendar']['CAL_GREGORIAN']) ? 'A' : 'x'), "\n";
$flag = true;
$c2 = get_defined_constants($flag);
echo 'dcd=', (isset($c2['Core']['PHP_EOL']) ? 'Y' : 'N'), "\n";
echo 'sc=', (in_array('ArrayObject', spl_classes()) ? 'A' : 'x'), (in_array('SplQueue', spl_classes()) ? 'Q' : 'x'), (count(spl_classes()) > 5 ? 'M' : 'S'), "\n";
$b = count(get_resources('stream'));
$tf = sys_get_temp_dir() . '/aot_res_' . getmypid() . '.txt';
$fh = fopen($tf, 'w');
$os = count(get_resources('stream'));
$of = var_export(@get_resources('other'), true);
fclose($fh);
unlink($tf);
echo 'gr=', ($os === $b + 1 ? 'T' : 'F'), '|', $of, '|', (count(get_resources('stream')) === $b ? 'T' : 'F'), "\n";
SRC, "hs={\"\\\"\":\"&quot;\",\"&\":\"&amp;\",\"<\":\"&lt;\",\">\":\"&gt;\"}\nhsq={\"\\\"\":\"&quot;\",\"&\":\"&amp;\",\"'\":\"&#039;\",\"<\":\"&lt;\",\">\":\"&gt;\"}\nhsn={\"&\":\"&amp;\",\"<\":\"&lt;\",\">\":\"&gt;\"}\nhe=252|{\"&\":\"&amp;\",\"\\\"\":\"&quot;\",\"'\":null,\" \":null,\"\\u00e9\":\"&eacute;\",\"\\u20ac\":\"&euro;\"}\nheq=253|'&#039;'\nhe5=M|'&apos;'\ndc=M|E|3|1|1|0|1\ndck=CPJA\ndcd=Y\nsc=AQM\ngr=T|false|T\n", 0],
    'zlib_deflate_inflate' => [<<<'SRC'
<?php
$s1 = 'hello hello hello world';
$s2 = str_repeat('The quick brown fox jumps over the lazy dog. ', 40);
$s3 = '';
$s4 = '';
for ($i = 0; $i < 12; $i++) $s4 .= md5('chunk' . $i);
$samples = ['s1' => $s1, 's2' => $s2, 's3' => $s3, 's4' => $s4];
$vec = [
    's1_dyn' => 'eJzLSM3JyVfIQCLL84tyUgBofQjF',
    's1_gz' => 'H4sIAAAAAAAACstIzcnJV8hAIsvzi3JSACbmWoEXAAAA',
    's1_raw' => 'y0jNyclXyEAiy/OLclIA',
    's2_dyn' => 'eJwLyUhVKCzNTM5WSCrKL89TSMuvUMgqzS0oVsgvSy1SKAFK5yRWVSqk5KfrKYSMKh5VPKp4VPGo4lHFw0sxAIgKhjc=',
    's2_gz' => 'H4sIAAAAAAACCgvJSFUoLM1MzlZIKsovz1NIy69QyCrNLShWyC9LLVIoAUrnJFZVKqTkp+sphIwqHlU8qnhU8ajiUcXDSzEA5sOVZAgHAAA=',
    's2_stored' => 'eAEBCAf3+FRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIFRoZSBxdWljayBicm93biBmb3gganVtcHMgb3ZlciB0aGUgbGF6eSBkb2cuIIgKhjc=',
    's2_raw' => 'AQgH9/hUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9nLiA=',
    's3_gz' => 'H4sIAAAAAAAACgMAAAAAAAAAAAA=',
    's3_zlib' => 'eJwDAAAAAAE=',
    's3_raw' => 'AwA=',
    's4_dyn' => 'eNoVj8cRBEEMAlOSN+GMXP4h3N4TqmgAwsIPNQ6oZablofMEO5IBeDRq1tWCr/TmahsS7zU1TccXigm9PGo7xMzBZbIXs1mbxo+21A46KuXaHPittX2Ne49baXt3tTKAePwa5Ma8lFLZxQtzKhkXoI/EPicR/EXgs9IL4EIEExTx1quR/i5l+YzqV1WLQ1F8YixVLNE3GM8pUFvwow31KqE8mP6AE+dgFdiyJ3+erHcPuhEopONeMvc0P8d54GifEFvqR0FL8IwGrS6GHSCUsThx9pVmp7/Lmm/QD9K+akk=',
    's4_gz' => 'H4sIAAAAAAACChWPxxEEQQwCU5I34Yxc/iHc3hOqaADCwg81DqhlpuWh8wQ7kgF4NGrW1YKv9OZqGxLvNTVNxxeKCb08ajvEzMFlshezWZvGj7bUDjoq5doc+K21fY17j1tpe3e1MoB4/BrkxryUUtnFC3MqGRegj8Q+JxH8ReCz0gvgQgQTFPHWq5H+LmX5jOpXVYtDUXxiLFUs0TcYzylQW/CjDfUqoTyY/oAT52AV2LInf56sdw+6ESik414y9zQ/x3ngaJ8QW+pHQUvwjAatLoYdIJSxOHH2lWanv8uab9AP11hLWIABAAA=',
    's2_gzopts' => 'H4sIHAAAAAAAAwYAQUICAHh5bmFtZS50eHQAbm90ZQALyUhVKCzNTM5WSCrKL89TSMuvUMgqzS0oVsgvSy1SKAFK5yRWVSqk5KfrKYSMKh5VPKp4VPGo4lHFw0sxAObDlWQIBwAA',
];
$exp = [
    's1_dyn' => $s1,
    's1_gz' => $s1,
    's1_raw' => $s1,
    's2_dyn' => $s2,
    's2_gz' => $s2,
    's2_stored' => $s2,
    's2_raw' => $s2,
    's3_gz' => $s3,
    's3_zlib' => $s3,
    's3_raw' => $s3,
    's4_dyn' => $s4,
    's4_gz' => $s4,
    's2_gzopts' => $s2,
];
foreach ($samples as $k => $s) {
    $gz = gzencode($s);
    $zl = gzcompress($s);
    $raw = gzdeflate($s);
    echo 'RT ', $k, ' ',
        (gzdecode($gz) === $s ? 'T' : 'F'),
        (gzuncompress($zl) === $s ? 'T' : 'F'),
        (gzinflate($raw) === $s ? 'T' : 'F'),
        (zlib_decode($gz) === $s ? 'T' : 'F'),
        (zlib_decode($zl) === $s ? 'T' : 'F'),
        (zlib_decode($raw) === $s ? 'T' : 'F'),
        '|', (substr($gz, 0, 3) === "\x1f\x8b\x08" ? 'G' : 'x'),
        (ord($zl[0]) === 0x78 ? 'Z' : 'x'),
        ((ord($raw[0]) & 0x0F) === 8 ? 'R' : 'x'), "\n";
    echo 'ZE ', $k, ' ',
        (zlib_encode($s, ZLIB_ENCODING_GZIP) === $gz ? 'T' : 'F'),
        (zlib_encode($s, ZLIB_ENCODING_DEFLATE) === $zl ? 'T' : 'F'),
        (zlib_encode($s, ZLIB_ENCODING_RAW) === $raw ? 'T' : 'F'), "\n";
}
foreach ($vec as $k => $b64) {
    $d = base64_decode($b64);
    echo 'DEC ', $k, ' ',
        (@gzdecode($d) === $exp[$k] ? 'T' : 'F'),
        (@gzuncompress($d) === $exp[$k] ? 'T' : 'F'),
        (@gzinflate($d) === $exp[$k] ? 'T' : 'F'),
        (@zlib_decode($d) === $exp[$k] ? 'T' : 'F'), "\n";
}
echo 'ERR ', var_export(@gzdecode('bad'), true), '|', var_export(@gzuncompress('bad'), true), '|',
    var_export(@gzinflate('bad'), true), '|', var_export(@zlib_decode('bad'), true), '|',
    var_export(@zlib_encode('abc', 999), true), "\n";
echo 'ML ', var_export(@gzdecode(base64_decode($vec['s2_gz']), 10), true), '|',
    var_export(@gzinflate(base64_decode($vec['s2_stored']), 10), true), "\n";
echo 'CONST ', ZLIB_ENCODING_RAW, '|', ZLIB_ENCODING_DEFLATE, '|', ZLIB_ENCODING_GZIP, "\n";
SRC, "RT s1 TTTTTT|GZx\nZE s1 TTT\nRT s2 TTTTTT|GZx\nZE s2 TTT\nRT s3 TTTTTT|GZx\nZE s3 TTT\nRT s4 TTTTTT|GZx\nZE s4 TTT\nDEC s1_dyn FTFT\nDEC s1_gz TFFT\nDEC s1_raw FFTT\nDEC s2_dyn FTFT\nDEC s2_gz TFFT\nDEC s2_stored FTFT\nDEC s2_raw FFTT\nDEC s3_gz TFFT\nDEC s3_zlib FTFT\nDEC s3_raw FFTT\nDEC s4_dyn FTFT\nDEC s4_gz TFFT\nDEC s2_gzopts TFFT\nERR false|false|false|false|false\nML false|false\nCONST -15|15|31\n", 0],
    'gzip_file_streams' => [<<<'SRC'
<?php
$f1 = sys_get_temp_dir() . '/aot_gz_' . getmypid() . '.gz';
$z = gzopen($f1, 'wb');
echo 'wo=', ($z !== false ? 'T' : 'F'), '|', gzwrite($z, "line1\nline2\nline3\n"), '|', gzputs($z, 'end'), "\n";
echo 'wtell=', gztell($z), '|weof=', var_export(gzeof($z), true), "\n";
echo 'wclose=', var_export(gzclose($z), true), '|close2=', var_export(@gzclose($z), true), "\n";
echo 'gzfile=', json_encode(gzfile($f1)), "\n";
$z = gzopen($f1, 'rb');
echo 'r0=', var_export(gzeof($z), true), '|getc=', gzgetc($z), '|gets=', var_export(gzgets($z), true), "\n";
echo 'read=', var_export(gzread($z, 5), true), '|tell=', gztell($z), '|eof=', var_export(gzeof($z), true), "\n";
echo 'rew=', var_export(gzrewind($z), true), '|seek=', gzseek($z, 6, SEEK_SET), '|gets=', var_export(gzgets($z), true), "\n";
echo 'seekcur=', gzseek($z, 1, SEEK_CUR), '|read=', var_export(gzread($z, 3), true), "\n";
echo 'seekend=', @gzseek($z, 0, SEEK_END), '|seekneg=', @gzseek($z, -1, SEEK_SET), "\n";
echo 'pass=', gzpassthru($z), "\n";
gzclose($z);
$f2 = sys_get_temp_dir() . '/aot_gz_plain_' . getmypid() . '.txt';
file_put_contents($f2, "plain1\nplain2\n");
$z = gzopen($f2, 'rb');
echo 'plain=', var_export(gzread($z, 100), true), '|eof=', var_export(gzeof($z), true), "\n";
gzclose($z);
echo 'plainfile=', json_encode(gzfile($f2)), "\n";
$za = gzopen($f1, 'ab');
echo 'app=', gzwrite($za, "more\n"), '|', gzclose($za), "\n";
echo 'afterapp=', json_encode(gzfile($f1)), "\n";
echo 'badmode=', var_export(@gzopen($f1, 'q'), true), '|plus=', var_export(@gzopen($f1, 'r+b'), true),
    '|missing=', var_export(@gzopen($f1 . '.nope', 'rb'), true), '|gzfilemiss=', var_export(@gzfile($f1 . '.nope'), true), "\n";
$r0 = gzopen($f1, 'rb');
echo 'r0len=', var_export(@gzread($r0, 0), true), "\n";
gzclose($r0);
unlink($f1);
unlink($f2);
SRC, "wo=T|18|3\nwtell=21|weof=false\nwclose=true|close2=false\ngzfile=[\"line1\\n\",\"line2\\n\",\"line3\\n\",\"end\"]\nr0=false|getc=l|gets='ine1\n'\nread='line2'|tell=11|eof=false\nrew=true|seek=0|gets='line2\n'\nseekcur=0|read='ine'\nseekend=-1|seekneg=-1\npass=3\nend5\nplain='plain1\nplain2\n'|eof=true\nplainfile=[\"plain1\\n\",\"plain2\\n\"]\napp=5|1\nafterapp=[\"line1\\n\",\"line2\\n\",\"line3\\n\",\"endmore\\n\"]\nbadmode=false|plus=false|missing=false|gzfilemiss=false\nr0len=false\n", 0],
    'core_math_sun_services' => [<<<'SRC'
<?php
date_default_timezone_set('UTC');
echo 'math=', sprintf('%.10f', atanh(0.5)), '|', var_export(atanh(1.0), true), '|',
    var_export(atanh(-1.0), true), '|', var_export(atanh(2.0), true), '|',
    sprintf('%.10f', asinh(1.0)), '|', sprintf('%.10f', asinh(-1.0)), '|',
    sprintf('%.10f', acosh(1.0)), '|', var_export(acosh(0.5), true), "\n";
$t = 1592740800;
echo 'sunrise=', date_sunrise($t), '|', date_sunrise($t, SUNFUNCS_RET_TIMESTAMP, 39.9, 116.4, 90.83, 8),
    '|', sprintf('%.9f', date_sunrise($t, SUNFUNCS_RET_DOUBLE, 39.9, 116.4, 90.83, 8)), "\n";
echo 'sunset=', date_sunset($t), '|', date_sunset($t, SUNFUNCS_RET_TIMESTAMP, 39.9, 116.4, 90.83, 8), "\n";
echo 'suninfo=', json_encode(date_sun_info($t, 39.9, 116.4)), "\n";
echo 'polar=', var_export(@date_sunrise($t, SUNFUNCS_RET_STRING, 70, 0, 90.83, 0), true), '|',
    json_encode(date_sun_info($t, 70, 0)), "\n";
echo 'serv=', getservbyname('http', 'tcp'), '|', getservbyport(443, 'tcp'), '|',
    getprotobyname('tcp'), '|', getprotobynumber(17), '|',
    var_export(getservbyname('nope', 'tcp'), true), "\n";
echo 'misc=U', '|',
    var_export(get_cfg_var('no_such_ini_key_xyz'), true), '|',
    (is_int(gc_mem_caches()) ? 'I' : 'F'), '|', json_encode(ob_list_handlers()), '|',
    (is_array(pdo_drivers()) ? 'A' : 'F'), '|',
    json_encode(get_mangled_object_vars(new stdClass)), "\n";
echo 'spl=', var_export(spl_autoload_extensions(), true), '|',
    var_export(spl_autoload_extensions('.php,.inc'), true), '|',
    var_export(spl_autoload_extensions(), true), "\n";
echo 'log=', var_export(openlog('aot', LOG_PID, LOG_USER), true), '|',
    var_export(syslog(LOG_INFO, 'hi'), true), '|', var_export(closelog(), true), "\n";
class CFABase { public static function who() { return self::class; } }
class CFASub extends CFABase {
    public function run() {
        return forward_static_call('strtoupper', 'abc') . '|'
            . forward_static_call_array('strtoupper', ['xyz']);
    }
}
echo 'fwd=', (new CFASub())->run(), "\n";
$f = sys_get_temp_dir() . '/aot_core_' . getmypid() . '.gz';
file_put_contents($f, gzencode('hi there' . "\n"));
ob_start();
$n = readgzfile($f);
$buf = ob_get_clean();
echo 'rgz=', var_export($n, true), '|', var_export($buf, true), "\n";
echo 'ino=', (fileinode($f) === false ? 'F' : 'I'), '|chgrp=', var_export(chgrp($f, 'root'), true),
    '|ftok=', (is_int(ftok($f, 'a')) ? 'I' : 'F'), "\n";
unlink($f);
SRC, "math=0.5493061443|INF|-INF|NAN|0.8813735870|-0.8813735870|0.0000000000|NAN\nsunrise=02:34|1592685872|4.742323036\nsunset=16:47|1592740076\nsuninfo={\"sunrise\":1592685963,\"sunset\":1592739985,\"transit\":1592712974,\"civil_twilight_begin\":1592683999,\"civil_twilight_end\":1592741949,\"nautical_twilight_begin\":1592681502,\"nautical_twilight_end\":1592744446,\"astronomical_twilight_begin\":1592678589,\"astronomical_twilight_end\":1592747359}\npolar=false|{\"sunrise\":true,\"sunset\":true,\"transit\":1592740914,\"civil_twilight_begin\":true,\"civil_twilight_end\":true,\"nautical_twilight_begin\":true,\"nautical_twilight_end\":true,\"astronomical_twilight_begin\":true,\"astronomical_twilight_end\":true}\nserv=80|https|6|udp|false\nmisc=U|false|I|[]|A|[]\nspl='.inc,.php'|'.php,.inc'|'.php,.inc'\nlog=true|true|true\nfwd=ABC|XYZ\nrgz=9|'hi there\n'\nino=I|chgrp=false|ftok=I\n", 0],
    'dns_host_resolution' => [<<<'SRC'
<?php
echo 'const=', DNS_A, ',', DNS_NS, ',', DNS_MX, ',', DNS_ANY, "\n";
echo 'check=', var_export(checkdnsrr('localhost', 'A'), true), '|',
    var_export(checkdnsrr('localhost', 'MX'), true), '|',
    var_export(dns_check_record('localhost', 'A'), true), "\n";
echo 'rec=', json_encode(dns_get_record('localhost', DNS_A)), "\n";
$mx = [];
$wt = [];
echo 'mx=', var_export(getmxrr('localhost', $mx, $wt), true), '|', json_encode($mx), '|', json_encode($wt), "\n";
echo 'by=', gethostbyname('localhost'), '|',
    (gethostbyaddr('127.0.0.1') === false ? 'F' : 'S'), '|',
    (gethostname() !== false && strlen(gethostname()) > 0 ? 'S' : 'X'), "\n";
SRC, "const=1,2,16384,268435456\ncheck=true|false|true\nrec=[]\nmx=false|[]|[]\nby=127.0.0.1|S|S\n", 0],
    'zlib_incremental' => [<<<'SRC'
<?php
echo 'const=', ZLIB_ENCODING_RAW, ',', ZLIB_ENCODING_GZIP, ',', ZLIB_SYNC_FLUSH, ',',
    ZLIB_FINISH, ',', ZLIB_OK, ',', ZLIB_STREAM_END, "\n";
$c = deflate_init(ZLIB_ENCODING_GZIP, ['level' => 6]);
$a = deflate_add($c, 'hello ', ZLIB_NO_FLUSH);
$full = deflate_add($c, 'hello world', ZLIB_FINISH);
echo 'step=', (is_string($a) ? 'S' : 'F'), '|', (strlen($full) > 0 ? 'B' : 'E'), '|',
    var_export(gzdecode($a . $full), true), "\n";
$ic = inflate_init(ZLIB_ENCODING_GZIP);
$out = inflate_add($ic, $a . $full);
echo 'inf=', var_export($out, true), '|', (is_int(inflate_get_status($ic)) ? 'I' : 'F'),
    '|', (inflate_get_read_len($ic) > 0 ? 'P' : 'Z'), "\n";
echo 'ct=', var_export(zlib_get_coding_type(), true), "\n";
$f = sys_get_temp_dir() . '/aot_zinc_' . getmypid() . '.gz';
file_put_contents($f, gzencode("line1\n<b>tag</b>\nline3\n"));
$z = gzopen($f, 'rb');
echo 'gzss=', var_export(@gzgetss($z, 128, '<br>'), true), "\n";
gzclose($z);
unlink($f);
SRC, "const=-15,31,2,4,0,1\nstep=S|B|'hello hello world'\ninf='hello hello world'|I|P\nct=false\ngzss='line1\n'\n", 0],
    'socket_extended_api' => [<<<'SRC'
<?php
$srv = socket_create_listen(18788, 4);
echo 'srv=', ($srv === false ? 'F' : 'T'), "\n";
$cli = socket_create(2, 1, 0);
echo 'conn=', var_export(socket_connect($cli, '127.0.0.1', 18788), true), "\n";
$acc = socket_accept($srv);
echo 'acc=', ($acc === false ? 'F' : 'T'), "\n";
socket_write($cli, 'ping');
echo 'got=', socket_read($acc, 8), "\n";
socket_close($acc);
socket_close($cli);
socket_close($srv);
$pair = [];
$ok = socket_create_pair(2, 1, 0, $pair);
echo 'pair=', var_export($ok, true), '|cnt=', count($pair), "\n";
if ($ok) {
    socket_write($pair[0], 'hello');
    echo 'msg=', socket_read($pair[1], 8), "\n";
    socket_close($pair[0]);
    socket_close($pair[1]);
}
SRC, "srv=T\nconn=true\nacc=T\ngot=ping\npair=true|cnt=2\nmsg=hello\n", 0],
    'mb_ereg_mhash_fileinfo_stream' => [<<<'SRC'
<?php
$m = null;
echo 'ere=', var_export(@mb_ereg('a(b+)c', 'xxabbbcyy', $m), true), '|', json_encode($m), "\n";
echo 'ere_fail=', var_export(@mb_ereg('zzz', 'abc', $m), true), '|', json_encode($m), "\n";
echo 'eregi=', var_export(@mb_eregi('ABC', 'xxabcyy', $m2), true), '|', json_encode($m2), "\n";
echo 'match=', var_export(@mb_ereg_match('^\\d+$', '12345'), true), '|',
    var_export(@mb_ereg_match('^\\d+$', '12a45'), true), '|',
    var_export(@mb_ereg_match('abc', 'abcdef'), true), '|',
    var_export(@mb_ereg_match('abc', 'xabc'), true), "\n";
echo 'rep=', var_export(@mb_ereg_replace('([0-9]+)', '[\\1]', 'a1b22'), true), "\n";
echo 'rep_i=', var_export(@mb_eregi_replace('x', 'y', 'axbx'), true), "\n";
echo 'rep_cb=', @mb_ereg_replace_callback('([0-9]+)', function ($x) { return '<' . $x[1] . '>'; }, 'a1b22'), "\n";
echo 'split=', json_encode(@mb_split('[,;]', 'a,b;c', 2)), '|', json_encode(@mbsplit('[,;]', 'a,b;c')), "\n";
echo 'alias=', var_export(@mbereg('a(b+)c', 'xxabbbcyy', $m3), true), '|', json_encode($m3), '|',
    var_export(@mbereg_match('^\\d+$', '99'), true), "\n";
@mb_ereg_search_init('alpha beta gamma', '[a-z]+');
echo 's1=', var_export(mb_ereg_search(), true), '|', json_encode(mb_ereg_search_getregs()), '|', mb_ereg_search_getpos(), "\n";
echo 's2=', json_encode(mb_ereg_search_pos()), '|', mb_ereg_search_getpos(), '|', json_encode(mb_ereg_search_regs()), "\n";
echo 's3=', var_export(mb_ereg_search(), true), '|', json_encode(mb_ereg_search_getregs()), '|', mb_ereg_search_getpos(), "\n";
echo 's4=', var_export(mb_ereg_search(), true), "\n";
echo 's5=', var_export(mb_ereg_search_setpos(6), true), '|', var_export(mb_ereg_search(), true), '|',
    json_encode(mb_ereg_search_getregs()), '|', mb_ereg_search_getpos(), "\n";
echo 'mh=', bin2hex(@mhash(MHASH_MD5, 'abc')), '|', @mhash_get_hash_name(MHASH_MD5), '|',
    @mhash_get_block_size(MHASH_SHA256), '|', @mhash_count(), "\n";
echo 's2k=', bin2hex(@mhash_keygen_s2k(MHASH_MD5, 'password', 'salt', 16)), "\n";
echo 'hm=', bin2hex(@mhash(MHASH_SHA1, 'data', 'key')), '|', bin2hex(hash_hmac('sha1', 'data', 'key', true)), "\n";
$fi = finfo_open(FILEINFO_MIME_TYPE);
echo 'fb=', finfo_buffer($fi, 'hello'), '|', finfo_buffer($fi, '{"a":1}'), '|',
    finfo_buffer($fi, "\x89PNG\r\n\x1a\n" . str_repeat("\0", 16)), '|',
    finfo_buffer($fi, "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" . str_repeat("\0", 20)), "\n";
$f = tempnam(sys_get_temp_dir(), 'aot_mime_');
file_put_contents($f, '{"x":2}');
echo 'ff=', finfo_file($fi, $f), '|mc=', mime_content_type($f), '|miss=', var_export(@finfo_file($fi, $f . '.nope'), true), "\n";
finfo_close($fi);
unlink($f);
echo 'tzv=', timezone_version_get(), '|abbr=', timezone_name_from_abbr('EST'), '|',
    var_export(timezone_name_from_abbr('XYZ'), true), "\n";
$tz = new DateTimeZone('UTC');
echo 'loc=', json_encode(timezone_location_get($tz)), '|tr=', json_encode(timezone_transitions_get($tz, 0, 100000)), "\n";
$a = new DateTimeZone('Asia/Shanghai');
$l2 = timezone_location_get($a);
echo 'loc2=', $l2['country_code'], '|', $l2['comments'], '|', json_encode(timezone_transitions_get($a, 0, 100)), "\n";
$abl = timezone_abbreviations_list();
echo 'abl=', (count($abl) > 5 ? 'M' : 'S'), '|', json_encode($abl['est'][0]), "\n";
$tf = tempnam(sys_get_temp_dir(), 'aot_sf_');
$fp = fopen($tf, 'w+');
$sf = stream_filter_append($fp, 'string.toupper');
echo 'sf=', ($sf === false ? 'F' : 'T'), '|rm=', var_export(stream_filter_remove($sf), true),
    '|rm2=', var_export(@stream_filter_remove($sf), true), "\n";
fclose($fp);
unlink($tf);
class CompatWrap {}
echo 'wr=', var_export(stream_wrapper_register('aotx', 'CompatWrap'), true), '|',
    var_export(@stream_wrapper_register('aotx', 'CompatWrap'), true), '|',
    var_export(stream_wrapper_unregister('aotx'), true), '|',
    var_export(@stream_wrapper_restore('aotx'), true), "\n";
SRC, "ere=5|[\"abbbc\",\"bbb\"]\nere_fail=false|[]\neregi=3|[\"abc\"]\nmatch=true|false|true|false\nrep='a[1]b[22]'\nrep_i='ayby'\nrep_cb=a<1>b<22>\nsplit=[\"a\",\"b;c\"]|[\"a\",\"b\",\"c\"]\nalias=5|[\"abbbc\",\"bbb\"]|true\ns1=true|[\"alpha\"]|5\ns2=[6,4]|10|[\"gamma\"]\ns3=false|false|16\ns4=false\ns5=true|true|[\"beta\"]|10\nmh=900150983cd24fb0d6963f7d28e17f72|MD5|32|34\ns2k=626cab462d0ec4eacc809ffc36d716ce\nhm=104152c5bfdca07bc633eebd46199f0255c9f49d|104152c5bfdca07bc633eebd46199f0255c9f49d\nfb=text/plain|application/json|application/octet-stream|image/png\nff=application/json|mc=application/json|miss=false\ntzv=2019.3|abbr=America/New_York|false\nloc={\"country_code\":\"??\",\"latitude\":0,\"longitude\":0,\"comments\":\"\"}|tr=[{\"ts\":0,\"time\":\"1970-01-01T00:00:00+0000\",\"offset\":0,\"isdst\":false,\"abbr\":\"UTC\"}]\nloc2=CN|Beijing Time|[{\"ts\":0,\"time\":\"1970-01-01T00:00:00+0000\",\"offset\":28800,\"isdst\":false,\"abbr\":\"CST\"}]\nabl=M|{\"dst\":false,\"offset\":-18000,\"timezone_id\":\"America\\/New_York\"}\nsf=T|rm=true|rm2=false\nwr=true|false|true|false\n", 0],
    'image_meta_stream_tools' => [<<<'SRC'
<?php
$gif = base64_decode('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7');
echo 'gif=', json_encode(getimagesizefromstring($gif)), "\n";
$png = base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAIAAAADCAIAAAA2iEnWAAAAFElEQVR4nGP8z8DAwMDAxMDAwMDAAAANHQEDasKb6QAAAABJRU5ErkJggg==');
echo 'png=', json_encode(getimagesizefromstring($png)), "\n";
$bmp = "\x42\x4d" . pack('V', 70) . "\0\0\0\0" . pack('V', 54) . pack('V', 40) . pack('V', 4) . pack('V', 3) . pack('v', 1) . pack('v', 24) . str_repeat("\0", 24);
echo 'bmp=', json_encode(getimagesizefromstring($bmp)), "\n";
$jpg = base64_decode('/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=');
echo 'jpg=', json_encode(getimagesizefromstring($jpg)), "\n";
echo 'bad=', var_export(@getimagesizefromstring('not an image'), true), "\n";
$f = tempnam(sys_get_temp_dir(), 'aot_img_');
file_put_contents($f, $png);
$ii = [];
$r = getimagesize($f, $ii);
echo 'file=', json_encode($r), '|info=', json_encode($ii), '|miss=', var_export(@getimagesize($f . '.nope'), true), "\n";
unlink($f);
echo 'mime=', image_type_to_mime_type(IMAGETYPE_GIF), '|', image_type_to_mime_type(IMAGETYPE_PNG), '|', image_type_to_mime_type(999), "\n";
echo 'ext=', image_type_to_extension(IMAGETYPE_GIF), '|', image_type_to_extension(IMAGETYPE_GIF, false), '|', var_export(image_type_to_extension(999), true), "\n";
$mf = tempnam(sys_get_temp_dir(), 'aot_meta_');
file_put_contents($mf, '<html><head><meta name="TITLE" content="Hello &amp; World"><meta content="x" name="desc"><meta name=key content=val></head></html>');
echo 'meta=', json_encode(get_meta_tags($mf)), '|miss=', var_export(@get_meta_tags($mf . '.nope'), true), "\n";
unlink($mf);
echo 'heb=', hebrev('hello'), '|', @hebrevc("a\nb"), "\n";
echo 'cyr=', bin2hex(@convert_cyr_string("\xc0\xc1\xe0\xf0", 'w', 'i')), '|',
    bin2hex(@convert_cyr_string("\xb0\xb1\xc0\xd0", 'i', 'k')), '|',
    bin2hex(@convert_cyr_string("\xe1\xe2\xf2\xc1", 'k', 'w')), "\n";
echo 'proc=', var_export(cli_set_process_title('aot-test'), true), '|', cli_get_process_title(), "\n";
echo 'assert=', var_export(assert_options(ASSERT_ACTIVE), true), '|',
    var_export(assert_options(ASSERT_WARNING, 0), true), '|',
    var_export(assert_options(ASSERT_WARNING), true), "\n";
echo 'consts=', STREAM_PF_INET, ',', STREAM_PF_UNIX, ',', STREAM_SOCK_STREAM, ',', STREAM_IPPROTO_IP, "\n";
$pair = @stream_socket_pair(STREAM_PF_INET, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
echo 'pair=', is_array($pair) ? count($pair) : 'F', "\n";
if (is_array($pair)) {
    fwrite($pair[0], 'hello');
    echo 'read=', fread($pair[1], 5), '|send=', stream_socket_sendto($pair[0], 'xy'), "\n";
    $addr = null;
    echo 'recv=', stream_socket_recvfrom($pair[1], 2, 0, $addr), '|addr=', gettype($addr), "\n";
    echo 'crypto=', var_export(@stream_socket_enable_crypto($pair[0], false), true), '|',
        var_export(@stream_socket_enable_crypto($pair[0], true), true), "\n";
    fclose($pair[0]);
    fclose($pair[1]);
}
$srv = stream_socket_server('tcp://127.0.0.1:18791', $en, $es);
$cli = stream_socket_client('tcp://127.0.0.1:18791', $en2, $es2, 1);
$acc = stream_socket_accept($srv, 1);
echo 'name=', stream_socket_get_name($cli, true), "\n";
fwrite($cli, 'hi');
echo 'acc_read=', fread($acc, 2), "\n";
fclose($acc);
fclose($cli);
fclose($srv);
SRC, "gif={\"0\":1,\"1\":1,\"2\":1,\"3\":\"width=\\\"1\\\" height=\\\"1\\\"\",\"bits\":1,\"channels\":3,\"mime\":\"image\\/gif\"}\npng={\"0\":2,\"1\":3,\"2\":3,\"3\":\"width=\\\"2\\\" height=\\\"3\\\"\",\"bits\":8,\"mime\":\"image\\/png\"}\nbmp={\"0\":4,\"1\":3,\"2\":6,\"3\":\"width=\\\"4\\\" height=\\\"3\\\"\",\"bits\":24,\"mime\":\"image\\/bmp\"}\njpg={\"0\":1,\"1\":1,\"2\":2,\"3\":\"width=\\\"1\\\" height=\\\"1\\\"\",\"bits\":8,\"channels\":1,\"mime\":\"image\\/jpeg\"}\nbad=false\nfile={\"0\":2,\"1\":3,\"2\":3,\"3\":\"width=\\\"2\\\" height=\\\"3\\\"\",\"bits\":8,\"mime\":\"image\\/png\"}|info=[]|miss=false\nmime=image/gif|image/png|application/octet-stream\next=.gif|gif|false\nmeta={\"title\":\"Hello &amp; World\",\"desc\":\"x\",\"key\":\"val\"}|miss=false\nheb=hello|a<br />\nb\ncyr=b0b1d0e0|e1e2f2c1|c0c1d0e0\nproc=true|aot-test\nassert=1|1|0\nconsts=2,1,1,0\npair=2\nread=hello|send=2\nrecv=xy|addr=NULL\ncrypto=true|false\nname=127.0.0.1:18791\nacc_read=hi\n", 0],
    'curl_multi_helpers' => [<<<'SRC'
<?php
$c = curl_init('http://x/');
echo 'esc=', curl_escape($c, "a b&c/中~-_.!*()'"), "\n";
echo 'unesc=', curl_unescape($c, 'a%2fb%2Fc%zz%4'), "\n";
echo 'pause=', curl_pause($c, CURLPAUSE_ALL), '|', curl_pause($c, CURLPAUSE_CONT), "\n";
curl_reset($c);
echo 'reset=', var_export(curl_exec($c), true), '|', curl_errno($c), '|', curl_error($c), "\n";
$f1 = curl_file_create('C:/tmp/dir/hello.txt');
$f2 = curl_file_create('C:/tmp/dir/hello.txt', 'text/plain', 'upload.bin');
echo 'file=', get_class($f1), '|', $f1->name, '|', $f1->mime, '|', $f1->postname,
    '|', $f2->mime, '|', $f2->postname, "\n";
$sh = curl_share_init();
echo 'share=', curl_share_setopt($sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS),
    '|', curl_share_setopt($sh, CURLSHOPT_UNSHARE, CURL_LOCK_DATA_COOKIE),
    '|', var_export(@curl_share_setopt($sh, 999, 1), true),
    '|', curl_share_errno($sh), '|', curl_share_strerror(0),
    '|', curl_share_strerror(1), '|', curl_share_strerror(99),
    '|', var_export(curl_share_close($sh), true), "\n";
echo 'str=', curl_strerror(0), '|', curl_strerror(3), '|', curl_strerror(7),
    '|', curl_strerror(999), "\n";
echo 'mstr=', curl_multi_strerror(0), '|', curl_multi_strerror(6),
    '|', curl_multi_strerror(99), "\n";
$v = curl_version();
echo 'ver=', is_array($v) ? 'A' : 'F', '|', isset($v['version']) ? 'Y' : 'N',
    '|', (isset($v['protocols']) && is_array($v['protocols'])) ? 'Y' : 'N', "\n";
$m = curl_multi_init();
$c1 = curl_init('http://127.0.0.1:1/a');
$c2 = curl_init('http://127.0.0.1:1/b');
echo 'madd=', curl_multi_add_handle($m, $c1), '|', curl_multi_add_handle($m, $c1),
    '|', curl_multi_add_handle($m, $c2), "\n";
echo 'mrm=', curl_multi_remove_handle($m, $c1),
    '|', curl_multi_remove_handle($m, $c1),
    '|sel=', curl_multi_select($m, 1),
    '|err=', curl_multi_errno($m),
    '|set=', var_export(curl_multi_setopt($m, CURLMOPT_MAXCONNECTS, 4), true),
    '|setbad=', var_export(@curl_multi_setopt($m, 99999, 1), true),
    '|err2=', curl_multi_errno($m), "\n";
$q = null;
echo 'empty=', var_export(curl_multi_info_read($m, $q), true), '|q=', var_export($q, true), "\n";
echo 'close=', var_export(curl_multi_close($m), true), "\n";
echo 'consts=', CURLOPT_WRITEFUNCTION, '|', CURLOPT_VERBOSE, '|', CURLINFO_CONTENT_TYPE,
    '|', CURLINFO_REDIRECT_COUNT, '|', CURLINFO_SIZE_DOWNLOAD, '|',
    CURLMOPT_MAX_TOTAL_CONNECTIONS, '|', CURLPAUSE_ALL, '|', CURLMSG_DONE, "\n";
SRC, 'esc=a%20b%26c%2F%E4%B8%AD~-_.%21%2A%28%29%27
unesc=a/b/c%zz%4
pause=0|0
reset=false|3|No URL set!
file=CURLFile|C:/tmp/dir/hello.txt|||text/plain|upload.bin
share=1|1|false|1|No error|Unknown share option|CURLSHcode unknown|NULL
str=No error|URL using bad/illegal format or missing URL|Couldn\'t connect to server|Unknown error
mstr=No error|Unknown option|Unknown error
ver=A|Y|Y
madd=0|7|0
mrm=0|0|sel=0|err=0|set=true|setbad=false|err2=6
empty=false|q=NULL
close=NULL
consts=20011|41|1048594|2097172|3145736|13|5|1
', 0],
    'openssl_rsa_crypto' => [<<<'SRC'
<?php
$privPem = base64_decode('LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQpNSUlDWEFJQkFBS0JnUURUR1luR2lIOXU2ZzRKSWxTNHVHaHlqNnY4WkxhRU51UzY0Q3A2YVEyenh3ZkdCQlB2CitTNWd2WWJxcitjcUUvZ3N4UUNNN21RbGxkZER2UXd0K0FoeVc1Si9wK1JWU0VoUThyanJsWjJHazhyUTlTakUKY3U1RTNuMGtCM0FMV3pCRWFBd2ttVlVCQ2ZhdVoxSUdBUVBWZkYwd3FaemptZHEwekJENVArWXY5d0lEQVFBQgpBb0dBRlhjYlUxeTkySUZrTy9tSnM5N01nQm1yMjFaQ1dOOWNFc1NJalRueGNyNWlRL2hXTHFpZjFxWnUrWjQ1ClcwWDhqbERaNVhxNEpEcEFVVnIveWd6V2p0cnBDZEFYZEc1TUsxaVNscXYwSGxsZ3MvY0s1TDM3K0lrSXJEUzcKN25RZVFqR2cyVzhYZURHNkU4N2d6TUIySzdKbzdlZnB6bWwxS0xsYTNrS0ZHWUVDUVFENlJUcnJLS0pXL2dVLwpGSHJiMElHVzlTQXFPMmNDYVBsZU1RazhaYTdNOGFranlhWXFVVHU5ZlJtODFEVGVaUXVlbGxrbnRFRkp0aUZMCmk5ZERiUG5wQWtFQTErNjlLaGRxTVg5bVFiUnpQWWtEUFdpeGFzZHJQRCtXNlF4Sm14ZkM1R3ZaQ3ZzVHkzdjIKSGZ0ZG5sUXdXMXpjbHpqWXRGSWNNZU5YQkRrOUlZZk8zd0pCQUtXeVBFWUJTeW9KV0hQaEhVNTNoN1RvYWZsTQpCdkZEaXdaZnROdTEvcnRWckVRemQ3NUF0aXJJcnNla1A3U1dkZER6ZmVlWm9qZ3BTM1gzQ2Zoc0tERUNRRkJVCnU4RDE5d2ExQzVpMEJnOUZjcFFjNTZ2K3hsRWlvd1RPRW5BRlZmYmVmRjlPYXQzUG53OG1YWHl5ZTA3eDdBckMKRmpSM080Ly9zSGFjeUxZNXJPY0NRQ3FZdFlXaHFicGNldDluUWdnWXBNVFdhREE3YjBPTCtvOEVDMzBCZjBSLwp3OWhBSGxTRWVDNUJLTno3S1RjZ25JSkw0YUsweFNQWkxqc3ZSUk15SVFnPQotLS0tLUVORCBSU0EgUFJJVkFURSBLRVktLS0tLQo=');
$priv8Pem = base64_decode('LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JSUNkZ0lCQURBTkJna3Foa2lHOXcwQkFRRUZBQVNDQW1Bd2dnSmNBZ0VBQW9HQkFOTVppY2FJZjI3cURna2kKVkxpNGFIS1BxL3hrdG9RMjVMcmdLbnBwRGJQSEI4WUVFKy81TG1DOWh1cXY1eW9UK0N6RkFJenVaQ1dWMTBPOQpEQzM0Q0hKYmtuK241RlZJU0ZEeXVPdVZuWWFUeXREMUtNUnk3a1RlZlNRSGNBdGJNRVJvRENTWlZRRUo5cTVuClVnWUJBOVY4WFRDcG5PT1oyclRNRVBrLzVpLzNBZ01CQUFFQ2dZQVZkeHRUWEwzWWdXUTcrWW16M3N5QUdhdmIKVmtKWTMxd1N4SWlOT2ZGeXZtSkQrRll1cUovV3BtNzVuamxiUmZ5T1VObmxlcmdrT2tCUld2L0tETmFPMnVrSgowQmQwYmt3cldKS1dxL1FlV1dDejl3cmt2ZnY0aVFpc05MdnVkQjVDTWFEWmJ4ZDRNYm9UenVETXdIWXJzbWp0CjUrbk9hWFVvdVZyZVFvVVpnUUpCQVBwRk91c29vbGIrQlQ4VWV0dlFnWmIxSUNvN1p3Sm8rVjR4Q1R4bHJzengKcVNQSnBpcFJPNzE5R2J6VU5ONWxDNTZXV1NlMFFVbTJJVXVMMTBOcytla0NRUURYN3IwcUYyb3hmMlpCdEhNOQppUU05YUxGcXgyczhQNWJwREVtYkY4TGthOWtLK3hQTGUvWWQrMTJlVkRCYlhOeVhPTmkwVWh3eDQxY0VPVDBoCmg4N2ZBa0VBcGJJOFJnRkxLZ2xZYytFZFRuZUh0T2hwK1V3RzhVT0xCbCswMjdYK3UxV3NSRE4zdmtDMktzaXUKeDZRL3RKWjEwUE45NTVtaU9DbExkZmNKK0d3b01RSkFVRlM3d1BYM0JyVUxtTFFHRDBWeWxCem5xLzdHVVNLagpCTTRTY0FWVjl0NThYMDVxM2MrZkR5WmRmTEo3VHZIc0NzSVdOSGM3ai8rd2Rwekl0am1zNXdKQUtwaTFoYUdwCnVseDYzMmRDQ0Jpa3hOWm9NRHR2UTR2Nmp3UUxmUUYvUkgvRDJFQWVWSVI0TGtFbzNQc3BOeUNjZ2t2aG9yVEYKSTlrdU95OUZFekloQ0E9PQotLS0tLUVORCBQUklWQVRFIEtFWS0tLS0tCg==');
$pubPem = base64_decode('LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlHZk1BMEdDU3FHU0liM0RRRUJBUVVBQTRHTkFEQ0JpUUtCZ1FEVEdZbkdpSDl1Nmc0SklsUzR1R2h5ajZ2OApaTGFFTnVTNjRDcDZhUTJ6eHdmR0JCUHYrUzVndllicXIrY3FFL2dzeFFDTTdtUWxsZGREdlF3dCtBaHlXNUovCnArUlZTRWhROHJqcmxaMkdrOHJROVNqRWN1NUUzbjBrQjNBTFd6QkVhQXdrbVZVQkNmYXVaMUlHQVFQVmZGMHcKcVp6am1kcTB6QkQ1UCtZdjl3SURBUUFCCi0tLS0tRU5EIFBVQkxJQyBLRVktLS0tLQo=');

$k = openssl_pkey_get_private($privPem);
$k8 = openssl_pkey_get_private($priv8Pem);
$pk = openssl_pkey_get_public($pubPem);
echo 'keys=', ($k !== false ? 'T' : 'F'), ($k8 !== false ? 'T' : 'F'), ($pk !== false ? 'T' : 'F'), "\n";
$d = openssl_pkey_get_details($k);
echo 'bits=', $d['bits'], '|type=', $d['type'], '|keys=', implode(',', array_keys($d)),
    '|rsa=', implode(',', array_keys($d['rsa'])), "\n";
echo 'n=', bin2hex($d['rsa']['n']), "\n";
echo 'e=', bin2hex($d['rsa']['e']), '|d=', bin2hex($d['rsa']['d']), "\n";
echo 'pem=', ($d['key'] === $pubPem ? 'SAME' : 'DIFF'), "\n";
$dp = openssl_pkey_get_details($pk);
echo 'pub=', implode(',', array_keys($dp['rsa'])), '|bits=', $dp['bits'], "\n";
$d8 = openssl_pkey_get_details($k8);
echo 'k8=', ($d8['rsa']['n'] === $d['rsa']['n'] ? 'Y' : 'N'), '|', $d8['bits'], "\n";
openssl_sign('hello world', $sig, $k, OPENSSL_ALGO_SHA256);
echo 'sig256=', base64_encode($sig), "\n";
openssl_sign('hello world', $sig1, $k8);
echo 'sig1=', base64_encode($sig1), "\n";
openssl_sign('hello world', $sigm, $k, OPENSSL_ALGO_MD5);
echo 'sigmd5=', base64_encode($sigm), "\n";
echo 'ver=', openssl_verify('hello world', $sig, $pk, OPENSSL_ALGO_SHA256),
    '|bad=', openssl_verify('hello world!', $sig, $pk, OPENSSL_ALGO_SHA256),
    '|short=', openssl_verify('hello world', 'abc', $pk, OPENSSL_ALGO_SHA1),
    '|v1=', openssl_verify('hello world', $sig1, $pk, OPENSSL_ALGO_SHA1),
    '|vmd5=', openssl_verify('hello world', $sigm, $pk, OPENSSL_ALGO_MD5), "\n";
openssl_private_encrypt('secret', $enc, $k, OPENSSL_PKCS1_PADDING);
echo 'penc=', bin2hex($enc), "\n";
echo 'pdec=', var_export(openssl_public_decrypt($enc, $dec, $pk, OPENSSL_PKCS1_PADDING), true), '|', $dec, "\n";
echo 'penc2=', var_export(openssl_public_encrypt('hello', $enc2, $pk, OPENSSL_PKCS1_PADDING), true),
    '|len=', strlen($enc2), "\n";
echo 'udec=', var_export(openssl_private_decrypt($enc2, $dec2, $k, OPENSSL_PKCS1_PADDING), true), '|', $dec2, "\n";
echo 'toobig=', var_export(@openssl_public_encrypt(str_repeat('x', 200), $eb, $pk), true),
    '|badpad=', var_export(@openssl_private_decrypt('garbage', $bd, $k), true), "\n";
echo 'pubexp=', var_export(@openssl_pkey_export($pk, $o), true), '|badkey=', var_export(openssl_pkey_get_private('bad'), true),
    '|badpub=', var_export(openssl_pkey_get_public($privPem), true), "\n";
$k2 = openssl_pkey_get_private($privPem);
echo 'free=', var_export(openssl_pkey_free($k2), true), "\n";
SRC, 'keys=TTT
bits=1024|type=0|keys=bits,key,rsa,type|rsa=n,e,d,p,q,dmp1,dmq1,iqmp
n=d31989c6887f6eea0e092254b8b868728fabfc64b68436e4bae02a7a690db3c707c60413eff92e60bd86eaafe72a13f82cc5008cee642595d743bd0c2df808725b927fa7e455484850f2b8eb959d8693cad0f528c472ee44de7d2407700b5b3044680c2499550109f6ae6752060103d57c5d30a99ce399dab4cc10f93fe62ff7
e=010001|d=15771b535cbdd881643bf989b3decc8019abdb564258df5c12c4888d39f172be6243f8562ea89fd6a66ef99e395b45fc8e50d9e57ab8243a40515affca0cd68edae909d017746e4c2b589296abf41e5960b3f70ae4bdfbf88908ac34bbee741e4231a0d96f177831ba13cee0ccc0762bb268ede7e9ce697528b95ade42851981
pem=SAME
pub=n,e|bits=1024
k8=Y|1024
sig256=g2mU1UYvAslzvSxfWUTslPraiFrGmq0sV5GYp830Dm/9c0KUdHX1t1W+O2ruc9ioM1Hsb321Z0qM5y572v+aFO9FMpLnWs84YP7RmLLH7JcbXZOU213EZMJcO4fee3WmUb3DJ78glqB9PoHf6NFrvTgj4yUDibn43vRVzqMVR5o=
sig1=oxiXupZjCrD6nwOUdIyXn4oLjZb5gcA/KMCznfTXntdJ7H7E/YgAu0NYtK/GxHw1MMOCFZ87k41WP42T89jwX9NlMGX8SxBi9vgLIjY8JIq1sWBnrHVYLLM0gL5/W+bCbfEQ9NupEGMhs+Y1/UYVhQ9W4gYhbavZ72fCJxb/x9o=
sigmd5=P7KbWMavmKne18X83JC89JDZlpVhjK4D+hnfk7HBmW+R+oz1EaKLiG7qZG9lbDOPjJGdWJ9+42DZ0yICxgHtVliDh6nZd+zGwiKlHalBGAOU2PoTS64lGjMNgBGpMlYvUhD791j3C2469+kvq1B+YuRj6C0gPskrqI+w1DfdUxk=
ver=1|bad=0|short=0|v1=1|vmd5=1
penc=c6c6812acd895c51f2f4cc7e17899f1028891f050a0a41678029410a88451f93d52da47044ca7f2397babfb968c71130129bcde3b93b4e5d9171135359d889a4f3a7a19ba70e4a38f3c2269c8ef2f8adaa777a02c15cb8ae50e3e9e6bd4ed18f9537f017dc95f868226db3c915337a5b54bc368c5f1529b4a621aef620d4b9f5
pdec=true|secret
penc2=true|len=128
udec=true|hello
toobig=false|badpad=false
pubexp=false|badkey=false|badpub=false
free=NULL
', 0],

    'openssl_aes_gcm' => [<<<'SRC'
<?php
$key = hex2bin('00000000000000000000000000000000');
$iv = hex2bin('000000000000000000000000');
$plaintext = hex2bin('00000000000000000000000000000000');
$tag = '';
$ciphertext = openssl_encrypt($plaintext, 'aes-128-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
$decrypted = openssl_decrypt($ciphertext, 'aes-128-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
$badTag = $tag;
$badTag[0] = chr(ord($badTag[0]) ^ 1);
$emptyTag = '';
openssl_encrypt('', 'aes-128-gcm', $key, OPENSSL_RAW_DATA, $iv, $emptyTag);
$aadTag = '';
$aadCiphertext = openssl_encrypt($plaintext, 'aes-128-gcm', $key, OPENSSL_RAW_DATA, $iv, $aadTag, str_repeat(chr(0), 16));
$longIvTag = '';
$longIvCiphertext = openssl_encrypt($plaintext, 'aes-128-gcm', $key, OPENSSL_RAW_DATA, str_repeat(chr(0), 16), $longIvTag);
echo bin2hex($ciphertext), '|', bin2hex($tag), '|',
    ($decrypted === $plaintext ? 'T' : 'F'), '|',
    (openssl_decrypt($ciphertext, 'aes-128-gcm', $key, OPENSSL_RAW_DATA, $iv, $badTag) === false ? 'T' : 'F'), '|',
    bin2hex($emptyTag), '|', bin2hex($aadCiphertext), ':', bin2hex($aadTag), '|',
    bin2hex($longIvCiphertext), ':', bin2hex($longIvTag);
SRC
, '0388dace60b6a392f328c2b971b2fe78|ab6e47d42cec13bdf53a67b21257bddf|T|T|58e2fccefa7e3061367f1d57a4e7455a|0388dace60b6a392f328c2b971b2fe78:d24e503a1bb037071c71b35d987b8657|a3b22b8449afafbcd6c09f2cfa9de2be:d8b820bab954bd1647d8a9c3d534e7a3', 0],

    'openssl_x509_csr' => [<<<'SRC'
<?php
$cert = base64_decode('LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUMzakNDQWtlZ0F3SUJBZ0lVU3ZvS09VVFVnd3JidzhYK2hXUGRJWHdFVS84d0RRWUpLb1pJaHZjTkFRRUwKQlFBd2dZQXhDekFKQmdOVkJBWVRBa05PTVJBd0RnWURWUVFJREFkQ1pXbHFhVzVuTVJBd0RnWURWUVFIREFkSQpZV2xrYVdGdU1Rd3dDZ1lEVlFRS0RBTkJUMVF4RERBS0JnTlZCQXNNQTBSbGRqRVJNQThHQTFVRUF3d0lkR1Z6CmRDNWhiM1F4SGpBY0Jna3Foa2lHOXcwQkNRRVdEMkZ2ZEVCbGVHRnRjR3hsTG1OdmJUQWVGdzB5TmpFeU1qY3kKTXpJeE5UUmFGdzB5TnpFeU1qY3lNekl4TlRSYU1JR0FNUXN3Q1FZRFZRUUdFd0pEVGpFUU1BNEdBMVVFQ0F3SApRbVZwYW1sdVp6RVFNQTRHQTFVRUJ3d0hTR0ZwWkdsaGJqRU1NQW9HQTFVRUNnd0RRVTlVTVF3d0NnWURWUVFMCkRBTkVaWFl4RVRBUEJnTlZCQU1NQ0hSbGMzUXVZVzkwTVI0d0hBWUpLb1pJaHZjTkFRa0JGZzloYjNSQVpYaGgKYlhCc1pTNWpiMjB3Z1o4d0RRWUpLb1pJaHZjTkFRRUJCUUFEZ1kwQU1JR0pBb0dCQU1GQjV4YTJrSzZiTTk2TgpTYTBXYlJCeXpBUjhoekUxWVpYRE5xRVBBbzI4YTlPM2hQVmR1NldNTFBRZUM2dDdaZHJXVTZSZHdoQk9NOHhaCkNkMzJqS1hQbDE3WUhFZTNLWTJnZ0FyOEQ5a2FiMklyeDR5NmFtNi9jQ0t6dXpQZFJrN1U1TERjNk52ZzZQTW0Keko1SUpkR0JZcFFkR0RORjBVc1FLSDVpOUVGckFnTUJBQUdqVXpCUk1CMEdBMVVkRGdRV0JCVFQ2VVhlTWJneQpIdFpMLzhtVThPeWVOaG41VVRBZkJnTlZIU01FR0RBV2dCVFQ2VVhlTWJneUh0WkwvOG1VOE95ZU5objVVVEFQCkJnTlZIUk1CQWY4RUJUQURBUUgvTUEwR0NTcUdTSWIzRFFFQkN3VUFBNEdCQUZWNUFwdkt5MUNjSTVWRnA0WXkKWDhFeXZGZnh4WWYxTnJtd2VIOTVvbTZkL1FoODBPU0dnWnVLOHlGK0pYL2dROVBUQmZJelhGL2tXRk5qbllISwpyRUtLYzk5dFhzcWx6enhoUHQ0Q0RNdHprK1g1QkZyekNVQ09YRWhNempONDlsakVvaTcvcEVtWW50VDlVTHc5CjBSSEhzTHNLeGlKY0E3WnErM0FiWjAzMQotLS0tLUVORCBDRVJUSUZJQ0FURS0tLS0tCg==');
$cert2 = base64_decode('LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUI2VENDQVZLZ0F3SUJBZ0lCQVRBTkJna3Foa2lHOXcwQkFRVUZBREFRTVE0d0RBWURWUVFEREFWemJXRnMKYkRBZUZ3MHlOakV5TWpjeU16SXpNVFJhRncweU56QXhNRFl5TXpJek1UUmFNQkF4RGpBTUJnTlZCQU1NQlhOdApZV3hzTUlHZk1BMEdDU3FHU0liM0RRRUJBUVVBQTRHTkFEQ0JpUUtCZ1FDdUFXQURweE1CdHZRRGVLWWlDNFJxCnkzV3hzVERZdklFUWFiYy9MMzlqTzY0cUV3c1ZCN0lmZmR3d3NhUzZJSC9nT0ZrQm5BcTBTZkx1bEhNNm5pMDgKbnljMUx0bGF0MEUvVXN0SEVUZHJXTE45ZWowY0NmTkNZVlRCQkVXb1BTYkZjTTYySXJEQ01TNkVscnVzMUdkdAo5YmN1MW9UaGNZNER0Z09zeGFNV3VRSURBUUFCbzFNd1VUQWRCZ05WSFE0RUZnUVVwWnNXK3h2azB3NXA1Smc5ClZ5a3lMTEJ1dm5Fd0h3WURWUjBqQkJnd0ZvQVVwWnNXK3h2azB3NXA1Smc5VnlreUxMQnV2bkV3RHdZRFZSMFQKQVFIL0JBVXdBd0VCL3pBTkJna3Foa2lHOXcwQkFRVUZBQU9CZ1FCRmZLc3hlME9WZW9QeE1BdzNjVjl2cm15cgowNEdSbTJaSlJ5SkkrZnZrVlg4ZTd4MXFJL05HeWt1SXMwbHc3TldhdkRWLzhOVXJGWXVpNDhNNzlJRUNCRXlTCnNJdU4zYXJPNTBiRkcwVUFUbDVwb3FVWFE2ek5RYjBWem9NdTJvOTE4Z2tyWHFIdk5UeEdJbCsvaDN1NGluMzAKb2ZJMm9QbkNPU2REbGhiemtBPT0KLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo=');
$csr = base64_decode('LS0tLS1CRUdJTiBDRVJUSUZJQ0FURSBSRVFVRVNULS0tLS0KTUlJQmJEQ0IxZ0lCQURBdE1Rc3dDUVlEVlFRR0V3SkRUakVNTUFvR0ExVUVDZ3dEUVU5VU1SQXdEZ1lEVlFRRApEQWRqYzNJdVlXOTBNSUdmTUEwR0NTcUdTSWIzRFFFQkFRVUFBNEdOQURDQmlRS0JnUURCUWVjV3RwQ3VtelBlCmpVbXRGbTBRY3N3RWZJY3hOV0dWd3phaER3S052R3ZUdDRUMVhidWxqQ3owSGd1cmUyWGExbE9rWGNJUVRqUE0KV1FuZDlveWx6NWRlMkJ4SHR5bU5vSUFLL0EvWkdtOWlLOGVNdW1wdXYzQWlzN3N6M1VaTzFPU3czT2piNE9qegpKc3llU0NYUmdXS1VIUmd6UmRGTEVDaCtZdlJCYXdJREFRQUJvQUF3RFFZSktvWklodmNOQVFFTEJRQURnWUVBCnFoUlUvOGlEZGc3U2REUWNhdjdiRWdvRnIvbDNpY3hKanY4MkQ3NjFaeFlCL1ZWRk00S1FyM0NFQmJNK3JpMXcKZ2MvZ3dIN2FVYzdNZnhiRUNLVjI5YXpKKzZuN3hyblFWQW9PV05HQzZxTUlJZVdPelFuNnZKcTRvYlFrNzRNWgprMUxIajdRRHNVRHlSL1NheDJCU1pDRUgyZ1RUMXBIbk5ueE5wb2tiRHMwPQotLS0tLUVORCBDRVJUSUZJQ0FURSBSRVFVRVNULS0tLS0K');
$priv = base64_decode('LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JSUNkd0lCQURBTkJna3Foa2lHOXcwQkFRRUZBQVNDQW1Fd2dnSmRBZ0VBQW9HQkFNRkI1eGEya0s2Yk05Nk4KU2EwV2JSQnl6QVI4aHpFMVlaWEROcUVQQW8yOGE5TzNoUFZkdTZXTUxQUWVDNnQ3WmRyV1U2UmR3aEJPTTh4WgpDZDMyaktYUGwxN1lIRWUzS1kyZ2dBcjhEOWthYjJJcng0eTZhbTYvY0NLenV6UGRSazdVNUxEYzZOdmc2UE1tCnpKNUlKZEdCWXBRZEdETkYwVXNRS0g1aTlFRnJBZ01CQUFFQ2dZQS9VM3dJeWt3QW15VFZBVkVxSVpZZGRMQjcKcTk2VTlsd0N1aFFWbEppT256WnFDdEhMb1NwUzVlcjVGenRWdHJxNmljNmdwb1JuMldoSnhzZGY3MkZJaFNTegplaW96dytyekhXYXJLZWhVNThESCt1VVgvMDVOcnp6ME9Ta1hOMVozMGs5UVdySDl5SlMrdHh4U0hpS2VZWTJDClBHR3BWZ3g1WUE2Q20wQUJzUUpCQVB2MzhYdjhvL2pPNmF0b2pFZFRxL0s3U2FXWXQ4TmRzTGVISGZKZXJyZGMKWjFGQy9CaUhBbUxXR1NnL1RKU1RHZTVHREZKOHBsZk5YYjNhSlFHcCtBa0NRUURFV1hyd2RWbnRwYjNKSVZ2UgptZmMvZ0ZDYWgrcm9FdGlNWGZIUHprT21ZRndkVTA2SXJiVkZLRUlCWUhoaEQyb3h4M1EwOFZZUzBUWHk1NnJFCk5zTFRBa0FDckF0MGpDWlZBaVM2TzU2Wk53cnd4UW12NXVHMEFhOVpFdWEvWmorbUZDWElWOVNDa2hQMVpsM1gKN212cWUzRGY5UUEyYzduejNtcXJFOEFtdDEyNUFrRUFqLzNDMzZaZnJaelhZakY1Z1d1MDJ6ZkJaS0g2VGZqTQpINXdoWWpDMGdjVzJwN2JaSi9panI3VEhPdlZCTW9TNGJ3c0RHSFJIbUFNZTJpUzBvYkk3Q3dKQkFKWDEycnU1ClgxbEVtWElGeUYrK2RnSjRhbExrejYxUWtPVDEydUVkakc2SnpGTSs2UU14Nm0xNXpadTY0Y01iMm1STnZWM3UKNHpkN0ptZEdVWFc1NUJnPQotLS0tLUVORCBQUklWQVRFIEtFWS0tLS0tCg==');

$decodedCert = _aot_pem_decode($cert);
$signatureOid = hex2bin('06092a864886f70d01010b');
$firstSignatureOid = strpos($decodedCert[1], $signatureOid);
$secondSignatureOid = $firstSignatureOid === false ? false : strpos($decodedCert[1], $signatureOid, $firstSignatureOid + strlen($signatureOid));
$mismatchCert = $secondSignatureOid === false ? '' :
    "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode(substr_replace(
        $decodedCert[1], hex2bin('06092a864886f70d010105'), $secondSignatureOid, strlen($signatureOid)
    )), 64, "\n") . "-----END CERTIFICATE-----\n";
$algorithmMismatchRejected = $mismatchCert !== '' && openssl_x509_read($mismatchCert) === false;
$c = openssl_x509_read($cert);
$c2 = openssl_x509_read($cert2);
echo 'read=', ($c !== false ? 'T' : 'F'), ($c2 !== false ? 'T' : 'F'), '|algorithm-mismatch=', ($algorithmMismatchRejected ? 'rejected' : 'accepted'), "\n";
$p = openssl_x509_parse($cert);
echo 'name=', $p['name'], "\n";
echo 'subj=', json_encode($p['subject']), "\n";
echo 'issuer=', json_encode($p['issuer']), "\n";
echo 'meta=', $p['version'], '|', $p['serialNumber'], '|', $p['serialNumberHex'], "\n";
echo 'time=', $p['validFrom'], '|', $p['validTo'], '|', $p['validFrom_time_t'], '|', $p['validTo_time_t'], "\n";
echo 'sig=', $p['signatureTypeSN'], '|', $p['signatureTypeLN'], '|', $p['signatureTypeNID'], "\n";
$pl = openssl_x509_parse($cert, false);
echo 'longS=', json_encode($pl['subject']), "\n";
echo 'longI=', json_encode($pl['issuer']), "\n";
$p2 = openssl_x509_parse($cert2);
echo 's2=', $p2['serialNumber'], '|', $p2['serialNumberHex'], '|', $p2['signatureTypeSN'], '|',
    $p2['signatureTypeLN'], '|', $p2['signatureTypeNID'], '|', $p2['name'], '|', $p2['version'], "\n";
echo 'fp=', openssl_x509_fingerprint($c), '|', openssl_x509_fingerprint($cert, 'sha256'), '|',
    bin2hex(openssl_x509_fingerprint($c, 'sha256', true)), '|', openssl_x509_fingerprint($c, 'md5'), "\n";
$k = openssl_pkey_get_private($priv);
$pk = openssl_pkey_get_public(openssl_pkey_get_details($k)['key']);
echo 'ck=', openssl_x509_check_private_key($c, $k) ? 'T' : 'F',
    '|', openssl_x509_check_private_key($c2, $k) ? 'T' : 'F', "\n";
echo 'ver=', openssl_x509_verify($c, $pk), '|', openssl_x509_verify($c, openssl_pkey_get_details($k)['key']),
    '|', openssl_x509_verify($c2, $pk), "\n";
$out = '';
echo 'exp=', var_export(openssl_x509_export($c, $out), true), '|', ($out === $cert ? 'SAME' : 'DIFF'), "\n";
$tmp = sys_get_temp_dir() . '/aot_x509_probe_export.pem';
@unlink($tmp);
echo 'expfile=', var_export(openssl_x509_export_to_file($c, $tmp), true), '|', file_exists($tmp) ? filesize($tmp) : -1, "\n";
@unlink($tmp);
echo 'csrS=', json_encode(openssl_csr_get_subject($csr)), "\n";
echo 'csrL=', json_encode(openssl_csr_get_subject($csr, false)), "\n";
$cpk = openssl_csr_get_public_key($csr);
$cd = openssl_pkey_get_details($cpk);
echo 'csrK=', $cd['bits'], '|', ($cd['rsa']['n'] === openssl_pkey_get_details($k)['rsa']['n'] ? 'Y' : 'N'), '|',
    implode(',', array_keys($cd['rsa'])), "\n";
echo 'bad=', var_export(@openssl_x509_read('bad'), true), '|', var_export(@openssl_x509_parse('bad'), true),
    '|', var_export(@openssl_csr_get_subject('bad'), true), "\n";
echo 'free=', var_export(openssl_x509_free($c), true), '|', var_export(@openssl_x509_parse($c), true), "\n";
SRC, 'read=TT|algorithm-mismatch=rejected
name=/C=CN/ST=Beijing/L=Haidian/O=AOT/OU=Dev/CN=test.aot/emailAddress=aot@example.com
subj={"C":"CN","ST":"Beijing","L":"Haidian","O":"AOT","OU":"Dev","CN":"test.aot","emailAddress":"aot@example.com"}
issuer={"C":"CN","ST":"Beijing","L":"Haidian","O":"AOT","OU":"Dev","CN":"test.aot","emailAddress":"aot@example.com"}
meta=2|0x4AFA0A3944D4830ADBC3C5FE8563DD217C0453FF|4AFA0A3944D4830ADBC3C5FE8563DD217C0453FF
time=261227232154Z|271227232154Z|1798413714|1829949714
sig=RSA-SHA256|sha256WithRSAEncryption|668
longS={"countryName":"CN","stateOrProvinceName":"Beijing","localityName":"Haidian","organizationName":"AOT","organizationalUnitName":"Dev","commonName":"test.aot","emailAddress":"aot@example.com"}
longI={"countryName":"CN","stateOrProvinceName":"Beijing","localityName":"Haidian","organizationName":"AOT","organizationalUnitName":"Dev","commonName":"test.aot","emailAddress":"aot@example.com"}
s2=1|01|RSA-SHA1|sha1WithRSAEncryption|65|/CN=small|2
fp=35ba8ce56eb55122877bfb1b28857bd05253b5fc|dec0e1021651a6768e270bb937e75e3979f4b8bb9516432d82aa147d095715ce|dec0e1021651a6768e270bb937e75e3979f4b8bb9516432d82aa147d095715ce|6241fa82a1a77ab1d03af27dceffa0a6
ck=T|F
ver=1|1|0
exp=true|SAME
expfile=true|1054
csrS={"C":"CN","O":"AOT","CN":"csr.aot"}
csrL={"countryName":"CN","organizationName":"AOT","commonName":"csr.aot"}
csrK=1024|Y|n,e
bad=false|false|false
free=NULL|false
', 0],
    'xmlwriter_procedural' => [<<<'SRC'
<?php
$w = xmlwriter_open_memory();
xmlwriter_start_document($w, '1.0', 'UTF-8');
xmlwriter_start_element($w, 'root');
xmlwriter_write_attribute($w, 'a', '1&2');
xmlwriter_start_element($w, 'child');
xmlwriter_text($w, 'hello <&> "world"');
xmlwriter_end_element($w);
xmlwriter_start_element($w, 'empty');
xmlwriter_end_element($w);
xmlwriter_start_element($w, 'self');
xmlwriter_full_end_element($w);
xmlwriter_end_element($w);
xmlwriter_end_document($w);
echo 'doc=', json_encode(xmlwriter_output_memory($w, true)), "\n";
echo 'doc_again=', json_encode(xmlwriter_output_memory($w, true)), "\n";

$w = xmlwriter_open_memory();
xmlwriter_set_indent($w, true);
xmlwriter_set_indent_string($w, '  ');
xmlwriter_start_element($w, 'r');
xmlwriter_start_element($w, 'a');
xmlwriter_write_attribute($w, 'k', 'v');
xmlwriter_text($w, 't');
xmlwriter_end_element($w);
xmlwriter_start_element($w, 'b');
xmlwriter_end_element($w);
xmlwriter_start_element($w, 'c');
xmlwriter_start_element($w, 'd');
xmlwriter_text($w, 'x');
xmlwriter_end_element($w);
xmlwriter_end_element($w);
xmlwriter_end_element($w);
echo 'indent=', json_encode(xmlwriter_output_memory($w, true)), "\n";

$w = xmlwriter_open_memory();
xmlwriter_start_element($w, 'p');
xmlwriter_write_attribute($w, 'p1', 'v1');
xmlwriter_write_attribute($w, 'p2', 'a"b<&>');
xmlwriter_start_attribute($w, 'p3');
xmlwriter_text($w, 'v3');
xmlwriter_end_attribute($w);
xmlwriter_text($w, 'body');
xmlwriter_end_element($w);
echo 'attrs=', json_encode(xmlwriter_output_memory($w, true)), "\n";

$w = xmlwriter_open_memory();
xmlwriter_start_element($w, 'x');
xmlwriter_write_cdata($w, 'a<b>&c]]>d');
xmlwriter_start_cdata($w);
xmlwriter_text($w, 'raw<&');
xmlwriter_end_cdata($w);
xmlwriter_write_raw($w, '<b>bold</b>');
xmlwriter_write_comment($w, 'note -- here');
xmlwriter_start_comment($w);
xmlwriter_text($w, 'c2');
xmlwriter_end_comment($w);
xmlwriter_start_pi($w, 'php');
xmlwriter_text($w, 'echo 1;');
xmlwriter_end_pi($w);
xmlwriter_write_pi($w, 'target', 'data');
xmlwriter_end_element($w);
echo 'misc=', json_encode(xmlwriter_output_memory($w, true)), "\n";

$w = xmlwriter_open_memory();
xmlwriter_start_element($w, 'root');
xmlwriter_write_element($w, 'e1', 'a<b&c');
xmlwriter_start_element($w, 'e2');
xmlwriter_write_element($w, 'e3', '');
xmlwriter_write_element($w, 'e4');
xmlwriter_end_element($w);
xmlwriter_end_element($w);
echo 'writeelem=', json_encode(xmlwriter_output_memory($w, true)), "\n";

$w = xmlwriter_open_memory();
xmlwriter_start_element_ns($w, 'p', 'el', 'http://ex.com');
xmlwriter_write_attribute_ns($w, 'q', 'at', 'http://ex2.com', 'val<&');
xmlwriter_start_element_ns($w, null, 'plain', null);
xmlwriter_end_element($w);
xmlwriter_start_element_ns($w, 'p', 'child', 'http://ex.com');
xmlwriter_end_element($w);
xmlwriter_end_element($w);
echo 'ns=', json_encode(xmlwriter_output_memory($w, true)), "\n";

$w = xmlwriter_open_memory();
xmlwriter_start_element($w, 'r');
xmlwriter_write_element_ns($w, 'p', 'e', 'http://ex.com', 'txt');
xmlwriter_start_element($w, 'r2');
xmlwriter_end_element($w);
xmlwriter_write_pi($w, 't1', '');
xmlwriter_start_pi($w, 't2');
xmlwriter_end_pi($w);
xmlwriter_end_element($w);
echo 'nswe=', json_encode(xmlwriter_output_memory($w, true)), "\n";

$w = xmlwriter_open_memory();
xmlwriter_start_dtd($w, 'root');
xmlwriter_start_dtd_element($w, 'root');
xmlwriter_text($w, '(a,b)');
xmlwriter_end_dtd_element($w);
xmlwriter_write_dtd_element($w, 'a', 'EMPTY');
xmlwriter_write_dtd_attlist($w, 'a', 'id CDATA #REQUIRED');
xmlwriter_start_dtd_attlist($w, 'root');
xmlwriter_end_dtd_attlist($w);
xmlwriter_write_dtd_entity($w, 'ent', 'value');
xmlwriter_start_dtd_entity($w, 'e2', false);
xmlwriter_end_dtd_entity($w);
xmlwriter_end_dtd($w);
xmlwriter_start_element($w, 'root');
xmlwriter_end_element($w);
echo 'dtd=', json_encode(xmlwriter_output_memory($w, true)), "\n";

$w = xmlwriter_open_memory();
xmlwriter_start_element($w, 'r');
xmlwriter_text($w, 'abc');
xmlwriter_end_element($w);
echo 'flush_false=', json_encode(xmlwriter_flush($w, false)), '|mem_before=', json_encode(xmlwriter_output_memory($w, false)),
    '|mem_flush=', json_encode(xmlwriter_output_memory($w, true)), "\n";

$f = sys_get_temp_dir() . '/aot_xw_uri_selftest.xml';
@unlink($f);
$w = xmlwriter_open_uri('file://' . str_replace('\\', '/', $f));
echo 'uri=', ($w ? 'T' : 'F'), "\n";
xmlwriter_start_element($w, 'u');
xmlwriter_text($w, 'hi');
xmlwriter_end_element($w);
echo 'uri_flush=', var_export(xmlwriter_flush($w, true), true), '|content=', file_get_contents($f), "\n";
@unlink($f);

function xw_indent_case($label, $fn) {
    $w = xmlwriter_open_memory();
    xmlwriter_set_indent($w, true);
    $fn($w);
    echo 'I:', $label, '=', json_encode(xmlwriter_output_memory($w, true)), "\n";
}
xw_indent_case('single', function ($w) { xmlwriter_start_element($w, 'a'); xmlwriter_end_element($w); });
xw_indent_case('nested', function ($w) {
    xmlwriter_start_element($w, 'a');
    xmlwriter_start_element($w, 'b');
    xmlwriter_end_element($w);
    xmlwriter_end_element($w);
});
xw_indent_case('textonly', function ($w) {
    xmlwriter_start_element($w, 'a');
    xmlwriter_text($w, 'hi');
    xmlwriter_end_element($w);
});
xw_indent_case('full', function ($w) {
    xmlwriter_start_element($w, 'a');
    xmlwriter_start_element($w, 'b');
    xmlwriter_full_end_element($w);
    xmlwriter_end_element($w);
});
xw_indent_case('two', function ($w) {
    xmlwriter_start_element($w, 'a');
    xmlwriter_start_element($w, 'b');
    xmlwriter_end_element($w);
    xmlwriter_start_element($w, 'c');
    xmlwriter_end_element($w);
    xmlwriter_end_element($w);
});
xw_indent_case('doc_after', function ($w) {
    xmlwriter_start_document($w);
    xmlwriter_start_element($w, 'a');
    xmlwriter_start_element($w, 'b');
    xmlwriter_end_element($w);
    xmlwriter_end_element($w);
    xmlwriter_end_document($w);
});
xw_indent_case('text_child', function ($w) {
    xmlwriter_start_element($w, 'r');
    xmlwriter_text($w, 't');
    xmlwriter_start_element($w, 'c');
    xmlwriter_text($w, 'u');
    xmlwriter_end_element($w);
    xmlwriter_end_element($w);
});
xw_indent_case('startdoc_enddoc', function ($w) {
    xmlwriter_start_document($w);
    xmlwriter_end_document($w);
});
xw_indent_case('only_enddoc', function ($w) {
    xmlwriter_end_document($w);
});
$w = xmlwriter_open_memory();
echo 'sd_default=', json_encode(xmlwriter_start_document($w)), '|', json_encode(xmlwriter_output_memory($w, true)), "\n";
$w = xmlwriter_open_memory();
xmlwriter_start_document($w, '1.0', null, 'no');
echo 'sd_no=', json_encode(xmlwriter_output_memory($w, true)), "\n";
$w = xmlwriter_open_memory();
xmlwriter_start_dtd($w, 'd');
xmlwriter_write_dtd_element($w, 'd', 'EMPTY');
xmlwriter_end_dtd($w);
echo 'dtd_root=', json_encode(xmlwriter_output_memory($w, true)), "\n";
$w = xmlwriter_open_memory();
xmlwriter_start_dtd_entity($w, 'e', true);
xmlwriter_text($w, 'val');
xmlwriter_end_dtd_entity($w);
echo 'ent_param=', json_encode(xmlwriter_output_memory($w, true)), "\n";
SRC, 'doc="<?xml version=\\"1.0\\" encoding=\\"UTF-8\\"?>\\n<root a=\\"1&amp;2\\"><child>hello &lt;&amp;&gt; &quot;world&quot;<\\/child><empty\\/><self><\\/self><\\/root>\\n"
doc_again=""
indent="<r>\\n  <a k=\\"v\\">t<\\/a>\\n  <b\\/>\\n  <c>\\n    <d>x<\\/d>\\n  <\\/c>\\n<\\/r>\\n"
attrs="<p p1=\\"v1\\" p2=\\"a&quot;b&lt;&amp;&gt;\\" p3=\\"v3\\">body<\\/p>"
misc="<x><![CDATA[a<b>&c]]>d]]><![CDATA[raw<&]]><b>bold<\\/b><!--note -- here--><!--c2--><?php echo 1;?><?target data?><\\/x>"
writeelem="<root><e1>a&lt;b&amp;c<\\/e1><e2><e3><\\/e3><e4\\/><\\/e2><\\/root>"
ns="<p:el q:at=\\"val&lt;&amp;\\" xmlns:q=\\"http:\\/\\/ex2.com\\" xmlns:p=\\"http:\\/\\/ex.com\\"><plain\\/><p:child xmlns:p=\\"http:\\/\\/ex.com\\"\\/><\\/p:el>"
nswe="<r><p:e xmlns:p=\\"http:\\/\\/ex.com\\">txt<\\/p:e><r2\\/><?t1 ?><?t2?><\\/r>"
dtd="<!DOCTYPE root [<!ELEMENT root (a,b)><!ELEMENT a EMPTY><!ATTLIST a id CDATA #REQUIRED><!ATTLIST root><!ENTITY ent \\"value\\"><!ENTITY e2>]><root\\/>"
flush_false="<r>abc<\\/r>"|mem_before="<r>abc<\\/r>"|mem_flush="<r>abc<\\/r>"
uri=T
uri_flush=9|content=<u>hi</u>
I:single="<a\\/>\\n"
I:nested="<a>\\n <b\\/>\\n<\\/a>\\n"
I:textonly="<a>hi<\\/a>\\n"
I:full="<a>\\n <b><\\/b>\\n<\\/a>\\n"
I:two="<a>\\n <b\\/>\\n <c\\/>\\n<\\/a>\\n"
I:doc_after="<?xml version=\\"1.0\\"?>\\n<a>\\n <b\\/>\\n<\\/a>\\n"
I:text_child="<r>t <c>u<\\/c>\\n<\\/r>\\n"
I:startdoc_enddoc="<?xml version=\\"1.0\\"?>\\n"
I:only_enddoc=""
sd_default=true|"<?xml version=\\"1.0\\"?>\\n"
sd_no="<?xml version=\\"1.0\\" standalone=\\"no\\"?>\\n"
dtd_root="<!DOCTYPE d [<!ELEMENT d EMPTY>]>"
ent_param="<!ENTITY % e \\"val\\">"
', 0],
    'xml_parser_expat' => [<<<'SRC'
<?php
$p = xml_parser_create();
echo 'init=', xml_get_error_code($p), '|', xml_error_string(0), '|',
    xml_get_current_line_number($p), '|', xml_get_current_column_number($p), '|',
    xml_get_current_byte_index($p), '|', xml_parser_get_option($p, XML_OPTION_CASE_FOLDING),
    '|', xml_parser_get_option($p, XML_OPTION_TARGET_ENCODING),
    '|', xml_parser_get_option($p, XML_OPTION_SKIP_TAGSTART),
    '|', xml_parser_get_option($p, XML_OPTION_SKIP_WHITE), "\n";
xml_set_element_handler($p, function ($p, $n, $a) { echo 'S:', $n, ':', json_encode($a), '|'; },
    function ($p, $n) { echo 'E:', $n, '|'; });
xml_set_character_data_handler($p, function ($p, $d) { echo 'C:', json_encode($d), '|'; });
xml_set_processing_instruction_handler($p, function ($p, $t, $d) { echo 'PI:', $t, ':', $d, '|'; });
xml_set_default_handler($p, function ($p, $d) { echo 'D:', json_encode($d), '|'; });
$xml = "<?xml version=\"1.0\"?><root a=\"1\" b=\"x&amp;y\"><child>hi &amp; bye</child><cdata><![CDATA[x<y]]></cdata><!--com--><?pi data?><empty/></root>";
$r1 = xml_parse($p, $xml, false);
$r2 = xml_parse($p, '', true);
echo "\nparse=", $r1, ',', $r2, '|err=', xml_get_error_code($p), '|line=', xml_get_current_line_number($p),
    '|col=', xml_get_current_column_number($p), '|byte=', xml_get_current_byte_index($p), "\n";
echo 'free=', var_export(xml_parser_free($p), true), "\n";

$p = xml_parser_create();
xml_set_default_handler($p, function ($p, $d) { echo 'D:', json_encode($d), '|'; });
xml_set_character_data_handler($p, function ($p, $d) { echo 'C:', json_encode($d), '|'; });
echo 'def=';
xml_parse($p, "<?xml version=\"1.0\"?><a x=\"1\">t&amp;u<![CDATA[cd]]><!--c--><?pi d?><b>z</b></a>", true);
echo "\n";

$p = xml_parser_create();
xml_set_element_handler($p, function ($p, $n, $a) { echo 'S:', $n, '|'; }, function ($p, $n) { echo 'E:', $n, '|'; });
xml_set_default_handler($p, function ($p, $d) { echo 'D:', json_encode($d), '|'; });
xml_set_character_data_handler($p, function ($p, $d) { echo 'C:', json_encode($d), '|'; });
echo 'mix=';
xml_parse($p, "<a x=\"1\">t<b>u</b><!--c--><?pi d?></a>", true);
echo "\n";

$p = xml_parser_create();
xml_parser_set_option($p, XML_OPTION_CASE_FOLDING, 0);
xml_parser_set_option($p, XML_OPTION_TARGET_ENCODING, 'ISO-8859-1');
echo 'opt=', var_export(xml_parser_get_option($p, XML_OPTION_CASE_FOLDING), true), '|',
    xml_parser_get_option($p, XML_OPTION_TARGET_ENCODING), '|',
    var_export(@xml_parser_set_option($p, 999, 1), true), "\n";
xml_set_element_handler($p, function ($p, $n, $a) { echo 'S:', $n, ':', json_encode($a), '|'; },
    function ($p, $n) { echo 'E:', $n, '|'; });
xml_set_character_data_handler($p, function ($p, $d) { echo 'C:', json_encode($d), '|'; });
xml_parse($p, "<Root CamelAttr=\"V\"><Child>X</Child></Root>", true);
echo "\n";

$p = xml_parser_create_ns('UTF-8', ':');
xml_set_element_handler($p, function ($p, $n, $a) { echo 'N:', $n, ':', json_encode($a), '|'; },
    function ($p, $n) { echo 'NE:', $n, '|'; });
xml_parse($p, "<p:root xmlns:p=\"urn:x\" a=\"1\" p:b=\"2\"><child/></p:root>", true);
echo "\n";

$p = xml_parser_create_ns('UTF-8', ':');
xml_parser_set_option($p, XML_OPTION_CASE_FOLDING, 0);
xml_set_element_handler($p, function ($p, $n, $a) { echo 'N:', $n, ':', json_encode($a), '|'; },
    function ($p, $n) { echo 'NE:', $n, '|'; });
xml_parse($p, "<x:root xmlns:x=\"urn:x\" a=\"1\" x:b=\"2\"><child/></x:root>", true);
echo "\n";

$p = xml_parser_create_ns();
xml_set_element_handler($p, function ($p, $n, $a) { echo 'NS:', $n, '|'; }, function ($p, $n) { echo 'NS:', $n, '|'; });
xml_parse($p, "<a xmlns=\"urn:x\"><b/></a>", true);
echo "\n";

$p = xml_parser_create();
xml_set_element_handler($p, function ($p, $n, $a) { echo 'S[', $n, ']'; }, function ($p, $n) { echo 'E[', $n, ']'; });
xml_set_character_data_handler($p, function ($p, $d) { echo 'C[', $d, ']'; });
echo 'chunk=';
echo xml_parse($p, '<a>he', false), '|';
echo xml_parse($p, 'llo</a>', false), '|';
echo xml_parse($p, '', true), "|\n";

$errTests = [
    '', '<a>', '<a></b>', '<a x="1" x="2"/>', '<a>&nope;</a>', '<a>1<b></a>',
    'text<a/>', '<a x=1/>', "<?xml version=\"1.0\"?>\n<a>\n  <b>t</b>\n  <bad></a>",
];
foreach ($errTests as $x) {
    $p = xml_parser_create();
    $r = xml_parse($p, $x, true);
    $c = xml_get_error_code($p);
    echo 'err=', $r, '|', $c, '|', xml_error_string($c), '|',
        xml_get_current_line_number($p), '|', xml_get_current_column_number($p), '|',
        xml_get_current_byte_index($p), "\n";
}

$p = xml_parser_create();
$vals = []; $idx = [];
$r = xml_parse_into_struct($p, "<a x=\"1\" y=\"2\">text<b/>more</a>", $vals, $idx);
echo 'into=', $r, '|', json_encode($vals), '|', json_encode($idx), "\n";
$p = xml_parser_create();
$vals = []; $idx = [];
$r = xml_parse_into_struct($p, "<r><c>hi &amp; bye</c><![CDATA[x<y]]><!--com--><?pi d?><e/></r>", $vals, $idx);
echo 'into2=', $r, '|', json_encode($vals), '|', json_encode($idx), "\n";
$p = xml_parser_create();
$vals = []; $idx = [];
$r = xml_parse_into_struct($p, "<a>one<b>two</b>three<c/>four</a>", $vals, $idx);
echo 'into3=', $r, '|', json_encode($vals), '|', json_encode($idx), "\n";
$p = xml_parser_create();
$vals = []; $idx = [];
$r = xml_parse_into_struct($p, "<?xml version=\"1.0\"?>\n<r>\n  <a x=\"1\">t</a>\n  <b>  </b>\n</r>\n", $vals, $idx);
echo 'into4=', $r, '|', json_encode($vals), '|', json_encode($idx), "\n";
$p = xml_parser_create();
$vals = []; $idx = [];
xml_parser_set_option($p, XML_OPTION_SKIP_WHITE, 1);
$r = xml_parse_into_struct($p, "<?xml version=\"1.0\"?>\n<r>\n  <a x=\"1\">t</a>\n  <b>  </b>\n</r>\n", $vals, $idx);
echo 'into5=', $r, '|', json_encode($vals), '|', json_encode($idx), "\n";
$p = xml_parser_create();
$vals = []; $idx = [];
$r = xml_parse_into_struct($p, "<a x=\"1\"></a>", $vals, $idx);
echo 'into6=', $r, '|', json_encode($vals), '|', json_encode($idx), "\n";
SRC, 'init=0|No error|1|1|0|1|UTF-8|0|0
S:ROOT:{"A":"1","B":"x&y"}|S:CHILD:[]|C:"hi "|C:"&"|C:" bye"|E:CHILD|S:CDATA:[]|C:"x<y"|E:CDATA|D:"<!--com-->"|PI:pi:data|S:EMPTY:[]|E:EMPTY|E:ROOT|
parse=1,1|err=0|line=1|col=139|byte=138
free=true
def=D:"<a x=\\"1\\">"|C:"t"|C:"&"|C:"u"|C:"cd"|D:"<!--c-->"|D:"<?pi d?>"|D:"<b>"|C:"z"|D:"<\\/b>"|D:"<\\/a>"|
mix=S:A|C:"t"|S:B|C:"u"|E:B|D:"<!--c-->"|D:"<?pi d?>"|E:A|
opt=0|ISO-8859-1|false
S:Root:{"CamelAttr":"V"}|S:Child:[]|C:"X"|E:Child|E:Root|
N:URN:X:ROOT:{"A":"1","URN:X:B":"2"}|N:CHILD:[]|NE:CHILD|NE:URN:X:ROOT|
N:urn:x:root:{"a":"1","urn:x:b":"2"}|N:child:[]|NE:child|NE:urn:x:root|
NS:URN:X:A|NS:URN:X:B|NS:URN:X:B|NS:URN:X:A|
chunk=S[A]1|C[hello]E[A]1|1|
err=0|5|Invalid document end|1|1|0
err=0|5|Invalid document end|1|1|0
err=0|76|Mismatched tag|1|8|7
err=0|42|Attribute redefined|1|17|16
err=0|26|Undeclared entity error|1|10|9
err=0|76|Mismatched tag|1|12|11
err=0|4|Not well-formed (invalid token)|1|1|0
err=0|73|> required|1|6|5
err=0|76|Mismatched tag|4|12|48
into=1|[{"tag":"A","type":"open","level":1,"attributes":{"X":"1","Y":"2"},"value":"text"},{"tag":"B","type":"complete","level":2},{"tag":"A","value":"more","type":"cdata","level":1},{"tag":"A","type":"close","level":1}]|{"A":[0,2,3],"B":[1]}
into2=1|[{"tag":"R","type":"open","level":1},{"tag":"C","type":"complete","level":2,"value":"hi & bye"},{"tag":"R","value":"x<y","type":"cdata","level":1},{"tag":"E","type":"complete","level":2},{"tag":"R","type":"close","level":1}]|{"R":[0,2,4],"C":[1],"E":[3]}
into3=1|[{"tag":"A","type":"open","level":1,"value":"one"},{"tag":"B","type":"complete","level":2,"value":"two"},{"tag":"A","value":"three","type":"cdata","level":1},{"tag":"C","type":"complete","level":2},{"tag":"A","value":"four","type":"cdata","level":1},{"tag":"A","type":"close","level":1}]|{"A":[0,2,4,5],"B":[1],"C":[3]}
into4=1|[{"tag":"R","type":"open","level":1,"value":"\\n  "},{"tag":"A","type":"complete","level":2,"attributes":{"X":"1"},"value":"t"},{"tag":"R","value":"\\n  ","type":"cdata","level":1},{"tag":"B","type":"complete","level":2,"value":"  "},{"tag":"R","value":"\\n","type":"cdata","level":1},{"tag":"R","type":"close","level":1}]|{"R":[0,2,4,5],"A":[1],"B":[3]}
into5=1|[{"tag":"R","type":"open","level":1},{"tag":"A","type":"complete","level":2,"attributes":{"X":"1"},"value":"t"},{"tag":"B","type":"complete","level":2},{"tag":"R","type":"close","level":1}]|{"R":[0,3],"A":[1],"B":[2]}
into6=1|[{"tag":"A","type":"complete","level":1,"attributes":{"X":"1"}}]|{"A":[0]}
', 0],
    'frame_cleanup_preserves_shared_reference_boxes_on_exception' => [<<<'SRC'
<?php
function failReferenceDefault() { throw new Exception('default-failed'); }
function failReferenceBinding(&$value, $fallback = failReferenceDefault()) { return $fallback; }
$source = [1];
$snapshot = $source;
try { failReferenceBinding($source); }
catch (Exception $exception) { echo $exception->getMessage() . '|'; }
$source[] = 2;
$callback = function (&$value) {
    $value[] = 3;
    throw new Exception('body-failed');
};
try { $callback($source); }
catch (Exception $exception) { echo $exception->getMessage() . '|'; }
$source[] = 4;
echo implode(',', $source) . '|' . implode(',', $snapshot);
SRC
, 'default-failed|body-failed|1,2,3,4|1', 0],
    'byref_parameter_array_ownership_is_single_counted' => ['<?php function mutateByRefArray(&$value) { $value[] = 2; } $source = [1]; $snapshot = $source; mutateByRefArray($source); $source[] = 3; echo implode(",", $source) . "|" . implode(",", $snapshot);', '1,2,3|1', 0],
    'byref_same_object_property_reuses_reference_box' => ['<?php class ByRefSamePropertyBox { public $value = 0; } function updateSameProperty(&$left, &$right) { $left = 1; echo $right . "|"; $right = 2; echo $left; } $box = new ByRefSamePropertyBox(); updateSameProperty($box->value, $box->value); echo "|" . $box->value;', '1|2|2', 0],
    'byref_same_static_property_reuses_reference_box' => ['<?php class ByRefSameStaticBox { public static $value = 0; } function updateSameStaticProperty(&$left, &$right) { $left = 1; echo $right . "|"; $right = 2; echo $left; } updateSameStaticProperty(ByRefSameStaticBox::$value, ByRefSameStaticBox::$value); echo "|" . ByRefSameStaticBox::$value;', '1|2|2', 0],
    'byref_same_missing_array_bucket_reuses_one_reference_box' => ['<?php function updateSameMissingBucket(&$left, &$right) { $left = 1; echo $right . "|"; $right = 2; echo $left; } $items = []; updateSameMissingBucket($items["new"], $items["new"]); echo "|" . $items["new"];', '1|2|2', 0],
    'byref_same_nested_missing_bucket_reuses_box_and_preserves_cow' => ['<?php function updateSameNestedMissingBucket(&$left, &$right) { $left = "first"; echo $right . "|"; $right = "last"; echo $left; } $items = ["child" => []]; $copy = $items; updateSameNestedMissingBucket($items["child"]["value"], $items["child"]["value"]); echo "|" . $items["child"]["value"] . "|" . (isset($copy["child"]["value"]) ? "present" : "missing");', 'first|last|last|missing', 0],
    'staticmethod' => ["<?php class M{static function twice(\$x){return \$x*2;}} echo M::twice(21);", "42", 0],
    'nestedclosure' => ["<?php \$o=5; \$mk=function(\$a)use(\$o){\$in=function(\$b)use(\$a,\$o){return \$a+\$b+\$o;}; return \$in(2);}; echo \$mk(3);", "10", 0],

    // ---- batch: expression constructs ----
    'bitwise'    => ["<?php echo 6&3; echo 6|3; echo 6^3; echo ~6;", "275-7", 0],
    'shift'      => ["<?php echo 1<<4; echo 64>>3; echo -8>>1;", "168-4", 0],
    'unary'      => ["<?php echo -5; echo +7; echo !0; echo !5; echo !\"\"; echo !\"0\";", "-57111", 0],
    'logic'      => ["<?php echo (3&&4); echo (0||9); echo (0&&5); echo (1||0);", "111", 0],
    'ternary'    => ["<?php \$x=6; echo (\$x>3?100:200); echo (\$x<3?100:200);", "100200", 0],
    'coalesce'   => ["<?php echo (null??42); echo (7??42);", "427", 0],
    'assignop'   => ["<?php \$v=10; \$v+=5; echo \$v; \$v-=3; echo \$v; \$v*=2; echo \$v; \$v%=7; echo \$v;", "1512243", 0],
    'concatassign' => ["<?php \$s=\"a\"; \$s.=\"b\"; \$s.=\"c\"; echo \$s;", "abc", 0],
    'static_float_string_coercion_is_borrowed' => [<<<'SRC'
<?php
$values = [0.0, -0.0, INF, -INF, NAN];
$joined = '[' . 0.0 . ',' . -0.0 . ',' . INF . ',' . -INF . ',' . NAN . ']';
$appended = '';
foreach ($values as $value) $appended .= $value . ',';
$slot = 'x';
$slot[0] = INF;
echo $joined, '|', $appended, '|', $slot;
SRC, "[0,-0,INF,-INF,NAN]|0,-0,INF,-INF,NAN,|I", 0],
    'static_float_append_does_not_mutate_borrowed_refcount' => [<<<'SRC'
<?php
$values = [0.0, -0.0, INF, -INF, NAN];
$out = '';
foreach ($values as $value) {
    $value .= 'x';
    $out .= $value . ',';
}
$refValue = INF;
$ref =& $refValue;
$ref .= 'r';
echo $out, '|', $refValue;
SRC, "0x,-0x,INFx,-INFx,NANx,|INFr", 0],
    'object_property_concat_assign_preserves_shared_alias' => ['<?php class ObjectConcatCowBox { public $text = "a"; } $box = new ObjectConcatCowBox(); $alias = $box->text; $box->text .= "b"; echo $alias . "|" . $box->text;', 'a|ab', 0],
    'dynamic_name_object_property_concat_assign_preserves_shared_alias' => ['<?php class DynamicObjectConcatCowBox { public $text = "a"; } $box = new DynamicObjectConcatCowBox(); $alias = $box->text; $name = "text"; $box->{$name} .= "b"; echo $alias . "|" . $box->text;', 'a|ab', 0],
    'object_property_concat_assign_self_append' => ['<?php class ObjectConcatSelfBox { public $text = "xy"; } $box = new ObjectConcatSelfBox(); $box->text .= $box->text; echo $box->text;', 'xyxy', 0],
    'static_property_concat_assign_preserves_shared_alias' => ['<?php class StaticConcatCowBox { public static $text = "a"; } $alias = StaticConcatCowBox::$text; StaticConcatCowBox::$text .= "b"; echo $alias . "|" . StaticConcatCowBox::$text;', 'a|ab', 0],
    'object_property_nested_array_cow_writeback_preserves_alias' => ['<?php class ObjectNestedArrayCowBox { public $items; } $box = new ObjectNestedArrayCowBox(); $box->items = [["a"]]; $alias = $box->items; $box->items[0][] = "b"; echo implode(",", $alias[0]) . "|" . implode(",", $box->items[0]);', 'a|a,b', 0],
    'static_property_nested_array_cow_writeback_preserves_alias' => ['<?php class StaticNestedArrayCowBox { public static $items; } StaticNestedArrayCowBox::$items = [["a"]]; $alias = StaticNestedArrayCowBox::$items; StaticNestedArrayCowBox::$items[0][] = "b"; echo implode(",", $alias[0]) . "|" . implode(",", StaticNestedArrayCowBox::$items[0]);', 'a|a,b', 0],
    'incdec'     => ["<?php \$n=5; echo \$n++; echo \$n; echo ++\$n; echo \$n--; echo \$n;", "56776", 0],
    'issetempty' => ["<?php \$y=null; echo isset(\$y); \$y=3; echo isset(\$y); echo empty(\$y); \$e=0; echo empty(\$e);", "11", 0],

    // ---- batch: statement & type constructs ----
    'foreach'    => ["<?php \$a=[10,20,30]; \$s=0; foreach(\$a as \$v){ \$s=\$s+\$v; } echo \$s;", "60", 0],
    'foreachkey' => ["<?php \$a=[10,20]; foreach(\$a as \$k=>\$v){ echo \$k; echo \$v; }", "010120", 0],
    'switch'     => ["<?php \$x=2; switch(\$x){case 1: echo \"one\"; break; case 2: echo \"two\"; break; default: echo \"other\";}", "two", 0],
    'interp'     => ["<?php \$n=5; \$m=7; echo \"a=\$n b=\$m!\"; echo \"[\$n]\";", "a=5 b=7![5]", 0],
    'instanceof' => ["<?php class A{} class B extends A{} \$b=new B(); echo (\$b instanceof B); echo (\$b instanceof A); echo (\$b instanceof stdClass); echo (5 instanceof B);", "11", 0],

    // ---- batch: exceptions ----
    'throwcatch' => ["<?php try { throw \"boom\"; } catch (Exception \$e) { echo \$e; }", "boom", 0],
    'throwclass' => ["<?php class A{} class B{} try { throw new A(); } catch (B \$e) { echo \"b\"; } catch (A \$e) { echo \"a\"; }", "a", 0],
    'throwcross' => ["<?php function f(){ throw \"deep\"; } function g(){ f(); } try { g(); } catch (Exception \$e) { echo \$e; }", "deep", 0],
    'tryfinally' => ["<?php try { echo \"a\"; } finally { echo \"b\"; }", "ab", 0],
    'catchfinally' => ["<?php try { throw \"x\"; } catch (Exception \$e) { echo \"c\"; } finally { echo \"f\"; }", "cf", 0],
    'nestedtry' => ["<?php try { try { throw \"in\"; } finally { echo \"f\"; } } catch (Exception \$e) { echo \$e; }", "fin", 0],
    'catch_binding_destructor_exception_runs_finally' => [<<<'SRC'
<?php
class CatchBindingOldValue {
    public function __destruct() {
        echo 'old-dtor|';
        throw new RuntimeException('replacement');
    }
}
$e = new CatchBindingOldValue();
try {
    try {
        throw new RuntimeException('original');
    } catch (Exception $e) {
        echo 'catch-body|';
    } finally {
        echo 'finally|';
    }
} catch (Exception $outer) {
    echo 'outer:' . $outer->getMessage();
}
SRC
, 'old-dtor|finally|outer:replacement', 0],
    'nested_finally_caught_exception_preserves_pending_outer_exception' => [<<<'SRC'
<?php
try {
    try {
        try {
            try {
                try {
                    throw new Exception('outer');
                } finally {
                    try {
                        try {
                            throw new Exception('inner');
                        } finally {
                            echo 'inner-finally|';
                        }
                    } catch (Exception $e) {
                        echo 'caught-inner|';
                    }
                }
            } finally {
            }
        } finally {
        }
    } finally {
    }
} catch (Exception $e) {
    echo $e->getMessage();
}
SRC
, 'inner-finally|caught-inner|outer', 0],
    'tryreturn' => ["<?php function f(){ try { return 42; } catch (Exception \$e) { return 0; } } echo f(); try { throw \"x\"; } catch (Exception \$e) { echo \"caught\"; }", "42caught", 0],
    'trybreak' => ["<?php \$s=0; for(\$i=0;\$i<5;\$i++){ try { if(\$i==2) continue; if(\$i==4) break; \$s=\$s+\$i; } catch(Exception \$e){} } echo \$s;", "4", 0],
    'catchthrowfinally' => ["<?php try { throw \"a\"; } catch (Exception \$e) { echo \"c\"; throw \"b\"; } finally { echo \"f\"; }", "cf", 255],
    'throwuncaught' => ["<?php throw \"u\";", "", 255],
    'throwbuiltin' => ["<?php try { throw new RuntimeException(\"bad\"); } catch (Exception \$e) { echo \$e->getMessage(); } class MyEx extends Exception {} try { throw new MyEx(\"mine\"); } catch (MyEx \$e) { echo \$e->getMessage(); }", "badmine", 0],

    // ---- batch: include / require ----
    'include_stmt' => ["<?php include __DIR__ . '/inc_lib.php'; echo inc_add(20,22); echo (new IncHolder(7))->value();", "427", 0],
    'include_once' => ["<?php include_once __DIR__ . '/inc_lib.php'; include_once __DIR__ . '/inc_lib.php'; echo inc_add(1,2);", "3", 0],
    'include_expr' => ["<?php \$v = include __DIR__ . '/inc_ret.php'; echo \$v;", "99", 0],
    'include_relative' => ["<?php include 'inc_lib.php'; echo inc_add(5,6);", "11", 0],
    'include_nested' => ["<?php include __DIR__ . '/inc_outer.php'; echo inc_outer_val();", "77", 0],
    'include_in_func' => ["<?php function f(){ include __DIR__ . '/inc_frag.php'; } f();", "frag", 0],
    'include_missing' => ["<?php \$x = include __DIR__ . '/no_such_file.php'; echo empty(\$x);", "1", 0],
    'include_short_destructure' => ["<?php include __DIR__ . '/inc_destructure.php'; echo inc_destructure_vals();", "alpha|beta", 0],
    'include_async_runtime_long_nowdoc_preserved' => ["<?php include __DIR__ . '/../AsyncRuntime.php'; \$s = AsyncRuntime::source(); echo (strlen(\$s) > 30000 && strpos(\$s, 'BEGIN_ASYNC_LONG_NOWDOC') === 0 && substr(\$s, -strlen('END_ASYNC_LONG_NOWDOC_PAYLOAD') - 1, strlen('END_ASYNC_LONG_NOWDOC_PAYLOAD')) === 'END_ASYNC_LONG_NOWDOC_PAYLOAD' && substr(\$s, -1) === chr(10)) ? 'OK' : 'FAIL';", 'OK', 0],
    'include_thread_runtime_long_nowdoc_preserved' => ["<?php include __DIR__ . '/../ThreadRuntime.php'; \$s = ThreadRuntime::source(); echo (strlen(\$s) > 30000 && strpos(\$s, 'BEGIN_THREAD_LONG_NOWDOC') === 0 && substr(\$s, -strlen('END_THREAD_LONG_NOWDOC_PAYLOAD') - 1, strlen('END_THREAD_LONG_NOWDOC_PAYLOAD')) === 'END_THREAD_LONG_NOWDOC_PAYLOAD' && substr(\$s, -1) === chr(10)) ? 'OK' : 'FAIL';", 'OK', 0],
    'include_redis_runtime_long_nowdoc_preserved' => ["<?php include __DIR__ . '/../../src/Compiler/RedisRuntime.php'; \$s = \\Aot\\Compiler\\RedisRuntime::source(); echo (strlen(\$s) > 30000 && strpos(\$s, '<?php' . chr(10) . 'class RedisException') === 0 && strpos(\$s, 'class RedisCluster') !== false && strpos(\$s, 'class RedisArray') !== false && strpos(\$s, 'class RedisSentinel') !== false && substr(\$s, -1) === chr(10)) ? 'OK' : 'FAIL';", 'OK', 0],
    'redis_runtime_injection_smoke' => ["<?php \$redis = new Redis(); echo \$redis->getLastError() === false ? 'OK' : 'FAIL';", 'OK', 0],

    // ---- batch: finally on control flow ----
    'finally_bare_return' => [<<<'SRC'
<?php
function bareReturnFromFinally() {
    try { return; }
    finally { $marker = 'done'; }
}
bareReturnFromFinally();
echo 'ok';
SRC
    , 'ok', 0],
    'tryreturnfinally' => ["<?php function f(){ try { return 42; } finally { echo \"f\"; } } echo f();", "f42", 0],
    'finally_return_array_snapshot' => [<<<'SRC'
<?php
function snapshotBeforeFinally() {
    $value = ['before'];
    try { return $value; }
    finally { $value[] = 'after'; }
}
$result = snapshotBeforeFinally();
echo implode(',', $result);
SRC
    , 'before', 0],
    'finally_return_object_property_snapshot' => [<<<'SRC'
<?php
class FinallyPropertySnapshot {
    public $value = ['before'];
    public function snapshot() {
        try { return $this->value; }
        finally { $this->value[] = 'after'; }
    }
}
$box = new FinallyPropertySnapshot();
$result = $box->snapshot();
echo implode(',', $result);
SRC
    , 'before', 0],
    'finally_return_ternary_property_snapshot' => [<<<'SRC'
<?php
class FinallyTernaryPropertySnapshot {
    public $value = ['before'];
    public $fallback = ['fallback'];
    public function snapshot() {
        try { return true ? $this->value : $this->fallback; }
        finally { $this->value[] = 'after'; }
    }
}
$box = new FinallyTernaryPropertySnapshot();
echo implode(',', $box->snapshot());
SRC
    , 'before', 0],
    'finally_return_coalesce_property_snapshot' => [<<<'SRC'
<?php
class FinallyCoalescePropertySnapshot {
    public $value = ['before'];
    public $fallback = ['fallback'];
    public function snapshot() {
        try { return $this->value ?? $this->fallback; }
        finally { $this->value[] = 'after'; }
    }
}
$box = new FinallyCoalescePropertySnapshot();
echo implode(',', $box->snapshot());
SRC
    , 'before', 0],
    'finally_return_final_arrayaccess_borrowed_snapshot' => [<<<'SRC'
<?php
final class FinallyBorrowedOffsetBag implements ArrayAccess {
    public $data = ['before'];
    public function offsetExists($k): bool { return array_key_exists($k, $this->data); }
    public function offsetGet($k): mixed { return $this->data; }
    public function offsetSet($k, $v): void { $this->data = $v; }
    public function offsetUnset($k): void { $this->data = []; }
    public function snapshot() {
        try { return $this[0]; }
        finally { $this->data[] = 'after'; }
    }
}
$bag = new FinallyBorrowedOffsetBag();
echo implode(',', $bag->snapshot());
SRC
    , 'before', 0],
    'finally_return_final_arrayaccess_generator_result' => [<<<'SRC'
<?php
final class FinallyGeneratorOffsetBag implements ArrayAccess {
    public $data = ['before'];
    public function offsetExists($k): bool { return array_key_exists($k, $this->data); }
    public function offsetGet($k): mixed {
        yield 'pause';
        return $this->data;
    }
    public function offsetSet($k, $v): void { $this->data = $v; }
    public function offsetUnset($k): void { $this->data = []; }
    public function snapshot() {
        try { return $this[0]; }
        finally { $this->data[] = 'after'; }
    }
}
$bag = new FinallyGeneratorOffsetBag();
$generator = $bag->snapshot();
echo $generator->current() . '|';
$generator->next();
echo implode(',', $generator->getReturn());
SRC
    , 'pause|before,after', 0],
    'finally_return_final_arrayaccess_fresh_result' => [<<<'SRC'
<?php
final class FinallyFreshOffsetBag implements ArrayAccess {
    public $data = ['before'];
    public function offsetExists($k): bool { return array_key_exists($k, $this->data); }
    public function offsetGet($k): mixed { return ['fresh']; }
    public function offsetSet($k, $v): void { $this->data = $v; }
    public function offsetUnset($k): void { $this->data = []; }
    public function snapshot() {
        try { return $this[0]; }
        finally { $this->data[] = 'after'; }
    }
}
$bag = new FinallyFreshOffsetBag();
echo implode(',', $bag->snapshot());
SRC
    , 'fresh', 0],
    'finally_return_final_property_hook_borrowed_snapshot_external_caller' => [<<<'SRC'
<?php
final class ExternalBorrowedHookBox {
    private array $storage = ['before'];
    public array $items {
        get { return $this->storage; }
    }
    public function mutate() { $this->storage[] = 'after'; }
}
function externalHookSnapshot(ExternalBorrowedHookBox $box) {
    try { return $box->items; }
    finally { $box->mutate(); }
}
$box = new ExternalBorrowedHookBox();
echo implode(',', externalHookSnapshot($box));
SRC
    , 'before', 0],
    'finally_return_final_property_hook_borrowed_snapshot' => [<<<'SRC'
<?php
final class FinallyBorrowedHookBox {
    private array $storage = ['before'];
    public array $items {
        get { return $this->storage; }
    }
    public function snapshot() {
        try { return $this->items; }
        finally { $this->storage[] = 'after'; }
    }
}
$box = new FinallyBorrowedHookBox();
echo implode(',', $box->snapshot());
SRC
    , 'before', 0],
    'finally_return_final_property_hook_fresh_result' => [<<<'SRC'
<?php
final class FinallyFreshHookBox {
    private array $storage = ['before'];
    public array $items {
        get { return ['fresh']; }
    }
    public function snapshot() {
        try { return $this->items; }
        finally { $this->storage[] = 'after'; }
    }
}
$box = new FinallyFreshHookBox();
echo implode(',', $box->snapshot());
SRC
    , 'fresh', 0],
    'finally_return_final_property_hook_local_fresh_result' => [<<<'SRC'
<?php
final class FinallyLocalFreshHookBox {
    private array $storage = ['before'];
    public array $items {
        get {
            $value = ['fresh'];
            return $value;
        }
    }
    public function snapshot() {
        try { return $this->items; }
        finally { $this->storage[] = 'after'; }
    }
}
$box = new FinallyLocalFreshHookBox();
echo implode(',', $box->snapshot());
SRC
    , 'fresh', 0],
    'finally_return_final_magic_get_borrowed_snapshot' => [<<<'SRC'
<?php
final class FinallyBorrowedMagicBox {
    private $value = ['before'];
    public function __get($name) { return $this->value; }
    public function mutate() { $this->value[] = 'after'; }
}
$box = new FinallyBorrowedMagicBox();
try {
    $snapshot = $box->missing;
} finally {
    $box->mutate();
}
echo implode(',', $snapshot);
SRC
    , 'before', 0],
    'finally_return_final_magic_get_fresh_result' => [<<<'SRC'
<?php
final class FinallyFreshMagicBox {
    private $value = ['before'];
    public function __get($name) { return ['fresh']; }
    public function mutate() { $this->value[] = 'after'; }
}
$box = new FinallyFreshMagicBox();
try {
    $snapshot = $box->missing;
} finally {
    $box->mutate();
}
echo implode(',', $snapshot);
SRC
    , 'fresh', 0],
    'finally_return_match_property_snapshot_with_throw_arm' => [<<<'SRC'
<?php
class FinallyMatchPropertySnapshot {
    public $value = ['before'];
    public function snapshot($choice) {
        try {
            return match ($choice) {
                1 => $this->value,
                default => throw new RuntimeException('not selected'),
            };
        } finally {
            $this->value[] = 'after';
        }
    }
}
$box = new FinallyMatchPropertySnapshot();
echo implode(',', $box->snapshot(1));
SRC
    , 'before', 0],
    'finally_return_array_snapshot_nested' => [<<<'SRC'
<?php
function nestedSnapshotBeforeFinally() {
    $value = ['before'];
    try {
        try { return $value; }
        finally { $value[] = 'inner'; }
    } finally {
        $value[] = 'outer';
    }
}
echo implode(',', nestedSnapshotBeforeFinally());
SRC
    , 'before', 0],
    'finally_return_array_snapshot_reassigned' => [<<<'SRC'
<?php
function reassignedSnapshotBeforeFinally() {
    $value = ['before'];
    try { return $value; }
    finally { $value = ['after']; }
}
echo implode(',', reassignedSnapshotBeforeFinally());
SRC
    , 'before', 0],
    'finally_override_pending_array_return' => [<<<'SRC'
<?php
function overridePendingArrayReturn() {
    $value = ['pending'];
    try { return $value; }
    finally { return ['override']; }
}
echo implode(',', overridePendingArrayReturn());
SRC
    , 'override', 0],
    'finally_return_closure_array_snapshot' => [<<<'SRC'
<?php
$closure = function () {
    $value = ['before'];
    try { return $value; }
    finally { $value[] = 'after'; }
};
echo implode(',', $closure());
SRC
    , 'before', 0],
    'finally_fresh_array_return_keeps_single_owner' => [<<<'SRC'
<?php
function freshArrayReturnAcrossFinally() {
    try { return ['fresh']; }
    finally { echo ''; }
}
$result = freshArrayReturnAcrossFinally();
$result[] = 'caller';
echo implode(',', $result);
SRC
    , 'fresh,caller', 0],
    'finallyoverride' => ["<?php function f(){ try { return 1; } finally { return 2; } } echo f();", "2", 0],
    'finallyreturnvalue' => ["<?php function f(){ try { return 65; } finally { echo 1+2; } } echo f();", "365", 0],
    'finallyloop' => ["<?php \$s=0; for(\$i=0;\$i<4;\$i++){ try { if(\$i==2) continue; if(\$i==3) break; \$s=\$s+\$i; } finally { echo \"[\$i]\"; } } echo \"s=\$s\";", "[0][1][2][3]s=1", 0],
    'finallycatchreturn' => ["<?php function g(){ try { throw \"e\"; } catch (Exception \$e) { return 7; } finally { echo \"cf\"; } } echo g();", "cf7", 0],
    'finallynested' => ["<?php function h(){ try { try { return 1; } finally { echo \"in\"; } } finally { echo \"out\"; } } echo h();", "inout1", 0],

    // ---- batch: destructuring & inline HTML ----
    'listbasic' => ["<?php list(\$a,\$b)=[10,20]; echo \$a; echo \$b;", "1020", 0],
    'listshort' => ["<?php [\$x,\$y]=[3,4]; echo \$x; echo \$y;", "34", 0],
    'listnested' => ["<?php [[\$a,\$b],\$c]=[[1,2],3]; echo \$a; echo \$b; echo \$c;", "123", 0],
    'listkeyed' => ["<?php \$s=[10,20]; [1=>\$a,0=>\$b]=\$s; echo \$a; echo \$b;", "2010", 0],
    'listholemissing' => ["<?php list(\$a,,\$c)=[1,2,3]; echo \$a; echo \$c; list(\$m,\$n)=[5]; echo \$m; echo empty(\$n);", "1351", 0],
    'foreachlist' => ["<?php foreach([[1,2],[3,4]] as [\$a,\$b]){ echo \$a+\$b; }", "37", 0],
    'listarraytarget' => ["<?php list(\$a[0]) = [11]; echo \$a[0];", "11", 0],
    'inlinehtml' => ["<?php echo \"a\"; ?>HTML<?php echo \"b\";", "aHTMLb", 0],

    // ---- batch: associative arrays ----
    'assoc_literal' => ["<?php \$a=['x'=>1,'y'=>2]; echo \$a['x']; echo \$a['y']; echo count(\$a);", "122", 0],
    'assoc_update' => ["<?php \$a=['x'=>1]; \$a['y']=2; \$a['x']=9; echo count(\$a); echo \$a['x']; echo \$a['y'];", "292", 0],
    'assoc_foreach' => ["<?php \$a=['a'=>1,'b'=>2]; foreach(\$a as \$k=>\$v){ echo \"\$k=\$v;\"; }", "a=1;b=2;", 0],
    'assoc_list' => ["<?php \$a=['y'=>20,'x'=>10]; ['x'=>\$x,'y'=>\$y]=\$a; echo \$x; echo \$y;", "1020", 0],
    'assoc_append' => ["<?php \$a=[]; \$a[]='p'; \$a[]='q'; echo \$a[0]; echo \$a[1]; echo count(\$a);", "pq2", 0],
    'assoc_grow' => ["<?php \$a=[]; for(\$i=0;\$i<40;\$i++){ \$a[\"k\$i\"]=\$i; } echo count(\$a); echo \$a['k39'];", "4039", 0],
    'assoc_nested' => ["<?php \$a=['nested'=>['inner'=>7]]; echo \$a['nested']['inner']; if(isset(\$a['missing'])){echo \"bad\";}else{echo \"no\";} echo empty(\$a['missing']);", "7no1", 0],
    'assoc_keycompare' => ["<?php \$a=[]; \$a['foo']=55; \$k='fo'.'o'; echo \$a[\$k];", "55", 0],
    'assoc_alias_grow' => ["<?php \$a=[]; \$b=& \$a; for(\$i=0;\$i<20;\$i++){ \$a[\"v\$i\"]=\$i; } echo \$b['v19'];", "19", 0],

    // ---- batch: argument defaults, varargs-by-stack, stdlib ----
    'argdefault' => ["<?php function f(\$a,\$b=10,\$c=3){return \$a+\$b+\$c;} function r(\$a,\$b=null){ if(\$b===null) \$b=\$a*2; return \$a+\$b; } echo \"\" . f(1) . \"|\" . f(1,2) . \"|\" . f(1,2,3) . \"|\" . r(5) . \"|\" . r(5,1);", "14|6|6|15|6", 0],
    'argmany' => ["<?php function many(\$a,\$b,\$c,\$d,\$e,\$f=100){return \$a+\$b+\$c+\$d+\$e+\$f;} class K{public \$v; function __construct(\$a=1){\$this->v=\$a;} function add(\$a,\$b,\$c,\$d,\$e=5){return \$this->v+\$a+\$b+\$c+\$d+\$e;}} \$k=new K(); echo \"\" . many(1,2,3,4,5) . \"|\" . many(1,2,3,4,5,6) . \"|\" . \$k->add(1,2,3,4) . \"|\" . (new K(10))->add(1,2,3,4,5);", "115|21|16|25", 0],
    'argclosure' => ["<?php \$f=fn(\$a,\$b=10,\$c=100)=>\$a+\$b+\$c; \$g=function(\$a,\$b=2){return \$a*\$b;}; echo \"\" . \$f(1) . \"|\" . \$f(1,2) . \"|\" . \$g(5) . \"|\" . \$g(5,3);", "111|103|10|15", 0],
    'argdefaultref' => ["<?php function f(\$a,\$b=\$a*2,\$c=\$b+1){return \"\$a-\$b-\$c\";} echo f(3),\"|\",f(3,4);", "3-6-7|3-4-5", 0],
    'cmpstrings' => ["<?php echo (\"abc\"===\"abc\"?\"1\":\"0\") . (\"abc\"===\"abd\"?\"1\":\"0\") . (\"abc\"==\"abd\"?\"1\":\"0\") . (\"abc\"!=\"abd\"?\"1\":\"0\") . (\"abc\"!==\"abc\"?\"1\":\"0\");", "10010", 0],
    'truthy' => ["<?php function t(\$v){ if(\$v) return \"T\"; else return \"F\"; } echo t(0),t(1),t(\"\"),t(\"0\"),t(\"x\"),t([]),t([0]),t(null),t(false),t(true);", "FTFFTFTFFT", 0],
    'elseifchain' => ["<?php function h(\$a,\$b){ if(\$a>\$b) return \"G\"; elseif(\$a<\$b) return \"L\"; else return \"E\"; } echo h(3,1),h(1,3),h(2,2);", "GLE", 0],
    'useroverride' => ["<?php function strtolower(\$s){ return \"U:\" . \$s; } echo strtolower(\"Abc\");", "U:Abc", 0],
    'stdstrings1' => ["<?php echo substr(\"hello\",1,3),\"|\",substr(\"hello\",-2),\"|\",substr(\"hello\",2,0),\"|\"; echo strtoupper(\"aBc\"),\",\",strtolower(\"AbC\"),\"|\"; echo trim(\"  x  \"),\",\",trim(\"--x--\",\"-\"),\",\",ltrim(\"  y\"),\",\",rtrim(\"z  \"),\"|\"; echo str_repeat(\"ab\",3),\",\",str_replace(\"l\",\"L\",\"hello\"),\"|\"; echo \"\" . strpos(\"hello\",\"l\") . \",\" . strpos(\"hello\",\"l\",3) . \",\" . (strpos(\"hello\",\"z\")===false?\"N\":\"F\") . \"|\"; echo implode(\"-\", explode(\",\", \"a,b,c\")),\",\",implode(\"+\", [1,2,3]),\"|\"; echo (str_contains(\"abc\",\"bc\")?\"T\":\"F\") . (str_starts_with(\"abc\",\"ab\")?\"T\":\"F\") . (str_ends_with(\"abc\",\"bc\")?\"T\":\"F\"),\"|\";", "ell|lo||ABC,abc|x,x,y,z|ababab,heLLo|2,3,N|a-b-c,1+2+3|TTT|", 0],
    'substr_single_byte_slice_cache' => [<<<'SRC'
<?php
echo substr('hello', 1, 1), '|', substr('hello', 2, 1), '|', substr('hello', 1, 1);
SRC
, 'e|l|e', 0],
    'string_realloc_preserves_large_payload' => [<<<'SRC'
<?php
$value = str_repeat('a', 1048575);
$value .= str_repeat('b', 1048576);
echo strlen($value), '|', $value[0], '|', $value[1048574], '|', $value[1048575], '|', $value[2097150];
SRC
, '2097151|a|a|b|b', 0],
    'string_search_empty_needle' => [<<<'SRC'
<?php
echo strpos('abc', ''), '|', strpos('abc', '', 2), '|',
    stripos('ABC', ''), '|', strrpos('abc', ''), '|', strripos('ABC', ''), '|';
SRC
, '0|2|0|3|3|', 0],

    'str_contains_empty_needle_matches' => [<<<'SRC'
<?php
echo (str_contains('abc', '') ? 'T' : 'F') . '|';
echo (str_contains('', '') ? 'T' : 'F') . '|';
echo (str_contains('abc', 'b') ? 'T' : 'F') . '|';
echo (str_contains('abc', 'z') ? 'T' : 'F');
SRC
, 'T|T|T|F', 0],

    'str_starts_and_ends_with_empty_needle' => [<<<'SRC'
<?php
echo (str_starts_with('abc', '') ? 'T' : 'F') . '|';
echo (str_ends_with('abc', '') ? 'T' : 'F') . '|';
echo (str_starts_with('', '') ? 'T' : 'F') . '|';
echo (str_ends_with('', '') ? 'T' : 'F');
SRC
, 'T|T|T|T', 0],

    'array_key_first_last_preserve_actual_keys' => [<<<'SRC'
<?php
$values = [7 => 'a', 'named' => 'b', 12 => 'c'];
echo array_key_first($values) . '|' . array_key_last($values) . '|';
echo (array_key_first([]) === null ? 'N' : 'Y') . '|' . (array_key_last([]) === null ? 'N' : 'Y');
SRC
, '7|12|N|N', 0],

    'trim_functions_support_character_ranges' => [<<<'SRC'
<?php
echo trim('abcXYZ123!', 'a..z') . '|';
echo ltrim('abcXYZ123!', 'a..z') . '|';
echo rtrim('!abcXYZ123', '0..9') . '|';
echo trim('123abcXYZ789', '0..9') . '|';
echo trim('abc123xyz', 'a..z') . '|';
echo trim('---middle---', '-');
SRC
, 'XYZ123!|XYZ123!|!abcXYZ|abcXYZ|123|middle', 0],

    'strrpos_positive_and_negative_offsets' => [<<<'SRC'
<?php
echo strrpos('ababa', 'a') . '|';
echo strrpos('ababa', 'a', 1) . '|';
echo strrpos('ababa', 'a', -2) . '|';
echo strrpos('ababa', 'a', -5) . '|';
echo (strrpos('ababa', 'a', -6) === false ? 'N' : 'Y') . '|';
echo strripos('AbAbA', 'a', -2);
SRC
, '4|4|2|0|N|2', 0],

    'stdstrings2' => ["<?php echo \"\" . ord(\"A\"),\",\",chr(66),\",\",chr(65),chr(66),chr(65),\",\",ucfirst(\"abc\"),\",\",lcfirst(\"XY\"),\"|\"; echo dirname(\"/a/b/c\"),\",\",basename(\"/a/b/c\"),\",\",dirname(\"x\"),\",\",basename(\"x\"),\"|\"; echo \"\" . intval(\" -42x\"),\",\",(is_numeric(\"12.5\")?\"T\":\"F\"),(is_numeric(\"abc\")?\"T\":\"F\"),\"|\"; \$s=\"xyz\"; echo \$s[0],\$s[3],\"|\";", "65,B,ABA,Abc,xY|/a/b,c,.,x|-42,TF|x|", 0],
    'stdlibarrays1' => ["<?php \$a=[\"x\"=>1,\"y\"=>2,3]; echo implode(\",\", array_keys(\$a)) . \"|\" . implode(\",\", array_values(\$a)) . \"|\"; echo (in_array(2,\$a)?\"T\":\"F\") . (in_array(\"2\",\$a,true)?\"T\":\"F\") . (array_search(\"2\",[\"1\",\"2\",\"3\"])===1?\"T\":\"F\") . \"|\"; \$m=array_merge([\"a\"=>1,10],[\"a\"=>2,\"b\"=>3,20]); echo count(\$m) . \":\" . \$m[\"a\"] . \":\" . \$m[0] . \":\" . \$m[1] . \":\" . \$m[\"b\"] . \"|\"; echo implode(\",\", array_slice([10,20,30,40],1,2)) . \";\" . implode(\",\", array_slice([10,20,30,40],-2)) . \"|\"; echo implode(\",\", array_reverse([1,2,3])) . \"|\" . array_sum([1,2,3,4]) . \"|\"; echo implode(\",\", array_map(fn(\$x) => \$x*2, [1,2,3])) . \"|\" . implode(\",\", array_filter([0,1,2,0,3])) . \"|\";", "x,y,0|1,2,3|TFT|4:2:10:20:3|20,30;30,40|3,2,1|10|2,4,6|1,2,3|", 0],
    'stdlibarrays2' => ["<?php echo (array_key_exists(\"x\", [\"x\"=>null])?\"T\":\"F\") . (array_key_exists(\"z\", [\"x\"=>1])?\"T\":\"F\") . \"|\"; \$st=[1,2,3]; \$v=array_pop(\$st); echo \$v . \",\" . count(\$st) . \",\" . array_push(\$st,9) . \",\" . implode(\":\",\$st) . \"|\"; echo implode(\",\", array_unique([1,2,1,3,2])) . \"|\" . implode(\",\", range(1,5)) . \"|\" . implode(\",\", range(5,1,2)) . \"|\"; echo implode(\",\", array_fill(2,3,\"x\")) . \"|\" . implode(\",\", array_combine([\"a\",\"b\"],[1,2])) . \"|\" . implode(\",\", array_flip([\"a\"=>1,\"b\"=>2])) . \"|\" . implode(\",\", str_split(\"abcdef\",2)) . \"|\";", "TF|3,2,3,1:2:9|1,2,3|1,2,3,4,5|5,3,1|x,x,x|1,2|a,b|ab,cd,ef|", 0],

    'array_fill_negative_count_throws_value_error' => [<<<'SRC'
<?php
try {
    array_fill(0, -1, 'x');
    echo 'missed';
} catch (ValueError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_combine_mismatched_lengths_throws_value_error' => [<<<'SRC'
<?php
try {
    array_combine(['a', 'b'], [1]);
    echo 'missed';
} catch (ValueError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_udiff_uassoc_compares_keys_and_values_with_callbacks' => [<<<'SRC'
<?php
$left = ['A' => 'ONE', 'b' => 'two'];
$right = ['a' => 'one', 'b' => 'three'];
$out = array_udiff_uassoc($left, $right,
    function ($x, $y) { return strcasecmp($x, $y); },
    function ($x, $y) { return strcasecmp($x, $y); });
echo implode(',', array_keys($out));
SRC
, 'b', 0],

    'array_uintersect_uassoc_compares_keys_and_values_with_callbacks' => [<<<'SRC'
<?php
$left = ['A' => 'ONE', 'b' => 'two'];
$right = ['a' => 'one', 'b' => 'three'];
$out = array_uintersect_uassoc($left, $right,
    function ($x, $y) { return strcasecmp($x, $y); },
    function ($x, $y) { return strcasecmp($x, $y); });
echo implode(',', array_keys($out));
SRC
, 'A', 0],

    'array_udiff_assoc_compares_values_with_callback_and_keys' => [<<<'SRC'
<?php
$left = ['a' => 'ONE', 'b' => 'two'];
$right = ['a' => 'one', 'b' => 'three'];
$out = array_udiff_assoc($left, $right, function ($x, $y) { return strcasecmp($x, $y); });
echo implode(',', array_keys($out));
SRC
, 'b', 0],

    'array_uintersect_assoc_compares_values_with_callback_and_keys' => [<<<'SRC'
<?php
$left = ['a' => 'ONE', 'b' => 'two'];
$right = ['a' => 'one', 'b' => 'three'];
$out = array_uintersect_assoc($left, $right, function ($x, $y) { return strcasecmp($x, $y); });
echo implode(',', array_keys($out));
SRC
, 'a', 0],

    'array_udiff_assoc_requires_comparison_array_and_callback' => [<<<'SRC'
<?php
try {
    array_udiff_assoc(['a' => 1], ['a' => 1]);
    echo 'missed';
} catch (ArgumentCountError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_uintersect_assoc_rejects_non_array_comparison' => [<<<'SRC'
<?php
try {
    array_uintersect_assoc(['a' => 1], 'not-an-array', function ($x, $y) { return $x - $y; });
    echo 'missed';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_chunk_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_chunk('not-an-array', 2);
    echo 'missed';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_chunk_zero_length_throws_value_error' => [<<<'SRC'
<?php
try {
    array_chunk([1, 2], 0);
    echo 'missed';
} catch (ValueError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_chunk_negative_length_throws_value_error' => [<<<'SRC'
<?php
try {
    array_chunk([1, 2], -1);
    echo 'missed';
} catch (ValueError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_change_key_case_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_change_key_case('not-an-array');
    echo 'missed';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_splice_non_array_throws_type_error' => [<<<'SRC'
<?php
$value = 42;
try {
    array_splice($value, 0);
    echo 'missed';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_pop_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    $value = 7;
    array_pop($value);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_push_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    $value = 7;
    array_push($value, 1);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_push_requires_at_least_one_value' => [<<<'SRC'
<?php
try {
    $items = [1];
    array_push($items);
    echo 'missing';
} catch (Throwable $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'in_array_non_array_haystack_throws_type_error' => [<<<'SRC'
<?php
try {
    in_array(1, 'not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_search_non_array_haystack_throws_type_error' => [<<<'SRC'
<?php
try {
    array_search(1, 'not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_count_values_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_count_values('not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_column_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_column('not-an-array', 'name');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_reduce_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_reduce('not-an-array', function ($carry, $value) { return $carry + $value; }, 0);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_pad_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_pad('not-an-array', 3, 0);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_slice_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_slice('not-an-array', 0);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_sum_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_sum('not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_product_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_product('not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_shift_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    $items = 'not-an-array';
    array_shift($items);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_unshift_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    $items = 'not-an-array';
    array_unshift($items, 1);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_merge_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_merge([1], 'not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_udiff_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try {
    array_udiff('not-an-array', ['x' => 1], fn($a, $b) => $a <=> $b);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_udiff_non_array_comparison_throws_type_error' => [<<<'SRC'
<?php
try {
    array_udiff(['x' => 1], 'not-an-array', fn($a, $b) => $a <=> $b);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_udiff_missing_comparator_throws_argument_count_error' => [<<<'SRC'
<?php
try {
    array_udiff([1], [2]);
    echo 'missing';
} catch (ArgumentCountError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_uintersect_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try {
    array_uintersect('not-an-array', ['x' => 1], fn($a, $b) => $a <=> $b);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_uintersect_non_array_comparison_throws_type_error' => [<<<'SRC'
<?php
try {
    array_uintersect(['x' => 1], 'not-an-array', fn($a, $b) => $a <=> $b);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_uintersect_missing_comparator_throws_argument_count_error' => [<<<'SRC'
<?php
try {
    array_uintersect([1], [2]);
    echo 'missing';
} catch (ArgumentCountError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_diff_ukey_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try {
    array_diff_ukey('not-an-array', ['x' => 1], fn($a, $b) => $a <=> $b);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_diff_ukey_non_array_comparison_throws_type_error' => [<<<'SRC'
<?php
try {
    array_diff_ukey(['x' => 1], 'not-an-array', fn($a, $b) => $a <=> $b);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_diff_ukey_missing_comparator_throws_argument_count_error' => [<<<'SRC'
<?php
try {
    array_diff_ukey([1], [2]);
    echo 'missing';
} catch (ArgumentCountError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_intersect_ukey_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try {
    array_intersect_ukey('not-an-array', ['x' => 1], fn($a, $b) => $a <=> $b);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_intersect_ukey_non_array_comparison_throws_type_error' => [<<<'SRC'
<?php
try {
    array_intersect_ukey(['x' => 1], 'not-an-array', fn($a, $b) => $a <=> $b);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_intersect_ukey_missing_comparator_throws_argument_count_error' => [<<<'SRC'
<?php
try {
    array_intersect_ukey([1], [2]);
    echo 'missing';
} catch (ArgumentCountError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_diff_uassoc_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try {
    array_diff_uassoc('not-an-array', ['x' => 1], fn($a, $b) => $a <=> $b);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_diff_uassoc_non_array_comparison_throws_type_error' => [<<<'SRC'
<?php
try {
    array_diff_uassoc(['x' => 1], 'not-an-array', fn($a, $b) => $a <=> $b);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_diff_uassoc_missing_comparator_throws_argument_count_error' => [<<<'SRC'
<?php
try {
    array_diff_uassoc([1], [2]);
    echo 'missing';
} catch (ArgumentCountError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_intersect_uassoc_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try {
    array_intersect_uassoc('not-an-array', ['x' => 1], fn($a, $b) => $a <=> $b);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_intersect_uassoc_non_array_comparison_throws_type_error' => [<<<'SRC'
<?php
try {
    array_intersect_uassoc(['x' => 1], 'not-an-array', fn($a, $b) => $a <=> $b);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_intersect_uassoc_missing_comparator_throws_argument_count_error' => [<<<'SRC'
<?php
try {
    array_intersect_uassoc([1], [2]);
    echo 'missing';
} catch (ArgumentCountError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_diff_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try {
    array_diff('not-an-array', ['x' => 1]);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_diff_non_array_comparison_throws_type_error' => [<<<'SRC'
<?php
try {
    array_diff(['x' => 1], 'not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_intersect_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try {
    array_intersect('not-an-array', ['x' => 1]);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_intersect_non_array_comparison_throws_type_error' => [<<<'SRC'
<?php
try {
    array_intersect(['x' => 1], 'not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_diff_key_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try {
    array_diff_key('not-an-array', ['x' => 1]);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_diff_key_non_array_comparison_throws_type_error' => [<<<'SRC'
<?php
try {
    array_diff_key(['x' => 1], 'not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_intersect_key_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try {
    array_intersect_key('not-an-array', ['x' => 1]);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_intersect_key_non_array_comparison_throws_type_error' => [<<<'SRC'
<?php
try {
    array_intersect_key(['x' => 1], 'not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_diff_assoc_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try {
    array_diff_assoc('not-an-array', ['x' => 1]);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_diff_assoc_non_array_comparison_throws_type_error' => [<<<'SRC'
<?php
try {
    array_diff_assoc(['x' => 1], 'not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_intersect_assoc_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try {
    array_intersect_assoc('not-an-array', ['x' => 1]);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_intersect_assoc_non_array_comparison_throws_type_error' => [<<<'SRC'
<?php
try {
    array_intersect_assoc(['x' => 1], 'not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_merge_recursive_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_merge_recursive(['x' => 1], 'not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_replace_recursive_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try {
    array_replace_recursive('not-an-array', ['x' => 1]);
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_replace_recursive_non_array_replacement_throws_type_error' => [<<<'SRC'
<?php
try {
    array_replace_recursive(['x' => 1], 'not-an-array');
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_key_exists_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_key_exists('x', new stdClass());
    echo 'missing';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'array_keys_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_keys('not-an-array');
    echo 'missed';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_values_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_values(42);
    echo 'missed';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_combine_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_combine(['a'], 'not-an-array');
    echo 'missed';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_fill_keys_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_fill_keys('x', 1);
    echo 'missed';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_flip_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_flip(1);
    echo 'missed';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_reverse_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_reverse(null);
    echo 'missed';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_unique_non_array_throws_type_error' => [<<<'SRC'
<?php
try {
    array_unique(false);
    echo 'missed';
} catch (TypeError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'array_predicate_helpers_php84' => [<<<'SRC'
<?php
$items = ['first' => 2, 'second' => 4, 'third' => 5, 9 => 7];
echo array_find($items, fn($value) => $value % 2 === 1) . '|';
echo array_find_key($items, fn($value) => $value > 4) . '|';
echo (array_any($items, fn($value) => $value === 4) ? 'T' : 'F') . '|';
echo (array_all($items, fn($value) => $value > 0) ? 'T' : 'F') . '|';
echo (array_any($items, fn($value) => $value > 9) ? 'T' : 'F') . '|';
echo (array_all($items, fn($value) => $value > 2) ? 'T' : 'F') . '|';
echo (array_any([], fn($value) => true) ? 'T' : 'F') . '|';
echo (array_all([], fn($value) => false) ? 'T' : 'F') . '|';
echo array_find($items, fn($value, $key) => $key === 'third') . '|';
echo array_find_key($items, fn($value, $key) => $key === 9) . '|';
echo (array_any($items, fn($value, $key) => $key === 'second' && $value === 4) ? 'T' : 'F') . '|';
echo (array_all(['x' => 1, 'y' => 2], fn($value, $key) => is_string($key)) ? 'T' : 'F') . '|';
var_export(array_find(['a' => 1], fn($value) => $value === 9));
SRC
, '5|third|T|T|F|F|F|T|5|9|T|T|NULL', 0],
    'array_key_first_last_php73' => [<<<'SRC'
<?php
echo array_key_first(['first' => 1, 8 => 2, 'last' => 3]) . '|';
echo array_key_last(['first' => 1, 8 => 2, 'last' => 3]) . '|';
var_export(array_key_first([]));
echo '|';
var_export(array_key_last([]));
echo '|';
var_export(array_key_last(['only' => null]));
SRC
, 'first|last|NULL|NULL|\'only\'', 0],
    'array_column_object_rows' => [<<<'SRC'
<?php
class ArrayColumnRow {
    public $id;
    public $name;
    public function __construct($id, $name) { $this->id = $id; $this->name = $name; }
}
$rows = [new ArrayColumnRow(10, 'Ada'), new ArrayColumnRow(20, 'Lin')];
$names = array_column($rows, 'name', 'id');
echo $names[10] . '|' . $names[20] . '|';
$whole = array_column($rows, null, 'id');
echo gettype($whole[10]) . '|' . $whole[20]->name;
SRC
, 'Ada|Lin|object|Lin', 0],

    'array_first_last_php85' => [<<<'SRC'
<?php
$items = ['first' => 11, 8 => 22, 'last' => 33];
echo array_first($items) . '|' . array_last($items) . '|';
var_export(array_first([]));
echo '|';
var_export(array_last([]));
echo '|';
var_export(array_last(['only' => null]));
SRC
, '11|33|NULL|NULL|NULL', 0],

    'string_increment_decrement_php83' => [<<<'SRC'
<?php
echo str_increment('ABC') . '|';
echo str_increment('DZ') . '|';
echo str_increment('ZZ') . '|';
echo str_increment('zZ9') . '|';
echo str_increment('9zZ') . '|';
echo str_increment('az') . '|';
echo str_decrement('ABC') . '|';
echo str_decrement('ZA') . '|';
echo str_decrement('AA') . '|';
echo str_decrement('A0') . '|';
echo str_decrement('zZ9') . '|';
echo str_decrement('az') . '|';
foreach (['', 'a-b'] as $invalid) {
    try {
        str_increment($invalid);
        echo 'missed|';
    } catch (ValueError $exception) {
        echo 'invalid|';
    }
}
try {
    str_decrement('0');
    echo 'missed';
} catch (ValueError $exception) {
    echo 'blocked';
}
SRC
, 'ABD|EA|AAA|aaA0|10aA|ba|ABB|YZ|Z|9|zZ8|ay|invalid|invalid|blocked', 0],

    'json_validate_php83' => [<<<'SRC'
<?php
echo (json_validate('{"ok":true}') ? 'T' : 'F') . '|';
echo (json_validate('null') ? 'T' : 'F') . '|';
echo (json_validate('false') ? 'T' : 'F') . '|';
echo (json_validate('[1,2,3]') ? 'T' : 'F') . '|';
echo (json_validate('{bad json}') ? 'T' : 'F') . '|';
echo (json_validate('') ? 'T' : 'F') . '|';
echo (json_validate('  {"x": [1, true]}  ') ? 'T' : 'F') . '|';
echo (json_validate('{"x":1} trailing') ? 'T' : 'F') . '|';
echo (json_validate('[1,]') ? 'T' : 'F') . '|';
echo (json_validate('01') ? 'T' : 'F') . '|';
echo (json_validate('-0') ? 'T' : 'F') . '|';
echo (json_validate('-01') ? 'T' : 'F');
SRC
, 'T|T|T|T|F|F|T|F|F|F|T|F', 0],

    'array_list_and_key_boundary_helpers' => [<<<'SRC'
<?php
echo (array_is_list([]) ? 'T' : 'F') . '|';
echo (array_is_list([10, 20, 30]) ? 'T' : 'F') . '|';
echo (array_is_list(['a' => 1, 'b' => 2]) ? 'T' : 'F') . '|';
echo (array_is_list([1 => 'a', 2 => 'b']) ? 'T' : 'F') . '|';
echo array_key_first(['x' => 1, 7 => 2]) . '|';
echo array_key_last(['x' => 1, 7 => 2]) . '|';
var_export(array_key_first([]));
echo '|';
var_export(array_key_last([]));
SRC
, 'T|T|F|F|x|7|NULL|NULL', 0],

    'arrayautokey' => ["<?php \$a=[\"x\"=>1,\"y\"=>2,3,4]; echo implode(\",\", array_keys(\$a)) . \"|\" . implode(\",\", array_values(\$a)) . \"|\"; \$b=[5=>\"a\",\"b\"]; echo implode(\",\", array_keys(\$b)) . \"=\" . implode(\",\", array_values(\$b));", "x,y,0,1|1,2,3,4|5,6=a,b", 0],
    'array_cow_nested_assignment' => ['<?php $a = [1, [2, 3]]; $b = $a; $b[0] = 9; $b[1][0] = 8; echo $a[0], ",", $a[1][0], "|", $b[0], ",", $b[1][0];', '1,2|9,8', 0],

    // ---- batch: dynamic dispatch / PHP 8 / traits ----
    'call_args_left_to_right' => ['<?php function tickArg() { static $i = 0; return ++$i; } function showPair($a, $b) { echo $a, $b; } showPair(tickArg(), tickArg());', '12', 0],
    'named_call_args_source_order' => ['<?php function tickNamed() { static $i = 0; return ++$i; } function showNamed($a, $b) { echo $a, $b; } showNamed(b: tickNamed(), a: tickNamed());', '21', 0],
    'dynoverride' => ["<?php class A { function name(){ return \"A\"; } function greet(){ return \$this->name(); } } class B extends A { function name(){ return \"B\"; } } function callGreet(A \$a){ return \$a->greet(); } echo (new B())->greet(), callGreet(new B()), callGreet(new A());", "BBA", 0],
    'dynprop' => ["<?php class A { function name(){ return \"A\"; } } class B extends A { function name(){ return \"B\"; } } class Holder { public A \$item; function __construct(\$i){ \$this->item=\$i; } } echo (new Holder(new B()))->item->name(); class Factory { function make(): B { return new B(); } } echo (new Factory())->make()->name();", "BB", 0],
    'typed_property_accepts_subclass' => ['<?php class PropertyBase {} class PropertyChild extends PropertyBase {} class PropertyHolder { public PropertyBase $item; } $h = new PropertyHolder(); $h->item = new PropertyChild(); echo "ok";', 'ok', 0],
    'typed_method_param_accepts_subclass' => ['<?php class MethodBase {} class MethodChild extends MethodBase {} class MethodTarget { function needs(MethodBase $item) { echo "ok"; } } (new MethodTarget())->needs(new MethodChild());', 'ok', 0],
    'typed_function_param_accepts_subclass' => ['<?php class ParamBase {} class ParamChild extends ParamBase {} function needsBase(ParamBase $item) { echo "ok"; } needsBase(new ParamChild());', 'ok', 0],
    'typed_property_accepts_interface' => ['<?php interface PropertyContract {} class PropertyImpl implements PropertyContract {} class PropertyHolder { public PropertyContract $item; } $h = new PropertyHolder(); $h->item = new PropertyImpl(); echo "ok";', 'ok', 0],
    'nullable_class_param_dispatch' => [<<<'SRC'
<?php
class NullableBase { public function label() { return 'base'; } }
class NullableChild extends NullableBase { public function label() { return 'child'; } }
function nullableLabel(?NullableBase $value) { return $value->label(); }
echo nullableLabel(new NullableChild());
SRC, 'child', 0],
    'parentcall' => ["<?php class A { public \$x; function __construct(\$x){ \$this->x=\$x; } function get(){ return \$this->x; } } class B extends A { function __construct(\$x){ parent::__construct(\$x*2); } function get(){ return parent::get()+1; } } echo (new B(5))->get() . \"|\";", "11|", 0],
    'promotion' => ["<?php class User { function __construct(public string \$name, private int \$age=18){} function info(){ return \$this->name.\":\".\$this->age; } } \$u=new User(\"Ann\"); echo \$u->name,\"/\",\$u->info(),\"/\",(new User(age:30,name:\"Bob\"))->info();", "Ann/Ann:18/Bob:30", 0],
    'namedargs' => ["<?php function f(\$a,\$b=2,\$c=3){ return \$a.\"-\".\$b.\"-\".\$c; } echo f(1),\",\",f(1,c:9),\",\",f(b:5,a:4),\"|\"; class M { function m(\$x,\$y){ return \$x*\$y; } } echo (new M())->m(y:6,x:7);", "1-2-3,1-2-9,4-5-3|42", 0],
    'nullsafe' => ["<?php class Node { public ?Node \$next; public int \$v; function __construct(\$v){ \$this->v=\$v; } function get(\$x=0){ return \$this->v+\$x; } } \$a=new Node(1); echo \$a->next?->v ?? \"N\", \"|\"; \$b=new Node(5); \$a->next=\$b; echo \$a->next?->v ?? \"N\", \"|\", \$a?->get(2) ?? -1, \"|\"; \$c=\$a->next->next; echo \$c?->v ?? \"X\", \"|\"; echo \$a?->next?->next?->v ?? \"Z\";", "N|5|3|X|Z", 0],
    'matchbasic' => ["<?php function f(\$x){ return match(\$x){ 1,2=>\"low\", 3=>\"mid\", default=>\"high\" }; } echo f(1),f(2),f(3),f(9),\"|\"; echo match(true){ true=>\"T\", default=>\"F\" };", "lowlowmidhigh|T", 0],
    'matchstrict' => ["<?php echo match(\"2\"){ 2=>\"int\", \"2\"=>\"str\", default=>\"d\" },\"|\",match(0){ \"0\"=>\"s\", 0=>\"i\" },\"|\";", "str|i|", 0],
    'matchnomatch' => ["<?php try { echo match(5){ 1=>\"a\" }; } catch (Exception \$e) { echo \$e; }", "Unhandled match", 0],
    'coalesceassign' => ["<?php \$x=null; \$x??=\"a\"; \$x??=\"b\"; echo \$x,\"|\"; \$n=null; \$n??=7; echo \$n.\"|\"; \$arr=[]; \$arr[\"k\"]??=\"v\"; echo \$arr[\"k\"],\"|\"; \$u[\"a\"]??=9; echo \$u[\"a\"];", "a|7|v|9", 0],
    'stricteq' => ["<?php echo (1===1?\"T\":\"F\"),(1===\"1\"?\"T\":\"F\"),(\"a\"===\"a\"?\"T\":\"F\"),(\"a\"===\"b\"?\"T\":\"F\"),(1!==1?\"T\":\"F\"),(1!==\"1\"?\"T\":\"F\"),((\"ab\".\"c\")===\"abc\"?\"T\":\"F\");", "TFTFFTT", 0],
    'traitbasic' => ["<?php trait Logger { public \$prefix=\"LOG\"; function log(\$m){ return \$this->prefix.\":\".\$m; } static function tag(){ return \"TAG\"; } } trait Counter { public \$n=0; function inc(){ \$this->n=\$this->n+1; return \$this->n; } } class Service { use Logger, Counter; function run(){ return \$this->log(\"x\").\"/\".\$this->inc().\$this->inc(); } } \$s=new Service(); echo \$s->run(),\"|\",Service::tag(),\"|\";", "LOG:x/12|TAG|", 0],
    'traitconflict' => ["<?php trait A { function hi(){ return \"A\"; } } trait B { function hi(){ return \"B\"; } } class Multi { use A, B { A::hi insteadof B; B::hi as hiB; } } echo (new Multi())->hi(),(new Multi())->hiB(),\"|\"; trait BaseT { function hello(){ return \"base\"; } } trait SubT { use BaseT; function sub(){ return \$this->hello().\"+sub\"; } } class UseSub { use SubT; } echo (new UseSub())->sub();", "AB|base+sub", 0],
    'trait_alias_visibility' => [<<<'SRC'
<?php
trait AliasVisibilityTrait {
    public function hidden() { return 'H'; }
}
class AliasVisibilityUser {
    use AliasVisibilityTrait { hidden as private; }
    public function inside() { return $this->hidden(); }
}
$o = new AliasVisibilityUser();
echo $o->inside();
try { $o->hidden(); } catch (Throwable $e) { echo '|blocked'; }
SRC, 'H|blocked', 0],

    // ---- batch: variadics / spread / interfaces / abstract / enums ----
    'variadic1' => ["<?php function sum(...\$nums){ \$t=0; foreach(\$nums as \$n) \$t=\$t+\$n; return \$t; } function head(\$a,...\$rest){ return \$a.\":\".count(\$rest).\":\".implode(\",\",\$rest); } function multi(\$a,\$b,\$c,\$d,\$e,...\$more){ return \$a+\$b+\$c+\$d+\$e+count(\$more)*100; } function defs(\$a,\$b=10,...\$rest){ return \$a.\",\".\$b.\",\".implode(\",\",\$rest); } echo \"\".sum().\"|\".sum(5).\"|\".sum(1,2,3,4,5,6,7).\"|\".head(\"y\").\"|\".head(\"y\",10,20).\"|\".multi(1,2,3,4,5).\"|\".multi(1,2,3,4,5,6,7).\"|\".defs(1).\"|\".defs(1,2).\"|\".defs(1,2,3,4);", "0|5|28|y:0:|y:2:10,20|15|215|1,10,|1,2,|1,2,3,4", 0],
    'variadic2' => ["<?php \$fn=function(...\$xs){ return implode(\"-\",\$xs); }; \$af=fn(...\$xs)=>count(\$xs); class V { public \$base=100; function add(...\$xs){ \$t=\$this->base; foreach(\$xs as \$x) \$t+=\$x; return \$t; } static function cat(...\$xs){ return implode(\":\",\$xs); } function __construct(...\$parts){ \$this->base=count(\$parts); } } \$v=new V(1,2,3); echo \"\".\$fn().\",\".\$fn(9).\",\".\$fn(1,2,3,4,5).\"|\".\$af(1,2,3).\"|\".\$v->base.\"|\".\$v->add(1,2).\"|\".V::cat(\"a\",\"b\");", ",9,1-2-3-4-5|3|3|6|a:b", 0],
    'spreadcall' => ["<?php function sum(...\$xs){ \$t=0; foreach(\$xs as \$n) \$t+=\$n; return \$t; } function head(\$a,...\$r){ return \$a.\":\".count(\$r).\":\".implode(\",\",\$r); } function multi(\$a,\$b,\$c,\$d,\$e,...\$more){ return \$a+\$b+\$c+\$d+\$e+count(\$more)*100; } class S { public \$x; function __construct(...\$vs){ \$this->x=count(\$vs); } function add(...\$vs){ return \$this->x + array_sum(\$vs); } static function join(...\$vs){ return implode(\"-\",\$vs); } } \$a=[1,2,3]; \$b=[\"k\"=>\"v\",3]; \$f=function(\$a,...\$rest){ return \$a.\"/\".count(\$rest); }; echo \"\".sum(...\$a).\"|\".head(\"z\",...[4,5]).\"|\".multi(...[1,2,3],4,...[5,6]).\"|\".sum(...[1,2],...[10,20]).\"|\".implode(\",\",[0,...[7,8],...[9]]).\"|\".implode(\",\",[...\$b,4]).\"|\".implode(\",\",array_keys([...\$b,4])).\"|\".\$f(...[5,6,7]).\"|\".(new S(...[1,2]))->add(...[10,20]).\"|\".S::join(...[\"p\",\"q\",\"r\"]);", "6|z:2:4,5|115|33|0,7,8,9|v,3,4|k,0,1|5/2|32|p-q-r", 0],
    'err_unpack_non_array' => ['<?php function unpackTargetValue($value) { echo $value; } $values = 7; unpackTargetValue(...$values);', '', 255],
    'unpack_non_array_catch_message' => ['<?php try { $value = 7; $items = [...$value]; } catch (Exception $e) { echo $e; }', 'Only arrays and Traversables can be unpacked', 0],
    'array_spread_integer_keys_reindexed' => ['<?php $items = [...[4 => "a", 9 => "b"], "c"]; echo implode(",", $items);', 'a,b,c', 0],
    'array_spread_nested_values_preserved' => ['<?php $source = [["x"], ["y"]]; $copy = [...$source]; $copy[0][] = "z"; echo implode(",", $source[0]) . "|" . implode(",", $copy[0]) . "|" . implode(",", $copy[1]);', 'x|x,z|y', 0],
    'array_spread_string_key_nested_cow' => ['<?php $source = ["long_dynamic_key" => ["x"]]; $copy = [...$source]; $copy["long_dynamic_key"][] = "y"; echo implode(",", $source["long_dynamic_key"]) . "|" . implode(",", $copy["long_dynamic_key"]);', 'x|x,y', 0],
    'array_unset_middle_preserves_remaining_values' => ['<?php $a = ["first" => ["a"], "remove" => ["b"], "last" => ["c"]]; $b = $a; unset($b["remove"]); $b["first"][] = "x"; echo implode(",", $a["first"]) . "|" . implode(",", $b["first"]) . "|" . implode(",", $b["last"]) . "|" . count($b);', 'a|a,x|c|2', 0],
    'array_unset_last_preserves_shared_source' => ['<?php $a = ["keep" => ["a"], "drop" => ["b"]]; $b = $a; unset($b["drop"]); $b["keep"][] = "x"; echo implode(",", $a["keep"]) . "|" . implode(",", $b["keep"]) . "|" . count($a) . "|" . count($b);', 'a|a,x|2|1', 0],
    'array_unset_highest_integer_key_keeps_next_index' => ['<?php $a = [10, 20, 30]; unset($a[2]); $a[] = 40; echo implode(",", array_keys($a)) . "|" . $a[3];', '0,1,3|40', 0],
    'array_pop_resets_next_integer_index' => ['<?php $a = [10, 20, 30]; array_pop($a); $a[] = 40; echo implode(",", array_keys($a)) . "|" . $a[2];', '0,1,2|40', 0],
    'array_pop_shared_nested_value_ownership' => ['<?php $source = [["x"], ["y"]]; $copy = $source; $popped = array_pop($copy); $popped[] = "z"; echo count($source) . "|" . count($copy) . "|" . implode(",", $source[1]) . "|" . implode(",", $popped);', '2|1|y|y,z', 0],
    'array_read_assignment_nested_value_cow' => ['<?php $source = ["item" => ["a"]]; $value = $source["item"]; $value[] = "b"; echo implode(",", $source["item"]) . "|" . implode(",", $value);', 'a|a,b', 0],
    'nested_array_bucket_reference_preserves_cow' => ['<?php $tree = ["branch" => ["leaf" => 1]]; $snapshot = $tree; $alias =& $tree["branch"]["leaf"]; $alias = 7; echo $tree["branch"]["leaf"] . "|" . $snapshot["branch"]["leaf"];', '7|1', 0],
    'nested_array_bucket_reference_alias_chain' => ['<?php $tree = ["branch" => ["leaf" => 1]]; $first =& $tree["branch"]["leaf"]; $second =& $tree["branch"]["leaf"]; $first = 5; $second += 2; echo $tree["branch"]["leaf"] . "|" . $first . "|" . $second;', '7|7|7', 0],
    'nested_array_bucket_unset_keeps_exported_reference_detached' => ['<?php $tree = ["branch" => ["leaf" => 1]]; $alias =& $tree["branch"]["leaf"]; unset($tree["branch"]["leaf"]); $tree["branch"]["leaf"] = 3; $alias = 9; echo $tree["branch"]["leaf"] . "|" . $alias;', '3|9', 0],
    'deep_nested_array_bucket_reference_preserves_all_parent_cow' => ['<?php $tree = ["one" => ["two" => ["three" => 1]]]; $snapshot = $tree; $alias =& $tree["one"]["two"]["three"]; $alias = 8; echo $tree["one"]["two"]["three"] . "|" . $snapshot["one"]["two"]["three"];', '8|1', 0],
    'nested_array_bucket_reference_can_alias_bucket_in_another_array' => ['<?php $left = ["branch" => ["leaf" => 1]]; $right = ["value" => 2]; $left["branch"]["leaf"] =& $right["value"]; $left["branch"]["leaf"] = 6; echo $right["value"] . "|" . $left["branch"]["leaf"];', '6|6', 0],
    'nested_array_bucket_reference_binds_two_deep_lvalues' => ['<?php $left = ["branch" => ["leaf" => 1]]; $right = ["node" => ["value" => 2]]; $left["branch"]["leaf"] =& $right["node"]["value"]; $right["node"]["value"] = 11; echo $left["branch"]["leaf"] . "|" . $right["node"]["value"];', '11|11', 0],
    'nested_array_append_bucket_reference_keeps_existing_numeric_keys' => ['<?php $left = ["branch" => [10]]; $right = ["value" => 2]; $left["branch"][] =& $right["value"]; $right["value"] = 6; echo $left["branch"][0] . "|" . $left["branch"][1] . "|" . $right["value"];', '10|6|6', 0],
    'array_append_reference_respects_next_numeric_key_after_mixed_keys' => ['<?php $items = [5 => "a", "label" => "b", 9 => "c"]; $value = 4; $items[] =& $value; $value = 8; echo $items[5] . "|" . $items[9] . "|" . $items[10] . "|" . $items["label"] . "|" . count($items);', 'a|c|8|b|4', 0],
    'reference_to_source_append_uses_next_numeric_key' => ['<?php $items = [5 => "a", "label" => "b", 9 => "c"]; $alias =& $items[]; $alias = "new"; echo $items[5] . "|" . $items[9] . "|" . $items[10] . "|" . $items["label"] . "|" . count($items);', 'a|c|new|b|4', 0],
    'bucket_reference_from_source_append_uses_next_numeric_key' => ['<?php $source = [5 => "a", 9 => "c"]; $target = ["keep" => 1]; $target["new"] =& $source[]; $target["new"] = "changed"; echo $source[5] . "|" . $source[9] . "|" . $source[10] . "|" . $target["keep"] . "|" . count($source);', 'a|c|changed|1|3', 0],
    'bucket_reference_from_empty_source_append_preserves_cow_snapshot' => ['<?php $source = []; $snapshot = $source; $target = ["keep" => 1]; $target["new"] =& $source[]; $target["new"] = "changed"; echo $source[0] . "|" . count($source) . "|" . count($snapshot) . "|" . $target["new"] . "|" . $target["keep"];', 'changed|1|0|changed|1', 0],
    'bucket_reference_from_nonempty_source_append_preserves_cow_snapshot' => ['<?php $source = [5 => "base"]; $snapshot = $source; $target = ["keep" => 1]; $target["new"] =& $source[]; $target["new"] = "changed"; echo $source[5] . "|" . $source[6] . "|" . count($source) . "|" . count($snapshot) . "|" . $snapshot[5] . "|" . $target["new"] . "|" . $target["keep"];', 'base|changed|2|1|base|changed|1', 0],
    'multiple_bucket_references_from_source_append_advance_keys_and_stay_linked' => ['<?php $source = [3 => "base"]; $target = []; $target["first"] =& $source[]; $target["second"] =& $source[]; $target["first"] = "one"; $target["second"] = "two"; echo $source[3] . "|" . $source[4] . "|" . $source[5] . "|" . $target["first"] . "|" . $target["second"] . "|" . count($source);', 'base|one|two|one|two|3', 0],
    'multiple_bucket_references_from_source_append_preserve_cow_snapshot' => ['<?php $source = [3 => "base"]; $snapshot = $source; $target = []; $target["first"] =& $source[]; $target["second"] =& $source[]; $target["first"] = "one"; $target["second"] = "two"; echo $source[3] . "|" . $source[4] . "|" . $source[5] . "|" . count($source) . "|" . count($snapshot) . "|" . $snapshot[3];', 'base|one|two|3|1|base', 0],
    'append_to_both_arrays_when_binding_source_append_reference' => ['<?php $source = [2 => "base"]; $target = [7 => "keep"]; $target[] =& $source[]; $target[8] = "changed"; echo $source[2] . "|" . $source[3] . "|" . $target[7] . "|" . $target[8] . "|" . count($source) . "|" . count($target);', 'base|changed|keep|changed|2|2', 0],
    'append_reference_to_target_array_preserves_target_cow_snapshot' => ['<?php $source = [2 => "base"]; $target = [7 => "keep"]; $snapshot = $target; $target[] =& $source[]; $target[8] = "changed"; echo $source[2] . "|" . $source[3] . "|" . $target[7] . "|" . $target[8] . "|" . count($target) . "|" . count($snapshot) . "|" . $snapshot[7];', 'base|changed|keep|changed|2|1|keep', 0],
    'same_array_source_and_target_append_reference' => ['<?php $items = [4 => "base"]; $items[] =& $items[]; $items[5] = "linked"; echo $items[4] . "|" . $items[5] . "|" . $items[6] . "|" . count($items);', 'base|linked|linked|3', 0],
    'source_append_reference_replaces_target_bucket_without_rebinding_old_alias' => ['<?php $source = [4 => "base"]; $target = ["slot" => "old"]; $old =& $target["slot"]; $target["slot"] =& $source[]; $target["slot"] = "new"; echo $source[4] . "|" . $source[5] . "|" . $old . "|" . $target["slot"] . "|" . count($source);', 'base|new|old|new|2', 0],
    'nested_source_append_reference_detaches_parent_cow_chain' => ['<?php $tree = ["branch" => [6 => "base"]]; $snapshot = $tree; $target = []; $target["item"] =& $tree["branch"][]; $target["item"] = "changed"; echo $tree["branch"][6] . "|" . $tree["branch"][7] . "|" . count($tree["branch"]) . "|" . count($snapshot["branch"]) . "|" . $snapshot["branch"][6];', 'base|changed|2|1|base', 0],
    'bucket_reference_from_empty_source_append' => ['<?php $source = []; $target = ["keep" => 1]; $target["new"] =& $source[]; $target["new"] = "changed"; echo $source[0] . "|" . $target["new"] . "|" . $target["keep"] . "|" . count($source);', 'changed|changed|1|1', 0],
    'reference_to_source_append_in_empty_array' => ['<?php $items = []; $alias =& $items[]; $alias = "first"; echo $items[0] . "|" . count($items);', 'first|1', 0],
    'reference_to_source_append_preserves_cow_snapshot' => ['<?php $items = ["keep" => 1]; $snapshot = $items; $alias =& $items[]; $alias = 7; echo $items[0] . "|" . count($items) . "|" . count($snapshot) . "|" . $snapshot["keep"];', '7|2|1|1', 0],
    'repeated_source_append_references_advance_next_key' => ['<?php $items = [4 => "base"]; $first =& $items[]; $second =& $items[]; $first = "one"; $second = "two"; echo $items[4] . "|" . $items[5] . "|" . $items[6] . "|" . count($items);', 'base|one|two|3', 0],
    'nested_array_append_reference_preserves_parent_snapshot_cow' => ['<?php $left = ["branch" => [10]]; $snapshot = $left; $right = ["value" => 2]; $left["branch"][] =& $right["value"]; $right["value"] = 6; echo $left["branch"][0] . "|" . $left["branch"][1] . "|" . count($snapshot["branch"]) . "|" . $snapshot["branch"][0] . "|" . $right["value"];', '10|6|1|10|6', 0],
    'nested_numeric_array_bucket_reference_preserves_parent_cow' => ['<?php $tree = [[10 => [20 => 1]]]; $snapshot = $tree; $alias =& $tree[0][10][20]; $alias = 12; echo $tree[0][10][20] . "|" . $snapshot[0][10][20];', '12|1', 0],
    'array_read_assignment_string_key_nested_value_cow' => ['<?php $source = ["long_dynamic_key" => ["a"]]; $value = $source["long_dynamic_key"]; $value[] = "b"; echo implode(",", $source["long_dynamic_key"]) . "|" . implode(",", $value);', 'a|a,b', 0],
    'foreach_nested_value_assignment_cow' => ['<?php $source = [["a"]]; foreach ($source as $value) { $value[] = "b"; } echo implode(",", $source[0]) . "|" . implode(",", $value);', 'a|a,b', 0],
    'foreach_by_reference_nested_value_writeback' => ['<?php $source = [["a"], ["b"]]; foreach ($source as &$value) { $value[] = "x"; } unset($value); echo implode(",", $source[0]) . "|" . implode(",", $source[1]);', 'a,x|b,x', 0],
    'foreach_by_reference_empty_iterable_preserves_loop_variable' => ['<?php $value = "keep"; $items = []; foreach ($items as &$value) {} echo $value;', 'keep', 0],
    'foreach_by_reference_empty_destructure_preserves_target' => ['<?php $value = "keep"; $rows = []; foreach ($rows as [&$value]) {} echo $value;', 'keep', 0],
    'foreach_by_reference_break_writes_current_value' => ['<?php $source = [["a"], ["b"]]; foreach ($source as &$value) { $value[] = "x"; break; } unset($value); echo implode(",", $source[0]) . "|" . implode(",", $source[1]);', 'a,x|b', 0],
    'foreach_by_reference_visits_appended_elements' => ['<?php $items = [1]; foreach ($items as &$value) { if ($value < 3) $items[] = $value + 1; } unset($value); echo implode(",", $items);', '1,2,3', 0],
    'foreach_by_value_does_not_visit_appended_elements' => ['<?php $items = [1]; foreach ($items as $value) { if ($value < 3) $items[] = $value + 1; } echo implode(",", $items);', '1,2', 0],
    'object_property_foreach_by_reference_visits_appended_elements' => ['<?php class AppendForeachPropertyBox { public $items = [1]; } $box = new AppendForeachPropertyBox(); foreach ($box->items as &$value) { if ($value < 3) $box->items[] = $value + 1; } unset($value); echo implode(",", $box->items);', '1,2,3', 0],
    'foreach_by_reference_appends_after_cow_detach' => ['<?php $items = [1]; $copy = $items; foreach ($items as &$value) { if ($value < 3) $items[] = $value + 1; } unset($value); echo implode(",", $items) . "|" . implode(",", $copy);', '1,2,3|1', 0],
    'object_property_foreach_by_reference_appends_after_cow_detach' => ['<?php class AppendForeachCowBox { public $items = [1]; } $box = new AppendForeachCowBox(); $copy = clone $box; foreach ($box->items as &$value) { if ($value < 3) $box->items[] = $value + 1; } unset($value); echo implode(",", $box->items) . "|" . implode(",", $copy->items);', '1,2,3|1', 0],
    'foreach_by_reference_continue_writes_current_value' => ['<?php $items = [1, 2]; foreach ($items as &$value) { $value += 10; if ($value === 11) continue; $value += 20; } unset($value); echo implode(",", $items);', '11,32', 0],
    'foreach_by_reference_unset_current_preserves_next_element' => ['<?php $items = [1, 2, 3]; $seen = []; foreach ($items as &$value) { $seen[] = $value; if ($value === 1) unset($items[0]); } unset($value); echo implode(",", $seen) . "|" . implode(",", $items);', '1,2,3|2,3', 0],
    'foreach_by_reference_unset_next_element_skips_deleted_element' => ['<?php $items = [1, 2, 3]; $seen = []; foreach ($items as &$value) { $seen[] = $value; if ($value === 1) unset($items[1]); } unset($value); echo implode(",", $seen) . "|" . implode(",", $items);', '1,3|1,3', 0],
    'foreach_by_reference_last_value_remains_bound_after_loop' => ['<?php $items = [1, 2]; foreach ($items as &$value) {} $value = 9; echo implode(",", $items);', '1,9', 0],
        'foreach_by_reference_aliases_preserve_array_cow_separation' => ['<?php $items = [1, 2, 3]; $copy = $items; $refs = []; foreach ($items as &$value) { $refs[] =& $value; } $refs[1] = 8; echo implode(",", $items) . "|" . implode(",", $copy) . "|" . implode(",", $refs);', '1,8,3|1,2,3|1,8,3', 0],
    'foreach_reference_bucket_survives_copy_append_growth' => [
        '<?php $items = [1, 2, 3, 4]; foreach ($items as &$value) {} $copy = $items; $copy[] = 5; $copy[0] = 9; echo implode(",", $items) . "|" . implode(",", $copy);',
        '9,2,3,4|9,2,3,4,5', 0
    ],
    'foreach_reference_bucket_survives_unset_compaction_after_copy' => [
        '<?php $items = [1, 2, 3]; foreach ($items as &$value) {} $copy = $items; unset($copy[1]); $items[2] = 8; echo implode(",", $items) . "|" . implode(",", $copy);',
        '1,2,8|1,8', 0
    ],
    'foreach_reference_bucket_copy_alias_updates_from_original' => [
        '<?php $items = [1, 2]; foreach ($items as &$value) {} $copy = $items; $items[0] = 6; echo implode(",", $items) . "|" . implode(",", $copy);',
        '6,2|6,2', 0
    ],
    'foreach_reference_bucket_nested_array_payload_is_shared_correctly' => [
        '<?php $items = [[1], [2]]; $refs = []; foreach ($items as &$value) { $refs[] =& $value; } $copy = $items; $refs[0][] = 9; echo implode(",", $items[0]) . "|" . implode(",", $copy[0]);',
        '1,9|1,9', 0
    ],
    'foreach_list_destructure_by_reference_updates_each_nested_bucket' => ['<?php $rows = [["a"], ["b"]]; foreach ($rows as [&$value]) { $value .= "!"; } echo $rows[0][0] . "|" . $rows[1][0] . "|" . $value;', 'a!|b!|b!', 0],
    'foreach_nested_list_destructure_by_reference_updates_deep_bucket' => ['<?php $rows = [[["a"]], [["b"]]]; foreach ($rows as [[&$value]]) { $value .= "!"; } echo $rows[0][0][0] . "|" . $rows[1][0][0] . "|" . $value;', 'a!|b!|b!', 0],
    'foreach_nested_destructure_cow_byref_helper_updates_full_parent_path' => ['<?php function nestedDestructureHelper(&$value) { $value .= "!"; } $rows = [[["a"]], [["b"]]]; $copy = $rows; foreach ($rows as [[&$value]]) { nestedDestructureHelper($value); } echo $rows[0][0][0] . "|" . $rows[1][0][0] . "|" . $copy[0][0][0] . "|" . $copy[1][0][0];', 'a!|b!|a|b', 0],
    'foreach_nested_destructure_cow_byref_dimension_call_preserves_bound_leaf' => ['<?php function nestedDimensionHelper(&$value) { $value .= "?"; } $rows = [[["a"]], [["b"]]]; $copy = $rows; foreach ($rows as $index => [[&$value]]) { nestedDimensionHelper($rows[$index][0][0]); } echo $rows[0][0][0] . "|" . $rows[1][0][0] . "|" . $value . "|" . $copy[0][0][0] . "|" . $copy[1][0][0];', 'a?|b?|b?|a|b', 0],
    'foreach_nested_destructure_cow_root_alias_and_byref_helper' => ['<?php function nestedAliasHelper(&$value) { $value = strtoupper($value); } $rows = [[["a"]], [["b"]]]; $alias =& $rows; $copy = $rows; foreach ($alias as [[&$value]]) { nestedAliasHelper($value); } echo $rows[0][0][0] . "|" . $alias[1][0][0] . "|" . $copy[0][0][0] . "|" . $copy[1][0][0];', 'A|B|a|b', 0],
    'foreach_nested_destructure_post_loop_reference_byref_call_targets_last_leaf' => ['<?php function nestedPostLoopHelper(&$value) { $value = "last"; } $rows = [[["a"]], [["b"]]]; $copy = $rows; foreach ($rows as [[&$value]]) { $value .= "!"; } nestedPostLoopHelper($value); echo $rows[0][0][0] . "|" . $rows[1][0][0] . "|" . $copy[0][0][0] . "|" . $copy[1][0][0];', 'a!|last|a|b', 0],
    'foreach_nested_list_destructure_cow_writes_detached_leaf_back_through_all_parents' => ['<?php $rows = [[["a"]], [["b"]]]; $copy = $rows; foreach ($rows as [[&$value]]) { $value .= "!"; } echo $rows[0][0][0] . "|" . $rows[1][0][0] . "|" . $copy[0][0][0] . "|" . $copy[1][0][0];', 'a!|b!|a|b', 0],
    'foreach_nested_list_destructure_cow_updates_only_selected_outer_path' => ['<?php $rows = [["meta" => [["a"], ["b"]]]]; $copy = $rows; foreach ($rows as ["meta" => [&$left, &$right]]) { $left[] = "!"; $right[] = "?"; } echo implode(",", $rows[0]["meta"][0]) . "|" . implode(",", $rows[0]["meta"][1]) . "|" . implode(",", $copy[0]["meta"][0]) . "|" . implode(",", $copy[0]["meta"][1]);', 'a,!|b,?|a|b', 0],
    'foreach_deep_nested_list_destructure_missing_bucket_cow_writeback_preserves_copy' => ['<?php $rows = [[[]]]; $copy = $rows; foreach ($rows as [[&$value]]) { $value = "created"; } echo $rows[0][0][0] . "|" . (isset($copy[0][0][0]) ? $copy[0][0][0] : "missing");', 'created|missing', 0],
    'foreach_three_level_nested_destructure_cow_writes_back_full_path' => ['<?php $rows = [[[["deep"]]], [[["other"]]]]; $copy = $rows; foreach ($rows as [[[&$value]]]) { $value .= "!"; } echo $rows[0][0][0][0] . "|" . $rows[1][0][0][0] . "|" . $copy[0][0][0][0] . "|" . $copy[1][0][0][0];', 'deep!|other!|deep|other', 0],
    'foreach_nested_destructure_multiple_sibling_children_cow_writeback' => ['<?php $rows = [[["a"], ["b"]]]; $copy = $rows; foreach ($rows as [[&$left], [&$right]]) { $left .= "!"; $right .= "?"; } echo $rows[0][0][0] . "|" . $rows[0][1][0] . "|" . $copy[0][0][0] . "|" . $copy[0][1][0];', 'a!|b?|a|b', 0],
    'foreach_associative_three_level_destructure_cow_writeback' => ['<?php $rows = [["outer" => ["inner" => ["value"]]]]; $copy = $rows; foreach ($rows as ["outer" => ["inner" => [&$value]]]) { $value .= "!"; } echo $rows[0]["outer"]["inner"][0] . "|" . $copy[0]["outer"]["inner"][0];', 'value!|value', 0],
    'foreach_nested_destructure_missing_leaf_and_existing_sibling_cow_writeback' => ['<?php $rows = [[ ["present"], [] ]]; $copy = $rows; foreach ($rows as [[&$present], [&$missing]]) { $present .= "!"; $missing = "new"; } echo $rows[0][0][0] . "|" . $rows[0][1][0] . "|" . $copy[0][0][0] . "|" . (isset($copy[0][1][0]) ? $copy[0][1][0] : "missing");', 'present!|new|present|missing', 0],
    'foreach_nested_destructure_cow_keeps_unselected_outer_sibling_unchanged' => ['<?php $rows = [[["selected"], ["untouched"]]]; $copy = $rows; foreach ($rows as [[&$value], $other]) { $value .= "!"; } echo $rows[0][0][0] . "|" . $rows[0][1][0] . "|" . $copy[0][0][0] . "|" . $copy[0][1][0];', 'selected!|untouched|selected|untouched', 0],
    'foreach_nested_destructure_cow_exports_reference_aliases' => ['<?php $rows = [[["a"]], [["b"]]]; $copy = $rows; $aliases = []; foreach ($rows as [[&$value]]) { $aliases[] =& $value; } $aliases[0] = "x"; $aliases[1] = "y"; echo $rows[0][0][0] . "|" . $rows[1][0][0] . "|" . $copy[0][0][0] . "|" . $copy[1][0][0] . "|" . $aliases[0] . "|" . $aliases[1];', 'x|y|a|b|x|y', 0],
    'foreach_nested_destructure_cow_preserves_nonzero_outer_keys' => ['<?php $rows = [5 => ["outer" => [2 => ["a"]]], 9 => ["outer" => [2 => ["b"]]]]; $copy = $rows; foreach ($rows as ["outer" => [2 => [&$value]]]) { $value .= "!"; } echo $rows[5]["outer"][2][0] . "|" . $rows[9]["outer"][2][0] . "|" . $copy[5]["outer"][2][0] . "|" . $copy[9]["outer"][2][0];', 'a!|b!|a|b', 0],
    'foreach_nested_destructure_cow_then_outer_append_preserves_snapshot' => ['<?php $rows = [[[1]], [[2]]]; $copy = $rows; foreach ($rows as [[&$value]]) { $value += 10; } $rows[] = [[30]]; echo $rows[0][0][0] . "|" . $rows[1][0][0] . "|" . $rows[2][0][0] . "|" . $copy[0][0][0] . "|" . $copy[1][0][0];', '11|12|30|1|2', 0],
    'foreach_nested_destructure_cow_detaches_selected_aliased_sibling_only' => ['<?php $shared = ["a"]; $rows = [[$shared, $shared]]; $copy = $rows; foreach ($rows as [[&$value], [$other]]) { $value .= "!"; } echo $rows[0][0][0] . "|" . $rows[0][1][0] . "|" . $copy[0][0][0] . "|" . $copy[0][1][0];', 'a!|a|a|a', 0],
    'foreach_nested_destructure_cow_repeated_shared_child_across_rows' => ['<?php $shared = ["a"]; $rows = [[$shared], [$shared]]; $copy = $rows; foreach ($rows as [[&$value]]) { $value .= "!"; } echo $rows[0][0][0] . "|" . $rows[1][0][0] . "|" . $copy[0][0][0] . "|" . $copy[1][0][0];', 'a!|a!|a|a', 0],
    'foreach_nested_destructure_cow_through_array_dimension_lvalue' => ['<?php $holder = ["rows" => [[["a"]], [["b"]]]]; $copy = $holder["rows"]; foreach ($holder["rows"] as [[&$value]]) { $value .= "!"; } echo $holder["rows"][0][0][0] . "|" . $holder["rows"][1][0][0] . "|" . $copy[0][0][0] . "|" . $copy[1][0][0];', 'a!|b!|a|b', 0],
    'foreach_nested_destructure_cow_through_reference_alias_of_iterable' => ['<?php $rows = [[["a"]], [["b"]]]; $alias =& $rows; $copy = $rows; foreach ($rows as [[&$value]]) { $value .= "!"; } echo $rows[0][0][0] . "|" . $alias[1][0][0] . "|" . $copy[0][0][0] . "|" . $copy[1][0][0];', 'a!|b!|a|b', 0],
    'foreach_nested_destructure_cow_break_keeps_unvisited_rows_and_copy' => ['<?php $rows = [[["a"]], [["b"]]]; $copy = $rows; foreach ($rows as [[&$value]]) { $value .= "!"; break; } echo $rows[0][0][0] . "|" . $rows[1][0][0] . "|" . $copy[0][0][0] . "|" . $copy[1][0][0];', 'a!|b|a|b', 0],
    'foreach_nested_destructure_cow_continue_updates_each_visited_row' => ['<?php $rows = [[["a"]], [["b"]], [["c"]]]; $copy = $rows; foreach ($rows as $index => [[&$value]]) { if ($index === 1) continue; $value .= "!"; } echo $rows[0][0][0] . "|" . $rows[1][0][0] . "|" . $rows[2][0][0] . "|" . $copy[0][0][0] . "|" . $copy[1][0][0] . "|" . $copy[2][0][0];', 'a!|b|c!|a|b|c', 0],
    'foreach_nested_destructure_cow_three_levels_deep' => ['<?php $rows = [[[["a"]]], [[["b"]]]]; $copy = $rows; foreach ($rows as [[[&$value]]]) { $value .= "!"; } echo $rows[0][0][0][0] . "|" . $rows[1][0][0][0] . "|" . $copy[0][0][0][0];', 'a!|b!|a', 0],
    'foreach_nested_destructure_cow_explicit_inner_key' => ['<?php $rows = [["x" => ["skip", "a"]], ["x" => ["skip", "b"]]]; $copy = $rows; foreach ($rows as ["x" => [1 => &$value]]) { $value .= "!"; } echo $rows[0]["x"][1] . "|" . $rows[1]["x"][1] . "|" . $copy[0]["x"][1];', 'a!|b!|a', 0],
    'foreach_nested_destructure_cow_deep_keyed_parent' => ['<?php $rows = [["meta" => [["a"]]], ["meta" => [["b"]]]]; $copy = $rows; foreach ($rows as ["meta" => [[&$value]]]) { $value .= "!"; } echo $rows[0]["meta"][0][0] . "|" . $rows[1]["meta"][0][0] . "|" . $copy[0]["meta"][0][0];', 'a!|b!|a', 0],
    'foreach_nested_destructure_cow_mutates_bound_array_payload' => ['<?php $rows = [[[["a"]]], [[["b"]]]]; $copy = $rows; foreach ($rows as [[&$value]]) { $value[] = "!"; } echo implode(",", $rows[0][0][0]) . "|" . implode(",", $rows[1][0][0]) . "|" . implode(",", $copy[0][0][0]) . "|" . implode(",", $copy[1][0][0]);', 'a,!|b,!|a|b', 0],
    'foreach_nested_destructure_cow_preserves_deep_sibling_when_payload_mutates' => ['<?php $rows = [[[["a"]], ["keep"]], [[["b"]], ["stay"]]]; $copy = $rows; foreach ($rows as [[&$value], $sibling]) { $value[] = "!"; } echo implode(",", $rows[0][0][0]) . "|" . $rows[0][1][0] . "|" . implode(",", $copy[0][0][0]) . "|" . $copy[0][1][0];', 'a,!|keep|a|keep', 0],
    'foreach_nested_destructure_cow_reference_payload_reassignment_keeps_snapshot' => ['<?php $rows = [[[["a"]]], [[["b"]]]]; $copy = $rows; foreach ($rows as [[&$value]]) { $value = ["changed"]; } echo $rows[0][0][0][0] . "|" . $rows[1][0][0][0] . "|" . $copy[0][0][0][0] . "|" . $copy[1][0][0][0];', 'changed|changed|a|b', 0],
    'foreach_nested_destructure_cow_repeated_iteration_mutates_payload_once_per_row' => ['<?php $rows = [[[["a"]]], [[["b"]]], [[["c"]]]]; $copy = $rows; foreach ($rows as [[&$value]]) { $value[] = "!"; $value[] = "?"; } echo implode(",", $rows[0][0][0]) . "|" . implode(",", $rows[1][0][0]) . "|" . implode(",", $rows[2][0][0]) . "|" . implode(",", $copy[0][0][0]);', 'a,!,?|b,!,?|c,!,?|a', 0],
    'foreach_nested_destructure_cow_two_references_in_one_nested_child' => ['<?php $rows = [[["a", "b"]], [["c", "d"]]]; $copy = $rows; foreach ($rows as [[&$left, &$right]]) { $left .= "!"; $right .= "?"; } echo $rows[0][0][0] . $rows[0][0][1] . "|" . $rows[1][0][0] . $rows[1][0][1] . "|" . $copy[0][0][0] . $copy[0][0][1];', 'a!b?|c!d?|ab', 0],
    'foreach_nested_destructure_cow_empty_iterable_is_unchanged' => ['<?php $rows = []; $copy = $rows; foreach ($rows as [[&$value]]) { $value .= "!"; } echo count($rows) . "|" . count($copy);', '0|0', 0],
    'foreach_nested_destructure_cow_unset_loop_reference_keeps_detached_rows' => ['<?php $rows = [[["a"]], [["b"]]]; $copy = $rows; foreach ($rows as [[&$value]]) { $value .= "!"; } unset($value); echo $rows[0][0][0] . "|" . $rows[1][0][0] . "|" . $copy[0][0][0] . "|" . $copy[1][0][0];', 'a!|b!|a|b', 0],
    'foreach_nested_destructure_cow_post_loop_reference_targets_last_row' => ['<?php $rows = [[["a"]], [["b"]]]; $copy = $rows; foreach ($rows as [[&$value]]) { $value .= "!"; } $value = "last"; echo $rows[0][0][0] . "|" . $rows[1][0][0] . "|" . $copy[0][0][0] . "|" . $copy[1][0][0];', 'a!|last|a|b', 0],
    'foreach_list_destructure_by_reference_creates_missing_bucket' => ['<?php $rows = [[]]; foreach ($rows as [&$value]) { $value = "created"; } echo $rows[0][0] . "|" . $value;', 'created|created', 0],
    'foreach_list_destructure_by_reference_missing_bucket_respects_cow' => ['<?php $rows = [[]]; $copy = $rows; foreach ($rows as [&$value]) { $value = "created"; } echo $rows[0][0] . "|" . (isset($copy[0][0]) ? $copy[0][0] : "missing");', 'created|missing', 0],
    'foreach_list_destructure_multiple_references_updates_each_bucket' => ['<?php $rows = [["a", "b"], ["c", "d"]]; foreach ($rows as [&$left, &$right]) { $left .= "!"; $right .= "?"; } echo $rows[0][0] . "|" . $rows[0][1] . "|" . $rows[1][0] . "|" . $rows[1][1] . "|" . $left . "|" . $right;', 'a!|b?|c!|d?|c!|d?', 0],
    'reference_alias_transitive_chain_updates_shared_array' => ['<?php $a = ["old"]; $b =& $a; $c =& $b; $c[0] = "new"; echo $a[0] . "|" . $b[0] . "|" . $c[0];', 'new|new|new', 0],
    'reference_alias_rebinding_detaches_old_group' => ['<?php $a = ["a"]; $b =& $a; $c =& $b; $d = ["d"]; $b =& $d; $b[0] = "new"; echo $a[0] . "|" . $c[0] . "|" . $d[0] . "|" . $b[0];', 'a|a|new|new', 0],
    'unset_reference_alias_detaches_only_unset_name' => ['<?php $a = ["a"]; $b =& $a; unset($b); $b = ["b"]; $b[0] = "new"; echo $a[0] . "|" . $b[0];', 'a|new', 0],
    'nested_array_write_invalidates_reference_alias_chain' => ['<?php $a = [["old"]]; $b =& $a; $c =& $b; $c[0][0] = "new"; echo $a[0][0] . "|" . $b[0][0] . "|" . $c[0][0];', 'new|new|new', 0],
    'by_reference_call_invalidates_transitive_alias_facts' => ['<?php function updateAliasChain(&$value) { $value[0] = "new"; } $a = ["old"]; $b =& $a; $c =& $b; updateAliasChain($c); echo $a[0] . "|" . $b[0] . "|" . $c[0];', 'new|new|new', 0],
    'foreach_by_reference_through_alias_updates_original_array' => ['<?php $items = ["old"]; $alias =& $items; foreach ($alias as &$value) { $value = "new"; } unset($value); echo $items[0] . "|" . $alias[0];', 'new|new', 0],
    'foreach_by_reference_observes_appended_bucket_once' => ['<?php $items = [1, 2]; $seen = []; foreach ($items as &$value) { $seen[] = $value; if ($value === 1) $items[] = 3; } unset($value); echo implode(",", $seen) . "|" . implode(",", $items);', '1,2,3|1,2,3', 0],
    'foreach_by_reference_observes_multiple_appends_after_cursor_mutation' => ['<?php $items = ["a", "b"]; $seen = []; foreach ($items as &$value) { $seen[] = $value; if ($value === "a") { $items[] = "c"; $items[] = "d"; } } unset($value); echo implode(",", $seen) . "|" . implode(",", $items);', 'a,b,c,d|a,b,c,d', 0],
    'foreach_by_reference_append_after_unset_current_bucket' => ['<?php $items = [1, 2]; $seen = []; foreach ($items as &$value) { $seen[] = $value; if ($value === 1) { unset($items[0]); $items[] = 3; } } unset($value); echo implode(",", $seen) . "|" . implode(",", $items);', '1,2,3|2,3', 0],
    'foreach_by_reference_append_triggers_entry_buffer_growth' => ['<?php $items = [1, 2, 3, 4]; $seen = []; foreach ($items as &$value) { $seen[] = $value; if ($value === 1) { $items[] = 5; $items[] = 6; $items[] = 7; $items[] = 8; } } unset($value); echo implode(",", $seen) . "|" . implode(",", $items);', '1,2,3,4,5,6,7,8|1,2,3,4,5,6,7,8', 0],
    'foreach_by_reference_append_uses_next_integer_key_after_unset' => ['<?php $items = ["a", "b", "c"]; unset($items[2]); $items[] = "d"; $seen = []; foreach ($items as &$value) { $seen[] = $value; } unset($value); echo implode(",", $seen) . "|" . implode(",", array_keys($items));', 'a,b,d|0,1,3', 0],
    'foreach_by_reference_append_detaches_shared_array' => ['<?php $items = [1, 2]; $copy = $items; $seen = []; foreach ($items as &$value) { $seen[] = $value; if ($value === 1) $items[] = 3; } unset($value); echo implode(",", $seen) . "|" . implode(",", $items) . "|" . implode(",", $copy);', '1,2,3|1,2,3|1,2', 0],
    'array_append_after_negative_integer_key_uses_zero' => ['<?php $items = [-5 => "x"]; $items[] = "y"; echo implode(",", array_keys($items)) . "|" . implode(",", $items);', '-5,0|x,y', 0],
    'foreach_reference_bucket_survives_array_copy' => [
        '<?php $items = [1, 2]; $refs = []; foreach ($items as &$value) { $refs[] =& $value; } $copy = $items; $copy[0] = 7; echo implode(",", $items) . "|" . implode(",", $copy) . "|" . implode(",", $refs);',
        '7,2|7,2|7,2', 0
    ],
    'foreach_reference_bucket_assignment_updates_exported_alias' => [
        '<?php $items = [1, 2]; $refs = []; foreach ($items as &$value) { $refs[] =& $value; } $items[1] = 9; echo implode(",", $items) . "|" . implode(",", $refs);',
        '1,9|1,9', 0
    ],
    'unset_reference_bucket_keeps_exported_alias_alive' => [
        '<?php $items = [1, 2]; $refs = []; foreach ($items as &$value) { $refs[] =& $value; } unset($items[0]); $refs[0] = 7; echo implode(",", $items) . "|" . implode(",", $refs);',
        '2|7,2', 0
    ],
    'foreach_by_reference_unset_loop_variable_does_not_clear_bucket' => ['<?php $items = [1, 2, 3]; foreach ($items as &$value) { if ($value === 2) unset($value); } echo implode(",", $items);', '1,2,3', 0],
    'array_merge_overwrite_does_not_write_through_reference_bucket' => ['<?php $value = 10; $base = ["k" => &$value]; $out = array_merge($base, ["k" => 20]); echo $value . "|" . $out["k"];', '10|20', 0],
    'array_replace_overwrite_does_not_write_through_reference_bucket' => ['<?php $value = 10; $base = ["k" => &$value]; $out = array_replace($base, ["k" => 20]); echo $value . "|" . $out["k"];', '10|20', 0],
    'array_combine_duplicate_key_replaces_reference_bucket' => ['<?php $left = 10; $right = 20; $out = array_combine(["k", "k"], [&$left, &$right]); $right = 30; echo $left . "|" . $out["k"];', '10|30', 0],
    'array_values_preserves_reference_bucket_alias' => ['<?php $value = 10; $items = [&$value]; $copy = array_values($items); $value = 20; echo $items[0] . "|" . $copy[0];', '20|20', 0],
    'array_merge_preserves_reference_bucket_alias' => ['<?php $value = 10; $items = [&$value]; $copy = array_merge($items); $value = 20; echo $items[0] . "|" . $copy[0];', '20|20', 0],
    'array_slice_preserves_reference_bucket_alias' => ['<?php $value = 10; $items = [&$value]; $copy = array_slice($items, 0); $value = 20; echo $items[0] . "|" . $copy[0];', '20|20', 0],
    'array_reverse_preserves_reference_bucket_alias' => ['<?php $value = 10; $items = [&$value]; $copy = array_reverse($items); $value = 20; echo $items[0] . "|" . $copy[0];', '20|20', 0],
    'array_pop_cow_preserves_reference_alias_in_other_copy' => ['<?php $items = [10, 20]; $alias =& $items[1]; $copy = $items; $popped = array_pop($items); $alias = 25; echo implode(",", $items) . "|" . implode(",", $copy) . "|" . $popped . "|" . $alias;', '10|10,25|20|25', 0],
    'array_pop_reference_bucket_then_append_reuses_integer_key' => ['<?php $items = ["a", "b"]; $alias =& $items[1]; $popped = array_pop($items); $items[] = "c"; $alias = "B"; echo implode(",", array_keys($items)) . "|" . implode(",", $items) . "|" . $popped . "|" . $alias;', '0,1|a,c|b|B', 0],
    'unset_reference_bucket_keeps_box_alive_in_cow_copy' => ['<?php $items = ["drop" => 1, "keep" => 2]; $alias =& $items["drop"]; $copy = $items; unset($items["drop"]); $items["new"] = 3; $alias = 9; echo implode(",", $items) . "|" . implode(",", $copy) . "|" . $alias;', '2,3|9,2|9', 0],
    'reference_box_survives_cow_append_capacity_growth' => ['<?php $items = [1, 2, 3, 4]; $alias =& $items[1]; $copy = $items; for ($i = 0; $i < 8; $i++) $items[] = $i; $alias = 20; echo implode(",", $items) . "|" . implode(",", $copy) . "|" . $alias;', '1,20,3,4,0,1,2,3,4,5,6,7|1,20,3,4|20', 0],
    'unset_middle_reference_bucket_keeps_later_entries_and_alias' => ['<?php $items = [10, 20, 30, 40]; $alias =& $items[1]; unset($items[1]); $items[] = 50; $alias = 21; echo implode(",", $items) . "|" . $alias;', '10,30,40,50|21', 0],
    'foreach_reference_box_is_shared_by_array_cow_copy' => ['<?php $items = [1, 2]; foreach ($items as &$value) { if ($value === 1) $alias =& $value; } $copy = $items; $alias = 9; echo implode(",", $items) . "|" . implode(",", $copy);', '9,2|9,2', 0],
    'foreach_reference_box_survives_unset_from_cow_array_copy' => ['<?php $items = [1, 2]; foreach ($items as &$value) { if ($value === 1) $alias =& $value; } $copy = $items; unset($items[0]); $alias = 9; echo implode(",", $items) . "|" . implode(",", $copy);', '2|9,2', 0],
    'foreach_reference_box_array_assignment_updates_exported_alias' => ['<?php $items = [1, 2]; foreach ($items as &$value) { } $items[0] = 7; echo implode(",", $items) . "|" . $value;', '7,2|2', 0],
'foreach_by_reference_exported_aliases_keep_each_bucket' => ['<?php $items = [1, 2, 3]; $refs = []; foreach ($items as &$value) { $refs[] =& $value; } $refs[0] = 7; $refs[1] = 8; echo implode(",", $items) . "|" . implode(",", $refs);', '7,8,3|7,8,3', 0],
    'foreach_by_reference_alias_last_bucket_survives_break' => ['<?php $items = [1, 2, 3]; $refs = []; foreach ($items as &$value) { $refs[] =& $value; if ($value === 2) break; } $refs[0] = 9; echo implode(",", $items);', '9,2,3', 0],
    'foreach_by_reference_break_keeps_reference_binding_after_loop' => ['<?php $items = [1, 2]; foreach ($items as &$value) { break; } $value = 9; echo implode(",", $items);', '9,2', 0],
    'foreach_by_reference_unset_all_prior_and_successor_entries_keeps_tail' => ['<?php $items = ["a", "b", "c", "d", "e", "f", "g", "h"]; $seen = []; foreach ($items as &$value) { $seen[] = $value; if ($value === "d") unset($items[0], $items[2], $items[3], $items[4]); } unset($value); echo implode(",", $seen) . "|" . implode(",", $items);', 'a,b,c,d,f,g,h|b,f,g,h', 0],
    'foreach_by_reference_break_writes_back_current_value' => ['<?php $items = [1, 2, 3]; foreach ($items as &$value) { $value = $value * 10; break; } unset($value); echo implode(",", $items);', '10,2,3', 0],
    'foreach_by_reference_continue_writes_back_before_next_iteration' => ['<?php $items = [1, 2, 3]; $seen = []; foreach ($items as &$value) { $value = $value * 10; $seen[] = $value; if ($value === 10) continue; } unset($value); echo implode(",", $seen) . "|" . implode(",", $items);', '10,20,30|10,20,30', 0],
    'foreach_by_reference_string_key_survives_unset_for_cursor' => ['<?php $items = ["first" => "a", "middle" => "b", "last" => "c"]; $seen = []; foreach ($items as &$value) { $seen[] = $value; if ($value === "b") unset($items["middle"]); } unset($value); echo implode(",", $seen) . "|" . implode(",", array_keys($items));', 'a,b,c|first,last', 0],
    'foreach_by_reference_unset_earlier_current_and_successor_keeps_tail' => ['<?php $items = ["a", "b", "c", "d", "e"]; $seen = []; foreach ($items as &$value) { $seen[] = $value; if ($value === "c") unset($items[0], $items[2], $items[3]); } unset($value); echo implode(",", $seen) . "|" . implode(",", $items);', 'a,b,c,e|b,e', 0],
    'foreach_by_reference_unset_current_and_earlier_keeps_following' => ['<?php $items = ["a", "b", "c", "d"]; $seen = []; foreach ($items as &$value) { $seen[] = $value; if ($value === "c") { unset($items[0], $items[2]); } } unset($value); echo implode(",", $seen) . "|" . implode(",", $items);', 'a,b,c,d|b,d', 0],
    'foreach_by_reference_unset_earlier_element_keeps_current_cursor' => ['<?php $items = ["a", "b", "c"]; $seen = []; foreach ($items as &$value) { $seen[] = $value; if ($value === "b") unset($items[0]); } unset($value); echo implode(",", $seen) . "|" . implode(",", $items);', 'a,b,c|b,c', 0],
    'object_property_nested_array_cow_after_clone' => ['<?php class PropertyArrayBox { public $items = [["a"]]; } $source = new PropertyArrayBox(); $copy = clone $source; $copy->items[0][] = "b"; echo implode(",", $source->items[0]) . "|" . implode(",", $copy->items[0]);', 'a|a,b', 0],
    'object_property_foreach_by_reference_detaches_clone_array' => ['<?php class PropertyForeachRefBox { public $items = [["a"]]; } $source = new PropertyForeachRefBox(); $copy = clone $source; foreach ($copy->items as &$item) { $item[] = "x"; } unset($item); echo implode(",", $source->items[0]) . "|" . implode(",", $copy->items[0]);', 'a|a,x', 0],
    'static_property_foreach_by_reference_detaches_shared_array' => ['<?php class StaticForeachRefBox { public static $items = [["a"]]; } $copy = StaticForeachRefBox::$items; foreach (StaticForeachRefBox::$items as &$item) { $item[] = "x"; } unset($item); echo implode(",", $copy[0]) . "|" . implode(",", StaticForeachRefBox::$items[0]);', 'a|a,x', 0],
    'object_property_nested_array_writeback_keeps_replaced_value' => ['<?php class PropertyArrayBox2 { public $items = [["a"]]; } $box = new PropertyArrayBox2(); $box->items[0][] = "b"; echo implode(",", $box->items[0]);', 'a,b', 0],
    'static_property_nested_array_cow_writeback' => ['<?php class StaticPropertyArrayBox { public static $items = [["a"]]; } StaticPropertyArrayBox::$items[0][] = "b"; echo implode(",", StaticPropertyArrayBox::$items[0]);', 'a,b', 0],
    'static_property_nested_array_cow_preserves_shared_copy' => ['<?php class StaticPropertyArrayCowBox { public static $items = [["a"]]; } $copy = StaticPropertyArrayCowBox::$items; StaticPropertyArrayCowBox::$items[0][] = "b"; echo implode(",", $copy[0]) . "|" . implode(",", StaticPropertyArrayCowBox::$items[0]);', 'a|a,b', 0],
'dynamic_receiver_property_self_assignment_preserves_clone' => ['<?php class DynamicPropertySelfAssignCloneBox { public $items = ["a"]; } function reassignClonedDynamicProperty($box) { $box->items = $box->items; $box->items[] = "b"; } $source = new DynamicPropertySelfAssignCloneBox(); $copy = clone $source; reassignClonedDynamicProperty($copy); echo implode(",", $source->items) . "|" . implode(",", $copy->items);', 'a|a,b', 0],
'new_static_unpacks_arguments_using_runtime_subclass_variadic_signature' => ['<?php class LsbCtorSpreadBase { public function makeInstance($args) { return new static(...$args); } public static function makeStatic($args) { return new static(...$args); } public function __construct($first) {} } class LsbCtorSpreadChild extends LsbCtorSpreadBase { public $value; public function __construct($first, ...$rest) { $this->value = $first . "|" . implode(",", $rest); } } $args = ["a", "b", "c"]; $instance = (new LsbCtorSpreadChild("seed"))->makeInstance($args); $static = LsbCtorSpreadChild::makeStatic($args); echo $instance->value . "|" . $static->value;', 'a|b,c|a|b,c', 0],
'new_static_preserves_runtime_constructor_by_reference_arguments' => ['<?php class LsbCtorRefBase { public function makeInstance() { $value = "before"; $obj = new static($value); return $value . "|" . $obj->value; } public function __construct(&$value) {} } class LsbCtorRefChild extends LsbCtorRefBase { public $value; public function __construct(&$value) { $value = "after"; $this->value = $value; } } $seed = "seed"; $child = new LsbCtorRefChild($seed); echo $child->makeInstance();', 'after|after', 0],
'new_static_uses_runtime_subclass_constructor_signature' => ['<?php class LsbCtorSignatureBase { public function makeInstance() { return new static(label: "named"); } public static function makeStatic() { return new static("static", "tail", "x", "y"); } public function __construct($value) {} } class LsbCtorSignatureChild extends LsbCtorSignatureBase { public $value; public function __construct($label, $suffix = "default", ...$rest) { $this->value = $label . "|" . $suffix . "|" . implode(",", $rest); } } $instance = (new LsbCtorSignatureChild("seed"))->makeInstance(); $static = LsbCtorSignatureChild::makeStatic(); echo $instance->value . "|" . $static->value;', 'named|default||static|tail|x,y', 0],
'new_constructorless_class_accepts_empty_unpack' => ['<?php class NoConstructorEmptyUnpack { public $value = "ok"; } $args = []; $obj = new NoConstructorEmptyUnpack(...$args); echo $obj->value;', 'ok', 0],
'new_constructorless_class_rejects_arguments' => ['<?php class NoConstructorArgs {} try { new NoConstructorArgs(1); } catch (Error $e) { echo $e->getMessage(); }', 'Cannot pass constructor arguments to a class without a constructor', 0],
'new_static_constructorless_class_accepts_empty_unpack' => ['<?php class LsbEmptyUnpackBase { public static function make($args) { return new static(...$args); } } class LsbEmptyUnpackChild extends LsbEmptyUnpackBase { public $value = "ok"; } echo LsbEmptyUnpackChild::make([])->value;', 'ok', 0],
'new_static_allows_zero_arguments_without_runtime_constructor' => ['<?php class LsbZeroCtorBase { public function makeInstance() { return new static(); } public static function makeStatic() { return new static(); } } class LsbZeroCtorChild extends LsbZeroCtorBase { public $value = "default"; } $instance = (new LsbZeroCtorChild())->makeInstance(); $static = LsbZeroCtorChild::makeStatic(); echo $instance->value . "|" . $static->value;', 'default|default', 0],
    'new_static_unpacks_runtime_child_constructor_without_parent_constructor' => ['<?php class LsbSpreadNoCtorBase { public function make($args) { return new static(...$args); } } class LsbSpreadNoCtorChild extends LsbSpreadNoCtorBase { public $value; public function __construct($first, ...$rest) { $this->value = $first . "|" . implode(",", $rest); } } echo (new LsbSpreadNoCtorChild())->make(["a", "b", "c"])->value;', 'a|b,c', 0],
    'new_static_same_inherited_method_dispatches_two_runtime_subclasses' => ['<?php class LsbMultiRuntimeBase { public function make($args) { return new static(...$args); } } class LsbMultiRuntimeNoCtor extends LsbMultiRuntimeBase { public $value = "none"; } class LsbMultiRuntimeWithCtor extends LsbMultiRuntimeBase { public $value; public function __construct($value) { $this->value = "child:" . $value; } } echo (new LsbMultiRuntimeNoCtor())->make([])->value . "|" . (new LsbMultiRuntimeWithCtor())->make(["y"])->value;', 'none|child:y', 0],
    'new_static_grandchild_inherits_runtime_child_constructor' => ['<?php class LsbGrandBase { public function make($value) { return new static($value); } } class LsbGrandChild extends LsbGrandBase { public $value; public function __construct($value) { $this->value = "middle:" . $value; } } class LsbGrandLeaf extends LsbGrandChild {} echo (new LsbGrandLeaf())->make("ok")->value;', 'middle:ok', 0],
    'new_static_same_method_dispatches_runtime_child_stack_signature' => ['<?php class LsbRuntimeStackBase { public function make($args) { return new static(...$args); } } class LsbRuntimeStackNoCtor extends LsbRuntimeStackBase { public $value = "no-ctor"; } class LsbRuntimeStackCtor extends LsbRuntimeStackBase { public $value; public function __construct($a, $b, $c, $d, $e) { $this->value = $a . $b . $c . $d . $e; } } echo (new LsbRuntimeStackNoCtor())->make([])->value . "|" . (new LsbRuntimeStackCtor())->make(["a", "b", "c", "d", "e"])->value;', 'no-ctor|abcde', 0],
    'new_static_runtime_child_variadic_unpack_after_parent_positional_args' => ['<?php class LsbRuntimeVariadicBase { public function make($first, $tail) { return new static($first, ...$tail); } } class LsbRuntimeVariadicChild extends LsbRuntimeVariadicBase { public $value; public function __construct($head, ...$rest) { $this->value = $head . "|" . implode(",", $rest); } } echo (new LsbRuntimeVariadicChild())->make("head", ["x", "y", "z"])->value;', 'head|x,y,z', 0],
    'new_static_grandchild_overrides_runtime_child_constructor' => ['<?php class LsbGrandOverrideBase { public function make($a, $b) { return new static($a, $b); } } class LsbGrandOverrideChild extends LsbGrandOverrideBase { public $value; public function __construct($a, $b) { $this->value = "child:" . $a . $b; } } class LsbGrandOverrideLeaf extends LsbGrandOverrideChild { public function __construct($a, $b) { $this->value = "leaf:" . $a . $b; } } echo (new LsbGrandOverrideLeaf())->make("a", "b")->value;', 'leaf:ab', 0],
    'new_static_named_args_use_runtime_child_constructor_without_parent_constructor' => ['<?php class LsbNamedNoCtorBase { public function make($value) { return new static(value: $value); } } class LsbNamedNoCtorChild extends LsbNamedNoCtorBase { public $value; public function __construct($value) { $this->value = $value; } } echo (new LsbNamedNoCtorChild())->make("named")->value;', 'named', 0],
    'new_static_named_args_follow_runtime_child_parameter_names' => ['<?php class LsbNamedOverrideBase { public function make($left, $right) { return new static(second: $right, first: $left); } } class LsbNamedOverrideChild extends LsbNamedOverrideBase { public $value; public function __construct($first, $second) { $this->value = $first . ":" . $second; } } echo (new LsbNamedOverrideChild())->make("A", "B")->value;', 'A:B', 0],
    'new_static_mixed_positional_and_unpack_runtime_child_constructor' => ['<?php class LsbMixedSpreadBase { public function make($first, $rest) { return new static($first, ...$rest); } } class LsbMixedSpreadChild extends LsbMixedSpreadBase { public $value; public function __construct($a, $b, $c) { $this->value = $a . $b . $c; } } echo (new LsbMixedSpreadChild())->make("a", ["b", "c"])->value;', 'abc', 0],
    'new_static_unpack_runtime_child_constructor_stack_arguments' => ['<?php class LsbStackSpreadBase { public function make($args) { return new static(...$args); } } class LsbStackSpreadChild extends LsbStackSpreadBase { public $value; public function __construct($a, $b, $c, $d, $e) { $this->value = $a . $b . $c . $d . $e; } } echo (new LsbStackSpreadChild())->make(["a", "b", "c", "d", "e"])->value;', 'abcde', 0],
    'new_static_byref_runtime_child_constructor_without_parent_constructor' => ['<?php class LsbRefNoCtorBase { public function make() { $value = "before"; $obj = new static($value); return $value . "|" . $obj->value; } } class LsbRefNoCtorChild extends LsbRefNoCtorBase { public $value; public function __construct(&$value) { $value = "after"; $this->value = $value; } } echo (new LsbRefNoCtorChild())->make();', 'after|after', 0],
    'new_static_unpack_preserves_reference_to_runtime_child_constructor' => ['<?php class LsbSpreadRefBase { public function make() { $value = "before"; $args = [&$value]; $obj = new static(...$args); return $value . "|" . $obj->value; } } class LsbSpreadRefChild extends LsbSpreadRefBase { public $value; public function __construct(&$value) { $value = "after"; $this->value = $value; } } echo (new LsbSpreadRefChild())->make();', 'after|after', 0],
    'new_static_static_unpack_preserves_reference_to_runtime_child_constructor' => ['<?php class LsbStaticSpreadRefBase { public static function make() { $value = "before"; $args = [&$value]; $obj = new static(...$args); return $value . "|" . $obj->value; } } class LsbStaticSpreadRefChild extends LsbStaticSpreadRefBase { public $value; public function __construct(&$value) { $value = "after"; $this->value = $value; } } echo LsbStaticSpreadRefChild::make();', 'after|after', 0],
    'new_static_inherited_parent_constructor_from_runtime_child' => ['<?php class LsbInheritedCtorBase { public $value; public function __construct($value) { $this->value = "base:" . $value; } public function make($value) { return new static($value); } } class LsbInheritedCtorChild extends LsbInheritedCtorBase {} echo (new LsbInheritedCtorChild())->make("ok")->value;', 'base:ok', 0],
    'new_static_runtime_child_override_constructor_signature' => ['<?php class LsbOverrideCtorBase { public function __construct($value) {} public function make($a, $b) { return new static($a, $b); } } class LsbOverrideCtorChild extends LsbOverrideCtorBase { public $value; public function __construct($first, $second, $third = "default") { $this->value = $first . $second . $third; } } echo (new LsbOverrideCtorChild())->make("a", "b")->value;', 'abdefault', 0],
    'new_static_runtime_child_without_constructor_empty_unpack' => ['<?php class LsbNoCtorUnpackBase { public function make($args) { return new static(...$args); } } class LsbNoCtorUnpackChild extends LsbNoCtorUnpackBase { public $value = "ok"; } echo (new LsbNoCtorUnpackChild())->make([])->value;', 'ok', 0],
    'new_static_static_method_runtime_child_without_constructor_empty_unpack' => ['<?php class LsbStaticNoCtorUnpackBase { public static function make($args) { return new static(...$args); } } class LsbStaticNoCtorUnpackChild extends LsbStaticNoCtorUnpackBase { public $value = "ok"; } echo LsbStaticNoCtorUnpackChild::make([])->value;', 'ok', 0],
    'new_static_static_inherited_method_dispatches_two_runtime_subclasses' => ['<?php class LsbStaticPolyBase { public static function make($args) { return new static(...$args); } } class LsbStaticPolyEmptyChild extends LsbStaticPolyBase { public $value = "empty"; } class LsbStaticPolyCtorChild extends LsbStaticPolyBase { public $value; public function __construct($value) { $this->value = $value; } } echo LsbStaticPolyEmptyChild::make([])->value . "|" . LsbStaticPolyCtorChild::make(["ctor"])->value;', 'empty|ctor', 0],
    'new_static_instance_inherited_method_dispatches_two_runtime_subclasses' => ['<?php class LsbInstancePolyBase { public function make($args) { return new static(...$args); } } class LsbInstancePolyEmptyChild extends LsbInstancePolyBase { public $value = "empty"; } class LsbInstancePolyCtorChild extends LsbInstancePolyBase { public $value; public function __construct($value) { $this->value = $value; } } echo (new LsbInstancePolyEmptyChild())->make([])->value . "|" . (new LsbInstancePolyCtorChild())->make(["ctor"])->value;', 'empty|ctor', 0],
    'dynamic_call_explicit_named_argument_with_unpack_is_runtime_catchable' => ['<?php function namedUnpackTarget($value) { return $value; } try { namedUnpackTarget(...[], value: "x"); } catch (Error $e) { echo "caught"; }', 'caught', 0],
    'dynamic_call_named_argument_before_empty_unpack_is_runtime_catchable' => ['<?php function namedUnpackBeforeTarget($value) {} try { namedUnpackBeforeTarget(value: 1, ...[]); } catch (Error $e) { echo "caught"; }', 'caught', 0],
    'dynamic_call_associative_unpack_is_not_reinterpreted_as_positional' => ['<?php function namedArrayUnpackTarget($value) {} $args = ["value" => "x"]; try { namedArrayUnpackTarget(...$args); } catch (Error $e) { echo "caught"; }', 'caught', 0],
    'dynamic_method_associative_unpack_error_is_catchable' => ['<?php class NamedUnpackMethodTarget { public function run($value) {} } $args = ["value" => "x"]; try { (new NamedUnpackMethodTarget())->run(...$args); } catch (Error $e) { echo "caught"; }', 'caught', 0],
    'dynamic_static_method_associative_unpack_error_is_catchable' => ['<?php class NamedUnpackStaticTarget { public static function run($value) {} } $args = ["value" => "x"]; try { NamedUnpackStaticTarget::run(...$args); } catch (Error $e) { echo "caught"; }', 'caught', 0],
    'new_static_static_method_runtime_child_without_constructor_nonempty_unpack_errors' => ['<?php class LsbStaticNoCtorUnpackErrorBase { public static function make($args) { try { new static(...$args); } catch (Error $e) { return "error"; } return "missing"; } } class LsbStaticNoCtorUnpackErrorChild extends LsbStaticNoCtorUnpackErrorBase {} echo LsbStaticNoCtorUnpackErrorChild::make(["x"]);', 'error', 0],
    'new_static_runtime_child_without_constructor_nonempty_unpack_errors' => ['<?php class LsbNoCtorUnpackErrorBase { public function make($args) { try { new static(...$args); } catch (Error $e) { return "error"; } return "missing"; } } class LsbNoCtorUnpackErrorChild extends LsbNoCtorUnpackErrorBase {} echo (new LsbNoCtorUnpackErrorChild())->make([1]);', 'error', 0],
    'new_static_static_method_child_constructor_unpack' => ['<?php class LsbStaticSpreadBase { public static function make($args) { return new static(...$args); } } class LsbStaticSpreadChild extends LsbStaticSpreadBase { public $value; public function __construct($first, $second = "b") { $this->value = $first . $second; } } echo LsbStaticSpreadChild::make(["a"])->value;', 'ab', 0],
'new_static_dispatches_subclass_constructor_without_parent_constructor' => ['<?php class LsbNoCtorBase { public function makeInstance($value) { return new static($value); } public static function makeStatic($value) { return new static($value); } } class LsbNoCtorChild extends LsbNoCtorBase { public $value; public function __construct($value) { $this->value = $value; } } $instance = (new LsbNoCtorChild())->makeInstance("instance"); $static = LsbNoCtorChild::makeStatic("static"); echo $instance->value . "|" . $static->value;', 'instance|static', 0],
'new_static_initializes_inherited_readonly_state' => ['<?php class LsbReadonlyBase { public readonly int $baseValue; public function __construct() { $this->baseValue = 7; } public function make() { return new static(); } } class LsbReadonlyChild extends LsbReadonlyBase { public int $childValue = 9; } $obj = (new LsbReadonlyChild())->make(); echo $obj->baseValue . "|" . $obj->childValue;', '7|9', 0],
'new_static_applies_runtime_subclass_property_defaults' => ['<?php class LsbDefaultsBase { public function makeInstance() { return new static(); } public static function makeStatic() { return new static(); } } class LsbDefaultsChild extends LsbDefaultsBase { public $childDefault = "child"; } $instance = (new LsbDefaultsChild())->makeInstance(); $static = LsbDefaultsChild::makeStatic(); echo $instance->childDefault . "|" . $static->childDefault;', 'child|child', 0],
'dynamic_receiver_property_self_assignment_then_mutation' => ['<?php class DynamicPropertySelfAssignBox { public $items = ["a"]; } function reassignDynamicPropertyItems($box) { $box->items = $box->items; $box->items[] = "b"; } $box = new DynamicPropertySelfAssignBox(); reassignDynamicPropertyItems($box); echo implode(",", $box->items);', 'a,b', 0],
    'dynamic_receiver_property_nested_array_cow_writeback' => ['<?php class DynamicPropertyArrayBox { public $items = [["a"]]; } function appendDynamicPropertyItem($box) { $box->items[0][] = "b"; } $box = new DynamicPropertyArrayBox(); appendDynamicPropertyItem($box); echo implode(",", $box->items[0]);', 'a,b', 0],
    'dynamic_property_foreach_by_reference_detaches_clone_array' => ['<?php class DynamicForeachRefBox { public $items = [["a"]]; } function appendDynamicForeachRef($box) { foreach ($box->items as &$item) { $item[] = "x"; } unset($item); } $source = new DynamicForeachRefBox(); $copy = clone $source; appendDynamicForeachRef($copy); echo implode(",", $source->items[0]) . "|" . implode(",", $copy->items[0]);', 'a|a,x', 0],
    'dynamic_receiver_property_cow_keeps_cloned_object_value' => ['<?php class DynamicPropertyArrayBox2 { public $items = [["a"]]; } function appendDynamicPropertyItem2($box) { $box->items[0][] = "b"; } $source = new DynamicPropertyArrayBox2(); $copy = clone $source; appendDynamicPropertyItem2($copy); echo implode(",", $source->items[0]) . "|" . implode(",", $copy->items[0]);', 'a|a,b', 0],
    'dynamic_unpack_named_key_rejected' => ['<?php $fn = function($value) { return $value; }; $args = ["value" => 7]; try { echo $fn(...$args); } catch (Exception $e) { echo $e; }', 'Named arguments from unpacked arrays are not supported by dynamic calls', 0],
    'dynamic_method_unpack_named_key_rejected' => ['<?php class DynamicUnpackTarget { function run($value) { return $value; } } function invokeDynamicUnpack($target, $args) { try { return $target->run(...$args); } catch (Exception $e) { return $e; } } echo invokeDynamicUnpack(new DynamicUnpackTarget(), ["value" => 9]);', 'Named arguments from unpacked arrays are not supported by dynamic calls', 0],
    'dynamic_unpack_integer_keys_accepted' => ['<?php $fn = function($a, $b) { return $a + $b; }; echo $fn(...[0 => 4, 1 => 6]);', '10', 0],
    'dynamic_unpack_mixed_keys_rejected' => ['<?php $fn = function($a, $b) { return $a + $b; }; try { echo $fn(...[0 => 4, "b" => 6]); } catch (Exception $e) { echo $e; }', 'Named arguments from unpacked arrays are not supported by dynamic calls', 0],
    'dynamic_method_unpack_integer_keys_accepted' => ['<?php class DynamicIntegerUnpackTarget { function add($a, $b) { return $a + $b; } } $target = new DynamicIntegerUnpackTarget(); echo $target->add(...[0 => 7, 1 => 8]);', '15', 0],
    'dynamic_unpack_empty_uses_default_values' => ['<?php $fn = function($a = 3, $b = 4) { return $a + $b; }; echo $fn(...[]);', '7', 0],
    'dynamic_unpack_missing_trailing_uses_default_value' => ['<?php $fn = function($a, $b = 4) { return $a + $b; }; echo $fn(...[9]);', '13', 0],
    'dynamic_method_unpack_empty_uses_default_values' => ['<?php class DynamicDefaultUnpackTarget { function add($a = 5, $b = 6) { return $a + $b; } } $target = new DynamicDefaultUnpackTarget(); echo $target->add(...[]);', '11', 0],
    'dynamic_method_unpack_missing_trailing_uses_default_value' => ['<?php class DynamicPartialDefaultUnpackTarget { function add($a, $b = 6) { return $a + $b; } } $target = new DynamicPartialDefaultUnpackTarget(); echo $target->add(...[8]);', '14', 0],
    'dynamic_unpack_extra_arguments_to_variadic' => ['<?php $fn = function($a, ...$rest) { return $a . ":" . count($rest) . ":" . implode(",", $rest); }; echo $fn(...[2, 3, 4, 5]);', '2:3:3,4,5', 0],
    'dynamic_method_unpack_extra_arguments_to_variadic' => ['<?php class DynamicVariadicUnpackTarget { function collect($a, ...$rest) { return $a . ":" . count($rest) . ":" . implode(",", $rest); } } $target = new DynamicVariadicUnpackTarget(); echo $target->collect(...[6, 7, 8]);', '6:2:7,8', 0],
    'dynamic_unpack_exact_nonvariadic_arity' => ['<?php $fn = function($a, $b) { return $a + $b; }; echo $fn(...[10, 20]);', '30', 0],
    'dynamic_unpack_extra_nonvariadic_arguments' => ['<?php $fn = function($a) { return $a; }; echo $fn(...[10, 20]);', '10', 0],
    'dynamic_unpack_empty_variadic_closure' => ['<?php $fn = function(...$rest) { return count($rest); }; echo $fn(...[]);', '0', 0],
    'dynamic_method_unpack_empty_variadic' => ['<?php class DynamicEmptyVariadicTarget { function collect(...$rest) { return count($rest); } } $target = new DynamicEmptyVariadicTarget(); echo $target->collect(...[]);', '0', 0],
    'dynamic_unpack_default_before_variadic' => ['<?php $fn = function($a, $b = 9, ...$rest) { return $a . ":" . $b . ":" . count($rest); }; echo $fn(...[4]);', '4:9:0', 0],
    'dynamic_unpack_variadic_after_default' => ['<?php $fn = function($a, $b = 9, ...$rest) { return $a . ":" . $b . ":" . implode(",", $rest); }; echo $fn(...[4, 5, 6, 7]);', '4:5:6,7', 0],
    'dynamic_unpack_variadic_crosses_register_boundary' => ['<?php $fn = function($a, ...$rest) { return $a . ":" . count($rest) . ":" . implode(",", $rest); }; echo $fn(...[1, 2, 3, 4, 5, 6, 7, 8]);', '1:7:2,3,4,5,6,7,8', 0],
    'dynamic_method_unpack_variadic_crosses_register_boundary' => ['<?php class DynamicStackVariadicTarget { function collect($a, ...$rest) { return $a . ":" . count($rest) . ":" . implode(",", $rest); } } $target = new DynamicStackVariadicTarget(); echo $target->collect(...[9, 10, 11, 12, 13, 14, 15]);', '9:6:10,11,12,13,14,15', 0],
    'dynamic_unpack_variadic_at_first_parameter_crosses_register_boundary' => ['<?php $fn = function(...$rest) { return count($rest) . ":" . implode(",", $rest); }; echo $fn(...[1, 2, 3, 4, 5, 6]);', '6:1,2,3,4,5,6', 0],
    'dynamic_unpack_after_explicit_positional' => ['<?php $fn = function($a, $b, $c) { return $a . ":" . $b . ":" . $c; }; echo $fn(1, ...[2, 3]);', '1:2:3', 0],
    'dynamic_unpack_multiple_arrays_preserves_order' => ['<?php $fn = function(...$values) { return implode(",", $values); }; echo $fn(...[1, 2], ...[3, 4], 5);', '1,2,3,4,5', 0],
    'dynamic_unpack_associative_integer_keys_reindexed' => ['<?php $fn = function($a, $b, $c) { return $a . ":" . $b . ":" . $c; }; echo $fn(...[4 => 7, 9 => 8, 12 => 9]);', '7:8:9', 0],
    'dynamic_unpack_method_after_explicit_positional' => ['<?php class DynamicMixedUnpackTarget { function joinValues($a, $b, $c) { return $a . ":" . $b . ":" . $c; } } $target = new DynamicMixedUnpackTarget(); echo $target->joinValues(10, ...[20, 30]);', '10:20:30', 0],
    'interface1' => ["<?php interface Shape { public function area(); public function name(); } interface Named extends Shape { public function label(); } class Rect implements Shape { public \$w; public \$h; function __construct(\$w,\$h){\$this->w=\$w;\$this->h=\$h;} function area(){return \$this->w*\$this->h;} function name(){return \"rect\";} } class Square extends Rect implements Named { function __construct(\$s){parent::__construct(\$s,\$s);} function name(){return \"square\";} function label(){return \"S:\".\$this->area();} } abstract class Animal { public \$name; function __construct(\$n){\$this->name=\$n;} abstract function speak(); function describe(){return \$this->name.\" says \".\$this->speak();} } class Dog extends Animal { function speak(){return \"woof\";} } class Cat extends Animal { function speak(){return \"meow\";} } function show(Shape \$s){return \$s->name().\"=\".\$s->area();} function talk(Animal \$a){return \$a->describe();} function labelIt(Named \$n){return \$n->label();} \$r=new Rect(3,4); \$sq=new Square(5); echo show(\$r),\"|\",show(\$sq),\"|\",\$sq->label(),\"|\"; echo (\$sq instanceof Shape?\"Y\":\"N\"),(\$sq instanceof Named?\"Y\":\"N\"),(\$r instanceof Named?\"Y\":\"N\"),(\$r instanceof Rect?\"Y\":\"N\"),\"|\"; echo talk(new Dog(\"Rex\")),\"|\",talk(new Cat(\"Mia\")),\"|\",labelIt(\$sq),\"|\",(\$sq instanceof Animal?\"Y\":\"N\");", "rect=12|square=25|S:25|YYNY|Rex says woof|Mia says meow|S:25|N", 0],
    'enum1' => ["<?php enum Suit { case Hearts; case Diamonds; case Clubs; case Spades; public function color(): string { return match(\$this){ Suit::Hearts, Suit::Diamonds => \"red\", default => \"black\" }; } } enum Status: string { case Draft=\"draft\"; case Published=\"published\"; public function label(): string { return \$this->value.\"!\"; } } enum Code: int { case Ok=200; case NotFound=404; case Neg=-1; static function defaultCode(): self { return Code::Ok; } } \$h=Suit::Hearts; \$all=Suit::cases(); echo \$h->name,\"|\",\$h->color(),\"|\",(Suit::Hearts===Suit::Hearts?\"same\":\"diff\"),\"|\",(Suit::Hearts===Suit::Spades?\"same\":\"diff\"),\"|\"; echo \"\".count(\$all).\"|\"; foreach(\$all as \$c){ echo \$c->name,\",\",\$c->color(),\";\"; } echo \"|\"; foreach(Status::cases() as \$s){ echo \$s->name,\"=\",\$s->value,\";\"; } echo \"|\",Status::Published->value,\"|\",Status::Published->label(),\"|\",Status::Draft->name,\"|\"; echo \"\".Code::Ok->value.\"|\".Code::NotFound->value.\"|\".Code::Neg->value.\"|\"; echo Status::from(\"draft\")->name,\"|\",(Status::tryFrom(\"nope\")===null?\"null\":\"x\"),\"|\",Status::tryFrom(\"published\")->value,\"|\"; echo Code::from(404)->name,\"|\",(Code::tryFrom(999)===null?\"null\":\"x\"),\"|\"; echo (Suit::Hearts instanceof Suit?\"Y\":\"N\"),(Suit::Hearts instanceof UnitEnum?\"Y\":\"N\"),(Suit::Hearts instanceof BackedEnum?\"Y\":\"N\"),\"|\"; echo (Status::Draft instanceof BackedEnum?\"Y\":\"N\"),(Status::Draft instanceof UnitEnum?\"Y\":\"N\"),\"|\"; echo (Code::Ok instanceof Suit?\"Y\":\"N\"),\"|\",Code::defaultCode()->name,\"|\"; echo \$all[3]->name,\"|\",Status::cases()[0]->value,\"|\"; try { Status::from(\"zzz\"); } catch (ValueError \$e) { echo \"caught|\"; } echo Status::Draft->label();", "Hearts|red|same|diff|4|Hearts,red;Diamonds,red;Clubs,black;Spades,black;|Draft=draft;Published=published;|published|published!|Draft|200|404|-1|Draft|null|published|NotFound|null|YYN|YY|N|Ok|Spades|draft|caught|draft!", 0],

    // ---- batch: static props / interface consts / clone / callables / stdlib ----
    'staticprops' => ["<?php class Base { public static \$n = 2; public static \$name = \"b\"; public static \$empty; static function inc(\$d = 1) { self::\$n += \$d; return self::\$n; } static function make(): Base { return new self(); } } class Child extends Base {} class Re extends Base { public static \$n = 100; } echo \"\" . Base::\$n . \"|\" . (Base::\$empty === null ? \"N\" : \"X\") . \"|\" . (Base::make() instanceof Base ? \"Y\" : \"N\") . \"|\"; Base::\$n += 3; Base::\$n++; echo \"\" . Base::\$n . \"|\" . Child::\$n . \"|\"; Child::\$n = 20; echo \"\" . Base::\$n . \"|\" . Re::\$n . \"|\" . (++Re::\$n) . \"|\" . Base::\$n . \"|\"; Base::\$name .= \"x\"; Child::\$name = Child::\$name . \"y\"; echo Base::\$name . \"|\" . Child::\$name . \"|\"; Base::\$empty ??= \"E\"; echo Base::\$empty . \"|\"; Base::\$empty = null; Base::\$empty ??= \"F\"; echo Base::\$empty . \"|\" . Base::inc(2);", "2|N|Y|6|6|20|100|101|20|bxy|bxy|E|F|22", 0],
    'constsclass' => ["<?php interface I { const K = 10; const NAME = 'iface'; const B = self::K + 1; } interface J extends I { const J = 20; } class C implements J { const C = self::K + 5; function who() { return self::class; } } class D extends C { function p() { return parent::class; } } echo \"\" . I::K . \"|\" . J::J . \"|\" . I::B . \"|\" . C::C . \"|\" . C::NAME . \"|\" . C::class . \"|\" . I::class . \"|\" . J::class . \"|\" . (new C())->who() . \"|\" . (new D())->p();", "10|20|11|15|iface|C|I|J|C|C", 0],
    'cloneobj' => ["<?php class P { public \$x; public \$child; function __construct(\$x, \$c) { \$this->x = \$x; \$this->child = \$c; } function __clone() { \$this->x = \$this->x + 100; } } class NoClone { public \$v; function __construct(\$v) { \$this->v = \$v; } } \$c = new P(5, null); \$d = clone \$c; \$d->x = 9; echo \"\" . \$c->x . \"|\" . \$d->x . \"|\"; \$n = new NoClone(3); \$m = clone \$n; echo \"\" . \$n->v . \"|\" . \$m->v . \"|\"; \$m->v = 8; echo \"\" . \$n->v . \"|\" . \$m->v . \"|\"; \$e = clone new P(1, null); echo \"\" . \$e->x . \"|\";", "5|9|3|3|3|8|101|", 0],
    'frame_cleanup_rethrows_parameter_binding_exceptions' => [<<<'SRC'
<?php
function failFrameDefault() { throw new Exception('binding-failed'); }
function failFrameFunction($owned, $fallback = failFrameDefault()) { return $fallback; }
try { failFrameFunction([1]); }
catch (Exception $exception) { echo 'function:' . $exception->getMessage() . '|'; }
$closure = function ($owned, $fallback = failFrameDefault()) { return $fallback; };
try { $closure([2]); }
catch (Exception $exception) { echo 'closure:' . $exception->getMessage() . '|'; }
function failFrameGenerator($owned, $fallback = failFrameDefault()) { yield $fallback; }
$generator = failFrameGenerator([3]);
try {
    try { $generator->current(); }
    finally { echo 'finally|'; }
} catch (Exception $exception) {
    echo 'generator:' . $exception->getMessage() . '|';
}
echo $generator->valid() ? 'Y' : 'N';
SRC
, 'function:binding-failed|closure:binding-failed|finally|generator:binding-failed|N', 0],

    'object_parameter_return_alias_survives_local_overwrite' => ['<?php class ObjectTransferBox { public $value = 1; } function passObjectThrough($value) { $alias = $value; $value = new ObjectTransferBox(); $value->value = 2; return $alias; } $source = new ObjectTransferBox(); $returned = passObjectThrough($source); $source = new ObjectTransferBox(); $returned->value = 9; echo $source->value . "|" . $returned->value;', '1|9', 0],
    'generator_object_parameter_yield_preserves_identity' => ['<?php class GeneratorObjectTransferBox { public $value = 1; } function yieldObjectTransfer($object) { yield $object; } $source = new GeneratorObjectTransferBox(); $generator = yieldObjectTransfer($source); $source = new GeneratorObjectTransferBox(); $source->value = 4; $returned = $generator->current(); $returned->value = 9; echo $source->value . "|" . $returned->value;', '4|9', 0],
    'generator_send_object_preserves_identity_across_resume' => ['<?php class GeneratorSentObjectBox { public $value = 1; } function receiveSentObject() { $received = yield "ready"; yield $received; } $source = new GeneratorSentObjectBox(); $generator = receiveSentObject(); $generator->current(); $returned = $generator->send($source); $source = new GeneratorSentObjectBox(); $source->value = 4; $returned->value = 9; echo $source->value . "|" . $returned->value;', '4|9', 0],
    'generator_yield_replacement_destructor_exception_clears_old_slot' => [<<<'SRC'
<?php
class GeneratorYieldReplacementFinalizer {
    public function __destruct() {
        echo 'D;';
        throw new Exception('yield-replacement-finalizer');
    }
}
function generatorYieldReplacement() {
    yield new GeneratorYieldReplacementFinalizer();
    yield 'again';
}
$generator = generatorYieldReplacement();
$generator->current();
try {
    $generator->next();
} catch (Throwable $e) {
    echo 'caught:' . $e->getMessage() . ';';
}
echo $generator->valid() ? 'Y' : 'N';
SRC
, 'D;caught:yield-replacement-finalizer;N', 0],
    'generator_next_sent_destructor_exception_clears_slot_before_release' => [<<<'SRC'
<?php
class GeneratorNextSentFinalizer {
    public function __destruct() {
        echo 'D;';
        throw new Exception('sent-finalizer');
    }
}
function generatorNextDropsSentValue() {
    yield 'ready';
    yield 'again';
}
$generator = generatorNextDropsSentValue();
$generator->current();
$generator->send(new GeneratorNextSentFinalizer());
try {
    $generator->next();
} catch (Throwable $e) {
    echo 'caught:' . $e->getMessage() . ';';
}
echo $generator->current();
SRC
, 'D;caught:sent-finalizer;again', 0],
    'generator_send_replacement_destructor_exception_is_guarded' => [<<<'SRC'
<?php
class GeneratorSendReplacementFinalizer {
    public function __destruct() {
        echo 'D;';
        throw new Exception('send-finalizer');
    }
}
function generatorSendReplacement() {
    yield 'ready';
    yield 'again';
    yield 'last';
}
$generator = generatorSendReplacement();
$generator->current();
$generator->send(new GeneratorSendReplacementFinalizer());
try {
    $generator->send('replacement');
} catch (Throwable $e) {
    echo 'caught:' . $e->getMessage() . ';';
}
echo $generator->current();
SRC
, 'D;caught:send-finalizer;again', 0],
    'generator_throw_replacement_destructor_exception_is_guarded' => [<<<'SRC'
<?php
class GeneratorThrowReplacementFinalizer {
    public function __destruct() {
        echo 'D;';
        throw new Exception('throw-finalizer');
    }
}
function generatorThrowReplacement() {
    yield 'ready';
    yield 'again';
}
$generator = generatorThrowReplacement();
$generator->current();
$generator->send(new GeneratorThrowReplacementFinalizer());
try {
    $generator->throw(new Exception('injected'));
} catch (Throwable $e) {
    echo 'caught:' . $e->getMessage() . ';';
}
echo $generator->current();
SRC
, 'D;caught:throw-finalizer;again', 0],
    'generator_stack_argument_object_preserves_identity' => ['<?php class GeneratorStackObjectBox { public $value = 1; } function yieldFifthObject($a, $b, $c, $d, $object) { yield $object; } $source = new GeneratorStackObjectBox(); $generator = yieldFifthObject(1, 2, 3, 4, $source); $source = new GeneratorStackObjectBox(); $source->value = 4; $returned = $generator->current(); $returned->value = 9; echo $source->value . "|" . $returned->value;', '4|9', 0],
    'generator_return_object_preserves_identity' => ['<?php class GeneratorReturnObjectBox { public $value = 1; } function returnObjectAfterYield() { yield "pause"; return new GeneratorReturnObjectBox(); } $generator = returnObjectAfterYield(); $generator->current(); $generator->next(); $returned = $generator->getReturn(); $returned->value = 8; echo $returned->value . "|" . ($generator->valid() ? "Y" : "N");', '8|N', 0],
    'generator_current_array_result_is_value' => ['<?php function currentArrayValue() { yield [1, 2]; } $generator = currentArrayValue(); $generator->current()[0] = 9; echo $generator->current()[0];', '1', 0],
    'generator_key_string_result_is_value' => ['<?php function keyedStringValue() { yield "abc" => 1; } $generator = keyedStringValue(); $key = $generator->key(); $key .= "x"; echo $generator->key();', 'abc', 0],
    'generator_getreturn_array_result_is_value' => ['<?php function returnArrayValue() { yield "pause"; return [1, 2]; } $generator = returnArrayValue(); $generator->current(); $generator->next(); $generator->getReturn()[0] = 9; echo $generator->getReturn()[0];', '1', 0],
    'generator_getreturn_string_result_is_value' => ['<?php function returnStringValue() { yield "pause"; return "abc"; } $generator = returnStringValue(); $generator->current(); $generator->next(); $value = $generator->getReturn(); $value .= "x"; echo $generator->getReturn();', 'abc', 0],
    'generator_send_array_result_is_value' => ['<?php function sendArrayValue() { yield "pause"; yield [1, 2]; } $generator = sendArrayValue(); $generator->current(); $generator->send(0)[0] = 9; echo $generator->current()[0];', '1', 0],
    'generator_throw_array_result_is_value' => ['<?php function throwArrayValue() { try { yield "pause"; } catch (Exception $e) { yield [1, 2]; } } $generator = throwArrayValue(); $generator->current(); $generator->throw(new Exception("x"))[0] = 9; echo $generator->current()[0];', '1', 0],
    'generator_current_string_result_is_value' => ['<?php function currentStringValue() { yield "abc"; } $generator = currentStringValue(); $value = $generator->current(); $value .= "x"; echo $generator->current();', 'abc', 0],
    'generator_send_string_result_is_value' => ['<?php function sendStringValue() { yield "pause"; yield "abc"; } $generator = sendStringValue(); $generator->current(); $value = $generator->send(0); $value .= "x"; echo $generator->current();', 'abc', 0],
    'generator_throw_string_result_is_value' => ['<?php function throwStringValue() { try { yield "pause"; } catch (Exception $e) { yield "abc"; } } $generator = throwStringValue(); $generator->current(); $value = $generator->throw(new Exception("x")); $value .= "x"; echo $generator->current();', 'abc', 0],
    'generator_rewind_before_advance_is_noop' => ['<?php function rewindBeforeAdvance() { yield 1; yield 2; } $generator = rewindBeforeAdvance(); $generator->current(); $generator->rewind(); echo $generator->current();', '1', 0],
    'generator_rewind_after_advance_throws' => ['<?php function rewindAfterAdvance() { yield 1; yield 2; } $generator = rewindAfterAdvance(); $generator->current(); $generator->next(); try { $generator->rewind(); echo "missed"; } catch (Throwable $e) { echo "blocked"; }', 'blocked', 0],
    'generator_getreturn_repeated_object_reads_preserve_identity' => ['<?php class GeneratorRepeatedReturnObjectBox { public $value = 1; } function returnRepeatedObjectAfterYield() { yield "pause"; return new GeneratorRepeatedReturnObjectBox(); } $generator = returnRepeatedObjectAfterYield(); $generator->current(); $generator->next(); $first = $generator->getReturn(); $second = $generator->getReturn(); $first->value = 8; echo $second->value . "|" . ($generator->valid() ? "Y" : "N");', '8|N', 0],
    // An object returned by an inner generator must retain identity through the yield-from result and outer return slots.
    'generator_yield_from_return_object_preserves_identity' => [<<<'SRC'
<?php
class YieldFromReturnedObjectBox { public $value = 1; }
function yieldFromReturnObjectInner($object) {
    yield 'pause';
    return $object;
}
function yieldFromReturnObjectOuter($inner) {
    $result = yield from $inner;
    yield 'outer';
    return $result;
}
$object = new YieldFromReturnedObjectBox();
$inner = yieldFromReturnObjectInner($object);
$outer = yieldFromReturnObjectOuter($inner);
$outer->current();
$outer->next();
$innerReturn = $inner->getReturn();
$outer->next();
$outerReturn = $outer->getReturn();
$outerReturn->value = 9;
echo ($innerReturn === $object ? 'inner-same' : 'inner-bad') . '|'
    . ($outerReturn === $object ? 'outer-same' : 'outer-bad') . '|'
    . $object->value;
SRC
, 'inner-same|outer-same|9', 0],
    'generator_yield_from_object_preserves_identity' => ['<?php class GeneratorYieldFromObjectBox { public $value = 1; } function innerObjectGenerator($object) { yield $object; } function outerObjectGenerator($object) { yield from innerObjectGenerator($object); } $source = new GeneratorYieldFromObjectBox(); $generator = outerObjectGenerator($source); $source = new GeneratorYieldFromObjectBox(); $source->value = 4; $returned = $generator->current(); $returned->value = 9; echo $source->value . "|" . $returned->value;', '4|9', 0],
    'generator_repeated_resume_keeps_yielded_object_identity' => ['<?php class GeneratorRepeatedObjectBox { public $value = 1; } function repeatedObjectGenerator($object) { yield "first"; yield $object; yield "last"; } $source = new GeneratorRepeatedObjectBox(); $generator = repeatedObjectGenerator($source); $generator->current(); $generator->next(); $source = new GeneratorRepeatedObjectBox(); $source->value = 4; $returned = $generator->current(); $returned->value = 9; echo $source->value . "|" . $returned->value;', '4|9', 0],
    'closure_byref_capture_object_preserves_identity' => ['<?php class ByRefCapturedObjectBox { public $value = 1; } $object = new ByRefCapturedObjectBox(); $callback = function () use (&$object) { $object->value += 2; }; $callback(); echo $object->value;', '3', 0],
    'cow_array_copies_preserve_nested_object_identity' => ['<?php class ArrayNestedObjectBox { public $value = 1; } $object = new ArrayNestedObjectBox(); $left = [$object]; $right = $left; $right[0]->value = 9; echo $left[0]->value . "|" . $right[0]->value;', '9|9', 0],
    'closure_capture_object_preserves_shared_identity' => ['<?php class CapturedObjectBox { public $value = 1; } $object = new CapturedObjectBox(); $callback = function () use ($object) { $object->value++; return $object; }; $returned = $callback(); $returned->value++; echo $object->value;', '3', 0],
    'closure_capture_object_survives_source_reassignment' => ['<?php class CapturedReassignObjectBox { public $value = 1; } $object = new CapturedReassignObjectBox(); $callback = function () use ($object) { $object->value = 9; return $object; }; $object = new CapturedReassignObjectBox(); $object->value = 4; $returned = $callback(); echo $object->value . "|" . $returned->value;', '4|9', 0],
    'cloned_object_keeps_nested_object_alias' => ['<?php class NestedCloneChild { public $value = 1; } class NestedCloneParent { public $child; function __construct() { $this->child = new NestedCloneChild(); } } $source = new NestedCloneParent(); $copy = clone $source; $copy->child->value = 7; echo $source->child->value . "|" . $copy->child->value;', '7|7', 0],
    'clone_inherited_property_slots_preserve_runtime_class' => ['<?php class CloneLayoutBase { public $baseA = "a"; public $baseB = "b"; } class CloneLayoutChild extends CloneLayoutBase { public $childA = "c"; public $childB = "d"; } $source = new CloneLayoutChild(); $copy = clone $source; $copy->baseB = "B"; $copy->childB = "D"; echo ($copy instanceof CloneLayoutChild ? "Y" : "N") . "|" . $source->baseA . $source->baseB . "|" . $copy->baseA . $copy->baseB . "|" . $source->childA . $source->childB . "|" . $copy->childA . $copy->childB;', 'Y|ab|aB|cd|cD', 0],
    'cloned_object_array_property_cow_isolated' => ['<?php class CloneArrayPropertyBox { public $items = ["a"]; } $source = new CloneArrayPropertyBox(); $copy = clone $source; $copy->items[] = "b"; echo implode(",", $source->items) . "|" . implode(",", $copy->items);', 'a|a,b', 0],
    'object_property_array_reassignment_preserves_old_alias' => ['<?php class ObjectArrayReassignBox { public $items; } $box = new ObjectArrayReassignBox(); $box->items = [1, 2]; $alias = $box->items; $box->items = [3]; echo implode(",", $alias) . "|" . implode(",", $box->items);', '1,2|3', 0],
    'object_property_nested_array_cow_preserves_external_alias' => ['<?php class ObjectNestedAliasBox { public $items = [["a"]]; } $box = new ObjectNestedAliasBox(); $alias = $box->items[0]; $box->items[0][] = "b"; echo implode(",", $alias) . "|" . implode(",", $box->items[0]);', 'a|a,b', 0],
    'dynamic_receiver_nested_property_array_cow_preserves_external_alias' => ['<?php class DynamicNestedAliasBox { public $items = [["a"]]; } function appendDynamicPropertyItem($target, $property) { $target->$property[0][] = "b"; } $box = new DynamicNestedAliasBox(); $alias = $box->items[0]; appendDynamicPropertyItem($box, "items"); echo implode(",", $alias) . "|" . implode(",", $box->items[0]);', 'a|a,b', 0],
    'object_property_reference_bucket_mutation_writes_back' => ['<?php class ObjectPropertyRefBucketBox { public $items = [1, 2]; } $box = new ObjectPropertyRefBucketBox(); $value =& $box->items[0]; $value = 9; echo $box->items[0] . "|" . $value;', '9|9', 0],
    'static_property_array_cow_keeps_old_alias' => ['<?php class StaticArrayOwnerBox { public static $items = [1, 2]; } $alias = StaticArrayOwnerBox::$items; StaticArrayOwnerBox::$items[] = 3; echo implode(",", $alias) . "|" . implode(",", StaticArrayOwnerBox::$items);', '1,2|1,2,3', 0],
    'object_property_array_alias_survives_method_mutation' => ['<?php class ObjectPropertyMethodCowBox { public $items = [1, 2]; public function append() { $this->items[] = 3; } } $box = new ObjectPropertyMethodCowBox(); $alias = $box->items; $box->append(); echo implode(",", $alias) . "|" . implode(",", $box->items);', '1,2|1,2,3', 0],
    'object_property_self_assignment_preserves_external_alias' => ['<?php class ObjectPropertySelfAssignCowBox { public $items = [1, 2]; } $box = new ObjectPropertySelfAssignCowBox(); $alias = $box->items; $box->items = $box->items; $box->items[] = 3; echo implode(",", $alias) . "|" . implode(",", $box->items);', '1,2|1,2,3', 0],
    'object_property_replacement_releases_only_property_owner' => ['<?php class ObjectPropertyReplaceCowBox { public $items = [1, 2]; } $box = new ObjectPropertyReplaceCowBox(); $alias = $box->items; $box->items = [3, 4]; $alias[] = 5; echo implode(",", $alias) . "|" . implode(",", $box->items);', '1,2,5|3,4', 0],
    'cloned_object_nested_array_property_cow_isolated' => ['<?php class NestedObjectPropertyCowBox { public $items = [[1, 2]]; } $source = new NestedObjectPropertyCowBox(); $copy = clone $source; $copy->items[0][] = 3; echo implode(",", $source->items[0]) . "|" . implode(",", $copy->items[0]);', '1,2|1,2,3', 0],
    'static_property_array_reassignment_preserves_old_alias' => ['<?php class StaticArrayReassignBox { public static $items = [1, 2]; } $alias = StaticArrayReassignBox::$items; StaticArrayReassignBox::$items = [3]; echo implode(",", $alias) . "|" . implode(",", StaticArrayReassignBox::$items);', '1,2|3', 0],
    'firstclasscallable' => ["<?php function add(\$a, \$b) { return \$a + \$b; } class F { public \$v; function __construct(\$v) { \$this->v = \$v; } function get(\$x = 0) { return \$this->v + \$x; } static function twice(\$x) { return \$x * 2; } static function mk(\$x): F { return new F(\$x); } } \$f = add(...); \$len = strlen(...); \$tw = F::twice(...); \$mk = F::mk(...); \$o = new F(7); \$get = \$o->get(...); \$mul = fn(\$a, \$b) => \$a * \$b; \$m = \$mul(...); echo \"\" . \$f(3, 4) . \"|\" . \$len(\"hello\") . \"|\" . \$tw(21) . \"|\" . \$mk(9)->v . \"|\" . \$get() . \"|\" . \$get(3) . \"|\" . \$m(6, 7) . \"|\"; function mkF(\$v) { echo \"M\"; return new F(\$v); } \$late = mkF(12)->get(...); echo \"[\" . \$late() . \"]\"; class G { static function hi(\$n) { return \"hi\$n\"; } function mkCallable() { return self::hi(...); } } \$h = (new G())->mkCallable(); echo \"|\" . \$h(\"!\");", "7|5|42|9|7|10|42|M[12]|hi!", 0],
    'stdlibvariadic' => ["<?php echo min(5, 2, 9) . \"|\" . max([3, 8, 1]) . \"|\" . max(4, 9, 2) . \"|\"; \$a = [1]; echo array_push(\$a, 2, 3, 4) . \":\" . implode(\",\", \$a) . \"|\"; \$m = array_merge([\"a\" => 1, 10], [\"a\" => 2, \"b\" => 3, 20], [30], [\"c\" => 4]); echo count(\$m) . \":\" . implode(\",\", array_keys(\$m)) . \":\" . implode(\",\", array_values(\$m)) . \"|\"; \$sum = 0; foreach ([[1, 2], [3, 4], [5, 6]] as \$row) { foreach (\$row as \$v) { \$sum = \$sum + \$v; } } echo \$sum;", "2|8|9|4:1,2,3,4|6:a,0,b,1,2,c:2,10,3,20,30,4|21", 0],
    'stdlib_invalid_args' => [<<<'SRC'
<?php
$out = '';
try { array_map(null, 123); } catch (Throwable $e) { $out .= 'map'; }
try { array_filter('bad'); } catch (Throwable $e) { $out .= 'filter'; }
try { min([]); } catch (Throwable $e) { $out .= 'min'; }
try { max([]); } catch (Throwable $e) { $out .= 'max'; }
echo $out;
SRC, 'mapfilterminmax', 0],
    // ---- batch: readonly / hooks / magic methods / late static binding / casts / static locals / namespaces ----
    'readonly_props' => [<<<'SRC'
<?php
class Box {
    public readonly int $x;
    public function __construct(int $v) { $this->x = $v; }
    public function set(int $v) { $this->x = $v; }
}
$b = new Box(5);
$s = "" . $b->x;
try { $b->set(9); } catch (\Throwable $e) { $s .= "|err1"; }
try { $b->x = 8; } catch (\Throwable $e) { $s .= "|err2"; }
$s .= "|" . $b->x;
readonly class Pt { public function __construct(public int $a, public int $b) {} }
$p = new Pt(3, 4);
$s .= "|" . ($p->a + $p->b);
echo $s;
SRC, "5|err1|err2|5|7", 0],
    'readonly_array_failed_reassignment_preserves_value' => [<<<'SRC'
<?php
class ReadonlyArrayBox {
    public readonly array $items;
    public function __construct() { $this->items = [5]; }
    public function replace() { $this->items = [9]; }
}
$b = new ReadonlyArrayBox();
try { $b->replace(); } catch (\Throwable $e) {}
echo $b->items[0];
SRC, '5', 0],
    'property_hooks' => [<<<'SRC'
<?php
class A {
    public string $first = "ada";
    public string $last = "lovelace";
    public string $full { get => $this->first . " " . $this->last; }
    public string $name {
        get { return strtoupper($this->name); }
        set { $this->name = trim($value); }
    }
    public int $n = 4;
    public int $doubled { get => $this->n * 2; }
    public string $title = "" { set(string $v) { $this->title = strtoupper($v) . "!"; } }
    public int $v = 2 { set => $value + 10; }
}
$u = new A();
$s = $u->full . "|";
$u->name = "  bob ";
$s .= $u->name . "|" . $u->doubled . "|";
$u->title = "mr";
$s .= $u->title . "|";
$u->v = 5;
$s .= $u->v;
class W {
    public function __construct(public string $name { set { $this->name = "[" . $value . "]"; } }) {}
}
echo $s, "|", (new W("hi"))->name;
SRC, "ada lovelace|BOB|8|MR!|15|[hi]", 0],
    'dynamic_receiver_property_hook_setter' => [<<<'SRC'
<?php
class DynamicHookTarget {
    public string $name {
        get { return strtoupper($this->name); }
        set(string $value) { $this->name = trim($value); }
    }
}
class DynamicHookChild extends DynamicHookTarget {}
function updateDynamicName($target, $property) {
    $target->$property = "  Grace Hopper  ";
}
$target = new DynamicHookChild();
updateDynamicName($target, 'name');
echo $target->name;
SRC, 'GRACE HOPPER', 0],
    'dynamic_receiver_virtual_property_getter' => [<<<'SRC'
<?php
class DynamicVirtualGetterTarget {
    public string $name = "Ada Lovelace";
    public string $display {
        get => strtoupper($this->name);
    }
}
function readDynamicVirtualProperty($target, $property) {
    return $target->$property;
}
$target = new DynamicVirtualGetterTarget();
echo readDynamicVirtualProperty($target, 'display');
SRC, 'ADA LOVELACE', 0],
    'dynamic_receiver_virtual_property_nested_write_requires_reference_getter' => [<<<'SRC'
<?php
class DynamicVirtualArrayTarget {
    public array $items {
        get { return [["a"]]; }
    }
}
function mutateDynamicVirtualArray($target, $property) {
    $target->$property[0][] = "b";
}
$target = new DynamicVirtualArrayTarget();
try {
    mutateDynamicVirtualArray($target, 'items');
    echo 'mutated';
} catch (Throwable $error) {
    echo 'blocked';
}
SRC, 'blocked', 0],
    'dynamic_receiver_setter_only_nested_write_requires_reference_getter' => [<<<'SRC'
<?php
class DynamicSetterOnlyArrayTarget {
    public array $items = [["a"]] {
        set(array $value) { $this->items = $value; }
    }
}
function mutateDynamicSetterOnlyArray($target, $property) {
    $target->$property[0][] = "b";
}
$target = new DynamicSetterOnlyArrayTarget();
try {
    mutateDynamicSetterOnlyArray($target, 'items');
    echo 'mutated';
} catch (Throwable $error) {
    echo 'blocked';
}
SRC, 'blocked', 0],
    'dynamic_receiver_property_hook_getter' => [<<<'SRC'
<?php
class DynamicHookGetterTarget {
    public string $name {
        get { return strtoupper($this->name); }
        set(string $value) { $this->name = trim($value); }
    }
}
class DynamicHookGetterChild extends DynamicHookGetterTarget {}
function readDynamicHookName($target, $property) {
    return $target->$property;
}
$target = new DynamicHookGetterChild();
$target->name = "  Grace Hopper  ";
echo readDynamicHookName($target, 'name');
SRC, 'GRACE HOPPER', 0],
    'dynamic_receiver_property_hook_isset_uses_getter' => [<<<'SRC'
<?php
class DynamicHookIssetTarget {
    public ?string $backing = null;
    public ?string $virtual {
        get { return $this->backing; }
    }
}
function hasDynamicHookValue($target, $property) {
    return isset($target->$property) ? 'yes' : 'no';
}
$target = new DynamicHookIssetTarget();
$property = 'virtual';
$before = hasDynamicHookValue($target, $property);
$target->backing = 'ready';
$after = hasDynamicHookValue($target, $property);
echo $before . '|' . $after;
SRC, 'no|yes', 0],
    'dynamic_receiver_property_hook_assignment_result' => [<<<'SRC'
<?php
class DynamicHookResultTarget {
    public string $name {
        get { return strtoupper($this->name); }
        set(string $value) { $this->name = trim($value); }
    }
}
function assignDynamicHookResult($target, $property) {
    return $target->$property = "  Grace Hopper  ";
}
$target = new DynamicHookResultTarget();
$assigned = assignDynamicHookResult($target, 'name');
echo $assigned . "|" . $target->name;
SRC, '  Grace Hopper  |GRACE HOPPER', 0],
    'magic_string' => [<<<'SRC'
<?php
class Money {
    public function __construct(public int $amount) {}
    public function __toString(): string { return "$" . $this->amount; }
}
$m = new Money(7);
$s = $m . "|" . ("cost=" . $m) . "|{$m}|" . strval($m) . "|";
$t = "v="; $t .= $m; $s .= $t;
echo $s;
SRC, '$7|cost=$7|$7|$7|v=$7', 0],
    'magic_getset' => [<<<'SRC'
<?php
class Bag {
    private array $data = [];
    public function __get($name) { return $this->data[$name] ?? "none"; }
    public function __set($name, $value) { $this->data[$name] = $value; }
    public function __isset($name) { return isset($this->data[$name]); }
    public function __unset($name) { unset($this->data[$name]); }
}
$b = new Bag();
$b->x = 5;
$s = $b->x . "|";
$s .= (isset($b->x) ? "Y" : "N") . "|";
unset($b->x);
$s .= (isset($b->x) ? "Y" : "N") . "|" . $b->nope;
echo $s;
SRC, "5|Y|N|none", 0],
    'magic_call' => [<<<'SRC'
<?php
class Dyn {
    public function __call(string $m, array $args) {
        return $m . ":" . implode(",", $args) . ":" . count($args);
    }
    public static function __callStatic(string $m, array $args) {
        return "S:" . $m . ":" . count($args);
    }
}
class Adder {
    public function __construct(public int $base) {}
    public function __invoke(int $x): int { return $this->base + $x; }
}
$d = new Dyn();
$a = new Adder(10);
$s = $d->hello(1, 2) . "|" . $d->bye() . "|" . Dyn::make(1, 2, 3) . "|" . $a(5) . "|" . $a(1);
echo $s;
SRC, "hello:1,2:2|bye::0|S:make:3|15|11", 0],
    'late_static_binding' => [<<<'SRC'
<?php
class Base {
    public function __construct(public string $tag = "") {}
    public function who(): string { return "Base"; }
    public function tell(): string { return static::who(); }
    public function dup(): static { return new static("x"); }
}
class Child extends Base {
    public function who(): string { return "Child"; }
    public function __construct(string $tag) { parent::__construct("c:" . $tag); }
}
class A2 {
    public function __construct(public string $name) {}
    public function copyAs(): static { return new static($this->name . "!"); }
}
class B2 extends A2 {
    public function __construct(string $name) { parent::__construct("b:" . $name); }
    public function speak(): string { return "woof"; }
}
$c = new Child("z");
$d = $c->dup();
$s = $c->tell() . "|" . $d->who() . "|" . $d->tag . "|";
$o = new B2("rex");
$o2 = $o->copyAs();
$s .= $o2->speak() . "|" . $o2->name;
echo $s;
SRC, "Child|Child|c:x|woof|b:b:rex!", 0],
    'casts' => [<<<'SRC'
<?php
$s = "  -42abc";
$out = "";
$out .= (int)$s . "|" . (int)"7x" . "|" . (int)true . "|" . (int)false . "|" . (int)[1,2] . "|" . (int)[] . "|";
$out .= (string)123 . "|" . (string)true . "|" . (string)false . "|" . (string)null . "|";
$a = (array)5;
$out .= count($a) . ":" . $a[0] . "|" . count((array)null) . "|" . count((array)[3,4]) . "|";
$out .= (bool)0 . (bool)1 . (bool)"x" . (bool)[] . "|" . (int)"12.9";
echo $out;
SRC, "-42|7|1|0|1|0|123|1|||1:5|0|2|11|12", 0],
    'staticlocals_const' => [<<<'SRC'
<?php
declare(strict_types=1);
const GREET = "hi";
const SUM = 2 + 3;
function counter() {
    static $n = 0;
    $n = $n + 1;
    return $n;
}
function fact($n) {
    static $calls = 0;
    $calls++;
    if ($n <= 1) return 1;
    return $n * fact($n - 1);
}
function tick() {
    static $marks = [];
    $marks[] = count($marks);
    return implode(",", $marks);
}
$x = @$undefined;
$s = counter() . "|" . counter() . "|" . counter() . "|" . GREET . "|" . SUM . "|" . fact(4) . "|" . tick() . "|" . tick() . "|" . (empty($x) ? "E" : "N");
echo $s;
SRC, "1|2|3|hi|5|24|0|0,1|E", 0],
    'staticlocals_lazy' => [<<<'SRC'
<?php
function initValue() { echo 'I'; return 7; }
function neverCalled() { static $v = initValue(); return $v; }
function conditionalInit($run) {
    if ($run) {
        static $v = initValue();
        return $v;
    }
    return 0;
}
echo 'start|';
echo conditionalInit(false) . '|';
echo 'done';
SRC, 'start|0|done', 0],
    'namespaces' => [<<<'SRC'
<?php
namespace App\Util;
const X = 10;
function helper(int $v): int { return $v + 1; }
interface Shape { public function area(): int; }
class Rect implements Shape {
    public function __construct(public int $w, public int $h) {}
    public function area(): int { return $this->w * $this->h; }
}
class Box extends Rect {
    public function label(): string { return "box:" . $this->area(); }
}

namespace Models;
class User { public function __construct(public string $n) {} }
const PREFIX = "P:";
function greet(): string { return "hey"; }

namespace App;
use Models\User as U;
use function Models\greet;
use const Models\PREFIX;

$b = new \App\Util\Box(3, 4);
$u = new U("ann");
$s = \App\Util\helper(5) . "|" . $b->area() . "|" . $b->label() . "|" . \App\Util\X . "|";
$s .= greet() . "|" . PREFIX . $u->n . "|" . \App\Util\Shape::class . "|" . U::class . "|" . \strlen("xy");
echo $s;
SRC, '6|12|box:12|10|hey|P:ann|App\Util\Shape|Models\User|2', 0],
    'arrayaccess' => [<<<'SRC'
<?php
class Bag implements ArrayAccess {
    public $data = [];
    public function offsetExists($k): bool { return array_key_exists($k, $this->data); }
    public function offsetGet($k): mixed { return $this->data[$k] ?? null; }
    public function offsetSet($k, $v): void {
        if ($k === null) $k = count($this->data) + 100;
        $this->data[$k] = $v;
    }
    public function offsetUnset($k): void { unset($this->data[$k]); }
}
function readIt(ArrayAccess $b, $k) { return $b[$k]; }
$b = new Bag();
$b['x'] = 5;
$b['y'] = 7;
$b[] = 9;
$out = $b['x'] . "," . $b['y'] . "," . $b[102] . "|";
$out .= isset($b['x']) ? "Y" : "N";
$out .= isset($b['nope']) ? "Y" : "N";
$out .= "|" . readIt($b, 'y') . "|";
$b['x'] = 50;
$out .= $b['x'] . "|";
unset($b['y']);
$out .= isset($b['y']) ? "Y" : "N";
$out .= "|";
$b['z'] ??= 77;
$out .= $b['z'] . "|";
$out .= ($b instanceof ArrayAccess ? "AA" : "no");
$plain = [1, 2, 3];
unset($plain[1]);
$out .= "|" . count($plain) . ":" . implode(",", $plain);
echo $out;
SRC, '5,7,9|YN|7|50|N|77|AA|2:1,3', 0],
    'countable_stringable' => [<<<'SRC'
<?php
class Tally implements Countable {
    private $items = [1, 2, 3];
    public function add($v) { $this->items[] = $v; }
    public function count(): int { return count($this->items); }
}
function tallyCount(Countable $t) { return count($t); }
function countAny($x) { return count($x); }
$t = new Tally();
$t->add(4);
echo count($t) . "|" . tallyCount($t) . "|" . countAny($t) . "," . countAny([1, 2]) . "|" . ($t instanceof Countable ? "Y" : "N") . "|";
class Label {
    public function __toString(): string { return "L"; }
}
function labelIt(Stringable $s) { return "[" . $s . "]"; }
$l = new Label();
echo $l . "|" . labelIt($l) . "|" . strval($l) . "|" . ($l instanceof Stringable ? "Y" : "N") . "|";
SRC, '4|4|4,2|Y|L|[L]|L|Y|', 0],
    'iterators' => [<<<'SRC'
<?php
class Nums implements Iterator {
    private $i = 0;
    private $items = ['a' => 1, 'b' => 2, 'c' => 3];
    private $keys;
    public function __construct() { $this->keys = array_keys($this->items); }
    public function rewind(): void { $this->i = 0; }
    public function valid(): bool { return $this->i < count($this->keys); }
    public function current(): mixed { $k = $this->keys[$this->i]; return $this->items[$k]; }
    public function key(): mixed { return $this->keys[$this->i]; }
    public function next(): void { $this->i++; }
}
class Range implements IteratorAggregate {
    public function getIterator(): Traversable { return new Nums(); }
}
$n = new Nums();
$s = "";
foreach ($n as $k => $v) { $s .= $k . ':' . $v . ','; }
$s .= "|";
$s2 = "";
foreach ($n as $k => $v) {
    if ($k === 'b') continue;
    foreach ([1, 2] as $x) {
        if ($x === 2) break;
        $s2 .= $k . $x . ',';
    }
}
$s2 .= "|";
foreach (new Range() as $k => $v) { $s2 .= $k . '=' . $v . ';'; }
$s2 .= "|" . (new Nums() instanceof Iterator ? "I" : "N")
    . (new Range() instanceof IteratorAggregate ? "A" : "N")
    . (new Nums() instanceof Traversable ? "T" : "N");
echo $s . $s2;
SRC, 'a:1,b:2,c:3,|a1,c1,|a=1;b=2;c=3;|IAT', 0],
    'goto_labels' => [<<<'SRC'
<?php
$i = 0;
$out = "";
again:
$i++;
if ($i === 2) goto skip;
$out .= $i;
skip:
if ($i < 4) goto again;
echo $out;
SRC, '134', 0],
    // ---- batch: generators (stackful coroutines) ----
    'generator_basic' => [<<<'SRC'
<?php
function gen() {
    echo "S";
    yield "a" => 1;
    echo "M";
    yield "b" => 2;
    echo "E";
    return 9;
}
$g = gen();
$s = ($g instanceof Iterator ? "I" : "N") . ($g instanceof Traversable ? "T" : "N");
foreach ($g as $k => $v) { $s .= $k . $v; }
$h = gen();
$s .= "|" . $h->current() . "," . $h->key() . "," . ($h->valid() ? "1" : "0");
$h->next();
$s .= "|" . $h->current() . "," . $h->key() . "," . ($h->valid() ? "1" : "0");
$h->next();
$s .= "|" . ($h->valid() ? "1" : "0") . "," . $h->getReturn();
echo $s;
SRC, 'SMESMEITa1b2|1,a,1|2,b,1|0,9', 0],
    'generator_current_replacement_preserves_array_cow' => [<<<'SRC'
<?php
function yieldedArrays() {
    yield ["v" => 1];
    yield ["v" => 2];
}
$g = yieldedArrays();
$first = $g->current();
$g->next();
$second = $g->current();
$first["v"] = 9;
echo $first["v"] . $second["v"];
SRC, '92', 0],
    'generator_send_array_replacement_cow' => [<<<'SRC'
<?php
function receiveArrays() {
    $first = yield 0;
    $second = yield $first;
    yield $second;
}
$g = receiveArrays();
$g->current();
$a = ["v" => 1];
$r1 = $g->send($a);
$b = ["v" => 2];
$r2 = $g->send($b);
$a["v"] = 9;
echo $r1["v"] . $r2["v"] . $a["v"];
SRC, '129', 0],
    'generator_yield_from_send_array_cow' => [<<<'SRC'
<?php
function forwardedArrays() {
    $value = yield ["ready" => 1];
    yield $value;
}
function outerForwardedArrays() {
    return yield from forwardedArrays();
}
$g = outerForwardedArrays();
$g->current();
$sent = ["v" => 1];
$result = $g->send($sent);
$sent["v"] = 9;
echo $sent["v"] . $result["v"] . $g->current()["v"];
SRC, '911', 0],
    'generator_nested_yield_from_send_array_cow' => [<<<'SRC'
<?php
function deepForwardedArrays() {
    $value = yield ["ready" => 1];
    yield $value;
}
function middleForwardedArrays() {
    return yield from deepForwardedArrays();
}
function outerNestedForwardedArrays() {
    return yield from middleForwardedArrays();
}
$g = outerNestedForwardedArrays();
$g->current();
$sent = ["v" => 1];
$result = $g->send($sent);
$sent["v"] = 9;
echo $sent["v"] . $result["v"] . $g->current()["v"];
SRC, '911', 0],
    'generator_send_throw' => [<<<'SRC'
<?php
function echoer() {
    $a = yield 1;
    $b = yield 2;
    return $a . ":" . $b;
}
$g = echoer();
$s = $g->send("first") . ",";
$s .= $g->send("p") . ",";
$s .= $g->send("q") . "|";

function catcher() {
    try {
        yield "x";
    } catch (Exception $e) {
        yield "caught:" . $e->getMessage();
    } finally {
        echo "[F]";
    }
    return "done";
}
$c = catcher();
$s .= $c->current() . ",";
$s .= $c->throw(new Exception("boom")) . ",";
$c->next();
$s .= ($c->valid() ? "T" : "F") . "," . $c->getReturn() . "|";

function early() {
    echo "[start]";
    yield 1;
}
$e = early();
try { $e->throw(new Exception("E")); } catch (Throwable $t) { $s .= "threw:" . $t->getMessage(); }
$s .= "|" . ($e->valid() ? "T" : "F") . "|";

function uncaught() {
    yield 1;
    throw new Exception("U");
    yield 2;
}
$u = uncaught();
$s .= $u->current() . ",";
try { $u->next(); } catch (Throwable $t) { $s .= "got:" . $t->getMessage(); }
$s .= "," . ($u->valid() ? "T" : "F");
echo $s;
SRC, '[F][start]2,,|x,caught:boom,F,done|threw:E|F|1,got:U,F', 0],
    'generator_nested_finally_exception' => [<<<'SRC'
<?php
function nestedFailure() {
    try {
        try {
            yield 1;
            throw new Exception("boom");
        } finally {
            echo "I";
        }
    } finally {
        echo "O";
    }
}
$g = nestedFailure();
$g->current();
try {
    $g->next();
} catch (Exception $e) {
    echo ":" . $e->getMessage();
}
echo ":" . ($g->valid() ? "T" : "F");
SRC, 'IO:boom:F', 0],
    'generator_reentrant_resume' => [<<<'SRC'
<?php
$reentrantGenerator = null;
$reentrantResumeProbe = function () use (&$reentrantGenerator) {
    yield "ready";
    try {
        $reentrantGenerator->next();
    } catch (Throwable $e) {
        echo "caught";
    }
    yield "done";
};
$reentrantGenerator = $reentrantResumeProbe();
echo $reentrantGenerator->current();
$reentrantGenerator->next();
echo $reentrantGenerator->current();
SRC, 'readycaughtdone', 0],
    'generator_cross_reentrant_yield_from' => [<<<'SRC'
<?php
$reentrantOuter = null;
$reentrantInner = function () use (&$reentrantOuter) {
    yield "inner-ready";
    try {
        $reentrantOuter->next();
    } catch (Throwable $e) {
        yield "caught";
    }
    yield "inner-done";
};
$reentrantOuterFactory = function ($inner) {
    yield from $inner;
    yield "outer-done";
};
$reentrantOuter = $reentrantOuterFactory($reentrantInner());
echo $reentrantOuter->current();
$reentrantOuter->next();
echo $reentrantOuter->current();
$reentrantOuter->next();
echo $reentrantOuter->current();
SRC, 'inner-readycaughtinner-done', 0],
    'generator_lazy_creation' => [<<<'SRC'
<?php
$trace = "";
$lazyProbe = function () use (&$trace) {
    $trace .= "B";
    yield "first";
    $trace .= "A";
    yield "second";
};
$g = $lazyProbe();
echo $trace . ":";
echo $g->current() . ":" . $trace . ":";
echo $g->next() . ":" . $trace . ":";
echo $g->valid() ? "T" : "F";
SRC, ':first:B::BA:T', 0],
    'generator_argument_snapshot_before_first_resume' => [<<<'SRC'
<?php
function delayedArrayArgs($items, ...$rest) {
    yield $items[0];
    yield $rest[0][0];
}
$items = [1];
$extra = [3];
$g = delayedArrayArgs($items, $extra);
$items[0] = 2;
$extra[0] = 4;
$s = $g->current() . ",";
$g->next();
$s .= $g->current();
echo $s;
SRC, '1,3', 0],
    'generator_fixed_stack_array_snapshot' => [<<<'SRC'
<?php
function delayedFixedStack($a, $b, $c, $d, $items) {
    yield $items[0];
}
$items = [5];
$g = delayedFixedStack(1, 2, 3, 4, $items);
$items[0] = 9;
echo $g->current();
SRC, '5', 0],
    'generator_variadic_stack_array_snapshot' => [<<<'SRC'
<?php
function delayedVariadicStack($head, ...$rest) {
    yield $rest[3][0];
}
$items = [7];
$g = delayedVariadicStack(0, 1, 2, 3, $items);
$items[0] = 8;
echo $g->current();
SRC, '7', 0],
    'generator_fixed_stack_string_snapshot' => [<<<'SRC'
<?php
function delayedFixedStackString($a, $b, $c, $d, $value) {
    yield $value;
}
$value = "old";
$g = delayedFixedStackString(1, 2, 3, 4, $value);
$value = "new";
echo $g->current();
SRC, 'old', 0],
    'generator_variadic_stack_string_snapshot' => [<<<'SRC'
<?php
function delayedVariadicStackString($head, ...$rest) {
    yield $rest[3];
}
$value = "before";
$g = delayedVariadicStackString(0, 1, 2, 3, $value);
$value = "after";
echo $g->current();
SRC, 'before', 0],
    'generator_mixed_stack_array_string_snapshot' => [<<<'SRC'
<?php
function delayedMixedStack($a, $b, $c, $d, $fixed, ...$rest) {
    yield $fixed[0] . ":" . $rest[3];
}
$fixed = [11];
$tail = "before";
$g = delayedMixedStack(1, 2, 3, 4, $fixed, 5, 6, 7, $tail);
$fixed[0] = 22;
$tail = "after";
echo $g->current();
SRC, '11:before', 0],
    'generator_byref_array_parameter_preserves_alias' => [<<<'SRC'
<?php
function delayedArrayReference(&$value) {
    yield $value[0];
    $value[0] = 9;
    yield $value[0];
}
$value = [1];
$g = delayedArrayReference($value);
$value[0] = 2;
$s = $g->current() . ",";
$g->next();
$s .= $value[0] . ":" . $g->current();
echo $s;
SRC, '2,9:9', 0],
    'generator_byref_parameter_preserves_alias' => [<<<'SRC'
<?php
function delayedReference(&$value) {
    yield $value;
    $value = 9;
    yield $value;
}
$value = 1;
$g = delayedReference($value);
$value = 2;
$s = $g->current() . ",";
$g->next();
$s .= $value . ":" . $g->current();
echo $s;
SRC, '2,9:9', 0],
    'generator_mixed_byref_and_value_array_parameters' => [<<<'SRC'
<?php
function delayedMixedReferences(&$alias, $copy) {
    yield $alias[0] . ":" . $copy[0];
    $alias[0] = 9;
    $copy[0] = 8;
    yield $alias[0] . ":" . $copy[0];
}
$alias = [1];
$copy = [3];
$g = delayedMixedReferences($alias, $copy);
$alias[0] = 2;
$copy[0] = 4;
$s = $g->current() . ",";
$g->next();
$s .= $alias[0] . ":" . $copy[0] . ":" . $g->current();
echo $s;
SRC, '2:3,9:4:9:8', 0],
    'generator_byref_array_preserves_alias_after_exception' => [<<<'SRC'
<?php
function delayedArrayException(&$value) {
    yield $value[0];
    $value[0] = 9;
    throw new Exception("generator-failed");
}
$value = [1];
$g = delayedArrayException($value);
$value[0] = 2;
$s = $g->current() . ":";
try {
    $g->next();
} catch (Exception $e) {
    $s .= $e->getMessage() . ":";
}
$s .= $value[0] . ":" . ($g->valid() ? "T" : "F");
echo $s;
SRC, '2:generator-failed:9:F', 0],
    'generator_yield_from_byref_array_preserves_alias_on_completion' => [<<<'SRC'
<?php
function delegatedArrayReference(&$value) {
    yield $value[0];
    $value[0] = 9;
    yield $value[0];
}
function parentArrayReference(&$value) {
    return yield from delegatedArrayReference($value);
}
$value = [1];
$g = parentArrayReference($value);
$value[0] = 2;
$s = $g->current() . ",";
$g->next();
$s .= $value[0] . ":" . $g->current() . ",";
$g->next();
$s .= ($g->valid() ? "T" : "F");
echo $s;
SRC, '2,9:9,F', 0],
    'generator_yield_from_byref_array_preserves_alias_after_caught_exception' => [<<<'SRC'
<?php
function delegatedArrayFailure(&$value) {
    yield $value[0];
    $value[0] = 9;
    throw new Exception("delegated-failed");
}
function parentArrayFailure(&$value) {
    try {
        yield from delegatedArrayFailure($value);
    } catch (Exception $e) {
        yield $e->getMessage();
    }
    $value[0] = 10;
    yield $value[0];
}
$value = [1];
$g = parentArrayFailure($value);
$value[0] = 2;
$s = $g->current() . ",";
$g->next();
$s .= $g->current() . ":" . $value[0] . ",";
$g->next();
$s .= $g->current() . ":" . $value[0];
echo $s;
SRC, '2,delegated-failed:9,10:10', 0],
    'generator_nested_yield_from_byref_array_preserves_alias' => [<<<'SRC'
<?php
function leafArrayReference(&$value) {
    yield $value[0];
    $value[0] = 7;
    yield $value[0];
}
function middleArrayReference(&$value) {
    return yield from leafArrayReference($value);
}
function outerArrayReference(&$value) {
    return yield from middleArrayReference($value);
}
$value = [1];
$g = outerArrayReference($value);
$value[0] = 3;
$s = $g->current() . ",";
$g->next();
$s .= $g->current() . ":" . $value[0];
echo $s;
SRC, '3,7:7', 0],
    'generator_yield_from_byref_array_cow_preserves_sibling_copy' => [<<<'SRC'
<?php
function delegatedArrayCowReference(&$value) {
    yield $value[0];
    $value[0] = 7;
    yield $value[0];
}
function parentArrayCowReference(&$value) {
    return yield from delegatedArrayCowReference($value);
}
$value = [1];
$copy = $value;
$g = parentArrayCowReference($value);
$value[0] = 3;
$s = $g->current() . ",";
$g->next();
$s .= $value[0] . ":" . $copy[0] . ":" . $g->current();
echo $s;
SRC, '3,7:1:7', 0],
    'generator_yield_from_byref_array_cow_preserves_sibling_after_exception' => [<<<'SRC'
<?php
function delegatedArrayCowFailure(&$value) {
    yield $value[0];
    $value[0] = 7;
    throw new Exception("cow-failed");
}
function parentArrayCowFailure(&$value) {
    try {
        yield from delegatedArrayCowFailure($value);
    } catch (Exception $e) {
        yield $e->getMessage();
    }
    $value[0] = 8;
    yield $value[0];
}
$value = [1];
$copy = $value;
$g = parentArrayCowFailure($value);
$value[0] = 3;
$s = $g->current() . ",";
$g->next();
$s .= $g->current() . ":" . $value[0] . ":" . $copy[0] . ",";
$g->next();
$s .= $g->current() . ":" . $value[0] . ":" . $copy[0];
echo $s;
SRC, '3,cow-failed:7:1,8:8:1', 0],
    'generator_byref_array_alias_survives_caller_unset' => [<<<'SRC'
<?php
function delayedUnsetArrayReference(&$value) {
    yield $value[0];
    $value[0] = 9;
    yield $value[0];
}
$value = [1];
$alias =& $value;
$g = delayedUnsetArrayReference($value);
unset($value);
$s = $g->current() . ",";
$g->next();
$s .= $g->current() . ":" . $alias[0];
echo $s;
SRC, '1,9:9', 0],
    'generator_byref_array_unset_rebind_keeps_original_reference' => [<<<'SRC'
<?php
function delayedReboundArrayReference(&$value) {
    yield $value[0];
    $value[0] = 9;
    yield $value[0];
}
$value = [1];
$alias =& $value;
$g = delayedReboundArrayReference($value);
unset($value);
$value = [3];
$s = $g->current() . ",";
$g->next();
$s .= $value[0] . ":" . $alias[0] . ":" . $g->current();
echo $s;
SRC, '1,3:9:9', 0],
    'generator_byref_array_alias_survives_completion' => [<<<'SRC'
<?php
function completeArrayReference(&$value) {
    yield $value[0];
    $value[0] = 9;
    return 17;
}
$value = [1];
$alias =& $value;
$g = completeArrayReference($value);
$s = $g->current() . ",";
$g->next();
$alias[0] = 11;
$s .= ($g->valid() ? "T" : "F") . ":" . $value[0] . ":" . $alias[0];
echo $s;
SRC, '1,F:11:11', 0],
    'generator_yield_from_byref_array_alias_survives_exception' => [<<<'SRC'
<?php
function delegatedThrowArrayReference(&$value) {
    yield $value[0];
    $value[0] = 9;
    throw new Exception("delegated-failed");
}
function parentThrowArrayReference(&$value) {
    return yield from delegatedThrowArrayReference($value);
}
$value = [1];
$alias =& $value;
$g = parentThrowArrayReference($value);
$s = $g->current() . ",";
try {
    $g->next();
} catch (Exception $e) {
    $s .= $e->getMessage() . ":";
}
$alias[0] = 11;
$s .= ($g->valid() ? "T" : "F") . ":" . $value[0] . ":" . $alias[0];
echo $s;
SRC, '1,delegated-failed:F:11:11', 0],
    'generator_yield_from_byref_array_alias_survives_completion' => [<<<'SRC'
<?php
function delegatedCompleteArrayReference(&$value) {
    yield $value[0];
    $value[0] = 9;
    return 17;
}
function parentCompleteArrayReference(&$value) {
    return yield from delegatedCompleteArrayReference($value);
}
$value = [1];
$alias =& $value;
$g = parentCompleteArrayReference($value);
$s = $g->current() . ",";
$g->next();
$alias[0] = 11;
$s .= ($g->valid() ? "T" : "F") . ":" . $value[0] . ":" . $alias[0];
echo $s;
SRC, '1,F:11:11', 0],
    'generator_yield_from_byref_array_alias_survives_unset_rebind' => [<<<'SRC'
<?php
function delegatedReboundArrayReference(&$value) {
    yield $value[0];
    $value[0] = 9;
    yield $value[0];
}
function parentReboundArrayReference(&$value) {
    return yield from delegatedReboundArrayReference($value);
}
$value = [1];
$alias =& $value;
$g = parentReboundArrayReference($value);
unset($value);
$value = [3];
$s = $g->current() . ",";
$g->next();
$s .= $value[0] . ":" . $alias[0] . ":" . $g->current();
echo $s;
SRC, '1,3:9:9', 0],
    'generator_yield_from_byref_scalar_preserves_alias_after_send' => [<<<'SRC'
<?php
function delegatedScalarReference(&$value) {
    $sent = yield $value;
    $value = $sent;
    yield $value;
}
function parentScalarReference(&$value) {
    return yield from delegatedScalarReference($value);
}
$value = 1;
$g = parentScalarReference($value);
$value = 2;
$s = $g->current() . ",";
$g->send(8);
$s .= $value . ":" . $g->current();
echo $s;
SRC, '2,8:8', 0],
    'generator_yield_from_byref_scalar_alias_survives_completion' => [<<<'SRC'
<?php
function delegatedCompleteScalarReference(&$value) {
    yield $value;
    $value = 9;
    return 17;
}
function parentCompleteScalarReference(&$value) {
    return yield from delegatedCompleteScalarReference($value);
}
$value = 1;
$alias =& $value;
$g = parentCompleteScalarReference($value);
$s = $g->current() . ",";
$g->next();
$alias = 11;
$s .= ($g->valid() ? "T" : "F") . ":" . $value . ":" . $alias;
echo $s;
SRC, '1,F:11:11', 0],
    'generator_yield_from_byref_scalar_unset_rebind_keeps_original_reference' => [<<<'SRC'
<?php
function delegatedReboundScalarReference(&$value) {
    yield $value;
    $value = 9;
    yield $value;
}
function parentReboundScalarReference(&$value) {
    return yield from delegatedReboundScalarReference($value);
}
$value = 1;
$alias =& $value;
$g = parentReboundScalarReference($value);
unset($value);
$value = 3;
$s = $g->current() . ",";
$g->next();
$s .= $value . ":" . $alias . ":" . $g->current();
echo $s;
SRC, '1,3:9:9', 0],
    'generator_yield_from_byref_scalar_alias_survives_exception' => [<<<'SRC'
<?php
function delegatedThrowScalarReference(&$value) {
    yield $value;
    $value = 9;
    throw new Exception("scalar-failed");
}
function parentThrowScalarReference(&$value) {
    return yield from delegatedThrowScalarReference($value);
}
$value = 1;
$alias =& $value;
$g = parentThrowScalarReference($value);
$s = $g->current() . ",";
try {
    $g->next();
} catch (Exception $e) {
    $s .= $e->getMessage() . ":";
}
$alias = 11;
$s .= ($g->valid() ? "T" : "F") . ":" . $value . ":" . $alias;
echo $s;
SRC, '1,scalar-failed:F:11:11', 0],
    'generator_nested_yield_from_scalar_reference_recovers_after_exception' => [<<<'SRC'
<?php
function nestedScalarFailure(&$value) {
    yield $value;
    $value = 9;
    throw new Exception("nested-scalar-failed");
}
function middleScalarRecovery(&$value) {
    try {
        yield from nestedScalarFailure($value);
    } catch (Exception $e) {
        yield $e->getMessage();
    }
    $value = 12;
    yield $value;
}
function outerScalarRecovery(&$value) {
    return yield from middleScalarRecovery($value);
}
$value = 1;
$alias =& $value;
$g = outerScalarRecovery($value);
$s = $g->current() . ",";
$g->next();
$s .= $g->current() . ":";
$g->next();
$s .= $g->current() . ":" . $alias . ":" . $value;
echo $s;
SRC, '1,nested-scalar-failed:12:12:12', 0],
    'generator_nested_yield_from_scalar_alias_survives_exception' => [<<<'SRC'
<?php
function nestedScalarThrow(&$value) {
    yield $value;
    $value = 9;
    throw new Exception("deep-scalar-failed");
}
function middleScalarThrow(&$value) {
    return yield from nestedScalarThrow($value);
}
function outerScalarThrow(&$value) {
    return yield from middleScalarThrow($value);
}
$value = 1;
$alias =& $value;
$g = outerScalarThrow($value);
$s = $g->current() . ",";
try {
    $g->next();
} catch (Exception $e) {
    $s .= $e->getMessage() . ":";
}
$alias = 11;
$s .= ($g->valid() ? "T" : "F") . ":" . $value . ":" . $alias;
echo $s;
SRC, '1,deep-scalar-failed:F:11:11', 0],
    'generator_nested_yield_from_array_reference_cow_after_exception' => [<<<'SRC'
<?php
function deepArrayFailure(&$value) {
    yield $value[0];
    $value[0] = 7;
    throw new Exception("deep-array-failed");
}
function middleArrayFailure(&$value) {
    return yield from deepArrayFailure($value);
}
function outerArrayFailure(&$value) {
    return yield from middleArrayFailure($value);
}
$value = [1];
$copy = $value;
$alias =& $value;
$g = outerArrayFailure($value);
$s = $g->current() . ",";
try {
    $g->next();
} catch (Exception $e) {
    $s .= $e->getMessage() . ":";
}
$alias[0] = 11;
$s .= ($g->valid() ? "T" : "F") . ":" . $value[0] . ":" . $copy[0] . ":" . $alias[0];
echo $s;
SRC, '1,deep-array-failed:F:11:1:11', 0],
    'generator_nested_yield_from_array_reference_cow_after_completion' => [<<<'SRC'
<?php
function deepArrayComplete(&$value) {
    yield $value[0];
    $value[0] = 7;
    return 17;
}
function middleArrayComplete(&$value) {
    return yield from deepArrayComplete($value);
}
function outerArrayComplete(&$value) {
    return yield from middleArrayComplete($value);
}
$value = [1];
$copy = $value;
$alias =& $value;
$g = outerArrayComplete($value);
$s = $g->current() . ",";
$g->next();
$alias[0] = 11;
$s .= ($g->valid() ? "T" : "F") . ":" . $value[0] . ":" . $copy[0] . ":" . $alias[0];
echo $s;
SRC, '1,F:11:1:11', 0],
    'generator_nested_yield_from_array_unset_rebind_after_completion' => [<<<'SRC'
<?php
function deepArrayRebindComplete(&$value) {
    yield $value[0];
    $value[0] = 9;
    return 17;
}
function middleArrayRebindComplete(&$value) {
    return yield from deepArrayRebindComplete($value);
}
function outerArrayRebindComplete(&$value) {
    return yield from middleArrayRebindComplete($value);
}
$value = [1];
$alias =& $value;
$g = outerArrayRebindComplete($value);
$s = $g->current() . ",";
$g->next();
unset($value);
$value = [3];
$alias[0] = 11;
$s .= ($g->valid() ? "T" : "F") . ":" . $value[0] . ":" . $alias[0];
echo $s;
SRC, '1,F:3:11', 0],
    'generator_nested_yield_from_array_unset_rebind_after_exception' => [<<<'SRC'
<?php
function deepArrayRebindFailure(&$value) {
    yield $value[0];
    $value[0] = 9;
    throw new Exception("rebind-array-failed");
}
function middleArrayRebindFailure(&$value) {
    return yield from deepArrayRebindFailure($value);
}
function outerArrayRebindFailure(&$value) {
    return yield from middleArrayRebindFailure($value);
}
$value = [1];
$alias =& $value;
$g = outerArrayRebindFailure($value);
$s = $g->current() . ",";
try {
    $g->next();
} catch (Exception $e) {
    $s .= $e->getMessage() . ":";
}
unset($value);
$value = [3];
$alias[0] = 11;
$s .= ($g->valid() ? "T" : "F") . ":" . $value[0] . ":" . $alias[0];
echo $s;
SRC, '1,rebind-array-failed:F:3:11', 0],
    'generator_nested_yield_from_array_reference_recovers_after_caught_exception' => [<<<'SRC'
<?php
function deepArrayRecoverAfterThrow(&$value) {
    yield $value[0];
    $value[0] = 5;
    throw new Exception("inner-array-failed");
}
function middleArrayRecoverAfterThrow(&$value) {
    try {
        yield from deepArrayRecoverAfterThrow($value);
    } catch (Exception $e) {
        yield $e->getMessage();
        $value[1] = 7;
    }
    yield $value[1];
}
function outerArrayRecoverAfterThrow(&$value) {
    return yield from middleArrayRecoverAfterThrow($value);
}
$value = [1, 2];
$alias =& $value;
$g = outerArrayRecoverAfterThrow($value);
$s = $g->current() . ",";
$g->next();
$s .= $g->current() . ",";
$g->next();
$s .= $g->current() . ",";
$g->next();
$s .= ($g->valid() ? "T" : "F") . ":" . $alias[0] . ":" . $alias[1];
echo $s;
SRC, '1,inner-array-failed,7,F:5:7', 0],
    'generator_nested_yield_from_array_reference_recovers_exception_preserves_cow' => [<<<'SRC'
<?php
function deepArrayCowRecover(&$value) {
    yield $value[0];
    $value[0] = 5;
    throw new Exception("cow-inner-failed");
}
function middleArrayCowRecover(&$value) {
    try {
        yield from deepArrayCowRecover($value);
    } catch (Exception $e) {
        yield $e->getMessage();
        $value[1] = 7;
    }
    yield $value[1];
}
function outerArrayCowRecover(&$value) {
    return yield from middleArrayCowRecover($value);
}
$value = [1, 2];
$copy = $value;
$alias =& $value;
$g = outerArrayCowRecover($value);
$s = $g->current() . ",";
$g->next();
$s .= $g->current() . ",";
$g->next();
$s .= $g->current() . ",";
$g->next();
$s .= ($g->valid() ? "T" : "F") . ":" . $copy[0] . ":" . $copy[1] . ":" . $alias[0] . ":" . $alias[1];
echo $s;
SRC, '1,cow-inner-failed,7,F:1:2:5:7', 0],
    'generator_nested_yield_from_array_alias_write_while_recovered_suspended' => [<<<'SRC'
<?php
function deepArrayAliasSuspended(&$value) {
    yield $value[0];
    $value[0] = 5;
    throw new Exception("alias-suspended");
}
function middleArrayAliasSuspended(&$value) {
    try {
        yield from deepArrayAliasSuspended($value);
    } catch (Exception $e) {
        yield $e->getMessage();
        $value[1] = 7;
    }
    yield $value[0] + $value[1];
}
function outerArrayAliasSuspended(&$value) {
    return yield from middleArrayAliasSuspended($value);
}
$value = [1, 2];
$copy = $value;
$alias =& $value;
$g = outerArrayAliasSuspended($value);
$s = $g->current() . ",";
$g->next();
$s .= $g->current() . ",";
$alias[0] = 9;
$g->next();
$s .= $g->current() . ",";
$g->next();
$s .= ($g->valid() ? "T" : "F") . ":" . $copy[0] . ":" . $copy[1] . ":" . $alias[0] . ":" . $alias[1];
echo $s;
SRC, '1,alias-suspended,16,F:1:2:9:7', 0],
    'generator_nested_yield_from_array_unset_rebind_while_recovered_suspended' => [<<<'SRC'
<?php
function deepArrayRebindSuspended(&$value) {
    yield $value[0];
    $value[0] = 5;
    throw new Exception("rebind-suspended");
}
function middleArrayRebindSuspended(&$value) {
    try {
        yield from deepArrayRebindSuspended($value);
    } catch (Exception $e) {
        yield $e->getMessage();
        $value[1] = 7;
    }
    yield $value[0] + $value[1];
}
function outerArrayRebindSuspended(&$value) {
    return yield from middleArrayRebindSuspended($value);
}
$value = [1, 2];
$copy = $value;
$alias =& $value;
$g = outerArrayRebindSuspended($value);
$s = $g->current() . ",";
$g->next();
$s .= $g->current() . ",";
unset($value);
$value = [3];
$alias[0] = 9;
$g->next();
$s .= $g->current() . ",";
$g->next();
$s .= ($g->valid() ? "T" : "F") . ":" . $value[0] . ":" . $copy[0] . ":" . $copy[1] . ":" . $alias[0] . ":" . $alias[1];
echo $s;
SRC, '1,rebind-suspended,16,F:3:1:2:9:7', 0],
    'generator_nested_yield_from_array_alias_survives_suspended_destruction' => [<<<'SRC'
<?php
function deepArrayDestroySuspended(&$value) {
    yield $value[0];
    $value[0] = 5;
    yield $value[1];
}
function middleArrayDestroySuspended(&$value) {
    yield from deepArrayDestroySuspended($value);
}
function outerArrayDestroySuspended(&$value) {
    return yield from middleArrayDestroySuspended($value);
}
$value = [1, 2];
$copy = $value;
$alias =& $value;
$g = outerArrayDestroySuspended($value);
$s = $g->current() . ",";
unset($g);
$alias[0] = 9;
$alias[1] = 7;
$s .= $value[0] . ":" . $value[1] . ":" . $copy[0] . ":" . $copy[1];
echo $s;
SRC, '1,9:7:1:2', 0],
    'generator_throw_replaces_sent_owner' => [<<<'SRC'
<?php
function generatorThrowReplacesSentOwner() {
    try {
        $sent = yield "ready";
        yield "sent:" . $sent;
    } catch (Exception $e) {
        yield "caught:" . $e->getMessage();
    }
    return "done";
}
$g = generatorThrowReplacesSentOwner();
$s = $g->current() . ",";
$s .= $g->send("old") . ",";
$s .= $g->throw(new Exception("boom")) . ",";
$g->next();
$s .= ($g->valid() ? "T" : "F") . ",";
$s .= $g->getReturn();
echo $s;
SRC, 'ready,sent:old,caught:boom,F,done', 0],
    'generator_send_replaces_array_owner_without_mutating_previous_value' => [<<<'SRC'
<?php
function receiveReplacementArrays() {
    $first = yield "ready";
    $second = yield $first;
    yield $second;
}
$generator = receiveReplacementArrays();
$generator->current();
$first = ["value" => 1];
$second = ["value" => 2];
$generator->send($first);
$first["value"] = 7;
$result = $generator->send($second);
$second["value"] = 8;
echo $result["value"] . "|" . $generator->current()["value"] . "|" . $first["value"];
SRC, '2|2|7', 0],
    'generator_send_replaces_object_owner_and_preserves_identity' => [<<<'SRC'
<?php
class GeneratorReplacementObject { public $value; function __construct($value) { $this->value = $value; } }
function receiveReplacementObjects() {
    $first = yield "ready";
    $second = yield $first;
    yield $second;
}
$generator = receiveReplacementObjects();
$generator->current();
$first = new GeneratorReplacementObject(1);
$second = new GeneratorReplacementObject(2);
$generator->send($first);
$first->value = 7;
$generator->send($second);
$second->value = 8;
$current = $generator->current();
echo $current->value . "|" . ($current === $second ? "same" : "copy") . "|" . $first->value;
SRC, '8|same|7', 0],
    'generator_throw_exception_object_preserves_identity' => [<<<'SRC'
<?php
function yieldCaughtExceptionObject() {
    try { yield "ready"; }
    catch (Exception $exception) { yield $exception; }
}
$generator = yieldCaughtExceptionObject();
$generator->current();
$exception = new Exception("identity");
$returned = $generator->throw($exception);
echo ($returned === $exception ? "same" : "copy") . "|" . $returned->getMessage();
SRC, 'same|identity', 0],
    'generator_nested_yield_from_throw_preserves_exception_identity' => [<<<'SRC'
<?php
function caughtExceptionLeaf() {
    try { yield "ready"; }
    catch (Exception $exception) { yield $exception; }
}
function caughtExceptionMiddle($inner) { yield from $inner; }
function caughtExceptionOuter($inner) { yield from $inner; }
$generator = caughtExceptionOuter(caughtExceptionMiddle(caughtExceptionLeaf()));
$generator->current();
$exception = new Exception("delegated");
$returned = $generator->throw($exception);
echo ($returned === $exception ? "same" : "copy") . "|" . $generator->current()->getMessage();
SRC, 'same|delegated', 0],
    'generator_next_discards_pending_array_send_without_aliasing' => [<<<'SRC'
<?php
function discardPendingArraySend() {
    $sent = yield "ready";
    yield "resumed";
    yield "final";
}
$generator = discardPendingArraySend();
$generator->current();
$value = ["item" => 3];
$generator->send($value);
$value["item"] = 9;
$generator->next();
echo $generator->current() . "|" . $value["item"];
SRC, 'final|9', 0],
    'generator_primed_throw_is_delivered_at_first_yield' => [<<<'SRC'
<?php
function generatorPrimedThrow() {
    try {
        yield "not-visible";
    } catch (Exception $e) {
        yield "caught:" . $e->getMessage();
    }
}
$g = generatorPrimedThrow();
echo $g->throw(new Exception("primed"));
SRC, 'caught:primed', 0],
    'generator_default_throws_on_first_resume' => [<<<'SRC'
<?php
function generatorDefaultFailure() {
    throw new Exception("default-failed");
}
function delayedDefaultFailure($value = generatorDefaultFailure()) {
    yield $value;
}
$g = delayedDefaultFailure();
echo "created:";
try {
    $g->current();
} catch (Exception $e) {
    echo $e->getMessage();
}
echo ":";
echo $g->valid() ? "T" : "F";
SRC, 'created:default-failed:F', 0],
    'generator_finished_repeat_resume' => [<<<'SRC'
<?php
function onceOnly() {
    yield 1;
    yield 2;
    return "done";
}
$g = onceOnly();
$s = $g->current() . ",";
$g->next();
$s .= $g->current() . ",";
$g->next();
$s .= ($g->valid() ? "T" : "F") . ",";
$g->next();
$g->next();
$s .= ($g->valid() ? "T" : "F") . ",";
$s .= ($g->current() === null ? "N" : "V") . ",";
$s .= ($g->key() === null ? "N" : "V") . ",";
$s .= $g->getReturn();
echo $s;
SRC, '1,2,F,F,N,N,done', 0],
    'generator_reuse_barrier_after_caught_exception' => [<<<'SRC'
<?php
function recoverAfterInternalException() {
    yield "a";
    try {
        throw new Exception("inside");
    } catch (Exception $e) {
        yield $e->getMessage();
    }
    yield "c";
    return "done";
}
$g = recoverAfterInternalException();
$s = $g->current() . ",";
$g->next();
$s .= $g->current() . ",";
$g->next();
$s .= $g->current() . ",";
$g->next();
$s .= ($g->valid() ? "T" : "F") . ",";
$s .= $g->getReturn();
echo $s;
SRC, 'a,inside,c,F,done', 0],
    'generator_yield_from_nested_finally_exception' => [<<<'SRC'
<?php
function innerYieldFailure() {
    try {
        yield "child";
        throw new Exception("B");
    } finally {
        echo "I";
    }
}
function outerYieldFailure() {
    try {
        yield from innerYieldFailure();
    } finally {
        echo "O";
    }
}
$g = outerYieldFailure();
$s = $g->current() . ",";
try {
    $g->next();
} catch (Exception $e) {
    $s .= $e->getMessage() . ",";
}
$s .= ($g->valid() ? "T" : "F");
echo $s;
SRC, 'IOchild,B,F', 0],
    'generator_yield_from_three_level_finally_exception' => [<<<'SRC'
<?php
function deepestFailure() {
    try {
        yield "leaf";
        throw new Exception("deep");
    } finally {
        echo "I";
    }
}
function middleFailure() {
    try {
        yield from deepestFailure();
    } finally {
        echo "M";
    }
}
function outerFailure() {
    try {
        yield from middleFailure();
    } finally {
        echo "O";
    }
}
$g = outerFailure();
$s = $g->current() . ",";
try {
    $g->next();
} catch (Exception $e) {
    $s .= $e->getMessage() . ",";
}
$s .= ($g->valid() ? "T" : "F");
echo $s;
SRC, 'IMOleaf,deep,F', 0],
    'generator_yield_from_three_level_finally_return' => [<<<'SRC'
<?php
function deepestReturn() {
    try {
        yield "leaf";
        return "D";
    } finally {
        echo "I";
    }
}
function middleReturn() {
    try {
        $r = yield from deepestReturn();
        return $r . "M";
    } finally {
        echo "M";
    }
}
function outerReturn() {
    try {
        $r = yield from middleReturn();
        return $r . "O";
    } finally {
        echo "O";
    }
}
$g = outerReturn();
$g->current();
$g->next();
echo ":" . ($g->valid() ? "T" : "F") . ":" . $g->getReturn();
SRC, 'IMO:F:DMO', 0],
    'generator_auto_keys' => [<<<'SRC'
<?php
function keys() {
    yield 5;
    yield 7 => 9;
    yield "a" => 1;
    yield 8;
    yield -2 => 4;
    yield 10;
    yield "7" => 3;
    yield 11;
}
$s = "";
foreach (keys() as $k => $v) { $s .= $k . "=" . $v . ","; }
echo $s;
SRC, '0=5,7=9,a=1,8=8,-2=4,9=10,7=3,10=11,', 0],
    'generator_forms' => [<<<'SRC'
<?php
class Seq {
    public $n;
    function __construct($n) { $this->n = $n; }
    function items() {
        for ($i = 0; $i < $this->n; $i++) yield $i * 2;
    }
    static function range3() {
        yield "a";
        yield "b";
    }
}
$s = "";
foreach ((new Seq(3))->items() as $v) $s .= $v . ",";
$s .= "|";
foreach (Seq::range3() as $k => $v) $s .= $k . $v;
$s .= "|";
$gen = (function() { yield "X"; yield "Y"; });
foreach ($gen() as $v) $s .= $v;
$s .= "|";
foreach ((function() { yield "Z"; })() as $v) $s .= $v;
echo $s;
SRC, '0,2,4,|0a1b|XY|Z', 0],
    'generator_yield_from_array' => [<<<'SRC'
<?php
function ga() {
    $r = yield from [10, "k" => 20, 30];
    echo "[" . ($r === null ? "N" : "X") . "]";
    yield "after";
    yield "explicit";
}
$s = "";
foreach (ga() as $k => $v) $s .= $k . "=" . $v . ",";
$s .= "|";
$g = ga();
$s .= $g->current() . "," . $g->send("ignored") . "," . ($g->valid() ? "T" : "F") . "|";
function gc() {
    try { yield from [1, 2, 3]; } catch (Exception $e) { echo "[C:" . $e->getMessage() . "]"; }
    yield 9;
}
$g = gc();
$s .= $g->current() . "," . $g->throw(new Exception("T")) . "," . ($g->valid() ? "T" : "F");
echo $s;
SRC, '[N][C:T]0=10,k=20,1=30,0=after,1=explicit,|10,20,T|1,9,T', 0],
    'generator_yield_from_return_array_isolated' => [<<<'SRC'
<?php
function delegatedReturnArray() { if (false) yield 0; return [7]; }
function forwardingReturnArray($inner) { return yield from $inner; }
$inner = delegatedReturnArray();
$outer = forwardingReturnArray($inner);
$outer->valid();
$result = $outer->getReturn();
$result[0] = 9;
echo $inner->getReturn()[0];
SRC, '7', 0],
    'generator_yield_from_return_string_isolated' => [<<<'SRC'
<?php
function delegatedReturnString() { if (false) yield 0; return "original"; }
function forwardingReturnString($inner) { return yield from $inner; }
$inner = delegatedReturnString();
$outer = forwardingReturnString($inner);
$outer->valid();
$result = $outer->getReturn();
$result .= "-changed";
echo $inner->getReturn();
SRC, 'original', 0],
    'generator_nested_yield_from_return_array_isolated' => [<<<'SRC'
<?php
function leafReturnArray() { if (false) yield 0; return [3]; }
function middleReturnArray($inner) { return yield from $inner; }
function topReturnArray($inner) { return yield from $inner; }
$leaf = leafReturnArray();
$middle = middleReturnArray($leaf);
$top = topReturnArray($middle);
$top->valid();
$value = $top->getReturn();
$value[0] = 8;
echo $leaf->getReturn()[0] . "|" . $middle->getReturn()[0];
SRC, '3|3', 0],
    'generator_nested_yield_from_return_string_isolated' => [<<<'SRC'
<?php
function leafReturnString() { if (false) yield 0; return "base"; }
function middleReturnString($inner) { return yield from $inner; }
function topReturnString($inner) { return yield from $inner; }
$leaf = leafReturnString();
$middle = middleReturnString($leaf);
$top = topReturnString($middle);
$top->valid();
$value = $top->getReturn();
$value .= "-changed";
echo $leaf->getReturn() . "|" . $middle->getReturn();
SRC, 'base|base', 0],
    'generator_yield_from_send_array_isolated' => [<<<'SRC'
<?php
function sendArrayLeaf() {
    $value = yield "ready";
    yield $value;
}
function sendArrayOuter($inner) { yield from $inner; }
$input = ["v" => 1];
$g = sendArrayOuter(sendArrayLeaf());
$g->current();
$result = $g->send($input);
$result["v"] = 9;
echo $input["v"] . "|" . $g->current()["v"];
SRC, '1|1', 0],
    'generator_nested_yield_from_send_array_isolated' => [<<<'SRC'
<?php
function nestedSendArrayLeaf() {
    $value = yield "ready";
    yield $value;
}
function nestedSendArrayMiddle($inner) { yield from $inner; }
function nestedSendArrayOuter($inner) { yield from $inner; }
$input = ["v" => 2];
$g = nestedSendArrayOuter(nestedSendArrayMiddle(nestedSendArrayLeaf()));
$g->current();
$result = $g->send($input);
$result["v"] = 8;
echo $input["v"] . "|" . $g->current()["v"];
SRC, '2|2', 0],
    'generator_three_level_yield_from_throw_is_caught_by_leaf' => [<<<'SRC'
<?php
function throwLeaf() {
    try {
        yield "ready";
    } catch (Exception $e) {
        yield "caught:" . $e->getMessage();
    }
}
function throwMiddle($inner) { yield from $inner; }
function throwOuter($inner) { yield from $inner; }
$g = throwOuter(throwMiddle(throwLeaf()));
$g->current();
echo $g->throw(new Exception("nested")) . "|" . $g->current();
SRC, 'caught:nested|caught:nested', 0],
    'generator_three_level_yield_from_return_array_isolated' => [<<<'SRC'
<?php
function returnArrayLeaf() { yield "pause"; return ["value" => 1]; }
function returnArrayMiddle($inner) { return yield from $inner; }
function returnArrayOuter($inner) { return yield from $inner; }
$leaf = returnArrayLeaf();
$middle = returnArrayMiddle($leaf);
$outer = returnArrayOuter($middle);
foreach ($outer as $value) {}
$result = $outer->getReturn();
$result["value"] = 9;
echo $leaf->getReturn()["value"] . "|" . $middle->getReturn()["value"] . "|" . $outer->getReturn()["value"];
SRC, '1|1|1', 0],
    'generator_three_level_yield_from_return_string_isolated' => [<<<'SRC'
<?php
function returnStringLeaf() { yield "pause"; return "stable"; }
function returnStringMiddle($inner) { return yield from $inner; }
function returnStringOuter($inner) { return yield from $inner; }
$leaf = returnStringLeaf();
$middle = returnStringMiddle($leaf);
$outer = returnStringOuter($middle);
foreach ($outer as $value) {}
$result = $outer->getReturn();
$result .= "-changed";
echo $leaf->getReturn() . "|" . $middle->getReturn() . "|" . $outer->getReturn();
SRC, 'stable|stable|stable', 0],
    'generator_nested_yield_from_send_preserves_object_identity' => [<<<'SRC'
<?php
class NestedSendIdentityValue { public $value = 1; }
function sendIdentityLeaf() { $value = yield "ready"; yield $value; }
function sendIdentityMiddle($inner) { yield from $inner; }
function sendIdentityOuter($inner) { yield from $inner; }
$object = new NestedSendIdentityValue();
$generator = sendIdentityOuter(sendIdentityMiddle(sendIdentityLeaf()));
$generator->current();
$generator->send($object);
$object->value = 7;
$current = $generator->current();
echo $current->value . "|" . ($current === $object ? "same" : "copy");
SRC, '7|same', 0],
    'generator_three_level_yield_from_throw_caught_by_outer' => [<<<'SRC'
<?php
function outerCatchLeaf() { yield "ready"; }
function outerCatchMiddle($inner) { yield from $inner; }
function outerCatchOuter($inner) {
    try { yield from $inner; }
    catch (Exception $e) { yield "outer:" . $e->getMessage(); }
}
$generator = outerCatchOuter(outerCatchMiddle(outerCatchLeaf()));
$generator->current();
echo $generator->throw(new Exception("edge")) . "|" . $generator->current();
SRC, 'outer:edge|outer:edge', 0],
    'generator_yield_from_send_string_isolated' => [<<<'SRC'
<?php
function sendStringLeaf() {
    $value = yield "ready";
    yield $value;
}
function sendStringOuter($inner) { yield from $inner; }
$input = "original";
$g = sendStringOuter(sendStringLeaf());
$g->current();
$result = $g->send($input);
$result .= "-changed";
echo $input . "|" . $g->current();
SRC, 'original|original', 0],
    'generator_nested_yield_from_send_string_isolated' => [<<<'SRC'
<?php
function nestedSendStringLeaf() {
    $value = yield "ready";
    yield $value;
}
function nestedSendStringMiddle($inner) { yield from $inner; }
function nestedSendStringOuter($inner) { yield from $inner; }
$input = "base";
$g = nestedSendStringOuter(nestedSendStringMiddle(nestedSendStringLeaf()));
$g->current();
$result = $g->send($input);
$result .= "-changed";
echo $input . "|" . $g->current();
SRC, 'base|base', 0],
    'generator_three_level_yield_from_throw_caught_by_middle' => [<<<'SRC'
<?php
function throwMiddleLeaf() {
    yield "ready";
}
function throwMiddleLayer($inner) {
    try {
        yield from $inner;
    } catch (Exception $e) {
        yield "middle:" . $e->getMessage();
    }
}
function throwMiddleTop($inner) { yield from $inner; }
$g = throwMiddleTop(throwMiddleLayer(throwMiddleLeaf()));
$g->current();
echo $g->throw(new Exception("forwarded")) . "|" . $g->current();
SRC, 'middle:forwarded|middle:forwarded', 0],
    'generator_key_string_result_isolated' => [<<<'SRC'
<?php
function keyStringGenerator() { yield "original-key" => "value"; }
$g = keyStringGenerator();
$g->current();
$key = $g->key();
$key .= "-changed";
echo $g->key();
SRC, 'original-key', 0],
    'generator_nested_yield_from_key_string_result_isolated' => [<<<'SRC'
<?php
function keyStringLeaf() { yield "nested-key" => "value"; }
function keyStringMiddle($inner) { yield from $inner; }
function keyStringOuter($inner) { yield from $inner; }
$g = keyStringOuter(keyStringMiddle(keyStringLeaf()));
$g->current();
$key = $g->key();
$key .= "-changed";
echo $g->key();
SRC, 'nested-key', 0],
    'generator_yield_from_generator' => [<<<'SRC'
<?php
function inner() {
    $a = yield "a" => 1;
    echo "[g:$a]";
    $b = yield "b" => 2;
    echo "[h:$b]";
    return "R";
}
function outer() {
    yield 100;
    $r = yield from inner();
    echo "[r:$r]";
    yield "post";
    yield 5 => "x";
    yield "post2";
}
$s = "";
foreach (outer() as $k => $v) $s .= $k . "=" . $v . ",";
$s .= "|";
function si() { $a = yield "a" => 1; echo "[in:$a]"; yield "b" => 2; return "IR"; }
function so() { $r = yield from si(); echo "[out:$r]"; yield "z" => 3; return "OR"; }
$g = so();
$s .= $g->current() . "," . $g->send("S1") . "," . $g->send("S2") . ",";
$s .= ($g->valid() ? "T" : "F") . ",";
$g->next();
$s .= ($g->valid() ? "T" : "F") . "," . $g->getReturn() . "|";
function ci() {
    try {
        $x = yield "i1" => 1;
        yield "i2" => 2;
    } catch (Exception $e) {
        echo "[ic:" . $e->getMessage() . "]";
        yield "rec";
    }
    return 8;
}
function co() {
    try { $r = yield from ci(); echo "[cr:$r]"; } catch (Throwable $e) { echo "[oc:" . $e->getMessage() . "]"; }
    yield "end";
}
$g = co();
$s .= "|" . $g->current() . "," . $g->throw(new Exception("T")) . "," . ($g->valid() ? "T" : "F") . "|";
$g->next();
$s .= $g->current() . "," . ($g->valid() ? "T" : "F") . "|";
$g2 = co();
$s .= $g2->throw(new Exception("P")) . "," . ($g2->valid() ? "T" : "F") . "|";
function boom() { yield "b1"; throw new Exception("B"); yield "b2"; }
function wrap() {
    try { $r = yield from boom(); echo "unreachable"; } catch (Exception $e) { echo "[wc:" . $e->getMessage() . "]"; }
    yield "after";
}
foreach (wrap() as $v) $s .= $v . ",";
$s .= "|";
function n1() { yield 1; return "one"; }
function n2() { $x = yield from n1(); echo "[n2:$x]"; yield 2; return "two"; }
function n3() { $y = yield from n2(); echo "[n3:$y]"; yield 3; return "three"; }
$g = n3();
foreach ($g as $v) $s .= $v . ",";
$s .= "|" . $g->getReturn();
echo $s;
SRC, '[g:][h:][r:R][in:S1][out:IR][ic:T][cr:8][ic:P][wc:B][n2:one][n3:two]0=100,a=1,b=2,1=post,5=x,6=post2,|1,2,3,T,F,OR||1,rec,T|end,T|rec,T|b1,after,|1,2,3,|three', 0],
    'generator_yield_from_iterators' => [<<<'SRC'
<?php
class It implements Iterator {
    private $a; private $i = 0;
    function __construct($a) { $this->a = $a; }
    function rewind(): void { $this->i = 0; echo "[rw]"; }
    function valid(): bool { return $this->i < count($this->a); }
    function current() { return $this->a[$this->i]; }
    function key() { return "k" . $this->i; }
    function next(): void { $this->i++; echo "[nx]"; }
}
class Agg implements IteratorAggregate {
    function getIterator(): Traversable { echo "[G]"; return new It([7, 8]); }
}
class AggGen implements IteratorAggregate {
    function getIterator(): Traversable { return (function() { yield "g1" => 1; yield "g2" => 2; })(); }
}
function gi() { $r = yield from new It([10, 20]); echo "[R:" . ($r === null ? "N" : "X") . "]"; yield 99; }
$s = "";
foreach (gi() as $k => $v) $s .= $k . "=" . $v . ",";
$s .= "|";
$g = gi();
$s .= $g->current() . "," . $g->send("S") . "," . ($g->valid() ? "T" : "F") . "|";
function gg() { yield from new Agg(); yield "end"; }
foreach (gg() as $k => $v) $s .= $k . "=" . $v . ",";
$s .= "|";
function ggen() { yield from new AggGen(); yield "end"; }
foreach (ggen() as $k => $v) $s .= $k . "=" . $v . ",";
$s .= "|";
function gt() {
    try { yield from new It([1]); } catch (Throwable $e) { echo "[C:" . $e->getMessage() . "]"; }
    yield 9;
}
$g = gt();
$s .= $g->current() . "," . $g->throw(new Exception("X")) . "," . ($g->valid() ? "T" : "F");
echo $s;
SRC, '[rw][nx][nx][R:N][rw][nx][G][rw][nx][nx][rw][C:X]k0=10,k1=20,0=99,|10,20,T|k0=7,k1=8,0=end,|g1=1,g2=2,0=end,|1,9,T', 0],
    'generator_yield_from_errors' => [<<<'SRC'
<?php
function bad($v) { yield from $v; yield "x"; }
$s = "";
foreach ([123, "abc"] as $v) {
    try { foreach (bad($v) as $x) {} } catch (Error $e) { $s .= "[" . $e->getMessage() . "]"; }
}
$s .= "|";
function fin() { yield 1; return 5; }
$fg = fin();
foreach ($fg as $v) {}
function outFin($g) { try { yield from $g; } catch (Error $e) { echo "[F:" . $e->getMessage() . "]"; } yield 9; }
foreach (outFin($fg) as $v) $s .= $v . ",";
$s .= "|";
$selfg = null;
$selfgFactory = function () use (&$selfg) {
    yield 1;
    try { yield from $selfg; } catch (Error $e) { echo "[S:" . $e->getMessage() . "]"; }
    yield 2;
};
$selfg = $selfgFactory();
$s .= $selfg->current() . ",";
$selfg->next();
$s .= $selfg->current() . "," . ($selfg->valid() ? "T" : "F");
echo $s;
SRC, '[F:Generator passed to yield from was aborted without proper return and is unable to continue][S:Impossible to yield from the Generator being currently run][Can use "yield from" only with arrays and Traversables][Can use "yield from" only with arrays and Traversables]|9,|1,2,T', 0],
    'closure_this_binding' => [<<<'SRC'
<?php
class Base { const K = "K"; }
class Box extends Base {
    public $n;
    function __construct($n) { $this->n = $n; }
    function twice() { return $this->n * 2; }
    function run() {
        $c = function() { return $this->n . ":" . $this->twice() . ":" . self::K; };
        $arrow = fn() => $this->n + 1;
        $nested = function() use ($c, $arrow) {
            $inner = function() { return $this->n * 10; };
            return $c() . "|" . $arrow() . "|" . $inner();
        };
        $p = function() { return parent::K . ":" . self::K; };
        $g = function() { yield "a" => $this->n; yield "b" => $this->twice(); return $this->n + 3; };
        $gen = $g();
        $out = "";
        foreach ($gen as $k => $v) $out .= "$k=$v,";
        return $nested() . "|" . $p() . "|" . $out . $gen->getReturn();
    }
    static function sf() {
        $c = function() { return "S:" . self::K; };
        return $c();
    }
}
$b = new Box(4);
echo $b->run() . "|" . Box::sf();
SRC, '4:8:K|5|40|K:K|a=4,b=8,7|S:K', 0],
    'exit_code_in_function' => [<<<'SRC'
<?php
function stop() { echo "[stop]"; exit(7); }
echo "A";
stop();
echo "B";
SRC, 'A[stop]', 7],
    'exit_message_die' => [<<<'SRC'
<?php
echo "x";
die("bye");
echo "y";
SRC, 'xbye', 0],
    'exit_bool_true' => [<<<'SRC'
<?php
echo "n";
exit(true);
echo "z";
SRC, 'n1', 0],
    'if_elseif_chain' => [<<<'SRC'
<?php
function pick($x) {
    $a = '';
    if ($x === 's') $a = $a . 'S';
    elseif ($x === 'd') $a = $a . 'D';
    elseif ($x === 'c') $a = $a . 'C';
    else $a = $a . '%' . $x;
    return $a;
}
echo pick('s') . '|' . pick('d') . '|' . pick('c') . '|' . pick('x') . '|';
function num($n) {
    $r = '';
    if ($n < 0) $r = 'neg';
    elseif ($n === 0) $r = 'zero';
    elseif ($n < 10) $r = 'small';
    else $r = 'big';
    return $r;
}
echo num(-5) . ',' . num(0) . ',' . num(3) . ',' . num(99);
SRC, 'S|D|C|%x|neg,zero,small,big', 0],
    'relational_compare' => [<<<'SRC'
<?php
function c($a, $b) {
    $r = '';
    if ($a < $b) $r .= '<';
    if ($a <= $b) $r .= '=';
    if ($a > $b) $r .= '>';
    if ($a >= $b) $r .= 'G';
    return $r;
}
echo c(5, 0) . '|' . c(5, 9) . '|' . c(-3, 2) . '|' . c(0, 0) . '|';
echo c('a', 'b') . '|' . c('b', 'a') . '|' . c('a', 'a') . '|';
echo c('10', '9') . '|' . c('9', '10') . '|' . c('2', '10') . '|';
echo c('abc', 'abd') . '|' . c('abc', 'ab') . '|' . c('ab', 'abc') . '|';
echo c('5', 5) . '|' . c('5', 4) . '|';
echo c('a', false) . '|' . c(null, 'a') . '|' . c(null, -1) . '|' . c(true, 5) . '|' . c(false, '0');
SRC, '>G|<=|<=|=G|<=|>G|=G|>G|<=|<=|<=|>G|<=|=G|>G|>G|<=|<=|=G|=G', 0],
    'stdlib_sprintf' => [<<<'SRC'
<?php
$s = sprintf("%s=%d|%05d|%-5s|%+d|%x|%X|%o|%b|%c|%%", "a", 42, -7, "hi", 9, 255, 255, 255, 65, 90);
$s .= "|" . sprintf("%'*6s|%-6s|%2\$s,%1\$s|%.3s", "x", "y", "z");
$s .= "|" . sprintf("%8.2f|%u|%e", -3, 12, 2);
echo $s . "|";
printf("P:%d-%s|", 5, "z");
$r = vprintf("%s", ["ok"]);
echo "|" . $r;
echo "|" . vsprintf("%d/%s", [8, "q"]);
SRC, 'a=42|-0007|hi   |+9|ff|FF|377|1000001|Z|%|*****x|y     |y,x|z|   -3.00|12|2.000000e+0|P:5-z|ok|2|8/q', 0],
    'stdlib_extras' => [<<<'SRC'
<?php
echo str_pad("x", 5) . "|";
echo str_pad("x", 5, "-", STR_PAD_LEFT) . "|";
echo str_pad("ab", 7, "xy", STR_PAD_BOTH) . "|";
echo strrev("abc") . "|";
echo strstr("hello world", "world") . "|";
echo strstr("hello world", "world", true) . "|";
echo array_key_first(["a" => 1, "b" => 2]) . array_key_last(["a" => 1, "b" => 2]) . "|";
echo implode(",", array_fill_keys(["p", "q"], 3)) . "|";
echo array_product([2, 3, 4]) . "|";
echo strlen(DIRECTORY_SEPARATOR) . PATH_SEPARATOR . "|";
$eol = PHP_EOL; $o = ''; for ($i = 0; $i < strlen($eol); $i++) $o .= ord($eol[$i]) . ",";
echo $o . "|" . PHP_INT_SIZE;
SRC, 'x    |----x|xyabxyx|cba|world|hello |ab|3,3|24|1;|13,10,|8', 0],
    'magic_constants' => [<<<'SRC'
<?php
namespace Demo;
trait T { public function t() { return __CLASS__ . '|' . __TRAIT__ . '|' . __METHOD__ . '|' . __FUNCTION__; } }
class C {
    use T;
    const K = __CLASS__;
    public $p = __CLASS__;
    public function m() {
        $f = function () { return __FUNCTION__ . '|' . __METHOD__ . '|' . __CLASS__ . '|' . __TRAIT__; };
        return $f();
    }
}
function f() { return __FUNCTION__ . '|' . __METHOD__ . '|' . (__CLASS__ === '' ? 'empty' : 'bad'); }
echo (new C())->t() . '|' . (new C())->m() . '|' . f() . '|' . C::K . '|' . (new C())->p . '|' . __NAMESPACE__ . '|' . basename(__FILE__) . '|' . basename(__DIR__);
SRC, 'Demo\\C|Demo\\T|Demo\\T::t|t|Demo\\{closure}|Demo\\{closure}|Demo\\C||Demo\\f|Demo\\f|empty|Demo\\C|Demo\\C|Demo|main.php|fixtures', 0],
    'magic_line' => ["<?php\n\necho __LINE__;", "3", 0],
    'anonymous_class' => [<<<'SRC'
<?php
class Base { public function tag() { return 'B'; } }
function mk() { return new class { public function hi() { return 'hi'; } }; }
$o = new class(5) extends Base implements Countable {
    public int $x;
    const C = 7;
    public function __construct($x) { $this->x = $x; }
    public function tag() { return 'A' . $this->x . self::C; }
    public function count(): int { return 3; }
};
echo $o->tag() . '|' . count($o) . '|' . ($o instanceof Countable ? 'y' : 'n') . '|' . ($o instanceof Base ? 'y' : 'n') . '|' . mk()->hi();
SRC, 'A57|3|y|y|hi', 0],
    'define_constant' => [<<<'SRC'
<?php
define('A', 5);
define('B', 'x');
$n = 'A';
$z = 'B';
if (!defined('A')) { define('A', 99); }
define('A', 100);
$q = 'ZZ';
echo (defined('A') ? 'y' : 'n') . (defined('ZZ') ? 'y' : 'n') . '|' . A . '|' . constant('B') . '|' . constant($n) . '|' . defined($z) . '|' . defined($q) . '|' . define('DY', 8) . '|' . DY . '|' . function_exists('strcmp') . function_exists('nope') . '|' . class_exists('Exception') . interface_exists('Countable') . '|' . gettype(1) . ',' . gettype('s') . ',' . gettype([]) . ',' . gettype(null);
SRC, 'yn|5|x|5|1||1|8|1|11|integer,string,array,NULL', 0],
    'stdlib_strings_more' => [<<<'SRC'
<?php
$o = strcmp('a', 'b') . '|' . strcasecmp('A', 'a') . '|' . strncmp('abc', 'abd', 2) . '|' . strncasecmp('ABC', 'abd', 2) . '|';
$o .= stripos('Hello', 'l') . '|' . ucwords('hello world') . '|' . substr_count('banana', 'an') . '|';
$o .= str_ireplace('A', 'x', 'banana') . '|' . addslashes("a'b") . '|' . stripslashes("a\\'b") . '|';
$o .= nl2br("a\nb", false) . '|' . htmlspecialchars('<a href="x">') . '|' . htmlspecialchars_decode('&lt;a&gt;') . '|';
$o .= number_format(1234567, 2) . '|' . strtr('abc', 'ab', 'xy') . '|' . strtr('abc', ['ab' => 'X']) . '|' . chunk_split('abc', 2, '-') . '|' . substr_replace('abcdef', 'X', 2, 2);
echo $o;
SRC, "-1|0|0|0|2|Hello World|2|bxnxnx|a\\'b|a'b|a<br>\nb|&lt;a href=&quot;x&quot;&gt;|<a>|1,234,567.00|xyc|Xc|ab-c-|abXef", 0],
    'stdlib_arrays_more' => [<<<'SRC'
<?php
$a = [1, 2, 3, 4, 5];
$first = array_shift($a);
array_unshift($a, 0);
$o = $first . '|' . implode(',', $a) . '|';
$o .= ('' . array_reduce([1, 2, 3], fn($c, $x) => $c + $x, 10)) . '|';
$o .= implode(';', array_map(fn($c) => implode(',', $c), array_chunk([1, 2, 3, 4, 5], 2))) . '|';
$o .= implode(',', array_diff([1, 2, 3], [2])) . '|' . implode(',', array_intersect([1, 2, 3], [2, 3, 4])) . '|';
$cv = array_count_values(['a', 'b', 'a']);
$o .= $cv['a'] . $cv['b'] . '|';
$rows = [['id' => 1, 'n' => 'x'], ['id' => 2, 'n' => 'y']];
$o .= implode(',', array_column($rows, 'n', 'id')) . '|';
$o .= implode(',', array_pad([1], 3, 9)) . '|' . implode(',', array_replace(['a' => 1], ['a' => 2, 'b' => 3])) . '|';
$list1 = [1, 2]; $list2 = [1 => 'a'];
$o .= (array_is_list($list1) ? 'y' : 'n') . (array_is_list($list2) ? 'y' : 'n') . '|';
$s = [3, 1, 2]; sort($s); $o .= implode(',', $s) . '|';
rsort($s); $o .= implode(',', $s) . '|';
$m = ['b' => 2, 'a' => 3, 'c' => 1]; asort($m); $o .= implode(',', array_keys($m)) . '|';
arsort($m); $o .= implode(',', array_keys($m)) . '|';
ksort($m); $o .= implode(',', array_keys($m)) . '|';
$u = [5, 2, 9, 1]; usort($u, fn($x, $y) => $x <=> $y); $o .= implode(',', $u) . '|';
$o .= (1 <=> 2) . ',' . (2 <=> 2) . ',' . (3 <=> 2) . '|';
$o .= print_r([1, 2], true);
echo $o;
SRC, "1|0,2,3,4,5|16|1,2;3,4;5|1,3|2,3|21|x,y|1,9,9|2,3|yn|1,2,3|3,2,1|c,b,a|a,b,c|a,b,c|1,2,5,9|-1,0,1|Array\n(\n    [0] => 1\n    [1] => 2\n)\n", 0],
    'ksort_numeric_keys' => [<<<'SRC'
<?php
$n = [10 => 'j', 2 => 'b', 1 => 'a', 9 => 'i', 3 => 'c'];
ksort($n);
echo implode(',', array_keys($n)) . '|';
$s = ['b' => 2, 'a' => 3, 'c' => 1];
ksort($s);
echo implode(',', array_keys($s)) . '|';
krsort($n);
echo implode(',', array_keys($n));
SRC, '1,2,3,9,10|a,b,c|10,9,3,2,1', 0],
    'pow_operator' => [<<<'SRC'
<?php
echo (2 ** 10) . '|' . (2 ** 0) . '|' . (0 ** 0) . '|' . ((-3) ** 3) . '|' . (10 ** 3) . '|';
$x = 3;
$x **= 4;
echo $x . '|' . (2 <=> 5) . '|' . (5 <=> 5) . '|' . (5 <=> 2);
SRC, '1024|1|1|-27|1000|81|-1|0|1', 0],
    'logical_words' => [<<<'SRC'
<?php
$o = '';
$t = 0;
$bump = function () use (&$t) { $t = $t + 1; return true; };
$o .= ((false and $bump()) ? '1' : '0');
$o .= ((true or $bump()) ? '1' : '0');
$o .= ((true xor false) ? '1' : '0');
$o .= ((false xor false) ? '1' : '0');
$o .= ((true xor true) ? '1' : '0');
$o .= ((true and false) ? '1' : '0');
$o .= ((false or true) ? '1' : '0');
$o .= '|' . $t;
echo $o;
SRC, '0110001|0', 0],
    'do_while' => [<<<'SRC'
<?php
$o = '';
$i = 0;
do { $o .= $i; $i++; } while ($i < 3);
$j = 0;
do {
    $j++;
    if ($j === 2) continue;
    if ($j === 4) break;
    $o .= '-' . $j;
} while ($j < 10);
$a = 0;
do {
    $b = 0;
    do { $o .= '[' . $a . $b . ']'; $b++; } while ($b < 2);
    $a++;
} while ($a < 2);
$c = 0;
do $c++; while ($c < 3);
$d = 0;
do { $d++; } while (false);
$o .= '|' . $c . '|' . $d;
echo $o;
SRC, '012-1-3[00][01][10][11]|3|1', 0],
    'print_expr' => [<<<'SRC'
<?php
print "A";
$p = print "B";
echo "|" . $p . "|";
$q = (print "C") + 1;
echo $q . "|";
$x = print("D") . "E";
echo "|" . $x . "|";
print 7;
SRC, "AB|1|C2|DE|1|7", 0],
    'foreach_by_ref' => [<<<'SRC'
<?php
$o = '';
$arr = [1, 2, 3];
foreach ($arr as &$v) { $v = $v * 10; }
$o .= implode(',', $arr) . '|';
$assoc = ['a' => 1, 'b' => 2];
foreach ($assoc as $k => &$v) { $v += 3; }
$o .= $assoc['a'] . $assoc['b'] . '|';
$arr2 = [1, 2, 3];
foreach ($arr2 as &$v) { $v = 9; break; }
$o .= $arr2[0] . '|';
$arr3 = [1, 2, 3];
foreach ($arr3 as &$v) {
    if ($v === 2) { $v = 20; continue; }
    $v = 5;
}
$o .= implode(',', $arr3) . '|';
$m = [[1, 2], [3, 4]];
foreach ($m as &$row) {
    foreach ($row as &$x) { $x++; }
}
$o .= $m[0][0] . $m[0][1] . $m[1][0] . $m[1][1] . '|';
$arr4 = ['x' => 5];
foreach ($arr4 as $v) { $v = 99; }
$o .= $arr4['x'];
echo $o;
SRC, '10,20,30|45|9|5,20,5|2345|5', 0],
    'array_slice_edges' => [<<<'SRC'
<?php
function flat($a) { $o = ''; foreach ($a as $k => $v) $o .= $k . '=' . $v . ','; return $o; }
$a = ['a' => 1, 5 => 2, 'b' => 3, 9 => 4];
$o = flat(array_slice($a, 1, 2)) . '|';
$o .= flat(array_slice($a, 1, 2, true)) . '|';
$o .= flat(array_slice([1, 2, 3, 4], -2, 1)) . '|';
$o .= flat(array_slice([1, 2, 3, 4], 1, -1)) . '|';
$o .= flat(array_slice(['x' => 10, 'y' => 20, 'z' => 30], 1));
echo $o;
SRC, '0=2,b=3,|5=2,b=3,|0=3,|0=2,1=3,|y=20,z=30,', 0],
    'array_map_multi' => [<<<'SRC'
<?php
function flat($a) { $o = ''; foreach ($a as $k => $v) $o .= $k . '=' . $v . ','; return $o; }
function rows($a) {
    $s = '';
    foreach ($a as $row) {
        $s .= '[';
        foreach ($row as $v) $s .= ($v === null ? 'N' : $v) . ',';
        $s .= ']';
    }
    return $s;
}
$o = flat(array_map(null, ['x' => 1, 'y' => 2])) . '|';
$o .= flat(array_map(fn($v) => $v * 2, ['x' => 1, 'y' => 2])) . '|';
$o .= rows(array_map(null, [1, 2], ['a', 'b', 'c'])) . '|';
$o .= implode(',', array_map(fn($a, $b) => $a . $b, [1, 2], ['a', 'b']));
echo $o;
SRC, 'x=1,y=2,|x=2,y=4,|[1,a,][2,b,][N,c,]|1a,2b', 0],
    'array_filter_modes' => [<<<'SRC'
<?php
function flat($a) { $o = ''; foreach ($a as $k => $v) $o .= $k . '=' . $v . ','; return $o; }
$o = flat(array_filter(['a' => 1, 'b' => 0, 'c' => 2])) . '|';
$o .= flat(array_filter(['a' => 1, 'b' => 0, 'c' => 2], fn($k) => $k !== 'b', ARRAY_FILTER_USE_KEY)) . '|';
$o .= flat(array_filter(['a' => 1, 'b' => 0, 'c' => 2], fn($v, $k) => $v > 0 && $k !== 'a', ARRAY_FILTER_USE_BOTH));
echo $o;
SRC, 'a=1,c=2,|a=1,c=2,|c=2,', 0],
    'dynamic_string_function_call_case_insensitive' => [<<<'SRC'
<?php
function dynamicCallableTarget($a, $b) { return $a * 10 + $b; }
$callback = 'DYNAMICCALLABLETARGET';
echo $callback(4, 2) . '|';
echo $callback(3, 5) . '|';
echo call_user_func($callback, 2, 1) . '|';
echo call_user_func_array($callback, [1, 3]);
SRC
, '42|35|21|13', 0],

    'array_user_comparison_ops' => [<<<'SRC'
<?php
function numericCompare($a, $b) { return intval($a) <=> intval($b); }
function showKeys($a) { $s = ''; foreach ($a as $k => $v) $s .= $k . '=' . $v . ','; return $s; }
$left = ['a' => 10, 'b' => 20, 'c' => 30, 'd' => 40];
$right = [2, 30, 50];
echo showKeys(array_udiff($left, $right, 'numericCompare')) . '|';
echo showKeys(array_uintersect($left, $right, 'numericCompare')) . '|';
echo showKeys(array_udiff(['x' => '02', 'y' => '3'], [2, 3], fn($a, $b) => intval($a) <=> intval($b)));
SRC
, 'a=10,b=20,d=40,|c=30,|', 0],

    'array_user_key_comparison_ops' => [<<<'SRC'
<?php
function foldedKeyCompare($a, $b) { return strcmp(strtolower((string)$a), strtolower((string)$b)); }
function showPairs($a) { $s = ''; foreach ($a as $k => $v) $s .= $k . '=' . $v . ','; return $s; }
$left = ['Alpha' => 1, 'Beta' => 2, 'Gamma' => 3];
$right = ['alpha' => 8, 'DELTA' => 4];
echo showPairs(array_diff_ukey($left, $right, 'foldedKeyCompare')) . '|';
echo showPairs(array_intersect_ukey($left, $right, 'foldedKeyCompare')) . '|';
echo showPairs(array_intersect_ukey(['A' => 5, 'b' => 6], ['a' => 9, 'B' => 10], fn($a, $b) => strcmp(strtolower((string)$a), strtolower((string)$b))));
SRC
, 'Beta=2,Gamma=3,|Alpha=1,|A=5,b=6,', 0],

    'array_user_key_assoc_comparison_ops' => [<<<'SRC'
<?php
function foldedAssocKeyCompare($a, $b) { return strcmp(strtolower((string)$a), strtolower((string)$b)); }
function showAssocPairs($a) { $s = ''; foreach ($a as $k => $v) $s .= $k . '=' . $v . ','; return $s; }
$left = ['Alpha' => 1, 'Beta' => 2, 'Gamma' => 3];
$right = ['alpha' => 1, 'BETA' => 9, 'delta' => 3];
echo showAssocPairs(array_diff_uassoc($left, $right, 'foldedAssocKeyCompare')) . '|';
echo showAssocPairs(array_intersect_uassoc($left, $right, 'foldedAssocKeyCompare')) . '|';
echo showAssocPairs(array_diff_uassoc(['x' => '01'], ['X' => 1], fn($a, $b) => 0)) . '|';
echo showAssocPairs(array_intersect_uassoc(['x' => '01'], ['X' => 1], fn($a, $b) => 0));
SRC
, 'Beta=2,Gamma=3,|Alpha=1,|x=01,|', 0],

    'array_recursive_ops' => [<<<'SRC'
<?php
function fmt($v) {
    if (is_array($v)) {
        $s = '[';
        foreach ($v as $k => $x) $s .= $k . ':' . fmt($x) . ',';
        return $s . ']';
    }
    if ($v === null) return 'N';
    return '' . $v;
}
$o = fmt(array_merge_recursive(['a' => [1], 'b' => 2], ['a' => [3], 'b' => 4])) . '|';
$o .= fmt(array_replace_recursive(['a' => [1, 2], 'b' => ['x' => 1]], ['a' => [1 => 3], 'b' => ['y' => 2]])) . '|';
$o .= fmt(array_diff_assoc(['a' => 1, 'b' => 2, 'c' => 3], ['a' => 1, 'b' => 9])) . '|';
$o .= fmt(array_intersect_assoc(['a' => 1, 'b' => 2, 'c' => 3], ['a' => 1, 'b' => 9, 'c' => 3])) . '|';
$o .= fmt(array_change_key_case(['a' => 1, 'B' => 2], CASE_UPPER)) . '|';
$o .= fmt(array_change_key_case(['a' => 1, 'B' => 2]));
echo $o;
SRC, '[a:[0:1,1:3,],b:[0:2,1:4,],]|[a:[0:1,1:3,],b:[x:1,y:2,],]|[b:2,c:3,]|[a:1,c:3,]|[A:1,B:2,]|[a:1,b:2,]', 0],
    'array_unique_sort_flags' => [<<<'SRC'
<?php
$o = implode(',', array_unique(['1', 1, '01', 'a', 'A', 'a'], SORT_STRING)) . '|';
$o .= implode(',', array_unique(['1', 1, '01', 'a', 'A', 'a'], SORT_REGULAR)) . '|';
$o .= implode(',', array_unique(['1', 1, '01', 'a', 'A', 'a'], SORT_NUMERIC)) . '|';
$o .= implode(',', array_unique(['a', 'A'], SORT_STRING | SORT_FLAG_CASE)) . '|';
$s = ['b', 'A', 'c', 'B'];
sort($s, SORT_STRING);
$o .= implode(',', $s) . '|';
$s = ['b', 'A', 'c', 'B'];
sort($s, SORT_STRING | SORT_FLAG_CASE);
$o .= implode(',', $s) . '|';
$s = ['10', '2', '1'];
sort($s, SORT_STRING);
$o .= implode(',', $s) . '|';
$s = ['10', '2', '1'];
sort($s, SORT_NUMERIC);
$o .= implode(',', $s) . '|';
$s = ['img12', 'img10', 'img2'];
sort($s, SORT_NATURAL);
$o .= implode(',', $s) . '|';
$o .= strnatcmp('img12.png', 'img10.png') . strnatcmp('img2', 'img10') . strnatcmp('a1', 'a1') . '|';
$o .= strnatcasecmp('IMG2', 'img10') . '|';
$o .= array_sum(['2', 3, true]) . '|' . array_product(['2', '3']);
echo $o;
SRC, '1,01,a,A|1,a,A|1,a|a|A,B,b,c|A,b,B,c|1,10,2|1,2,10|img2,img10,img12|1-10|-1|6|6', 0],
    'str_replace_arrays' => [<<<'SRC'
<?php
function flat($a) { $o = ''; foreach ($a as $k => $v) $o .= $k . '=' . $v . ','; return $o; }
$o = str_replace(['a', 'b'], ['x'], 'ab') . '|';
$o .= str_replace(['a', 'b'], ['b', 'c'], 'ab') . '|';
$o .= str_ireplace(['A', 'B'], ['x', 'y'], 'aBc') . '|';
$o .= flat(str_replace('a', 'x', ['k' => 'aba', 0 => 'ba']));
echo $o;
SRC, 'x|cc|xyc|k=xbx,0=bx,', 0],
    'string_extra_funcs' => [<<<'SRC'
<?php
$o = strpbrk('This is a test', 'st') . '|';
$o .= (strpbrk('abc', 'z') === false ? 'F' : 'T') . '|';
$o .= strspn('42 is the answer', '1234567890') . strcspn('abcd', 'cd') . '|';
$o .= strspn('abcde', 'bc', 1, 2) . '|';
$o .= str_rot13('Hello World!') . '|';
$o .= quotemeta('Hello. (a+b)*?') . '|';
$cc = count_chars('aba', 1);
$o .= $cc[97] . ',' . $cc[98] . ',' . (isset($cc[99]) ? 'y' : 'n') . '|';
$o .= count_chars('caba', 3) . '|';
$o .= strlen(count_chars('ab', 4)) . '|';
$o .= (strpos(count_chars('ab', 4), 'c') !== false ? 'y' : 'n') . '|';
$o .= str_word_count('Hello fri3nd, you are looking good today!') . '|';
$o .= implode(',', str_word_count('Hello world again', 1)) . '|';
$sw = str_word_count('Hello world again', 2);
$o .= $sw[0] . ',' . $sw[6] . ',' . $sw[12] . '|';
$o .= strip_tags('<p>Hello <b>world</b>!</p>') . '|';
$o .= strip_tags('<p>Hello <b>world</b>!</p>', '<b>') . '|';
$o .= str_replace("\n", '/', wordwrap('The quick brown fox sat over the lazy dog.', 15, "\n", true)) . '|';
$o .= str_replace("\n", '/', wordwrap('A very long woooooooooooord.', 8, "\n", true)) . '|';
$o .= str_replace("\n", '/', wordwrap('A very long woooooooooooord.', 8, "\n", false)) . '|';
$o .= str_replace("\n", '/', wordwrap('a b c d e', 3, "\n", true)) . '|';
$o .= str_replace("\n", '/', wordwrap("foo\nbar baz qux", 5, "\n", true));
echo $o;
SRC, "s is a test|F|22|2|Uryyb Jbeyq!|Hello\\. \\(a\\+b\\)\\*\\?|2,1,n|abc|254|y|8|Hello,world,again|Hello,world,again|Hello world!|Hello <b>world</b>!|The quick brown/fox sat over/the lazy dog.|A very/long/wooooooo/ooooord.|A very/long/woooooooooooord.|a b/c d/e|foo/bar/baz/qux", 0],
    'math_base_funcs' => [<<<'SRC'
<?php
$o = decbin(5) . ',' . decoct(8) . ',' . dechex(255) . '|';
$o .= dechex(-1) . '|';
$b = decbin(-1);
$o .= strlen($b) . ',' . substr($b, 0, 1) . ',' . substr($b, -1) . '|';
$o .= decoct(-1) . '|';
$o .= hexdec('ff') . ',' . octdec('77') . ',' . bindec('101') . '|';
$o .= base_convert('ff', 16, 2) . ',' . base_convert('1010', 2, 10) . ',' . base_convert('z', 36, 10) . ',' . base_convert('zz', 36, 10) . '|';
$o .= base_convert('hello', 36, 10) . '|';
$o .= pow(2, 10) . ',' . pow(2, 0) . '|';
$o .= base_convert('12', 10, 2);
echo $o;
SRC, '101,10,ff|ffffffffffffffff|64,1,1|1777777777777777777777|255,63,5|11111111,10,35,1295|29234652|1024,1|1100', 0],
    'references' => [<<<'SRC'
<?php
$a = 1; $b = &$a; $b = 5; $o = $a . '|';
$c = &$a; $c = $c + 2; $o .= $a . ',' . $b . '|';
function inc(&$x, $d = 1) { $x = $x + $d; }
$n = 10; inc($n); inc($n, 5); $o .= $n . '|';
function swap(&$x, &$y) { $t = $x; $x = $y; $y = $t; }
$p = 1; $q = 2; swap($p, $q); $o .= $p . ',' . $q . '|';
$x = 1;
$f = function () use (&$x) { $x = $x * 3; return $x; };
$o .= $f() . ',' . $x . '|';
$g = function () use ($x) { return $x + 1; };
$o .= $g() . ',' . $x . '|';
$y = 2;
$h = function () use (&$x, &$y) { $x = $x + $y; $y = $y + 1; };
$h(); $h();
$o .= $x . ',' . $y . '|';
$i = 1; $j = &$i; $j++;
unset($i);
$o .= $j . '|';
$i = 5;
$o .= $i . ',' . $j . '|';
$k = 1; $m = &$k; $r = &$m; $r = 9;
$o .= $k . ',' . $m . ',' . $r . '|';
class Box { public $v = 0; public function set(&$z) { $z = $z + $this->v; $this->v = $this->v + 1; } public static function add(&$z) { $z = $z + 10; } }
$obj = new Box(); $obj->v = 100;
$t = 2; $obj->set($t); $o .= $t . ',' . $obj->v . '|';
Box::add($t); $o .= $t . '|';
$arr = [1,2,3];
foreach ($arr as &$v) { $v = $v * 2; }
unset($v);
function pushone(&$a) { $a[] = 9; }
pushone($arr);
$o .= implode(',', $arr);
echo $o;
SRC, '5|7,7|16|2,1|3,3|4,3|8,4|2|5,2|9,9,9|102,101|112|2,4,6,9', 0],
    'introspection' => [<<<'SRC'
<?php
interface Greeter { public function greet(); }
class Base { public $p = 1; public static $sp = 2; public function hi() { return 'hi'; } public static function st() { return 'st'; } }
class Child extends Base implements Greeter { public function greet() { return 'hello'; } public function who() { return get_class(); } }
function add($a, $b) { return $a + $b; }
$o = new Child();
$r = get_class($o) . '|' . get_parent_class($o) . '|' . get_parent_class('Child') . '|';
$r .= get_parent_class('Base') === false ? 'F|' : 'X|';
$r .= method_exists($o, 'greet') ? 'y' : 'n';
$r .= method_exists($o, 'nope') ? 'y' : 'n';
$r .= method_exists('Child', 'hi') ? 'y' : 'n';
$r .= '|';
$r .= property_exists($o, 'p') ? 'y' : 'n';
$r .= property_exists($o, 'sp') ? 'y' : 'n';
$r .= property_exists($o, 'z') ? 'y' : 'n';
$r .= '|';
$r .= is_a($o, 'Base') ? 'y' : 'n';
$r .= is_a($o, 'Greeter') ? 'y' : 'n';
$r .= is_a($o, 'Child') ? 'y' : 'n';
$r .= is_subclass_of($o, 'Base') ? 'y' : 'n';
$r .= is_subclass_of($o, 'Child') ? 'y' : 'n';
$r .= is_a('Child', 'Base') ? 'y' : 'n';
$r .= is_a('Child', 'Base', true) ? 'y' : 'n';
$r .= is_subclass_of('Child', 'Base', true) ? 'y' : 'n';
$r .= '|';
$r .= call_user_func('add', 2, 3);
$r .= ',';
$r .= call_user_func_array('add', [4, 5]);
$r .= ',';
$r .= call_user_func([new Child(), 'greet']);
$r .= ',';
$r .= call_user_func_array(['Base', 'st'], []);
$r .= ',';
$r .= call_user_func(function ($x) { return $x * 2; }, 21);
$r .= ',';
$fn = function ($s) { return $s . '!'; };
$r .= call_user_func($fn, 'yo');
$r .= ',';
$r .= $o->who();
echo $r;
SRC, 'Child|Base|Base|F|yny|yyn|yyyynnyy|5,9,hello,st,42,yo!,Child', 0],
    'stdlib_batch3' => [<<<'SRC'
<?php
function _flat($a) { $s = ''; foreach ($a as $k => $v) { if ($s !== '') $s .= ';'; $s .= $k . '=' . $v; } return $s; }
$o = substr_compare('abcdef', 'bcd', 1) . ',' . substr_compare('abcdef', 'bcd', 1, 3) . ',' . substr_compare('abcdef', 'bcd', 1, 4) . ',' . substr_compare('abcdef', 'BCD', 1, 3, true) . ',' . substr_compare('abc', 'abcdef', 0) . '|';
$o .= strrchr('abc/def/ghi', '/') . '|' . stristr('Hello World', 'world') . '|' . stristr('Hello World', 'wor', true) . '|' . strchr('abcabc', 'bc') . '|';
$a = ['a' => 1, 5 => 2, 'b' => 3, 9 => 4];
$r = array_splice($a, 1, 2, ['x', 'y']);
$o .= _flat($a) . '/' . _flat($r) . '|';
$b = [1, 2, 3, 4, 5];
$r = array_splice($b, -2, 1, ['z']);
$o .= implode(',', $b) . '/' . implode(',', $r) . '|';
$c = ['a' => 1, 'b' => 2, 'c' => 3];
$r = array_splice($c, 1, 2, 'XY');
$o .= _flat($c) . '/' . _flat($r) . '|';
$d = ['img12.png', 'img10.png', 'img2.png', 'img1.png'];
natsort($d); $o .= implode(',', $d) . '|';
$e = ['img12.png', 'IMG10.png', 'img2.png'];
natcasesort($e); $o .= implode(',', $e) . '|';
$f = ['b' => 3, 'a' => 1, 'c' => 2];
uasort($f, function ($x, $y) { return $x - $y; });
$o .= _flat($f) . '|';
$g = ['b' => 3, 'a' => 1, 'c' => 2];
uksort($g, function ($x, $y) { return $x > $y ? -1 : 1; });
$o .= _flat($g) . '|';
$o .= var_export([1, 'x' => [true, false, null], 2 => []], true) . '|';
$o .= var_export("it's", true) . '|';
echo $o;
SRC, "2,0,1,0,-3|/ghi|World|Hello |bcabc|a=1;0=x;1=y;2=4/0=2;b=3|1,2,3,z,5/4|a=1;0=XY/b=2;c=3|img1.png,img2.png,img10.png,img12.png|img2.png,IMG10.png,img12.png|a=1;c=2;b=3|c=2;b=3;a=1|array (\n  0 => 1,\n  'x' => \n  array (\n    0 => true,\n    1 => false,\n    2 => NULL,\n  ),\n  2 => \n  array (\n  ),\n)|'it\\'s'|", 0],
    'var_dump_format' => [<<<'SRC'
<?php
var_dump(1, 'hi', true, false, null);
var_dump(['a' => [1, 2], 'b' => ['k' => 'v']]);
SRC, "int(1)\nstring(2) \"hi\"\nbool(true)\nbool(false)\nNULL\narray(2) {\n  [\"a\"]=>\n  array(2) {\n    [0]=>\n    int(1)\n    [1]=>\n    int(2)\n  }\n  [\"b\"]=>\n  array(1) {\n    [\"k\"]=>\n    string(1) \"v\"\n  }\n}\n", 0],
    'json_codec' => [<<<'SRC'
<?php
function j($v, $f = 0) { return json_encode($v, $f); }
$o = '';
$o .= j(null) . '|' . j(true) . '|' . j(false) . '|' . j(-12) . '|' . j('a"b\\c/d') . '|';
$o .= j("a\tb\nc\x01") . '|';
$o .= j(['x' => 1, 'y' => [true, false, null], 3 => 'z']) . '|';
$o .= j([]) . '|' . j([1, 2, 3]) . '|' . j([0 => 'a', 1 => 'b']) . '|';
$o .= j('a/b', JSON_UNESCAPED_SLASHES) . '|' . j(['中', '😀']) . '|' . (j('中', JSON_UNESCAPED_UNICODE) === '"中"' ? 'U' : '-') . '|';
$o .= j([1, 2], JSON_FORCE_OBJECT) . '|';
$o .= j(['a' => 1, 'b' => [2, 3]], JSON_PRETTY_PRINT) . '|';
class JBase { public $base = 'b'; }
class JChild extends JBase { public $own = 'c'; public $num = 5; }
$obj = new JChild();
$o .= j($obj) . '|';
$vars = get_object_vars($obj);
$o .= implode(',', array_keys($vars)) . ':' . $vars['base'] . $vars['own'] . $vars['num'] . '|';
$d = json_decode('{"a":1,"b":[2,3],"c":{"d":"e"},"n":-7,"t":true,"f":false,"z":null}', true);
$o .= $d['a'] . ',' . $d['b'][1] . ',' . $d['c']['d'] . ',' . $d['n'] . ',' . ($d['t'] === true ? 'T' : '-') . ($d['f'] === false ? 'F' : '-') . ($d['z'] === null ? 'N' : '-') . '|';
$e = json_decode('"a\\"b\\\\c\\/d\\b\\f\\n\\r\\t\\u0041\\u4e2d\\ud83d\\ude00"', true);
$o .= strlen($e) . ':' . json_encode($e) . '|';
$o .= (json_decode('bad', true) === null ? 'N' : 'x') . (json_decode('{"a":}', true) === null ? 'N' : 'x') . (json_decode('[1,2', true) === null ? 'N' : 'x') . '|';
$o .= json_decode(' [ 1 , 2 , [ 3 ] ] ', true)[2][0] . '|' . json_decode('true', true) . '|' . json_decode('-9', true) . '|' . count(json_decode('{}', true)) . '|';
echo $o . "\n";
SRC, <<<'OUT'
null|true|false|-12|"a\"b\\c\/d"|"a\tb\nc\u0001"|{"x":1,"y":[true,false,null],"3":"z"}|[]|[1,2,3]|["a","b"]|"a/b"|["\u4e2d","\ud83d\ude00"]|U|{"0":1,"1":2}|{
    "a": 1,
    "b": [
        2,
        3
    ]
}|{"own":"c","num":5,"base":"b"}|own,num,base:bc5|1,3,e,-7,TFN|20:"a\"b\\c\/d\b\f\n\r\tA\u4e2d\ud83d\ude00"|NNN|3|1|-9|0|

OUT, 0],
    'encoding_entities_url' => [<<<'SRC'
<?php
$o = '';
foreach (['', 'a', 'ab', 'abc', 'abcd', 'Hello, World!'] as $s) {
    $b = base64_encode($s);
    $o .= $b . ':' . (base64_decode($b) === $s ? '1' : '0') . ';';
}
$o .= '|' . base64_decode("SGVs\nbG8=") . '|' . (base64_decode('@@@', true) === false ? 'F' : 'x') . '|' . base64_decode('@@@') . '|';
$o .= urlencode('a b~*./-_&=+') . '|' . rawurlencode('a b~*./-_&=+') . '|';
$o .= urldecode('a+b%20c%2f%zz%') . '|' . rawurldecode('a+b%20c%2f%zz%') . '|';
$o .= html_entity_decode('&amp;&lt;&gt;') . '|'; $nb = html_entity_decode('&nbsp;'); $o .= strlen($nb) . ':' . ord($nb[0]) . ',' . ord($nb[1]) . '|';
$o .= html_entity_decode('&quot;&#34;&#039;', ENT_COMPAT) . '|';
$o .= html_entity_decode('&quot;&#34;&#039;&apos;', ENT_QUOTES) . '|';
$o .= html_entity_decode('&#65;&#x42;') . '|'; $u = html_entity_decode('&#x4e2d;'); $o .= strlen($u) . ':' . ord($u[0]) . ',' . ord($u[2]) . '|';
echo $o . "\n";
SRC, <<<'OUT'
:1;YQ==:1;YWI=:1;YWJj:1;YWJjZA==:1;SGVsbG8sIFdvcmxkIQ==:1;|Hello|F||a+b%7E%2A.%2F-_%26%3D%2B|a%20b~%2A.%2F-_%26%3D%2B|a b c/%zz%|a+b c/%zz%|&<>|2:194,160|""&#039;|""'&apos;|AB|3:228,173|

OUT, 0],
    'string_utils_introspection' => [<<<'SRC'
<?php
$o = '';
$c = str_getcsv('');
$o .= ($c[0] === null ? 'N' : 'X') . ':' . count($c) . '|';
$c = str_getcsv('a,b,');
$o .= count($c) . ':' . $c[0] . ',' . $c[1] . ',' . ($c[2] === '' ? 'E' : 'X') . '|';
$c = str_getcsv('"a""b","c,d",e');
$o .= $c[0] . ',' . $c[1] . ',' . $c[2] . '|';
$c = str_getcsv("a;b;c", ';');
$o .= implode('|', $c) . '|';
$o .= levenshtein('', 'abc') . '|' . levenshtein('kitten', 'sitting') . '|' . levenshtein('abc', 'ac', 5, 5, 5) . '|';
$o .= preg_quote('a.b/c') . '|' . preg_quote('a.b/c', '/') . '|';
$f = function () {};
$o .= (($f instanceof Closure) ? 'C' : '-') . (class_exists('Closure') ? 'c' : '-') . (is_object($f) ? 'o' : '-') . (is_callable($f) ? 'k' : '-') . (get_class($f) === 'Closure' ? 'N' : '-') . count(get_object_vars($f)) . '|';
$classes = [new Exception('m'), new RuntimeException('r'), new LogicException('l'), new InvalidArgumentException('i'), new Error('e')];
foreach ($classes as $ex) {
    $o .= ($ex instanceof Throwable ? 'T' : '-') . ($ex instanceof Exception ? 'E' : '-') . $ex->getMessage() . ';';
}
echo $o . "\n";
SRC, "N:1|3:a,b,E|a\"b,c,d,e|a|b|c|3|3|5|a\\.b/c|a\\.b\\/c|CcokN0|TEm;TEr;TEl;TEi;T-e;\n", 0],
    'dynamic_names' => [<<<'SRC'
<?php
class P { public $x = 1; public $y = ''; function m(){return 'M';} static function s(){return 'S';} function add($a,$b){return $a+$b;} }
$p = new P();
$cls = 'P';
$q = new $cls();
$o = $q->m() . '|';
$o .= $cls::s() . '|';
$sm = 's';
$o .= P::$sm() . '|';
$m = 'm';
$o .= $p->$m() . '|';
$am = 'add';
$o .= $p->$am(2,3) . '|';
$prop = 'x';
$o .= $p->$prop . '|';
$p->$prop = 9;
$o .= $p->x . '|';
$arr = ['x'];
$o .= $p->{$arr[0]} . '|';
$f = 'strlen';
$o .= $f('abcd') . '|';
function twice($v){return $v*2;}
$g = 'twice';
$o .= $g(21) . '|';
echo $o;
SRC, "M|S|S|M|5|1|9|9|4|42|", 0],
    'hash_serialize' => [<<<'SRC'
<?php
class Foo { public $a = 1; public $b = 'x'; }
$o = '';
$o .= crc32('abc') . '|' . crc32('Hello, World!') . '|' . crc32('') . '|';
$o .= serialize(42) . '|' . serialize('ab') . '|' . serialize([1,2]) . '|';
$o .= serialize(new Foo()) . '|';
$v = [1, 'x' => 'y', 3 => [true, null, -7]];
$ser = serialize($v);
$d = unserialize($ser);
$o .= $d[0] . ',' . $d['x'] . ',' . (($d[3][0] === true) ? 'T' : 'F') . ',' . (($d[3][1] === null) ? 'N' : 'X') . ',' . $d[3][2] . '|';
$o .= unserialize('i:-42;') . '|' . (unserialize('b:1;') === true ? 'T' : 'F') . '|';
$o .= unserialize('s:5:"a;b:c";') . '|';
$o .= serialize('a;b:c') . '|';
echo $o;
SRC, '891568578|3964322768|0|i:42;|s:2:"ab";|a:2:{i:0;i:1;i:1;i:2;}|O:3:"Foo":2:{s:1:"a";i:1;s:1:"b";s:1:"x";}|1,y,T,N,-7|-42|T|a;b:c|s:5:"a;b:c";|', 0],
    'bigint_tostring' => [<<<'SRC'
<?php
$s = '' . 9;
$s .= '|' . 12345;
$s .= '|' . 9999999;
$s .= '|' . 99999999;
$s .= '|' . 891568578;
$s .= '|' . 3964322768;
$s .= '|' . -42;
$s .= '|' . -99999999;
echo $s;
SRC, '9|12345|9999999|99999999|891568578|3964322768|-42|-99999999', 0],
    'ctype' => [<<<'SRC'
<?php
function b($v){ return $v ? '1' : '0'; }
$s1='123'; $s2='abc'; $s3='a1B2'; $s4='  '; $s5=''; $s6="\t\n"; $s7='!@#'; $s8='ff09';
$o = '';
$o .= b(ctype_digit($s1)).b(ctype_digit($s2)).b(ctype_digit($s5)).b(ctype_digit(49)).b(ctype_digit(48)).'|';
$o .= b(ctype_alpha($s2)).b(ctype_alpha($s1)).b(ctype_alpha($s3)).b(ctype_alpha($s5)).'|';
$o .= b(ctype_alnum($s3)).b(ctype_alnum($s7)).b(ctype_alnum($s5)).'|';
$o .= b(ctype_space($s4)).b(ctype_space($s6)).b(ctype_space($s2)).b(ctype_space($s5)).'|';
$o .= b(ctype_xdigit($s8)).b(ctype_xdigit($s3)).b(ctype_xdigit($s5)).'|';
$o .= b(ctype_lower('abc')).b(ctype_lower('aBc')).b(ctype_lower($s5)).'|';
$o .= b(ctype_upper('ABC')).b(ctype_upper('AbC')).b(ctype_upper($s5)).'|';
$o .= b(ctype_punct($s7)).b(ctype_punct($s2)).b(ctype_punct($s5)).'';
echo $o;
SRC, '10011|1000|100|1100|110|100|100|100', 0],
    'looseeq' => [<<<'SRC'
<?php
function b($v){ return $v ? '1' : '0'; }
$o = '';
$o .= b(4==4).b(4!=5).b('abc'=='abd').b(0=='abc').b(1=='1').b(0=='');
$o .= b(null=='').b(null=='0').b('0'==false).b(false=='0').b(true=='abc').b(true=='0');
$o .= b(false==0).b(null==0).b(null==false).b(null==true).b([]==false).b([1]==true);
$o .= b([]==null).b('abc'=='0').b(1=='1abc').b('1abc'==1).b(12=='12x').b(0==null);
$o .= b(-1=='-1').b('0.0'==0).b(''==false).b(''==null).b('abc'==true).b('1'==true);
$o .= b('2'==true).b('0'==null);
echo $o;
SRC, '11011110111011101110111111111110', 0],
    'bytes_codec' => [<<<'SRC'
<?php
function h($v){ return bin2hex($v); }
function bb($v){ return is_bool($v) ? ($v?'T':'F') : h($v); }
$o = '';
$o .= h(bin2hex('')) . '|' . h(bin2hex('abc')) . '|' . h(bin2hex("\x00\x1f\xff")) . '|';
$o .= bb(hex2bin('616263')) . '|' . bb(hex2bin('ABCDEF')) . '|' . bb(hex2bin('abc')) . '|' . bb(hex2bin('zz')) . '|' . bb(hex2bin('6g')) . '|' . bb(hex2bin('')) . '|';
$o .= h(addcslashes("a\nb", "\n")) . '|' . h(addcslashes("a\tb", "\t")) . '|' . h(addcslashes("a\x1bb", "\x1b")) . '|' . h(addcslashes("a\xffb", "\xff")) . '|';
$o .= h(addcslashes('a"b', '"')) . '|' . h(addcslashes('a\\b', '\\')) . '|' . h(addcslashes('a b', ' ')) . '|' . h(addcslashes('xABCz', 'A..C')) . '|';
$o .= h(addcslashes('a09b', '0..9')) . '|' . h(addcslashes('a.bcd', '.b..c')) . '|' . h(addcslashes('abc', '')) . '|';
$o .= h(stripcslashes('\n\r\t\v\f\a\b\e')) . '|' . h(stripcslashes('\\\\\$"\\\'')) . '|';
$o .= h(stripcslashes('\7')) . '|' . h(stripcslashes('\12')) . '|' . h(stripcslashes('\101')) . '|' . h(stripcslashes('\1011')) . '|';
$o .= h(stripcslashes('\x4')) . '|' . h(stripcslashes('\x41')) . '|' . h(stripcslashes('\x411')) . '|' . h(stripcslashes('\xZZ')) . '|' . h(stripcslashes('abc\\')) . '|';
echo $o;
SRC, '|363136323633|303031666666|616263|abcdef|F|F|F||615c6e62|615c7462|615c30333362|615c33373762|615c2262|615c5c62|615c2062|785c415c425c437a|615c305c3962|615c2e5c625c6364|616263|0a0d090b0c070865|5c242227|07|0a|41|4131|04|41|4131|785a5a|6162635c|', 0],
    'soundex' => [<<<'SRC'
<?php
function enc($v){ if($v===false) return "F;"; return "s".$v.";"; }
$o = '';
$o .= enc(soundex('Euler'));
$o .= enc(soundex('Ellery'));
$o .= enc(soundex('Gauss'));
$o .= enc(soundex('Hilbert'));
$o .= enc(soundex('Knuth'));
$o .= enc(soundex('Lloyd'));
$o .= enc(soundex('Lukasiewicz'));
$o .= enc(soundex(''));
$o .= enc(soundex('ashcraft'));
$o .= enc(soundex('Tymczak'));
$o .= enc(soundex('Pfister'));
$o .= enc(soundex('Honeyman'));
$o .= enc(soundex('a'));
$o .= enc(soundex('123'));
$o .= enc(soundex('-abc'));
$o .= enc(soundex('a1'));
$o .= enc(soundex('1a'));
$o .= enc(soundex('van der Berg'));
$o .= enc(soundex(' Pfister'));
$o .= enc(soundex('Pfister '));
$o .= enc(soundex('ASHCRAFT'));
$o .= enc(soundex('bb'));
$o .= enc(soundex('bfp'));
$o .= enc(soundex('bpf'));
echo $o;
SRC, 'sE460;sE460;sG200;sH416;sK530;sL300;sL222;F;sA226;sT522;sP236;sH555;sA000;s0000;sA120;sA000;sA000;sV536;sP236;sP236;sA226;sB000;sB000;sB000;', 0],
    'checkdate' => [<<<'SRC'
<?php
function b($v){ return $v ? '1' : '0'; }
$o = '';
$o .= b(checkdate(2,29,2000)).b(checkdate(2,29,1900)).b(checkdate(2,29,2004)).b(checkdate(2,29,2100)).b(checkdate(2,28,2001));
$o .= b(checkdate(1,1,1)).b(checkdate(12,31,32767)).b(checkdate(12,31,32768)).b(checkdate(0,1,2000)).b(checkdate(13,1,2000));
$o .= b(checkdate(1,0,2000)).b(checkdate(1,32,2000)).b(checkdate(4,31,2000)).b(checkdate(6,30,2000)).b(checkdate(6,31,2000));
$o .= b(checkdate(-1,1,2000)).b(checkdate(1,-1,2000)).b(checkdate(1,1,-1));
echo $o;
SRC, '101011100000010000', 0],
    'fileio' => [<<<'SRC'
<?php
function b($v){ return $v ? 'T' : 'F'; }
$p = 'tests/_selftest_fio.bin';
$data = 'AotNativeFileIO-12345';
$n = file_put_contents($p, $data);
$back = file_get_contents($p);
$len = strlen($back);
$e = file_exists($p);
$f = is_file($p);
$z = filesize($p);
$missing = file_exists('tests/__never_exists_aot__.bin');
$be = b($e); $bf = b($f); $bm = b($missing);
$o = '';
$o .= 'W:' . $n . ';';
$o .= 'L:' . $len . ';';
$o .= 'S:' . $back . ';';
$o .= 'E:' . $be . ';';
$o .= 'F:' . $bf . ';';
$o .= 'Z:' . $z . ';';
$o .= 'M:' . $bm . ';';
echo $o;
SRC, 'W:21;L:21;S:AotNativeFileIO-12345;E:T;F:T;Z:21;M:F;', 0],
    'argv' => [<<<'SRC'
<?php
function b($v){ return $v ? 'T' : 'F'; }
$a = argv();
$o = '';
$o .= 'N0:' . b(count($a) >= 1) . ';';
$o .= 'S0:' . b(strlen($a[0]) > 0) . ';';
echo $o;
SRC, 'N0:T;S0:T;', 0],
    'array_pointer' => [<<<'SRC'
<?php
$a = [10, 20, 30];
$o = '';
$o .= 'C:' . current($a) . ';';
$o .= 'K:' . key($a) . ';';
$o .= 'N:' . next($a) . ';';
$o .= 'N:' . next($a) . ';';
$o .= 'P:' . prev($a) . ';';
$o .= 'R:' . reset($a) . ';';
echo $o;
SRC, 'C:10;K:0;N:20;N:30;P:20;R:10;', 0],
    'nested_array_autovivify' => [<<<'SRC'
<?php
$d = [];
$k = 'kernel32.dll';
$d[$k][] = 'a';
$d[$k][] = 'b';
echo 'N:' . count($d) . ';';
echo 'S:' . count($d[$k]) . ';';
echo 'V:' . $d[$k][0] . $d[$k][1] . ';';
SRC, 'N:1;S:2;V:ab;', 0],
    'comment_tokens' => [<<<'SRC'
<?php
$t = token_get_all("<?php\n// a\n// b\necho 1;");
$n = 0;
foreach ($t as $x) { if (!is_string($x)) $n = $n + 1; }
echo 'T:' . $n . ';';
SRC, 'T:8;', 0],
    'cast_tokens' => [<<<'SRC'
<?php
$t = token_get_all("<?php \$x=(int)\$y; \$z=(bool)\$w; \$a=(string)\$b; \$c=(array)\$d;");
$o = '';
foreach ($t as $x) { if (!is_string($x) && ($x[0] === 296 || $x[0] === 301 || $x[0] === 298 || $x[0] === 299)) $o = $o . $x[0] . ','; }
echo $o;
SRC, '296,301,298,299,', 0],
    'complex_interp_tokens' => [<<<'SRC'
<?php
$t = token_get_all('<?php echo "{$o->getType()}";');
$o = '';
foreach ($t as $x) { if (!is_string($x) && ($x[0] === 369 || $x[0] === 311)) $o = $o . $x[0] . ','; }
echo $o;
SRC, '369,311,', 0],
    'bare_dollar_interp_tokens' => [<<<'SRC'
<?php
$t = token_get_all('<?php $a = "cost: $5 and \'$\' ok"; echo 1;');
$ces = 0;
foreach ($t as $x) {
    if (!is_string($x) && $x[0] === 315) $ces = $ces + 1;
}
echo 'C:' . $ces . ';';
SRC, 'C:1;', 0],
    'nowdoc_end_label_tokens' => [<<<'SRC'
<?php
$t = token_get_all("<?php \$x = <<<'PHP'\nhello\nPHP;\necho 1;");
$out = '';
foreach ($t as $x) {
    if (!is_string($x) && $x[0] === T_END_HEREDOC) $out = $out . 'END:' . $x[1] . ';';
}
echo $out;
SRC, 'END:PHP;', 0],
    'long_nowdoc_token_ids_and_body' => [<<<'SRC'
<?php
$unit = 'literal $value \\\\path' . "\n" . 'second line' . "\n";
$body = str_repeat($unit, 1400) . 'final line';
$code = "<?php \$value = <<<'AOT_LONG'\n" . $body . "\nAOT_LONG;";
$t = token_get_all($code);
$start = null;
$bodyToken = null;
$end = null;
$startIndex = -1;
$bodyIndex = -1;
$endIndex = -1;
foreach ($t as $i => $x) {
    if (is_string($x)) continue;
    if ($x[0] === T_START_HEREDOC) { $start = $x; $startIndex = $i; }
    elseif ($x[0] === T_ENCAPSED_AND_WHITESPACE) { $bodyToken = $x; $bodyIndex = $i; }
    elseif ($x[0] === T_END_HEREDOC) { $end = $x; $endIndex = $i; }
}
echo 'S:' . (($start !== null && strpos($start[1], 'AOT_LONG') !== false) ? 'T' : 'F') . ';';
echo 'O:' . (($startIndex >= 0 && $startIndex < $bodyIndex && $bodyIndex < $endIndex) ? 'T' : 'F') . ';';
echo 'B:' . (($bodyToken !== null && $bodyToken[1] === $body . "\n") ? 'T' : 'F') . ';';
echo 'L:' . (($bodyToken !== null) ? strlen($bodyToken[1]) : 0) . ';';
echo 'E:' . (($end !== null && $end[1] === 'AOT_LONG') ? 'T' : 'F') . ';';
$heredocBody = str_repeat('plain heredoc content' . "\n", 1600) . 'last line';
$heredocCode = "<?php \$value = <<<AOT_HEREDOC\n" . $heredocBody . "\nAOT_HEREDOC;";
$heredocTokens = token_get_all($heredocCode);
$heredocParts = [];
foreach ($heredocTokens as $x) {
    if (!is_string($x) && ($x[0] === T_START_HEREDOC || $x[0] === T_ENCAPSED_AND_WHITESPACE || $x[0] === T_END_HEREDOC)) {
        $heredocParts[] = $x;
    }
}
echo 'H:' . ((count($heredocParts) === 3
    && $heredocParts[0][0] === T_START_HEREDOC
    && $heredocParts[1][0] === T_ENCAPSED_AND_WHITESPACE
    && $heredocParts[1][1] === $heredocBody . "\n"
    && $heredocParts[2][0] === T_END_HEREDOC
    && $heredocParts[2][1] === 'AOT_HEREDOC') ? 'T' : 'F') . ';';
SRC, 'S:T;O:T;B:T;L:47611;E:T;H:T;', 0],
    'stack_align' => [<<<'SRC'
<?php
$p = 'tests/_selftest_align.bin';
$n = file_put_contents($p, 'XY');
$o = '';
$o .= 'A:' . (file_exists($p) ? 'T' : 'F') . ';';
$v = 1 + (file_exists($p) ? 10 : 20);
$o .= 'B:' . $v . ';';
echo $o;
SRC, 'A:T;B:11;', 0],
    'dyn_prop' => [<<<'SRC'
<?php
class Base { public $x = 10; public $y = 20; }
class Child extends Base { public $z = 30; public $x = 99; }
function pick($o, $n) { return $o->$n; }
function zn($o) { return $o->z; }
$c = new Child();
$b = new Base();
echo 'A:' . pick($c, 'x') . ';';
echo 'B:' . pick($c, 'y') . ';';
echo 'C:' . pick($c, 'z') . ';';
echo 'D:' . zn($c) . ';';
echo 'E:' . pick($b, 'x') . ';';
echo 'F:' . pick($b, 'y') . ';';
$v = pick($c, 'nope');
echo 'G:' . ($v === null ? 'T' : 'F') . ';';
SRC, 'A:99;B:20;C:30;D:30;E:10;F:20;G:T;', 0],
    'dyn_prop_set' => [<<<'SRC'
<?php
class Base2 { public $x = 10; public $y = 20; }
class Child2 extends Base2 { public $x = 99; public $z = 30; }
function setx($o, $v) { $o->x = $v; return $o->x; }
function setdyn($o, $n, $v) { $o->$n = $v; return $o->$n; }
function addx($o, $v) { $o->x += $v; return $o->x; }
$c = new Child2();
$b = new Base2();
echo 'A:' . setx($c, 7) . ';';
echo 'B:' . setx($b, 8) . ';';
echo 'C:' . setdyn($c, 'y', 55) . ';';
echo 'D:' . setdyn($c, 'z', 66) . ';';
echo 'E:' . $c->x . ';';
echo 'F:' . $b->x . ';';
echo 'G:' . addx($c, 5) . ';';
echo 'H:' . setdyn($b, 'y', 77) . ';';
SRC, 'A:7;B:8;C:55;D:66;E:7;F:8;G:12;H:77;', 0],
    'pack_assert' => [<<<'SRC'
<?php
$o = '';
$o .= 'A:' . bin2hex(pack('q', 1)) . ';';
$o .= 'B:' . bin2hex(pack('v', 0x1234)) . ';';
$o .= 'C:' . bin2hex(pack('V', 0x12345678)) . ';';
$o .= 'D:' . bin2hex(pack('C', 65)) . ';';
$o .= 'E:' . bin2hex(pack('q2', 1, 2)) . ';';
$o .= 'F:' . (assert(true) ? 'T' : 'F') . ';';
$o .= 'G:' . (is_finite(5) ? 'T' : 'F') . ';';
$o .= 'H:' . json_last_error() . ';';
$o .= 'I:' . ini_get('x') . ';';
echo $o;
SRC, 'A:0100000000000000;B:3412;C:78563412;D:41;E:01000000000000000200000000000000;F:T;G:T;H:0;I:;', 0],
    'path_regex' => [<<<'SRC'
<?php
$o = '';
$cwd = getcwd();
$o .= 'C:' . ($cwd !== false && strlen($cwd) > 0 ? 'T' : 'F') . ';';
$o .= 'R:' . (realpath('tests/_probe2.php') !== false ? 'T' : 'F') . ';';
$o .= 'P:' . (preg_replace('/[^A-Za-z0-9_]/', '_', 'a-b c') === 'a_b_c' ? 'T' : 'F') . ';';
$o .= 'A:' . (preg_match('/^(?:[A-Za-z]:[\\\\\/]|[\\\\\/])/', 'C:/x') === 1 ? 'T' : 'F') . ';';
echo $o;
SRC, 'C:T;R:T;P:T;A:T;', 0],
    'array_ptr' => [<<<'SRC'
<?php
$a = ['x', 'y', 'z'];
$o = '';
$o .= 'E:' . end($a) . ';';
$o .= 'C:' . current($a) . ';';
$o .= 'N:' . next($a) . ';';
$o .= 'K:' . key($a) . ';';
echo $o;
SRC, 'E:z;C:z;N:;K:;', 0],
    'tokenizer' => [<<<'SRC'
<?php
function toks($code) {
    $t = token_get_all($code);
    $o = '';
    for ($i = 0; $i < count($t); $i++) {
        $tok = $t[$i];
        if (is_array($tok)) { $o .= $tok[0] . ','; }
        else { $o .= 'c,'; }
    }
    return $o;
}
echo toks('<?php echo 1;'), '|';
echo toks('<?php $x = "hi";'), '|';
echo toks('<?php Foo\Bar::class;'), '|';
echo toks('<?php $this->new;'), '|';
echo toks('<?php $s = "a $b";'), '|';
echo toks('<?php // c
$x=1;');
SRC, '382,324,385,309,c,|382,312,385,c,385,315,c,|382,-1,390,364,c,|382,312,369,311,c,|382,312,385,c,385,c,314,312,c,c,|382,380,385,312,c,309,c,', 0],
    'concat_growth' => [<<<'SRC'
<?php
// Long `.=` accumulation must stay O(n): the old allocator made a fresh
// HeapAlloc copy on every append and exhausted the heap (~70k iterations).
$o = '';
for ($i = 0; $i < 72000; $i++) {
    $o .= '12345';
}
echo 'L:' . strlen($o) . ';';
// integer tokens + string coercion mixed, as in the tokenizer loop
$t = token_get_all('<?php echo 1; $x = 2;');
$s = '';
foreach ($t as $tok) {
    $s .= is_array($tok) ? $tok[0] : 'c';
}
echo 'S:' . $s . ';';
// self-append falls back to the copying path
$a = 'xy';
$a .= $a;
echo 'A:' . $a . ';';
SRC, 'L:360000;S:382324385309c385312385c385309c;A:xyxy;', 0],
    'lsb_new_static' => [<<<'SRC'
<?php
// Late static binding: `new static` inside a STATIC method must allocate the
// called (runtime) class, not the class that defined the method. This is what
// php-parser's Token::tokenize() relies on (it uses `new static` in a static
// method inherited from TokenPolyfill).
class LSBase {
    public $v;
    public static function make($v) { return new static($v); }
    public function __construct($v) { $this->v = $v; }
    public function kind() { return 'base'; }
}
class LSKid extends LSBase {
    public function kind() { return 'kid:' . $this->v; }
    public static function makeKid($v) { return new static($v); }
}
$a = LSKid::make(7);
echo 'C:' . get_class($a) . ';';
echo 'K:' . $a->kind() . ';';
$b = LSKid::makeKid(9);
echo 'C2:' . get_class($b) . ';K2:' . $b->kind() . ';';
SRC, 'C:LSKid;K:kid:7;C2:LSKid;K2:kid:9;', 0],

    'lsb_static_class' => [<<<'SRC'
<?php
// static::class in an inherited instance method must yield the runtime class,
// not the declaring class. php-parser's createTokenMap() relies on this to
// build "static::class . '::' . $name" strings for class constants.
class LSBase2 {
    public function who() { return static::class; }
    public function qual($n) { return static::class . '::' . $n; }
}
class LSKid2 extends LSBase2 {}
$o = new LSKid2();
echo 'W:' . $o->who() . ';';
echo 'Q:' . $o->qual('K') . ';';
$b = new LSBase2();
echo 'W2:' . $b->who() . ';';
SRC, 'W:LSKid2;Q:LSKid2::K;W2:LSBase2;', 0],

    'instanceof_scalars' => [<<<'SRC'
<?php
// instanceof against a non-object value must be false, not segfault.
// php-parser's checkParam() does `$node->type instanceof Identifier` on
// null/int/string/null type nodes; the old guard only excluded tagged ints,
// so NULL_/FALSE_/string/array were dereferenced at [value+8].
class Marker {}
$v = null;      echo 'a:' . ($v instanceof Marker ? 'Y' : 'N') . ';';
$v = 42;        echo 'b:' . ($v instanceof Marker ? 'Y' : 'N') . ';';
$v = 'int';     echo 'c:' . ($v instanceof Marker ? 'Y' : 'N') . ';';
$v = [1, 2];    echo 'd:' . ($v instanceof Marker ? 'Y' : 'N') . ';';
$v = true;      echo 'e:' . ($v instanceof Marker ? 'Y' : 'N') . ';';
$v = new Marker(); echo 'f:' . ($v instanceof Marker ? 'Y' : 'N') . ';';
SRC, 'a:N;b:N;c:N;d:N;e:N;f:Y;', 0],

    'array_union' => [<<<'SRC'
<?php
// PHP `+` on arrays is a union: left keys win, right-only keys are added.
$a = [1, 'k' => 'A'];
$b = [9, 'k' => 'B', 'r' => 'R', 5 => 'F'];
$c = $a + $b;
$a += $b;
echo $c[0].$c['k'].$c['r'].$c[5].'|'.$a[0].$a['k'].$a['r'].$a[5];
SRC, '1ARF|1ARF', 0],

    'iface_instanceof' => [<<<'SRC'
<?php
// Interface instanceof must include implementing classes in descendantIds.
interface Shape { public function area(): int; }
class Sq implements Shape { public function area(): int { return 4; } }
class Other {}
$a = new Sq(); $b = new Other();
echo ($a instanceof Shape ? 'Y' : 'N'), ($b instanceof Shape ? 'Y' : 'N'), ';';
SRC, 'YN;', 0],

    'foreach_ref_property_writeback' => [<<<'SRC'
<?php
// foreach over an object property / array element by reference must persist.
class Box { public $items = ['a' => 0, 'b' => 0]; }
$o = new Box();
foreach ($o->items as $k => &$v) { $v = $k . '!'; }
unset($v);
echo $o->items['a'], ',', $o->items['b'], ';';
$arr = ['x' => ['n' => 1]];
foreach ($arr['x'] as $k => &$w) { $w = $w + 10; }
unset($w);
echo $arr['x']['n'], ';';
SRC, 'a!,b!;11;', 0],

    'nextkey_edge_cases' => [<<<'SRC'
<?php
// Negative integer keys must not move nextKey; array_pop/unset semantics.
$g = []; $g[-5] = 'm'; $g[] = 'n';
echo implode(',', array_keys($g)), '|', implode(',', $g), ';';
$a = [1, 2, 3]; array_pop($a); $a[] = 9;
echo implode(',', array_keys($a)), '|', implode(',', $a), ';';
$b = []; $b[2] = 'x'; unset($b[2]); $b[] = 'y';
echo implode(',', array_keys($b)), ';';
SRC, '-5,0|m,n;0,1,2|1,2,9;3;', 0],

    'symbol_exists_leading_backslash' => [<<<'SRC'
<?php
// Fully-qualified names with a leading backslash must resolve for symbol introspection.
namespace Foo\Bar { class A {} interface I {} trait T {} enum E { case X; } function myfn() {} }
namespace {
echo class_exists('\Foo\Bar\A') ? '1' : '0';
echo class_exists('Foo\Bar\A') ? '1' : '0';
echo class_exists('\Foo\Bar\Z') ? '1' : '0';
echo interface_exists('\Foo\Bar\I') ? '1' : '0';
echo trait_exists('\Foo\Bar\T') ? '1' : '0';
echo enum_exists('\Foo\Bar\E') ? '1' : '0';
echo function_exists('\Foo\Bar\myfn') ? '1' : '0';
echo function_exists('\strlen') ? '1' : '0';
}
SRC, '11011111', 0],

    'array_reference_read_dereferences_box' =>
        ['<?php $value = "before"; $args = [&$value]; echo $args[0];', 'before', 0],
    'array_reference_write_updates_original_variable' =>
        ['<?php $value = "before"; $args = [&$value]; $args[0] = "changed"; echo $value;', 'changed', 0],
    'array_reference_write_survives_array_copy_on_write' =>
        ['<?php $value = "before"; $args = [&$value]; $copy = $args; $copy[0] = "changed"; echo $value . "|" . $args[0];', 'changed|changed', 0],

    'nested_write_through_array_reference_updates_original' =>
        ['<?php $value = ["k" => 1]; $args = [&$value]; $args[0]["k"] = 2; echo $value["k"] . "|" . $args[0]["k"];', '2|2', 0],
    'boxed_array_reference_detach_preserves_copy' =>
        ['<?php $value = ["k" => 1]; $other = $value; $args = [&$value]; $args[0]["k"] = 2; echo $value["k"] . "|" . $other["k"];', '2|1', 0],
    'nested_write_through_copied_array_reference_updates_original' =>
        ['<?php $value = ["k" => 1]; $args = [&$value]; $copy = $args; $copy[0]["k"] = 3; echo $value["k"] . "|" . $args[0]["k"] . "|" . $copy[0]["k"];', '3|3|3', 0],
    'array_reference_survives_unpack_array_extension' =>
        ['<?php $value = "before"; $args = [&$value]; $copy = [...$args]; $copy[0] = "changed"; echo $value . "|" . $args[0];', 'changed|changed', 0],
    'function_by_ref_argument_from_unpack_preserves_reference' =>
        ['<?php function unpackByRefTarget(&$value) { $value = "changed"; } $value = "before"; $args = [&$value]; unpackByRefTarget(...$args); echo $value;', 'changed', 0],

    'variadic_by_ref_parameter_preserves_unpacked_references' =>
        ['<?php function unpackByRefVariadic(&...$values) { $values[0] = "changed"; } $value = "before"; $args = [&$value]; unpackByRefVariadic(...$args); echo $value;', 'changed', 0],
    'function_by_ref_argument_from_unpack_wraps_value' =>
        ['<?php function unpackByRefValueTarget(&$value) { $value = "changed"; } $args = ["before"]; unpackByRefValueTarget(...$args); echo $args[0];', 'before', 0],
    'constructor_by_ref_argument_from_unpack_preserves_reference' =>
        ['<?php class UnpackByRefCtor { public $value; public function __construct(&$value) { $value = "changed"; $this->value = $value; } } $value = "before"; $args = [&$value]; $obj = new UnpackByRefCtor(...$args); echo $value . "|" . $obj->value;', 'changed|changed', 0],

    'instance_method_by_ref_argument_from_unpack_preserves_reference' =>
        ['<?php class UnpackByRefMethod { public function run(&$value) { $value = "changed"; } } $value = "before"; $args = [&$value]; (new UnpackByRefMethod())->run(...$args); echo $value;', 'changed', 0],
    'static_method_by_ref_argument_from_unpack_preserves_reference' =>
        ['<?php class UnpackByRefStatic { public static function run(&$value) { $value = "changed"; } } $value = "before"; $args = [&$value]; UnpackByRefStatic::run(...$args); echo $value;', 'changed', 0],

    // ---- reference-box lifecycle across assignment, destructuring and calls ----
    'reference_alias_unset_source_keeps_box_value_alive' =>
        ['<?php $a = 10; $b =& $a; unset($a); $b = 21; echo $b;', '21', 0],
    'reference_alias_rebind_does_not_mutate_old_alias' =>
        ['<?php $a = 1; $b =& $a; $c =& $a; $a = 2; $b = 3; $d = 9; $a =& $d; $a = 4; echo $b . "|" . $c . "|" . $d . "|" . $a;', '3|3|4|4', 0],
    'reference_box_in_nested_array_survives_outer_array_copy' =>
        ['<?php $v = 1; $a = ["n" => [&$v]]; $b = $a; $b["n"][0] = 7; echo $v . "|" . $a["n"][0] . "|" . $b["n"][0];', '7|7|7', 0],
    'reference_box_unset_bucket_keeps_variable_alias_alive' =>
        ['<?php $v = 1; $a = [&$v]; unset($a[0]); $v = 8; echo $v . "|" . count($a);', '8|0', 0],
    'reference_box_unset_array_keeps_exported_alias_alive' =>
        ['<?php $v = 1; $a = [&$v]; $b = $a; unset($a); $b[0] = 9; echo $v . "|" . $b[0];', '9|9', 0],
    'reference_box_repeated_byref_arguments_share_one_box' =>
        ['<?php function bumpBoth(&$a, &$b) { $a = 4; $b = 6; } $v = 1; bumpBoth($v, $v); echo $v;', '6', 0],
    'reference_box_byref_array_element_argument_writes_back' =>
        ['<?php function setElement(&$v) { $v = 12; } $a = ["n" => [1]]; setElement($a["n"][0]); echo $a["n"][0];', '12', 0],
    'reference_box_byref_nested_array_argument_preserves_sibling_cow' =>
        ['<?php function setNested(&$v) { $v = 12; } $a = ["n" => [1, 2]]; $b = $a; setNested($a["n"][0]); echo $a["n"][0] . "|" . $b["n"][0] . "|" . $a["n"][1];', '12|1|2', 0],
    'reference_box_copy_then_reassign_one_alias' =>
        ['<?php $v = 1; $a = [&$v]; $b = $a; $b[0] = 5; $c = 9; $v = 7; echo $a[0] . "|" . $b[0] . "|" . $v;', '7|7|7', 0],

    'reference_destructure_binds_sparse_key_bucket' =>
        ['<?php $src = ["x" => 10, 7 => 20]; ["x" => $a, 7 => &$b] = $src; $b = 31; echo $a . "|" . $src[7];', '10|31', 0],
    'reference_destructure_alias_survives_array_copy' =>
        ['<?php $src = [0 => 10, 1 => 20]; [$a, &$b] = $src; $copy = $src; $b = 41; echo $src[1] . "|" . $copy[1] . "|" . $b;', '41|41|41', 0],
    'reference_destructure_missing_key_does_not_alias_first_bucket' =>
        ['<?php $src = [5 => 10]; [0 => &$b] = $src; $b = 22; echo $src[5];', '10', 0],


    'reference_bind_array_element_to_variable' =>
        ['<?php $v = 3; $a = ["n" => [1]]; $a["n"][0] =& $v; $v = 8; echo $a["n"][0];', '8', 0],
    'reference_bind_array_element_keeps_old_array_copy_separate' =>
        ['<?php $v = 3; $a = [1]; $b = $a; $a[0] =& $v; $v = 8; echo $a[0] . "|" . $b[0];', '8|1', 0],


    'reference_bind_array_element_replaces_old_box_without_mutating_alias' =>
        ['<?php $old = 5; $new = 8; $a = [&$old]; $a[0] =& $new; $new = 9; echo $a[0] . "|" . $old;', '9|5', 0],
    'reference_bind_nested_array_element_updates_only_detached_path' =>
        ['<?php $v = 6; $a = ["n" => [1, 2]]; $b = $a; $a["n"][0] =& $v; $v = 12; echo $a["n"][0] . "|" . $b["n"][0] . "|" . $a["n"][1];', '12|1|2', 0],


    'reference_byref_argument_reuses_existing_array_box' =>
        ['<?php function setRef(&$x) { $x = 17; } $v = 2; $a = [&$v]; setRef($a[0]); echo $v . "|" . $a[0];', '17|17', 0],
    'reference_bind_array_element_to_array_element' =>
        ['<?php $a = [10, 20]; $a[0] =& $a[1]; $a[1] = 31; echo $a[0] . "|" . $a[1];', '31|31', 0],
    'reference_bind_array_elements_across_cow_arrays' =>
        ['<?php $a = [10, 20]; $b = $a; $a[0] =& $b[1]; $b[1] = 42; echo $a[0] . "|" . $a[1] . "|" . $b[1];', '42|20|42', 0],
    'reference_bind_missing_array_element_as_source' =>
        ['<?php $a = []; $b = [1]; $b[0] =& $a[4]; $b[0] = 9; echo $a[4] . "|" . $b[0];', '9|9', 0],
    'reference_bind_variable_to_array_element' =>
        ['<?php $a = [3]; $v =& $a[0]; $v = 8; echo $a[0] . "|" . $v;', '8|8', 0],
    'reference_bind_variable_to_array_element_keeps_cow_copy' =>
        ['<?php $a = [3]; $b = $a; $v =& $a[0]; $v = 8; echo $a[0] . "|" . $b[0];', '8|3', 0],
    'reference_bind_variable_to_missing_array_element' =>
        ['<?php $a = []; $v =& $a[2]; $v = 6; echo $a[2] . "|" . $v;', '6|6', 0],
    'reference_unset_array_bucket_keeps_external_alias' =>
        ['<?php $a = [1]; $v =& $a[0]; unset($a[0]); $v = 9; echo $v . "|" . count($a);', '9|0', 0],
    'reference_unset_array_bucket_then_reinsert_is_independent' =>
        ['<?php $a = [1]; $v =& $a[0]; unset($a[0]); $a[0] = 5; $v = 9; echo $a[0] . "|" . $v;', '5|9', 0],
    'reference_unset_bucket_cow_copy_retains_alias' =>
        ['<?php $a = [1]; $v =& $a[0]; $b = $a; unset($a[0]); $v = 9; echo count($a) . "|" . $b[0] . "|" . $v;', '0|9|9', 0],

    'reference_array_pop_keeps_external_alias_alive' =>
        ['<?php $a = [1]; $v =& $a[0]; $p = array_pop($a); $v = 9; echo $p . "|" . $v . "|" . count($a);', '1|9|0', 0],
    'reference_array_pop_then_append_is_independent' =>
        ['<?php $a = [1]; $v =& $a[0]; array_pop($a); $a[] = 5; $v = 9; echo $a[0] . "|" . $v;', '5|9', 0],
    'reference_nested_unset_keeps_alias_and_sibling' =>
        ['<?php $a = ["n" => [1, 2]]; $v =& $a["n"][0]; unset($a["n"][0]); $v = 9; echo $v . "|" . $a["n"][1] . "|" . count($a["n"]);', '9|2|1', 0],
    'reference_array_pop_cow_copy_preserves_other_bucket' =>
        ['<?php $a = [1]; $v =& $a[0]; $b = $a; $p = array_pop($a); $v = 9; echo $p . "|" . $b[0] . "|" . count($a);', '1|9|0', 0],
    'reference_array_shift_keeps_shifted_alias' =>
        ['<?php $a = [1, 2]; $v =& $a[1]; array_shift($a); $v = 9; echo $a[0] . "|" . $v;', '9|9', 0],
    'reference_array_shift_removed_alias_survives' =>
        ['<?php $a = [1, 2]; $v =& $a[0]; array_shift($a); $v = 9; echo $v . "|" . $a[0];', '9|2', 0],
    'reference_array_unshift_keeps_existing_alias' =>
        ['<?php $a = [1, 2]; $v =& $a[1]; array_unshift($a, 0); $v = 9; echo $a[2] . "|" . $v;', '9|9', 0],
    'reference_array_splice_removed_alias_survives' =>
        ['<?php $a = [1, 2, 3]; $v =& $a[1]; $removed = array_splice($a, 1, 1); $v = 9; echo $v . "|" . count($a) . "|" . $a[1];', '9|2|3', 0],
    'reference_array_splice_keeps_shifted_alias' =>
        ['<?php $a = [1, 2, 3]; $v =& $a[2]; array_splice($a, 0, 1); $v = 9; echo $a[1] . "|" . $v;', '9|9', 0],
    'reference_array_values_preserves_bucket_alias' =>
        ['<?php $a = [1, 2]; $v =& $a[0]; $b = array_values($a); $v = 9; echo $b[0] . "|" . $a[0];', '9|9', 0],
    'array_values_plain_bucket_remains_copy_on_write' =>
        ['<?php $a = [1, 2]; $b = array_values($a); $a[0] = 9; echo $b[0] . "|" . $a[0];', '1|9', 0],
    'reference_array_splice_preserves_unremoved_alias' =>
        ['<?php $a = [1, 2, 3]; $v =& $a[2]; array_splice($a, 0, 1); $v = 8; echo $a[1] . "|" . $v;', '8|8', 0],
    'reference_array_splice_preserves_replacement_alias' =>
        ['<?php $v = 4; $replacement = [&$v]; $a = [1, 2]; array_splice($a, 1, 1, $replacement); $v = 9; echo $a[1] . "|" . $v;', '9|9', 0],

    'reference_array_shift_cow_copy_preserves_alias' =>
        ['<?php $a = [1, 2]; $v =& $a[1]; $b = $a; array_shift($a); $v = 9; echo $a[0] . "|" . $b[1] . "|" . $v;', '9|9|9', 0],
    'reference_array_unshift_cow_copy_isolated_plain_values' =>
        ['<?php $a = [1, 2]; $b = $a; array_unshift($a, 0); $a[1] = 8; echo $b[0] . "|" . $a[1];', '1|8', 0],
    'array_splice_replacement_preserves_reference_alias' =>
        ['<?php $v = 10; $replacement = [&$v]; $a = [1, 2]; array_splice($a, 1, 1, $replacement); $v = 20; echo $a[1] . "|" . $v;', '20|20', 0],
    'array_splice_replacement_preserves_nested_reference_alias' =>
        ['<?php $v = 10; $replacement = ["x" => &$v]; $a = ["a" => 1, "b" => 2]; array_splice($a, 1, 1, $replacement); $v = 20; echo $a[0] . "|" . $v;', '20|20', 0],
    'array_splice_removed_result_preserves_reference_alias' =>
        ['<?php $v = 10; $a = [1, &$v, 3]; $removed = array_splice($a, 1, 1); $v = 20; echo $removed[0] . "|" . $v;', '20|20', 0],
    'array_splice_replacement_plain_values_remain_copy_on_write' =>
        ['<?php $replacement = [10]; $a = [1, 2]; array_splice($a, 1, 1, $replacement); $replacement[0] = 20; echo $a[1] . "|" . $replacement[0];', '10|20', 0],
    'array_splice_preserves_string_keys_and_renumbers_integer_keys' =>
        ['<?php $a = [5 => "a", "x" => "b", 9 => "c"]; array_splice($a, 1, 1, ["r" => "z"]); foreach ($a as $k => $v) echo (is_int($k) ? "i" : "s") . $k . "=" . $v . ";";', 'i0=a;i1=z;i2=c;', 0],
    'reference_array_splice_cow_preserves_surviving_alias' =>
        ['<?php $a = [1, 2, 3]; $v =& $a[2]; $b = $a; array_splice($a, 0, 1); $v = 9; echo $a[1] . "|" . $b[2] . "|" . $v;', '9|9|9', 0],
    'reference_array_shift_preserves_associative_alias' =>
        ['<?php $a = ["x" => 1, "y" => 2]; $v =& $a["y"]; array_shift($a); $v = 9; echo $a["y"] . "|" . $v;', '9|9', 0],
    'reference_array_slice_preserves_alias' =>
        ['<?php $a = [1, 2]; $v =& $a[1]; $b = array_slice($a, 1); $v = 9; echo $b[0] . "|" . $v;', '9|9', 0],
    'reference_array_reverse_preserves_alias' =>
        ['<?php $a = [1, 2]; $v =& $a[0]; $b = array_reverse($a); $v = 9; echo $b[1] . "|" . $v;', '9|9', 0],
    'array_slice_plain_values_remain_copy_on_write' =>
        ['<?php $a = [1, 2]; $b = array_slice($a, 0); $a[0] = 9; echo $b[0] . "|" . $a[0];', '1|9', 0],
    'array_slice_nested_values_remain_copy_on_write' =>
        ['<?php $a = [["x" => 1]]; $b = array_slice($a, 0); $a[0]["x"] = 9; echo $b[0]["x"] . "|" . $a[0]["x"];', '1|9', 0],
    'array_reverse_plain_values_remain_copy_on_write' =>
        ['<?php $a = [1, 2]; $b = array_reverse($a); $a[0] = 9; echo $b[1] . "|" . $a[0];', '1|9', 0],
    'array_slice_preserve_keys_keeps_reference_alias' =>
        ['<?php $a = ["x" => 1, "y" => 2]; $v =& $a["x"]; $b = array_slice($a, 0, null, true); $v = 9; echo $b["x"] . "|" . $v;', '9|9', 0],
    'array_reverse_preserve_keys_keeps_reference_alias' =>
        ['<?php $a = ["x" => 1, "y" => 2]; $v =& $a["x"]; $b = array_reverse($a, true); $v = 9; echo $b["x"] . "|" . $v;', '9|9', 0],
    'reference_array_merge_preserves_alias' =>
        ['<?php $a = [1, 2]; $v =& $a[1]; $b = array_merge($a); $v = 9; echo $b[1] . "|" . $v;', '9|9', 0],
    'reference_array_replace_preserves_alias' =>
        ['<?php $a = ["x" => 1]; $v =& $a["x"]; $b = array_replace($a, ["y" => 2]); $v = 9; echo $b["x"] . "|" . $v;', '9|9', 0],
    'reference_sort_preserves_moved_alias' =>
        ['<?php $a = [2, 1]; $v =& $a[0]; sort($a); $v = 9; echo $a[1] . "|" . $v;', '9|9', 0],

    'reference_array_filter_preserves_alias' =>
        ['<?php $a = ["keep" => 1, "drop" => 0]; $v =& $a["keep"]; $b = array_filter($a); $v = 9; echo $b["keep"] . "|" . $v;', '9|9', 0],
    'reference_array_chunk_preserves_alias' =>
        ['<?php $a = [1, 2]; $v =& $a[1]; $b = array_chunk($a, 1); $v = 9; echo $b[1][0] . "|" . $v;', '9|9', 0],
    'array_shift_returned_nested_value_is_copy_on_write' =>
        ['<?php $a = ["x" => [1], "y" => [2]]; $v = array_shift($a); $v[] = 9; echo count($a["y"]) . "|" . count($v);', '1|2', 0],
    'array_unshift_array_argument_is_copy_on_write' =>
        ['<?php $v = [1]; $a = [2]; array_unshift($a, $v); $v[] = 9; echo implode(",", $a[0]) . "|" . implode(",", $v);', '1|1,9', 0],
    'array_chunk_preserve_keys_plain_nested_values_are_copy_on_write' =>
        ['<?php $a = ["x" => [1], 4 => [2]]; $chunks = array_chunk($a, 1, true); $a["x"][] = 9; echo count($chunks[0]["x"]) . "|" . count($a["x"]);', '1|2', 0],
    'array_chunk_preserve_keys_keeps_string_key_reference_alias' =>
        ['<?php $a = ["x" => 1, "y" => 2]; $v =& $a["x"]; $chunks = array_chunk($a, 1, true); $v = 9; echo $chunks[0]["x"] . "|" . $v;', '9|9', 0],
    'object_alias_survives_owner_reassignment' =>
        ['<?php class OwnershipProbe { public $value = 1; } $a = new OwnershipProbe(); $b = $a; $c = $b; $a = new OwnershipProbe(); unset($b); $c->value = 9; echo $c->value . "|" . ($c === $a ? "T" : "F");', '9|F', 0],
    'object_array_bucket_replacement_preserves_external_alias' =>
        ['<?php class ArrayBucketObjectOwner { public $value = 1; } $object = new ArrayBucketObjectOwner(); $items = [$object]; $copy = $items; $alias = $items[0]; $items[0] = new ArrayBucketObjectOwner(); unset($copy); $alias->value = 9; echo $alias->value . "|" . $items[0]->value;', '9|1', 0],
    'object_owner_count_survives_array_cow_and_bucket_replacement' =>
        ['<?php class ObjectCowOwnerProbe { public $value = 1; } $object = new ObjectCowOwnerProbe(); $items = ["a" => $object, "b" => $object]; $copy = $items; $items["a"] = new ObjectCowOwnerProbe(); unset($object); $copy["a"]->value = 9; echo $copy["a"]->value . "|" . $copy["b"]->value . "|" . $items["a"]->value . "|" . $items["b"]->value;', '9|9|1|9', 0],
    'object_owner_count_survives_nested_array_cow_and_unset_order' =>
        ['<?php class ObjectNestedCowOwnerProbe { public $value = 1; } $object = new ObjectNestedCowOwnerProbe(); $items = ["node" => ["left" => $object, "right" => $object]]; $copy = $items; unset($items["node"]["left"]); unset($object); $copy["node"]["right"]->value = 7; echo $copy["node"]["left"]->value . "|" . $copy["node"]["right"]->value . "|" . $items["node"]["right"]->value;', '7|7|7', 0],
    'object_clone_invokes_clone_hook_once' =>
        ['<?php class CloneHookProbe { public $value = 1; public $calls = 0; public function __clone() { $this->calls++; $this->value = 7; } } $original = new CloneHookProbe(); $copy = clone $original; echo $original->value . "|" . $original->calls . "|" . $copy->value . "|" . $copy->calls;', '1|0|7|1', 0],
    'object_clone_inherited_clone_hook_dispatches' =>
        ['<?php class CloneHookBase { public $calls = 0; public function __clone() { $this->calls++; } } class CloneHookChild extends CloneHookBase { public $value = 3; } $original = new CloneHookChild(); $copy = clone $original; echo $original->calls . "|" . $copy->calls . "|" . $copy->value;', '0|1|3', 0],
    // Mutating an array property from __clone() must detach the cloned property's COW owner.
    'object_clone_hook_array_property_write_detaches_original' =>
        ['<?php class CloneHookArrayOwner { public $items = [1, 2]; public function __clone() { $this->items[] = 3; } } $original = new CloneHookArrayOwner(); $copy = clone $original; echo count($original->items) . "|" . count($copy->items) . "|" . $copy->items[2];', '2|3|3', 0],
    // Object handles retain identity across ordinary by-value parameter binding.
    'object_identity_survives_by_value_parameter_binding' =>
        ['<?php class ParamObjectOwner { public $value = 1; } function mutate_param_object($item) { $item->value = 7; } $object = new ParamObjectOwner(); mutate_param_object($object); echo $object->value;', '7', 0],
    // Returning an object and storing the result must preserve the same object identity.
    'object_identity_survives_function_return_and_assignment' =>
        ['<?php class ReturnObjectOwner { public $value = 2; } function return_object_owner($item) { return $item; } $object = new ReturnObjectOwner(); $returned = return_object_owner($object); $returned->value = 8; echo $object->value . "|" . ($object === $returned ? "T" : "F");', '8|T', 0],
    // By-value closure capture retains an object handle, not a deep object copy.
    'object_identity_survives_closure_capture' =>
        ['<?php class ClosureObjectOwner { public $value = 3; } $object = new ClosureObjectOwner(); $change = function () use ($object) { $object->value = 9; }; $change(); echo $object->value;', '9', 0],
    // Array COW duplicates buckets but preserves object identity in each bucket.
    'object_identity_survives_array_cow' =>
        ['<?php class ArrayObjectOwner { public $value = 4; } $object = new ArrayObjectOwner(); $left = [$object]; $right = $left; $right[] = new ArrayObjectOwner(); $left[0]->value = 6; echo $right[0]->value . "|" . count($left) . "|" . count($right);', '6|1|2', 0],
    'object_clone_keeps_nested_object_identity' =>
        ['<?php class CloneNestedLeaf { public $value = 1; } class CloneNestedHolder { public $leaf; } $holder = new CloneNestedHolder(); $holder->leaf = new CloneNestedLeaf(); $copy = clone $holder; $copy->leaf->value = 9; echo $holder->leaf->value . "|" . $copy->leaf->value . "|" . ($holder->leaf === $copy->leaf ? "T" : "F");', '9|9|T', 0],
    'object_clone_array_property_remains_copy_on_write' =>
        ['<?php class CloneArrayHolder { public $items = [1, 2]; } $holder = new CloneArrayHolder(); $copy = clone $holder; $copy->items[] = 3; echo count($holder->items) . "|" . count($copy->items);', '2|3', 0],
    'object_clone_and_original_owners_release_independently' =>
        ['<?php class ObjectCloneOwnerProbe { public $value = 1; } $original = new ObjectCloneOwnerProbe(); $alias = $original; $clone = clone $original; unset($original); $alias->value = 8; $clone->value = 9; unset($alias); echo $clone->value;', '9', 0],
    'object_nested_array_replacement_preserves_external_alias' =>
        ['<?php class NestedArrayObjectOwner { public $value = 1; } $object = new NestedArrayObjectOwner(); $items = ["node" => [$object]]; $alias = $items["node"][0]; $items["node"] = [new NestedArrayObjectOwner()]; $alias->value = 9; echo $alias->value . "|" . $items["node"][0]->value;', '9|1', 0],
    'dynamic_object_property_replacement_preserves_external_alias' =>
        ['<?php class DynamicObjectPropertyOwner { public $node; } class DynamicObjectPropertyLeaf { public $value = 1; } function replaceDynamicObjectNode($holder, $value) { $holder->node = $value; } $holder = new DynamicObjectPropertyOwner(); $old = new DynamicObjectPropertyLeaf(); $holder->node = $old; $alias = $holder->node; replaceDynamicObjectNode($holder, new DynamicObjectPropertyLeaf()); $alias->value = 9; echo $alias->value . "|" . $holder->node->value;', '9|1', 0],
    'array_merge_string_key_replacement_preserves_reference_alias' =>
        ['<?php $v = 1; $a = ["x" => 0]; $b = ["x" => &$v]; $merged = array_merge($a, $b); $v = 9; echo $merged["x"] . "|" . $v;', '9|9', 0],
    'array_merge_string_key_reference_is_preserved' =>
        ['<?php $v = 1; $a = ["x" => &$v]; $merged = array_merge($a); $v = 9; echo $merged["x"] . "|" . $v;', '9|9', 0],
    'reference_array_pad_preserves_alias_when_padding_right' =>
        ['<?php $a = [1, 2]; $v =& $a[1]; $b = array_pad($a, 4, 0); $v = 9; echo $b[1] . "|" . $v;', '9|9', 0],
    'reference_array_pad_preserves_alias_when_padding_left' =>
        ['<?php $a = [1, 2]; $v =& $a[0]; $b = array_pad($a, -4, 0); $v = 9; echo $b[2] . "|" . $v;', '9|9', 0],
    'array_pad_plain_values_remain_copy_on_write' =>
        ['<?php $a = [1, 2]; $b = array_pad($a, 4, 0); $a[0] = 9; echo $b[0] . "|" . $a[0] . "|" . $b[2];', '1|9|0', 0],
    'array_pad_preserves_string_keys' =>
        ['<?php $a = ["name" => 1, 5 => 2]; $b = array_pad($a, 4, 0); echo $b["name"] . "|" . $b[0] . "|" . $b[1] . "|" . $b[2];', '1|2|0|0', 0],
    'array_pad_left_preserves_string_keys' =>
        ['<?php $a = ["name" => 1, 5 => 2]; $b = array_pad($a, -4, 0); echo $b[0] . "|" . $b[1] . "|" . $b["name"] . "|" . $b[2];', '0|0|1|2', 0],
    'array_pad_without_padding_preserves_reference_alias' =>
        ['<?php $v = 1; $a = ["x" => &$v]; $b = array_pad($a, 1, 0); $v = 9; echo $b["x"] . "|" . $v;', '9|9', 0],
    'reference_array_combine_preserves_value_alias' =>
        ['<?php $v = 2; $values = [&$v]; $a = array_combine(["x"], $values); $v = 9; echo $a["x"] . "|" . $v;', '9|9', 0],
    'reference_array_unique_preserves_kept_alias' =>
        ['<?php $a = [1, 2]; $v =& $a[1]; $b = array_unique($a); $v = 9; echo $b[1] . "|" . $v;', '9|9', 0],

    'reference_array_diff_preserves_retained_alias' =>
        ['<?php $v = 2; $a = ["x" => &$v, "y" => 3]; $b = array_diff($a, [3]); $v = 9; echo $b["x"] . "|" . $v;', '9|9', 0],
    'reference_array_intersect_preserves_retained_alias' =>
        ['<?php $v = 2; $a = ["x" => &$v, "y" => 3]; $b = array_intersect($a, [2]); $v = 9; echo $b["x"] . "|" . $v;', '9|9', 0],
    'reference_array_diff_key_preserves_retained_alias' =>
        ['<?php $v = 2; $a = ["x" => &$v, "y" => 3]; $b = array_diff_key($a, ["y" => 1]); $v = 9; echo $b["x"] . "|" . $v;', '9|9', 0],
    'reference_array_intersect_key_preserves_retained_alias' =>
        ['<?php $v = 2; $a = ["x" => &$v, "y" => 3]; $b = array_intersect_key($a, ["x" => 1]); $v = 9; echo $b["x"] . "|" . $v;', '9|9', 0],

    'reference_array_diff_assoc_preserves_retained_alias' =>
        ['<?php $v = 2; $a = ["x" => &$v, "y" => 3]; $b = array_diff_assoc($a, ["y" => 3]); $v = 9; echo $b["x"] . "|" . $v;', '9|9', 0],
    'reference_array_intersect_assoc_preserves_retained_alias' =>
        ['<?php $v = 2; $a = ["x" => &$v, "y" => 3]; $b = array_intersect_assoc($a, ["x" => 2]); $v = 9; echo $b["x"] . "|" . $v;', '9|9', 0],
    'reference_array_change_key_case_preserves_alias' =>
        ['<?php $v = 2; $a = ["X" => &$v]; $b = array_change_key_case($a); $v = 9; echo $b["x"] . "|" . $v;', '9|9', 0],
    'reference_array_change_key_case_collision_does_not_write_through_alias' =>
        ['<?php $v = 1; $a = ["Foo" => &$v, "FOO" => 2]; $b = array_change_key_case($a); echo $b["foo"] . "|"; $v = 9; echo $b["foo"] . "|" . $v;', '2|2|9', 0],
    'reference_array_change_key_case_collision_keeps_last_alias' =>
        ['<?php $v = 1; $a = ["Foo" => 2, "FOO" => &$v]; $b = array_change_key_case($a); $v = 9; echo $b["foo"] . "|" . $v;', '9|9', 0],
    'reference_array_change_key_case_collision_discards_earlier_alias' =>
        ['<?php $v = 1; $w = 2; $a = ["Foo" => &$v, "FOO" => &$w]; $b = array_change_key_case($a); $v = 9; $w = 8; echo $b["foo"] . "|" . $v . "|" . $w;', '8|9|8', 0],
    'reference_array_change_key_case_collision_result_cow_isolated' =>
        ['<?php $v = 1; $a = ["Foo" => &$v, "FOO" => 2]; $b = array_change_key_case($a); $c = $b; $c["foo"] = 7; echo $b["foo"] . "|" . $c["foo"] . "|" . $v;', '2|7|1', 0],

    'stdlib_reachability_keeps_transitive_dependencies' =>
        ['<?php echo str_replace("A", "B", strtoupper("a"));', 'B', 0],
    'stdlib_reachability_keeps_string_callbacks' =>
        ['<?php echo call_user_func("strtolower", "ABC");', 'abc', 0],

    'reference_array_merge_recursive_preserves_nonconflicting_alias' =>
        ['<?php $v = 2; $a = ["left" => &$v]; $b = array_merge_recursive($a, ["right" => 3]); $v = 9; echo $b["left"] . "|" . $v;', '9|9', 0],
    'reference_array_merge_recursive_preserves_conflicting_alias' =>
        ['<?php $v = 2; $a = ["x" => &$v]; $b = array_merge_recursive($a, ["x" => 3]); $v = 9; echo $b["x"][0] . "|" . $v;', '9|9', 0],
    'reference_array_merge_recursive_nested_array_does_not_write_through_base_alias' =>
        ['<?php $v = ["x" => 1]; $a = ["n" => &$v]; $b = array_merge_recursive($a, ["n" => ["y" => 2]]); $v["x"] = 9; echo $b["n"]["x"] . "|" . $b["n"]["y"] . "|" . $v["x"];', '1|2|9', 0],
    'reference_array_merge_recursive_nested_result_preserves_child_alias' =>
        ['<?php $x = 1; $v = ["x" => &$x]; $a = ["n" => &$v]; $b = array_merge_recursive($a, ["n" => ["y" => 2]]); $x = 9; echo $b["n"]["x"] . "|" . $b["n"]["y"] . "|" . $x;', '9|2|9', 0],
    'reference_array_replace_recursive_preserves_replacement_alias' =>
        ['<?php $v = 2; $r = ["n" => ["x" => &$v]]; $a = ["n" => ["y" => 1]]; $b = array_replace_recursive($a, $r); $v = 9; echo $b["n"]["x"] . "|" . $v;', '9|9', 0],
    'reference_array_replace_recursive_does_not_write_through_base_alias' =>
        ['<?php $v = ["x" => 1]; $a = ["n" => &$v]; $b = array_replace_recursive($a, ["n" => ["y" => 2]]); $v["x"] = 9; echo $b["n"]["x"] . "|" . $b["n"]["y"] . "|" . $v["x"];', '1|2|9', 0],
    'reference_array_replace_recursive_scalar_does_not_write_through_base_alias' =>
        ['<?php $v = 1; $a = ["n" => &$v]; $b = array_replace_recursive($a, ["n" => 2]); echo $v . "|" . $b["n"] . "|"; $v = 9; echo $b["n"] . "|" . $v;', '1|2|2|9', 0],
    'reference_array_replace_recursive_deep_base_alias_is_detached' =>
        ['<?php $v = ["leaf" => ["x" => 1]]; $a = ["outer" => [&$v]]; $b = array_replace_recursive($a, ["outer" => [0 => ["leaf" => ["y" => 2]]]]); $v["leaf"]["x"] = 9; echo $b["outer"][0]["leaf"]["x"] . "|" . $b["outer"][0]["leaf"]["y"] . "|" . $v["leaf"]["x"];', '1|2|9', 0],
    'reference_array_replace_recursive_scalar_to_array_does_not_write_through_base_alias' =>
        ['<?php $v = 1; $a = ["outer" => [&$v]]; $b = array_replace_recursive($a, ["outer" => [0 => ["x" => 2]]]); echo $v . "|" . $b["outer"][0]["x"] . "|"; $v = 9; echo $b["outer"][0]["x"] . "|" . $v;', '1|2|2|9', 0],
    'reference_array_replace_recursive_multiple_replacements_keep_prior_result_detached' =>
        ['<?php $v = ["x" => 1]; $a = ["n" => &$v]; $b = array_replace_recursive($a, ["n" => ["y" => 2]], ["n" => ["z" => 3]]); $v["x"] = 9; echo $b["n"]["x"] . $b["n"]["y"] . $b["n"]["z"] . "|" . $v["x"];', '123|9', 0],

    'variadic_byref_function_updates_original' => ['<?php function variadicRefFunction(&...$values) { $values[0] = 9; } $value = 1; variadicRefFunction($value); echo $value;', '9', 0],
    'variadic_byref_method_updates_original' => ['<?php class VariadicRefMethod { function collect(&...$values) { $values[0] = 9; } } $value = 1; (new VariadicRefMethod())->collect($value); echo $value;', '9', 0],
    'variadic_byref_closure_updates_original' => ['<?php $collect = function (&...$values) { $values[0] = 9; }; $value = 1; $collect($value); echo $value;', '9', 0],
    'dynamic_closure_unpack' => ['<?php $f = function ($value) { echo $value; }; $args = [1]; $f(...$args);', '1', 0],
    'call_user_func_array_byref_preserves_reference' => ['<?php function callbackByRef(&$value) { $value = "changed"; } $value = "before"; $args = [&$value]; call_user_func_array("callbackByRef", $args); echo $value . "|" . $args[0];', 'changed|changed', 0],
    'call_user_func_array_byref_cow_keeps_plain_sibling_separate' => ['<?php function callbackNestedByRef(&$value) { $value["n"] = 9; } $value = ["n" => 1]; $copy = $value; $args = [&$value]; call_user_func_array("callbackNestedByRef", $args); echo $value["n"] . "|" . $copy["n"] . "|" . $args[0]["n"];', '9|1|9', 0],
    'call_user_func_array_closure_byref_preserves_reference' => ['<?php $callback = function (&$value) { $value = "closure"; }; $value = "before"; $args = [&$value]; call_user_func_array($callback, $args); echo $value . "|" . $args[0];', 'closure|closure', 0],
    'call_user_func_array_object_method_byref_preserves_reference' => ['<?php class CallbackByRefObject { public function update(&$value) { $value = "method"; } } $object = new CallbackByRefObject(); $value = "before"; $args = [&$value]; call_user_func_array([$object, "update"], $args); echo $value . "|" . $args[0];', 'method|method', 0],
    'call_user_func_array_invokable_object_byref_preserves_reference' => ['<?php class CallbackInvokableByRef { public function __invoke(&$value) { $value = "invoke"; } } $callback = new CallbackInvokableByRef(); $value = "before"; $args = [&$value]; call_user_func_array($callback, $args); echo $value . "|" . $args[0];', 'invoke|invoke', 0],
    'call_user_func_array_static_method_byref_preserves_reference' => ['<?php class CallbackStaticByRef { public static function update(&$value) { $value = "static"; } } $value = "before"; $args = [&$value]; call_user_func_array([CallbackStaticByRef::class, "update"], $args); echo $value . "|" . $args[0];', 'static|static', 0],
    'call_user_func_array_static_method_const_name_byref' => ['<?php class CallbackStaticConstName { public static function update(&$value) { $value = "const-name"; } } $value = "before"; $args = [&$value]; call_user_func_array([CallbackStaticConstName::class, "up" . "date"], $args); echo $value . "|" . $args[0];', 'const-name|const-name', 0],
    'call_user_func_array_fully_qualified_static_method_byref' => ['<?php class CallbackFullyQualifiedStatic { public static function update(&$value) { $value = "qualified"; } } $value = "before"; $args = [&$value]; call_user_func_array([\\CallbackFullyQualifiedStatic::class, "update"], $args); echo $value . "|" . $args[0];', 'qualified|qualified', 0],
    'call_user_func_array_inherited_static_method_byref' => ['<?php class CallbackStaticParent { public static function update(&$value) { $value = "inherited"; } } class CallbackStaticChild extends CallbackStaticParent {} $value = "before"; $args = [&$value]; call_user_func_array([CallbackStaticChild::class, "update"], $args); echo $value . "|" . $args[0];', 'inherited|inherited', 0],
    'call_user_func_array_object_method_const_name_byref' => ['<?php class CallbackObjectConstName { public function update(&$value) { $value = "object-name"; } } $object = new CallbackObjectConstName(); $value = "before"; $args = [&$value]; call_user_func_array([$object, "up" . "date"], $args); echo $value . "|" . $args[0];', 'object-name|object-name', 0],
    'call_user_func_array_static_method_name_from_constant_array' => ['<?php class CallbackStaticArrayName { public static function update(&$value) { $value = "static-array"; } } $methods = ["update"]; $value = "before"; $args = [&$value]; call_user_func_array([CallbackStaticArrayName::class, $methods[0]], $args); echo $value . "|" . $args[0];', 'static-array|static-array', 0],
    'call_user_func_array_object_method_name_from_constant_array' => ['<?php class CallbackObjectArrayName { public function update(&$value) { $value = "object-array"; } } $object = new CallbackObjectArrayName(); $methods = ["update"]; $value = "before"; $args = [&$value]; call_user_func_array([$object, $methods[0]], $args); echo $value . "|" . $args[0];', 'object-array|object-array', 0],
    'call_user_func_array_static_method_name_from_inline_assoc_array' => ['<?php class CallbackStaticInlineAssoc { public static function update(&$value) { $value = "inline-assoc"; } } $value = "before"; $args = [&$value]; call_user_func_array([CallbackStaticInlineAssoc::class, ["update" => "update"]["update"]], $args); echo $value . "|" . $args[0];', 'inline-assoc|inline-assoc', 0],
    'call_user_func_array_static_method_name_from_inline_numeric_string_key' => ['<?php class CallbackStaticNumericStringKey { public static function update(&$value) { $value = "numeric-string"; } } $value = "before"; $args = [&$value]; call_user_func_array([CallbackStaticNumericStringKey::class, ["1" => "update"][1]], $args); echo $value . "|" . $args[0];', 'numeric-string|numeric-string', 0],
    'call_user_func_array_static_method_name_from_inline_duplicate_key' => ['<?php class CallbackStaticDuplicateKey { public static function update(&$value) { $value = "last-key"; } } $value = "before"; $args = [&$value]; call_user_func_array([CallbackStaticDuplicateKey::class, ["1" => "wrong", 1 => "update"][1]], $args); echo $value . "|" . $args[0];', 'last-key|last-key', 0],
    'call_user_func_array_static_method_name_after_numeric_string_key' => ['<?php class CallbackStaticNumericStringNextKey { public static function update(&$value) { $value = "next-key"; } } $methods = ["5" => "unused", "update"]; $value = "before"; $args = [&$value]; call_user_func_array([CallbackStaticNumericStringNextKey::class, $methods[6]], $args); echo $value . "|" . $args[0];', 'next-key|next-key', 0],
    'call_user_func_array_static_method_name_from_assoc_array' => ['<?php class CallbackStaticAssocName { public static function update(&$value) { $value = "static-assoc"; } } $methods = ["update" => "update"]; $value = "before"; $args = [&$value]; call_user_func_array([CallbackStaticAssocName::class, $methods["update"]], $args); echo $value . "|" . $args[0];', 'static-assoc|static-assoc', 0],
    'call_user_func_array_object_method_name_from_sparse_array' => ['<?php class CallbackObjectSparseName { public function update(&$value) { $value = "object-sparse"; } } $object = new CallbackObjectSparseName(); $methods = [2 => "update"]; $value = "before"; $args = [&$value]; call_user_func_array([$object, $methods[2]], $args); echo $value . "|" . $args[0];', 'object-sparse|object-sparse', 0],
    'call_user_func_array_aliases_shared_reference_arguments' => ['<?php function callbackAliasedRefs(&$left, &$right) { $left = "shared"; $right .= "-again"; } $value = "before"; $args = [&$value, &$value]; call_user_func_array("callbackAliasedRefs", $args); echo $value . "|" . $args[0] . "|" . $args[1];', 'shared-again|shared-again|shared-again', 0],
    'call_user_func_array_variadic_byref_preserves_reference' => ['<?php function callbackVariadicRefs(&...$values) { $values[0] = "first"; $values[1] = "second"; } $a = "a"; $b = "b"; $args = [&$a, &$b]; call_user_func_array("callbackVariadicRefs", $args); echo $a . "|" . $b;', 'first|second', 0],
    'call_user_func_array_method_name_tracks_referenced_array_value' => ['<?php class ReferencedCallableName { public static function update(&$value) { $value = "updated"; } } $method = "missing"; $methods = [&$method]; $method = "update"; $value = "before"; $args = [&$value]; call_user_func_array([ReferencedCallableName::class, $methods[0]], $args); echo $value;', 'updated', 0],
    'call_user_func_array_method_name_tracks_referenced_assoc_array_value' => ['<?php class ReferencedAssocCallableName { public static function update(&$value) { $value = "assoc-updated"; } } $method = "missing"; $methods = ["invoke" => &$method]; $method = "update"; $value = "before"; $args = [&$value]; call_user_func_array([ReferencedAssocCallableName::class, $methods["invoke"]], $args); echo $value;', 'assoc-updated', 0],
    'call_user_func_array_invalidates_array_facts_across_variable_reference_aliases' => ['<?php class ReferencedArrayAliasCallable { public static function update(&$value) { $value = "old"; } public static function replace(&$value) { $value = "new"; } } $methods = ["update"]; $alias =& $methods; $alias[0] = "replace"; $value = "before"; $args = [&$value]; call_user_func_array([ReferencedArrayAliasCallable::class, $methods[0]], $args); echo $value;', 'new', 0],
    'call_user_func_array_does_not_propagate_facts_after_reference_rebind' => ['<?php class ReboundReferenceAliasCallable { public static function update(&$value) { $value = "original"; } public static function replace(&$value) { $value = "rebound"; } } $original = ["update"]; $alias =& $original; $replacement = ["replace"]; $alias =& $replacement; $alias[0] = "replace"; $value = "before"; $args = [&$value]; call_user_func_array([ReboundReferenceAliasCallable::class, $original[0]], $args); echo $value;', 'original', 0],
    // Object handles retain identity through array COW and nested containers.
    'object_identity_preserved_through_array_cow_mutation' => ['<?php class ObjectCowItem { public $value = 1; } $item = new ObjectCowItem(); $a = ["item" => $item]; $b = $a; $b["item"]->value = 9; echo $a["item"]->value . "|" . $b["item"]->value;', '9|9', 0],
    'object_identity_preserved_through_nested_array_cow_mutation' => ['<?php class NestedObjectCowItem { public $value = 2; } $item = new NestedObjectCowItem(); $a = ["outer" => ["item" => $item]]; $b = $a; $b["outer"]["item"]->value = 8; echo $a["outer"]["item"]->value . "|" . $b["outer"]["item"]->value;', '8|8', 0],
    'object_replacement_keeps_nested_external_alias_alive' => ['<?php class ObjectReplacementItem { public $value; function __construct($v) { $this->value = $v; } } $old = new ObjectReplacementItem(3); $new = new ObjectReplacementItem(7); $alias = $old; $items = ["nested" => ["item" => $old]]; $items["nested"]["item"] = $new; $alias->value = 9; echo $items["nested"]["item"]->value . "|" . $alias->value;', '7|9', 0],
    // Cloning copies property values, but nested object handles keep identity.
    'object_reference_box_survives_source_unset' => ['<?php class ObjectReferenceBoxItem { public $value = 1; } $object = new ObjectReferenceBoxItem(); $reference =& $object; unset($object); $reference->value = 8; echo $reference->value;', '8', 0],
    'object_reference_box_survives_array_copy_and_unset' => ['<?php class ObjectArrayReferenceItem { public $value = 2; } $object = new ObjectArrayReferenceItem(); $args = [&$object]; $copy = $args; unset($object, $args); $copy[0]->value = 9; echo $copy[0]->value;', '9', 0],
    'byref_object_parameter_replacement_keeps_old_alias_alive' => ['<?php class ByRefObjectReplaceItem { public $value; function __construct($v) { $this->value = $v; } } function replaceObjectSlot(&$slot) { $old = $slot; $slot = new ByRefObjectReplaceItem(7); $old->value = 9; } $object = new ByRefObjectReplaceItem(3); replaceObjectSlot($object); echo $object->value;', '7', 0],
    'byref_object_parameter_replacement_preserves_external_old_alias' => ['<?php class ByRefObjectExternalItem { public $value; function __construct($v) { $this->value = $v; } } function replaceExternalObjectSlot(&$slot) { $slot = new ByRefObjectExternalItem(7); } $object = new ByRefObjectExternalItem(3); $alias = $object; replaceExternalObjectSlot($object); $alias->value = 9; echo $object->value . "|" . $alias->value;', '7|9', 0],
    'object_reference_box_nested_array_keeps_object_after_all_source_unsets' => ['<?php class NestedObjectReferenceBoxItem { public $value = 1; } $object = new NestedObjectReferenceBoxItem(); $reference =& $object; $items = [["item" => &$reference]]; unset($object, $reference); $items[0]["item"]->value = 6; echo $items[0]["item"]->value;', '6', 0],
    'object_reference_box_closure_capture_survives_source_unset' => ['<?php class ClosureObjectReferenceBoxItem { public $value = 2; } $object = new ClosureObjectReferenceBoxItem(); $callback = function () use (&$object) { return $object; }; $alias =& $object; unset($object, $alias); $returned = $callback(); $returned->value = 7; echo $returned->value;', '7', 0],
    'object_reference_box_byref_call_survives_array_owner_unset' => ['<?php class ByRefArrayObjectReferenceItem { public $value = 3; } function mutateObjectReferenceBox(&$slot) { $slot->value = 8; } $object = new ByRefArrayObjectReferenceItem(); $args = [&$object]; $copy = $args; unset($object, $args); mutateObjectReferenceBox($copy[0]); echo $copy[0]->value;', '8', 0],
    'byref_object_property_replacement_preserves_old_external_alias' => ['<?php class ByRefPropertyObjectItem { public $value; function __construct($v) { $this->value = $v; } } class ByRefPropertyObjectHolder { public $item; } function replacePropertyObject(&$slot) { $slot = new ByRefPropertyObjectItem(7); } $holder = new ByRefPropertyObjectHolder(); $holder->item = new ByRefPropertyObjectItem(3); $alias = $holder->item; replacePropertyObject($holder->item); $alias->value = 9; echo $holder->item->value . "|" . $alias->value;', '7|9', 0],
    'byref_nested_array_object_replacement_preserves_old_external_alias' => ['<?php class ByRefNestedArrayObjectItem { public $value; function __construct($v) { $this->value = $v; } } function replaceNestedObject(&$slot) { $slot = new ByRefNestedArrayObjectItem(8); } $old = new ByRefNestedArrayObjectItem(2); $alias = $old; $items = [["item" => $old]]; replaceNestedObject($items[0]["item"]); $alias->value = 9; echo $items[0]["item"]->value . "|" . $alias->value;', '8|9', 0],
    'byref_foreach_object_replacement_preserves_old_external_alias' => ['<?php class ByRefForeachObjectItem { public $value; function __construct($v) { $this->value = $v; } } $old = new ByRefForeachObjectItem(2); $alias = $old; $items = [$old]; foreach ($items as &$slot) { $slot = new ByRefForeachObjectItem(8); } unset($slot); $alias->value = 9; echo $items[0]->value . "|" . $alias->value;', '8|9', 0],
    'byref_closure_object_replacement_preserves_old_external_alias' => ['<?php class ByRefClosureObjectItem { public $value; function __construct($v) { $this->value = $v; } } $object = new ByRefClosureObjectItem(2); $alias = $object; $replace = function () use (&$object) { $object = new ByRefClosureObjectItem(8); }; $replace(); $alias->value = 9; echo $object->value . "|" . $alias->value;', '8|9', 0],
    'byref_static_object_property_replacement_preserves_old_external_alias' => ['<?php class ByRefStaticObjectItem { public $value; function __construct($v) { $this->value = $v; } } class ByRefStaticObjectHolder { public static $item; } function replaceStaticObject(&$slot) { $slot = new ByRefStaticObjectItem(8); } ByRefStaticObjectHolder::$item = new ByRefStaticObjectItem(2); $alias = ByRefStaticObjectHolder::$item; replaceStaticObject(ByRefStaticObjectHolder::$item); $alias->value = 9; echo ByRefStaticObjectHolder::$item->value . "|" . $alias->value;', '8|9', 0],
    'byref_copied_reference_array_replacement_preserves_old_object_alias' => ['<?php class ByRefCopiedArrayObjectItem { public $value; function __construct($v) { $this->value = $v; } } function replaceCopiedArrayObject(&$slot) { $slot = new ByRefCopiedArrayObjectItem(8); } $object = new ByRefCopiedArrayObjectItem(2); $alias = $object; $args = [&$object]; $copy = $args; replaceCopiedArrayObject($copy[0]); $alias->value = 9; echo $copy[0]->value . "|" . $alias->value;', '8|9', 0],
    'byref_object_replacement_after_reference_alias_rebind_preserves_original_object_identity' => ['<?php class ByRefReboundObjectItem { public $value; function __construct($v) { $this->value = $v; } } function replaceReboundObject(&$slot) { $slot = new ByRefReboundObjectItem(8); } $first = new ByRefReboundObjectItem(2); $oldAlias = $first; $second = $first; $slot =& $second; $slot = new ByRefReboundObjectItem(5); replaceReboundObject($slot); $oldAlias->value = 9; echo $first->value . "|" . $second->value . "|" . $oldAlias->value;', '9|8|9', 0],

    'object_clone_scalar_property_is_independent' => ['<?php class CloneScalarState { public $value = 1; } $a = new CloneScalarState(); $b = clone $a; $b->value = 2; echo $a->value . "|" . $b->value;', '1|2', 0],
    'object_clone_nested_object_property_preserves_identity' => ['<?php class CloneNestedChild { public $value = 3; } class CloneNestedParent { public $child; } $a = new CloneNestedParent(); $a->child = new CloneNestedChild(); $b = clone $a; $b->child->value = 8; echo $a->child->value . "|" . $b->child->value;', '8|8', 0],
    'object_clone_nested_replacement_keeps_original_child_alive' => ['<?php class CloneReplaceChild { public $value; function __construct($v) { $this->value = $v; } } class CloneReplaceParent { public $child; } $a = new CloneReplaceParent(); $a->child = new CloneReplaceChild(3); $b = clone $a; $old = $a->child; $b->child = new CloneReplaceChild(7); $old->value = 9; echo $a->child->value . "|" . $b->child->value;', '9|7', 0],


    'call_user_func_array_does_not_propagate_facts_after_unset_reference_alias' => ['<?php class UnsetReferenceAliasCallable { public static function update(&$value) { $value = "original"; } public static function replace(&$value) { $value = "detached"; } } $original = ["update"]; $alias =& $original; unset($alias); $alias = ["replace"]; $alias[0] = "replace"; $value = "before"; $args = [&$value]; call_user_func_array([UnsetReferenceAliasCallable::class, $original[0]], $args); echo $value;', 'original', 0],


    // An uncaught generator exception closes iteration and clears the last yielded pair.
    'generator_uncaught_exception_closes_and_clears_current_pair' => [<<<'SRC'
<?php
function uncaughtGeneratorFailure() {
    yield 'first-key' => 'first-value';
    throw new Exception('failed');
}
$generator = uncaughtGeneratorFailure();
$generator->current();
try {
    $generator->next();
} catch (Exception $e) {
    echo $e->getMessage() . '|';
}
echo ($generator->valid() ? 'Y' : 'N') . '|';
var_export($generator->current());
echo '|';
var_export($generator->key());
SRC
, 'failed|N|NULL|NULL', 0],

    // throw() escaping the generator must leave it closed just like next().
    'generator_uncaught_throw_closes_and_clears_current_pair' => [<<<'SRC'
<?php
function uncaughtGeneratorThrow() {
    yield 'pause-key' => 'pause-value';
}
$generator = uncaughtGeneratorThrow();
$generator->current();
try {
    $generator->throw(new Exception('injected'));
} catch (Exception $e) {
    echo $e->getMessage() . '|';
}
echo ($generator->valid() ? 'Y' : 'N') . '|';
var_export($generator->current());
echo '|';
var_export($generator->key());
SRC
, 'injected|N|NULL|NULL', 0],


    // Failure before the first yield must also leave a stable closed generator.
    'generator_exception_before_first_yield_closes_cleanly' => [<<<'SRC'
<?php
function failsBeforeFirstYield() {
    throw new Exception('early');
    yield 'unreachable';
}
$generator = failsBeforeFirstYield();
try {
    $generator->current();
} catch (Exception $e) {
    echo $e->getMessage() . '|';
}
echo ($generator->valid() ? 'Y' : 'N') . '|';
var_export($generator->current());
echo '|';
var_export($generator->key());
SRC
, 'early|N|NULL|NULL', 0],


    // send() on a fresh generator is delivered at its first reachable yield.
    'generator_send_on_fresh_generator_reaches_first_yield' => [<<<'SRC'
<?php
function freshSendAtFirstYield() {
    $received = yield 'ready';
    yield 'received:' . $received;
}
$generator = freshSendAtFirstYield();
echo $generator->send('payload');
SRC
, 'received:payload', 0],

    // send() on a fresh generator advances beyond its first yield, so a
    // subsequent rewind() must be rejected without changing the current yield.
    'generator_rewind_after_fresh_send_throws_without_restart' => [<<<'SRC'
<?php
function freshSendThenRewind() {
    $received = yield 'ready';
    yield 'received:' . $received;
    yield 'later';
}
$generator = freshSendThenRewind();
echo $generator->send('payload') . '|';
try {
    $generator->rewind();
    echo 'missed|';
} catch (Throwable $exception) {
    echo 'blocked|';
}
echo ($generator->valid() ? 'Y' : 'N') . '|';
echo $generator->current();
SRC
, 'received:payload|blocked|Y|received:payload', 0],

    // A second send replaces the pending sent value and resumes exactly once.
    'generator_repeated_send_replaces_pending_value' => [<<<'SRC'
<?php
function repeatedSendValues() {
    $first = yield 'ready';
    $second = yield 'middle';
    yield $first . ':' . $second;
}
$generator = repeatedSendValues();
$generator->current();
echo $generator->send('one') . '|';
echo $generator->send('two');
SRC
, 'middle|one:two', 0],

    // throw() on a fresh generator is injected at its first reachable yield.
    'generator_throw_on_fresh_generator_reaches_first_yield' => [<<<'SRC'
<?php
function freshThrowAtFirstYield() {
    try {
        yield 'not-visible';
    } catch (Exception $e) {
        yield 'caught:' . $e->getMessage();
    }
}
$generator = freshThrowAtFirstYield();
echo $generator->throw(new Exception('fresh'));
SRC
, 'caught:fresh', 0],

    // If a fresh throw() escapes at the first yield, the generator becomes
    // terminally failed and a later rewind() must not restart its body.
    'generator_rewind_after_uncaught_fresh_throw_throws_without_restart' => [<<<'SRC'
<?php
function uncaughtFreshThrowThenRewind() {
    yield 'not-visible';
    yield 'unreachable';
}
$generator = uncaughtFreshThrowThenRewind();
try {
    $generator->throw(new Exception('fresh-failure'));
    echo 'missed|';
} catch (Exception $exception) {
    echo $exception->getMessage() . '|';
}
try {
    $generator->rewind();
    echo 'missed|';
} catch (Throwable $exception) {
    echo 'blocked|';
}
echo ($generator->valid() ? 'Y' : 'N') . '|';
var_export($generator->current());
SRC
, 'fresh-failure|blocked|N|NULL', 0],

    // A fresh throw() that reaches a caught first yield advances the generator;
    // rewind() must reject restarting it and preserve the caught yield.
    'generator_rewind_after_fresh_throw_throws_without_restart' => [<<<'SRC'
<?php
function freshThrowThenRewind() {
    try {
        yield 'not-visible';
    } catch (Exception $exception) {
        yield 'caught:' . $exception->getMessage();
    }
    yield 'later';
}
$generator = freshThrowThenRewind();
echo $generator->throw(new Exception('fresh')) . '|';
try {
    $generator->rewind();
    echo 'missed|';
} catch (Throwable $exception) {
    echo 'blocked|';
}
echo ($generator->valid() ? 'Y' : 'N') . '|';
echo $generator->current();
SRC
, 'caught:fresh|blocked|Y|caught:fresh', 0],

    // Once an exception escapes, later next()/valid() calls must not restart the body.
    'generator_uncaught_exception_terminal_next_is_noop' => [<<<'SRC'
<?php
function terminalFailureNext() {
    yield 'pause';
    throw new Exception('once');
    yield 'unreachable';
}
$generator = terminalFailureNext();
$generator->current();
try { $generator->next(); } catch (Exception $e) { echo $e->getMessage() . '|'; }
$generator->next();
echo ($generator->valid() ? 'Y' : 'N') . '|';
var_export($generator->current());
SRC
, 'once|N|NULL', 0],

    // rewind() after an uncaught exception must reject restart and preserve
    // the failed terminal state rather than re-entering the generator body.
    'generator_rewind_after_uncaught_exception_throws_without_restart' => [<<<'SRC'
<?php
function rewindAfterUncaughtFailure() {
    yield 'pause';
    throw new Exception('failed-once');
    yield 'unreachable';
}
$generator = rewindAfterUncaughtFailure();
$generator->current();
try {
    $generator->next();
} catch (Exception $exception) {
    echo $exception->getMessage() . '|';
}
try {
    $generator->rewind();
    echo 'missed|';
} catch (Throwable $exception) {
    echo 'blocked|';
}
echo ($generator->valid() ? 'Y' : 'N') . '|';
var_export($generator->current());
SRC
, 'failed-once|blocked|N|NULL', 0],

    // Exceptional termination clears both current and key; repeated access must not resume the body.
    'generator_uncaught_exception_clears_current_and_key_after_suspension' => [<<<'SRC'
<?php
function terminalFailureCurrentAndKey() {
    yield 'pause';
    throw new Exception('closed');
    yield 'unreachable';
}
$generator = terminalFailureCurrentAndKey();
$generator->current();
try {
    $generator->next();
} catch (Exception $e) {
    echo $e->getMessage() . '|';
}
echo ($generator->valid() ? 'Y' : 'N') . '|';
var_export($generator->current());
echo '|';
var_export($generator->key());
echo '|';
var_export($generator->current());
echo '|';
var_export($generator->key());
SRC
, 'closed|N|NULL|NULL|NULL|NULL', 0],

    // Repeated valid() after exceptional termination must remain false.
    'generator_uncaught_exception_repeated_valid_stays_false' => [<<<'SRC'
<?php
function terminalFailureValid() {
    yield 1;
    throw new Exception('closed');
}
$generator = terminalFailureValid();
$generator->current();
try { $generator->next(); } catch (Exception $e) { echo $e->getMessage() . '|'; }
echo ($generator->valid() ? 'Y' : 'N') . ($generator->valid() ? 'Y' : 'N');
SRC
, 'closed|NN', 0],

    // A sent value after completion must be ignored and must not revive the generator.
    'generator_send_after_uncaught_exception_does_not_restart' => [<<<'SRC'
<?php
function terminalFailureSend() {
    yield 'pause';
    throw new Exception('done');
}
$generator = terminalFailureSend();
$generator->current();
try { $generator->next(); } catch (Exception $e) { echo $e->getMessage() . '|'; }
var_export($generator->send('ignored'));
echo '|' . ($generator->valid() ? 'Y' : 'N');
SRC
, 'done|NULL|N', 0],


    // throw() on a failed generator propagates the newly supplied exception to its caller.
    'generator_throw_after_uncaught_exception_propagates_new_exception' => [<<<'SRC'
<?php
function terminalFailureThenThrow() {
    yield 'pause';
    throw new Exception('body');
}
$generator = terminalFailureThenThrow();
$generator->current();
try { $generator->next(); } catch (Exception $e) { echo $e->getMessage() . '|'; }
try { $generator->throw(new Exception('later')); } catch (Exception $e) { echo $e->getMessage() . '|'; }
echo ($generator->valid() ? 'Y' : 'N');
SRC
, 'body|later|N', 0],

    // Exceptional exit before the first yield must release stack-argument snapshots safely.
    // The register-resident argument snapshot must also be released when the
    // generator throws before its first yield.
    // Generator closures use three user-argument registers (RCX holds the
    // closure object), so their first stack argument follows a distinct ABI path.
    'generator_instance_method_variadic_early_terminator_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
class GeneratorInstanceVariadicEarlyTerminatorProbe {
    function values(...$items) {
        yield 'pause';
        return $items[0][0];
    }
}
$items = ['original'];
$generator = (new GeneratorInstanceVariadicEarlyTerminatorProbe())->values($items);
$items[0] = 'caller';
$generator->current();
$generator->next();
echo $generator->getReturn() . '|' . $items[0];
SRC
, 'original|caller', 0],

    'generator_instance_method_variadic_register_to_stack_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
class GeneratorInstanceVariadicSnapshotProbe {
    function values(...$items) {
        yield 'pause';
        return $items[0][0] . ':' . $items[3][0];
    }
}
$register = ['register-original'];
$stack = ['stack-original'];
$generator = (new GeneratorInstanceVariadicSnapshotProbe())->values($register, 2, 3, $stack);
$generator->current();
$register[0] = 'register-caller';
$stack[0] = 'stack-caller';
$generator->next();
echo $generator->getReturn() . '|' . $register[0] . ':' . $stack[0];
SRC
, 'register-original:stack-original|register-caller:stack-caller', 0],

    'generator_static_method_variadic_register_to_stack_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
class GeneratorStaticVariadicSnapshotProbe {
    static function values(...$items) {
        yield 'pause';
        return $items[0][0] . ':' . $items[4][0];
    }
}
$register = ['register-original'];
$stack = ['stack-original'];
$generator = GeneratorStaticVariadicSnapshotProbe::values($register, 2, 3, 4, $stack);
$generator->current();
$register[0] = 'register-caller';
$stack[0] = 'stack-caller';
$generator->next();
echo $generator->getReturn() . '|' . $register[0] . ':' . $stack[0];
SRC
, 'register-original:stack-original|register-caller:stack-caller', 0],

    'generator_instance_method_mixed_fixed_and_variadic_stack_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
class GeneratorInstanceMixedSnapshotProbe {
    function values($a, $b, $c, $fixed, ...$rest) {
        yield 'pause';
        return $fixed[0] . ':' . $rest[0][0];
    }
}
$fixed = ['fixed-original'];
$tail = ['tail-original'];
$generator = (new GeneratorInstanceMixedSnapshotProbe())->values(1, 2, 3, $fixed, $tail);
$generator->current();
$fixed[0] = 'fixed-caller';
$tail[0] = 'tail-caller';
$generator->next();
echo $generator->getReturn() . '|' . $fixed[0] . ':' . $tail[0];
SRC
, 'fixed-original:tail-original|fixed-caller:tail-caller', 0],

    'generator_static_method_mixed_fixed_and_variadic_stack_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
class GeneratorStaticMixedSnapshotProbe {
    static function values($a, $b, $c, $d, $fixed, ...$rest) {
        yield 'pause';
        return $fixed[0] . ':' . $rest[0][0];
    }
}
$fixed = ['fixed-original'];
$tail = ['tail-original'];
$generator = GeneratorStaticMixedSnapshotProbe::values(1, 2, 3, 4, $fixed, $tail);
$generator->current();
$fixed[0] = 'fixed-caller';
$tail[0] = 'tail-caller';
$generator->next();
echo $generator->getReturn() . '|' . $fixed[0] . ':' . $tail[0];
SRC
, 'fixed-original:tail-original|fixed-caller:tail-caller', 0],

    'generator_static_method_stack_argument_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
class GeneratorStaticMethodSnapshotProbe {
    static function values($a, $b, $c, $d, $items) {
        yield 'pause';
        return $items[0];
    }
}
$items = ['original'];
$generator = GeneratorStaticMethodSnapshotProbe::values(1, 2, 3, 4, $items);
$generator->current();
$items[0] = 'caller';
$generator->next();
echo $generator->getReturn() . '|' . $items[0];
SRC
, 'original|caller', 0],

    'generator_method_stack_argument_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
class GeneratorMethodSnapshotProbe {
    function values($a, $b, $c, $items) {
        yield 'pause';
        return $items[0];
    }
}
$items = ['original'];
$generator = (new GeneratorMethodSnapshotProbe())->values(1, 2, 3, $items);
$generator->current();
$items[0] = 'caller';
$generator->next();
echo $generator->getReturn() . '|' . $items[0];
SRC
, 'original|caller', 0],

    'generator_closure_stack_argument_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
$items = ['original'];
$generator = (function ($a, $b, $c, $items) {
    yield 'pause';
    return $items[0];
})(1, 2, 3, $items);
$generator->current();
$items[0] = 'caller';
$generator->next();
echo $generator->getReturn() . '|' . $items[0];
SRC
, 'original|caller', 0],

    // The bound $this capture remains available when a generator closure
    // resumes after its first suspension.
    'generator_closure_bound_this_survives_suspension' => [<<<'SRC'
<?php
class GeneratorClosureBoundThisProbe {
    public $value = 'before';
    public function factory() {
        return function () {
            yield 'pause';
            yield $this->value;
        };
    }
}
$owner = new GeneratorClosureBoundThisProbe();
$closure = $owner->factory();
$generator = $closure();
$generator->current();
$owner->value = 'after';
$generator->next();
echo $generator->current();
SRC
, 'after', 0],

    // Instance generator frames must own $this after wrapper argument cleanup.
    'generator_method_bound_this_survives_suspension' => [<<<'SRC'
<?php
class GeneratorMethodBoundThisProbe {
    public $value = 'before';
    public function values() {
        yield 'pause';
        yield $this->value;
    }
}
$owner = new GeneratorMethodBoundThisProbe();
$generator = $owner->values();
$generator->current();
$owner->value = 'after';
$generator->next();
echo $generator->current();
SRC
, 'after', 0],

    'generator_exception_before_first_yield_register_argument_snapshot_cleanup' => [<<<'SRC'
<?php
function failBeforeFirstYieldWithRegisterArgument($items) {
    throw new Exception('register-early');
    yield 'unreachable';
}
$items = ['original'];
$generator = failBeforeFirstYieldWithRegisterArgument($items);
try {
    $generator->current();
} catch (Exception $e) {
    echo $e->getMessage() . '|';
}
$items[0] = 'caller';
echo $items[0] . '|' . ($generator->valid() ? 'Y' : 'N');
SRC
, 'register-early|caller|N', 0],

    'generator_exception_before_first_yield_stack_argument_snapshot_cleanup' => [<<<'SRC'
<?php
function failBeforeFirstYieldWithStackArgument($a, $b, $c, $d, $items) {
    throw new Exception('early');
    yield 'unreachable';
}
$items = ['original'];
$generator = failBeforeFirstYieldWithStackArgument(1, 2, 3, 4, $items);
try { $generator->current(); } catch (Exception $e) { echo $e->getMessage() . '|'; }
$items[0] = 'caller';
echo $items[0] . '|' . ($generator->valid() ? 'Y' : 'N');
SRC
, 'early|caller|N', 0],

    // Static methods use all four user-argument registers; one variadic value
    // leaves an early terminator in the remaining register slots and no stack tail.
    'generator_static_method_variadic_early_terminator_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
class GeneratorStaticVariadicEarlyTerminatorProbe {
    static function values(...$items) {
        yield 'pause';
        return $items[0][0];
    }
}
$items = ['original'];
$generator = GeneratorStaticVariadicEarlyTerminatorProbe::values($items);
$items[0] = 'caller';
$generator->current();
$generator->next();
echo $generator->getReturn() . '|' . $items[0];
SRC
, 'original|caller', 0],


    // Static methods use all four user-argument registers. The fifth fixed
    // parameter and the variadic tail are both captured from the stack area.
    'generator_static_method_mixed_fixed_and_variadic_stack_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
class GeneratorStaticMixedVariadicStackProbe {
    static function values($a, $b, $c, $fixed, ...$rest) {
        yield 'pause';
        return $fixed[0] . ':' . $rest[0][0];
    }
}
$fixed = ['fixed-original'];
$tail = ['tail-original'];
$generator = GeneratorStaticMixedVariadicStackProbe::values(1, 2, 3, $fixed, $tail);
$generator->current();
$fixed[0] = 'fixed-caller';
$tail[0] = 'tail-caller';
$generator->next();
echo $generator->getReturn() . '|' . $fixed[0] . ':' . $tail[0];
SRC
, 'fixed-original:tail-original|fixed-caller:tail-caller', 0],

    // Closure objects occupy the first argument register, so a single variadic
    // value leaves an early terminator in the remaining closure argument slots.
    'generator_closure_variadic_early_terminator_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
$factory = function (...$items) {
    yield 'pause';
    return $items[0][0];
};
$items = ['original'];
$generator = $factory($items);
$items[0] = 'caller';
$generator->current();
$generator->next();
echo $generator->getReturn() . '|' . $items[0];
SRC
, 'original|caller', 0],


    // Closure variadics use three user registers (the closure object occupies
    // RCX); the fourth value therefore exercises the captured stack tail.
    'generator_closure_variadic_register_to_stack_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
$factory = function (...$items) {
    yield 'pause';
    return $items[0][0] . ':' . $items[3][0];
};
$register = ['register-original'];
$stack = ['stack-original'];
$generator = $factory($register, 2, 3, $stack);
$generator->current();
$register[0] = 'register-caller';
$stack[0] = 'stack-caller';
$generator->next();
echo $generator->getReturn() . '|' . $register[0] . ':' . $stack[0];
SRC
, 'register-original:stack-original|register-caller:stack-caller', 0],

    
    // A closure can combine a fixed stack parameter with a variadic stack tail.
    // Its closure object occupies the first physical argument register.
    'generator_closure_mixed_fixed_and_variadic_stack_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
$factory = function ($a, $b, $c, $fixed, ...$rest) {
    yield 'pause';
    return $fixed[0] . ':' . $rest[0][0];
};
$fixed = ['fixed-original'];
$tail = ['tail-original'];
$generator = $factory(1, 2, 3, $fixed, $tail);
$generator->current();
$fixed[0] = 'fixed-caller';
$tail[0] = 'tail-caller';
$generator->next();
echo $generator->getReturn() . '|' . $fixed[0] . ':' . $tail[0];
SRC
, 'fixed-original:tail-original|fixed-caller:tail-caller', 0],

    // A pure function variadic signature crosses the four user-argument registers into the stack tail.
    'generator_function_variadic_register_to_stack_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
function snapshotFunctionVariadicBoundary(...$items) {
    yield 'pause';
    return $items[0][0] . ':' . $items[4][0];
}
$register = ['register-original'];
$stack = ['stack-original'];
$generator = snapshotFunctionVariadicBoundary($register, 2, 3, 4, $stack);
$generator->current();
$register[0] = 'register-caller';
$stack[0] = 'stack-caller';
$generator->next();
echo $generator->getReturn() . '|' . $register[0] . ':' . $stack[0];
SRC
, 'register-original:stack-original|register-caller:stack-caller', 0],

    // A single pure-function variadic value leaves an early terminator and no stack tail.
    'generator_function_variadic_early_terminator_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
function snapshotFunctionVariadicEarly(...$items) {
    yield 'pause';
    return $items[0][0];
}
$items = ['original'];
$generator = snapshotFunctionVariadicEarly($items);
$generator->current();
$items[0] = 'caller';
$generator->next();
echo $generator->getReturn() . '|' . $items[0];
SRC
, 'original|caller', 0],

    // Variadic stack snapshots must also be safe when the body fails before yielding.
    'generator_exception_before_first_yield_variadic_snapshot_cleanup' => [<<<'SRC'
<?php
function failBeforeFirstYieldWithVariadic(...$items) {
    throw new Exception('variadic-early');
    yield 'unreachable';
}
$items = ['original'];
$generator = failBeforeFirstYieldWithVariadic(1, 2, 3, 4, $items);
try { $generator->current(); } catch (Exception $e) { echo $e->getMessage() . '|'; }
$items[0] = 'caller';
echo $items[0] . '|' . ($generator->valid() ? 'Y' : 'N');
SRC
, 'variadic-early|caller|N', 0],

    // throw() after exceptional termination propagates the exact supplied exception object.
    'generator_throw_after_uncaught_exception_preserves_new_exception_identity' => [<<<'SRC'
<?php
function terminalFailureThenThrowIdentity() {
    yield 'pause';
    throw new Exception('body');
}
$generator = terminalFailureThenThrowIdentity();
$generator->current();
try { $generator->next(); } catch (Exception $e) { echo $e->getMessage() . '|'; }
$later = new Exception('later');
try {
    $generator->throw($later);
} catch (Exception $e) {
    echo ($e === $later ? 'same' : 'different') . '|' . $e->getMessage();
}
SRC
, 'body|same|later', 0],

    // Exceptional termination is not a successful return; getReturn() must reject it.
    'generator_getreturn_after_uncaught_exception_throws' => [<<<'SRC'
<?php
function failedReturnValue() {
    yield 'pause';
    throw new Exception('failed');
}
$generator = failedReturnValue();
$generator->current();
try { $generator->next(); } catch (Exception $e) { echo $e->getMessage() . '|'; }
$generator->getReturn();
SRC
, 'failed|', 255],

    // Failed generators expose no current pair and never become valid again.
    'generator_failed_current_and_key_are_null' => [<<<'SRC'
<?php
function failedPairGenerator() {
    yield 'pause-key' => 'pause-value';
    throw new Exception('failed-pair');
}
$generator = failedPairGenerator();
$generator->current();
try { $generator->next(); } catch (Exception $e) { echo $e->getMessage() . '|'; }
var_export($generator->current());
echo '|';
var_export($generator->key());
echo '|' . ($generator->valid() ? 'Y' : 'N');
SRC
, 'failed-pair|NULL|NULL|N', 0],

    // An aborted generator remains aborted through two levels of yield-from delegation.
    'generator_nested_yield_from_failed_inner_propagates' => [<<<'SRC'
<?php
function nestedFailedInner() {
    yield 'pause';
    throw new Exception('inner-failed');
}
function nestedFailedMiddle($generator) { yield from $generator; }
function nestedFailedOuter($generator) { yield from nestedFailedMiddle($generator); }
$generator = nestedFailedInner();
$generator->current();
try { $generator->next(); } catch (Exception $e) {}
try {
    foreach (nestedFailedOuter($generator) as $value) echo $value;
} catch (Error $e) {
    echo 'caught:' . $e->getMessage();
}
SRC
, 'caught:Generator passed to yield from was aborted without proper return and is unable to continue', 0],

    // Delegated keys come from the inner generator, but must not advance
    // the outer generator's independent automatic-key sequence.
    'generator_yield_from_preserves_inner_keys_and_outer_auto_key' => [<<<'SRC'
<?php
function keyedDelegatedInner() {
    yield 7 => 'inner-seven';
    yield 'inner-auto-one';
    yield 2 => 'inner-two';
    yield 'inner-auto-two';
}
function keyedDelegatedOuter() {
    yield 'outer-before';
    yield from keyedDelegatedInner();
    yield 'outer-after';
}
foreach (keyedDelegatedOuter() as $key => $value) {
    echo $key . ':' . $value . '|';
}
SRC
, '0:outer-before|7:inner-seven|8:inner-auto-one|2:inner-two|9:inner-auto-two|1:outer-after|', 0],

    // Key forwarding must remain intact through more than one yield-from layer.
    'generator_three_level_yield_from_preserves_delegated_keys' => [<<<'SRC'
<?php
function threeLevelKeyInner() {
    yield 'named' => 'first';
    yield 12 => 'second';
    yield 'third';
}
function threeLevelKeyMiddle($inner) { yield from $inner; }
function threeLevelKeyOuter($inner) {
    yield 'outer';
    yield from threeLevelKeyMiddle($inner);
    yield 'tail';
}
foreach (threeLevelKeyOuter(threeLevelKeyInner()) as $key => $value) {
    echo $key . ':' . $value . '|';
}
SRC
, '0:outer|named:first|12:second|13:third|1:tail|', 0],

    // A delegated generator that yields nothing must not consume an outer auto key.
    'generator_yield_from_empty_inner_does_not_advance_outer_auto_key' => [<<<'SRC'
<?php
function emptyDelegatedInner() {
    if (false) { yield 'unreachable'; }
    return 'empty-return';
}
function emptyDelegatedOuter() {
    yield 'before';
    $result = yield from emptyDelegatedInner();
    yield $result;
    yield 'after';
}
foreach (emptyDelegatedOuter() as $key => $value) {
    echo $key . ':' . $value . '|';
}
SRC
, '0:before|1:empty-return|2:after|', 0],

    // Negative explicit integer keys do not move the inner generator's next
    // automatic key; delegated key forwarding must preserve that behavior.
    'generator_yield_from_negative_key_keeps_inner_auto_key' => [<<<'SRC'
<?php
function negativeKeyDelegatedInner() {
    yield -3 => 'negative';
    yield 'automatic';
}
function negativeKeyDelegatedOuter() { yield from negativeKeyDelegatedInner(); }
foreach (negativeKeyDelegatedOuter() as $key => $value) {
    echo $key . ':' . $value . '|';
}
SRC
, '-3:negative|0:automatic|', 0],

    // A thrown exception caught inside the delegate resumes its key sequence,
    // while the outer generator keeps its own independent auto-key counter.
    'generator_yield_from_throw_preserves_inner_and_outer_keys' => [<<<'SRC'
<?php
function keyedThrowInner() {
    try {
        yield 'ready';
    } catch (Exception $e) {
        yield 40 => 'caught';
    }
    yield 'continued';
}
function keyedThrowOuter($inner) {
    yield 'outer-before';
    yield from $inner;
    yield 'outer-after';
}
$generator = keyedThrowOuter(keyedThrowInner());
echo $generator->key() . ':' . $generator->current() . '|';
$generator->next();
echo $generator->key() . ':' . $generator->current() . '|';
echo $generator->throw(new Exception('payload')) . '|';
$generator->next();
echo $generator->key() . ':' . $generator->current() . '|';
$generator->next();
echo $generator->key() . ':' . $generator->current() . '|';
SRC
, '0:outer-before|0:ready|caught|41:continued|1:outer-after|', 0],

    // send() forwarded through yield-from must preserve the inner key stream
    // and leave the outer generator's next automatic key untouched.
    'generator_yield_from_send_preserves_delegated_keys' => [<<<'SRC'
<?php
function keyedSendInner() {
    $sent = yield 7 => 'ready';
    yield 9 => 'waiting';
    yield 11 => 'received:' . $sent;
}
function keyedSendOuter($inner) {
    yield 'outer-before';
    yield from $inner;
    yield 'outer-after';
}
$generator = keyedSendOuter(keyedSendInner());
echo $generator->key() . ':' . $generator->current() . '|';
$generator->next();
echo $generator->key() . ':' . $generator->current() . '|';
echo $generator->send('payload') . '|';
$generator->next();
echo $generator->key() . ':' . $generator->current() . '|';
$generator->next();
echo $generator->key() . ':' . $generator->current() . '|';
SRC
, '0:outer-before|7:ready|waiting|11:received:payload|1:outer-after|', 0],

    // Key forwarding and send() must both survive a three-level delegation.
    'generator_three_level_yield_from_send_preserves_keys' => [<<<'SRC'
<?php
function threeKeySendInner() {
    $sent = yield 5 => 'ready';
    yield 8 => 'waiting';
    yield 10 => 'received:' . $sent;
}
function threeKeySendMiddle($inner) { yield from $inner; }
function threeKeySendOuter($inner) {
    yield from threeKeySendMiddle($inner);
    yield 'tail';
}
$generator = threeKeySendOuter(threeKeySendInner());
echo $generator->key() . ':' . $generator->current() . '|';
echo $generator->send('payload') . '|';
$generator->next();
echo $generator->key() . ':' . $generator->current() . '|';
$generator->next();
echo $generator->key() . ':' . $generator->current() . '|';
SRC
, '5:ready|waiting|10:received:payload|0:tail|', 0],

    // The forwarded send value must retain an independent owner at every
    // yield-from boundary so caller-side array mutation cannot leak inward.
    'generator_yield_from_send_array_isolated_from_caller_mutation' => [<<<'SRC'
<?php
function arraySendInner() {
    $received = yield 'ready';
    yield 'stored';
    yield $received['value'];
}
function arraySendOuter($inner) { yield from $inner; }
$generator = arraySendOuter(arraySendInner());
$generator->current();
$payload = ['value' => 'before'];
echo $generator->send($payload) . '|';
$payload['value'] = 'after';
$generator->next();
echo $generator->current();
SRC
, 'stored|before', 0],

    // Delegated integer keys must not overwrite the outer generator's
    // next-auto-key state, even when the outer has an explicit sparse key.
    'generator_yield_from_keeps_outer_sparse_auto_key' => [<<<'SRC'
<?php
function sparseKeyInner() {
    yield 100 => 'inner-explicit';
    yield 'inner-auto';
}
function sparseKeyOuter() {
    yield 4 => 'outer-explicit';
    yield from sparseKeyInner();
    yield 'outer-auto';
}
foreach (sparseKeyOuter() as $key => $value) {
    echo $key . ':' . $value . '|';
}
SRC
, '4:outer-explicit|100:inner-explicit|101:inner-auto|5:outer-auto|', 0],

    // Negative and string keys do not advance the outer generator's
    // next automatic integer key, and delegated keys remain isolated.
    'generator_yield_from_negative_and_string_keys_preserve_outer_auto_key' => [<<<'SRC'
<?php
function mixedKeyInner() {
    yield 90 => 'inner-explicit';
}
function mixedKeyOuter() {
    yield -3 => 'outer-negative';
    yield 'named' => 'outer-string';
    yield from mixedKeyInner();
    yield 'outer-auto';
}
foreach (mixedKeyOuter() as $key => $value) {
    echo $key . ':' . $value . '|';
}
SRC
, '-3:outer-negative|named:outer-string|90:inner-explicit|0:outer-auto|', 0],

    // send() must traverse every level of a nested yield-from chain.
    'generator_three_level_yield_from_forwards_send' => [<<<'SRC'
<?php
function sendChainInner() {
    $sent = yield 'ready';
    yield 'got:' . $sent;
    return 'inner-return';
}
function sendChainMiddle($inner) { return yield from $inner; }
function sendChainOuter($inner) { return yield from sendChainMiddle($inner); }
$generator = sendChainOuter(sendChainInner());
echo $generator->current() . '|';
echo $generator->send('payload') . '|';
$generator->next();
echo $generator->getReturn();
SRC
, 'ready|got:payload|inner-return', 0],

    // Replacing the delegated generator's sent owner with the same object must preserve identity.
    'generator_yield_from_repeated_send_same_object_preserves_identity' => [<<<'SRC'
<?php
function sameObjectSendInner() {
    yield 'ready';
    $received = yield 'middle';
    yield $received;
}
function sameObjectSendOuter($inner) { yield from $inner; }
$object = new stdClass();
$generator = sameObjectSendOuter(sameObjectSendInner());
echo $generator->current() . '|';
echo $generator->send($object) . '|';
echo ($generator->send($object) === $object ? 'same' : 'bad');
SRC
, 'ready|middle|same', 0],

    // A forwarded throw caught by the delegate must preserve the exact exception object.
    'generator_yield_from_forwarded_throw_preserves_exception_identity' => [<<<'SRC'
<?php
function identityThrowInner() {
    try {
        yield 'ready';
    } catch (Exception $exception) {
        yield $exception;
    }
}
function identityThrowOuter($inner) { yield from $inner; }
$exception = new Exception('same-instance');
$generator = identityThrowOuter(identityThrowInner());
echo $generator->current() . '|';
echo ($generator->throw($exception) === $exception ? 'same' : 'different');
SRC
, 'ready|same', 0],

    // A second throw at a later delegated suspension must reach the next catch handler.
    // Direct repeated throws provide a control for the delegated forwarding path.
    'generator_repeated_throw_direct_reaches_next_catch' => [<<<'SRC'
<?php
function directRepeatedThrowInner() {
    try {
        yield 'ready';
    } catch (Exception $exception) {
        $first = $exception->getMessage();
    }
    try {
        yield $first;
    } catch (Exception $exception) {
        yield $exception->getMessage();
    }
}
$generator = directRepeatedThrowInner();
echo $generator->current() . '|';
echo $generator->throw(new Exception('first')) . '|';
echo $generator->throw(new Exception('second'));
SRC
, 'ready|first|second', 0],

    // Distinct forwarded exceptions must reach successive catches after each catch body completes.
    'generator_yield_from_repeated_throw_distinct_objects_reaches_next_catch' => [<<<'SRC'
<?php
function distinctRepeatedThrowInner() {
    try {
        yield 'ready';
    } catch (Exception $exception) {
        $first = $exception->getMessage();
    }
    try {
        yield $first;
    } catch (Exception $exception) {
        yield $exception->getMessage();
    }
}
function distinctRepeatedThrowOuter($inner) { yield from $inner; }
$generator = distinctRepeatedThrowOuter(distinctRepeatedThrowInner());
echo $generator->current() . '|';
echo $generator->throw(new Exception('first')) . '|';
echo $generator->throw(new Exception('second'));
SRC
, 'ready|first|second', 0],

    // A three-level delegation chain must propagate an uncaught inner exception to the outer catch.
    'generator_three_level_yield_from_uncaught_inner_exception_outer_recovers' => [<<<'SRC'
<?php
function nestedThrowInner() {
    yield 'inner-ready';
    throw new Exception('nested-failure');
}
function nestedThrowMiddle($inner) { yield from $inner; }
function nestedThrowOuter($inner) {
    try {
        yield from nestedThrowMiddle($inner);
    } catch (Exception $exception) {
        yield 'caught:' . $exception->getMessage();
    }
    yield 'outer-after';
    return 'outer-return';
}
$generator = nestedThrowOuter(nestedThrowInner());
echo $generator->current() . '|';
$generator->next();
echo $generator->current() . '|';
$generator->next();
echo $generator->current() . '|';
$generator->next();
echo $generator->getReturn();
SRC
, 'inner-ready|caught:nested-failure|outer-after|outer-return', 0],

    // Completion of an empty delegate must return control to the outer body and preserve its return value.
    'generator_three_level_yield_from_empty_delegate_outer_resumes' => [<<<'SRC'
<?php
function emptyNestedDelegate() { if (false) yield 'unreachable'; return 'empty-result'; }
function emptyNestedMiddle($inner) { return yield from $inner; }
function emptyNestedOuter($inner) {
    yield 'before';
    $result = yield from emptyNestedMiddle($inner);
    yield $result;
    return 'outer-result';
}
$generator = emptyNestedOuter(emptyNestedDelegate());
echo $generator->current() . '|';
echo $generator->next() . '|';
echo $generator->current() . '|';
$generator->next();
echo $generator->getReturn();
SRC
, 'before||empty-result|outer-result', 0],

    // After a delegate returns, a later outer yield remains resumable and can finish normally.
    'generator_yield_from_completed_delegate_outer_continues' => [<<<'SRC'
<?php
function completedDelegateInner() { yield 'inner'; return 'inner-return'; }
function completedDelegateOuter($inner) {
    $result = yield from $inner;
    yield 'after:' . $result;
    return 'outer-return';
}
$generator = completedDelegateOuter(completedDelegateInner());
echo $generator->current() . '|';
echo $generator->next() . '|';
echo $generator->current() . '|';
$generator->next();
echo $generator->getReturn();
SRC
, 'inner||after:inner-return|outer-return', 0],

    // Repeated forwarded throws of one exception object must preserve identity.
    'generator_yield_from_repeated_throw_same_object_preserves_identity' => [<<<'SRC'
<?php
function repeatedIdentityThrowInner() {
    try {
        yield 'ready';
    } catch (Exception $exception) {
        $first = $exception;
    }
    try {
        yield $first;
    } catch (Exception $exception) {
        yield $exception;
    }
}
function repeatedIdentityThrowOuter($inner) { yield from $inner; }
$exception = new Exception('same-instance');
$generator = repeatedIdentityThrowOuter(repeatedIdentityThrowInner());
echo $generator->current() . '|';
echo ($generator->throw($exception) === $exception ? 'same' : 'bad') . '|';
echo ($generator->throw($exception) === $exception ? 'same' : 'bad');
SRC
, 'ready|same|same', 0],

    // throw() must also traverse a nested yield-from chain and be caught by the inner generator.
    'generator_three_level_yield_from_forwards_throw' => [<<<'SRC'
<?php
function throwChainInner() {
    try {
        yield 'ready';
    } catch (Exception $e) {
        yield 'caught:' . $e->getMessage();
    }
    yield 'after';
}
function throwChainMiddle($inner) { yield from $inner; }
function throwChainOuter($inner) { yield from throwChainMiddle($inner); }
$generator = throwChainOuter(throwChainInner());
echo $generator->current() . '|';
echo $generator->throw(new Exception('payload')) . '|';
$generator->next();
echo $generator->current();
SRC
, 'ready|caught:payload|after', 0],

    // An intermediate delegate can catch a leaf exception and continue yielding through the outer delegate.
    'generator_three_level_yield_from_middle_catches_leaf_exception_and_resumes' => [<<<'SRC'
<?php
function middleCatchLeafInner() {
    yield 'leaf-ready';
    throw new Exception('leaf-failure');
}
function middleCatchLeafMiddle($inner) {
    try {
        yield from $inner;
    } catch (Exception $exception) {
        yield 'middle-caught:' . $exception->getMessage();
    }
    yield 'middle-after';
}
function middleCatchLeafOuter($inner) {
    yield from middleCatchLeafMiddle($inner);
    yield 'outer-after';
}
foreach (middleCatchLeafOuter(middleCatchLeafInner()) as $value) {
    echo $value . '|';
}
SRC
, 'leaf-ready|middle-caught:leaf-failure|middle-after|outer-after|', 0],

    // An intermediate catch may suspend, then throw a new exception that the outer delegate catches.
    'generator_three_level_yield_from_middle_rethrows_after_catch_outer_recovers' => [<<<'SRC'
<?php
function middleRethrowLeafInner() {
    yield 'leaf-ready';
    throw new Exception('leaf-failure');
}
function middleRethrowLeafMiddle($inner) {
    try {
        yield from $inner;
    } catch (Exception $exception) {
        yield 'middle-caught:' . $exception->getMessage();
        throw new Exception('middle-rethrow');
    }
}
function middleRethrowLeafOuter($inner) {
    try {
        yield from middleRethrowLeafMiddle($inner);
    } catch (Exception $exception) {
        yield 'outer-caught:' . $exception->getMessage();
    }
    yield 'outer-after';
}
foreach (middleRethrowLeafOuter(middleRethrowLeafInner()) as $value) {
    echo $value . '|';
}
SRC
, 'leaf-ready|middle-caught:leaf-failure|outer-caught:middle-rethrow|outer-after|', 0],

    // A value returned by an intermediate generator after catching a leaf exception
    // must flow through yield-from as the expression result at the outer level.
    'generator_three_level_yield_from_middle_catch_return_value_reaches_outer' => [<<<'SRC'
<?php
function middleReturnLeafInner() {
    yield 'leaf-ready';
    throw new Exception('leaf-failure');
}
function middleReturnLeafMiddle($inner) {
    try {
        yield from $inner;
    } catch (Exception $exception) {
        yield 'middle-caught:' . $exception->getMessage();
        return 'middle-return:' . $exception->getMessage();
    }
}
function middleReturnLeafOuter($inner) {
    $result = yield from middleReturnLeafMiddle($inner);
    yield 'outer-after:' . $result;
    return 'outer-return';
}
$generator = middleReturnLeafOuter(middleReturnLeafInner());
foreach ($generator as $value) echo $value . '|';
echo $generator->getReturn();
SRC
, 'leaf-ready|middle-caught:leaf-failure|outer-after:middle-return:leaf-failure|outer-return', 0],

    // A caught leaf exception followed by an array return must preserve an independent
    // return owner across the intermediate yield-from boundary.
    'generator_three_level_yield_from_middle_catch_array_return_isolated' => [<<<'SRC'
<?php
function middleArrayReturnLeaf($inner) {
    try {
        yield from $inner;
    } catch (Exception $exception) {
        yield 'middle-caught';
        return ['value' => 41];
    }
}
function outerArrayReturnMiddle($middle) {
    $result = yield from $middle;
    $result['value'] = 99;
    yield 'outer-mutated:' . $result['value'];
    return $result;
}
function leafArrayReturnFailure() {
    yield 'leaf-ready';
    throw new Exception('leaf-failure');
}
$middle = middleArrayReturnLeaf(leafArrayReturnFailure());
$outer = outerArrayReturnMiddle($middle);
foreach ($outer as $value) echo $value . '|';
echo 'middle-return:' . $middle->getReturn()['value'] . '|';
$outerReturn = $outer->getReturn();
$outerReturn['value'] = 123;
echo 'outer-return:' . $outer->getReturn()['value'];
SRC
, 'leaf-ready|middle-caught|outer-mutated:99|middle-return:41|outer-return:99', 0],

    // An exception escaping the delegated generator must be catchable by the outer
    // generator, which must remain resumable after the yield-from expression unwinds.
    'generator_yield_from_inner_exception_caught_outer_can_continue' => [<<<'SRC'
<?php
function throwingDelegatedInner() {
    yield 'inner-pause';
    throw new Exception('delegated-failure');
}
function catchingDelegatedOuter($inner) {
    try {
        yield from $inner;
    } catch (Exception $e) {
        yield 'caught:' . $e->getMessage();
    }
    yield 'after';
}
$inner = throwingDelegatedInner();
foreach (catchingDelegatedOuter($inner) as $value) echo $value . '|';
SRC
, 'inner-pause|caught:delegated-failure|after|', 0],

    // After an inner exception is caught by the outer generator, its barrier
    // must still be restored correctly when the outer later throws on a new resume.
    'generator_nested_exception_catch_then_outer_exception_restores_caller_handler' => [<<<'SRC'
<?php
function barrierInnerFailure() {
    yield 'inner-pause';
    throw new Exception('inner-failure');
}
function barrierOuterFailure($inner) {
    try {
        yield from $inner;
    } catch (Exception $e) {
        yield 'caught:' . $e->getMessage();
    }
    yield 'outer-pause';
    throw new Exception('outer-failure');
}
$generator = barrierOuterFailure(barrierInnerFailure());
echo $generator->current() . '|';
try {
    $generator->next();
} catch (Exception $e) {
    echo 'unexpected-inner:' . $e->getMessage() . '|';
}
echo $generator->current() . '|';
$generator->next();
echo $generator->current() . '|';
try {
    $generator->next();
} catch (Exception $e) {
    echo $e->getMessage() . '|';
}
echo ($generator->valid() ? 'Y' : 'N');
SRC
, 'inner-pause|caught:inner-failure|outer-pause|outer-failure|N', 0],

    // A failed inner generator must be rejected by yield from, not treated as returned.
    'generator_yield_from_failed_inner_is_aborted' => [<<<'SRC'
<?php
function failedInnerGenerator() {
    yield 1;
    throw new Exception('inner-failed');
}
$inner = failedInnerGenerator();
$inner->current();
try { $inner->next(); } catch (Exception $e) {}
function outerAfterFailedInner($inner) {
    try {
        yield from $inner;
    } catch (Error $e) {
        echo 'caught:' . $e->getMessage() . '|';
    }
    yield 9;
}
foreach (outerAfterFailedInner($inner) as $value) echo $value;
SRC
, 'caught:Generator passed to yield from was aborted without proper return and is unable to continue|9', 0],

    // A generator with no reachable yield completes on first observation and stays closed.
    // send() must reject a reentrant resume without replacing the active sent slot.
    'generator_reentrant_send_is_rejected_without_corrupting_context' => [<<<'SRC'
<?php
$reentrantSendGenerator = null;
$reentrantSendProbe = function () use (&$reentrantSendGenerator) {
    yield 'ready';
    try {
        $reentrantSendGenerator->send('nested');
    } catch (Throwable $e) {
        echo 'caught|';
    }
    yield 'after';
};
$reentrantSendGenerator = $reentrantSendProbe();
echo $reentrantSendGenerator->current() . '|';
$reentrantSendGenerator->next();
echo $reentrantSendGenerator->current();
SRC
, 'ready|caught|after', 0],

    // throw() must reject reentrancy without replacing the active generator exception state.
    'generator_reentrant_throw_is_rejected_without_corrupting_context' => [<<<'SRC'
<?php
$reentrantThrowGenerator = null;
$reentrantThrowProbe = function () use (&$reentrantThrowGenerator) {
    yield 'ready';
    try {
        $reentrantThrowGenerator->throw(new Exception('nested'));
    } catch (Throwable $e) {
        echo 'caught|';
    }
    yield 'after';
};
$reentrantThrowGenerator = $reentrantThrowProbe();
echo $reentrantThrowGenerator->current() . '|';
$reentrantThrowGenerator->next();
echo $reentrantThrowGenerator->current();
SRC
, 'ready|caught|after', 0],

    // Argument snapshots must remain isolated until the body has bound them,
    // then be released when the generator returns.
    'generator_alias_keeps_suspended_context_reachable_after_unset' => [<<<'SRC'
<?php
class GeneratorAliasLifetimePayload { public $value = 1; }
function generatorAliasLifetime($payload) {
    yield 'pause';
    yield $payload;
    return 'done';
}
$payload = new GeneratorAliasLifetimePayload();
$first = generatorAliasLifetime($payload);
$second = $first;
$first->current();
unset($first);
$second->next();
$yielded = $second->current();
$payload = new GeneratorAliasLifetimePayload();
$payload->value = 4;
$yielded->value = 9;
$second->next();
echo $yielded->value . '|' . $payload->value . '|' . $second->getReturn();
SRC
, '9|4|done', 0],
    'generator_argument_snapshot_released_after_normal_return' => [<<<'SRC'
<?php
function snapshotThenReturn($items) {
    yield 'pause';
    return $items[0];
}
$items = ['original'];
$generator = snapshotThenReturn($items);
echo $generator->current() . '|';
$items[0] = 'caller';
$generator->next();
echo $generator->getReturn() . '|' . $items[0];
SRC
, 'pause|original|caller', 0],

    // Exceptional termination must also discard the captured argument owners.
    'generator_argument_snapshot_released_after_exception' => [<<<'SRC'
<?php
function snapshotThenFail($items) {
    yield 'pause';
    throw new Exception($items[0]);
}
$items = ['original'];
$generator = snapshotThenFail($items);
$generator->current();
$items[0] = 'caller';
try {
    $generator->next();
} catch (Exception $e) {
    echo $e->getMessage() . '|';
}
echo $items[0] . '|' . ($generator->valid() ? 'Y' : 'N');
SRC
, 'original|caller|N', 0],

    // Fifth and later arguments are copied through the generator's stack-argument snapshot.
    'generator_stack_argument_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
function snapshotFifthArgument($a, $b, $c, $d, $items) {
    yield 'pause';
    return $items[0];
}
$items = ['original'];
$generator = snapshotFifthArgument(1, 2, 3, 4, $items);
$generator->current();
$items[0] = 'caller';
$generator->next();
echo $generator->getReturn() . '|' . $items[0];
SRC
, 'original|caller', 0],

    // Variadic capture must preserve array arguments before the first resume.
    'generator_variadic_argument_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
function snapshotVariadicArgument(...$items) {
    yield 'pause';
    return $items[0][0];
}
$items = ['original'];
$generator = snapshotVariadicArgument($items);
$generator->current();
$items[0] = 'caller';
$generator->next();
echo $generator->getReturn() . '|' . $items[0];
SRC
, 'original|caller', 0],

    // Variadic arguments beyond the four register slots use the captured stack tail.
    'generator_variadic_stack_argument_snapshot_isolated_until_binding' => [<<<'SRC'
<?php
function snapshotVariadicStack($a, $b, $c, $d, ...$items) {
    yield 'pause';
    return $items[0][0];
}
$items = ['original'];
$generator = snapshotVariadicStack(1, 2, 3, 4, $items);
$generator->current();
$items[0] = 'caller';
$generator->next();
echo $generator->getReturn() . '|' . $items[0];
SRC
, 'original|caller', 0],

    // yield from must preserve a send() queued before the inner generator starts.
    'generator_yield_from_preserves_preprimed_inner_send' => [<<<'SRC'
<?php
function preprimedSendInner() {
    $received = yield 'first';
    yield 'received:' . $received;
}
function preprimedSendOuter($inner) { yield from $inner; }
$inner = preprimedSendInner();
$inner->send('queued');
foreach (preprimedSendOuter($inner) as $value) echo $value . '|';
SRC
, 'received:queued|', 0],

    // yield from must preserve a throw() queued before the inner generator starts.
    'generator_yield_from_preserves_preprimed_inner_throw' => [<<<'SRC'
<?php
function preprimedThrowInner() {
    try {
        yield 'first';
    } catch (Exception $e) {
        yield 'caught:' . $e->getMessage();
    }
}
function preprimedThrowOuter($inner) { yield from $inner; }
$inner = preprimedThrowInner();
$inner->throw(new Exception('queued'));
foreach (preprimedThrowOuter($inner) as $value) echo $value . '|';
SRC
, 'caught:queued|', 0],

    // A forwarded send replaces the inner OFF_SENT owner. A throwing finalizer
    // must not leave the slot pointing at a released value or release it twice.
    'generator_yield_from_forwarded_send_finalizer_exception_is_guarded' => [<<<'SRC'
<?php
class YieldFromSendFinalizer {
    function __destruct() {
        echo "D;";
        throw new Exception("send-finalizer");
    }
}
function yieldFromSendInner() {
    yield 'ready';
    yield 'after';
}
function yieldFromSendOuter($inner) { yield from $inner; }
$generator = yieldFromSendOuter(yieldFromSendInner());
echo $generator->current() . '|';
echo $generator->send(new YieldFromSendFinalizer()) . '|';
try {
    $generator->send('next');
} catch (Exception $exception) {
    echo 'caught:' . $exception->getMessage() . ';';
}
echo $generator->valid() ? 'T' : 'F';
SRC
, 'ready|after|D;caught:send-finalizer;F', 0],

    // Forwarded throw uses the same ownership boundary as forwarded send.
    'generator_yield_from_forwarded_throw_finalizer_exception_is_guarded' => [<<<'SRC'
<?php
class YieldFromThrowFinalizer {
    function __destruct() {
        echo "D;";
        throw new Exception("throw-finalizer");
    }
}
function yieldFromThrowInner() {
    yield 'ready';
    yield 'after';
}
function yieldFromThrowOuter($inner) { yield from $inner; }
$generator = yieldFromThrowOuter(yieldFromThrowInner());
echo $generator->current() . '|';
echo $generator->send(new YieldFromThrowFinalizer()) . '|';
try {
    $generator->throw(new Exception('forwarded'));
} catch (Exception $exception) {
    echo 'caught:' . $exception->getMessage() . ';';
}
echo $generator->valid() ? 'T' : 'F';
SRC
, 'ready|after|D;caught:throw-finalizer;F', 0],

    // A completed generator cannot be delegated a second time, but its
    // original return value remains available through getReturn().
    // Replacing OFF_SENT with the same object must retain the incoming owner before releasing the old slot.
    'generator_throw_replaces_sent_owner_with_same_exception_object' => [<<<'SRC'
<?php
function replaceSentWithSameException() {
    try {
        $received = yield 'ready';
        yield $received;
    } catch (Exception $exception) {
        yield $exception;
    }
}
$generator = replaceSentWithSameException();
$generator->current();
$exception = new Exception('same-owner');
$generator->send($exception);
$returned = $generator->throw($exception);
echo ($returned === $exception ? 'same' : 'different') . '|' . $returned->getMessage();
SRC
, 'same|same-owner', 0],

    // Re-sending the same object must acquire the replacement owner before dropping the old one.
    'generator_send_replaces_sent_owner_with_same_object' => [<<<'SRC'
<?php
class RepeatedSendObject { public $value; function __construct($value) { $this->value = $value; } }
function receiveRepeatedSameObject() {
    $first = yield 'ready';
    $second = yield $first;
    yield $second;
}
$generator = receiveRepeatedSameObject();
$generator->current();
$object = new RepeatedSendObject('stable');
$first = $generator->send($object);
$second = $generator->send($object);
echo ($first === $object ? 'same' : 'different') . '|'
    . ($second === $object ? 'same' : 'different') . '|'
    . $generator->current()->value;
SRC
, 'same|same|stable', 0],

    'generator_yield_from_completed_inner_is_rejected_but_return_survives' => [<<<'SRC'
<?php
function completedInnerForRejectedDelegation() {
    yield 'only';
    return 'inner-return';
}
function completedOuterForRejectedDelegation($inner) {
    yield from $inner;
}
$inner = completedInnerForRejectedDelegation();
foreach ($inner as $value) {}
try {
    foreach (completedOuterForRejectedDelegation($inner) as $value) {}
} catch (Error $e) {
    echo 'rejected|';
}
echo $inner->getReturn();
SRC
, 'rejected|inner-return', 0],

    // A rejected second delegation must not disturb an array return value
    // retained by the completed inner generator.
    'generator_yield_from_completed_inner_array_return_survives_rejection' => [<<<'SRC'
<?php
function completedArrayForRejectedDelegation() {
    yield 'once';
    return ['value' => 31];
}
function outerForRejectedArrayDelegation($inner) {
    yield from $inner;
}
$inner = completedArrayForRejectedDelegation();
foreach ($inner as $ignored) {}
try {
    foreach (outerForRejectedArrayDelegation($inner) as $ignored) {}
} catch (Error $e) {
    echo 'rejected|';
}
$result = $inner->getReturn();
$result['value'] = 99;
echo $inner->getReturn()['value'];
SRC
, 'rejected|31', 0],

    // A generator completed without reaching a yield is still closed and
    // must not be accepted as a fresh empty delegation.
    'generator_yield_from_no_yield_completed_inner_is_rejected' => [<<<'SRC'
<?php
function noYieldCompletedForDelegation() {
    if (false) { yield 1; }
    return 'done';
}
function outerForNoYieldCompletedDelegation($inner) {
    yield from $inner;
}
$inner = noYieldCompletedForDelegation();
$inner->valid();
try {
    foreach (outerForNoYieldCompletedDelegation($inner) as $ignored) {}
} catch (Error $e) {
    echo 'rejected|' . $inner->getReturn();
}
SRC
, 'rejected|done', 0],

    'generator_without_reachable_yield_stays_completed' => [<<<'SRC'
<?php
function noReachableYield() {
    if (false) { yield 1; }
    return 'finished';
}
$generator = noReachableYield();
echo ($generator->valid() ? 'Y' : 'N') . '|';
echo ($generator->valid() ? 'Y' : 'N') . '|';
var_export($generator->current());
echo '|';
echo $generator->getReturn();
SRC
, 'N|N|NULL|finished', 0],


    // current() returns an independently owned array; mutating the returned
    // value must not change the generator's retained yield slot.
    'generator_current_array_result_is_independent' => [<<<'SRC'
<?php
function currentArrayOwnershipProbe() { yield ['value' => 1]; }
$generator = currentArrayOwnershipProbe();
$first = $generator->current();
$first['value'] = 9;
$second = $generator->current();
echo $first['value'] . '|' . $second['value'];
SRC
, '9|1', 0],

    // send() returns an owned copy of the current yield, not the generator's
    // internal current-value slot.
    'generator_send_array_result_is_independent' => [<<<'SRC'
<?php
function sendArrayOwnershipProbe() {
    yield 'ready';
    yield ['value' => 2];
}
$generator = sendArrayOwnershipProbe();
$generator->current();
$returned = $generator->send('ignored');
$returned['value'] = 8;
echo $returned['value'] . '|' . $generator->current()['value'];
SRC
, '8|2', 0],

    // throw() has the same ownership contract when the injected exception is
    // caught and the generator yields an array from its catch block.
    'generator_throw_array_result_is_independent' => [<<<'SRC'
<?php
function throwArrayOwnershipProbe() {
    try {
        yield 'ready';
    } catch (Exception $exception) {
        yield ['value' => 3];
    }
}
$generator = throwArrayOwnershipProbe();
$generator->current();
$returned = $generator->throw(new Exception('injected'));
$returned['value'] = 9;
echo $returned['value'] . '|' . $generator->current()['value'];
SRC
, '9|3', 0],

    // Delegated yields must preserve the same independent ownership boundary:
    // mutating current()'s returned array must not alter the inner generator.
    'generator_yield_from_array_result_is_independent' => [<<<'SRC'
<?php
function delegatedArrayOwnershipInner() {
    yield ['value' => 4];
}
function delegatedArrayOwnershipOuter($inner) {
    yield from $inner;
}
$generator = delegatedArrayOwnershipOuter(delegatedArrayOwnershipInner());
$first = $generator->current();
$first['value'] = 7;
$second = $generator->current();
echo $first['value'] . '|' . $second['value'];
SRC
, '7|4', 0],


    // next() on a fresh generator starts execution and advances past the
    // first yield, leaving the second yielded key/value pair current.
    'generator_next_on_fresh_generator_advances_to_second_yield' => [<<<'SRC'
<?php
function freshNextTwoYields() {
    yield 'first';
    yield 'second';
}
$generator = freshNextTwoYields();
$generator->next();
echo $generator->current() . '|' . $generator->key() . '|' . ($generator->valid() ? 'T' : 'F');
SRC
, 'second|1|T', 0],

    // If a fresh generator has only one yield, next() consumes it and
    // completes the generator without exposing a current value or key.
    'generator_next_on_fresh_single_yield_completes' => [<<<'SRC'
<?php
function freshNextSingleYield() {
    yield 'only';
}
$generator = freshNextSingleYield();
$generator->next();
echo ($generator->valid() ? 'T' : 'F') . '|';
var_export($generator->current());
echo '|';
var_export($generator->key());
SRC
, 'F|NULL|NULL', 0],


    // rewind() is the first operation on a fresh generator: it starts the
    // body and leaves the first yielded value available without advancing.
    'generator_rewind_on_fresh_generator_starts_at_first_yield' => [<<<'SRC'
<?php
function freshRewindProbe() {
    yield 'first';
    yield 'second';
}
$generator = freshRewindProbe();
$generator->rewind();
echo $generator->current() . '|' . $generator->key() . '|' . ($generator->valid() ? 'T' : 'F');
SRC
, 'first|0|T', 0],

    // valid() also starts an unstarted generator and exposes its first yield.
    'generator_valid_on_fresh_generator_starts_at_first_yield' => [<<<'SRC'
<?php
function freshValidProbe() {
    yield 'ready';
}
$generator = freshValidProbe();
echo ($generator->valid() ? 'T' : 'F') . '|' . $generator->current() . '|' . $generator->key();
SRC
, 'T|ready|0', 0],



    // getReturn() is only valid after normal generator completion. It must
    // reject both a never-started generator and one suspended at a yield.
    'generator_getreturn_before_completion_throws' => [<<<'SRC'
<?php
function getReturnBeforeCompletionProbe() {
    yield 'pause';
    return 9;
}
$generator = getReturnBeforeCompletionProbe();
try {
    $generator->getReturn();
    echo 'fresh-no-error|';
} catch (Error $exception) {
    echo 'fresh|';
}
$generator->current();
try {
    $generator->getReturn();
    echo 'suspended-no-error|';
} catch (Error $exception) {
    echo 'suspended|';
}
$generator->next();
echo $generator->getReturn();
SRC
, 'fresh|suspended|9', 0],


    // Repeated next() calls after normal completion are inert and keep the
    // terminal current/key pair empty while preserving the return value.
    'generator_repeated_next_after_normal_completion_is_noop' => [<<<'SRC'
<?php
function repeatedNextAfterReturn() {
    yield 'only';
    return 17;
}
$generator = repeatedNextAfterReturn();
$generator->current();
$generator->next();
$generator->next();
echo ($generator->valid() ? 'Y' : 'N') . '|';
var_export($generator->current());
echo '|';
var_export($generator->key());
echo '|' . $generator->getReturn();
SRC
, 'N|NULL|NULL|17', 0],


    // send() on a normally completed generator is inert: it cannot restart
    // the body, replace the return value, or expose a current yield.
    'generator_send_after_normal_completion_is_noop' => [<<<'SRC'
<?php
function sendAfterNormalCompletion() {
    yield 'only';
    return 23;
}
$generator = sendAfterNormalCompletion();
$generator->current();
$generator->next();
var_export($generator->send('ignored'));
echo '|' . ($generator->valid() ? 'Y' : 'N') . '|';
var_export($generator->current());
echo '|' . $generator->getReturn();
SRC
, 'NULL|N|NULL|23', 0],


    // throw() on a normally completed generator propagates the supplied
    // exception to the caller without restarting or changing its return value.
    'generator_throw_after_normal_completion_propagates_without_restart' => [<<<'SRC'
<?php
function throwAfterNormalCompletion() {
    yield 'only';
    return 29;
}
$generator = throwAfterNormalCompletion();
$generator->current();
$generator->next();
try {
    $generator->throw(new Exception('after-return'));
} catch (Exception $exception) {
    echo $exception->getMessage() . '|';
}
echo ($generator->valid() ? 'Y' : 'N') . '|';
var_export($generator->current());
echo '|' . $generator->getReturn();
SRC
, 'after-return|N|NULL|29', 0],


    // rewind() after normal completion must reject restarting the generator
    // while preserving its terminal state and return value.
    'generator_rewind_after_normal_completion_throws_without_restart' => [<<<'SRC'
<?php
function rewindAfterNormalCompletion() {
    yield 'only';
    return 31;
}
$generator = rewindAfterNormalCompletion();
$generator->current();
$generator->next();
try {
    $generator->rewind();
    echo 'missed|';
} catch (Throwable $exception) {
    echo 'blocked|';
}
echo ($generator->valid() ? 'Y' : 'N') . '|';
var_export($generator->current());
echo '|' . $generator->getReturn();
SRC
, 'blocked|N|NULL|31', 0],


    // next() on a fresh generator must propagate an exception raised before
    // its first yield and leave the generator terminal rather than restartable.
    'generator_next_on_fresh_exception_before_first_yield_propagates' => [<<<'SRC'
<?php
function freshNextFailsBeforeYield() {
    throw new Exception('early-next');
    yield 'unreachable';
}
$generator = freshNextFailsBeforeYield();
try {
    $generator->next();
} catch (Exception $exception) {
    echo $exception->getMessage() . '|';
}
echo ($generator->valid() ? 'Y' : 'N') . '|';
var_export($generator->current());
SRC
, 'early-next|N|NULL', 0],

    'explode_limit_semantics' => [<<<'SRC'
<?php
echo implode('|', explode(',', 'a,b,c,d')) . '|';
echo implode('|', explode(',', 'a,b,c,d', 2)) . '|';
echo implode('|', explode(',', 'a,b,c,d', 0)) . '|';
echo implode('|', explode(',', 'a,b,c,d', -1)) . '|';
echo implode('|', explode(',', 'a,b,c,d', -2)) . '|';
echo count(explode(',', 'a,b,c,d', -4));
SRC
, 'a|b|c|d|a|b,c,d|a,b,c,d|a|b|c|a|b|0', 0],

    'explode_empty_separator_throws_value_error' => [<<<'SRC'
<?php
try {
    explode('', 'abc');
    echo 'missed';
} catch (ValueError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],

    'str_repeat_negative_count_throws_value_error' => [<<<'SRC'
<?php
try {
    str_repeat('x', -1);
    echo 'missed';
} catch (ValueError $exception) {
    echo 'blocked';
}
SRC
, 'blocked', 0],
    'str_split_non_positive_length_throws_value_error' => [<<<'SRC'
<?php
foreach ([0, -1] as $length) {
    try { str_split('abc', $length); echo 'missed|'; }
    catch (ValueError $exception) { echo 'blocked|'; }
}
SRC
, 'blocked|blocked|', 0],

    'chunk_split_non_positive_length_throws_value_error' => [<<<'SRC'
<?php
foreach ([0, -1] as $length) {
    try { chunk_split('abc', $length); echo 'missed|'; }
    catch (ValueError $exception) { echo 'blocked|'; }
}
SRC
, 'blocked|blocked|', 0],

    'wordwrap_non_positive_width_throws_value_error' => [<<<'SRC'
<?php
foreach ([0, -1] as $width) {
    try { wordwrap('abc', $width); echo 'missed|'; }
    catch (ValueError $exception) { echo 'blocked|'; }
}
SRC
, 'blocked|blocked|', 0],
    'array_fill_count_above_limit_throws_value_error' => [<<<'SRC'
<?php
try { array_fill(0, 1048577, 'x'); echo 'missed'; }
catch (ValueError $exception) { echo 'blocked'; }
SRC
, 'blocked', 0],

    'array_pad_size_above_limit_throws_value_error' => [<<<'SRC'
<?php
foreach ([1048577, -1048577] as $size) {
    try { array_pad([], $size, 0); echo 'missed|'; }
    catch (ValueError $exception) { echo 'blocked|'; }
}
SRC
, 'blocked|blocked|', 0],

    'array_change_key_case_invalid_mode_throws_value_error' => [<<<'SRC'
<?php
foreach ([-1, 2] as $mode) {
    try { array_change_key_case(['Ab' => 1], $mode); echo 'missed|'; }
    catch (ValueError $exception) { echo 'blocked|'; }
}
SRC
, 'blocked|blocked|', 0],

    'array_is_list_non_array_throws_type_error' => [<<<'SRC'
<?php
try { array_is_list('not-an-array'); echo 'missed'; }
catch (TypeError $exception) { echo 'blocked'; }
SRC
, 'blocked', 0],

    'array_replace_non_array_base_throws_type_error' => [<<<'SRC'
<?php
try { array_replace('bad', ['x' => 1]); echo 'missed'; }
catch (TypeError $exception) { echo 'blocked'; }
SRC
, 'blocked', 0],

    'array_replace_non_array_replacement_throws_type_error' => [<<<'SRC'
<?php
try { array_replace(['x' => 1], 'bad'); echo 'missed'; }
catch (TypeError $exception) { echo 'blocked'; }
SRC
, 'blocked', 0],


    'str_pad_empty_padding_throws_value_error' => [<<<'SRC'
<?php
try { str_pad('x', 4, ''); echo 'missed'; }
catch (ValueError $exception) { echo 'blocked'; }
SRC
, 'blocked', 0],
    'str_pad_invalid_mode_throws_value_error' => [<<<'SRC'
<?php
try { str_pad('x', 4, '-', 99); echo 'missed'; }
catch (ValueError $exception) { echo 'blocked'; }
SRC
, 'blocked', 0],
    'substr_count_empty_needle_throws_value_error' => [<<<'SRC'
<?php
try { substr_count('abc', ''); echo 'missed'; }
catch (ValueError $exception) { echo 'blocked'; }
SRC
, 'blocked', 0],


    'intval_base_decimal_prefix_and_sign' => [<<<'SRC'
<?php
echo intval('  -42tail ') . '|' . intval('0x2a', 0) . '|' . intval('0b1011', 0) . '|' . intval('077', 0) . '|' . intval('0x2a', 16);
SRC
, '-42|42|11|63|42', 0],
    'intval_base_digits_stop_at_invalid_character' => [<<<'SRC'
<?php
echo intval('1fZ', 16) . '|' . intval('10102', 2) . '|' . intval('z!', 36) . '|' . intval('xyz', 10);
SRC
, '31|10|35|0', 0],
    'intval_invalid_base_throws_value_error' => [<<<'SRC'
<?php
try { intval('10', 1); echo 'missed'; }
catch (ValueError $exception) { echo 'blocked'; }
SRC
, 'blocked', 0],


    'is_numeric_exponent_and_decimal_forms' => [<<<'SRC'
<?php
$values = ['1e3', '-2.5E-2', '.5', '5.', '+6.02e23', ' 12.5 '];
foreach ($values as $value) echo is_numeric($value) ? '1' : '0';
echo '|';
SRC
, '111111|', 0],
    'is_numeric_rejects_incomplete_exponents_and_malformed_values' => [<<<'SRC'
<?php
$values = ['1e', '1e+', '.', '+', '1.2.3', '1e2x', '1 2', ''];
foreach ($values as $value) echo is_numeric($value) ? '1' : '0';
SRC
, '00000000', 0],

    'generator_destroy_runs_finally' => [<<<'SRC'
<?php
function destroySingle(&$v) {
    try { yield $v[0]; } finally { $v[1] = 7; }
}
$v = [1, 2]; $copy = $v; $alias =& $v;
$g = destroySingle($v);
echo $g->current() . ",";
unset($g);
echo $alias[0] . ":" . $alias[1] . ":" . $copy[0] . ":" . $copy[1] . "|";
function destroyLeaf(&$v) { try { yield $v[0]; } finally { $v[1] = 7; } }
function destroyMid(&$v) { yield from destroyLeaf($v); }
function destroyRoot(&$v) { return yield from destroyMid($v); }
$v = [1, 2]; $copy = $v; $alias =& $v;
$g = destroyRoot($v);
echo $g->current() . ",";
unset($g);
echo $alias[0] . ":" . $alias[1] . ":" . $copy[0] . ":" . $copy[1];
SRC
, '1,1:7:1:2|1,1:7:1:2', 0],

    'generator_completion_yield_destructor_exception_releases_slot_once' => [<<<'SRC'
<?php
class CompletionYieldDestructor {
    function __destruct() {
        echo "D;";
        throw new Exception("yield-finalizer");
    }
}
function completionYieldDestructor() {
    yield new CompletionYieldDestructor();
}
$generator = completionYieldDestructor();
$generator->current();
try {
    $generator->next();
} catch (Exception $exception) {
    echo "caught:", $exception->getMessage(), ";";
}
echo $generator->valid() ? "T" : "F";
SRC
, 'D;caught:yield-finalizer;F', 0],

    'generator_close_semantics' => [<<<'SRC'
<?php
function cCreated(){ try { yield 1; } finally { echo "NO;"; } }
$g = cCreated(); $g->close();
echo ($g->valid() ? "T" : "F"), ":", ($g->current() === null ? "N" : "X"), "|";
function cSusp(&$v){ try { yield $v[0]; echo "AFTER;"; } finally { echo "FIN;"; $v[1] = 7; } }
$v = [1, 2]; $g = cSusp($v); echo $g->current(), ",";
$g->close(); echo $v[1], ","; $g->close(); echo "|";
function cCatch(){ try { yield 1; } catch (Exception $e){ echo "C;"; } finally { echo "CF;"; } }
$g = cCatch(); $g->current(); $g->close(); echo "|";
function cLifo(){ try { try { yield 1; } finally { echo "I;"; } } finally { echo "O;"; } }
$g = cLifo(); $g->current(); $g->close(); echo "|";
function cLeaf(&$v){ try { yield 1; } finally { echo "L;"; $v[] = "l"; } }
function cMid(&$v){ try { yield from cLeaf($v); } finally { echo "M;"; $v[] = "m"; } }
function cRoot(&$v){ try { yield from cMid($v); } finally { echo "R;"; $v[] = "r"; } }
$v = []; $g = cRoot($v); $g->current(); $g->close();
echo implode(",", $v), "|";
function cThrow(){ try { yield 1; } finally { echo "TF;"; throw new Exception("boom"); } }
$g = cThrow(); $g->current();
try { $g->close(); } catch (Exception $e) { echo "caught:", $e->getMessage(), ";"; }
echo ($g->valid() ? "T" : "F"), ";";
try { $g->close(); echo "no2;"; } catch (Exception $e) { echo "second;"; }
echo "|";
function cDone(){ yield 1; return 9; }
$g = cDone(); $g->current(); $g->next(); $g->close(); echo $g->getReturn();
SRC
, 'F:N|1,FIN;7,|CF;|I;O;|L;M;R;l,m,r|TF;caught:boom;F;no2;|9', 0],

    'exception_handler_restore_after_repeated_unwind' => [<<<'SRC'
<?php
function handlerProbe($i) {
    try {
        try {
            throw new Exception((string) $i);
        } finally {
            $scratch = [str_repeat("x", 96), [1, 2, 3]];
            unset($scratch);
        }
    } catch (Exception $e) {
        return (int) $e->getMessage();
    }
}
$total = 0;
for ($i = 0; $i < 32; $i++) $total += handlerProbe($i);
echo $total, "|done";
SRC
, '496|done', 0],

    'object_destructor_lifecycle' => [<<<'SRC'
<?php
class D { public $n; public $child; function __construct($n){$this->n = $n;} function __destruct(){ echo "D(",$this->n,");"; } }
$a = new D("a"); $a = new D("b"); echo "|";
$a = $a; unset($a); echo "|";
$o = new D("o"); $o->child = new D("c"); unset($o); echo "|";
class Res { public $n; static $keep; function __construct($n){$this->n = $n;} function __destruct(){ echo "R(",$this->n,");"; if ($this->n === "r") { Res::$keep = $this; } } }
$r = new Res("r"); unset($r); echo "keep;"; Res::$keep = null; echo "gone;|";
class TD { function __destruct(){ echo "TD;"; throw new Exception("boom"); } }
try { $t = new TD(); unset($t); } catch (Exception $e) { echo "caught:", $e->getMessage(), ";"; }
echo "|";
function local(){ $x = new D("local"); echo "in;"; } local();
echo "|";
function gd(){ $d = new D("gen"); try { yield 1; } finally { echo "GF;"; } }
$g = gd(); $g->current(); unset($g);
echo "|";
$shutdown = new D("end");
echo "fin";
SRC
, 'D(a);|D(b);|D(o);D(c);|R(r);keep;gone;|TD;caught:boom;|in;D(local);|GF;D(gen);|finD(end);', 0],

    'multiple_frame_destructor_cleanup' => [<<<'SRC'
<?php
class CleanupThrows { function __destruct(){ echo "A;"; throw new Exception("cleanup"); } }
class CleanupNormal { function __destruct(){ echo "B;"; } }
function cleanupFrame() {
    $first = new CleanupThrows();
    $second = new CleanupNormal();
}
try { cleanupFrame(); } catch (Exception $e) { echo "caught:", $e->getMessage(); }
SRC
, 'A;B;caught:cleanup', 0],

    'assign_ref_releases_old_target_owner' => [<<<'SRC'
<?php
class RefD { public $n; function __construct($n){$this->n = $n;} function __destruct(){ echo "D(",$this->n,");"; } }
$x = new RefD("old");
$y = 5;
$x =& $y;
echo "after:";
$y = 9;
echo $x, "|";
$z = new RefD("z");
$arr = [1];
$z =& $arr[0];
echo "bound;";
unset($z);
SRC
, 'D(old);after:9|D(z);bound;', 0],

    'async_runtime_cooperative_scheduler' => [<<<'SRC'
<?php
$f = new Future();
$order = [];
$f->then(function($v) use (&$order) { $order[] = "a:" . $v; return $v + 1; })
  ->then(function($v) use (&$order) { $order[] = "b:" . $v; });
$f->resolve(10);
$f->resolve(20);
echo implode(",", $order), "|";
$p = new Promise();
$p->then(null, function($e) { return "recovered:" . $e; })
  ->then(function($v) { echo $v; });
$p->reject("bad");
echo "|";
$loop = new EventLoop();
$log = [];
$t = $loop->spawn(function () use (&$log) {
    $log[] = "start";
    yield 5;
    $log[] = "after";
    return "done";
});
$t->onComplete(function($task) use (&$log) { $log[] = "complete:" . $task->getResult(); });
$loop->tick(); // Let the task enter its delay before the short timers are armed.
$loop->addTimer(3, function() use (&$log) { $log[] = "t3"; });
$loop->addTimer(3, function() use (&$log) { $log[] = "t3b"; });
$loop->run();
echo implode(",", $log), "|now=", $loop->now() >= 5 ? "ok" : "early", "|";
$loop2 = new EventLoop();
$deferred = new Future();
$t2 = $loop2->spawn(function() use ($deferred) { $v = yield $deferred; return $v * 2; });
$loop2->tick();
$loop2->addTimer(10, function() use ($deferred) { $deferred->resolve(21); });
$loop2->run();
echo "await=", $t2->getResult(), "|";
$ch = new Channel(2);
echo ($ch->send("x") ? "1" : "0"), ($ch->send("y") ? "1" : "0"), ($ch->send("z") ? "1" : "0"), "|";
echo $ch->receive(), $ch->receive(), "|";
$ch->close();
echo ($ch->send("w") ? "1" : "0"), "|";
$loop3 = new EventLoop();
$token = new CancellationToken();
$events = [];
$tc = $loop3->spawn(function() use (&$events) {
    try {
        $events[] = "begin";
        yield 100;
        $events[] = "after";
    } finally {
        $events[] = "finally";
    }
}, $token);
$loop3->tick();
$loop3->addTimer(5, function() use ($token, &$events) { $events[] = "cancel"; $token->cancel(); });
$loop3->run();
echo implode(",", $events), "|state=", $tc->getStateName(), "|";
SRC
, 'a:10,b:11|recovered:bad|start,t3,t3b,after,complete:done|now=ok|await=42|110|xy|0|begin,cancel,finally|state=CANCELLED|', 0],

    'async_future_adopts_fulfilled_and_rejected_futures' => [<<<'SRC'
<?php
$inner = Future::resolved(7);
$outer = Future::resolved($inner);
$chain = $outer->then(function ($v) { return Future::resolved($v + 1); });
echo $outer->getResult(), "|", $chain->getResult(), "|";
$bad = Future::rejected(new RuntimeException("nested"));
$adopted = Future::resolved($bad);
echo $adopted->isRejected() ? $adopted->getException()->getMessage() : "bad";
SRC
, '7|8|nested', 0],

    'async_future_rejects_direct_self_resolution' => [<<<'SRC'
<?php
$f = new Future();
$f->resolve($f);
echo $f->isRejected() ? get_class($f->getException()) : "bad";
SRC
, 'TypeError', 0],

    'async_future_rejects_circular_adoption' => [<<<'SRC'
<?php
$a = new Future();
$b = new Future();
$a->resolve($b);
$b->resolve($a);
echo ($a->isRejected() && $b->isRejected()) ? "rejected" : "pending";
SRC
, 'rejected', 0],

    'async_future_finally_waits_and_preserves_value' => [<<<'SRC'
<?php
$cleanup = new Future();
$result = Future::resolved("value")->finally(function () use ($cleanup) { return $cleanup; });
echo $result->isPending() ? "waiting|" : "early|";
$cleanup->resolve(true);
echo $result->isFulfilled() ? $result->getResult() : "bad";
SRC
, 'waiting|value', 0],

    'async_future_finally_preserves_rejection' => [<<<'SRC'
<?php
$original = new RuntimeException("original");
$result = Future::rejected($original)->finally(function () { return Future::resolved(true); });
echo $result->isRejected() && $result->getException() === $original ? "original" : "bad";
SRC
, 'original', 0],

    'async_future_finally_cleanup_failure_overrides' => [<<<'SRC'
<?php
$result = Future::resolved("value")->finally(function () { throw new RuntimeException("cleanup"); });
echo $result->isRejected() ? $result->getException()->getMessage() : "bad";
SRC
, 'cleanup', 0],

    'async_future_unsubscribe_last_subscriber_once' => [<<<'SRC'
<?php
$f = new Future();
$calls = 0;
$f->setOnNoSubscribers(function() use (&$calls) { $calls++; });
$id = $f->subscribe(function($v) {}, function($e) {});
$before = $f->getSubscriberCount();
$first = $f->unsubscribe($id);
$second = $f->unsubscribe($id);
echo $before, '|', $first ? 'removed' : 'missing', '|',
     $second ? 'removed' : 'missing', '|', $calls, '|',
     $f->getSubscriberCount(), '|', $f->hasSubscribers() ? 'yes' : 'no';
SRC
, '1|removed|missing|1|0|no', 0],

    'async_future_subscribe_during_settlement_is_not_lost' => [<<<'SRC'
<?php
$f = new Future();
$events = [];
$f->subscribe(function($v) use ($f, &$events) {
    $events[] = 'first-start';
    $f->subscribe(function($nested) use (&$events) { $events[] = 'nested'; }, function($e) {});
    $events[] = 'first-end';
}, function($e) {});
$f->subscribe(function($v) use (&$events) { $events[] = 'second'; }, function($e) {});
$f->resolve('ok');
echo implode(',', $events), '|', $f->getSubscriberCount();
SRC
, 'first-start,nested,first-end,second|0', 0],

    'async_future_ignores_no_subscriber_hook_installed_after_settlement' => [<<<'SRC'
<?php
$called = 0;
$fulfilled = Future::resolved('value');
$rejected = Future::rejected(new RuntimeException('failure'));
$fulfilled->setOnNoSubscribers(function() use (&$called) { $called++; });
$rejected->setOnNoSubscribers(function() use (&$called) { $called++; });
$fulfilled->unsubscribe(1);
$rejected->unsubscribe(1);
echo $fulfilled->getResult(), '|', $rejected->getException()->getMessage(), '|', $called;
SRC
, 'value|failure|0', 0],

    'async_future_settlement_disables_no_subscriber_hook' => [<<<'SRC'
<?php
$f = new Future();
$calls = 0;
$f->setOnNoSubscribers(function() use (&$calls) { $calls++; });
$id = $f->subscribe(function($v) {}, function($e) {});
$f->resolve('done');
$f->unsubscribe($id);
echo $calls, '|', $f->getSubscriberCount(), '|', $f->isFulfilled() ? 'fulfilled' : 'pending';
SRC
, '0|0|fulfilled', 0],

    'async_channel_pending_senders_resume_in_fifo_order' => [<<<'SRC'
<?php
$ch = new Channel(1);
$ch->send('buffer');
$first = $ch->sendAsync('one');
$second = $ch->sendAsync('two');
$firstValue = '';
$secondValue = '';
$first->then(function($v) use (&$firstValue) { $firstValue = $v ? 'ok' : 'bad'; });
$second->then(function($v) use (&$secondValue) { $secondValue = $v ? 'ok' : 'bad'; });
$a = $ch->receive();
$b = $ch->receive();
$c = $ch->receive();
echo $a, ',', $b, ',', $c, '|', $firstValue, ',', $secondValue;
SRC
, 'buffer,one,two|ok,ok', 0],

    'async_channel_close_wakes_all_receivers' => [<<<'SRC'
<?php
$ch = new Channel(1);
$loop = new EventLoop();
$values = [];
$t1 = $loop->spawn(function() use ($ch, &$values) { $values[] = yield $ch; });
$t2 = $loop->spawn(function() use ($ch, &$values) { $values[] = yield $ch; });
$loop->run();
$ch->close();
$loop->run();
echo count($values), '|', $values[0] === null ? 'null' : 'value', '|',
     $values[1] === null ? 'null' : 'value', '|',
     $t1->getStateName(), ',', $t2->getStateName();
SRC
, '2|null|null|COMPLETED,COMPLETED', 0],

    'eventloop_stop_preserves_remaining_due_timers' => [<<<'SRC'
<?php
$loop = new EventLoop();
$events = [];
$loop->addTimer(0, function() use ($loop, &$events) {
    $events[] = 'stop';
    $loop->stop();
});
$loop->addTimer(0, function() use (&$events) { $events[] = 'later'; });
$loop->run();
echo implode(',', $events), '|';
$loop->reset();
$loop->run();
echo implode(',', $events);
SRC
, 'stop|stop,later', 0],

    'eventloop_timer_callback_exception_isolated' => [<<<'SRC'
<?php
$loop = new EventLoop();
$events = [];
$loop->addTimer(0, function () { throw new RuntimeException("timer boom"); });
$loop->addTimer(0, function () use (&$events) { $events[] = "later"; });
$loop->run();
$errors = $loop->getCallbackErrors();
echo implode(",", $events), "|", count($errors), "|", $errors[0]->getMessage();
SRC
, 'later|1|timer boom', 0],

    'eventloop_readable_callback_exception_isolated' => [<<<'SRC'
<?php
$loop = new EventLoop();
$loop->registerReadable("bad", function () { throw new RuntimeException("read boom"); });
$loop->registerReadable("good", function () { echo "good|"; });
$loop->notifyReadable("bad");
$loop->notifyReadable("good");
$errors = $loop->drainCallbackErrors();
echo count($errors), "|", $errors[0]->getMessage(), "|", count($loop->getCallbackErrors());
SRC
, 'good|1|read boom|0', 0],

    'async_scheduler_enqueue_rejects_task_suspended_on_timer' => [<<<'SRC'
<?php
$scheduler = new Scheduler();
$task = $scheduler->createTask(function() { yield 20; return 'done'; });
$timer = $scheduler->scheduleAfter($task, 20);
$accepted = $scheduler->enqueue($task);
$scheduler->run();
echo ($accepted ? 'accepted' : 'rejected'), '|',
     $task->getStateName(), '|', $task->getResult(), '|',
     $scheduler->pendingCount(), '|', ($timer->isFired() ? 'fired' : 'pending');
SRC
, 'rejected|COMPLETED|done|0|fired', 0],

    'async_task_timer_cleanup_cannot_override_consumed_resume' => [<<<'SRC'
<?php
class ReentrantCancelTimer extends Timer {
    public $task;
    public $waitId;
    function __construct($task, $waitId) {
        parent::__construct(10, function() {});
        $this->task = $task;
        $this->waitId = $waitId;
    }
    function cancel() {
        parent::cancel();
        $this->task->resumeFromWait($this->waitId, 'cleanup-value', false);
    }
}
$scheduler = new Scheduler();
$generator = (function() { $value = yield 100; return $value; })();
$task = $scheduler->createTask($generator);
$scheduler->schedule($task);
$scheduler->tick();
$waitId = $task->getWaitId();
$timer = new ReentrantCancelTimer($task, $waitId);
$timer->markScheduled();
$task->setWaitTimer($timer);
$task->resumeFromWait($waitId, 'source-value', false);
$scheduler->run();
echo $task->getStateName(), '|', $task->getResult(), '|',
     ($timer->isCancelled() ? 'cancelled' : 'active'), '|',
     $scheduler->pendingCount();
SRC
, 'COMPLETED|source-value|cancelled|0', 0],

    'async_task_resume_isolates_wait_cleanup_exceptions' => [<<<'SRC'
<?php
class ThrowingResumeTimer extends Timer {
    function cancel() {
        parent::cancel();
        throw new RuntimeException('timer cleanup failed');
    }
}
class ThrowingResumeUnsubscribeFuture extends Future {
    function unsubscribe($id) {
        parent::unsubscribe($id);
        throw new RuntimeException('future cleanup failed');
    }
}
$scheduler = new Scheduler();
$future = new ThrowingResumeUnsubscribeFuture();
$task = $scheduler->createTask((function() use ($future) {
    $value = yield $future;
    return $value;
})());
$scheduler->schedule($task);
$scheduler->tick();
$waitId = $task->getWaitId();
$timer = new ThrowingResumeTimer(100, function() {});
$timer->markScheduled();
$task->setWaitTimer($timer);
$task->resumeFromWait($waitId, 'source-value', false);
$scheduler->run();
echo $task->getStateName(), '|', $task->getResult(), '|',
     ($timer->isCancelled() ? 'timer-cancelled' : 'timer-active'), '|',
     $future->getSubscriberCount(), '|', $scheduler->pendingCount();
SRC
, 'COMPLETED|source-value|timer-cancelled|0|0', 0],

    'async_task_cancel_isolates_wait_cleanup_exceptions' => [<<<'SRC'
<?php
class ThrowingCancelTimer extends Timer {
    function cancel() {
        parent::cancel();
        throw new RuntimeException('timer cleanup failed');
    }
}
class TrackingUnsubscribeFuture extends Future {
    public $unsubscribeCalls = 0;
    function unsubscribe($id) {
        $this->unsubscribeCalls++;
        return parent::unsubscribe($id);
    }
}
$scheduler = new Scheduler();
$future = new TrackingUnsubscribeFuture();
$task = $scheduler->createTask((function() use ($future) {
    yield $future;
})());
$scheduler->schedule($task);
$scheduler->tick();
$timer = new ThrowingCancelTimer(100, function() {});
$timer->markScheduled();
$task->setWaitTimer($timer);
$task->cancel();
echo $task->getStateName(), '|',
     ($future->getSubscriberCount() === 0 ? 'unsubscribed' : 'subscribed'), '|',
     $future->unsubscribeCalls, '|',
     ($timer->isCancelled() ? 'cancelled' : 'active'), '|',
     $scheduler->pendingCount();
SRC
, 'CANCELLED|unsubscribed|1|cancelled|0', 0],

    'async_task_completion_clears_attached_wait_timer' => [<<<'SRC'
<?php
$scheduler = new Scheduler();
$timer = new Timer(100, function() {});
$task = null;
$task = $scheduler->createTask(function() use (&$task, $timer) {
    $task->setWaitTimer($timer);
    return 'finished';
});
$timer->markScheduled();
$scheduler->schedule($task);
$scheduler->run();
echo $task->getStateName(), '|', $task->getResult(), '|',
     ($timer->isCancelled() ? 'cancelled' : 'active'), '|',
     $scheduler->pendingCount();
SRC
, 'COMPLETED|finished|cancelled|0', 0],

    'async_task_failure_clears_attached_wait_timer' => [<<<'SRC'
<?php
$scheduler = new Scheduler();
$timer = new Timer(100, function() {});
$task = null;
$task = $scheduler->createTask(function() use (&$task, $timer) {
    $task->setWaitTimer($timer);
    throw new RuntimeException('failed');
});
$timer->markScheduled();
$scheduler->schedule($task);
$scheduler->run();
echo $task->getStateName(), '|',
     ($task->getException() instanceof RuntimeException ? 'failed' : 'wrong-error'), '|',
     ($timer->isCancelled() ? 'cancelled' : 'active'), '|',
     $scheduler->pendingCount();
SRC
, 'FAILED|failed|cancelled|0', 0],

    'async_task_wait_timer_replacement_isolates_cancel_exceptions' => [<<<'SRC'
<?php
class ThrowingReentrantReplacingTimer extends Timer {
    public $task;
    public $replacement;
    function __construct($task, $replacement) {
        parent::__construct(10, function() {});
        $this->task = $task;
        $this->replacement = $replacement;
    }
    function cancel() {
        parent::cancel();
        $this->task->setWaitTimer($this->replacement);
        throw new RuntimeException('previous timer cleanup failed');
    }
}
$task = new Task(function() {});
$replacement = new Timer(30, function() {});
$previous = new ThrowingReentrantReplacingTimer($task, $replacement);
$incoming = new Timer(20, function() {});
$previous->markScheduled();
$replacement->markScheduled();
$incoming->markScheduled();
$task->setWaitTimer($previous);
$task->setWaitTimer($incoming);
echo ($previous->isCancelled() ? 'previous-cancelled' : 'previous-active'), '|',
     ($replacement->isCancelled() ? 'replacement-cancelled' : 'replacement-active'), '|',
     ($incoming->isCancelled() ? 'incoming-cancelled' : 'incoming-active');
SRC
, 'previous-cancelled|replacement-active|incoming-cancelled', 0],

    'async_task_reentrant_wait_timer_replacement_is_preserved' => [<<<'SRC'
<?php
class ReentrantReplacingTimer extends Timer {
    public $task;
    public $replacement;
    function __construct($task, $replacement) {
        parent::__construct(10, function() {});
        $this->task = $task;
        $this->replacement = $replacement;
    }
    function cancel() {
        parent::cancel();
        $this->task->setWaitTimer($this->replacement);
    }
}
$task = new Task(function() {});
$previous = new ReentrantReplacingTimer($task, new Timer(30, function() {}));
$replacement = $previous->replacement;
$incoming = new Timer(20, function() {});
$previous->markScheduled();
$replacement->markScheduled();
$incoming->markScheduled();
$task->setWaitTimer($previous);
$task->setWaitTimer($incoming);
echo ($previous->isCancelled() ? 'previous-cancelled' : 'previous-active'), '|',
     ($replacement->isCancelled() ? 'replacement-cancelled' : 'replacement-active'), '|',
     ($incoming->isCancelled() ? 'incoming-cancelled' : 'incoming-active');
SRC
, 'previous-cancelled|replacement-active|incoming-cancelled', 0],

    'async_task_replacing_wait_timer_cancels_previous_timer' => [<<<'SRC'
<?php
$first = new Timer(10, function() {});
$first->markScheduled();
$second = new Timer(20, function() {});
$second->markScheduled();
$task = new Task(function() {});
$task->setWaitTimer($first);
$task->setWaitTimer($second);
echo ($first->isCancelled() ? 'cancelled' : 'active'), '|',
     ($second->isCancelled() ? 'cancelled' : 'active');
SRC
, 'cancelled|active', 0],

    'async_scheduler_schedule_after_rejects_foreign_task' => [<<<'SRC'
<?php
$first = new Scheduler();
$second = new Scheduler();
$task = $first->createTask(function() { return 'first'; });
$timer = $second->scheduleAfter($task, 5);
$first->schedule($task);
$first->run();
echo ($timer === false ? 'rejected' : 'accepted'), '|',
     $task->getStateName(), '|', $task->getResult(), '|',
     $second->pendingCount();
SRC
, 'rejected|COMPLETED|first|0', 0],

    'async_scheduler_schedule_after_rejects_queued_task' => [<<<'SRC'
<?php
$scheduler = new Scheduler();
$task = $scheduler->spawn(function() { return 'queued'; });
$timer = $scheduler->scheduleAfter($task, 5);
$scheduler->run();
echo ($timer === false ? 'rejected' : 'accepted'), '|',
     $task->getStateName(), '|', $task->getResult();
SRC
, 'rejected|COMPLETED|queued', 0],

    'async_scheduler_schedule_after_defers_created_task' => [<<<'SRC'
<?php
$scheduler = new Scheduler();
$task = $scheduler->createTask(function() { return 'delayed'; });
$timer = $scheduler->scheduleAfter($task, 5);
$scheduler->run();
echo ($timer === false ? 'rejected' : 'accepted'), '|',
     $task->getStateName(), '|', $task->getResult(), '|',
     $scheduler->pendingCount();
SRC
, 'accepted|COMPLETED|delayed|0', 0],

    'async_scheduler_pending_count_ignores_cancelled_queued_tasks' => [<<<'SRC'
<?php
$scheduler = new Scheduler();
$task = $scheduler->spawn(function() { yield 10; });
$before = $scheduler->pendingCount();
$task->cancel();
$after = $scheduler->pendingCount();
$queueSize = $scheduler->queueSize();
$scheduler->tick();
echo $before, '|', $after, '|', $queueSize, '|',
     $scheduler->pendingCount(), '|', $scheduler->isEmpty();
SRC
, '1|0|0|0|1', 0],

    'async_scheduler_pending_count_ignores_cancelled_timers' => [<<<'SRC'
<?php
$scheduler = new Scheduler();
$timer = $scheduler->addTimer(100, function() {});
$before = $scheduler->pendingCount();
$timer->cancel();
$after = $scheduler->pendingCount();
echo $before, '|', $after, '|', ($scheduler->hasTimers() ? 'active' : 'idle');
SRC
, '1|0|idle', 0],

    'async_scheduler_queue_compacts_completed_task_before_tick' => [<<<'SRC'
<?php
$scheduler = new Scheduler();
$task = $scheduler->spawn(function() { return 'done'; });
$task->cancel();
$emptyBefore = $scheduler->isEmpty();
$worked = $scheduler->tick();
echo ($emptyBefore ? 'empty' : 'queued'), '|',
     ($worked ? 'worked' : 'idle'), '|', $scheduler->queueSize(), '|',
     $scheduler->pendingCount();
SRC
, 'empty|idle|0|0', 0],

    'async_scheduler_rejects_task_owned_by_another_scheduler' => [<<<'SRC'
<?php
$first = new Scheduler();
$second = new Scheduler();
$task = $first->spawn(function() { return 'first'; });
$accepted = $second->schedule($task);
$first->run();
$second->run();
echo ($accepted ? 'accepted' : 'rejected'), '|',
     $task->getStateName(), '|', $task->getResult(), '|',
     $first->queueSize(), '|', $second->queueSize();
SRC
, 'rejected|COMPLETED|first|0|0', 0],

    'async_task_scheduler_cannot_change_after_suspension' => [<<<'SRC'
<?php
$first = new Scheduler();
$second = new Scheduler();
$task = $first->spawn(function() { yield 10; return 'done'; });
$first->tick();
$changed = $task->setScheduler($second);
$accepted = $second->enqueue($task);
$first->run();
echo ($changed ? 'changed' : 'fixed'), '|',
     ($accepted ? 'accepted' : 'rejected'), '|',
     $task->getStateName(), '|', $task->getResult();
SRC
, 'fixed|rejected|COMPLETED|done', 0],

    'async_task_created_can_bind_to_scheduler_once' => [<<<'SRC'
<?php
$first = new Scheduler();
$second = new Scheduler();
$task = new Task(function() { return 'bound'; });
$bound = $task->setScheduler($first);
$changed = $task->setScheduler($second);
$first->schedule($task);
$first->run();
echo ($bound ? 'bound' : 'failed'), '|',
     ($changed ? 'changed' : 'fixed'), '|',
     $task->getStateName(), '|', $task->getResult();
SRC
, 'bound|fixed|COMPLETED|bound', 0],

    'async_task_cancellation_during_callable_wins_over_return_value' => [<<<'SRC'
<?php
$token = new CancellationToken();
$task = new Task(function() use ($token) {
    $token->cancel();
    return 'must-not-complete';
}, $token);
$task->start();
$task->getScheduler()->run();
echo $task->getStateName(), '|',
     $task->getFuture()->isRejected() ? 'rejected' : 'not-rejected', '|',
     $task->getResult() === null ? 'no-result' : 'has-result';
SRC
, 'CANCELLED|rejected|no-result', 0],

    'async_task_cancel_during_generator_close_is_reentrant_safe' => [<<<'SRC'
<?php
$events = [];
$task = null;
$task = new Task((function() use (&$task, &$events) {
    try {
        yield Future::resolved('ready');
    } finally {
        $events[] = 'finally';
        $events[] = $task->cancel() ? 'cancel-again' : 'already-done';
        $events[] = 'finally-end';
    }
})());
$task->start();
$task->getScheduler()->tick();
$task->cancel();
echo $task->getStateName(), '|', implode(',', $events), '|',
     $task->getFuture()->isRejected() ? 'rejected' : 'not-rejected';
SRC
, 'CANCELLED|finally,already-done,finally-end|rejected', 0],

    'async_task_cancellation_during_generator_return_wins' => [<<<'SRC'
<?php
$token = new CancellationToken();
$task = new Task((function() use ($token) {
    $token->cancel();
    return 'must-not-complete';
    yield null;
})(), $token);
$task->start();
$task->getScheduler()->run();
echo $task->getStateName(), '|',
     $task->getFuture()->isRejected() ? 'rejected' : 'not-rejected', '|',
     $task->getResult() === null ? 'no-result' : 'has-result';
SRC
, 'CANCELLED|rejected|no-result', 0],

    'async_task_cancellation_during_generator_throw_wins' => [<<<'SRC'
<?php
$token = new CancellationToken();
$task = new Task((function() use ($token) {
    try {
        yield Future::rejected(new RuntimeException('trigger'));
    } catch (Throwable $e) {
        $token->cancel();
        throw new RuntimeException('secondary');
    }
})(), $token);
$task->start();
$task->getScheduler()->run();
echo $task->getStateName(), '|',
     $task->getFuture()->isRejected() ? 'rejected' : 'not-rejected', '|',
     get_class($task->getException());
SRC
, 'CANCELLED|rejected|CancelledException', 0],

    'async_task_cancel_during_step_before_suspend' => [<<<'SRC'
<?php
$loop = new EventLoop();
$future = new Future();
$task = null;
$events = [];
$task = $loop->spawn(function() use (&$task, $future, &$events) {
    $events[] = 'start';
    $task->cancel();
    yield $future;
    $events[] = 'resumed';
});
$loop->run();
echo implode(',', $events), '|', $task->getStateName(), '|', $loop->pendingCount();
SRC
, 'start|CANCELLED|0', 0],

    'async_task_await_future_isolates_old_timer_cancel_exception' => [<<<'SRC'
<?php
class ThrowingAwaitFutureTimer extends Timer {
    function cancel() {
        parent::cancel();
        throw new RuntimeException('timer cleanup failed');
    }
}
$scheduler = new Scheduler();
$future = new Future();
$task = $scheduler->createTask((function() use ($future) {
    return yield $future;
})());
$timer = new ThrowingAwaitFutureTimer(10, function() {});
$timer->markScheduled();
$task->setWaitTimer($timer);
$scheduler->schedule($task);
$scheduler->tick();
$future->resolve('future-value');
$scheduler->run();
echo $task->getStateName(), '|', $task->getResult(), '|',
     ($timer->isCancelled() ? 'timer-cancelled' : 'timer-active'), '|',
     $future->getSubscriberCount(), '|', $scheduler->pendingCount();
SRC
, 'COMPLETED|future-value|timer-cancelled|0|0', 0],

    'async_task_await_future_isolates_stale_unsubscribe_exception' => [<<<'SRC'
<?php
class ThrowingSyncUnsubscribeFuture extends Future {
    function subscribe($onFulfilled, $onRejected) {
        $id = parent::subscribe($onFulfilled, $onRejected);
        $this->resolve('sync-value');
        return $id;
    }
    function unsubscribe($id) {
        parent::unsubscribe($id);
        throw new RuntimeException('stale unsubscribe failed');
    }
}
$scheduler = new Scheduler();
$future = new ThrowingSyncUnsubscribeFuture();
$task = $scheduler->createTask((function() use ($future) {
    return yield $future;
})());
$scheduler->schedule($task);
$scheduler->run();
echo $task->getStateName(), '|', $task->getResult(), '|',
     $future->getSubscriberCount(), '|', $scheduler->pendingCount();
SRC
, 'COMPLETED|sync-value|0|0', 0],

    'async_future_wait_id_is_declared_and_round_trips' => [<<<'SRC'
<?php
$future = new Future();
$future->setWaitId(42);
echo $future->getWaitId(), '|',
     ($future->isPending() ? 'pending' : 'settled');
SRC
, '42|pending', 0],

    'async_future_adoption_subscribe_exception_rejects_instead_of_locking' => [<<<'SRC'
<?php
class ThrowingFutureAdoptionSource extends Future {
    function subscribe($onFulfilled, $onRejected) {
        throw new RuntimeException('adoption subscribe failed');
    }
}
$target = new Future();
$accepted = $target->resolve(new ThrowingFutureAdoptionSource());
$lateResolve = $target->resolve('late-value');
echo ($accepted ? 'accepted' : 'not-accepted'), '|',
     ($target->isRejected() ? 'rejected' : 'not-rejected'), '|',
     $target->getException()->getMessage(), '|',
     ($lateResolve ? 'overwrote' : 'terminal');
SRC
, 'accepted|rejected|adoption subscribe failed|terminal', 0],

    'async_task_awaits_already_fulfilled_future_without_stale_wait' => [<<<'SRC'
<?php
$loop = new EventLoop();
$future = Future::resolved('ready');
$task = $loop->spawn(function() use ($future) {
    $value = yield $future;
    return $value . '-done';
});
$loop->run();
echo $task->getStateName(), '|', $task->getResult(), '|',
     $future->getSubscriberCount(), '|', $loop->pendingCount();
SRC
, 'COMPLETED|ready-done|0|0', 0],

    'async_task_awaits_already_rejected_future_without_stale_wait' => [<<<'SRC'
<?php
$loop = new EventLoop();
$error = new RuntimeException('already-failed');
$future = Future::rejected($error);
$task = $loop->spawn(function() use ($future) {
    yield $future;
    return 'unexpected';
});
$loop->run();
echo $task->getStateName(), '|',
     ($task->getException() === $error ? 'same-error' : 'different-error'), '|',
     $future->getSubscriberCount(), '|', $loop->pendingCount();
SRC
, 'FAILED|same-error|0|0', 0],

    'async_future_no_subscribers_exception_does_not_break_task_cancellation' => [<<<'SRC'
<?php
$loop = new EventLoop();
$future = new Future();
$future->setOnNoSubscribers(function() { throw new RuntimeException('cleanup failed'); });
$token = new CancellationToken();
$completed = 0;
$task = $loop->spawn(function() use ($future) {
    yield $future;
}, $token);
$task->onComplete(function() use (&$completed) { $completed++; });
$loop->tick();
$token->cancel();
echo $task->getStateName(), '|', $completed, '|',
     $future->getSubscriberCount(), '|', $loop->pendingCount();
SRC
, 'CANCELLED|1|0|0', 0],

    'async_cancellation_token_late_callback_exception_isolated' => [<<<'SRC'
<?php
$token = new CancellationToken();
$token->cancel();
$called = 0;
$id = $token->onCancel(function() use (&$called) {
    $called++;
    throw new RuntimeException('late callback failed');
});
echo $id, '|', $called, '|', ($token->isCancelled() ? 'cancelled' : 'active');
SRC
, '0|1|cancelled', 0],

    'async_task_created_with_pre_cancelled_token_is_terminal' => [<<<'SRC'
<?php
$token = new CancellationToken();
$token->cancel();
$called = 0;
$task = new Task(function() use (&$called) { $called++; }, $token);
echo $task->getStateName(), '|', $called, '|',
     ($task->getFuture()->isRejected() ? 'rejected' : 'pending'), '|',
     $task->getToken()->isCancelled();
SRC
, 'CANCELLED|0|rejected|1', 0],

    'async_task_resume_wait_cleanup_hook_cannot_override_reentrant_cancel' => [<<<'SRC'
<?php
$loop = new EventLoop();
$future = new Future();
$task = null;
$future->setOnNoSubscribers(function() use (&$task) {
    $task->cancel();
});
$task = $loop->spawn(function() use ($future) {
    yield $future;
    return 'must-not-resume';
});
$loop->tick();
$task->resumeFromWait($task->getWaitId(), 'manual', false);
echo $task->getStateName(), '|',
     ($task->getFuture()->isRejected() ? 'rejected' : 'pending'), '|',
     $future->getSubscriberCount(), '|', $loop->pendingCount();
SRC
, 'CANCELLED|rejected|0|0', 0],

    'async_task_await_future_timer_cleanup_cancellation_is_terminal' => [<<<'SRC'
<?php
class CancelOnTimerCleanup {
    public $token;
    function cancel() { $this->token->cancel(); }
}
$loop = new EventLoop();
$future = new Future();
$token = new CancellationToken();
$task = $loop->spawn(function() use ($future) {
    yield $future;
}, $token);
$timer = new CancelOnTimerCleanup();
$timer->token = $token;
$task->setWaitTimer($timer);
$loop->run();
echo $task->getStateName(), '|',
     ($task->getFuture()->isRejected() ? 'rejected' : 'pending'), '|',
     $future->getSubscriberCount(), '|', $loop->pendingCount();
SRC
, 'CANCELLED|rejected|0|0', 0],

    'async_task_cancel_cleanup_cannot_reenter_wait' => [<<<'SRC'
<?php
$loop = new EventLoop();
$future = new Future();
$token = new CancellationToken();
$task = null;
$future->setOnNoSubscribers(function() use (&$task) {
    $task->resumeFromWait($task->getWaitId(), 'late', false);
});
$task = $loop->spawn(function() use ($future) {
    yield $future;
}, $token);
$loop->tick();
$token->cancel();
$loop->run();
echo $task->getStateName(), '|',
     ($task->getFuture()->isRejected() ? 'rejected' : 'pending'), '|',
     $future->getSubscriberCount(), '|', $loop->pendingCount();
SRC
, 'CANCELLED|rejected|0|0', 0],

    'async_task_resume_timer_cleanup_reentrancy_is_guarded' => [<<<'SRC'
<?php
class ReentrantWaitTimer {
    public $task;
    public $waitId;
    function cancel() {
        $this->task->resumeFromWait($this->waitId, 'inner', false);
    }
}
$loop = new EventLoop();
$future = new Future();
$task = $loop->spawn(function() use ($future) {
    return yield $future;
});
$loop->tick();
$timer = new ReentrantWaitTimer();
$timer->task = $task;
$timer->waitId = $task->getWaitId();
$task->setWaitTimer($timer);
$task->resumeFromWait($timer->waitId, 'outer', false);
$loop->run();
echo $task->getStateName(), '|', $task->getResult(), '|',
     $future->getSubscriberCount(), '|', $loop->pendingCount();
SRC
, 'COMPLETED|outer|0|0', 0],

    'async_task_wait_cleanup_cannot_override_consumed_resume' => [<<<'SRC'
<?php
$loop = new EventLoop();
$future = new Future();
$task = $loop->spawn(function() use ($future) {
    $value = yield $future;
    return $value;
});
$loop->tick();
$waitId = $task->getWaitId();
$future->setOnNoSubscribers(function() use ($task, $waitId) {
    $task->resumeFromWait($waitId, 'cleanup-value', false);
});
$task->resumeFromWait($waitId, 'source-value', false);
$loop->run();
echo $task->getStateName(), '|', $task->getResult(), '|',
     $future->getSubscriberCount(), '|', $loop->pendingCount();
SRC
, 'COMPLETED|source-value|0|0', 0],

    'async_task_duplicate_wait_resume_is_ignored' => [<<<'SRC'
<?php
$loop = new EventLoop();
$future = new Future();
$task = $loop->spawn(function() use ($future) {
    $value = yield $future;
    return $value;
});
$loop->tick();
$waitId = $task->getWaitId();
$task->resumeFromWait($waitId, 'first', false);
$task->resumeFromWait($waitId, 'second', false);
$loop->run();
echo $task->getStateName(), '|', $task->getResult(), '|', $loop->pendingCount();
SRC
, 'COMPLETED|first|0', 0],

    'async_future_wait_cancellation_unsubscribes' => [<<<'SRC'
<?php
$loop = new EventLoop();
$future = new Future();
$token = new CancellationToken();
$events = [];
$task = $loop->spawn(function() use ($future, &$events) {
    $events[] = 'waiting';
    yield $future;
    $events[] = 'resumed';
}, $token);
// Drive the task into its Future wait before starting the short timers.
// This keeps the cancellation assertion deterministic on heavily loaded CI
// workers where the timer may otherwise fire before the task's first step.
$loop->tick();
$loop->addTimer(2, function() use ($token, &$events) {
    $events[] = 'cancel';
    $token->cancel();
});
$loop->addTimer(4, function() use ($future) { $future->resolve('late'); });
$loop->run();
echo implode(',', $events), '|', $task->getStateName(), '|', $loop->pendingCount();
SRC
, 'waiting,cancel|CANCELLED|0', 0],

    'async_channel_cancelled_receive_removes_waiter' => [<<<'SRC'
<?php
$ch = new Channel(1);
$loop = new EventLoop();
$token = new CancellationToken();
$task = $loop->spawn(function() use ($ch) {
    yield $ch;
}, $token);
// Ensure the receive waiter is registered before the cancellation timer starts.
$loop->tick();
$loop->addTimer(1, function() use ($token) { $token->cancel(); });
$loop->run();
// Queue the first value only after cancellation: it must not be consumed
// by the cancelled receive waiter.
$ch->send('first');
$first = $ch->receive();
$sent = $ch->send('second');
$second = $ch->receive();
echo $task->getStateName(), '|', $first, '|', $sent ? 'sent' : 'blocked', '|', $second;
SRC
, 'CANCELLED|first|sent|second', 0],

    'async_channel_waiter_ids_survive_queue_consumption' => [<<<'SRC'
<?php
$ch = new Channel(1);
$loop = new EventLoop();
$token1 = new CancellationToken();
$token2 = new CancellationToken();
$first = '';
$second = '';
$t1 = $loop->spawn(function() use ($ch, &$first) { $first = yield $ch; }, $token1);
$t2 = $loop->spawn(function() use ($ch, &$second) { $second = yield $ch; }, $token2);
$loop->run();
$ch->send('one');
$token2->cancel();
$ch->send('two');
$loop->run();
echo $first, '|', $ch->receive(), '|', $t2->getStateName();
SRC
, 'one|two|CANCELLED', 0],

    'async_channel_zero_capacity_sync_receive_matches_waiting_sender' => [<<<'SRC'
<?php
$ch = new Channel(0);
$send = $ch->sendAsync('rendezvous');
$value = $ch->receive();
echo $value, '|', $send->getResult() ? 'sent' : 'pending';
SRC
, 'rendezvous|sent', 0],

    'async_channel_zero_capacity_async_receive_matches_waiting_sender' => [<<<'SRC'
<?php
$ch = new Channel(0);
$send = $ch->sendAsync('rendezvous');
$receive = $ch->receiveAsync();
echo $receive->getResult(), '|', $send->getResult() ? 'sent' : 'pending';
SRC
, 'rendezvous|sent', 0],

    'async_channel_settled_receiver_does_not_consume_send' => [<<<'SRC'
<?php
$ch = new Channel(0);
$stale = $ch->receiveAsync();
$stale->resolve('external');
$live = $ch->receiveAsync();
$ch->send('message');
echo $stale->getResult(), '|', $live->getResult();
SRC
, 'external|message', 0],

    'async_channel_settled_sender_does_not_lose_value' => [<<<'SRC'
<?php
$ch = new Channel(1);
$ch->send('buffered');
$stale = $ch->sendAsync('preserved');
$stale->resolve('external');
echo $ch->receive(), '|', $ch->receive();
SRC
, 'buffered|preserved', 0],

    'async_channel_adopted_sender_ack_does_not_drop_accepted_value' => [<<<'SRC'
<?php
$ch = new Channel(1);
$ch->send('buffered');
$send = $ch->sendAsync('preserved');
$gate = new Future();
$send->resolve($gate);
$first = $ch->receive();
$second = $ch->receive();
$gate->resolve(true);
echo $first, '|', $second, '|',
     $send->isFulfilled() && $send->getResult() === true ? 'sent' : 'pending';
SRC
, 'buffered|preserved|sent', 0],

    'async_channel_zero_capacity_waiting_senders_resume_in_fifo_order' => [<<<'SRC'
<?php
$ch = new Channel(0);
$first = $ch->sendAsync('one');
$second = $ch->sendAsync('two');
$a = $ch->receiveAsync();
$b = $ch->receiveAsync();
echo $a->getResult(), ',', $b->getResult(), '|',
     $first->getResult() ? 'ok' : 'bad', ',', $second->getResult() ? 'ok' : 'bad';
SRC
, 'one,two|ok,ok', 0],

    'async_channel_close_preserves_buffered_fifo_values' => [<<<'SRC'
<?php
$ch = new Channel(3);
$ch->send('one');
$ch->send('two');
$ch->send('three');
$ch->close();
$a = $ch->receiveAsync();
$b = $ch->receiveAsync();
$c = $ch->receive();
$d = $ch->receiveAsync();
echo $a->getResult(), ',', $b->getResult(), ',', $c, '|',
     $d->getResult() === null ? 'closed' : 'unexpected';
SRC
, 'one,two,three|closed', 0],

    'async_channel_close_rejects_zero_capacity_sender' => [<<<'SRC'
<?php
$ch = new Channel(0);
$send = $ch->sendAsync('never-delivered');
$error = '';
$send->catch(function($e) use (&$error) { $error = $e->getMessage(); });
$ch->close();
$receive = $ch->receiveAsync();
echo $error, '|', $receive->getResult() === null ? 'closed' : 'unexpected';
SRC
, 'Channel closed|closed', 0],

    'async_channel_close_releases_waiters' => [<<<'SRC'
<?php
$ch = new Channel(1);
$ch->send('buffered');
$send = $ch->sendAsync('blocked');
$sendResult = '';
$send->catch(function($e) use (&$sendResult) {
    $sendResult = get_class($e) . ':' . $e->getMessage();
});
$ch->close();
$receive = $ch->receiveAsync();
$receiveResult = '';
$receive->then(function($v) use (&$receiveResult) {
    $receiveResult = $v === null ? 'null' : $v;
});
echo $sendResult, '|', $receiveResult, '|';
echo $ch->receive() === null ? 'drained' : 'unexpected';
SRC
, 'RuntimeException:Channel closed|buffered|drained', 0],

    'eventloop_timer_waits_without_io' => [<<<'SRC'
<?php
$loop = new EventLoop();
$events = [];
$loop->addTimer(4, function() use (&$events) { $events[] = 'fired'; });
$loop->run();
echo implode(',', $events), '|', $loop->now() >= 4 ? 'ok' : 'early';
SRC
, 'fired|ok', 0],

    'eventloop_real_io_readiness' => [<<<'SRC'
<?php
$path = 'tests/_selftest_poll_fixture.bin';
$n = file_put_contents($path, "AotPollFixture\n");
$loop = new EventLoop();
$events = [];
$fd = $loop->watchFile($path, function($d) use (&$events, $loop) {
    $events[] = "ready";
    $loop->unregisterFd($d);
    $events[] = __aot_fd_close($d) ? "closed" : "cfail";
});
$o = [];
$o[] = $fd !== false ? "fd" : "bad";
$o[] = 'fc:' . $loop->fdCount();
$o[] = $loop->poll() ? "polled" : "idle";
$o[] = 'fc2:' . $loop->fdCount();
$o[] = $loop->poll() ? "twice" : "empty";
$o[] = $loop->waitReadable(99999) ? "badfd" : "badfdRejected";
$m1 = __aot_fd_open($path);
$m2 = __aot_fd_open($path);
$o[] = __aot_poll_wait(pack("P", $m1) . pack("P", $m2), 0) ? "multi" : "nomulti";
$o[] = __aot_poll_wait(pack("P", 99999), 0) ? "badmulti" : "badmultiRejected";
__aot_fd_close($m1);
__aot_fd_close($m2);
$loop2 = new EventLoop();
$order = "";
$fd2 = $loop2->watchFile($path, function($d) use (&$order, $loop2) {
    $order .= "R";
    $loop2->unregisterFd($d);
    __aot_fd_close($d);
});
$loop2->addTimer(2, function() use (&$order) { $order .= "T"; });
$loop2->run();
$o[] = "order:" . $order;
$loop3 = new EventLoop();
$o[] = $loop3->watchFile('tests/__never_exists_poll__.bin', function($d) {}) === false ? "nofile" : "unexpected";
echo implode("|", $o) . "|" . implode(",", $events) . "|" . $n;
SRC
, 'fd|fc:1|polled|fc2:0|empty|badfdRejected|multi|badmultiRejected|order:RT|nofile|ready,closed|15', 0],

    'eventloop_run_keeps_registered_fd_alive' => [<<<'SRC'
<?php
$pair = __aot_pipe_new();
$r = __aot_pipe_read_fd($pair);
$w = __aot_pipe_write_fd($pair);
$loop = new EventLoop();
$got = '';
$loop->registerFd($r, function($fd) use (&$got, $loop) {
    $got .= __aot_fd_read($fd, 32);
    $loop->unregisterFd($fd);
});
$writer = new Thread(function() use ($w) {
    Thread::sleep(3);
    __aot_fd_write($w, 'later');
});
$writer->start();
$loop->run();
$writer->join();
__aot_fd_close($r);
__aot_fd_close($w);
echo $got;
SRC
    , 'later', 0],

    'eventloop_pipe_blocking_io' => [<<<'SRC'
<?php
$pair = __aot_pipe_new();
$r = __aot_pipe_read_fd($pair);
$w = __aot_pipe_write_fd($pair);
$loop = new EventLoop();
$got = "";
$loop->registerFd($r, function($fd) use (&$got, $loop) {
    $got .= __aot_fd_read($fd, 32);
    $loop->unregisterFd($fd);
});
$idle = $loop->poll(10) ? "early" : "timeout";
$nw = __aot_fd_write($w, "ping");
$ready = $loop->poll(100) ? "ready" : "stuck";
__aot_fd_close($r);
__aot_fd_close($w);
echo $idle, "|", $nw, "|", $ready, "|", $got;
SRC
, 'timeout|4|ready|ping', 0],

    'never_return_type_termination' => [<<<'SRC'
<?php
function nv($x): never {
    if ($x > 0) {
        throw new Exception("p" . $x);
    } else {
        throw new Exception("n" . $x);
    }
}
class NeverK { function stop(): never { throw new RuntimeException("m"); } }
$f = function(): never { throw new Exception("c"); };
try { nv(1); } catch (Exception $e) { echo $e->getMessage(), "|"; }
try { (new NeverK())->stop(); } catch (Exception $e) { echo $e->getMessage(), "|"; }
try { $f(); } catch (Exception $e) { echo $e->getMessage(), "|"; }
try { nv(0); } catch (Exception $e) { echo $e->getMessage(), "|"; }
echo "ok";
SRC
, 'p1|m|c|n0|ok', 0],

    'dynamic_method_name_dispatch' => [<<<'SRC'
<?php
class DynM {
    function add($a, $b = 1) { return $a + $b; }
    function hi() { return "hi"; }
    function join3($a, $b, $c) { return $a . "-" . $b . "-" . $c; }
}
function pick($s) { return $s; }
function invokeWith($obj, $name, $x) { return $obj->$name($x); }
$o = new DynM();
$m = pick("add");
echo $o->$m(4), "|", $o->$m(4, 5), "|";
$n = pick("hi");
echo $o->$n(), "|";
$j = pick("join3");
echo $o->$j(1, 2, 3), "|";
echo invokeWith($o, "add", 9), "|";
$bad = pick("nope");
echo $o->$bad() === null ? "N" : "X";
SRC
, '5|9|hi|1-2-3|10|N', 0],

    'reference_return_aliasing' => [<<<'SRC'
<?php
function &counter() { static $n = 0; return $n; }
$c = &counter();
$c = $c + 5;
echo counter(), ";";
$v = counter();
$v = 42;
echo counter(), ";";
class RefBox {
    public $arr = [10, 20];
    function &item($i) { return $this->arr[$i]; }
    function read($i) { return $this->arr[$i]; }
    static function &sref() { static $s = "init"; return $s; }
}
$b = new RefBox();
$r = &$b->item(1);
$r = 99;
echo $b->read(1), ";";
$r2 = &$b->item(0);
$r2 = "x";
echo $b->item(0), ";";
$g = &RefBox::sref();
$g = "changed";
echo RefBox::sref(), ";";
$outer = 7;
$fn = function &() use (&$outer) { return $outer; };
$alias = &$fn();
$alias = 21;
echo $outer, ";", $fn(), ";";
function &arrref(&$a, $k) { return $a[$k]; }
$data = ["a" => 1, "b" => 2];
$ra = &arrref($data, "b");
$ra = 55;
echo $data["b"], ";";
function &staticRet() { static $sv = "S0"; return $sv; }
$sr = &staticRet();
$sr = "S1";
echo staticRet(), ";";
function &finRet(&$x) { try { return $x; } finally { $x = $x + 1; } }
$fv = 10;
$fr = &finRet($fv);
echo $fv, ",", $fr, ";";
$fr = 100;
echo $fv, ";";
function plainVal() { return "plain"; }
$pv = &plainVal();
$pv = "x";
echo plainVal(), ";";
function passThrough($o, $i) { return $o->item($i); }
echo passThrough($b, 1), ";";
$m = "item";
echo $b->$m(1);
SRC
, '5;5;99;x;changed;21;21;55;S1;11,11;100;plain;99;99', 0],

    'reference_return_conditional_prebox' => [<<<'SRC'
<?php
function &condRef($flag) {
    $x = 7;
    if ($flag) { return $x; }
    echo "N", $x, ";";
    $y = 9;
    return $y;
}
echo condRef(false), ",";
$r = &condRef(true);
$r = 42;
echo $r;
SRC
, 'N7;9,42', 0],

    'reference_return_forwarding_and_lifetime' => [<<<'SRC'
<?php
class RefBox2 {
    public $arr = [10, 20];
    function &item($i) { return $this->arr[$i]; }
    function read($i) { return $this->arr[$i]; }
}
function &viaUnknown($o) { return $o->item(1); }
function &forwardRef() { static $slot = 3; return $slot; }
function &wrapRef() { return forwardRef(); }
$b = new RefBox2();
$u = &viaUnknown($b);
$u = 123;
echo $b->read(1), "|";
function aliasFrom($o) { $x = &$o->item(0); return $x; }
echo aliasFrom($b), "|";
$w = &wrapRef();
$w = 8;
echo forwardRef(), "|";
$items = [];
$items[] = &forwardRef();
$items[0] = 9;
echo forwardRef(), "|";
class RefTarget { public $n; function __construct($n){$this->n=$n;} function __destruct(){ echo "D(",$this->n,");"; } }
function &makeRefObj() { $o = new RefTarget("ref"); return $o; }
$r = &makeRefObj();
echo $r->n, "|";
$r = null;
echo "after|";
$v = makeRefObj();
echo $v->n, "|";
unset($v);
echo "end";
SRC
, '123|10|8|9|ref|D(ref);after|ref|D(ref);end', 0],

    'reference_return_inherited_override' => [<<<'SRC'
<?php
class RefBase { function f(){ return "A"; } }
class RefSub extends RefBase { function &f(){ static $x = "B"; return $x; } }
function callRefF(RefBase $a){ return $a->f(); }
$b = new RefSub();
echo callRefF($b), "|";
$r = &$b->f();
$r = "X";
echo callRefF($b), "|", $b->f();
SRC
, 'B|X|X', 0],

    'reference_return_arrow_and_adapters' => [<<<'SRC'
<?php
function &refFn() { static $x = 1; return $x; }
function plainFn() { return "P"; }
class RC { public $arr = [10, 20]; function &item($i) { return $this->arr[$i]; } static function &sref() { static $s = "S"; return $s; } }
$data = [1, 2];
$pick = fn&(&$a, $i) => $a[$i];
$r = &$pick($data, 1);
$r = 9;
echo $data[1], "|", $pick($data, 1), "|";
$b = new RC();
$get = fn&() => $b->item(0);
$m = &$get();
$m = 77;
echo $b->item(0), "|";
$fref = refFn(...);
$fr = &$fref();
$fr = 5;
echo refFn(), "|", $fref(), "|";
$sref = RC::sref(...);
$sr = &$sref();
$sr = "T";
echo RC::sref(), "|";
$iref = $b->item(...);
$ir = &$iref(1);
$ir = 88;
echo $b->item(1), "|";
$pf = plainFn(...);
echo $pf(), "|";
$pv = &$pf();
$pv = "Q";
echo plainFn(), "|";
$x = &call_user_func('refFn');
$x = 6;
echo refFn(), "|";
$y = &call_user_func_array([$b, 'item'], [1]);
$y = 99;
echo $b->item(1), "|";
$q = 1;
$cl = function &() use (&$q) { return $q; };
$z = &call_user_func($cl);
$z = 4;
echo $q;
SRC
, '9|9|77|5|5|T|88|P|P|6|99|4', 0],

    'property_reference_returns_and_bindings' => [<<<'SRC'
<?php
class P {
    public $v = 1;
    public $s = "hi";
    static $sv = 10;
    function &get() { return $this->v; }
    function &getStr() { return $this->s; }
    static function &sget() { return self::$sv; }
    function read() { return $this->v . ":" . $this->s; }
    static function sread() { return self::$sv; }
}
$p = new P();
$out = [];
$r = &$p->get();
$out[] = $r;
$r = 42;
$out[] = $p->v;
$out[] = $p->read();
$p->v = 7;
$out[] = $r;
$rs = &$p->getStr();
$rs = "bye";
$out[] = $p->s;
$p->s = "again";
$out[] = $rs;
$sr = &P::sget();
$sr = 99;
$out[] = P::sread();
P::$sv = 33;
$out[] = $sr;
$x = 100;
$p->v =& $x;
$x = 123;
$out[] = $p->v;
$p->v = 5;
$out[] = $x;
$y = 200;
P::$sv =& $y;
$y = 234;
$out[] = P::$sv;
P::$sv = 6;
$out[] = $y;
$q = &$p->v;
$q = 77;
$out[] = $x;
$c = &P::$sv;
$c = 88;
$out[] = $y;
$arr = [];
$arr[] = &$p->get();
$arr[0] = 555;
$out[] = $p->v;
echo implode("|", $out);
$name = "v";
$z = 10;
$p->{$name} =& $z;
$z = 20;
echo "|", $p->v, "|", $z;
$p->{$name} = 30;
echo "|", $z;
$rs = &$p->getStr();
$p->s .= "!";
echo "|", $rs;
$sr = &P::sget();
P::$sv = "S";
P::$sv .= "T";
echo "|", $sr;
$propName = "s";
$p->{$propName} .= "?";
echo "|", $rs;
SRC
, '1|42|42:hi|7|bye|again|99|33|123|5|234|6|77|88|555|20|20|30|again!|ST|again!?', 0],

    'reference_assignment_property_and_bucket_targets' => [<<<'SRC'
<?php
class RefBindBox {
    public $p = 1;
    public $q = 2;
    public $arr = [1, 2, 3];
    public static $sp = 3;
    public function bindName($name, &$src) {
        $this->$name = &$src;
        $this->$name = 333;
    }
}
function refBindDynTarget($obj, $name, &$src) {
    $obj->$name = &$src;
    $obj->$name = 444;
}
function &refBindByRef(&$x) { return $x; }
function refBindByVal() { return 50; }

$k = new RefBindBox();
$arr = [10, 20];
$out = [];

$k->p = &$arr[1];
$k->p = 21;
$out[] = $arr[1];
$arr[1] = 22;
$out[] = $k->p;

$k->p = &RefBindBox::$sp;
$k->p = 23;
$out[] = RefBindBox::$sp . ":" . $k->p;

RefBindBox::$sp = &$k->q;
$k->q = 25;
$out[] = RefBindBox::$sp . ":" . $k->q;

RefBindBox::$sp = &$arr[1];
$arr[1] = 26;
$out[] = RefBindBox::$sp . ":" . $k->p;

$arr[0] = &RefBindBox::$sp;
$arr[0] = 24;
$out[] = RefBindBox::$sp . ":" . $arr[0];

$w = 40;
$k->p = &refBindByRef($w);
$k->p = 41;
$out[] = $w;

$k->p = &refBindByVal();
$k->p = 51;
$out[] = $k->p;

$m = [[1, 2], [3, 4]];
$k->p = &$m[0][0];
$k->p = 78;
$out[] = $m[0][0];

$k->p = &$k->q;
$k->p = 80;
$out[] = $k->q;

$n = [1];
$k->p = &$n[];
$k->p = 81;
$out[] = implode(",", $n);

$v = 10;
$k->arr[0] = &$v;
$k->arr[0] = 11;
$out[] = $v . ":" . $k->arr[0];

$z = 60;
$k->bindName("q", $z);
$out[] = $z . ":" . $k->q;
$w2 = 7;
refBindDynTarget($k, "p", $w2);
$out[] = $w2 . ":" . $k->p;

$fa = [30, 31];
$copy = $fa;
$k->p = &$fa[1];
$k->p = 99;
$out[] = implode(",", $fa) . "/" . implode(",", $copy);

$alias = [];
$alias[0] = &$k->p;
$k->p = 100;
unset($k->p);
$out[] = $alias[0];
$k->p = 5;
$out[] = $k->p . ":" . $alias[0];

// Dynamic source property alias.
$q = 0;
$name = "q";
$q = &$k->$name;
$q = 77;
$out[] = $k->q;

echo implode("|", $out);
SRC
, '21|22|23:23|25:25|26:23|24:24|41|51|78|80|1,81|11:11|333:333|444:444|30,99/30,31|100|5:100|77', 0],

    'dynamic_method_name_apply_args' => [<<<'SRC'
<?php
class DMApply {
    function sum($a, $b, $c, $d, $e = 10) { return $a + $b + $c + $d + $e; }
    function joinAll(...$parts) { return implode("-", $parts); }
}
$o = new DMApply();
$name = "sum";
$out = [];
$out[] = $o->$name(1, 2, 3, 4);
$out[] = $o->$name(1, 2, 3, 4, 5);
$name = "joinAll";
$parts = ["a", "b", "c", "d"];
$out[] = $o->$name(...$parts);
$out[] = $o->$name("x", ...$parts);
echo implode("|", $out);
SRC
, '20|15|a-b-c-d|x-a-b-c-d', 0],

    'static_context_late_static_binding' => [<<<'SRC'
<?php
class LsbA {
    static function who() { return static::class; }
    static function create() { return new static(); }
    static function call() { return static::who() . ":" . static::class; }
    static function viaSelf() { return self::who() . ":" . static::class; }
    static function explicit() { return LsbB::who() . ":" . static::class; }
}
class LsbB extends LsbA {}
$out = [];
$out[] = LsbA::who();
$out[] = LsbB::who();
$out[] = get_class(LsbB::create());
$out[] = LsbB::call();
$out[] = LsbB::viaSelf();
$out[] = LsbB::explicit();
$out[] = LsbA::viaSelf();
echo implode("|", $out);
class BaseL {
    public $v = "B";
    static function args(...$parts) { return static::class . ":" . implode(",", $parts); }
    static function create() { return new static(); }
    static function chain() { return static::create()->v . ":" . static::class; }
}
class SubL extends BaseL { public $v = "S"; }
echo "|", BaseL::args(1, 2), "|", SubL::args(...[3, 4]), "|", get_class(SubL::create()), "|", SubL::chain(), "|", BaseL::chain();
SRC
, 'LsbA|LsbB|LsbB|LsbB:LsbB|LsbB:LsbB|LsbB:LsbB|LsbA:LsbA|BaseL:1,2|SubL:3,4|SubL|S:SubL|B:BaseL', 0],

    'byref_generator_declaration' => [<<<'SRC'
<?php
function &g($n) { static $x = 5; yield $n; yield $n + 1; return $x; }
class C { static function &m() { static $s = 9; yield 1; return $s; } }
$it = g(2);
$out = [];
foreach ($it as $v) $out[] = $v;
$out[] = $it->getReturn();
$r = &g(7);
$out[] = get_class($r);
$out[] = $r->current();
$it2 = C::m();
foreach ($it2 as $v) $out[] = $v;
$out[] = $it2->getReturn();
$clo = function &($n) { yield $n; return $n * 2; };
$it3 = $clo(3);
foreach ($it3 as $v) $out[] = $v;
$out[] = $it3->getReturn();
echo implode("|", $out);
SRC
, '2|3|5|Generator|7|1|9|3|6', 0],

    'byref_generator_iteration' => [<<<'SRC'
<?php
function &gen() {
    $x = 1;
    $sent = yield 5 => $x;
    echo "s=$sent x=$x|";
    $x = 42;
    yield $x;
    return 'R';
}
$g = gen();
foreach ($g as $k => $v) echo "v$k=$v|";
$g2 = gen();
foreach ($g2 as $k => &$v) {
    if ($k === 5) $v = 100;
}
unset($v);
echo $g2->getReturn(), "|";
function &arrGen() { $a = ['k' => [1, 2]]; yield $a['k'][1]; echo "a=", $a['k'][1], "|"; }
$ag = arrGen();
foreach ($ag as &$v) { $v = 9; }
unset($v);
class P { public $p = 'p0'; public static $sp = 's0'; }
function &propGen() {
    $o = new P();
    yield $o->p;
    echo $o->p, "|";
    yield P::$sp;
    echo P::$sp, "|";
}
$pg = propGen();
foreach ($pg as &$v) { $v = 'P1'; }
unset($v);
function &litGen() { yield 'lit'; }
$lg = litGen();
foreach ($lg as &$v) { $v = 'L'; }
unset($v);
echo "L|";
function &condGen($flag) {
    $x = 'x';
    if ($flag) { yield $x; } else { yield 'lit'; }
    echo "x=$x|";
}
$cg = condGen(false);
foreach ($cg as &$v) { $v = 'L'; }
unset($v);
$q = 'q0';
$cl = function &() use (&$q) { yield $q; echo "q=$q|"; };
$cg2 = $cl();
foreach ($cg2 as &$v) { $v = 'q1'; }
unset($v);
class Agg implements IteratorAggregate {
    function getIterator(): Traversable { return gen(); }
}
$cnt = 0;
foreach (new Agg() as &$v) { $v = $v; $cnt = $cnt + 1; if ($cnt >= 1) break; }
unset($v);
echo "agg$cnt|";
function plainGen() { $x = 1; yield $x; }
try { foreach (plainGen() as &$v) {} } catch (Throwable $e) { echo "E1:", $e->getMessage(), "|"; }
class It implements Iterator {
    private $i = 0;
    function current(): mixed { return $this->i; }
    function key(): mixed { return $this->i; }
    function next(): void { $this->i++; }
    function rewind(): void { $this->i = 0; }
    function valid(): bool { return $this->i < 1; }
}
try { foreach (new It() as &$v) {} } catch (Throwable $e) { echo "E2:", $e->getMessage(); }
SRC
, 'v5=1|s= x=1|v6=42|s= x=100|R|a=9|P1|P1|L|x=x|q=q1|agg1|E1:You can only iterate a generator by-reference if it declared that it yields by-reference|E2:An iterator cannot be used with foreach by reference', 0],

    'thread_sync_primitives_single_thread_affine' => [<<<'SRC'
<?php
$m = new Mutex(); $log = [];
$log[] = $m->lock() ? "L" : "x";
$log[] = $m->isLocked() ? "K" : "x";
$log[] = $m->tryLock() ? "T" : "B";
$log[] = $m->unlock() ? "U" : "x";
$log[] = $m->isLocked() ? "K" : "R";
$log[] = $m->unlock() ? "U" : "x";
$log[] = $m->isLocked() ? "x" : "R";
$log[] = $m->unlock() ? "U" : "x";
$log[] = $m->synchronized(function() { return "sync"; });
$a = new Atomic(10);
$log[] = $a->add(5);
$log[] = $a->getAndAdd(2);
$log[] = $a->get();
$log[] = $a->compareAndSet(17, 20) ? "T" : "F";
$log[] = $a->exchange(7);
$log[] = $a->get();
$t = new Thread(function() { return "res"; });
$log[] = $t->start() ? "S" : "F";
$log[] = $t->join();
$log[] = $t->getExitStatus();
$t2 = new Thread(function() { throw new Exception("tf"); });
$t2->start();
$log[] = $t2->getExitStatus();
$log[] = $t2->getException()->getMessage();
$cv = new ConditionVariable(); $mm = new Mutex(); $mm->lock(); $cv->notify();
$log[] = $cv->wait($mm, 0) ? "T" : "F";
$log[] = $mm->isLocked() ? "K" : "R";
$mm->unlock();
$tl = new ThreadLocal();
$log[] = $tl->has() ? "T" : "F";
$tl->set("v");
$log[] = $tl->get();
echo implode(",", $log);
SRC
, 'L,K,T,U,K,U,R,x,sync,15,15,17,T,20,7,S,res,0,1,tf,F,K,F,v', 0],

    'mutex_try_lock_is_recursive_for_owner_but_not_other_threads' => [<<<'SRC'
<?php
$mutex = new Mutex();
$mutex->lock();
$worker = new Thread(function() use ($mutex) {
    return $mutex->tryLock() ? 'acquired' : 'busy';
});
$worker->start();
$other = $worker->join();
$recursive = $mutex->tryLock();
$mutex->unlock();
$afterOne = $mutex->isLocked() ? 'locked' : 'unlocked';
$mutex->unlock();
$afterTwo = $mutex->isLocked() ? 'locked' : 'unlocked';
echo $other, '|', ($recursive ? 'recursive' : 'failed'), '|', $afterOne, '|', $afterTwo;
SRC
    , 'busy|recursive|locked|unlocked', 0],

    'condition_variable_timeout_relocks_mutex' => [<<<'SRC'
<?php
$cv = new ConditionVariable();
$mutex = new Mutex();
$mutex->lock();
$notified = $cv->wait($mutex, 3);
$locked = $mutex->isLocked();
$mutex->unlock();
echo $notified ? 'notified' : 'timeout', '|', $locked ? 'locked' : 'unlocked';
SRC
    , 'timeout|locked', 0],

    'condition_variable_recursive_mutex_releases_and_restores_depth' => [<<<'SRC'
<?php
$cv = new ConditionVariable();
$mutex = new Mutex();
$mutex->lock();
$mutex->lock();
$worker = new Thread(function() use ($cv, $mutex) {
    $mutex->lock();
    $cv->notifyOne();
    $mutex->unlock();
    return 'worker';
});
$worker->start();
$notified = $cv->wait($mutex, 1000);
$afterWait = $mutex->isLocked() ? 'locked' : 'unlocked';
$mutex->unlock();
$afterFirstUnlock = $mutex->isLocked() ? 'locked' : 'unlocked';
$mutex->unlock();
$afterSecondUnlock = $mutex->isLocked() ? 'locked' : 'unlocked';
$workerResult = $worker->join();
echo ($notified ? 'notified' : 'timeout'), '|', $afterWait, '|',
    $afterFirstUnlock, '|', $afterSecondUnlock, '|', $workerResult;
SRC
    , 'notified|locked|locked|unlocked|worker', 0],

    'condition_variable_notify_one_wakes_one_waiter' => [<<<'SRC'
<?php
$cv = new ConditionVariable();
$mutex = new Mutex();
$ready = 0;
$woke = [];
$workers = [];
for ($i = 0; $i < 2; $i++) {
    $workers[$i] = new Thread(function() use ($cv, $mutex, &$ready, &$woke, $i) {
        $mutex->lock();
        $ready = $ready + 1;
        $notified = $cv->wait($mutex, 1000);
        if ($notified) $woke[] = $i;
        $mutex->unlock();
    });
    $workers[$i]->start();
}
// Wait until both workers have incremented $ready, then acquire the
// mutex. Since each worker increments $ready while holding this mutex and
// enters wait() before releasing it, acquiring it here guarantees that both
// workers are actually registered as waiters before notifyOne().
for ($spin = 0; $spin < 1000 && $ready < 2; $spin++) Thread::sleep(1);
$mutex->lock();
$cv->notifyOne();
$mutex->unlock();
// Wait for the first notification to be observed instead of assuming a
// fixed 3 ms scheduling window. The wait remains bounded by the workers'
// 1000 ms condition-variable timeout, so a lost notification still fails.
for ($spin = 0; $spin < 1000 && count($woke) < 1; $spin++) {
    Thread::sleep(1);
}
$afterOne = count($woke);
$mutex->lock();
$cv->notifyAll();
$mutex->unlock();
foreach ($workers as $worker) $worker->join();
echo $ready, '|', $afterOne, '|', count($woke);
SRC
    , '2|1|2', 0],

    'thread_parallel_join_and_exception' => [<<<'SRC'
<?php
$t = new Thread(function() { $sum = 0; for ($i = 1; $i <= 10; $i++) { $sum = $sum + $i; } return $sum; });
echo $t->start() ? "S" : "F";
echo "|", $t->join(), "|", $t->getExitStatus(), "|", $t->getState(), "|";
$t2 = new Thread(function() { throw new Exception("boom"); });
$t2->start();
echo $t2->join() === null ? "N" : "X";
echo "|", $t2->getExitStatus(), "|", $t2->getException()->getMessage();
SRC
, 'S|55|0|2|N|1|boom', 0],

    'thread_shared_state_mutex_condition_atomic' => [<<<'SRC'
<?php
$tl = new ThreadLocal();
$tl->set("main");
$t = new Thread(function() use ($tl) {
    $before = $tl->has() ? "H" : "N";
    $tl->set("worker");
    return $before . ":" . $tl->get();
});
$t->start();
$rv = $t->join();
echo $tl->get(), "|", $rv, "|";
$m = new Mutex();
$data = ["count" => 0];
$m->lock();
$ta = new Thread(function() use ($m, &$data) {
    $m->lock();
    $data["count"] = $data["count"] + 10;
    $m->unlock();
    return "A";
});
$tb = new Thread(function() use ($m, &$data) {
    $m->lock();
    $data["count"] = $data["count"] + 20;
    $m->unlock();
    return "B";
});
$ta->start();
$tb->start();
$m->unlock();
$ra = $ta->join();
$rb = $tb->join();
echo $data["count"], "|", $ra, $rb, "|";
$cv = new ConditionVariable();
$m2 = new Mutex();
$got = [];
$ready = 0;
$m2->lock();
$w = new Thread(function() use ($m2, $cv, &$got, &$ready) {
    $m2->lock();
    // Publish readiness while holding the mutex. The main thread must
    // acquire this mutex before notifying, which guarantees wait() has
    // registered the waiter and released the mutex.
    $ready = $ready + 1;
    $ok = $cv->wait($m2);
    $got[] = $ok ? "W" : "n";
    $m2->unlock();
    return $ok;
});
$w->start();
$m2->unlock();
while ($ready < 1) Thread::yieldNow();
$m2->lock();
$cv->notify();
$m2->unlock();
$res = $w->join();
echo count($got) > 0 ? $got[0] : "?", "|", $res ? "T" : "F", "|";
$a = new Atomic(1);
$ts = [];
for ($i = 0; $i < 3; $i++) {
    $ts[] = new Thread(function() use ($a) {
        $a->add(5);
        return $a->get();
    });
}
foreach ($ts as $i => $th) { $th->start(); }
$out = [];
foreach ($ts as $th) { $out[] = $th->join(); }
echo $a->get(), "|", implode(",", $out), "|";
$m3 = new Mutex();
$waiter = new Thread(function() use ($m3) {
    $m3->lock();
    $v = $m3->isLocked() ? 1 : 0;
    $m3->lock();
    $m3->unlock();
    $m3->unlock();
    $after = $m3->isLocked() ? 1 : 0;
    return $v . $after;
});
$waiter->start();
echo $waiter->join();
SRC
, 'main|N:worker|30|AB|W|T|16|6,11,16|10', 0],

    'thread_nested_and_handler_isolation' => [<<<'SRC'
<?php
$m = new Mutex();
$m->lock();
$t1 = new Thread(function() use ($m) {
    $m->lock();
    try {
        throw new Exception("E1");
    } catch (Exception $e) {
        $m->unlock();
        return "C1:" . $e->getMessage();
    }
});
$t2 = new Thread(function() use ($m) {
    $m->lock();
    try {
        throw new Exception("E2");
    } catch (Exception $e) {
        $m->unlock();
        return "C2:" . $e->getMessage();
    }
});
$t1->start();
$t2->start();
$m->unlock();
echo $t1->join(), "|", $t2->join(), "|";
$outer = new Thread(function() {
    $inner = new Thread(function() { return "in"; });
    $inner->start();
    return "out:" . $inner->join();
});
$outer->start();
echo $outer->join(), "|";
class WorkerObj {
    public $v = 5;
    function task() {
        return new Thread(function() {
            return $this->v * 2;
        });
    }
}
$wo = new WorkerObj();
$wt = $wo->task();
$wt->start();
echo $wt->join(), "|";
$a = new Atomic(0);
$d = new Thread(function() use ($a) {
    $a->add(7);
    return "d";
});
$d->start();
echo $d->detach() ? "D" : "x";
Thread::sleep(5);
echo "|", $a->get(), "|";
$e = new Thread(function() { return new Thread(function() { return "z"; }); });
$e->start();
$innerT = $e->join();
$innerT->start();
echo $innerT->join();
SRC
, 'C1:E1|C2:E2|out:in|10|D|7|z', 0],

    'thread_detached_and_abandoned_reaping' => [<<<'SRC'
<?php
$a = new Atomic(0);
$t = new Thread(function() use ($a) {
    Thread::sleep(4);
    $a->add(11);
});
$t->start();
echo $t->detach() ? "D" : "x", "|";
echo Thread::reapDetached(), "|", $a->get(), "|";
echo Thread::reapDetached(), "|";
$ready = new Atomic(0);
$release = new Atomic(0);
$finished = new Atomic(0);
$abandoned = new Thread(function() use ($ready, $release, $finished) {
    $ready->set(1);
    for ($spin = 0; $spin < 2000 && $release->get() === 0; $spin++) {
        Thread::sleep(1);
    }
    echo "B";
    $finished->set(1);
});
$abandoned->start();
unset($abandoned);
for ($spin = 0; $spin < 2000 && $ready->get() === 0; $spin++) {
    Thread::sleep(1);
}
echo "A";
$release->set(1);
for ($spin = 0; $spin < 2000 && $finished->get() === 0; $spin++) {
    Thread::sleep(1);
}
SRC
, 'D|1|11|0|AB', 0],

    'return_and_temporary_ownership' => [<<<'SRC'
<?php
class TD { public $n; function __construct($n){$this->n = $n;} function __destruct(){ echo "D(",$this->n,");"; } }
function makeObj(){ $o = new TD("local"); echo "made;"; return $o; }
function makeNew(){ return new TD("fresh"); }
function makeArr(){ return [new TD("elem")]; }
function take($x){ echo "take;"; }
$r = makeObj(); echo "got;"; unset($r); echo "|";
$r = makeNew(); echo "got;"; unset($r); echo "|";
$r = makeArr(); echo "arr;"; unset($r); echo "|";
take(new TD("arg")); echo "after;|";
new TD("discard"); echo "after;|";
$b = false;
$x = $b ? new TD("no") : new TD("yes"); echo "tern;"; unset($x); echo "|";
$y = (true || new TD("short")) ? "ok" : "no"; echo $y, ";|";
SRC
, 'made;got;D(local);|got;D(fresh);|arr;D(elem);|take;D(arg);after;|D(discard);after;|tern;D(yes);|ok;|', 0],

    'closure_capture_finalization' => [<<<'SRC'
<?php
class CD { public $n; function __construct($n){$this->n = $n;} function __destruct(){ echo "D(",$this->n,");"; } }
$d = new CD("cap");
$f = function() use ($d){ return $d->n; };
unset($d);
echo "call:", $f(), ";";
$arr = [$f];
unset($f);
echo "inarr;";
unset($arr);
echo "|";
$d2 = new CD("arr");
$g = function() use ($d2){ return 1; };
$arr2 = [$g];
unset($g, $arr2);
echo "after;";
unset($d2);
echo "|end";
SRC
, 'call:cap;inarr;D(cap);|after;D(arr);|end', 0],

    'array_container_finalization' => [<<<'SRC'
<?php
class AD { public $n; function __construct($n){$this->n = $n;} function __destruct(){ echo "D(",$this->n,");"; } }
$arr = [new AD("a"), [new AD("b")], ["k" => new AD("c")]];
$copy = $arr;
echo "copy;";
unset($arr);
echo "still;";
unset($copy);
echo "|";
$v = [new AD("cow")];
$w = $v;
$w[0] = new AD("cow2");
echo "repl;";
unset($w);
echo "w;";
unset($v);
echo "|";
class Holder { public $list; function __construct(){ $this->list = [new AD("prop")]; } }
$h = new Holder();
unset($h);
echo "|";
$nested = [[new AD("n1")]];
unset($nested);
echo "end";
SRC
, 'copy;still;D(a);D(b);D(c);|repl;D(cow2);w;D(cow);|D(prop);|D(n1);end', 0],

    'variadic_and_callback_array_ownership' => [<<<'SRC'
<?php
function variadicPop(...$args){ $n = count($args); $last = array_pop($args); return $n . ":" . $last . ":" . count($args); }
echo variadicPop(1, 2, 3), "|";
$left = ['A' => 'ONE', 'b' => 'two'];
$right = ['a' => 'one', 'b' => 'three'];
$out = array_udiff_uassoc($left, $right,
    function($x, $y){ return strcasecmp($x, $y); },
    function($x, $y){ return strcasecmp($x, $y); });
echo implode(',', array_keys($out));
SRC
, '3:3:2|b', 0],

    'assignment_from_old_container_ownership' => [<<<'SRC'
<?php
class OD { public $n; function __construct($n){$this->n = $n;} function __destruct(){ echo "D(",$this->n,");"; } }
$a = [new OD("x")];
$o = $a;
$o = $o[0];
echo "got:", $o->n, ";";
unset($a);
echo "aftera;";
unset($o);
echo "|";
$arr = [[new OD("y")]];
$arr = $arr[0];
echo "n=", count($arr), ";";
unset($arr);
echo "|";
class SBox { public static $s; }
SBox::$s = [new OD("s")];
$t = SBox::$s;
SBox::$s = SBox::$s[0];
echo "s:", SBox::$s->n, ";";
unset($t);
SBox::$s = null;
echo "end";
SRC
, 'got:x;aftera;D(x);|n=1;D(y);|s:s;D(s);end', 0],

    'reference_box_alias_finalization' => [<<<'SRC'
<?php
class RBD { public $n; function __construct($n){$this->n=$n;} function __destruct(){ echo "D(",$this->n,");"; } }
$a = new RBD("a"); $b =& $a; unset($a); echo "alive;"; unset($b); echo "|";
$x = new RBD("x"); $y = new RBD("y"); $r =& $x; $x =& $y; echo "reb;"; unset($r); echo "|"; unset($x); unset($y); echo "|";
$o = new RBD("o"); $arr = []; $arr[] =& $o; unset($o); echo "arr;"; $arr[0]->n = "changed"; echo $arr[0]->n, ";"; unset($arr); echo "|";
$v = new RBD("v"); $box = [$v]; $alias =& $box[0]; unset($v); echo $alias->n, ";"; unset($box); echo "boxgone;"; unset($alias); echo "|";
$p = new RBD("p"); $arr = [&$p]; $copy = $arr; $copy[0] = new RBD("p2"); echo $p->n, ",", $arr[0]->n, ",", $copy[0]->n, ";"; unset($copy); echo "cg;"; unset($arr); echo "ag;"; unset($p); echo "|";
SRC
, 'alive;D(a);|reb;D(x);|D(y);|arr;changed;D(changed);|v;boxgone;D(v);|D(p);p2,p2,p2;cg;ag;D(p2);|', 0],

    'reference_box_closure_capture_finalization' => [<<<'SRC'
<?php
class RBC { public $n; function __construct($n){$this->n=$n;} function __destruct(){ echo "D(",$this->n,");"; } }
$c = new RBC("c");
$f = function () use (&$c) { echo "call:", $c->n, ";"; $c = new RBC("c2"); return $c->n; };
unset($c); echo "cu;"; echo $f(), ";"; $g = $f; unset($f); echo "fg;"; unset($g); echo "|";
$o = new RBC("o");
$cl = function () use (&$o) { return $o; };
$cl2 = function () use (&$o) { $o = new RBC("o2"); };
unset($o); $peek = $cl(); echo "peek:", $peek->n, ";"; unset($peek);
$cl2(); $peek = $cl(); echo "after:", $peek->n, ";"; unset($peek);
unset($cl); echo "c1;"; unset($cl2); echo "c2;|";
SRC
, 'cu;call:c;D(c);c2;fg;D(c2);|peek:o;D(o);after:o2;c1;D(o2);c2;|', 0],

    'reference_box_array_copy_and_foreach_finalization' => [<<<'SRC'
<?php
class RBF { public $n; function __construct($n){$this->n=$n;} function __destruct(){ echo "D(",$this->n,");"; } }
$a = new RBF("a"); $arr = [&$a]; $spread = [...$arr]; $copy = array_values($arr); $merged = array_merge($arr, [5]);
echo $spread[0]->n, ",", $copy[0]->n, ",", $merged[0]->n, ";"; unset($a); echo "au;";
$spread[0] = new RBF("s"); echo $arr[0]->n, ",", $merged[0]->n, ";";
unset($arr, $spread, $copy, $merged); echo "|";
$list = [1, 2, 3]; foreach ($list as &$x) { $x = $x * 10; } unset($x); echo implode(",", $list), ";";
$o = new RBF("o"); $map = ["k" => &$o]; foreach ($map as $key => &$val) { $val->n = "g2"; } unset($val);
echo $o->n, ",", $map["k"]->n, ";"; unset($o); echo "gg;"; unset($map); echo "mg;|";
$g = new RBF("z"); $arr = [&$g]; unset($g); echo "t;"; unset($arr); echo "end";
SRC
, 'a,a,a;au;D(a);s,s;D(s);|10,20,30;g2,g2;gg;D(g2);mg;|t;D(z);end', 0],

    'persistent_storage_shutdown_finalization' => [<<<'SRC'
<?php
class RBS { public $n; function __construct($n){$this->n=$n;} function __destruct(){ echo "D(",$this->n,");"; } }
class RBSHolder { public static $keep; }
function rbsStatic() { static $s = null; if ($s === null) $s = new RBS("static"); return 1; }
rbsStatic();
RBSHolder::$keep = new RBS("prop");
$local = new RBS("local");
echo "end";
SRC
, 'endD(local);D(static);D(prop);', 0],

    'cycle_shutdown_finalization' => [<<<'SRC'
<?php
class RBP { public $link; public $n; function __construct($n){$this->n=$n;} function __destruct(){ echo "D(",$this->n,");"; } }
echo "1:";
$a = new RBP("self"); $a->link = $a; unset($a); echo "after;";
echo "|2:";
$x = new RBP("x"); $y = new RBP("y"); $x->link = $y; $y->link = $x; unset($x, $y); echo "after2;";
echo "|3:";
$arr = []; $arr[0] =& $arr; $arr[1] = new RBP("inarr"); unset($arr); echo "after3;";
echo "|end";
SRC
, '1:after;|2:after2;|3:after3;|endD(self);D(x);D(y);D(inarr);', 0],

    'closure_cycle_shutdown_finalization' => [<<<'SRC'
<?php
class A { public $b; public $n; function __construct($n){$this->n=$n;} function __destruct(){ echo "A(",$this->n,");"; } }
$c = new A("cap"); $f = function() use (&$c) { return $c; }; $c->b = $f; unset($c, $f); echo "end";
SRC
, 'endA(cap);', 0],

    'mid_execution_cycle_collection_objects' => [<<<'SRC'
<?php
class N { public $next; public $name;
  function __construct($n){$this->name=$n; echo "C".$n." ";}
  function __destruct(){ echo "D".$this->name." "; }
}
echo "a:";
$x = new N('x'); $x->next = $x; unset($x);
$n = gc_collect_cycles(); echo "|$n|";
echo "b:";
$r = new N('r'); $r->next = $r;
$n = gc_collect_cycles(); echo "|$n|"; unset($r);
$n = gc_collect_cycles(); echo "|$n|";
echo "c:";
$p = new N('p'); $q = new N('q'); $p->next = $q; $q->next = $p; unset($p, $q);
$n = gc_collect_cycles(); echo "|$n|";
echo "end";
SRC
, 'a:Cx Dx |1|b:Cr |0|Dr |1|c:Cp Cq Dp Dq |2|end', 0],

    'mid_execution_cycle_collection_containers' => [<<<'SRC'
<?php
class T { public $self; public $id;
  function __construct($i){$this->id=$i; echo "C".$i." ";}
  function __destruct(){ echo "D".$this->id." "; }
}
echo "arr:";
$a = []; $a[0] =& $a; unset($a);
$n = gc_collect_cycles(); echo "|$n|";
echo "obj:";
$a = []; $o = new T(1); $a[0] = $o; $a[1] =& $a; unset($o, $a);
$n = gc_collect_cycles(); echo "|$n|";
echo "clo:";
$fn = null; $fn = function() use (&$fn) { return 1; }; unset($fn);
$n = gc_collect_cycles(); echo "|$n|";
echo "end";
SRC
, 'arr:|2|obj:C1 D1 |3|clo:|2|end', 0],

    'mid_execution_cycle_collection_generator_and_temporaries' => [<<<'SRC'
<?php
class T { public $self; public $id;
  function __construct($i){$this->id=$i; echo "C".$i." ";}
  function __destruct(){ echo "D".$this->id." "; }
}
function gen() {
  $o = new T(9); $o->self = $o; yield 1; return 2;
}
echo "g:";
$g = gen(); $g->current();
$n = gc_collect_cycles(); echo "|$n|";
unset($g);
$n = gc_collect_cycles(); echo "|$n|";
echo "lit:";
$c = new T(3); $c->self = $c; unset($c);
$arr = [new T(4), gc_collect_cycles(), new T(5)];
echo "|".$arr[0]->id.",".$arr[2]->id."|";
unset($arr);
$n = gc_collect_cycles(); echo "$n";
echo "|fl:";
$o = new T(7); $o->self = $o; $f = function() use ($o) { return $o->id; }; unset($o);
$n = gc_collect_cycles(); echo "|$n|".$f()."|";
unset($f);
$n = gc_collect_cycles(); echo "|$n|";
echo "end";
SRC
, 'g:C9 |0|D9 |1|lit:C3 C4 D3 C5 |4,5|D4 D5 0|fl:C7 |0|7|D7 |1|end', 0],

    'mid_execution_cycle_collection_exception_and_reentrancy' => [<<<'SRC'
<?php
class Boom { public $self; function __destruct(){ echo "B "; throw new Exception("boom"); } }
class X { public $self; public $id; function __construct($i){$this->id=$i;} function __destruct(){ echo "X".$this->id.":".gc_collect_cycles()." "; } }
class T { public $self; public $id; function __construct($i){$this->id=$i;} function __destruct(){ echo "O".$this->id." "; } }
class Calling { function __destruct(){ echo "call=".gc_collect_cycles()." "; } }
echo "t:";
$b = new Boom(); $b->self = $b; unset($b);
try { $n = gc_collect_cycles(); echo "no:$n "; } catch (Exception $e) { echo "ok:".$e->getMessage()." "; }
$n = gc_collect_cycles(); echo "|$n|";
echo "re:";
$a = new X(1); $a->self = $a; unset($a);
$n = gc_collect_cycles(); echo "|$n|";
echo "cb:";
$o = new T(2); $o->self = $o; unset($o);
$d = new Calling(); unset($d);
$n = gc_collect_cycles(); echo "|$n|";
echo "end";
SRC
, 't:B ok:boom |0|re:X1:0 |1|cb:O2 call=1 |0|end', 0],

    'mid_execution_cycle_collection_generator_frames' => [<<<'SRC'
<?php
class T { public $self; public $id; function __construct($i){$this->id=$i;} function __destruct(){ echo "D".$this->id." "; } }
function genLoop() {
  $self = null;
  while (true) { $self = yield 1; }
}
echo "g1:";
$g = genLoop(); $g->current(); $g->send($g);
unset($g);
$n = gc_collect_cycles(); echo "|n=$n|";
echo "g2:";
function genLoop2() {
  $o = new T(5); $o->self = $o;
  $self = null; $self = yield 1;
  yield 2;
}
$g = genLoop2(); $g->current(); $g->send($g);
unset($g);
$n = gc_collect_cycles(); echo "|n=$n|";
echo "end";
SRC
, 'g1:|n=1|g2:D5 |n=2|end', 0],

    'generator_stack_reclamation_lifecycle' => [<<<'SRC'
<?php
function gsDone() { yield 1; return 2; }
function gsClose() { try { yield 3; } finally { echo "F"; } }
function gsFail() { yield 4; throw new Exception("E"); }
$s = "";
for ($i = 0; $i < 3; $i++) {
  $a = gsDone();
  $s .= $a->current();
  $a->next();
  $s .= $a->getReturn();
  if ($a->valid()) $s .= "v";
  unset($a);
  $b = gsClose(); $b->current(); $b->close(); $b->close(); unset($b);
  $c = gsFail(); $c->current();
  try { $c->next(); } catch (Exception $e) { $s .= $e->getMessage(); }
  unset($c);
}
echo "|".$s."|";
SRC
, 'FFF|12E12E12E|', 0],

    'string_and_array_storage_reclamation' => [<<<'SRC'
<?php
function mkstr() { $x = str_repeat("ab", 40); return $x; }
$s = mkstr();
$t = $s;
$t .= "Z";
$u = [$s, $t];
unset($s);
echo strlen($t), ":", strlen($u[0]), ":", $u[1][80], ";";
unset($t);
echo $u[0] === str_repeat("ab", 40) ? "same" : "diff";
unset($u);
$a = range(1, 100);
$b = $a;
$b[0] = 7;
unset($a);
echo ":", $b[0], ":", count($b), ";";
$c = array_values($b);
unset($b, $c);
class SD { function __destruct(){ echo "D"; } }
$arr = [new SD()];
$arr2 = $arr;
unset($arr);
echo "x";
unset($arr2);
echo "|";
SRC
, '81:80:Z;same:7:100;xD|', 0],

    'container_and_registry_node_reclamation' => [<<<'SRC'
<?php
class N { public $self; public $id;
  function __construct($i){$this->id=$i;}
}
for ($i=0;$i<1200;$i++) { $o = new N($i); $o->self = $o; unset($o); }
echo "|gc=".gc_collect_cycles()."|";
for ($i=0;$i<300;$i++) { $a = []; $a[0] =& $a; unset($a); }
echo "|arr=".gc_collect_cycles()."|";
$fn = null;
for ($i=0;$i<200;$i++) { $fn = function() use (&$fn) { return 1; }; unset($fn); }
echo "|clo=".gc_collect_cycles()."|";
echo "ok";
SRC
, '|gc=1200||arr=600||clo=400|ok', 0],

    'string_coercion_temporary_cleanup' => [<<<'SRC'
<?php
$s = "";
for ($i=0;$i<20000;$i++) {
  $t = "x" . $i;
  $t .= $i;
  if (strlen($t) !== strlen("x".$i)+strlen((string)$i)) $s .= "bad";
  unset($t);
}
echo "a" . (5+3) . "b" . true . "c" . null . "|";
$n = 42; $u = "v"; $u .= $n; echo $u, "|", "val" . $n, "|";
$str = str_repeat("ab", 20);
$ref =& $str;
echo "x" . $ref, "|", $str, "|", strlen($str), "|";
unset($ref);
echo $str === str_repeat("ab",20) ? "same" : "diff";
echo "|".$s;
SRC
, 'a8b1c|v42|val42|xabababababababababababababababababababab|abababababababababababababababababababab|40|same|', 0],

    'strlen_scalar_coercion_temporary_cleanup' => [<<<'SRC'
<?php
$integer = 12345;
$negative = -78;
$float = 1.5;
$zero = 0.0;
echo strlen($integer), '|', strlen($negative), '|', strlen($float), '|';
echo strlen(true), '|', strlen(false), '|', strlen(null), '|', strlen($zero);
SRC, '5|3|3|1|0|0|1', 0],

    'try_handler_and_generator_barrier_reclamation' => [<<<'SRC'
<?php
function f($i) {
  try { if ($i % 2) throw new Exception("x"); return $i; }
  catch (Exception $e) { return -$i; }
  finally { $z = $i + 1; }
}
$sum=0;
for ($i=0;$i<2000;$i++) $sum += f($i);
echo $sum, "|";
function g($n) {
  try { for ($i=0;$i<$n;$i++) { try { yield $i; } finally { $q=$i; } } }
  catch (Exception $e) { yield -1; }
  finally { $fin = 1; }
}
$out = "";
for ($r=0;$r<50;$r++) {
  $gen = g(4);
  foreach ($gen as $v) { $out .= $v; }
  $gen = null;
}
echo $out, "|";
function h() { try { yield 1; yield 2; } finally { echo "F"; } }
$g = h(); echo $g->current();
try { $g->throw(new Exception("t")); } catch (Exception $e) { echo "C".$e->getMessage(); }
echo "|";
echo "end";
SRC
, '-1000|' . str_repeat('0123', 50) . '|1FCt|end', 0],

    'generator_suspended_destroy_unwind' => [<<<'SRC'
<?php
function suspendedDestroyFinally(&$value) {
    try {
        yield $value[0];
    } finally {
        $value[1] = 7;
    }
}
$value = [1, 2];
$copy = $value;
$alias =& $value;
$g = suspendedDestroyFinally($value);
echo $g->current() . ",";
unset($g);
echo $alias[0] . ":" . $alias[1] . ":" . $copy[0] . ":" . $copy[1];
SRC
, '1,1:7:1:2', 0],

    'generator_nested_yield_from_destroy_unwind' => [<<<'SRC'
<?php
function deepArrayDestroyFinally(&$value) {
    try {
        yield $value[0];
    } finally {
        $value[1] = 7;
    }
}
function middleArrayDestroyFinally(&$value) {
    yield from deepArrayDestroyFinally($value);
}
function outerArrayDestroyFinally(&$value) {
    return yield from middleArrayDestroyFinally($value);
}
$value = [1, 2];
$copy = $value;
$alias =& $value;
$g = outerArrayDestroyFinally($value);
echo $g->current() . ",";
unset($g);
echo $alias[0] . ":" . $alias[1] . ":" . $copy[0] . ":" . $copy[1];
SRC
, '1,1:7:1:2', 0],

    'dynamic_closure_byref_params' => [<<<'SRC'
<?php
class Holder { public $p = 5; public static $sp = 20; }
function out($label, $v) { echo $label, "=", $v, "|"; }
$cbs = [function (&$z) { $z += 10; }];
$n = 3; $cbs[0]($n); out("c1", $n);
function runCb($cb, &$v) { $cb($v); }
$m = 7; runCb($cbs[0], $m); out("c2", $m);
function runCbElem($cb, &$a) { $cb($a[0]); }
$e = [4]; runCbElem($cbs[0], $e); out("c3", $e[0]);
function makeCb() { return function (&$q) { $q = $q * 3; }; }
$w = 6; makeCb()($w); out("c4", $w);
$o = new Holder();
function runCbProp($cb, $o) { $cb($o->p); }
runCbProp(function (&$x) { $x += 100; }, $o); out("c5", $o->p);
function runCbStatic($cb) { $cb(Holder::$sp); }
runCbStatic(function (&$x) { $x = $x + 1; }); out("c6", Holder::$sp);
function runVal($cb, $v) { $r = $cb($v); return $r + $v; }
$y = 11; out("c7", runVal(function ($k) { return $k + 1; }, $y));
out("c7y", $y);
function runUse(&$sum, $cb) { $v = 5; $cb($v); $sum = $v; }
$sum = 0; runUse($sum, function (&$v) use (&$sum) { $v += 1; }); out("c8", $sum);
$toLower = function ($s, &$out) { $out = strtolower($s); return strlen($s); };
function callMixed($cb, $s, &$dest) { $len = $cb($s, $dest); return $len; }
$dest = "X"; $len = callMixed($toLower, "ABC", $dest); out("c9", $len . ":" . $dest);
$swap = function (&$a, &$b) { $t = $a; $a = $b; $b = $t; };
function callSwap($cb, &$a, &$b) { $cb($a, $b); }
$p = 1; $q = 2; callSwap($swap, $p, $q); out("c10", $p . ":" . $q);
$lit = 0; runVal(function (&$k) { $k = 99; return 5; }, $lit); out("c11", $lit);
$wrap = function (&$v, $cb) { $cb($v); };
function callWrap($cb, &$x) { $inner = function (&$y) { $y = $y * 2; }; $cb($x, $inner); }
$z = 4; callWrap($wrap, $z); out("c12", $z);
$coalesced = null;
$coalesced ??= function (&$v) { $v += 4; };
$coalescedValue = 3; $coalesced($coalescedValue); out("c13", $coalescedValue);
$coalescedCopy = $coalesced;
$coalescedCopyValue = 5; $coalescedCopy($coalescedCopyValue); out("c14", $coalescedCopyValue);
$destructured = function ($v) {};
[$destructured] = [function (&$v) { $v += 6; }];
$destructuredValue = 2; $destructured($destructuredValue); out("c15", $destructuredValue);
$alreadyValue = function ($v) { return $v + 1; };
$alreadyValue ??= function (&$v) { $v += 100; };
out("c16", $alreadyValue(10));
$alreadyByRef = function (&$v) { $v += 3; };
$alreadyByRef ??= function ($v) { return 0; };
$alreadyByRefValue = 4; $alreadyByRef($alreadyByRefValue); out("c17", $alreadyByRefValue);
function invokeMaybeCb($cb, &$v) {
    $cb ??= function (&$x) { $x += 5; };
    $cb($v);
}
$existingMaybe = function (&$x) { $x += 2; };
$existingMaybeValue = 10; invokeMaybeCb($existingMaybe, $existingMaybeValue); out("c18", $existingMaybeValue);
$missingMaybe = null;
$missingMaybeValue = 10; invokeMaybeCb($missingMaybe, $missingMaybeValue); out("c19", $missingMaybeValue);
$aliasCallable = function ($x) { return $x; };
$aliasCallableView =& $aliasCallable;
$aliasCallable = function (&$x) { $x += 8; };
$aliasCallableValue = 1; $aliasCallableView($aliasCallableValue); out("c20", $aliasCallableValue);
$aliasCallable2 = function ($x) { return $x; };
$aliasCallableView2 =& $aliasCallable2;
$aliasCallableView2 = function (&$x) { $x += 9; };
$aliasCallableValue2 = 1; $aliasCallable2($aliasCallableValue2); out("c21", $aliasCallableValue2);
$initialAliasCallable = function (&$x) { $x += 4; };
$initialAliasView =& $initialAliasCallable;
$initialAliasValue = 1; $initialAliasView($initialAliasValue); out("c22", $initialAliasValue);
$unpackedByRef = function (&$x) { $x += 11; };
$unpackedByRefValue = 2; $unpackedByRefArgs = [&$unpackedByRefValue];
$unpackedByRef(...$unpackedByRefArgs); out("c23", $unpackedByRefValue);
$unpackedMultiByRef = function (&$x, &$y) { $x += 10; $y += 20; };
$unpackedMultiX = 1; $unpackedMultiY = 2;
$unpackedMultiArgs = [&$unpackedMultiX, &$unpackedMultiY];
$unpackedMultiByRef(...$unpackedMultiArgs);
out("c24", $unpackedMultiX . ":" . $unpackedMultiY);
$unpackedMixedByRef = function ($prefix, &$x, &$y) { $x += $prefix; $y *= $prefix; };
$unpackedMixedX = 4; $unpackedMixedY = 5;
$unpackedMixedArgs = [&$unpackedMixedX, &$unpackedMixedY];
$unpackedMixedByRef(3, ...$unpackedMixedArgs);
out("c25", $unpackedMixedX . ":" . $unpackedMixedY);
$unpackedVariadicByRef = function (&...$values) { $values[0] += 3; $values[1] += 4; };
$unpackedVariadicX = 5; $unpackedVariadicY = 6;
$unpackedVariadicArgs = [&$unpackedVariadicX, &$unpackedVariadicY];
$unpackedVariadicByRef(...$unpackedVariadicArgs);
out("c26", $unpackedVariadicX . ":" . $unpackedVariadicY);
SRC
, 'c1=13|c2=17|c3=14|c4=18|c5=105|c6=21|c7=23|c7y=11|c8=6|c9=3:abc|c10=2:1|c11=0|c12=8|c13=7|c14=9|c15=8|c16=11|c17=7|c18=12|c19=15|c20=9|c21=10|c22=5|c23=13|c24=11:22|c25=7:15|c26=8:10|', 0],

    'first_class_callable_byref_params' => [<<<'SRC'
<?php
function bump(&$x) { $x += 2; }
$f = bump(...);
$n = 10;
$f($n);
echo "n=", $n, "|";
class C { static function mod(&$v) { $v = $v * 3; } function inc(&$v) { $v++; } }
$g = C::mod(...);
$m = 4; $g($m); echo "m=", $m, "|";
$o = new C();
$h = $o->inc(...);
$k = 5; $h($k); echo "k=", $k, "|";
function twice(&$x, $y) { $x = $x + $y; return $x; }
$t = twice(...);
$a = 1; $r = $t($a, 5); echo "t=", $a, ":", $r;
SRC
, 'n=12|m=12|k=6|t=6:6', 0],

    'array_walk_callbacks' => [<<<'SRC'
<?php
$out = [];
$a = [1, 2, 3];
$ok = array_walk($a, function (&$v, $k) { $v = $v * 10 + $k; });
$out[] = $ok ? "T" : "F";
$out[] = implode(",", $a);
$b = ["x" => 1, "y" => 2];
$log = "";
array_walk($b, function ($v, $k, $suffix) use (&$log) { $log .= $k . "=" . $v . $suffix . ","; }, "!");
$out[] = $log;
$total = 0;
array_walk($a, function ($v) use (&$total) { $total = $total + $v; });
$out[] = $total;
$tree = [1, [2, 3], ["k" => [4, 5]], 6];
$leaves = [];
array_walk_recursive($tree, function (&$v, $k) use (&$leaves) { $leaves[] = $k . ":" . $v; $v = $v + 100; });
$out[] = implode(",", $leaves);
$out[] = $tree[1][0] . "," . $tree[2]["k"][1] . "," . $tree[3];
$strs = [" a ", " b "];
array_walk($strs, "trim");
$out[] = "[" . $strs[0] . "][" . $strs[1] . "]";
$e = [];
$out[] = array_walk($e, function (&$v) { $v = 1; }) ? "T" : "F";
$b2 = [3, 4];
array_walk($b2, function (&$v, $k, $mult) { $v = $v * $mult + $k; }, 10);
$out[] = implode(",", $b2);
$nonarr = 5;
try { array_walk($nonarr, function ($v) {}); $out[] = "NO"; } catch (TypeError $err) { $out[] = "TE"; }
echo implode("|", $out);
SRC
, 'T|10,21,32|x=1!,y=2!,|63|0:1,0:2,1:3,0:4,1:5,3:6|102,105,106|[ a ][ b ]|T|30,41|TE', 0],

'native_socket_loopback' => [<<<'SRC'
<?php
function sockaddr($port) {
    return "\x02\x00" . chr(intdiv($port, 256) % 256) . chr($port % 256) . "\x7f\x00\x00\x01" . str_repeat("\0", 8);
}
$basePort = 20000 + (__aot_monotonic_ms() % 10000);
$srv = __aot_sock_open(2, 1, 0);
echo 'open=' . ($srv !== false ? 'T' : 'F') . '|';
echo 'opt=' . (__aot_sock_setopt($srv, SOL_SOCKET, SO_REUSEADDR, 1) ? 'T' : 'F') . '|';
$bound = false;
for ($attempt = 0; $attempt < 64; $attempt++) {
    $port = 20000 + (($basePort - 20000 + $attempt) % 10000);
    if (__aot_sock_bind($srv, sockaddr($port))) {
        $bound = true;
        break;
    }
}
echo 'bind=' . ($bound ? 'T' : 'F') . '|';
echo 'listen=' . (__aot_sock_listen($srv, 4) ? 'T' : 'F') . '|';
$cli = __aot_sock_open(2, 1, 0);
echo 'connect=' . (__aot_sock_connect($cli, sockaddr($port)) ? 'T' : 'F') . '|';
$acc = __aot_sock_accept($srv);
echo 'accept=' . ($acc !== false ? 'T' : 'F') . '|';
echo 'sent=' . __aot_sock_send($cli, 'hello-native') . '|';
$got = __aot_sock_recv($acc, 64);
echo 'recv=' . $got . '|';
echo 'sent2=' . __aot_sock_send($acc, 'reply-native') . '|';
echo 'recv2=' . __aot_sock_recv($cli, 64) . '|';
echo 'poll=' . __aot_sock_poll($acc, 1) . '|';
echo 'optval=' . __aot_sock_getopt($srv, SOL_SOCKET, SO_REUSEADDR) . '|';
echo 'close=' . (__aot_sock_close($acc) && __aot_sock_close($cli) && __aot_sock_close($srv) ? 'T' : 'F');
SRC
, 'open=T|opt=T|bind=T|listen=T|connect=T|accept=T|sent=12|recv=hello-native|sent2=12|recv2=reply-native|poll=0|optval=1|close=T', 0],

'pdo_sqlite_engine' => [<<<'SRC'
<?php
$db = new PDO('sqlite:' . __DIR__ . '/_pdo_selftest.db');
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->exec('DROP TABLE IF EXISTS items');
$db->exec('CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, qty INTEGER)');
$ins = $db->prepare('INSERT INTO items (name, qty) VALUES (?, ?)');
$ins->execute(['apple', 5]);
$ins->execute(['pear', 2]);
$ins->execute(['plum', 9]);
echo 'id=' . $db->lastInsertId() . '|';
$sel = $db->prepare('SELECT id, name, qty FROM items WHERE qty >= ? ORDER BY qty ASC');
$sel->execute([3]);
$rows = $sel->fetchAll(PDO::FETCH_ASSOC);
echo 'sel=' . count($rows) . ':' . $rows[0]['name'] . ',' . $rows[1]['name'] . '|';
$upd = $db->prepare('UPDATE items SET qty = :q WHERE name = :n');
$upd->execute([':q' => 7, ':n' => 'apple']);
echo 'upd=' . $upd->rowCount() . '|';
$r = $db->query("SELECT qty FROM items WHERE name = 'apple'")->fetch(PDO::FETCH_NUM);
echo 'qty=' . $r[0] . '|';
echo 'quote=' . $db->quote("O'Brien") . '|';
$db->beginTransaction();
$db->exec("DELETE FROM items WHERE name = 'pear'");
echo 'tx=' . ($db->inTransaction() ? 'T' : 'F') . ':' . count($db->query('SELECT * FROM items')->fetchAll()) . '|';
$db->rollBack();
echo 'rb=' . count($db->query('SELECT * FROM items')->fetchAll()) . '|';
echo 'del=' . $db->exec("DELETE FROM items WHERE name = 'pear'") . '|';
echo 'final=' . count($db->query('SELECT * FROM items')->fetchAll()) . '|';
$mem = new PDO('sqlite::memory:');
$mem->exec('CREATE TABLE kv (k TEXT, v INTEGER DEFAULT 9)');
$mem->exec("INSERT INTO kv (k, v) VALUES ('x', 42)");
$mem->exec("INSERT INTO kv (k, v) VALUES ('explicit-null', NULL)");
$mem->exec("INSERT INTO kv (k) VALUES ('defaulted')");
echo 'null=' . var_export($mem->query("SELECT v FROM kv WHERE k = 'explicit-null'")->fetchColumn(), true) . '|';
echo 'default=' . $mem->query("SELECT v FROM kv WHERE k = 'defaulted'")->fetchColumn() . '|';
echo 'mem=' . $mem->query("SELECT v FROM kv WHERE k = 'x'")->fetchColumn() . '|';
$auto = new PDO('sqlite::memory:');
$auto->exec('CREATE TABLE ids (id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT)');
$auto->exec("INSERT INTO ids (id, label) VALUES (NULL, 'first')");
echo 'auto=' . $auto->lastInsertId() . '|';
echo 'drivers=' . implode(',', PDO::getAvailableDrivers());
@unlink(__DIR__ . '/_pdo_selftest.db.items.json');
SRC
, 'id=3|sel=2:apple,plum|upd=1|qty=7|quote=\'O\'\'Brien\'|tx=T:2|rb=3|del=1|final=2|null=NULL|default=9|mem=42|auto=1|drivers=sqlite,mysql', 0],

'pdo_attribute_case_modes' => [<<<'SRC'
<?php
$db = new PDO('sqlite::memory:');
$db->exec('CREATE TABLE case_rows (MixedId INTEGER, OtherName TEXT)');
$db->exec("INSERT INTO case_rows (MixedId, OtherName) VALUES (7, 'ready')");
$sql = 'SELECT MixedId, OtherName FROM case_rows';
$db->setAttribute(PDO::ATTR_CASE, PDO::CASE_LOWER);
$lower = $db->query($sql)->fetch(PDO::FETCH_ASSOC);
$both = $db->query($sql)->fetch(PDO::FETCH_BOTH);
$obj = $db->query($sql)->fetch(PDO::FETCH_OBJ);
$db->setAttribute(PDO::ATTR_CASE, PDO::CASE_UPPER);
$upper = $db->query($sql)->fetch(PDO::FETCH_ASSOC);
$db->setAttribute(PDO::ATTR_CASE, PDO::CASE_NATURAL);
$natural = $db->query($sql)->fetch(PDO::FETCH_ASSOC);
echo 'lower=' . implode(',', array_keys($lower)) . '|';
echo 'both=' . $both['mixedid'] . ':' . $both[1] . '|';
echo 'obj=' . $obj->mixedid . ':' . $obj->othername . '|';
echo 'upper=' . implode(',', array_keys($upper)) . '|';
echo 'natural=' . implode(',', array_keys($natural));
SRC
, 'lower=mixedid,othername|both=7:ready|obj=7:ready|upper=MIXEDID,OTHERNAME|natural=MixedId,OtherName', 0],

'pdo_set_attribute_support' => [<<<'SRC'
<?php
$db = new PDO('sqlite::memory:');
$case = $db->setAttribute(PDO::ATTR_CASE, PDO::CASE_LOWER);
$errmode = $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$fetchmode = $db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
$stringify = $db->setAttribute(PDO::ATTR_STRINGIFY_FETCHES, true);
$emulateUnsupported = $db->setAttribute(PDO::ATTR_EMULATE_PREPARES, true);
$readonly = $db->setAttribute(PDO::ATTR_DRIVER_NAME, 'mysql');
$timeout = $db->setAttribute(PDO::ATTR_TIMEOUT, 3);
$mysql = $db->setAttribute(PDO::MYSQL_ATTR_USE_BUFFERED_QUERY, false);
$unknown = $db->setAttribute(99999, true);
echo 'supported=' . ($case && $errmode && $fetchmode && $stringify ? 'T' : 'F') . '|';
echo 'sqlite-emulate=' . var_export($emulateUnsupported, true) . '|';
echo 'readonly=' . var_export($readonly, true) . '|';
echo 'timeout=' . var_export($timeout, true) . '|';
echo 'mysql=' . var_export($mysql, true) . '|';
echo 'unknown=' . var_export($unknown, true);
SRC
, 'supported=T|sqlite-emulate=false|readonly=false|timeout=false|mysql=false|unknown=false', 0],

'redis_runtime_injection' => [<<<'SRC'
<?php
$redis = new Redis();
$redis->setPrefix('test:');
$redis->setOption(Redis::OPT_PREFIX, 'app:');
echo 'prefix=' . $redis->getOption(Redis::OPT_PREFIX) . '|';
echo 'disconnected=' . ($redis->get('key') === false ? 'T' : 'F') . '|';
$connected = $redis->connect('127.0.0.1', 1, 0.1);
echo 'connect=' . ($connected ? 'T' : 'F') . '|';
echo 'state=' . ($redis->isConnected() ? 'T' : 'F') . '|';
echo 'error=' . ($redis->getLastError() !== false ? 'T' : 'F');
SRC
, 'prefix=app:|disconnected=T|connect=F|state=F|error=T', 0],

'redis_wire_protocol' => [<<<'SRC'
<?php
$args = argv();
$redis = new Redis();
$connected = $redis->connect('127.0.0.1', intval($args[1]), 2);
if (!$connected) { echo 'connect=F'; return; }
$redis->set('visits', 1);
echo 'connect=T|ping=' . ($redis->ping() ? 'T' : 'F') . '|';
echo 'incr=' . $redis->incr('visits') . '|get=' . $redis->get('visits') . '|';
echo 'del=' . $redis->del('visits') . '|missing=' . var_export($redis->get('visits'), true);
$redis->multi();
$redis->set('transaction', 'committed');
$redis->get('transaction');
$transaction = $redis->exec();
echo '|multi=' . $transaction[0] . ':' . $transaction[1] . '|';
$redis->multi(Redis::PIPELINE);
$redis->set('pipeline', 'ready');
$redis->get('pipeline');
$pipeline = $redis->exec();
echo 'pipeline=' . $pipeline[0] . ':' . $pipeline[1];
$redis->multi();
$redis->queueCommand(['SET', 'qc', 'queued']);
$qc = $redis->exec();
echo '|qc=' . (is_array($qc) ? $qc[0] : 'F') . ':' . $redis->get('qc');
$redis->setOption(Redis::OPT_PREFIX, 'p:');
$redis->setPrefix('q:');
echo '|prefix=' . $redis->getOption(Redis::OPT_PREFIX);
$redis->close();
SRC
, 'connect=T|ping=T|incr=2|get=2|del=1|missing=NULL|multi=OK:committed|pipeline=OK:ready|qc=OK:queued|prefix=q:', 0],

'redis_serializer_decoding' => [<<<'SRC'
<?php
$args = argv();
$r = new Redis();
if (!$r->connect('127.0.0.1', intval($args[1]), 2)) { echo 'connect=F'; return; }
$r->setOption(Redis::OPT_PREFIX, 'p:');
$r->setOption(Redis::OPT_SERIALIZER, Redis::SERIALIZER_PHP);
$r->set('rand', 'rnd');
$r->sAdd('set', ['alpha', 'beta']);
$r->sAdd('other', ['alpha']);
$r->zAdd('z', ['one' => 1.5, 'two' => 2.5]);
echo 'rk=' . $r->randomKey() . '|';
echo 'spop=' . $r->sPop('set') . '|';
echo 'srand=' . json_encode($r->sRandMember('set', 2)) . '|';
echo 'sinter=' . json_encode($r->sInter('set', 'other')) . '|';
echo 'zrange=' . json_encode($r->zRange('z', 0, -1, ['withscores' => true])) . '|';
$r->multi(Redis::PIPELINE);
echo 'pipe=' . ($r->sPop('set') === $r ? 'T' : 'F');
$r->close();
SRC
, 'rk=rand|spop=alpha|srand=["beta"]|sinter=[]|zrange=["one",1.5,"two",2.5]|pipe=T', 0],

'redis_cluster_redirect' => [<<<'SRC'
<?php
$args = argv();
$c = new RedisCluster('test', ['127.0.0.1:' . intval($args[1])]);
echo 'get=' . $c->get('k1') . '|';
$m = $c->getMasterAddrByKey('k1');
echo 'master=' . $m[0] . ':' . $m[1] . '|';
$k = $c->getKeysBySlot(12182);
echo 'keys=' . $k[0] . ',' . $k[1] . '|';
$c->setPrefix('pfx:');
echo 'prefix=' . $c->getPrefix();
$c->close();
SRC
, 'get=from-p2|master=127.0.0.1:__PORT1__|keys=k1,k2|prefix=pfx:', 0],

'redis_cluster_array_sentinel' => [<<<'SRC'
<?php
$args = argv();
$endpoint = '127.0.0.1:' . intval($args[1]);
$cluster = new RedisCluster('test', [$endpoint]);
$cluster->set('cluster:{same}:key', 'value');
$clusterValue = $cluster->get('cluster:{same}:key');
$sameSlot = $cluster->getSlot('left{same}') === $cluster->getSlot('right{same}');
$cluster->close();
$array = new RedisArray([$endpoint]);
$array->set('array-key', 'ready');
$arrayValue = $array->get('array-key');
$array->close();
$sentinel = new RedisSentinel('127.0.0.1', intval($args[1]));
$master = $sentinel->getMasterAddrByName('service');
echo 'cluster=' . ($clusterValue === 'value' ? 'T' : 'F') . ':' . $clusterValue .
    '|slot=' . ($sameSlot ? 'T' : 'F') .
    '|array=' . ($arrayValue === 'ready' ? 'T' : 'F') . ':' . $arrayValue .
    '|sentinel=' . $master[0] . ':' . $master[1];
SRC
, 'cluster=T:value|slot=T|array=T:ready|sentinel=127.0.0.1:__PORT__', 0],

'pdo_mysql_wire_protocol' => [<<<'SRC'
<?php
$args = argv();
$db = new PDO('mysql:host=127.0.0.1;port=' . intval($args[1]) . ';dbname=app;charset=utf8mb4', 'user', 'secret');
$stmt = $db->query('SELECT id, label FROM demo WHERE id = 7');
$row = $stmt->fetch(PDO::FETCH_ASSOC);
echo 'driver=' . $db->getAttribute(PDO::ATTR_DRIVER_NAME) . '|';
echo 'rows=' . $stmt->rowCount() . '|id=' . $row['id'] . ':' . gettype($row['id']) . '|label=' . $row['label'] . '|';
echo 'tx=' . ($db->beginTransaction() && $db->inTransaction() ? 'T' : 'F') . ':';
echo ($db->commit() && !$db->inTransaction() ? 'T' : 'F');
SRC
, 'driver=mysql|rows=1|id=7:integer|label=seven|tx=T:T', 0],

'pdo_mysql_binary_prepared' => [<<<'SRC'
<?php
$args = argv();
$db = new PDO('mysql:host=127.0.0.1;port=' . intval($args[1]) . ';dbname=app;charset=utf8mb4', 'user', 'secret');
$db->setAttribute(PDO::ATTR_EMULATE_PREPARES, false);
$stmt = $db->prepare("SELECT id, label, score FROM demo WHERE id = :id AND label = :label AND :optional IS NULL AND note = ':ignored' /* ? */");
if ($stmt === false) { echo 'prepare=failed'; return; }
$stmt->execute(['id' => 7, 'label' => 'seven', 'optional' => null]);
$row = $stmt->fetch(PDO::FETCH_ASSOC);
echo 'id=' . $row['id'] . ':' . gettype($row['id']) . '|label=' . $row['label'] .
    '|score=' . $row['score'] . ':' . gettype($row['score']);
SRC
, 'id=7:integer|label=seven|score=1.5:double', 0],

'pdo_mysql_unix_socket' => [<<<'SRC'
<?php
$args = argv();
$db = new PDO('mysql:unix_socket=' . $args[1] . ';dbname=app;charset=utf8mb4', 'user', 'secret');
$row = $db->query('SELECT id, label FROM demo WHERE id = 7')->fetch(PDO::FETCH_ASSOC);
echo $row['id'], ':', $row['label'];
SRC
, '7:seven', 0],

'pdo_mysql_binary_float_param' => [<<<'SRC'
<?php
$db = new PDO('sqlite::memory:');
$stmt = new PDOStatement($db, 'SELECT 1');
$stmt->mysqlPrepared = true;
$stmt->mysqlStatementId = 1;
$stmt->mysqlParamCount = 2;
$stmt->mysqlParamNames = ['s', 'i'];
$p = $db->mysqlExecutePayload($stmt, ['s' => 1.5, 'i' => 7]);
echo bin2hex($p);
SRC
, '17010000000001000000000108000800000000000000f83f0700000000000000', 0],

'dynamic_new_class' => [<<<'SRC'
<?php
class DynBox {
    public $prefix = 'p:';
    public $v = '';
    function __construct($x = 'none') { $this->v = $x; }
}
class DynEmpty {}
$cls = strtolower('DYNBOX');
$o = new $cls('hello');
echo 'o=' . get_class($o) . ':' . $o->v . ':' . $o->prefix . '|';
$cls2 = 'dynempty';
$e = new $cls2();
echo 'e=' . get_class($e) . '|';
$cls3 = 'NoSuchDynClass';
$m = new $cls3();
echo 'm=' . ($m === null ? 'N' : 'Y');
SRC
, 'o=DynBox:hello:p:|e=DynEmpty|m=N', 0],

'pdo_fetch_class_into' => [<<<'SRC'
<?php
class FetchRow {
    public $id = 0;
    public $label = '';
    public $tag = 'init';
    function __construct($tag = 'ctor') { $this->tag = $tag; }
}
$db = new PDO('sqlite::memory:');
$db->exec('CREATE TABLE t (id INTEGER, label TEXT)');
$db->exec("INSERT INTO t VALUES (1, 'a'), (2, 'b')");
$stmt = $db->query('SELECT id, label FROM t ORDER BY id');
$stmt->setFetchMode(PDO::FETCH_CLASS, 'FetchRow', ['from-ctor']);
$rows = $stmt->fetchAll();
echo 'c0=' . get_class($rows[0]) . ':' . $rows[0]->id . ':' . $rows[0]->label . ':' . $rows[0]->tag . '|';
$stmt2 = $db->query('SELECT id, label FROM t ORDER BY id');
$r2 = $stmt2->fetchAll(PDO::FETCH_CLASS, 'FetchRow', ['late']);
echo 'a0=' . $r2[0]->tag . '|';
$target = new FetchRow('target');
$stmt3 = $db->query('SELECT id, label FROM t ORDER BY id');
$into = $stmt3->fetchAll(PDO::FETCH_INTO, $target);
echo 'into=' . (is_object($into[0]) ? 'T' : 'F') . ':' . $into[0]->id . ':' . $into[0]->label . ':' . $into[0]->tag;
SRC
, 'c0=FetchRow:1:a:from-ctor|a0=late|into=T:2:b:target', 0],

'lang_control_incdec_regressions' => [<<<'SRC'
<?php
function show($label, $v) { echo $label . '=' . json_encode($v) . '|'; }
show('break', (function(){ $o=[]; for ($i=0;$i<3;$i++) { for ($j=0;$j<3;$j++) { if ($j===1) break 2; $o[]=$i.':'.$j; } } return $o; })());
show('continue', (function(){ $o=[]; for ($i=0;$i<3;$i++) { for ($j=0;$j<3;$j++) { if ($j===1) continue 2; $o[]=$i.':'.$j; } } return $o; })());
show('switch', (function(){ $o=[]; foreach ([1,'1',2,'2',9] as $v) { switch ($v) { default: $o[]='d'; break; case 1: $o[]='one'; case '2': $o[]='two'; break; } } return $o; })());
show('strinc', (function(){ $o=[]; foreach (['a','z','a9','zz','9','1a','','a_'] as $s) { $x=$s; $old=$x++; $o[]=$x . '/' . $old; } return $o; })());
show('strdec', (function(){ $o=[]; foreach (['a','9',''] as $s) { $x=$s; $x--; $o[]=$x; } return $o; })());
$a = 4611686018427387903; // 2^62 - 1, max tagged int
show('ovf', $a * 2);
echo 'done';
SRC
, 'break=["0:0"]|continue=["0:0","1:0","2:0"]|switch=["one","two","one","two","two","two","d"]|strinc=["b\/a","aa\/z","b0\/a9","aaa\/zz","10\/9","1b\/1a","1\/","a_\/a_"]|strdec=["a",8,-1]|ovf=9.2233720368548e+18|done', 0],

'cast_bitwise_diff_regressions' => [<<<'SRC'
<?php
function show($k, $v) { echo $k . '=' . json_encode($v) . '|'; }
show('int', [(int)'1e2', (int)'1e2abc', (int)'1.5abc', (int)'  -12.9', (int)'1.9e1xyz', (int)'1e', (int)'0x10']);
show('float', [(float)[1], (float)[], (float)'1.5abc', (float)'1e2']);
show('bit', [6 & 3, 6 | 3, 6 ^ 3, ~6, 'a' & 'b', 'a' | 'b', 'ab' & 'b', 1 << 10, -8 >> 2, 16 >> 2, 1 << 64, 16 >> 64]);
echo 'END';
SRC
, 'int=[100,100,1,-12,19,1,0]|float=[1,0,1.5,100]|bit=[2,7,5,-7,"`","c","`",1024,-2,4,0,0]|END', 0],

'array_literal_key_normalization' => [<<<'SRC'
<?php
echo 'k1=' . json_encode(['1' => 'a', 1 => 'b', 1.5 => 'c', true => 'd', null => 'e', '' => 'f']) . '|';
echo 'k2=' . json_encode([1.9 => 'x', 2.1 => 'y']) . '|';
echo 'k3=' . json_encode(['01' => 'a', '+1' => 'b', '-0' => 'c', '1e2' => 'd', ' 1' => 'e', '1 ' => 'f']) . '|';
echo 'k4=' . json_encode(['-3' => 'm', '0' => 'z', '18' => 'eighteen']);
SRC
, 'k1={"1":"d","":"f"}|k2={"1":"x","2":"y"}|k3={"01":"a","+1":"b","-0":"c","1e2":"d"," 1":"e","1 ":"f"}|k4={"-3":"m","0":"z","18":"eighteen"}', 0],

'array_dynamic_key_normalization' => [<<<'SRC'
<?php
function ks($a) { $o = []; foreach ($a as $k => $v) { $o[] = gettype($k) . ':' . $k; } return implode(',', $o); }
$keys = ['1', '0', '-1', '-0', '+1', '01', '1 ', '1e2', '18', '1000000000000000000', '4611686018427387904'];
$a = [];
foreach ($keys as $k) $a[$k] = $k;
echo 'str=' . ks($a) . '|';
$f = [];
foreach ([1.9, -1.9, 2.0] as $k) $f[$k] = 'v';
echo 'flt=' . ks($f) . '|';
$g = [];
$g[true] = 'T'; $g[false] = 'F'; $g[null] = 'N';
echo 'bn=' . ks($g) . '|';
$h = [1 => 'one', 0 => 'zero', '' => 'empty'];
$flags = '';
foreach (['1', '0', true, false, null, 1.7] as $k) {
    $v = $h[$k] ?? 'M';
    $ch = $v === 'one' ? 'O' : ($v === 'zero' ? 'Z' : ($v === 'empty' ? 'E' : 'M'));
    $flags .= (isset($h[$k]) ? '1' : '0') . (array_key_exists($k, $h) ? '1' : '0') . $ch . ',';
}
echo 'look=' . $flags . '|';
unset($h['1'], $h[false]);
echo 'unset=' . ks($h) . '|';
unset($h[null]);
echo 'unset2=' . ks($h) . '|';
$n = [];
$n['5'] = 'a'; $n[] = 'b'; $n['05'] = 'c'; $n[] = 'd'; $n[2.9] = 'e'; $n[] = 'f';
echo 'next=' . ks($n) . '|';
$m = [];
$k = '7';
$m[$k]['x']['8'] = 'deep';
echo 'nested=' . $m[7]['x'][8] . '|';
$fc = array_fill_keys(['1', '01', true, null, 1.5, '2'], 'v');
echo 'fk=' . ks($fc) . '|';
$lit = ['1000000000000000000' => 'p', '4611686018427387904' => 's'];
echo 'lit=' . ks($lit) . '|';
$c1 = ['1' => 'old']; $c2 = $c1; $kk = '1'; $c1[$kk] = 'new';
echo 'cow=' . $c2[1] . ':' . $c1['1'] . '|';
$p = ['1' => 'x'];
echo 'issets=' . (isset($p['1']) ? 'T' : 'F') . (isset($p['01']) ? 'T' : 'F')
    . (isset($p[true]) ? 'T' : 'F') . ((($p[1.2] ?? 'N') === 'x') ? 'T' : 'F');
SRC
, 'str=integer:1,integer:0,integer:-1,string:-0,string:+1,string:01,string:1 ,string:1e2,integer:18,integer:1000000000000000000,string:4611686018427387904|flt=integer:1,integer:-1,integer:2|bn=integer:1,integer:0,string:|look=11O,11Z,11O,11Z,11E,11O,|unset=string:|unset2=|next=integer:5,integer:6,string:05,integer:7,integer:2,integer:8|nested=deep|fk=integer:1,string:01,string:,string:1.5,integer:2|lit=integer:1000000000000000000,string:4611686018427387904|cow=old:new|issets=TFTT', 0],

'lsb_static_property' => [<<<'SRC'
<?php
trait LsbStaticTrait {
    function traitS() { return static::$s; }
    static function traitSS() { return static::$s; }
}
class A {
    use LsbStaticTrait;
    public static $s = 'A';
    public static $n = 1;
    public static $arr = ['a' => 1];
    static function getS() { return static::$s; }
    static function chain() { return self::getS(); }
    static function setS($v) { static::$s = $v; return static::$s; }
    static function appendS($v) { static::$s .= $v; return static::$s; }
    static function bump() { static::$n++; return static::$n; }
    static function addN($d) { static::$n += $d; return static::$n; }
    static function pushArr($v) { static::$arr[] = $v; static::$arr['k'] = $v; return count(static::$arr); }
    static function nullCoalesce($v) { static::$s ??= $v; return static::$s; }
    function instS() { return static::$s; }
    function instWrite($v) { static::$s = $v; return static::$s; }
    function closure() { $f = function () { return static::$s; }; return $f(); }
    function refUse() { $r = &static::$n; $r = $r + 5; return static::$n; }
}
class B extends A { public static $s = 'B'; }
class C extends B { public static $s = 'C'; public static $n = 100; }
class D extends A { }
class E extends D { public static $arr = ['e' => 9]; }
class F extends C { }
echo 'get=' . A::getS() . ':' . B::getS() . ':' . C::getS() . ':' . D::getS() . ':' . F::getS() . '|';
echo 'chain=' . A::chain() . ':' . B::chain() . ':' . C::chain() . ':' . F::chain() . '|';
echo 'trait=' . (new C())->traitS() . ':' . (new D())->traitS() . ':' . C::traitSS() . ':' . A::traitSS() . '|';
echo 'set=' . A::setS('a1') . ':' . B::setS('b1') . ':' . C::setS('c1') . ':' . D::setS('d1') . ':' . F::setS('f1') . '|';
echo 'vals=' . A::$s . ':' . B::$s . ':' . C::$s . ':' . D::$s . ':' . F::$s . '|';
echo 'app=' . C::appendS('!') . ':' . F::appendS('?') . ':' . D::appendS('#') . '|';
echo 'bump=' . A::bump() . ':' . C::bump() . ':' . F::bump() . ':' . D::bump() . '|';
echo 'nums=' . A::$n . ':' . C::$n . ':' . F::$n . ':' . D::$n . '|';
echo 'add=' . C::addN(7) . ':' . F::addN(1) . ':' . C::$n . ':' . F::$n . '|';
echo 'arr=' . C::pushArr('c1') . ':' . E::pushArr('e1') . ':' . F::pushArr('f1') . ':' . json_encode(A::$arr) . ':' . json_encode(C::$arr) . ':' . json_encode(E::$arr) . ':' . json_encode(F::$arr) . '|';
$b = new B(); $c = new C(); $d = new D(); $f = new F();
echo 'inst=' . $b->instS() . ':' . $c->instS() . ':' . $d->instS() . ':' . $f->instS() . '|';
echo 'iw=' . $c->instWrite('cw') . ':' . C::$s . ':' . F::$s . ':' . B::$s . '|';
echo 'clo=' . $c->closure() . ':' . $b->closure() . ':' . $f->closure() . '|';
echo 'ref=' . $c->refUse() . ':' . C::$n . ':' . F::$n . ':' . $b->refUse() . ':' . B::$n . '|';
echo 'nc=' . F::nullCoalesce('nope') . ':' . B::nullCoalesce('bnew') . ':' . B::$s . '|';
try { unset(C::$s); echo 'no'; } catch (Throwable $e) { echo 'unset=' . $e->getMessage() . '|'; }
echo 'end';
SRC
, 'get=A:B:C:A:C|chain=A:B:C:C|trait=C:A:C:A|set=a1:b1:c1:d1:f1|vals=d1:b1:f1:d1:f1|app=f1!:f1!?:d1#|bump=2:101:102:3|nums=3:102:102:3|add=109:110:110:110|arr=3:3:4:{"a":1,"0":"c1","k":"f1","1":"f1"}:{"a":1,"0":"c1","k":"f1","1":"f1"}:{"e":9,"0":"e1","k":"e1"}:{"a":1,"0":"c1","k":"f1","1":"f1"}|inst=b1:f1!?:d1#:f1!?|iw=cw:cw:cw:b1|clo=cw:b1:cw|ref=115:115:115:8:8|nc=cw:b1:b1|unset=Attempt to unset static property C::$s|end', 0],

'stdlib_diff_round2' => [<<<'SRC'
<?php
echo 'empty=' . json_encode([strpos('abc',''), strpos('abc','',2), strrpos('abc',''), strrpos('abc','',-1), stripos('ABC',''), strripos('ABC','')]) . '|';
$c = 0; $r = str_replace('a', 'X', 'abba', $c);
echo 'cnt1=' . $c . ':' . $r . '|';
$c = 0; $r = str_replace(['a','b'], ['X','Y'], 'abba', $c);
echo 'cnt2=' . $c . ':' . $r . '|';
$c = 0; $r = str_replace('a', 'X', ['aab', 'ba'], $c);
echo 'cnt3=' . $c . ':' . json_encode($r) . '|';
echo 'akey=' . json_encode([array_key_exists('1', [1=>'x']), array_key_exists(1, ['1'=>'x']), array_key_exists('01', [1=>'x']), array_key_exists('-0', [0=>'x'])]);
SRC
, 'empty=[0,2,3,2,0,3]|cnt1=2:XbbX|cnt2=4:XYYX|cnt3=3:["XXb","bX"]|akey=[true,true,false,false]', 0],

'stdlib_diff_round3' => [<<<'SRC'
<?php
$r1 = str_ireplace('hello', 'X', ['a' => 'Hello World', 'b' => 'hello hello', 'c' => 'WORLD'], $c1);
$r2 = str_ireplace(['hello', 'world'], ['1', '2'], 'Hello World hello', $c2);
$r3 = str_ireplace(['a', 'b'], 'z', ['cat', 'bob', 'aaa'], $c3);
echo 'irep=' . json_encode([$r1, $c1, $r2, $c2, $r3, $c3]) . '|';
echo 'sub=' . json_encode([
    substr_replace(['abc', 'defg'], 'X', 1, 2),
    substr_replace(['a' => 'abc', 'b' => 'defg'], ['X', 'Y'], 1, 2),
    substr_replace(['a' => 'abc', 'b' => 'defg'], ['b' => 'Y', 'a' => 'X'], 1, 2),
    substr_replace(['a' => 'abc', 'b' => 'defg'], ['a' => 'X'], 1, 1),
    substr_replace(['a' => 'abc', 'b' => 'defg'], 'X', ['b' => 2, 'a' => 1], ['b' => 1, 'a' => 2]),
    substr_replace(['a' => 'abc'], ['z' => 'X'], 1, 1),
    substr_replace(['a' => 'abc'], [], 1, 1),
    substr_replace('abcdef', ['X', 'Y'], 1, 2),
]) . '|';
$pairs = [['a01', 'a1'], ['a1', 'a01'], ['a10', 'a010'], ['a1.5', 'a1.10'], ['  a2', 'a 2'], ['x2a', 'x2']];
$o = [];
foreach ($pairs as $p) { $o[] = strnatcmp($p[0], $p[1]); $o[] = strnatcasecmp($p[0], $p[1]); }
echo 'nat=' . json_encode($o) . '|';
$a = ['img12', 'IMG2', 'img01', 'img1', 'img010'];
natcasesort($a);
echo 'ns=' . json_encode($a);
SRC
, 'irep=[{"a":"X World","b":"X X","c":"WORLD"},3,"1 2 1",3,["czt","zoz","zzz"],6]|sub=[["aX","dXg"],{"a":"aX","b":"dYg"},{"a":"aY","b":"dXg"},{"a":"aXc","b":"dfg"},{"a":"abX","b":"dXg"},{"a":"aXc"},{"a":"ac"},"aXdef"]|nat=[-1,-1,1,1,1,1,-1,-1,0,0,1,1]|ns={"2":"img01","4":"img010","3":"img1","1":"IMG2","0":"img12"}', 0],

'stdlib_diff_round4' => [<<<'SRC'
<?php
echo 'ctype=' . json_encode([
    ctype_digit('123'), ctype_digit('12a'), ctype_digit(''),
    ctype_alpha('abcXYZ'), ctype_alnum('a1Z'), ctype_space(" \t\n\r\v\f"), ctype_space(' a'),
    ctype_upper('ABC'), ctype_lower('abc'), ctype_punct('!@#'), ctype_xdigit('1aF'), ctype_xdigit('1g'),
    ctype_graph("a!\t"), ctype_print("a! "), ctype_cntrl("\t\n")
]) . '|';
echo 'slash=' . json_encode([bin2hex(addslashes("a\0b'c")), bin2hex(stripslashes("a\\'b\\\"c\\\\d"))]) . '|';
echo 'ser=' . json_encode([unserialize('x'), unserialize(''), unserialize('a:1:{i:0;x;}'), unserialize('i:1;garbage'), unserialize('b:0;'), unserialize('N;'), unserialize('a:1:{s:1:"a";i:2;}')]) . '|';
echo 'tz=' . json_encode([
    strtotime('2000-01-01 00:00:00 UTC'), strtotime('2000-01-01 00:00:00 GMT'),
    strtotime('2000-01-01T00:00:00+02:00'), strtotime('2000-01-01 00:00:00 -0500'),
    strtotime('2000-01-01 UTC'), strtotime('2000-01-01T12:30:15Z')
]) . '|';
echo 'json=' . json_encode([
    json_encode(['a' => 1, 'b' => 'x/y', 'c' => "é", 'd' => [1, 2]]),
    json_encode(['a' => 1, 'b' => 'x/y', 'c' => "é"], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
    json_decode('{"a":1,"b":[2,3],"c":{"d":true,"e":null},"f":1.5}', true),
    json_decode('[1,2,"3"]')
]) . '|';
echo 'ini=' . json_encode(parse_ini_string("a=1\nb=hello world\nc[]=x\nc[]=y\n[s]\nd=yes\ne=\"q v\"\nf=1.5\ng=on", true, INI_SCANNER_TYPED)) . '|';
echo 'bin=' . json_encode([
    unpack('n', "\x01\x02"), unpack('N', "\x01\x02\x03\x04"), unpack('J', "\x01\x02\x03\x04\x05\x06\x07\x08"),
    bin2hex(pack('n*', 1, 2)), bin2hex(pack('J', 1))
]) . '|';
echo 're=' . json_encode([
    preg_match('/a(b+)c/', 'xxabbbcyy', $m), $m,
    preg_replace('/\d+/', 'N', 'a12b345c'),
    preg_split('/[,;]/', 'a,b;c', 2),
    preg_replace_callback('/\d+/', function($m) { return '[' . $m[0] . ']'; }, 'a12b3')
]) . '|';
echo 'arr=' . json_encode([
    array_replace(['a' => 1, 'b' => 2], ['b' => 3, 'c' => 4]),
    array_replace_recursive(['a' => ['x' => 1, 'y' => 2]], ['a' => ['y' => 3, 'z' => 4]]),
    array_diff_assoc(['a' => 1, 'b' => '2'], ['a' => '1', 'b' => 2]),
    array_column([['id' => 1, 'name' => 'a'], ['id' => 2, 'name' => 'b']], 'name', 'id'),
    array_chunk(['a' => 1, 'b' => 2, 'c' => 3], 2, true),
    array_combine(['a', 'b'], [1, 2]),
    array_flip([1, '1', 'a'])
]) . '|';
SRC
, <<<'OUT'
ctype=[true,false,false,true,true,true,false,true,true,true,true,false,false,true,true]|slash=["615c30625c2763","61276222635c64"]|ser=[false,false,false,1,false,null,{"a":2}]|tz=[946684800,946684800,946677600,946702800,946684800,946729815]|json=["{\"a\":1,\"b\":\"x\\\/y\",\"c\":\"\\u00e9\",\"d\":[1,2]}","{\"a\":1,\"b\":\"x\/y\",\"c\":\"\u00e9\"}",{"a":1,"b":[2,3],"c":{"d":true,"e":null},"f":1.5},[1,2,"3"]]|ini={"a":1,"b":"hello world","c":["x","y"],"s":{"d":true,"e":"q v","f":1.5,"g":true}}|bin=[{"1":258},{"1":16909060},{"1":72623859790382856},"00010002","0000000000000001"]|re=[1,["abbbc","bbb"],"aNbNc",["a","b;c"],"a[12]b[3]"]|arr=[{"a":1,"b":3,"c":4},{"a":{"x":1,"y":3,"z":4}},[],{"1":"a","2":"b"},[{"a":1,"b":2},{"c":3}],{"a":1,"b":2},{"1":1,"a":2}]|
OUT
, 0],

'object_unserialize_wakeup_and_method_exists' => [<<<'SRC'
<?php
class WakePt { public $x = 1; public $y = 'a'; function __construct() { $this->x = 99; } function __wakeup() { $this->y = $this->y . '!'; } }
$p = new WakePt(); $p->x = 5;
$s = serialize($p);
echo $s, '|';
$u = unserialize($s);
echo get_class($u), ':', $u->x, ':', $u->y, '|';
$arr = unserialize('a:2:{i:0;O:6:"WakePt":2:{s:1:"x";i:7;s:1:"y";s:1:"b";}s:1:"k";O:6:"WakePt":1:{s:1:"x";i:8;}}');
echo get_class($arr[0]), ':', $arr[0]->x, ':', $arr[0]->y, '|', get_class($arr['k']), ':', $arr['k']->x, ':', $arr['k']->y, '|';
class MeBase { function base() {} private function hidden() {} static function stat() {} }
class MeChild extends MeBase { function child() {} function __call($n, $a) {} }
class MeCall { function __call($n, $a) {} }
function mePick($v) { return $v; }
$a = mePick(new MeChild()); $b = mePick(new MeCall());
echo (method_exists($a, 'base') ? 'Y' : 'N'), (method_exists($a, 'child') ? 'Y' : 'N'), (method_exists($a, 'hidden') ? 'Y' : 'N'), (method_exists($a, 'stat') ? 'Y' : 'N'), (method_exists($a, 'nope') ? 'Y' : 'N'), (method_exists($a, 'BASE') ? 'Y' : 'N'), '|';
echo (method_exists($b, 'child') ? 'Y' : 'N'), (method_exists($b, '__call') ? 'Y' : 'N');
SRC
, 'O:6:"WakePt":2:{s:1:"x";i:5;s:1:"y";s:1:"a";}|WakePt:5:a!|WakePt:7:b!|WakePt:8:a!|YYYYNY|NY', 0],

'stdlib_diff_round5' => [<<<'SRC'
<?php
error_reporting(0); ini_set('display_errors', '0');
echo 'math=' . json_encode([
    round(sin(0), 12), round(cos(0), 12), round(tan(0.5), 12), round(atan(1), 12),
    round(atan2(1, 2), 12), round(asin(0.5), 12), round(acos(0.5), 12),
    round(sinh(1), 12), round(cosh(1), 12), round(tanh(1), 12), round(hypot(3, 4), 12),
    round(exp(1), 12), round(log(10), 12), round(log10(1000), 12),
    round(log1p(0.001), 12), round(sqrt(2), 12), round(deg2rad(180), 12),
    round(rad2deg(pi()), 12), round(fdiv(1, 3), 12), round(fmod(5.5, 2), 12),
    round(pow(2, 10), 6), round(pow(2, -2), 12), round(pow(2, 0.5), 12), round(pi(), 12)
]) . '|';
echo 'date2=' . json_encode([getdate(0), localtime(0, true), localtime(0, false), strftime('%Y-%m-%d %H:%M:%S', 0), gmstrftime('%A %B %d %Y %H:%M:%S', 0)]) . '|';
echo 'datefmt=' . json_encode([
    gmdate('c', 1704067200), gmdate('r', 1704067200), gmdate('Y-m-d\TH:i:sP', 1704067200),
    gmdate('D M j G i s', 1704067200), gmdate('L t W o z', 1704067200), gmdate('U', 0),
    gmdate('N w S', 1704067200), gmdate('I O Z T e', 1704067200), date('T e', 0)
]) . '|';
echo 'filter=' . json_encode([
    filter_var('test@example.com', FILTER_VALIDATE_EMAIL),
    filter_var('not-an-email', FILTER_VALIDATE_EMAIL),
    filter_var('42', FILTER_VALIDATE_INT),
    filter_var('42.0', FILTER_VALIDATE_INT),
    filter_var('192.168.1.1', FILTER_VALIDATE_IP),
    filter_var('999.1.1.1', FILTER_VALIDATE_IP),
    filter_var('http://example.com/x', FILTER_VALIDATE_URL),
    filter_var('  hello  ', FILTER_SANITIZE_STRING),
    filter_var('a1b2c', FILTER_SANITIZE_NUMBER_INT),
    filter_var('a1b2.5c', FILTER_SANITIZE_NUMBER_FLOAT, FILTER_FLAG_ALLOW_FRACTION),
    filter_var('1', FILTER_VALIDATE_BOOLEAN),
    filter_var('0', FILTER_VALIDATE_BOOLEAN),
    filter_var('abc123def456ghi789', FILTER_SANITIZE_EMAIL),
]) . '|';
echo 'mb=' . json_encode([
    mb_strlen('héllo'), mb_strlen('中文测试'),
    mb_substr('中文测试', 1, 2), mb_substr('hello', -3, 2),
    mb_strpos('中文测试', '测'), mb_strrpos('abcabc', 'b'),
    mb_strtolower('HÉLLO'), mb_strtoupper('héllo'),
    mb_convert_case('hello world', MB_CASE_TITLE),
    mb_str_split('中文测'), mb_substr_count('abcabc', 'bc'),
    mb_check_encoding('abc', 'UTF-8'), mb_check_encoding("\xff", 'UTF-8'),
    mb_convert_encoding('中文', 'ISO-8859-1', 'UTF-8'),
    bin2hex(mb_convert_encoding('中文', 'UTF-16BE', 'UTF-8')),
    bin2hex(mb_convert_encoding("\x00\x41\x00\x42", 'UTF-8', 'UTF-16BE')),
    bin2hex(mb_convert_encoding('Aé中😀', 'UTF-16LE', 'UTF-8')),
    bin2hex(mb_convert_encoding("\xFE\xFF\x00A\x4E\x2D", 'UTF-8', 'UTF-16')),
    bin2hex(mb_convert_encoding("A\xFFB", 'ISO-8859-1', 'UTF-8')),
    bin2hex(mb_convert_encoding("\xD8\x3D\xDE\x00", 'UTF-8', 'UTF-16BE')),
    bin2hex(mb_convert_encoding("\xD8\x3D\x00A", 'UTF-8', 'UTF-16BE')),
]) . '|';
echo 'html=' . json_encode([
    html_entity_decode("&quot;&#039;&apos;&eacute;&lt;&nbsp;&euro;&alpha;&hellip;&unknown;&amp"),
    html_entity_decode('&quot;&#039;&apos;', ENT_QUOTES),
    html_entity_decode('&quot;&#039;&apos;', ENT_HTML5),
    html_entity_decode('&quot;&#039;&apos;&eacute;', ENT_QUOTES | ENT_HTML5),
    html_entity_decode('&quot;&#039;', ENT_NOQUOTES),
    html_entity_decode('&quot;&#039;', ENT_COMPAT),
    htmlentities('<a href="x">é &</a>'),
    html_entity_decode('&eacute;&nbsp;&amp;'),
]) . '|';
echo 'misc=' . json_encode([
    similar_text('World', 'Word'),
    metaphone('Thompson'),
    sscanf('12 apples 3.5', '%d %s %f'),
    version_compare('1.0.1', '1.0.10'),
    hash('sha512', ''),
    hash('sha384', 'abc'),
]) . '|';
$vals = [0.0, -0.0, 1.5, -2.25, 0.1, 1e-40, 1e39, 1e-45, INF, NAN];
$h = [];
foreach ($vals as $v) {
    $h[] = bin2hex(pack('g', $v)) . bin2hex(pack('G', $v)) . bin2hex(pack('e', $v)) . bin2hex(pack('E', $v)) . bin2hex(pack('d', $v));
}
echo 'pack=' . json_encode($h) . '|';
echo 'unpack=' . json_encode([
    unpack('d', pack('d', -2.25))[1],
    unpack('e', pack('e', 1.5))[1],
    unpack('E', pack('E', 1.5))[1],
    unpack('g', pack('g', 1.5))[1],
    unpack('G', pack('G', 1.5))[1],
    round(unpack('f', pack('f', 0.1))[1], 7),
    unpack('g', "\x00\x00\x80\x7f")[1] === INF,
    unpack('g', "\x01\x00\x00\x00")[1] > 0,
]) . '|';
SRC
, <<<'OUT'
math=[0,1,0.546302489844,0.785398163397,0.463647609001,0.523598775598,1.047197551197,1.175201193644,1.543080634815,0.761594155956,5,2.718281828459,2.302585092994,3,0.000999500333,1.414213562373,3.14159265359,180,0.333333333333,1.5,1024,0.25,1.414213562373,3.14159265359]|date2=[{"seconds":0,"minutes":0,"hours":0,"mday":1,"wday":4,"mon":1,"year":1970,"yday":0,"weekday":"Thursday","month":"January","0":0},{"tm_sec":0,"tm_min":0,"tm_hour":0,"tm_mday":1,"tm_mon":0,"tm_year":70,"tm_wday":4,"tm_yday":0,"tm_isdst":0},[0,0,0,1,0,70,4,0,0],"1970-01-01 00:00:00","Thursday January 01 1970 00:00:00"]|datefmt=["2024-01-01T00:00:00+00:00","Mon, 01 Jan 2024 00:00:00 +0000","2024-01-01T00:00:00+00:00","Mon Jan 1 0 00 00","1 31 01 2024 0","0","1 1 st","0 +0000 0 GMT UTC","UTC UTC"]|filter=["test@example.com",false,42,false,"192.168.1.1",false,"http:\/\/example.com\/x","  hello  ","12","12.5",true,false,"abc123def456ghi789"]|mb=[5,4,"\u6587\u6d4b","ll",2,4,"h\u00e9llo","H\u00c9LLO","Hello World",["\u4e2d","\u6587","\u6d4b"],2,true,false,"??","4e2d6587","4142","4100e9002d4e3dd800de","41e4b8ad","413f42","f09f9880","3f41"]|html=["\"'&apos;\u00e9<\u00a0\u20ac\u03b1\u2026&unknown;&amp","\"'&apos;","&quot;&#039;&apos;","\"''\u00e9","&quot;&#039;","\"&#039;","&lt;a href=&quot;x&quot;&gt;&eacute; &amp;&lt;\/a&gt;","\u00e9\u00a0&"]|misc=[4,"0MPSN",[12,"apples",3.5],-1,"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e","cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"]|pack=["0000000000000000000000000000000000000000000000000000000000000000","0000008080000000000000000000008080000000000000000000000000000080","0000c03f3fc00000000000000000f83f3ff8000000000000000000000000f83f","000010c0c010000000000000000002c0c00200000000000000000000000002c0","cdcccc3d3dcccccd9a9999999999b93f3fb999999999999a9a9999999999b93f","c2160100000116c29c577727266ca13737a16c262777579c9c577727266ca137","0000807f7f8000001d4a9cf48782074848078287f49c4a1d1d4a9cf487820748","0100000000000001b96a37ad01d696363696d601ad376ab9b96a37ad01d69636","0000807f7f800000000000000000f07f7ff0000000000000000000000000f07f","0000c07f7fc00000000000000000f87f7ff8000000000000000000000000f87f"]|unpack=[-2.25,1.5,1.5,1.5,1.5,0.1,true,true]|
OUT
, 0],

'lang_semantics_regressions' => [<<<'SRC'
<?php
function show($label, $v) { echo $label . '=' . json_encode($v) . '|'; }
class LsbBase { const C = 'B'; public $x = 1; function who() { return static::C . ':' . $this->x; } }
class LsbSub extends LsbBase { const C = 'S'; public $x = 2; }
show('pow', [2 ** -2, 4 ** -2, 10 ** -2, 2 ** -3, 2 ** 10, (-2) ** 3]);
show('switch', (function(){ $o = []; foreach ([1, '1', 2, '2', 3] as $v) { switch ($v) { case 1: $o[] = 'one'; break; case '2': $o[] = 'two'; break; default: $o[] = 'other'; } } return $o; })());
show('lsb', (new LsbSub())->who());
echo 'done';
SRC
, 'pow=[0.25,0.0625,0.01,0.125,1024,-8]|switch=["one","one","two","two","other"]|lsb="S:2"|done', 0],

'stdlib_diff_regressions' => [<<<'SRC'
<?php
echo 'keys=' . json_encode([
    array_keys(['a'=>1,'b'=>'1','c'=>1], 1),
    array_keys(['a'=>1,'b'=>'1'], 1, true),
    array_keys(['a'=>null,'b'=>1], null),
]) . '|';
echo 'range=' . json_encode([
    range(1, 5), range('a', 'c', 2), range('c', 'a', 2),
    range(5, 1, -2), range(1, 2, 0.5), range(1, 5, 1.0),
]) . '|';
echo 'date=' . gmdate('F l dS Y', 1704164645);
SRC
, 'keys=[["a","b","c"],["a"],["a"]]|range=[[1,2,3,4,5],["a","c"],["c","a"],[5,3,1],[1,1.5,2],[1,2,3,4,5]]|date=January Tuesday 02nd 2024', 0],

'stdlib_pack_date_binary_regressions' => [<<<'SRC'
<?php
class WakeObj { public $v = 0; function __wakeup() { $this->v = $this->v + 100; } }
$c = 0;
echo 'sr=' . json_encode([str_replace(['a','b'], ['x','y'], ['ab', ['ba' => 'ba']], $c), $c]) . '|';
$c = 0;
echo 'sir=' . json_encode([str_ireplace('A', 'X', ['aa', ['Aa' => 'Aa']], $c), $c]) . '|';
echo 'pk=' . json_encode([
    bin2hex(pack('a5', 'ab')), bin2hex(pack('A5', 'ab')),
    bin2hex(pack('Z5', 'ab')), bin2hex(pack('Z3', "ab\0c")),
    bin2hex(pack('x3C', 65)), bin2hex(pack('C2X', 65, 66)),
    bin2hex(pack('@3C', 65)), bin2hex(pack('H*', '48656c6c6f')),
    bin2hex(pack('h*', '48656c6c6f')), bin2hex(pack('H3', '414243')),
    bin2hex(pack('h3', '414243')),
]) . '|';
echo 'up=' . json_encode([
    unpack('Z5/Cn', "ab\0cd\0\x07"), unpack('Z*', "ab\0cd\0"),
    unpack('a*', "ab\0cd"), unpack('A*', "ab\0cd  "),
    unpack('H*', "\xAB\xCD"), unpack('h*', "\xAB\xCD"),
    unpack('q', pack('q', -1234567890123)), unpack('J', pack('J', 1234567890123)),
]) . '|';
echo 'us=' . json_encode([
    unserialize('N;'), unserialize('b:0;'), unserialize('i:123'),
    unserialize('s:3:"ab";'), unserialize('a:2:{i:0;i:1;}'),
    unserialize('i:123;extra'), unserialize('a:1:{i:0;i:1;}'),
    unserialize(serialize(new WakeObj()))->v,
]) . '|';
echo 'dt=' . gmdate('B', 0) . ',' . gmdate('B', 1700000000) . ',' . gmdate('B', 86400) . '|';
echo 'bw=' . bin2hex(~'ab') . ',' . (~5) . ',' . bin2hex(~'5') . '|';
echo 'done';
SRC
, 'sr=[["xy","Arrxy"],3]|sir=[["XX","XrrXy"],4]|pk=["6162000000","6162202020","6162000000","616200","00000041","41","00000041","48656c6c6f","8456c6c6f6","4140","1404"]|up=[{"1":"ab","n":0},{"1":"ab"},{"1":"ab\u0000cd"},{"1":"ab\u0000cd"},{"1":"abcd"},{"1":"badc"},{"1":-1234567890123},{"1":1234567890123}]|us=[null,false,false,false,false,123,[1],100]|dt=041,967,041|bw=9e9d,-6,ca|done', 0],

'stdlib_search_numeric_sigma_regressions' => [<<<'SRC'
<?php
echo 'pos=' . json_encode([
    strpos('abcabc', 'bc', -2), strpos('abcabc', 'bc', -6),
    stripos('AbCabC', 'BC', -1), stripos('AbCabC', 'BC', -4), strpos('abc', '', -1),
]) . '|';
echo 'sum=' . json_encode([
    array_sum([1, 2.5, '3', '3.5', '1e2', true, false, null]),
    array_sum([]), array_product([2, 1.5, '3']),
]) . '|';
$v = true; $a = $v++;
$w = false; $b = $w--;
$x = true; $c = ++$x;
$y = false; $d = --$y;
echo 'incdec=' . json_encode([$v, $a, $w, $b, $x, $c, $y, $d]) . '|';
echo 'sigma=' . json_encode([
    mb_strtolower('ÉÀΣ'), mb_strtolower('Σ'), mb_strtolower('ΣΑ'),
    mb_strtolower('ΟΣΟΣ'), mb_strtolower('ΑΣ.'), mb_strtolower("ΑΣ'Α"),
]) . '|';
echo 'done';
SRC
, 'pos=[4,1,false,4,2]|sum=[111,0,9]|incdec=[true,true,false,false,true,true,false,false]|sigma=["\u00e9\u00e0\u03c2","\u03c3","\u03c3\u03b1","\u03bf\u03c3\u03bf\u03c2","\u03b1\u03c2.","\u03b1\u03c3\'\u03b1"]|done', 0],

'pdo_sqlite_numeric_and_tx' => [<<<'SRC'
<?php
$db = new PDO('sqlite::memory:');
$db->exec('CREATE TABLE t (id INTEGER, label TEXT, score REAL)');
$db->exec("INSERT INTO t VALUES (1, 'a', 1.5), (2, 'b', 10.5), (3, 'c', 2.5)");
echo 'rows=' . json_encode($db->query('SELECT id, score FROM t ORDER BY id')->fetchAll(PDO::FETCH_ASSOC)) . '|';
echo 'gt2=' . json_encode($db->query('SELECT id FROM t WHERE score > 2')->fetchAll(PDO::FETCH_COLUMN)) . '|';
echo 'gt10=' . json_encode($db->query('SELECT id FROM t WHERE score > 10.0')->fetchAll(PDO::FETCH_COLUMN)) . '|';
echo 'order=' . json_encode($db->query('SELECT id FROM t ORDER BY score DESC')->fetchAll(PDO::FETCH_COLUMN)) . '|';
$db->exec('UPDATE t SET score = score * 2 + 1 WHERE id = 1');
echo 'upd=' . json_encode($db->query('SELECT score FROM t WHERE id = 1')->fetchAll(PDO::FETCH_COLUMN)) . '|';
$db->exec('BEGIN');
echo 'tx=' . ($db->inTransaction() ? 'T' : 'F') . '|';
$db->exec("INSERT INTO t VALUES (9, 'z', 9.5)");
$db->exec('ROLLBACK');
echo 'after=' . ($db->inTransaction() ? 'T' : 'F') . ':' . json_encode($db->query('SELECT id FROM t WHERE id = 9')->fetchAll(PDO::FETCH_COLUMN));
SRC
, 'rows=[{"id":1,"score":1.5},{"id":2,"score":10.5},{"id":3,"score":2.5}]|gt2=[2,3]|gt10=[2]|order=[2,3,1]|upd=[4]|tx=T|after=F:[]', 0],

'dynamic_new_prop_defaults' => [<<<'SRC'
<?php
class DynConsts { const TAG = 'K'; const N = 7; }
class DynFull {
    public $s = 'hello';
    public $n = 42;
    public $nil = null;
    public $arr = [1, 2, 'x' => 3];
    public $expr = 2 + 3 * 4;
    public $cc = DynConsts::TAG . ':' . DynConsts::N;
    public $self = self::WHO;
    const WHO = 'me';
    public $extra = '';
    function __construct($extra = 'x') { $this->extra = $extra; }
}
$c = strtolower('DYNFULL');
$o = new $c('arg');
echo $o->s . '|' . $o->n . '|' . ($o->nil === null ? 'N' : 'Y') . '|' .
    $o->arr[0] . ',' . $o->arr['x'] . '|' . $o->expr . '|' . $o->cc . '|' . $o->self . '|' . $o->extra;
SRC
, 'hello|42|N|1,3|14|K:7|me|arg', 0],

'pdo_fetch_func_classtype' => [<<<'SRC'
<?php
class FRow {
    public $id = 0;
    public $label = '';
    public $tag = 'init';
    function __construct($tag = 'ctor') { $this->tag = $tag; }
}
class FFactory {
    static function build($id, $label) { return 'S:' . $id . ':' . $label; }
    function make($id, $label) { return 'O:' . $id . ':' . $label; }
}
function fjoin($id, $label) { return 'F:' . $id . ':' . $label; }
$db = new PDO('sqlite::memory:');
$db->exec('CREATE TABLE t (id INTEGER, label TEXT, cls TEXT)');
$db->exec("INSERT INTO t VALUES (1, 'a', 'frow'), (2, 'b', 'FRow')");
$stmt = $db->query('SELECT id, label FROM t ORDER BY id');
echo 'fn=' . json_encode($stmt->fetchAll(PDO::FETCH_FUNC, 'fjoin')) . '|';
$clo = function($id, $label) { return 'C:' . $id . ':' . $label; };
$stmt = $db->query('SELECT id, label FROM t ORDER BY id');
echo 'clo=' . json_encode($stmt->fetchAll(PDO::FETCH_FUNC, $clo)) . '|';
$f = new FFactory();
$stmt = $db->query('SELECT id, label FROM t ORDER BY id');
echo 'obj=' . json_encode($stmt->fetchAll(PDO::FETCH_FUNC, [$f, 'make'])) . '|';
$stmt = $db->query('SELECT id, label FROM t ORDER BY id');
echo 'static=' . json_encode($stmt->fetchAll(PDO::FETCH_FUNC, ['FFactory', 'build'])) . '|';
$stmt = $db->query('SELECT cls, id, label FROM t ORDER BY id');
$stmt->setFetchMode(PDO::FETCH_CLASS | PDO::FETCH_CLASSTYPE, '', ['ct-arg']);
$rows = $stmt->fetchAll();
echo 'ct=' . get_class($rows[0]) . ':' . $rows[0]->id . ':' . $rows[0]->label . ':' . $rows[0]->tag . '|';
echo 'ct2=' . get_class($rows[1]) . ':' . $rows[1]->id . ':' . $rows[1]->label;
SRC
, 'fn=["F:1:a","F:2:b"]|clo=["C:1:a","C:2:b"]|obj=["O:1:a","O:2:b"]|static=["S:1:a","S:2:b"]|ct=FRow:1:a:ct-arg|ct2=FRow:2:b', 0],

'pdo_mysql_multi_result' => [<<<'SRC'
<?php
$args = argv();
$db = new PDO('mysql:host=127.0.0.1;port=' . intval($args[1]) . ';dbname=app', 'user', 'secret');
$stmt = $db->query('SELECT 1; SELECT 2');
echo 'r1=' . json_encode($stmt->fetchAll(PDO::FETCH_ASSOC)) . '|';
echo 'next1=' . ($stmt->nextRowset() ? 'T' : 'F') . '|';
echo 'r2=' . json_encode($stmt->fetchAll(PDO::FETCH_ASSOC)) . '|';
echo 'next2=' . ($stmt->nextRowset() ? 'T' : 'F') . '|';
$stmt2 = $db->query('SELECT 1; SELECT 2; SELECT 3');
echo 'c1=' . json_encode($stmt2->fetchAll(PDO::FETCH_ASSOC)) . '|';
echo 'close=' . ($stmt2->closeCursor() ? 'T' : 'F') . '|';
echo 'after=' . json_encode($stmt2->fetchAll(PDO::FETCH_ASSOC));
SRC
, 'r1=[{"v":"one"}]|next1=T|r2=[{"v":"two"}]|next2=F|c1=[{"v":"one"}]|close=T|after=[]', 0],

'pdo_mysql_ssl_capath_bundle' => [<<<'SRC'
<?php
$d = sys_get_temp_dir() . '/aot_mysql_capath_test_' . getmypid();
mkdir($d);
file_put_contents($d . '/a.pem', "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n");
file_put_contents($d . '/b.crt', "-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n");
$db = new PDO('sqlite::memory:');
$opts = $db->mysqlSslOptions([PDO::MYSQL_ATTR_SSL_CAPATH => $d]);
$all = isset($opts['cafile']) && is_file($opts['cafile']) ? file_get_contents($opts['cafile']) : '';
echo 'cafile=' . (isset($opts['cafile']) ? 'T' : 'F') . '|bundle=' .
    (strpos($all, 'AAA') !== false && strpos($all, 'BBB') !== false ? 'T' : 'F');
SRC
, 'cafile=T|bundle=T', 0],

'pdo_mysql_caching_sha2_full_auth' => [<<<'SRC'
<?php
$args = argv();
$db = new PDO('mysql:host=127.0.0.1;port=' . intval($args[1]) . ';dbname=app', 'user', 'secret');
$row = $db->query('SELECT id, label FROM demo WHERE id = 7')->fetch(PDO::FETCH_ASSOC);
echo $row['id'], ':', $row['label'];
SRC
, '7:seven', 0],

'pdo_mysql_protocol_primitives' => [<<<'SRC'
<?php
$db = new PDO('sqlite::memory:');
$db->driver = 'mysql';
$encoded = _aot_mysql_lenenc(252);
$position = 0;
$decoded = _aot_mysql_read_lenenc($encoded, $position);
$native = bin2hex(_aot_mysql_scramble('mysql_native_password', 'password', '12345678901234567890'));
$sql = $db->interpolateMysqlSql("SELECT ?, ':ignored', :name, `?` # :ignored\n", [0 => "O'Reilly", 'name' => null], true);
echo 'length=' . bin2hex($encoded) . ':' . $decoded . ':' . $position . '|';
echo 'native=' . $native . '|sql=' . $sql;
SRC
, "length=fcfc00:252:3|native=1957dce2724282e018f40d905824cb6361f88d41|sql=SELECT CONVERT(X'4f275265696c6c79' USING utf8mb4), ':ignored', NULL, `?` # :ignored\n", 0],

'unpack_ieee_float' => [<<<'SRC'
<?php
$single = unpack('g', "\0\0\xc0\x3f")[1];
$double = unpack('e', "\0\0\0\0\0\0\xf8\x3f")[1];
echo $single, ':', $double;
SRC
, '1.5:1.5', 0],

'x25519_rfc7748_vectors' => [<<<'SRC'
<?php
$alice = hex2bin('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
$base = "\x09" . str_repeat("\0", 31);
$alicePublic = _aot_x25519($alice, $base);
$bobPublic = hex2bin('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
$shared = _aot_x25519($alice, $bobPublic);
$single = _aot_x25519(
    hex2bin('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4'),
    hex2bin('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c')
);
echo bin2hex($alicePublic), '|', bin2hex($shared), '|', bin2hex($single);
SRC
, '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a|4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742|c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552', 0],

'tls13_certificate_name_matching' => [<<<'SRC'
<?php
$extensions = ['san_dns' => ['example.com', '*.service.example.com'],
    'san_ip' => [chr(192) . chr(0) . chr(2) . chr(10)]];
echo (_aot_x509_hostname_matches($extensions, 'example.com') ? 'exact' : 'no-exact'), '|',
    (_aot_x509_hostname_matches($extensions, 'api.service.example.com') ? 'wildcard' : 'no-wildcard'), '|',
    (_aot_x509_hostname_matches($extensions, 'a.b.service.example.com') ? 'bad-wildcard' : 'wildcard-depth-rejected'), '|',
    (_aot_x509_hostname_matches($extensions, 'evil-example.com') ? 'bad-suffix' : 'suffix-rejected'), '|',
    (_aot_x509_hostname_matches($extensions, '192.0.2.10') ? 'ip-as-dns' : 'ip-dns-rejected'), '|',
    (_aot_x509_ip_matches($extensions, '192.0.2.10') ? 'ip-match' : 'ip-mismatch'), '|',
    (_aot_x509_ip_matches($extensions, '192.0.2.11') ? 'bad-ip' : 'ip-rejected');
SRC
, 'exact|wildcard|wildcard-depth-rejected|suffix-rejected|ip-dns-rejected|ip-match|ip-rejected', 0],

'tls13_certificate_chain_eku_constraints' => [<<<'SRC'
<?php
$record = static function ($eku) {
    return ['info' => ['extensions' => ['eku' => $eku]]];
};
$server = ['1.3.6.1.5.5.7.3.1'];
$client = ['1.3.6.1.5.5.7.3.2'];
$any = ['2.5.29.37.0'];
echo (_aot_x509_chain_eku_allows_server_auth([$record([]), $record($server)]) ? 'server-auth-allowed' : 'bad-server-auth'), '|',
    (_aot_x509_chain_eku_allows_server_auth([$record([]), $record($any)]) ? 'any-eku-allowed' : 'bad-any-eku'), '|',
    (_aot_x509_chain_eku_allows_server_auth([$record([]), $record($client)]) ? 'bad-client-auth-allowed' : 'client-auth-rejected'), '|',
    (_aot_x509_chain_eku_allows_server_auth([$record($server), $record($client)]) ? 'bad-ca-eku-ignored' : 'ca-eku-rejected'), '|',
    (_aot_x509_eku_allows_server_auth($any) ? 'leaf-any-eku-allowed' : 'bad-leaf-any-eku'), '|',
    (_aot_x509_eku_allows_server_auth($client) ? 'bad-leaf-client-eku-allowed' : 'leaf-client-eku-rejected'), '|',
    (_aot_x509_chain_eku_allows_server_auth([]) ? 'bad-empty-chain' : 'empty-chain-rejected');
SRC
, 'server-auth-allowed|any-eku-allowed|client-auth-rejected|ca-eku-rejected|leaf-any-eku-allowed|leaf-client-eku-rejected|empty-chain-rejected', 0],

'tls13_path_length_constraints' => [<<<'SRC'
<?php
echo (_aot_x509_path_length_allows(null, 0) ? 'unbounded' : 'bad-unbounded'), '|',
    (_aot_x509_path_length_allows(0, 0) ? 'zero-allows-no-intermediate' : 'bad-zero'), '|',
    (_aot_x509_path_length_allows(0, 1) ? 'bad-zero-allows-intermediate' : 'zero-rejects-intermediate'), '|',
    (_aot_x509_path_length_allows(1, 1) ? 'one-allows-one-intermediate' : 'bad-one'), '|',
    (_aot_x509_path_length_allows(1, 2) ? 'bad-one-allows-two' : 'one-rejects-two'), '|',
    (_aot_x509_path_length_allows(-1, 0) ? 'bad-negative-pathlen' : 'negative-pathlen-rejected'), '|',
    (_aot_x509_path_length_allows(1, -1) ? 'bad-negative-count' : 'negative-count-rejected');
SRC
, 'unbounded|zero-allows-no-intermediate|zero-rejects-intermediate|one-allows-one-intermediate|one-rejects-two|negative-pathlen-rejected|negative-count-rejected', 0],

'tls13_record_stream_deframer' => [<<<'SRC'
<?php
$first = chr(22) . chr(3) . chr(3) . chr(0) . chr(3) . 'abc';
$second = chr(23) . chr(3) . chr(3) . chr(0) . chr(2) . 'xy';
$third = chr(21) . chr(3) . chr(3) . chr(0) . chr(1) . 'z';
$a = _aot_tls13_record_buffer_feed('', substr($first, 0, 3));
$b = _aot_tls13_record_buffer_feed($a['buffer'], substr($first, 3) . substr($second, 0, 6));
$c = _aot_tls13_record_buffer_feed($b['buffer'], substr($second, 6) . $third);
$badType = _aot_tls13_record_buffer_feed('', chr(25) . chr(3) . chr(3) . chr(0) . chr(0));
$badVersion = _aot_tls13_record_buffer_feed('', chr(22) . chr(3) . chr(4) . chr(0) . chr(0));
$badLength = _aot_tls13_record_buffer_feed('', chr(22) . chr(3) . chr(3) . chr(64) . chr(1));
$badCipherLength = _aot_tls13_record_buffer_feed('', chr(23) . chr(3) . chr(3) . chr(65) . chr(1));
echo (is_array($a) && count($a['records']) === 0 && $a['buffer'] === substr($first, 0, 3) ? 'header-fragment' : 'bad-header-fragment'), '|',
    (is_array($b) && count($b['records']) === 1 && $b['records'][0] === $first && $b['buffer'] === substr($second, 0, 6) ? 'body-fragment' : 'bad-body-fragment'), '|',
    (is_array($c) && count($c['records']) === 2 && $c['records'][0] === $second && $c['records'][1] === $third && $c['buffer'] === '' ? 'coalesced-records' : 'bad-coalesced-records'), '|',
    ($badType === false ? 'bad-type-rejected' : 'bad-type-accepted'), '|',
    ($badVersion === false ? 'bad-version-rejected' : 'bad-version-accepted'), '|',
    ($badLength === false ? 'bad-length-rejected' : 'bad-length-accepted'), '|',
    ($badCipherLength === false ? 'bad-cipher-length-rejected' : 'bad-cipher-length-accepted');
SRC
, 'header-fragment|body-fragment|coalesced-records|bad-type-rejected|bad-version-rejected|bad-length-rejected|bad-cipher-length-rejected', 0],

'tls13_handshake_stream_deframer' => [<<<'SRC'
<?php
$one = chr(2) . chr(0) . chr(0) . chr(3) . 'abc';
$two = chr(8) . chr(0) . chr(0) . chr(0);
$three = chr(11) . chr(0) . chr(0) . chr(2) . 'xy';
$a = _aot_tls13_handshake_buffer_feed('', substr($one, 0, 2));
$b = _aot_tls13_handshake_buffer_feed($a['buffer'], substr($one, 2) . substr($two, 0, 2));
$c = _aot_tls13_handshake_buffer_feed($b['buffer'], substr($two, 2) . $three);
$maxHeader = chr(11) . chr(255) . chr(255) . chr(255);
$max = _aot_tls13_handshake_buffer_feed('', $maxHeader);
$invalid = _aot_tls13_handshake_buffer_feed([], '');
echo (is_array($a) && count($a['messages']) === 0 && $a['buffer'] === substr($one, 0, 2) ? 'header-fragment' : 'bad-header-fragment'), '|',
    (is_array($b) && count($b['messages']) === 1 && $b['messages'][0] === $one && $b['buffer'] === substr($two, 0, 2) ? 'body-fragment' : 'bad-body-fragment'), '|',
    (is_array($c) && count($c['messages']) === 2 && $c['messages'][0] === $two && $c['messages'][1] === $three && $c['buffer'] === '' ? 'coalesced-messages' : 'bad-coalesced-messages'), '|',
    (is_array($max) && count($max['messages']) === 0 && strlen($max['buffer']) === 4 && $max['buffer'] === $maxHeader ? 'maximum-length-header-accepted' : 'bad-maximum-length-header'), '|',
    ($invalid === false ? 'invalid-input-rejected' : 'invalid-input-accepted');
SRC
, 'header-fragment|body-fragment|coalesced-messages|maximum-length-header-accepted|invalid-input-rejected', 0],

'tls13_record_layer' => [<<<'SRC'
<?php
$secret = str_repeat(chr(11), 32);
$scheduleSecret = hex2bin('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
$trafficSecret = _aot_tls13_derive_secret($scheduleSecret, 'c hs traffic', str_repeat(chr(170), 32));
$trafficKeys = _aot_tls13_traffic_keys($scheduleSecret);
$key = str_repeat("\x11", 16);
$iv = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b";
$content = "hello\0world\0";
$record = _aot_tls13_record_seal($key, $iv, 4294967297, 22, $content, 7);
$opened = _aot_tls13_record_open($key, $iv, 4294967297, $record);
$bad = $record;
$bad[6] = chr(ord($bad[6]) ^ 1);
$tampered = _aot_tls13_record_open($key, $iv, 4294967297, $bad);
$wrongSequence = _aot_tls13_record_open($key, $iv, 4294967298, $record);
echo bin2hex(_aot_tls13_nonce($iv, 4294967297)), '|',
    bin2hex(_aot_tls13_hkdf_expand_label($secret, 'key', '', 16)), '|',
    bin2hex($trafficSecret), '|',
    bin2hex($trafficKeys['key']), ':', bin2hex($trafficKeys['iv']), '|',
    bin2hex(substr($record, 0, 5)), '|',
    bin2hex($record), '|',
    $opened['type'], ':', bin2hex($opened['data']), '|',
    ($tampered === false ? 'bad-tag' : 'accepted'), '|',
    ($wrongSequence === false ? 'bad-sequence' : 'accepted');
SRC
, '000102030405060608090a0a|4ae137372e8502a12c7248420cf5a932|f30b6ca42b6f0fa79df8fa5e50400ad9ef3886ac3439b76a46dc407cd0222406|9c9783cf77ea32d44f369da41f19f3cc:2f41c846a431a163814bcd71|1703030024|1703030024214b341f2c7249a4f3ef5a3d163d532743d02bcbdbbad02f2a669990feabff6a063d8c1f|22:68656c6c6f00776f726c6400|bad-tag|bad-sequence', 0],


'tls13_record_padding_limits' => [<<<'SRC'
<?php
$key = str_repeat(chr(0x31), 16);
$iv = str_repeat(chr(0x42), 12);
$short = _aot_tls13_record_seal($key, $iv, 0, 22, '', 256);
$shortOpened = _aot_tls13_record_open($key, $iv, 0, $short);
$maximum = _aot_tls13_record_seal($key, $iv, 0, 22, '', 16623);
$maximumOpened = _aot_tls13_record_open($key, $iv, 0, $maximum);
$oversized = _aot_tls13_record_seal($key, $iv, 0, 22, '', 16624);
echo (is_string($short) && strlen($short) === 278 && is_array($shortOpened) &&
    $shortOpened['type'] === 22 && $shortOpened['data'] === '' ? 'long-padding' : 'bad-long-padding'), '|',
    (is_string($maximum) && strlen($maximum) === 16645 && is_array($maximumOpened) &&
    $maximumOpened['type'] === 22 && $maximumOpened['data'] === '' ? 'maximum-padding' : 'bad-maximum-padding'), '|',
    ($oversized === false ? 'oversized-rejected' : 'oversized-accepted');
SRC
, 'long-padding|maximum-padding|oversized-rejected', 0],


'tls13_handshake_messages' => [<<<'SRC'
<?php
$client = _aot_tls13_build_client_hello(
    'example.com',
    hex2bin('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'),
    '',
    hex2bin('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
);
$serverRandom = str_repeat('R', 32);
$serverKeyShare = hex2bin('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
$serverExtensions = _aot_tls13_extension(43, "\x03\x04") .
    _aot_tls13_extension(51, "\x00\x1d\x00\x20" . $serverKeyShare);
$serverBody = "\x03\x03" . $serverRandom . "\0\x13\x01\0" .
    _aot_tls13_u16(strlen($serverExtensions)) . $serverExtensions;
$serverHello = _aot_tls13_frame_handshake(2, $serverBody);
$parsed = _aot_tls13_parse_server_hello($serverHello, '');
$schedule = _aot_tls13_server_handshake_keys($client, $serverHello);
$finishData = _aot_tls13_finished_verify_data($schedule['server_traffic_secret'], $schedule['transcript_hash']);
$finishValid = _aot_tls13_verify_finished($schedule['server_traffic_secret'], $schedule['transcript_hash'], $finishData);
$finishTampered = $finishData;
$finishTampered[0] = chr(ord($finishTampered[0]) ^ 1);
$finishInvalid = _aot_tls13_verify_finished($schedule['server_traffic_secret'], $schedule['transcript_hash'], $finishTampered);
$application = _aot_tls13_application_keys(
    $schedule['handshake_secret'],
    hash('sha256', 'server finished transcript', true)
);
$wrongSession = _aot_tls13_parse_server_hello($serverHello, 'not-the-session');
$duplicateExtensions = $serverExtensions . _aot_tls13_extension(43, "\x03\x04");
$duplicateBody = "\x03\x03" . $serverRandom . "\0\x13\x01\0" .
    _aot_tls13_u16(strlen($duplicateExtensions)) . $duplicateExtensions;
$duplicate = _aot_tls13_parse_server_hello(_aot_tls13_frame_handshake(2, $duplicateBody), '');
$unknownExtensions = $serverExtensions . _aot_tls13_extension(42, '');
$unknownBody = "\x03\x03" . $serverRandom . "\0\x13\x01\0" .
    _aot_tls13_u16(strlen($unknownExtensions)) . $unknownExtensions;
$unknown = _aot_tls13_parse_server_hello(_aot_tls13_frame_handshake(2, $unknownBody), '');
$zeroShareExtensions = _aot_tls13_extension(43, "\x03\x04") .
    _aot_tls13_extension(51, "\x00\x1d\x00\x20" . str_repeat("\0", 32));
$zeroShareBody = "\x03\x03" . $serverRandom . "\0\x13\x01\0" .
    _aot_tls13_u16(strlen($zeroShareExtensions)) . $zeroShareExtensions;
$zeroShare = _aot_tls13_server_handshake_keys(
    $client,
    _aot_tls13_frame_handshake(2, $zeroShareBody)
);
$retryRandom = hex2bin('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c');
$retryBody = "\x03\x03" . $retryRandom . substr($serverBody, 34);
$retry = _aot_tls13_parse_server_hello(_aot_tls13_frame_handshake(2, $retryBody), '');
$invalidName = _aot_tls13_build_client_hello('bad_name.example', str_repeat("\0", 32), '', str_repeat("\0", 32));
echo bin2hex($client['message']), '|',
    ($parsed === false ? 'invalid' : bin2hex($parsed['random']) . ':' . bin2hex($parsed['key_share'])), '|',
    bin2hex($schedule['transcript_hash']), ':', bin2hex($schedule['handshake_secret']), ':',
    bin2hex($schedule['client_traffic_secret']), ':', bin2hex($schedule['server_traffic_secret']), ':',
    bin2hex($schedule['client_keys']['key']), ':', bin2hex($schedule['client_keys']['iv']), ':',
    bin2hex($schedule['server_keys']['key']), ':', bin2hex($schedule['server_keys']['iv']), '|',
    bin2hex($finishData), ':', ($finishValid ? 'finished-valid' : 'finished-invalid'), ':',
    ($finishInvalid ? 'tamper-accepted' : 'tamper-rejected'), '|',
    bin2hex($application['master_secret']), ':',
    bin2hex($application['client_traffic_secret']), ':', bin2hex($application['server_traffic_secret']), ':',
    bin2hex($application['client_keys']['key']), ':', bin2hex($application['client_keys']['iv']), ':',
    bin2hex($application['server_keys']['key']), ':', bin2hex($application['server_keys']['iv']), '|',
    ($wrongSession === false ? 'session-rejected' : 'session-accepted'), '|',
    ($duplicate === false ? 'duplicate-rejected' : 'duplicate-accepted'), '|',
    ($unknown === false ? 'unknown-rejected' : 'unknown-accepted'), '|',
    ($zeroShare === false ? 'zero-share-rejected' : 'zero-share-accepted'), '|',
    ($retry === false ? 'retry-rejected' : 'retry-accepted'), '|',
    ($invalidName === false ? 'name-rejected' : 'name-accepted');
SRC
, "010000840303000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000213010100005900000010000e00000b6578616d706c652e636f6d000a00040002001d000d00080006080404030503002b0003020304003300260024001d00208520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a|5252525252525252525252525252525252525252525252525252525252525252:de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f|8260c1290d4f234d0285e37f0a94eb830170f9241f17742849ca4688ebc2e8d1:e4e520f8ca639e6562121a8d006bbce3e012f049744806f283e99c54cab713f3:13ee74034d5d0abd69c5802394b1dd1df97c425c06539a8ea587253b9478804c:d81e723016e39417855e85de7f1d24e33690a9983cfaa682f1b60480260892f7:e11c6c99150e7a1ae4d556a8e37a3e9d:5f06d98f3ce71b417497a9b9:571305c2d4e54d3e49c54584f0c78cca:b2e4d4514444aa7e6eb8747d|69015405ea66936906920082cd82cf0926474712e33a16deb785166d3226401a:finished-valid:tamper-rejected|34f6eb660fafe5471a480c287f29ec6f688153423a8c35ad4c15e072c576875a:6ff9fd6ce6bb1440c1342df174ce16dec645d1170a113fd33542a60eb0628407:6d8ff71ea6a0a5846d7a5e78155673551cfb2eb47587d3a112ae74cc53569b20:979b752c88f0ec32196b4c5ed1f62510:58bf45b957b85635f12a08e3:57e906b0b8e97030a93073b2824c53ad:af798bf90d8613c23cf58f3f|session-rejected|duplicate-rejected|unknown-rejected|zero-share-rejected|retry-rejected|name-rejected", 0],

'tls13_sha384_sha512_vectors' => [<<<'SRC'
<?php
echo hash('sha384', ''), '|', hash('sha512', 'abc'), '|',
    hash_hmac('sha384', 'Hi There', str_repeat("\x0b", 20)), '|',
    (in_array('sha384', hash_algos(), true) && in_array('sha512', hash_algos(), true) ? 'algs-ok' : 'algs-bad'), "\n";
SRC
, "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b|ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f|afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6|algs-ok\n", 0],

'tls13_name_constraints' => [<<<'SRC'
<?php
echo (_aot_x509_dns_constraint_allows('.example.test', 'api.example.test') ? 'dot-sub-ok' : 'bad'), '|',
    (_aot_x509_dns_constraint_allows('.example.test', 'example.test') ? 'bad' : 'dot-apex-rejected'), '|',
    (_aot_x509_dns_constraint_allows('example.test', 'a.example.test') ? 'sub-ok' : 'bad'), '|',
    (_aot_x509_dns_constraint_allows('example.test', 'evil-example.test') ? 'bad' : 'suffix-rejected'), '|',
    (_aot_x509_email_constraint_allows('example.test', 'a@example.test') ? 'email-ok' : 'bad'), '|',
    (_aot_x509_email_constraint_allows('.example.test', 'a@sub.example.test') ? 'email-sub-ok' : 'bad'), '|',
    (_aot_x509_email_constraint_allows('a@example.test', 'b@example.test') ? 'bad' : 'email-exact-rejected'), '|',
    (_aot_x509_ip_constraint_allows("\xc0\x00\x02\x00", "\xff\xff\xff\x00", "\xc0\x00\x02\x0a") ? 'ip-ok' : 'bad'), '|',
    (_aot_x509_ip_constraint_allows("\xc0\x00\x02\x00", "\xff\xff\xff\x00", "\xc0\x00\x03\x0a") ? 'bad' : 'ip-rejected'), "\n";
SRC
, "dot-sub-ok|dot-apex-rejected|sub-ok|suffix-rejected|email-ok|email-sub-ok|email-exact-rejected|ip-ok|ip-rejected\n", 0],

'tls13_rsa_pss_verify' => [<<<'SRC'
<?php
$pub = <<<'PEM'
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsEXiaz5FF3eSFIwILUKI
lhrgDz2o3IySkEM4uoyLiGheNItubn/xwJDc5QVCgU6pgvSpaZEZStr4SEGDwuO6
QZKRnTmOctBpe2oLQuR4b0oP2oa3IHvI4JG6fWCg1gOJwoBTCL9FCP/zpe9pVTP0
Aq26fPwUcUnY9lAnfBaIWY+hdRTn8kYj3qxHerjTFZEzF/TDxc4xA6CY0aW/TB0r
NV1MOnqIuqSH1lXxeD+chpD1jsnP8+ramXucK6HBeGEQ6zNw73WQXmGm1B/rsVWR
Dk4JMfsKQd90sef4kS1+X3ksrfjqSJvc9n4kQWTlRHjcfAUN4ufsBZMc2+N1KcDU
9QIDAQAB
-----END PUBLIC KEY-----
PEM;
$sig = hex2bin('465e90f1dfa51159f422a402462d6db0ee9e4ea5be21b5f5386eba4ad59773b9d052b116168138f7eb89a572280aadca4c62d69793da47201995edc3d4090fcc721ce917516349e39879d52094fb2a0c29a145325c331724d172d08fde4e27976133905187900872cb7c6fcee6cba7e490ea9a61074504cfa0f6631a9e0a2a03228f288fd5be66f9d56b2cc47525f4b8707a6fe3b3b851d09cfcc29f2493accacd821e44d0d0b9a1f20e78ab62fc9615af8176ab840e62f11ad7ea2195cb1fd643707171be1cadc41e219a632959de0c2c5fd5c13e91611e61e13aac8286434a4f6451d06254341a40cf4806ad60e3ff3937bace2cbadcf8fc0747b8a956f4f7');
$msg = 'TLS 1.3, server CertificateVerify';
$q = openssl_pkey_get_public($pub);
$bad = $sig;
$bad[4] = chr(ord($bad[4]) ^ 1);
echo _aot_rsa_pss_verify($msg, $sig, $q, 32), '|',
    _aot_rsa_pss_verify($msg, $bad, $q, 32), '|',
    _aot_rsa_pss_verify($msg . 'x', $sig, $q, 32), '|',
    _aot_rsa_pss_verify($msg, $sig, $q, 20), "\n";
SRC
, "1|0|0|0\n", 0],

'tls13_handshake_messages_parse' => [<<<'SRC'
<?php
$rootDer = _aot_tls13_cert_chain_ders(<<<'PEM'
-----BEGIN CERTIFICATE-----
MIIDHzCCAgegAwIBAgIUFfXJGWmWvM/cVSlp7s/9d32vUEswDQYJKoZIhvcNAQEM
BQAwFzEVMBMGA1UEAwwMVGVzdCBSb290IENBMB4XDTI3MDEwMTA3MjYzMVoXDTM2
MTIyOTA3MjYzMVowFzEVMBMGA1UEAwwMVGVzdCBSb290IENBMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqIr9344kaAvJKwr7TVawIuKQXJczapyl0hpc
1tM8v14nRpannaag7nSCGh1pCc80TqP45ECrJ7MJrfmtZ7YA6EScOjOx151oREjf
0di+oC3LpFhuahKvjlwdDhWL1CIE4Sca7E7gcG56cQWghkVr7y8PIGbm/LoHBePa
IMmAWxUkjP4N4FjjFIWo8AqA5ynJAmyM1+ycnUnBX18VN72Hwr8dCu262wYEXdx+
MuiyRcHOWA7p05ViFJ/5uhR+37/LJU4fgDE+oOVOH9GU3z0nfdiRSrtztCCJXDrL
m2EQ+Zz00wrcDo8VVeExYNvNcIUvlQM4Mr+mw3c7+JrxsnSUpQIDAQABo2MwYTAf
BgNVHSMEGDAWgBRjcHlyRV2RXcFh46R03wuroSVlszAPBgNVHRMBAf8EBTADAQH/
MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUY3B5ckVdkV3BYeOkdN8Lq6ElZbMw
DQYJKoZIhvcNAQEMBQADggEBADc9yIYQm4Q8XqWhCS+sfi95ewD2zYsy2h/WyAMC
nbqxliIlSmXTC3tWLf2r/WCakGa/ZeNCTa2S+ZlCWiojxRoTIxuxBWNXYTbIYPzr
Tq74XvDKK36xLxpahW/SCsxOrNpX9UgPUei0Vdg1WeYkIg2jdXCjY/JyGGyRGP0u
rFWv8hPKpPDHcFUfvJcy1JbqrSpH3d5zzIG9x6ndGaDLLntoTzn280C37anrmjF5
8PxahRf2JWHeyfGOVoxUqfTS5Vy8bGVpZ4Hl5R2JgLV2pqmqzJx3mO7NN90u7nAp
Ru99zKk9NDBs376K42hPT9F/+4zJFWBxJY9x5KZKnwCkNpc=
-----END CERTIFICATE-----
PEM
);
$ch = _aot_tls13_build_client_hello_ex('example.com', str_repeat('C', 32), str_repeat('K', 32), 'cookie-bytes');
$parsed = _aot_tls13_parse_client_hello($ch['message']);
$certMsg = _aot_tls13_build_certificate_message($rootDer);
$certDers = _aot_tls13_parse_certificate($certMsg);
$cv = _aot_tls13_build_certificate_verify(0x0804, str_repeat('S', 32));
$cvParsed = _aot_tls13_parse_certificate_verify($cv);
$fin = _aot_tls13_build_finished(str_repeat('T', 32), str_repeat('H', 32));
$hs = str_repeat('X', 16);
echo bin2hex($parsed['server_name']), ':', $parsed['cookie'], ':', bin2hex($parsed['key_share']), '|',
    count($certDers), ':', ($certDers[0] === $rootDer[0] ? 'der-match' : 'bad-der'), '|',
    $cvParsed['scheme'], ':', bin2hex(substr($cvParsed['signature'], 0, 4)), '|',
    bin2hex(substr($fin, 0, 8)), '|',
    bin2hex(substr(_aot_tls13_certificate_verify_content(str_repeat('H', 32), true), 64, 33)), '|',
    hash('sha256', $hs, true) === _aot_tls13_transcript_hash(['transcript' => $hs]) ? 'th-ok' : 'th-bad', "\n";
SRC
, "6578616d706c652e636f6d:cookie-bytes:95f4eafe1fe1b695e4bd27fc3838c527b1945afc455ee2b0e0f81bdffbadce24|1:der-match|2052:53535353|1400002041612174|544c5320312e332c20736572766572204365727469666963617465566572696679|th-ok\n", 0],

'tls13_certificate_chain_unordered' => [<<<'SRC'
<?php
$root = <<<'PEM'
-----BEGIN CERTIFICATE-----
MIIDHzCCAgegAwIBAgIUFfXJGWmWvM/cVSlp7s/9d32vUEswDQYJKoZIhvcNAQEM
BQAwFzEVMBMGA1UEAwwMVGVzdCBSb290IENBMB4XDTI3MDEwMTA3MjYzMVoXDTM2
MTIyOTA3MjYzMVowFzEVMBMGA1UEAwwMVGVzdCBSb290IENBMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqIr9344kaAvJKwr7TVawIuKQXJczapyl0hpc
1tM8v14nRpannaag7nSCGh1pCc80TqP45ECrJ7MJrfmtZ7YA6EScOjOx151oREjf
0di+oC3LpFhuahKvjlwdDhWL1CIE4Sca7E7gcG56cQWghkVr7y8PIGbm/LoHBePa
IMmAWxUkjP4N4FjjFIWo8AqA5ynJAmyM1+ycnUnBX18VN72Hwr8dCu262wYEXdx+
MuiyRcHOWA7p05ViFJ/5uhR+37/LJU4fgDE+oOVOH9GU3z0nfdiRSrtztCCJXDrL
m2EQ+Zz00wrcDo8VVeExYNvNcIUvlQM4Mr+mw3c7+JrxsnSUpQIDAQABo2MwYTAf
BgNVHSMEGDAWgBRjcHlyRV2RXcFh46R03wuroSVlszAPBgNVHRMBAf8EBTADAQH/
MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUY3B5ckVdkV3BYeOkdN8Lq6ElZbMw
DQYJKoZIhvcNAQEMBQADggEBADc9yIYQm4Q8XqWhCS+sfi95ewD2zYsy2h/WyAMC
nbqxliIlSmXTC3tWLf2r/WCakGa/ZeNCTa2S+ZlCWiojxRoTIxuxBWNXYTbIYPzr
Tq74XvDKK36xLxpahW/SCsxOrNpX9UgPUei0Vdg1WeYkIg2jdXCjY/JyGGyRGP0u
rFWv8hPKpPDHcFUfvJcy1JbqrSpH3d5zzIG9x6ndGaDLLntoTzn280C37anrmjF5
8PxahRf2JWHeyfGOVoxUqfTS5Vy8bGVpZ4Hl5R2JgLV2pqmqzJx3mO7NN90u7nAp
Ru99zKk9NDBs376K42hPT9F/+4zJFWBxJY9x5KZKnwCkNpc=
-----END CERTIFICATE-----
PEM;
$inter = <<<'PEM'
-----BEGIN CERTIFICATE-----
MIIDZTCCAk2gAwIBAgIUVMsc6RlMfsSy7v5d5R3JFrMNe2QwDQYJKoZIhvcNAQEM
BQAwFzEVMBMGA1UEAwwMVGVzdCBSb290IENBMB4XDTI3MDEwMTA3NDMzOVoXDTMx
MTIzMTA3NDMzOVowHzEdMBsGA1UEAwwUVGVzdCBJbnRlcm1lZGlhdGUgQ0EwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDoA0IBstos+Q+t9g4eTYZepW4i
igwrUaBzSTI+Yd/f7QH6mYxnzddaMD7SQ+0n57v7+KRne3Vb00zT8uclyNQ9/eg6
4YuKJ+f3szAaBz3nmTi55BSj65oBflRH/KAZG8HE3iaaHSGRAzFmg6W8yCMbzo2B
bGfjoS97ltiNzayUPQ/UOLjJ54xpXbLQ05XcwlXKliSL5Iu6gBVSoQMR75USo365
ww4Ff3S6Vi5MMZfvxEM4oUgo7lLJMBY/7KDVNg0x38uTZ8RAeJnRwDwMrYymsON2
SLiYva2iimGuY+4FIYZE8N2pMgamVtVpZYkSVRwT2RxhfVlOH+05kDsijljPAgMB
AAGjgaAwgZ0wEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAQYwHQYD
VR0OBBYEFNoXX27KN+z9DgtEffKogCoq5H7xMB8GA1UdIwQYMBaAFGNweXJFXZFd
wWHjpHTfC6uhJWWzMDcGA1UdHgEB/wQtMCugKTAPgg0uZXhhbXBsZS50ZXN0MAqH
CH8AAAD/AAAAMAqHCMAAAgD///8AMA0GCSqGSIb3DQEBDAUAA4IBAQBylM3aFjvl
C3NOI8yDeiFXX6ck4HDQKkQ3Pksz5grKPQlSQWUS5FoNiTFpH/WXqNR8+x+tfcmt
LqQHlrnet+qoD7yzgLXIXRjTY/cc11v+euF1vMOec/GPa13vHFQVdM6jtbwbhKm2
KzXMMKCcfOu5bR64yQ7fppw6Km5f2zTSgXFGqfP1v3v2LpKGPe7xENRXXjTX36ig
bcIUC/R47b0GThGwUQgn3OENkov7FmIgiXEOU+KjCU1TpFFMLS2aQGFkWPWdTHmw
wuFJV0bg5MS3SU00fbg4s446TvnOSTt/o56/vCu2A3q+xqvMRjRnvRc55bBQ9zzs
Sl39IHNidGhR
-----END CERTIFICATE-----
PEM;
$decoy = <<<'PEM'
-----BEGIN CERTIFICATE-----
MIIDKjCCAhKgAwIBAgIUVMsc6RlMfsSy7v5d5R3JFrMNe2MwDQYJKoZIhvcNAQEL
BQAwFzEVMBMGA1UEAwwMVGVzdCBSb290IENBMB4XDTI3MDEwMTA3Mjg1N1oXDTMx
MTIzMTA3Mjg1N1owHzEdMBsGA1UEAwwUVGVzdCBJbnRlcm1lZGlhdGUgQ0EwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCd/H5Tqu/hhPqJGo4yD3DspGlS
e3LwxpZq7zsrbUxgc6qCYbQamVzV4xjUlIzJf/e/5xS9UtT5QxcfM63XDLlUSuiT
mtk8ymK3S8EQ8uXfrEsfbo56VfqnVZIBhpmw8X93SfCVV/VMaFI0OkVCEcge01Dw
iob1P4svlhO5G82QoGRzn14Yv9DkU2xKYM7OM6c31UCqPv4vwZ4WwZd0KlXz/vLn
rbdOZLKhjrAIDaJurFT9jPP+cX/rVSiuAo69uO5JvGuWS4uv08nBFW6FQejlHkNn
vMXNQeTQXzo87CQl9JcD5C66CZvHcVDBM2UJQlhsW81R4P4c3rDF0OyNN8vlAgMB
AAGjZjBkMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgIEMB0GA1Ud
DgQWBBS/sGz87f3UxvFkAxeR8+CLm1R61jAfBgNVHSMEGDAWgBRjcHlyRV2RXcFh
46R03wuroSVlszANBgkqhkiG9w0BAQsFAAOCAQEAUXn204m2xWGbJgsKiLdkY3n2
9DhqKBAW0rTUVmtGv/tb/L8HLeCUb8VdjBmXHPdEZ7q0ANUF2W8HJfXZBm5MYepA
pyE4ShWACNCGyM/uQ1MUiTNlGEJmhihVKpYQtrfMlDeDQJboGBeQTKtmOav0xkbF
7JSONigZ5kkX8x2p2a3snQPZ9l1J8wdaUXsvPX0M/KXMT/vzvKIr/YJ65iBbJBe4
Ai9Hbv2OtSDQUaDU8Ql/wKF6ZB8WO5ikMmLh+yItGzvA18ZgHrhcL7NRIGcN5lJU
OC0NuTXXdaL6XI3Fph04BJgbdyaAlzjgOgJuRPiCez+knHdp48HynYjGG3fXhw==
-----END CERTIFICATE-----
PEM;
$leaf = <<<'PEM'
-----BEGIN CERTIFICATE-----
MIIDaDCCAlCgAwIBAgIUF1hESUMgoxR7Li+zG2h5rviB/bQwDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUVGVzdCBJbnRlcm1lZGlhdGUgQ0EwHhcNMjcwMTAxMDc0
MzM5WhcNMjgwMTAxMDc0MzM5WjAbMRkwFwYDVQQDDBBhcGkuZXhhbXBsZS50ZXN0
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApnCoFkkN3lDLmjHzj/aC
0EUU/+jP/gptYi+ZT2Rr66koNi3hIgeRn49aFIKdBl4pSc7fvANTZEUQOKslEiN7
s9T2Fx1HXjtS1atLr13o4QbX0IxKyRuFKeJgNPcm/RbkhKCkfdvBtBwIfj6m9czQ
nn19p/wDNHIaTg+a22V6D63qxXcydGYSmeFKcyeK7PYYoc773rE/gLkD3MIrwNgi
8wgzn19PDGd8/3cWWy3a+RVsW0MYgoPkUOmNWJdyQgelC0PascR+VsbfFQjy+VvA
uayCuMIM95391pmggv4hDwrv2DwBvkA0lAIu7O94EuX3pQmqdL+s/E5SeQHB0W1A
KwIDAQABo4GfMIGcMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1Ud
JQQMMAoGCCsGAQUFBwMBMCcGA1UdEQQgMB6CEGFwaS5leGFtcGxlLnRlc3SHBH8A
AAGHBMAAAgowHQYDVR0OBBYEFLnM3t7EwP+Shp6Ta82e373Y2mcLMB8GA1UdIwQY
MBaAFNoXX27KN+z9DgtEffKogCoq5H7xMA0GCSqGSIb3DQEBCwUAA4IBAQA+snLc
cswntuhP8fz18rKok4qkewZt4byGu4/dTh+hlI3R3MsKc1/z+EBlALEAkkHENUrP
nu2+HhxR8NP1nmKACv4fQp8EgF3Oh2gFYzVr0JpqGn97dIYMsD53+v/9+8IAyeio
EZjs3bnfnEZZxn/55bQaQMK80JvwD8eZ4poiOld/tVlNBfpS73GE4zCWOb6tpSDl
Pl6rM/+uhwKKHvfefN0L8r5ZNLJ/zN2YKWFeMlzESS4AZt1kNSgDaJtSgyKEZpGt
dooP4hGTCilRAlzcAATuhUrYsjntoIvTVOX8H7+Yl9ERDYt61aU7UOEgPWR9j8z1
oFUJEEWbtut6bvPl
-----END CERTIFICATE-----
PEM;
$a = [$root];
echo (_aot_tls13_verify_certificate_chain([$leaf, $inter], $a, 'api.example.test') ? 'ordered-ok' : 'FAIL'), '|',
    (_aot_tls13_verify_certificate_chain([$leaf, $decoy, $inter], $a, 'api.example.test') ? 'backtrack-ok' : 'FAIL'), '|',
    (_aot_tls13_verify_certificate_chain([$inter, $leaf], $a, 'api.example.test') ? 'FAIL' : 'leaf-first-required'), '|',
    (_aot_tls13_verify_certificate_chain([$leaf, $inter], $a, '192.0.2.10') ? 'ip-ok' : 'FAIL'), '|',
    (_aot_tls13_verify_certificate_chain([$leaf, $inter], $a, 'evil.example.test') ? 'FAIL' : 'host-rejected'), '|',
    (_aot_tls13_verify_certificate_chain([$leaf], $a, 'api.example.test') ? 'FAIL' : 'missing-inter-rejected'), '|',
    (_aot_tls13_verify_certificate_chain([$leaf, $decoy], $a, 'api.example.test') ? 'FAIL' : 'decoy-rejected'), '|',
    (_aot_tls13_verify_certificate_chain([$leaf, $inter], $a, 'api.example.test', 0) ? 'FAIL' : 'expired-rejected'), "\n";
SRC
, "ordered-ok|backtrack-ok|leaf-first-required|ip-ok|host-rejected|missing-inter-rejected|decoy-rejected|expired-rejected\n", 0],

'pdo_mysql_connection_refusal' => [<<<'SRC'
<?php
try {
    new PDO('mysql:host=127.0.0.1;port=1;dbname=missing', '', '', [PDO::ATTR_TIMEOUT => 1]);
    echo 'connected';
} catch (PDOException $e) {
    echo 'refused';
}
SRC
, 'refused', 0],

    'pdo_execute_parameter_validation' => [<<<'SRC'
<?php
$db = new PDO('sqlite::memory:');
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->exec('CREATE TABLE items (a INTEGER, b INTEGER)');
$pos = $db->prepare('INSERT INTO items (a, b) VALUES (?, ?)');
try { $pos->execute([1]); echo 'missing=miss|'; } catch (PDOException $e) { echo 'missing=ok|'; }
try { $pos->execute([1, 2, 3]); echo 'extra=miss|'; } catch (PDOException $e) { echo 'extra=ok|'; }
$pos->execute([null, 2]);
echo 'null=ok|';
$pos->execute([5 => 1, 9 => 2]);
echo 'sparse=ok|';
$named = $db->prepare('INSERT INTO items (a, b) VALUES (:value, :other)');
try { $named->execute(['value' => 1]); echo 'namedmissing=miss|'; } catch (PDOException $e) { echo 'namedmissing=ok|'; }
try { $named->execute(['value' => 1, 'other' => 2, 'unused' => 3]); echo 'namedextra=miss|'; } catch (PDOException $e) { echo 'namedextra=ok|'; }
$named->execute(['value' => null, 'other' => 2]);
$named->execute([':value' => 3, ':other' => 4]);
echo 'namednull=ok|colon=ok|';
$mixed = $db->prepare('INSERT INTO items (a, b) VALUES (?, :value)');
try { $mixed->execute([1, 'value' => 2]); echo 'mixed=miss|'; } catch (PDOException $e) { echo 'mixed=ok|'; }
$unused = $db->prepare('INSERT INTO items (a, b) VALUES (1, 2)');
try { $unused->execute([1]); echo 'unused=miss|'; } catch (PDOException $e) { echo 'unused=ok|'; }
$repeat = $db->prepare('INSERT INTO items (a, b) VALUES (:same, :same)');
$repeat->execute(['same' => 7]);
echo 'repeat=ok';
SRC
, 'missing=ok|extra=ok|null=ok|sparse=ok|namedmissing=ok|namedextra=ok|namednull=ok|colon=ok|mixed=ok|unused=ok|repeat=ok', 0],

    'pdo_statement_parameter_binding' => [<<<'SRC'
<?php
$db = new PDO('sqlite::memory:');
$db->exec('CREATE TABLE items (id INTEGER, value TEXT)');
$stmt = $db->prepare('INSERT INTO items (id, value) VALUES (:id, :value)');
$id = 1;
$value = 'first';
$stmt->bindParam(':id', $id, PDO::PARAM_INT);
$stmt->bindParam('value', $value);
$value = 'late';
$stmt->execute();
$copy = 'fixed';
$select = $db->prepare('SELECT value FROM items WHERE id = ?');
$select->bindValue(1, 1, PDO::PARAM_INT);
$copy = 'changed';
$select->execute();
echo $select->fetchColumn();
SRC
, 'late', 0],

    'pdo_default_errmode_is_exception' => [<<<'SRC'
<?php
$db = new PDO('sqlite::memory:');
$db->exec('CREATE TABLE items (id INTEGER)');
try {
    $db->exec('CREATE TABLE items (id INTEGER)');
    echo 'default=miss|';
} catch (PDOException $e) {
    echo 'default=throw|';
}
$silent = new PDO('sqlite::memory:', '', '', [PDO::ATTR_ERRMODE => PDO::ERRMODE_SILENT]);
$silent->exec('CREATE TABLE items (id INTEGER)');
echo 'silent=' . ($silent->exec('CREATE TABLE items (id INTEGER)') === false ? 'false' : 'miss');
SRC
, 'default=throw|silent=false', 0],

    'pdo_unsupported_driver_constructor_throws' => [<<<'SRC'
<?php
try {
    new PDO('pgsql:host=localhost;dbname=missing');
    echo 'default=miss';
} catch (PDOException $e) {
    echo 'default=throw';
}
echo '|';
try {
    new PDO('pgsql:host=localhost;dbname=missing', '', '', [PDO::ATTR_ERRMODE => PDO::ERRMODE_SILENT]);
    echo 'silent=miss';
} catch (PDOException $e) {
    echo 'silent=throw';
}
SRC
, 'default=throw|silent=throw', 0],

    'websocket_rejects_invalid_frames' => [<<<'SRC'
<?php
class WsFrameTestSocket {
    public $data = '';
    function __construct($data) { $this->data = $data; }
    function readExactly($length) {
        if (strlen($this->data) < $length) return false;
        $out = substr($this->data, 0, $length);
        $this->data = substr($this->data, $length);
        return $out;
    }
}
$zeroMask = str_repeat(chr(0), 4);
$rsv = (new WebSocketConnection(new WsFrameTestSocket(chr(0xC1) . chr(0)), 'server'))->recv();
$serverUnmasked = (new WebSocketConnection(new WsFrameTestSocket(chr(0x81) . chr(1) . 'z'), 'server'))->recv();
$clientMasked = (new WebSocketConnection(new WsFrameTestSocket(chr(0x81) . chr(0x81) . $zeroMask . 'z'), 'client'))->recv();
$fragmentedPing = (new WebSocketConnection(new WsFrameTestSocket(chr(0x09) . chr(0x80) . $zeroMask), 'server'))->recv();
$badOpcode = (new WebSocketConnection(new WsFrameTestSocket(chr(0x83) . chr(0x80) . $zeroMask), 'server'))->recv();
$badClose = (new WebSocketConnection(new WsFrameTestSocket(chr(0x88) . chr(0x81) . $zeroMask . 'x'), 'server'))->recv();
$orphanContinuation = (new WebSocketConnection(new WsFrameTestSocket(chr(0x80) . chr(0x80) . $zeroMask), 'server'))->recv();
$interleavedData = (new WebSocketConnection(new WsFrameTestSocket(
    chr(0x01) . chr(0x81) . $zeroMask . 'a' . chr(0x81) . chr(0x81) . $zeroMask . 'b'
), 'server'))->recv();
$validServer = (new WebSocketConnection(new WsFrameTestSocket(chr(0x81) . chr(0x81) . $zeroMask . 'z'), 'server'))->recv();
$validClient = (new WebSocketConnection(new WsFrameTestSocket(chr(0x81) . chr(1) . 'z'), 'client'))->recv();
$validFragmented = (new WebSocketConnection(new WsFrameTestSocket(
    chr(0x01) . chr(0x81) . $zeroMask . 'a' . chr(0x80) . chr(0x81) . $zeroMask . 'b'
), 'server'))->recv();
echo ($rsv === false ? 'T' : 'F'), ($serverUnmasked === false ? 'T' : 'F'),
    ($clientMasked === false ? 'T' : 'F'), ($fragmentedPing === false ? 'T' : 'F'),
    ($badOpcode === false ? 'T' : 'F'), ($badClose === false ? 'T' : 'F'),
    ($orphanContinuation === false ? 'T' : 'F'), ($interleavedData === false ? 'T' : 'F'), '|',
    $validServer['data'], $validClient['data'], $validFragmented['data'];
SRC
, 'TTTTTTTT|zzab', 0],

    'pdo_fetch_modes_and_flags' => [<<<'SRC'
<?php
$db = new PDO('sqlite::memory:');
$db->exec('CREATE TABLE people (id INTEGER, team TEXT, name TEXT)');
$db->exec("INSERT INTO people (id, team, name) VALUES (1, 'red', 'Ada')");
$db->exec("INSERT INTO people (id, team, name) VALUES (2, 'red', 'Lin')");
$db->exec("INSERT INTO people (id, team, name) VALUES (3, 'blue', 'Sam')");
$named = $db->query('SELECT name AS label, team AS label FROM people')->fetch(PDO::FETCH_NAMED);
echo 'constants=', PDO::FETCH_NAMED, ':', PDO::FETCH_KEY_PAIR, ':', PDO::FETCH_GROUP, ':', PDO::FETCH_UNIQUE, '|';
echo 'named=', implode(',', $named['label']), '|';
$pairs = $db->query('SELECT name, team FROM people')->fetchAll(PDO::FETCH_KEY_PAIR);
echo 'pairs=', $pairs['Ada'], ',', $pairs['Lin'], '|';
$grouped = $db->query('SELECT team, id, name FROM people')->fetchAll(PDO::FETCH_GROUP | PDO::FETCH_ASSOC);
echo 'group=', count($grouped['red']), ':', $grouped['red'][0]['name'], ':', $grouped['blue'][0]['name'], '|';
$groupColumn = $db->query('SELECT team, name FROM people')->fetchAll(PDO::FETCH_GROUP | PDO::FETCH_COLUMN);
echo 'groupcol=', implode(',', $groupColumn['red']), ':', $groupColumn['blue'][0], '|';
$selectedColumn = $db->query('SELECT id, team, name FROM people')->fetchAll(PDO::FETCH_COLUMN, 2);
echo 'column=', implode(',', $selectedColumn), '|';
$selectedGroupedColumn = $db->query('SELECT team, id, name FROM people')->fetchAll(PDO::FETCH_GROUP | PDO::FETCH_COLUMN, 2);
echo 'groupcolumn=', $selectedGroupedColumn['red'][0], ':', $selectedGroupedColumn['blue'][0], '|';
try {
    $db->query('SELECT id, name FROM people')->fetchAll(PDO::FETCH_COLUMN, 2);
    echo 'range=miss';
} catch (ValueError $e) {
    echo 'range=ok';
}
echo '|';
$statementColumn = $db->query('SELECT id, team, name FROM people');
$statementColumn->setFetchMode(PDO::FETCH_COLUMN, 2);
$firstStatementColumn = $statementColumn->fetch();
$remainingStatementColumns = $statementColumn->fetchAll();
echo 'setmode=', $firstStatementColumn, ':', implode(',', $remainingStatementColumns), '|';
$unique = $db->query('SELECT id, name, team FROM people')->fetchAll(PDO::FETCH_UNIQUE | PDO::FETCH_ASSOC);
echo 'unique=', $unique[2]['name'], ':', $unique[3]['team'];
SRC
, 'constants=11:12:32:64|named=Ada,red|pairs=red,red|group=2:Ada:Sam|groupcol=Ada,Lin:Sam|column=Ada,Lin,Sam|groupcolumn=Ada:Sam|range=ok|setmode=Ada:Lin,Sam|unique=Lin:blue', 0],

    'pdo_fetch_column_invalid_index_throws_value_error' => [<<<'SRC'
<?php
$db = new PDO('sqlite::memory:');
$db->exec('CREATE TABLE items (id INTEGER, name TEXT)');
$db->exec("INSERT INTO items (id, name) VALUES (1, 'Ada')");
$db->exec("INSERT INTO items (id, name) VALUES (2, 'Lin')");
$negative = $db->query('SELECT id, name FROM items');
try {
    $negative->fetchColumn(-1);
    echo 'negative=miss';
} catch (ValueError $e) {
    echo 'negative=ok';
}
echo '|';
$outside = $db->query('SELECT id, name FROM items');
try {
    $outside->fetchColumn(2);
    echo 'outside=miss';
} catch (ValueError $e) {
    echo 'outside=ok';
}
SRC
, 'negative=ok|outside=ok', 0],

    'pdo_fetch_object_mode' => [<<<'SRC'
<?php
$db = new PDO('sqlite::memory:');
$db->exec('CREATE TABLE people (id INTEGER, name TEXT)');
$db->exec("INSERT INTO people (id, name) VALUES (7, 'Ada')");
$stmt = $db->query('SELECT id, name FROM people');
$row = $stmt->fetch(PDO::FETCH_OBJ);
echo gettype($row), ':', $row->id, ':', $row->name, '|';
$all = $db->query('SELECT id, name FROM people')->fetchAll(PDO::FETCH_OBJ);
echo count($all), ':', gettype($all[0]), ':', $all[0]->name, '|';
$db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_OBJ);
$default = $db->query('SELECT id, name FROM people')->fetch();
echo gettype($default), ':', $default->id, ':', $default->name;
SRC
, 'object:7:Ada|1:object:Ada|object:7:Ada', 0],

    'pdo_sqlite_transaction_file_edges' => [<<<'SRC'
<?php
$path = __DIR__ . '/_pdo_tx_edges.db';
$db = new PDO('sqlite:' . $path);
$db->exec('DROP TABLE IF EXISTS items');
$db->exec('DROP TABLE IF EXISTS fresh');
$db->exec('CREATE TABLE items (id INTEGER, value TEXT)');
$db->exec("INSERT INTO items (id, value) VALUES (1, 'before')");

// The table is not cached by this connection when the transaction begins.
$late = new PDO('sqlite:' . $path);
$late->beginTransaction();
$late->exec("UPDATE items SET value = 'during' WHERE id = 1");
$late->rollBack();
echo 'lazy=' . $late->query('SELECT value FROM items')->fetchColumn() . '|';

// A dropped table must be restored even though DROP removes its cache entry.
$drop = new PDO('sqlite:' . $path);
$drop->query('SELECT * FROM items');
$drop->beginTransaction();
$drop->exec('DROP TABLE items');
$drop->rollBack();
echo 'drop=' . $drop->query('SELECT value FROM items')->fetchColumn() . '|';

// A table created during a transaction must not survive rollback.
$create = new PDO('sqlite:' . $path);
$create->beginTransaction();
$create->exec('CREATE TABLE fresh (id INTEGER)');
$create->rollBack();
$missing = false;
try {
    $create->query('SELECT * FROM fresh');
} catch (PDOException $e) {
    $missing = true;
}
echo 'create=' . ($missing ? 'gone' : 'present');
@unlink($path . '.items.json');
@unlink($path . '.fresh.json');
SRC
, 'lazy=before|drop=before|create=gone', 0],

    'basename_suffix' => [<<<'SRC'
<?php
echo basename('/a/b.php', '.php'), '|';
echo basename('/a/.php', '.php'), '|';
echo basename('.php', '.php'), '|';
echo basename('a.php', ''), '|';
echo basename('a/b/c.tar.gz', '.tar.gz'), '|';
echo basename('C://x//y.txt', '.txt'), '|';
echo basename('a.php', '.PHP'), "\n";
SRC
, <<<'OUT'
b|.php|.php|a.php|c|y|a.php

OUT
, 0],

    'exception_cleanup_dtor_overrides_pending_previous_chain' => [<<<'SRC'
<?php
function chainStr(?Throwable $e): string {
    $out = [];
    while ($e !== null) { $out[] = $e->getMessage(); $e = $e->getPrevious(); }
    return implode(' -> ', $out);
}
class D {
    public $name;
    function __construct($n) { $this->name = $n; }
    function __destruct() {
        echo "D($this->name);";
        throw new Exception("dtor-$this->name", 0, new RuntimeException("p-$this->name"));
    }
}
function f1() {
    try {
        try {
            $x = new D("a");
            throw new Exception("outer", 0, new LogicException("root"));
        } finally {
            unset($x);
        }
    } catch (Exception $e) {
        echo "f1:", chainStr($e), "|";
    }
}
f1();
function f2() {
    try {
        $x = new D("b");
        unset($x);
    } catch (Exception $e) {
        echo "f2:", chainStr($e), "|";
    }
}
f2();
function f3() {
    $e = new Exception("same");
    try {
        try { throw $e; } finally { throw $e; }
    } catch (Exception $c) {
        echo "f3:", chainStr($c), "|";
    }
}
f3();
echo "\n";
SRC
, 'D(a);f1:dtor-a -> p-a -> outer -> root|D(b);f2:dtor-b -> p-b|f3:same|' . "\n", 0],

    'exception_cleanup_multiple_object_member_destructors' => [<<<'SRC'
<?php
function chainStr(?Throwable $e): string {
  $out = [];
  while ($e !== null) { $out[] = $e->getMessage(); $e = $e->getPrevious(); }
  return implode(' -> ', $out);
}
class D {
  public $name;
  function __construct($n) { $this->name = $n; }
  function __destruct() { echo "D($this->name);"; throw new Exception("e-$this->name"); }
}
class Box {
  public $a;
  public $b;
  function __construct() { $this->a = new D("1"); $this->b = new D("2"); }
}
function f() {
  try {
    $x = new Box();
    unset($x);
    echo "after;";
  } catch (Exception $e) {
    echo "caught:", chainStr($e), "|";
  }
}
f();
echo "\n";
SRC
, 'D(1);D(2);caught:e-2 -> e-1|' . "\n", 0],

    'exception_cleanup_array_member_destructors' => [<<<'SRC'
<?php
function chainStr(?Throwable $e): string {
  $out = [];
  while ($e !== null) { $out[] = $e->getMessage(); $e = $e->getPrevious(); }
  return implode(' -> ', $out);
}
class D {
  public $name;
  function __construct($n) { $this->name = $n; }
  function __destruct() { echo "D($this->name);"; throw new Exception("e-$this->name"); }
}
class Box {
  public $arr;
  function __construct() { $this->arr = [new D("1"), new D("2")]; }
}
function f() {
  try {
    $x = new Box();
    unset($x);
    echo "after;";
  } catch (Exception $e) {
    echo "caught:", chainStr($e), "|";
  }
}
f();
echo "\n";
SRC
, 'D(1);D(2);caught:e-2 -> e-1|' . "\n", 0],

    'exception_cleanup_refbox_and_closure_destructors' => [<<<'SRC'
<?php
function chainStr(?Throwable $e): string {
    $out = [];
    while ($e !== null) { $out[] = $e->getMessage(); $e = $e->getPrevious(); }
    return implode(' -> ', $out);
}
class D {
    public $name;
    function __construct($n) { $this->name = $n; }
    function __destruct() { echo "D($this->name);"; throw new Exception("e-$this->name"); }
}
function refCase() {
    try {
        $a = new D('r1');
        $b = [];
        $b[0] =& $a;
        unset($a, $b);
        echo "after-ref;";
    } catch (Exception $e) { echo "caught-ref:", chainStr($e), "|"; }
}
function closureCase() {
    try {
        $c = null;
        $fn = function () use (&$c) {};
        $c = new D('c1');
        unset($fn, $c);
        echo "after-closure;";
    } catch (Exception $e) { echo "caught-closure:", chainStr($e), "|"; }
}
refCase();
closureCase();
echo "\n";
SRC
, 'D(r1);caught-ref:e-r1|D(c1);caught-closure:e-c1|' . "\n", 0],

    'exception_cleanup_generator_slots_and_args' => [<<<'SRC'
<?php
class D {
    public $name;
    function __construct($n){$this->name=$n;}
    function __destruct(){ echo "dtor:{$this->name}\n"; throw new Exception("boom-{$this->name}"); }
}
function g($arg) {
    echo "body\n";
    yield new D('cur') => new D('key');
}
try {
    $it = g(new D('arg2'));
    $it->current();
    unset($it);
} catch (Throwable $e) {
    for ($p = $e; $p !== null; $p = $p->getPrevious()) echo "chain:" . $p->getMessage() . "\n";
}
echo "end\n";
SRC
, <<<'OUT'
body
dtor:arg2
dtor:key
dtor:cur
chain:boom-cur
chain:boom-key
chain:boom-arg2
end

OUT
, 0],

    'exception_cleanup_generator_body_exception_with_dtor' => [<<<'SRC'
<?php
class D {
    public $name;
    function __construct($n){$this->name=$n;}
    function __destruct(){ echo "dtor:{$this->name}\n"; throw new Exception("boom-{$this->name}"); }
}
function g() {
    $a = new D('slot');
    yield 1;
    throw new Exception('orig');
}
try {
    $it = g();
    $it->current();
    $it->next();
} catch (Throwable $e) {
    echo "caught:" . $e->getMessage() . "|prev:" . ($e->getPrevious() ? $e->getPrevious()->getMessage() : 'none') . "\n";
}
echo "end\n";
SRC
, "dtor:slot\ncaught:boom-slot|prev:orig\nend\n", 0],

    'exception_cleanup_finally_chain_semantics' => [<<<'SRC'
<?php
function chainStr(?Throwable $e): string {
    $out = [];
    while ($e !== null) { $out[] = $e->getMessage(); $e = $e->getPrevious(); }
    return implode(' -> ', $out);
}
function f4() {
    try {
        try { throw new Exception("outer"); }
        finally {
            try { throw new Exception("inner"); } catch (Exception $e) { echo "inner:", chainStr($e), ";"; }
        }
    } catch (Exception $e) { echo "caught:", chainStr($e), "|"; }
}
f4();
function f5() {
    try {
        try { throw new Exception("outer"); }
        finally {
            throw new Exception("from-finally");
        }
    } catch (Exception $e) { echo "f5:", chainStr($e), "|"; }
}
f5();
echo "\n";
SRC
, 'inner:inner;caught:outer|f5:from-finally -> outer|' . "\n", 0],

    'exception_cleanup_nested_handler_exceptional_exit' => [<<<'SRC'
<?php
function chainStr(?Throwable $e): string {
    $out = [];
    while ($e !== null) { $out[] = $e->getMessage(); $e = $e->getPrevious(); }
    return implode(' -> ', $out);
}
class D {
    public $name;
    function __construct($n) { $this->name = $n; }
    function __destruct() { echo "D($this->name);"; throw new Exception("dtor-$this->name"); }
}
function run() {
    try {
        try {
            try {
                $x = new D('inner');
                throw new Exception('base');
            } finally {
                echo "f1;";
            }
        } finally {
            echo "f2;";
        }
    } catch (Exception $e) {
        echo "caught:", chainStr($e), "|";
    }
}
run();
echo "\n";
SRC
, 'f1;f2;caught:base|D(inner);', 255],

    'exception_cleanup_shutdown_destructor' => [<<<'SRC'
<?php
class D {
    function __destruct() { echo "dtor\n"; throw new Exception('boom'); }
}
$x = new D();
echo "main\n";
SRC
, "main\ndtor\n", 255],

];

// TLS/X.509 feature regressions (ECDSA, TLS 1.2, directoryName NC, OCSP/CRL).
$tests = array_merge($tests, include __DIR__ . '/fixtures/tls_feature_cases.php');
$tests = array_merge($tests, include __DIR__ . '/fixtures/h2_cases.php');
if ($selftestTarget !== 'pe') unset($tests['win_root_store']);

// Optional sharding lets CI run independent fixture groups concurrently.
// Test names are distributed deterministically; each fixture has a unique name,
// so parallel workers do not share generated executables or output files.
function selectSelftestShard(array $tests, int $shard, int $shardCount): array
{
    $selected = [];
    $index = 0;
    foreach ($tests as $name => $test) {
        if (($index++ % $shardCount) === $shard) {
            $selected[$name] = $test;
        }
    }
    return $selected;
}

// PATH_SEPARATOR and PHP_EOL are host-platform values. The ELF selftest
// runs on Linux, while the PE selftest runs on Windows.
$tests = selectSelftestShard($tests, $selftestShard, $selftestShardCount);

echo "Running self-tests shard " . ($selftestShard + 1) . "/{$selftestShardCount}\n";

if ($selftestTarget === 'elf' && isset($tests['stdlib_extras'])) {
    $tests['stdlib_extras'][1] = str_replace('1;|13,10,|8', '1:|10,|8', $tests['stdlib_extras'][1]);
}
if ($selftestTarget === 'elf' && isset($tests['count_uu_unix'])) {
    // escapeshellarg() uses POSIX single-quote escaping on ELF and Windows
    // double-quote escaping on PE.
    $tests['count_uu_unix'][1] = str_replace(
        [
            '"a b\'c d$e"|""|"x y"|"plain"|',
            "echo a^; b ^&^& c^|d^`e^\$f^\\g^\"h^'i||a^#b^?c^~d^<e^>f^^g^(h^)^[i^]^{j^}k^\nl|",
        ],
        [
            "'a b'\\''c\"d\$e'|''|'x%y'|'plain'|",
            "echo a\\; b \\&\\& c\\|d\\`e\\\$f\\\\g\\\"h\\'i||a\\#b\\?c\\~d\\<e\\>f\\^g\\(h\\)\\[i\\]\\{j\\}k\\\nl|",
        ],
        $tests['count_uu_unix'][1]
    );
}

$dir = __DIR__ . '/fixtures';
if (!is_dir($dir) && !@mkdir($dir, 0777, true) && !is_dir($dir)) {
    fwrite(STDERR, "ERROR: could not create selftest fixture directory: {$dir}\n");
    exit(1);
}

$pass = 0;
$skip = 0;
$fail = 0;
if ($selftestShard === 0 && $selftestTarget === 'elf') {
    try {
        runElfOsReallocRuntimeProbe($dir);
        echo "PASS  elf_os_realloc_runtime_probe\n";
        $pass++;
    } catch (\Throwable $e) {
        echo "FAIL  elf_os_realloc_runtime_probe: " . $e->getMessage() . "\n";
        $fail++;
    }
}
if ($selftestShard === 0 && $selftestTarget === 'pe') {
    try {
        runBumpAllocatorRuntimeProbe($dir);
        echo "PASS  bump_allocator_standalone_release\n";
        $pass++;
        runOomRuntimeProbe($dir);
        echo "PASS  runtime_oom_exit_path\n";
        $pass++;
        runAllocatorOverflowRuntimeProbe($dir);
        runContainerSizeOverflowRuntimeProbe($dir);
        runArrayCapacityOverflowRuntimeProbe($dir);
        echo "PASS  container_size_overflow_guards\n";
        echo "PASS  allocator_overflow_failure_paths\n";
        $pass++;
    } catch (\Throwable $e) {
        echo "FAIL  bump_allocator_standalone_release: " . $e->getMessage() . "\n";
        $fail++;
    }
}
foreach ($tests as $name => $testCase) {
    // Unix-domain stream transports are not available in every Windows PHP
    // build. Linux CI exercises the real MySQL Unix-socket path; on hosts
    // without the transport, report an explicit platform capability skip
    // instead of failing while starting the mock server.
    if ($name === 'pdo_mysql_unix_socket' &&
        !in_array('unix', stream_get_transports(), true)) {
        echo "SKIP  {$name}: Unix-domain stream transport is unavailable on this host\n";
        $skip++;
        continue;
    }
    $src = $testCase[0];
    // Native fixtures write stdout binary-safe (LF); expected outputs were
    // captured with a text-mode host CLI on Windows, so normalize both sides.
    $expectOut = str_replace("\r\n", "\n", $testCase[1]);
    $expectCode = $testCase[2];
    $testArgs = isset($testCase[3]) && is_array($testCase[3]) ? $testCase[3] : [];
    $mockServer = null;
    $mockPortFile = $dir . '/mock_' . $name . '.port';
    $mockSocketFile = null;
    $serverOut = null;
    $serverErr = null;
    $testStartedAt = $selftestTimingEnabled ? microtime(true) : 0.0;
    $php = $dir . '/st_' . $name . '.php';
    $exe = $dir . '/st_' . $name . ($selftestTarget === 'elf' ? '' : '.exe');
    // Remove stale outputs before compiling so a failed write/compile can
    // never accidentally execute an artifact left by an earlier run.
    @unlink($exe);
    @unlink($exe . '.out');
    if (file_put_contents($php, $src) === false) {
        echo "ERROR {$name}: could not write fixture {$php}\n";
        $fail++;
        continue;
    }
    try {
        $binary = compileSource($src, $dir, $selftestTarget);
        if (file_put_contents($exe, $binary) !== strlen($binary)) {
            throw new \RuntimeException("could not write executable {$exe}");
        }
        $mockServerFixture = $name === 'redis_cluster_redirect'
            ? __DIR__ . '/fixtures/redis_cluster_mock.php'
            : ($name === 'pdo_mysql_multi_result'
            ? __DIR__ . '/fixtures/mysql_multi_mock.php'
            : ($name === 'redis_serializer_decoding'
            ? __DIR__ . '/fixtures/redis_serializer_mock.php'
            : (in_array($name, ['redis_wire_protocol', 'redis_cluster_array_sentinel'], true)
            ? __DIR__ . '/fixtures/redis_mock_server.php'
            : (in_array($name, ['pdo_mysql_wire_protocol', 'pdo_mysql_binary_prepared', 'pdo_mysql_unix_socket', 'pdo_mysql_caching_sha2_full_auth'], true)
                ? __DIR__ . '/fixtures/mysql_mock_server.php' : null))));
        if ($mockServerFixture !== null) {
            $serverOut = $dir . '/mock_' . $name . '.out';
            $serverErr = $dir . '/mock_' . $name . '.err';
            $mockSocketFile = $dir . '/mock_' . $name . '.sock';
            $unixMockServer = $name === 'pdo_mysql_unix_socket';
            if ($unixMockServer) @unlink($mockSocketFile);
            $serverPipes = [];
            $serverCommand = [PHP_BINARY, $mockServerFixture, $mockPortFile];
            if ($unixMockServer) {
                $serverCommand[] = 'unix';
                $serverCommand[] = $mockSocketFile;
            } elseif ($name === 'redis_cluster_array_sentinel') {
                $serverCommand[] = 'clients';
            } elseif ($name === 'pdo_mysql_caching_sha2_full_auth') {
                $serverCommand[] = 'sha2';
            } elseif ($name === 'pdo_mysql_binary_prepared') {
                $serverCommand[] = 'prepared';
            }
            $mockServer = proc_open(
                $serverCommand,
                [0 => ['pipe', 'r'], 1 => ['file', $serverOut, 'w'], 2 => ['file', $serverErr, 'w']],
                $serverPipes
            );
            if (!is_resource($mockServer)) throw new \RuntimeException('could not start protocol test server');
            fclose($serverPipes[0]);
            $waitUntil = microtime(true) + 5.0;
            $needSecondPort = $name === 'redis_cluster_redirect';
            $portText = '';
            $secondPortText = '';
            while (microtime(true) < $waitUntil) {
                if (is_file($mockPortFile)) {
                    $portText = trim((string) @file_get_contents($mockPortFile));
                    if ($portText !== '') {
                        if (!$needSecondPort) break;
                        if (is_file($mockPortFile . '.2')) {
                            $secondPortText = trim((string) @file_get_contents($mockPortFile . '.2'));
                            if ($secondPortText !== '') break;
                        }
                    }
                }
                $serverStatus = proc_get_status($mockServer);
                if (!$serverStatus['running']) break;
                usleep(10000);
            }
            if ($portText === '' || ($needSecondPort && $secondPortText === '')) {
                $serverFailure = $serverErr !== null && is_file($serverErr)
                    ? trim((string) file_get_contents($serverErr)) : '';
                $serverOutput = $serverOut !== null && is_file($serverOut)
                    ? trim((string) file_get_contents($serverOut)) : '';
                $details = trim($serverFailure . "\n" . $serverOutput);
                throw new \RuntimeException(
                    'Protocol test server did not become ready' .
                    ($details !== '' ? ': ' . $details : '')
                );
            }
            $testArgs[] = $unixMockServer ? $mockSocketFile : $portText;
            if ($needSecondPort) {
                $testArgs[] = $secondPortText;
            }
        }
        $r = runExe($exe, $selftestTarget, $testArgs);
        if (is_resource($mockServer)) {
            $serverExit = proc_close($mockServer);
            $mockServer = null;
            if ($serverExit !== 0) {
                $serverFailure = $serverErr !== null && is_file($serverErr) ? file_get_contents($serverErr) : '';
                throw new \RuntimeException('protocol test server exited with code ' . $serverExit . ': ' . $serverFailure);
            }
        }
        if ($name === 'redis_cluster_array_sentinel' && is_file($mockPortFile)) {
            $expectOut = str_replace('__PORT__', trim(file_get_contents($mockPortFile)), $expectOut);
        }
        if ($name === 'redis_cluster_redirect' && is_file($mockPortFile)) {
            $expectOut = str_replace('__PORT1__', trim(file_get_contents($mockPortFile)), $expectOut);
        }
        if ($r['out'] === $expectOut && $r['code'] === $expectCode) {
            echo "PASS  {$name}\n";
            $pass++;
        } else {
            echo "FAIL  {$name}\n";
            echo "      expected out=" . json_encode($expectOut) . " code={$expectCode}\n";
            echo "      actual   out=" . json_encode($r['out']) . " code={$r['code']}\n";
            $fail++;
        }
    } catch (\Throwable $e) {
        if (is_resource($mockServer)) {
            $serverStatus = proc_get_status($mockServer);
            if ($serverStatus['running']) proc_terminate($mockServer);
            proc_close($mockServer);
        }
        echo "ERROR {$name}: " . $e->getMessage() . " at " . $e->getFile() . ":" . $e->getLine() . "\n";
        $fail++;
    }
    @unlink($php);
    @unlink($exe);
    @unlink($mockPortFile);
    @unlink($mockPortFile . '.2');
    if ($mockSocketFile !== null) @unlink($mockSocketFile);
    if ($serverOut !== null) @unlink($serverOut);
    if ($serverErr !== null) @unlink($serverErr);
    if ($selftestTimingEnabled) {
        $selftestTimings['fixture:' . $name] = microtime(true) - $testStartedAt;
    }
}

// Compile-time rejection checks (abstract/interface/enum constraints).
$errorTests = [
    'err_abstract_new' => ['<?php abstract class A { abstract function f(); } new A();', 'Cannot instantiate abstract class A'],
    'err_interface_new' => ['<?php interface I { function f(); } new I();', 'Cannot instantiate interface I'],
    'err_abstract_method' => ['<?php interface I { function f(); } class C implements I { function g(){} }', 'must implement method f'],
    'err_enum_new' => ['<?php enum E { case A; } new E();', 'Cannot instantiate enum E'],
    'err_extend_final_class' => ['<?php final class A {} class B extends A {}', 'may not extend final class A'],
    'err_override_final_method' => ['<?php class A { final function f(){} } class B extends A { function f(){} }', 'is final and cannot be overridden'],
    'err_trait_property_conflict' => ['<?php trait A { public int $x = 1; } trait B { public string $x = "x"; } class C { use A, B; }', 'Trait property conflict'],
    'err_interface_constant_conflict' => ['<?php interface A { const X = 1; } interface B { const X = 2; } interface C extends A, B {}', 'Interface constant conflict'],
    'err_void_return_value' => ['<?php function bad(): void { if (true) { return 1; } }', 'A void function bad must not return a value'],
    'err_property_class_type' => ['<?php class ExpectedItem {} class WrongItem {} class Holder { public ExpectedItem $item; } $h = new Holder(); $h->item = new WrongItem();', 'Cannot assign WrongItem to property Holder::$item of type ExpectedItem'],
    'err_private_property_external_read' => ['<?php class PrivatePropertyTarget { private $secret = 1; } $target = new PrivatePropertyTarget(); echo $target->secret;', 'Cannot access private property PrivatePropertyTarget::$secret'],
    'err_private_property_external_write' => ['<?php class PrivatePropertyTarget { private $secret = 1; } $target = new PrivatePropertyTarget(); $target->secret = 2;', 'Cannot access private property PrivatePropertyTarget::$secret'],
    'err_protected_property_external_read' => ['<?php class ProtectedPropertyTarget { protected $secret = 1; } $target = new ProtectedPropertyTarget(); echo $target->secret;', 'Cannot access protected property ProtectedPropertyTarget::$secret'],
    'err_private_static_property_external_read' => ['<?php class PrivateStaticPropertyTarget { private static $secret = 1; } echo PrivateStaticPropertyTarget::$secret;', 'Cannot access private property PrivateStaticPropertyTarget::$secret'],
    'err_private_static_property_external_write' => ['<?php class PrivateStaticPropertyTarget { private static $secret = 1; } PrivateStaticPropertyTarget::$secret = 2;', 'Cannot access private property PrivateStaticPropertyTarget::$secret'],
    'err_protected_static_property_external_read' => ['<?php class ProtectedStaticPropertyTarget { protected static $secret = 1; } echo ProtectedStaticPropertyTarget::$secret;', 'Cannot access protected property ProtectedStaticPropertyTarget::$secret'],
    'err_promoted_property_class_type' => ['<?php class ExpectedItem {} class WrongItem {} class Holder { public function __construct(public ExpectedItem $item) { $this->item = new WrongItem(); } }', 'Cannot assign WrongItem to property Holder::$item of type ExpectedItem'],
    'err_static_property_class_type' => ['<?php class ExpectedItem {} class WrongItem {} class Holder { public static ExpectedItem $item; } Holder::$item = new WrongItem();', 'Cannot assign WrongItem to static property Holder::$item of type ExpectedItem'],
    'err_unknown_named_argument' => ['<?php function namedTarget($value) {} namedTarget(missing: 1);', 'Unknown named parameter $missing'],
    'err_duplicate_named_argument' => ['<?php function namedTarget($value) {} namedTarget(1, value: 2);', 'Named parameter $value overwrites a previous argument'],
    'err_positional_after_named_argument' => ['<?php function namedTarget($value, $other) {} namedTarget(value: 1, 2);', 'Cannot use positional argument after named argument'],
    'err_unknown_receiver_ambiguous_named_method' => ['<?php class DynamicNamedA { function run($left) {} } class DynamicNamedB { function run($right) {} } function invokeUnknown($obj) { $obj->run(left: 1); }', 'Cannot resolve named arguments for dynamic method run with incompatible signatures'],
    'err_variadic_named_argument_capture' => ['<?php function variadicNamed($first, ...$rest) {} variadicNamed(first: 1, extra: 2);', 'Named arguments captured by variadic parameters are not supported'],
    'err_named_function_class_param_type' => ['<?php class NamedExpected {} class NamedWrong {} function namedTyped($plain, NamedExpected $item) {} namedTyped(item: new NamedWrong(), plain: 1);', 'Argument 2 passed to namedtyped must be an instance of NamedExpected, NamedWrong given'],
    'err_function_class_param_type' => ['<?php class ExpectedItem {} class WrongItem {} function needsExpected(ExpectedItem $item) {} needsExpected(new WrongItem());', 'Argument 1 passed to needsexpected must be an instance of ExpectedItem, WrongItem given'],
    'err_named_method_class_param_type' => ['<?php class NamedMethodExpected {} class NamedMethodWrong {} class NamedMethodTarget { function needs($plain, NamedMethodExpected $item) {} } (new NamedMethodTarget())->needs(item: new NamedMethodWrong(), plain: 1);', 'Argument 2 passed to NamedMethodTarget::needs must be an instance of NamedMethodExpected, NamedMethodWrong given'],
    'err_method_class_param_type' => ['<?php class ExpectedArg {} class WrongArg {} class MethodTarget { function needs(ExpectedArg $item) {} } (new MethodTarget())->needs(new WrongArg());', 'Argument 1 passed to MethodTarget::needs must be an instance of ExpectedArg, WrongArg given'],
    'err_static_method_class_param_type' => ['<?php class ExpectedStaticArg {} class WrongStaticArg {} class StaticTarget { static function needs(ExpectedStaticArg $item) {} } StaticTarget::needs(new WrongStaticArg());', 'Argument 1 passed to StaticTarget::needs must be an instance of ExpectedStaticArg, WrongStaticArg given'],
    'err_named_static_method_class_param_type' => ['<?php class NamedStaticExpected {} class NamedStaticWrong {} class NamedStaticTarget { static function needs($plain, NamedStaticExpected $item) {} } NamedStaticTarget::needs(item: new NamedStaticWrong(), plain: 1);', 'Argument 2 passed to NamedStaticTarget::needs must be an instance of NamedStaticExpected, NamedStaticWrong given'],
    'err_never_function_fallthrough' => ['<?php function bad(): never { if (true) { throw new Exception("x"); } }', 'Return type never on function bad cannot be proven to terminate on every path'],
    'err_never_function_return' => ['<?php function bad(): never { return; }', 'Return type never on function bad cannot be proven to terminate on every path'],
    'err_byref_generator_yield_from' => ['<?php function &bad() { yield from [1, 2]; }', 'Cannot use "yield from" inside a by-reference generator']
];
$errorTests = selectSelftestShard($errorTests, $selftestShard, $selftestShardCount);

foreach ($errorTests as $name => [$src, $needle]) {
    $testStartedAt = $selftestTimingEnabled ? microtime(true) : 0.0;
    try {
        compileSource($src, $dir, $selftestTarget);
        echo "FAIL  {$name}\n      expected compile error containing: {$needle}\n";
        $fail++;
    } catch (\Throwable $e) {
        if (strpos($e->getMessage(), $needle) !== false) {
            echo "PASS  {$name}\n";
            $pass++;
        } else {
            echo "FAIL  {$name}\n      unexpected error: " . $e->getMessage() . "\n";
            $fail++;
        }
    }
    if ($selftestTimingEnabled) {
        $selftestTimings['compile-error:' . $name] = microtime(true) - $testStartedAt;
    }
}

/**
 * Read stdout/stderr of a child process with a hard deadline so a hung
 * fixture cannot stall the whole CI job forever.
 *
 * @return array{0:string,1:string,2:bool} [stdout, stderr, timedOut]
 */
function collectProcOutputWithTimeout(array $pipes, $proc, float $timeoutSeconds = 30.0): array
{
    $out = '';
    $err = '';
    $streams = [1 => $pipes[1], 2 => $pipes[2]];
    foreach ($streams as $stream) stream_set_blocking($stream, false);
    $deadline = microtime(true) + $timeoutSeconds;
    $timedOut = false;
    while ($streams !== []) {
        $read = array_values($streams);
        $write = null;
        $except = null;
        $remaining = $deadline - microtime(true);
        if ($remaining <= 0) {
            $timedOut = true;
            proc_terminate($proc);
            break;
        }
        $tvSec = (int) floor($remaining);
        $tvUsec = (int) (($remaining - $tvSec) * 1000000);
        $ready = @stream_select($read, $write, $except, $tvSec, $tvUsec);
        if ($ready === false) break;
        if ($ready === 0) {
            $timedOut = true;
            proc_terminate($proc);
            break;
        }
        foreach ($read as $stream) {
            $chunk = fread($stream, 65536);
            if ($chunk !== false && $chunk !== '') {
                if ($stream === $pipes[1]) $out .= $chunk;
                else $err .= $chunk;
            }
        }
        foreach ($streams as $idx => $stream) {
            if (feof($stream)) {
                fclose($stream);
                unset($streams[$idx]);
            }
        }
    }
    foreach ($streams as $stream) fclose($stream);
    return [$out, $err, $timedOut];
}

// End-to-end networking suite: socket_*, HTTP client/server, cURL and
// WebSocket over real loopback TCP. Runs only in shard 0 to avoid port
// contention between parallel selftest shards.
if ($selftestShard === 0) {
    try {
        $srvSrc = file_get_contents(__DIR__ . '/fixtures/net_server.php');
        $cliSrc = file_get_contents(__DIR__ . '/fixtures/net_client.php');
        $ext = $selftestTarget === 'elf' ? '' : '.exe';
        $srvExe = $dir . '/st_net_server' . $ext;
        $cliExe = $dir . '/st_net_client' . $ext;
        @unlink($srvExe);
        @unlink($cliExe);
        file_put_contents($srvExe, compileSource($srvSrc, $dir, $selftestTarget));
        @chmod($srvExe, 0755);
        file_put_contents($cliExe, compileSource($cliSrc, $dir, $selftestTarget));
        @chmod($cliExe, 0755);
        // Pick free loopback ports dynamically so parallel CI runs and quick
        // reruns cannot collide with fixed ports left in TIME_WAIT.
        $portSockets = [];
        $netArgs = [];
        for ($p = 0; $p < 2; $p++) {
            $probe = stream_socket_server('tcp://127.0.0.1:0', $pe, $ps);
            if ($probe === false) throw new RuntimeException('could not allocate loopback port');
            $name = stream_socket_get_name($probe, false);
            $netArgs[] = (string) (int) substr($name, strrpos($name, ':') + 1);
            $portSockets[] = $probe;
        }
        foreach ($portSockets as $probe) fclose($probe);
        $desc = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $srvProc = proc_open(array_merge([$srvExe], $netArgs), $desc, $srvPipes);
        if (!is_resource($srvProc)) throw new RuntimeException('could not start net server');
        fclose($srvPipes[0]);
        usleep(150000);
        $cliProc = proc_open(array_merge([$cliExe], $netArgs), $desc, $cliPipes);
        if (!is_resource($cliProc)) {
            proc_terminate($srvProc);
            fclose($srvPipes[1]);
            fclose($srvPipes[2]);
            proc_close($srvProc);
            throw new RuntimeException('could not start net client');
        }
        fclose($cliPipes[0]);
        [$cliOut, $cliErr, $cliTimedOut] = collectProcOutputWithTimeout($cliPipes, $cliProc, 30.0);
        $cliCode = proc_close($cliProc);
        stream_set_blocking($srvPipes[1], false);
        stream_set_blocking($srvPipes[2], false);
        proc_terminate($srvProc);
        fclose($srvPipes[1]);
        fclose($srvPipes[2]);
        proc_close($srvProc);
        $expectedNet = 'sock=T|conn=T|write=59|raw=T|http=200:hello:GET::aot|'
            . 'post=hello:POST:body123|redir=200:hello:GET:|curl=hello:GET::200:0|'
            . 'curlpost=hello:POST:a=1&b=2|'
            . 'multi=0,0|hello:GET:|hello:GET:|2|200|'
            . 'gh=HTTP/1.1 200 OK:aot|wsconn=T|ws=text:echo:hi-ws|'
            . 'accept=s3pPLMBiTxaQ9kYGzzhZRbK+xOo=|';
        if ($cliTimedOut) {
            throw new RuntimeException('net client timed out after 30s; out=' . trim($cliOut) . ' err=' . trim($cliErr));
        }
        if ($cliCode !== 0 || trim($cliOut) !== $expectedNet) {
            throw new RuntimeException('exit=' . $cliCode . ' out=' . trim($cliOut) . ' err=' . trim($cliErr));
        }
        echo "PASS  net_socket_http_curl_websocket\n";
        $pass++;
    } catch (\Throwable $e) {
        echo "FAIL  net_socket_http_curl_websocket: " . $e->getMessage() . "\n";
        $fail++;
    }
    if (isset($srvExe)) @unlink($srvExe);
    if (isset($cliExe)) @unlink($cliExe);
}

// End-to-end HTTP/2 server push + CONNECT tunnel suite (self-contained h2c).
if ($selftestShard === 0) {
    $srvExe = null;
    $cliExe = null;
    try {
        $srvSrc = file_get_contents(__DIR__ . '/fixtures/http2_server.php');
        $cliSrc = file_get_contents(__DIR__ . '/fixtures/http2_multi.php');
        $ext = $selftestTarget === 'elf' ? '' : '.exe';
        $srvExe = $dir . '/st_h2srv' . $ext;
        $cliExe = $dir . '/st_h2cli' . $ext;
        @unlink($srvExe);
        @unlink($cliExe);
        file_put_contents($srvExe, compileSource($srvSrc, $dir, $selftestTarget));
        @chmod($srvExe, 0755);
        file_put_contents($cliExe, compileSource($cliSrc, $dir, $selftestTarget));
        @chmod($cliExe, 0755);
        $probe = stream_socket_server('tcp://127.0.0.1:0', $pe, $ps);
        if ($probe === false) throw new RuntimeException('could not allocate loopback port');
        $name = stream_socket_get_name($probe, false);
        $h2Port = (string) (int) substr($name, strrpos($name, ':') + 1);
        fclose($probe);
        $readyFile = $dir . '/st_h2srv.ready';
        @unlink($readyFile);
        $desc = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $srvProc = proc_open([$srvExe, $h2Port, $readyFile, '2'], $desc, $srvPipes);
        if (!is_resource($srvProc)) throw new RuntimeException('could not start h2 push server');
        fclose($srvPipes[0]);
        $readyOk = false;
        for ($i = 0; $i < 100; $i++) {
            if (is_file($readyFile)) { $readyOk = true; break; }
            usleep(50000);
        }
        if (!$readyOk) throw new RuntimeException('h2 push server did not become ready');
        $cliProc = proc_open([$cliExe, 'push_connect', 'http://127.0.0.1:' . $h2Port], $desc, $cliPipes);
        if (!is_resource($cliProc)) throw new RuntimeException('could not start h2 push client');
        fclose($cliPipes[0]);
        [$cliOut, $cliErr, $cliTimedOut] = collectProcOutputWithTimeout($cliPipes, $cliProc, 30.0);
        $cliCode = proc_close($cliProc);
        [$srvOut, $srvErr, $srvTimedOut] = collectProcOutputWithTimeout($srvPipes, $srvProc, 15.0);
        $srvCode = proc_close($srvProc);
        $expectedPush = 'push=200:main-body:2:/pushed.js=200:console.log(1)|/pushed.txt=200:pushed-text:-'
            . "\n" . 'connect=200:aot:-'
            . "\n" . 'tunnel=tun:ping:open'
            . "\n" . 'tunnel2=tun:quit';
        if ($cliTimedOut) {
            throw new RuntimeException('h2 push client timed out; out=' . trim($cliOut) . ' err=' . trim($cliErr));
        }
        if ($cliCode !== 0 || trim($cliOut) !== $expectedPush) {
            throw new RuntimeException('exit=' . $cliCode . ' out=' . trim($cliOut) . ' err=' . trim($cliErr));
        }
        if ($srvTimedOut || $srvCode !== 0 || strpos($srvOut, 'H2_SRV_DONE=2') === false) {
            throw new RuntimeException('h2 server exit=' . $srvCode . ' out=' . trim($srvOut) . ' err=' . trim($srvErr));
        }
        echo "PASS  h2_push_connect\n";
        $pass++;
    } catch (\Throwable $e) {
        echo "FAIL  h2_push_connect: " . $e->getMessage() . "\n";
        $fail++;
    }
    if ($srvExe !== null) @unlink($srvExe);
    if ($cliExe !== null) @unlink($cliExe);
    if (isset($readyFile)) @unlink($readyFile);
}

echo "\n{$pass} passed, {$skip} skipped, {$fail} failed\n";
if ($selftestTimingEnabled) {
    $elapsed = microtime(true) - $selftestStartedAt;
    echo sprintf("SELFTEST_TIMING shard=%d/%d elapsed=%.3fs\n",
        $selftestShard + 1, $selftestShardCount, $elapsed);
    foreach ($selftestPhaseTimings as $phase => $metrics) {
        echo sprintf("SELFTEST_PHASE %.3fs count=%d avg=%.4fs %s\n",
            $metrics['seconds'], $metrics['count'],
            $metrics['count'] > 0 ? $metrics['seconds'] / $metrics['count'] : 0.0,
            $phase);
    }
    $selftestRoutinePhaseTimings = [];
    foreach ($selftestMethodPhaseTimings as $key => $metrics) {
        $parts = explode('|', $key, 2);
        if (count($parts) !== 2) continue;
        $phase = $parts[1];
        if (!isset($selftestRoutinePhaseTimings[$phase])) {
            $selftestRoutinePhaseTimings[$phase] = ['seconds' => 0.0, 'count' => 0];
        }
        $selftestRoutinePhaseTimings[$phase]['seconds'] += $metrics['seconds'];
        $selftestRoutinePhaseTimings[$phase]['count'] += $metrics['count'];
    }
    uasort($selftestRoutinePhaseTimings, static fn(array $a, array $b): int =>
        $b['seconds'] <=> $a['seconds']
    );
    foreach ($selftestRoutinePhaseTimings as $phase => $metrics) {
        echo sprintf("SELFTEST_ROUTINE_PHASE %.3fs count=%d avg=%.4fs %s\n",
            $metrics['seconds'], $metrics['count'],
            $metrics['count'] > 0 ? $metrics['seconds'] / $metrics['count'] : 0.0,
            $phase);
    }
    uasort($selftestMethodPhaseTimings, static fn(array $a, array $b): int =>
        $b['seconds'] <=> $a['seconds']
    );
    $shownMethodPhases = 0;
    foreach ($selftestMethodPhaseTimings as $key => $metrics) {
        if ($shownMethodPhases++ >= 30) break;
        echo sprintf("SELFTEST_METHOD_PHASE %.3fs count=%d avg=%.4fs %s\n",
            $metrics['seconds'], $metrics['count'],
            $metrics['count'] > 0 ? $metrics['seconds'] / $metrics['count'] : 0.0,
            $key);
    }
    uasort($selftestMethodStatementTimings, static fn(array $a, array $b): int =>
        $b['seconds'] <=> $a['seconds']
    );
    $shownMethodStatements = 0;
    foreach ($selftestMethodStatementTimings as $key => $metrics) {
        if ($shownMethodStatements++ >= 30) break;
        echo sprintf("SELFTEST_METHOD_STATEMENT %.3fs count=%d avg=%.4fs %s\n",
            $metrics['seconds'], $metrics['count'],
            $metrics['count'] > 0 ? $metrics['seconds'] / $metrics['count'] : 0.0,
            $key);
    }
    uasort($selftestExpressionTimings, static fn(array $a, array $b): int =>
        $b['seconds'] <=> $a['seconds']
    );
    $shownExpressionTimings = 0;
    foreach ($selftestExpressionTimings as $expressionType => $metrics) {
        if ($shownExpressionTimings++ >= 40) break;
        echo sprintf("SELFTEST_EXPRESSION_TIME %.3fs count=%d avg=%.6fs %s\n",
            $metrics['seconds'], $metrics['count'],
            $metrics['count'] > 0 ? $metrics['seconds'] / $metrics['count'] : 0.0,
            $expressionType);
    }
    arsort($selftestExpressionCounts);
    $shownExpressionKinds = 0;
    foreach ($selftestExpressionCounts as $expressionType => $count) {
        if ($shownExpressionKinds++ >= 40) break;
        echo sprintf("SELFTEST_EXPRESSION_COUNT count=%d %s\n", $count, $expressionType);
    }
    uasort($selftestMethodTimings, static fn(array $a, array $b): int =>
        $b['seconds'] <=> $a['seconds']
    );
    $shownMethods = 0;
    foreach ($selftestMethodTimings as $method => $metrics) {
        if ($shownMethods++ >= 20) break;
        echo sprintf("SELFTEST_METHOD %.3fs count=%d avg=%.4fs %s\n",
            $metrics['seconds'], $metrics['count'],
            $metrics['count'] > 0 ? $metrics['seconds'] / $metrics['count'] : 0.0,
            $method);
    }
    arsort($selftestTimings, SORT_NUMERIC);
    $shown = 0;
    foreach ($selftestTimings as $name => $seconds) {
        if ($shown++ >= 10) break;
        echo sprintf("SELFTEST_SLOW %.3fs %s\n", $seconds, $name);
    }
}
exit($fail === 0 ? 0 : 1);
