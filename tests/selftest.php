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
use PhpParser\ParserFactory;

// Parse execution options before running one-time suite invariants. Sharded
// workers must not repeat these compiler/backend probes sixteen times.
$selftestTarget = 'pe';
$selftestShard = 0;
$selftestShardCount = 1;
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

if ($selftestShard === 0) {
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
function runExe(string $exePath, string $target = 'pe'): array
{
    global $selftestTimingEnabled;
    $phaseStartedAt = $selftestTimingEnabled ? microtime(true) : 0.0;
    if ($target === 'elf') {
        @chmod($exePath, 0755);
    }
    $outFile = $exePath . '.out';
    $cmd = escapeshellarg($exePath) . ' > ' . escapeshellarg($outFile) . ' 2>&1';
    passthru($cmd, $code);
    $out = is_file($outFile) ? file_get_contents($outFile) : '';
    @unlink($outFile);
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
    'submuldiv'  => ["<?php echo 20-3; echo 6*7; echo 100/4; echo 17%5;", "1742252", 0],
    'string'     => ["<?php echo \"hello\"; echo \"a\".\"b\".\"c\"; echo strlen(\"abcdef\");", "helloabc6", 0],
    'strlen_scalar_coercion' => ["<?php echo strlen(null), '|', strlen(false), '|', strlen(true), '|', strlen(12345), '|', strlen(-12);", "0|0|1|5|3", 0],
    // echo true prints "1", echo false prints "" (PHP semantics: no newline).
    'compare'    => ["<?php echo 3<5; echo 3>5; echo 4==4; echo 4!=5;", "111", 0],
    'variables'  => ["<?php \$x=7; \$y=8; echo \$x+\$y;", "15", 0],
    'ifelse'     => ["<?php \$x=3; if(\$x<5){echo \"LT\";}else{echo \"GE\";}", "LT", 0],
    'while'      => ["<?php \$i=0; while(\$i<3){echo \$i; \$i=\$i+1;}", "012", 0],
    'for'        => ["<?php for(\$j=0;\$j<3;\$j=\$j+1){echo \"x\";}", "xxx", 0],
    'function'   => ["<?php function add(\$a,\$b){return \$a+\$b;} echo add(11,31);", "42", 0],
    'returncode' => ["<?php return 42;", "", 42],
    'array'      => ["<?php \$a=[10,20,30]; echo count(\$a); echo \$a[0]; echo \$a[2]; \$a[1]=99; echo \$a[1];", "3103099", 0],
    'object'     => ["<?php class P{public \$x; function __construct(\$v){\$this->x=\$v;} function get(){return \$this->x;}} \$p=new P(7); echo \$p->x; echo \$p->get();", "77", 0],
    'private_property_access_inside_owner' => ['<?php class PrivatePropertyOwner { private $secret = 1; function read() { return $this->secret; } function write($value) { $this->secret = $value; } } $target = new PrivatePropertyOwner(); $target->write(7); echo $target->read();', '7', 0],
    'protected_property_access_inside_child' => ['<?php class ProtectedPropertyBase { protected $secret = 3; } class ProtectedPropertyChild extends ProtectedPropertyBase { function read() { return $this->secret; } } echo (new ProtectedPropertyChild())->read();', '3', 0],
    'dynamic_protected_property_read_inside_child_scope' => ['<?php class DynamicProtectedBase { protected $secret = 4; } class DynamicProtectedChild extends DynamicProtectedBase { function readDynamic() { $name = "secret"; return $this->$name; } } echo (new DynamicProtectedChild())->readDynamic();', '4', 0],
    'dynamic_protected_property_write_inside_child_scope' => ['<?php class DynamicProtectedWriteBase { protected $secret = 4; } class DynamicProtectedWriteChild extends DynamicProtectedWriteBase { function writeDynamic() { $name = "secret"; $this->$name = 9; } function readDynamic() { $name = "secret"; return $this->$name; } } $box = new DynamicProtectedWriteChild(); $box->writeDynamic(); echo $box->readDynamic();', '9', 0],
    'dynamic_protected_property_isset_inside_child_scope' => ['<?php class DynamicProtectedIssetBase { protected $secret = 4; } class DynamicProtectedIssetChild extends DynamicProtectedIssetBase { function checkDynamic() { $name = "secret"; return isset($this->$name); } } echo (new DynamicProtectedIssetChild())->checkDynamic() ? "T" : "F";', 'T', 0],
    'dynamic_protected_property_empty_inside_child_scope' => ['<?php class DynamicProtectedEmptyBase { protected $secret = 4; } class DynamicProtectedEmptyChild extends DynamicProtectedEmptyBase { function checkDynamic() { $name = "secret"; return empty($this->$name); } } echo (new DynamicProtectedEmptyChild())->checkDynamic() ? "T" : "F";', 'F', 0],
    'dynamic_protected_property_read_outside_scope_uses_magic_get' => ['<?php class DynamicProtectedMagicRead { protected $secret = 4; function __get($name) { echo $name; return 8; } } $box = new DynamicProtectedMagicRead(); $name = "secret"; echo $box->$name;', 'secret8', 0],
    'dynamic_protected_property_write_outside_scope_uses_magic_set' => ['<?php class DynamicProtectedMagicWrite { protected $secret = 4; function __set($name, $value) { echo $name . $value; } } $box = new DynamicProtectedMagicWrite(); $name = "secret"; $box->$name = 9;', 'secret9', 0],
    'dynamic_protected_property_unset_outside_scope_uses_magic_unset' => ['<?php class DynamicProtectedMagicUnset { protected $secret = 4; function __unset($name) { echo $name; } } $box = new DynamicProtectedMagicUnset(); $name = "secret"; unset($box->$name);', 'secret', 0],
    'dynamic_protected_property_unset_inside_child_scope' => ['<?php class DynamicProtectedUnsetBase { protected $secret = 4; } class DynamicProtectedUnsetChild extends DynamicProtectedUnsetBase { function clearDynamic() { $name = "secret"; unset($this->$name); } function checkDynamic() { $name = "secret"; return isset($this->$name); } } $box = new DynamicProtectedUnsetChild(); $box->clearDynamic(); echo $box->checkDynamic() ? "T" : "F";', 'F', 0],
    'dynamic_public_property_unset_inside_scope' => ['<?php class DynamicPublicUnsetBox { public $value = 7; function clearDynamic() { $name = "value"; unset($this->$name); } function checkDynamic() { $name = "value"; return isset($this->$name); } } $box = new DynamicPublicUnsetBox(); $box->clearDynamic(); echo $box->checkDynamic() ? "T" : "F";', 'F', 0],
    'dynamic_hooked_property_unset_throws' => ['<?php class DynamicHookUnsetBox { public int $value { get => $this->value; set => $this->value = $value; } function clearDynamic() { $name = "value"; unset($this->$name); } } $box = new DynamicHookUnsetBox(); $box->value = 3; try { $box->clearDynamic(); echo "N"; } catch (Error $e) { echo "E"; }', 'E', 0],
    'literal_hooked_property_unset_throws' => ['<?php class LiteralHookUnsetBox { public int $value { get => $this->value; set => $this->value = $value; } } $box = new LiteralHookUnsetBox(); $box->value = 3; try { unset($box->value); echo "N"; } catch (Error $e) { echo "E"; }', 'E', 0],
    'dynamic_initialized_readonly_property_unset_throws' => ['<?php class DynamicReadonlyUnsetBox { public readonly int $value; function __construct() { $this->value = 7; } function clearDynamic() { $name = "value"; unset($this->$name); } } $box = new DynamicReadonlyUnsetBox(); try { $box->clearDynamic(); echo "N"; } catch (Error $e) { echo "E"; }', 'E', 0],
    'dynamic_readonly_property_concat_assignment_throws' => ['<?php class DynamicReadonlyConcatBox { public readonly string $text; function __construct() { $this->text = "a"; } } function appendReadonlyDynamic(DynamicReadonlyConcatBox $box, string $name) { $box->$name .= "b"; } $box = new DynamicReadonlyConcatBox(); try { appendReadonlyDynamic($box, "text"); echo "N"; } catch (Error $e) { echo "E"; }', 'E', 0],
    'literal_uninitialized_readonly_property_unset_requires_declaring_scope' => ['<?php class LiteralReadonlyUnsetScopeBox { public readonly int $value; function initialize() { $this->value = 7; } } $box = new LiteralReadonlyUnsetScopeBox(); try { unset($box->value); echo "N"; } catch (Error $e) { echo "E"; }', 'E', 0],
    'dynamic_uninitialized_readonly_property_unset_requires_declaring_scope' => ['<?php class DynamicReadonlyUnsetScopeBox { public readonly int $value; function initialize() { $this->value = 7; } } function clearReadonlyOutsideScope(DynamicReadonlyUnsetScopeBox $box, string $name) { unset($box->$name); } $box = new DynamicReadonlyUnsetScopeBox(); try { clearReadonlyOutsideScope($box, "value"); echo "N"; } catch (Error $e) { echo "E"; }', 'E', 0],
    'literal_uninitialized_readonly_property_unset_allowed_in_declaring_scope' => ['<?php class LiteralReadonlyUnsetAllowedBox { public readonly int $value; function clearAndInitialize() { unset($this->value); $this->value = 7; return $this->value; } } echo (new LiteralReadonlyUnsetAllowedBox())->clearAndInitialize();', '7', 0],
    'dynamic_uninitialized_readonly_property_unset_allowed_in_declaring_scope' => ['<?php class DynamicReadonlyUnsetAllowedBox { public readonly int $value; function clearAndInitialize() { $name = "value"; unset($this->$name); $this->value = 8; return $this->value; } } echo (new DynamicReadonlyUnsetAllowedBox())->clearAndInitialize();', '8', 0],
    'dynamic_missing_property_unset_uses_magic_unset' => ['<?php class DynamicMissingUnsetBox { function __unset($name) { echo "U" . $name; } } $box = new DynamicMissingUnsetBox(); $name = "missing"; unset($box->$name);', 'Umissing', 0],
    'protected_static_property_access_through_parent_scope' => ['<?php class ProtectedStaticBase { protected static $secret = 3; } class ProtectedStaticChild extends ProtectedStaticBase { function read() { return ProtectedStaticBase::$secret; } function write() { ProtectedStaticBase::$secret = 8; } } $child = new ProtectedStaticChild(); $child->write(); echo $child->read();', '8', 0],
    'protected_static_property_access_through_parent_scope_from_static_method' => ['<?php class ProtectedStaticMethodBase { protected static $secret = 4; } class ProtectedStaticMethodChild extends ProtectedStaticMethodBase { static function read() { return ProtectedStaticMethodBase::$secret; } } echo ProtectedStaticMethodChild::read();', '4', 0],
    'private_static_property_access_inside_declaring_class' => ['<?php class PrivateStaticOwner { private static $secret = 6; static function read() { return self::$secret; } static function write($value) { self::$secret = $value; } } PrivateStaticOwner::write(9); echo PrivateStaticOwner::read();', '9', 0],
    'inaccessible_private_property_uses_magic_get_and_set' => ['<?php class MagicPrivatePropertyBox { private $secret = 1; function __get($name) { return $this->secret; } function __set($name, $value) { $this->secret = $value; } } $box = new MagicPrivatePropertyBox(); echo $box->secret . "|"; $box->secret = 9; echo $box->secret;', '1|9', 0],
    'dynamic_name_inaccessible_private_property_uses_magic_get' => ['<?php class DynamicMagicPrivateRead { private $secret = 7; function __get($name) { echo $name; return $this->secret; } } $box = new DynamicMagicPrivateRead(); $name = "secret"; echo $box->$name;', 'secret7', 0],
    'dynamic_name_public_property_read_on_known_class' => ['<?php class DynamicPublicPropertyRead { public $value = 8; } $box = new DynamicPublicPropertyRead(); $name = "value"; echo $box->$name;', '8', 0],
    'dynamic_name_inaccessible_private_isset_uses_magic' => ['<?php class DynamicMagicPrivateIsset { private $secret = 7; function __isset($name) { echo $name; return true; } } $box = new DynamicMagicPrivateIsset(); $name = "secret"; echo isset($box->$name) ? "T" : "F";', 'secretT', 0],
    'dynamic_name_public_property_isset_on_known_class' => ['<?php class DynamicPublicPropertyIsset { public $value = 8; } $box = new DynamicPublicPropertyIsset(); $name = "value"; echo isset($box->$name) ? "T" : "F";', 'T', 0],
    'empty_inaccessible_private_property_calls_isset_then_get' => ['<?php class EmptyMagicPrivateTruthy { private $secret = 5; function __isset($name) { echo "I"; return true; } function __get($name) { echo "G"; return $this->secret; } } $box = new EmptyMagicPrivateTruthy(); echo empty($box->secret) ? "T" : "F";', 'IGF', 0],
    'empty_inaccessible_private_property_skips_get_when_isset_false' => ['<?php class EmptyMagicPrivateFalse { private $secret = 5; function __isset($name) { echo "I"; return false; } function __get($name) { echo "G"; return $this->secret; } } $box = new EmptyMagicPrivateFalse(); echo empty($box->secret) ? "T" : "F";', 'IT', 0],
    'isset_inaccessible_private_property_uses_magic_isset' => ['<?php class IssetMagicPrivateTruthy { private $secret = 5; function __isset($name) { echo "I"; return true; } } $box = new IssetMagicPrivateTruthy(); echo isset($box->secret) ? "T" : "F";', 'IT', 0],
    'isset_inaccessible_private_property_false_without_magic' => ['<?php class IssetPrivateNoMagic { private $secret = 5; } $box = new IssetPrivateNoMagic(); echo isset($box->secret) ? "T" : "F";', 'F', 0],
    'protected_static_property_access_through_child_scope' => ['<?php class ProtectedStaticChildScopeBase { protected static $secret = 5; } class ProtectedStaticChildScope extends ProtectedStaticChildScopeBase { static function read() { return ProtectedStaticChildScope::$secret; } } echo ProtectedStaticChildScope::read();', '5', 0],
    'object_clone_shares_nested_object_property_identity' => ['<?php class CloneOwnershipLeaf { public $value = 1; } class CloneOwnershipHolder { public $leaf; } $leaf = new CloneOwnershipLeaf(); $a = new CloneOwnershipHolder(); $a->leaf = $leaf; $b = clone $a; $b->leaf->value = 9; echo $a->leaf->value . "|" . $b->leaf->value . "|" . ($a->leaf === $b->leaf ? "T" : "F");', '9|9|T', 0],
    'object_property_reassignment_preserves_external_alias' => ['<?php class PropertyAliasNode { public $value = 1; } class PropertyAliasHolder { public $node; } $holder = new PropertyAliasHolder(); $old = new PropertyAliasNode(); $holder->node = $old; $alias = $holder->node; $holder->node = new PropertyAliasNode(); $alias->value = 9; echo $alias->value . "|" . $holder->node->value;', '9|1', 0],
    'unset_typed_object_property_becomes_uninitialized' => ['<?php class UnsetTypedPropertyBox { public int $value = 7; } $box = new UnsetTypedPropertyBox(); $before = count(get_object_vars($box)); unset($box->value); $after = count(get_object_vars($box)); $box->value = 9; echo $before . "|" . $after . "|" . $box->value;', '1|0|9', 0],
    'isset_unset_typed_object_property_is_false' => ['<?php class IssetUnsetTypedPropertyBox { public int $value = 7; } $box = new IssetUnsetTypedPropertyBox(); unset($box->value); echo isset($box->value) ? "set" : "unset";', 'unset', 0],
    'isset_private_property_without_magic_is_false' => ['<?php class PrivateIssetNoMagicBox { private $secret = 7; } $box = new PrivateIssetNoMagicBox(); echo isset($box->secret) ? "set" : "unset";', 'unset', 0],
    'isset_private_property_uses_magic_isset' => ['<?php class PrivateIssetMagicBox { private $secret = 7; public $calls = 0; public function __isset($name) { $this->calls++; return $name === "secret"; } } $box = new PrivateIssetMagicBox(); echo (isset($box->secret) ? "set" : "unset") . "|" . $box->calls;', 'set|1', 0],
    'static_object_property_reassignment_preserves_external_alias' => ['<?php class StaticPropertyAliasNode { public $value = 1; } class StaticPropertyAliasHolder { public static $node; } $old = new StaticPropertyAliasNode(); StaticPropertyAliasHolder::$node = $old; $alias = StaticPropertyAliasHolder::$node; StaticPropertyAliasHolder::$node = new StaticPropertyAliasNode(); $alias->value = 9; echo $alias->value . "|" . StaticPropertyAliasHolder::$node->value;', '9|1', 0],
    'unset_typed_static_property_can_be_reinitialized' => ['<?php class UnsetTypedStaticPropertyBox { public static int $value = 7; } unset(UnsetTypedStaticPropertyBox::$value); UnsetTypedStaticPropertyBox::$value = 9; echo UnsetTypedStaticPropertyBox::$value;', '9', 0],
    'runtime_unknown_property_write_calls_magic_set' => ['<?php class RuntimeMagicSetBox { public $seen = ""; function __set($name, $value) { $this->seen = $name . ":" . $value; } } function writeRuntimeMagic($object) { $object->missing = 7; } $box = new RuntimeMagicSetBox(); writeRuntimeMagic($box); echo $box->seen;', 'missing:7', 0],
    'runtime_unknown_property_magic_set_preserves_managed_value' => ['<?php class RuntimeMagicSetPayload {} class RuntimeMagicSetOwnerBox { private $saved; function __set($name, $value) { $this->saved = $value; } function saved() { return $this->saved; } } function writeRuntimeMagicPayload($object, $value) { $object->missing = $value; } $payload = new RuntimeMagicSetPayload(); $box = new RuntimeMagicSetOwnerBox(); writeRuntimeMagicPayload($box, $payload); echo $box->saved() === $payload ? "T" : "F";', 'T', 0],
    'runtime_unknown_property_magic_set_exception_releases_and_rethrows' => ['<?php class RuntimeMagicSetThrowBox { function __set($name, $value) { echo $name . ":" . $value; throw new Exception("magic-set"); } } function writeRuntimeMagicThrow($object, $value) { $object->missing = $value; } $box = new RuntimeMagicSetThrowBox(); try { writeRuntimeMagicThrow($box, "payload"); echo "N"; } catch (Exception $e) { echo "|" . $e->getMessage(); }', 'missing:payload|magic-set', 0],
    'runtime_dynamic_property_hook_exception_releases_and_rethrows' => ['<?php class RuntimeDynamicHookThrowBox { public string $value { set => throw new Exception("hook-set"); } } function writeRuntimeDynamicHook($object, $name, $value) { $object->$name = $value; } $box = new RuntimeDynamicHookThrowBox(); try { writeRuntimeDynamicHook($box, "value", "payload"); echo "N"; } catch (Exception $e) { echo $e->getMessage(); }', 'hook-set', 0],
    'runtime_unknown_property_unset_calls_magic_unset' => ['<?php class RuntimeMagicUnsetBox { public $calls = 0; function __unset($name) { $this->calls++; } } function unsetRuntimeMagic($object) { unset($object->missing); } $box = new RuntimeMagicUnsetBox(); unsetRuntimeMagic($box); echo $box->calls;', '1', 0],
    'runtime_unknown_property_read_calls_magic_get' => ['<?php class RuntimeMagicGetBox { public $value = "stored"; function __get($name) { return $name . ":" . $this->value; } } function readRuntimeMagic($object) { return $object->missing; } $box = new RuntimeMagicGetBox(); echo readRuntimeMagic($box);', 'missing:stored', 0],
    'runtime_unknown_property_magic_get_returns_managed_object' => ['<?php class RuntimeMagicGetPayload {} class RuntimeMagicGetObjectBox { function __get($name) { return new RuntimeMagicGetPayload(); } } function readRuntimeMagicObject($object, $name) { return $object->$name; } $box = new RuntimeMagicGetObjectBox(); $value = readRuntimeMagicObject($box, "virtual"); echo $value instanceof RuntimeMagicGetPayload ? "T" : "F";', 'T', 0],
    'runtime_dynamic_property_get_hook_returns_value' => ['<?php class RuntimeDynamicGetHookBox { private string $stored = "ready"; public string $value { get => "hook:" . $this->stored; } } function readRuntimeDynamicHook($object, $name) { return $object->$name; } $box = new RuntimeDynamicGetHookBox(); echo readRuntimeDynamicHook($box, "value");', 'hook:ready', 0],
    'runtime_unknown_property_magic_get_exception_propagates' => ['<?php class RuntimeMagicGetThrowBox { function __get($name) { echo $name; throw new Exception("magic-get"); } } function readRuntimeMagicThrow($object, $name) { return $object->$name; } $box = new RuntimeMagicGetThrowBox(); try { readRuntimeMagicThrow($box, "virtual"); echo "N"; } catch (Exception $e) { echo "|" . $e->getMessage(); }', 'virtual|magic-get', 0],
    'runtime_dynamic_property_get_hook_exception_propagates' => ['<?php class RuntimeDynamicGetHookThrowBox { public string $value { get => throw new Exception("hook-get"); } } function readRuntimeDynamicGetHookThrow($object, $name) { return $object->$name; } $box = new RuntimeDynamicGetHookThrowBox(); try { readRuntimeDynamicGetHookThrow($box, "value"); echo "N"; } catch (Exception $e) { echo $e->getMessage(); }', 'hook-get', 0],
    'runtime_unknown_property_isset_calls_magic_isset' => ['<?php class RuntimeMagicIssetBox { function __isset($name) { return $name === "virtual"; } } function checkRuntimeMagicIsset($object) { return (isset($object->virtual) ? "yes" : "no") . "|" . (isset($object->missing) ? "yes" : "no"); } $box = new RuntimeMagicIssetBox(); echo checkRuntimeMagicIsset($box);', 'yes|no', 0],
    'known_class_dynamic_property_isset_calls_magic_isset' => ['<?php class KnownDynamicMagicIssetBox { public $calls = 0; function __isset($name) { $this->calls++; return $name === "virtual"; } } $box = new KnownDynamicMagicIssetBox(); $name = "virtual"; $missing = "missing"; echo (isset($box->$name) ? "yes" : "no") . "|" . (isset($box->$missing) ? "yes" : "no") . "|" . $box->calls;', 'yes|no|2', 0],
    'known_class_dynamic_private_write_uses_magic_set' => ['<?php class KnownDynamicPrivateWriteBox { private $secret = 1; public $seen = ""; function __set($name, $value) { $this->seen = $name . ":" . $value; } function secret() { return $this->secret; } } $box = new KnownDynamicPrivateWriteBox(); $name = "secret"; $box->$name = 7; echo $box->seen . "|" . $box->secret();', 'secret:7|1', 0],
    'inherited_magic_isset_dispatches_for_child_class' => ['<?php class InheritedMagicIssetBase { public $calls = 0; function __isset($name) { $this->calls++; return $name === "fromBase"; } } class InheritedMagicIssetChild extends InheritedMagicIssetBase {} $child = new InheritedMagicIssetChild(); $name = "fromBase"; $missing = "other"; echo (isset($child->$name) ? "yes" : "no") . "|" . (isset($child->$missing) ? "yes" : "no") . "|" . $child->calls;', 'yes|no|2', 0],
    'overridden_magic_isset_dispatches_for_child_class' => ['<?php class OverriddenMagicIssetBase { public $calls = 0; function __isset($name) { $this->calls++; return false; } } class OverriddenMagicIssetChild extends OverriddenMagicIssetBase { function __isset($name) { $this->calls++; return $name === "childOnly"; } } $child = new OverriddenMagicIssetChild(); echo (isset($child->childOnly) ? "yes" : "no") . "|" . (isset($child->baseOnly) ? "yes" : "no") . "|" . $child->calls;', 'yes|no|2', 0],
    'runtime_unknown_property_empty_calls_isset_then_get' => ['<?php class RuntimeMagicEmptyBox { public $getCalls = 0; function __isset($name) { return $name !== "missing"; } function __get($name) { $this->getCalls++; return $name === "virtualFalse" ? 0 : "ready"; } } function checkRuntimeMagicEmpty($object) { $dynamic = "virtualFalse"; return (empty($object->virtualFalse) ? "yes" : "no") . "|" . (empty($object->virtualTrue) ? "yes" : "no") . "|" . (empty($object->missing) ? "yes" : "no") . "|" . (empty($object->$dynamic) ? "yes" : "no"); } $box = new RuntimeMagicEmptyBox(); echo checkRuntimeMagicEmpty($box) . "|" . $box->getCalls;', 'yes|no|yes|yes|3', 0],
    'known_class_empty_missing_property_uses_isset_before_get' => ['<?php class KnownMagicEmptyBox { public $getCalls = 0; function __isset($name) { return $name === "virtual"; } function __get($name) { $this->getCalls++; return 0; } } $box = new KnownMagicEmptyBox(); $dynamic = "virtual"; echo (empty($box->virtual) ? "yes" : "no") . "|" . (empty($box->missing) ? "yes" : "no") . "|" . (empty($box->$dynamic) ? "yes" : "no") . "|" . $box->getCalls;', 'yes|yes|yes|2', 0],
    'empty_dynamic_name_inaccessible_private_property_uses_magic' => ['<?php class EmptyDynamicPrivateMagicBox { private $secret = 5; function __isset($name) { echo "I"; return true; } function __get($name) { echo "G"; return $this->secret; } } $box = new EmptyDynamicPrivateMagicBox(); $name = "secret"; echo empty($box->$name) ? "T" : "F";', 'IGF', 0],
    'empty_dynamic_name_inaccessible_private_property_without_magic' => ['<?php class EmptyDynamicPrivateNoMagicBox { private $secret = 5; } $box = new EmptyDynamicPrivateNoMagicBox(); $name = "secret"; echo empty($box->$name) ? "T" : "F";', 'T', 0],
    'object_return_alias_survives_owner_reassignment' => ['<?php class ReturnAliasNode { public $value = 1; } function returnAliasNode($node) { return $node; } $a = new ReturnAliasNode(); $b = returnAliasNode($a); $a = new ReturnAliasNode(); $b->value = 9; echo $b->value . "|" . $a->value;', '9|1', 0],
    'object_clone_array_property_keeps_copy_on_write' => ['<?php class CloneArrayOwner { public $items = [1]; } $a = new CloneArrayOwner(); $b = clone $a; $b->items[] = 2; echo count($a->items) . "|" . count($b->items);', '1|2', 0],
    'inherit'    => ["<?php class A{public \$n; function __construct(\$v){\$this->n=\$v;} function f(){return \$this->n;}} class B extends A{function g(){return \$this->n+1;}} \$b=new B(4); echo \$b->f(); echo \$b->g();", "45", 0],
    'const'      => ["<?php class C{const K=55;} echo C::K;", "55", 0],
    'arrow'      => ["<?php \$b=10; \$f=fn(\$x)=>\$x+\$b; echo \$f(5);", "15", 0],
    'closure'    => ["<?php \$b=3; \$f=function(\$x)use(\$b){return \$x*\$b;}; echo \$f(7);", "21", 0],
    // A closure returning a captured array must release its frame owner
    // without breaking the closure's persistent capture or caller-side COW.
    'closure_array_return_cow' => ["<?php \$base=['x'=>1]; \$f=function()use(\$base){return \$base;}; \$a=\$f(); \$a['x']=2; \$b=\$f(); echo \$a['x']; echo \$b['x']; echo \$base['x'];", "211", 0],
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
    'string_realloc_preserves_large_payload' => [<<<'SRC'
<?php
$value = str_repeat('a', 1048575);
$value .= str_repeat('b', 1048576);
echo strlen($value), '|', $value[0], '|', $value[1048574], '|', $value[1048575], '|', $value[2097150];
SRC
, '2097151|a|a|b|b', 0],
    'string_search_empty_needle_throws_value_error' => [<<<'SRC'
<?php
$checks = [
    fn() => strpos('abc', ''),
    fn() => stripos('abc', ''),
    fn() => strrpos('abc', ''),
    fn() => strripos('abc', ''),
];
foreach ($checks as $check) {
    try {
        $check();
        echo 'missed|';
    } catch (ValueError $exception) {
        echo 'blocked|';
    }
}
SRC
, 'blocked|blocked|blocked|blocked|', 0],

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

    'stdstrings2' => ["<?php echo \"\" . ord(\"A\"),\",\",chr(66),\",\",ucfirst(\"abc\"),\",\",lcfirst(\"XY\"),\"|\"; echo dirname(\"/a/b/c\"),\",\",basename(\"/a/b/c\"),\",\",dirname(\"x\"),\",\",basename(\"x\"),\"|\"; echo \"\" . intval(\" -42x\"),\",\",(is_numeric(\"12.5\")?\"T\":\"F\"),(is_numeric(\"abc\")?\"T\":\"F\"),\"|\"; \$s=\"xyz\"; echo \$s[0],\$s[3],\"|\";", "65,B,Abc,xY|/a/b,c,.,x|-42,TF|x|", 0],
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
$loop->addTimer(3, function() use (&$log) { $log[] = "t3"; });
$loop->addTimer(3, function() use (&$log) { $log[] = "t3b"; });
$loop->run();
echo implode(",", $log), "|now=", $loop->now() >= 5 ? "ok" : "early", "|";
$loop2 = new EventLoop();
$deferred = new Future();
$t2 = $loop2->spawn(function() use ($deferred) { $v = yield $deferred; return $v * 2; });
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
$log[] = $m->tryLock() ? "x" : "B";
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
, 'L,K,B,U,R,x,sync,15,15,17,T,20,7,S,res,0,1,tf,F,K,F,v', 0],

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
Thread::sleep(3);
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
$m2->lock();
$w = new Thread(function() use ($m2, $cv, &$got) {
    $m2->lock();
    $ok = $cv->wait($m2);
    $got[] = $ok ? "W" : "n";
    $m2->unlock();
    return $ok;
});
$w->start();
$m2->unlock();
Thread::sleep(3);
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
    while ($release->get() === 0) {
        Thread::sleep(1);
    }
    echo "B";
    $finished->set(1);
});
$abandoned->start();
unset($abandoned);
while ($ready->get() === 0) {
    Thread::sleep(1);
}
echo "A";
$release->set(1);
while ($finished->get() === 0) {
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

];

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

$dir = __DIR__ . '/fixtures';
if (!is_dir($dir) && !@mkdir($dir, 0777, true) && !is_dir($dir)) {
    fwrite(STDERR, "ERROR: could not create selftest fixture directory: {$dir}\n");
    exit(1);
}

$pass = 0;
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
    } catch (\Throwable $e) {
        echo "FAIL  bump_allocator_standalone_release: " . $e->getMessage() . "\n";
        $fail++;
    }
}
foreach ($tests as $name => [$src, $expectOut, $expectCode]) {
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
        $r = runExe($exe, $selftestTarget);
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
        echo "ERROR {$name}: " . $e->getMessage() . " at " . $e->getFile() . ":" . $e->getLine() . "\n";
        $fail++;
    }
    @unlink($php);
    @unlink($exe);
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

echo "\n{$pass} passed, {$fail} failed\n";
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
