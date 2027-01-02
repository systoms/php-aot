<?php

namespace Aot\Compiler;

use Aot\Backend\X64;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\Node\Scalar;

/**
 * AOT compiler: turns a PHP AST into x86-64 machine code.
 *
 * Every expression leaves its tagged value in RAX (see Value). Compiled
 * functions use the Win64 ABI so they can call runtime helpers directly.
 *
 * Object model (static dispatch, no dynamic variables):
 *   - A class descriptor (collected at compile time) maps property names to
 *     fixed indices and method names to code labels. Inheritance is flattened.
 *   - Object memory: [type=3][refs][classId][prop0][prop1]...  refs at +8,
 *     classId at +16, property i at +24+i*8. Runtime object helpers and generated property
 *     accesses share this layout.
 *   - Methods receive $this in RCX, user args in RDX,R8,R9 (+ stack beyond).
 *   - Closures are heap objects [type=4][codeptr][cap0]...; calling loads the
 *     code pointer and performs an indirect call.
 *
 * Stack alignment rule: at function entry RSP = 8 (mod 16) because CALL
 * pushed a return address. Functions with `push rbp` prologue are aligned to
 * 16 afterwards, so their call sites reserve 32 bytes (a multiple of 16).
 */
final class Compiler
{
    /** @var array<string,array<int,string>> Stable AST child names cached per node class. */
    private static $subNodeNamesCache = [];

    /** Avoid rebuilding identical child-name arrays for every AST node. */
    private function subNodeNames(Node $node): array
    {
        $class = get_class($node);
        if (!isset(self::$subNodeNamesCache[$class])) {
            self::$subNodeNamesCache[$class] = $node->getSubNodeNames();
        }
        return self::$subNodeNamesCache[$class];
    }
    /**
     * CMOVcc r64, r/m64 : reg field is the DESTINATION.
     * For "cmovne rax, r11": dest=rax(reg=000,REX.R=0), src=r11(rm=011,REX.B=1)
     *   REX = 0100 W(1) R(0) X(0) B(1) = 0x49, ModRM = 11 000 011 = 0xC3.
     */
    const CMOVNE_RAX_R11 = "\x49\x0F\x45\xC3";
    /** cmove rax, r11 (ZF=1) — REX 0x49, 0F 44, ModRM C3 */
    const CMOVE_RAX_R11 = "\x49\x0F\x44\xC3";

    /** @var X64 */
    private $asm;
    /** @var DataSection */
    private $data;
    /** @var Scope */
    private $scope;
    /** @var array<string,string> user function name => label */
    private $functions = [];
    /** @var array<string,string> function labels with bodies emitted in this program */
    private $dynamicCallableFunctions = [];
    /** @var array<string,array> resolved class descriptors */
    private $classes = [];
    /** @var array<string,array> raw trait declarations (name => stmts) */
    private $rawTraits = [];
    /** @var array<string,array> raw interface declarations */
    private $rawInterfaces = [];
    /** @var array<string,array> resolved interface descriptors (methods, descendantIds) */
    private $interfaces = [];
    /** @var array<string,array> raw class declarations (pre-resolution) */
    private $rawClasses = [];
    /** @var array<int,array> closures whose bodies still need emitting */
    private $pendingClosures = [];
    /** @var string|null current class name while emitting a method */
    private $currentClass = null;
    /** @var string|null */
    private $currentReturnLabel = null;
    /** @var array<string,string> binary IEEE-754 bits => data label for float literals */
    private $staticFloatLabels = [];
    /** @var array<string,int> */
    private $unsupportedMap = [];
    /** @var array<string,int> skipped function-call names (compile diagnostics) */
    private $unsupportedFuncs = [];
    /** @var array<int,array> detailed skipped nodes (AOT_DIAG_DETAIL) */
    private $unsupportedDetail = [];
    /** @var array<string,string> break/continue label stacks */
    private $breakStack = [];
    private $continueStack = [];
    /** @var array<int> try-depth captured when entering each loop/switch */
    private $breakDepthStack = [];
    private $continueDepthStack = [];
    /** @var int number of active exception handlers at the current point */
    private $tryDepth = 0;
    /** @var int nested try-state slot depth while emitting a frame */
    private $trySlotDepth = 0;
    /** @var array<int,Node[]> active finally bodies keyed by handler depth */
    private $finallyByDepth = [];
    /** @var int nested pending-return owner depth while emitting inline finally bodies */
    private $pendingReturnDepth = 0;
    /** @var int compile-time nesting depth for statement temporary-watermark slots */
    private $stmtTempDepth = 0;
    /** @var int|null scratch slot holding the current statement's runtime watermark */
    private $currentTempBaseSlot = null;
    /** @var int compile-time nesting depth for expression mark slots */
    private $tempMarkDepth = 0;
    /** @var int */
    private $anonCounter = 0;
    /** @var Node[] program statements kept on the object: native code may
     *  clobber a long-lived stack slot across the declaration passes. */
    private $mainAst = [];
    /** @var string|null base directory for compile-time include resolution */
    private $baseDir = null;
    /** @var \PhpParser\Parser\Php8|null cached parser reused across included files */
    private $cachedParser = null;
    /** @var callable|null optional debug hook between compile phases */
    public $traceCb = null;
    /** @var bool release compile-only metadata after compileProgram(); disable for one-shot CLI builds */
    public $releaseCompileMetadata = true;
    /** @var callable|null phase-only debug hook; does not enable expression profiling */
    public $phaseTraceCb = null;
    /** @var string|null logical path of the file being compiled (for __FILE__) */
    private $sourceFile = null;
    /** @var string name visible to __FUNCTION__ in the routine being emitted */
    private $currentFunctionName = '';
    /** @var string name visible to __METHOD__ in the routine being emitted */
    private $currentMethodName = '';
    /** @var string|null trait origin for __TRAIT__ in the routine being emitted */
    private $currentTraitName = null;
    /** @var array<string,string> define() constant name => [value][flag] slot label */
    private $defineConsts = [];
    /** @var Node[] anonymous class declarations extracted from `new class` expressions */
    private $anonClassNodes = [];
    /** @var array<string,int> number of declared parameters per function */
    private $functionParamCounts = [];
    /** @var array<string,string[]> parameter names per function (for named args) */
    private $functionParams = [];
    /** @var array<string,bool> function accepts `...$args` */
    private $functionVariadic = [];
    /** @var array<string,array<int,bool>> function name => param index => by-ref */
    private $functionParamByRef = [];
    /** @var array<string,bool> function name => declared `function &` */
    private $functionReturnsByRef = [];
    /** @var bool true while emitting a routine declared `function &` */
    private $currentReturnsByRef = false;
    /** @var bool true while emitting a generator body declared `function &` */
    private $currentGeneratorByRef = false;
    /** @var array<string,array<int,bool>> method name => union of by-ref parameter positions */
    private $methodByRefCache = [];
    /** @var Node[]|null cached parsed always-injected core declarations */
    private static $injectedCoreAst = null;
    private static $injectedDateTimeAst = null;
    private static $injectedArrayObjAst = null;
    private static $injectedSplAst = null;
    /** @var array<string,Node[]> cached parsed optional runtime declaration groups */
    private static $injectedGroupAst = [];
    /** @var array<string,string>|null lower-case runtime symbol => runtime group */
    private static $injectedSymbolGroup = null;
    /** @var array<string,string>|null lower-case 5-char prefix => runtime group */
    private static $injectedPrefixGroup = null;
    /** @var array<string,array<int,Node|null>> declared parameter types for known functions */
    private $functionParamTypes = [];
    /** @var array<string,int> method name => vtable slot index */
    private $methodSlots = [];
    /** @var array<string,bool> method label => body contains static-context `new static` */
    private $methodsNeedingLsb = [];
    /** @var array<string,bool> getter hooks currently being ownership-classified */
    private $borrowedHookAnalysis = [];
    /** @var bool true while proving method return ownership without local-variable dataflow */
    private $borrowedMethodAnalysis = false;
    /** @var string|null property whose backing store is accessed inside a hook body */
    private $hookBackingProp = null;
    /** @var array<string,bool> realpaths already included with *_once */
    private $includedOnce = [];
    /** @var string[] files included (main source first, then compile-time includes) */
    private $includedFiles = [];
    /** @var string[] user-declared top-level function names (original order) */
    private $userFunctionNames = [];
    /** @var array<string,?Node> static property global label => default expr */
    private $staticPropDefaults = [];
    /** @var array<string,string> top-level const name => writable global label */
    private $globalConsts = [];
    /** @var array<string,Node> global const label => initializer expression */
    private $globalConstDefaults = [];
    /** @var array<string,?Node> static local label => initializer expression */
    private $staticLocalDefaults = [];
    /** @var array<string,string> label => user label name (goto targets) */
    private $gotoLabels = [];
    /** @var string|null class context while evaluating a class/interface constant */
    private $constEvalClass = null;
    /** @var int active nested foreach depth (for scratch slot selection) */
    private $foreachDepth = 0;
    /** @var array<string,bool> function name => generator (contains yield) */
    private $functionGenerators = [];

    /** @var array<string,bool> function name => returns a generator closure */
    private $functionGeneratorClosures = [];
    /** @var bool true while compiling a generator body (enables yield) */
    private $inGeneratorBody = false;
    /** @var array<int,array> by-ref lvalue fixups from the last emitCallArgs() */
    private $pendingRefFixups = [];
    /** @var int temp cursor before the last emitCallArgs() */
    private $pendingRefTempBase = 0;

    /** @var string 'pe' | 'elf' output target. */
    private $target = 'pe';

    public function __construct(X64 $asm, DataSection $data, string $target = 'pe')
    {
        $this->asm = $asm;
        $this->data = $data;
        $this->target = $target;
        $this->scope = new Scope('main');
    }

    public function setTarget(string $target): void
    {
        $this->target = $target;
    }

    /** Set the directory used for compile-time include path resolution. */
    public function setBaseDir(string $dir, ?string $file = null): void
    {
        $this->baseDir = rtrim(str_replace('\\', '/', $dir), '/');
        $this->sourceFile = $file !== null ? str_replace('\\', '/', $file) : $this->baseDir . DIRECTORY_SEPARATOR . 'main.php';
    }

    /**
     * Reject return declarations whose semantics the current backend cannot
     * faithfully enforce. A void routine may use bare return, but never return
     * a value. The never type is rejected until control-flow termination can
     * be proven and enforced for every path.
     */
    private function validateReturnContracts(array $nodes): void
    {
        $stack = [];
        foreach ($nodes as $root) if ($root instanceof Node) $stack[] = $root;
        while (!empty($stack)) {
            $node = array_pop($stack);
            if (!($node instanceof Node)) continue;

            if ($node instanceof Stmt\Function_ || $node instanceof Stmt\ClassMethod
                || $node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction) {
                $label = $node instanceof Stmt\ClassMethod
                    ? 'method ' . $node->name->toString()
                    : ($node instanceof Stmt\Function_
                        ? 'function ' . $node->name->toString() : 'closure');
                // PHP accepts `function &` on generators; the generator
                // object is returned normally and `return` inside the body
                // yields a value (not a reference box) via Generator::getReturn().
                $type = $node->returnType;
                if ($type instanceof Node\Identifier || $type instanceof Node\Name) {
                    $kind = strtolower($type->toString());
                    if ($kind === 'never') {
                        if ($node instanceof Expr\ArrowFunction) {
                            $expr = $node->expr ?? null;
                            if (!($expr instanceof Expr\Throw_ || $expr instanceof Expr\Exit_)) {
                                throw new \RuntimeException(
                                    "Return type never on {$label} cannot be proven to terminate on every path"
                                );
                            }
                        } elseif ($this->neverHasReturn($node->stmts ?? [])
                            || !$this->neverBlockTerminates($node->stmts ?? [])) {
                            throw new \RuntimeException(
                                "Return type never on {$label} cannot be proven to terminate on every path"
                            );
                        }
                    }
                    if ($kind === 'void' && !($node instanceof Expr\ArrowFunction)) {
                        $body = $node->stmts ?? [];
                        $todo = [];
                        foreach ($body as $root) if ($root instanceof Node) $todo[] = $root;
                        while (!empty($todo)) {
                            $stmt = array_pop($todo);
                            if (!($stmt instanceof Node)) continue;
                            if ($stmt instanceof Stmt\Function_ || $stmt instanceof Stmt\ClassMethod
                                || $stmt instanceof Expr\Closure || $stmt instanceof Expr\ArrowFunction
                                || $stmt instanceof Stmt\Class_ || $stmt instanceof Stmt\Trait_
                                || $stmt instanceof Stmt\Interface_ || $stmt instanceof Stmt\Enum_) {
                                continue;
                            }
                            if ($stmt instanceof Stmt\Return_ && $stmt->expr !== null) {
                                throw new \RuntimeException(
                                    "A void {$label} must not return a value"
                                );
                            }
                            foreach ($this->subNodeNames($stmt) as $subName) {
                                $child = $stmt->$subName;
                                if (is_array($child)) {
                                    foreach ($child as $item) if ($item instanceof Node) $todo[] = $item;
                                } elseif ($child instanceof Node) {
                                    $todo[] = $child;
                                }
                            }
                        }
                    }
                }
            }

            foreach ($this->subNodeNames($node) as $subName) {
                $child = $node->$subName;
                if (is_array($child)) {
                    foreach ($child as $item) if ($item instanceof Node) $stack[] = $item;
                } elseif ($child instanceof Node) {
                    $stack[] = $child;
                }
            }
        }
    }

    /** True when a never-returning routine contains a return statement. */
    private function neverHasReturn(array $stmts): bool
    {
        $stack = [];
        foreach ($stmts as $s) if ($s instanceof Node) $stack[] = $s;
        while (!empty($stack)) {
            $n = array_pop($stack);
            if (!($n instanceof Node)) continue;
            if ($n instanceof Stmt\Return_) return true;
            if ($n instanceof Stmt\Function_ || $n instanceof Stmt\ClassMethod
                || $n instanceof Expr\Closure || $n instanceof Expr\ArrowFunction
                || $n instanceof Stmt\Class_ || $n instanceof Stmt\Trait_
                || $n instanceof Stmt\Interface_ || $n instanceof Stmt\Enum_) {
                continue;
            }
            foreach ($this->subNodeNames($n) as $sub) {
                $child = $n->$sub;
                if (is_array($child)) {
                    foreach ($child as $item) if ($item instanceof Node) $stack[] = $item;
                } elseif ($child instanceof Node) {
                    $stack[] = $child;
                }
            }
        }
        return false;
    }

    /** Conservative proof that a statement sequence never falls through. */
    private function neverBlockTerminates(array $stmts): bool
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Node && $this->neverStmtTerminates($stmt)) return true;
        }
        return false;
    }

    private function neverStmtTerminates(Node $stmt): bool
    {
        if ($stmt instanceof Stmt\Block) return $this->neverBlockTerminates($stmt->stmts);
        if ($stmt instanceof Stmt\Expression) {
            return $stmt->expr instanceof Expr\Throw_ || $stmt->expr instanceof Expr\Exit_;
        }
        if ($stmt instanceof Stmt\If_) {
            if ($stmt->else === null) return false;
            $elseStmts = $stmt->else instanceof Stmt\Else_ ? $stmt->else->stmts : [];
            return $this->neverBlockTerminates($stmt->stmts)
                && $this->neverBlockTerminates($elseStmts);
        }
        if ($stmt instanceof Stmt\Switch_) {
            $hasDefault = false;
            foreach ($stmt->cases as $case) {
                if ($case->cond === null) $hasDefault = true;
                if (!$this->neverBlockTerminates($case->stmts)) return false;
            }
            return $hasDefault;
        }
        if ($stmt instanceof Stmt\TryCatch) {
            if ($stmt->finally !== null && $this->neverBlockTerminates($stmt->finally->stmts)) {
                return true;
            }
            if (!$this->neverBlockTerminates($stmt->stmts)) return false;
            foreach ($stmt->catches as $catch) {
                if (!$this->neverBlockTerminates($catch->stmts)) return false;
            }
            return true;
        }
        return false;
    }

    /**
     * Return only standard-library functions reachable from source-level calls.
     * User AST is scanned conservatively (including all declared bodies), then
     * each reachable library body is scanned for its own dependencies. This
     * avoids emitting hundreds of unused helpers for small applications.
     *
     * @param array<string,Stmt\Function_> $stdlib
     * @return array<string,bool>
     */
    /** Return lowercase names of functions explicitly referenced as strings. */
    private function collectDynamicFunctionNames(array $ast): array
    {
        $names = [];
        $todo = $ast;
        while ($todo) {
            $node = array_pop($todo);
            if (!($node instanceof Node)) continue;
            if ($node instanceof Scalar\String_) {
                $name = strtolower(ltrim($node->value, '\\'));
                if ($name !== '') $names[$name] = true;
            }
            foreach ($this->subNodeNames($node) as $subName) {
                $child = $node->$subName;
                if (is_array($child)) {
                    foreach ($child as $item) if ($item instanceof Node) $todo[] = $item;
                } elseif ($child instanceof Node) {
                    $todo[] = $child;
                }
            }
        }
        return $names;
    }

    /**
     * Walk user code and follow standard-library calls on demand, parsing
     * only the library function bodies that are actually reachable.
     *
     * @param array<string,bool> $known lower-case stdlib function names
     * @return array<string,Stmt\Function_> reachable name => function node
     */
    private function reachableStdlibFunctions(array $ast, array $known): array
    {
        $reachable = [];
        $queue = [];
        $scan = function (array $roots) use (&$queue, $known): void {
            $todo = $roots;
            while ($todo) {
                $node = array_pop($todo);
                if (!($node instanceof Node)) continue;
                if ($node instanceof Expr\BinaryOp\BitwiseAnd || $node instanceof Expr\BinaryOp\BitwiseOr ||
                    $node instanceof Expr\BinaryOp\BitwiseXor) {
                    if (isset($known['_aot_bitwise_str_op'])) $queue['_aot_bitwise_str_op'] = true;
                }
                if ($node instanceof Expr\BitwiseNot && isset($known['_aot_bitwise_not_str'])) {
                    $queue['_aot_bitwise_not_str'] = true;
                }
                if ($node instanceof Expr\FuncCall) {
                    if ($node->name instanceof Node\Name) {
                        $name = strtolower(ltrim($node->name->toString(), '\\'));
                        if (isset($known[$name])) $queue[$name] = true;
                        $resolved = $node->name->getAttribute('namespacedName');
                        if ($resolved instanceof Node\Name) {
                            $name = strtolower(ltrim($resolved->toString(), '\\'));
                            if (isset($known[$name])) $queue[$name] = true;
                        }
                    }
                }
                // Callback names passed as strings (array_map('trim', ...),
                // call_user_func('strlen', ...), and similar APIs).
                if ($node instanceof Scalar\String_) {
                    $name = strtolower(ltrim($node->value, '\\'));
                    if (isset($known[$name])) $queue[$name] = true;
                }
                foreach ($this->subNodeNames($node) as $subName) {
                    $child = $node->$subName;
                    if (is_array($child)) {
                        foreach ($child as $item) if ($item instanceof Node) $todo[] = $item;
                    } elseif ($child instanceof Node) {
                        $todo[] = $child;
                    }
                }
            }
        };
        $scan($ast);
        // Some standard-library functions are referenced by compiler-emitted
        // fast paths rather than by source-level FuncCall nodes. Keep these
        // explicit roots in sync with literal $this->functions[...] lookups.
        foreach (['__aot_is_abs_path', '__aot_sanitize_ident', 'intval', 'stripcslashes', 'strtolower',
                  '_aot_num_incdec', '_aot_post_incdec'] as $internalName) {
            if (isset($known[$internalName])) $queue[$internalName] = true;
        }
        while ($queue) {
            $name = array_key_first($queue);
            unset($queue[$name]);
            if (isset($reachable[$name])) continue;
            $fn = Stdlib::getFunction($name);
            if ($fn === null) continue;
            $reachable[$name] = $fn;
            $scan([$fn]);
        }
        return $reachable;
    }

    public function compileProgram(array $ast): void
    {
        if ($this->baseDir === null) $this->setBaseDir((string) getcwd());
        $this->includedFiles = [(string) ($this->sourceFile ?? '')];
        $this->userFunctionNames = [];
        // Late-static-binding slot: emitStaticCall stores the called class id
        // here before invoking a static method, so `new static` inside a static
        // method (which has no $this) can allocate the correct runtime class.
        $this->data->add(str_repeat("\0", 8), '__aot_lsb_class');
        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P0');
        $tc = $this->traceCb; if ($tc !== null) $tc('P0');
        $ast = $this->resolveNamespaces($ast);
        foreach ($ast as $node) {
            if ($node instanceof Node) $this->annotateIncludes($node, $this->baseDir);
        }
        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P1');
        $tc = $this->traceCb; if ($tc !== null) $tc('P1');
        $ast = $this->expandIncludes($ast, $this->baseDir);
        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P2');
        $tc = $this->traceCb; if ($tc !== null) $tc('P2');
        $ast = $this->injectBuiltinExceptions($ast);
        $this->collectGlobalVars($ast);
        $ast = $this->rewriteGlobalsSuperglobal($ast);
        $ast = $this->rewriteAnonymousClasses($ast);
        $this->validateReturnContracts($ast);
        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P3');
        $tc = $this->traceCb; if ($tc !== null) $tc('P3');
        $this->mainAst = $ast;
        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P3g');
        $tc = $this->traceCb; if ($tc !== null) $tc('P3g');

        $this->collectDeclarations($ast);
        // Build a compact dynamic-call table from function names that
        // occur as string literals. This covers ordinary callback strings
        // without emitting a huge dispatch chain for every closure call site.
        $dynamicNames = $this->collectDynamicFunctionNames($ast);
        $this->dynamicCallableFunctions = [];
        foreach ($this->functions as $lower => $label) {
            if (isset($dynamicNames[$lower])) $this->dynamicCallableFunctions[$lower] = $label;
        }
        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P4');
        $tc = $this->traceCb; if ($tc !== null) $tc('P4');
        $this->collectDefineConsts($ast);
        $this->scanMethodsNeedingLsb();
        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P5');
        $tc = $this->traceCb; if ($tc !== null) $tc('P5');

        // Register the built-in library. A user function with the same name
        // wins; otherwise the standard library implementation is emitted.
        $stdlibToEmit = [];
        // Keep the parsed function table in a local: iterating a call result
        // directly uses a temporary whose lifetime differs in native code.
        // Only standard-library functions reachable from user code (and their
        // transitive dependencies) are parsed and emitted.
        $stdlibNodes = $this->reachableStdlibFunctions($ast, Stdlib::names());
        foreach ($stdlibNodes as $lower => $fn) {
            if (isset($this->functions[$lower])) continue;
            $this->functions[$lower] = 'uf_' . $fn->name->toString();
            $this->functionParamCounts[$lower] = count($fn->params);
            $this->functionParams[$lower] = $this->paramNames($fn->params);
            $this->functionVariadic[$lower] = $this->hasVariadic($fn->params);
            $this->functionParamByRef[$lower] = $this->paramByRefFlags($fn->params);
            $this->functionReturnsByRef[$lower] = false;
            $this->functionParamTypes[$lower] = $this->paramTypes($fn->params);
            $stdlibToEmit[] = $fn;
            if (isset($dynamicNames[$lower])) {
                $this->dynamicCallableFunctions[$lower] = $this->functions[$lower];
            }
        }
        // Compiler-intrinsic functions are not in the stdlib table but can
        // still be referenced as string callbacks (array_map('strlen', ...),
        // is_callable('count'), ...).
        foreach (['strlen', 'count'] as $builtinDyn) {
            if (isset($dynamicNames[$builtinDyn]) && !isset($this->dynamicCallableFunctions[$builtinDyn])) {
                $this->dynamicCallableFunctions[$builtinDyn] = 'builtin';
            }
        }

        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P6');
        $tc = $this->traceCb; if ($tc !== null) $tc('P6');
        // Resolved __destruct vtable slot for the runtime last-owner
        // finalizer (-1 when no class declares a destructor).
        $this->data->add(pack('q', $this->methodSlots['__destruct'] ?? -1), '__aot_dtor_slot');
        // Index of Throwable::$previous per runtime class id (-1 for non-
        // Throwable classes), used by rt_exception_set_previous.
        $prevSlots = [-1];
        foreach ($this->classes as $className => $info) {
            $id = ($this->classIds[$className] ?? Value::encodeInt(0)) >> 1;
            if ($id < 1) continue;
            if (getenv('AOT_DEBUG_TRACE')) {
                echo 'AOT_CLASS_ID:' . $id . ':' . $className . PHP_EOL;
            }
            $idx = in_array('Throwable', $info['interfaces'] ?? [], true)
                ? array_search('previous', $info['props'] ?? [], true)
                : false;
            $prevSlots[$id] = $idx === false ? -1 : $idx;
        }
        $prevTable = '';
        for ($id = 0, $n = count($prevSlots); $id < $n; $id++) {
            $prevTable .= pack('q', $prevSlots[$id] ?? -1);
        }
        $this->data->add($prevTable, '__aot_exception_prev_slot');
        Runtime::emit($this->asm, $this->data, $this->target);
        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P7');
        $tc = $this->traceCb; if ($tc !== null) $tc('P7');

        // User functions first.
        foreach ($ast as $node) {
            if ($node instanceof Stmt\Function_) {
                $this->emitUserFunction($node);
            }
        }
        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P8');
        $tc = $this->traceCb; if ($tc !== null) $tc('P8');
        foreach ($stdlibToEmit as $fn) {
            $tc = $this->traceCb; if ($tc !== null) $tc('F:' . $fn->name->toString());
            $this->emitUserFunction($fn);
        }
        // The standard-library AST is no longer needed once its reachable
        // function bodies have been emitted.
        unset($sf, $stdlibReachable, $stdlibToEmit, $fn);
        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P9');
        $tc = $this->traceCb; if ($tc !== null) $tc('P9');

        // Class methods. Inherited methods keep the declaring class as owner,
        // so each method body is emitted once under its own label.
        foreach ($this->classes as $className => $info) {
            foreach ($info['methods'] as $methodName => $meta) {
                if (($meta['owner'] ?? $className) !== $className) continue;
                if (!empty($meta['abstract'])) continue;
                $tc = $this->traceCb;
                if ($tc !== null) $tc('M+' . $className . '::' . $methodName);
                $this->emitMethod($className, $methodName, $meta);
                if ($tc !== null) $tc('M-');
            }
        }
        // Foreach variables otherwise keep the final class/method descriptor
        // (and its AST nodes) alive even after the metadata arrays are cleared.
        unset($info, $meta);

        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P10');
        $tc = $this->traceCb; if ($tc !== null) $tc('P10');
        $this->scope = new Scope('main');
        $this->emitUserMain();
        // Main statements have been emitted. Drop both the property and
        // compileProgram's local AST references; clearing only mainAst would
        // leave the same top-level tree reachable until this method returns.
        $this->mainAst = [];
        unset($ast, $node);
        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P11');
        $tc = $this->traceCb; if ($tc !== null) $tc('P11');

        // Closure bodies may themselves create closures -> drain the queue.
        // Index walk instead of array_shift(): shift is O(n) per call in the
        // runtime, and the queue holds ~1000 entries.
        $ci = 0;
        while ($ci < count($this->pendingClosures)) {
            $clo = $this->pendingClosures[$ci];
            $tc = $this->traceCb;
            if ($tc !== null) $tc('C+' . $ci);
            $ci++;
            $this->emitClosureBody($clo);
            if ($tc !== null) $tc('C-');
        }
        // Closure AST nodes are no longer needed once the queue is drained.
        $this->pendingClosures = [];
        unset($clo);

        $tc = $this->traceCb;
        if ($tc !== null) $tc('I+enum');
        $this->emitEnumInit();
        if ($tc !== null) $tc('I-enum');
        if ($tc !== null) $tc('I+static');
        $this->emitStaticInit();
        if ($tc !== null) $tc('I-static');
        if ($tc !== null) $tc('I+entry');
        $this->emitEntryPoint();
        if ($tc !== null) $tc('I-entry');
        if ($tc !== null) $tc('I+dispatch');
        $this->emitDispatchTables();
        if ($tc !== null) $tc('I-dispatch');
        $pt = $this->phaseTraceCb; if ($pt !== null) $pt('P12');
        $tc = $this->traceCb; if ($tc !== null) $tc('P12');

        // Code and data sections now contain the complete output. Release
        // compile-only metadata that retains AST nodes so long-lived callers
        // do not keep the full source tree alive after a large compilation.
        // One-shot native builds disable this and exit via rt_os_exit().
        if ($this->releaseCompileMetadata) {
            $this->classes = [];
            $this->rawClasses = [];
            $this->interfaces = [];
            $this->rawInterfaces = [];
            $this->rawTraits = [];
            $this->functions = [];
            $this->dynamicCallableFunctions = [];
            $this->functionParamTypes = [];
            $this->functionParamCounts = [];
            $this->functionParams = [];
            $this->functionParamByRef = [];
            $this->functionReturnsByRef = [];
            $this->functionVariadic = [];
            $this->functionGenerators = [];
            $this->functionGeneratorClosures = [];
            $this->anonClassNodes = [];
            $this->globalConstDefaults = [];
            $this->staticPropDefaults = [];
            $this->staticLocalDefaults = [];
            $this->finallyByDepth = [];
            $this->cachedParser = null;

            // Drop secondary lookup indexes and per-scope compile facts as well.
            // These do not contribute to the emitted code and can be sizable in
            // projects with many declarations or symbols.
            $this->classLowerIndex = null;
            $this->knownConstNamesCache = null;
            $this->methodByRefCache = [];
            $this->methodSlots = [];
            $this->methodsNeedingLsb = [];
            $this->globalConsts = [];
            $this->defineConsts = [];
            $this->includedOnce = [];
            $this->includedFiles = [];
            $this->userFunctionNames = [];
            $this->gotoLabels = [];
            $this->enumCaseGlobals = [];
            $this->directTraits = [];
            $this->globalVars = [];
            $this->globalsRefSynthetic = [];
            // The final by-reference call fixups retain source lvalue AST nodes;
            // no emitted code depends on them after compilation has completed.
            $this->pendingRefFixups = [];
            $this->pendingRefTempBase = 0;
            $this->classIds = [];

            // Clear transient emission context too. These stacks should normally
            // be empty at the end of compileProgram(), but explicitly resetting
            // them prevents a failed/early-exit emission from retaining labels or
            // stale per-routine context when a long-lived Compiler is inspected or
            // reused by a host process.
            $this->breakStack = [];
            $this->continueStack = [];
            $this->breakDepthStack = [];
            $this->continueDepthStack = [];
            $this->tryDepth = 0;
            $this->trySlotDepth = 0;
            $this->foreachDepth = 0;
            $this->currentClass = null;
            $this->currentReturnLabel = null;
            $this->currentFunctionName = '';
            $this->currentMethodName = '';
            $this->currentTraitName = null;
            $this->hookBackingProp = null;
            $this->constEvalClass = null;
            $this->inGeneratorBody = false;
            $this->scope = new Scope('main');
        }
    }

    /**
     * Resolve namespace/use declarations with php-parser's NameResolver and
     * flatten namespace blocks into a single statement list. Declarations
     * (class/interface/trait/enum/function/const) are renamed to their fully
     * qualified names; all references have already been rewritten in place.
     */
    /**
     * Hand-written namespace / use resolver. Flattens namespace blocks into a
     * single statement list, renames declarations to fully qualified names and
     * rewrites class/function/constant references accordingly. Does not rely
     * on php-parser's NameResolver/NodeTraverser so it behaves identically
     * when the compiler itself runs as native code.
     */
    /** Reject by-reference variadics until the runtime can preserve element references. */
    private function validateVariadicReferenceParameters(array $nodes): void
    {
        $stack = [];
        foreach ($nodes as $root) if ($root instanceof Node) $stack[] = $root;
        while (!empty($stack)) {
            $node = array_pop($stack);
            if (!($node instanceof Node)) continue;
            if ($node instanceof Stmt\Function_ || $node instanceof Stmt\ClassMethod
                || $node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction) {
                foreach ($node->params as $param) {
                    if (!empty($param->variadic) && !empty($param->byRef)) {
                        throw new \RuntimeException(
                            'Variadic by-reference parameters are not supported'
                        );
                    }
                }
            }
            foreach ($this->subNodeNames($node) as $sub) {
                $value = $node->$sub;
                if ($value instanceof Node) {
                    $stack[] = $value;
                } elseif (is_array($value)) {
                    foreach ($value as $child) {
                        if ($child instanceof Node) $stack[] = $child;
                    }
                }
            }
        }
    }

    private function resolveNamespaces(array $ast): array
    {
        $hasNs = false;
        foreach ($ast as $node) {
            if ($node instanceof Stmt\Namespace_ || $node instanceof Stmt\Use_
                || $node instanceof Stmt\GroupUse) {
                $hasNs = true;
                break;
            }
        }
        if (!$hasNs) return $ast;

        $out = [];
        $ns = '';
        $clsUses = [];
        $fnUses = [];
        $constUses = [];
        foreach ($ast as $node) {
            if ($node instanceof Stmt\Namespace_) {
                $ns = $node->name !== null ? $node->name->toString() : '';
                $clsUses = [];
                $fnUses = [];
                $constUses = [];
                foreach ($node->stmts as $s) {
                    if (!($s instanceof Node)) {
                        $out[] = $s;
                        continue;
                    }
                    if ($s instanceof Stmt\Use_ || $s instanceof Stmt\GroupUse) {
                        $this->registerUseAliases($s, $clsUses, $fnUses, $constUses);
                        continue;
                    }
                    $this->rewriteNsNode($s, $ns, $clsUses, $fnUses, $constUses);
                    $this->annotateNamespace($s, $ns);
                    $out[] = $s;
                }
            } else {
                if ($node instanceof Stmt\Use_ || $node instanceof Stmt\GroupUse) {
                    $this->registerUseAliases($node, $clsUses, $fnUses, $constUses);
                    continue;
                }
                if ($node instanceof Node) {
                    $this->rewriteNsNode($node, $ns, $clsUses, $fnUses, $constUses);
                    $this->annotateNamespace($node, $ns);
                }
                $out[] = $node;
            }
        }
        return $out;
    }

    /** Record use/group-use imports in the alias tables (type: 1=class,2=fn,3=const). */
    private function registerUseAliases(Node $node, array &$clsUses, array &$fnUses, array &$constUses): void
    {
        $prefix = '';
        $baseType = 0;
        if ($node instanceof Stmt\GroupUse) {
            $prefix = $node->prefix->toString() . '\\';
            $baseType = $node->type;
        } elseif (isset($node->type)) {
            $baseType = $node->type;
        }
        foreach ($node->uses as $use) {
            if (!($use instanceof Node)) continue;
            $full = $prefix . $use->name->toString();
            $alias = $use->getAlias()->toString();
            if ($alias === '') continue;
            $t = $baseType | $use->type;
            if ($t === 3) {
                $constUses[$alias] = $full;
            } elseif ($t === 2) {
                $fnUses[strtolower($alias)] = $full;
            } else {
                $clsUses[strtolower($alias)] = $full;
            }
        }
    }

    /** Rename a declaration node to its fully qualified name in the namespace. */
    private function qualifyDeclarationName(Node $node, string $ns): void
    {
        if ($ns === '') return;
        if ($node instanceof Stmt\Class_ || $node instanceof Stmt\Interface_
            || $node instanceof Stmt\Trait_ || $node instanceof Stmt\Enum_
            || $node instanceof Stmt\Function_) {
            if ($node->name !== null) {
                $short = $node->name->toString();
                if (strpos($short, '\\') === false) {
                    $node->name = new Node\Identifier($ns . '\\' . $short);
                }
            }
            return;
        }
        if ($node instanceof Stmt\Const_) {
            foreach ($node->consts as $c) {
                if (!($c instanceof Node)) continue;
                $short = $c->name->toString();
                if (strpos($short, '\\') === false) {
                    $c->name = new Node\Identifier($ns . '\\' . $short);
                }
            }
        }
    }

    /**
     * Rewrite namespace-relative references inside a node tree. $kind for
     * resolveNsName: 1 = class/namespace, 2 = function, 3 = constant.
     */
    private function rewriteNsNode(Node $node, string $ns, array $clsUses, array $fnUses, array $constUses): void
    {
        if ($node instanceof Node\Name) return;
        if ($node instanceof Stmt\Use_ || $node instanceof Stmt\GroupUse) return;
        $isDecl = $node instanceof Stmt\Class_ || $node instanceof Stmt\Interface_
            || $node instanceof Stmt\Trait_ || $node instanceof Stmt\Enum_
            || $node instanceof Stmt\Function_ || $node instanceof Stmt\Const_;
        if ($isDecl) $this->qualifyDeclarationName($node, $ns);

        if ($node instanceof Stmt\Class_) {
            if ($node->extends instanceof Node\Name) {
                $node->extends = $this->resolveNsName($node->extends, 1, $ns, $clsUses, $fnUses, $constUses);
            }
            $impl = [];
            foreach ($node->implements as $im) {
                if ($im instanceof Node\Name) {
                    $impl[] = $this->resolveNsName($im, 1, $ns, $clsUses, $fnUses, $constUses);
                } else {
                    $impl[] = $im;
                }
            }
            $node->implements = $impl;
            $this->resolveNsAttrGroups($node, $ns, $clsUses, $fnUses, $constUses);
        } elseif ($node instanceof Stmt\Interface_) {
            $ext = [];
            foreach ($node->extends as $im) {
                if ($im instanceof Node\Name) {
                    $ext[] = $this->resolveNsName($im, 1, $ns, $clsUses, $fnUses, $constUses);
                } else {
                    $ext[] = $im;
                }
            }
            $node->extends = $ext;
            $this->resolveNsAttrGroups($node, $ns, $clsUses, $fnUses, $constUses);
        } elseif ($node instanceof Stmt\Enum_) {
            $impl = [];
            foreach ($node->implements as $im) {
                if ($im instanceof Node\Name) {
                    $impl[] = $this->resolveNsName($im, 1, $ns, $clsUses, $fnUses, $constUses);
                } else {
                    $impl[] = $im;
                }
            }
            $node->implements = $impl;
            $this->resolveNsAttrGroups($node, $ns, $clsUses, $fnUses, $constUses);
        } elseif ($node instanceof Stmt\Trait_) {
            $this->resolveNsAttrGroups($node, $ns, $clsUses, $fnUses, $constUses);
        } elseif ($node instanceof Stmt\Function_ || $node instanceof Stmt\ClassMethod
            || $node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction) {
            foreach ($node->params as $param) {
                if (!($param instanceof Node\Param)) continue;
                if ($param->type !== null) {
                    $param->type = $this->resolveNsType($param->type, $ns, $clsUses, $fnUses, $constUses);
                }
                $this->resolveNsAttrGroups($param, $ns, $clsUses, $fnUses, $constUses);
            }
            if ($node->returnType !== null) {
                $node->returnType = $this->resolveNsType($node->returnType, $ns, $clsUses, $fnUses, $constUses);
            }
            $this->resolveNsAttrGroups($node, $ns, $clsUses, $fnUses, $constUses);
        } elseif ($node instanceof Stmt\Property) {
            if ($node->type !== null) {
                $node->type = $this->resolveNsType($node->type, $ns, $clsUses, $fnUses, $constUses);
            }
            $this->resolveNsAttrGroups($node, $ns, $clsUses, $fnUses, $constUses);
        } elseif ($node instanceof Node\PropertyHook) {
            foreach ($node->params as $param) {
                if (!($param instanceof Node\Param)) continue;
                if ($param->type !== null) {
                    $param->type = $this->resolveNsType($param->type, $ns, $clsUses, $fnUses, $constUses);
                }
                $this->resolveNsAttrGroups($param, $ns, $clsUses, $fnUses, $constUses);
            }
            $this->resolveNsAttrGroups($node, $ns, $clsUses, $fnUses, $constUses);
        } elseif ($node instanceof Stmt\Const_) {
            $this->resolveNsAttrGroups($node, $ns, $clsUses, $fnUses, $constUses);
        } elseif ($node instanceof Stmt\ClassConst) {
            if ($node->type !== null) {
                $node->type = $this->resolveNsType($node->type, $ns, $clsUses, $fnUses, $constUses);
            }
            $this->resolveNsAttrGroups($node, $ns, $clsUses, $fnUses, $constUses);
        } elseif ($node instanceof Stmt\EnumCase) {
            $this->resolveNsAttrGroups($node, $ns, $clsUses, $fnUses, $constUses);
        } elseif ($node instanceof Expr\StaticCall || $node instanceof Expr\StaticPropertyFetch
            || $node instanceof Expr\ClassConstFetch || $node instanceof Expr\New_
            || $node instanceof Expr\Instanceof_) {
            if ($node->class instanceof Node\Name) {
                $node->class = $this->resolveNsName($node->class, 1, $ns, $clsUses, $fnUses, $constUses);
            }
        } elseif ($node instanceof Stmt\Catch_) {
            $types = [];
            foreach ($node->types as $t) {
                if ($t instanceof Node\Name) {
                    $types[] = $this->resolveNsName($t, 1, $ns, $clsUses, $fnUses, $constUses);
                } else {
                    $types[] = $t;
                }
            }
            $node->types = $types;
        } elseif ($node instanceof Expr\FuncCall) {
            if ($node->name instanceof Node\Name) {
                $node->name = $this->resolveNsName($node->name, 2, $ns, $clsUses, $fnUses, $constUses);
            }
        } elseif ($node instanceof Expr\ConstFetch) {
            if ($node->name instanceof Node\Name) {
                $node->name = $this->resolveNsName($node->name, 3, $ns, $clsUses, $fnUses, $constUses);
            }
        } elseif ($node instanceof Stmt\TraitUse) {
            $traits = [];
            foreach ($node->traits as $t) {
                if ($t instanceof Node\Name) {
                    $traits[] = $this->resolveNsName($t, 1, $ns, $clsUses, $fnUses, $constUses);
                } else {
                    $traits[] = $t;
                }
            }
            $node->traits = $traits;
            foreach ($node->adaptations as $ad) {
                if (!($ad instanceof Node)) continue;
                if ($ad->trait instanceof Node\Name) {
                    $ad->trait = $this->resolveNsName($ad->trait, 1, $ns, $clsUses, $fnUses, $constUses);
                }
                if ($ad instanceof Stmt\TraitUseAdaptation\Precedence) {
                    $in = [];
                    foreach ($ad->insteadof as $t) {
                        if ($t instanceof Node\Name) {
                            $in[] = $this->resolveNsName($t, 1, $ns, $clsUses, $fnUses, $constUses);
                        } else {
                            $in[] = $t;
                        }
                    }
                    $ad->insteadof = $in;
                }
            }
        }

        // Recurse into child nodes.
        foreach ($this->subNodeNames($node) as $sub) {
            $v = $node->$sub;
            if ($v instanceof Node\Name) continue;
            if ($v instanceof Node) {
                $this->rewriteNsNode($v, $ns, $clsUses, $fnUses, $constUses);
            } elseif (is_array($v)) {
                foreach ($v as $item) {
                    if ($item instanceof Node && !($item instanceof Node\Name)) {
                        $this->rewriteNsNode($item, $ns, $clsUses, $fnUses, $constUses);
                    }
                }
            }
        }
    }

    private function resolveNsAttrGroups(Node $node, string $ns, array $clsUses, array $fnUses, array $constUses): void
    {
        if (!isset($node->attrGroups)) return;
        foreach ($node->attrGroups as $group) {
            if (!($group instanceof Node)) continue;
            foreach ($group->attrs as $attr) {
                if ($attr instanceof Node\Attribute && $attr->name instanceof Node\Name) {
                    $attr->name = $this->resolveNsName($attr->name, 1, $ns, $clsUses, $fnUses, $constUses);
                }
            }
        }
    }

    private function resolveNsType(Node $type, string $ns, array $clsUses, array $fnUses, array $constUses): Node
    {
        if ($type instanceof Node\Name) {
            return $this->resolveNsName($type, 1, $ns, $clsUses, $fnUses, $constUses);
        }
        if ($type instanceof Node\NullableType) {
            if ($type->type instanceof Node) {
                $type->type = $this->resolveNsType($type->type, $ns, $clsUses, $fnUses, $constUses);
            }
            return $type;
        }
        if ($type instanceof Node\UnionType || $type instanceof Node\IntersectionType) {
            $types = [];
            foreach ($type->types as $t) {
                $types[] = $t instanceof Node ? $this->resolveNsType($t, $ns, $clsUses, $fnUses, $constUses) : $t;
            }
            $type->types = $types;
            return $type;
        }
        return $type;
    }

    private function resolveNsName(Node\Name $name, int $kind, string $ns,
        array $clsUses, array $fnUses, array $constUses): Node\Name
    {
        if ($name->isRelative()) {
            $r = $name->toString();
            $fqn = $ns !== '' ? $ns . '\\' . $r : $r;
            return new Node\Name\FullyQualified($fqn);
        }
        if ($name->isFullyQualified()) {
            return new Node\Name\FullyQualified($name->toString());
        }
        $full = $name->toString();
        if (strpos($full, '\\') !== false) {
            // Qualified name: only the first part is checked against class aliases.
            $pos = strpos($full, '\\');
            $first = strtolower(substr($full, 0, $pos));
            if (isset($clsUses[$first])) {
                return new Node\Name\FullyQualified($clsUses[$first] . substr($full, $pos));
            }
            $fqn = $ns !== '' ? $ns . '\\' . $full : $full;
            return new Node\Name\FullyQualified($fqn);
        }
        if ($kind === 1) {
            if ($name->isSpecialClassName()) return $name;
            $key = strtolower($full);
            if (isset($clsUses[$key])) return new Node\Name\FullyQualified($clsUses[$key]);
            $fqn = $ns !== '' ? $ns . '\\' . $full : $full;
            return new Node\Name\FullyQualified($fqn);
        }
        if ($kind === 2) {
            $key = strtolower($full);
            if (isset($fnUses[$key])) return new Node\Name\FullyQualified($fnUses[$key]);
            if ($ns === '') return new Node\Name\FullyQualified($full);
            $name->setAttribute('namespacedName', new Node\Name\FullyQualified($ns . '\\' . $full));
            return $name;
        }
        if (isset($constUses[$full])) return new Node\Name\FullyQualified($constUses[$full]);
        if ($ns === '') return new Node\Name\FullyQualified($full);
        $name->setAttribute('namespacedName', new Node\Name\FullyQualified($ns . '\\' . $full));
        return $name;
    }

    /** Record the enclosing namespace on every node (for __NAMESPACE__). */
    /** AOT fallback: join namespace + short name into a qualified name. */
    private function aotQualifiedName(string $short, $ns): ?string
    {
        if ($ns === null || $ns === '') return null;
        $ns = (string) $ns;
        if (strpos($short, '\\') !== false) return $short; // already qualified
        return $ns . '\\' . $short;
    }

    private function annotateNamespace(Node $node, string $ns): void
    {
        $node->setAttribute('aot_namespace', $ns);
        foreach ($this->subNodeNames($node) as $name) {
            $v = $node->$name;
            if ($v instanceof Node) {
                $this->annotateNamespace($v, $ns);
            } elseif (is_array($v)) {
                foreach ($v as $item) {
                    if ($item instanceof Node) $this->annotateNamespace($item, $ns);
                }
            }
        }
    }

    /** Allocate the singleton objects backing enum cases at program start. */
    private function emitEnumInit(): void
    {
        if (empty($this->enumCaseGlobals)) return;
        $asm = $this->asm;
        $asm->label('__aot_enum_init');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        foreach ($this->enumCaseGlobals as $enumName => $cases) {
            $info = $this->classes[$enumName];
            $className = $info['classId'];
            $propCount = count($info['props']);
            foreach ($cases as $caseName => $globalLabel) {
                // New object with its runtime class id in the object header.
                $asm->movImm(X64::RCX, Value::encodeInt($propCount));
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_object_new');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp(-8, X64::RAX);
                $asm->movImm(X64::R11, $className);
                $asm->movRFromBp(X64::R10, -8);
                $asm->movMem32FromR(X64::R10, Value::OBJECT_CLASS_ID_OFFSET, X64::R11);

                // name property at the first declared property slot.
                $nameLabel = $this->data->addCString($caseName, 'enumn_' . ($this->anonCounter++));
                $asm->leaRip(X64::RCX, $nameLabel);
                $asm->movImm(X64::RDX, strlen($caseName));
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_new_string');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp(-16, X64::RAX);
                $asm->movRFromBp(X64::R10, -8);
                $asm->movRFromBp(X64::R11, -16);
                $asm->movMem32FromR(X64::R10, Value::OBJECT_PROPERTIES_OFFSET, X64::R11);

                // Backed enum value follows the name property slot.
                $caseVal = $info['cases'][$caseName] ?? null;
                if ($caseVal !== null) {
                    if ($caseVal['type'] === 'int') {
                        $asm->movImm(X64::RAX, Value::encodeInt($caseVal['value']));
                        $asm->movToBp(-16, X64::RAX);
                    } else {
                        $s = $caseVal['value'];
                        $vl = $this->data->addCString($s, 'enumv_' . ($this->anonCounter++));
                        $asm->leaRip(X64::RCX, $vl);
                        $asm->movImm(X64::RDX, strlen($s));
                        $asm->subImm(X64::RSP, 32);
                        $asm->call('rt_new_string');
                        $asm->addImm(X64::RSP, 32);
                        $asm->movToBp(-16, X64::RAX);
                    }
                    $asm->movRFromBp(X64::R10, -8);
                    $asm->movRFromBp(X64::R11, -16);
                    $asm->movMem32FromR(X64::R10, Value::OBJECT_PROPERTIES_OFFSET + 8, X64::R11);
                }

                // Store the singleton pointer into its writable global slot.
                $asm->movRFromBp(X64::RAX, -8);
                $asm->leaRip(X64::R10, $globalLabel);
                $asm->movMem0FromR(X64::R10, X64::RAX);
            }
        }
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** Initialize top-level constants and class static properties before module_main. */
    private function emitStaticInit(): void
    {
        if (empty($this->staticPropDefaults) && empty($this->globalConstDefaults)
            && empty($this->staticLocalDefaults)) return;
        $asm = $this->asm;
        $oldScope = $this->scope;
        $oldClass = $this->currentClass;
        $scope = new Scope('staticinit');
        $this->scope = $scope;
        $this->currentClass = null;

        $asm->label('__aot_static_init');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $frame = $scope->frameSize();
        $asm->subImm(X64::RSP, $frame);
        // Default expressions may allocate temporary owners (e.g. array
        // literals); initialize the runtime watermark before compiling them.
        $asm->zero(X64::R10);
        $asm->movToBp($scope->scratch(Scope::TEMP_WATERMARK_SLOT), X64::R10);
        foreach ($this->globalConstDefaults as $label => $defaultExpr) {
            $this->compileExpr($defaultExpr);
            $this->emitShareRax();
            $asm->leaRip(X64::R10, $label);
            $asm->movMem0FromR(X64::R10, X64::RAX);
            $this->emitTempRestoreZero();
        }
        // Static locals are initialized lazily at their declaration site on
        // first execution. Their zero-filled data slots are left untouched here.
        foreach ($this->staticPropDefaults as $label => $defaultExpr) {
            if ($defaultExpr !== null) {
                $this->compileExpr($defaultExpr);
            } else {
                $asm->movImm(X64::RAX, Value::NULL_);
            }
            $this->emitShareRax();
            $asm->leaRip(X64::R10, $label);
            $asm->movMem0FromR(X64::R10, X64::RAX);
            $this->emitTempRestoreZero();
        }
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $this->scope = $oldScope;
        $this->currentClass = $oldClass;
    }

    /**
     * Build the virtual-method dispatch data:
     *   __aot_class_table[id] = offset from the table to that class's vtable
     *   vtable[slot] = code offset relative to rt_dispatch (0 = missing slot)
     * Code offsets are resolved after all routines have been emitted, so the
     * tables are appended to the data section at the very end of compilation.
     */
    private function emitDispatchTables(): void
    {
        $anchor = $this->asm->labelOffset('rt_dispatch');
        if ($anchor < 0) {
            return;
        }
        $slotCount = count($this->methodSlots);
        // Resolve slots with O(1) label lookups: string-keyed array lookups are
        // linear scans in the AOT runtime, and this loop runs classes x slots.
        $slotNames = array_keys($this->methodSlots);
        $missing = $this->asm->labelOffset('rt_method_missing');
        if ($missing < 0) $missing = 0;
        $missingDelta = $missing - $anchor;

        // Order classes by their runtime id (1..N).
        $byId = [];
        foreach ($this->classes as $className => $info) {
            $id = ($this->classIds[$className] ?? Value::encodeInt(0)) >> 1;
            $byId[$id] = $className;
        }
        ksort($byId);
        $maxId = empty($byId) ? 0 : max(array_keys($byId));

        // Each class starts with missing-method entries, then overwrites only
        // the slots for methods it actually implements. Iterating the global
        // slot list for every class made this class-count x slot-count work,
        // even though most classes implement only a small subset of all slots.
        $vtableSize = $slotCount * 8;
        $tableSize = ($maxId + 1) * 8;
        $table = '';
        foreach (range(0, $maxId) as $id) {
            if ($id === 0) { $table .= pack('q', 0); continue; }
            $off = $tableSize + ($id - 1) * $vtableSize;
            $table .= pack('q', $off);
        }
        $missingEntry = pack('q', $missingDelta);
        $blob = $table;
        foreach ($byId as $id => $className) {
            $entries = array_fill(0, $slotCount, $missingEntry);
            foreach ($this->classes[$className]['methods'] as $methodName => $meta) {
                if (!isset($this->methodSlots[$methodName])) continue;
                $off = $this->asm->labelOffset($meta['label']);
                if ($off < 0) continue;
                $delta = $off - $anchor;
                if ($delta === 0) $delta = $missingDelta;
                $entries[$this->methodSlots[$methodName]] = pack('q', $delta);
            }
            $blob .= implode('', $entries);
        }
        $this->data->add($blob, '__aot_class_table');

        // Per-class property counts (plain ints, indexed by class id) for
        // runtime services such as object cloning.
        $propsTable = pack('q', 0);
        if ($maxId > 0) {
            for ($id = 1; $id <= $maxId; $id++) {
                $count = isset($byId[$id]) ? count($this->classes[$byId[$id]]['props']) : 0;
                $propsTable .= pack('q', $count);
            }
        }
        $this->data->add($propsTable, '__aot_class_props');

        // Per-class constructor binding metadata (targetParams | variadic<<20,
        // 0 when the class has no __construct) for dynamic instantiation.
        $ctorTable = pack('q', 0);
        if ($maxId > 0) {
            for ($id = 1; $id <= $maxId; $id++) {
                $meta = 0;
                if (isset($byId[$id]) && isset($this->classes[$byId[$id]]['methods']['__construct'])) {
                    $ctor = $this->classes[$byId[$id]]['methods']['__construct'];
                    $meta = count($ctor['params'] ?? []) | (!empty($ctor['variadic']) ? (1 << 20) : 0);
                }
                $ctorTable .= pack('q', $meta);
            }
        }
        $this->data->add($ctorTable, '__aot_class_ctor_meta');
        $this->data->add(pack('q', $this->methodSlots['__construct'] ?? 0), '__aot_ctor_slot');
        $this->emitClassNameHelpers($byId);
        $this->emitMethodExistsHelper();
    }

    /**
     * __aot_method_exists_slot(RCX = value, RDX = raw method slot index)
     * -> TRUE_ / FALSE_. Checks the runtime class's vtable entry against the
     * missing-method sentinel, enabling method_exists() on dynamically typed
     * objects (e.g. unserialize() results) without enumerating class names.
     */
    private function emitMethodExistsHelper(): void
    {
        $asm = $this->asm;
        $asm->label('__aot_method_exists_slot');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('__aot_me_false');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('__aot_me_false');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->jne('__aot_me_false');
        $asm->movRFromMem32(X64::R11, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->movRR(X64::RAX, X64::R11);
        $asm->andImm(X64::RAX, 1);
        $asm->je('__aot_me_false');
        $asm->sarImm(X64::R11, 1);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jle('__aot_me_false');
        $asm->leaRip(X64::R10, '__aot_class_table');
        $asm->movRScaled0(X64::RAX, X64::R10, X64::R11, 8);
        $asm->addRR(X64::R10, X64::RAX);
        $asm->movRScaled0(X64::RAX, X64::R10, X64::RDX, 8);
        $asm->leaRip(X64::R8, 'rt_dispatch');
        $asm->leaRip(X64::R9, 'rt_method_missing');
        $asm->subRR(X64::R9, X64::R8);
        $asm->cmpRR(X64::RAX, X64::R9);
        $asm->jne('__aot_me_true');
        $asm->label('__aot_me_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();
        $asm->label('__aot_me_true');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();
    }

    /**
     * Emit runtime helpers returning class names from a value's runtime
     * classId. Supports get_class()/get_parent_class() and stdlib helpers:
     *   __aot_class_name(RCX=tagged value)   -> tagged string | FALSE_
     *   __aot_class_parent(RCX=tagged value) -> tagged string | FALSE_
     */
    private function emitClassNameHelpers(array $byId): void
    {
        $asm = $this->asm;
        $nameLabels = [];
        foreach ($byId as $id => $className) {
            $nameLabels[$id] = $this->data->addCString($className, '__aot_cn_' . $id);
        }
        $closureNameLabel = $this->data->addCString('Closure', '__aot_cn_closure_str');
        $asm->label('__aot_class_name');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('__aot_cn_fail');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('__aot_cn_fail');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_CLOSURE);
        $asm->je('__aot_cn_closure');
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->jne('__aot_cn_fail');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        foreach ($byId as $id => $className) {
            $next = '__aot_cn_next_' . $id;
            $asm->cmpImm(X64::R10, Value::encodeInt($id));
            $asm->jne($next);
            $asm->leaRip(X64::RCX, $nameLabels[$id]);
            $asm->movImm(X64::RDX, strlen($className));
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_new_string');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label($next);
        }
        $asm->label('__aot_cn_closure');
        $asm->leaRip(X64::RCX, $closureNameLabel);
        $asm->movImm(X64::RDX, 7);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('__aot_cn_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // __aot_class_name_id(RCX=tagged class id) -> class name string | FALSE_
        $asm->label('__aot_class_name_id');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        foreach ($byId as $id => $className) {
            $nextId = '__aot_cni_next_' . $id;
            $asm->movRR(X64::R10, X64::RCX);
            $asm->andImm(X64::R10, 1);
            $asm->je('__aot_cni_fail');
            $asm->cmpImm(X64::RCX, Value::encodeInt($id));
            $asm->jne($nextId);
            $asm->leaRip(X64::RCX, $nameLabels[$id]);
            $asm->movImm(X64::RDX, strlen($className));
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_new_string');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label($nextId);
        }
        $asm->label('__aot_cni_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // __aot_class_id_by_name(RCX=tagged class name string) -> tagged class id | FALSE_
        $asm->label('__aot_class_id_by_name');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RCX);
        foreach ($byId as $id => $className) {
            $nextId = '__aot_cidbn_next_' . $id;
            $asm->movRFromBp(X64::R10, -8);
            $asm->movR32FromMem32(X64::R11, X64::R10, 8);
            $asm->cmpImm(X64::R11, strlen($className));
            $asm->jne($nextId);
            $asm->movRFromBp(X64::RCX, -8);
            $asm->leaRip(X64::RDX, $nameLabels[$id]);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_str_ieq_cstr');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je($nextId);
            $asm->movImm(X64::RAX, Value::encodeInt($id));
            $asm->jmp('__aot_cidbn_done');
            $asm->label($nextId);
        }
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('__aot_cidbn_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // __aot_apply_prop_defaults(RCX=tagged object, RDX=tagged class id)
        // Applies all constant-expression property defaults and readonly UNDEF
        // sentinels for dynamically instantiated objects (which bypass
        // compileNew's per-class default initialization).
        $oldScope = $this->scope;
        $oldClass = $this->currentClass;
        $oldFn = $this->currentFunctionName;
        $oldMeth = $this->currentMethodName;
        $oldTrait = $this->currentTraitName;
        $oldTempTop = $this->tempTop;
        $scope = new Scope('propdefaults');
        $this->scope = $scope;
        $this->currentClass = null;
        $this->currentFunctionName = '';
        $this->currentMethodName = '';
        $this->currentTraitName = null;
        $this->tempTop = 0;
        $objSlot = $scope->scratch(0);
        $cidSlot = $scope->scratch(1);
        $asm->label('__aot_apply_prop_defaults');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, $scope->frameSize());
        $asm->movToBp($objSlot, X64::RCX);
        $asm->movToBp($cidSlot, X64::RDX);
        $asm->zero(X64::R10);
        $asm->movToBp($scope->scratch(Scope::TEMP_WATERMARK_SLOT), X64::R10);
        foreach ($byId as $id => $className) {
            $info = $this->classes[$className] ?? null;
            if ($info === null) continue;
            $defaults = $info['propDefaults'] ?? [];
            $readonly = $info['readonlyProps'] ?? [];
            if (empty($defaults) && empty($readonly)) continue;
            $nextId = '__aot_apd_next_' . $id;
            $asm->movRFromBp(X64::R10, $cidSlot);
            $asm->cmpImm(X64::R10, Value::encodeInt($id));
            $asm->jne($nextId);
            foreach ($readonly as $pname => $_) {
                if (!isset($info['propIndex'][$pname])) continue;
                $off = Value::OBJECT_PROPERTIES_OFFSET + $info['propIndex'][$pname] * 8;
                $asm->movRFromBp(X64::R10, $objSlot);
                $asm->addImm(X64::R10, $off);
                $asm->movImm(X64::R11, Value::UNDEF_);
                $asm->movMem0FromR(X64::R10, X64::R11);
            }
            $this->currentClass = $className;
            foreach ($defaults as $pname => $expr) {
                if (!isset($info['propIndex'][$pname])) continue;
                $off = Value::OBJECT_PROPERTIES_OFFSET + $info['propIndex'][$pname] * 8;
                $this->compileExpr($expr);
                $this->emitShareRax();
                $asm->movRFromBp(X64::R10, $objSlot);
                $asm->addImm(X64::R10, $off);
                $asm->movMem0FromR(X64::R10, X64::RAX);
                $this->emitTempRestoreZero();
            }
            $asm->jmp('__aot_apd_done');
            $asm->label($nextId);
        }
        $asm->label('__aot_apd_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $this->scope = $oldScope;
        $this->currentClass = $oldClass;
        $this->currentFunctionName = $oldFn;
        $this->currentMethodName = $oldMeth;
        $this->currentTraitName = $oldTrait;
        $this->tempTop = $oldTempTop;

        // __aot_call_static_by_name(RCX=className, RDX=methodName, R8=args array)
        // -> result | NULL_ (unknown class or static method).
        $asm->label('__aot_call_static_by_name');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);            // class name
        $asm->movToBp(-16, X64::RDX);           // method name
        $asm->movToBp(-24, X64::R8);            // args array
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('__aot_class_id_by_name');
        $asm->addImm(X64::RSP, 32);
        $asm->cmpImm(X64::RAX, Value::FALSE_);
        $asm->je('__aot_csbn_fail');
        $asm->movToBp(-32, X64::RAX);           // tagged class id
        $mLabels = [];
        foreach ($byId as $id => $className) {
            $methods = $this->classes[$className]['methods'] ?? [];
            foreach ($methods as $mname => $meta) {
                if (empty($meta['static']) || empty($meta['label'])) continue;
                $key = $id . '|' . $mname;
                $mLabels[$key] = $this->data->addCString($mname, '__aot_csm_' . $id . '_' . preg_replace('/[^a-zA-Z0-9_]/', '_', $mname));
            }
        }
        foreach ($mLabels as $key => $label) {
            $parts = explode('|', $key, 2);
            $id = intval($parts[0]);
            $mname = $parts[1];
            $meta = $this->classes[$byId[$id]]['methods'][$mname] ?? null;
            if ($meta === null) continue;
            $nextM = '__aot_csbn_next_' . $id . '_' . preg_replace('/[^a-zA-Z0-9_]/', '_', $mname);
            $asm->movRFromBp(X64::R10, -32);
            $asm->cmpImm(X64::R10, Value::encodeInt($id));
            $asm->jne($nextM);
            $asm->movRFromBp(X64::RCX, -16);
            $asm->leaRip(X64::RDX, $label);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_str_ieq_cstr');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je($nextM);
            $asm->leaRip(X64::RCX, $meta['label']);
            $asm->movRFromBp(X64::RDX, -24);
            $applyMeta = count($meta['params'] ?? []) | (!empty($meta['variadic']) ? (1 << 20) : 0);
            $asm->movImm(X64::R8, $applyMeta);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_apply_fn');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label($nextM);
        }
        $asm->label('__aot_csbn_fail');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $parentLabels = [];
        foreach ($byId as $id => $className) {
            $parent = $this->classes[$className]['ancestors'][1] ?? null;
            if ($parent !== null) {
                $parentLabels[$id] = $this->data->addCString($parent, '__aot_cp_' . $id);
            }
        }
        $asm->label('__aot_class_parent');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('__aot_cp_fail');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('__aot_cp_fail');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->jne('__aot_cp_fail');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        foreach ($byId as $id => $className) {
            $next = '__aot_cp_next_' . $id;
            $asm->cmpImm(X64::R10, Value::encodeInt($id));
            $asm->jne($next);
            if (isset($parentLabels[$id])) {
                $parent = $this->classes[$className]['ancestors'][1];
                $asm->leaRip(X64::RCX, $parentLabels[$id]);
                $asm->movImm(X64::RDX, strlen($parent));
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_new_string');
                $asm->addImm(X64::RSP, 32);
            } else {
                $asm->movImm(X64::RAX, Value::FALSE_);
            }
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label($next);
        }
        $asm->label('__aot_cp_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // __aot_class_id_name(RCX=tagged class id) -> class name string.
        $asm->label('__aot_class_id_name');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        foreach ($byId as $id => $className) {
            $next = '__aot_cin_next_' . $id;
            $asm->cmpImm(X64::RCX, Value::encodeInt($id));
            $asm->jne($next);
            $asm->leaRip(X64::RCX, $nameLabels[$id]);
            $asm->movImm(X64::RDX, strlen($className));
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_new_string');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label($next);
        }
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // __aot_object_vars(RCX=tagged object) -> array of prop => value or
        // FALSE_ for non-object values. Used by get_object_vars()/json_encode.
        $asm->label('__aot_object_vars');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('__aot_ov_fail');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('__aot_ov_fail');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->jne('__aot_ov_fail');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->movToBp(-40, X64::R10);
        $asm->movImm(X64::RCX, Value::encodeInt(0));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::R10, -40);
        foreach ($byId as $id => $className) {
            $next = '__aot_ov_next_' . $id;
            $asm->cmpImm(X64::R10, Value::encodeInt($id));
            $asm->jne($next);
            $asm->jmp('__aot_ov_class_' . $id);
            $asm->label($next);
        }
        $asm->jmp('__aot_ov_fail');
        foreach ($byId as $id => $className) {
            $asm->label('__aot_ov_class_' . $id);
            // PHP enumerates a child class's own properties before inherited
            // ones; object storage stays parent-first so read by propIndex.
            $displayProps = [];
            $cur = $className;
            $seenCls = [];
            while ($cur !== null && !isset($seenCls[$cur])) {
                $seenCls[$cur] = true;
                foreach ($this->rawClasses[$cur]['props'] ?? [] as $rp) {
                    if (!in_array($rp, $displayProps, true)) $displayProps[] = $rp;
                }
                $cur = $this->rawClasses[$cur]['parent'] ?? null;
            }
            foreach ($this->classes[$className]['props'] ?? [] as $fp) {
                if (!in_array($fp, $displayProps, true)) $displayProps[] = $fp;
            }
            foreach ($displayProps as $dispIdx => $prop) {
                $slot = $this->classes[$className]['propIndex'][$prop] ?? 0;
                $pLabel = $this->data->addCString($prop, '__aot_ovp_' . $id . '_' . $dispIdx);
                $asm->leaRip(X64::RCX, $pLabel);
                $asm->movImm(X64::RDX, strlen($prop));
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_new_string');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp(-24, X64::RAX);
                $asm->movRFromBp(X64::R10, -8);
                $asm->movRFromMem32(X64::R11, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8);
                // Unset declared properties are UNDEF_, not NULL_: PHP omits
                // uninitialized properties from get_object_vars().
                $asm->cmpImm(X64::R11, Value::UNDEF_);
                $skipLabel = '__aot_ov_skip_' . $id . '_' . $dispIdx;
                $asm->je($skipLabel);
                $asm->movRR(X64::RCX, X64::R11);
                $asm->call('rt_prop_read');
                $asm->movToBp(-32, X64::RAX);
                $asm->movRFromBp(X64::RCX, -16);
                $asm->movRFromBp(X64::RDX, -24);
                $asm->movRFromBp(X64::R8, -32);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_set');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp(-16, X64::RAX);
                $asm->label($skipLabel);
            }
            $asm->jmp('__aot_ov_return');
        }
        $asm->label('__aot_ov_return');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('__aot_ov_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // __aot_prop_get_dyn(RCX=tagged object, RDX=tagged property-name string)
        // -> tagged property value, or NULL_ when not found. Used as the
        // runtime fallback when static class inference cannot resolve the
        // receiver of a property fetch.
        $asm->label('__aot_prop_get_dyn');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);            // object
        $asm->movToBp(-16, X64::RDX);           // name string
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movToBp(-24, X64::RAX);           // result = NULL (missing prop)
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('__aot_pg_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('__aot_pg_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->jne('__aot_pg_done');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET); // tagged class id
        $asm->movToBp(-32, X64::R10);
        foreach ($byId as $id => $className) {
            $next = '__aot_pg_next_' . $id;
            $asm->cmpImm(X64::R10, Value::encodeInt($id));
            $asm->jne($next);
            $asm->jmp('__aot_pg_class_' . $id);
            $asm->label($next);
        }
        $asm->jmp('__aot_pg_done');
        foreach ($byId as $id => $className) {
            $asm->label('__aot_pg_class_' . $id);
            $props = $this->classes[$className]['propIndex'] ?? [];
            $pi = 0;
            foreach ($props as $pname => $slot) {
                $lbl = $this->data->addCString($pname, '__aot_pgs_' . $id . '_' . $pi);
                $asm->movRFromBp(X64::RCX, -16);      // name string
                $asm->leaRip(X64::RDX, $lbl);         // C literal
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_str_eq_cstr');
                $asm->addImm(X64::RSP, 32);
                $asm->testRR(X64::RAX, X64::RAX);
                $asm->je('__aot_pg_try_' . $id . '_' . ($pi + 1));
                $hookGet = $this->classes[$className]['hooks'][$pname]['get'] ?? null;
                if ($hookGet !== null && isset($this->methodSlots[strtolower($hookGet)])) {
                    // Dynamic reads must execute the same getter hook as
                    // statically resolved property reads.
                    $asm->movRFromBp(X64::R10, -8);
                    $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
                    $asm->movImm(X64::R10, $this->methodSlots[strtolower($hookGet)]);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movRR(X64::R11, X64::RAX);
                    $asm->movRFromBp(X64::RCX, -8);
                    $asm->subImm(X64::RSP, 32);
                    $asm->callReg(X64::R11);
                    $asm->addImm(X64::RSP, 32);
                    $asm->movToBp(-24, X64::RAX);
                } else {
                    $asm->movRFromBp(X64::R10, -8);       // object
                    $asm->movRFromMem32(X64::RCX, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8);
                    $asm->call('rt_prop_read');
                    $asm->movToBp(-24, X64::RAX);
                }
                $asm->jmp('__aot_pg_done');
                $asm->label('__aot_pg_try_' . $id . '_' . ($pi + 1));
                $pi++;
            }
            // Unknown names on a runtime-typed receiver must still invoke
            // __get, just as statically inferred property reads do.
            if ($this->hasMethod($className, '__get')
                && isset($this->methodSlots['__get'])) {
                $asm->movRFromBp(X64::R10, -8);
                $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
                $asm->movImm(X64::R10, $this->methodSlots['__get']);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_dispatch');
                $asm->addImm(X64::RSP, 32);
                $asm->movRR(X64::R11, X64::RAX);
                $asm->movRFromBp(X64::RCX, -8);
                $asm->movRFromBp(X64::RDX, -16);
                $asm->subImm(X64::RSP, 32);
                $asm->callReg(X64::R11);
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp(-24, X64::RAX);
            }
            $asm->jmp('__aot_pg_done');
        }
        $asm->label('__aot_pg_done');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // __aot_prop_set_dyn(RCX=tagged object, RDX=tagged property-name string,
        // R8=tagged value) -> the assigned value. Runtime by-name property
        // write, mirroring __aot_prop_get_dyn for assignment targets whose
        // receiver class cannot be resolved statically. Unknown properties are
        // ignored (PHP would create a dynamic property; the fixed object
        // layout has no slot for them).
        // __aot_prop_ref_dyn(RCX=tagged object, RDX=tagged name string)
        // -> owned TYPE_REF box for a declared property slot, or 0 if unknown.
        $asm->label('__aot_prop_ref_dyn');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->zero(X64::RAX);
        $asm->movToBp(-24, X64::RAX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('__aot_prd_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('__aot_prd_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->jne('__aot_prd_done');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->movToBp(-32, X64::R10);
        foreach ($byId as $id => $className) {
            $next = '__aot_prd_next_' . $id;
            $asm->cmpImm(X64::R10, Value::encodeInt($id));
            $asm->jne($next);
            $asm->jmp('__aot_prd_class_' . $id);
            $asm->label($next);
        }
        $asm->jmp('__aot_prd_done');
        foreach ($byId as $id => $className) {
            $asm->label('__aot_prd_class_' . $id);
            $pi = 0;
            foreach (($this->classes[$className]['propIndex'] ?? []) as $pname => $slot) {
                $lbl = $this->data->addCString($pname, '__aot_prds_' . $id . '_' . $pi);
                $asm->movRFromBp(X64::RCX, -16);
                $asm->leaRip(X64::RDX, $lbl);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_str_eq_cstr');
                $asm->addImm(X64::RSP, 32);
                $asm->testRR(X64::RAX, X64::RAX);
                $asm->je('__aot_prd_try_' . $id . '_' . ($pi + 1));
                $asm->movRFromBp(X64::R10, -8);
                $asm->lea(X64::RCX, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8);
                $asm->call('rt_prop_ref_ensure');
                $asm->movToBp(-24, X64::RAX);
                $asm->jmp('__aot_prd_done');
                $asm->label('__aot_prd_try_' . $id . '_' . ($pi + 1));
                $pi++;
            }
            $asm->jmp('__aot_prd_done');
        }
        $asm->label('__aot_prd_done');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // __aot_prop_bind_ref_dyn(RCX=object, RDX=name, R8=borrowed source)
        // -> borrowed TYPE_REF box for the named declared property, or 0.
        $asm->label('__aot_prop_bind_ref_dyn');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-40, X64::R8);
        $asm->zero(X64::RAX);
        $asm->movToBp(-24, X64::RAX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('__aot_pbrd_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('__aot_pbrd_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->jne('__aot_pbrd_done');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->movToBp(-32, X64::R10);
        foreach ($byId as $id => $className) {
            $next = '__aot_pbrd_next_' . $id;
            $asm->cmpImm(X64::R10, Value::encodeInt($id));
            $asm->jne($next);
            $asm->jmp('__aot_pbrd_class_' . $id);
            $asm->label($next);
        }
        $asm->jmp('__aot_pbrd_done');
        foreach ($byId as $id => $className) {
            $asm->label('__aot_pbrd_class_' . $id);
            $pi = 0;
            foreach (($this->classes[$className]['propIndex'] ?? []) as $pname => $slot) {
                $lbl = $this->data->addCString($pname, '__aot_pbrds_' . $id . '_' . $pi);
                $asm->movRFromBp(X64::RCX, -16);
                $asm->leaRip(X64::RDX, $lbl);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_str_eq_cstr');
                $asm->addImm(X64::RSP, 32);
                $asm->testRR(X64::RAX, X64::RAX);
                $asm->je('__aot_pbrd_try_' . $id . '_' . ($pi + 1));
                $asm->movRFromBp(X64::R10, -8);
                $asm->lea(X64::RCX, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8);
                $asm->movRFromBp(X64::RDX, -40);
                $asm->call('rt_prop_bind_ref');
                $asm->movToBp(-24, X64::RAX);
                $asm->jmp('__aot_pbrd_done');
                $asm->label('__aot_pbrd_try_' . $id . '_' . ($pi + 1));
                $pi++;
            }
            $asm->jmp('__aot_pbrd_done');
        }
        $asm->label('__aot_pbrd_done');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // __aot_prop_append_dyn(RCX=object, RDX=name string, R8=rhs)
        // -> new string for a dynamically named declared property, updating
        // the slot (or its reference-box payload) via rt_prop_append2.
        $asm->label('__aot_prop_append_dyn');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-24, X64::R8);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movToBp(-32, X64::RAX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('__aot_pad_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('__aot_pad_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->jne('__aot_pad_done');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->movToBp(-40, X64::R10);
        foreach ($byId as $id => $className) {
            $next = '__aot_pad_next_' . $id;
            $asm->cmpImm(X64::R10, Value::encodeInt($id));
            $asm->jne($next);
            $asm->jmp('__aot_pad_class_' . $id);
            $asm->label($next);
        }
        $asm->jmp('__aot_pad_done');
        foreach ($byId as $id => $className) {
            $asm->label('__aot_pad_class_' . $id);
            $pi = 0;
            foreach (($this->classes[$className]['propIndex'] ?? []) as $pname => $slot) {
                $lbl = $this->data->addCString($pname, '__aot_pads_' . $id . '_' . $pi);
                $asm->movRFromBp(X64::RCX, -16);
                $asm->leaRip(X64::RDX, $lbl);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_str_eq_cstr');
                $asm->addImm(X64::RSP, 32);
                $asm->testRR(X64::RAX, X64::RAX);
                $asm->je('__aot_pad_try_' . $id . '_' . ($pi + 1));
                if (!empty($this->classes[$className]['readonlyProps'][$pname])) {
                    $this->emitThrowMessage("Cannot modify readonly property {$className}::\${$pname}");
                    $asm->jmp('__aot_pad_done');
                }
                $asm->movRFromBp(X64::R10, -8);
                $asm->lea(X64::RCX, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8);
                $asm->movRFromBp(X64::RDX, -24);
                $asm->call('rt_prop_append2');
                $asm->movToBp(-32, X64::RAX);
                $asm->jmp('__aot_pad_done');
                $asm->label('__aot_pad_try_' . $id . '_' . ($pi + 1));
                $pi++;
            }
            $asm->jmp('__aot_pad_done');
        }
        $asm->label('__aot_pad_done');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // __aot_prop_isset_dyn(RCX=tagged object, RDX=tagged property-name string)
        // Runtime isset() dispatch for receivers whose class is unknown while
        // compiling. Missing declared properties use __isset when available.
        $asm->label('__aot_prop_isset_dyn');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movToBp(-24, X64::RAX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('__aot_pi_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('__aot_pi_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->jne('__aot_pi_done');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        foreach ($byId as $id => $className) {
            $next = '__aot_pi_next_' . $id;
            $asm->cmpImm(X64::R10, Value::encodeInt($id));
            $asm->jne($next);
            $asm->jmp('__aot_pi_class_' . $id);
            $asm->label($next);
        }
        $asm->jmp('__aot_pi_done');
        foreach ($byId as $id => $className) {
            $asm->label('__aot_pi_class_' . $id);
            $props = $this->classes[$className]['propIndex'] ?? [];
            $pi = 0;
            foreach ($props as $pname => $slot) {
                $lbl = $this->data->addCString($pname, '__aot_pis_' . $id . '_' . $pi);
                $asm->movRFromBp(X64::RCX, -16);
                $asm->leaRip(X64::RDX, $lbl);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_str_eq_cstr');
                $asm->addImm(X64::RSP, 32);
                $asm->testRR(X64::RAX, X64::RAX);
                $asm->je('__aot_pi_try_' . $id . '_' . ($pi + 1));
                $hookGet = $this->classes[$className]['hooks'][$pname]['get'] ?? null;
                if ($hookGet !== null && isset($this->methodSlots[strtolower($hookGet)])) {
                    // isset() on a hooked property observes the getter's
                    // value, not the backing slot. Keep dynamic-name access
                    // consistent with the statically resolved property path.
                    $asm->movRFromBp(X64::R10, -8);
                    $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
                    $asm->movImm(X64::R10, $this->methodSlots[strtolower($hookGet)]);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movRR(X64::R11, X64::RAX);
                    $asm->movRFromBp(X64::RCX, -8);
                    $asm->subImm(X64::RSP, 32);
                    $asm->callReg(X64::R11);
                    $asm->addImm(X64::RSP, 32);
                } else {
                    $asm->movRFromBp(X64::R10, -8);
                    $asm->movRFromMem32(X64::RCX, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8);
                    $asm->call('rt_prop_read');
                }
                $asm->cmpImm(X64::RAX, Value::NULL_);
                $asm->je('__aot_pi_done');
                $asm->cmpImm(X64::RAX, Value::UNDEF_);
                $asm->je('__aot_pi_done');
                $asm->movImm(X64::RAX, Value::TRUE_);
                $asm->movToBp(-24, X64::RAX);
                $asm->jmp('__aot_pi_done');
                $asm->label('__aot_pi_try_' . $id . '_' . ($pi + 1));
                $pi++;
            }
            if ($this->hasMethod($className, '__isset')
                && isset($this->methodSlots['__isset'])) {
                $asm->movRFromBp(X64::R10, -8);
                $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
                $asm->movImm(X64::R10, $this->methodSlots['__isset']);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_dispatch');
                $asm->addImm(X64::RSP, 32);
                $asm->movRR(X64::R11, X64::RAX);
                $asm->movRFromBp(X64::RCX, -8);
                $asm->movRFromBp(X64::RDX, -16);
                $asm->subImm(X64::RSP, 32);
                $asm->callReg(X64::R11);
                $asm->addImm(X64::RSP, 32);
                $asm->movRR(X64::RCX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_to_bool');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp(-24, X64::RAX);
            }
            $asm->jmp('__aot_pi_done');
        }
        $asm->label('__aot_pi_done');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('__aot_prop_set_dyn');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);            // object
        $asm->movToBp(-16, X64::RDX);           // name string
        $asm->movToBp(-24, X64::R8);            // value (return value)
        $asm->movToBp(-32, X64::R9);            // 1 when caller shared the incoming value
        // This helper owns one incoming RHS owner (retained by the caller or
        // transferred from a COW writeback). Every path must either publish it
        // into a declared slot or consume it before returning/throwing.
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('__aot_ps_drop_value');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('__aot_ps_drop_value');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->jne('__aot_ps_drop_value');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET); // tagged class id
        foreach ($byId as $id => $className) {
            $next = '__aot_ps_next_' . $id;
            $asm->cmpImm(X64::R10, Value::encodeInt($id));
            $asm->jne($next);
            $asm->jmp('__aot_ps_class_' . $id);
            $asm->label($next);
        }
        $asm->jmp('__aot_ps_drop_value');
        foreach ($byId as $id => $className) {
            $asm->label('__aot_ps_class_' . $id);
            $props = $this->classes[$className]['propIndex'] ?? [];
            $pi = 0;
            foreach ($props as $pname => $slot) {
                $lbl = $this->data->addCString($pname, '__aot_pss_' . $id . '_' . $pi);
                $asm->movRFromBp(X64::RCX, -16);      // name string
                $asm->leaRip(X64::RDX, $lbl);         // C literal
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_str_eq_cstr');
                $asm->addImm(X64::RSP, 32);
                $asm->testRR(X64::RAX, X64::RAX);
                $asm->je('__aot_ps_try_' . $id . '_' . ($pi + 1));
                $hookSet = $this->classes[$className]['hooks'][$pname]['set'] ?? null;
                if ($hookSet !== null && isset($this->methodSlots[strtolower($hookSet)])) {
                    $skipHook = '__aot_ps_nohook_' . $id . '_' . $pi;
                    // Ordinary assignments must enter the declared setter.
                    // Raw COW writeback (R9=0) transfers an already-detached
                    // backing value and deliberately bypasses the hook.
                    $asm->movRFromBp(X64::R10, -32);
                    $asm->testRR(X64::R10, X64::R10);
                    $asm->je($skipHook);
                    $asm->movRFromBp(X64::R10, -8);
                    $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
                    $asm->movImm(X64::R10, $this->methodSlots[strtolower($hookSet)]);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movToBp(-40, X64::RAX); // preserve dispatched setter across rt_try_push
                    $hookException = '__aot_ps_hook_exception_' . $id . '_' . $pi;
                    $asm->leaRip(X64::RCX, $hookException);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_try_push');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movRFromBp(X64::R11, -40);
                    $asm->movRFromBp(X64::RCX, -8);
                    $asm->movRFromBp(X64::RDX, -24);
                    $asm->subImm(X64::RSP, 32);
                    $asm->callReg(X64::R11);
                    $asm->addImm(X64::RSP, 32);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_try_pop');
                    $asm->addImm(X64::RSP, 32);
                    // The setter parameter has its own frame owner; consume
                    // the helper's independent incoming owner after the call.
                    $asm->movRFromBp(X64::RCX, -24);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_release');
                    $asm->addImm(X64::RSP, 32);
                    $asm->jmp('__aot_ps_done');
                    $asm->label($hookException);
                    $asm->movRFromBp(X64::RCX, -24);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_release');
                    $asm->addImm(X64::RSP, 32);
                    $asm->leaRip(X64::R10, '__aot_exc');
                    $asm->movRFromMem0(X64::RCX, X64::R10);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_throw');
                    $asm->addImm(X64::RSP, 32);
                    $asm->int3();
                    $asm->label($skipHook);
                }
                // Nested writes through a value-returning getter are forbidden by PHP.
                $hasPropertyHook = !empty($this->classes[$className]['hooks'][$pname]);
                $hookGetByRef = $this->classes[$className]['hooks'][$pname]['getByRef'] ?? false;
                if ($hasPropertyHook && !$hookGetByRef) {
                    $rawAllowed = '__aot_ps_raw_allowed_' . $id . '_' . $pi;
                    $asm->movRFromBp(X64::R10, -32);
                    $asm->testRR(X64::R10, X64::R10);
                    $asm->jne($rawAllowed);
                    $message = 'Indirect modification of ' . $className . ' property is not allowed';
                    $msg = $this->data->addCString($message, '__aot_ps_indirect_' . $id . '_' . $pi);
                    $asm->leaRip(X64::RCX, $msg);
                    $asm->movImm(X64::RDX, strlen($message));
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_new_string');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movToBp(-40, X64::RAX);
                    $asm->movRFromBp(X64::RCX, -24);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_release');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movRFromBp(X64::RCX, -40);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_throw');
                    $asm->addImm(X64::RSP, 32);
                    $asm->label($rawAllowed);
                }
                $releaseOld = '__aot_ps_release_' . $id . '_' . $pi;
                $asm->movRFromBp(X64::R10, -8);       // object
                $asm->lea(X64::RCX, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8);
                $asm->movRFromBp(X64::RDX, -24);      // replacement value
                $asm->movImm(X64::R8, 1);
                $asm->movRFromMem0(X64::R11, X64::RCX);
                $asm->cmpRR(X64::R11, X64::RDX);
                $asm->jne($releaseOld);
                // A regular assignment shared its borrowed RHS before this
                // call, so even an identical pointer must drop the old owner.
                // A raw COW write transfers ownership and must keep it.
                $asm->movRFromBp(X64::R10, -32);
                $asm->testRR(X64::R10, X64::R10);
                $asm->jne($releaseOld);
                $asm->zero(X64::R8);
                $asm->label($releaseOld);
                $asm->call('rt_prop_store');
                $asm->jmp('__aot_ps_done');
                $asm->label('__aot_ps_try_' . $id . '_' . ($pi + 1));
                $pi++;
            }
            // If the name did not match a declared slot, preserve PHP's
            // magic-property behavior for receivers whose class was only
            // known at runtime. UNDEF is the compiler's unset sentinel:
            // route it to __unset; ordinary writes route to __set.
            $magicUnset = $this->hasMethod($className, '__unset')
                ? ($this->methodSlots['__unset'] ?? null) : null;
            $magicSet = $this->hasMethod($className, '__set')
                ? ($this->methodSlots['__set'] ?? null) : null;
            if ($magicUnset !== null || $magicSet !== null) {
                $asm->label('__aot_ps_magic_' . $id);
                $asm->movRFromBp(X64::R10, -24);
                $asm->cmpImm(X64::R10, Value::UNDEF_);
                if ($magicUnset !== null) {
                    $asm->jne('__aot_ps_magic_set_' . $id);
                    $asm->movRFromBp(X64::R10, -8);
                    $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
                    $asm->movImm(X64::R10, $magicUnset);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movRR(X64::R11, X64::RAX);
                    $asm->movRFromBp(X64::RCX, -8);
                    $asm->movRFromBp(X64::RDX, -16);
                    $asm->subImm(X64::RSP, 32);
                    $asm->callReg(X64::R11);
                    $asm->addImm(X64::RSP, 32);
                    $asm->jmp('__aot_ps_done');
                } else {
                    // Without __unset, an UNDEF write must remain a no-op;
                    // __set is only for ordinary dynamic-property assignment.
                    $asm->je('__aot_ps_drop_value');
                }
                $asm->label('__aot_ps_magic_set_' . $id);
                if ($magicSet !== null) {
                    $asm->movRFromBp(X64::R10, -8);
                    $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
                    $asm->movImm(X64::R10, $magicSet);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movToBp(-40, X64::RAX); // preserve dispatched __set across rt_try_push
                    $magicException = '__aot_ps_magic_exception_' . $id;
                    $asm->leaRip(X64::RCX, $magicException);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_try_push');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movRFromBp(X64::R11, -40);
                    $asm->movRFromBp(X64::RCX, -8);
                    $asm->movRFromBp(X64::RDX, -16);
                    $asm->movRFromBp(X64::R8, -24);
                    $asm->subImm(X64::RSP, 32);
                    $asm->callReg(X64::R11);
                    $asm->addImm(X64::RSP, 32);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_try_pop');
                    $asm->addImm(X64::RSP, 32);
                    // __set's parameter binding retained its own owner.
                    $asm->movRFromBp(X64::RCX, -24);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_release');
                    $asm->addImm(X64::RSP, 32);
                    $asm->jmp('__aot_ps_done');
                    $asm->label($magicException);
                    $asm->movRFromBp(X64::RCX, -24);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_release');
                    $asm->addImm(X64::RSP, 32);
                    $asm->leaRip(X64::R10, '__aot_exc');
                    $asm->movRFromMem0(X64::RCX, X64::R10);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_throw');
                    $asm->addImm(X64::RSP, 32);
                    $asm->int3();
                }
            }
            $asm->jmp('__aot_ps_drop_value');
        }
        // Missing-property writes without __set discard their incoming owner.
        $asm->label('__aot_ps_drop_value');
        $asm->movRFromBp(X64::RCX, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->label('__aot_ps_done');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // Declaration collection (classes, inheritance, functions)
    // ---------------------------------------------------------------------
    /** @var array<string,int> class name => runtime class id */
    private $classIds = [];
    /** @var int next class id */
    private $nextClassId = 1;

    private function collectDeclarations(array $ast): void
    {
        // Traits and interfaces must be known before classes expand them.
        foreach ($ast as $node) {
            if ($node instanceof Stmt\Trait_) {
                $traitName = $node->name->toString();
                $direct = [];
                foreach ($node->stmts as $tst) {
                    if ($tst instanceof Stmt\TraitUse) {
                        foreach ($tst->traits as $tn2) {
                            $tn3 = $tn2 instanceof Node\Name ? $tn2->toString() : (string)$tn2;
                            if (!in_array($tn3, $direct, true)) $direct[] = $tn3;
                        }
                    }
                }
                $this->directTraits[$traitName] = $direct;
                foreach ($node->stmts as $traitSt) {
                    if ($traitSt instanceof Node) {
                        $traitSt->setAttribute('aot_trait', $traitName);
                    }
                }
                $this->rawTraits[$traitName] = $node->stmts;
            } elseif ($node instanceof Stmt\Interface_) {
                $this->collectInterface($node);
            }
        }
        foreach ($ast as $node) {
            if ($node instanceof Stmt\Function_) {
                $lower = strtolower($node->name->toString());
                $this->userFunctionNames[] = $node->name->toString();
                $this->functions[$lower] = 'uf_' . $node->name->toString();
                $this->functionParamCounts[$lower] = count($node->params);
                $this->functionParams[$lower] = $this->paramNames($node->params);
                $this->functionVariadic[$lower] = $this->hasVariadic($node->params);
                $this->functionParamByRef[$lower] = $this->paramByRefFlags($node->params);
                $this->functionReturnsByRef[$lower] = !empty($node->byRef);
                $this->functionParamTypes[$lower] = $this->paramTypes($node->params);
                $this->functionGenerators[$lower] = $this->containsYield($node->stmts);
                if (!$this->functionGenerators[$lower]) {
                    $this->functionGeneratorClosures[$lower] = $this->returnsGeneratorClosure($node->stmts);
                }
            }
            if ($node instanceof Stmt\Class_) {
                $this->collectClass($node);
            }
            if ($node instanceof Stmt\Enum_) {
                $this->collectEnum($node);
            }
            if ($node instanceof Stmt\Const_) {
                foreach ($node->consts as $item) {
                    $cname = $item->name->toString();
                    if (isset($this->globalConsts[$cname])) continue;
                    $label = '__aot_const_' . ($this->anonCounter++);
                    $this->globalConsts[$cname] = $label;
                    $this->globalConstDefaults[$label] = $item->value;
                    $this->data->add(str_repeat("\0", 8), $label);
                }
            }
        }
        // Assign a unique runtime class id (tagged int) to each declared class.
        // Sort by name so host and native compilers agree even when include
        // traversal registers equivalent declarations in a different order.
        ksort($this->rawClasses);
        foreach ($this->rawClasses as $name => $raw) {
            $this->classIds[$name] = Value::encodeInt($this->nextClassId++);
        }
        foreach ($this->rawClasses as $name => $raw) {
            $this->resolveClass($name, []);
        }
        // Interfaces: flatten parent interfaces, then validate concrete classes.
        foreach ($this->rawInterfaces as $iname => $raw) {
            $this->interfaces[$iname] = $this->resolveInterface($iname, []);
        }
        // Implicit enum interfaces exist as instanceof targets as well.
        $hasEnum = false;
        foreach ($this->rawClasses as $raw) {
            if (!empty($raw['enum'])) { $hasEnum = true; break; }
        }
        if ($hasEnum) {
            foreach (['UnitEnum', 'BackedEnum'] as $iname) {
                if (!isset($this->interfaces[$iname])) {
                    $this->interfaces[$iname] = ['methods' => [], 'parents' => [], 'consts' => []];
                }
            }
        }
        foreach ($this->classes as $cname => $info) {
            if (!empty($info['abstract'])) continue;
            $required = [];
            foreach ($info['interfaces'] ?? [] as $iname) {
                foreach ($this->interfaces[$iname]['methods'] ?? [] as $m => $_) {
                    $required[$m] = $iname;
                }
            }
            foreach ($info['methods'] as $m => $meta) {
                if (!empty($meta['abstract'])) {
                    $required[$m] = $cname;
                }
            }
            foreach ($required as $m => $source) {
                if (!isset($info['methods'][$m]) || !empty($info['methods'][$m]['abstract'])) {
                    throw new \RuntimeException(
                        "Class {$cname} must implement method {$m}() required by {$source}"
                    );
                }
            }
        }
        // Build interface descendant sets for instanceof.
        // Avoid by-ref foreach on an object property: the native runtime does
        // not write back through `foreach ($this->prop as &$v)`, which left
        // every interface's descendantIds empty and made `instanceof I`
        // constant-fold to false (breaking stage2's `$n instanceof Node`).
        foreach ($this->interfaces as $iname => $ignored) {
            $ids = [];
            foreach ($this->classes as $cname => $info) {
                if (in_array($iname, $info['interfaces'] ?? [], true)) {
                    $ids[] = $info['classId'];
                }
            }
            foreach ($this->enumInterfaces[$iname] ?? [] as $cname) {
                if (isset($this->classes[$cname])) $ids[] = $this->classes[$cname]['classId'];
            }
            $this->interfaces[$iname]['descendantIds'] = array_values(array_unique($ids));
        }
        // Assign a stable vtable slot to every distinct method name.
        $this->methodSlots = [];
        foreach ($this->classes as $info) {
            foreach ($info['methods'] as $mname => $meta) {
                if (!isset($this->methodSlots[$mname])) {
                    $this->methodSlots[$mname] = count($this->methodSlots);
                }
            }
        }
        // For instanceof: descendants of T = {T} ∪ {X : T in X.ancestors}.
        foreach ($this->classes as $tName => $tInfo) {
            $descIds = [$tInfo['classId']];
            foreach ($this->classes as $xName => $xInfo) {
                if ($xName === $tName) continue;
                if (in_array($tName, $xInfo['ancestors'], true)) {
                    $descIds[] = $xInfo['classId'];
                }
            }
            $this->classes[$tName]['descendantIds'] = array_values(array_unique($descIds));
        }
    }

    /**
     * Mark static methods whose body contains `new static`. emitStaticCall uses
     * this to decide whether to stash the called class id for late static
     * binding, avoiding clobbering by unrelated nested static calls.
     */
    private function scanMethodsNeedingLsb(): void
    {
        foreach ($this->classes as $info) {
            foreach ($info['methods'] as $mname => $meta) {
                if (empty($meta['static'])) continue;
                $label = $meta['label'] ?? null;
                if ($label === null) continue;
                if ($this->bodyHasNewStatic($meta['stmts'] ?? [])) {
                    $this->methodsNeedingLsb[$label] = true;
                }
            }
        }
    }

    /** Recursively detect `new static` in a statement/expr tree. */
    private function bodyHasNewStatic($node): bool
    {
        if (is_array($node)) {
            foreach ($node as $item) {
                if ($this->bodyHasNewStatic($item)) return true;
            }
            return false;
        }
        if ($node instanceof Expr\New_ && $node->class instanceof Node\Name
            && strtolower($node->class->toString()) === 'static') {
            return true;
        }
        if (!($node instanceof Node)) return false;
        foreach ($this->subNodeNames($node) as $name) {
            $v = $node->$name;
            if ($this->bodyHasNewStatic($v)) return true;
        }
        return false;
    }

    /** Extract a class-like name from a type node (unwrapping nullable). */
    private function typeToClass(?Node $type, ?string $owner = null): ?string
    {
        if ($type instanceof Node\NullableType) $type = $type->type;
        if ($type instanceof Node\Name) {
            $n = $type->toString();
            $lower = strtolower($n);
            $builtin = ['int', 'float', 'string', 'bool', 'array', 'object', 'callable',
                        'iterable', 'mixed', 'void', 'null', 'false', 'true', 'never',
                        'self', 'static', 'parent'];
            if (!in_array($lower, $builtin, true)) return $n;
            if (($lower === 'self' || $lower === 'static')) {
                if ($this->currentClass !== null) return $this->currentClass;
                if ($owner !== null) return $owner;
            }
            if ($lower === 'parent' && $owner !== null && isset($this->rawClasses[$owner]['parent'])) {
                return $this->rawClasses[$owner]['parent'];
            }
        }
        return null;
    }

    /** Expand a trait `use` statement into pseudo-members for the using class. */
    private function expandTraitUse(Stmt\TraitUse $use, array $seen): array
    {
        $excluded = [];
        $aliases = [];
        foreach ($use->adaptations as $ad) {
            if ($ad instanceof Stmt\TraitUseAdaptation\Precedence) {
                $m = strtolower($ad->method->toString());
                foreach ($ad->insteadof as $other) {
                    $excluded[$other->toString()][$m] = true;
                }
            } elseif ($ad instanceof Stmt\TraitUseAdaptation\Alias) {
                $aliases[] = [
                    'trait' => $ad->trait !== null ? $ad->trait->toString() : null,
                    'method' => strtolower($ad->method->toString()),
                    'name' => $ad->newName !== null ? $ad->newName->toString() : null,
                    'modifier' => $ad->newModifier,
                ];
            }
        }
        $out = [];
        $traitStmts = [];
        foreach ($use->traits as $tname) {
            $tn = $tname->toString();
            if (isset($seen[$tn]) || !isset($this->rawTraits[$tn])) continue;
            $childSeen = $seen;
            $childSeen[$tn] = true;
            $stmts = $this->expandTraitStmts($this->rawTraits[$tn], $childSeen);
            $traitStmts[$tn] = $stmts;
            foreach ($stmts as $st) {
                if ($st instanceof Stmt\ClassMethod) {
                    $m = strtolower($st->name->toString());
                    if (isset($excluded[$tn][$m])) continue;
                }
                $out[] = $st;
            }
        }
        foreach ($aliases as $alias) {
            $candidates = $alias['trait'] !== null
                ? [$alias['trait']]
                : array_map(fn($x) => $x->toString(), $use->traits);
            $matches = [];
            foreach ($candidates as $cand) {
                foreach ($traitStmts[$cand] ?? [] as $st) {
                    if ($st instanceof Stmt\ClassMethod
                        && strtolower($st->name->toString()) === $alias['method']) {
                        $matches[] = $st;
                    }
                }
            }
            // An unqualified adaptation is only unambiguous when exactly one
            // imported trait contributes the named method.
            if (count($matches) !== 1) continue;
            $found = $matches[0];
            if ($alias['name'] === null) {
                // "method as protected" changes the imported method itself.
                foreach ($out as $idx => $member) {
                    if ($member instanceof Stmt\ClassMethod
                        && strtolower($member->name->toString()) === $alias['method']
                        && ($alias['trait'] === null
                            || $member->getAttribute('aot_trait') === $alias['trait'])) {
                        if ($alias['modifier'] !== null) {
                            $member->flags &= ~(Stmt\Class_::MODIFIER_PUBLIC
                                | Stmt\Class_::MODIFIER_PROTECTED
                                | Stmt\Class_::MODIFIER_PRIVATE);
                            $member->flags |= $alias['modifier'];
                        }
                        $out[$idx] = $member;
                    }
                }
                continue;
            }
            $copy = clone $found;
            $copy->name = new Node\Identifier($alias['name']);
            if ($alias['modifier'] !== null) {
                $copy->flags &= ~(Stmt\Class_::MODIFIER_PUBLIC
                    | Stmt\Class_::MODIFIER_PROTECTED
                    | Stmt\Class_::MODIFIER_PRIVATE);
                $copy->flags |= $alias['modifier'];
            }
            $out[] = $copy;
        }
        return $out;
    }

    /** Flatten nested trait `use` statements inside a trait body. */
    private function expandTraitStmts(array $stmts, array $seen): array
    {
        $out = [];
        foreach ($stmts as $st) {
            if ($st instanceof Stmt\TraitUse) {
                foreach ($this->expandTraitUse($st, $seen) as $x) $out[] = $x;
            } else {
                $out[] = $st;
            }
        }
        return $out;
    }

    /** True when the parameter list ends with a `...$rest` parameter. */
    private function hasVariadic(array $params): bool
    {
        foreach ($params as $p) {
            if (!empty($p->variadic)) return true;
        }
        return false;
    }

    /**
     * True when a routine body contains `yield` / `yield from` outside any
     * nested closure, arrow function or class declaration. Such routines are
     * compiled as generators: an entry wrapper builds the Generator object
     * and the real body runs later on the generator's own stack.
     */
    /** True when every return expression is a generator closure literal. */
    private function returnsGeneratorClosure(array $stmts): bool
    {
        $found = 0;
        $bad = false;
        $stack = [];
        foreach ($stmts as $n) if ($n instanceof Node) $stack[] = $n;
        while (!empty($stack)) {
            $n = array_pop($stack);
            if (!($n instanceof Node)) continue;
            if ($n instanceof Stmt\Function_ || $n instanceof Stmt\ClassLike
                || $n instanceof Expr\Closure || $n instanceof Expr\ArrowFunction) {
                continue;
            }
            if ($n instanceof Stmt\Return_) {
                if ($n->expr instanceof Expr\Closure && $this->containsYield($n->expr->stmts)) {
                    $found++;
                } else {
                    $bad = true;
                }
                continue;
            }
            foreach ($this->subNodeNames($n) as $sub) {
                $v = $n->$sub;
                if ($v instanceof Node) $stack[] = $v;
                elseif (is_array($v)) {
                    foreach ($v as $item) if ($item instanceof Node) $stack[] = $item;
                }
            }
        }
        return $found > 0 && !$bad;
    }

    private function containsYield(array $nodes): bool
    {
        // Native arrays are value objects but assignment aliases them here:
        // copy into a fresh array before popping, or the caller's body is
        // destroyed during traversal.
        $stack = [];
        foreach ($nodes as $sn) $stack[] = $sn;
        while (!empty($stack)) {
            $n = array_pop($stack);
            if (!($n instanceof Node)) continue;
            if ($n instanceof Expr\Yield_ || $n instanceof Expr\YieldFrom) return true;
            if ($n instanceof Expr\Closure || $n instanceof Expr\ArrowFunction
                || $n instanceof Stmt\Function_ || $n instanceof Stmt\ClassLike) {
                continue;
            }
            foreach ($this->subNodeNames($n) as $sub) {
                $v = $n->$sub;
                if ($v instanceof Node) {
                    $stack[] = $v;
                } elseif (is_array($v)) {
                    foreach ($v as $item) {
                        if ($item instanceof Node) $stack[] = $item;
                    }
                }
            }
        }
        return false;
    }

    /** @return string[] parameter variable names in declaration order */
    private function paramNames(array $params): array
    {
        $out = [];
        foreach ($params as $p) {
            if ($p->var instanceof Expr\Variable && is_string($p->var->name)) {
                $out[] = $p->var->name;
            }
        }
        return $out;
    }

    /** @return array<int,Node|null> parameter index => declared type */
    private function paramTypes(array $params): array
    {
        $out = [];
        foreach ($params as $i => $param) {
            $out[$i] = $param->type instanceof Node ? $param->type : null;
        }
        return $out;
    }

    /** @return array<int|string,bool> parameter by-reference flags. */
    private function paramByRefFlags(array $params): array
    {
        $out = [];
        foreach ($params as $i => $p) {
            if (empty($p->byRef)) continue;
            if (!empty($p->variadic)) {
                // Every argument at or after the variadic parameter is passed
                // as its original reference box, not as a dereferenced value.
                $out['variadic_from'] = $i;
            } else {
                $out[$i] = true;
            }
        }
        return $out;
    }

    /** Union a method's by-ref parameter flags into a candidate mask. */
    private function mergeParamByRefFlags(array &$union, array $params): void
    {
        foreach ($this->paramByRefFlags($params) as $idx => $flag) {
            if ($idx === 'variadic_from') {
                $from = (int) $flag;
                if (!isset($union['variadic_from']) || $from < $union['variadic_from']) {
                    $union['variadic_from'] = $from;
                }
            } elseif ($flag) {
                $union[$idx] = true;
            }
        }
    }

    /**
     * Conservative by-reference parameter mask for a method name across all
     * known classes. Used when the concrete receiver class (or dynamic method
     * name) is only known at run time; cached because the same method name
     * appears at many call sites.
     *
     * @return array<int|string,bool|int>
     */
    private function methodByRefUnion(string $mname): array
    {
        $mname = strtolower($mname);
        if (!isset($this->methodByRefCache[$mname])) {
            $union = [];
            foreach ($this->classes as $info) {
                if (isset($info['methods'][$mname])) {
                    $this->mergeParamByRefFlags($union, $info['methods'][$mname]['params'] ?? []);
                }
            }
            $this->methodByRefCache[$mname] = $union;
        }
        return $this->methodByRefCache[$mname];
    }

    /** Whether positional argument index $pos may target a by-ref parameter. */
    private function argMayBeByRef(array $flags, int $pos): bool
    {
        if (!empty($flags[$pos])) return true;
        return isset($flags['variadic_from']) && $pos >= (int) $flags['variadic_from'];
    }

    /** Box by-reference parameters after defaults so writes go through the box. */
    private function boxByRefParams(array $params, Scope $scope): void
    {
        $asm = $this->asm;
        foreach ($params as $param) {
            if (empty($param->byRef) || !empty($param->variadic)) continue;
            if (!($param->var instanceof Expr\Variable) || !is_string($param->var->name)) continue;
            $name = $param->var->name;
            $slot = $scope->slot($name);
            // The slot already owns one reference: an incoming box pointer
            // stays shared as-is, while a raw value transfers its owner into a
            // fresh box (no extra share, so cleanup counts stay exact).
            $asm->movRFromBp(X64::RCX, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_box_ensure');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($slot, X64::RAX);
            $scope->markBoxed($name);
        }
    }

    /**
     * Turn PHP 8.4 property hook declarations into hidden instance methods
     * (__aot_get_<prop> / __aot_set_<prop>) plus a hook descriptor map.
     *
     * @param Node\PropertyHook[] $hookNodes
     * @return array{0: array<string,array>, 1: array<string,string>}
     */
    private function buildPropertyHooks(string $className, string $propName, array $hookNodes): array
    {
        $methods = [];
        $hooks = [];
        foreach ($hookNodes as $hook) {
            if (!($hook instanceof Node\PropertyHook)) continue;
            $kind = strtolower($hook->name->toString());
            if ($kind !== 'get' && $kind !== 'set') continue;
            $mname = '__aot_' . $kind . '_' . strtolower($propName);
            $params = [];
            if ($kind === 'set') {
                if (!empty($hook->params)) {
                    $params = $hook->params;
                } else {
                    $params = [new Node\Param(new Expr\Variable('value'))];
                }
            }
            if ($hook->body instanceof Expr) {
                if ($kind === 'get') {
                    $stmts = [new Stmt\Return_($hook->body)];
                } else {
                    // `set => expr` implicitly stores into the backing property.
                    $stmts = [new Stmt\Expression(new Expr\Assign(
                        new Expr\PropertyFetch(new Expr\Variable('this'), new Node\Identifier($propName)),
                        $hook->body
                    ))];
                }
            } elseif (is_array($hook->body)) {
                $stmts = $hook->body;
            } else {
                $stmts = [];
            }
            $methods[$mname] = [
                'label'      => 'cm_' . $className . '_' . $mname,
                'params'     => $params,
                'stmts'      => $stmts,
                'static'     => false,
                'variadic'   => false,
                'abstract'   => false,
                'owner'      => $className,
                'returnType' => null,
                'hook'       => ['kind' => $kind, 'prop' => $propName],
            ];
            $hooks[$kind] = $mname;
            if ($kind === 'get') {
                // A property hook is writable through nested array offsets only
                // when its getter explicitly returns by reference.
                $hooks['getByRef'] = !empty($hook->byRef);
            }
        }
        return [$methods, $hooks];
    }

    private function collectClass(Stmt\Class_ $node): void
    {
        $name = $node->name->toString();
        $parent = $node->extends ? $node->extends->toString() : null;
        $isAbstract = ($node->flags & Stmt\Class_::MODIFIER_ABSTRACT) !== 0;
        $isReadonlyClass = $node->isReadonly();
        $implements = [];
        foreach ($node->implements as $iface) {
            $implements[] = $iface->toString();
        }
        $props = [];
        $propDefaults = [];
        $propTypes = [];
        $propVisibility = [];
        $propOwners = [];
        $readonlyProps = [];
        $hooks = [];
        $staticProps = [];
        $staticPropTypes = [];
        $methods = [];
        $consts = [];
        $traitPropertyDefs = [];

        // Flatten trait members first so this class's own declarations win.
        $members = [];
        foreach ($node->stmts as $member) {
            if ($member instanceof Stmt\TraitUse) {
                foreach ($this->expandTraitUse($member, []) as $expanded) {
                    $members[] = $expanded;
                }
            } else {
                $members[] = $member;
            }
        }
        foreach ($members as $member) {
            if ($member instanceof Stmt\Property) {
                $traitOrigin = $member->getAttribute('aot_trait');
                $ptype = $this->typeToClass($member->type, $name);
                foreach ($member->props as $item) {
                    $pname = $item->name->toString();
                    if ($traitOrigin !== null) {
                        $definition = serialize([
                            $member->type,
                            $item->default,
                            $member->flags,
                        ]);
                        if (isset($traitPropertyDefs[$pname])
                            && $traitPropertyDefs[$pname]['definition'] !== $definition) {
                            throw new \RuntimeException(
                                "Trait property conflict for " . $name . "::$" . $pname
                                . " between " . $traitPropertyDefs[$pname]['trait'] . " and " . $traitOrigin
                            );
                        }
                        $traitPropertyDefs[$pname] = [
                            'definition' => $definition,
                            'trait' => $traitOrigin,
                        ];
                    }
                    if ($member->isStatic()) {
                        // Static properties live in a per-declaring-class global
                        // slot, shared by subclasses unless redeclared.
                        $label = '__aot_static_' . $name . '_' . $pname;
                        $staticProps[$pname] = [
                            'label'      => $label,
                            'default'    => $item->default,
                            'owner'      => $name,
                            'visibility' => $member->isPrivate() ? 'private' : ($member->isProtected() ? 'protected' : 'public'),
                        ];
                        if (!array_key_exists($label, $this->staticPropDefaults)) {
                            $this->staticPropDefaults[$label] = $item->default;
                            $this->data->add(str_repeat("\0", 8), $label);
                        }
                        if ($ptype !== null) $staticPropTypes[$pname] = $ptype;
                        continue;
                    }
                    if (!in_array($pname, $props, true)) $props[] = $pname;
                    $propVisibility[$pname] = $member->isPrivate() ? 'private' : ($member->isProtected() ? 'protected' : 'public');
                    $propOwners[$pname] = $name;
                    if ($ptype !== null) $propTypes[$pname] = $ptype;
                    if ($item->default !== null) {
                        $propDefaults[$pname] = $item->default;
                    }
                    if ($isReadonlyClass || $member->isReadonly()) {
                        $readonlyProps[$pname] = true;
                    }
                    if (!empty($member->hooks)) {
                        [$hookMethods, $hookMap] = $this->buildPropertyHooks($name, $pname, $member->hooks);
                        foreach ($hookMethods as $hm => $hmeta) $methods[$hm] = $hmeta;
                        $hooks[$pname] = $hookMap;
                    }
                }
            } elseif ($member instanceof Stmt\ClassMethod) {
                $mname = strtolower($member->name->toString());
                $promotedAssigns = [];
                foreach ($member->params as $param) {
                    if ($param->flags !== 0 && $param->var instanceof Expr\Variable && is_string($param->var->name)) {
                        $pname = $param->var->name;
                        if (!in_array($pname, $props, true)) $props[] = $pname;
                        $propVisibility[$pname] = ($param->flags & \PhpParser\Modifiers::PRIVATE) !== 0
                            ? 'private'
                            : ((($param->flags & \PhpParser\Modifiers::PROTECTED) !== 0) ? 'protected' : 'public');
                        $propOwners[$pname] = $name;
                        $ptype = $this->typeToClass($param->type, $name);
                        if ($ptype !== null) $propTypes[$pname] = $ptype;
                        if ($isReadonlyClass || ($param->flags & \PhpParser\Modifiers::READONLY) !== 0) {
                            $readonlyProps[$pname] = true;
                        }
                        if (!empty($param->hooks)) {
                            [$hookMethods, $hookMap] = $this->buildPropertyHooks($name, $pname, $param->hooks);
                            foreach ($hookMethods as $hm => $hmeta) $methods[$hm] = $hmeta;
                            $hooks[$pname] = $hookMap;
                        }
                        // Constructor property promotion: assign the parameter
                        // to $this->prop at the start of the constructor.
                        $promotedAssigns[] = new Stmt\Expression(new Expr\Assign(
                            new Expr\PropertyFetch(new Expr\Variable('this'), new Node\Identifier($pname)),
                            new Expr\Variable($pname)
                        ));
                    }
                }
                if (!empty($promotedAssigns)) {
                    $member->stmts = array_merge($promotedAssigns, $member->stmts);
                }
                $methods[$mname] = [
                    'label'      => 'cm_' . $name . '_' . $mname,
                    'name'       => $member->name->toString(),
                    'params'     => $member->params,
                    'stmts'      => $member->stmts,
                    'static'     => $member->isStatic(),
                    'visibility' => $member->isPrivate() ? 'private' : ($member->isProtected() ? 'protected' : 'public'),
                    'final'      => ($member->flags & Stmt\Class_::MODIFIER_FINAL) !== 0,
                    'variadic'   => $this->hasVariadic($member->params),
                    'abstract'   => ($member->flags & Stmt\Class_::MODIFIER_ABSTRACT) !== 0,
                    'owner'      => $name,
                    'trait'      => $member->getAttribute('aot_trait'),
                    'returnType' => $this->typeToClass($member->returnType, $name),
                    'byRef'      => !empty($member->byRef),
                    'generator'  => $this->containsYield($member->stmts ?? []),
                ];
            } elseif ($member instanceof Stmt\ClassConst) {
                foreach ($member->consts as $c) {
                    $consts[$c->name->toString()] = $c->value;
                }
            }
        }

        $directTraits = [];
        foreach ($node->stmts as $cst) {
            if ($cst instanceof Stmt\TraitUse) {
                foreach ($cst->traits as $tn2) {
                    $tn3 = $tn2 instanceof Node\Name ? $tn2->toString() : (string)$tn2;
                    if (!in_array($tn3, $directTraits, true)) $directTraits[] = $tn3;
                }
            }
        }
        $this->directTraits[$name] = $directTraits;
        $this->rawClasses[$name] = [
            'parent'       => $parent,
            'abstract'     => $isAbstract,
            'final'        => ($node->flags & Stmt\Class_::MODIFIER_FINAL) !== 0,
            'implements'   => $implements,
            'props'        => $props,
            'propDefaults' => $propDefaults,
            'propTypes'    => $propTypes,
            'propVisibility' => $propVisibility,
            'propOwners'   => $propOwners,
            'readonlyProps' => $readonlyProps,
            'hooks'        => $hooks,
            'staticProps'  => $staticProps,
            'staticPropTypes' => $staticPropTypes,
            'methods'      => $methods,
            'consts'       => $consts,
        ];
    }

    /** Evaluate a constant enum backing value (int or string literal). */
    private function evalEnumConst(Node $expr): array
    {
        if ($expr instanceof Scalar\Int_) {
            return ['type' => 'int', 'value' => $expr->value];
        }
        if ($expr instanceof Scalar\String_) {
            return ['type' => 'string', 'value' => $expr->value];
        }
        if ($expr instanceof Expr\UnaryMinus
            && ($expr->expr instanceof Scalar\Int_)) {
            return ['type' => 'int', 'value' => -$expr->expr->value];
        }
        throw new \RuntimeException('Unsupported enum case value expression');
    }

    private function collectEnum(Stmt\Enum_ $node): void
    {
        $name = $node->name->toString();
        $backed = $node->scalarType !== null;
        $scalarType = $backed ? strtolower($node->scalarType->toString()) : null;
        $enumImplements = [];
        foreach ($node->implements as $iface) {
            $enumImplements[] = $iface->toString();
        }
        $props = ['name'];
        if ($backed) $props[] = 'value';
        $cases = [];
        $methods = [];
        $consts = [];

        foreach ($node->stmts as $member) {
            if ($member instanceof Stmt\EnumCase) {
                $cname = $member->name->toString();
                if ($backed && $member->expr !== null) {
                    $cases[$cname] = $this->evalEnumConst($member->expr);
                } else {
                    $cases[$cname] = null;
                }
            } elseif ($member instanceof Stmt\ClassMethod) {
                $mname = strtolower($member->name->toString());
                $methods[$mname] = [
                    'label'      => 'cm_' . $name . '_' . $mname,
                    'name'       => $member->name->toString(),
                    'params'     => $member->params,
                    'stmts'      => $member->stmts,
                    'static'     => $member->isStatic(),
                    'variadic'   => $this->hasVariadic($member->params),
                    'abstract'   => false,
                    'owner'      => $name,
                    'returnType' => $this->typeToClass($member->returnType, $name),
                    'byRef'      => !empty($member->byRef),
                    'generator'  => $this->containsYield($member->stmts ?? []),
                ];
            } elseif ($member instanceof Stmt\ClassConst) {
                foreach ($member->consts as $c) {
                    $consts[$c->name->toString()] = $c->value;
                }
            }
        }

        foreach ($cases as $cname => $val) {
            $label = '__aot_enum_' . $name . '_' . $cname;
            $this->enumCaseGlobals[$name][$cname] = $label;
            $this->data->add(str_repeat("\0", 8), $label);
        }

        $this->rawClasses[$name] = [
            'parent'       => null,
            'abstract'     => false,
            'implements'   => [],
            'enum'         => true,
            'backed'       => $backed,
            'scalarType'   => $scalarType,
            'cases'        => $cases,
            'interfaces'   => array_values(array_unique(array_merge(
                $enumImplements,
                $backed ? ['UnitEnum', 'BackedEnum'] : ['UnitEnum']
            ))),
            'props'        => $props,
            'propDefaults' => [],
            'propTypes'    => [],
            'methods'      => $methods,
            'consts'       => $consts,
        ];
    }

    private function collectInterface(Stmt\Interface_ $node): void
    {
        $name = $node->name->toString();
        $parents = [];
        foreach ($node->extends as $p) $parents[] = $p->toString();
        $methods = [];
        $consts = [];
        foreach ($node->stmts as $m) {
            if ($m instanceof Stmt\ClassMethod) {
                $methods[strtolower($m->name->toString())] = true;
            } elseif ($m instanceof Stmt\ClassConst) {
                foreach ($m->consts as $c) {
                    $consts[$c->name->toString()] = $c->value;
                }
            }
        }
        $this->rawInterfaces[$name] = ['parents' => $parents, 'methods' => $methods, 'consts' => $consts];
    }

    private function resolveInterface(string $name, array $seen): array
    {
        if (isset($this->interfaces[$name])) return $this->interfaces[$name];
        if (in_array($name, $seen, true) || !isset($this->rawInterfaces[$name])) {
            return ['methods' => [], 'parents' => [], 'consts' => []];
        }
        $seen[] = $name;
        $raw = $this->rawInterfaces[$name];
        $methods = $raw['methods'];
        $consts = [];
        $parents = $raw['parents'];
        foreach ($raw['parents'] as $p) {
            $sub = $this->resolveInterface($p, $seen);
            foreach ($sub['methods'] as $m => $_) $methods[$m] = true;
            foreach ($sub['consts'] ?? [] as $c => $v) {
                if (array_key_exists($c, $consts) && serialize($consts[$c]) !== serialize($v)) {
                    throw new \RuntimeException(
                        "Interface constant conflict for {$name}::{$c} inherited from {$p}"
                    );
                }
                $consts[$c] = $v;
            }
            foreach ($sub['parents'] as $pp) $parents[] = $pp;
        }
        foreach ($raw['consts'] ?? [] as $c => $v) $consts[$c] = $v;
        return ['methods' => $methods, 'parents' => array_values(array_unique($parents)), 'consts' => $consts];
    }

    /** Interface name plus all transitively extended interfaces. */
    private function interfaceClosure(string $name): array
    {
        if (!isset($this->rawInterfaces[$name])) return [];
        $out = [$name];
        $stack = [];
        foreach ($this->rawInterfaces[$name]['parents'] as $pn) $stack[] = $pn;
        while (!empty($stack)) {
            $p = array_pop($stack);
            if (in_array($p, $out, true)) continue;
            $out[] = $p;
            foreach ($this->rawInterfaces[$p]['parents'] ?? [] as $pp) $stack[] = $pp;
        }
        return $out;
    }

    /** Resolve a class with flattened properties/methods/constants. */
    private function resolveClass(string $name, array $seen): array
    {
        if (isset($this->classes[$name])) {
            return $this->classes[$name];
        }
        if (in_array($name, $seen, true) || !isset($this->rawClasses[$name])) {
            return ['props' => [], 'propIndex' => [], 'propDefaults' => [],
                    'propTypes' => [], 'propVisibility' => [], 'propOwners' => [],
                    'readonlyProps' => [], 'hooks' => [],
                    'staticProps' => [], 'staticPropTypes' => [],
                    'methods' => [], 'consts' => [],
                    'abstract' => false, 'interfaces' => [], 'enum' => false];
        }
        $seen[] = $name;
        $raw = $this->rawClasses[$name];

        $props = [];
        $propDefaults = [];
        $propTypes = [];
        $propVisibility = [];
        $propOwners = [];
        $readonlyProps = [];
        $hooks = [];
        $staticProps = [];
        $staticPropTypes = [];
        $methods = [];
        $consts = [];
        $interfaces = $raw['interfaces'] ?? [];
        $abstract = !empty($raw['abstract']);

        if ($raw['parent'] !== null) {
            $parent = $this->resolveClass($raw['parent'], $seen);
            if (!empty($parent['final'])) {
                throw new \RuntimeException("Class {$name} may not extend final class {$raw['parent']}");
            }
            $props = $parent['props'];
            $propDefaults = $parent['propDefaults'];
            $propTypes = $parent['propTypes'] ?? [];
            $propVisibility = $parent['propVisibility'] ?? [];
            $propOwners = $parent['propOwners'] ?? [];
            $readonlyProps = $parent['readonlyProps'] ?? [];
            $hooks = $parent['hooks'] ?? [];
            $staticProps = $parent['staticProps'] ?? [];
            $staticPropTypes = $parent['staticPropTypes'] ?? [];
            $methods = $parent['methods'];
            $consts = $parent['consts'];
            $interfaces = $parent['interfaces'] ?? [];
        }
        foreach ($raw['implements'] ?? [] as $iface) {
            foreach ($this->interfaceClosure($iface) as $iname) {
                if (!in_array($iname, $interfaces, true)) $interfaces[] = $iname;
            }
        }
        // Interface constants are visible through implementing classes and
        // subclasses (class's own constants override them below).
        foreach ($interfaces as $iname) {
            $idesc = $this->interfaces[$iname] ?? $this->resolveInterface($iname, []);
            foreach ($idesc['consts'] ?? [] as $c => $v) {
                if (!array_key_exists($c, $consts)) $consts[$c] = $v;
            }
        }

        foreach ($raw['props'] as $p) {
            if (!in_array($p, $props, true)) $props[] = $p;
            // Redeclaring a property without hooks replaces inherited hooks.
            if (!isset($raw['hooks'][$p])) unset($hooks[$p]);
        }
        foreach ($raw['hooks'] ?? [] as $p => $h) {
            $hooks[$p] = $h;
        }
        foreach ($raw['readonlyProps'] ?? [] as $p => $_) {
            $readonlyProps[$p] = true;
        }
        foreach ($raw['propDefaults'] as $p => $d) {
            $propDefaults[$p] = $d;
        }
        foreach ($raw['propTypes'] as $p => $t) {
            $propTypes[$p] = $t;
        }
        foreach ($raw['propVisibility'] ?? [] as $p => $visibility) {
            $propVisibility[$p] = $visibility;
        }
        foreach ($raw['propOwners'] ?? [] as $p => $owner) {
            $propOwners[$p] = $owner;
        }
        foreach ($raw['staticProps'] ?? [] as $p => $meta) {
            $staticProps[$p] = $meta;
        }
        foreach ($raw['staticPropTypes'] ?? [] as $p => $t) {
            $staticPropTypes[$p] = $t;
        }
        foreach ($raw['methods'] as $m => $meta) {
            if (isset($methods[$m]) && !empty($methods[$m]['final'])) {
                throw new \RuntimeException(
                    "Method {$raw['parent']}::{$m}() is final and cannot be overridden by {$name}"
                );
            }
            $methods[$m] = $meta; // child overrides a non-final parent method
        }
        foreach ($raw['consts'] as $c => $v) {
            $consts[$c] = $v;
        }

        // PHP 8: any class declaring __toString implicitly implements Stringable.
        if (isset($methods['__tostring']) && isset($this->rawInterfaces['Stringable'])
            && !in_array('Stringable', $interfaces, true)) {
            $interfaces[] = 'Stringable';
        }

        $index = [];
        foreach ($props as $i => $p) $index[$p] = $i;

        // Ancestor class names (self + all parents) for instanceof checks.
        $ancestors = [$name];
        if ($raw['parent'] !== null) {
            $parentAnc = $this->classes[$raw['parent']]['ancestors'] ?? [];
            $ancestors = array_merge($ancestors, $parentAnc);
        }

        $this->classes[$name] = [
            'props'        => $props,
            'propIndex'    => $index,
            'propDefaults' => $propDefaults,
            'propTypes'    => $propTypes,
            'propVisibility' => $propVisibility,
            'propOwners'   => $propOwners,
            'readonlyProps' => $readonlyProps,
            'hooks'        => $hooks,
            'staticProps'  => $staticProps,
            'staticPropTypes' => $staticPropTypes,
            'methods'      => $methods,
            'consts'       => $consts,
            'ancestors'    => $ancestors,
            'abstract'     => $abstract,
            'final'        => !empty($raw['final']),
            'interfaces'   => $interfaces,
            'enum'         => !empty($raw['enum']),
            'backed'       => !empty($raw['backed']),
            'cases'        => $raw['cases'] ?? [],
            'classId'      => $this->classIds[$name] ?? Value::encodeInt(0),
        ];
        return $this->classes[$name];
    }

    private function emitEntryPoint(): void
    {
        $asm = $this->asm;
        $asm->label('_start');
        // Windows enters with RSP % 16 == 8 (return address convention); the
        // Linux kernel enters with RSP % 16 == 0 (argc at [rsp]). One extra
        // 8-byte slot normalises the Linux stack to the same pre-call state.
        if ($this->target === 'elf') {
            $asm->subImm(X64::RSP, 8);
            // Linux passes argc at [rsp] and argv at [rsp+8]; after the two
            // sub's above, argc = [rsp+48], argv = [rsp+56]. Save both into
            // globals for rt_cmdline/argv().
            $asm->subImm(X64::RSP, 40);
            $asm->movRFromRsp32(X64::RAX, 48);             // argc
            $asm->leaRip(X64::R10, '__aot_argc');
            $asm->movMem0FromR(X64::R10, X64::RAX);
            $asm->movRR(X64::RAX, X64::RSP);
            $asm->addImm(X64::RAX, 56);                     // &argv[0]
            $asm->leaRip(X64::R10, '__aot_argv');
            $asm->movMem0FromR(X64::R10, X64::RAX);
            $asm->movRFromRsp32(X64::RAX, 48);              // argc
            $asm->addImm(X64::RAX, 1);
            $asm->shlImm(X64::RAX, 3);
            $asm->movRR(X64::R10, X64::RAX);
            $asm->movRR(X64::RAX, X64::RSP);
            $asm->addImm(X64::RAX, 56);                     // &argv[0]
            $asm->addRR(X64::RAX, X64::R10);                // envp = argv + (argc+1)*8
            $asm->leaRip(X64::R11, '__aot_envp');
            $asm->movMem0FromR(X64::R11, X64::RAX);
        } else {
            $asm->subImm(X64::RSP, 40);
        }
        if (!empty($this->enumCaseGlobals)) $asm->call('__aot_enum_init');
        if (!empty($this->staticPropDefaults) || !empty($this->globalConstDefaults)
            || !empty($this->staticLocalDefaults)) $asm->call('__aot_static_init');
        $asm->call('module_main');
        $this->emitShutdownReleases();
        $asm->push(X64::RAX);
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_ob_flush_all');
        $asm->addImm(X64::RSP, 40);
        $asm->pop(X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->call('rt_exit_code');
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->call('rt_os_exit');
        $asm->ret();
    }

    /**
     * Release persistent module storage (static locals and class static
     * properties) at normal module shutdown. Labels are cleared
     * before releasing so a destructor touching one cannot observe or release
     * the stale pointer twice. RAX (module_main's return value) is preserved.
     */
    private function emitShutdownReleases(): void
    {
        $userLabels = [];
        foreach ($this->staticLocalDefaults as $label => $_) $userLabels[$label] = true;
        foreach ($this->staticPropDefaults as $label => $_) $userLabels[$label] = true;
        // Declared/runtime constants and enum singletons stay alive while
        // user roots are destroyed, then their containers are marked live for
        // the cycle sweep so cycle destructors can still read them.
        $rootLabels = [];
        foreach ($this->globalConstDefaults as $label => $_) $rootLabels[$label] = true;
        foreach ($this->defineConsts as $label) $rootLabels[$label] = true;
        foreach ($this->enumCaseGlobals as $cases) {
            foreach ($cases as $label) $rootLabels[$label] = true;
        }
        $asm = $this->asm;
        $excLabel = $this->scope->label('shutdown_exc');
        $afterSweepLabel = $this->scope->label('shutdown_after_sweep');
        $finishLabel = $this->scope->label('shutdown_finish');
        $returnLabel = $this->scope->label('shutdown_return');
        // 256-byte frame: 96-byte stack-local handler at [rsp+0], saved
        // destructor exception at [rsp+96], handler-popped flag at [rsp+104],
        // and the module return value preserved at [rsp+224].
        $asm->subImm(X64::RSP, 256);
        $asm->movToRsp32(224, X64::RAX);
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movToRsp32(96, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToRsp32(104, X64::R10);
        $asm->leaRip(X64::RCX, $excLabel);
        $asm->lea(X64::RDX, X64::RSP, 0);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_push_local');
        $asm->addImm(X64::RSP, 32);
        // Reclaim detached or abandoned worker OS resources before releasing
        // any user root: a cooperative worker may still hold references to
        // globals, and shutting down while its stack is mapped would leak it.
        $asm->call('rt_thread_reap_all');
        $asm->leaRip(X64::R10, '__aot_shutdown');
        $asm->movImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $releaseLabel = function (string $label) use ($asm): void {
            $asm->leaRip(X64::R10, $label);
            $asm->movRR(X64::RCX, X64::R10);       // &root slot
            $asm->lea(X64::RDX, X64::RSP, 96);     // &saved destructor exception
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release_slot_guard');
            $asm->addImm(X64::RSP, 32);
        };
        foreach (array_keys($userLabels) as $label) $releaseLabel($label);
        foreach (array_keys($rootLabels) as $label) {
            $asm->leaRip(X64::R10, $label);
            $asm->movRFromMem0(X64::RCX, X64::R10);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_gc_mark');
            $asm->addImm(X64::RSP, 32);
        }
        // All user roots are gone: sweep containers left alive only by
        // reference cycles (or resurrected during shutdown destruction).
        $asm->call('rt_gc_sweep');
        $asm->label($afterSweepLabel);
        foreach (array_keys($rootLabels) as $label) $releaseLabel($label);
        $asm->movRFromRsp32(X64::R10, 104);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne($finishLabel);
        $asm->lea(X64::RCX, X64::RSP, 0);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_pop_local');
        $asm->addImm(X64::RSP, 32);
        $asm->label($finishLabel);
        $asm->movRFromRsp32(X64::R10, 96);
        $asm->cmpImm(X64::R10, Value::NULL_);
        $asm->je($returnLabel);
        $asm->lea(X64::RCX, X64::RSP, 96);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label($excLabel);
        $asm->lea(X64::RCX, X64::RSP, 96);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_save_exc');
        $asm->addImm(X64::RSP, 32);
        // rt_throw consumed the local handler; reinstall it before releasing
        // the remaining constant/enum roots.
        $asm->leaRip(X64::RCX, $excLabel);
        $asm->lea(X64::RDX, X64::RSP, 0);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_push_local');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp($afterSweepLabel);
        $asm->label($returnLabel);
        $asm->movRFromRsp32(X64::RAX, 224);
        $asm->addImm(X64::RSP, 256);
    }

    // ---------------------------------------------------------------------
    // Generic routine emission (functions, methods, closures)
    // ---------------------------------------------------------------------

    /**
     * Emit a routine body. Caller places prologue arguments in registers.
     * $argRegs gives the register for each user parameter index; $thisSlot, if
     * given, receives RCX (the object/closure pointer) before params are saved.
     */
    private function emitRoutine(
        string $label,
        string $prefix,
        array $params,
        array $stmts,
        array $argRegs,
        ?string $thisSlot = null,
        ?string $thisClass = null,
        bool $isGenerator = false,
        bool $returnsRef = false,
        bool $generatorByRef = false
    ): void {
        $tc = $this->traceCb;
        if ($tc !== null) $tc('R0');
        $asm = $this->asm;
        $scope = new Scope($prefix);
        $oldScope = $this->scope;
        $this->scope = $scope;
        $oldGenBody = $this->inGeneratorBody;
        $this->inGeneratorBody = $isGenerator;
        $oldReturnsRef = $this->currentReturnsByRef;
        $this->currentReturnsByRef = $returnsRef;
        $oldGenByRef = $this->currentGeneratorByRef;
        $this->currentGeneratorByRef = $isGenerator && $generatorByRef;
        foreach ($params as $param) {
            $scope->declare($param->var->name);
            $scope->markAssigned($param->var->name);
            // Simple class type hints help static property dispatch.
            $paramType = $param->type;
            if ($paramType instanceof Node\NullableType) $paramType = $paramType->type;
            if ($paramType instanceof Node\Name) {
                $scope->setType($param->var->name, $paramType->toString());
            }
        }
        if ($thisSlot !== null) {
            $scope->declare($thisSlot);
            if ($thisClass !== null) $scope->setType($thisSlot, $thisClass);
        }
        $this->collectStaticLocals($stmts ?? [], $scope, $prefix);
        $this->applyGlobalScopeAliases($scope, $stmts ?? []);
        if ($tc !== null) $tc('R1');

        $retLabel = $scope->label('epilogue');
        $fallLabel = $scope->label('fallthrough');
        $oldReturn = $this->currentReturnLabel;
        $this->currentReturnLabel = $retLabel;
        $oldTryDepth = $this->tryDepth;
        $this->tryDepth = 0;
        $oldTrySlotDepth = $this->trySlotDepth;
        $this->trySlotDepth = 0;
        $scanNodes = $stmts ?? [];
        foreach ($params as $param) {
            if ($param->default !== null) $scanNodes[] = $param->default;
        }
        $this->predeclareVariables($scanNodes, $scope);
        if ($tc !== null) $tc('R2');
        $this->reserveTryExceptionSlots($scanNodes, $scope);

        // Reserve managed scratch slots before frame sizing. Each nested
        // finally can suspend one pending return while compiling another.
        $pendingReturnSlots = $this->maxFinallyNesting($scanNodes);
        if ($pendingReturnSlots > 40) {
            throw new \RuntimeException('Nested finally return preservation exceeds the supported scratch-slot depth');
        }
        for ($i = 0; $i < $pendingReturnSlots; $i++) {
            $scope->reserveOwnedScratch(120 + $i);
        }
        if ($tc !== null) $tc('R3');
        $oldPendingReturnDepth = $this->pendingReturnDepth;
        $this->pendingReturnDepth = 0;
        $oldStmtTempDepth = $this->stmtTempDepth;
        $oldTempBaseSlot = $this->currentTempBaseSlot;
        $oldTempMarkDepth = $this->tempMarkDepth;
        $this->stmtTempDepth = 0;
        $this->currentTempBaseSlot = null;
        $this->tempMarkDepth = 0;

        $oldGoto = $this->gotoLabels;
        $this->gotoLabels = [];
        $gcMetaLabel = $scope->label('gcmeta');
        $asm->label($label);
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $frame = $scope->frameSize();
        if ($frame > 0) $asm->subImm(X64::RSP, $frame);
        // PHP undefined variables behave as null; clear local slots so reads
        // never observe stale stack contents.
        foreach ($scope->userSlots() as $slot) {
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->movToBp($slot, X64::RAX);
        }
        foreach ($scope->tempSlotOffsets() as $slot) {
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->movToBp($slot, X64::RAX);
        }
        $asm->zero(X64::R10);
        $asm->movToBp($scope->scratch(Scope::TEMP_WATERMARK_SLOT), X64::R10);

        // Protect parameter binding and the body with a stack-local cleanup boundary.
        $frameExceptionLabel = $scope->label('frame_exception');
        $this->emitFrameHandlerPush($scope, $frameExceptionLabel);
        $this->emitGcFramePush($scope, $gcMetaLabel);
        if ($tc !== null) $tc('R4a');

        if ($thisSlot !== null) {
            $asm->movToBp($scope->slot($thisSlot), X64::RCX);
            // The frame owns its receiver slot independently of the caller.
            $this->emitShareSlot($scope->slot($thisSlot));
        }
        if ($tc !== null) $tc('R4b');
        $this->emitParamBinding($params, $scope, $argRegs);
        if ($tc !== null) $tc('R4c');
        if ($isGenerator) {
            // Parameter slots now own their bound values; release the
            // generator wrapper's temporary argument snapshots.
            $asm->movRR(X64::RCX, X64::R13);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_gen_release_args');
            $asm->addImm(X64::RSP, 32);
        }
        $this->applyParamDefaults($params, $scope);
        if ($tc !== null) $tc('R4d');
        $this->emitTempRestoreZero();
        $this->boxByRefParams($params, $scope);
        if ($tc !== null) $tc('R4e');
        $this->preboxByRefVars($stmts ?? [], $scope);
        if ($tc !== null) $tc('R4f');
        if ($this->currentGeneratorByRef) $this->preboxYieldRefVars($stmts ?? [], $scope);
        if ($tc !== null) $tc('R4g');
        if ($returnsRef) $this->preboxReturnedRefVars($stmts ?? [], $scope);
        if ($tc !== null) $tc('R4h');
        if ($tc !== null) $tc('R4');

        $this->compileStatements($stmts);
        if ($tc !== null) $tc('R5');
        // The frame layout is complete; reuse one ownership-slot snapshot
        // for both cleanup paths and the generator GC metadata table.
        $releaseSlots = $scope->releaseSlots();

        $asm->jmp($fallLabel);
        $asm->label($fallLabel);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label($retLabel);
        if ($tc !== null) $tc('R5a');
        // Remove the frame handler/descriptor, then release this frame's managed slots.
        $this->emitFrameHandlerPop();
        $this->emitGcFramePop($scope);
        $this->emitFrameSlotReleases($scope, $releaseSlots);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        if ($tc !== null) $tc('R5b');

        // rt_throw already popped this handler and restored the live frame.
        $asm->label($frameExceptionLabel);
        $this->emitGcFramePop($scope);
        $this->emitFrameSlotReleases($scope, $releaseSlots);
        // rt_throw takes the pending exception in RCX; reload it because
        // rt_release used RCX while dropping the frame's local owners.
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        if ($tc !== null) $tc('R5c');

        $this->currentReturnLabel = $oldReturn;
        $this->tryDepth = $oldTryDepth;
        $this->trySlotDepth = $oldTrySlotDepth;
        $this->pendingReturnDepth = $oldPendingReturnDepth;
        $this->stmtTempDepth = $oldStmtTempDepth;
        $this->currentTempBaseSlot = $oldTempBaseSlot;
        $this->tempMarkDepth = $oldTempMarkDepth;
        $this->gotoLabels = $oldGoto;
        if ($tc !== null) $tc('R5d');
        $this->emitGcFrameMeta($scope, $gcMetaLabel, $releaseSlots);
        if ($tc !== null) $tc('R6');
        $this->currentReturnsByRef = $oldReturnsRef;
        $this->scope = $oldScope;
        $this->inGeneratorBody = $oldGenBody;
        $this->currentGeneratorByRef = $oldGenByRef;
    }

    /** Maximum lexically nested try/finally depth in a routine AST. */
    private function maxFinallyNesting(array $nodes): int
    {
        $max = 0;
        $stack = [];
        foreach ($nodes as $node) {
            if ($node instanceof Node) $stack[] = [$node, 0];
        }
        while (!empty($stack)) {
            [$node, $depth] = array_pop($stack);
            // Nested routines and classes own independent frames and reserve
            // their pending-return slots when their bodies are emitted.
            if ($node instanceof Stmt\Function_ || $node instanceof Stmt\ClassMethod
                || $node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction
                || $node instanceof Stmt\ClassLike) {
                continue;
            }
            if ($node instanceof Stmt\TryCatch && $node->finally !== null) {
                $depth++;
                if ($depth > $max) $max = $depth;
            }
            foreach ($this->subNodeNames($node) as $name) {
                $value = $node->$name;
                if ($value instanceof Node) {
                    $stack[] = [$value, $depth];
                } elseif (is_array($value)) {
                    foreach ($value as $item) {
                        if ($item instanceof Node) $stack[] = [$item, $depth];
                    }
                }
            }
        }
        return $max;
    }

    /** Link a handler node stored in this frame, without an arena allocation. */
    private function emitFrameHandlerPush(Scope $scope, string $target): void
    {
        $asm = $this->asm;
        $asm->movRR(X64::R10, X64::RBP);
        $asm->addImm(X64::R10, $scope->frameHandlerOffset());
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromMem0(X64::RAX, X64::R11);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_PREV_OFFSET, X64::RAX);
        $asm->leaRip(X64::RAX, $target);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_TARGET_OFFSET, X64::RAX);
        $asm->movRR(X64::RAX, X64::RSP);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RSP_OFFSET, X64::RAX);
        $asm->movRR(X64::RAX, X64::RBP);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RBP_OFFSET, X64::RAX);
        foreach ([
            Value::HANDLER_SAVED_R12_OFFSET => X64::R12,
            Value::HANDLER_SAVED_R13_OFFSET => X64::R13,
            Value::HANDLER_SAVED_R14_OFFSET => X64::R14,
            Value::HANDLER_SAVED_R15_OFFSET => X64::R15,
            Value::HANDLER_SAVED_RBX_OFFSET => X64::RBX,
            Value::HANDLER_SAVED_RSI_OFFSET => X64::RSI,
            Value::HANDLER_SAVED_RDI_OFFSET => X64::RDI,
        ] as $offset => $register) {
            $asm->movMem32FromR(X64::R10, $offset, $register);
        }
        $asm->zero(X64::RAX);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_CLOSE_OFFSET, X64::RAX);
        $asm->movMem0FromR(X64::R11, X64::R10);
    }

    /** Pop the current frame handler while preserving RAX. */
    private function emitFrameHandlerPop(): void
    {
        $asm = $this->asm;
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_try_pop');
        $asm->addImm(X64::RSP, 32);
    }

    /**
     * Link this frame's root descriptor onto the active frame chain. Only
     * generator-stack frames are walked by cycle collection (via the saved
     * chain on a suspended Generator object); ordinary active frames keep
     * their counted slot owners as implicit external roots.
     */
    private function emitGcFramePush(Scope $scope, string $metaLabel): void
    {
        $asm = $this->asm;
        $asm->movRR(X64::R10, X64::RBP);
        $asm->addImm(X64::R10, $scope->frameGcOffset());
        $asm->leaRip(X64::R11, '__aot_gc_frames_head');
        $asm->movRFromMem0(X64::RAX, X64::R11);
        $asm->movMem32FromR(X64::R10, 0, X64::RAX);
        $asm->movRR(X64::RAX, X64::RBP);
        $asm->movMem32FromR(X64::R10, 8, X64::RAX);
        $asm->leaRip(X64::RAX, $metaLabel);
        $asm->movMem32FromR(X64::R10, 16, X64::RAX);
        $asm->movMem0FromR(X64::R11, X64::R10);
    }

    /** Unlink this frame's root descriptor while preserving RAX. */
    private function emitGcFramePop(Scope $scope): void
    {
        $asm = $this->asm;
        $asm->movRR(X64::R10, X64::RBP);
        $asm->addImm(X64::R10, $scope->frameGcOffset());
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->leaRip(X64::R10, '__aot_gc_frames_head');
        $asm->movMem0FromR(X64::R10, X64::R11);
    }

    /** Emit the static qword offset table consumed by generator frame scans. */
    private function emitGcFrameMeta(
        Scope $scope,
        string $metaLabel,
        ?array $releaseSlots = null
    ): void {
        $blob = '';
        $slots = $scope->gcRootSlots($releaseSlots);
        // Appending each packed qword to the full metadata string repeatedly
        // recopies an ever-growing buffer in the self-host runtime. Pack small
        // batches instead; the byte layout and sorted slot order stay identical.
        $slotCount = count($slots);
        for ($i = 0; $i < $slotCount; $i += 256) {
            $chunk = array_slice($slots, $i, 256);
            $blob .= pack('q*', ...$chunk);
        }
        $blob .= pack('q', 0);
        $this->data->add($blob, $metaLabel);
    }

    /** Release non-boxed managed values owned by a compiler frame, in LIFO order. */
    private function emitFrameSlotReleases(Scope $scope, ?array $releaseSlots = null): void
    {
        $asm = $this->asm;
        $this->emitTempCleanupAll();
        $slots = array_reverse($releaseSlots ?? $scope->releaseSlots());
        if (empty($slots)) return;
        $excLabel = $scope->label('frame_rel_exc');
        $finishLabel = $scope->label('frame_rel_finish');
        $returnLabel = $scope->label('frame_rel_return');
        // 48-byte scratch (RAX saved at [rsp+32]), 96-byte stack-local handler
        // at [rsp+48], saved exception at [rsp+144], handler-popped flag at
        // [rsp+152]. The handler is popped on normal completion, or by rt_throw
        // when a destructor throws; either way all remaining slots are cleared
        // and released before the chained exception propagates.
        $asm->subImm(X64::RSP, 224);
        $asm->movToRsp32(32, X64::RAX);
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movToRsp32(144, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToRsp32(152, X64::R10);
        $asm->leaRip(X64::RCX, $excLabel);
        $asm->lea(X64::RDX, X64::RSP, 48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_push_local');
        $asm->addImm(X64::RSP, 32);
        foreach ($slots as $entry) {
            // Boxed slots hold a TYPE_REF box pointer; rt_release drops that
            // box owner (and finalizes its payload at the last alias), while
            // ordinary slots hold a tagged value. Clear before releasing so a
            // destructor exception cannot cause a second release of this slot.
            $asm->lea(X64::RCX, X64::RBP, $entry[0]);
            $asm->lea(X64::RDX, X64::RSP, 144);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release_slot_guard');
            $asm->addImm(X64::RSP, 32);
        }
        $asm->movRFromRsp32(X64::R10, 152);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne($finishLabel);
        $asm->lea(X64::RCX, X64::RSP, 48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_pop_local');
        $asm->addImm(X64::RSP, 32);
        $asm->label($finishLabel);
        $asm->movRFromRsp32(X64::R10, 144);
        $asm->cmpImm(X64::R10, Value::NULL_);
        $asm->je($returnLabel);
        $asm->lea(X64::RCX, X64::RSP, 144);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label($excLabel);
        $asm->lea(X64::RCX, X64::RSP, 144);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_save_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::R10, 1);
        $asm->movToRsp32(152, X64::R10);
        $asm->jmp($finishLabel);
        $asm->label($returnLabel);
        $asm->movRFromRsp32(X64::RAX, 32);
        $asm->addImm(X64::RSP, 224);
    }

    /** Dereference a borrowed raw value in RAX without changing ownership. */
    private function emitBorrowedRefReadRax(): void
    {
        $asm = $this->asm;
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_ref_read');
        $asm->addImm(X64::RSP, 32);
    }

    /**
     * Bind incoming arguments to parameter slots. Ordinary parameters come
     * from their Win64 register or the stack slots after the 32-byte shadow
     * space. A trailing `...$rest` parameter collects all remaining arguments
     * (including missing padding UNDEF sentinels are skipped) into an array.
     */
    private function emitParamBinding(array $params, Scope $scope, array $argRegs): void
    {
        $asm = $this->asm;
        $argRegCount = count($argRegs);
        $varIdx = null;
        foreach ($params as $i => $p) {
            if (!empty($p->variadic)) { $varIdx = $i; break; }
        }

        // Stash register-borne variadic args before any runtime call clobbers them.
        if ($varIdx !== null) {
            for ($i = $varIdx; $i < $argRegCount; $i++) {
                $asm->movToBp($scope->scratch(110 + ($i - $varIdx)), $argRegs[$i]);
            }
        }

        foreach ($params as $i => $param) {
            if (!empty($param->variadic)) continue;
            $slot = $scope->slot($param->var->name);
            if (!empty($param->byRef)) {
                if ($i < $argRegCount) {
                    $asm->movToBp($slot, $argRegs[$i]);
                } else {
                    // Beyond-register args live after the 32-byte shadow space.
                    $asm->movRFromBp(X64::R10, 48 + ($i - $argRegCount) * 8);
                    $asm->movToBp($slot, X64::R10);
                }
            } else {
                // By-value parameters copy the referenced value when an
                // unpacked argument array carried a TYPE_REF box. Passing the
                // raw box into an unboxed slot would corrupt arithmetic and
                // leak the box owner on reassignment.
                if ($i < $argRegCount) {
                    $asm->movRR(X64::RAX, $argRegs[$i]);
                } else {
                    $asm->movRFromBp(X64::RAX, 48 + ($i - $argRegCount) * 8);
                }
                $this->emitBorrowedRefReadRax();
                $asm->movToBp($slot, X64::RAX);
            }
            // Every parameter slot owns one reference immediately, including
            // by-reference parameters (which may be a passed box pointer). A
            // default expression may throw before the slot is turned into a
            // local box, so frame cleanup must never release an uncounted slot.
            $asm->movRFromBp(X64::RCX, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_share');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($slot, X64::RAX);
        }
        if ($varIdx === null) return;

        $param = $params[$varIdx];
        $arrSlot = $scope->slot($param->var->name);
        $asm->movImm(X64::RCX, Value::encodeInt(0));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($arrSlot, X64::RAX);

        // Register-resident remainder. Once an UNDEF appears there are no
        // more argument values anywhere (later slots are all padding), so
        // the stack scan below is skipped. By-value variadic collection
        // dereferences reference boxes coming from unpacked arrays; a
        // by-reference variadic keeps the box itself so writes propagate.
        $variadicByRef = !empty($param->byRef);
        $done = $scope->label('vararg_done');
        for ($i = $varIdx; $i < $argRegCount; $i++) {
            $saved = $scope->scratch(110 + ($i - $varIdx));
            $asm->movRFromBp(X64::RAX, $saved);
            $asm->cmpImm(X64::RAX, Value::UNDEF_);
            $asm->je($done);
            if (!$variadicByRef) $this->emitBorrowedRefReadRax();
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, $arrSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_append');
            $asm->addImm(X64::RSP, 32);
        }

        // Stack-resident remainder, terminated by the caller's UNDEF padding.
        $startOff = 48 + (max($varIdx, $argRegCount) - $argRegCount) * 8;
        $offSlot = $scope->scratch(114);
        $asm->movImm(X64::RAX, $startOff);
        $asm->movToBp($offSlot, X64::RAX);
        $loop = $scope->label('vararg_loop');
        $asm->label($loop);
        $asm->movRFromBp(X64::R10, $offSlot);
        $asm->movRR(X64::R11, X64::RBP);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movRFromMem0(X64::RAX, X64::R11);
        $asm->cmpImm(X64::RAX, Value::UNDEF_);
        $asm->je($done);
        if (!$variadicByRef) $this->emitBorrowedRefReadRax();
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->movRFromBp(X64::RCX, $arrSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_append');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, $offSlot);
        $asm->addImm(X64::R10, 8);
        $asm->movToBp($offSlot, X64::R10);
        $asm->jmp($loop);
        $asm->label($done);
        // The parameter slot becomes an owner of the variadic array (fresh
        // arrays start at refs=0), so boxing it for by-reference calls and
        // later COW checks observe a normally owned container.
        $this->emitShareSlot($arrSlot);
    }

    /**
     * Resolve omitted arguments (marked with Value::UNDEF_) against the
     * declared parameter defaults. Runs inside the callee so default
     * expressions can see earlier parameters.
     */
    private function applyParamDefaults(array $params, Scope $scope): void
    {
        $asm = $this->asm;
        foreach ($params as $param) {
            if (!empty($param->variadic)) continue;
            $slot = $scope->slot($param->var->name);
            $have = $scope->label('arg_have');
            $asm->movRFromBp(X64::RAX, $slot);
            $asm->cmpImm(X64::RAX, Value::UNDEF_);
            $asm->jne($have);
            if ($param->default !== null) {
                $this->compileExpr($param->default);
                $asm->movToBp($slot, X64::RAX);
            } else {
                $asm->movImm(X64::RAX, Value::NULL_);
                $asm->movToBp($slot, X64::RAX);
            }
            $this->emitShareSlot($slot);
            $asm->label($have);
        }
    }

    private function emitUserFunction(Stmt\Function_ $fn): void
    {
        $lower = strtolower($fn->name->toString());
        $label = $this->functions[$lower];
        $oldFnName = $this->currentFunctionName;
        $oldMethodName = $this->currentMethodName;
        $oldTraitName = $this->currentTraitName;
        $oldClass = $this->currentClass;
        $fq = $fn->name->toString();
        $this->currentFunctionName = $fq;
        $this->currentMethodName = $fq;
        $this->currentTraitName = null;
        $this->currentClass = null;
        if (!empty($this->functionGenerators[$lower])) {
            $bodyLabel = $label . '$body';
            $this->emitGeneratorWrapper(
                $label, $bodyLabel, $fn->params,
                $this->hasVariadic($fn->params), 4,
                'uf_' . $fn->name->toString(),
                !empty($fn->byRef)
            );
            $this->emitRoutine($bodyLabel, 'uf_' . $fn->name->toString(), $fn->params,
                $fn->stmts, [X64::RCX, X64::RDX, X64::R8, X64::R9],
                null, null, true, false, !empty($fn->byRef));
        } else {
            $this->emitRoutine($label, 'uf_' . $fn->name->toString(), $fn->params,
                $fn->stmts, [X64::RCX, X64::RDX, X64::R8, X64::R9],
                null, null, false, !empty($fn->byRef));
        }
        $this->currentFunctionName = $oldFnName;
        $this->currentMethodName = $oldMethodName;
        $this->currentTraitName = $oldTraitName;
        $this->currentClass = $oldClass;
    }

    /**
     * Emit the entry wrapper for a generator function / method / closure.
     *
     * The wrapper has the same calling convention as the real body, captures
     * the four raw incoming argument registers and the stack-resident
     * arguments, allocates a Generator object plus its private stack, builds
     * the initial coroutine context and returns the generator object. The
     * compiled body (emitted under $bodyLabel) runs only when resumed.
     */
    private function emitGeneratorWrapper(
        string $label,
        string $bodyLabel,
        array $params,
        bool $variadic,
        int $regArgCount,
        string $prefix,
        bool $byRef = false
    ): void {
        $asm = $this->asm;
        $scope = new Scope($prefix . '_genwrap');
        $r0 = $scope->scratch(0);
        $r1 = $scope->scratch(1);
        $r2 = $scope->scratch(2);
        $r3 = $scope->scratch(3);
        $obj = $scope->scratch(4);
        if (!isset($this->classes['Generator'])) {
            throw new \RuntimeException('Generator runtime class is missing');
        }
        $classId = $this->classes['Generator']['classId'] ?? Value::encodeInt(0);

        $asm->label($label);
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $frame = $scope->frameSize();
        $asm->subImm(X64::RSP, $frame);

        // Preserve the four incoming raw argument registers.
        $asm->movToBp($r0, X64::RCX);
        $asm->movToBp($r1, X64::RDX);
        $asm->movToBp($r2, X64::R8);
        $asm->movToBp($r3, X64::R9);

        // Allocate the Generator object (all props initialised to tagged null).
        $asm->movImm(X64::RCX, Value::encodeInt(GeneratorRuntime::GEN_PROPS));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_object_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($obj, X64::RAX);

        $asm->movRFromBp(X64::R10, $obj);
        $asm->movImm(X64::R11, $classId);
        $asm->movMem32FromR(X64::R10, Value::OBJECT_CLASS_ID_OFFSET, X64::R11);
        // Mark the object as a generator so the runtime finalizer closes it
        // through the generator lifecycle instead of walking its mixed fields.
        $asm->movByteImm(X64::R10, Value::OBJECT_FLAGS_OFFSET, Value::OBJ_FLAG_GENERATOR);

        // Raw zero fields.
        $zeroProps = [
            GeneratorRuntime::OFF_STATE, GeneratorRuntime::OFF_RSP,
            GeneratorRuntime::OFF_CRSP, GeneratorRuntime::OFF_STACK,
            GeneratorRuntime::OFF_SARGS, GeneratorRuntime::OFF_SARGN,
            GeneratorRuntime::OFF_AUTOKEY, GeneratorRuntime::OFF_ACTION,
            GeneratorRuntime::OFF_HEAD, GeneratorRuntime::OFF_CHEAD,
            GeneratorRuntime::OFF_PRIMED, GeneratorRuntime::OFF_ADV,
            GeneratorRuntime::OFF_BARRIER, GeneratorRuntime::OFF_BUSY,
            GeneratorRuntime::OFF_FHEAD, GeneratorRuntime::OFF_CFHEAD,
        ];
        $asm->movRFromBp(X64::R10, $obj);
        $asm->zero(X64::R11);
        foreach ($zeroProps as $off) {
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
        }
        // Raw by-reference generator flag (set only for `function &` declarations).
        $asm->movRFromBp(X64::R10, $obj);
        $asm->movImm(X64::R11, $byRef ? 1 : 0);
        $asm->movMem32FromR(X64::R10, GeneratorRuntime::OFF_BYREF, X64::R11);

        // Fields initialised to tagged null.
        foreach ([GeneratorRuntime::OFF_CUR, GeneratorRuntime::OFF_KEY,
                  GeneratorRuntime::OFF_RET, GeneratorRuntime::OFF_SENT] as $off) {
            $asm->movRFromBp(X64::R10, $obj);
            $asm->movImm(X64::R11, Value::NULL_);
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
        }

        // Body code address.
        $asm->leaRip(X64::R11, $bodyLabel);
        $asm->movRFromBp(X64::R10, $obj);
        $asm->movMem32FromR(X64::R10, GeneratorRuntime::OFF_BODY, X64::R11);

        // Raw incoming arguments.
        $argOffs = [GeneratorRuntime::OFF_ARG0, GeneratorRuntime::OFF_ARG1,
                    GeneratorRuntime::OFF_ARG2, GeneratorRuntime::OFF_ARG3];
        foreach ([$r0, $r1, $r2, $r3] as $i => $slot) {
            $asm->movRFromBp(X64::R11, $slot);
            $asm->movRFromBp(X64::R10, $obj);
            $asm->movMem32FromR(X64::R10, $argOffs[$i], X64::R11);

            // The generator object must retain by-value arguments from the
            // call until the body is first resumed. Otherwise a caller-side
            // COW write can mutate the only array owner before parameter
            // binding runs in the suspended body.
            $asm->movRR(X64::RCX, X64::R11);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_share');
            $asm->addImm(X64::RSP, 32);
            $asm->movRFromBp(X64::R10, $obj);
            $asm->movMem32FromR(X64::R10, $argOffs[$i], X64::RAX);
        }

        // Private stack. alloc_bump places large blocks in standalone
        // reclaimable allocations so closed/finished generators can release
        // the 256 KiB stack via rt_free_bump.
        $asm->movImm(X64::RCX, GeneratorRuntime::STACK_SIZE);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, $obj);
        $asm->movMem32FromR(X64::R10, GeneratorRuntime::OFF_STACK, X64::RAX);

        // Synthetic initial context on the private stack.
        $asm->movRFromBp(X64::RCX, $obj);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_init_ctx');
        $asm->addImm(X64::RSP, 32);

        // Stack-resident arguments start at [rbp + 48] in this wrapper frame.
        $asm->movRR(X64::RDX, X64::RBP);
        $asm->addImm(X64::RDX, 48);
        if ($variadic) {
            $vIdx = 0;
            foreach ($params as $i => $p) {
                if (!empty($p->variadic)) { $vIdx = $i; break; }
            }
            $asm->movRFromBp(X64::RCX, $obj);
            $asm->movImm(X64::R8, $vIdx);
            $asm->movImm(X64::R9, 4 - $regArgCount);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_gen_capture_variadic');
            $asm->addImm(X64::RSP, 32);
        } else {
            $n = max(0, count($params) - $regArgCount);
            $asm->movRFromBp(X64::RCX, $obj);
            $asm->movImm(X64::R8, $n);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_gen_capture_fixed');
            $asm->addImm(X64::RSP, 32);
        }

        $asm->movRFromBp(X64::RAX, $obj);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private function emitMethod(string $className, string $methodName, array $meta): void
    {
        $this->currentClass = $className;
        $oldHookProp = $this->hookBackingProp;
        if (!empty($meta['hook'])) $this->hookBackingProp = $meta['hook']['prop'];
        $oldFnName = $this->currentFunctionName;
        $oldMethodName = $this->currentMethodName;
        $oldTraitName = $this->currentTraitName;
        $display = $meta['name'] ?? $methodName;
        $trait = $meta['trait'] ?? null;
        $this->currentFunctionName = $display;
        $this->currentMethodName = ($trait !== null ? $trait : $className) . '::' . $display;
        $this->currentTraitName = $trait;
        $isGen = !empty($meta['generator']);
        $label = $meta['label'];
        if ($isGen) {
            $bodyLabel = $label . '$body';
            $variadic = !empty($meta['variadic']);
            $static = !empty($meta['static']);
            $this->emitGeneratorWrapper(
                $label, $bodyLabel, $meta['params'] ?? [], $variadic,
                $static ? 4 : 3, 'cm_' . $className . '_' . $methodName,
                !empty($meta['byRef'])
            );
            $label = $bodyLabel;
        }
        if (!empty($meta['static'])) {
            // Static method: no $this; user args start at RCX.
            $this->emitRoutine($label, 'cm_' . $className . '_' . $methodName,
                $meta['params'], $meta['stmts'] ?? [],
                [X64::RCX, X64::RDX, X64::R8, X64::R9], null, null, $isGen,
                !$isGen && !empty($meta['byRef']), $isGen && !empty($meta['byRef']));
        } else {
            // $this occupies RCX; user args start at RDX.
            $this->emitRoutine($label, 'cm_' . $className . '_' . $methodName,
                $meta['params'], $meta['stmts'] ?? [],
                [X64::RDX, X64::R8, X64::R9], 'this', $className, $isGen,
                !$isGen && !empty($meta['byRef']), $isGen && !empty($meta['byRef']));
        }
        $this->hookBackingProp = $oldHookProp;
        $this->currentFunctionName = $oldFnName;
        $this->currentMethodName = $oldMethodName;
        $this->currentTraitName = $oldTraitName;
        $this->currentClass = null;
    }

    /**
     * Find `static $name = expr;` declarations in a routine body (not crossing
     * into nested closures, which have their own routine scope) and bind each
     * variable to a global data slot initialized during __aot_static_init.
     */
    private function collectStaticLocals(array $stmts, Scope $scope, string $prefix): void
    {
        $safePrefix = preg_replace('/[^A-Za-z0-9_]/', '_', $prefix);
        foreach ($stmts as $st) {
            if ($st instanceof Stmt\Static_) {
                foreach ($st->vars as $sv) {
                    if (!isset($sv->var) || !($sv->var instanceof Expr\Variable)
                        || !is_string($sv->var->name)) continue;
                    $name = $sv->var->name;
                    $label = '__aot_slocal_' . $safePrefix . '_' . $name;
                    if (!isset($this->staticLocalDefaults[$label])) {
                        $this->staticLocalDefaults[$label] = $sv->default ?? null;
                        $this->data->add(str_repeat("\0", 8), $label);
                    }
                    $scope->aliasGlobal($name, $label);
                }
                continue;
            }
            if ($st instanceof Stmt\If_) {
                $this->collectStaticLocals($st->stmts, $scope, $prefix);
                foreach ($st->elseifs as $ei) $this->collectStaticLocals($ei->stmts, $scope, $prefix);
                if ($st->else !== null) $this->collectStaticLocals($st->else->stmts, $scope, $prefix);
            } elseif ($st instanceof Stmt\While_ || $st instanceof Stmt\Do_ || $st instanceof Stmt\For_) {
                $this->collectStaticLocals($st->stmts, $scope, $prefix);
            } elseif ($st instanceof Stmt\Foreach_) {
                $this->collectStaticLocals($st->stmts, $scope, $prefix);
            } elseif ($st instanceof Stmt\Switch_) {
                foreach ($st->cases as $case) $this->collectStaticLocals($case->stmts, $scope, $prefix);
            } elseif ($st instanceof Stmt\TryCatch) {
                $this->collectStaticLocals($st->stmts, $scope, $prefix);
                foreach ($st->catches as $catch) $this->collectStaticLocals($catch->stmts, $scope, $prefix);
                if ($st->finally !== null) $this->collectStaticLocals($st->finally->stmts, $scope, $prefix);
            } elseif ($st instanceof Stmt\Block) {
                $this->collectStaticLocals($st->stmts, $scope, $prefix);
            }
        }
    }

    /** Raw load of a variable's storage word (value, or box pointer if boxed). */
    private function emitLoadVarRawIntoRax(string $name): void
    {
        $label = $this->scope->getGlobalAlias($name);
        if ($label !== null) {
            $this->asm->leaRip(X64::R10, $label);
            $this->asm->movRFromMem0(X64::RAX, X64::R10);
        } else {
            $this->asm->movRFromBp(X64::RAX, $this->scope->slot($name));
        }
    }

    /** Raw store of RAX into a variable's storage word (no boxing deref). */
    private function emitStoreRaxRawToVar(string $name): void
    {
        $this->scope->markAssigned($name);
        $label = $this->scope->getGlobalAlias($name);
        if ($label !== null) {
            $this->asm->leaRip(X64::R10, $label);
            $this->asm->movMem0FromR(X64::R10, X64::RAX);
        } else {
            $this->asm->movToBp($this->scope->slot($name), X64::RAX);
        }
    }

    /** Load a variable (or global-backed static local) into RAX. */
    private function emitLoadVarIntoRax(string $name): void
    {
        $this->emitLoadVarRawIntoRax($name);
        if ($this->scope->isBoxed($name)) {
            // Storage holds a box pointer; the value lives at the reference payload offset.
            $this->asm->movRR(X64::R10, X64::RAX);
            $this->asm->movRFromMem32(X64::RAX, X64::R10, Value::REF_VALUE_OFFSET);
        }
    }

    /**
     * Release the owner held by a variable's storage cell. The cell contains
     * either a tagged value or an untagged TYPE_REF box pointer; rt_release
     * dispatches both, and the last reference-box owner releases its payload.
     */
    private function emitReleaseVarOld(string $name): void
    {
        $asm = $this->asm;
        if (($label = $this->scope->getGlobalAlias($name)) !== null) {
            $asm->leaRip(X64::R10, $label);
            $asm->movRFromMem0(X64::RCX, X64::R10);
        } else {
            $asm->movRFromBp(X64::RCX, $this->scope->slot($name));
        }
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
    }

    /**
     * Release only the payload owned by a boxed variable's reference box,
     * keeping the box itself (and therefore all aliases) alive.
     */
    private function emitReleaseBoxPayload(string $name): void
    {
        $asm = $this->asm;
        if (($label = $this->scope->getGlobalAlias($name)) !== null) {
            $asm->leaRip(X64::R10, $label);
            $asm->movRFromMem0(X64::R10, X64::R10);
        } else {
            $asm->movRFromBp(X64::R10, $this->scope->slot($name));
        }
        $skip = $this->scope->label('rel_box_payload_skip');
        $asm->testRR(X64::R10, X64::R10);
        $asm->je($skip);
        $asm->movRFromMem32(X64::RCX, X64::R10, Value::REF_VALUE_OFFSET);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->label($skip);
    }

    /**
     * Install a TYPE_REF box pointer (in RAX) into variable storage as the
     * slot's owning box. $transfer=true transfers the fresh owner carried by
     * RAX; false treats RAX as borrowed and acquires a new box owner. The
     * slot's previous owner (tagged value or old box pointer) is released
     * unless the stored pointer is identical.
     */
    private function emitStoreBoxPtrToVar(string $name, bool $transfer): void
    {
        $asm = $this->asm;
        $held = $this->allocTemps(1)[0];
        $asm->movToBp($held, X64::RAX);
        if (($label = $this->scope->getGlobalAlias($name)) !== null) {
            $asm->leaRip(X64::R10, $label);
            $asm->movRFromMem0(X64::RCX, X64::R10);
        } else {
            $asm->movRFromBp(X64::RCX, $this->scope->slot($name));
        }
        $same = $this->scope->label('box_store_same');
        $done = $this->scope->label('box_store_done');
        $asm->movRFromBp(X64::R11, $held);
        $asm->cmpRR(X64::RCX, X64::R11);
        $asm->je($same);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        if (!$transfer) {
            $asm->movRFromBp(X64::RCX, $held);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_share');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($held, X64::RAX);
        }
        $asm->movRFromBp(X64::RAX, $held);
        if (($label = $this->scope->getGlobalAlias($name)) !== null) {
            $asm->leaRip(X64::R10, $label);
            $asm->movMem0FromR(X64::R10, X64::RAX);
        } else {
            $asm->movToBp($this->scope->slot($name), X64::RAX);
        }
        $asm->jmp($done);
        $asm->label($same);
        $asm->movRFromBp(X64::RAX, $held);
        $asm->label($done);
        $this->scope->markBoxed($name);
        $this->freeTemps(1);
    }

    private function emitStoreRaxToVar(string $name): void
    {
        $this->scope->markAssigned($name);
        $asm = $this->asm;
        // Compare incoming against the old owner; self-assignment is a no-op
        // (releasing the old owner first could finalize the value prematurely).
        if ($this->scope->isBoxed($name)) {
            if (($label = $this->scope->getGlobalAlias($name)) !== null) {
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromMem0(X64::R10, X64::R10);
            } else {
                $asm->movRFromBp(X64::R10, $this->scope->slot($name));
            }
            $asm->movRFromMem32(X64::RCX, X64::R10, Value::REF_VALUE_OFFSET);
        } elseif (($label = $this->scope->getGlobalAlias($name)) !== null) {
            $asm->leaRip(X64::R10, $label);
            $asm->movRFromMem0(X64::RCX, X64::R10);
        } else {
            $asm->movRFromBp(X64::RCX, $this->scope->slot($name));
        }
        $same = $this->scope->label('var_store_same');
        $done = $this->scope->label('var_store_done');
        $asm->cmpRR(X64::RCX, X64::RAX);
        $asm->je($same);
        // Acquire the new owner BEFORE releasing the old value: the incoming
        // pointer may be borrowed from inside the old container (e.g. $a = $a[0]).
        $this->emitShareRax();
        $asm->subImm(X64::RSP, 48);
        $asm->movToRsp32(32, X64::RAX);
        if ($this->scope->isBoxed($name)) {
            // Updating a boxed variable replaces the box payload; the box
            // itself (and every alias to it) stays alive.
            $this->emitReleaseBoxPayload($name);
        } else {
            $this->emitReleaseVarOld($name);
        }
        $asm->movRFromRsp32(X64::RAX, 32);
        $asm->addImm(X64::RSP, 48);
        if ($this->scope->isBoxed($name)) {
            if (($label = $this->scope->getGlobalAlias($name)) !== null) {
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromMem0(X64::R10, X64::R10);
            } else {
                $asm->movRFromBp(X64::R10, $this->scope->slot($name));
            }
            $asm->movMem32FromR(X64::R10, Value::REF_VALUE_OFFSET, X64::RAX);
            $asm->jmp($done);
        }
        $this->emitStoreRaxRawToVar($name);
        $asm->jmp($done);
        $asm->label($same);
        $asm->label($done);
    }

    /** RAX = rt_share(RAX): register another owner of any heap value. */
    private function emitShareRax(): void
    {
        $asm = $this->asm;
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
    }

    /**
     * Normalize a call result held in RAX before it is adopted as a
     * temporary. Reference-returning routines leave a TYPE_REF box pointer
     * in RAX; value contexts convert it to a caller-owned value with
     * rt_ref_deref. For `$x = &call()` the raw result is instead wrapped in
     * a reference box with rt_box_ensure (an existing box passes through).
     */
    private function emitCallResultPrepare(bool $wantRef): void
    {
        $asm = $this->asm;
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call($wantRef ? 'rt_box_ensure' : 'rt_ref_deref');
        $asm->addImm(X64::RSP, 32);
    }

    /**
     * Adopt the value in RAX into the frame-local temporary-owner stack.
     * The caller transfers an existing owner (fresh allocation or owned call
     * result) to the slot; the runtime watermark selects the stack position so
     * skipped conditional branches never leave stale owner slots behind.
     */
    private function emitTempAdoptRax(): void
    {
        $asm = $this->asm;
        $wmSlot = $this->scope->scratch(Scope::TEMP_WATERMARK_SLOT);
        $baseSlot = $this->scope->scratch(Scope::TEMP_OWNER_BASE);
        $asm->movRFromBp(X64::R10, $wmSlot);      // depth
        $asm->movRR(X64::R11, X64::R10);
        $asm->shlImm(X64::R11, 3);
        $asm->lea(X64::R9, X64::RBP, $baseSlot);
        $asm->subRR(X64::R9, X64::R11);           // &slot[depth]
        $asm->movMem0FromR(X64::R9, X64::RAX);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp($wmSlot, X64::R10);
    }

    /** Save the current runtime temporary-owner watermark into $slot. */
    private function emitTempMarkTo(int $slot): void
    {
        $asm = $this->asm;
        $asm->movRFromBp(X64::R10, $this->scope->scratch(Scope::TEMP_WATERMARK_SLOT));
        $asm->movToBp($slot, X64::R10);
    }

    /**
     * Release temporary owners down to the runtime watermark saved in $slot.
     * Preserves RAX because callers may still hold a borrowed result pointer
     * or an already-protected return value in it.
     */
    private function emitTempRestoreTo(int $slot): void
    {
        $asm = $this->asm;
        $wmSlot = $this->scope->scratch(Scope::TEMP_WATERMARK_SLOT);
        $baseSlot = $this->scope->scratch(Scope::TEMP_OWNER_BASE);

        // Most scalar-only statements have not registered any temporary
        // owners. Avoid the stack save and runtime cleanup call in that case.
        $empty = $this->scope->label('temp_restore_empty');
        $asm->movRFromBp(X64::R10, $slot);        // base watermark
        $asm->movRFromBp(X64::R11, $wmSlot);      // current watermark
        $asm->subRR(X64::R11, X64::R10);          // count
        $asm->testRR(X64::R11, X64::R11);
        $asm->je($empty);

        $asm->subImm(X64::RSP, 64);
        $asm->movToRsp32(32, X64::RAX);
        $asm->movToRsp32(40, X64::R10);
        $asm->movRR(X64::R9, X64::R10);
        $asm->shlImm(X64::R9, 3);
        $asm->lea(X64::RCX, X64::RBP, $baseSlot);
        $asm->subRR(X64::RCX, X64::R9);           // &slot[base]
        $asm->movRR(X64::RDX, X64::R11);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_temp_cleanup');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromRsp32(X64::R10, 40);
        $asm->movToBp($wmSlot, X64::R10);
        $asm->movRFromRsp32(X64::RAX, 32);
        $asm->addImm(X64::RSP, 64);
        $asm->label($empty);
    }

    /** Release every active temporary owner (watermark back to zero). */
    private function emitTempRestoreZero(): void
    {
        $asm = $this->asm;
        $wmSlot = $this->scope->scratch(Scope::TEMP_WATERMARK_SLOT);
        $baseSlot = $this->scope->scratch(Scope::TEMP_OWNER_BASE);
        $asm->subImm(X64::RSP, 48);
        $asm->movToRsp32(32, X64::RAX);
        $asm->lea(X64::RCX, X64::RBP, $baseSlot);
        $asm->movRFromBp(X64::RDX, $wmSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_temp_cleanup');
        $asm->addImm(X64::RSP, 32);
        $asm->zero(X64::R10);
        $asm->movToBp($wmSlot, X64::R10);
        $asm->movRFromRsp32(X64::RAX, 32);
        $asm->addImm(X64::RSP, 48);
    }

    /** Restore temporary owners to the current statement's runtime base. */
    private function emitTempRestoreStatement(): void
    {
        if ($this->currentTempBaseSlot !== null) {
            $this->emitTempRestoreTo($this->currentTempBaseSlot);
        } else {
            $this->emitTempRestoreZero();
        }
    }

    /** Capture a temporary-owner mark for an expression-level scope. */
    private function emitTempMark(): int
    {
        if ($this->tempMarkDepth >= Scope::TEMP_MARK_SLOTS) {
            throw new \RuntimeException('temporary mark depth exceeds reserved frame slots');
        }
        $slot = $this->scope->scratch(Scope::TEMP_MARK_BASE + $this->tempMarkDepth);
        $this->tempMarkDepth++;
        $this->emitTempMarkTo($slot);
        return $slot;
    }

    /** Restore to a mark created by emitTempMark() and release its slot index. */
    private function emitTempRestoreMark(int $slot): void
    {
        $this->emitTempRestoreTo($slot);
        $this->tempMarkDepth--;
    }

    /**
     * Release every active frame temporary owner using the runtime watermark.
     * Used by frame epilogue/exception cleanup; preserves RAX.
     */
    private function emitTempCleanupAll(): void
    {
        $this->emitTempRestoreZero();
    }

    /**
     * Ownership-transfer store of RAX into a variable without bumping any
     * refcount. Used when the value is already owned by the destination
     * (e.g. the fresh/COW result of `.=` written back to its target).
     */
    private function emitStoreRaxRawToVarOrBox(string $name): void
    {
        if (!$this->scope->isBoxed($name)) {
            $this->emitStoreRaxRawToVar($name);
            return;
        }
        $asm = $this->asm;
        if (($label = $this->scope->getGlobalAlias($name)) !== null) {
            $asm->leaRip(X64::R10, $label);
            $asm->movRFromMem0(X64::R10, X64::R10);
        } else {
            $asm->movRFromBp(X64::R10, $this->scope->slot($name));
        }
        $asm->movMem32FromR(X64::R10, Value::REF_VALUE_OFFSET, X64::RAX);
    }

    /** slot value = rt_share(slot value): register one more heap-value owner. */
    private function emitShareSlot(int $slot): void
    {
        $asm = $this->asm;
        $asm->movRFromBp(X64::RCX, $slot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($slot, X64::RAX);
    }

    /**
     * Raw ownership-transfer store of the tagged value in $valSlot into an
     * lvalue (variable / property / static property / nested array element),
     * without bumping heap-value refcounts. Used to write a copy-on-write
     * result (or already-owned value) back after an in-place array mutation.
     */
    private function emitLValueRawStore(Node $lv, int $valSlot): void
    {
        $asm = $this->asm;
        if ($lv instanceof Expr\Variable && is_string($lv->name)) {
            $name = $lv->name;
            if ($this->scope->isBoxed($name)) {
                $this->emitLoadVarRawIntoRax($name);  // box ptr
                $asm->movRR(X64::R10, X64::RAX);
                // The box owns its current payload. A detached COW value is
                // transferred into the box, so release the previous payload
                // only when rt_array_cow produced a different array pointer.
                $asm->movRFromMem32(X64::RCX, X64::R10, Value::REF_VALUE_OFFSET);
                $asm->movRFromBp(X64::R11, $valSlot);
                $sameValue = $this->scope->label('boxed_raw_store_same');
                $asm->cmpRR(X64::RCX, X64::R11);
                $asm->je($sameValue);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_release');
                $asm->addImm(X64::RSP, 32);
                $asm->label($sameValue);
                $this->emitLoadVarRawIntoRax($name);
                $asm->movRR(X64::R10, X64::RAX);
                $asm->movRFromBp(X64::R11, $valSlot);
                $asm->movMem32FromR(X64::R10, Value::REF_VALUE_OFFSET, X64::R11);
                return;
            }
            if (($label = $this->scope->getGlobalAlias($name)) !== null) {
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromMem0(X64::RCX, X64::R10);
                $asm->movRFromBp(X64::R11, $valSlot);
                $sameRaw = $this->scope->label('global_raw_store_same');
                $asm->cmpRR(X64::RCX, X64::R11);
                $asm->je($sameRaw);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_release');
                $asm->addImm(X64::RSP, 32);
                $asm->label($sameRaw);
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromBp(X64::R11, $valSlot);
                $asm->movMem0FromR(X64::R10, X64::R11);
                return;
            }
            $asm->movRFromBp(X64::RCX, $this->scope->slot($name));
            $asm->movRFromBp(X64::R11, $valSlot);
            $sameRaw = $this->scope->label('local_raw_store_same');
            $asm->cmpRR(X64::RCX, X64::R11);
            $asm->je($sameRaw);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $asm->label($sameRaw);
            $asm->movRFromBp(X64::R11, $valSlot);
            $asm->movToBp($this->scope->slot($name), X64::R11);
            return;
        }
        if ($lv instanceof Expr\ArrayDimFetch) {
            $tmp = $this->allocTemps(2);
            [$contSlot, $keySlot] = $tmp;
            $this->compileExpr($lv->var);
            $asm->movToBp($contSlot, X64::RAX);
            if ($lv->dim !== null) {
                $this->compileExpr($lv->dim);
            } else {
                $asm->movImm(X64::RAX, Value::encodeInt(0));
            }
            $asm->movToBp($keySlot, X64::RAX);
            $asm->movRFromBp(X64::RCX, $contSlot);
            $asm->movRFromBp(X64::RDX, $keySlot);
            $asm->movRFromBp(X64::R8, $valSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_set_raw');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($contSlot, X64::RAX);
            $this->emitLValueRawStore($lv->var, $contSlot);
            $this->freeTemps(2);
            return;
        }
        if ($lv instanceof Expr\PropertyFetch) {
            $this->emitPropertyRawStoreFromSlot($lv, $valSlot);
            return;
        }
        if ($lv instanceof Expr\StaticPropertyFetch) {
            $label = $this->staticPropLabel($lv);
            if ($label !== null) {
                // Box-aware raw writeback: static properties can also be
                // bound by reference (array_shift($C::$prop), &$x = C::$prop).
                $this->emitStaticPropAddress($lv, X64::RCX);
                $asm->movRFromBp(X64::RDX, $valSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_prop_raw_store');
                $asm->addImm(X64::RSP, 32);
            }
            return;
        }
        // Non-assignable expression (e.g. call result): nothing to write back.
    }

    /** Raw ownership-transfer store into an object property (no refcount bump). */
    private function emitPropertyRawStoreFromSlot(Expr\PropertyFetch $target, int $valSlot): void
    {
        $asm = $this->asm;
        $propName = $target->name instanceof Node\Identifier
            ? $target->name->toString()
            : $this->constStringOf($target->name);
        $cls = $this->inferClass($target->var);
        $dynamic = $propName === null || $cls === null || !isset($this->classes[$cls]);
        if (!$dynamic && !isset($this->classes[$cls]['propIndex'][$propName])
            && !$this->hasMethod($cls, '__set')) {
            $dynamic = true;
        }
        $tmp = $this->allocTemps(2);
        [$objSlot, $nameSlot] = $tmp;
        $this->compileExpr($target->var);
        $asm->movToBp($objSlot, X64::RAX);
        if ($dynamic) {
            if ($propName !== null) {
                $this->emitLiteralStringSlot($nameSlot, $propName);
            } else {
                $this->compileExpr($target->name);
                $this->convertRaxToString($this->inferClass($target->name));
                $asm->movToBp($nameSlot, X64::RAX);
            }
            $asm->movRFromBp(X64::RCX, $objSlot);
            $asm->movRFromBp(X64::RDX, $nameSlot);
            $asm->movRFromBp(X64::R8, $valSlot);
            $asm->zero(X64::R9); // raw COW write transfers the detached value.
            $asm->subImm(X64::RSP, 32);
            $asm->call('__aot_prop_set_dyn');
            $asm->addImm(X64::RSP, 32);
            $this->freeTemps(2);
            return;
        }
        $info = $this->classes[$cls];
        if (isset($info['propIndex'][$propName])) {
            $accessError = $this->propertyAccessError($info, $propName, $cls);
            if ($accessError !== null) {
                throw new \RuntimeException($accessError);
            }
            $off = Value::OBJECT_PROPERTIES_OFFSET + $info['propIndex'][$propName] * 8;
            $hookSet = $info['hooks'][$propName]['set'] ?? null;
            if ($hookSet !== null && $this->hookBackingProp !== $propName) {
                $this->emitCallOnObjSlots($hookSet, $objSlot, [$valSlot]);
                $this->freeTemps(2);
                return;
            }
            // A detached COW value replaces the property's previous owner.
            // Transfers ownership when the pointer changes (including inside a
            // TYPE_REF box) and is a no-op when COW returned the same pointer.
            $asm->movRFromBp(X64::R10, $objSlot);
            $asm->lea(X64::RCX, X64::R10, $off);
            $asm->movRFromBp(X64::RDX, $valSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_prop_raw_store');
            $asm->addImm(X64::RSP, 32);
            $this->freeTemps(2);
            return;
        }
        if ($propName !== null) {
            $this->emitLiteralStringSlot($nameSlot, $propName);
        } else {
            $this->compileExpr($target->name);
            $this->convertRaxToString($this->inferClass($target->name));
            $asm->movToBp($nameSlot, X64::RAX);
        }
        $asm->movRFromBp(X64::RCX, $objSlot);
        $asm->movRFromBp(X64::RDX, $nameSlot);
        $asm->movRFromBp(X64::R8, $valSlot);
        $asm->zero(X64::R9); // raw write transfers ownership.
        $asm->subImm(X64::RSP, 32);
        $asm->call('__aot_prop_set_dyn');
        $asm->addImm(X64::RSP, 32);
        $this->freeTemps(2);
    }

    /**
     * Evaluate an lvalue container chain root-first, detaching every array
     * along the path (copy-on-write) so a subsequent nested write cannot
     * mutate an array still shared with another value. Returns a temp slot
     * holding the detached container value; the caller frees one temp.
     */
    private function emitDetachContainerValue(Expr $expr): int
    {
        $asm = $this->asm;
        if ($expr instanceof Expr\Variable && is_string($expr->name)) {
            $slot = $this->allocTemps(1)[0];
            $this->compileExpr($expr);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_cow');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($slot, X64::RAX);
            $this->emitLValueRawStore($expr, $slot);
            return $slot;
        }
        if ($expr instanceof Expr\ArrayDimFetch) {
            $parentSlot = $this->emitDetachContainerValue($expr->var);
            $keySlot = $this->allocTemps(1)[0];
            $childSlot = $this->allocTemps(1)[0];
            if ($expr->dim !== null) {
                $this->compileExpr($expr->dim);
            } else {
                $asm->movImm(X64::RAX, Value::encodeInt(0));
            }
            $asm->movToBp($keySlot, X64::RAX);
            $asm->movRFromBp(X64::RCX, $parentSlot);
            $asm->movRFromBp(X64::RDX, $keySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_dim_get');
            $asm->addImm(X64::RSP, 32);
            // Missing intermediate keys auto-vivify into a fresh array.
            $has = $this->scope->label('detach_has');
            $asm->cmpImm(X64::RAX, Value::NULL_);
            $asm->jne($has);
            $asm->movImm(X64::RCX, Value::encodeInt(0));
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_new');
            $asm->addImm(X64::RSP, 32);
            $asm->label($has);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_cow');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($childSlot, X64::RAX);
            // Write the (possibly reallocated) child back into its parent.
            $asm->movRFromBp(X64::RCX, $parentSlot);
            $asm->movRFromBp(X64::RDX, $keySlot);
            $asm->movRFromBp(X64::R8, $childSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_set_raw');
            $asm->addImm(X64::RSP, 32);
            // Move the child result down into parentSlot, free the rest.
            $asm->movRFromBp(X64::R10, $childSlot);
            $asm->movToBp($parentSlot, X64::R10);
            $this->freeTemps(2);
            return $parentSlot;
        }
        if ($expr instanceof Expr\PropertyFetch || $expr instanceof Expr\StaticPropertyFetch) {
            $slot = $this->allocTemps(1)[0];
            $this->compileExpr($expr);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_cow');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($slot, X64::RAX);
            $this->emitLValueRawStore($expr, $slot);
            return $slot;
        }
        // Anything else: just detach the evaluated value locally.
        $slot = $this->allocTemps(1)[0];
        $this->compileExpr($expr);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_cow');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($slot, X64::RAX);
        return $slot;
    }

    /**
     * Turn a variable into a shared heap box holding its current value.
     * No-op when already boxed. The box is a small runtime heap cell holding
     * an owner count and the shared payload; references alias the cell, not
     * the value.
     */
    private function emitBoxVar(string $name): void
    {
        if ($this->scope->isBoxed($name)) return;
        $asm = $this->asm;
        $this->emitLoadVarRawIntoRax($name);            // current raw value
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_ensure');
        $asm->addImm(X64::RSP, 32);
        $this->emitStoreRaxRawToVar($name);             // slot now holds box ptr
        $this->scope->markBoxed($name);
    }

    /**
     * Break the current reference binding of a boxed variable while keeping
     * it boxed: give it a fresh box holding null. Other aliases keep pointing
     * at the old box (matches PHP `unset($a)` when `$b = &$a`).
     */
    private function emitResetBoxedVar(string $name): void
    {
        $asm = $this->asm;
        // Detach from the current alias group: the new box owns one fresh
        // owner whose payload is null, while the old box (if shared) stays
        // alive for the remaining aliases and finalizes when they are gone.
        $asm->movImm(X64::RCX, Value::NULL_);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_arg');
        $asm->addImm(X64::RSP, 32);
        $this->emitStoreBoxPtrToVar($name, true);
    }

    private function emitClosureBody(array $clo): void
    {
        $asm = $this->asm;
        $label = $clo['label'];
        $isGen = !empty($clo['generator']);
        if ($isGen) {
            $bodyLabel = $label . '$body';
            $this->emitGeneratorWrapper(
                $label, $bodyLabel, $clo['params'],
                $this->hasVariadic($clo['params']), 3, $label,
                !empty($clo['byRef'])
            );
            $label = $bodyLabel;
        }
        $scope = new Scope($label);
        $oldScope = $this->scope;
        $this->scope = $scope;
        $oldGenBody = $this->inGeneratorBody;
        $this->inGeneratorBody = $isGen;
        $oldReturnsRef = $this->currentReturnsByRef;
        $this->currentReturnsByRef = !$isGen && !empty($clo['byRef']);
        $oldGenByRef = $this->currentGeneratorByRef;
        $this->currentGeneratorByRef = $isGen && !empty($clo['byRef']);
        $oldClass = $this->currentClass;
        $this->currentClass = $clo['classScope'] ?? null;
        $oldFnName = $this->currentFunctionName;
        $oldMethodName = $this->currentMethodName;
        $oldTraitName = $this->currentTraitName;
        $closureName = '{closure}';
        $cloNs = isset($clo['namespace']) ? (string) $clo['namespace'] : '';
        if ($cloNs !== '') $closureName = $cloNs . '\\{closure}';
        $this->currentFunctionName = $closureName;
        $this->currentMethodName = $closureName;
        $this->currentTraitName = $clo['traitScope'] ?? null;

        // Declare captured slots and params. By-reference captures receive a
        // shared box pointer from the closure object, so mark their slots
        // boxed before any load/store in the body is compiled.
        $byRefSet = array_flip($clo['byRefCaps'] ?? []);
        foreach ($clo['captures'] as $capName) {
            $scope->declare($capName);
            $scope->markAssigned($capName);
            if (isset($byRefSet[$capName])) $scope->markBoxed($capName);
        }
        if (!empty($clo['bindsThis']) && !empty($clo['thisType'])) {
            $scope->setType('this', $clo['thisType']);
        }
        $this->applyGlobalScopeAliases($scope, $clo['stmts'] ?? []);
        foreach ($clo['params'] as $param) {
            $scope->declare($param->var->name);
            $scope->markAssigned($param->var->name);
            if ($param->type instanceof Node\Name) {
                $scope->setType($param->var->name, $param->type->toString());
            }
        }
        $scope->declare('__closure');
        $this->collectStaticLocals($clo['stmts'] ?? [], $scope, $label);

        $retLabel = $scope->label('epilogue');
        $fallLabel = $scope->label('fallthrough');
        $oldReturn = $this->currentReturnLabel;
        $this->currentReturnLabel = $retLabel;
        $oldTryDepth = $this->tryDepth;
        $this->tryDepth = 0;
        $oldTrySlotDepth = $this->trySlotDepth;
        $this->trySlotDepth = 0;
        $scanNodes = $clo['stmts'] ?? [];
        if (isset($clo['arrowExpr']) && $clo['arrowExpr'] !== null) {
            $scanNodes = array_merge($scanNodes, [$clo['arrowExpr']]);
        }
        foreach ($clo['params'] as $param) {
            if ($param->default !== null) $scanNodes[] = $param->default;
        }
        $this->predeclareVariables($scanNodes, $scope);
        $this->reserveTryExceptionSlots($scanNodes, $scope);

        // Closures have independent frames just like named routines. Reserve
        // their pending-return slots before sizing this frame.
        $pendingReturnSlots = $this->maxFinallyNesting($scanNodes);
        if ($pendingReturnSlots > 40) {
            throw new \RuntimeException('Nested finally return preservation exceeds the supported scratch-slot depth');
        }
        for ($i = 0; $i < $pendingReturnSlots; $i++) {
            $scope->reserveOwnedScratch(120 + $i);
        }
        $oldPendingReturnDepth = $this->pendingReturnDepth;
        $this->pendingReturnDepth = 0;
        $oldStmtTempDepth = $this->stmtTempDepth;
        $oldTempBaseSlot = $this->currentTempBaseSlot;
        $oldTempMarkDepth = $this->tempMarkDepth;
        $this->stmtTempDepth = 0;
        $this->currentTempBaseSlot = null;
        $this->tempMarkDepth = 0;

        $oldGoto = $this->gotoLabels;
        $this->gotoLabels = [];
        $gcMetaLabel = $scope->label('gcmeta');
        $asm->label($label);
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $frame = $scope->frameSize();
        if ($frame > 0) $asm->subImm(X64::RSP, $frame);
        foreach ($scope->userSlots() as $slot) {
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->movToBp($slot, X64::RAX);
        }
        foreach ($scope->tempSlotOffsets() as $slot) {
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->movToBp($slot, X64::RAX);
        }
        $asm->zero(X64::R10);
        $asm->movToBp($scope->scratch(Scope::TEMP_WATERMARK_SLOT), X64::R10);

        // Save the closure object and protect capture/parameter binding.
        $asm->movToBp($scope->slot('__closure'), X64::RCX);
        // The closure receiver is a frame-owned value, not a borrowed alias.
        $this->emitShareSlot($scope->slot('__closure'));
        $frameExceptionLabel = $scope->label('frame_exception');
        $this->emitFrameHandlerPush($scope, $frameExceptionLabel);
        $this->emitGcFramePush($scope, $gcMetaLabel);
        foreach ($clo['captures'] as $i => $capName) {
            $asm->movRFromBp(X64::R10, $scope->slot('__closure'));
            $asm->movRFromMem32(X64::R10, X64::R10, Value::CLOSURE_CAPTURES_OFFSET + $i * 8);
            $asm->movToBp($scope->slot($capName), X64::R10);
            // The local slot becomes another owner of the captured value (or
            // of the reference box for a by-reference capture).
            $this->emitShareSlot($scope->slot($capName));
        }
        // User args in RDX,R8,R9.
        $this->emitParamBinding($clo['params'], $scope, [X64::RDX, X64::R8, X64::R9]);
        if ($isGen) {
            // The bound parameter slots now own their values. Drop the
            // generator wrapper's temporary argument snapshots, just as for
            // named generator routines; the closure slot retains its input
            // ownership for the lifetime of this body frame.
            $asm->movRR(X64::RCX, X64::R13);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_gen_release_args');
            $asm->addImm(X64::RSP, 32);
        }
        $this->applyParamDefaults($clo['params'], $scope);
        $this->emitTempRestoreZero();
        $this->boxByRefParams($clo['params'], $scope);
        $scan = $clo['stmts'] ?? [];
        if (isset($clo['arrowExpr']) && $clo['arrowExpr'] !== null) $scan[] = $clo['arrowExpr'];
        $this->preboxByRefVars($scan, $scope);
        if ($this->currentGeneratorByRef) $this->preboxYieldRefVars($clo['stmts'] ?? [], $scope);
        if (!empty($clo['byRef'])) {
            $this->preboxReturnedRefVars($clo['stmts'] ?? [], $scope);
        }

        if ($clo['arrowExpr'] !== null) {
            if (!empty($clo['byRef'])) {
                // Reference-returning arrow function: reuse the `return`
                // reference contract for its single expression.
                $this->compileReturnByRef(new Stmt\Return_($clo['arrowExpr']));
            } else {
                // Arrow function: the single expression IS the return value and
                // follows the same owned-result return contract as `return`.
                $this->compileExpr($clo['arrowExpr']);
                $this->emitShareRax();
                $this->emitTempRestoreZero();
                $asm->jmp($retLabel);
            }
        } else {
            $this->compileStatements($clo['stmts']);
            $asm->jmp($fallLabel);
        }

        // Reuse the completed closure frame ownership snapshot for both exits
        // and GC metadata instead of rebuilding it at each emission site.
        $releaseSlots = $scope->releaseSlots();
        $asm->label($fallLabel);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label($retLabel);
        // Remove the frame handler/descriptor and release parameter/capture/local owners.
        $this->emitFrameHandlerPop();
        $this->emitGcFramePop($scope);
        $this->emitFrameSlotReleases($scope, $releaseSlots);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label($frameExceptionLabel);
        $this->emitGcFramePop($scope);
        $this->emitFrameSlotReleases($scope, $releaseSlots);
        // rt_throw takes the pending exception in RCX; reload it because
        // rt_release used RCX while dropping the frame's local owners.
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();

        $this->currentReturnLabel = $oldReturn;
        $this->tryDepth = $oldTryDepth;
        $this->trySlotDepth = $oldTrySlotDepth;
        $this->pendingReturnDepth = $oldPendingReturnDepth;
        $this->stmtTempDepth = $oldStmtTempDepth;
        $this->currentTempBaseSlot = $oldTempBaseSlot;
        $this->tempMarkDepth = $oldTempMarkDepth;
        $this->gotoLabels = $oldGoto;
        $this->emitGcFrameMeta($scope, $gcMetaLabel, $releaseSlots);
        $this->currentReturnsByRef = $oldReturnsRef;
        $this->scope = $oldScope;
        $this->inGeneratorBody = $oldGenBody;
        $this->currentGeneratorByRef = $oldGenByRef;
        $this->currentClass = $oldClass;
        $this->currentFunctionName = $oldFnName;
        $this->currentMethodName = $oldMethodName;
        $this->currentTraitName = $oldTraitName;
    }

    private function emitUserMain(): void
    {
        $asm = $this->asm;
        $scope = new Scope('main');
        $oldScopeMain = $this->scope;
        $this->scope = $scope;
        $retLabel = $scope->label('epilogue');
        $fallLabel = $scope->label('fallthrough');
        $oldReturn = $this->currentReturnLabel;
        $this->currentReturnLabel = $retLabel;
        $oldTryDepth = $this->tryDepth;
        $this->tryDepth = 0;
        $oldTrySlotDepth = $this->trySlotDepth;
        $this->trySlotDepth = 0;
        $oldStmtTempDepth = $this->stmtTempDepth;
        $oldTempBaseSlot = $this->currentTempBaseSlot;
        $oldTempMarkDepth = $this->tempMarkDepth;
        $this->stmtTempDepth = 0;
        $this->currentTempBaseSlot = null;
        $this->tempMarkDepth = 0;
        $this->predeclareVariables($this->mainAst, $scope);
        $this->reserveTryExceptionSlots($this->mainAst, $scope);
        foreach ($this->globalVars as $gname => $glabel) {
            $scope->aliasGlobal($gname, $glabel);
            $scope->markAssigned($gname);
            $scope->markBoxed($gname);
        }
        foreach ($this->globalsRefSynthetic as $synth => $gname) {
            $scope->aliasGlobal($synth, $this->globalSlotLabel($gname));
            $scope->markAssigned($synth);
            $scope->markBoxed($synth);
        }

        $oldGoto = $this->gotoLabels;
        $this->gotoLabels = [];
        $asm->label('module_main');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $frame = $scope->frameSize();
        if ($frame > 0) $asm->subImm(X64::RSP, $frame);
        foreach ($scope->userSlots() as $slot) {
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->movToBp($slot, X64::RAX);
        }
        foreach ($scope->tempSlotOffsets() as $slot) {
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->movToBp($slot, X64::RAX);
        }
        $asm->zero(X64::R10);
        $asm->movToBp($scope->scratch(Scope::TEMP_WATERMARK_SLOT), X64::R10);
        // Every global variable lives in a shared reference box from startup so
        // both plain accesses and `$r = &$g` aliases observe the same storage.
        foreach ($this->globalVars as $glabel) {
            $asm->movImm(X64::RCX, Value::NULL_);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_box_arg');
            $asm->addImm(X64::RSP, 32);
            $asm->leaRip(X64::R10, $glabel);
            $asm->movMem0FromR(X64::R10, X64::RAX);
        }
        $this->preboxByRefVars($this->mainAst, $scope);

        foreach ($this->mainAst as $node) {
            if ($node instanceof Stmt\Function_) continue;
            if ($node instanceof Stmt\Class_) continue;
            if ($node instanceof Stmt\Trait_) continue;
            if ($node instanceof Stmt\Interface_) continue;
            if ($node instanceof Stmt\Enum_) continue;
            $depth = $this->stmtTempDepth;
            if ($depth >= Scope::TEMP_BASE_SLOTS) {
                throw new \RuntimeException('statement temporary watermark depth exceeds reserved slots');
            }
            $baseSlot = $this->scope->scratch(Scope::TEMP_BASE_BASE + $depth);
            $oldBase = $this->currentTempBaseSlot;
            $this->stmtTempDepth++;
            $this->currentTempBaseSlot = $baseSlot;
            $this->emitTempMarkTo($baseSlot);
            $this->compileStatement($node);
            $this->emitTempRestoreTo($baseSlot);
            $this->currentTempBaseSlot = $oldBase;
            $this->stmtTempDepth--;
        }

        $asm->jmp($fallLabel);
        $asm->label($fallLabel);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label($retLabel);
        // Top-level frame locals own their values just like routine slots;
        // releasing them at module shutdown runs pending destructors and
        // generator close/finally blocks for still-live objects.
        $this->emitFrameSlotReleases($scope);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $this->currentReturnLabel = $oldReturn;
        $this->tryDepth = $oldTryDepth;
        $this->trySlotDepth = $oldTrySlotDepth;
        $this->stmtTempDepth = $oldStmtTempDepth;
        $this->currentTempBaseSlot = $oldTempBaseSlot;
        $this->tempMarkDepth = $oldTempMarkDepth;
        $this->gotoLabels = $oldGoto;
        $this->scope = $oldScopeMain;
    }

    // ---------------------------------------------------------------------
    // Statements
    // ---------------------------------------------------------------------
    /**
     * Whether a property expression reads a declared backing slot directly.
     * Getter hooks are classified separately only when their resolved body
     * proves that every possible return value is borrowed.
     */
    private function isDirectBorrowedPropertyRead(?Node $expr): bool
    {
        if (!($expr instanceof Expr\PropertyFetch)
            && !($expr instanceof Expr\NullsafePropertyFetch)) {
            return false;
        }
        if (!($expr->name instanceof Node\Identifier)) return false;

        $className = $this->inferClass($expr->var);
        if ($className === null || !isset($this->classes[$className])) return false;

        $propertyName = $expr->name->toString();
        $info = $this->classes[$className];
        if (!isset($info['propIndex'][$propertyName])) return false;
        if ($this->propertyAccessError($info, $propertyName, $className) !== null) return false;

        $getter = $info['hooks'][$propertyName]['get'] ?? null;
        return $getter === null || $this->hookBackingProp === $propertyName;
    }

    /**
     * A getter-hook read is borrowed only when the exact runtime class is
     * final and every value-producing return in the resolved hook body reads
     * borrowed storage. Analyze the hook with its backing-property context,
     * matching emitMethod() when it compiles the hook body.
     */
    private function isBorrowedPropertyHookRead(?Node $expr): bool
    {
        if (!($expr instanceof Expr\PropertyFetch)
            && !($expr instanceof Expr\NullsafePropertyFetch)) {
            return false;
        }
        if (!($expr->name instanceof Node\Identifier)) return false;

        $class = $this->inferClass($expr->var);
        if ($class === null || !isset($this->classes[$class])
            || empty($this->classes[$class]['final'])) {
            return false;
        }

        $propertyName = $expr->name->toString();
        $info = $this->classes[$class];
        if (!isset($info['propIndex'][$propertyName])
            || $this->propertyAccessError($info, $propertyName, $class) !== null) {
            return false;
        }

        $getter = $info['hooks'][$propertyName]['get'] ?? null;
        if (!is_string($getter) || $getter === '') return false;

        // Getter hooks can refer to their own backing property. Prevent
        // mutually recursive hook bodies from recursing during static analysis.
        $analysisKey = strtolower($class . '::' . $propertyName);
        if (isset($this->borrowedHookAnalysis[$analysisKey])) return false;

        $this->borrowedHookAnalysis[$analysisKey] = true;
        $oldHookProp = $this->hookBackingProp;
        $this->hookBackingProp = $propertyName;
        try {
            return $this->isBorrowedMethodResult($class, $getter);
        } finally {
            $this->hookBackingProp = $oldHookProp;
            unset($this->borrowedHookAnalysis[$analysisKey]);
        }
    }

    /**
     * A statically inferred ArrayAccess class is safe to treat as a borrowed
     * offset read only when its exact runtime class is final and every
     * explicit offsetGet() return expression is itself a borrowed read.
     */
    /**
     * Prove that every explicit return from a resolved instance method is a
     * borrowed result. Nested declarations are deliberately not part of the
     * enclosing method's return contract.
     */
    private function isBorrowedMethodResult(string $class, string $methodName): bool
    {
        $method = $this->classes[$class]['methods'][strtolower($methodName)] ?? null;
        if (!is_array($method) || !empty($method['abstract']) || !empty($method['static'])
            || !empty($method['generator'])
            || !isset($method['stmts']) || !is_array($method['stmts'])) {
            return false;
        }

        // Analyze in the declaring method's class context, not the caller's
        // scope. This is essential for resolving $this inside getter hooks,
        // __get(), and ArrayAccess::offsetGet().
        $oldScope = $this->scope;
        $oldClass = $this->currentClass;
        $oldBorrowedMethodAnalysis = $this->borrowedMethodAnalysis;
        $this->borrowedMethodAnalysis = true;
        $this->scope = new Scope('borrowed_method_analysis');
        $this->scope->setType('this', $class);
        $this->currentClass = $class;

        try {
            $returns = 0;
            $todo = $method['stmts'];
            while (!empty($todo)) {
                $node = array_pop($todo);
                if (!($node instanceof Node)) continue;
                if ($node instanceof Stmt\Function_ || $node instanceof Stmt\ClassMethod
                    || $node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction
                    || $node instanceof Stmt\Class_ || $node instanceof Stmt\Trait_
                    || $node instanceof Stmt\Interface_ || $node instanceof Stmt\Enum_) {
                    continue;
                }
                if ($node instanceof Stmt\Return_) {
                    $returns++;
                    if ($node->expr !== null && !$this->isBorrowedPendingReturnExpr($node->expr)) {
                        return false;
                    }
                    continue;
                }
                foreach ($this->subNodeNames($node) as $subName) {
                    $child = $node->$subName;
                    if (is_array($child)) {
                        foreach ($child as $item) if ($item instanceof Node) $todo[] = $item;
                    } elseif ($child instanceof Node) {
                        $todo[] = $child;
                    }
                }
            }

            return $returns > 0;
        } finally {
            $this->scope = $oldScope;
            $this->currentClass = $oldClass;
            $this->borrowedMethodAnalysis = $oldBorrowedMethodAnalysis;
        }
    }

    /**
     * ArrayAccess dispatch is borrowed only when the receiver's exact class
     * cannot be subclassed and its resolved offsetGet() result is borrowed.
     */
    private function isBorrowedArrayAccessRead(Expr\ArrayDimFetch $expr): bool
    {
        $class = $this->inferClass($expr->var);
        return $class !== null
            && !empty($this->classes[$class]['final'])
            && $this->implementsInterface($class, 'ArrayAccess')
            && $this->isBorrowedMethodResult($class, 'offsetGet');
    }

    /**
     * A magic property read can be classified only for a final, statically
     * known class and a literal property name. Declared accessible properties
     * are handled by the direct-read classifier (including getter hooks).
     */
    private function isBorrowedMagicPropertyRead(?Node $expr): bool
    {
        if (!($expr instanceof Expr\PropertyFetch)
            && !($expr instanceof Expr\NullsafePropertyFetch)) {
            return false;
        }
        if (!($expr->name instanceof Node\Identifier)) return false;

        $class = $this->inferClass($expr->var);
        if ($class === null || !isset($this->classes[$class])
            || empty($this->classes[$class]['final'])) {
            return false;
        }

        $propertyName = $expr->name->toString();
        $info = $this->classes[$class];
        if (isset($info['propIndex'][$propertyName])
            && $this->propertyAccessError($info, $propertyName, $class) === null) {
            // A visible property is either a direct slot read or a getter hook;
            // neither path invokes __get().
            return false;
        }

        return $this->isBorrowedMethodResult($class, '__get');
    }

    /**
     * Conservatively recognize return expressions whose selected result is a
     * borrowed storage read. Every possible value-producing branch must be
     * borrowed; calls, magic getters and mixed owned/borrowed joins stay out.
     */
    private function isBorrowedPendingReturnExpr(?Node $expr): bool
    {
        // A throwing branch cannot produce the pending return value.
        if ($expr instanceof Expr\Throw_) return true;

        if (($expr instanceof Expr\Variable
                && (!$this->borrowedMethodAnalysis || $this->varNameOf($expr) === 'this'))
            || $expr instanceof Expr\StaticPropertyFetch
            || $this->isDirectBorrowedPropertyRead($expr)
            || $this->isBorrowedPropertyHookRead($expr)
            || $this->isBorrowedMagicPropertyRead($expr)) {
            return true;
        }

        if ($expr instanceof Expr\ArrayDimFetch) {
            $baseClass = $this->inferClass($expr->var);
            return $this->implementsInterface($baseClass, 'ArrayAccess')
                ? $this->isBorrowedArrayAccessRead($expr)
                : true;
        }

        if ($expr instanceof Expr\Ternary) {
            $ifExpr = $expr->if ?? $expr->cond;
            return $this->isBorrowedPendingReturnExpr($ifExpr)
                && $this->isBorrowedPendingReturnExpr($expr->else);
        }

        if ($expr instanceof Expr\BinaryOp\Coalesce) {
            return $this->isBorrowedPendingReturnExpr($expr->left)
                && $this->isBorrowedPendingReturnExpr($expr->right);
        }

        if ($expr instanceof Expr\Match_) {
            if (empty($expr->arms)) return false;
            foreach ($expr->arms as $arm) {
                if (!$this->isBorrowedPendingReturnExpr($arm->body)) return false;
            }
            return true;
        }

        return false;
    }

    private function compileStatements(array $stmts): void
    {
        foreach ($stmts as $stmt) {
            $depth = $this->stmtTempDepth;
            if ($depth >= Scope::TEMP_BASE_SLOTS) {
                throw new \RuntimeException('statement temporary watermark depth exceeds reserved slots');
            }
            $baseSlot = $this->scope->scratch(Scope::TEMP_BASE_BASE + $depth);
            $oldBase = $this->currentTempBaseSlot;
            $this->stmtTempDepth++;
            $this->currentTempBaseSlot = $baseSlot;
            $this->emitTempMarkTo($baseSlot);
            // The statement try/finally exists only to balance optional
            // diagnostic events. Keep the normal compiler path free of that
            // exception-handling frame when statement tracing is disabled.
            if ($this->traceCb === null) {
                $this->compileStatement($stmt);
            } else {
                ($this->traceCb)('ST+' . get_class($stmt));
                try {
                    $this->compileStatement($stmt);
                } finally {
                    // Keep diagnostic nesting balanced when statement emission throws.
                    if ($this->traceCb !== null) ($this->traceCb)('ST-');
                }
            }
            // A normal return already restores this statement's temporary
            // watermark before jumping to the routine epilogue. Avoid emitting
            // a second cleanup block after that unconditional jump. Reference
            // returns retain the outer cleanup because an unsupported static
            // property return can still fall through here.
            if (!($stmt instanceof Stmt\Return_) || $this->currentReturnsByRef) {
                $this->emitTempRestoreTo($baseSlot);
            }
            $this->currentTempBaseSlot = $oldBase;
            $this->stmtTempDepth--;
        }
    }

    /**
     * Materialize (or promote) a reference box for an array-bucket lvalue and
     * write the detached container chain back to its root. Leaves one owned
     * TYPE_REF box pointer in RAX for the caller.
     */
    private function emitRefArrayDimBox(Expr\ArrayDimFetch $expr): void
    {
        $asm = $this->asm;
        $tempBase = $this->tempTop;
        $sourceBase = $this->emitDetachContainerValue($expr->var);
        $sourceKey = $this->allocTemps(1)[0];
        if ($expr->dim !== null) {
            $this->compileExpr($expr->dim);
            $asm->movToBp($sourceKey, X64::RAX);
        } else {
            $asm->movImm(X64::RAX, Value::encodeInt(0));
            $asm->movToBp($sourceKey, X64::RAX);
        }
        $asm->movRFromBp(X64::RCX, $sourceBase);
        $asm->movRFromBp(X64::RDX, $sourceKey);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_find_key');
        $asm->addImm(X64::RSP, 32);
        $found = $this->scope->label('ret_ref_found');
        $ready = $this->scope->label('ret_ref_ready');
        $boxSlot = $this->allocTemps(1)[0];
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne($found);
        // Missing bucket: read the current value (borrowed), box it with its
        // own shared owner, bind it into the bucket, and hand that owner to
        // the caller.
        $asm->movRFromBp(X64::RCX, $sourceBase);
        $asm->movRFromBp(X64::RDX, $sourceKey);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_dim_get');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_arg');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($boxSlot, X64::RAX);
        $asm->movRFromBp(X64::RCX, $sourceBase);
        $asm->movRFromBp(X64::RDX, $sourceKey);
        $asm->movRFromBp(X64::R8, $boxSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_bind_ref');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($sourceBase, X64::RAX);
        $asm->jmp($ready);
        $asm->label($found);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->movRFromBp(X64::RCX, $sourceBase);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_ref_at');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($boxSlot, X64::RAX);
        // The bucket owns one box owner; acquire the caller's own owner.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($boxSlot, X64::RAX);
        $asm->label($ready);
        $this->emitLValueRawStore($expr->var, $sourceBase);
        $asm->movRFromBp(X64::RAX, $boxSlot);
        if ($this->tempTop > $tempBase) $this->tempTop = $tempBase;
    }

    /**
     * Compile `return` inside a routine declared `function &`. The routine
     * returns a TYPE_REF reference box (one owner for the caller) instead of
     * a plain value. Variables/array buckets are boxed in place so writes
     * through the caller's alias update the original storage; other
     * expressions return a box around a temporary value.
     */
    private function compileReturnByRef(Stmt\Return_ $node): void
    {
        $asm = $this->asm;
        $expr = $node->expr;
        if ($expr === null) {
            $asm->movImm(X64::RAX, Value::NULL_);
        } elseif ($expr instanceof Expr\Variable && is_string($expr->name)
            && $expr->name !== 'this') {
            $this->emitBoxVar($expr->name);
            $this->emitLoadVarRawIntoRax($expr->name);
            // Give the caller its own owner of the variable's box.
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_share');
            $asm->addImm(X64::RSP, 32);
        } elseif ($expr instanceof Expr\StaticPropertyFetch) {
            $label = $expr->class instanceof Node\Name && $expr->name instanceof Node\Identifier
                ? $this->staticPropLabel($expr) : null;
            if ($label !== null && $expr->class instanceof Node\Name
                && $expr->name instanceof Node\Identifier) {
                $className = $this->resolveClassName($expr->class);
                $propertyName = $expr->name->toString();
                $meta = $className !== null ? ($this->classes[$className]['staticProps'][$propertyName] ?? null) : null;
                if ($meta !== null) {
                    $accessError = $this->propertyAccessError([
                        'propVisibility' => [$propertyName => $meta['visibility'] ?? 'public'],
                        'propOwners' => [$propertyName => $meta['owner'] ?? $className],
                    ], $propertyName, null);
                    if ($accessError !== null) throw new \RuntimeException($accessError);
                }
            }
            if ($label === null) {
                $this->unsupported($node);
                $asm->movImm(X64::RAX, Value::NULL_);
                return;
            }
            $this->emitStaticPropAddress($expr, X64::RCX);
            $asm->call('rt_prop_ref_ensure');
        } elseif ($expr instanceof Expr\PropertyFetch) {
            $this->emitRefPropEnsure($expr);
        } elseif ($expr instanceof Expr\FuncCall
            || $expr instanceof Expr\MethodCall
            || $expr instanceof Expr\StaticCall) {
            // Forwarding a call result through a reference-returning routine
            // preserves its reference box identity (`return &g()` alias).
            $this->compileCallExprWantRef($expr);
            // The expression result is owned by the temp stack; acquire an
            // independent caller owner before that owner is released.
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_share');
            $asm->addImm(X64::RSP, 32);
        } elseif ($expr instanceof Expr\ArrayDimFetch) {
            $this->emitRefArrayDimBox($expr);
        } else {
            // Any other expression (literal, call, operator, ...) is returned
            // through a private box holding an independent value owner.
            $this->compileExpr($expr);
            $this->emitShareRax();
            $this->emitTempRestoreStatement();
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_box_ensure');
            $asm->addImm(X64::RSP, 32);
            $this->emitUnwind(0, true, false);
            $asm->jmp($this->currentReturnLabel);
            return;
        }
        $this->emitTempRestoreStatement();
        $this->emitUnwind(0, true, false);
        $asm->jmp($this->currentReturnLabel);
    }

    /**
     * Collect `global $x;` declarations anywhere in the program and allocate
     * one static data slot per global name (initialized to NULL).
     */
    private function collectGlobalVars(array $ast): void
    {
        $this->globalVars = [];
        $this->globalsRefSynthetic = [];
        $whole = $this->astUsesWholeGlobals($ast);
        $ordered = [];
        $seen = [];
        foreach ($ast as $node) {
            if (!($node instanceof Node)) continue;
            $this->scanGlobalNamesOrdered($node, true, $whole, $ordered, $seen);
        }
        foreach ($ordered as $name) {
            $label = '__aot_global_' . substr(md5($name), 0, 12);
            $synth = '__aot_globals_' . substr(md5($name), 0, 12);
            $this->globalVars[$name] = $label;
            $this->globalsRefSynthetic[$synth] = $name;
            $this->data->add(pack('P', Value::NULL_), $label);
        }
    }

    /** True when the program reads the whole `$GLOBALS` array (not a literal key). */
    private function astUsesWholeGlobals($node): bool
    {
        if (is_array($node)) {
            foreach ($node as $v) {
                if ($this->astUsesWholeGlobals($v)) return true;
            }
            return false;
        }
        if (!($node instanceof Node)) return false;
        if ($node instanceof Expr\ArrayDimFetch
            && $node->var instanceof Expr\Variable && $node->var->name === 'GLOBALS'
            && $node->dim instanceof Scalar\String_) {
            return false;
        }
        if ($node instanceof Expr\Variable && $node->name === 'GLOBALS') return true;
        foreach ($this->subNodeNames($node) as $sn) {
            if ($this->astUsesWholeGlobals($node->$sn)) return true;
        }
        return false;
    }

    private function addGlobalName(array &$ordered, array &$seen, string $name): void
    {
        if ($name === '' || $name === 'GLOBALS' || $name === 'this') return;
        if (!isset($seen[$name])) {
            $seen[$name] = true;
            $ordered[] = $name;
        }
    }

    /**
     * Source-order collection of global variable names: `global` statements,
     * literal `$GLOBALS['name']` keys, and (when the whole `$GLOBALS` array is
     * used) top-level variables so the snapshot contains every global.
     */
    private function scanGlobalNamesOrdered(Node $node, bool $collectPlain, bool $whole,
        array &$ordered, array &$seen): void
    {
        if ($node instanceof Stmt\Function_ || $node instanceof Stmt\Class_
            || $node instanceof Stmt\Interface_ || $node instanceof Stmt\Trait_
            || $node instanceof Stmt\Enum_ || $node instanceof Expr\Closure
            || $node instanceof Expr\ArrowFunction) {
            $collectPlain = false;
        }
        if ($node instanceof Stmt\Foreach_) {
            // Loop targets are runtime assignments, not pre-existing globals:
            // skip keyVar/valueVar so `foreach ($GLOBALS as $k => $v)` does not
            // pre-populate the snapshot with k/v entries.
            $this->scanGlobalNamesOrdered($node->expr, $collectPlain, $whole, $ordered, $seen);
            if ($node->keyVar !== null && !($node->keyVar instanceof Expr\Variable)) {
                // Non-variable key targets (list/array dim) have no names.
            }
            foreach ($node->stmts as $st) {
                if ($st instanceof Node) {
                    $this->scanGlobalNamesOrdered($st, $collectPlain, $whole, $ordered, $seen);
                }
            }
            return;
        }
        if ($node instanceof Expr\ArrayDimFetch
            && $node->var instanceof Expr\Variable && $node->var->name === 'GLOBALS'
            && $node->dim instanceof Scalar\String_) {
            $this->addGlobalName($ordered, $seen, $node->dim->value);
            return;
        }
        if ($node instanceof Stmt\Global_) {
            foreach ($node->vars as $v) {
                if ($v instanceof Expr\Variable && is_string($v->name)) {
                    $this->addGlobalName($ordered, $seen, $v->name);
                }
            }
            return;
        }
        if ($node instanceof Expr\Variable && is_string($node->name)) {
            if ($collectPlain && $whole) {
                $this->addGlobalName($ordered, $seen, $node->name);
            }
            return;
        }
        foreach ($this->subNodeNames($node) as $sn) {
            $ch = $node->$sn;
            if ($ch instanceof Node) {
                $this->scanGlobalNamesOrdered($ch, $collectPlain, $whole, $ordered, $seen);
            } elseif (is_array($ch)) {
                foreach ($ch as $it) {
                    if ($it instanceof Node) {
                        $this->scanGlobalNamesOrdered($it, $collectPlain, $whole, $ordered, $seen);
                    }
                }
            }
        }
    }

    /**
     * Rewrite `$GLOBALS` accesses:
     *  - literal `$GLOBALS['name']` becomes a synthetic variable bound to the
     *    shared global box (works as read/write lvalue anywhere);
     *  - a whole `$GLOBALS` read becomes an array literal whose items reference
     *    every known global box (so foreach/array_keys/copies observe live
     *    globals and writes through a copy propagate like PHP references).
     */
    private function rewriteGlobalsSuperglobal($node)
    {
        if (is_array($node)) {
            foreach ($node as $i => $v) $node[$i] = $this->rewriteGlobalsSuperglobal($v);
            return $node;
        }
        if (!($node instanceof Node)) return $node;
        if ($node instanceof Expr\ArrayDimFetch
            && $node->var instanceof Expr\Variable && $node->var->name === 'GLOBALS'
            && $node->dim instanceof Scalar\String_) {
            $gname = $node->dim->value;
            $synth = '__aot_globals_' . substr(md5($gname), 0, 12);
            if (!isset($this->globalsRefSynthetic[$synth])) {
                $this->globalsRefSynthetic[$synth] = $gname;
                if (!isset($this->globalVars[$gname])) {
                    $label = '__aot_global_' . substr(md5($gname), 0, 12);
                    $this->globalVars[$gname] = $label;
                    $this->data->add(pack('P', Value::NULL_), $label);
                }
            }
            return new Expr\Variable($synth);
        }
        if ($node instanceof Expr\Variable && $node->name === 'GLOBALS') {
            $items = [];
            foreach ($this->globalsRefSynthetic as $synth => $gname) {
                $items[] = new Node\ArrayItem(
                    new Expr\Variable($synth),
                    new Scalar\String_($gname),
                    true
                );
            }
            return new Expr\Array_($items);
        }
        foreach ($this->subNodeNames($node) as $sn) {
            $node->$sn = $this->rewriteGlobalsSuperglobal($node->$sn);
        }
        return $node;
    }

    /** Map a global variable name to the label of its shared boxed slot. */
    private function globalSlotLabel(string $name): string
    {
        if (!isset($this->globalVars[$name])) {
            $label = '__aot_global_' . substr(md5($name), 0, 12);
            $this->globalVars[$name] = $label;
            $this->data->add(pack('P', Value::NULL_), $label);
        }
        return $this->globalVars[$name];
    }

    /**
     * Bind every name declared via `global` anywhere in a routine body to its
     * shared global box before the body is compiled, marking the storage boxed
     * so plain reads/writes and reference bindings (`$r = &$g`) all agree.
     */
    private function applyGlobalScopeAliases(Scope $scope, array $nodes): void
    {
        $names = [];
        $syntheticSeen = [];
        $stack = [];
        foreach ($nodes as $n) if ($n instanceof Node) $stack[] = $n;
        while (!empty($stack)) {
            $n = array_pop($stack);
            if (!($n instanceof Node)) continue;
            if ($n instanceof Stmt\Function_ || $n instanceof Stmt\Class_
                || $n instanceof Stmt\Interface_ || $n instanceof Stmt\Trait_
                || $n instanceof Stmt\Enum_ || $n instanceof Expr\Closure
                || $n instanceof Expr\ArrowFunction) {
                continue;
            }
            if ($n instanceof Stmt\Global_) {
                foreach ($n->vars as $v) {
                    if ($v instanceof Expr\Variable && is_string($v->name)) {
                        $names[$v->name] = true;
                    }
                }
            }
            if ($n instanceof Expr\Variable && is_string($n->name)
                && isset($this->globalsRefSynthetic[$n->name])) {
                // Only the synthetic alias is bound to the global slot; a
                // same-named local variable in this routine stays local.
                $syntheticSeen[$n->name] = true;
            }
            foreach ($this->subNodeNames($n) as $sn) {
                $ch = $n->$sn;
                if ($ch instanceof Node) $stack[] = $ch;
                elseif (is_array($ch)) {
                    foreach ($ch as $it) if ($it instanceof Node) $stack[] = $it;
                }
            }
        }
        foreach ($names as $name => $_) {
            $label = $this->globalSlotLabel($name);
            $scope->aliasGlobal($name, $label);
            $scope->markBoxed($name);
            $scope->markAssigned($name);
        }
        foreach ($syntheticSeen as $synth => $_) {
            $gname = $this->globalsRefSynthetic[$synth];
            $scope->aliasGlobal($synth, $this->globalSlotLabel($gname));
            $scope->markBoxed($synth);
            $scope->markAssigned($synth);
        }
    }

    /** `global $x, $y;` binds the listed names to their global data slots. */
    private function compileGlobalStmt(Stmt\Global_ $node): void
    {
        foreach ($node->vars as $v) {
            if (!($v instanceof Expr\Variable) || !is_string($v->name)) continue;
            $name = $v->name;
            if (!isset($this->globalVars[$name])) {
                $label = '__aot_global_' . substr(md5($name), 0, 12);
                $this->globalVars[$name] = $label;
                $this->data->add(pack('P', Value::NULL_), $label);
            }
            $this->scope->aliasGlobal($name, $this->globalVars[$name]);
            $this->scope->markAssigned($name);
        }
    }

    private function compileStatement(Node $node): void
    {
        $asm = $this->asm;

        // Keep the most common statement kinds first. Profiling across the
        // full self-test corpus shows Expression and If_ dominate dispatches,
        // followed by Foreach_; this avoids repeatedly testing colder node types.
        if ($node instanceof Stmt\Expression) {
            $this->compileExpr($node->expr);
            return;
        }

        if ($node instanceof Stmt\If_) { $this->compileIf($node); return; }
        if ($node instanceof Stmt\Foreach_) { $this->compileForeach($node); return; }
        if ($node instanceof Stmt\Global_) { $this->compileGlobalStmt($node); return; }

        if ($node instanceof Stmt\Return_) {
            if ($this->currentReturnsByRef) {
                $this->compileReturnByRef($node);
                return;
            }
            if ($node->expr !== null) {
                $this->compileExpr($node->expr);
                // Return values follow one owned-result contract regardless of
                // expression category: borrow an owner, release the statement's
                // temporary owners (which may include a fresh allocation or
                // call result), and leave exactly one owner in RAX.
                $this->emitShareRax();
                $this->emitTempRestoreStatement();
            } else {
                $asm->movImm(X64::RAX, Value::NULL_);
                $this->emitTempRestoreStatement();
            }
            $this->emitUnwind(0, true, false);
            $asm->jmp($this->currentReturnLabel);
            return;
        }

        if ($node instanceof Stmt\Echo_) {
            foreach ($node->exprs as $expr) {
                $this->compileExpr($expr);
                $this->convertRaxToString($this->inferClass($expr));
                $asm->movRR(X64::RCX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_print');
                $asm->addImm(X64::RSP, 32);
            }
            return;
        }

        if ($node instanceof Stmt\While_) { $this->compileWhile($node); return; }
        if ($node instanceof Stmt\Do_) { $this->compileDo($node); return; }
        if ($node instanceof Stmt\For_) { $this->compileFor($node); return; }
        if ($node instanceof Stmt\Switch_) { $this->compileSwitch($node); return; }
        if ($node instanceof Stmt\TryCatch) { $this->compileTryCatch($node); return; }
        if ($node instanceof Stmt\Block) { $this->compileStatements($node->stmts); return; }
        if ($node instanceof Stmt\Unset_) {
            foreach ($node->vars as $var) {
                if ($var instanceof Expr\Variable && $this->varNameOf($var) !== null) {
                    $vname = $this->varNameOf($var);
                    if ($this->scope->isBoxed($vname)) {
                        $this->emitResetBoxedVar($vname);
                    } else {
                        $asm->movImm(X64::RAX, Value::NULL_);
                        $this->emitStoreRaxToVar($vname);
                    }
                    // unset() detaches this variable name from its reference set.
                    $this->scope->unlinkConstRefAlias($vname);
                    $this->scope->setConstString($vname, null);
                    $this->scope->setConstArray($vname, null);
                    $this->scope->setConstInt($vname, null);
                } elseif ($var instanceof Expr\ArrayDimFetch) {
                    if ($var->var instanceof Expr\Variable && is_string($var->var->name)) {
                        // Element removal changes the shared array for every alias.
                        foreach ($this->scope->getConstRefAliases($var->var->name) as $aliasName) {
                            $this->scope->setConstArray($aliasName, null);
                        }
                    }
                    $baseCls = $this->inferClass($var->var);
                    if ($this->implementsInterface($baseCls, 'ArrayAccess')) {
                        $tmp = $this->allocTemps(2);
                        $this->compileExpr($var->var);
                        $asm->movToBp($tmp[0], X64::RAX);
                        if ($var->dim !== null) $this->compileExpr($var->dim);
                        else $asm->movImm(X64::RAX, Value::NULL_);
                        $asm->movToBp($tmp[1], X64::RAX);
                        $this->emitCallOnObjSlots('offsetUnset', $tmp[0], [$tmp[1]]);
                        $this->freeTemps(2);
                    } else {
                        $tmp = $this->allocTemps(2);
                        if ($var->var instanceof Expr\ArrayDimFetch) {
                            // Detach each ancestor before removing a nested bucket.
                            $detachedContainer = $this->emitDetachContainerValue($var->var);
                            $asm->movRFromBp(X64::RAX, $detachedContainer);
                            $this->freeTemps(1);
                        } else {
                            $this->compileExpr($var->var);
                        }
                        $asm->movToBp($tmp[0], X64::RAX);
                        if ($var->dim !== null) $this->compileExpr($var->dim);
                        else $asm->movImm(X64::RAX, Value::encodeInt(0));
                        $asm->movToBp($tmp[1], X64::RAX);
                        $asm->movRFromBp(X64::RCX, $tmp[0]);
                        $asm->movRFromBp(X64::RDX, $tmp[1]);
                        $asm->subImm(X64::RSP, 32);
                        $asm->call('rt_array_unset');
                        $asm->addImm(X64::RSP, 32);
                        $asm->movToBp($tmp[0], X64::RAX);
                        $this->emitLValueRawStore($var->var, $tmp[0]);
                        $this->freeTemps(2);
                    }
                } elseif ($var instanceof Expr\StaticPropertyFetch) {
                    // PHP forbids unsetting static properties at runtime; throw
                    // the same Error instead of writing the UNDEF sentinel.
                    $unsetClass = $var->class instanceof Node\Name
                        ? $var->class->toString() : 'class';
                    $unsetProp = $var->name instanceof Node\Identifier
                        ? $var->name->toString() : 'property';
                    $this->emitThrowMessage(
                        'Attempt to unset static property ' . $unsetClass . '::$' . $unsetProp
                    );
                } elseif ($var instanceof Expr\PropertyFetch) {
                    $cls = $this->inferClass($var->var);
                    $pname = $var->name instanceof Node\Identifier
                        ? $var->name->toString()
                        : $this->constStringOf($var->name);
                    if ($pname === null && $cls !== null && isset($this->classes[$cls])) {
                        // Resolve a dynamic property name in the caller's lexical
                        // scope. The context-free runtime dispatcher cannot decide
                        // whether a declared protected/private property is visible.
                        $tmp = $this->allocTemps(2);
                        $this->compileExpr($var->var);
                        $asm->movToBp($tmp[0], X64::RAX);
                        $this->compileExpr($var->name);
                        $this->convertRaxToString($this->inferClass($var->name));
                        $asm->movToBp($tmp[1], X64::RAX);
                        $done = $this->scope->label('dyn_prop_unset_done');
                        $pi = 0;
                        foreach (($this->classes[$cls]['propIndex'] ?? []) as $name => $slot) {
                            $next = $this->scope->label('dyn_prop_unset_next');
                            $literal = $this->data->addCString($name, '__aot_dpu_' . ($this->anonCounter++) . '_' . $pi);
                            $asm->movRFromBp(X64::RCX, $tmp[1]);
                            $asm->leaRip(X64::RDX, $literal);
                            $asm->subImm(X64::RSP, 32);
                            $asm->call('rt_str_eq_cstr');
                            $asm->addImm(X64::RSP, 32);
                            $asm->testRR(X64::RAX, X64::RAX);
                            $asm->je($next);
                            $accessError = $this->propertyAccessError($this->classes[$cls], $name, $cls);
                            if ($accessError !== null) {
                                if ($this->hasMethod($cls, '__unset')) {
                                    $this->emitCallOnObjSlots('__unset', $tmp[0], [$tmp[1]]);
                                } else {
                                    $this->emitThrowMessage($accessError);
                                }
                            } else {
                                if (!empty($this->classes[$cls]['hooks'][$name])) {
                                    $this->emitThrowMessage("Cannot unset hooked property {$cls}::\${$name}");
                                }
                                $off = Value::OBJECT_PROPERTIES_OFFSET + $slot * 8;
                                if (!empty($this->classes[$cls]['readonlyProps'][$name])) {
                                    $owner = $this->classes[$cls]['propOwners'][$name] ?? $cls;
                                    if ($this->currentClass !== $owner) {
                                        $this->emitThrowMessage("Cannot unset readonly property {$owner}::\${$name}");
                                    } else {
                                        $readonlyError = $this->scope->label('dyn_prop_unset_readonly_error');
                                        $asm->movRFromBp(X64::R10, $tmp[0]);
                                        $asm->movRFromMem32(X64::R11, X64::R10, $off);
                                        $asm->cmpImm(X64::R11, Value::UNDEF_);
                                        $asm->jne($readonlyError);
                                        $asm->jmp($done);
                                        $asm->label($readonlyError);
                                        $this->emitThrowMessage("Cannot unset readonly property {$owner}::\${$name}");
                                    }
                                } else {
                                    $asm->movRFromBp(X64::R10, $tmp[0]);
                                    $asm->movRFromMem32(X64::RCX, X64::R10, $off);
                                    $asm->subImm(X64::RSP, 32);
                                    $asm->call('rt_release');
                                    $asm->addImm(X64::RSP, 32);
                                    $asm->movRFromBp(X64::R10, $tmp[0]);
                                    $asm->movImm(X64::R11, Value::UNDEF_);
                                    $asm->movMem32FromR(X64::R10, $off, X64::R11);
                                }
                            }
                            $asm->jmp($done);
                            $asm->label($next);
                            $pi++;
                        }
                        if ($this->hasMethod($cls, '__unset')) {
                            $this->emitCallOnObjSlots('__unset', $tmp[0], [$tmp[1]]);
                        }
                        $asm->label($done);
                        $this->freeTemps(2);
                    } elseif ($pname === null) {
                        $this->unsupported($var);
                    } elseif ($cls !== null && isset($this->classes[$cls])
                        && isset($this->classes[$cls]['propIndex'][$pname])
                        && $this->propertyAccessError($this->classes[$cls], $pname, $cls) !== null) {
                        if ($this->hasMethod($cls, '__unset')) {
                            $tmp = $this->allocTemps(2);
                            $this->compileExpr($var->var);
                            $asm->movToBp($tmp[0], X64::RAX);
                            $this->emitLiteralStringSlot($tmp[1], $pname);
                            $this->emitCallOnObjSlots('__unset', $tmp[0], [$tmp[1]]);
                            $this->freeTemps(2);
                        } else {
                            $this->emitThrowMessage($this->propertyAccessError($this->classes[$cls], $pname, $cls));
                        }
                    } elseif ($cls !== null && isset($this->classes[$cls])
                        && isset($this->classes[$cls]['propIndex'][$pname])
                        && $this->propertyAccessError($this->classes[$cls], $pname, $cls) === null
                        && !empty($this->classes[$cls]['hooks'][$pname])) {
                        $this->emitThrowMessage("Cannot unset hooked property {$cls}::\${$pname}");
                    } elseif ($cls !== null && isset($this->classes[$cls])
                        && isset($this->classes[$cls]['propIndex'][$pname])
                        && $this->propertyAccessError($this->classes[$cls], $pname, $cls) === null
                        && !empty($this->classes[$cls]['readonlyProps'][$pname])) {
                        $owner = $this->classes[$cls]['propOwners'][$pname] ?? $cls;
                        if ($this->currentClass !== $owner) {
                            $this->emitThrowMessage("Cannot unset readonly property {$owner}::\${$pname}");
                        } else {
                            $off = Value::OBJECT_PROPERTIES_OFFSET
                                + $this->classes[$cls]['propIndex'][$pname] * 8;
                            $objSlot = $this->allocTemps(1)[0];
                            $done = $this->scope->label('literal_readonly_unset_done');
                            $error = $this->scope->label('literal_readonly_unset_error');
                            $this->compileExpr($var->var);
                            $asm->movToBp($objSlot, X64::RAX);
                            $asm->movRFromBp(X64::R10, $objSlot);
                            $asm->movRFromMem32(X64::R11, X64::R10, $off);
                            $asm->cmpImm(X64::R11, Value::UNDEF_);
                            $asm->jne($error);
                            $asm->jmp($done);
                            $asm->label($error);
                            $this->emitThrowMessage("Cannot unset readonly property {$owner}::\${$pname}");
                            $asm->label($done);
                            $this->freeTemps(1);
                        }
                    } elseif ($cls !== null && isset($this->classes[$cls])
                        && !isset($this->classes[$cls]['propIndex'][$pname])
                        && $this->hasMethod($cls, '__unset')) {
                        $tmp = $this->allocTemps(2);
                        $this->compileExpr($var->var);
                        $asm->movToBp($tmp[0], X64::RAX);
                        $this->emitLiteralStringSlot($tmp[1], $pname);
                        $this->emitCallOnObjSlots('__unset', $tmp[0], [$tmp[1]]);
                        $this->freeTemps(2);
                    } else {
                        // An unset declared property becomes UNDEF, not NULL.
                        $unsetSlot = $this->allocTemps(1)[0];
                        $asm->movImm(X64::RAX, Value::UNDEF_);
                        $asm->movToBp($unsetSlot, X64::RAX);
                        $this->compilePropertyAssign($var, null, $unsetSlot);
                        $this->freeTemps(1);
                    }
                } else {
                    $this->unsupported($var);
                }
            }
            return;
        }

        if ($node instanceof Stmt\Break_) {
            $count = count($this->breakStack);
            if ($count > 0) {
                $level = $node->num !== null ? intval($node->num->value) : 1;
                if ($level < 1) $level = 1;
                if ($level > $count) $level = $count;
                $idx = $count - $level;
                $depth = $this->breakDepthStack[$idx] ?? 0;
                $this->emitUnwind($depth);
                $asm->jmp($this->breakStack[$idx]);
            }
            return;
        }
        if ($node instanceof Stmt\Continue_) {
            $count = count($this->continueStack);
            if ($count > 0) {
                $level = $node->num !== null ? intval($node->num->value) : 1;
                if ($level < 1) $level = 1;
                if ($level > $count) $level = $count;
                $idx = $count - $level;
                $depth = $this->continueDepthStack[$idx] ?? 0;
                $this->emitUnwind($depth);
                $asm->jmp($this->continueStack[$idx]);
            }
            return;
        }
        if ($node instanceof Stmt\InlineHTML) {
            if ($node->value !== '') {
                $label = $this->data->addCString($node->value, 'html_' . ($this->anonCounter++));
                $asm->leaRip(X64::RCX, $label);
                $asm->movImm(X64::RDX, strlen($node->value));
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_new_string');
                $asm->addImm(X64::RSP, 32);
                // Inline HTML creates an unowned string; register one
                // temporary owner so the statement watermark releases it.
                $this->emitShareRax();
                $this->emitTempAdoptRax();
                $asm->movRR(X64::RCX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_print');
                $asm->addImm(X64::RSP, 32);
            }
            return;
        }
        if ($node instanceof Stmt\Nop) return;
        if ($node instanceof Stmt\HaltCompiler) return;
        if ($node instanceof Stmt\Declare_) {
            if ($node->stmts !== null) $this->compileStatements($node->stmts);
            return;
        }
        if ($node instanceof Stmt\Const_) return;   // collected and initialized at startup
        if ($node instanceof Stmt\Static_) {
            foreach ($node->vars as $sv) {
                if (!($sv->var instanceof Expr\Variable) || !is_string($sv->var->name)) continue;
                $name = $sv->var->name;
                $label = $this->scope->getGlobalAlias($name);
                if ($label === null) continue;
                if ($this->scope->isBoxed($name)) {
                    // Reference-returned static local: lazily initialize the
                    // slot directly to a reference box holding the default.
                    $already = $this->scope->label('static_local_boxed_initialized');
                    $asm->leaRip(X64::R10, $label);
                    $asm->movRFromMem0(X64::RAX, X64::R10);
                    $asm->cmpImm(X64::RAX, 0);
                    $asm->jne($already);
                    $asm->movImm(X64::RAX, Value::UNDEF_);
                    $asm->movMem0FromR(X64::R10, X64::RAX);
                    if ($sv->default !== null) {
                        $this->compileExpr($sv->default);
                    } else {
                        $asm->movImm(X64::RAX, Value::NULL_);
                    }
                    $this->emitShareRax();
                    $asm->movRR(X64::RCX, X64::RAX);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_box_ensure');
                    $asm->addImm(X64::RSP, 32);
                    $asm->leaRip(X64::R10, $label);
                    $asm->movMem0FromR(X64::R10, X64::RAX);
                    $asm->label($already);
                    continue;
                }
                $already = $this->scope->label('static_local_initialized');
                // Zero means not initialized. Mark before evaluating the
                // initializer so recursive entry cannot evaluate it twice.
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromMem0(X64::RAX, X64::R10);
                $asm->cmpImm(X64::RAX, 0);
                $asm->jne($already);
                $asm->movImm(X64::RAX, Value::UNDEF_);
                $asm->movMem0FromR(X64::R10, X64::RAX);
                if ($sv->default !== null) {
                    $this->compileExpr($sv->default);
                } else {
                    $asm->movImm(X64::RAX, Value::NULL_);
                }
                $this->emitShareRax();
                $asm->leaRip(X64::R10, $label);
                $asm->movMem0FromR(X64::R10, X64::RAX);
                $asm->label($already);
            }
            return;
        }
        if ($node instanceof Stmt\Use_ || $node instanceof Stmt\GroupUse) return;
        if ($node instanceof Stmt\Label) {
            $asm->label($this->gotoLabel($node->name->toString()));
            return;
        }
        if ($node instanceof Stmt\Goto_) {
            $asm->jmp($this->gotoLabel($node->name->toString()));
            return;
        }

        $this->unsupported($node);
    }

    private function unsupported(Node $node): void
    {
        $parts = explode('\\', get_class($node));
        $t = end($parts);
        $this->unsupportedMap[$t] = ($this->unsupportedMap[$t] ?? 0) + 1;
        if (getenv('AOT_STRICT_UNSUPPORTED') === '1') {
            $file = $node->getAttribute('aot_src_file', $this->sourceFile ?? '<input>');
            $line = $node->getStartLine() ?: 0;
            throw new \RuntimeException(
                'Unsupported PHP syntax ' . $t . ' at ' . $file . ':' . $line
            );
        }
        if ($node instanceof Expr\FuncCall && $node->name instanceof Node\Name) {
            $fn = strtolower($node->name->toString());
            $this->unsupportedFuncs[$fn] = ($this->unsupportedFuncs[$fn] ?? 0) + 1;
        }
        if (getenv('AOT_DIAG_DETAIL')) {
            $detail = ['type' => $t, 'line' => $node->getStartLine() ?: 0, 'file' => $node->getAttribute('aot_src_file', '')];
            if (($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall)
                && $node->name instanceof Node\Identifier) {
                $detail['name'] = $node->name->toString();
            } elseif ($node instanceof Expr\StaticCall && $node->name instanceof Node\Identifier) {
                $detail['name'] = ($node->class instanceof Node\Name ? $node->class->toString() . '::' : '') . $node->name->toString();
            } elseif ($node instanceof Expr\ClassConstFetch && $node->name instanceof Node\Identifier) {
                $detail['name'] = ($node->class instanceof Node\Name ? $node->class->toString() . '::' : '') . $node->name->toString();
            } elseif ($node instanceof Expr\FuncCall && $node->name instanceof Node\Name) {
                $detail['name'] = $node->name->toString();
            }
            $this->unsupportedDetail[] = $detail;
        }
    }

    /** Detailed skipped-node diagnostics (enabled via AOT_DIAG_DETAIL=1). */
    public function unsupportedDetail(): array
    {
        return $this->unsupportedDetail;
    }

    public function unsupportedReport(): array
    {
        return $this->unsupportedMap;
    }

    /** Skipped function-call names with occurrence counts (compile diagnostics). */
    public function unsupportedFuncs(): array
    {
        return $this->unsupportedFuncs;
    }

    // ---------------------------------------------------------------------
    // Control flow
    // ---------------------------------------------------------------------
    private function compileIf(Node $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        // compileStatement dispatches only Stmt\If_ nodes here.
        $elseifs = $node->elseifs;
        $else = $node->else;
        $hasElse = !empty($elseifs) || $else !== null;
        $endLabel = $s->label('endif');
        $nextLabel = $hasElse ? $s->label('ifnext') : null;
        $s->clearConstStrings();

        $this->compileExpr($node->cond);
        $this->compileToBool();
        $this->emitTempRestoreStatement();
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->jne($hasElse ? $nextLabel : $endLabel);
        $this->compileStatements($node->stmts);
        $asm->jmp($endLabel);

        $count = count($elseifs);
        foreach ($elseifs as $idx => $elseif) {
            $asm->label($nextLabel);
            $s->clearConstStrings();
            $isLast = ($idx === $count - 1);
            if ($else !== null || !$isLast) {
                $nextLabel = $s->label('ifnext');
                $falseTarget = $nextLabel;
            } else {
                $nextLabel = null;
                $falseTarget = $endLabel;
            }
                $this->compileExpr($elseif->cond);
            $this->compileToBool();
            $this->emitTempRestoreStatement();
            $asm->cmpImm(X64::RAX, Value::TRUE_);
            $asm->jne($falseTarget);
            $this->compileStatements($elseif->stmts);
            $asm->jmp($endLabel);
        }
        if ($else !== null) {
            $asm->label($nextLabel);
            $s->clearConstStrings();
            $this->compileStatements($else->stmts);
        }
        $asm->label($endLabel);
        $s->clearConstStrings();
    }

    private function compileWhile(Stmt\While_ $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $cond = $s->label('wcond');
        $body = $s->label('wbody');
        $end = $s->label('wend');
        $s->clearConstStrings();

        $asm->jmp($cond);
        $asm->label($body);
        $s->clearConstStrings();
        $this->breakStack[] = $end;
        $this->continueStack[] = $cond;
        $this->breakDepthStack[] = $this->tryDepth;
        $this->continueDepthStack[] = $this->tryDepth;
        $this->compileStatements($node->stmts);
        array_pop($this->breakStack);
        array_pop($this->continueStack);
        array_pop($this->breakDepthStack);
        array_pop($this->continueDepthStack);
        $asm->label($cond);
        $s->clearConstStrings();
        $this->compileExpr($node->cond);
        $this->compileToBool();
        $this->emitTempRestoreStatement();
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->je($body);
        $asm->label($end);
        $s->clearConstStrings();
    }

    private function compileDo(Stmt\Do_ $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $body = $s->label('dobody');
        $cond = $s->label('docond');
        $end = $s->label('doend');
        $s->clearConstStrings();

        $asm->label($body);
        $s->clearConstStrings();
        $this->breakStack[] = $end;
        $this->continueStack[] = $cond;
        $this->breakDepthStack[] = $this->tryDepth;
        $this->continueDepthStack[] = $this->tryDepth;
        $this->compileStatements($node->stmts);
        array_pop($this->breakStack);
        array_pop($this->continueStack);
        array_pop($this->breakDepthStack);
        array_pop($this->continueDepthStack);
        $asm->label($cond);
        $s->clearConstStrings();
        $this->compileExpr($node->cond);
        $this->compileToBool();
        $this->emitTempRestoreStatement();
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->je($body);
        $asm->label($end);
        $s->clearConstStrings();
    }

    private function compileFor(Stmt\For_ $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        foreach ($node->init as $e) {
            $this->compileExpr($e);
            $this->emitTempRestoreStatement();
        }

        $cond = $s->label('fcond');
        $body = $s->label('fbody');
        $inc = $s->label('finc');
        $end = $s->label('fend');

        $asm->jmp($cond);
        $asm->label($body);
        $s->clearConstStrings();
        $this->breakStack[] = $end;
        $this->continueStack[] = $inc;
        $this->breakDepthStack[] = $this->tryDepth;
        $this->continueDepthStack[] = $this->tryDepth;
        $this->compileStatements($node->stmts);
        array_pop($this->breakStack);
        array_pop($this->continueStack);
        array_pop($this->breakDepthStack);
        array_pop($this->continueDepthStack);
        $asm->label($inc);
        $s->clearConstStrings();
        foreach ($node->loop as $e) {
            $this->compileExpr($e);
            $this->emitTempRestoreStatement();
        }
        $asm->label($cond);
        $s->clearConstStrings();
        if (!empty($node->cond)) {
                $this->compileExpr($node->cond[0]);
            $this->compileToBool();
            $this->emitTempRestoreStatement();
            $asm->cmpImm(X64::RAX, Value::TRUE_);
            $asm->je($body);
        } else {
            $asm->jmp($body);
        }
        $asm->label($end);
        $s->clearConstStrings();
    }

    /**
     * foreach ($arr as [$k =>] $v) { body }
     * Uses scratch slots for array ptr / index / length. The iteration value is
     * read via rt_array_get so it works with the tagged array representation.
     */
    /** Collect simple variables bound by reference in a nested list pattern. */
    private function byRefListTargetNames(Expr\List_ $list): array
    {
        $names = [];
        $stack = [$list];
        while (!empty($stack)) {
            $current = array_pop($stack);
            foreach ($current->items as $item) {
                if (!($item instanceof Node\ArrayItem)) continue;
                if ($item->byRef && $item->value instanceof Expr\Variable
                    && is_string($item->value->name)) {
                    $names[$item->value->name] = true;
                }
                if ($item->value instanceof Expr\List_) $stack[] = $item->value;
            }
        }
        return array_keys($names);
    }

    /** Whether a destructuring target contains a by-reference item. */
    private function listContainsByRefItem(Expr\List_ $list): bool
    {
        foreach ($list->items as $item) {
            if (!($item instanceof Node\ArrayItem)) continue;
            if ($item->byRef) return true;
            if ($item->value instanceof Expr\List_ && $this->listContainsByRefItem($item->value)) {
                return true;
            }
        }
        return false;
    }

    private function compileForeach(Stmt\Foreach_ $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $depth = $this->foreachDepth ?? 0;
        $base = 100 + $depth * 3;
        if ($base + 2 >= Scope::SCRATCH_SLOTS) {
            throw new \RuntimeException('foreach nesting too deep');
        }
        $ptrSlot = $s->scratch($base);
        $idxSlot = $s->scratch($base + 1);
        $lenSlot = $s->scratch($base + 2);
        $elemCls = $this->inferElemClass($node->expr);

        $byRefVariable = !empty($node->byRef)
            && $node->valueVar instanceof Expr\Variable
            && is_string($node->valueVar->name);
        $byRefDestructure = $node->valueVar instanceof Expr\List_
            && $this->listContainsByRefItem($node->valueVar);
        if ($byRefVariable || $byRefDestructure) {
            if ($byRefVariable) {
                // The loop variable remains bound to the final bucket after
                // the loop. Replace its prior alias relationship before iteration.
                $valueName = $node->valueVar->name;
                $s->unlinkConstRefAlias($valueName);
                $s->setConstString($valueName, null);
                $s->setConstArray($valueName, null);
                $s->setConstInt($valueName, null);
            }

            // A referenced bucket can mutate the iterated array through any
            // nested array-dimension expression, including list destructuring.
            // Invalidate facts for the root variable and all reference aliases.
            $iterable = $node->expr;
            while ($iterable instanceof Expr\ArrayDimFetch) {
                $iterable = $iterable->var;
            }
            if ($iterable instanceof Expr\Variable && is_string($iterable->name)) {
                foreach ($s->getConstRefAliases($iterable->name) as $aliasName) {
                    $s->setConstString($aliasName, null);
                    $s->setConstArray($aliasName, null);
                    $s->setConstInt($aliasName, null);
                }
            }
        }

        // Evaluate the iterable once into ptrSlot. By-reference foreach over
        // a variable must keep writing into the original array storage, so
        // detach (copy-on-write) the variable container instead of just
        // sharing it; by-value iteration registers its own owner so modifying
        // the source array in the body copies first.
        $forShare = true;
        // Any detached lvalue container (variable, array element, property,
        // static property) can be iterated by reference: emitDetachContainerValue
        // copies on write and stores the detached array back into the lvalue,
        // so in-place mutations performed by the writeback remain visible there.
        // Previously only plain variables qualified, leaving `foreach ($o->prop
        // as &$v)` writing into a temporary array and losing all updates.
        if (($byRefVariable || $byRefDestructure)
            && ($node->expr instanceof Expr\Variable
                || $node->expr instanceof Expr\ArrayDimFetch
                || $node->expr instanceof Expr\PropertyFetch
                || $node->expr instanceof Expr\StaticPropertyFetch)) {
            $forShare = false;
            $detached = $this->emitDetachContainerValue($node->expr);
            $asm->movRFromBp(X64::RAX, $detached);
            $asm->movToBp($ptrSlot, X64::RAX);
            $this->freeTemps(1);
        } else {
            $this->compileExpr($node->expr);
            $asm->movToBp($ptrSlot, X64::RAX);
            $this->emitShareSlot($ptrSlot);
        }

        // Bind reference targets before entering the loop body. This must
        // happen after evaluating the iterable: even an empty array leaves
        // the loop variable boxed, while code before the foreach still uses
        // its original unboxed representation.
        if ($byRefVariable) {
            $this->emitBoxVar($node->valueVar->name);
        } elseif ($byRefDestructure) {
            foreach ($this->byRefListTargetNames($node->valueVar) as $targetName) {
                $this->emitBoxVar($targetName);
            }
        }

        $iterCls = $this->inferClass($node->expr);
        $isIterator = $this->implementsInterface($iterCls, 'Iterator');
        $isAggregate = $this->implementsInterface($iterCls, 'IteratorAggregate');
        if ($isIterator || $isAggregate) {
            if ($isAggregate) {
                $this->emitCallOnObjSlots('getIterator', $ptrSlot, []);
                $asm->movToBp($ptrSlot, X64::RAX);
            }
            $this->emitForeachObject($node, $ptrSlot, $depth, $forShare);
            return;
        }
        // Unknown static type: dispatch at runtime between Iterator objects
        // (e.g. a generator returned from an untyped call) and arrays.
        $dynamic = ($iterCls === null);
        $objPath = $s->label('fe_obj');
        if ($dynamic) {
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_type_of');
            $asm->addImm(X64::RSP, 32);
            $asm->cmpImm(X64::RAX, Value::encodeInt(5));
            $asm->je($objPath);
        }
        $this->emitForeachArray($node, $ptrSlot, $idxSlot, $lenSlot, $elemCls, $depth, $forShare);
        if ($dynamic) {
            $after = $s->label('fe_done');
            $asm->jmp($after);
            $asm->label($objPath);
            $this->emitForeachObject($node, $ptrSlot, $depth, $forShare);
            $asm->label($after);
        }
    }

    /** Iterate an Iterator / IteratorAggregate object already in $ptrSlot. */
    private function emitForeachObject(Stmt\Foreach_ $node, int $ptrSlot, int $depth, bool $forShare = true): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $this->foreachDepth = $depth + 1;

        $cond = $s->label('fe_cond');
        $body = $s->label('fe_body');
        $inc  = $s->label('fe_inc');
        $end  = $s->label('fe_end');
        $byRefVar = !empty($node->byRef)
            && $node->valueVar instanceof Expr\Variable
            && is_string($node->valueVar->name);
        // Per-call temporary owners (current/key/valid/next return values) are
        // released after each iteration step; the iterable's own temporary
        // owner (if any) stays below this mark until the foreach statement ends.
        $feMark = $this->emitTempMark();

        if ($byRefVar) {
            // PHP only allows by-reference iteration over a generator declared
            // `function &`; other Iterator objects are rejected with an Error
            // and a by-value generator with an Exception.
            $isGen = $s->label('fe_is_gen');
            $notGen = $s->label('fe_not_gen');
            $checkByRef = $s->label('fe_check_byref');
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->testRR(X64::RCX, X64::RCX);
            $asm->je($notGen);
            $asm->movRR(X64::R10, X64::RCX);
            $asm->andImm(X64::R10, 0xF);
            $asm->jne($notGen);
            $asm->movRFromMem0(X64::R10, X64::RCX);
            $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
            $asm->jne($notGen);
            $asm->movR32FromMem32(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
            $asm->andImm(X64::R10, Value::OBJ_FLAG_GENERATOR);
            $asm->jne($checkByRef);
            $asm->label($notGen);
            $this->emitThrowMessage('An iterator cannot be used with foreach by reference');
            $asm->label($checkByRef);
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->movRFromMem32(X64::R10, X64::RCX, GeneratorRuntime::OFF_BYREF);
            $asm->testRR(X64::R10, X64::R10);
            $asm->jne($isGen);
            $this->emitThrowBuiltinException('You can only iterate a generator by-reference if it declared that it yields by-reference');
            $asm->label($isGen);
        }

        $this->emitCallOnObjSlots('rewind', $ptrSlot, []);
        $this->emitTempRestoreTo($feMark);
        $asm->jmp($cond);

        $asm->label($body);
        $this->breakStack[] = $end;
        $this->continueStack[] = $inc;
        $this->breakDepthStack[] = $this->tryDepth;
        $this->continueDepthStack[] = $this->tryDepth;

        $tmp = $this->allocTemps(2);
        if ($byRefVar) {
            // Bind the loop variable to the generator's yielded reference box.
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_gen_current_ref');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($tmp[0], X64::RAX);
        } else {
            $this->emitCallOnObjSlots('current', $ptrSlot, []);
            $asm->movToBp($tmp[0], X64::RAX);
        }
        $this->emitCallOnObjSlots('key', $ptrSlot, []);
        $asm->movToBp($tmp[1], X64::RAX);

        if ($byRefVar) {
            $asm->movRFromBp(X64::RAX, $tmp[0]);
            // Borrow the yielded box into the (already boxed) loop variable,
            // then drop the owner returned by rt_gen_current_ref.
            $this->emitStoreBoxPtrToVar($node->valueVar->name, false);
            $asm->movRFromBp(X64::RCX, $tmp[0]);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $this->scope->setConstString($node->valueVar->name, null);
        } elseif ($node->valueVar instanceof Expr\Variable && is_string($node->valueVar->name)) {
            $asm->movRFromBp(X64::RAX, $tmp[0]);
            $this->emitStoreRaxToVar($node->valueVar->name);
            $this->scope->setConstString($node->valueVar->name, null);
        } elseif ($node->valueVar instanceof Expr\List_) {
            $asm->movRFromBp(X64::RAX, $tmp[0]);
            $slots = $this->listSlots(0);
            if ($slots !== null) {
                $asm->movToBp($slots[0], X64::RAX);
                $this->compileListFromSlot($node->valueVar, 0);
            } else {
                $this->unsupported($node->valueVar);
            }
        }
        if ($node->keyVar !== null && $node->keyVar instanceof Expr\Variable && is_string($node->keyVar->name)) {
            $asm->movRFromBp(X64::RAX, $tmp[1]);
            $this->emitStoreRaxToVar($node->keyVar->name);
            $this->scope->setConstString($node->keyVar->name, null);
        }
        // Loop variables now own their shares; release the current/key
        // temporary owners before executing the loop body.
        $this->emitTempRestoreTo($feMark);
        $this->freeTemps(2);

        $this->compileStatements($node->stmts);
        $this->foreachDepth = $depth;
        array_pop($this->breakStack);
        array_pop($this->continueStack);
        array_pop($this->breakDepthStack);
        array_pop($this->continueDepthStack);

        $asm->label($inc);
        $this->emitCallOnObjSlots('next', $ptrSlot, []);
        $this->emitTempRestoreTo($feMark);

        $asm->label($cond);
        $this->emitCallOnObjSlots('valid', $ptrSlot, []);
        $this->compileToBool();
        $this->emitTempRestoreTo($feMark);
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->je($body);
        $asm->label($end);
        $this->emitTempRestoreMark($feMark);
        if ($forShare) {
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
        }
    }

    /** Iterate an array already in $ptrSlot. */
    private function emitForeachArray(
        Stmt\Foreach_ $node,
        int $ptrSlot,
        int $idxSlot,
        int $lenSlot,
        ?string $elemCls,
        int $depth,
        bool $forShare = true
    ): void {
        $asm = $this->asm;
        $s = $this->scope;
        $this->foreachDepth = $depth + 1;

        $cond = $s->label('fe_cond');
        $body = $s->label('fe_body');
        $inc  = $s->label('fe_inc');
        $end  = $s->label('fe_end');
        $byRef = !empty($node->byRef)
            && $node->valueVar instanceof Expr\Variable
            && is_string($node->valueVar->name);
        $wb = $byRef ? $s->label('fe_wb') : null;
        // Nested by-reference foreach loops must not share their saved
        // cursor keys: an inner loop otherwise overwrites the outer loop's
        // current/next/previous key and can skip buckets or corrupt aliases.
        $keyBase = 128 + $depth * 4;
        $keySlot = $byRef ? $s->scratch($keyBase) : 0;
        $nextKeySlot = $byRef ? $s->scratch($keyBase + 1) : 0;
        $nextNextKeySlot = $byRef ? $s->scratch($keyBase + 2) : 0;
        $prevKeySlot = $byRef ? $s->scratch($keyBase + 3) : 0;
        if ($byRef) {
            // Empty arrays skip the body, but the common epilogue still
            // releases all four cursor keys. Initialize them so an empty
            // by-reference foreach never releases uninitialized stack data.
            foreach ([$keySlot, $nextKeySlot, $nextNextKeySlot, $prevKeySlot] as $slot) {
                $asm->movImm(X64::RAX, Value::NULL_);
                $asm->movToBp($slot, X64::RAX);
            }
        }
        $deletedCurrent = $byRef ? $s->label('fe_inc_deleted_current') : null;
        $incDone = $byRef ? $s->label('fe_inc_done') : null;
        $incNoAnchor = $byRef ? $s->label('fe_inc_no_anchor') : null;
        $incPrevAnchor = $byRef ? $s->label('fe_inc_prev_anchor') : null;
        $incNextNextAnchor = $byRef ? $s->label('fe_inc_next_next_anchor') : null;
        $breakWb = $byRef ? $s->label('fe_break_wb') : null;

        // length = rt_array_len(array)
        $asm->movRFromBp(X64::RCX, $ptrSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_len');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($lenSlot, X64::RAX);
        // index = 0 (tagged)
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->movToBp($idxSlot, X64::RAX);

        $asm->jmp($cond);
        $asm->label($body);
        $this->breakStack[] = $byRef ? $breakWb : $end;
        $this->continueStack[] = $byRef ? $wb : $inc;
        $this->breakDepthStack[] = $this->tryDepth;
        $this->continueDepthStack[] = $this->tryDepth;

        // By-reference foreach binds the variable to the bucket's box.
        if ($byRef) {
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->movRFromBp(X64::RDX, $idxSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_ref_at');
            $asm->addImm(X64::RSP, 32);
            // Borrow the bucket's box: release the previous binding (the
            // placeholder box or the previous iteration's bucket box) and
            // acquire the iteration's own box owner.
            $this->emitStoreBoxPtrToVar($node->valueVar->name, false);
            $s->setConstString($node->valueVar->name, null);
            if ($elemCls !== null) $s->setType($node->valueVar->name, $elemCls);
        } else {
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->movRFromBp(X64::RDX, $idxSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_val_at');
            $asm->addImm(X64::RSP, 32);
            if ($node->valueVar instanceof Expr\Variable && is_string($node->valueVar->name)) {
                $this->emitStoreRaxToVar($node->valueVar->name);
                $s->setConstString($node->valueVar->name, null);
                if ($elemCls !== null) $s->setType($node->valueVar->name, $elemCls);
            } elseif ($node->valueVar instanceof Expr\List_) {
                $slots = $this->listSlots(0);
                if ($slots !== null) {
                    if ($this->listContainsByRefItem($node->valueVar)) {
                        // Detach a shared row and write it back into the
                        // detached outer foreach array before binding nested
                        // references. This preserves COW with outer copies.
                        $rowTemps = $this->allocTemps(2);
                        $rowSlot = $rowTemps[0];
                        $outerKeySlot = $rowTemps[1];
                        $asm->movToBp($slots[0], X64::RAX);
                        $asm->movRFromBp(X64::RCX, $ptrSlot);
                        $asm->movRFromBp(X64::RDX, $idxSlot);
                        $asm->subImm(X64::RSP, 32);
                        $asm->call('rt_array_key_at');
                        $asm->addImm(X64::RSP, 32);
                        $asm->movToBp($outerKeySlot, X64::RAX);
                        $asm->movRFromBp(X64::RAX, $outerKeySlot);
                        $asm->movToBp($slots[1], X64::RAX);
                        $asm->movRFromBp(X64::RCX, $slots[0]);
                        $asm->subImm(X64::RSP, 32);
                        $asm->call('rt_array_cow');
                        $asm->addImm(X64::RSP, 32);
                        $asm->movToBp($rowSlot, X64::RAX);
                        $rowReady = $s->label('fe_list_row_ready');
                        $asm->movRFromBp(X64::R10, $rowSlot);
                        $asm->movRFromBp(X64::R11, $slots[0]);
                        $asm->cmpRR(X64::R10, X64::R11);
                        $asm->je($rowReady);
                        $asm->movRFromBp(X64::RCX, $ptrSlot);
                        $asm->movRFromBp(X64::RDX, $slots[1]);
                        $asm->movRFromBp(X64::R8, $rowSlot);
                        $asm->subImm(X64::RSP, 32);
                        $asm->call('rt_array_set');
                        $asm->addImm(X64::RSP, 32);
                        $asm->movToBp($ptrSlot, X64::RAX);
                        // The parent now owns the row; release the temporary
                        // owner so list binding can mutate the parent row.
                        $asm->movRFromBp(X64::RCX, $rowSlot);
                        $asm->subImm(X64::RSP, 32);
                        $asm->call('rt_release');
                        $asm->addImm(X64::RSP, 32);
                        $asm->label($rowReady);
                        // Destructuring reads and writes through slots[0]. Keep
                        // it pointed at the detached row, not the stale value
                        // returned by rt_array_val_at before the COW split.
                        $asm->movRFromBp(X64::RAX, $rowSlot);
                        $asm->movToBp($slots[0], X64::RAX);
                        $this->freeTemps(1);
                    } else {
                        $asm->movToBp($slots[0], X64::RAX);
                    }
                    $this->compileListFromSlot($node->valueVar, 0);
                    if ($this->listContainsByRefItem($node->valueVar)) {
                        // Binding a missing bucket can COW the row again.
                        // Persist that final row pointer into the outer array.
                        $asm->movRFromBp(X64::RCX, $ptrSlot);
                        $asm->movRFromBp(X64::RDX, $outerKeySlot);
                        $asm->movRFromBp(X64::R8, $slots[0]);
                        $asm->subImm(X64::RSP, 32);
                        $asm->call('rt_array_set');
                        $asm->addImm(X64::RSP, 32);
                        $asm->movToBp($ptrSlot, X64::RAX);
                        $this->freeTemps(1);
                    }
                } else {
                    $this->unsupported($node->valueVar);
                }
            }
        }
        // Preserve both the current and immediate successor keys. If the
        // current bucket is removed, the successor may shift to its slot.
        if ($byRef) {
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->movRFromBp(X64::RDX, $idxSlot);
            $asm->addImm(X64::RDX, 2);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_key_at');
            $asm->addImm(X64::RSP, 32);
            // The iterator must own its saved key: unset() may release the
            // array's copy before the cursor needs to compare it again.
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_share');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($nextKeySlot, X64::RAX);
        }
        // Preserve a second successor as a recovery anchor. A mutation may
        // remove the current bucket and more than one following bucket.
        if ($byRef) {
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->movRFromBp(X64::RDX, $idxSlot);
            $asm->addImm(X64::RDX, 4);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_key_at');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_share');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($nextNextKeySlot, X64::RAX);
        }
        // Preserve the preceding key as a recovery anchor when the forward
        // anchors have also been removed.
        if ($byRef) {
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->movRFromBp(X64::RDX, $idxSlot);
            $asm->subImm(X64::RDX, 2);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_key_at');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_share');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($prevKeySlot, X64::RAX);
        }
        // Preserve the current key: unset() compacts the entry array.
        if ($byRef || ($node->keyVar !== null && $node->keyVar instanceof Expr\Variable && is_string($node->keyVar->name))) {
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->movRFromBp(X64::RDX, $idxSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_key_at');
            $asm->addImm(X64::RSP, 32);
            if ($byRef) {
                $asm->movRR(X64::RCX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_share');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp($keySlot, X64::RAX);
            }
            if ($node->keyVar !== null && $node->keyVar instanceof Expr\Variable && is_string($node->keyVar->name)) {
                $this->emitStoreRaxToVar($node->keyVar->name);
                $s->setConstString($node->keyVar->name, null);
            }
        }

        $this->compileStatements($node->stmts);
        $this->foreachDepth = $depth;
        array_pop($this->breakStack);
        array_pop($this->continueStack);
        array_pop($this->breakDepthStack);
        array_pop($this->continueDepthStack);

        if ($byRef) {
            // Bucket boxes are updated immediately by assignments through the
            // loop variable; deferred writeback would incorrectly undo unset().
            $asm->label($wb);
        }
        $asm->label($inc);
        if ($byRef) {
            // Re-find the current key after mutations. A deleted current key
            // leaves the cursor at its old slot; a shifted current key advances.
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->movRFromBp(X64::RDX, $keySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_find_key');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je($deletedCurrent);
            $asm->addImm(X64::RAX, 2);
            $asm->movToBp($idxSlot, X64::RAX);
            $asm->jmp($incDone);
            $asm->label($deletedCurrent);
            // Prefer the next original key if it survived compaction. This
            // handles deleting the current bucket together with earlier ones.
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->movRFromBp(X64::RDX, $nextKeySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_find_key');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je($incPrevAnchor);
            // The successor may have shifted after earlier buckets were
            // removed; resume at its current physical position.
            $asm->movToBp($idxSlot, X64::RAX);
            $asm->jmp($incDone);
            $asm->label($incPrevAnchor);
            // If the immediate successor was deleted too, prefer the next
            // saved successor before falling back to the preceding key.
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->movRFromBp(X64::RDX, $nextNextKeySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_find_key');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je($incNextNextAnchor);
            $asm->movToBp($idxSlot, X64::RAX);
            $asm->jmp($incDone);
            $asm->label($incNextNextAnchor);
            // If both saved successors are gone, resume just after the
            // preceding key when it survived.
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->movRFromBp(X64::RDX, $prevKeySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_find_key');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je($incNoAnchor);
            $asm->addImm(X64::RAX, 2);
            $asm->movToBp($idxSlot, X64::RAX);
            $asm->jmp($incDone);
            $asm->label($incNoAnchor);
            // All earlier anchors were removed; restart at the first
            // remaining bucket rather than retaining a stale compacted index.
            $asm->movImm(X64::RAX, Value::encodeInt(0));
            $asm->movToBp($idxSlot, X64::RAX);
            $asm->label($incDone);
        } else {
            $asm->movRFromBp(X64::RAX, $idxSlot);
            $asm->addImm(X64::RAX, 2);
            $asm->movToBp($idxSlot, X64::RAX);
        }

        $asm->label($cond);
        if ($byRef) {
            // PHP's by-reference foreach observes elements appended to the
            // iterated array while the loop is running. Re-read its length at
            // each condition check; by-value iteration keeps its snapshot.
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_len');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::R10, X64::RAX);
        } else {
            $asm->movRFromBp(X64::R10, $lenSlot);
        }
        $asm->movRFromBp(X64::RAX, $idxSlot);
        $asm->cmpRR(X64::RAX, X64::R10);      // index - length
        $asm->jl($body);                       // signed: index < length
        if ($byRef) {
            $asm->jmp($end);
            $asm->label($breakWb);
            $asm->jmp($end);
        }
        $asm->label($end);
        if ($byRef) {
            $asm->movRFromBp(X64::RCX, $keySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $asm->movRFromBp(X64::RCX, $nextKeySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $asm->movRFromBp(X64::RCX, $nextNextKeySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $asm->movRFromBp(X64::RCX, $prevKeySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
        }
        if ($forShare) {
            $asm->movRFromBp(X64::RCX, $ptrSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
        }
    }

    /** Write back only while the original foreach key remains present. */
    private function emitForeachArrayWriteback(int $ptrSlot, int $keySlot, string $varName): void
    {
        $asm = $this->asm;
        $skip = $this->scope->label('fe_wb_deleted');
        $asm->movRFromBp(X64::RCX, $ptrSlot);
        $asm->movRFromBp(X64::RDX, $keySlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_find_key');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je($skip);
        $asm->movRFromBp(X64::RDX, $keySlot);
        $this->emitLoadVarIntoRax($varName);
        $asm->movRR(X64::R8, X64::RAX);
        $asm->movRFromBp(X64::RCX, $ptrSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_set');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($ptrSlot, X64::RAX);
        $asm->label($skip);
    }
    /** switch ($x) { case ...; default: ... } compiled as a jump chain. */
    private function compileSwitch(Stmt\Switch_ $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $end = $s->label('sw_end');
        $subjSlot = $s->scratch(12);

        $this->compileExpr($node->cond);
        $asm->movToBp($subjSlot, X64::RAX);
        $swMark = $this->emitTempMark();

        // PHP evaluates only non-default case expressions in source order,
        // then enters the first matching body (or default) and falls through
        // subsequent bodies in source order -- including default when it is
        // placed before the matched case.
        $bodyLabels = [];
        $defaultLabel = null;
        $tests = [];
        foreach ($node->cases as $case) {
            $bodyLabel = $s->label('sw_case_body');
            $bodyLabels[] = [$bodyLabel, $case->stmts];
            if ($case->cond === null) $defaultLabel = $bodyLabel;
            else $tests[] = [$bodyLabel, $case->cond];
        }
        foreach ($tests as [$bodyLabel, $cond]) {
            $this->compileExpr($cond);   // RAX = case value
            $this->emitTempRestoreTo($swMark);
            // PHP switch uses loose equality (==), not strict identity.
            $asm->movRFromBp(X64::RCX, $subjSlot);
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_eqv');
            $asm->addImm(X64::RSP, 32);
            $asm->cmpImm(X64::RAX, Value::TRUE_);
            $asm->je($bodyLabel);
        }
        if ($defaultLabel !== null) $asm->jmp($defaultLabel);
        else $asm->jmp($end);

        $this->breakStack[] = $end;
        $this->continueStack[] = $end;
        $this->breakDepthStack[] = $this->tryDepth;
        $this->continueDepthStack[] = $this->tryDepth;
        foreach ($bodyLabels as [$bodyLabel, $stmts]) {
            $asm->label($bodyLabel);
            $this->compileStatements($stmts);
        }
        array_pop($this->breakStack);
        array_pop($this->continueStack);
        array_pop($this->breakDepthStack);
        array_pop($this->continueDepthStack);
        $asm->label($end);
        $this->emitTempRestoreMark($swMark);
    }

    // ---------------------------------------------------------------------
    // Expressions
    // ---------------------------------------------------------------------
    /**
     * Emit one of PHP's magic constants. Lexical values (line, file, dir,
     * namespace) come from the node / source annotations; routine and class
     * values come from the compiler's emission context.
     */
    private function compileMagicConstant(Scalar\MagicConst $node): void
    {
        $asm = $this->asm;
        if ($node instanceof Scalar\MagicConst\Line) {
            $asm->movImm(X64::RAX, Value::encodeInt($node->getStartLine()));
            return;
        }
        if ($node instanceof Scalar\MagicConst\File) {
            $file = $node->getAttribute('aot_src_file');
            $this->emitLiteralString($file !== null ? (string) $file : (string) $this->sourceFile);
            return;
        }
        if ($node instanceof Scalar\MagicConst\Dir) {
            $dir = $node->getAttribute('aot_src_dir');
            if ($dir === null) $dir = dirname((string) $this->sourceFile);
            $this->emitLiteralString((string) $dir);
            return;
        }
        if ($node instanceof Scalar\MagicConst\Namespace_) {
            $ns = $node->getAttribute('aot_namespace');
            $this->emitLiteralString($ns !== null ? (string) $ns : '');
            return;
        }
        if ($node instanceof Scalar\MagicConst\Function_) {
            $name = $this->constEvalClass !== null ? '' : $this->currentFunctionName;
            $this->emitLiteralString($name);
            return;
        }
        if ($node instanceof Scalar\MagicConst\Method) {
            $name = $this->constEvalClass !== null ? '' : $this->currentMethodName;
            $this->emitLiteralString($name);
            return;
        }
        if ($node instanceof Scalar\MagicConst\Class_) {
            $cls = $this->constEvalClass ?? $this->currentClass;
            $this->emitLiteralString($cls !== null ? $cls : '');
            return;
        }
        if ($node instanceof Scalar\MagicConst\Trait_) {
            $trait = $this->constEvalClass !== null ? null : $this->currentTraitName;
            $this->emitLiteralString($trait !== null ? $trait : '');
            return;
        }
        $this->unsupported($node);
        $asm->movImm(X64::RAX, Value::NULL_);
    }

    /**
     * Compile-time constant string value of an expression, when statically
     * known: string literals, variables tracked by Scope, and concatenations
     * of those. Used to resolve dynamic names without runtime tables.
     */
    private function constStringOf(?Node $expr): ?string
    {
        if ($expr instanceof Scalar\String_) return $expr->value;
        if ($expr instanceof Expr\Variable && is_string($expr->name)) {
            return $this->scope->getConstString($expr->name);
        }
        if ($expr instanceof Expr\Concat || $expr instanceof Expr\BinaryOp\Concat) {
            $l = $this->constStringOf($expr->left);
            $r = $this->constStringOf($expr->right);
            if ($l !== null && $r !== null) return $l . $r;
        }
        if ($expr instanceof Expr\ArrayDimFetch) {
            $idx = $this->constIntOf($expr->dim);
            if ($idx === null) $idx = $this->constStringOf($expr->dim);
            if ($idx !== null) {
                if ($expr->var instanceof Expr\Array_) {
                    $nextIndex = 0;
                    $values = [];
                    foreach ($expr->var->items as $item) {
                        if (!(($item instanceof Node\ArrayItem) && !$item->unpack && !$item->byRef)) return null;
                        if ($item->key === null) {
                            $key = $nextIndex++;
                        } else {
                            $key = $this->constIntOf($item->key);
                            if ($key === null) $key = $this->constStringOf($item->key);
                            if ($key === null) return null;
                            $key = $this->normalizeArrayKey($key);
                            if (is_int($key) && $key >= $nextIndex) $nextIndex = $key + 1;
                        }
                        // PHP array literals keep the last value for duplicate keys.
                        $values[$key] = $item->value;
                    }
                    if (array_key_exists($idx, $values)) {
                        return $this->constStringOf($values[$idx]);
                    }
                }
                if ($expr->var instanceof Expr\Variable && is_string($expr->var->name)) {
                    $refName = $this->scope->getConstArrayRefVar($expr->var->name, $idx);
                    if ($refName !== null) return $this->scope->getConstString($refName);
                    $arr = $this->scope->getConstArray($expr->var->name);
                    if ($arr !== null && array_key_exists($idx, $arr)) return $arr[$idx];
                }
            }
        }
        return null;
    }

    /** Constant integer value of an expression, or null when not statically known. */
    private function constIntOf(?Node $expr): ?int
    {
        if ($expr instanceof Scalar\Int_) return $expr->value;
        if ($expr instanceof Expr\UnaryMinus) {
            $v = $this->constIntOf($expr->expr);
            return $v === null ? null : -$v;
        }
        if ($expr instanceof Expr\Variable && is_string($expr->name)) {
            return $this->scope->getConstInt($expr->name);
        }
        return null;
    }

    /** Variable name of a Variable node; dynamic names (`$$expr`) are unsupported. */
    private function varNameOf(Node $node): ?string
    {
        if (!($node instanceof Expr\Variable)) return null;
        return is_string($node->name) ? $node->name : null;
    }

    /** Normalize an explicit PHP array key using PHP's native key-casting rules. */
    private function normalizeArrayKey($key)
    {
        $normalized = [];
        $normalized[$key] = true;
        foreach ($normalized as $actualKey => $_) return $actualKey;
        return $key;
    }

    /** Update constant-string tracking after assigning $expr to $name. */
    private function recordVarStringAssign(string $name, Node $expr): void
    {
        // Most assignments cannot produce a compile-time string or integer.
        // Avoid entering the recursive constant evaluators for unrelated AST nodes.
        $constString = null;
        if ($expr instanceof Scalar\String_ || $expr instanceof Expr\Variable
            || $expr instanceof Expr\Concat || $expr instanceof Expr\BinaryOp\Concat
            || $expr instanceof Expr\ArrayDimFetch) {
            $constString = $this->constStringOf($expr);
        }
        $this->scope->setConstString($name, $constString);

        $constInt = null;
        if ($expr instanceof Scalar\Int_
            || $expr instanceof Expr\UnaryMinus || $expr instanceof Expr\Variable) {
            $constInt = $this->constIntOf($expr);
        }
        $this->scope->setConstInt($name, $constInt);
        $isNull = $expr instanceof Expr\ConstFetch
            && strtolower($expr->name->toString()) === 'null';
        if ($expr instanceof Expr\Variable && is_string($expr->name)) {
            $isNull = $this->scope->isConstNull($expr->name);
        }
        $this->scope->setConstNull($name, $isNull);
        if ($expr instanceof Expr\Array_) {
            $values = [];
            $refVars = [];
            $nextIndex = 0;
            foreach ($expr->items as $item) {
                if (!(($item instanceof Node\ArrayItem) && !$item->unpack)) { $values = null; $refVars = []; break; }
                if ($item->key === null) {
                    $key = $nextIndex++;
                } else {
                    $key = $this->constIntOf($item->key);
                    if ($key === null) $key = $this->constStringOf($item->key);
                    if ($key === null) { $values = null; $refVars = []; break; }
                    $key = $this->normalizeArrayKey($key);
                    if (is_int($key) && $key >= $nextIndex) $nextIndex = $key + 1;
                }
                if ($item->byRef) {
                    if ($item->value instanceof Expr\Variable && is_string($item->value->name)) {
                        $refVars[$key] = $item->value->name;
                    } else {
                        unset($refVars[$key]);
                    }
                    $values = null;
                } else {
                    unset($refVars[$key]);
                    if ($values !== null) $values[$key] = $this->constStringOf($item->value);
                }
            }
            $this->scope->setConstArray($name, $values);
            $this->scope->setConstArrayRefVars($name, $refVars);
        } else {
            $this->scope->setConstArray($name, null);
        }
    }

    /** Record all variable metadata derived from an assigned expression. */
    /** Clear compile-time facts after an operation replaces a variable's value. */
    private function clearVarAssignmentMetadata(string $targetName): void
    {
        $this->scope->setClosureVar($targetName, false);
        $this->scope->setGeneratorClosureVar($targetName, false);
        $this->scope->setCallableByRef($targetName, null);
        $this->scope->setType($targetName, null);
        $this->scope->setElemType($targetName, null);
        $this->scope->setCallableReturn($targetName, null);
        $this->scope->setConstString($targetName, null);
        $this->scope->setConstArray($targetName, null);
        $this->scope->setConstInt($targetName, null);
        $this->scope->setConstNull($targetName, false);
    }

    private function recordVarAssignmentMetadata(string $targetName, Node $expr): void
    {
        $genClosure = false;
        if ($expr instanceof Expr\Closure) {
            $genClosure = $this->containsYield($expr->stmts);
        } elseif ($expr instanceof Expr\Variable && is_string($expr->name)) {
            $genClosure = $this->scope->isGeneratorClosureVar($expr->name);
        } elseif ($expr instanceof Expr\FuncCall && $expr->name instanceof Node\Name) {
            $fnLower = strtolower($expr->name->toString());
            $nsAttr = $expr->name->getAttribute('namespacedName');
            if ($nsAttr instanceof Node\Name) {
                $nsLower = strtolower($nsAttr->toString());
                if (!empty($this->functionGeneratorClosures[$nsLower])) $genClosure = true;
            }
            if (!empty($this->functionGeneratorClosures[$fnLower])) $genClosure = true;
        }
        $firstClassCallable = $this->isFirstClassCallableExpr($expr);
        $holdsClosure = $genClosure
            || $expr instanceof Expr\Closure || $expr instanceof Expr\ArrowFunction
            || $firstClassCallable
            || ($expr instanceof Expr\Variable && is_string($expr->name)
                && $this->scope->isClosureVar($expr->name));
        $this->scope->setClosureVar($targetName, $holdsClosure);
        $this->scope->setGeneratorClosureVar($targetName, $holdsClosure && $genClosure);
        // Preserve by-reference parameter metadata for closure assignments and copies.
        $callableByRef = null;
        if ($expr instanceof Expr\Closure || $expr instanceof Expr\ArrowFunction) {
            $callableByRef = [];
            foreach ($expr->params as $paramIndex => $param) {
                if (!empty($param->byRef)) $callableByRef[$paramIndex] = true;
                if (!empty($param->variadic) && !empty($param->byRef)) {
                    $callableByRef['variadic_from'] = $paramIndex;
                }
            }
        } elseif ($expr instanceof Expr\Variable && is_string($expr->name)) {
            $callableByRef = $this->scope->getCallableByRef($expr->name);
        }
        $this->scope->setCallableByRef($targetName, $holdsClosure ? $callableByRef : null);
        if ($firstClassCallable) {
            $this->scope->setType($targetName, null);
            $this->scope->setElemType($targetName, null);
            $this->scope->setCallableReturn($targetName, $this->inferFirstClassReturn($expr));
        } else {
            $this->scope->setType($targetName, $this->inferClass($expr));
            $this->scope->setElemType($targetName, $this->inferElemClass($expr));
            $this->scope->setCallableReturn($targetName, null);
        }
        $this->recordVarStringAssign($targetName, $expr);
    }

    private function compileExpr(Node $node): void
    {
        // Detailed expression profiling is enabled only by the diagnostic trace
        // callback. Keep the production path free of clock reads and callbacks.
        if ($this->traceCb === null) {
            $this->compileExprBody($node);
            return;
        }

        $expressionClass = get_class($node);
        // Split function-call samples by resolved source-level name so the
        // dominant call-lowering paths can be identified without guessing.
        if ($node instanceof Expr\FuncCall) {
            $callee = $node->name instanceof Node\Name
                ? strtolower($node->name->toString())
                : '{dynamic}';
            $expressionClass .= ':' . $callee;
        } elseif ($node instanceof Expr\New_) {
            // Split constructor lowering by source class without resolving it;
            // resolving names here would add diagnostic-only compiler work.
            $className = $node->class instanceof Node\Name
                ? strtolower($node->class->toString())
                : '{dynamic}';
            $expressionClass .= ':' . $className;
        } elseif ($node instanceof Expr\MethodCall || $node instanceof Expr\StaticCall) {
            $method = $node->name instanceof Node\Identifier
                ? strtolower($node->name->toString())
                : '{dynamic}';
            $expressionClass .= ':' . $method;
        }
        ($this->traceCb)('EX+:' . $expressionClass);
        try {
            $this->compileExprBody($node);
        } finally {
            // Balance the profiling stack even when expression lowering throws.
            ($this->traceCb)('EX-:' . $expressionClass);
        }
    }

    private function compileExprBody(Node $node): void
    {
        $asm = $this->asm;

        // Count expression kinds only when diagnostic tracing is enabled; this
        // avoids timing calls and leaves normal compilation unchanged.
        if ($this->traceCb !== null) ($this->traceCb)('EX:' . get_class($node));

        // Common scalar literals come before the rare magic-constant branch.
        // Int_ is the concrete integer node emitted by php-parser v5; retain
        // LNumber for compatibility with older parser ASTs.
        if ($node instanceof Scalar\Int_) {
            $asm->movImm(X64::RAX, Value::encodeInt($node->value));
            return;
        }

        // Variable expressions are the second most common node after
        // integers in the self-hosted compiler. Check them before the less
        // frequent float and string literal cases.
        if ($node instanceof Expr\Variable) {
            $vn = $this->varNameOf($node);
            if ($vn !== null) {
                $this->emitLoadVarIntoRax($vn);
                return;
            }
        }

        if ($node instanceof Scalar\Float_) {
            // Pre-built immutable static float object (saturated refcount).
            $asm->leaRip(X64::RAX, $this->staticFloatLabel((float) $node->value));
            return;
        }

        if ($node instanceof Scalar\String_) {
            // Pre-built static string object: no heap copy per evaluation.
            $asm->leaRip(X64::RAX, $this->staticStringLabel($node->value));
            return;
        }

        if ($node instanceof Scalar\MagicConst) {
            $this->compileMagicConstant($node);
            return;
        }

        if ($node instanceof Scalar\InterpolatedString) {
            $this->compileInterpolated($node);
            return;
        }

        if ($node instanceof Expr\ConstFetch) {
            $raw = $node->name->toString();
            $name = strtolower($raw);
            $map = ['true' => Value::TRUE_, 'false' => Value::FALSE_, 'null' => Value::NULL_];
            if (isset($map[$name])) {
                $asm->movImm(X64::RAX, $map[$name]);
                return;
            }
            $label = null;
            $ns = $node->name->getAttribute('namespacedName');
            if ($ns instanceof Node\Name) {
                $label = $this->globalConsts[$ns->toString()] ?? null;
            }
            if ($label === null) {
                $label = $this->globalConsts[$raw] ?? $this->globalConsts[$name] ?? null;
            }
            if ($label === null && isset($this->defineConsts[$raw])) {
                $label = $this->defineConsts[$raw];
            }
            if ($label !== null) {
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromMem0(X64::RAX, X64::R10);
                return;
            }
            if ($this->emitBuiltinConstant($raw)) return;
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }

        if ($node instanceof Expr\Assign) {
            if ($node->var instanceof Expr\Variable) {
                $targetName = $this->varNameOf($node->var);
                if ($targetName === null) {
                    $this->unsupported($node);
                    $asm->movImm(X64::RAX, Value::NULL_);
                    return;
                }
                // `$v = $v . $x . ...`: the classic accumulate-a-string loop
                // (`$out = $out . $c`, str_repeat, strtr, ...). Lowering it
                // to the in-place rt_append2 chain keeps such loops O(n) in
                // time and heap instead of copying the whole string on every
                // iteration (native stage1 audited 7.6GB for one str_repeat).
                if ($node->expr instanceof Expr\BinaryOp\Concat) {
                    $chain = [];
                    $cur = $node->expr;
                    while ($cur instanceof Expr\BinaryOp\Concat) {
                        $chain[] = $cur->right;
                        $cur = $cur->left;
                    }
                    if ($cur instanceof Expr\Variable && is_string($cur->name)
                        && $cur->name === $targetName) {
                        $this->emitLoadVarIntoRax($targetName);
                        for ($ci = count($chain) - 1; $ci >= 0; $ci--) {
                            $slot = $this->allocTemps(1)[0];
                            $asm->movToBp($slot, X64::RAX);
                            $this->compileExpr($chain[$ci]);
                            $asm->movRR(X64::RDX, X64::RAX);
                            $asm->movRFromBp(X64::RCX, $slot);
                            $this->freeTemps(1);
                            $asm->subImm(X64::RSP, 32);
                            $asm->call('rt_append2');
                            $asm->addImm(X64::RSP, 32);
                        }
                        $this->emitStoreRaxRawToVarOrBox($targetName);
                        $this->clearVarAssignmentMetadata($targetName);
                        return;
                    }
                }
                $this->compileExpr($node->expr);
                // Fresh allocations and call results are owned by a frame
                // temporary slot; the variable acquires its own owner and the
                // temporary is dropped at statement completion.
                $this->emitStoreRaxToVar($targetName);
                $this->recordVarAssignmentMetadata($targetName, $node->expr);
                return;
            }
            if ($node->var instanceof Expr\ArrayDimFetch) {
                $this->compileArrayDimAssign($node->var, $node->expr);
                return;
            }
            if ($node->var instanceof Expr\PropertyFetch) {
                $this->compilePropertyAssign($node->var, $node->expr, null, true);
                return;
            }
            if ($node->var instanceof Expr\StaticPropertyFetch) {
                $this->compileStaticPropertyAssign($node->var, $node->expr, null, true);
                return;
            }
            if ($node->var instanceof Expr\List_) {
                $this->compileListAssign($node->var, $node->expr);
                return;
            }
        }

        // Null-coalescing assignment: $x ??= expr.
        if ($node instanceof Expr\AssignOp\Coalesce) { $this->compileCoalesceAssign($node); return; }
        // Compound assignment ($x += 1, $s .= "a", ...): read-modify-write.
        if ($node instanceof Expr\AssignOp) { $this->compileAssignOp($node); return; }
        // Reference assignment: $b = &$a.
        if ($node instanceof Expr\AssignRef) { $this->compileAssignRef($node); return; }

        // Most frequent expression kinds first: hoisted ahead of the rarer
        // unary/cast/nullsafe/match checks so the common compileExpr calls
        // (function/method calls, subscripting, property access, array
        // literals, new) pay fewer instanceof dispatches. None of these is a
        // subclass of the branches above or below (Nullsafe* are distinct).
        if ($node instanceof Expr\FuncCall) { $this->compileFuncCall($node); return; }
        if ($node instanceof Expr\MethodCall) { $this->compileMethodCall($node); return; }
        if ($node instanceof Expr\ArrayDimFetch) { $this->compileArrayDimFetch($node); return; }
        if ($node instanceof Expr\PropertyFetch) { $this->compilePropertyFetch($node); return; }
        if ($node instanceof Expr\StaticPropertyFetch) { $this->compileStaticPropertyFetch($node); return; }
        if ($node instanceof Expr\StaticCall) { $this->compileStaticCall($node); return; }
        if ($node instanceof Expr\ClassConstFetch) { $this->compileClassConstFetch($node); return; }
        if ($node instanceof Expr\New_) { $this->compileNew($node); return; }
        if ($node instanceof Expr\Array_) { $this->compileArrayCreate($node); return; }

        // Pre/post increment & decrement.
        if ($node instanceof Expr\PostInc || $node instanceof Expr\PreInc ||
            $node instanceof Expr\PostDec || $node instanceof Expr\PreDec) {
            $this->compileIncDec($node); return;
        }

        // Unary operators.
        if ($node instanceof Expr\UnaryMinus) {
            $this->compileExpr($node->expr);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_neg_num');
            $asm->addImm(X64::RSP, 32);
            return;
        }
        if ($node instanceof Expr\UnaryPlus) {
            $this->compileExpr($node->expr);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_unary_plus');
            $asm->addImm(X64::RSP, 32);
            return;
        }
        if ($node instanceof Expr\BitwiseNot) {
            // PHP applies ~ bytewise when the operand is a string, otherwise
            // converts to int and inverts all bits.
            [$slot] = $this->allocTemps(1);
            $this->compileExpr($node->expr);
            $asm->movToBp($slot, X64::RAX);
            $strPath = null;
            $intPath = null;
            $bitNotDone = null;
            if (isset($this->functions['_aot_bitwise_not_str'])) {
                $strPath = $this->scope->label('bnot_str');
                $intPath = $this->scope->label('bnot_int');
                $bitNotDone = $this->scope->label('bnot_done');
                $asm->movRFromBp(X64::RCX, $slot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_type_of');
                $asm->addImm(X64::RSP, 32);
                $asm->cmpImm(X64::RAX, Value::encodeInt(3));   // string
                $asm->jne($intPath);
                $asm->label($strPath);
                $asm->movRFromBp(X64::RCX, $slot);
                $asm->subImm(X64::RSP, 32);
                $asm->call($this->functions['_aot_bitwise_not_str']);
                $asm->addImm(X64::RSP, 32);
                $asm->jmp($bitNotDone);
                $asm->label($intPath);
            }
            $asm->movRFromBp(X64::RCX, $slot);
            $this->freeTemps(1);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_to_int_value');
            $asm->addImm(X64::RSP, 32);
            $asm->sarImm(X64::RAX, 1);
            $asm->not(X64::RAX);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            if ($bitNotDone !== null) $asm->label($bitNotDone);
            return;
        }
        if ($node instanceof Expr\BooleanNot) {
            $this->compileExpr($node->expr);
            $this->compileToBool();              // RAX = TRUE_/FALSE_
            // Flip: input TRUE_ (ZF=1) -> FALSE_; input FALSE_ (ZF=0) -> TRUE_.
            $asm->cmpImm(X64::RAX, Value::TRUE_);
            $asm->movImm(X64::RAX, Value::TRUE_);   // default: was FALSE_ -> TRUE_
            $asm->movImm(X64::R11, Value::FALSE_);
            $asm->raw(self::CMOVE_RAX_R11);          // was TRUE_ (ZF=1) -> FALSE_
            return;
        }

        // Short-circuit logical operators (must be checked before generic BinaryOp).
        if ($node instanceof Expr\BinaryOp\BooleanAnd || $node instanceof Expr\BinaryOp\BooleanOr
            || $node instanceof Expr\BinaryOp\LogicalAnd || $node instanceof Expr\BinaryOp\LogicalOr) {
            $this->compileLogicalOp($node); return;
        }
        if ($node instanceof Expr\BinaryOp\LogicalXor) {
            $this->compileLogicalXor($node); return;
        }
        // Null coalescing.
        if ($node instanceof Expr\BinaryOp\Coalesce) { $this->compileCoalesce($node); return; }
        // Generic binary operators (arithmetic/concat/comparison/bitwise).
        // Must stay after the specific BinaryOp subclasses above.
        if ($node instanceof Expr\BinaryOp) { $this->compileBinaryOp($node); return; }
        // Ternary.
        if ($node instanceof Expr\Ternary) { $this->compileTernary($node); return; }
        // isset() / empty().
        if ($node instanceof Expr\Isset_) { $this->compileIsset($node); return; }
        if ($node instanceof Expr\Empty_) { $this->compileEmpty($node); return; }
        // instanceof.
        if ($node instanceof Expr\Instanceof_) { $this->compileInstanceof($node); return; }
        // PHP 8 expressions.
        if ($node instanceof Expr\Match_) { $this->compileMatch($node); return; }
        if ($node instanceof Expr\NullsafePropertyFetch) { $this->compileNullsafePropertyFetch($node); return; }
        if ($node instanceof Expr\NullsafeMethodCall) { $this->compileNullsafeMethodCall($node); return; }

        if ($node instanceof Expr\Cast\Int_ || $node instanceof Expr\Cast\Double ||
            $node instanceof Expr\Cast\String_ ||
            $node instanceof Expr\Cast\Bool_ || $node instanceof Expr\Cast\Array_) {
            $this->compileCast($node);
            return;
        }
        if ($node instanceof Expr\Clone_) { $this->compileClone($node); return; }
        if ($node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction) {
            $this->compileClosureCreate($node); return;
        }
        if ($node instanceof Expr\Yield_) {
            $this->compileYield($node); return;
        }
        if ($node instanceof Expr\YieldFrom) {
            $this->compileYieldFrom($node);
            return;
        }
        if ($node instanceof Expr\Exit_) {
            if ($node->expr !== null) $this->compileExpr($node->expr);
            else $asm->movImm(X64::RAX, Value::encodeInt(0));
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_exit');
            $asm->addImm(X64::RSP, 32);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        if ($node instanceof Expr\Throw_) {
            $this->compileExpr($node->expr);
            // Attach throw-site file/line to standard Exception/Error objects
            // when the thrown class is statically known.
            $thrownCls = $this->inferClass($node->expr);
            if ($thrownCls !== null && isset($this->classes[$thrownCls]['propIndex'])) {
                $pi = $this->classes[$thrownCls]['propIndex'];
                $hasLine = isset($pi['line']);
                $hasFile = isset($pi['file']);
                if ($hasLine || $hasFile) {
                    $excSlot = $this->allocTemps(1)[0];
                    $asm->movToBp($excSlot, X64::RAX);
                    if ($hasLine) {
                        $lineOff = Value::OBJECT_PROPERTIES_OFFSET + $pi['line'] * 8;
                        $asm->movImm(X64::R11, Value::encodeInt($node->getStartLine()));
                        $asm->movRFromBp(X64::R10, $excSlot);
                        $asm->movMem32FromR(X64::R10, $lineOff, X64::R11);
                    }
                    if ($hasFile) {
                        $fileOff = Value::OBJECT_PROPERTIES_OFFSET + $pi['file'] * 8;
                        $srcFile = $node->getAttribute('aot_src_file', $this->sourceFile ?? '<input>');
                        $this->emitLiteralString((string)$srcFile);
                        $asm->movRFromBp(X64::R10, $excSlot);
                        $asm->movMem32FromR(X64::R10, $fileOff, X64::RAX);
                    }
                    $asm->movRFromBp(X64::RAX, $excSlot);
                    $this->freeTemps(1);
                }
            }
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_throw');
            $asm->addImm(X64::RSP, 32);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        if ($node instanceof Expr\Include_) {
            $this->compileIncludeExpr($node); return;
        }
        if ($node instanceof Expr\Print_) {
            $this->compileExpr($node->expr);
            $this->convertRaxToString($this->inferClass($node->expr));
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_print');
            $asm->addImm(X64::RSP, 32);
            $asm->movImm(X64::RAX, Value::encodeInt(1));
            return;
        }
        // `@expr`: error suppression has no runtime effect in the AOT model.
        if ($node instanceof Expr\ErrorSuppress) {
            $this->compileExpr($node->expr); return;
        }
        // Backtick shell execution: compile as shell_exec(concat(parts)).
        if ($node instanceof Expr\ShellExec) {
            $arg = null;
            foreach ($node->parts as $part) {
                if ($part instanceof \PhpParser\Node\InterpolatedStringPart) {
                    $p = new Scalar\String_($part->value);
                } else {
                    $p = $part;
                }
                $arg = $arg === null ? $p : new Expr\BinaryOp\Concat($arg, $p);
            }
            if ($arg === null) $arg = new Scalar\String_('');
            $this->compileFuncCall(new Expr\FuncCall(
                new Node\Name('shell_exec'),
                [new Node\Arg($arg)]
            ));
            return;
        }

        $this->unsupported($node);
        $asm->movImm(X64::RAX, Value::NULL_);
    }

    /**
     * Materialize the reference box for a by-reference `yield` value.
     * Leaves an owned TYPE_REF box pointer in RAX. Lvalue forms promote the
     * underlying storage (variable / array bucket / property / static
     * property) so writes through the yielded reference reach it; other
     * expressions use a private temporary box like PHP's temporary reference.
     */
    private function emitYieldRefBox(Node $expr): void
    {
        $asm = $this->asm;
        if ($expr instanceof Expr\Variable && is_string($expr->name) && $expr->name !== 'this') {
            $this->emitBoxVar($expr->name);
            $this->emitLoadVarRawIntoRax($expr->name);
            // Give the caller (the yield slot transfer) its own box owner.
            $this->emitShareRax();
            return;
        }
        if ($expr instanceof Expr\StaticPropertyFetch) {
            $label = $this->staticPropLabel($expr);
            if ($label !== null && $expr->class instanceof Node\Name
                && $expr->name instanceof Node\Identifier) {
                $className = $this->resolveClassName($expr->class);
                $propertyName = $expr->name->toString();
                $meta = $className !== null ? ($this->classes[$className]['staticProps'][$propertyName] ?? null) : null;
                if ($meta !== null) {
                    $accessError = $this->propertyAccessError([
                        'propVisibility' => [$propertyName => $meta['visibility'] ?? 'public'],
                        'propOwners' => [$propertyName => $meta['owner'] ?? $className],
                    ], $propertyName, null);
                    if ($accessError !== null) throw new \RuntimeException($accessError);
                }
                $this->emitStaticPropAddress($expr, X64::RCX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_prop_ref_ensure');
                $asm->addImm(X64::RSP, 32);
                return;
            }
        } elseif ($expr instanceof Expr\PropertyFetch) {
            $this->emitRefPropEnsure($expr);
            return;
        } elseif ($expr instanceof Expr\ArrayDimFetch) {
            $this->emitRefArrayDimBox($expr);
            return;
        }
        // Non-lvalue expression (literal, call, operator): private box holding
        // an independent value owner; writes through the reference are local.
        $this->compileExpr($expr);
        $this->emitShareRax();
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_ensure');
        $asm->addImm(X64::RSP, 32);
    }

    /**
     * Compile `yield [key =>] value`. R13 holds the generator object while a
     * generator body runs. rt_gen_yield saves the yielded pair, suspends the
     * native stack and returns the value sent into the generator.
     */
    private function compileYield(Expr\Yield_ $node): void
    {
        $asm = $this->asm;
        if (!$this->inGeneratorBody) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $byRefGen = $this->currentGeneratorByRef;
        $tmp = $this->allocTemps(2);
        [$keySlot, $valSlot] = $tmp;
        if ($node->key !== null) {
            $this->compileExpr($node->key);
            $asm->movToBp($keySlot, X64::RAX);
        } else {
            $asm->movImm(X64::RAX, Value::UNDEF_);
            $asm->movToBp($keySlot, X64::RAX);
        }
        if ($byRefGen) {
            if ($node->value !== null) {
                $this->emitYieldRefBox($node->value);
            } else {
                $asm->movImm(X64::RAX, Value::NULL_);
                $asm->movRR(X64::RCX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_box_ensure');
                $asm->addImm(X64::RSP, 32);
            }
            $asm->movToBp($valSlot, X64::RAX);
        } elseif ($node->value !== null) {
            $this->compileExpr($node->value);
            $asm->movToBp($valSlot, X64::RAX);
        } else {
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->movToBp($valSlot, X64::RAX);
        }
        $asm->movRFromBp(X64::RDX, $valSlot);
        $asm->movRFromBp(X64::R8, $keySlot);
        $asm->movRR(X64::RCX, X64::R13);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_yield');
        $asm->addImm(X64::RSP, 32);
        if ($byRefGen) {
            // OFF_CUR now owns its own share of the box; drop the caller's
            // temporary owner while preserving the sent value in RAX.
            $asm->subImm(X64::RSP, 48);
            $asm->movToRsp32(32, X64::RAX);
            $asm->movRFromBp(X64::RCX, $valSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $asm->movRFromRsp32(X64::RAX, 32);
            $asm->addImm(X64::RSP, 48);
        }
        $this->freeTemps(2);
    }

    /**
     * Compile `yield from $expr`. Arrays and Iterator/IteratorAggregate
     * Traversables are delegated through a raw yield loop (no outer auto-key
     * changes); Generator delegates run through rt_gen_yield_from which
     * forwards send()/throw() and returns the inner return value.
     */
    private function compileYieldFrom(Expr\YieldFrom $node): void
    {
        $asm = $this->asm;
        if (!$this->inGeneratorBody) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        if ($this->currentGeneratorByRef) {
            throw new \RuntimeException('Cannot use "yield from" inside a by-reference generator');
        }
        $s = $this->scope;
        $tmp = $this->allocTemps(6);
        [$iterSlot, $idxSlot, $lenSlot, $keySlot, $valSlot, $resSlot] = $tmp;
        $end = $s->label('yf_end');
        $arrPath = $s->label('yf_arr');
        $objPath = $s->label('yf_obj');
        $genPath = $s->label('yf_gen');
        $travPath = $s->label('yf_trav');
        $notAgg = $s->label('yf_not_agg');
        $iterCond = $s->label('yf_iter_cond');
        $iterDone = $s->label('yf_iter_done');
        $invalid = $s->label('yf_invalid');

        $this->compileExpr($node->expr);
        $asm->movToBp($iterSlot, X64::RAX);

        // Dispatch on runtime type: array (4) or object (5).
        $asm->movRFromBp(X64::RCX, $iterSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_type_of');
        $asm->addImm(X64::RSP, 32);
        $asm->cmpImm(X64::RAX, Value::encodeInt(4));
        $asm->je($arrPath);
        $asm->cmpImm(X64::RAX, Value::encodeInt(5));
        $asm->je($objPath);
        $asm->jmp($invalid);

        // ---- array delegation ----
        $asm->label($arrPath);
        $asm->movRFromBp(X64::RCX, $iterSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_len');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($lenSlot, X64::RAX);
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->movToBp($idxSlot, X64::RAX);
        $arrCond = $s->label('yf_arr_cond');
        $arrBody = $s->label('yf_arr_body');
        $asm->jmp($arrCond);
        $asm->label($arrBody);
        $asm->movRFromBp(X64::RCX, $iterSlot);
        $asm->movRFromBp(X64::RDX, $idxSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_val_at');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($valSlot, X64::RAX);
        $asm->movRFromBp(X64::RCX, $iterSlot);
        $asm->movRFromBp(X64::RDX, $idxSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_key_at');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::R8, X64::RAX);
        $asm->movRFromBp(X64::RDX, $valSlot);
        $asm->movRR(X64::RCX, X64::R13);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_yield_raw');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, $idxSlot);
        $asm->addImm(X64::RAX, 2);
        $asm->movToBp($idxSlot, X64::RAX);
        $asm->label($arrCond);
        $asm->movRFromBp(X64::RAX, $idxSlot);
        $asm->movRFromBp(X64::R10, $lenSlot);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->jl($arrBody);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movToBp($resSlot, X64::RAX);
        $asm->jmp($end);

        // ---- object delegation ----
        $asm->label($objPath);
        $asm->movRFromBp(X64::R10, $iterSlot);
        $asm->movRFromMem32(X64::R10, X64::R10, Value::OBJECT_CLASS_ID_OFFSET); // runtime classId
        $genIds = $this->classes['Generator']['descendantIds']
            ?? (isset($this->classes['Generator']) ? [$this->classes['Generator']['classId']] : []);
        foreach ($genIds as $gid) {
            $asm->movImm(X64::R11, $gid);
            $asm->cmpRR(X64::R10, X64::R11);
            $asm->je($genPath);
        }
        $travIds = $this->interfaces['Traversable']['descendantIds'] ?? [];
        foreach ($travIds as $tid) {
            $asm->movImm(X64::R11, $tid);
            $asm->cmpRR(X64::R10, X64::R11);
            $asm->je($travPath);
        }
        $asm->jmp($invalid);

        // Generator inner: native delegation with send/throw forwarding.
        $asm->label($genPath);
        $asm->movRFromBp(X64::RDX, $iterSlot);
        $asm->movRR(X64::RCX, X64::R13);
        $asm->movImm(X64::R8, $this->classes['Error']['classId'] ?? Value::encodeInt(0));
        $errPropCount = count($this->classes['Error']['props'] ?? []);
        if ($errPropCount < 2) $errPropCount = 2;
        $asm->movImm(X64::R9, Value::encodeInt($errPropCount));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_yield_from');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($resSlot, X64::RAX);
        $asm->jmp($end);

        // Generic Iterator / IteratorAggregate delegation.
        $asm->label($travPath);
        $aggIds = $this->interfaces['IteratorAggregate']['descendantIds'] ?? [];
        $asm->movRFromBp(X64::R10, $iterSlot);
        $asm->movRFromMem32(X64::R10, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
        if (!empty($aggIds) && isset($this->methodSlots['getiterator'])) {
            $aggLabel = $s->label('yf_agg');
            foreach ($aggIds as $aid) {
                $asm->movImm(X64::R11, $aid);
                $asm->cmpRR(X64::R10, X64::R11);
                $asm->je($aggLabel);
            }
            $asm->jmp($notAgg);
            $asm->label($aggLabel);
            $this->emitCallOnObjSlots('getIterator', $iterSlot, []);
            $asm->movToBp($iterSlot, X64::RAX);
        }
        $asm->label($notAgg);
        $needed = ['rewind', 'valid', 'current', 'key', 'next'];
        $haveIter = true;
        foreach ($needed as $m) {
            if (!isset($this->methodSlots[$m])) { $haveIter = false; break; }
        }
        if (!$haveIter) {
            $asm->jmp($invalid);
        } else {
            $iterBody = $s->label('yf_iter_body');
            $this->emitCallOnObjSlots('rewind', $iterSlot, []);
            $asm->jmp($iterCond);
            $asm->label($iterBody);
            $this->emitCallOnObjSlots('current', $iterSlot, []);
            $asm->movToBp($valSlot, X64::RAX);
            $this->emitCallOnObjSlots('key', $iterSlot, []);
            $asm->movRR(X64::R8, X64::RAX);
            $asm->movRFromBp(X64::RDX, $valSlot);
            $asm->movRR(X64::RCX, X64::R13);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_gen_yield_raw');
            $asm->addImm(X64::RSP, 32);
            $this->emitCallOnObjSlots('next', $iterSlot, []);
            $asm->label($iterCond);
            $this->emitCallOnObjSlots('valid', $iterSlot, []);
            $this->compileToBool();
            $asm->cmpImm(X64::RAX, Value::TRUE_);
            $asm->je($iterBody);
            $asm->label($iterDone);
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->movToBp($resSlot, X64::RAX);
            $asm->jmp($end);
        }

        $asm->label($invalid);
        $this->emitThrowBuiltinError('Can use "yield from" only with arrays and Traversables');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movToBp($resSlot, X64::RAX);

        $asm->label($end);
        $asm->movRFromBp(X64::RAX, $resSlot);
        $this->freeTemps(6);
    }

    /**
     * Throw an injected Error object carrying a plain string message.
     * Used for runtime protocol errors (e.g. invalid yield from operand).
     */
    private function emitThrowBuiltinError(string $message): void
    {
        $this->emitThrowBuiltinThrowable('Error', $message);
    }

    /** Throw a built-in Exception object carrying a plain string message. */
    private function emitThrowBuiltinException(string $message): void
    {
        $this->emitThrowBuiltinThrowable('Exception', $message);
    }

    private function emitThrowBuiltinThrowable(string $className, string $message): void
    {
        $asm = $this->asm;
        $msgSlot = $this->allocTemps(1)[0];
        $this->emitLiteralString($message);
        $asm->movToBp($msgSlot, X64::RAX);
        $errorInfo = $this->classes[$className] ?? null;
        $propCount = max(2, count($errorInfo['props'] ?? []));
        $asm->movImm(X64::RCX, Value::encodeInt($propCount));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_object_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::R10, X64::RAX);
        $asm->movImm(X64::R11, $errorInfo['classId'] ?? Value::encodeInt(0));
        $asm->movMem32FromR(X64::R10, Value::OBJECT_CLASS_ID_OFFSET, X64::R11);
        $asm->movRFromBp(X64::R11, $msgSlot);
        $msgOff = Value::OBJECT_PROPERTIES_OFFSET + ($errorInfo['propIndex']['message'] ?? 0) * 8;
        $asm->movMem32FromR(X64::R10, $msgOff, X64::R11);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $this->freeTemps(1);
    }

    /** PHP type casts: (int)/(bool)/(string)/(array). Float/object unsupported. */
    private function compileCast(Node $node): void
    {
        $asm = $this->asm;
        if ($node instanceof Expr\Cast\Int_) {
            $this->compileExpr($node->expr);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_to_int_value');
            $asm->addImm(X64::RSP, 32);
            return;
        }
        if ($node instanceof Expr\Cast\Double) {
            $this->compileExpr($node->expr);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_to_double');
            $asm->call('rt_box_float');
            $asm->addImm(X64::RSP, 32);
            return;
        }
        if ($node instanceof Expr\Cast\String_) {
            $this->compileExpr($node->expr);
            $this->convertRaxToString($this->inferClass($node->expr));
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_to_string');
            $asm->addImm(X64::RSP, 32);
            // rt_to_string may return either a borrowed string or an
            // unowned scalar-conversion temporary. Give the result one
            // temporary owner so statement cleanup releases it safely.
            $this->emitShareRax();
            $this->emitTempAdoptRax();
            return;
        }
        if ($node instanceof Expr\Cast\Bool_) {
            $this->compileExpr($node->expr);
            $this->compileToBool();
            return;
        }
        if ($node instanceof Expr\Cast\Array_) {
            $tmp = $this->allocTemps(2);   // [value, array]
            [$valSlot, $arrSlot] = $tmp;
            $this->compileExpr($node->expr);
            $asm->movToBp($valSlot, X64::RAX);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_type_of');
            $asm->addImm(X64::RSP, 32);
            $done = $this->scope->label('cast_array_done');
            $skipAppend = $this->scope->label('cast_array_skip');
            $asm->cmpImm(X64::RAX, Value::encodeInt(4));    // array already
            $asm->je($done);
            $asm->movImm(X64::RCX, Value::encodeInt(1));
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_new');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($arrSlot, X64::RAX);
            // null casts to an empty array; other scalars become [value].
            $asm->movRFromBp(X64::RDX, $valSlot);
            $asm->cmpImm(X64::RDX, Value::NULL_);
            $asm->je($skipAppend);
            $asm->movRFromBp(X64::RCX, $arrSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_append');
            $asm->addImm(X64::RSP, 32);
            $asm->label($skipAppend);
            $asm->movRFromBp(X64::RAX, $arrSlot);
            $asm->jmp($done . '_end');
            $asm->label($done);
            $asm->movRFromBp(X64::RAX, $valSlot);
            $asm->label($done . '_end');
            $this->freeTemps(2);
            return;
        }
        $this->unsupported($node);
        $asm->movImm(X64::RAX, Value::NULL_);
    }

    /**
     * Rewrite `new class(args) extends ... implements ... { ... }` into a
     * synthetic named class appended to the top-level declaration list.
     * The New_ node is left with a Name reference to that synthetic class, so
     * the existing compileNew / collectClass paths handle instantiation.
     */
    private function rewriteAnonymousClasses(array $ast): array
    {
        foreach ($ast as $node) {
            if ($node instanceof Node) $this->rewriteAnonInNode($node);
        }
        foreach ($this->anonClassNodes as $classNode) {
            $ast[] = $classNode;
        }
        // Return by value: by-ref parameters are not lowered correctly by the
        // native compiler and used to leave the caller's AST empty.
        return $ast;
    }

    private function rewriteAnonInNode(Node $node): void
    {
        if ($node instanceof Expr\New_ && $node->class instanceof Stmt\Class_ && $node->class->name === null) {
            $anonName = '__aot_anon_' . ($this->anonCounter++);
            $classNode = $node->class;
            $classNode->name = new Node\Identifier($anonName);
            $this->anonClassNodes[] = $classNode;
            $node->class = new Node\Name($anonName);
            foreach ($classNode->stmts as $st) {
                if ($st instanceof Node) $this->rewriteAnonInNode($st);
            }
            foreach ($node->args as $arg) {
                if ($arg instanceof Node) $this->rewriteAnonInNode($arg);
            }
            return;
        }
        foreach ($this->subNodeNames($node) as $sub) {
            $v = $node->$sub;
            if ($v instanceof Node) {
                $this->rewriteAnonInNode($v);
            } elseif (is_array($v)) {
                foreach ($v as $item) {
                    if ($item instanceof Node) $this->rewriteAnonInNode($item);
                }
            }
        }
    }

    /** Collect literal-name define('NAME', ...) calls and allocate runtime slots. */
    private function collectDefineConsts(array $ast): void
    {
        $stack = [];
        foreach ($ast as $sn) $stack[] = $sn;
        while (!empty($stack)) {
            $n = array_pop($stack);
            if (!($n instanceof Node)) continue;
            if ($n instanceof Expr\FuncCall && $n->name instanceof Node\Name) {
                $rawLower = strtolower($n->name->toString());
                if ($rawLower === 'define') {
                    if (!empty($n->args) && $n->args[0] instanceof Node\Arg
                        && $n->args[0]->value instanceof Scalar\String_) {
                        $cname = $n->args[0]->value->value;
                        if ($cname !== '' && !isset($this->defineConsts[$cname])
                            && !isset($this->globalConsts[$cname])) {
                            $label = '__aot_defconst_' . ($this->anonCounter++);
                            $this->defineConsts[$cname] = $label;
                            // 8-byte tagged value (NULL_ by default) + 8-byte defined flag.
                            $this->data->add(pack('q', Value::NULL_) . pack('q', 0), $label);
                        }
                    }
                }
            }
            foreach ($this->subNodeNames($n) as $sub) {
                $v = $n->$sub;
                if ($v instanceof Node) $stack[] = $v;
                elseif (is_array($v)) {
                    foreach ($v as $item) if ($item instanceof Node) $stack[] = $item;
                }
            }
        }
    }

    /**
     * PHP token constants (T_*). Needed so php-parser's own source, when
     * compiled to native code, sees the same token IDs as the tokenizer.
     * PHP 8+ only tokens are the negative IDs assigned by php-parser's
     * compatibility_tokens.php on the PHP 7.4 host.
     */
    const TOKEN_CONSTS = [
            'T_ABSTRACT' => 354,
            'T_AMPERSAND_FOLLOWED_BY_VAR_OR_VARARG' => -9,
            'T_AMPERSAND_NOT_FOLLOWED_BY_VAR_OR_VARARG' => -8,
            'T_AND_EQUAL' => 276,
            'T_ARRAY' => 371,
            'T_ARRAY_CAST' => 299,
            'T_AS' => 334,
            'T_ATTRIBUTE' => -6,
            'T_BAD_CHARACTER' => 395,
            'T_BOOLEAN_AND' => 285,
            'T_BOOLEAN_OR' => 284,
            'T_BOOL_CAST' => 301,
            'T_BREAK' => 339,
            'T_CALLABLE' => 372,
            'T_CASE' => 337,
            'T_CATCH' => 347,
            'T_CLASS' => 364,
            'T_CLASS_C' => 376,
            'T_CLONE' => 305,
            'T_CLOSE_TAG' => 384,
            'T_COALESCE' => 283,
            'T_COALESCE_EQUAL' => 282,
            'T_COMMENT' => 380,
            'T_CONCAT_EQUAL' => 274,
            'T_CONST' => 344,
            'T_CONSTANT_ENCAPSED_STRING' => 315,
            'T_CONTINUE' => 340,
            'T_CURLY_OPEN' => 389,
            'T_DEC' => 320,
            'T_DECLARE' => 332,
            'T_DEFAULT' => 338,
            'T_DIR' => 375,
            'T_DIV_EQUAL' => 273,
            'T_DNUMBER' => 310,
            'T_DO' => 325,
            'T_DOC_COMMENT' => 381,
            'T_DOLLAR_OPEN_CURLY_BRACES' => 388,
            'T_DOUBLE_ARROW' => 268,
            'T_DOUBLE_CAST' => 297,
            'T_DOUBLE_COLON' => 390,
            'T_ECHO' => 324,
            'T_ELLIPSIS' => 394,
            'T_ELSE' => 308,
            'T_ELSEIF' => 307,
            'T_EMPTY' => 362,
            'T_ENCAPSED_AND_WHITESPACE' => 314,
            'T_ENDDECLARE' => 333,
            'T_ENDFOR' => 329,
            'T_ENDFOREACH' => 331,
            'T_ENDIF' => 323,
            'T_ENDSWITCH' => 336,
            'T_ENDWHILE' => 327,
            'T_END_HEREDOC' => 387,
            'T_ENUM' => -7,
            'T_EVAL' => 318,
            'T_EXIT' => 321,
            'T_EXTENDS' => 367,
            'T_FILE' => 374,
            'T_FINAL' => 355,
            'T_FINALLY' => 348,
            'T_FN' => 343,
            'T_FOR' => 328,
            'T_FOREACH' => 330,
            'T_FUNCTION' => 342,
            'T_FUNC_C' => 379,
            'T_GLOBAL' => 352,
            'T_GOTO' => 341,
            'T_HALT_COMPILER' => 363,
            'T_IF' => 322,
            'T_IMPLEMENTS' => 368,
            'T_INC' => 319,
            'T_INCLUDE' => 259,
            'T_INCLUDE_ONCE' => 260,
            'T_INLINE_HTML' => 313,
            'T_INSTANCEOF' => 295,
            'T_INSTEADOF' => 351,
            'T_INTERFACE' => 366,
            'T_INT_CAST' => 296,
            'T_ISSET' => 361,
            'T_IS_EQUAL' => 286,
            'T_IS_GREATER_OR_EQUAL' => 292,
            'T_IS_IDENTICAL' => 288,
            'T_IS_NOT_EQUAL' => 287,
            'T_IS_NOT_IDENTICAL' => 289,
            'T_IS_SMALLER_OR_EQUAL' => 291,
            'T_LINE' => 373,
            'T_LIST' => 370,
            'T_LNUMBER' => 309,
            'T_LOGICAL_AND' => 265,
            'T_LOGICAL_OR' => 263,
            'T_LOGICAL_XOR' => 264,
            'T_MATCH' => -4,
            'T_METHOD_C' => 378,
            'T_MINUS_EQUAL' => 271,
            'T_MOD_EQUAL' => 275,
            'T_MUL_EQUAL' => 272,
            'T_NAMESPACE' => 391,
            'T_NAME_FULLY_QUALIFIED' => -2,
            'T_NAME_QUALIFIED' => -1,
            'T_NAME_RELATIVE' => -3,
            'T_NEW' => 304,
            'T_NS_C' => 392,
            'T_NS_SEPARATOR' => 393,
            'T_NULLSAFE_OBJECT_OPERATOR' => -5,
            'T_NUM_STRING' => 317,
            'T_OBJECT_CAST' => 300,
            'T_OBJECT_OPERATOR' => 369,
            'T_OPEN_TAG' => 382,
            'T_OPEN_TAG_WITH_ECHO' => 383,
            'T_OR_EQUAL' => 277,
            'T_PAAMAYIM_NEKUDOTAYIM' => 390,
            'T_PIPE' => -15,
            'T_PLUS_EQUAL' => 270,
            'T_POW' => 303,
            'T_POW_EQUAL' => 281,
            'T_PRINT' => 266,
            'T_PRIVATE' => 356,
            'T_PRIVATE_SET' => -14,
            'T_PROPERTY_C' => -11,
            'T_PROTECTED' => 357,
            'T_PROTECTED_SET' => -13,
            'T_PUBLIC' => 358,
            'T_PUBLIC_SET' => -12,
            'T_READONLY' => -10,
            'T_REQUIRE' => 261,
            'T_REQUIRE_ONCE' => 262,
            'T_RETURN' => 345,
            'T_SL' => 293,
            'T_SL_EQUAL' => 279,
            'T_SPACESHIP' => 290,
            'T_SR' => 294,
            'T_SR_EQUAL' => 280,
            'T_START_HEREDOC' => 386,
            'T_STATIC' => 353,
            'T_STRING' => 311,
            'T_STRING_CAST' => 298,
            'T_STRING_VARNAME' => 316,
            'T_SWITCH' => 335,
            'T_THROW' => 349,
            'T_TRAIT' => 365,
            'T_TRAIT_C' => 377,
            'T_TRY' => 346,
            'T_UNSET' => 360,
            'T_UNSET_CAST' => 302,
            'T_USE' => 350,
            'T_VAR' => 359,
            'T_VARIABLE' => 312,
            'T_VOID_CAST' => -16,
            'T_WHILE' => 326,
            'T_WHITESPACE' => 385,
            'T_XOR_EQUAL' => 278,
            'T_YIELD' => 267,
            'T_YIELD_FROM' => 269,
        ];

    /** Compile-time constants for socket / cURL / HTTP / WebSocket / PDO. */
    private static function netConstants(string $target): array
    {
        $ints = [
            'AF_INET' => 2, 'SOCK_STREAM' => 1, 'SOCK_DGRAM' => 2, 'SOCK_RAW' => 3,
            'IPPROTO_IP' => 0, 'IPPROTO_TCP' => 6, 'IPPROTO_UDP' => 17,
            'SOL_TCP' => 6, 'SOL_UDP' => 17,
            'TCP_NODELAY' => 1, 'SHUT_RD' => 0, 'SHUT_WR' => 1, 'SHUT_RDWR' => 2,
            'CURLOPT_URL' => 10002, 'CURLOPT_RETURNTRANSFER' => 19913,
            'CURLOPT_HEADER' => 42, 'CURLOPT_POST' => 47, 'CURLOPT_POSTFIELDS' => 10015,
            'CURLOPT_HTTPHEADER' => 10023, 'CURLOPT_CUSTOMREQUEST' => 10036,
            'CURLOPT_TIMEOUT' => 13, 'CURLOPT_CONNECTTIMEOUT' => 78,
            'CURLOPT_FOLLOWLOCATION' => 52, 'CURLOPT_MAXREDIRS' => 68,
            'CURLOPT_USERAGENT' => 10018, 'CURLOPT_NOBODY' => 44,
            'CURLOPT_HTTPGET' => 80, 'CURLOPT_SSL_VERIFYPEER' => 64,
            'CURLOPT_SSL_VERIFYHOST' => 81, 'CURLOPT_CAINFO' => 10065,
            'CURLOPT_SSLCERT' => 10025, 'CURLOPT_SSLKEY' => 10087,
            'CURLOPT_CAPATH' => 10097, 'CURLOPT_SSLVERSION' => 32,
            'CURLOPT_WRITEFUNCTION' => 20011,
            'CURLOPT_HEADERFUNCTION' => 20079, 'CURLOPT_ENCODING' => 10102,
            'CURLOPT_HTTP_VERSION' => 84, 'CURLOPT_VERBOSE' => 41,
            'CURLOPT_FAILONERROR' => 45, 'CURLOPT_HTTPAUTH' => 107,
            'CURLOPT_USERPWD' => 10005, 'CURLOPT_PORT' => 3,
            'CURLOPT_PROXY' => 10004, 'CURLOPT_COOKIE' => 10022,
            'CURLOPT_REFERER' => 10016, 'CURLOPT_TIMEOUT_MS' => 155,
            'CURLOPT_CONNECTTIMEOUT_MS' => 156, 'CURLOPT_NOSIGNAL' => 99,
            'CURLINFO_EFFECTIVE_URL' => 1048577, 'CURLINFO_HTTP_CODE' => 2097154,
            'CURLINFO_RESPONSE_CODE' => 2097154, 'CURLINFO_CONTENT_TYPE' => 1048594,
            'CURLINFO_HEADER_SIZE' => 2097163, 'CURLINFO_REDIRECT_COUNT' => 2097172,
            'CURLINFO_TOTAL_TIME' => 3145731, 'CURLINFO_CONNECT_TIME' => 3145733,
            'CURLINFO_PRETRANSFER_TIME' => 3145734, 'CURLINFO_SIZE_UPLOAD' => 3145735,
            'CURLINFO_SIZE_DOWNLOAD' => 3145736, 'CURLINFO_REDIRECT_URL' => 1048607,
            'CURLE_OK' => 0, 'CURLE_UNSUPPORTED_PROTOCOL' => 1,
            'CURLE_URL_MALFORMAT' => 3, 'CURLE_COULDNT_RESOLVE_HOST' => 6,
            'CURLE_COULDNT_CONNECT' => 7, 'CURLE_HTTP_NOT_FOUND' => 22,
            'CURLE_WRITE_ERROR' => 23, 'CURLE_OPERATION_TIMEDOUT' => 28,
            'CURLE_SSL_CONNECT_ERROR' => 35, 'CURLE_SEND_ERROR' => 55,
            'CURLE_RECV_ERROR' => 56, 'CURLE_OUT_OF_MEMORY' => 27,
            'CURLOPT_POSTREDIR' => 161, 'CURLOPT_MAXCONNECTS' => 71,
            'CURLOPT_FRESH_CONNECT' => 74, 'CURLOPT_FORBID_REUSE' => 75,
            'CURLE_GOT_NOTHING' => 52, 'CURLE_SSL_CACERT' => 60,
            'CURLE_PARTIAL_FILE' => 18, 'CURLE_ABORTED_BY_CALLBACK' => 42,
            'CURLE_COULDNT_RESOLVE_PROXY' => 5, 'CURLE_TOO_MANY_REDIRECTS' => 47,
            'CURL_HTTP_VERSION_1_0' => 1, 'CURL_HTTP_VERSION_1_1' => 2,
            'CURL_HTTP_VERSION_2_0' => 3, 'CURL_HTTP_VERSION_2' => 3,
            'CURL_HTTP_VERSION_2TLS' => 4, 'CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE' => 5,
            'CURL_HTTP_VERSION_3' => 30, 'CURL_HTTP_VERSION_3ONLY' => 31,
            'CURLINFO_HTTP_VERSION' => 2097198,
            'CURL_VERSION_IPV6' => 1, 'CURL_VERSION_SSL' => 4, 'CURL_VERSION_HTTP2' => 65536, 'CURL_VERSION_HTTP3' => 131072,
            'CURLPIPE_NOTHING' => 0, 'CURLPIPE_HTTP1' => 1, 'CURLPIPE_MULTIPLEX' => 2,
            'CURLAUTH_BASIC' => 1,
            'CURLM_OK' => 0, 'CURLM_BAD_HANDLE' => 1, 'CURLM_BAD_EASY_HANDLE' => 2,
            'CURLM_OUT_OF_MEMORY' => 3, 'CURLM_INTERNAL_ERROR' => 4,
            'CURLM_ADDED_ALREADY' => 7, 'CURLM_CALL_MULTI_PERFORM' => -1,
            'CURLMOPT_PIPELINING' => 3, 'CURLMOPT_MAXCONNECTS' => 6,
            'CURLMOPT_MAX_HOST_CONNECTIONS' => 7, 'CURLMOPT_MAX_PIPELINE_LENGTH' => 8,
            'CURLMOPT_MAX_TOTAL_CONNECTIONS' => 13,
            'CURLMOPT_CONTENT_LENGTH_PENALTY_SIZE' => 30009,
            'CURLMSG_DONE' => 1, 'CURLPAUSE_RECV' => 1, 'CURLPAUSE_SEND' => 4,
            'CURLPAUSE_ALL' => 5, 'CURLPAUSE_CONT' => 0,
            'CURLSHOPT_SHARE' => 1, 'CURLSHOPT_UNSHARE' => 2,
            'CURL_LOCK_DATA_COOKIE' => 2, 'CURL_LOCK_DATA_DNS' => 3,
            'CURL_LOCK_DATA_SSL_SESSION' => 4, 'CURL_LOCK_DATA_CONNECT' => 5,
            'PDO_ERRMODE_SILENT' => 0, 'PDO_ERRMODE_WARNING' => 1,
            'PDO_ERRMODE_EXCEPTION' => 2, 'PDO_FETCH_DEFAULT' => 0,
            'PDO_FETCH_LAZY' => 1, 'PDO_FETCH_ASSOC' => 2, 'PDO_FETCH_NUM' => 3,
            'PDO_FETCH_BOTH' => 4, 'PDO_FETCH_OBJ' => 5, 'PDO_FETCH_COLUMN' => 7,
            'PDO_FETCH_CLASS' => 8, 'PDO_FETCH_GROUP' => 11,
            'PDO_FETCH_UNIQUE' => 12, 'PDO_FETCH_KEY_PAIR' => 13,
            'PDO_FETCH_NAMED' => 17, 'PDO_ATTR_ERRMODE' => 3,
            'PDO_ATTR_AUTOCOMMIT' => 0, 'PDO_ATTR_TIMEOUT' => 2,
            'PDO_ATTR_DEFAULT_FETCH_MODE' => 4, 'PDO_ATTR_CASE' => 1,
            'WS_OPCODE_CONTINUATION' => 0, 'WS_OPCODE_TEXT' => 1,
            'WS_OPCODE_BINARY' => 2, 'WS_OPCODE_CLOSE' => 8,
            'WS_OPCODE_PING' => 9, 'WS_OPCODE_PONG' => 10,
            'STREAM_SERVER_BIND' => 4, 'STREAM_SERVER_LISTEN' => 8,
            'STREAM_SHUT_RD' => 0, 'STREAM_SHUT_WR' => 1, 'STREAM_SHUT_RDWR' => 2,
            'STREAM_CLIENT_CONNECT' => 4, 'STREAM_CLIENT_ASYNC_CONNECT' => 2,
            'STREAM_CLIENT_PERSISTENT' => 1,
            'CAL_GREGORIAN' => 0, 'CAL_JULIAN' => 1, 'CAL_JEWISH' => 2,
            'CAL_FRENCH' => 3, 'CAL_NUM_CALS' => 4,
            'CAL_EASTER_DEFAULT' => 0, 'CAL_EASTER_ROMAN' => 1,
            'CAL_EASTER_ALWAYS_GREGORIAN' => 2, 'CAL_EASTER_ALWAYS_JULIAN' => 3,
            'CAL_DOW_DAYNO' => 0, 'CAL_DOW_SHORT' => 2, 'CAL_DOW_LONG' => 1,
            'CAL_MONTH_GREGORIAN_SHORT' => 0, 'CAL_MONTH_GREGORIAN_LONG' => 1,
            'CAL_MONTH_JULIAN_SHORT' => 2, 'CAL_MONTH_JULIAN_LONG' => 3,
        ];
        if ($target === 'elf') {
            $ints['AF_INET6'] = 10;
            $ints['SOL_SOCKET'] = 1;
            $ints['SO_REUSEADDR'] = 2;
            $ints['SO_BROADCAST'] = 6;
            $ints['SO_ERROR'] = 3;
        } else {
            $ints['AF_INET6'] = 23;
            $ints['SOL_SOCKET'] = 0xFFFF;
            $ints['SO_REUSEADDR'] = 4;
            $ints['SO_BROADCAST'] = 8;
            $ints['SO_ERROR'] = 0x1007;
        }
        return $ints;
    }

    /** Built-in compile-time constant table: returns [kind, value] or null. */
    private function builtinConstant(string $raw): ?array
    {
        if (isset(self::TOKEN_CONSTS[$raw])) return ['int', self::TOKEN_CONSTS[$raw]];
        $net = self::netConstants($this->target);
        if (isset($net[$raw])) return ['int', $net[$raw]];
        $ints = [
            'STR_PAD_LEFT' => 0,
            'STR_PAD_RIGHT' => 1,
            'STR_PAD_BOTH' => 2,
            'PHP_INT_SIZE' => 8,
            'PHP_FLOAT_DIG' => 15,
            // The generated program targets PHP 8.5 syntax (the newest
            // version php-parser supports). Defining these lets library code
            // such as ParserFactory::createForVersion() take the plain Lexer
            // path instead of the emulative one, which is not part of the
            // supported AOT subset.
            'PHP_MAJOR_VERSION' => 8,
            'PHP_MINOR_VERSION' => 5,
            // PHP_VERSION_ID is deliberately absent: php-parser's
            // TokenPolyfill has a top-level `return` under PHP >= 8 that
            // would terminate the compiled main program at include time.
            'COUNT_NORMAL' => 0,
            'COUNT_RECURSIVE' => 1,
            'SORT_REGULAR' => 0,
            'SORT_NUMERIC' => 1,
            'SORT_STRING' => 2,
            'SORT_DESC' => 3,
            'SORT_ASC' => 4,
            'SORT_LOCALE_STRING' => 5,
            'SORT_NATURAL' => 6,
            'SORT_FLAG_CASE' => 8,
            'ARRAY_FILTER_USE_BOTH' => 1,
            'ARRAY_FILTER_USE_KEY' => 2,
            'CASE_LOWER' => 0,
            'CASE_UPPER' => 1,
            'JSON_HEX_TAG' => 1,
            'JSON_HEX_AMP' => 2,
            'JSON_HEX_APOS' => 4,
            'JSON_HEX_QUOT' => 8,
            'JSON_FORCE_OBJECT' => 16,
            'JSON_NUMERIC_CHECK' => 32,
            'JSON_UNESCAPED_SLASHES' => 64,
            'JSON_PRETTY_PRINT' => 128,
            'JSON_UNESCAPED_UNICODE' => 256,
            'JSON_OBJECT_AS_ARRAY' => 1,
            'JSON_BIGINT_AS_STRING' => 2,
            'JSON_INVALID_UTF8_IGNORE' => 1048576,
            'JSON_INVALID_UTF8_SUBSTITUTE' => 2097152,
            'JSON_THROW_ON_ERROR' => 4194304,
            'ENT_NOQUOTES' => 0,
            'ENT_HTML401' => 0,
            'HTML_SPECIALCHARS' => 0, 'HTML_ENTITIES' => 1,
            'ZLIB_ENCODING_RAW' => -15, 'ZLIB_ENCODING_DEFLATE' => 15,
            'ZLIB_ENCODING_GZIP' => 31,
            'ZLIB_NO_FLUSH' => 0, 'ZLIB_PARTIAL_FLUSH' => 1, 'ZLIB_SYNC_FLUSH' => 2,
            'ZLIB_FULL_FLUSH' => 3, 'ZLIB_FINISH' => 4, 'ZLIB_BLOCK' => 5,
            'ZLIB_TREES' => 6, 'ZLIB_OK' => 0, 'ZLIB_STREAM_END' => 1,
            'SUNFUNCS_RET_TIMESTAMP' => 0, 'SUNFUNCS_RET_STRING' => 1,
            'SUNFUNCS_RET_DOUBLE' => 2,
            'LOG_EMERG' => 0, 'LOG_ALERT' => 1, 'LOG_CRIT' => 2, 'LOG_ERR' => 3,
            'LOG_WARNING' => 4, 'LOG_NOTICE' => 5, 'LOG_INFO' => 6, 'LOG_DEBUG' => 7,
            'LOG_PID' => 1, 'LOG_CONS' => 2, 'LOG_ODELAY' => 4, 'LOG_NDELAY' => 8,
            'LOG_NOWAIT' => 16, 'LOG_PERROR' => 32, 'LOG_USER' => 8,
            'DNS_A' => 1, 'DNS_NS' => 2, 'DNS_CNAME' => 16, 'DNS_SOA' => 32,
            'DNS_PTR' => 2048, 'DNS_HINFO' => 4096, 'DNS_MX' => 16384,
            'DNS_TXT' => 32768, 'DNS_SRV' => 33554432, 'DNS_NAPTR' => 67108864,
            'DNS_AAAA' => 134217728, 'DNS_ANY' => 268435456,
            'MHASH_CRC32' => 0, 'MHASH_MD5' => 1, 'MHASH_SHA1' => 2, 'MHASH_HAVAL256' => 3,
            'MHASH_RIPEMD160' => 5, 'MHASH_HAVAL128' => 13, 'MHASH_TIGER' => 7,
            'MHASH_GOST' => 8, 'MHASH_CRC32B' => 9, 'MHASH_HAVAL192' => 11,
            'MHASH_HAVAL160' => 12, 'MHASH_SHA256' => 17, 'MHASH_ADLER32' => 18,
            'MHASH_SHA512' => 20, 'MHASH_SHA384' => 21,
            'FILEINFO_NONE' => 0, 'FILEINFO_SYMLINK' => 2, 'FILEINFO_MIME_TYPE' => 16,
            'FILEINFO_MIME' => 1040, 'FILEINFO_MIME_ENCODING' => 1024,
            'FILEINFO_EXTENSION' => 16777216,
            'STREAM_FILTER_READ' => 1, 'STREAM_FILTER_WRITE' => 2, 'STREAM_FILTER_ALL' => 3,
            'STREAM_CRYPTO_METHOD_ANY_CLIENT' => 127, 'STREAM_CRYPTO_METHOD_SSLv2_CLIENT' => 3,
            'STREAM_CRYPTO_METHOD_SSLv3_CLIENT' => 5, 'STREAM_CRYPTO_METHOD_SSLv23_CLIENT' => 57,
            'STREAM_CRYPTO_METHOD_TLS_CLIENT' => 121, 'STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT' => 9,
            'STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT' => 17, 'STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT' => 33,
            'STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT' => 65, 'STREAM_CRYPTO_METHOD_ANY_SERVER' => 126,
            'STREAM_CRYPTO_METHOD_SSLv2_SERVER' => 2, 'STREAM_CRYPTO_METHOD_SSLv3_SERVER' => 4,
            'STREAM_CRYPTO_METHOD_SSLv23_SERVER' => 120, 'STREAM_CRYPTO_METHOD_TLS_SERVER' => 120,
            'STREAM_CRYPTO_METHOD_TLSv1_0_SERVER' => 8, 'STREAM_CRYPTO_METHOD_TLSv1_1_SERVER' => 16,
            'STREAM_CRYPTO_METHOD_TLSv1_2_SERVER' => 32, 'STREAM_CRYPTO_METHOD_TLSv1_3_SERVER' => 64,
            'IMAGETYPE_GIF' => 1, 'IMAGETYPE_JPEG' => 2, 'IMAGETYPE_PNG' => 3,
            'IMAGETYPE_SWF' => 4, 'IMAGETYPE_PSD' => 5, 'IMAGETYPE_BMP' => 6,
            'IMAGETYPE_TIFF_II' => 7, 'IMAGETYPE_TIFF_MM' => 8, 'IMAGETYPE_JPC' => 9,
            'IMAGETYPE_JP2' => 10, 'IMAGETYPE_JPX' => 11, 'IMAGETYPE_JB2' => 12,
            'IMAGETYPE_SWC' => 13, 'IMAGETYPE_IFF' => 14, 'IMAGETYPE_WBMP' => 15,
            'IMAGETYPE_XBM' => 16, 'IMAGETYPE_ICO' => 17, 'IMAGETYPE_WEBP' => 18,
            'IMAGETYPE_UNKNOWN' => -1, 'IMAGETYPE_COUNT' => 19,
            'ASSERT_ACTIVE' => 1, 'ASSERT_CALLBACK' => 2, 'ASSERT_BAIL' => 3,
            'ASSERT_WARNING' => 4, 'ASSERT_QUIET_EVAL' => 5, 'ASSERT_EXCEPTION' => 6,
            'STREAM_PF_INET' => 2, 'STREAM_PF_UNIX' => 1,
            'STREAM_SOCK_STREAM' => 1, 'STREAM_SOCK_DGRAM' => 2,
            'STREAM_IPPROTO_IP' => 0, 'STREAM_IPPROTO_TCP' => 6, 'STREAM_IPPROTO_UDP' => 17,
            'ENT_HTML5' => 48,
            'ENT_XHTML' => 32,
            'ENT_XML1' => 16,
            'ENT_COMPAT' => 2,
            'ENT_QUOTES' => 3,
            'ENT_IGNORE' => 4,
            'ENT_SUBSTITUTE' => 8,
            'PHP_QUERY_RFC1738' => 1,
            'PHP_QUERY_RFC3986' => 2,
            'PREG_PATTERN_ORDER' => 1,
            'PREG_SET_ORDER' => 2,
            'PREG_OFFSET_CAPTURE' => 256,
            'PREG_UNMATCHED_AS_NULL' => 512,
            'PREG_SPLIT_NO_EMPTY' => 1,
            'PREG_SPLIT_DELIM_CAPTURE' => 2,
            'PREG_SPLIT_OFFSET_CAPTURE' => 4,
            'PREG_GREP_INVERT' => 1,
            'FILE_IGNORE_NEW_LINES' => 2,
            'FILE_SKIP_EMPTY_LINES' => 4,
            'FILE_APPEND' => 8,
            'FILE_USE_INCLUDE_PATH' => 1,
            'PHP_URL_SCHEME' => 0,
            'PHP_URL_HOST' => 1,
            'PHP_URL_PORT' => 2,
            'PHP_URL_USER' => 3,
            'PHP_URL_PASS' => 4,
            'PHP_URL_PATH' => 5,
            'PHP_URL_QUERY' => 6,
            'PHP_URL_FRAGMENT' => 7,
            'PREG_NO_ERROR' => 0,
            'PREG_INTERNAL_ERROR' => 1,
            'PREG_BACKTRACK_LIMIT_ERROR' => 2,
            'PREG_RECURSION_LIMIT_ERROR' => 3,
            'PREG_BAD_UTF8_ERROR' => 4,
            'PREG_BAD_UTF8_OFFSET_ERROR' => 5,
            'PREG_JIT_STACKLIMIT_ERROR' => 6,
            'PHP_ROUND_HALF_UP' => 1,
            'PHP_ROUND_HALF_DOWN' => 2,
            'PHP_ROUND_HALF_EVEN' => 3,
            'PHP_ROUND_HALF_ODD' => 4,
            'HASH_HMAC' => 1,
            'INI_SCANNER_NORMAL' => 1,
            'INI_SCANNER_RAW' => 2,
            'INI_SCANNER_TYPED' => 3,
            'MB_CASE_UPPER' => 0,
            'MB_CASE_LOWER' => 1,
            'MB_CASE_TITLE' => 2,
            'MB_CASE_FOLD' => 3,
            'LC_CTYPE' => ($this->target === 'elf') ? 0 : 2,
            'LC_NUMERIC' => ($this->target === 'elf') ? 1 : 4,
            'LC_TIME' => ($this->target === 'elf') ? 2 : 5,
            'LC_COLLATE' => ($this->target === 'elf') ? 3 : 1,
            'LC_MONETARY' => ($this->target === 'elf') ? 4 : 3,
            'LC_MESSAGES' => ($this->target === 'elf') ? 5 : 6,
            'LC_ALL' => ($this->target === 'elf') ? 6 : 0,
            'PASSWORD_BCRYPT_DEFAULT_COST' => 10,
            'OPENSSL_RAW_DATA' => 1,
            'OPENSSL_ZERO_PADDING' => 2,
            'OPENSSL_PKCS1_PADDING' => 1,
            'OPENSSL_SSLV23_PADDING' => 2,
            'OPENSSL_NO_PADDING' => 3,
            'OPENSSL_PKCS1_OAEP_PADDING' => 4,
            'OPENSSL_DONT_ZERO_PAD_KEY' => 4,
            'OPENSSL_ALGO_SHA1' => 1,
            'OPENSSL_ALGO_MD5' => 2,
            'OPENSSL_ALGO_MD4' => 3,
            'OPENSSL_ALGO_SHA224' => 6,
            'OPENSSL_ALGO_SHA256' => 7,
            'OPENSSL_ALGO_SHA384' => 8,
            'OPENSSL_ALGO_SHA512' => 9,
            'OPENSSL_ALGO_RMD160' => 10,
            'OPENSSL_KEYTYPE_RSA' => 0,
            'OPENSSL_KEYTYPE_DSA' => 1,
            'OPENSSL_KEYTYPE_DH' => 2,
            'OPENSSL_KEYTYPE_EC' => 3,
            'XML_OPTION_CASE_FOLDING' => 1, 'XML_OPTION_TARGET_ENCODING' => 2,
            'XML_OPTION_SKIP_TAGSTART' => 3, 'XML_OPTION_SKIP_WHITE' => 4,
            'PATHINFO_DIRNAME' => 1,
            'PATHINFO_BASENAME' => 2,
            'PATHINFO_EXTENSION' => 4,
            'PATHINFO_FILENAME' => 8,
            'FILTER_DEFAULT' => 516,
            'INPUT_POST' => 0,
            'INPUT_GET' => 1,
            'INPUT_COOKIE' => 2,
            'INPUT_ENV' => 4,
            'INPUT_SERVER' => 5,
            'FILTER_UNSAFE_RAW' => 516,
            'FILTER_VALIDATE_INT' => 257,
            'FILTER_VALIDATE_BOOLEAN' => 258,
            'FILTER_VALIDATE_FLOAT' => 259,
            'FILTER_VALIDATE_REGEXP' => 272,
            'FILTER_VALIDATE_URL' => 273,
            'FILTER_VALIDATE_EMAIL' => 274,
            'FILTER_VALIDATE_IP' => 275,
            'FILTER_VALIDATE_MAC' => 276,
            'FILTER_VALIDATE_DOMAIN' => 277,
            'FILTER_SANITIZE_STRING' => 513,
            'FILTER_SANITIZE_STRIPPED' => 513,
            'FILTER_SANITIZE_ENCODED' => 514,
            'FILTER_SANITIZE_SPECIAL_CHARS' => 515,
            'FILTER_SANITIZE_EMAIL' => 517,
            'FILTER_SANITIZE_URL' => 518,
            'FILTER_SANITIZE_NUMBER_INT' => 519,
            'FILTER_SANITIZE_NUMBER_FLOAT' => 520,
            'FILTER_SANITIZE_FULL_SPECIAL_CHARS' => 522,
            'FILTER_FLAG_ALLOW_OCTAL' => 1,
            'FILTER_FLAG_ALLOW_HEX' => 2,
            'FILTER_FLAG_STRIP_LOW' => 4,
            'FILTER_FLAG_STRIP_HIGH' => 8,
            'FILTER_FLAG_ENCODE_LOW' => 16,
            'FILTER_FLAG_ENCODE_HIGH' => 32,
            'FILTER_FLAG_ALLOW_FRACTION' => 4096,
            'FILTER_FLAG_ALLOW_THOUSAND' => 8192,
            'FILTER_FLAG_ALLOW_SCIENTIFIC' => 16384,
            'FILTER_FLAG_PATH_REQUIRED' => 262144,
            'FILTER_FLAG_QUERY_REQUIRED' => 524288,
            'FILTER_FLAG_IPV4' => 1048576,
            'FILTER_FLAG_IPV6' => 2097152,
            'FILTER_FLAG_NO_RES_RANGE' => 4194304,
            'FILTER_FLAG_NO_PRIV_RANGE' => 8388608,
            'FILTER_REQUIRE_SCALAR' => 33554432,
            'FILTER_REQUIRE_ARRAY' => 16777216,
            'FILTER_FORCE_ARRAY' => 67108864,
            'FILTER_NULL_ON_FAILURE' => 134217728,
            'FNM_NOESCAPE' => 2,
            'FNM_PATHNAME' => 1,
            'FNM_PERIOD' => 4,
            'FNM_CASEFOLD' => 16,
            'SEEK_SET' => 0,
            'SEEK_CUR' => 1,
            'SEEK_END' => 2,
            'LOCK_SH' => 1,
            'LOCK_EX' => 2,
            'LOCK_UN' => 3,
            'LOCK_NB' => 4,
            'SCANDIR_SORT_ASCENDING' => 0,
            'SCANDIR_SORT_DESCENDING' => 1,
            'SCANDIR_SORT_NONE' => 2,
            'GLOB_BRACE' => 128,
            'GLOB_MARK' => 8,
            'GLOB_NOSORT' => 32,
            'GLOB_NOCHECK' => 16,
            'GLOB_NOESCAPE' => 4096,
            'GLOB_ONLYDIR' => 1073741824,
            'GLOB_ERR' => 4,
        ];
        if (isset($ints[$raw])) return ['int', $ints[$raw]];
        // Platform-specific string constants. The compiled program must match
        // the target OS, not the host that drives the compiler: a Linux ELF
        // uses "/" and ":" while a Windows PE uses "\" and ";".
        $strs = [
            'PHP_OS_FAMILY' => ($this->target === 'elf') ? 'Linux' : 'Windows',
            'PHP_EOL' => ($this->target === 'elf') ? "\n" : "\r\n",
            'DIRECTORY_SEPARATOR' => ($this->target === 'elf') ? '/' : '\\',
            'PATH_SEPARATOR' => ($this->target === 'elf') ? ':' : ';',
            'PASSWORD_DEFAULT' => '2y',
            'PASSWORD_BCRYPT' => '2y',
            'PASSWORD_ARGON2I' => 'argon2i',
            'PASSWORD_ARGON2ID' => 'argon2id',
        ];
        if (isset($strs[$raw])) return ['str', $strs[$raw]];
        if ($raw === 'NAN') return ['floatbits', "\x00\x00\x00\x00\x00\x00\xf8\x7f"];
        $floats = [
            'INF' => INF,
            'M_PI' => M_PI,
            'M_E' => M_E,
            'M_LN2' => M_LN2,
            'M_LN10' => M_LN10,
            'M_LOG2E' => M_LOG2E,
            'M_LOG10E' => M_LOG10E,
            'M_SQRT2' => M_SQRT2,
            'M_SQRT1_2' => M_SQRT1_2,
            'M_PI_2' => M_PI_2,
            'M_PI_4' => M_PI_4,
            'M_1_PI' => M_1_PI,
            'M_2_PI' => M_2_PI,
            'PHP_FLOAT_EPSILON' => PHP_FLOAT_EPSILON,
            'PHP_FLOAT_MAX' => PHP_FLOAT_MAX,
            'PHP_FLOAT_MIN' => PHP_FLOAT_MIN,
        ];
        if (isset($floats[$raw])) return ['float', $floats[$raw]];
        return null;
    }

    /** @var string[]|null memoized allKnownConstantNames() */
    private $knownConstNamesCache = null;

    /** Names of all constants known at compile time (for dynamic defined/constant). */
    private function allKnownConstantNames(): array
    {
        if ($this->knownConstNamesCache !== null) {
            return $this->knownConstNamesCache;
        }
        $names = [
            'STR_PAD_LEFT', 'STR_PAD_RIGHT', 'STR_PAD_BOTH', 'PHP_INT_SIZE',
            'PHP_MAJOR_VERSION', 'PHP_MINOR_VERSION',
            'PHP_OS_FAMILY', 'PHP_EOL', 'DIRECTORY_SEPARATOR', 'PATH_SEPARATOR',
            'COUNT_NORMAL', 'COUNT_RECURSIVE',
            'SORT_REGULAR', 'SORT_NUMERIC', 'SORT_STRING', 'SORT_DESC', 'SORT_ASC', 'SORT_LOCALE_STRING',
            'SORT_NATURAL', 'SORT_FLAG_CASE',
            'ARRAY_FILTER_USE_BOTH', 'ARRAY_FILTER_USE_KEY',
            'CASE_LOWER', 'CASE_UPPER',
            'JSON_HEX_TAG', 'JSON_HEX_AMP', 'JSON_HEX_APOS', 'JSON_HEX_QUOT',
            'JSON_FORCE_OBJECT', 'JSON_NUMERIC_CHECK', 'JSON_UNESCAPED_SLASHES',
            'JSON_PRETTY_PRINT', 'JSON_UNESCAPED_UNICODE', 'JSON_OBJECT_AS_ARRAY',
            'JSON_BIGINT_AS_STRING', 'JSON_INVALID_UTF8_IGNORE',
            'JSON_INVALID_UTF8_SUBSTITUTE', 'JSON_THROW_ON_ERROR',
            'ENT_NOQUOTES', 'ENT_HTML401', 'ENT_HTML5', 'ENT_XHTML', 'ENT_XML1', 'ENT_COMPAT', 'ENT_QUOTES',
            'HTML_SPECIALCHARS', 'HTML_ENTITIES',
            'ZLIB_ENCODING_RAW', 'ZLIB_ENCODING_DEFLATE', 'ZLIB_ENCODING_GZIP',
            'ZLIB_NO_FLUSH', 'ZLIB_PARTIAL_FLUSH', 'ZLIB_SYNC_FLUSH', 'ZLIB_FULL_FLUSH',
            'ZLIB_FINISH', 'ZLIB_BLOCK', 'ZLIB_TREES', 'ZLIB_OK', 'ZLIB_STREAM_END',
            'SUNFUNCS_RET_TIMESTAMP', 'SUNFUNCS_RET_STRING', 'SUNFUNCS_RET_DOUBLE',
            'LOG_EMERG', 'LOG_ALERT', 'LOG_CRIT', 'LOG_ERR', 'LOG_WARNING', 'LOG_NOTICE',
            'LOG_INFO', 'LOG_DEBUG', 'LOG_PID', 'LOG_CONS', 'LOG_ODELAY', 'LOG_NDELAY',
            'LOG_NOWAIT', 'LOG_PERROR', 'LOG_USER',
            'DNS_A', 'DNS_NS', 'DNS_CNAME', 'DNS_SOA', 'DNS_PTR', 'DNS_HINFO',
            'DNS_MX', 'DNS_TXT', 'DNS_SRV', 'DNS_NAPTR', 'DNS_AAAA', 'DNS_ANY',
            'MHASH_CRC32', 'MHASH_MD5', 'MHASH_SHA1', 'MHASH_HAVAL256', 'MHASH_RIPEMD160',
            'MHASH_HAVAL128', 'MHASH_TIGER', 'MHASH_GOST', 'MHASH_CRC32B', 'MHASH_HAVAL192',
            'MHASH_HAVAL160', 'MHASH_SHA256', 'MHASH_ADLER32', 'MHASH_SHA512', 'MHASH_SHA384',
            'FILEINFO_NONE', 'FILEINFO_SYMLINK', 'FILEINFO_MIME_TYPE', 'FILEINFO_MIME',
            'FILEINFO_MIME_ENCODING', 'FILEINFO_EXTENSION',
            'STREAM_FILTER_READ', 'STREAM_FILTER_WRITE', 'STREAM_FILTER_ALL',
            'STREAM_CRYPTO_METHOD_ANY_CLIENT', 'STREAM_CRYPTO_METHOD_SSLv2_CLIENT',
            'STREAM_CRYPTO_METHOD_SSLv3_CLIENT', 'STREAM_CRYPTO_METHOD_SSLv23_CLIENT',
            'STREAM_CRYPTO_METHOD_TLS_CLIENT', 'STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT',
            'STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT', 'STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT',
            'STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT', 'STREAM_CRYPTO_METHOD_ANY_SERVER',
            'STREAM_CRYPTO_METHOD_SSLv2_SERVER', 'STREAM_CRYPTO_METHOD_SSLv3_SERVER',
            'STREAM_CRYPTO_METHOD_SSLv23_SERVER', 'STREAM_CRYPTO_METHOD_TLS_SERVER',
            'STREAM_CRYPTO_METHOD_TLSv1_0_SERVER', 'STREAM_CRYPTO_METHOD_TLSv1_1_SERVER',
            'STREAM_CRYPTO_METHOD_TLSv1_2_SERVER', 'STREAM_CRYPTO_METHOD_TLSv1_3_SERVER',
            'IMAGETYPE_GIF', 'IMAGETYPE_JPEG', 'IMAGETYPE_PNG', 'IMAGETYPE_SWF',
            'IMAGETYPE_PSD', 'IMAGETYPE_BMP', 'IMAGETYPE_TIFF_II', 'IMAGETYPE_TIFF_MM',
            'IMAGETYPE_JPC', 'IMAGETYPE_JP2', 'IMAGETYPE_JPX', 'IMAGETYPE_JB2',
            'IMAGETYPE_SWC', 'IMAGETYPE_IFF', 'IMAGETYPE_WBMP', 'IMAGETYPE_XBM',
            'IMAGETYPE_ICO', 'IMAGETYPE_WEBP', 'IMAGETYPE_UNKNOWN', 'IMAGETYPE_COUNT',
            'ASSERT_ACTIVE', 'ASSERT_CALLBACK', 'ASSERT_BAIL', 'ASSERT_WARNING',
            'ASSERT_QUIET_EVAL', 'ASSERT_EXCEPTION',
            'STREAM_PF_INET', 'STREAM_PF_UNIX', 'STREAM_SOCK_STREAM', 'STREAM_SOCK_DGRAM',
            'STREAM_IPPROTO_IP', 'STREAM_IPPROTO_TCP', 'STREAM_IPPROTO_UDP',
            'ENT_IGNORE', 'ENT_SUBSTITUTE', 'PHP_QUERY_RFC1738', 'PHP_QUERY_RFC3986',
            'PREG_PATTERN_ORDER', 'PREG_SET_ORDER', 'PREG_OFFSET_CAPTURE',
            'PREG_UNMATCHED_AS_NULL', 'PREG_SPLIT_NO_EMPTY', 'PREG_SPLIT_DELIM_CAPTURE',
            'PREG_SPLIT_OFFSET_CAPTURE', 'PREG_GREP_INVERT',
            'FILE_IGNORE_NEW_LINES', 'FILE_SKIP_EMPTY_LINES', 'FILE_APPEND', 'FILE_USE_INCLUDE_PATH',
            'PHP_URL_SCHEME', 'PHP_URL_HOST', 'PHP_URL_PORT', 'PHP_URL_USER',
            'PHP_URL_PASS', 'PHP_URL_PATH', 'PHP_URL_QUERY', 'PHP_URL_FRAGMENT',
            'PREG_NO_ERROR', 'PREG_INTERNAL_ERROR', 'PREG_BACKTRACK_LIMIT_ERROR',
            'PREG_RECURSION_LIMIT_ERROR', 'PREG_BAD_UTF8_ERROR',
            'PREG_BAD_UTF8_OFFSET_ERROR', 'PREG_JIT_STACKLIMIT_ERROR',
            'PHP_ROUND_HALF_UP', 'PHP_ROUND_HALF_DOWN', 'PHP_ROUND_HALF_EVEN', 'PHP_ROUND_HALF_ODD',
            'HASH_HMAC', 'INI_SCANNER_NORMAL', 'INI_SCANNER_RAW', 'INI_SCANNER_TYPED',
            'MB_CASE_UPPER', 'MB_CASE_LOWER', 'MB_CASE_TITLE', 'MB_CASE_FOLD',
            'LC_CTYPE', 'LC_NUMERIC', 'LC_TIME', 'LC_COLLATE', 'LC_MONETARY', 'LC_MESSAGES', 'LC_ALL',
            'PASSWORD_DEFAULT', 'PASSWORD_BCRYPT', 'PASSWORD_ARGON2I', 'PASSWORD_ARGON2ID',
            'PASSWORD_BCRYPT_DEFAULT_COST',
            'OPENSSL_RAW_DATA', 'OPENSSL_ZERO_PADDING', 'OPENSSL_PKCS1_PADDING',
            'OPENSSL_SSLV23_PADDING', 'OPENSSL_NO_PADDING', 'OPENSSL_PKCS1_OAEP_PADDING',
            'OPENSSL_DONT_ZERO_PAD_KEY',
            'OPENSSL_ALGO_SHA1', 'OPENSSL_ALGO_MD5', 'OPENSSL_ALGO_MD4',
            'OPENSSL_ALGO_SHA224', 'OPENSSL_ALGO_SHA256', 'OPENSSL_ALGO_SHA384',
            'OPENSSL_ALGO_SHA512', 'OPENSSL_ALGO_RMD160',
            'OPENSSL_KEYTYPE_RSA', 'OPENSSL_KEYTYPE_DSA', 'OPENSSL_KEYTYPE_DH',
            'OPENSSL_KEYTYPE_EC',
            'XML_OPTION_CASE_FOLDING', 'XML_OPTION_TARGET_ENCODING',
            'XML_OPTION_SKIP_TAGSTART', 'XML_OPTION_SKIP_WHITE',
            'PATHINFO_DIRNAME', 'PATHINFO_BASENAME', 'PATHINFO_EXTENSION', 'PATHINFO_FILENAME',
            'FILTER_DEFAULT', 'FILTER_UNSAFE_RAW', 'FILTER_VALIDATE_INT',
            'INPUT_POST', 'INPUT_GET', 'INPUT_COOKIE', 'INPUT_ENV', 'INPUT_SERVER',
            'STREAM_SERVER_BIND', 'STREAM_SERVER_LISTEN', 'STREAM_SHUT_RD',
            'STREAM_SHUT_WR', 'STREAM_SHUT_RDWR', 'STREAM_CLIENT_CONNECT',
            'STREAM_CLIENT_ASYNC_CONNECT', 'STREAM_CLIENT_PERSISTENT',
            'SOL_TCP', 'SOL_UDP', 'IPPROTO_TCP', 'IPPROTO_UDP',
            'CAL_GREGORIAN', 'CAL_JULIAN', 'CAL_JEWISH', 'CAL_FRENCH', 'CAL_NUM_CALS',
            'CAL_EASTER_DEFAULT', 'CAL_EASTER_ROMAN', 'CAL_EASTER_ALWAYS_GREGORIAN',
            'CAL_EASTER_ALWAYS_JULIAN', 'CAL_DOW_DAYNO', 'CAL_DOW_SHORT', 'CAL_DOW_LONG',
            'CAL_MONTH_GREGORIAN_SHORT', 'CAL_MONTH_GREGORIAN_LONG',
            'CAL_MONTH_JULIAN_SHORT', 'CAL_MONTH_JULIAN_LONG',
            'FILTER_VALIDATE_BOOLEAN', 'FILTER_VALIDATE_FLOAT', 'FILTER_VALIDATE_REGEXP',
            'FILTER_VALIDATE_URL', 'FILTER_VALIDATE_EMAIL', 'FILTER_VALIDATE_IP',
            'FILTER_VALIDATE_MAC', 'FILTER_VALIDATE_DOMAIN', 'FILTER_SANITIZE_STRING',
            'FILTER_SANITIZE_STRIPPED', 'FILTER_SANITIZE_ENCODED',
            'FILTER_SANITIZE_SPECIAL_CHARS', 'FILTER_SANITIZE_EMAIL', 'FILTER_SANITIZE_URL',
            'FILTER_SANITIZE_NUMBER_INT', 'FILTER_SANITIZE_NUMBER_FLOAT',
            'FILTER_SANITIZE_FULL_SPECIAL_CHARS', 'FILTER_FLAG_ALLOW_OCTAL',
            'FILTER_FLAG_ALLOW_HEX', 'FILTER_FLAG_STRIP_LOW', 'FILTER_FLAG_STRIP_HIGH',
            'FILTER_FLAG_ENCODE_LOW', 'FILTER_FLAG_ENCODE_HIGH',
            'FILTER_FLAG_ALLOW_FRACTION', 'FILTER_FLAG_ALLOW_THOUSAND',
            'FILTER_FLAG_ALLOW_SCIENTIFIC', 'FILTER_FLAG_PATH_REQUIRED',
            'FILTER_FLAG_QUERY_REQUIRED', 'FILTER_FLAG_IPV4', 'FILTER_FLAG_IPV6',
            'FILTER_FLAG_NO_RES_RANGE', 'FILTER_FLAG_NO_PRIV_RANGE',
            'FILTER_REQUIRE_SCALAR', 'FILTER_REQUIRE_ARRAY', 'FILTER_FORCE_ARRAY',
            'FILTER_NULL_ON_FAILURE', 'FNM_NOESCAPE', 'FNM_PATHNAME', 'FNM_PERIOD', 'FNM_CASEFOLD',
            'SEEK_SET', 'SEEK_CUR', 'SEEK_END', 'LOCK_SH', 'LOCK_EX', 'LOCK_UN', 'LOCK_NB',
            'SCANDIR_SORT_ASCENDING', 'SCANDIR_SORT_DESCENDING', 'SCANDIR_SORT_NONE',
            'GLOB_BRACE', 'GLOB_MARK', 'GLOB_NOSORT', 'GLOB_NOCHECK', 'GLOB_NOESCAPE',
            'GLOB_ONLYDIR', 'GLOB_ERR',
            'NAN', 'INF', 'M_PI', 'M_E', 'M_LN2', 'M_LN10', 'M_LOG2E', 'M_LOG10E',
            'M_SQRT2', 'M_SQRT1_2', 'M_PI_2', 'M_PI_4', 'M_1_PI', 'M_2_PI',
            'PHP_FLOAT_EPSILON', 'PHP_FLOAT_MAX', 'PHP_FLOAT_MIN', 'PHP_FLOAT_DIG',
        ];
        foreach (array_keys(self::TOKEN_CONSTS) as $n) $names[] = $n;
        foreach (array_keys(self::netConstants($this->target)) as $n) $names[] = $n;
        foreach (array_keys($this->globalConsts) as $n) $names[] = $n;
        foreach (array_keys($this->defineConsts) as $n) $names[] = $n;
        foreach ($this->classes as $cn => $info) {
            foreach (array_keys($info['consts'] ?? []) as $cnst) $names[] = $cn . '::' . $cnst;
        }
        foreach ($this->interfaces as $in => $info) {
            foreach (array_keys($info['consts'] ?? []) as $cnst) $names[] = $in . '::' . $cnst;
        }
        $this->knownConstNamesCache = array_values(array_unique($names));
        return $this->knownConstNamesCache;
    }

    /** @var array<string,string>|null lowercased class/interface name => resolved name */
    private $classLowerIndex = null;

    /** Resolve "Class::CONST" against declared classes/interfaces. */
    private function splitClassConstant(string $name): ?array
    {
        $pos = strpos($name, '::');
        if ($pos === false) return null;
        $clsName = substr($name, 0, $pos);
        $constName = substr($name, $pos + 2);
        // Case-insensitive class lookup through a lowercased index built once:
        // scanning all classes with strcasecmp (which allocates two lowered
        // strings per call) on every lookup was ~7% of native self-compile time.
        if ($this->classLowerIndex === null) {
            $idx = [];
            foreach ($this->classes as $cn => $info) {
                $idx[strtolower($cn)] = $cn;
            }
            foreach ($this->interfaces as $in => $info) {
                $lk = strtolower($in);
                if (!isset($idx[$lk])) {
                    $idx[$lk] = $in;
                }
            }
            $this->classLowerIndex = $idx;
        }
        $lk = strtolower($clsName);
        if (!isset($this->classLowerIndex[$lk])) return [null, $constName];
        return [$this->classLowerIndex[$lk], $constName];
    }

    /** Emit the value of a compile-time-known constant name. */
    private function emitConstantFetchByName(string $cname): void
    {
        $asm = $this->asm;
        $bi = $this->builtinConstant($cname);
        if ($bi !== null) {
            if ($bi[0] === 'int') $asm->movImm(X64::RAX, Value::encodeInt($bi[1]));
            elseif ($bi[0] === 'float') $asm->leaRip(X64::RAX, $this->staticFloatLabel((float)$bi[1]));
            elseif ($bi[0] === 'floatbits') $asm->leaRip(X64::RAX, $this->staticFloatBits($bi[1]));
            else $this->emitLiteralString($bi[1]);
            return;
        }
        if (isset($this->globalConsts[$cname])) {
            $asm->leaRip(X64::R10, $this->globalConsts[$cname]);
            $asm->movRFromMem0(X64::RAX, X64::R10);
            return;
        }
        if (isset($this->defineConsts[$cname])) {
            $asm->leaRip(X64::R10, $this->defineConsts[$cname]);
            $asm->movRFromMem0(X64::RAX, X64::R10);
            return;
        }
        $split = $this->splitClassConstant($cname);
        if ($split !== null && $split[0] !== null) {
            [$cls, $constName] = $split;
            $expr = $this->classes[$cls]['consts'][$constName]
                ?? $this->interfaces[$cls]['consts'][$constName] ?? null;
            if ($expr !== null) {
                $prev = $this->constEvalClass;
                $this->constEvalClass = $cls;
                $this->compileExpr($expr);
                $this->constEvalClass = $prev;
                return;
            }
        }
        $asm->movImm(X64::RAX, Value::NULL_);
    }

    /** Emit a boolean for defined() with a literal constant name. */
    private function emitDefinedLiteral(string $cname): void
    {
        $asm = $this->asm;
        if ($this->builtinConstant($cname) !== null || isset($this->globalConsts[$cname])) {
            $asm->movImm(X64::RAX, Value::TRUE_);
            return;
        }
        if (isset($this->defineConsts[$cname])) {
            $s = $this->scope;
            $falseL = $s->label('defined_false');
            $doneL = $s->label('defined_done');
            $asm->leaRip(X64::R10, $this->defineConsts[$cname]);
            $asm->movRFromMem32(X64::R11, X64::R10, 8);
            $asm->testRR(X64::R11, X64::R11);
            $asm->je($falseL);
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->jmp($doneL);
            $asm->label($falseL);
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->label($doneL);
            return;
        }
        $split = $this->splitClassConstant($cname);
        if ($split !== null && $split[0] !== null) {
            [$cls, $constName] = $split;
            $exists = isset($this->classes[$cls]['consts'][$constName])
                || isset($this->interfaces[$cls]['consts'][$constName]);
            $asm->movImm(X64::RAX, $exists ? Value::TRUE_ : Value::FALSE_);
            return;
        }
        $asm->movImm(X64::RAX, Value::FALSE_);
    }

    /** defined($expr): evaluate the name then compare against known constants. */
    private function emitDefinedDynamic(int $nameSlot, int $resSlot): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $done = $s->label('defined_dyn_done');
        foreach ($this->allKnownConstantNames() as $cname) {
            $next = $s->label('defined_dyn_next');
            $this->emitLiteralString($cname);
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, $nameSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_compare');
            $asm->addImm(X64::RSP, 32);
            $asm->cmpImm(X64::RAX, 0);
            $asm->jne($next);
            if (isset($this->defineConsts[$cname])) {
                $asm->leaRip(X64::R10, $this->defineConsts[$cname]);
                $asm->movRFromMem32(X64::R11, X64::R10, 8);
                $asm->testRR(X64::R11, X64::R11);
                $asm->je($next);
            }
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->movToBp($resSlot, X64::RAX);
            $asm->jmp($done);
            $asm->label($next);
        }
        $asm->label($done);
        $asm->movRFromBp(X64::RAX, $resSlot);
    }

    /** constant($expr) with a runtime name. */
    private function emitConstantDynamic(int $nameSlot, int $resSlot): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $done = $s->label('constant_dyn_done');
        foreach ($this->allKnownConstantNames() as $cname) {
            $next = $s->label('constant_dyn_next');
            $this->emitLiteralString($cname);
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, $nameSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_compare');
            $asm->addImm(X64::RSP, 32);
            $asm->cmpImm(X64::RAX, 0);
            $asm->jne($next);
            $this->emitConstantFetchByName($cname);
            $asm->movToBp($resSlot, X64::RAX);
            $asm->jmp($done);
            $asm->label($next);
        }
        $asm->label($done);
        $asm->movRFromBp(X64::RAX, $resSlot);
    }

    /**
     * Emit a small set of host-independent built-in constants. Returns false
     * when the name is not a known built-in (caller falls back to null).
     */
    private function emitBuiltinConstant(string $raw): bool
    {
        $bi = $this->builtinConstant($raw);
        if ($bi === null) return false;
        if ($bi[0] === 'int') {
            $this->asm->movImm(X64::RAX, Value::encodeInt($bi[1]));
            return true;
        }
        if ($bi[0] === 'float') {
            $this->asm->leaRip(X64::RAX, $this->staticFloatLabel((float)$bi[1]));
            return true;
        }
        if ($bi[0] === 'floatbits') {
            $this->asm->leaRip(X64::RAX, $this->staticFloatBits($bi[1]));
            return true;
        }
        $this->emitLiteralString($bi[1]);
        return true;
    }

    /** Infer the class name of an expression for static analysis/dispatch. */
    private function inferClass(Node $node): ?string
    {
        if ($node instanceof Expr\New_ && $node->class instanceof Node\Name) {
            $c = $node->class->toString();
            if ($c === 'self' || $c === 'static') return $this->currentClass;
            if ($c === 'parent' && $this->currentClass !== null
                && isset($this->classes[$this->currentClass]['ancestors'][1])) {
                return $this->classes[$this->currentClass]['ancestors'][1];
            }
            return $c;
        }
        if ($node instanceof Expr\Variable && is_string($node->name)) {
            return $this->scope->getType($node->name);
        }
        if ($node instanceof Expr\FuncCall && $node->name instanceof Expr\Variable
            && is_string($node->name->name)) {
            return $this->scope->getCallableReturn($node->name->name);
        }
        if ($node instanceof Expr\FuncCall && $node->name instanceof Node\Name) {
            $fnName = strtolower($node->name->toString());
            $nsName = $node->name->getAttribute('namespacedName');
            if ($nsName instanceof Node\Name) {
                $nsLower = strtolower($nsName->toString());
                if (!empty($this->functionGenerators[$nsLower])) return 'Generator';
            }
            if (!empty($this->functionGenerators[$fnName])) return 'Generator';
        }
        if (($node instanceof Expr\PropertyFetch || $node instanceof Expr\NullsafePropertyFetch)
            && $node->name instanceof Node\Identifier) {
            $cls = $this->inferClass($node->var);
            if ($cls !== null && isset($this->classes[$cls])) {
                $t = $this->classes[$cls]['propTypes'][$node->name->toString()] ?? null;
                if ($this->isKnownType($t)) return $t;
            }
            return null;
        }
        if (($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall)
            && $node->name instanceof Node\Identifier) {
            $cls = $this->inferClass($node->var);
            if ($cls !== null && isset($this->classes[$cls])) {
                $m = strtolower($node->name->toString());
                if (!empty($this->classes[$cls]['methods'][$m]['generator'])) return 'Generator';
                $t = $this->classes[$cls]['methods'][$m]['returnType'] ?? null;
                if ($this->isKnownType($t)) return $t;
            }
            return null;
        }

        // Scalar values and binary operations never carry an inferred class.
        // Keep this guard after the common typed-expression cases above.
        if ($node instanceof Scalar || $node instanceof Expr\BinaryOp) return null;
        if ($node instanceof Expr\Assign && $node->var instanceof Expr\Variable) {
            return $this->inferClass($node->expr);
        }
        if ($node instanceof Expr\Clone_) {
            return $this->inferClass($node->expr);
        }
        if ($node instanceof Expr\StaticPropertyFetch && $node->class instanceof Node\Name
            && $node->name instanceof Node\Identifier) {
            $c = $this->resolveClassName($node->class);
            if ($c !== null && isset($this->classes[$c]['staticPropTypes'][$node->name->toString()])) {
                return $this->classes[$c]['staticPropTypes'][$node->name->toString()];
            }
            return null;
        }
        if ($node instanceof Expr\ArrayDimFetch) {
            return $this->inferElemClass($node->var);
        }
        if ($node instanceof Expr\ClassConstFetch && $node->class instanceof Node\Name
            && $node->name instanceof Node\Identifier) {
            $c = $node->class->toString();
            if (($c === 'self' || $c === 'static') && $this->currentClass !== null) $c = $this->currentClass;
            if (isset($this->classes[$c]) && !empty($this->classes[$c]['enum'])
                && isset($this->enumCaseGlobals[$c][$node->name->toString()])) {
                return $c;
            }
        }
        if ($node instanceof Expr\StaticCall && $node->class instanceof Node\Name
            && $node->name instanceof Node\Identifier) {
            $c = $node->class->toString();
            if (($c === 'self' || $c === 'static') && $this->currentClass !== null) $c = $this->currentClass;
            if ($c === 'parent' && $this->currentClass !== null) {
                $c = $this->classes[$this->currentClass]['ancestors'][1] ?? $c;
            }
            $m = strtolower($node->name->toString());
            if (isset($this->classes[$c]['methods'][$m]['generator'])
                && !empty($this->classes[$c]['methods'][$m]['generator'])) {
                return 'Generator';
            }
            if (isset($this->classes[$c]['methods'][$m]['returnType'])) {
                $t = $this->classes[$c]['methods'][$m]['returnType'];
                if ($this->isKnownType($t)) return $t;
            }
            if (isset($this->classes[$c]) && !empty($this->classes[$c]['enum'])) {
                if ($m === 'from' || $m === 'tryfrom') return $c;
            }
        }
        return null;
    }

    /** Element class of an expression whose elements are enum cases. */
    private function inferElemClass(Node $expr): ?string
    {
        if ($expr instanceof Expr\StaticCall && $expr->class instanceof Node\Name
            && $expr->name instanceof Node\Identifier
            && strtolower($expr->name->toString()) === 'cases') {
            $c = $expr->class->toString();
            if (($c === 'self' || $c === 'static') && $this->currentClass !== null) $c = $this->currentClass;
            if (isset($this->classes[$c]) && !empty($this->classes[$c]['enum'])) return $c;
        }
        if ($expr instanceof Expr\Variable && is_string($expr->name)) {
            return $this->scope->getElemType($expr->name);
        }
        if ($expr instanceof Expr\Array_) {
            foreach ($expr->items as $item) {
                if ($item === null || !empty($item->unpack)) continue;
                $c = $this->inferClass($item->value);
                if ($c !== null) return $c;
            }
        }
        return null;
    }

    private function compileBinaryOp(Expr\BinaryOp $node): void
    {
        $asm = $this->asm;

        if ($node instanceof Expr\BinaryOp\Concat) {
            $slot = $this->allocTemps(1)[0];
            $this->compileExpr($node->left);
            $this->convertRaxToString($this->inferClass($node->left));
            $asm->movToBp($slot, X64::RAX);
            $this->compileExpr($node->right);
            $this->convertRaxToString($this->inferClass($node->right));
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_concat');
            $asm->addImm(X64::RSP, 32);
            $this->freeTemps(1);
            return;
        }

        // Equality: == compares by value (strings by content), === is strict
        // type + value identity (strings by content, objects by pointer).
        if ($node instanceof Expr\BinaryOp\Equal || $node instanceof Expr\BinaryOp\NotEqual ||
            $node instanceof Expr\BinaryOp\Identical || $node instanceof Expr\BinaryOp\NotIdentical) {
            $strict = $node instanceof Expr\BinaryOp\Identical || $node instanceof Expr\BinaryOp\NotIdentical;
            $slot = $this->allocTemps(1)[0];
            $this->compileExpr($node->left);
            $asm->movToBp($slot, X64::RAX);
            $this->compileExpr($node->right);
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call($strict ? 'rt_identical' : 'rt_eqv');
            $asm->addImm(X64::RSP, 32);
            if ($node instanceof Expr\BinaryOp\NotEqual || $node instanceof Expr\BinaryOp\NotIdentical) {
                $asm->movImm(X64::R11, Value::TRUE_ ^ Value::FALSE_);
                $asm->xorRR(X64::RAX, X64::R11);
            }
            $this->freeTemps(1);
            return;
        }

        // PHP `+`: array union when both operands are arrays, integer add
        // otherwise (runtime helper decides; arrays are pointer values so a
        // plain integer add would corrupt them).
        if ($node instanceof Expr\BinaryOp\Plus) {
            $slot = $this->allocTemps(1)[0];
            $this->compileExpr($node->left);
            $asm->movToBp($slot, X64::RAX);
            $this->compileExpr($node->right);
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_plus');
            $asm->addImm(X64::RSP, 32);
            $this->freeTemps(1);
            return;
        }

        // Exponentiation: integer pow via runtime helper.
        if ($node instanceof Expr\BinaryOp\Pow) {
            $slot = $this->allocTemps(1)[0];
            $this->compileExpr($node->left);
            $asm->movToBp($slot, X64::RAX);
            $this->compileExpr($node->right);
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_pow');
            $asm->addImm(X64::RSP, 32);
            $this->freeTemps(1);
            return;
        }

        // Spaceship: returns tagged -1 / 0 / 1 like PHP's comparison semantics.
        if ($node instanceof Expr\BinaryOp\Spaceship) {
            $slot = $this->allocTemps(1)[0];
            $this->compileExpr($node->left);
            $asm->movToBp($slot, X64::RAX);
            $this->compileExpr($node->right);
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_compare');
            $asm->addImm(X64::RSP, 32);
            $this->freeTemps(1);
            // NaN yields sentinel 2: PHP's spaceship folds that to 1.
            $spDone = $this->scope->label('sp_done');
            $asm->cmpImm(X64::RAX, 2);
            $asm->jne($spDone);
            $asm->movImm(X64::RAX, 1);
            $asm->label($spDone);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            return;
        }

        // Relational comparisons: runtime helper handles ints, string/int
        // coercion and lexicographic string comparison.
        if ($node instanceof Expr\BinaryOp\Smaller || $node instanceof Expr\BinaryOp\SmallerOrEqual ||
            $node instanceof Expr\BinaryOp\Greater || $node instanceof Expr\BinaryOp\GreaterOrEqual) {
            $slot = $this->allocTemps(1)[0];
            $this->compileExpr($node->left);
            $asm->movToBp($slot, X64::RAX);
            $this->compileExpr($node->right);
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_compare');
            $asm->addImm(X64::RSP, 32);
            $this->freeTemps(1);
            // Unordered (NaN) results are false for every relational operator.
            $cmpNan = $this->scope->label('cmp_nan');
            $cmpDone = $this->scope->label('cmp_done');
            $asm->cmpImm(X64::RAX, 2);
            $asm->je($cmpNan);
            $asm->cmpImm(X64::RAX, 0);
            if ($node instanceof Expr\BinaryOp\Smaller) $cc = 0x9C;
            elseif ($node instanceof Expr\BinaryOp\SmallerOrEqual) $cc = 0x9E;
            elseif ($node instanceof Expr\BinaryOp\Greater) $cc = 0x9F;
            else $cc = 0x9D;
            $asm->setccAL($cc);
            $asm->movzxRAXfromAL();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->movImm(X64::R11, Value::TRUE_);
            $asm->raw(self::CMOVNE_RAX_R11);
            $asm->jmp($cmpDone);
            $asm->label($cmpNan);
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->label($cmpDone);
            return;
        }

        // Arithmetic (- * / %): numeric runtime helpers preserve int fast
        // paths and promote to float when either operand is a float.
        if ($node instanceof Expr\BinaryOp\Minus || $node instanceof Expr\BinaryOp\Mul ||
            $node instanceof Expr\BinaryOp\Div || $node instanceof Expr\BinaryOp\Mod) {
            $slot = $this->allocTemps(1)[0];
            $this->compileExpr($node->left);
            $asm->movToBp($slot, X64::RAX);
            $this->compileExpr($node->right);
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, $slot);
            $asm->subImm(X64::RSP, 32);
            if ($node instanceof Expr\BinaryOp\Minus) $asm->call('rt_sub_num');
            elseif ($node instanceof Expr\BinaryOp\Mul) $asm->call('rt_mul_num');
            elseif ($node instanceof Expr\BinaryOp\Div) $asm->call('rt_div_num');
            else $asm->call('rt_mod_num');
            $asm->addImm(X64::RSP, 32);
            $this->freeTemps(1);
            return;
        }

        // Bitwise / shifts: PHP performs bytewise bitwise ops when both
        // operands are strings, otherwise casts both operands to int.
        if ($node instanceof Expr\BinaryOp\BitwiseAnd || $node instanceof Expr\BinaryOp\BitwiseOr ||
            $node instanceof Expr\BinaryOp\BitwiseXor || $node instanceof Expr\BinaryOp\ShiftLeft ||
            $node instanceof Expr\BinaryOp\ShiftRight) {
            $tmp = $this->allocTemps(2);
            [$leftSlot, $rightSlot] = $tmp;
            $this->compileExpr($node->left);
            $asm->movToBp($leftSlot, X64::RAX);
            $this->compileExpr($node->right);
            $asm->movToBp($rightSlot, X64::RAX);
            $bitDone = $this->scope->label('bit_done');
            $isBitOp = $node instanceof Expr\BinaryOp\BitwiseAnd ||
                       $node instanceof Expr\BinaryOp\BitwiseOr ||
                       $node instanceof Expr\BinaryOp\BitwiseXor;
            if ($isBitOp && isset($this->functions['_aot_bitwise_str_op'])) {
                $intPath = $this->scope->label('bit_int');
                $asm->movRFromBp(X64::RCX, $leftSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_type_of');
                $asm->addImm(X64::RSP, 32);
                $asm->cmpImm(X64::RAX, Value::encodeInt(3));   // string
                $asm->jne($intPath);
                $asm->movRFromBp(X64::RCX, $rightSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_type_of');
                $asm->addImm(X64::RSP, 32);
                $asm->cmpImm(X64::RAX, Value::encodeInt(3));
                $asm->jne($intPath);
                $asm->movRFromBp(X64::RCX, $leftSlot);
                $asm->movRFromBp(X64::RDX, $rightSlot);
                if ($node instanceof Expr\BinaryOp\BitwiseAnd) $op = 0;
                elseif ($node instanceof Expr\BinaryOp\BitwiseOr) $op = 1;
                else $op = 2;
                $asm->movImm(X64::R8, Value::encodeInt($op));
                $asm->subImm(X64::RSP, 32);
                $asm->call($this->functions['_aot_bitwise_str_op']);
                $asm->addImm(X64::RSP, 32);
                $asm->jmp($bitDone);
                $asm->label($intPath);
            }
            $asm->movRFromBp(X64::RCX, $rightSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_to_int_value');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($rightSlot, X64::RAX);
            $asm->movRFromBp(X64::RCX, $leftSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_to_int_value');
            $asm->addImm(X64::RSP, 32);
            $asm->movRFromBp(X64::R10, $rightSlot);
            $this->freeTemps(2);
            $asm->sarImm(X64::RAX, 1);
            $asm->sarImm(X64::R10, 1);
            if ($node instanceof Expr\BinaryOp\BitwiseAnd) {
                $asm->andRR(X64::RAX, X64::R10);
            } elseif ($node instanceof Expr\BinaryOp\BitwiseOr) {
                $asm->orRR(X64::RAX, X64::R10);
            } elseif ($node instanceof Expr\BinaryOp\BitwiseXor) {
                $asm->xorRR(X64::RAX, X64::R10);
            } else {
                $asm->movRR(X64::RCX, X64::R10);
                $shiftBig = $this->scope->label('bit_shift_big');
                $shiftOk = $this->scope->label('bit_shift_ok');
                // x86 masks shift counts to 6 bits; PHP yields 0 for >= 64
                // (or negative counts in PHP 7.4). PHP shifts wrap at 64 bits
                // without float promotion, so keep the raw wrapped result.
                $asm->cmpImm(X64::RCX, 64);
                $asm->jae($shiftBig);
                if ($node instanceof Expr\BinaryOp\ShiftLeft) $asm->shlCL(X64::RAX);
                else $asm->sarCL(X64::RAX);
                $asm->jmp($shiftOk);
                $asm->label($shiftBig);
                if ($node instanceof Expr\BinaryOp\ShiftRight) $asm->sarImm(X64::RAX, 63);
                else $asm->zero(X64::RAX);
                $asm->label($shiftOk);
            }
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->label($bitDone);
            return;
        }

        // Hold the left operand in a temp slot (not on the stack): a push
        // here shifts RSP by 8 across RHS evaluation and misaligns any call
        // embedded in the right operand (Win64 requires 16-byte call alignment).
        $this->compileExpr($node->left);
        $leftSlot = $this->allocTemps(1)[0];
        $asm->movToBp($leftSlot, X64::RAX);
        $this->compileExpr($node->right);
        $asm->movRR(X64::R10, X64::RAX);
        $asm->movRFromBp(X64::RAX, $leftSlot);
        $this->freeTemps(1);

        $isArith = $node instanceof Expr\BinaryOp\Plus || $node instanceof Expr\BinaryOp\Minus ||
                   $node instanceof Expr\BinaryOp\Mul || $node instanceof Expr\BinaryOp\Div ||
                   $node instanceof Expr\BinaryOp\Mod;
        $isBitwise = $node instanceof Expr\BinaryOp\BitwiseAnd ||
                     $node instanceof Expr\BinaryOp\BitwiseOr ||
                     $node instanceof Expr\BinaryOp\BitwiseXor;
        $isShift = $node instanceof Expr\BinaryOp\ShiftLeft ||
                   $node instanceof Expr\BinaryOp\ShiftRight;
        $isCmp = $node instanceof Expr\BinaryOp\Equal || $node instanceof Expr\BinaryOp\NotEqual ||
                 $node instanceof Expr\BinaryOp\Identical || $node instanceof Expr\BinaryOp\NotIdentical ||
                 $node instanceof Expr\BinaryOp\Smaller || $node instanceof Expr\BinaryOp\SmallerOrEqual ||
                 $node instanceof Expr\BinaryOp\Greater || $node instanceof Expr\BinaryOp\GreaterOrEqual;

        if ($isArith || $isCmp || $isBitwise) {
            $asm->sarImm(X64::RAX, 1);
            $asm->sarImm(X64::R10, 1);
        }

        if ($node instanceof Expr\BinaryOp\Plus) {
            $asm->addRR(X64::RAX, X64::R10);
        } elseif ($node instanceof Expr\BinaryOp\Minus) {
            $asm->subRR(X64::RAX, X64::R10);
        } elseif ($node instanceof Expr\BinaryOp\Mul) {
            $asm->imulRR(X64::RAX, X64::R10);
        } elseif ($node instanceof Expr\BinaryOp\Div || $node instanceof Expr\BinaryOp\Mod) {
            $asm->cqo();
            $asm->idiv(X64::R10);
            if ($node instanceof Expr\BinaryOp\Mod) $asm->movRR(X64::RAX, X64::RDX);
        } elseif ($node instanceof Expr\BinaryOp\BitwiseAnd) {
            $asm->andRR(X64::RAX, X64::R10);
        } elseif ($node instanceof Expr\BinaryOp\BitwiseOr) {
            $asm->orRR(X64::RAX, X64::R10);
        } elseif ($node instanceof Expr\BinaryOp\BitwiseXor) {
            $asm->xorRR(X64::RAX, X64::R10);
        } elseif ($isShift) {
            // Shift count must be in CL. R10 currently holds the tagged RHS
            // (untouched by sarImm since $isShift not in the untag set above).
            $asm->sarImm(X64::R10, 1);
            $asm->movRR(X64::RCX, X64::R10);
            $asm->sarImm(X64::RAX, 1);
            if ($node instanceof Expr\BinaryOp\ShiftLeft) {
                $asm->shlCL(X64::RAX);
            } else {
                $asm->sarCL(X64::RAX);
            }
        } else {
            if ($node instanceof Expr\BinaryOp\Equal || $node instanceof Expr\BinaryOp\Identical) {
                $asm->cmpRR(X64::RAX, X64::R10); $cc = 0x94;
            } elseif ($node instanceof Expr\BinaryOp\NotEqual || $node instanceof Expr\BinaryOp\NotIdentical) {
                $asm->cmpRR(X64::RAX, X64::R10); $cc = 0x95;
            } elseif ($node instanceof Expr\BinaryOp\Smaller) {
                $asm->cmpRR(X64::RAX, X64::R10); $cc = 0x9C;
            } elseif ($node instanceof Expr\BinaryOp\SmallerOrEqual) {
                $asm->cmpRR(X64::RAX, X64::R10); $cc = 0x9E;
            } elseif ($node instanceof Expr\BinaryOp\Greater) {
                $asm->cmpRR(X64::RAX, X64::R10); $cc = 0x9F;
            } else {
                $asm->cmpRR(X64::RAX, X64::R10); $cc = 0x9D;
            }
            $asm->setccAL($cc);
            $asm->movzxRAXfromAL();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->movImm(X64::R11, Value::TRUE_);
            $asm->raw(self::CMOVNE_RAX_R11);
        }

        if ($isArith || $isBitwise || $isShift) {
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
        }
    }

    // ---------------------------------------------------------------------
    // String interpolation
    // ---------------------------------------------------------------------

    /** Interpolated string: concatenate all parts (string literals + exprs). */
    private function compileInterpolated(Scalar\InterpolatedString $node): void
    {
        $asm = $this->asm;
        $accSlot = $this->scope->scratch(13);

        $parts = $node->parts;
        if (empty($parts)) {
            // Empty string.
            $asm->leaRip(X64::RAX, $this->staticStringLabel(''));
            return;
        }

        // First part becomes the accumulator.
        $first = $parts[0];
        if ($first instanceof Node\InterpolatedStringPart) {
            $asm->leaRip(X64::RAX, $this->staticStringLabel($first->value));
        } else {
            $this->compileExpr($first);
            $this->convertRaxToString($this->inferClass($first));
        }
        $asm->movToBp($accSlot, X64::RAX);

        // Concatenate remaining parts.
        for ($i = 1; $i < count($parts); $i++) {
            $p = $parts[$i];
            if ($p instanceof Node\InterpolatedStringPart) {
                $asm->leaRip(X64::RAX, $this->staticStringLabel($p->value));
            } else {
                $this->compileExpr($p);
                $this->convertRaxToString($this->inferClass($p));
            }
            $asm->movRR(X64::RDX, X64::RAX);     // right
            $asm->movRFromBp(X64::RCX, $accSlot); // left (accumulator)
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_concat');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($accSlot, X64::RAX);
        }
        $asm->movRFromBp(X64::RAX, $accSlot);
    }

    // ---------------------------------------------------------------------
    // Truthiness & short-circuit operators
    // ---------------------------------------------------------------------

    /** Convert tagged value in RAX into a tagged boolean (TRUE_/FALSE_) in RAX. */
    private function compileToBool(): void
    {
        $asm = $this->asm;
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_bool');
        $asm->addImm(X64::RSP, 32);
    }

    /**
     * && / || with short-circuit semantics. Result is a tagged boolean.
     * Note: only BooleanAnd/BooleanOr (not the word forms, which php-parser
     * maps to the same nodes) reach here.
     */
    private function compileLogicalOp(Expr\BinaryOp $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $isAnd = $node instanceof Expr\BinaryOp\BooleanAnd || $node instanceof Expr\BinaryOp\LogicalAnd;
        $shortLabel = $s->label($isAnd ? 'and_short' : 'or_short');
        $end = $s->label('logic_end');

        $this->compileExpr($node->left);
        $this->compileToBool();
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        // &&: left falsy (ZF=0) -> short to FALSE_; ||: left truthy (ZF=1) -> short to TRUE_
        if ($isAnd) $asm->jne($shortLabel);
        else        $asm->je($shortLabel);

        // Evaluate right operand and normalize to boolean.
        $this->compileExpr($node->right);
        $this->compileToBool();
        $asm->jmp($end);

        $asm->label($shortLabel);
        $asm->movImm(X64::RAX, $isAnd ? Value::FALSE_ : Value::TRUE_);
        $asm->label($end);
    }

    /** Logical xor: evaluates both sides, yields boolean. */
    private function compileLogicalXor(Expr\BinaryOp\LogicalXor $node): void
    {
        $asm = $this->asm;
        $slot = $this->allocTemps(1)[0];
        $this->compileExpr($node->left);
        $this->compileToBool();
        $asm->movToBp($slot, X64::RAX);
        $this->compileExpr($node->right);
        $this->compileToBool();
        $asm->movRR(X64::R10, X64::RAX);
        $asm->movRFromBp(X64::RAX, $slot);
        $asm->xorRR(X64::RAX, X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movImm(X64::R11, Value::TRUE_);
        $asm->raw(self::CMOVNE_RAX_R11);
        $this->freeTemps(1);
    }

    /** Null coalescing: left ?? right (left if non-null, else right). */
    /**
     * is_callable([$target, 'method'][, $syntaxOnly]) fast path for literal
     * two-element array arguments. Returns true when it emitted a result.
     */
    private function tryCompileIsCallableArray(Expr\FuncCall $node): bool
    {
        $arg0 = $node->args[0]->value;
        if (!($arg0 instanceof Expr\Array_)) return false;
        $syntaxOnly = false;
        if (count($node->args) === 2) {
            if (!($node->args[1] instanceof Node\Arg) || $node->args[1]->name !== null
                || $node->args[1]->unpack) {
                return false;
            }
            $b = $this->constBoolValue($node->args[1]->value);
            if ($b === null) return false;
            $syntaxOnly = $b;
        }
        if (count($arg0->items) !== 2) {
            $this->asm->movImm(X64::RAX, Value::FALSE_);
            return true;
        }
        $it0 = $arg0->items[0];
        $it1 = $arg0->items[1];
        if (!($it0 instanceof Node\ArrayItem) || !($it1 instanceof Node\ArrayItem)
            || $it0->unpack || $it1->unpack || $it0->byRef || $it1->byRef
            || $it0->key !== null || $it1->key !== null) {
            return false;
        }
        $target = $it0->value;
        $method = $it1->value;
        if (!($method instanceof Scalar\String_)) {
            // Non-string literal method can never be callable; for runtime
            // expressions leave to the generic path.
            if ($method instanceof Scalar\Int_ || $method instanceof Scalar\Float_
                || $method instanceof Expr\ConstFetch) {
                $this->asm->movImm(X64::RAX, Value::FALSE_);
                return true;
            }
            return false;
        }
        $targetValidLiteral = ($target instanceof Scalar\String_)
            || ($target instanceof Expr\New_ && $target->class instanceof Node\Name);
        if ($syntaxOnly) {
            if ($targetValidLiteral) {
                $this->asm->movImm(X64::RAX, Value::TRUE_);
                return true;
            }
            if ($target instanceof Expr\Variable) {
                $asm = $this->asm;
                $s = $this->scope;
                $tmp = $this->allocTemps(1);
                $this->compileExpr($target);
                $asm->movToBp($tmp[0], X64::RAX);
                $asm->movRR(X64::RCX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_type_of');
                $asm->addImm(X64::RSP, 32);
                $yes = $s->label('iscall_syn_yes');
                $done = $s->label('iscall_syn_done');
                $asm->cmpImm(X64::RAX, Value::encodeInt(3));
                $asm->je($yes);
                $asm->cmpImm(X64::RAX, Value::encodeInt(5));
                $asm->je($yes);
                $asm->movImm(X64::RAX, Value::FALSE_);
                $asm->jmp($done);
                $asm->label($yes);
                $asm->movImm(X64::RAX, Value::TRUE_);
                $asm->label($done);
                $this->freeTemps(1);
                return true;
            }
            return false;
        }
        $cls = null;
        $isObj = false;
        $resolved = true;
        if ($target instanceof Scalar\String_) {
            $raw = ltrim($target->value, '\\');
            $cls = $this->findClassKey($raw) ?? $this->findInterfaceKey($raw);
        } elseif ($target instanceof Expr\New_ && $target->class instanceof Node\Name) {
            $raw = ltrim($target->class->toString(), '\\');
            $cls = $this->findClassKey($raw) ?? $this->findInterfaceKey($raw);
            $isObj = true;
        } elseif ($target instanceof Expr\Variable && is_string($target->name)
            && $target->name !== 'this') {
            $ic = $this->inferClass($target);
            if ($ic !== null) {
                $cls = $this->findClassKey($ic) ?? $this->findInterfaceKey($ic);
                $isObj = true;
            } else {
                $resolved = false;
            }
        } else {
            $resolved = false;
        }
        if (!$resolved) return false;
        $ok = false;
        if ($cls !== null) {
            $m = strtolower($method->value);
            $vis = null;
            if (isset($this->classes[$cls]['methods'][$m])) {
                $meta = $this->classes[$cls]['methods'][$m];
                $vis = is_array($meta) ? ($meta['visibility'] ?? 'public') : 'public';
            } elseif (isset($this->interfaces[$cls]['methods'][$m])) {
                $vis = 'public';
            }
            if ($vis === 'public') {
                $ok = true;
            } else {
                if ($isObj) $ok = $this->hasMethod($cls, '__call');
                else $ok = $this->hasMethod($cls, '__callStatic');
            }
        }
        $this->asm->movImm(X64::RAX, $ok ? Value::TRUE_ : Value::FALSE_);
        return true;
    }

    /**
     * Subscript read for isset-style operators (?? / ??=): runs rt_dim_get_q
     * so an out-of-range string offset reads as NULL_ (missing) rather than
     * the empty string returned by a plain fetch. Arrays keep the usual
     * missing-key => NULL_ behavior.
     */
    private function compileDimFetchNullable(Expr\ArrayDimFetch $node): void
    {
        $asm = $this->asm;
        $tmp = $this->allocTemps(1);
        $this->compileExpr($node->var);
        $asm->movToBp($tmp[0], X64::RAX);
        if ($node->dim !== null) {
            $this->compileExpr($node->dim);
            $asm->movRR(X64::RDX, X64::RAX);
        } else {
            $asm->movImm(X64::RDX, Value::encodeInt(0));
        }
        $asm->movRFromBp(X64::RCX, $tmp[0]);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_dim_get_q');
        $asm->addImm(X64::RSP, 32);
        $this->freeTemps(1);
    }

    private function compileCoalesce(Expr\BinaryOp\Coalesce $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $useRight = $s->label('coal_right');
        $end = $s->label('coal_end');

        if ($node->left instanceof Expr\ArrayDimFetch
            && !$this->implementsInterface($this->inferClass($node->left->var), 'ArrayAccess')) {
            $this->compileDimFetchNullable($node->left);
        } else {
            $this->compileExpr($node->left);
        }
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je($useRight);
        $asm->jmp($end);
        $asm->label($useRight);
        $this->compileExpr($node->right);
        $asm->label($end);
    }

    /**
     * match ($subject) { c1, c2 => expr, default => expr }
     * The subject is evaluated once; each condition is compared strictly
     * (===). No matching arm and no default throws an error value.
     */
    private function compileMatch(Expr\Match_ $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $tmp = $this->allocTemps(1)[0];
        $this->compileExpr($node->cond);
        $asm->movToBp($tmp, X64::RAX);

        $end = $s->label('match_end');
        $noMatch = $s->label('match_nomatch');
        $defaultArm = null;
        $arms = [];
        foreach ($node->arms as $arm) {
            if ($arm->conds === null) { $defaultArm = $arm; continue; }
            $body = $s->label('match_arm');
            $arms[] = [$body, $arm];
        }
        foreach ($arms as [$body, $arm]) {
            foreach ($arm->conds as $cond) {
                $this->compileExpr($cond);
                $asm->movRFromBp(X64::RCX, $tmp);
                $asm->movRR(X64::RDX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_identical');
                $asm->addImm(X64::RSP, 32);
                $asm->cmpImm(X64::RAX, Value::TRUE_);
                $asm->je($body);
            }
        }
        $defaultLabel = $s->label('match_default');
        if ($defaultArm !== null) $asm->jmp($defaultLabel);
        else $asm->jmp($noMatch);

        foreach ($arms as [$body, $arm]) {
            $asm->label($body);
            $this->compileExpr($arm->body);
            $asm->jmp($end);
        }
        if ($defaultArm !== null) {
            $asm->label($defaultLabel);
            $this->compileExpr($defaultArm->body);
            $asm->jmp($end);
        } else {
            $asm->label($noMatch);
            $errLabel = $this->data->addCString('Unhandled match', 'match_err_' . ($this->anonCounter++));
            $asm->leaRip(X64::RCX, $errLabel);
            $asm->movImm(X64::RDX, 15);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_new_string');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_throw');
            $asm->addImm(X64::RSP, 32);
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->jmp($end);
        }
        $asm->label($end);
        $this->freeTemps(1);
    }

    /** Null-coalescing assignment: lvalue ??= rhs (lazy RHS evaluation). */
    private function compileCoalesceAssign(Expr\AssignOp\Coalesce $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $target = $node->var;
        $targetVar = $target instanceof Expr\Variable ? $this->varNameOf($target) : null;
        $done = $s->label('coalassign_done');

        if ($targetVar !== null) {
            $this->emitLoadVarIntoRax($targetVar);
        } elseif ($target instanceof Expr\ArrayDimFetch) {
            if ($this->implementsInterface($this->inferClass($target->var), 'ArrayAccess')) {
                $this->compileArrayDimFetch($target);
            } else {
                $this->compileDimFetchNullable($target);
            }
        } elseif ($target instanceof Expr\PropertyFetch) {
            $this->compilePropertyFetch($target);
        } elseif ($target instanceof Expr\StaticPropertyFetch) {
            $this->compileStaticPropertyFetch($target);
        } else {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->jne($done);

        // The RHS is conditional. Preserve metadata for a variable already
        // known to hold a closure (the non-null path skips the RHS), and only
        // adopt RHS metadata when the target is proven null before this op.
        $targetWasDefinitelyNull = $targetVar !== null && $s->isConstNull($targetVar);
        $targetWasKnownClosure = $targetVar !== null && $s->isClosureVar($targetVar)
            && !$s->isBoxed($targetVar) && count($s->getConstRefAliases($targetVar)) === 1;
        $oldGeneratorClosure = $targetWasKnownClosure && $s->isGeneratorClosureVar($targetVar);
        $oldCallableByRef = $targetWasKnownClosure ? $s->getCallableByRef($targetVar) : null;
        $oldType = $targetVar !== null ? $s->getType($targetVar) : null;
        $oldElemType = $targetVar !== null ? $s->getElemType($targetVar) : null;
        $oldCallableReturn = $targetVar !== null ? $s->getCallableReturn($targetVar) : null;

        $slot = $this->allocTemps(1)[0];
        $this->compileExpr($node->expr);
        $asm->movToBp($slot, X64::RAX);
        if ($targetVar !== null) {
            $this->emitStoreRaxToVar($targetVar);
            if ($targetWasDefinitelyNull) {
                $this->recordVarAssignmentMetadata($targetVar, $node->expr);
            } elseif ($targetWasKnownClosure) {
                $s->setClosureVar($targetVar, true);
                $s->setGeneratorClosureVar($targetVar, $oldGeneratorClosure);
                $s->setCallableByRef($targetVar, $oldCallableByRef);
                $s->setType($targetVar, $oldType);
                $s->setElemType($targetVar, $oldElemType);
                $s->setCallableReturn($targetVar, $oldCallableReturn);
                $s->setConstString($targetVar, null);
                $s->setConstArray($targetVar, null);
                $s->setConstInt($targetVar, null);
                $s->setConstNull($targetVar, false);
            } else {
                // Without a proven-null or known-closure input, either runtime
                // branch may win; no single RHS-derived fact is sound.
                $this->clearVarAssignmentMetadata($targetVar);
            }
        } elseif ($target instanceof Expr\ArrayDimFetch) {
            $this->compileArrayDimAssign($target, null, $slot);
            $asm->movRFromBp(X64::RAX, $slot);
        } elseif ($target instanceof Expr\PropertyFetch) {
            $this->compilePropertyAssign($target, null, $slot);
            $asm->movRFromBp(X64::RAX, $slot);
        } elseif ($target instanceof Expr\StaticPropertyFetch) {
            $this->compileStaticPropertyAssign($target, null, $slot);
            $asm->movRFromBp(X64::RAX, $slot);
        }
        $asm->label($done);
        $this->freeTemps(1);
    }

    /** Ternary: cond ? then : else. */
    private function compileTernary(Expr\Ternary $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $elseLabel = $s->label('tern_else');
        $end = $s->label('tern_end');

        if ($node->cond !== null) {
            $this->compileExpr($node->cond);
            $this->compileToBool();
            $asm->cmpImm(X64::RAX, Value::TRUE_);
            $asm->jne($elseLabel);
        }
        if ($node->if !== null) $this->compileExpr($node->if);
        else $this->compileExpr($node->cond);   // shorthand `?:`
        $asm->jmp($end);

        $asm->label($elseLabel);
        $this->compileExpr($node->else);
        $asm->label($end);
    }

    /** isset(...): true only if all args are non-null. */
    private function compileIsset(Expr\Isset_ $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $falseLabel = $s->label('isset_false');
        $end = $s->label('isset_end');

        foreach ($node->vars as $var) {
            if ($var instanceof Expr\ArrayDimFetch) {
                $baseCls = $this->inferClass($var->var);
                if ($this->implementsInterface($baseCls, 'ArrayAccess')) {
                    $tmp = $this->allocTemps(2);
                    $this->compileExpr($var->var);
                    $asm->movToBp($tmp[0], X64::RAX);
                    if ($var->dim !== null) $this->compileExpr($var->dim);
                    else $asm->movImm(X64::RAX, Value::NULL_);
                    $asm->movToBp($tmp[1], X64::RAX);
                    $this->emitCallOnObjSlots('offsetExists', $tmp[0], [$tmp[1]]);
                    $this->freeTemps(2);
                    $this->compileToBool();
                    $asm->cmpImm(X64::RAX, Value::TRUE_);
                    $asm->jne($falseLabel);
                    continue;
                }
                // Arrays and strings: isset($s[$i]) must reject out-of-range
                // string offsets even though a plain fetch yields "".
                $tmp = $this->allocTemps(2);
                $this->compileExpr($var->var);
                $asm->movToBp($tmp[0], X64::RAX);
                if ($var->dim !== null) $this->compileExpr($var->dim);
                else $asm->movImm(X64::RAX, Value::NULL_);
                $asm->movToBp($tmp[1], X64::RAX);
                $asm->movRFromBp(X64::RCX, $tmp[0]);
                $asm->movRFromBp(X64::RDX, $tmp[1]);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_isset_dim');
                $asm->addImm(X64::RSP, 32);
                $this->freeTemps(2);
                $asm->cmpImm(X64::RAX, Value::TRUE_);
                $asm->jne($falseLabel);
                continue;
            }
            if ($var instanceof Expr\PropertyFetch) {
                $pname = $var->name instanceof Node\Identifier
                    ? $var->name->toString()
                    : $this->constStringOf($var->name);
                $cls = $this->inferClass($var->var);
                $knownClass = $cls !== null && isset($this->classes[$cls]);
                $declaredProperty = $knownClass && $pname !== null
                    && isset($this->classes[$cls]['propIndex'][$pname]);
                if ($declaredProperty) {
                    $info = $this->classes[$cls];
                    $accessError = $this->propertyAccessError($info, $pname, $cls);
                    if ($accessError !== null) {
                        // isset() on an inaccessible declared property does
                        // not raise an access error: PHP consults __isset(), or
                        // returns false when no such hook is available.
                        if ($this->hasMethod($cls, '__isset')) {
                            $tmp = $this->allocTemps(2);
                            $this->compileExpr($var->var);
                            $asm->movToBp($tmp[0], X64::RAX);
                            $this->emitLiteralStringSlot($tmp[1], $pname);
                            $this->emitCallOnObjSlots('__isset', $tmp[0], [$tmp[1]]);
                            $this->freeTemps(2);
                            $this->compileToBool();
                            $asm->cmpImm(X64::RAX, Value::TRUE_);
                            $asm->jne($falseLabel);
                        } else {
                            $asm->jmp($falseLabel);
                        }
                        continue;
                    }
                }
                if (!$declaredProperty) {
                    // Dynamic names on a known receiver must be resolved at
                    // this call site so private/protected declarations cannot
                    // be observed through the runtime helper without scope.
                    $tmp = $this->allocTemps(2);
                    $this->compileExpr($var->var);
                    $asm->movToBp($tmp[0], X64::RAX);
                    if ($pname !== null) {
                        $this->emitLiteralStringSlot($tmp[1], $pname);
                    } else {
                        $this->compileExpr($var->name);
                        $this->convertRaxToString($this->inferClass($var->name));
                        $asm->movToBp($tmp[1], X64::RAX);
                    }
                    if ($knownClass && $pname === null) {
                        $done = $s->label('isset_dyn_known_done');
                        $pi = 0;
                        foreach (($this->classes[$cls]['propIndex'] ?? []) as $name => $slot) {
                            $next = $s->label('isset_dyn_known_next');
                            $literal = $this->data->addCString($name, '__aot_isk_' . ($this->anonCounter++) . '_' . $pi);
                            $asm->movRFromBp(X64::RCX, $tmp[1]);
                            $asm->leaRip(X64::RDX, $literal);
                            $asm->subImm(X64::RSP, 32);
                            $asm->call('rt_str_eq_cstr');
                            $asm->addImm(X64::RSP, 32);
                            $asm->testRR(X64::RAX, X64::RAX);
                            $asm->je($next);
                            $accessError = $this->propertyAccessError($this->classes[$cls], $name, $cls);
                            if ($accessError !== null) {
                                if ($this->hasMethod($cls, '__isset')) {
                                    $this->emitCallOnObjSlots('__isset', $tmp[0], [$tmp[1]]);
                                    $this->compileToBool();
                                } else {
                                    $asm->movImm(X64::RAX, Value::FALSE_);
                                }
                            } else {
                                $hookGet = $this->classes[$cls]['hooks'][$name]['get'] ?? null;
                                if ($hookGet !== null && $this->hookBackingProp !== $name) {
                                    $this->emitCallOnObjSlots($hookGet, $tmp[0], []);
                                } else {
                                    $asm->movRFromBp(X64::R10, $tmp[0]);
                                    $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8);
                                }
                                $asm->cmpImm(X64::RAX, Value::NULL_);
                                $asm->movImm(X64::RAX, Value::TRUE_);
                                $asm->movImm(X64::R11, Value::FALSE_);
                                $asm->raw(self::CMOVE_RAX_R11);
                            }
                            $asm->jmp($done);
                            $asm->label($next);
                            $pi++;
                        }
                        $asm->movRFromBp(X64::RCX, $tmp[0]);
                        $asm->movRFromBp(X64::RDX, $tmp[1]);
                        $asm->subImm(X64::RSP, 32);
                        $asm->call('__aot_prop_isset_dyn');
                        $asm->addImm(X64::RSP, 32);
                        $this->compileToBool();
                        $asm->label($done);
                    } else {
                        $asm->movRFromBp(X64::RCX, $tmp[0]);
                        $asm->movRFromBp(X64::RDX, $tmp[1]);
                        $asm->subImm(X64::RSP, 32);
                        $asm->call('__aot_prop_isset_dyn');
                        $asm->addImm(X64::RSP, 32);
                        $this->compileToBool();
                    }
                    $this->freeTemps(2);
                    $asm->cmpImm(X64::RAX, Value::TRUE_);
                    $asm->jne($falseLabel);
                    continue;
                }
            }
            $this->compileExpr($var);
            // An unset typed property is represented by UNDEF_, not NULL_.
            // isset() must reject both states; comparing only NULL incorrectly
            // reports an uninitialized property as set.
            $notNullLabel = $s->label('isset_not_null');
            $asm->cmpImm(X64::RAX, Value::NULL_);
            $asm->jne($notNullLabel);
            $asm->jmp($falseLabel);
            $asm->label($notNullLabel);
            $asm->cmpImm(X64::RAX, Value::UNDEF_);
            $asm->je($falseLabel);
        }
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp($end);
        $asm->label($falseLabel);
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label($end);
    }

    /** empty(...): true if the expression is falsy. */
    private function compileEmpty(Expr\Empty_ $node): void
    {
        $asm = $this->asm;
        $expr = $node->expr;

        // For dynamic receivers, dynamic names, and undeclared properties,
        // empty() must consult __isset() before invoking __get(). Save the
        // receiver so side effects in its expression occur exactly once.
        if ($expr instanceof Expr\PropertyFetch) {
            $pname = $expr->name instanceof Node\Identifier
                ? $expr->name->toString()
                : $this->constStringOf($expr->name);
            $cls = $this->inferClass($expr->var);
            $knownClass = $cls !== null && isset($this->classes[$cls]);
            $declaredProperty = $knownClass && $pname !== null
                && isset($this->classes[$cls]['propIndex'][$pname]);
            // Route unknown names and undeclared properties through the
            // runtime isset/get dispatcher even when the receiver class is
            // statically known. This preserves empty() magic semantics.
            if ($declaredProperty
                && $this->propertyAccessError($this->classes[$cls], $pname, $cls) !== null) {
                // Inaccessible declared properties follow the same magic
                // sequence as missing properties: __isset() first, then
                // __get() only when __isset() reports true.
                if (!$this->hasMethod($cls, '__isset')) {
                    $asm->movImm(X64::RAX, Value::TRUE_);
                    return;
                }
                $tmp = $this->allocTemps(2);
                $this->compileExpr($expr->var);
                $asm->movToBp($tmp[0], X64::RAX);
                $this->emitLiteralStringSlot($tmp[1], $pname);
                $issetFalse = $this->scope->label('empty_inaccessible_isset_false');
                $end = $this->scope->label('empty_inaccessible_end');
                $this->emitCallOnObjSlots('__isset', $tmp[0], [$tmp[1]]);
                $this->compileToBool();
                $asm->cmpImm(X64::RAX, Value::TRUE_);
                $asm->jne($issetFalse);
                if ($this->hasMethod($cls, '__get')) {
                    $this->emitCallOnObjSlots('__get', $tmp[0], [$tmp[1]]);
                    $this->compileToBool();
                    $asm->cmpImm(X64::RAX, Value::TRUE_);
                    $asm->movImm(X64::RAX, Value::TRUE_);
                    $asm->movImm(X64::R11, Value::FALSE_);
                    $asm->raw(self::CMOVE_RAX_R11);
                } else {
                    $asm->movImm(X64::RAX, Value::TRUE_);
                }
                $asm->jmp($end);
                $asm->label($issetFalse);
                $asm->movImm(X64::RAX, Value::TRUE_);
                $asm->label($end);
                $this->freeTemps(2);
                return;
            }
            if (!$declaredProperty) {
                $tmp = $this->allocTemps(2);
                $this->compileExpr($expr->var);
                $asm->movToBp($tmp[0], X64::RAX);
                if ($pname !== null) {
                    $this->emitLiteralStringSlot($tmp[1], $pname);
                } else {
                    $this->compileExpr($expr->name);
                    $this->convertRaxToString($this->inferClass($expr->name));
                    $asm->movToBp($tmp[1], X64::RAX);
                }

                if ($knownClass && $pname === null) {
                    // Resolve a runtime property name against the statically
                    // known class before falling back to the context-free
                    // runtime dispatcher. This keeps visibility and property
                    // hook behavior identical to a literal property access.
                    $done = $this->scope->label('empty_dyn_known_done');
                    $pi = 0;
                    foreach (($this->classes[$cls]['propIndex'] ?? []) as $name => $slot) {
                        $next = $this->scope->label('empty_dyn_known_next');
                        $literal = $this->data->addCString($name, '__aot_edk_' . ($this->anonCounter++) . '_' . $pi);
                        $asm->movRFromBp(X64::RCX, $tmp[1]);
                        $asm->leaRip(X64::RDX, $literal);
                        $asm->subImm(X64::RSP, 32);
                        $asm->call('rt_str_eq_cstr');
                        $asm->addImm(X64::RSP, 32);
                        $asm->testRR(X64::RAX, X64::RAX);
                        $asm->je($next);

                        $accessError = $this->propertyAccessError($this->classes[$cls], $name, $cls);
                        if ($accessError !== null) {
                            if ($this->hasMethod($cls, '__isset')) {
                                $issetFalse = $this->scope->label('empty_dyn_inaccessible_false');
                                $this->emitCallOnObjSlots('__isset', $tmp[0], [$tmp[1]]);
                                $this->compileToBool();
                                $asm->cmpImm(X64::RAX, Value::TRUE_);
                                $asm->jne($issetFalse);
                                if ($this->hasMethod($cls, '__get')) {
                                    $this->emitCallOnObjSlots('__get', $tmp[0], [$tmp[1]]);
                                    $this->compileToBool();
                                    $asm->cmpImm(X64::RAX, Value::TRUE_);
                                    $asm->movImm(X64::RAX, Value::TRUE_);
                                    $asm->movImm(X64::R11, Value::FALSE_);
                                    $asm->raw(self::CMOVE_RAX_R11);
                                } else {
                                    $asm->movImm(X64::RAX, Value::TRUE_);
                                }
                                $asm->jmp($done);
                                $asm->label($issetFalse);
                                $asm->movImm(X64::RAX, Value::TRUE_);
                            } else {
                                $asm->movImm(X64::RAX, Value::TRUE_);
                            }
                        } else {
                            $hookGet = $this->classes[$cls]['hooks'][$name]['get'] ?? null;
                            if ($hookGet !== null && $this->hookBackingProp !== $name) {
                                $this->emitCallOnObjSlots($hookGet, $tmp[0], []);
                            } else {
                                $asm->movRFromBp(X64::R10, $tmp[0]);
                                $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8);
                            }
                            $this->compileToBool();
                            $asm->cmpImm(X64::RAX, Value::TRUE_);
                            $asm->movImm(X64::RAX, Value::TRUE_);
                            $asm->movImm(X64::R11, Value::FALSE_);
                            $asm->raw(self::CMOVE_RAX_R11);
                        }
                        $asm->jmp($done);
                        $asm->label($next);
                        $pi++;
                    }
                    // Unknown names retain the runtime magic-property path.
                    $asm->movRFromBp(X64::RCX, $tmp[0]);
                    $asm->movRFromBp(X64::RDX, $tmp[1]);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('__aot_prop_isset_dyn');
                    $asm->addImm(X64::RSP, 32);
                    $this->compileToBool();
                    $issetFalse = $this->scope->label('empty_dyn_unknown_isset_false');
                    $asm->cmpImm(X64::RAX, Value::TRUE_);
                    $asm->jne($issetFalse);
                    $asm->movRFromBp(X64::RCX, $tmp[0]);
                    $asm->movRFromBp(X64::RDX, $tmp[1]);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('__aot_prop_get_dyn');
                    $asm->addImm(X64::RSP, 32);
                    $this->compileToBool();
                    $asm->cmpImm(X64::RAX, Value::TRUE_);
                    $asm->movImm(X64::RAX, Value::TRUE_);
                    $asm->movImm(X64::R11, Value::FALSE_);
                    $asm->raw(self::CMOVE_RAX_R11);
                    $asm->jmp($done);
                    $asm->label($issetFalse);
                    $asm->movImm(X64::RAX, Value::TRUE_);
                    $asm->label($done);
                    $this->freeTemps(2);
                    return;
                }

                $issetFalse = $this->scope->label('empty_magic_isset_false');
                $end = $this->scope->label('empty_magic_end');
                $asm->movRFromBp(X64::RCX, $tmp[0]);
                $asm->movRFromBp(X64::RDX, $tmp[1]);
                $asm->subImm(X64::RSP, 32);
                $asm->call('__aot_prop_isset_dyn');
                $asm->addImm(X64::RSP, 32);
                $this->compileToBool();
                $asm->cmpImm(X64::RAX, Value::TRUE_);
                $asm->jne($issetFalse);

                $asm->movRFromBp(X64::RCX, $tmp[0]);
                $asm->movRFromBp(X64::RDX, $tmp[1]);
                $asm->subImm(X64::RSP, 32);
                $asm->call('__aot_prop_get_dyn');
                $asm->addImm(X64::RSP, 32);
                $this->compileToBool();
                $asm->cmpImm(X64::RAX, Value::TRUE_);
                $asm->movImm(X64::RAX, Value::TRUE_);
                $asm->movImm(X64::R11, Value::FALSE_);
                $asm->raw(self::CMOVE_RAX_R11);
                $asm->jmp($end);

                $asm->label($issetFalse);
                $asm->movImm(X64::RAX, Value::TRUE_);
                $asm->label($end);
                $this->freeTemps(2);
                return;
            }
        }

        $this->compileExpr($expr);
        $this->compileToBool();              // RAX = TRUE_/FALSE_
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->movImm(X64::RAX, Value::TRUE_);    // falsy -> empty TRUE_
        $asm->movImm(X64::R11, Value::FALSE_);
        $asm->raw(self::CMOVE_RAX_R11);          // truthy (ZF=1) -> FALSE_
    }

    /**
     * Compound assignment: $x op= expr. Supports variable / array-dim / property
     * lvalues by reusing the existing load/store machinery.
     */
    private function compileAssignOp(Expr\AssignOp $node): void
    {
        $asm = $this->asm;
        $target = $node->var;
        $targetVar = $target instanceof Expr\Variable ? $this->varNameOf($target) : null;

        // Property `.=` goes through rt_prop_append2 so a reference-boxed
        // property keeps its alias and still appends in place (O(n)).
        $readonlyTarget = false;
        if ($target instanceof Expr\PropertyFetch) {
            $pName = $target->name instanceof Node\Identifier ? $target->name->toString() : null;
            $pCls = $this->inferClass($target->var);
            $readonlyTarget = $pName !== null && $pCls !== null
                && !empty($this->classes[$pCls]['readonlyProps'][$pName]);
        } elseif ($target instanceof Expr\StaticPropertyFetch) {
            $pName = $target->name instanceof Node\Identifier ? $target->name->toString() : null;
            $pCls = $target->class instanceof Node\Name ? $this->resolveClassName($target->class) : null;
            $readonlyTarget = $pName !== null && $pCls !== null
                && !empty($this->classes[$pCls]['staticReadonlyProps'][$pName]);
        }
        if (!$readonlyTarget && $node instanceof Expr\AssignOp\Concat
            && ($target instanceof Expr\PropertyFetch || $target instanceof Expr\StaticPropertyFetch)) {
            $addrSlot = $this->emitRefPropSlotAddress($target);
            if ($addrSlot !== null) {
                $this->compileExpr($node->expr);
                $this->convertRaxToString($this->inferClass($node->expr));
                $rhsSlot = $this->allocTemps(1)[0];
                $asm->movToBp($rhsSlot, X64::RAX);
                $asm->movRFromBp(X64::RCX, $addrSlot);
                $asm->movRFromBp(X64::RDX, $rhsSlot);
                $asm->call('rt_prop_append2');
                $this->freeTemps(1);
                $this->freeTemps(1);
                return;
            }
            if ($target instanceof Expr\PropertyFetch) {
                $tmp = $this->allocTemps(3);
                [$objSlot, $nameSlot, $rhsSlot] = $tmp;
                $this->compileExpr($target->var);
                $asm->movToBp($objSlot, X64::RAX);
                if ($target->name instanceof Node\Identifier) {
                    $this->emitLiteralStringSlot($nameSlot, $target->name->toString());
                } else {
                    $this->compileExpr($target->name);
                    $this->convertRaxToString($this->inferClass($target->name));
                    $asm->movToBp($nameSlot, X64::RAX);
                }
                $this->compileExpr($node->expr);
                $this->convertRaxToString($this->inferClass($node->expr));
                $asm->movToBp($rhsSlot, X64::RAX);
                $asm->movRFromBp(X64::RCX, $objSlot);
                $asm->movRFromBp(X64::RDX, $nameSlot);
                $asm->movRFromBp(X64::R8, $rhsSlot);
                $asm->call('__aot_prop_append_dyn');
                $this->freeTemps(3);
                return;
            }
        }

        // Load current lvalue into RAX.
        if ($targetVar !== null) {
            $this->emitLoadVarIntoRax($targetVar);
        } elseif ($target instanceof Expr\ArrayDimFetch) {
            $this->compileArrayDimFetch($target);
        } elseif ($target instanceof Expr\PropertyFetch) {
            $this->compilePropertyFetch($target);
        } elseif ($target instanceof Expr\StaticPropertyFetch) {
            $this->compileStaticPropertyFetch($target);
        } else {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        if ($node instanceof Expr\AssignOp\Concat) {
            $this->convertRaxToString($this->inferClass($target));
        }
        // Save the old value in a temp slot rather than on the stack. Using
        // push/pop here shifts RSP by 8 across RHS evaluation, which misaligns
        // any call in the RHS (Win64 requires RSP=0 mod 16 at the call site).
        $oldSlot = $this->allocTemps(1)[0];
        $asm->movToBp($oldSlot, X64::RAX);      // save old value

        $this->compileExpr($node->expr);        // RHS in RAX
        if ($node instanceof Expr\AssignOp\Concat) {
            $this->convertRaxToString($this->inferClass($node->expr));
        }
        $asm->movRR(X64::R10, X64::RAX);        // rhs -> R10
        $asm->movRFromBp(X64::RAX, $oldSlot);   // old value -> RAX
        $this->freeTemps(1);

        // Apply op: RAX = RAX <op> R10 (all tagged ints / concat).
        if ($node instanceof Expr\AssignOp\Concat) {
            $asm->movRR(X64::RDX, X64::R10);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            // Simple variables and object properties append in place
            // (HeapReAlloc) so long `.=` loops stay O(n) instead of O(n^2)
            // heap allocations. This matters for Backend\Buffer, which appends
            // machine code one byte at a time to $this->bytes: the allocating
            // rt_concat path exhausted the native heap after ~130 emitted
            // functions during stage1. Array elements keep the copying path
            // because they are widely shared by this compiler's array model.
            $inPlace = $targetVar !== null
                || $target instanceof Expr\PropertyFetch
                || $target instanceof Expr\StaticPropertyFetch;
            $asm->call($inPlace ? 'rt_append2' : 'rt_concat');
            $asm->addImm(X64::RSP, 32);
        } elseif ($node instanceof Expr\AssignOp\Pow) {
            $asm->movRR(X64::RDX, X64::R10);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_pow');
            $asm->addImm(X64::RSP, 32);
        } elseif ($node instanceof Expr\AssignOp\Plus) {
            $asm->movRR(X64::RDX, X64::R10);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_plus');
            $asm->addImm(X64::RSP, 32);
        } elseif ($node instanceof Expr\AssignOp\Minus || $node instanceof Expr\AssignOp\Mul
            || $node instanceof Expr\AssignOp\Div || $node instanceof Expr\AssignOp\Mod) {
            $asm->movRR(X64::RDX, X64::R10);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            if ($node instanceof Expr\AssignOp\Minus) $asm->call('rt_sub_num');
            elseif ($node instanceof Expr\AssignOp\Mul) $asm->call('rt_mul_num');
            elseif ($node instanceof Expr\AssignOp\Div) $asm->call('rt_div_num');
            else $asm->call('rt_mod_num');
            $asm->addImm(X64::RSP, 32);
        } else {
            // Bitwise / shift assignments cast both operands to int first.
            $tmp = $this->allocTemps(2);
            [$rhsSlot, $oldSlot] = $tmp;
            $asm->movToBp($rhsSlot, X64::R10);     // rhs
            $asm->movRR(X64::RCX, X64::RAX);       // old
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_to_int_value');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($oldSlot, X64::RAX);
            $asm->movRFromBp(X64::RCX, $rhsSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_to_int_value');
            $asm->addImm(X64::RSP, 32);
            $asm->movRFromBp(X64::R10, $oldSlot);  // old tagged int
            $asm->movRR(X64::RCX, X64::RAX);       // rhs tagged int
            $this->freeTemps(2);
            $asm->sarImm(X64::R10, 1);             // old -> untagged
            $asm->sarImm(X64::RCX, 1);             // rhs -> untagged
            if ($node instanceof Expr\AssignOp\BitwiseAnd)      $asm->andRR(X64::R10, X64::RCX);
            elseif ($node instanceof Expr\AssignOp\BitwiseOr)   $asm->orRR(X64::R10, X64::RCX);
            elseif ($node instanceof Expr\AssignOp\BitwiseXor)  $asm->xorRR(X64::R10, X64::RCX);
            elseif ($node instanceof Expr\AssignOp\ShiftLeft)   { $asm->shlCL(X64::R10); }
            elseif ($node instanceof Expr\AssignOp\ShiftRight)  { $asm->sarCL(X64::R10); }
            else { $this->unsupported($node); }
            $asm->movRR(X64::RAX, X64::R10);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
        }

        // Store result back to lvalue. Concat results are marked with
        // refs == 1 by rt_append2 (owned by the destination), so the store is
        // an ownership transfer that must not bump the count again.
        $isAppend = $node instanceof Expr\AssignOp\Concat;
        if ($targetVar !== null) {
            if ($isAppend) {
                $this->emitStoreRaxRawToVarOrBox($targetVar);
            } else {
                $this->emitStoreRaxToVar($targetVar);
            }
            $this->clearVarAssignmentMetadata($targetVar);
        } elseif ($target instanceof Expr\ArrayDimFetch) {
            $asm->movToBp($this->scope->scratch(7), X64::RAX);
            $this->compileArrayDimAssign($target, null, $this->scope->scratch(7));
        } elseif ($target instanceof Expr\PropertyFetch) {
            $asm->movToBp($this->scope->scratch(7), X64::RAX);
            $this->compilePropertyAssign($target, null, $this->scope->scratch(7), !$isAppend, !$isAppend);
        } elseif ($target instanceof Expr\StaticPropertyFetch) {
            $asm->movToBp($this->scope->scratch(7), X64::RAX);
            $this->compileStaticPropertyAssign($target, null, $this->scope->scratch(7), !$isAppend, !$isAppend);
        }
    }

    /** ++ / -- on variable, array-dim, or property. */
    private function compileIncDec(Node $node): void
    {
        $asm = $this->asm;
        $target = $node->var;
        $targetVar = $target instanceof Expr\Variable ? $this->varNameOf($target) : null;
        $isInc = $node instanceof Expr\PostInc || $node instanceof Expr\PreInc;
        $isPre = $node instanceof Expr\PreInc || $node instanceof Expr\PreDec;

        // Load old value.
        if ($targetVar !== null) {
            $this->emitLoadVarIntoRax($targetVar);
        } elseif ($target instanceof Expr\ArrayDimFetch) {
            $this->compileArrayDimFetch($target);
        } elseif ($target instanceof Expr\PropertyFetch) {
            $this->compilePropertyFetch($target);
        } elseif ($target instanceof Expr\StaticPropertyFetch) {
            $this->compileStaticPropertyFetch($target);
        } else {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $oldSlot = $this->allocTemps(1)[0];
        $asm->movToBp($oldSlot, X64::RAX);
        // Tagged ints take the inline fast path; everything else (floats,
        // strings, null) goes through the numeric/string helper.
        $slowInc = $this->scope->label('inc_slow');
        $afterInc = $this->scope->label('inc_done');
        $asm->movRR(X64::R11, X64::RAX);
        $asm->andImm(X64::R11, 1);
        $asm->je($slowInc);
        $asm->sarImm(X64::RAX, 1);
        if ($isInc) $asm->addImm(X64::RAX, 1);
        else        $asm->subImm(X64::RAX, 1);
        $asm->shlImm(X64::RAX, 1);
        $asm->jo($slowInc);
        $asm->orImm(X64::RAX, 1);          // RAX = new value
        $asm->jmp($afterInc);
        $asm->label($slowInc);
        $asm->movRFromBp(X64::RCX, $oldSlot);
        $asm->movImm(X64::RDX, $isInc ? Value::TRUE_ : Value::FALSE_);
        $asm->subImm(X64::RSP, 32);
        $asm->call($this->functions['_aot_num_incdec']);
        $asm->addImm(X64::RSP, 32);
        $asm->label($afterInc);
        $asm->movToBp($this->scope->scratch(8), X64::RAX);

        // Store new value.
        if ($targetVar !== null) {
            $this->emitStoreRaxToVar($targetVar);
            $this->clearVarAssignmentMetadata($targetVar);
        } elseif ($target instanceof Expr\ArrayDimFetch) {
            $this->compileArrayDimAssign($target, null, $this->scope->scratch(8));
        } elseif ($target instanceof Expr\PropertyFetch) {
            $this->compilePropertyAssign($target, null, $this->scope->scratch(8));
        } elseif ($target instanceof Expr\StaticPropertyFetch) {
            $this->compileStaticPropertyAssign($target, null, $this->scope->scratch(8));
        }

        // Result: pre -> new value; post -> old value (or adjusted numeric).
        if (!$isPre) {
            $asm->movRFromBp(X64::RCX, $oldSlot);
            $asm->movRFromBp(X64::RDX, $this->scope->scratch(8));
            $asm->movImm(X64::R8, $isInc ? Value::TRUE_ : Value::FALSE_);
            $asm->subImm(X64::RSP, 32);
            $asm->call($this->functions['_aot_post_incdec']);
            $asm->addImm(X64::RSP, 32);
        }
        $this->freeTemps(1);
    }

    /**
     * Evaluate call arguments right-to-left and place them in the Win64
     * argument registers / stack slots. Missing parameters (up to
     * $targetParams when statically known) are filled with the UNDEF sentinel
     * so callees can apply default values.
     *
     * Returns the number of bytes the caller must pop (shadow space + extra
     * stack args + alignment padding) after the call returns.
     */
    private function emitCallArgs(array $args, array $regs, ?int $targetParams = null, ?array $paramNames = null, bool $variadic = false, ?array $byRef = null, ?int $dynMaskSlot = null, ?int $dynParamObjSlot = null, ?int $areaSlot = null, ?int $totalSlot = null, bool $boxAllVars = false): int
    {
        $asm = $this->asm;
        $args = array_values($args);
        $n = count($args);
        $hasNamed = false;
        foreach ($args as $a) {
            if ($a instanceof Node\Arg && $a->name !== null) { $hasNamed = true; break; }
        }

        if (!$hasNamed) {
            $total = $n;
            if ($targetParams !== null && $targetParams > $n) $total = $targetParams;
            // Variadic callees scan for a trailing UNDEF sentinel.
            if ($variadic) $total = max($n, $targetParams ?? 0) + 1;
            return $this->emitCallArgsSlots($args, $regs, $total, true, $byRef ?? [], $dynMaskSlot, $dynParamObjSlot, $areaSlot, $totalSlot, $boxAllVars);
        }

        // Named arguments: map each Arg to its parameter index.
        $slots = [];
        $pos = 0;
        $sawNamed = false;
        foreach ($args as $a) {
            if (!$a instanceof Node\Arg) continue;
            if ($a->name !== null) {
                $sawNamed = true;
                if ($paramNames === null) {
                    throw new \RuntimeException(
                        "Cannot resolve named argument $" . $a->name->toString() . " for this callable"
                    );
                }
                $idx = array_search($a->name->toString(), $paramNames, true);
                if ($idx === false) {
                    if ($variadic) {
                        throw new \RuntimeException(
                            "Named arguments captured by variadic parameters are not supported"
                        );
                    }
                    throw new \RuntimeException(
                        "Unknown named parameter $" . $a->name->toString()
                    );
                }
                if (isset($slots[$idx])) {
                    throw new \RuntimeException(
                        "Named parameter $" . $a->name->toString() . " overwrites a previous argument"
                    );
                }
                $slots[$idx] = $a;
                $pos = max($pos, $idx + 1);
            } else {
                if ($sawNamed) {
                    throw new \RuntimeException('Cannot use positional argument after named argument');
                }
                while (isset($slots[$pos])) $pos++;
                $slots[$pos] = $a;
                $pos++;
            }
        }
        $maxIdx = empty($slots) ? 0 : max(array_keys($slots)) + 1;
        $total = max($targetParams ?? 0, $maxIdx);
        if ($variadic) $total = max($total, $maxIdx) + 1;
        return $this->emitCallArgsSlots($slots, $regs, $total, false, $byRef ?? []);
    }

    /** True when a call argument list is the first-class callable `(...)`. */
    private function isFirstClassCallable(array $args): bool
    {
        return count($args) === 1 && $args[0] instanceof Node\VariadicPlaceholder;
    }

    /** True when an expression node is a first-class callable creation. */
    private function isFirstClassCallableExpr(Node $expr): bool
    {
        return ($expr instanceof Expr\FuncCall || $expr instanceof Expr\MethodCall
                || $expr instanceof Expr\StaticCall)
            && $this->isFirstClassCallable($expr->args);
    }

    /** Return class declared by the target of a first-class callable, if known. */
    private function inferFirstClassReturn(Node $expr): ?string
    {
        if ($expr instanceof Expr\StaticCall && $expr->class instanceof Node\Name
            && $expr->name instanceof Node\Identifier) {
            $cls = $this->resolveClassName($expr->class);
            $m = strtolower($expr->name->toString());
            if ($cls !== null && isset($this->classes[$cls]['methods'][$m]['returnType'])) {
                return $this->classes[$cls]['methods'][$m]['returnType'];
            }
        } elseif ($expr instanceof Expr\MethodCall && $expr->name instanceof Node\Identifier) {
            $cls = $this->inferClass($expr->var);
            $m = strtolower($expr->name->toString());
            if ($cls !== null && isset($this->classes[$cls]['methods'][$m]['returnType'])) {
                return $this->classes[$cls]['methods'][$m]['returnType'];
            }
        }
        return null;
    }

    /** True when any call argument uses the `...$expr` unpack syntax. */
    private function hasSpreadArgs(array $args): bool
    {
        foreach ($args as $a) {
            if ($a instanceof Node\Arg && $a->unpack) return true;
        }
        return false;
    }

    /**
     * Evaluate a call argument list into a freshly allocated array in order.
     * Spread arguments extend the list via rt_array_extend. Returns the
     * scratch slot holding the array; caller must free one temp slot.
     *
     * The args array is adopted as a frame temporary owner so unpack calls
     * release their argument snapshot (and any object/array owners it keeps
     * alive) at the end of the statement instead of leaking until shutdown.
     *
     * Explicit positional arguments before the first spread may target
     * by-reference parameters: $byRef carries the statically known mask while
     * $dynMaskSlot points at a closure object whose header mask is consulted
     * at run time. Non-variable lvalues are bound to temporary boxes whose
     * writeback fixups are returned through $fixups/$fixBase.
     */
    private function buildArgsArray(
        array $args,
        ?array $byRef = null,
        ?int $dynMaskSlot = null,
        ?array &$fixups = null,
        ?int &$fixBase = null,
        bool $boxAllVars = false
    ): int {
        $asm = $this->asm;
        $fixups = [];
        $arrSlot = $this->allocTemps(1)[0];
        $fixBase = $this->tempTop;
        $asm->movImm(X64::RCX, Value::encodeInt(count($args)));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_new');
        $asm->addImm(X64::RSP, 32);
        // Fresh arrays start unowned (refs=0). Establish one owner and adopt
        // it before filling entries so an exception during argument
        // evaluation still releases the partial array through frame cleanup.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_ensure_owned');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($arrSlot, X64::RAX);
        $this->emitTempAdoptRax();

        $positionalIndex = 0;
        $afterUnpack = false;
        foreach ($args as $arg) {
            if (!($arg instanceof Node\Arg)) continue;
            if ($arg->name !== null) {
                // Preserve explicit named arguments as string-keyed entries.
                // rt_apply_* reports unsupported named unpacking at runtime,
                // which is catchable by PHP code; do not reject the whole
                // source file during compilation.
                $this->compileExpr($arg->value);
                $valueSlot = $this->allocTemps(1)[0];
                $asm->movToBp($valueSlot, X64::RAX);
                $argName = $arg->name->toString();
                $nameLabel = $this->data->addCString(
                    $argName,
                    'dynarg_' . ($this->anonCounter++)
                );
                $asm->leaRip(X64::RCX, $nameLabel);
                $asm->movImm(X64::RDX, strlen($argName));
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_new_string');
                $asm->addImm(X64::RSP, 32);
                $asm->movRR(X64::RDX, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->movRFromBp(X64::R8, $valueSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_set');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp($arrSlot, X64::RAX);
                $this->freeTemps(1);
                continue;
            }

            $handled = false;
            if (!$arg->unpack && !$afterUnpack) {
                $argIndex = $positionalIndex;
                if ($dynMaskSlot !== null && $argIndex < 32) {
                    $bit = 1 << $argIndex;
                    if ($arg->value instanceof Expr\Variable && is_string($arg->value->name)
                        && $arg->value->name !== 'this') {
                        $vname = $arg->value->name;
                        $this->emitBoxVar($vname);
                        $this->invalidateRefArgVariableFacts($vname);
                        $normal = $this->scope->label('argarr_ref_val');
                        $done = $this->scope->label('argarr_ref_done');
                        $asm->movRFromBp(X64::R10, $dynMaskSlot);
                        $asm->movR32FromMem32(X64::R10, X64::R10, Value::CLOSURE_BYREF_OFFSET);
                        $asm->andImm(X64::R10, $bit);
                        $asm->je($normal);
                        $this->emitLoadVarRawIntoRax($vname);
                        $asm->jmp($done);
                        $asm->label($normal);
                        $this->compileExpr($arg->value);
                        $asm->label($done);
                        $handled = true;
                    } elseif ($this->isByRefLvalueNode($arg->value)) {
                        $this->invalidateRefArgLvalueBaseFacts($arg->value);
                        $guardSlot = $this->allocTemps(1)[0];
                        $asm->movImm(X64::RAX, Value::encodeInt(0));
                        $asm->movToBp($guardSlot, X64::RAX);
                        $normal = $this->scope->label('argarr_ref_lv_val');
                        $done = $this->scope->label('argarr_ref_lv_done');
                        $asm->movRFromBp(X64::R10, $dynMaskSlot);
                        $asm->movR32FromMem32(X64::R10, X64::R10, Value::CLOSURE_BYREF_OFFSET);
                        $asm->andImm(X64::R10, $bit);
                        $asm->je($normal);
                        $asm->movImm(X64::RAX, Value::encodeInt(1));
                        $asm->movToBp($guardSlot, X64::RAX);
                        $boxSlot = $this->emitByRefLvalueBind($arg->value, $fixups, $guardSlot);
                        $asm->movRFromBp(X64::RAX, $boxSlot);
                        $asm->jmp($done);
                        $asm->label($normal);
                        $this->compileExpr($arg->value);
                        $asm->label($done);
                        $handled = true;
                    }
                } elseif ($byRef !== null) {
                    $isByRefArg = !empty($byRef[$argIndex])
                        || (isset($byRef['variadic_from']) && $argIndex >= $byRef['variadic_from']);
                    if ($isByRefArg && $arg->value instanceof Expr\Variable
                        && is_string($arg->value->name) && $arg->value->name !== 'this') {
                        $vname = $arg->value->name;
                        $this->emitBoxVar($vname);
                        $this->emitLoadVarRawIntoRax($vname);
                        $this->invalidateRefArgVariableFacts($vname);
                        $handled = true;
                    } elseif ($isByRefArg && $this->isByRefLvalueNode($arg->value)) {
                        $this->invalidateRefArgLvalueBaseFacts($arg->value);
                        $boxSlot = $this->emitByRefLvalueBind($arg->value, $fixups);
                        $asm->movRFromBp(X64::RAX, $boxSlot);
                        $handled = true;
                    }
                } elseif ($boxAllVars && $arg->value instanceof Expr\Variable
                    && is_string($arg->value->name) && $arg->value->name !== 'this') {
                    // Unknown receiver signature: box variable arguments so a
                    // runtime by-reference parameter receives a shared cell.
                    // By-value callees dereference the box while binding params.
                    $vname = $arg->value->name;
                    $this->emitBoxVar($vname);
                    $this->emitLoadVarRawIntoRax($vname);
                    $this->invalidateRefArgVariableFacts($vname);
                    $handled = true;
                }
                $positionalIndex++;
            }
            if (!$handled) {
                $this->compileExpr($arg->value);
            }
            if ($arg->unpack) {
                $afterUnpack = true;
                $asm->movRR(X64::RDX, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_extend');
                $asm->addImm(X64::RSP, 32);
            } else {
                $asm->movRR(X64::RDX, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_append_arr');
                $asm->addImm(X64::RSP, 32);
            }
            // Helpers return the current destination pointer after COW.
            $asm->movToBp($arrSlot, X64::RAX);
        }
        return $arrSlot;
    }

    /** Invalidate compile-time facts for a variable and its reference aliases. */
    private function invalidateRefArgVariableFacts(string $vname): void
    {
        foreach ($this->scope->getConstRefAliases($vname) as $aliasName) {
            $this->scope->setConstString($aliasName, null);
            $this->scope->setConstArray($aliasName, null);
            $this->scope->setConstInt($aliasName, null);
        }
    }

    /** Invalidate facts for the base variable of an array-element lvalue arg. */
    private function invalidateRefArgLvalueBaseFacts(Node $lv): void
    {
        if ($lv instanceof Expr\ArrayDimFetch
            && $lv->var instanceof Expr\Variable
            && is_string($lv->var->name)) {
            $this->invalidateRefArgVariableFacts($lv->var->name);
        }
    }

    /** Dynamic call of a code label with arguments built at runtime. */
    private function emitApplyFn(string $label, array $args, int $targetParams, bool $variadic, ?array $byRef = null, bool $derefArgs = false): void
    {
        $asm = $this->asm;
        $fix = [];
        $fixBase = 0;
        $arrSlot = $this->buildArgsArray($args, $byRef, null, $fix, $fixBase);
        if ($derefArgs) {
            // Runtime intrinsics have no emitParamBinding prologue; strip
            // TYPE_REF boxes from the argument snapshot before dispatch.
            $asm->movRFromBp(X64::RCX, $arrSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_args_deref');
            $asm->addImm(X64::RSP, 32);
        }
        $meta = $targetParams | ($variadic ? (1 << 20) : 0);
        $asm->leaRip(X64::RCX, $label);
        $asm->movRFromBp(X64::RDX, $arrSlot);
        $asm->movImm(X64::R8, $meta);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_apply_fn');
        $asm->addImm(X64::RSP, 32);
        if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
        $this->freeTemps(1);
    }

    /** Dynamic method/closure call: target and receiver addresses already in slots. */
    private function emitApplyMeth(int $targetSlot, int $arrSlot, int $thisSlot, int $meta): void
    {
        $asm = $this->asm;
        $asm->movRFromBp(X64::RCX, $targetSlot);
        $asm->movRFromBp(X64::RDX, $arrSlot);
        $asm->movImm(X64::R8, $meta);
        $asm->movRFromBp(X64::R9, $thisSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_apply_meth');
        $asm->addImm(X64::RSP, 32);
    }

    /**
     * Place evaluated arguments into registers / stack. In positional mode
     * ($positional = true) the array is a 0-based list of Arg nodes; in slot
     * mode it is an index => Arg map and gaps become the UNDEF sentinel.
     */
    private function emitCallArgsSlots(array $args, array $regs, int $total, bool $positional, array $byRef = [], ?int $dynMaskSlot = null, ?int $dynParamObjSlot = null, ?int $areaSlot = null, ?int $totalSlot = null, bool $boxAllVars = false): int
    {
        $asm = $this->asm;
        $regCount = count($regs);
        $dynamic = $dynParamObjSlot !== null;
        if ($dynamic) {
            // Dynamic closure calls do not know the declared parameter count
            // at compile time. Read it from the closure header and reserve a
            // stack area large enough for max(actual, declared) + terminator.
            // Register arguments spill into the 32-byte shadow space [0..23]
            // so stack-argument offsets stay fixed and independent of the
            // runtime-sized tail.
            $n = count($args);
            $p = $this->scope->label('dynargs_have_p');
            $noStack = $this->scope->label('dynargs_no_stack');
            $haveSlots = $this->scope->label('dynargs_have_slots');
            $asm->movRFromBp(X64::R10, $dynParamObjSlot);
            $asm->movR32FromMem32(X64::R10, X64::R10, Value::CLOSURE_PARAMCOUNT_OFFSET);
            $asm->cmpImm(X64::R10, $n);
            $asm->jge($p);
            $asm->movImm(X64::R10, $n);
            $asm->label($p);
            $asm->addImm(X64::R10, 1);                 // total = max(n, P) + 1
            $asm->movToBp($totalSlot, X64::R10);
            $asm->movRR(X64::R11, X64::R10);
            $asm->cmpImm(X64::R11, $regCount);
            $asm->jle($noStack);
            $asm->subImm(X64::R11, $regCount);
            $asm->jmp($haveSlots);
            $asm->label($noStack);
            $asm->zero(X64::R11);
            $asm->label($haveSlots);
            $asm->shlImm(X64::R11, 3);
            $asm->addImm(X64::R11, 32 + 15);
            $asm->andImm(X64::R11, -16);
            $asm->movToBp($areaSlot, X64::R11);
            $asm->subRR(X64::RSP, X64::R11);
            $area = 0;
            $extra = 0;
            $r = $regCount;
            $regBase = 0;
        } else {
            $extra = max(0, $total - $regCount);
            $r = min($total, $regCount);
            // Reserve one 16-byte-aligned area up front: [0..31] shadow space,
            // [32..32+extra*8) stack-passed arguments, then spill slots for the
            // register-passed arguments. Keeping RSP 16-aligned throughout the
            // whole evaluation matters: compileExpr() below may emit nested calls,
            // and the old push-per-argument scheme left RSP misaligned by 8 after
            // the first push (Win64 requires 16-byte alignment at every call).
            $area = 32 + $extra * 8 + $r * 8;
            $area = (intdiv($area + 15, 16)) * 16;
            $asm->subImm(X64::RSP, $area);
            $regBase = 32 + $extra * 8;
        }
        $tempBase = $this->tempTop;
        $fixups = [];
        $limit = $dynamic ? count($args) : $total;
        // Evaluate in source order (the insertion order of $args), not
        // parameter-slot order: named arguments may arrive out of order.
        $written = [];
        foreach ($args as $i => $arg) {
            if (!is_int($i) || $i < 0 || $i >= $limit) continue;
            if ($arg instanceof Node\Arg && $dynMaskSlot !== null && $positional
                && $arg->name === null && !$arg->unpack && $i < 32) {
                // Dynamically typed closure call: the callee's by-reference
                // parameter mask lives in the closure header, so decide at run
                // time whether this argument is passed as a shared box.
                $bit = 1 << $i;
                if ($arg->value instanceof Expr\Variable && is_string($arg->value->name)
                    && $arg->value->name !== 'this') {
                    $vname = $arg->value->name;
                    // Box unconditionally so the compile-time boxed state stays
                    // accurate on both branches; value reads dereference it.
                    $this->emitBoxVar($vname);
                    foreach ($this->scope->getConstRefAliases($vname) as $aliasName) {
                        $this->scope->setConstString($aliasName, null);
                        $this->scope->setConstArray($aliasName, null);
                        $this->scope->setConstInt($aliasName, null);
                    }
                    $normal = $this->scope->label('dynref_val');
                    $done = $this->scope->label('dynref_done');
                    $asm->movRFromBp(X64::R10, $dynMaskSlot);
                    $asm->movR32FromMem32(X64::R10, X64::R10, Value::CLOSURE_BYREF_OFFSET);
                    $asm->andImm(X64::R10, $bit);
                    $asm->je($normal);
                    $this->emitLoadVarRawIntoRax($vname);
                    $asm->jmp($done);
                    $asm->label($normal);
                    $this->compileExpr($arg->value);
                    $asm->label($done);
                } elseif ($this->isByRefLvalueNode($arg->value)) {
                    if ($arg->value instanceof Expr\ArrayDimFetch
                        && $arg->value->var instanceof Expr\Variable
                        && is_string($arg->value->var->name)) {
                        $baseName = $arg->value->var->name;
                        foreach ($this->scope->getConstRefAliases($baseName) as $aliasName) {
                            $this->scope->setConstString($aliasName, null);
                            $this->scope->setConstArray($aliasName, null);
                            $this->scope->setConstInt($aliasName, null);
                        }
                    }
                    $guardSlot = $this->allocTemps(1)[0];
                    $asm->movImm(X64::RAX, Value::encodeInt(0));
                    $asm->movToBp($guardSlot, X64::RAX);
                    $normal = $this->scope->label('dynref_lv_val');
                    $done = $this->scope->label('dynref_lv_done');
                    $asm->movRFromBp(X64::R10, $dynMaskSlot);
                    $asm->movR32FromMem32(X64::R10, X64::R10, Value::CLOSURE_BYREF_OFFSET);
                    $asm->andImm(X64::R10, $bit);
                    $asm->je($normal);
                    $asm->movImm(X64::RAX, Value::encodeInt(1));
                    $asm->movToBp($guardSlot, X64::RAX);
                    $boxSlot = $this->emitByRefLvalueBind($arg->value, $fixups, $guardSlot);
                    $asm->movRFromBp(X64::RAX, $boxSlot);
                    $asm->jmp($done);
                    $asm->label($normal);
                    $this->compileExpr($arg->value);
                    $asm->label($done);
                } else {
                    // Non-lvalue expression: pass the raw value; the callee
                    // boxes it on entry when the parameter is by-reference.
                    $this->compileExpr($arg->value);
                }
            } elseif ($arg instanceof Node\Arg) {
                $isByRefArg = !empty($byRef[$i])
                    || (isset($byRef['variadic_from']) && $i >= $byRef['variadic_from'])
                    || $boxAllVars;
                if ($isByRefArg && $arg->value instanceof Expr\Variable
                    && is_string($arg->value->name) && $arg->value->name !== 'this') {
                    // Pass the shared box pointer so callee writes propagate.
                    $vname = $arg->value->name;
                    $this->emitBoxVar($vname);
                    $this->emitLoadVarRawIntoRax($vname);
                    // A by-reference callee may replace the value with any
                    // type. Invalidate every compile-time fact for the whole
                    // variable-reference group, not only the argument name.
                    foreach ($this->scope->getConstRefAliases($vname) as $aliasName) {
                        $this->scope->setConstString($aliasName, null);
                        $this->scope->setConstArray($aliasName, null);
                        $this->scope->setConstInt($aliasName, null);
                    }
                } elseif ($isByRefArg && $this->isByRefLvalueNode($arg->value)) {
                    if ($arg->value instanceof Expr\ArrayDimFetch
                        && $arg->value->var instanceof Expr\Variable
                        && is_string($arg->value->var->name)) {
                        $baseName = $arg->value->var->name;
                        foreach ($this->scope->getConstRefAliases($baseName) as $aliasName) {
                            $this->scope->setConstString($aliasName, null);
                            $this->scope->setConstArray($aliasName, null);
                            $this->scope->setConstInt($aliasName, null);
                        }
                    }
                    // Non-variable lvalue: box a snapshot and write the box's
                    // value back into the lvalue after the call returns.
                    $boxSlot = $this->emitByRefLvalueBind($arg->value, $fixups);
                    $asm->movRFromBp(X64::RAX, $boxSlot);
                } else {
                    $this->compileExpr($arg->value);
                }
            } else {
                $asm->movImm(X64::RAX, Value::UNDEF_);
            }
            if ($dynamic) {
                $off = $i < $regCount ? $i * 8 : 32 + ($i - $regCount) * 8;
            } else {
                $off = $i >= $regCount ? 32 + ($i - $regCount) * 8 : $regBase + $i * 8;
            }
            $asm->movToRsp32($off, X64::RAX);
            $written[$i] = true;
        }
        if ($dynamic) {
            // Pad stack-resident missing parameters (and the variadic
            // terminator) with UNDEF up to the runtime total.
            $fillLoop = $this->scope->label('dynargs_fill');
            $fillDone = $this->scope->label('dynargs_fill_done');
            $start = max($n, $regCount);
            $asm->movImm(X64::R10, $start);
            $asm->label($fillLoop);
            $asm->movRFromBp(X64::R11, $totalSlot);
            $asm->cmpRR(X64::R10, X64::R11);
            $asm->jge($fillDone);
            $asm->movImm(X64::RAX, Value::UNDEF_);
            $asm->movRR(X64::R11, X64::R10);
            $asm->subImm(X64::R11, $regCount);
            $asm->shlImm(X64::R11, 3);
            $asm->addImm(X64::R11, 32);
            $asm->movRR(X64::R9, X64::RSP);
            $asm->addRR(X64::R9, X64::R11);
            $asm->movMem0FromR(X64::R9, X64::RAX);
            $asm->addImm(X64::R10, 1);
            $asm->jmp($fillLoop);
            $asm->label($fillDone);
            for ($i = 0; $i < $regCount; $i++) {
                if ($i < $n) {
                    $asm->movRFromRsp32($regs[$i], $i * 8);
                } else {
                    $asm->movImm($regs[$i], Value::UNDEF_);
                }
            }
        } else {
            for ($i = 0; $i < $total; $i++) {
                if (isset($written[$i])) continue;
                $off = $i >= $regCount ? 32 + ($i - $regCount) * 8 : $regBase + $i * 8;
                $asm->movImm(X64::RAX, Value::UNDEF_);
                $asm->movToRsp32($off, X64::RAX);
            }
            for ($i = $total; $i < $regCount; $i++) $asm->movImm($regs[$i], Value::UNDEF_);
            for ($i = 0; $i < $r; $i++) {
                $asm->movRFromRsp32($regs[$i], $regBase + $i * 8);
            }
        }
        $this->pendingRefFixups = $fixups;
        $this->pendingRefTempBase = $tempBase;
        return $area;
    }

    /** True for non-variable lvalues that can receive by-ref writeback. */
    private function isByRefLvalueNode(Node $n): bool
    {
        return $n instanceof Expr\PropertyFetch
            || $n instanceof Expr\StaticPropertyFetch
            || $n instanceof Expr\ArrayDimFetch;
    }

    /**
     * Bind a by-ref argument whose syntax is an lvalue other than a plain
     * variable: read the current value into a fresh TYPE_REF box, pass the box
     * pointer to the callee, and record a post-call writeback fixup.
     * Returns the temp slot holding the box pointer.
     */
    private function emitByRefLvalueBind(Node $lv, array &$fixups, ?int $guardSlot = null): int
    {
        $asm = $this->asm;
        if ($lv instanceof Expr\PropertyFetch) {
            // Declared property on a statically known receiver: promote the
            // property slot itself to a persistent reference box (like an
            // array bucket). This preserves reference identity when the callee
            // returns or captures the parameter, instead of detaching through
            // a temporary box that is released after the call.
            $addrSlot = $this->emitRefPropSlotAddress($lv);
            if ($addrSlot !== null) {
                $asm->movRFromBp(X64::RCX, $addrSlot);
                $asm->call('rt_prop_ref_ensure');
                $asm->movToBp($addrSlot, X64::RAX);
                $fixups[] = ['kind' => 'release', 'box' => $addrSlot, 'guard' => $guardSlot];
                return $addrSlot;
            }
            // Fallback for dynamic receivers/property names (e.g. magic
            // properties): keep the snapshot + writeback behavior.
            $propertyName = $lv->name instanceof Node\Identifier
                ? $lv->name->toString()
                : $this->constStringOf($lv->name);
            if ($guardSlot === null && $lv->var instanceof Expr\Variable && is_string($lv->var->name)
                && $propertyName !== null) {
                $identity = 'property:' . $lv->var->name . ':' . $propertyName;
                foreach ($fixups as $existing) {
                    if (($existing['identity'] ?? null) === $identity) return $existing['box'];
                }
            } else {
                $identity = null;
            }
            $boxSlot = $this->allocTemps(1)[0];
            $objSlot = $this->allocTemps(1)[0];
            $this->compileExpr($lv->var);
            $asm->movToBp($objSlot, X64::RAX);
            $refVar = '__aot_ref_' . ($this->anonCounter++);
            $this->scope->aliasBorrowedSlot($refVar, $objSlot);
            $cls = $this->inferClass($lv->var);
            if ($cls !== null) $this->scope->setType($refVar, $cls);
            $synth = new Expr\PropertyFetch(new Expr\Variable($refVar), $lv->name);
            $this->compileExpr($synth);
            $this->emitMakeBoxFromRax($boxSlot);
            $fixups[] = ['kind' => 'lv', 'lv' => $synth, 'box' => $boxSlot, 'identity' => $identity, 'guard' => $guardSlot];
            return $boxSlot;
        }
        if ($lv instanceof Expr\StaticPropertyFetch) {
            $addrSlot = $this->emitRefPropSlotAddress($lv);
            if ($addrSlot !== null) {
                $asm->movRFromBp(X64::RCX, $addrSlot);
                $asm->call('rt_prop_ref_ensure');
                $asm->movToBp($addrSlot, X64::RAX);
                $fixups[] = ['kind' => 'release', 'box' => $addrSlot, 'guard' => $guardSlot];
                return $addrSlot;
            }
            $boxSlot = $this->allocTemps(1)[0];
            $this->compileExpr($lv);
            $this->emitMakeBoxFromRax($boxSlot);
            $fixups[] = ['kind' => 'lv', 'lv' => $lv, 'box' => $boxSlot, 'identity' => null, 'guard' => $guardSlot];
            return $boxSlot;
        }
        // ArrayDimFetch: detach the container chain once, then preserve an
        // existing bucket reference box directly. Only a non-reference or
        // missing bucket needs a temporary box plus post-call writeback.
        $baseSlot = $this->emitDetachContainerValue($lv->var);
        $keySlot = $this->allocTemps(1)[0];
        if ($lv->dim !== null) $this->compileExpr($lv->dim);
        else $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->movToBp($keySlot, X64::RAX);
        $asm->movRFromBp(X64::RCX, $baseSlot);
        $asm->movRFromBp(X64::RDX, $keySlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_find_key');
        $asm->addImm(X64::RSP, 32);
        $boxSlot = $this->allocTemps(1)[0];
        $found = $this->scope->label('byref_dim_found');
        $done = $this->scope->label('byref_dim_done');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne($found);
        // Missing key: preserve the previous snapshot/writeback behavior.
        $asm->movRFromBp(X64::RCX, $baseSlot);
        $asm->movRFromBp(X64::RDX, $keySlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_dim_get');
        $asm->addImm(X64::RSP, 32);
        $this->emitMakeBoxFromRax($boxSlot);
        // Materialize the reference bucket before evaluating later arguments.
        // If the same missing lvalue is passed again in this call, the later
        // bind must discover and reuse this exact box rather than creating a
        // second temporary box that only gets written back after the call.
        $asm->movRFromBp(X64::RCX, $baseSlot);
        $asm->movRFromBp(X64::RDX, $keySlot);
        $asm->movRFromBp(X64::R8, $boxSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_bind_ref');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($baseSlot, X64::RAX);
        // Persist any COW-detached parent chain before the next argument runs.
        $this->emitLValueRawStore($lv->var, $baseSlot);
        // The bucket now owns its own box reference; the fresh temporary
        // owner in boxSlot is no longer needed (the slot keeps a borrowed
        // pointer for passing to the callee).
        $asm->movRFromBp(X64::RCX, $boxSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $fixups[] = ['kind' => 'keep'];
        $asm->jmp($done);
        $asm->label($found);
        $asm->movRR(X64::RDX, X64::RAX); // tagged physical bucket position
        $asm->movRFromBp(X64::RCX, $baseSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_ref_at');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($boxSlot, X64::RAX);
        $fixups[] = ['kind' => 'keep'];
        $asm->label($done);
        return $boxSlot;
    }

    /** Wrap the value in RAX into a fresh TYPE_REF box; store box ptr in slot. */
    private function emitMakeBoxFromRax(int $boxSlot): void
    {
        $asm = $this->asm;
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_arg');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($boxSlot, X64::RAX);
    }

    /**
     * Emit writeback code for by-ref lvalue arguments once the callee has
     * returned and the call frame has been released. Frees every temp slot
     * allocated by emitByRefLvalueBind above $tempBase.
     */
    private function emitByRefFixups(array $fixups, int $tempBase): void
    {
        $asm = $this->asm;
        $retSlot = $this->allocTemps(1)[0];
        $asm->movToBp($retSlot, X64::RAX);
        foreach ($fixups as $f) {
            if ($f['kind'] === 'keep') continue;
            $guardSkip = null;
            if (isset($f['guard'])) {
                $guardSkip = $this->scope->label('byref_fix_skip');
                $asm->movRFromBp(X64::R10, $f['guard']);
                // The guard slot holds a tagged value (encodeInt(0) == 1 is
                // non-zero), so test against the tagged zero explicitly.
                $asm->cmpImm(X64::R10, Value::encodeInt(0));
                $asm->je($guardSkip);
            }
            if ($f['kind'] === 'release') {
                // Persistent property/bucket boxes: the storage owns its own
                // reference; drop the extra owner acquired for the call.
                $asm->movRFromBp(X64::RCX, $f['box']);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_release');
                $asm->addImm(X64::RSP, 32);
                if ($guardSkip !== null) $asm->label($guardSkip);
                continue;
            }
            $valSlot = $this->allocTemps(1)[0];
            $asm->movRFromBp(X64::R10, $f['box']);
            $asm->movRFromMem32(X64::R11, X64::R10, Value::REF_VALUE_OFFSET);
            // Move the payload owner out of the temporary box: clear the
            // box payload so releasing the box below cannot double-release
            // the value now stored in the lvalue.
            $asm->movImm(X64::R10, Value::NULL_);
            $asm->movRFromBp(X64::R9, $f['box']);
            $asm->movMem32FromR(X64::R9, Value::REF_VALUE_OFFSET, X64::R10);
            $asm->movToBp($valSlot, X64::R11);
            $this->emitLValueRawStore($f['lv'], $valSlot);
            // Drop the temporary box owner (its payload is already NULL).
            $asm->movRFromBp(X64::RCX, $f['box']);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            if ($guardSkip !== null) $asm->label($guardSkip);
        }
        $asm->movRFromBp(X64::RAX, $retSlot);
        if ($this->tempTop > $tempBase) $this->tempTop = $tempBase;
    }

    /**
     * First-class callable syntax: f(...), $fn(...), C::m(...), $obj->m(...).
     * Desugar into a closure taking `...$args` and forwarding them to the
     * target call; method receivers and closure variables are captured by
     * value at creation time.
     */
    private function compileFirstClassCallable(Node $node): void
    {
        $argsName = '__aot_fc_args_' . ($this->anonCounter++);
        $fcMask = $this->firstClassByRefMask($node);
        // A forwarding wrapper for a by-reference target must preserve the
        // TYPE_REF boxes supplied for those positions instead of dereferencing
        // them while collecting its variadic parameter array. Declaring the
        // wrapper's variadic parameter by-reference makes emitParamBinding keep
        // the incoming boxes intact; the header mask still records only the
        // target's actual by-reference positions.
        $params = [new Node\Param(new Expr\Variable($argsName), null, null, $fcMask !== null, true)];
        $spreadArgs = [new Node\Arg(new Expr\Variable($argsName), false, true)];
        $uses = [];
        $call = null;
        $tmp = null;

        if ($node instanceof Expr\FuncCall) {
            if ($node->name instanceof Node\Name) {
                $call = new Expr\FuncCall($node->name, $spreadArgs);
            } elseif ($node->name instanceof Expr\Variable && is_string($node->name->name)) {
                $cap = $node->name->name;
                if ($this->scope->has($cap)) {
                    $uses[] = new Node\ClosureUse(new Expr\Variable($cap));
                }
                $call = new Expr\FuncCall(new Expr\Variable($cap), $spreadArgs);
            }
        } elseif ($node instanceof Expr\StaticCall) {
            if ($node->class instanceof Node\Name && $node->name instanceof Node\Identifier) {
                $resolved = $this->resolveClassName($node->class);
                if ($resolved === null) {
                    $lower = strtolower($node->class->toString());
                    if ($lower === 'self' || $lower === 'static' || $lower === 'parent') {
                        $resolved = null;
                    } else {
                        $resolved = $node->class->toString();
                    }
                }
                if ($resolved !== null) {
                    $call = new Expr\StaticCall(
                        new Node\Name($resolved),
                        new Node\Identifier($node->name->toString()),
                        $spreadArgs
                    );
                }
            }
        } elseif ($node instanceof Expr\MethodCall) {
            if ($node->name instanceof Node\Identifier) {
                $tmp = $this->allocTemps(1)[0];
                $this->compileExpr($node->var);
                $this->asm->movToBp($tmp, X64::RAX);
                $cap = '__aot_fc_recv_' . ($this->anonCounter++);
                $this->scope->aliasBorrowedSlot($cap, $tmp);
                $uses[] = new Node\ClosureUse(new Expr\Variable($cap));
                $call = new Expr\MethodCall(
                    new Expr\Variable($cap),
                    new Node\Identifier($node->name->toString()),
                    $spreadArgs
                );
            }
        }

        if ($call === null) {
            if ($tmp !== null) $this->freeTemps(1);
            $this->unsupported($node);
            $this->asm->movImm(X64::RAX, Value::NULL_);
            return;
        }

        $closure = new Expr\Closure([
            'params' => $params,
            'uses'   => $uses,
            'stmts'  => [new Stmt\Return_($call)],
            'byRef'  => true,
        ]);
        // Record the target's by-reference parameter mask in the wrapper's
        // closure header so dynamic calls box only those argument positions.
        if ($fcMask !== null) {
            $closure->setAttribute('aot_fc_byref_mask', $fcMask);
        }
        $this->compileClosureCreate($closure);
        if ($tmp !== null) $this->freeTemps(1);
    }

    /** Convert paramByRefFlags() output into a closure-header bitmask. */
    private function byRefFlagsToMask(array $flags): int
    {
        $mask = 0;
        foreach ($flags as $idx => $flag) {
            if ($idx === 'variadic_from') {
                // The variadic parameter index may legitimately be 0; only
                // the string key itself matters here, not its truthiness.
                for ($b = (int) $flag; $b < 32; $b++) $mask |= (1 << $b);
            } elseif ($flag && is_int($idx) && $idx < 32) {
                $mask |= (1 << $idx);
            }
        }
        return $mask;
    }

    /**
     * Statically known by-reference parameter mask of a first-class callable
     * target. Returns null when the target signature cannot be resolved, or
     * when it has no by-reference parameters.
     */
    private function firstClassByRefMask(Node $node): ?int
    {
        $flags = null;
        if ($node instanceof Expr\FuncCall && $node->name instanceof Node\Name) {
            $lower = strtolower($node->name->toString());
            $nsAttr = $node->name->getAttribute('namespacedName');
            if ($nsAttr instanceof Node\Name) {
                $nsLower = strtolower($nsAttr->toString());
                if (isset($this->functions[$nsLower])) $lower = $nsLower;
            }
            if (!isset($this->functions[$lower])) return null;
            $flags = $this->functionParamByRef[$lower] ?? [];
        } elseif ($node instanceof Expr\StaticCall && $node->class instanceof Node\Name
            && $node->name instanceof Node\Identifier) {
            $cls = $this->resolveClassName($node->class);
            if ($cls === null) return null;
            $meta = $this->classes[$cls]['methods'][strtolower($node->name->toString())] ?? null;
            if ($meta === null) return null;
            $flags = $this->paramByRefFlags($meta['params'] ?? []);
        } elseif ($node instanceof Expr\MethodCall && $node->name instanceof Node\Identifier) {
            $cls = $this->inferClass($node->var);
            if ($cls === null) return null;
            $meta = $this->classes[$cls]['methods'][strtolower($node->name->toString())] ?? null;
            if ($meta === null) return null;
            $flags = $this->paramByRefFlags($meta['params'] ?? []);
        }
        if ($flags === null) return null;
        $mask = $this->byRefFlagsToMask($flags);
        return $mask !== 0 ? $mask : null;
    }

    /**
     * Validate positional arguments only when both sides have statically known
     * class types. Dynamic, named and unpacked calls are deliberately not
     * guessed at compile time.
     */
    private function validateKnownFunctionArgumentTypes(string $name, array $args): void
    {
        $types = $this->functionParamTypes[$name] ?? [];
        $names = $this->functionParams[$name] ?? [];
        if (empty($types)) return;
        $positional = 0;
        foreach ($args as $arg) {
            if (!($arg instanceof Node\Arg)) continue;
            if ($arg->unpack) return;
            if ($arg->name !== null) {
                $index = array_search($arg->name->toString(), $names, true);
                if ($index === false) continue;
            } else {
                $index = $positional++;
            }
            $declared = $types[$index] ?? null;
            if ($declared instanceof Node\NullableType) $declared = $declared->type;
            if (!($declared instanceof Node\Name)) continue;
            $expected = $declared->toString();
            if (!isset($this->classes[$expected])) continue;
            $actual = $this->inferClass($arg->value);
            if ($actual === null || $actual === $expected) continue;
            if (isset($this->classes[$actual])
                && in_array($expected, $this->classes[$actual]['ancestors'] ?? [], true)) continue;
            // A coarse inferred parent type does not prove incompatibility:
            // the runtime value may be an instance of the required subtype.
            // Reject only when the inferred type is a concrete sibling/unrelated
            // class, not when it is an ancestor of the declared parameter type.
            if (isset($this->classes[$expected])
                && in_array($actual, $this->classes[$expected]['ancestors'] ?? [], true)) continue;
            // The inferred type may be an interface implemented by the
            // required class (e.g. Node for Node\Name). That is also too
            // broad to prove a definite argument mismatch.
            if ($this->implementsInterface($expected, $actual)) continue;
            if ($this->implementsInterface($actual, $expected)) continue;
            // An inferred interface can be broader than the concrete class
            // required by the parameter. If the expected class implements
            // that interface, the argument may still be valid.
            if (isset($this->classes[$expected])
                && $this->implementsInterface($expected, $actual)) continue;
            throw new \RuntimeException(
                "Argument " . ($index + 1) . " passed to " . $name
                . " must be an instance of " . $expected . ", " . $actual . " given"
            );
        }
    }

        /** Return the immutable helper-name lookup shared by all function-call compilations. */
    private static function internalFunctionMap(): array
    {
        static $map = [
            '__aot_type_of'   => 'rt_type_of',
            '__aot_sqrt'      => 'rt_sqrt',
            '__aot_class_name' => '__aot_class_name',
            '__aot_new_object_by_name' => '__aot_new_object_by_name',
            '__aot_class_id_by_name' => '__aot_class_id_by_name',
            '__aot_call_static_by_name' => '__aot_call_static_by_name',
            '__aot_invoke_ctor' => '__aot_invoke_ctor',
            '__aot_class_parent' => '__aot_class_parent',
            '__aot_object_vars' => '__aot_object_vars',
            '__aot_ord'       => 'rt_ord',
            '__aot_unlink'    => 'rt_fs_unlink',
            '__aot_rename'    => 'rt_fs_rename',
            '__aot_mkdir'     => 'rt_fs_mkdir',
            '__aot_rmdir'     => 'rt_fs_rmdir',
            '__aot_is_dir'    => 'rt_fs_is_dir',
            '__aot_chdir'     => 'rt_chdir',
            '__aot_getenv'    => 'rt_getenv',
            '__aot_win_root_certs' => 'rt_win_root_certs',
            '__aot_temp_dir'  => 'rt_temp_dir',
            '__aot_getpid'    => 'rt_getpid',
            '__aot_sleep_ms'  => 'rt_sleep_ms',
            '__aot_dir_list'  => 'rt_dir_list',
            '__aot_obj_addr'  => 'rt_object_addr',
            '__aot_byte'      => 'rt_byte',
            '__aot_chr'       => 'rt_chr',
            '__aot_str_slice' => 'rt_str_slice',
            '__aot_str_pos'   => 'rt_str_pos',
            '__aot_str_pos_off' => 'rt_str_pos_from',
            '__aot_file_read' => 'rt_file_read',
            '__aot_file_write'=> 'rt_file_write',
            '__aot_file_exists'=> 'rt_file_exists',
            '__aot_file_size' => 'rt_file_size',
            '__aot_ob_start'  => 'rt_ob_start',
            '__aot_ob_peek'   => 'rt_ob_peek',
            '__aot_ob_take'   => 'rt_ob_take',
            '__aot_ob_take_emit' => 'rt_ob_take_emit',
            '__aot_ob_flush'  => 'rt_ob_flush',
            '__aot_ob_clear'  => 'rt_ob_clear',
            '__aot_ob_discard'=> 'rt_ob_discard',
            '__aot_ob_level'  => 'rt_ob_level_get',
            '__aot_ob_len'    => 'rt_ob_len_get',
            '__aot_fs_mtime'  => 'rt_fs_mtime',
            '__aot_fs_perms'  => 'rt_fs_perms',
            '__aot_fs_owner'  => 'rt_fs_owner',
            '__aot_fs_group'  => 'rt_fs_group',
            '__aot_fs_type'   => 'rt_fs_type',
            '__aot_fs_is_link'=> 'rt_fs_is_link',
            '__aot_fs_chmod'  => 'rt_fs_chmod',
            '__aot_fs_umask'  => 'rt_fs_umask',
            '__aot_fs_symlink'=> 'rt_fs_symlink',
            '__aot_fs_link'   => 'rt_fs_hardlink',
            '__aot_fs_readlink'=> 'rt_fs_readlink',
            '__aot_fs_disk_free'=> 'rt_fs_disk_free',
            '__aot_fs_access' => 'rt_fs_access',
            '__aot_fs_atime'  => 'rt_fs_atime',
            '__aot_fs_ctime'  => 'rt_fs_ctime',
            '__aot_fs_disk_total' => 'rt_fs_disk_total',
            '__aot_fs_touch'  => 'rt_fs_touch',
            '__aot_fs_chown'  => 'rt_fs_chown',
            '__aot_fd_open'   => 'rt_fd_open_read',
            '__aot_fd_close'  => 'rt_fd_close',
            '__aot_poll_read' => 'rt_fd_poll_read',
            '__aot_poll_wait' => 'rt_fd_poll_wait_many',
            '__aot_pipe_new'  => 'rt_pipe_new',
            '__aot_pipe_read_fd' => 'rt_pipe_read_fd',
            '__aot_pipe_write_fd' => 'rt_pipe_write_fd',
            '__aot_fd_write'  => 'rt_fd_write',
            '__aot_fd_read'   => 'rt_fd_read',
            '__aot_sock_open' => 'rt_sock_open',
            '__aot_sock_close' => 'rt_sock_close',
            '__aot_sock_bind' => 'rt_sock_bind',
            '__aot_sock_connect' => 'rt_sock_connect',
            '__aot_sock_listen' => 'rt_sock_listen',
            '__aot_sock_accept' => 'rt_sock_accept',
            '__aot_sock_send' => 'rt_sock_send',
            '__aot_sock_recv' => 'rt_sock_recv',
            '__aot_sock_sendto' => 'rt_sock_sendto',
            '__aot_sock_recvfrom' => 'rt_sock_recvfrom',
            '__aot_sock_peer_byte' => 'rt_sock_peer_byte',
            '__aot_sock_setopt' => 'rt_sock_setopt',
            '__aot_sock_getopt' => 'rt_sock_getopt',
            '__aot_sock_poll' => 'rt_sock_poll',
            '__aot_sock_shutdown' => 'rt_sock_shutdown',
            '__aot_sock_last_error' => 'rt_sock_last_error',
            '__aot_proc_run'  => 'rt_proc_run',
            '__aot_proc_last_exit' => 'rt_proc_last_exit',
            '__aot_cmdline'   => 'rt_cmdline',
            '__aot_cwd'       => 'rt_cwd',
            '__aot_realpath'  => 'rt_realpath',
            '__aot_array_has' => 'rt_array_has',
            '__aot_array_raw_at' => 'rt_array_raw_at',
            '__aot_array_replace_raw' => 'rt_array_bind_ref',
            '__aot_array_pop' => 'rt_array_pop',
            '__aot_array_pop_fix' => 'rt_array_pop_fix',
            '__aot_array_last_key' => 'rt_array_last_key',
            '__aot_mem' => 'rt_mem_total',
            '__aot_obj_refs' => 'rt_obj_refs',
            '__aot_bump_chunks' => 'rt_bump_chunks',
            '__aot_bump_trim' => 'rt_bump_trim',
            '__aot_linux_trim' => 'rt_linux_trim',
            '__aot_cow_bytes' => 'rt_cow_bytes',
            '__aot_cow_count' => 'rt_cow_count',
            '__aot_array_cur' => 'rt_array_cur',
            '__aot_array_next' => 'rt_array_next',
            '__aot_array_prev' => 'rt_array_prev',
            '__aot_array_reset' => 'rt_array_reset',
            '__aot_array_end' => 'rt_array_end',
            '__aot_array_key' => 'rt_array_key',
            '__aot_gen_rewind' => 'rt_gen_rewind',
            '__aot_gen_valid' => 'rt_gen_valid',
            '__aot_gen_current' => 'rt_gen_current',
            '__aot_gen_key' => 'rt_gen_key',
            '__aot_gen_next' => 'rt_gen_next',
            '__aot_gen_send' => 'rt_gen_send',
            '__aot_gen_throw' => 'rt_gen_throw',
            '__aot_gen_getreturn' => 'rt_gen_getreturn',
            '__aot_gen_close' => 'rt_gen_close',
            '__aot_thread_spawn' => 'rt_thread_spawn',
            '__aot_thread_yield' => 'rt_thread_yield',
            '__aot_thread_sleep_1ms' => 'rt_thread_sleep_1ms',
            '__aot_monotonic_ms' => 'rt_monotonic_ms',
            '__aot_thread_release' => 'rt_thread_release',
            '__aot_thread_reap_detached' => 'rt_thread_reap_all',
            '__aot_thread_id' => 'rt_thread_id',
            '__aot_time'      => 'rt_time',
            '__aot_time_ms'   => 'rt_time_ms',
            '__aot_random_u32' => 'rt_random_u32',
            '__aot_tz_offset' => 'rt_tz_offset',
            '__aot_tz_name'   => 'rt_tz_name',
            '__aot_tz_set'    => 'rt_tz_set',
        ];;
        return $map;
    }

private function compileFuncCall(Expr\FuncCall $node, bool $wantRef = false): void
    {
        $asm = $this->asm;
        if ($this->isFirstClassCallable($node->args)) {
            $this->compileFirstClassCallable($node);
            return;
        }

        // Dynamic call through a closure/callable expression: $f(args), (function(){...})(), ...
        // Closure ABI: RCX = closure object, user args in RDX,R8,R9.
        if (!($node->name instanceof Node\Name)) {
            // Compile-time known string function name: resolve to a direct call.
            $constFn = $this->constStringOf($node->name);
            if ($constFn !== null && $constFn !== '') {
                $this->compileFuncCall(new Expr\FuncCall(
                    new Node\Name(ltrim($constFn, '\\')), $node->args), $wantRef);
                return;
            }
            $varCls = $this->inferClass($node->name);
            if ($varCls !== null && isset($this->classes[$varCls])
                && isset($this->classes[$varCls]['methods']['__invoke'])) {
                $slot = $this->allocTemps(1)[0];
                $this->compileExpr($node->name);
                $asm->movToBp($slot, X64::RAX);
                if (!$this->emitMethodCallOnSlot('__invoke', $node->args, $slot, $varCls, $wantRef)) {
                    $this->unsupported($node);
                    $asm->movImm(X64::RAX, Value::NULL_);
                }
                $this->freeTemps(1);
                return;
            }
            // Dynamic closure calls with unpacking use the same apply ABI as
            // dynamic method calls. The closure object supplies both the code
            // pointer and receiver; the argument array preserves unpack order
            // and raw reference boxes for by-reference/variadic parameters.
            $slot = $this->allocTemps(1)[0];
            $this->compileExpr($node->name);          // RAX = candidate callable
            $asm->movToBp($slot, X64::RAX);

            // Runtime guard: only a genuine closure object may be dispatched
            // through the closure ABI. Reading [value+8] as a code pointer for
            // strings/arrays/objects crashed the process. Non-closures (e.g. a
            // runtime string function name we cannot resolve) degrade to NULL,
            // which mirrors dynamic method/static-call degradation.
            $degrade = $this->scope->label('dyncalldegrade');
            $done = $this->scope->label('dyncalldone');
            $asm->movRFromBp(X64::RCX, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_type_of');
            $asm->addImm(X64::RSP, 32);
            // Runtime string callables (including callbacks passed through
            // array_*_u* helpers) dispatch against the functions compiled into
            // this program. PHP function names are case-insensitive.
            // Profiling-only counters expose the dispatch-table fan-out without
            // changing generated machine code or normal compilation behavior.
            if ($this->traceCb !== null) {
                ($this->traceCb)('DY:' . get_class($node->name) . ':' . count($this->dynamicCallableFunctions));
            }
            $notString = $this->scope->label('dyncall_not_string');
            $asm->cmpImm(X64::RAX, Value::encodeInt(3)); // TYPE_STRING
            $asm->jne($notString);
            $genericDispatch = null;
            $dispatchTargetSlot = null;
            $dispatchMetaSlot = null;
            if (isset($this->functions['strtolower'])) {
                // For positional calls, functions with no typed/by-reference
                // parameters and no reference return share one runtime apply
                // path. The target and ABI metadata are selected by name first,
                // then arguments are evaluated exactly once. Typed, by-ref,
                // named and unpacked calls retain the direct lowering path.
                $genericCandidates = [];
                $hasNamedArgs = false;
                foreach ($node->args as $arg) {
                    if ($arg instanceof Node\Arg && $arg->name !== null) {
                        $hasNamedArgs = true;
                        break;
                    }
                }
                if (!$hasNamedArgs && !$this->hasSpreadArgs($node->args)) {
                    foreach ($this->dynamicCallableFunctions as $fnName => $fnLabel) {
                        if ($fnLabel === 'builtin' || !isset($this->functions[$fnName])
                            || !isset($this->functionParamCounts[$fnName])
                            || !empty($this->functionParamByRef[$fnName])
                            || !empty($this->functionReturnsByRef[$fnName])) {
                            continue;
                        }
                        $hasTypedParam = false;
                        foreach ($this->functionParamTypes[$fnName] ?? [] as $paramType) {
                            if ($paramType !== null) {
                                $hasTypedParam = true;
                                break;
                            }
                        }
                        if (!$hasTypedParam) $genericCandidates[$fnName] = true;
                    }
                }
                if (!empty($genericCandidates)) {
                    $dispatchSlots = $this->allocTemps(2);
                    $dispatchTargetSlot = $dispatchSlots[0];
                    $dispatchMetaSlot = $dispatchSlots[1];
                    $genericDispatch = $this->scope->label('dyncall_apply');
                }

                $lowerSlot = $this->allocTemps(1)[0];
                $asm->movRFromBp(X64::RCX, $slot);
                $asm->subImm(X64::RSP, 32);
                $asm->call($this->functions['strtolower']);
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp($lowerSlot, X64::RAX);
                foreach ($this->dynamicCallableFunctions as $fnName => $fnLabel) {
                    $nextFn = $this->scope->label('dyncall_next_fn');
                    $literal = $this->data->addCString(strtolower($fnName), '__aot_dynfn_' . ($this->anonCounter++));
                    // Reject different-length names before entering the bytewise
                    // helper. This avoids a helper call for most non-matching
                    // candidates while preserving the complete callable table.
                    $asm->movRFromBp(X64::R10, $lowerSlot);
                    $asm->movR32FromMem32(X64::R11, X64::R10, 8);
                    $asm->cmpImm(X64::R11, strlen($fnName));
                    $asm->jne($nextFn);
                    $asm->movRFromBp(X64::RCX, $lowerSlot);
                    $asm->leaRip(X64::RDX, $literal);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_str_eq_cstr');
                    $asm->addImm(X64::RSP, 32);
                    $asm->testRR(X64::RAX, X64::RAX);
                    $asm->je($nextFn);
                    if (isset($genericCandidates[$fnName])) {
                        $asm->leaRip(X64::R10, $fnLabel);
                        $asm->movToBp($dispatchTargetSlot, X64::R10);
                        $meta = $this->functionParamCounts[$fnName]
                            | (!empty($this->functionVariadic[$fnName]) ? (1 << 20) : 0);
                        $asm->movImm(X64::R10, $meta);
                        $asm->movToBp($dispatchMetaSlot, X64::R10);
                        $asm->jmp($genericDispatch);
                    } else {
                        $this->compileFuncCall(new Expr\FuncCall(new Node\Name($fnName), $node->args), $wantRef);
                        $asm->jmp($done);
                    }
                    $asm->label($nextFn);
                }
                $this->freeTemps(1);
            }
            $asm->jmp($degrade);
            if ($genericDispatch !== null) {
                $asm->label($genericDispatch);
                $genericFixups = [];
                $genericFixBase = 0;
                $arrSlot = $this->buildArgsArray(
                    $node->args, null, null, $genericFixups, $genericFixBase
                );
                $asm->movRFromBp(X64::RCX, $dispatchTargetSlot);
                $asm->movRFromBp(X64::RDX, $arrSlot);
                $asm->movRFromBp(X64::R8, $dispatchMetaSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_apply_fn');
                $asm->addImm(X64::RSP, 32);
                if (!empty($genericFixups)) {
                    $this->emitByRefFixups($genericFixups, $genericFixBase);
                }
                $this->freeTemps(1);
                $this->freeTemps(2);
                if ($wantRef) $this->emitCallResultPrepare(true);
                $this->emitTempAdoptRax();
                $asm->jmp($done);
            }
            $asm->label($notString);
            $asm->cmpImm(X64::RAX, Value::encodeInt(6));   // TYPE_CLOSURE per rt_type_of
            $asm->jne($degrade);

            if ($this->hasSpreadArgs($node->args)) {
                // Reuse the dynamic-apply runtime for unpacked closure arguments.
                // The closure object is also the receiver expected in RCX. The
                // header's parameter count drives padding/defaults and its
                // by-reference mask boxes explicit arguments before the spread.
                $fix = [];
                $fixBase = 0;
                $arrSlot = $this->buildArgsArray($node->args, null, $slot, $fix, $fixBase);
                $asm->movRFromBp(X64::R11, $slot);
                $asm->movRFromMem32(X64::RCX, X64::R11, Value::CLOSURE_CODE_OFFSET); // closure code pointer
                $asm->movRFromBp(X64::RDX, $arrSlot);
                $asm->movR32FromMem32(X64::R8, X64::R11, Value::CLOSURE_PARAMCOUNT_OFFSET);
                $asm->orImm(X64::R8, 1 << 20); // closure ABI: variadic sentinel
                $asm->movRFromBp(X64::R9, $slot); // closure receiver
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_apply_meth');
                $asm->addImm(X64::RSP, 32);
                if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
                $this->freeTemps(2);
                $this->emitCallResultPrepare($wantRef);
                $this->emitTempAdoptRax();
                $asm->jmp($done);
            } else {
                $byRef = ($node->name instanceof Expr\Variable && is_string($node->name->name))
                    ? $this->scope->getCallableByRef($node->name->name)
                    : null;
                $areaSlot = $this->allocTemps(1)[0];
                $totalSlot = $this->allocTemps(1)[0];
                $frame = $this->emitCallArgs(
                    $node->args, [X64::RDX, X64::R8, X64::R9], 8, null, true, $byRef,
                    $byRef === null ? $slot : null, $slot, $areaSlot, $totalSlot
                );
                $fix = $this->pendingRefFixups;
                $fixBase = $this->pendingRefTempBase;
                $asm->movRFromBp(X64::R11, $slot);
                $asm->movRFromMem32(X64::R10, X64::R11, Value::CLOSURE_CODE_OFFSET); // codeptr
                $asm->movRR(X64::RCX, X64::R11);           // $this = closure obj
                $asm->callReg(X64::R10);
                $asm->movRFromBp(X64::R10, $areaSlot);
                $asm->addRR(X64::RSP, X64::R10);
                if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
                $this->freeTemps(3);
                $this->emitCallResultPrepare($wantRef);
                $this->emitTempAdoptRax();
                $asm->jmp($done);
            }

            $asm->label($degrade);
            foreach ($node->args as $arg) {
                if ($arg instanceof Node\Arg) $this->compileExpr($arg->value);
            }
            $asm->movImm(X64::RAX, Value::NULL_);
            if ($wantRef) {
                $this->emitCallResultPrepare(true);
                $this->emitTempAdoptRax();
            }
            $asm->label($done);
            return;
        }

        $name = strtolower($node->name->toString());
        // Inside a namespace an unqualified call first targets the namespaced
        // function; if none exists it falls back to the global one.
        $nsAttr = $node->name->getAttribute('namespacedName');
        if ($nsAttr instanceof Node\Name) {
            $nsLower = strtolower($nsAttr->toString());
            if (isset($this->functions[$nsLower])) $name = $nsLower;
        }

        // Mid-execution unreachable-cycle collection. User declarations win
        // just like other builtin names.
        if ($name === 'gc_collect_cycles' && !isset($this->functions[$name])
            && count($node->args) === 0) {
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_gc_collect');
            $asm->addImm(X64::RSP, 32);
            return;
        }

        // Compile-time lowering of the two regex patterns used by the
        // compiler's own source. A full PCRE engine is out of scope, so the
        // exact literal patterns are mapped to byte-level stdlib helpers;
        // everything else degrades safely in the generic path below.
        if ($name === 'preg_replace' && count($node->args) >= 3
            && $node->args[0]->value instanceof Scalar\String_
            && $node->args[1]->value instanceof Scalar\String_) {
            $pat = $node->args[0]->value->value;
            $repl = $node->args[1]->value->value;
            if ($pat === '/[^A-Za-z0-9_]/' && $repl === '_'
                && isset($this->functions['__aot_sanitize_ident'])) {
                $frame = $this->emitCallArgs(
                    [$node->args[2]], [X64::RCX, X64::RDX, X64::R8, X64::R9], 1);
                $asm->call($this->functions['__aot_sanitize_ident']);
                $asm->addImm(X64::RSP, $frame);
                return;
            }
        }
        if ($name === 'preg_match' && count($node->args) >= 2
            && $node->args[0]->value instanceof Scalar\String_) {
            $pat = $node->args[0]->value->value;
            if (strpos($pat, '[A-Za-z]') !== false && strpos($pat, '\\\\') !== false
                && isset($this->functions['__aot_is_abs_path'])) {
                $frame = $this->emitCallArgs(
                    [$node->args[1]], [X64::RCX, X64::RDX, X64::R8, X64::R9], 1);
                $asm->call($this->functions['__aot_is_abs_path']);
                $asm->addImm(X64::RSP, $frame);
                return;
            }
        }
        // (preg_replace_callback is provided by the standard-library engine.)

        $internal = self::internalFunctionMap();
        $spread = $this->hasSpreadArgs($node->args);

        // Compile-time symbol introspection for literal names.
        if (in_array($name, ['function_exists', 'class_exists', 'interface_exists', 'trait_exists', 'enum_exists'], true)) {
            $sym = null;
            if (count($node->args) === 1 && $node->args[0] instanceof Node\Arg
                && $node->args[0]->name === null && empty($node->args[0]->unpack)
                && $node->args[0]->value instanceof Scalar\String_) {
                $sym = $node->args[0]->value->value;
            } elseif (count($node->args) === 1 && $node->args[0] instanceof Node\Arg
                && $node->args[0]->name === null && empty($node->args[0]->unpack)) {
                // Dynamic name: evaluate for side effects, fall back to false.
                $this->compileExpr($node->args[0]->value);
            }
            $exists = false;
            if ($sym !== null) {
                // PHP accepts leading backslash for fully-qualified symbol names.
                $sym = ltrim($sym, '\\');
                if ($name === 'function_exists') {
                    $lowerSym = strtolower($sym);
                    $exists = isset($this->functions[$lowerSym]) || Stdlib::has($lowerSym);
                    if (!$exists) {
                        $builtinFns = [
                            'strlen', 'count', 'function_exists', 'class_exists',
                            'interface_exists', 'trait_exists', 'enum_exists',
                            'define', 'defined', 'constant', 'gc_collect_cycles',
                        ];
                        $exists = in_array($lowerSym, $builtinFns, true);
                    }
                } elseif ($name === 'class_exists') {
                    if (strcasecmp($sym, 'Closure') === 0) $exists = true;
                    foreach (array_keys($this->classes) as $cn) {
                        if (strcasecmp($cn, $sym) === 0) { $exists = true; break; }
                    }
                } elseif ($name === 'interface_exists') {
                    foreach (array_keys($this->interfaces) as $in) {
                        if (strcasecmp($in, $sym) === 0) { $exists = true; break; }
                    }
                } elseif ($name === 'trait_exists') {
                    foreach (array_keys($this->rawTraits) as $tn) {
                        if (strcasecmp($tn, $sym) === 0) { $exists = true; break; }
                    }
                } elseif ($name === 'enum_exists') {
                    foreach ($this->classes as $cn => $info) {
                        if (strcasecmp($cn, $sym) === 0 && !empty($info['enum'])) { $exists = true; break; }
                    }
                }
            }
            $asm->movImm(X64::RAX, $exists ? Value::TRUE_ : Value::FALSE_);
            return;
        }

        // define()/defined()/constant() over statically known constant names.
        if ($name === 'define' && !$spread && count($node->args) >= 1
            && $node->args[0] instanceof Node\Arg && $node->args[0]->name === null
            && empty($node->args[0]->unpack)
            && $node->args[0]->value instanceof Scalar\String_) {
            $cname = $node->args[0]->value->value;
            if (isset($this->defineConsts[$cname])) {
                if (isset($node->args[1]) && $node->args[1] instanceof Node\Arg) {
                    $this->compileExpr($node->args[1]->value);
                } else {
                    $asm->movImm(X64::RAX, Value::NULL_);
                }
                $s = $this->scope;
                $dupL = $s->label('define_dup');
                $doneL = $s->label('define_done');
                $this->emitShareRax();
                $asm->leaRip(X64::R10, $this->defineConsts[$cname]);
                $asm->movRFromMem32(X64::R11, X64::R10, 8);
                $asm->testRR(X64::R11, X64::R11);
                $asm->jne($dupL);
                $asm->movMem0FromR(X64::R10, X64::RAX);
                $asm->movImm(X64::R11, 1);
                $asm->movMem32FromR(X64::R10, 8, X64::R11);
                $asm->movImm(X64::RAX, Value::TRUE_);
                $asm->jmp($doneL);
                $asm->label($dupL);
                $asm->movImm(X64::RAX, Value::FALSE_);
                $asm->label($doneL);
                return;
            }
            if (isset($node->args[1]) && $node->args[1] instanceof Node\Arg) {
                $this->compileExpr($node->args[1]->value);
            }
            $asm->movImm(X64::RAX, Value::FALSE_);
            return;
        }
        if ($name === 'defined' && !$spread && count($node->args) === 1
            && $node->args[0] instanceof Node\Arg && $node->args[0]->name === null
            && empty($node->args[0]->unpack)) {
            if ($node->args[0]->value instanceof Scalar\String_) {
                $this->emitDefinedLiteral($node->args[0]->value->value);
                return;
            }
            $tmp = $this->allocTemps(2);
            $this->compileExpr($node->args[0]->value);
            $asm->movToBp($tmp[0], X64::RAX);
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->movToBp($tmp[1], X64::RAX);
            $this->emitDefinedDynamic($tmp[0], $tmp[1]);
            $this->freeTemps(2);
            return;
        }
        if ($name === 'constant' && !$spread && count($node->args) === 1
            && $node->args[0] instanceof Node\Arg && $node->args[0]->name === null
            && empty($node->args[0]->unpack)) {
            if ($node->args[0]->value instanceof Scalar\String_) {
                $cname = $node->args[0]->value->value;
                $this->emitConstantFetchByName($cname);
                return;
            }
            $tmp = $this->allocTemps(2);
            $this->compileExpr($node->args[0]->value);
            $asm->movToBp($tmp[0], X64::RAX);
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->movToBp($tmp[1], X64::RAX);
            $this->emitConstantDynamic($tmp[0], $tmp[1]);
            $this->freeTemps(2);
            return;
        }

        // is_callable([$target, 'method']): compile-time resolution for literal
        // array callables (class strings, `new C` and variables with an
        // inferred class). Public methods and __call/__callStatic match PHP;
        // unknown targets fall through to the generic runtime check.
        if ($name === 'is_callable' && !$spread
            && (count($node->args) === 1 || count($node->args) === 2)
            && $node->args[0] instanceof Node\Arg && $node->args[0]->name === null
            && empty($node->args[0]->unpack)
            && $this->tryCompileIsCallableArray($node)) {
            return;
        }

        // is_callable(): closures are always callable; strings resolve against
        // the compiled dynamic-callable function table (case-insensitive).
        if ($name === 'is_callable' && !$spread && count($node->args) === 1
            && $node->args[0] instanceof Node\Arg && $node->args[0]->name === null
            && empty($node->args[0]->unpack)) {
            $tmp = $this->allocTemps(1);
            $this->compileExpr($node->args[0]->value);
            $asm->movToBp($tmp[0], X64::RAX);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_type_of');
            $asm->addImm(X64::RSP, 32);
            $yes = $this->scope->label('iscall_yes');
            $no = $this->scope->label('iscall_no');
            $done = $this->scope->label('iscall_done');
            $asm->cmpImm(X64::RAX, Value::encodeInt(6));
            $asm->je($yes);
            $asm->cmpImm(X64::RAX, Value::encodeInt(3));
            $asm->jne($no);
            foreach ($this->dynamicCallableFunctions as $fnName => $fnLabel) {
                $nextFn = $this->scope->label('iscall_next_fn');
                $literal = $this->data->addCString($fnName, '__aot_iscall_' . ($this->anonCounter++));
                $asm->movRFromBp(X64::R10, $tmp[0]);
                $asm->movR32FromMem32(X64::R11, X64::R10, 8);
                $asm->cmpImm(X64::R11, strlen($fnName));
                $asm->jne($nextFn);
                $asm->movRFromBp(X64::RCX, $tmp[0]);
                $asm->leaRip(X64::RDX, $literal);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_str_ieq_cstr');
                $asm->addImm(X64::RSP, 32);
                $asm->testRR(X64::RAX, X64::RAX);
                $asm->jne($yes);
                $asm->label($nextFn);
            }
            $asm->jmp($no);
            $asm->label($yes);
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->jmp($done);
            $asm->label($no);
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->label($done);
            $this->freeTemps(1);
            return;
        }

        if ($name === 'get_defined_vars' && !$spread && count($node->args) === 0) {
            $items = [];
            foreach ($this->scope->definedVarNames() as $vn) {
                $items[] = new Node\ArrayItem(
                    new Expr\Variable($vn),
                    new Scalar\String_($vn)
                );
            }
            $this->compileExpr(new Expr\Array_($items));
            return;
        }

        // compact()/extract() are compile-time local-symbol operations: no
        // runtime local variable table exists. compact handles literal and
        // array-literal names; extract supports literal array keys with
        // constant string names (dynamic-name extract remains unsupported).
        if ($name === 'compact' && !$spread) {
            $names = [];
            foreach ($node->args as $arg) {
                if (!($arg instanceof Node\Arg) || $arg->name !== null || $arg->unpack) continue;
                $v = $arg->value;
                if ($v instanceof Scalar\String_) {
                    if ($this->scope->has($v->value)) $names[$v->value] = true;
                    else $this->compileExpr($v);
                } elseif ($v instanceof Expr\Array_) {
                    foreach ($v->items as $item) {
                        if ($item instanceof Node\ArrayItem && $item->value instanceof Scalar\String_) {
                            $vn = $item->value->value;
                            if ($this->scope->has($vn)) $names[$vn] = true;
                        }
                    }
                } else {
                    $this->compileExpr($v);
                }
            }
            $items = [];
            foreach (array_keys($names) as $vn) {
                $items[] = new Node\ArrayItem(
                    new Expr\Variable((string)$vn),
                    new Scalar\String_((string)$vn)
                );
            }
            $this->compileExpr(new Expr\Array_($items));
            return;
        }
        if ($name === 'extract' && !$spread && count($node->args) >= 1
            && $node->args[0] instanceof Node\Arg && $node->args[0]->name === null
            && empty($node->args[0]->unpack) && $node->args[0]->value instanceof Expr\Array_) {
            $arr = $node->args[0]->value;
            $cnt = 0;
            foreach ($arr->items as $item) {
                if (!($item instanceof Node\ArrayItem)) continue;
                if (!($item->key instanceof Scalar\String_)) continue;
                $key = $item->key->value;
                if ($key === '') continue;
                $k0 = $key[0];
                if (!ctype_alpha($k0) && $k0 !== '_') continue;
                $ok = true;
                for ($ki = 1; $ki < strlen($key); $ki++) {
                    $kc = $key[$ki];
                    if (!ctype_alnum($kc) && $kc !== '_') { $ok = false; break; }
                }
                if (!$ok) continue;
                $this->compileExpr(new Expr\Assign(new Expr\Variable($key), $item->value));
                $cnt++;
            }
            for ($ai = 1; $ai < count($node->args); $ai++) {
                if ($node->args[$ai] instanceof Node\Arg) $this->compileExpr($node->args[$ai]->value);
            }
            $asm->movImm(X64::RAX, Value::encodeInt($cnt));
            return;
        }

        // Symbol/class introspection helpers evaluated at compile time or via
        // runtime class-id helpers.
        if (in_array($name, ['get_class', 'get_parent_class', 'get_called_class', 'get_class_methods',
            'get_class_vars', 'class_implements', 'class_parents', 'class_uses', 'method_exists',
            'property_exists', 'get_declared_classes', 'get_declared_interfaces',
            'get_declared_traits', 'get_defined_functions', 'get_defined_constants', 'get_included_files',
            'is_a', 'is_subclass_of'], true)) {
            if ($this->compileClassIntrospection($node, $name)) return;
        }
        if (($name === 'call_user_func' || $name === 'call_user_func_array') && !$spread) {
            if ($this->compileCallUserFunc($node, $name === 'call_user_func_array', $wantRef)) return;
        }

        // strval($object) with __toString(): call the magic method directly.
        if ($name === 'strval' && count($node->args) === 1 && $node->args[0] instanceof Node\Arg
            && $node->args[0]->name === null && empty($node->args[0]->unpack)) {
            $argCls = $this->inferClass($node->args[0]->value);
            if ($argCls !== null && $this->hasMethod($argCls, '__tostring')) {
                $this->compileExpr($node->args[0]->value);
                $this->convertRaxToString($argCls);
                return;
            }
        }

        if ($name === 'pack' && !$spread && count($node->args) === 2
            && $node->args[0] instanceof Node\Arg && $node->args[0]->name === null
            && empty($node->args[0]->unpack)
            && $node->args[1] instanceof Node\Arg && $node->args[1]->name === null
            && empty($node->args[1]->unpack)
            && $node->args[0]->value instanceof Scalar\String_) {
            $fmt = $node->args[0]->value->value;
            $helper = null;
            if ($fmt === 'V') $helper = 'rt_pack_u32';
            elseif ($fmt === 'v') $helper = 'rt_pack_u16';
            elseif ($fmt === 'P') $helper = 'rt_pack_u64';
            elseif ($fmt === 'C' || $fmt === 'c') $helper = 'rt_chr';
            if ($helper !== null && ($helper === 'rt_chr' || isset($this->functions['intval']))) {
                $this->compileExpr($node->args[1]->value);
                $asm->movRR(X64::RCX, X64::RAX);
                if ($helper !== 'rt_chr') {
                    // Non-int values go through the program's intval() first;
                    // tagged integers take the fast path with no call.
                    $isInt = $this->scope->label('pkint');
                    $asm->movRR(X64::R10, X64::RCX);
                    $asm->andImm(X64::R10, 1);
                    $asm->jne($isInt);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call($this->functions['intval']);
                    $asm->addImm(X64::RSP, 32);
                    $asm->movRR(X64::RCX, X64::RAX);
                    $asm->label($isInt);
                }
                $asm->subImm(X64::RSP, 32);
                $asm->call($helper);
                $asm->addImm(X64::RSP, 32);
                return;
            }
        }
        if (isset($internal[$name])) {
            if ($spread) { $this->emitApplyFn($internal[$name], $node->args, 0, false, null, true); return; }
            $frame = $this->emitCallArgs($node->args, [X64::RCX, X64::RDX, X64::R8, X64::R9], null);
            $asm->call($internal[$name]);
            $asm->addImm(X64::RSP, $frame);
            return;
        }
        if ($name === 'count' && !$spread && count($node->args) === 2
            && $node->args[0] instanceof Node\Arg && $node->args[0]->name === null
            && $node->args[1] instanceof Node\Arg && $node->args[1]->name === null) {
            $argCls = $this->inferClass($node->args[0]->value);
            if ($argCls !== null && $this->implementsInterface($argCls, 'Countable')) {
                $tmp = $this->allocTemps(1);
                $this->compileExpr($node->args[0]->value);
                $asm->movToBp($tmp[0], X64::RAX);
                $this->emitCallOnObjSlots('count', $tmp[0], []);
                $this->freeTemps(1);
                return;
            }
            $s = $this->scope;
            $tmp = $this->allocTemps(2);
            $this->compileExpr($node->args[0]->value);
            $asm->movToBp($tmp[0], X64::RAX);
            $this->compileExpr($node->args[1]->value);
            $nonRec = $s->label('count_nonrec');
            $done = $s->label('count_rec_done');
            $asm->cmpImm(X64::RAX, Value::encodeInt(1));
            $asm->jne($nonRec);
            $asm->movRFromBp(X64::RCX, $tmp[0]);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_count_recursive');
            $asm->addImm(X64::RSP, 32);
            $asm->jmp($done);
            $asm->label($nonRec);
            $asm->movRFromBp(X64::RCX, $tmp[0]);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_len');
            $asm->addImm(X64::RSP, 32);
            $asm->label($done);
            $this->freeTemps(2);
            return;
        }
        if ($name === 'count' && !$spread && count($node->args) === 1
            && $node->args[0] instanceof Node\Arg && $node->args[0]->name === null) {
            $argCls = $this->inferClass($node->args[0]->value);
            if ($this->implementsInterface($argCls, 'Countable')) {
                $tmp = $this->allocTemps(1);
                $this->compileExpr($node->args[0]->value);
                $asm->movToBp($tmp[0], X64::RAX);
                $this->emitCallOnObjSlots('count', $tmp[0], []);
                $this->freeTemps(1);
                return;
            }
            if ($argCls === null && isset($this->methodSlots['count'])) {
                // Unknown static type: inspect the runtime value; objects
                // dispatch count() virtually, everything else uses array len.
                $s = $this->scope;
                $tmp = $this->allocTemps(1);
                $this->compileExpr($node->args[0]->value);
                $asm->movToBp($tmp[0], X64::RAX);
                $asm->movRR(X64::RCX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_type_of');
                $asm->addImm(X64::RSP, 32);
                $notObj = $s->label('count_not_obj');
                $done = $s->label('count_done');
                $asm->cmpImm(X64::RAX, Value::encodeInt(5));
                $asm->jne($notObj);
                $this->emitCallOnObjSlots('count', $tmp[0], []);
                $asm->jmp($done);
                $asm->label($notObj);
                $asm->movRFromBp(X64::RCX, $tmp[0]);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_len');
                $asm->addImm(X64::RSP, 32);
                $asm->label($done);
                $this->freeTemps(1);
                return;
            }
        }
        if ($name === 'strlen' || $name === 'count') {
            if ($spread) { $this->emitApplyFn($name === 'strlen' ? 'rt_strlen' : 'rt_array_len', $node->args, 1, false, null, true); return; }
            $frame = $this->emitCallArgs($node->args, [X64::RCX, X64::RDX, X64::R8, X64::R9], null);
            $asm->call($name === 'strlen' ? 'rt_strlen' : 'rt_array_len');
            $asm->addImm(X64::RSP, $frame);
            return;
        }
        if (isset($this->functions[$name])) {
            if (!$spread) $this->validateKnownFunctionArgumentTypes($name, $node->args);
            $variadic = $this->functionVariadic[$name] ?? false;
            $fnReturnsRef = !empty($this->functionReturnsByRef[$name]);
            if ($spread) {
                $this->emitApplyFn($this->functions[$name], $node->args,
                    $this->functionParamCounts[$name] ?? 0, $variadic,
                    $this->functionParamByRef[$name] ?? null);
                if ($wantRef || $fnReturnsRef) $this->emitCallResultPrepare($wantRef);
                $this->emitTempAdoptRax();
                return;
            }
            $frame = $this->emitCallArgs($node->args, [X64::RCX, X64::RDX, X64::R8, X64::R9],
                $this->functionParamCounts[$name] ?? null, $this->functionParams[$name] ?? null, $variadic,
                $this->functionParamByRef[$name] ?? null);
            $fix = $this->pendingRefFixups;
            $fixBase = $this->pendingRefTempBase;
            $asm->call($this->functions[$name]);
            $asm->addImm(X64::RSP, $frame);
            if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
            // Reference-returning functions leave a TYPE_REF box in RAX;
            // convert it for value contexts (or keep/wrap it for `=&`).
            if ($wantRef || $fnReturnsRef) $this->emitCallResultPrepare($wantRef);
            // User functions return an owned value under the unified return
            // contract; the call expression adopts it as a temporary owner.
            $this->emitTempAdoptRax();
            return;
        }

        $this->unsupported($node);
        $asm->movImm(X64::RAX, Value::NULL_);
        if ($wantRef) {
            $this->emitCallResultPrepare(true);
            $this->emitTempAdoptRax();
        }
    }

    // ---------------------------------------------------------------------
    // Arrays
    // ---------------------------------------------------------------------
    /** @var int nested array-literal recursion depth */
    private $arrayBuildDepth = 0;
    /** @var int compile-time stack cursor for temporary scratch slots (base 48) */
    private $tempTop = 0;

    /** Reserve $n consecutive scratch slots usable across nested expression compiles. */
    private function allocTemps(int $n): array
    {
        $out = [];
        for ($i = 0; $i < $n; $i++) {
            $idx = 48 + $this->tempTop++;
            if ($idx >= 160) {
                throw new \RuntimeException('compiler temp scratch overflow');
            }
            $out[] = $this->scope->scratch($idx);
        }
        return $out;
    }

    private function freeTemps(int $n): void
    {
        $this->tempTop -= $n;
    }

    private function compileArrayCreate(Expr\Array_ $node): void
    {
        $asm = $this->asm;
        $depth = $this->arrayBuildDepth++;
        $d = min($depth, 7);
        $arrSlot = $this->scope->scratch(32 + $d * 2);
        $keySlot = $this->scope->scratch(33 + $d * 2);
        $asm->movImm(X64::RCX, Value::encodeInt(count($node->items)));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_new');
        $asm->addImm(X64::RSP, 32);
        // rt_array_new returns a fresh array with refs=0. Establish its
        // first owner directly before adopting it as a frame temporary; the
        // generic rt_ensure_owned helper also handles strings and objects and
        // is unnecessary for this known-array result.
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RAX, 40, X64::R10);
        $asm->movToBp($arrSlot, X64::RAX);
        $this->emitTempAdoptRax();

        foreach ($node->items as $i => $item) {
            if ($item === null) continue;
            if (!empty($item->unpack)) {
                // The spread source is copied into the destination array. Its
                // temporary owner can be released as soon as rt_array_extend
                // has finished, rather than accumulating across the literal.
                $unpackMark = $this->emitTempMark();
                $this->compileExpr($item->value);
                $asm->movRR(X64::RDX, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_extend');
                $asm->addImm(X64::RSP, 32);
                $this->emitTempRestoreMark($unpackMark);
                continue;
            }
            // Mark before evaluating the key: dynamic key expressions can
            // allocate owned strings just like value expressions. rt_array_set
            // consumes the key synchronously and does not retain that owner.
            $staticScalarValue = !$item->byRef && (
                $item->value instanceof Scalar\Int_
                || $item->value instanceof Scalar\Float_
                || $item->value instanceof Scalar\String_
                || ($item->value instanceof Expr\ConstFetch
                    && in_array(strtolower($item->value->name->toString()), ['true', 'false', 'null'], true))
            );
            $keyExpr = $item->key;
            if ($keyExpr !== null) {
                $norm = $this->normalizeArrayKeyExpr($keyExpr);
                if ($norm !== null) $keyExpr = $norm;
            }
            $staticScalarKey = $keyExpr === null
                || $keyExpr instanceof Scalar\Int_
                || $keyExpr instanceof Scalar\Float_
                || $keyExpr instanceof Scalar\String_
                || ($keyExpr instanceof Expr\ConstFetch
                    && in_array(strtolower($keyExpr->name->toString()), ['true', 'false', 'null'], true));
            $itemMark = ($staticScalarValue && $staticScalarKey) ? null : $this->emitTempMark();
            if ($keyExpr !== null) {
                $this->compileExpr($keyExpr);
                $asm->movToBp($keySlot, X64::RAX);
            }
            $ownedBoxSlot = null;
            if (!empty($item->byRef)) {
                $lv = $item->value;
                if ($lv instanceof Expr\Variable && is_string($lv->name)) {
                    $refName = $lv->name;
                    $this->scope->setConstString($refName, null);
                    $this->emitBoxVar($refName);
                    $this->emitLoadVarRawIntoRax($refName);
                } elseif ($lv instanceof Expr\ArrayDimFetch) {
                    // Promote/bind the bucket and obtain a caller-owned box;
                    // the array bucket takes its own owner below, then the
                    // temporary owner is released.
                    $this->emitRefArrayDimBox($lv);
                    $ownedBoxSlot = $this->allocTemps(1)[0];
                    $asm->movToBp($ownedBoxSlot, X64::RAX);
                } elseif ($lv instanceof Expr\PropertyFetch || $lv instanceof Expr\StaticPropertyFetch) {
                    $this->emitRefPropEnsure($lv);
                    $ownedBoxSlot = $this->allocTemps(1)[0];
                    $asm->movToBp($ownedBoxSlot, X64::RAX);
                } else {
                    throw new \RuntimeException('By-reference array items require a variable, array element, or property');
                }
            } else {
                $this->compileExpr($item->value);
            }

            if ($item->key === null) {
                $asm->movRR(X64::RDX, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_append_arr');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp($arrSlot, X64::RAX);
                if ($ownedBoxSlot !== null) {
                    $asm->movRFromBp(X64::RCX, $ownedBoxSlot);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_release');
                    $asm->addImm(X64::RSP, 32);
                    $this->freeTemps(1);
                }
                // The container acquired its own shared owner; release any
                // temporary owner carried by the item expression.
                if ($itemMark !== null) $this->emitTempRestoreMark($itemMark);
                continue;
            }
            $asm->movRR(X64::R8, X64::RAX);
            $asm->movRFromBp(X64::RCX, $arrSlot);
            $asm->movRFromBp(X64::RDX, $keySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call(!empty($item->byRef) ? 'rt_array_bind_ref' : 'rt_array_set');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($arrSlot, X64::RAX);
            if ($ownedBoxSlot !== null) {
                $asm->movRFromBp(X64::RCX, $ownedBoxSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_release');
                $asm->addImm(X64::RSP, 32);
                $this->freeTemps(1);
            }
            if ($itemMark !== null) $this->emitTempRestoreMark($itemMark);
        }
        $this->arrayBuildDepth--;
        $asm->movRFromBp(X64::RAX, $arrSlot);
    }

    /**
     * Normalize PHP array literal keys to their canonical int/string form:
     * canonical decimal integer strings become int, floats truncate to int,
     * bools become 0/1, and null becomes "". Values outside the tagged-int
     * range are left unchanged.
     */
    private function normalizeArrayKeyExpr(Node $expr): ?Node
    {
        if ($expr instanceof Scalar\Int_) return null;
        if ($expr instanceof Scalar\Float_) {
            $v = $expr->value;
            // NaN/INF become int 0, matching rt_float_to_int and array keys
            // produced by the runtime dynamic-key normalizer.
            if (is_nan($v) || is_infinite($v)) {
                return new Scalar\Int_(0);
            }
            if ($v < -4611686018427387904.0 || $v >= 4611686018427387904.0) {
                return null;
            }
            return new Scalar\Int_((int)$v);
        }
        if ($expr instanceof Expr\ConstFetch) {
            $n = strtolower($expr->name->toString());
            if ($n === 'true') return new Scalar\Int_(1);
            if ($n === 'false') return new Scalar\Int_(0);
            if ($n === 'null') return new Scalar\String_('');
            return null;
        }
        if ($expr instanceof Scalar\String_) {
            $n = $this->parseCanonicalIntKey($expr->value);
            if ($n !== null) return new Scalar\Int_($n);
            return null;
        }
        return null;
    }

    /**
     * Parse a canonical decimal integer string (optional '-', no '+', no
     * leading zeros, not "-0") that fits the tagged-int range
     * [-2^62, 2^62-1]; otherwise return null so the key stays a string.
     */
    private function parseCanonicalIntKey(string $s): ?int
    {
        $len = strlen($s);
        if ($len === 0) return null;
        $i = 0;
        $neg = false;
        if ($s[0] === '-') {
            if ($len < 2 || $s[1] === '0') return null;
            $neg = true;
            $i = 1;
        }
        $digitsLen = $len - $i;
        if ($digitsLen > 19) return null;
        if ($s[$i] === '0') return $digitsLen === 1 ? 0 : null;
        if ($s[$i] < '1' || $s[$i] > '9') return null;
        for ($j = $i; $j < $len; $j++) {
            if ($s[$j] < '0' || $s[$j] > '9') return null;
        }
        if ($digitsLen === 19) {
            $digits = substr($s, $i);
            $limit = $neg ? '4611686018427387904' : '4611686018427387903';
            if (strcmp($digits, $limit) > 0) return null;
        }
        return (int)$s;
    }

    private function compileArrayDimFetch(Expr\ArrayDimFetch $node): void
    {
        $asm = $this->asm;
        $baseCls = $this->inferClass($node->var);
        if ($this->implementsInterface($baseCls, 'ArrayAccess')) {
            $tmp = $this->allocTemps(2);
            $this->compileExpr($node->var);
            $asm->movToBp($tmp[0], X64::RAX);
            if ($node->dim !== null) {
                $this->compileExpr($node->dim);
                $asm->movToBp($tmp[1], X64::RAX);
            } else {
                $asm->movImm(X64::RAX, Value::NULL_);
                $asm->movToBp($tmp[1], X64::RAX);
            }
            $this->emitCallOnObjSlots('offsetGet', $tmp[0], [$tmp[1]]);
            $this->freeTemps(2);
            return;
        }
        $tmp = $this->allocTemps(1);
        $this->compileExpr($node->var);
        $asm->movToBp($tmp[0], X64::RAX);
        if ($node->dim !== null) {
            $this->compileExpr($node->dim);
            $asm->movRR(X64::RDX, X64::RAX);
        } else {
            $asm->movImm(X64::RDX, Value::encodeInt(0));
        }
        $asm->movRFromBp(X64::RCX, $tmp[0]);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_dim_get');
        $asm->addImm(X64::RSP, 32);
        $this->freeTemps(1);
    }

    /** Scratch slots [array, key] available to nested destructuring levels. */
    private function listSlots(int $depth): ?array
    {
        static $map = [[15, 16], [17, 18], [19, 29], [30, 31]];
        if (!isset($map[$depth])) return null;
        return [
            $this->scope->scratch($map[$depth][0]),
            $this->scope->scratch($map[$depth][1]),
        ];
    }

    /**
     * Destructuring assignment: list($a, $b) = expr / [$a, $b] = expr.
     * Evaluates RHS once into the depth's array slot, then binds each element
     * (supporting holes, nested lists, integer keys and array/property targets).
     */
    private function compileListAssign(Expr\List_ $list, Node $valueExpr): void
    {
        $asm = $this->asm;
        $slots = $this->listSlots(0);
        if ($slots === null) {
            $this->unsupported($list);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $this->compileExpr($valueExpr);
        $asm->movToBp($slots[0], X64::RAX);
        $this->compileListFromSlot($list, 0);
    }

    /** Bind a destructuring list from the array already stored in listSlots[depth][0]. */
    private function compileListFromSlot(Expr\List_ $list, int $depth): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $slots = $this->listSlots($depth);
        if ($slots === null) {
            $this->unsupported($list);
            return;
        }
        [$arrSlot, $keySlot] = $slots;

        foreach ($list->items as $i => $item) {
            if ($item === null) continue;
            if (!($item instanceof Node\ArrayItem)) continue;
            if ($item->key !== null) {
                $this->compileExpr($item->key);
                $asm->movToBp($keySlot, X64::RAX);
            } else {
                $asm->movImm(X64::RAX, Value::encodeInt($i));
                $asm->movToBp($keySlot, X64::RAX);
            }

            $target = $item->value;
            if ($item->byRef) {
                // Promote the bucket selected by its actual PHP key to a
                // persistent reference box. find_key returns the physical
                // bucket position, which rt_array_ref_at consumes.
                if (!($target instanceof Expr\Variable) || !is_string($target->name)) {
                    $this->unsupported($list);
                    continue;
                }
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->movRFromBp(X64::RDX, $keySlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_find_key');
                $asm->addImm(X64::RSP, 32);
                $missingRefKey = $s->label('list_ref_key_missing');
                $refKeyDone = $s->label('list_ref_key_done');
                $asm->testRR(X64::RAX, X64::RAX);
                $asm->je($missingRefKey);
                $asm->movRR(X64::RDX, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_ref_at');
                $asm->addImm(X64::RSP, 32);
                $this->emitStoreBoxPtrToVar($target->name, false);
                $asm->jmp($refKeyDone);
                $asm->label($missingRefKey);
                // A missing destructured bucket must become a real reference
                // entry in the array, not merely a detached local NULL box.
                // rt_array_bind_ref performs the normal COW-aware insertion
                // while preserving the box identity shared with the variable.
                $asm->movImm(X64::RCX, Value::NULL_);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_box_arg');
                $asm->addImm(X64::RSP, 32);
                $freshBoxSlot = $this->allocTemps(1)[0];
                $asm->movToBp($freshBoxSlot, X64::RAX);
                $asm->movRR(X64::R8, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->movRFromBp(X64::RDX, $keySlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_bind_ref');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp($arrSlot, X64::RAX);
                // The bucket acquired its own box owner; release the fresh
                // temporary owner before binding the variable by borrow.
                $asm->movRFromBp(X64::RCX, $freshBoxSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_release');
                $asm->addImm(X64::RSP, 32);
                // Reload the inserted bucket box for the destructured variable.
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->movRFromBp(X64::RDX, $keySlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_find_key');
                $asm->addImm(X64::RSP, 32);
                $asm->movRR(X64::RDX, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_ref_at');
                $asm->addImm(X64::RSP, 32);
                $this->emitStoreBoxPtrToVar($target->name, false);
                $this->freeTemps(1);
                $asm->label($refKeyDone);
                // The destructured variable now aliases an array bucket;
                // detach its previous fact/alias state like a direct by-ref loop.
                $s->unlinkConstRefAlias($target->name);
                $this->clearVarAssignmentMetadata($target->name);
                continue;
            }
            $asm->movRFromBp(X64::RCX, $arrSlot);
            $asm->movRFromBp(X64::RDX, $keySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_get');
            $asm->addImm(X64::RSP, 32);
            if ($target instanceof Expr\Variable && is_string($target->name)) {
                $this->emitStoreRaxToVar($target->name);
                $this->clearVarAssignmentMetadata($target->name);
            } elseif ($target instanceof Expr\List_) {
                $childSlots = $this->listSlots($depth + 1);
                if ($childSlots === null) {
                    $this->unsupported($target);
                    continue;
                }
                // A nested by-reference destructuring frame must detach
                // its child before binding even an existing bucket: ref_at
                // binds directly to the bucket and does not itself COW-split
                // the array. Keep a separate temporary owner so the recursive
                // writeback can safely transfer the result into the parent.
                $asm->movRR(X64::RCX, X64::RAX);
                if ($this->listContainsByRefItem($target)) {
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_array_cow');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movRR(X64::RCX, X64::RAX);
                }
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_share');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp($childSlots[0], X64::RAX);
                $this->compileListFromSlot($target, $depth + 1);
                if ($this->listContainsByRefItem($target)) {
                    // A nested destructuring frame may COW-detach its array when
                    // it creates a missing by-reference bucket. Write that final
                    // child pointer back through this parent key, then propagate
                    // any parent COW split to the next enclosing destructuring
                    // frame. Each recursive caller performs the same writeback,
                    // preserving the complete path to the foreach row.
                    $asm->movRFromBp(X64::RCX, $arrSlot);
                    $asm->movRFromBp(X64::RDX, $keySlot);
                    $asm->movRFromBp(X64::R8, $childSlots[0]);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_array_set');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movToBp($arrSlot, X64::RAX);
                    $asm->movRFromBp(X64::RCX, $childSlots[0]);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_release');
                    $asm->addImm(X64::RSP, 32);
                }
            } elseif ($target instanceof Expr\ArrayDimFetch) {
                $asm->movToBp($keySlot, X64::RAX);
                if ($target->var instanceof Expr\Variable && is_string($target->var->name)) {
                    // Auto-vivify an undefined/null base variable into an array.
                    $hasArray = $s->label('list_has_array');
                    $this->emitLoadVarIntoRax($target->var->name);
                    $asm->cmpImm(X64::RAX, Value::NULL_);
                    $asm->jne($hasArray);
                    $asm->movImm(X64::RCX, Value::encodeInt(0));
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_array_new');
                    $asm->addImm(X64::RSP, 32);
                    $this->emitStoreRaxToVar($target->var->name);
                    $asm->label($hasArray);
                }
                $this->compileArrayDimAssign($target, null, $keySlot);
            } elseif ($target instanceof Expr\PropertyFetch) {
                $asm->movToBp($keySlot, X64::RAX);
                $this->compilePropertyAssign($target, null, $keySlot);
            } else {
                $this->unsupported($list);
            }
        }
        // Expression value of the assignment is the RHS array.
        $asm->movRFromBp(X64::RAX, $arrSlot);
    }

    private function compileArrayDimAssign(Expr\ArrayDimFetch $target, ?Node $valueExpr, ?int $valueSlot = null): void
    {
        $asm = $this->asm;
        $dimMark = $this->emitTempMark();
        $baseCls = $this->inferClass($target->var);
        if ($this->implementsInterface($baseCls, 'ArrayAccess')) {
            $tmp = $this->allocTemps(3);
            [$objSlot, $keySlot, $valSlot] = $tmp;
            $this->compileExpr($target->var);
            $asm->movToBp($objSlot, X64::RAX);
            if ($target->dim !== null) {
                $this->compileExpr($target->dim);
            } else {
                $asm->movImm(X64::RAX, Value::NULL_);
            }
            $asm->movToBp($keySlot, X64::RAX);
            if ($valueSlot !== null) {
                $asm->movRFromBp(X64::RAX, $valueSlot);
            } elseif ($valueExpr !== null) {
                $this->compileExpr($valueExpr);
            } else {
                $asm->movImm(X64::RAX, Value::NULL_);
            }
            $asm->movToBp($valSlot, X64::RAX);
            $this->emitCallOnObjSlots('offsetSet', $objSlot, [$keySlot, $valSlot]);
            $asm->movRFromBp(X64::RAX, $valSlot);
            $this->emitTempRestoreMark($dimMark);
            $this->freeTemps(3);
            return;
        }
        if ($target->var instanceof Expr\ArrayDimFetch) {
            // Nested container: detach the whole lvalue chain root-first so
            // that the in-place write below cannot touch an array still
            // shared (copy-on-write) with another variable/property.
            $baseSlot = $this->emitDetachContainerValue($target->var);
        } else {
            $baseSlot = $this->allocTemps(1)[0];
            $this->compileExpr($target->var);
            $asm->movToBp($baseSlot, X64::RAX);
        }
        $keySlot = $this->allocTemps(1)[0];
        $valSlot = $this->allocTemps(1)[0];
        // Nested writes cannot be represented by the top-level constant-array
        // snapshot. Invalidate facts on the root variable and all reference
        // aliases so later dynamic-name resolution cannot use stale entries.
        $factRoot = $target->var;
        while ($factRoot instanceof Expr\ArrayDimFetch) {
            $factRoot = $factRoot->var;
        }
        if ($factRoot instanceof Expr\Variable && is_string($factRoot->name)) {
            $aliases = $this->scope->getConstRefAliases($factRoot->name);
            $simpleDimWrite = $target->var instanceof Expr\Variable;
            $constantKey = $simpleDimWrite && $target->dim !== null
                ? $this->constIntOf($target->dim) : null;
            if ($constantKey === null && $simpleDimWrite && $target->dim !== null) {
                $constantKey = $this->constStringOf($target->dim);
            }
            if ($constantKey !== null) $constantKey = $this->normalizeArrayKey($constantKey);
            $constantValue = $simpleDimWrite && $valueExpr !== null
                ? $this->constStringOf($valueExpr) : null;
            $updatedArrays = [];
            if ($constantKey !== null && $constantValue !== null) {
                foreach ($aliases as $aliasName) {
                    $known = $this->scope->getConstArray($aliasName);
                    if ($known === null) continue;
                    $known[$constantKey] = $constantValue;
                    $updatedArrays[$aliasName] = $known;
                }
            }
            foreach ($aliases as $aliasName) {
                $this->scope->setConstString($aliasName, null);
                $this->scope->setConstInt($aliasName, null);
                if (isset($updatedArrays[$aliasName])) {
                    $this->scope->setConstArray($aliasName, $updatedArrays[$aliasName]);
                } else {
                    $this->scope->setConstArray($aliasName, null);
                }
            }
        }
        // Auto-vivify an undefined / null array variable into an empty array.
        if ($target->var instanceof Expr\Variable && is_string($target->var->name)) {
            $hasArr = $this->scope->label('dim_has_array');
            $asm->movRFromBp(X64::RAX, $baseSlot);
            $asm->cmpImm(X64::RAX, Value::NULL_);
            $asm->jne($hasArr);
            $asm->movImm(X64::RCX, Value::encodeInt(0));
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_new');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($baseSlot, X64::RAX);
            $this->emitStoreRaxToVar($target->var->name);
            $asm->label($hasArr);
        }
        if ($target->dim !== null) {
            $this->compileExpr($target->dim);
        } else {
            $asm->movImm(X64::RAX, Value::encodeInt(0));
        }
        $asm->movToBp($keySlot, X64::RAX);
        if ($valueSlot !== null) {
            $asm->movRFromBp(X64::RAX, $valueSlot);
        } elseif ($valueExpr !== null) {
            $this->compileExpr($valueExpr);
        } else {
            $asm->movImm(X64::RAX, Value::NULL_);
        }
        $asm->movToBp($valSlot, X64::RAX);

        if ($target->dim === null) {
            // $a[] = value: next integer key chosen by runtime. Returns the
            // (possibly detached copy-on-write) array pointer in RAX.
            $asm->movRFromBp(X64::RCX, $baseSlot);
            $asm->movRFromBp(X64::RDX, $valSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_append_arr');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($baseSlot, X64::RAX);
            $this->emitLValueRawStore($target->var, $baseSlot);
            $this->emitTempRestoreMark($dimMark);
            $asm->movRFromBp(X64::RAX, $valSlot);
        } else {
            $asm->movRFromBp(X64::RCX, $baseSlot);
            $asm->movRFromBp(X64::RDX, $keySlot);
            $asm->movRFromBp(X64::R8, $valSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_set');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($baseSlot, X64::RAX);
            $this->emitLValueRawStore($target->var, $baseSlot);
            $this->emitTempRestoreMark($dimMark);
            $asm->movRFromBp(X64::RAX, $valSlot);
        }
        $this->freeTemps(3);
    }

    // ---------------------------------------------------------------------
    // Objects: new, properties, methods
    // ---------------------------------------------------------------------
    /** @var array<string,string> global variable name => data-section label */
    private $globalVars = [];
    /** @var array<string,string> synthetic variable name => global name ($GLOBALS['x'] rewrite) */
    private $globalsRefSynthetic = [];

    /** @var array<string,string[]> class/trait name => directly used trait names */
    private $directTraits = [];

    /** @var array<string,string[]> enum name => implicit interfaces (UnitEnum/BackedEnum) */
    private $enumInterfaces = [];
    /** @var array<string,array<string,string>> enum name => case name => global data label */
    private $enumCaseGlobals = [];

    private function compileNew(Expr\New_ $node): void
    {
        $asm = $this->asm;
        if (!($node->class instanceof Node\Name)) {
            $cs = $this->constStringOf($node->class);
            $canonical = null;
            if ($cs !== null && $cs !== '') {
                $want = strtolower(ltrim($cs, '\\'));
                foreach ($this->classes as $declared => $_) {
                    if (strtolower($declared) === $want) { $canonical = $declared; break; }
                }
            }
            if ($canonical !== null) {
                $node = new Expr\New_(new Node\Name($canonical), $node->args);
            } else {
                // Runtime class name: look up the class id by name and invoke
                // its constructor through the vtable with an args array.
                $nameSlot = $this->allocTemps(1)[0];
                $this->compileExpr($node->class);
                $asm->movToBp($nameSlot, X64::RAX);
                $fix = [];
                $fixBase = 0;
                $arrSlot = $this->buildArgsArray($node->args, null, null, $fix, $fixBase);
                $asm->movRFromBp(X64::RCX, $nameSlot);
                $asm->movRFromBp(X64::RDX, $arrSlot);
                $asm->movImm(X64::R8, Value::encodeInt(0)); // call ctor immediately
                $asm->subImm(X64::RSP, 32);
                $asm->call('__aot_new_object_by_name');
                $asm->addImm(X64::RSP, 32);
                if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
                $this->freeTemps(1);
                $this->freeTemps(1);
                return;
            }
        }
        // Late static binding: `new static(...)` inside an instance method
        // allocates and constructs the runtime class of $this.
        if (strtolower($node->class->toString()) === 'static'
            && $this->currentClass !== null && $this->scope->has('this')
            && isset($this->classes[$this->currentClass])) {
            $this->compileNewStatic($node);
            return;
        }
        // `new static(...)` inside a STATIC method has no $this. Use the class
        // id stashed by emitStaticCall in the __aot_lsb_class slot.
        if (strtolower($node->class->toString()) === 'static'
            && $this->currentClass !== null && !$this->scope->has('this')) {
            $this->compileNewStaticLsb($node);
            return;
        }
        $className = $this->resolveClassName($node->class);
        if ($className === null) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        if (isset($this->interfaces[$className])) {
            throw new \RuntimeException("Cannot instantiate interface {$className}");
        }
        if (strtolower($className) === 'generator') {
            throw new \RuntimeException("Cannot instantiate Generator directly");
        }
        if (!empty($this->classes[$className]['abstract'])) {
            throw new \RuntimeException("Cannot instantiate abstract class {$className}");
        }
        if (!empty($this->classes[$className]['enum'])) {
            throw new \RuntimeException("Cannot instantiate enum {$className}");
        }
        $info = $this->classes[$className] ?? ['props' => [], 'propIndex' => [],
            'propDefaults' => [], 'methods' => []];
        $propCount = count($info['props']);
        $tmp = $this->allocTemps(2);
        $objSlot = $tmp[0];
        $valSlot = $tmp[1];

        // Allocate the object first (args evaluated after so we can keep obj
        // in a scratch slot without rt_object_new clobbering registers).
        $asm->movImm(X64::RCX, Value::encodeInt($propCount));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_object_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($objSlot, X64::RAX);
        // The fresh object owner lives in a temporary slot until the enclosing
        // expression consumes or discards it; constructor exceptions then
        // release it through normal frame cleanup.
        $this->emitTempAdoptRax();

        // Write the runtime class id in the object header.
        $classId = $this->classes[$className]['classId'] ?? Value::encodeInt(0);
        $asm->movRFromBp(X64::R10, $objSlot);
        $asm->movImm(X64::R11, $classId);
        $asm->movMem32FromR(X64::R10, Value::OBJECT_CLASS_ID_OFFSET, X64::R11);

        // Uninitialized readonly properties use the UNDEF sentinel; assigning
        // to an already-initialized readonly slot throws at runtime.
        foreach ($info['readonlyProps'] ?? [] as $pname => $_) {
            if (!isset($info['propIndex'][$pname])) continue;
            $off = Value::OBJECT_PROPERTIES_OFFSET + $info['propIndex'][$pname] * 8;
            $asm->movRFromBp(X64::R10, $objSlot);
            $asm->movImm(X64::R11, Value::UNDEF_);
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
        }

        // Apply property defaults (constant expressions see the new class as
        // their declaring scope for self:: / __CLASS__).
        $oldClassCtx = $this->currentClass;
        $oldFnCtx = $this->currentFunctionName;
        $oldMethodCtx = $this->currentMethodName;
        $oldTraitCtx = $this->currentTraitName;
        $this->currentClass = $className;
        $this->currentFunctionName = '';
        $this->currentMethodName = '';
        $this->currentTraitName = null;
        foreach ($info['propDefaults'] as $pname => $defaultExpr) {
            if (!isset($info['propIndex'][$pname])) continue;
            $off = Value::OBJECT_PROPERTIES_OFFSET + $info['propIndex'][$pname] * 8;
            $this->compileExpr($defaultExpr);
            $this->emitShareRax();
            $asm->movToBp($valSlot, X64::RAX);
            $asm->movRFromBp(X64::R10, $objSlot);
            $asm->movRFromBp(X64::R11, $valSlot);
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
        }
        // Record construction site metadata on Exception/Error objects (the
        // injected classes declare public $file/$line but leave them to the
        // compiler so they reflect the source location).
        $anc = $info['ancestors'] ?? [];
        if ((in_array('Exception', $anc, true) || in_array('Error', $anc, true))
            && isset($info['propIndex'])) {
            $pi = $info['propIndex'];
            if (isset($pi['line'])) {
                $off = Value::OBJECT_PROPERTIES_OFFSET + $pi['line'] * 8;
                $asm->movRFromBp(X64::R10, $objSlot);
                $asm->movImm(X64::R11, Value::encodeInt($node->getStartLine()));
                $asm->movMem32FromR(X64::R10, $off, X64::R11);
            }
            if (isset($pi['file'])) {
                $off = Value::OBJECT_PROPERTIES_OFFSET + $pi['file'] * 8;
                $srcFile = $node->getAttribute('aot_src_file', $this->sourceFile ?? '<input>');
                $this->emitLiteralString((string)$srcFile);
                $asm->movRFromBp(X64::R10, $objSlot);
                $asm->movMem32FromR(X64::R10, $off, X64::RAX);
            }
        }
        $this->currentClass = $oldClassCtx;
        $this->currentFunctionName = $oldFnCtx;
        $this->currentMethodName = $oldMethodCtx;
        $this->currentTraitName = $oldTraitCtx;

        // Constructor: $this in RCX, user args in RDX,R8,R9.
        if (isset($info['methods']['__construct'])) {
            $ctor = $info['methods']['__construct'];
            $ctorVariadic = !empty($ctor['variadic']);
            if ($this->hasSpreadArgs($node->args)) {
                $fix = [];
                $fixBase = 0;
                $arrSlot = $this->buildArgsArray(
                    $node->args, $this->paramByRefFlags($ctor['params']), null, $fix, $fixBase
                );
                $metaVal = count($ctor['params']) | ($ctorVariadic ? (1 << 20) : 0);
                $asm->leaRip(X64::RCX, $ctor['label']);
                $asm->movRFromBp(X64::RDX, $arrSlot);
                $asm->movImm(X64::R8, $metaVal);
                $asm->movRFromBp(X64::R9, $objSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_apply_meth');
                $asm->addImm(X64::RSP, 32);
                if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
                $this->freeTemps(1);
            } else {
                $frame = $this->emitCallArgs($node->args, [X64::RDX, X64::R8, X64::R9],
                    count($ctor['params']), $this->paramNames($ctor['params']), $ctorVariadic,
                    $this->paramByRefFlags($ctor['params']));
                $fix = $this->pendingRefFixups;
                $fixBase = $this->pendingRefTempBase;
                $asm->movRFromBp(X64::RCX, $objSlot);
                $asm->call($ctor['label']);
                $asm->addImm(X64::RSP, $frame);
                if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
            }
        } elseif (!empty($node->args)) {
            // PHP rejects constructor arguments when the class has no
            // constructor. Preserve argument evaluation before raising Error.
            if ($this->hasSpreadArgs($node->args)) {
                // An unpack expression may expand to zero arguments. PHP
                // permits that for a class without a constructor, so decide
                // from the expanded argument count at runtime.
                $arrSlot = $this->buildArgsArray($node->args);
                $skipError = $this->scope->label('new_no_ctor_empty_args');
                $asm->movRFromBp(X64::R10, $arrSlot);
                $asm->movRFromMem32(X64::R11, X64::R10, 8);
                $asm->testRR(X64::R11, X64::R11);
                $asm->je($skipError);
                $this->emitThrowBuiltinError('Cannot pass constructor arguments to a class without a constructor');
                $asm->label($skipError);
                $this->freeTemps(1);
            } else {
                foreach ($node->args as $arg) {
                    if ($arg instanceof Node\Arg) $this->compileExpr($arg->value);
                }
                $this->emitThrowBuiltinError('Cannot pass constructor arguments to a class without a constructor');
            }
        }

        $asm->movRFromBp(X64::RAX, $objSlot);
        $this->freeTemps(2);
    }

    /**
     * `new static(args)` in an instance method: allocate an object sized for
     * the runtime class of $this (via __aot_class_props) and dispatch the
     * constructor through the vtable so subclass constructors run.
     */
    private function compileNewStatic(Expr\New_ $node): void
    {
        $asm = $this->asm;
        $tmp = $this->allocTemps(2);
        [$objSlot, $valSlot] = $tmp;
        $thisSlot = $this->scope->slot('this');

        // Property count of the runtime class: __aot_class_props[id].
        $asm->movRFromBp(X64::R10, $thisSlot);
        $asm->movRFromMem32(X64::R11, X64::R10, Value::OBJECT_CLASS_ID_OFFSET); // tagged class id
        $asm->sarImm(X64::R11, 1);                    // raw id
        $asm->leaRip(X64::R10, '__aot_class_props');
        $asm->movRScaled0(X64::RCX, X64::R10, X64::R11, 8);
        $asm->shlImm(X64::RCX, 1);
        $asm->orImm(X64::RCX, 1);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_object_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($objSlot, X64::RAX);
        $this->emitTempAdoptRax();

        // Copy the runtime class id from $this into the new object.
        $asm->movRFromBp(X64::R10, $thisSlot);
        $asm->movRFromMem32(X64::R11, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->movRFromBp(X64::R10, $objSlot);
        $asm->movMem32FromR(X64::R10, Value::OBJECT_CLASS_ID_OFFSET, X64::R11);

        // Initialize defaults for the actual late-static-bound class.
        $asm->movRFromBp(X64::R10, $thisSlot);
        $asm->movRFromMem32(X64::R11, X64::R10, Value::OBJECT_CLASS_ID_OFFSET); // runtime class id
        $defaultDone = $this->scope->label('lsbdefaults');
        foreach ($this->classes as $defaultClassName => $defaultInfo) {
            $defaultNext = $this->scope->label('lsbnext');
            $defaultClassId = $defaultInfo['classId'] ?? null;
            if ($defaultClassId === null) continue;
            $asm->cmpImm(X64::R11, $defaultClassId);
            $asm->jne($defaultNext);
            $oldClassCtx = $this->currentClass;
            $oldFnCtx = $this->currentFunctionName;
            $oldMethodCtx = $this->currentMethodName;
            $oldTraitCtx = $this->currentTraitName;
            $this->currentClass = $defaultClassName;
            $this->currentFunctionName = '';
            $this->currentMethodName = '';
            $this->currentTraitName = null;
            // Match ordinary object construction: readonly slots start
            // UNDEF, then declared defaults initialize their slots.
            foreach ($defaultInfo['readonlyProps'] ?? [] as $readonlyName => $_) {
                if (!isset($defaultInfo['propIndex'][$readonlyName])) continue;
                $readonlyOff = Value::OBJECT_PROPERTIES_OFFSET + $defaultInfo['propIndex'][$readonlyName] * 8;
                $asm->movRFromBp(X64::R10, $objSlot);
                $asm->movImm(X64::R11, Value::UNDEF_);
                $asm->movMem32FromR(X64::R10, $readonlyOff, X64::R11);
            }
            foreach ($defaultInfo['propDefaults'] ?? [] as $pname => $defaultExpr) {
                if (!isset($defaultInfo['propIndex'][$pname])) continue;
                $off = Value::OBJECT_PROPERTIES_OFFSET + $defaultInfo['propIndex'][$pname] * 8;
                $this->compileExpr($defaultExpr);
                $this->emitShareRax();
                $asm->movToBp($valSlot, X64::RAX);
                $asm->movRFromBp(X64::R10, $objSlot);
                $asm->movRFromBp(X64::R11, $valSlot);
                $asm->movMem32FromR(X64::R10, $off, X64::R11);
            }
            $this->currentClass = $oldClassCtx;
            $this->currentFunctionName = $oldFnCtx;
            $this->currentMethodName = $oldMethodCtx;
            $this->currentTraitName = $oldTraitCtx;
            $asm->jmp($defaultDone);
            $asm->label($defaultNext);
        }
        $asm->label($defaultDone);

        // Constructor metadata must follow the runtime class of $this.
        // The lexical class may have no constructor while a child class does,
        // or may expose a different signature (named/variadic/by-reference).
        $ctorDone = $this->scope->label('lsb_ctor_done');
        foreach ($this->classes as $ctorClassName => $ctorClassInfo) {
            $ctorClassId = $ctorClassInfo['classId'] ?? null;
            if ($ctorClassId === null) continue;
            $ctorNext = $this->scope->label('lsb_ctor_next');
            $asm->movRFromBp(X64::R10, $thisSlot);
            $asm->movRFromMem32(X64::R11, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
            $asm->cmpImm(X64::R11, $ctorClassId);
            $asm->jne($ctorNext);

            $ctor = $ctorClassInfo['methods']['__construct'] ?? null;
            if ($ctor !== null && isset($this->methodSlots['__construct'])) {
                $ctorParams = $ctor['params'] ?? [];
                $variadic = !empty($ctor['variadic']);
                if ($this->hasSpreadArgs($node->args)) {
                    // Unpacked arrays preserve TYPE_REF entries; rt_box_arg in the
                    // constructor prologue reuses them for by-reference params.
                    // Allocate the dispatch target slot before building the args
                    // array so by-ref lvalue fixup slots stay on top of the temp
                    // stack and are released by emitByRefFixups.
                    $targetSlot = $this->allocTemps(1)[0];
                    $fix = [];
                    $fixBase = 0;
                    $arrSlot = $this->buildArgsArray(
                        $node->args, $this->paramByRefFlags($ctorParams), null, $fix, $fixBase
                    );
                    $asm->movRFromBp(X64::R10, $objSlot);
                    $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
                    $asm->movImm(X64::R10, $this->methodSlots['__construct']);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movToBp($targetSlot, X64::RAX);
                    $meta = count($ctorParams) | ($variadic ? (1 << 20) : 0);
                    $this->emitApplyMeth($targetSlot, $arrSlot, $objSlot, $meta);
                    if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
                    $this->freeTemps(1);
                    $this->freeTemps(1);
                } else {
                    try {
                        $frame = $this->emitCallArgs($node->args, [X64::RDX, X64::R8, X64::R9],
                            count($ctorParams), $this->paramNames($ctorParams), $variadic,
                            $this->paramByRefFlags($ctorParams));
                    } catch (\RuntimeException $e) {
                        // The runtime class may be a different subclass with a
                        // different constructor signature. Argument binding
                        // errors belong to this class-id branch at runtime,
                        // not to compilation of unrelated subclass branches.
                        $this->emitThrowBuiltinError($e->getMessage());
                        $asm->jmp($ctorDone);
                        $asm->label($ctorNext);
                        continue;
                    }
                    $fix = $this->pendingRefFixups;
                    $fixBase = $this->pendingRefTempBase;
                    $asm->movRFromBp(X64::R10, $objSlot);
                    $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
                    $asm->movImm(X64::R10, $this->methodSlots['__construct']);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movRR(X64::R11, X64::RAX);
                    $asm->movRFromBp(X64::RCX, $objSlot);
                    $asm->callReg(X64::R11);
                    $asm->addImm(X64::RSP, $frame);
                    if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
                }
            } elseif (!empty($node->args)) {
                // An unpack may be empty; only a non-empty expansion is an error.
                if ($this->hasSpreadArgs($node->args)) {
                    $arrSlot = $this->buildArgsArray($node->args);
                    $skipError = $this->scope->label('lsb_no_ctor_empty_args');
                    $asm->movRFromBp(X64::R10, $arrSlot);
                    $asm->movRFromMem32(X64::R11, X64::R10, 8);
                    $asm->testRR(X64::R11, X64::R11);
                    $asm->je($skipError);
                    $this->emitThrowBuiltinError('Cannot pass constructor arguments to a class without a constructor');
                    $asm->label($skipError);
                    $this->freeTemps(1);
                } else {
                    foreach ($node->args as $arg) {
                        if ($arg instanceof Node\Arg) $this->compileExpr($arg->value);
                    }
                    $this->emitThrowBuiltinError('Cannot pass constructor arguments to a class without a constructor');
                }
            }
            $asm->jmp($ctorDone);
            $asm->label($ctorNext);
        }
        $asm->label($ctorDone);

        $asm->movRFromBp(X64::RAX, $objSlot);
        $this->freeTemps(2);
    }

    /**
     * `new static(args)` inside a static method: the runtime class id comes
     * from the __aot_lsb_class slot set by emitStaticCall (no $this available).
     */
    private function compileNewStaticLsb(Expr\New_ $node): void
    {
        $asm = $this->asm;
        $cls = $this->currentClass;
        $info = $this->classes[$cls] ?? ['props' => [], 'propIndex' => [],
            'propDefaults' => [], 'methods' => []];
        $tmp = $this->allocTemps(3);
        [$objSlot, $valSlot, $clsSlot] = $tmp;

        // rcxClass = tagged class id from the LSB slot.
        $asm->leaRip(X64::R10, '__aot_lsb_class');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->movToBp($clsSlot, X64::RAX);

        // Property count of the LSB class: __aot_class_props[id].
        $asm->movRFromBp(X64::R11, $clsSlot);
        $asm->sarImm(X64::R11, 1);                    // raw id
        $asm->leaRip(X64::R10, '__aot_class_props');
        $asm->movRScaled0(X64::RCX, X64::R10, X64::R11, 8);
        $asm->shlImm(X64::RCX, 1);
        $asm->orImm(X64::RCX, 1);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_object_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($objSlot, X64::RAX);
        $this->emitTempAdoptRax();

        // Copy LSB class id into the new object.
        $asm->movRFromBp(X64::R11, $clsSlot);
        $asm->movRFromBp(X64::R10, $objSlot);
        $asm->movMem32FromR(X64::R10, Value::OBJECT_CLASS_ID_OFFSET, X64::R11);

        // Initialize defaults for the actual late-static-bound class.
        $asm->movRFromBp(X64::R11, $clsSlot); // late-static-bound class id
        $defaultDone = $this->scope->label('lsbdefaults');
        foreach ($this->classes as $defaultClassName => $defaultInfo) {
            $defaultNext = $this->scope->label('lsbnext');
            $defaultClassId = $defaultInfo['classId'] ?? null;
            if ($defaultClassId === null) continue;
            $asm->cmpImm(X64::R11, $defaultClassId);
            $asm->jne($defaultNext);
            $oldClassCtx = $this->currentClass;
            $oldFnCtx = $this->currentFunctionName;
            $oldMethodCtx = $this->currentMethodName;
            $oldTraitCtx = $this->currentTraitName;
            $this->currentClass = $defaultClassName;
            $this->currentFunctionName = '';
            $this->currentMethodName = '';
            $this->currentTraitName = null;
            // Match ordinary object construction: readonly slots start
            // UNDEF, then declared defaults initialize their slots.
            foreach ($defaultInfo['readonlyProps'] ?? [] as $readonlyName => $_) {
                if (!isset($defaultInfo['propIndex'][$readonlyName])) continue;
                $readonlyOff = Value::OBJECT_PROPERTIES_OFFSET + $defaultInfo['propIndex'][$readonlyName] * 8;
                $asm->movRFromBp(X64::R10, $objSlot);
                $asm->movImm(X64::R11, Value::UNDEF_);
                $asm->movMem32FromR(X64::R10, $readonlyOff, X64::R11);
            }
            foreach ($defaultInfo['propDefaults'] ?? [] as $pname => $defaultExpr) {
                if (!isset($defaultInfo['propIndex'][$pname])) continue;
                $off = Value::OBJECT_PROPERTIES_OFFSET + $defaultInfo['propIndex'][$pname] * 8;
                $this->compileExpr($defaultExpr);
                $this->emitShareRax();
                $asm->movToBp($valSlot, X64::RAX);
                $asm->movRFromBp(X64::R10, $objSlot);
                $asm->movRFromBp(X64::R11, $valSlot);
                $asm->movMem32FromR(X64::R10, $off, X64::R11);
            }
            $this->currentClass = $oldClassCtx;
            $this->currentFunctionName = $oldFnCtx;
            $this->currentMethodName = $oldMethodCtx;
            $this->currentTraitName = $oldTraitCtx;
            $asm->jmp($defaultDone);
            $asm->label($defaultNext);
        }
        $asm->label($defaultDone);

        // Select the constructor metadata from the actual late-static-bound class.
        $ctorDone = $this->scope->label('lsb_ctor_done');
        $asm->movRFromBp(X64::R11, $clsSlot);
        foreach ($this->classes as $ctorClassName => $ctorClassInfo) {
            $ctorClassId = $ctorClassInfo['classId'] ?? null;
            if ($ctorClassId === null) continue;
            $ctorNext = $this->scope->label('lsb_ctor_next');
            $asm->cmpImm(X64::R11, $ctorClassId);
            $asm->jne($ctorNext);
            $ctor = $ctorClassInfo['methods']['__construct'] ?? null;
            if ($ctor !== null && isset($this->methodSlots['__construct'])) {
                $ctorParams = $ctor['params'] ?? [];
                $variadic = !empty($ctor['variadic']);
                if ($this->hasSpreadArgs($node->args)) {
                    // Unpacked arrays preserve TYPE_REF entries; rt_box_arg in the
                    // constructor prologue reuses them for by-reference params.
                    $targetSlot = $this->allocTemps(1)[0];
                    $fix = [];
                    $fixBase = 0;
                    $arrSlot = $this->buildArgsArray(
                        $node->args, $this->paramByRefFlags($ctorParams), null, $fix, $fixBase
                    );
                    $asm->movRFromBp(X64::RAX, $clsSlot);
                    $asm->movImm(X64::R10, $this->methodSlots['__construct']);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movToBp($targetSlot, X64::RAX);
                    $meta = count($ctorParams) | ($variadic ? (1 << 20) : 0);
                    $this->emitApplyMeth($targetSlot, $arrSlot, $objSlot, $meta);
                    if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
                    $this->freeTemps(1);
                    $this->freeTemps(1);
                } else {
                    try {
                        $frame = $this->emitCallArgs($node->args, [X64::RDX, X64::R8, X64::R9],
                            count($ctorParams), $this->paramNames($ctorParams), $variadic,
                            $this->paramByRefFlags($ctorParams));
                    } catch (\RuntimeException $e) {
                        // See the instance-method path above: validate named
                        // arguments against the actual late-bound constructor.
                        $this->emitThrowBuiltinError($e->getMessage());
                        $asm->jmp($ctorDone);
                        $asm->label($ctorNext);
                        continue;
                    }
                    $fix = $this->pendingRefFixups;
                    $fixBase = $this->pendingRefTempBase;
                    $asm->movRFromBp(X64::RAX, $clsSlot);
                    $asm->movImm(X64::R10, $this->methodSlots['__construct']);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movRR(X64::R11, X64::RAX);
                    $asm->movRFromBp(X64::RCX, $objSlot);
                    $asm->callReg(X64::R11);
                    $asm->addImm(X64::RSP, $frame);
                    if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
                }
            } elseif (!empty($node->args)) {
                // An unpack may be empty; only a non-empty expansion is an error.
                // Keep static-method late binding consistent with the instance path.
                if ($this->hasSpreadArgs($node->args)) {
                    $arrSlot = $this->buildArgsArray($node->args);
                    $skipError = $this->scope->label('lsb_no_ctor_empty_args');
                    $asm->movRFromBp(X64::R10, $arrSlot);
                    $asm->movRFromMem32(X64::R11, X64::R10, 8);
                    $asm->testRR(X64::R11, X64::R11);
                    $asm->je($skipError);
                    $this->emitThrowBuiltinError('Cannot pass constructor arguments to a class without a constructor');
                    $asm->label($skipError);
                    $this->freeTemps(1);
                } else {
                    foreach ($node->args as $arg) {
                        if ($arg instanceof Node\Arg) $this->compileExpr($arg->value);
                    }
                    $this->emitThrowBuiltinError('Cannot pass constructor arguments to a class without a constructor');
                }
            }
            $asm->jmp($ctorDone);
            $asm->label($ctorNext);
        }
        $asm->label($ctorDone);

        $asm->movRFromBp(X64::RAX, $objSlot);
        $this->freeTemps(3);
    }

    /** clone $obj: shallow-copy the object and dispatch __clone() if defined. */
    private function compileClone(Expr\Clone_ $node): void
    {
        $asm = $this->asm;
        $tmp = $this->allocTemps(2);
        [$srcSlot, $newSlot] = $tmp;
        $this->compileExpr($node->expr);
        $asm->movToBp($srcSlot, X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_clone_object');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($newSlot, X64::RAX);
        $this->emitTempAdoptRax();
        if (isset($this->methodSlots['__clone'])) {
            $skip = $this->scope->label('clone_noclone');
            $asm->movRFromBp(X64::R10, $newSlot);
            $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
            $asm->movImm(X64::R10, $this->methodSlots['__clone']);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_dispatch');
            $asm->addImm(X64::RSP, 32);
            $asm->leaRip(X64::R11, 'rt_method_missing');
            $asm->cmpRR(X64::RAX, X64::R11);
            $asm->je($skip);
            $asm->movRFromBp(X64::RCX, $newSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->callReg(X64::RAX);
            $asm->addImm(X64::RSP, 32);
            $asm->label($skip);
        }
        $asm->movRFromBp(X64::RAX, $newSlot);
        $this->freeTemps(2);
    }

    /** Resolve self/static/parent references in a class-name node. */
    private function resolveClassName(Node\Name $name): ?string
    {
        $n = $name->toString();
        // Avoid allocating a lowercased copy for ordinary class names.
        if (strcasecmp($n, 'self') === 0 || strcasecmp($n, 'static') === 0) {
            if ($this->constEvalClass !== null) return $this->constEvalClass;
            return $this->currentClass;
        }
        if (strcasecmp($n, 'parent') === 0) {
            $owner = $this->constEvalClass ?? $this->currentClass;
            if ($owner !== null && isset($this->classes[$owner]['ancestors'][1])) {
                return $this->classes[$owner]['ancestors'][1];
            }
            if ($owner !== null && isset($this->rawClasses[$owner]['parent'])) {
                return $this->rawClasses[$owner]['parent'];
            }
            return null;
        }
        return $n;
    }

    /** Resolved global label for a static property, or null if unknown. */
    private function staticPropLabel(Expr\StaticPropertyFetch $node): ?string
    {
        if (!($node->class instanceof Node\Name) || !($node->name instanceof Node\Identifier)) {
            return null;
        }
        $cls = $this->resolveClassName($node->class);
        if ($cls === null || !isset($this->classes[$cls]['staticProps'])) return null;
        $pname = $node->name->toString();
        return $this->classes[$cls]['staticProps'][$pname]['label'] ?? null;
    }

    /**
     * Emit code loading the address of a static property slot into $destReg.
     *
     * Explicit `Class::$prop` is a direct leaRip. `static::$prop` is resolved
     * through late static binding: the runtime LSB class id comes from $this
     * (instance method) or __aot_lsb_class (static method), and subclasses
     * that redeclare the property select their own slot. Subclasses that
     * inherit it keep the declaring class slot. Resolves in RAX before
     * writing $destReg; may clobber RAX, R10 and $destReg.
     */
    private function emitStaticPropAddress(Expr\StaticPropertyFetch $node, int $destReg): void
    {
        $asm = $this->asm;
        $label = $this->staticPropLabel($node);
        if ($label === null) return;
        if (!($node->class instanceof Node\Name)
            || strtolower($node->class->toString()) !== 'static') {
            $asm->leaRip($destReg, $label);
            return;
        }
        $declaringClass = $this->resolveClassName($node->class);
        if ($declaringClass === null || !isset($this->classes[$declaringClass])) {
            $asm->leaRip($destReg, $label);
            return;
        }
        $propName = $node->name->toString();
        $candidates = [];
        foreach ($this->classes as $cname => $info) {
            if ($cname === $declaringClass) continue;
            if (!in_array($declaringClass, $info['ancestors'] ?? [], true)) continue;
            $meta = $info['staticProps'][$propName] ?? null;
            if ($meta === null) continue;
            $childLabel = $meta['label'] ?? null;
            if ($childLabel === null || $childLabel === $label) continue;
            $cid = ($this->classIds[$cname] ?? 0) >> 1;
            if ($cid <= 0) continue;
            $candidates[$cid] = $childLabel;
        }
        if (empty($candidates)) {
            $asm->leaRip($destReg, $label);
            return;
        }
        $this->emitLoadLsbClass($declaringClass);
        $done = $this->scope->label('lsb_sp_done');
        $idx = 0;
        foreach ($candidates as $cid => $childLabel) {
            $next = $this->scope->label('lsb_sp_next_' . $idx);
            $idx++;
            $asm->cmpImm(X64::RAX, Value::encodeInt($cid));
            $asm->jne($next);
            $asm->leaRip($destReg, $childLabel);
            $asm->jmp($done);
            $asm->label($next);
        }
        $asm->leaRip($destReg, $label);
        $asm->label($done);
    }

    private function compileStaticPropertyFetch(Expr\StaticPropertyFetch $node): void
    {
        $asm = $this->asm;
        $label = $this->staticPropLabel($node);
        if ($label !== null && $node->class instanceof Node\Name && $node->name instanceof Node\Identifier) {
            $className = $this->resolveClassName($node->class);
            $propertyName = $node->name->toString();
            $meta = $className !== null ? ($this->classes[$className]['staticProps'][$propertyName] ?? null) : null;
            if ($meta !== null) {
                $accessError = $this->propertyAccessError([
                    'propVisibility' => [$propertyName => $meta['visibility'] ?? 'public'],
                    'propOwners' => [$propertyName => $meta['owner'] ?? $className],
                ], $propertyName, null);
                if ($accessError !== null) throw new \RuntimeException($accessError);
            }
        }
        if ($label === null) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $this->emitStaticPropAddress($node, X64::R10);
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->call('rt_prop_read');
    }

    private function validateKnownStaticPropertyClassAssignment(Expr\StaticPropertyFetch $target, ?Node $valueExpr): void
    {
        if ($valueExpr === null || !($target->class instanceof Node\Name)
            || !($target->name instanceof Node\Identifier)) return;
        $className = $this->resolveClassName($target->class);
        if ($className === null || !isset($this->classes[$className])) return;
        $propertyName = $target->name->toString();
        $expected = $this->classes[$className]['staticPropTypes'][$propertyName] ?? null;
        if (!is_string($expected) || $expected === '') return;
        $actual = $this->inferClass($valueExpr);
        if ($actual === null || $actual === $expected) return;
        if (isset($this->classes[$actual])
            && in_array($expected, $this->classes[$actual]['ancestors'] ?? [], true)) return;
        if ($this->implementsInterface($actual, $expected)) return;
        throw new \RuntimeException(
            "Cannot assign " . $actual . " to static property " . $className . "::$" . $propertyName
            . " of type " . $expected
        );
    }

    private function compileStaticPropertyAssign(Expr\StaticPropertyFetch $target, ?Node $valueExpr, ?int $valueSlot = null, bool $share = true, bool $releaseOld = true): void
    {
        $asm = $this->asm;
        $label = $this->staticPropLabel($target);
        $this->validateKnownStaticPropertyClassAssignment($target, $valueExpr);
        if ($label !== null && $target->class instanceof Node\Name && $target->name instanceof Node\Identifier) {
            $className = $this->resolveClassName($target->class);
            $propertyName = $target->name->toString();
            $meta = $className !== null ? ($this->classes[$className]['staticProps'][$propertyName] ?? null) : null;
            if ($meta !== null) {
                $accessError = $this->propertyAccessError([
                    'propVisibility' => [$propertyName => $meta['visibility'] ?? 'public'],
                    'propOwners' => [$propertyName => $meta['owner'] ?? $className],
                ], $propertyName, null);
                if ($accessError !== null) throw new \RuntimeException($accessError);
            }
        }
        if ($label === null) {
            $this->unsupported($target);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        if ($valueSlot !== null) {
            $asm->movRFromBp(X64::RAX, $valueSlot);
        } elseif ($valueExpr !== null) {
            $this->compileExpr($valueExpr);
        } else {
            $asm->movImm(X64::RAX, Value::NULL_);
        }
        // Both transfer and shared writes treat self-assignment as a no-op.
        // Shared writes acquire the new owner before releasing the old cell so
        // a borrowed RHS from inside the old value stays alive.
        $done = $this->scope->label('static_prop_done');
        if ($share) $this->emitShareRax();
        $asm->subImm(X64::RSP, 48);
        $asm->movToRsp32(32, X64::RAX);
        $this->emitStaticPropAddress($target, X64::RCX);
        $asm->movRFromRsp32(X64::RDX, 32);
        if (!$share && $releaseOld) {
            $asm->movRFromMem0(X64::R11, X64::RCX);
            $asm->cmpRR(X64::R11, X64::RDX);
            $asm->je($done);
        }
        $asm->movImm(X64::R8, ($share || $releaseOld) ? 1 : 0);
        $asm->call('rt_prop_store');
        $asm->label($done);
        $asm->movRFromRsp32(X64::RAX, 32);
        $asm->addImm(X64::RSP, 48);
    }

    /** Return an access error for a statically known instance property. */
    private function propertyAccessError(array $info, string $propertyName, ?string $receiverClass): ?string
    {
        $visibility = $info['propVisibility'][$propertyName] ?? 'public';
        if ($visibility === 'public') return null;
        $owner = $info['propOwners'][$propertyName] ?? null;
        $caller = $this->currentClass;
        if ($caller === null || $owner === null) {
            return "Cannot access {$visibility} property " . ($owner ?? 'unknown') . "::$" . $propertyName;
        }
        if ($visibility === 'private') {
            return $caller === $owner
                ? null
                : "Cannot access private property {$owner}::$" . $propertyName;
        }
        $callerAncestors = $this->classes[$caller]['ancestors'] ?? [$caller];
        if (!in_array($owner, $callerAncestors, true)) {
            return "Cannot access protected property {$owner}::$" . $propertyName;
        }
        if ($receiverClass !== null) {
            $receiverAncestors = $this->classes[$receiverClass]['ancestors'] ?? [$receiverClass];
            if (!in_array($caller, $receiverAncestors, true)) {
                return "Cannot access protected property {$owner}::$" . $propertyName;
            }
        }
        return null;
    }

    private function compilePropertyFetch(Expr\PropertyFetch $node): void
    {
        $asm = $this->asm;
        $propName = $node->name instanceof Node\Identifier
            ? $node->name->toString()
            : $this->constStringOf($node->name);
        $cls = $this->inferClass($node->var);
        if ($cls === null || !isset($this->classes[$cls])) {
            // Runtime by-name dispatch fallback: resolve the property from the
            // object's runtime class id when static inference cannot determine
            // the receiver's class (e.g. an untyped parameter or array element).
            $tmp = $this->allocTemps(2);
            $this->compileExpr($node->var);
            $asm->movToBp($tmp[0], X64::RAX);          // object
            if ($propName !== null) {
                $this->emitLiteralStringSlot($tmp[1], $propName);
            } else {
                $this->compileExpr($node->name);
                $this->convertRaxToString($this->inferClass($node->name));
                $asm->movToBp($tmp[1], X64::RAX);
            }
            $asm->movRFromBp(X64::RCX, $tmp[0]);
            $asm->movRFromBp(X64::RDX, $tmp[1]);
            $asm->subImm(X64::RSP, 32);
            $asm->call('__aot_prop_get_dyn');
            $asm->addImm(X64::RSP, 32);
            $this->freeTemps(2);
            return;
        }
        if ($propName === null) {
            // When the receiver class is known, resolve dynamic names against
            // its declared properties at this call site so visibility is
            // checked using the current lexical class scope.
            $tmp = $this->allocTemps(2);
            $this->compileExpr($node->var);
            $asm->movToBp($tmp[0], X64::RAX);
            $this->compileExpr($node->name);
            $this->convertRaxToString($this->inferClass($node->name));
            $asm->movToBp($tmp[1], X64::RAX);
            if ($cls !== null && isset($this->classes[$cls])) {
                $info = $this->classes[$cls];
                $done = $this->scope->label('dyn_prop_read_done');
                $pi = 0;
                foreach (($info['propIndex'] ?? []) as $name => $slot) {
                    $next = $this->scope->label('dyn_prop_read_next');
                    $literal = $this->data->addCString($name, '__aot_dpr_' . ($this->anonCounter++) . '_' . $pi);
                    $asm->movRFromBp(X64::RCX, $tmp[1]);
                    $asm->leaRip(X64::RDX, $literal);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_str_eq_cstr');
                    $asm->addImm(X64::RSP, 32);
                    $asm->testRR(X64::RAX, X64::RAX);
                    $asm->je($next);
                    if ($this->propertyAccessError($info, $name, $cls) !== null) {
                        if ($this->hasMethod($cls, '__get')) {
                            $this->emitCallOnObjSlots('__get', $tmp[0], [$tmp[1]]);
                        } else {
                            $this->emitThrowMessage($this->propertyAccessError($info, $name, $cls));
                        }
                    } else {
                        $asm->movRFromBp(X64::R10, $tmp[0]);
                        $asm->movRFromMem32(X64::RCX, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8);
                        $asm->call('rt_prop_read');
                    }
                    $asm->jmp($done);
                    $asm->label($next);
                    $pi++;
                }
                // A name not matching a declared property retains the normal
                // runtime __get / missing-property behavior.
                $asm->movRFromBp(X64::RCX, $tmp[0]);
                $asm->movRFromBp(X64::RDX, $tmp[1]);
                $asm->subImm(X64::RSP, 32);
                $asm->call('__aot_prop_get_dyn');
                $asm->addImm(X64::RSP, 32);
                $asm->label($done);
            } else {
                $asm->movRFromBp(X64::RCX, $tmp[0]);
                $asm->movRFromBp(X64::RDX, $tmp[1]);
                $asm->subImm(X64::RSP, 32);
                $asm->call('__aot_prop_get_dyn');
                $asm->addImm(X64::RSP, 32);
            }
            $this->freeTemps(2);
            return;
        }
        $info = $this->classes[$cls];
        if (isset($info['propIndex'][$propName])) {
            $accessError = $this->propertyAccessError($info, $propName, $cls);
            if ($accessError !== null) {
                if ($this->hasMethod($cls, '__get')) {
                    $tmp = $this->allocTemps(2);
                    $this->compileExpr($node->var);
                    $asm->movToBp($tmp[0], X64::RAX);
                    $this->emitLiteralStringSlot($tmp[1], $propName);
                    $this->emitCallOnObjSlots('__get', $tmp[0], [$tmp[1]]);
                    $this->freeTemps(2);
                    return;
                }
                throw new \RuntimeException($accessError);
            }
            $hookGet = $info['hooks'][$propName]['get'] ?? null;
            if ($hookGet !== null && $this->hookBackingProp !== $propName) {
                $tmp = $this->allocTemps(1);
                $this->compileExpr($node->var);
                $asm->movToBp($tmp[0], X64::RAX);
                $this->emitCallOnObjSlots($hookGet, $tmp[0], []);
                $this->freeTemps(1);
                return;
            }
            $off = Value::OBJECT_PROPERTIES_OFFSET + $info['propIndex'][$propName] * 8;
            $this->compileExpr($node->var);            // RAX = object ptr
            $asm->movRFromMem32(X64::RCX, X64::RAX, $off);
            $asm->call('rt_prop_read');
            return;
        }
        if ($this->hasMethod($cls, '__get')) {
            $tmp = $this->allocTemps(2);
            $this->compileExpr($node->var);
            $asm->movToBp($tmp[0], X64::RAX);
            $this->emitLiteralStringSlot($tmp[1], $propName);
            $this->emitCallOnObjSlots('__get', $tmp[0], [$tmp[1]]);
            $this->freeTemps(2);
            return;
        }
        // Unknown property on a known class: PHP yields null (plus a notice
        // this runtime does not emit). Route through the by-name dispatcher
        // instead of dropping the node.
        $tmp = $this->allocTemps(2);
        $this->compileExpr($node->var);
        $asm->movToBp($tmp[0], X64::RAX);
        $this->emitLiteralStringSlot($tmp[1], $propName);
        $asm->movRFromBp(X64::RCX, $tmp[0]);
        $asm->movRFromBp(X64::RDX, $tmp[1]);
        $asm->subImm(X64::RSP, 32);
        $asm->call('__aot_prop_get_dyn');
        $asm->addImm(X64::RSP, 32);
        $this->freeTemps(2);
    }

    /**
     * Catch statically provable class-property type violations. Unknown and
     * nullable values remain runtime concerns; this rejects only assignments
     * whose known RHS class cannot satisfy the declared property class.
     */
    private function validateKnownPropertyClassAssignment(string $className, string $propertyName, ?Node $valueExpr): void
    {
        if ($valueExpr === null || !isset($this->classes[$className])) return;
        $expected = $this->classes[$className]['propTypes'][$propertyName] ?? null;
        if (!is_string($expected) || $expected === '') return;
        $actual = $this->inferClass($valueExpr);
        if ($actual === null || $actual === $expected) return;
        if (isset($this->classes[$actual])
            && in_array($expected, $this->classes[$actual]['ancestors'] ?? [], true)) return;
        if ($this->implementsInterface($actual, $expected)) return;
        throw new \RuntimeException(
            "Cannot assign " . $actual . " to property " . $className . "::$" . $propertyName
            . " of type " . $expected
        );
    }

    /** Store an owned value through a declared property slot (ref-box aware). */
    private function emitPropertySlotStore(int $objSlot, int $off, int $valSlot, bool $share, bool $releaseOld): void
    {
        $asm = $this->asm;
        $done = $this->scope->label('prop_slot_store_done');
        $asm->subImm(X64::RSP, 48);
        $asm->movToRsp32(32, X64::RAX);
        $asm->movRFromBp(X64::RCX, $objSlot);
        $asm->lea(X64::RCX, X64::RCX, $off);
        $asm->movRFromBp(X64::RDX, $valSlot);
        if (!$share && $releaseOld) {
            $asm->movRFromMem0(X64::R11, X64::RCX);
            $asm->cmpRR(X64::R11, X64::RDX);
            $asm->je($done);
        }
        $asm->movImm(X64::R8, ($share || $releaseOld) ? 1 : 0);
        $asm->call('rt_prop_store');
        $asm->label($done);
        $asm->movRFromRsp32(X64::RAX, 32);
        $asm->addImm(X64::RSP, 48);
    }

    private function compilePropertyAssign(Expr\PropertyFetch $target, ?Node $valueExpr, ?int $valueSlot = null, bool $share = true, bool $releaseOld = true): void
    {
        $asm = $this->asm;
        $propName = $target->name instanceof Node\Identifier
            ? $target->name->toString()
            : $this->constStringOf($target->name);
        $cls = $this->inferClass($target->var);
        if ($propName !== null && $cls !== null && isset($this->classes[$cls])) {
            $info = $this->classes[$cls];
            if (isset($info['propIndex'][$propName])) {
                $accessError = $this->propertyAccessError($info, $propName, $cls);
                if ($accessError !== null) {
                    if ($this->hasMethod($cls, '__set')) {
                        $tmp = $this->allocTemps(2);
                        $this->compileExpr($target->var);
                        $asm->movToBp($tmp[0], X64::RAX);
                        if ($valueSlot !== null) $asm->movRFromBp(X64::RAX, $valueSlot);
                        elseif ($valueExpr !== null) $this->compileExpr($valueExpr);
                        else $asm->movImm(X64::RAX, Value::NULL_);
                        $asm->movToBp($tmp[1], X64::RAX);
                        if ($share) $this->emitShareSlot($tmp[1]);
                        $nameSlot = $this->allocTemps(1)[0];
                        $this->emitLiteralStringSlot($nameSlot, $propName);
                        $this->emitCallOnObjSlots('__set', $tmp[0], [$nameSlot, $tmp[1]]);
                        $asm->movRFromBp(X64::RAX, $tmp[1]);
                        $this->freeTemps(1);
                        $this->freeTemps(2);
                        return;
                    }
                    throw new \RuntimeException($accessError);
                }
            }
            $this->validateKnownPropertyClassAssignment($cls, $propName, $valueExpr);
        }
        // Runtime by-name dispatch handles unknown receiver classes, dynamic
        // names and properties absent from the statically inferred class.
        $dynamic = $propName === null || $cls === null || !isset($this->classes[$cls]);
        if (!$dynamic && !isset($this->classes[$cls]['propIndex'][$propName])
            && !$this->hasMethod($cls, '__set')) {
            $dynamic = true;
        }
        $readonlyKnown = !$dynamic && isset($this->classes[$cls]['readonlyProps'][$propName]);
        $tmp = $this->allocTemps(3);   // [obj, value, property-name string]
        [$objSlot, $valSlot, $nameSlot] = $tmp;

        $this->compileExpr($target->var);
        $asm->movToBp($objSlot, X64::RAX);
        if ($valueSlot !== null) $asm->movRFromBp(X64::RAX, $valueSlot);
        elseif ($valueExpr !== null) $this->compileExpr($valueExpr);
        else $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movToBp($valSlot, X64::RAX);
        // The property slot becomes an owner of a heap value unless
        // the value already belongs to this write (ownership transfer).
        if ($share && !$readonlyKnown) $this->emitShareSlot($valSlot);

        if ($dynamic) {
            if ($propName !== null) {
                $this->emitLiteralStringSlot($nameSlot, $propName);
            } else {
                $this->compileExpr($target->name);
                $this->convertRaxToString($this->inferClass($target->name));
                $asm->movToBp($nameSlot, X64::RAX);
            }
            $asm->movRFromBp(X64::RCX, $objSlot);
            $asm->movRFromBp(X64::RDX, $nameSlot);
            // For a known receiver class, resolve a dynamic name at the
            // caller site. The runtime helper has no lexical scope and must
            // not write a declared private/protected property directly.
            if ($propName === null && $cls !== null && isset($this->classes[$cls])) {
                $done = $this->scope->label('dyn_prop_write_done');
                $pi = 0;
                foreach (($this->classes[$cls]['propIndex'] ?? []) as $name => $slot) {
                    $next = $this->scope->label('dyn_prop_write_next');
                    $literal = $this->data->addCString($name, '__aot_dpw_' . ($this->anonCounter++) . '_' . $pi);
                    $asm->movRFromBp(X64::RCX, $nameSlot);
                    $asm->leaRip(X64::RDX, $literal);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_str_eq_cstr');
                    $asm->addImm(X64::RSP, 32);
                    $asm->testRR(X64::RAX, X64::RAX);
                    $asm->je($next);
                    $accessError = $this->propertyAccessError($this->classes[$cls], $name, $cls);
                    if ($accessError !== null) {
                        if ($this->hasMethod($cls, '__set')) {
                            $this->emitCallOnObjSlots('__set', $objSlot, [$nameSlot, $valSlot]);
                        } else {
                            $this->emitThrowMessage($accessError);
                        }
                    } else {
                        $off = Value::OBJECT_PROPERTIES_OFFSET + $slot * 8;
                        if (!empty($this->classes[$cls]['readonlyProps'][$name])) {
                            $readonlyError = $this->scope->label('dyn_prop_readonly_error');
                            $asm->movRFromBp(X64::R10, $objSlot);
                            $asm->movRFromMem32(X64::R11, X64::R10, $off);
                            $asm->cmpImm(X64::R11, Value::UNDEF_);
                            $asm->jne($readonlyError);
                            $asm->movRFromBp(X64::R11, $valSlot);
                            $asm->movMem32FromR(X64::R10, $off, X64::R11);
                            $asm->jmp($done);
                            $asm->label($readonlyError);
                            // This path owns exactly one incoming RHS owner:
                            // a retained copy for ordinary writes or the transferred
                            // result for compound/COW writes. Drop it before throwing.
                            $asm->movRFromBp(X64::RCX, $valSlot);
                            $asm->subImm(X64::RSP, 32);
                            $asm->call('rt_release');
                            $asm->addImm(X64::RSP, 32);
                            $this->emitThrowMessage("Cannot modify readonly property {$cls}::\${$name}");
                        } else {
                            $this->emitPropertySlotStore($objSlot, $off, $valSlot, $share, $releaseOld);
                        }
                    }
                    $asm->jmp($done);
                    $asm->label($next);
                    $pi++;
                }
                // Missing/dynamic properties still use the runtime magic path.
                $asm->movRFromBp(X64::RCX, $objSlot);
                $asm->movRFromBp(X64::RDX, $nameSlot);
                $asm->movRFromBp(X64::R8, $valSlot);
                $asm->movImm(X64::R9, $share ? 1 : 0);
                $asm->subImm(X64::RSP, 32);
                $asm->call('__aot_prop_set_dyn');
                $asm->addImm(X64::RSP, 32);
                $asm->label($done);
                $asm->movRFromBp(X64::RAX, $valSlot);
                $this->freeTemps(3);
                return;
            }
            $asm->movRFromBp(X64::R8, $valSlot);
            $asm->movImm(X64::R9, $share ? 1 : 0); // Whether the RHS acquired a separate owner.
            $asm->subImm(X64::RSP, 32);
            $asm->call('__aot_prop_set_dyn');
            $asm->addImm(X64::RSP, 32);
            $this->freeTemps(3);
            return;
        }
        $info = $this->classes[$cls];
        if (isset($info['propIndex'][$propName])) {
            $off = Value::OBJECT_PROPERTIES_OFFSET + $info['propIndex'][$propName] * 8;
            $hookSet = $info['hooks'][$propName]['set'] ?? null;
            if ($hookSet !== null && $this->hookBackingProp !== $propName) {
                $this->emitCallOnObjSlots($hookSet, $objSlot, [$valSlot]);
                $asm->movRFromBp(X64::RAX, $valSlot);
                $this->freeTemps(3);
                return;
            }
            if (!empty($info['readonlyProps'][$propName])) {
                $err = $this->scope->label('ro_prop_err');
                $done = $this->scope->label('ro_prop_done');
                $asm->movRFromBp(X64::R10, $objSlot);
                $asm->movRFromMem32(X64::R11, X64::R10, $off);
                $asm->cmpImm(X64::R11, Value::UNDEF_);
                $asm->jne($err);
                if ($share) $this->emitShareSlot($valSlot);
                $asm->movRFromBp(X64::R10, $objSlot);
                $asm->movRFromBp(X64::R11, $valSlot);
                $asm->movMem32FromR(X64::R10, $off, X64::R11);
                $asm->jmp($done);
                $asm->label($err);
                $this->emitThrowMessage("Cannot modify readonly property {$cls}::\${$propName}");
                $asm->label($done);
            } else {
                $this->emitPropertySlotStore($objSlot, $off, $valSlot, $share, $releaseOld);
            }
            $asm->movRFromBp(X64::RAX, $valSlot);
            $this->freeTemps(3);
            return;
        }
        if ($this->hasMethod($cls, '__set')) {
            $this->emitLiteralStringSlot($nameSlot, $propName);
            $this->emitCallOnObjSlots('__set', $objSlot, [$nameSlot, $valSlot]);
            $asm->movRFromBp(X64::RAX, $valSlot);
            $this->freeTemps(3);
            return;
        }
        $this->unsupported($target);
        $asm->movImm(X64::RAX, Value::NULL_);
        $this->freeTemps(3);
    }

    private function compileMethodCall(Expr\MethodCall $node, bool $wantRef = false): void
    {
        $asm = $this->asm;
        if ($this->isFirstClassCallable($node->args)) {
            $this->compileFirstClassCallable($node);
            return;
        }
        if (!($node->name instanceof Node\Identifier)) {
            $dynName = $this->constStringOf($node->name);
            if ($dynName === null || $dynName === '') {
                $this->compileDynamicMethodCall($node, $wantRef);
                return;
            }
            $node = new Expr\MethodCall($node->var, new Node\Identifier($dynName), $node->args);
        }
        $mname = strtolower($node->name->toString());
        $cls = $this->inferClass($node->var);
        if ($cls !== null && isset($this->classes[$cls])
            && !isset($this->classes[$cls]['methods'][$mname])
            && isset($this->classes[$cls]['methods']['__call'])) {
            $tmp = $this->allocTemps(2);   // [object, method-name string]
            $this->compileExpr($node->var);
            $asm->movToBp($tmp[0], X64::RAX);
            $this->emitLiteralStringSlot($tmp[1], $node->name->toString());
            $arrSlot = $this->buildArgsArray($node->args);
            $this->emitCallOnObjSlots('__call', $tmp[0], [$tmp[1], $arrSlot]);
            if ($wantRef) {
                // __call results are already normalized+adopted values; a
                // requested reference gets a private box around that value.
                $asm->movRR(X64::RCX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_box_arg');
                $asm->addImm(X64::RSP, 32);
                $this->emitTempAdoptRax();
            }
            $this->freeTemps(1);           // args array temp
            $this->freeTemps(2);
            return;
        }
        if (!isset($this->methodSlots[$mname])) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            if ($wantRef) {
                $this->emitCallResultPrepare(true);
                $this->emitTempAdoptRax();
            }
            return;
        }
        $slot = $this->allocTemps(1)[0];
        $this->compileExpr($node->var);            // RAX = object ptr
        $asm->movToBp($slot, X64::RAX);
        if (!$this->emitMethodCallOnSlot($mname, $node->args, $slot, $cls, $wantRef)) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            if ($wantRef) {
                $this->emitCallResultPrepare(true);
                $this->emitTempAdoptRax();
            }
        }
        $this->freeTemps(1);
    }

    /**
     * Compile `$obj->$name(args)` when the method name is only known at
     * runtime. Arguments are evaluated once into temp slots; the dynamic name
     * is compared against compiled method names, its slot id is dispatched
     * through the per-class vtable, and the selected method is invoked through
     * the shared runtime dispatch path. Up to three positional arguments are
     * supported (matching the register argument ABI); other forms degrade to
     * NULL like the previous unsupported path.
     */
    private function compileDynamicMethodCall(Expr\MethodCall $node, bool $wantRef = false): void
    {
        $asm = $this->asm;
        $fast = true;
        $argCount = 0;
        foreach ($node->args as $arg) {
            if (!($arg instanceof Node\Arg) || $arg->unpack || $arg->name !== null) {
                $fast = false;
                break;
            }
            $argCount++;
            if ($argCount > 3) { $fast = false; break; }
        }
        if (!$fast) {
            $this->compileDynamicMethodCallApply($node, $wantRef);
            return;
        }
        $cls = $this->inferClass($node->var);
        $candidates = [];
        if ($cls !== null && isset($this->classes[$cls])) {
            foreach ($this->classes[$cls]['methods'] as $mname => $_) {
                if (isset($this->methodSlots[$mname])) $candidates[] = $mname;
            }
        } else {
            $candidates = array_keys($this->methodSlots);
        }
        sort($candidates);
        if (empty($candidates)) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            if ($wantRef) { $this->emitCallResultPrepare(true); $this->emitTempAdoptRax(); }
            return;
        }
        $slots = $this->allocTemps(3 + $argCount);
        $objSlot = $slots[0];
        $nameSlot = $slots[1];
        $slotIdSlot = $slots[2];
        $argSlots = array_slice($slots, 3);
        $this->compileExpr($node->var);
        $asm->movToBp($objSlot, X64::RAX);
        $this->compileExpr($node->name);
        $asm->movToBp($nameSlot, X64::RAX);
        foreach ($node->args as $i => $arg) {
            if ($arg->value instanceof Expr\Variable && is_string($arg->value->name)
                && $arg->value->name !== 'this') {
                $vname = $arg->value->name;
                $this->emitBoxVar($vname);
                $this->emitLoadVarRawIntoRax($vname);
                $this->invalidateRefArgVariableFacts($vname);
            } else {
                $this->compileExpr($arg->value);
            }
            $asm->movToBp($argSlots[$i], X64::RAX);
        }
        $matched = $this->scope->label('dynm_matched');
        $notFound = $this->scope->label('dynm_notfound');
        $done = $this->scope->label('dynm_done');
        foreach ($candidates as $mname) {
            $next = $this->scope->label('dynm_next');
            $literal = $this->data->addCString(
                $mname, '__aot_dynm_' . ($this->anonCounter++)
            );
            $asm->movRFromBp(X64::RCX, $nameSlot);
            $asm->leaRip(X64::RDX, $literal);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_str_eq_cstr');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je($next);
            $asm->movImm(X64::R10, $this->methodSlots[$mname]);
            $asm->movToBp($slotIdSlot, X64::R10);
            $asm->jmp($matched);
            $asm->label($next);
        }
        $asm->label($notFound);
        $asm->movImm(X64::RAX, Value::NULL_);
        if ($wantRef) {
            $this->emitCallResultPrepare(true);
            $this->emitTempAdoptRax();
        }
        $asm->jmp($done);
        $asm->label($matched);
        $asm->movRFromBp(X64::R10, $slotIdSlot);
        $asm->movRFromBp(X64::R11, $objSlot);
        $asm->movRFromMem32(X64::RAX, X64::R11, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_dispatch');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::R11, X64::RAX);
        $asm->movRFromBp(X64::RCX, $objSlot);
        $asm->movImm(X64::RDX, Value::UNDEF_);
        $asm->movImm(X64::R8, Value::UNDEF_);
        $asm->movImm(X64::R9, Value::UNDEF_);
        $regs = [X64::RDX, X64::R8, X64::R9];
        foreach ($argSlots as $i => $slot) {
            $asm->movRFromBp($regs[$i], $slot);
        }
        $asm->subImm(X64::RSP, 32);
        $asm->callReg(X64::R11);
        $asm->addImm(X64::RSP, 32);
        $this->emitCallResultPrepare($wantRef);
        $this->emitTempAdoptRax();
        $asm->label($done);
        $this->freeTemps(3 + $argCount);
    }

    /** Dynamic method-name call with >3 args, unpacking or named arguments. */
    private function compileDynamicMethodCallApply(Expr\MethodCall $node, bool $wantRef): void
    {
        $asm = $this->asm;
        $cls = $this->inferClass($node->var);
        $candidates = [];
        if ($cls !== null && isset($this->classes[$cls])) {
            foreach ($this->classes[$cls]['methods'] as $mname => $_) {
                if (isset($this->methodSlots[$mname])) $candidates[] = $mname;
            }
        } else {
            $candidates = array_keys($this->methodSlots);
        }
        sort($candidates);
        if (empty($candidates)) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            if ($wantRef) { $this->emitCallResultPrepare(true); $this->emitTempAdoptRax(); }
            return;
        }
        $targetParams = 0;
        $variadic = false;
        $byRefUnion = [];
        foreach ($candidates as $mname) {
            if ($cls !== null && isset($this->classes[$cls]['methods'][$mname])) {
                $meta = $this->classes[$cls]['methods'][$mname];
                $targetParams = max($targetParams, count($meta['params'] ?? []));
                $variadic = $variadic || !empty($meta['variadic']);
                $this->mergeParamByRefFlags($byRefUnion, $meta['params'] ?? []);
            } else {
                foreach ($this->classes as $info) {
                    if (!isset($info['methods'][$mname])) continue;
                    $meta = $info['methods'][$mname];
                    $targetParams = max($targetParams, count($meta['params'] ?? []));
                    $variadic = $variadic || !empty($meta['variadic']);
                    $this->mergeParamByRefFlags($byRefUnion, $meta['params'] ?? []);
                }
            }
        }
        $slots = $this->allocTemps(4);
        [$objSlot, $nameSlot, $slotIdSlot, $targetSlot] = $slots;
        $this->compileExpr($node->var);
        $asm->movToBp($objSlot, X64::RAX);
        $this->compileExpr($node->name);
        $asm->movToBp($nameSlot, X64::RAX);
        $fix = [];
        $fixBase = 0;
        $arrSlot = $this->buildArgsArray($node->args, $byRefUnion, null, $fix, $fixBase);
        $matched = $this->scope->label('dynm_apply_matched');
        $notFound = $this->scope->label('dynm_apply_notfound');
        $done = $this->scope->label('dynm_apply_done');
        foreach ($candidates as $mname) {
            $next = $this->scope->label('dynm_apply_next');
            $literal = $this->data->addCString(
                $mname, '__aot_dynma_' . ($this->anonCounter++)
            );
            $asm->movRFromBp(X64::RCX, $nameSlot);
            $asm->leaRip(X64::RDX, $literal);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_str_eq_cstr');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je($next);
            $asm->movImm(X64::R10, $this->methodSlots[$mname]);
            $asm->movToBp($slotIdSlot, X64::R10);
            $asm->jmp($matched);
            $asm->label($next);
        }
        $asm->label($notFound);
        $asm->movImm(X64::RAX, Value::NULL_);
        if ($wantRef) { $this->emitCallResultPrepare(true); $this->emitTempAdoptRax(); }
        $asm->jmp($done);
        $asm->label($matched);
        $asm->movRFromBp(X64::R10, $slotIdSlot);
        $asm->movRFromBp(X64::R11, $objSlot);
        $asm->movRFromMem32(X64::RAX, X64::R11, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_dispatch');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($targetSlot, X64::RAX);
        $meta = $targetParams | ($variadic ? (1 << 20) : 0);
        $this->emitApplyMeth($targetSlot, $arrSlot, $objSlot, $meta);
        if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
        $this->emitCallResultPrepare($wantRef);
        $this->emitTempAdoptRax();
        $asm->label($done);
        $this->freeTemps(2);   // args array + dispatch target
        $this->freeTemps(3);   // obj/name/slotId
    }

    /** Return an access error for a statically known method call, if any. */
    private function methodAccessError(array $meta, ?string $receiverClass): ?string
    {
        $visibility = $meta['visibility'] ?? 'public';
        if ($visibility === 'public') return null;
        $owner = $meta['owner'] ?? null;
        $caller = $this->currentClass;
        $method = $meta['name'] ?? 'method';
        if ($caller === null || $owner === null) {
            return "Cannot access {$visibility} method {$owner}::{$method}()";
        }
        if ($visibility === 'private') {
            return $caller === $owner
                ? null
                : "Cannot access private method {$owner}::{$method}()";
        }
        $callerAncestors = $this->classes[$caller]['ancestors'] ?? [$caller];
        if (!in_array($owner, $callerAncestors, true)) {
            return "Cannot access protected method {$owner}::{$method}()";
        }
        if ($receiverClass !== null) {
            $receiverAncestors = $this->classes[$receiverClass]['ancestors'] ?? [$receiverClass];
            if (!in_array($caller, $receiverAncestors, true)) {
                return "Cannot access protected method {$owner}::{$method}()";
            }
        }
        return null;
    }

    /** Reject statically certain incompatible class-typed call arguments. */
    private function validateKnownTypedArguments(string $callable, array $params, array $args): void
    {
        $names = $this->paramNames($params);
        $positional = 0;
        foreach ($args as $arg) {
            if (!($arg instanceof Node\Arg)) continue;
            if ($arg->unpack) return;
            if ($arg->name !== null) {
                $index = array_search($arg->name->toString(), $names, true);
                if ($index === false) continue;
            } else {
                $index = $positional++;
            }
            $param = $params[$index] ?? null;
            $declared = $param instanceof Node\Param ? $param->type : null;
            if ($declared instanceof Node\NullableType) $declared = $declared->type;
            if (!($declared instanceof Node\Name)) continue;
            $expected = $declared->toString();
            if (!isset($this->classes[$expected])) continue;
            $actual = $this->inferClass($arg->value);
            if ($actual === null || $actual === $expected) continue;
            if (isset($this->classes[$actual])
                && in_array($expected, $this->classes[$actual]['ancestors'] ?? [], true)) continue;
            // A value typed as a non-final base class may hold an instance
            // of the expected subclass, so static metadata cannot reject it.
            if (isset($this->classes[$expected])
                && in_array($actual, $this->classes[$expected]['ancestors'] ?? [], true)) continue;
            if ($this->implementsInterface($actual, $expected)) continue;
            // An interface-typed value is also accepted by a concrete class
            // parameter when that class implements the inferred interface.
            if (isset($this->rawInterfaces[$actual])
                && $this->implementsInterface($expected, $actual)) continue;
            $message = "Argument " . ($index + 1) . " passed to " . $callable
                . " must be an instance of " . $expected . ", " . $actual . " given";
            if (getenv('AOT_DEBUG_TRACE')) {
                $message .= " [expected interfaces: "
                    . implode(', ', $this->classes[$expected]['interfaces'] ?? [])
                    . "; actual interface known: " . (isset($this->rawInterfaces[$actual]) ? 'yes' : 'no') . "]";
            }
            throw new \RuntimeException($message);
        }
    }

    /**
     * Call a method on an object already saved in $objSlot. Uses the runtime
     * class id and per-class vtable, so overrides and inherited methods are
     * dispatched virtually. Returns false if the method name is unknown.
     */
    private function emitMethodCallOnSlot(string $mname, array $args, int $objSlot, ?string $cls, bool $wantRef = false): bool
    {
        $asm = $this->asm;
        $mname = strtolower($mname);
        if (!isset($this->methodSlots[$mname])) return false;
        $meta = null;
        if ($cls !== null && isset($this->classes[$cls]['methods'][$mname])) {
            $meta = $this->classes[$cls]['methods'][$mname];
        }
        // A subclass override may change whether a method returns by
        // reference (PHP permits mixing `function m()` and `function &m()` in
        // an inheritance chain), so the dispatched result must be normalized
        // at runtime rather than trusted from the static receiver's metadata.
        $byRef = null;
        if ($meta !== null) {
            $accessError = $this->methodAccessError($meta, $cls);
            if ($accessError !== null) {
                $this->emitThrowMessage($accessError);
                return true;
            }
            $targetParams = count($meta['params']);
            $paramNames = $this->paramNames($meta['params']);
            if (!$this->hasSpreadArgs($args)) {
                $this->validateKnownTypedArguments(($meta['owner'] ?? $cls) . '::' . ($meta['name'] ?? $mname), $meta['params'], $args);
            }
            $variadic = !empty($meta['variadic']);
            $byRef = $this->paramByRefFlags($meta['params']);
        } else {
            // Receiver type unknown: infer the widest signature for this
            // method name so omitted trailing args still receive UNDEF.
            $targetParams = 0;
            $paramNames = null;
            $namedSignatureAmbiguous = false;
            foreach ($this->classes as $info) {
                if (isset($info['methods'][$mname])) {
                    $ps = $info['methods'][$mname]['params'];
                    $candidateNames = $this->paramNames($ps);
                    if ($paramNames === null) {
                        $paramNames = $candidateNames;
                    } elseif ($paramNames !== $candidateNames) {
                        // PHP resolves named arguments against the concrete
                        // runtime method, not an arbitrary implementation.
                        // An unknown receiver cannot safely use one class's
                        // parameter names as a universal signature.
                        $namedSignatureAmbiguous = true;
                    }
                    if (count($ps) > $targetParams) {
                        $targetParams = count($ps);
                    }
                }
            }
            foreach ($args as $arg) {
                if ($arg instanceof Node\Arg && $arg->name !== null) {
                    if ($namedSignatureAmbiguous) {
                        throw new \RuntimeException(
                            "Cannot resolve named arguments for dynamic method {$mname} with incompatible signatures"
                        );
                    }
                    break;
                }
            }
            // Unknown receiver: always pass a trailing sentinel so a variadic
            // override can scan the argument list safely.
            $variadic = true;
            // Only arguments whose position can be by-reference in some
            // compiled method of this name need a shared box. Boxing every
            // variable argument here also leaked the compiler's boxed-variable
            // state out of conditional branches where the call never ran.
            $byRef = $this->methodByRefUnion($mname);
        }
        if ($this->hasSpreadArgs($args)) {
            $targetSlot = $this->allocTemps(1)[0];
            // Dynamic dispatch reads the tagged class id from the object header.
            $asm->movRFromBp(X64::R10, $objSlot);
            $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
            $asm->movImm(X64::R10, $this->methodSlots[$mname]);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_dispatch');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($targetSlot, X64::RAX);
            $fix = [];
            $fixBase = 0;
            $arrSlot = $this->buildArgsArray($args, $byRef, null, $fix, $fixBase);
            $meta = $targetParams | ($variadic ? (1 << 20) : 0);
            $this->emitApplyMeth($targetSlot, $arrSlot, $objSlot, $meta);
            if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
            $this->freeTemps(2);
            $this->emitCallResultPrepare($wantRef);
            $this->emitTempAdoptRax();
            return true;
        }
        $frame = $this->emitCallArgs($args, [X64::RDX, X64::R8, X64::R9], $targetParams, $paramNames, $variadic, $byRef);
        $fix = $this->pendingRefFixups;
        $fixBase = $this->pendingRefTempBase;
        // Dynamic dispatch reads the tagged class id from the object header.
        $asm->movRFromBp(X64::R10, $objSlot);
        $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->movImm(X64::R10, $this->methodSlots[$mname]);
        $asm->call('rt_dispatch');
        $asm->movRR(X64::R11, X64::RAX);
        $asm->movRFromBp(X64::RCX, $objSlot);
        $asm->callReg(X64::R11);
        $asm->addImm(X64::RSP, $frame);
        if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
        $this->emitCallResultPrepare($wantRef);
        $this->emitTempAdoptRax();
        return true;
    }

    private function compileNullsafePropertyFetch(Expr\NullsafePropertyFetch $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $propName = $node->name instanceof Node\Identifier
            ? $node->name->toString()
            : $this->constStringOf($node->name);
        $cls = $this->inferClass($node->var);
        if ($propName === null || $cls === null || !isset($this->classes[$cls])) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $info = $this->classes[$cls];
        $hasProp = isset($info['propIndex'][$propName]);
        if (!$hasProp && !$this->hasMethod($cls, '__get')) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $tmp = $this->allocTemps(2);   // [obj, property-name string]
        $objSlot = $tmp[0];
        $end = $s->label('ns_prop_end');
        $this->compileExpr($node->var);
        $asm->movToBp($objSlot, X64::RAX);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je($end);                          // RAX stays NULL_
        if ($hasProp) {
            $hookGet = $info['hooks'][$propName]['get'] ?? null;
            if ($hookGet !== null && $this->hookBackingProp !== $propName) {
                $this->emitCallOnObjSlots($hookGet, $objSlot, []);
            } else {
                $off = Value::OBJECT_PROPERTIES_OFFSET + $info['propIndex'][$propName] * 8;
                $asm->movRFromBp(X64::R10, $objSlot);
                $asm->movRFromMem32(X64::RAX, X64::R10, $off);
            }
        } else {
            $this->emitLiteralStringSlot($tmp[1], $propName);
            $this->emitCallOnObjSlots('__get', $objSlot, [$tmp[1]]);
        }
        $asm->label($end);
        $this->freeTemps(2);
    }

    private function compileNullsafeMethodCall(Expr\NullsafeMethodCall $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        if (!($node->name instanceof Node\Identifier)) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $mname = strtolower($node->name->toString());
        $slot = $this->allocTemps(1)[0];
        $this->compileExpr($node->var);
        $asm->movToBp($slot, X64::RAX);
        $end = $s->label('ns_call_end');
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je($end);                          // RAX stays NULL_
        if (!$this->emitMethodCallOnSlot($mname, $node->args, $slot, $this->inferClass($node->var))) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
        }
        $asm->label($end);
        $this->freeTemps(1);
    }

    /** Load the current late-static-binding class id (tagged) into RAX. */
    private function emitLoadLsbClass(string $declaringClass): void
    {
        $asm = $this->asm;
        if ($this->scope->has('this')) {
            $this->compileExpr(new Expr\Variable('this'));
            $asm->movRFromMem32(X64::RAX, X64::RAX, Value::OBJECT_CLASS_ID_OFFSET);
            return;
        }
        $asm->leaRip(X64::R10, '__aot_lsb_class');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $have = $this->scope->label('lsb_have_class');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne($have);
        $asm->movImm(X64::RAX, $this->classes[$declaringClass]['classId'] ?? Value::encodeInt(0));
        $asm->label($have);
    }

    /** Save __aot_lsb_class and install the callee's LSB class; returns [oldSlot, newSlot]. */
    private function emitBeginStaticLsb(string $classRef, string $declaringClass, ?int $oldSlot = null, ?int $newSlot = null): array
    {
        $asm = $this->asm;
        if ($oldSlot === null) $oldSlot = $this->allocTemps(1)[0];
        if ($newSlot === null) $newSlot = $this->allocTemps(1)[0];
        $asm->leaRip(X64::R10, '__aot_lsb_class');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->movToBp($oldSlot, X64::RAX);
        $raw = strtolower($classRef);
        if ($raw === 'static') {
            $this->emitLoadLsbClass($declaringClass);
        } elseif ($raw === 'self' || $raw === 'parent') {
            $asm->movRFromBp(X64::RAX, $oldSlot);
            $have = $this->scope->label('lsb_inherit_have');
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne($have);
            $asm->movImm(X64::RAX, $this->classes[$declaringClass]['classId'] ?? Value::encodeInt(0));
            $asm->label($have);
        } else {
            $asm->movImm(X64::RAX, $this->classes[$declaringClass]['classId'] ?? Value::encodeInt(0));
        }
        $asm->movToBp($newSlot, X64::RAX);
        $asm->leaRip(X64::R10, '__aot_lsb_class');
        $asm->movMem0FromR(X64::R10, X64::RAX);
        return [$oldSlot, $newSlot];
    }

    /** Restore __aot_lsb_class after a static call without freeing temp slots. */
    private function emitRestoreStaticLsbOnly(int $oldSlot): void
    {
        $asm = $this->asm;
        $asm->leaRip(X64::R10, '__aot_lsb_class');
        $asm->movRFromBp(X64::R11, $oldSlot);
        $asm->movMem0FromR(X64::R10, X64::R11);
    }

    /** Restore __aot_lsb_class after a static call and release its temp slots. */
    private function emitEndStaticLsb(int $oldSlot): void
    {
        $this->emitRestoreStaticLsbOnly($oldSlot);
        $this->freeTemps(2);
    }

    private function compileStaticCall(Expr\StaticCall $node, bool $wantRef = false): void
    {
        $asm = $this->asm;
        if ($this->isFirstClassCallable($node->args)) {
            $this->compileFirstClassCallable($node);
            return;
        }
        // In-place relocation patch: keep Buffer::patchI32() O(1) per fixup
        // instead of reallocating the whole code buffer through substr_replace.
        if ($node->class instanceof Node\Name && $node->name instanceof Node\Identifier
            && strtolower(ltrim($node->class->toString(), '\\')) === 'aot\\backend\\buffer'
            && strtolower($node->name->toString()) === 'patchi32native') {
            $frame = $this->emitCallArgs($node->args, [X64::RCX, X64::RDX, X64::R8, X64::R9], null);
            $asm->call('rt_patch_i32');
            $asm->addImm(X64::RSP, $frame);
            if ($wantRef) { $this->emitCallResultPrepare(true); $this->emitTempAdoptRax(); }
            return;
        }
        if (!($node->class instanceof Node\Name) || !($node->name instanceof Node\Identifier)) {
            $clsExpr = $node->class;
            $nameExpr = $node->name;
            if (!($clsExpr instanceof Node\Name)) {
                $cs = $this->constStringOf($clsExpr);
                if ($cs === null || $cs === '') {
                    $this->unsupported($node);
                    $asm->movImm(X64::RAX, Value::NULL_);
                    if ($wantRef) { $this->emitCallResultPrepare(true); $this->emitTempAdoptRax(); }
                    return;
                }
                $clsExpr = new Node\Name(ltrim($cs, '\\'));
            }
            if (!($nameExpr instanceof Node\Identifier)) {
                $ns = $this->constStringOf($nameExpr);
                if ($ns === null || $ns === '') {
                    $this->unsupported($node);
                    $asm->movImm(X64::RAX, Value::NULL_);
                    if ($wantRef) { $this->emitCallResultPrepare(true); $this->emitTempAdoptRax(); }
                    return;
                }
                $nameExpr = new Node\Identifier($ns);
            }
            $node = new Expr\StaticCall($clsExpr, $nameExpr, $node->args);
        }
        $classRef = strtolower($node->class->toString());
        $cls = $node->class->toString();
        if (($cls === 'self' || $cls === 'static') && $this->currentClass !== null) {
            $cls = $this->currentClass;
        } elseif ($cls === 'parent' && $this->currentClass !== null) {
            $cls = $this->classes[$this->currentClass]['ancestors'][1] ?? 'parent';
        }
        $mname = strtolower($node->name->toString());
        if (isset($this->classes[$cls]) && !empty($this->classes[$cls]['enum'])) {
            if ($mname === 'cases') { $this->emitEnumCases($cls); return; }
            if (($mname === 'from' || $mname === 'tryfrom') && !empty($this->classes[$cls]['backed'])) {
                $this->emitEnumFrom($node, $cls, $mname === 'tryfrom');
                return;
            }
        }
        // Late static binding: static::m() inside an instance method dispatches
        // on the runtime class of $this (subclass overrides are honored).
        if ($classRef === 'static' && $this->currentClass !== null
            && $this->scope->has('this')
            && isset($this->classes[$this->currentClass]['methods'][$mname])
            && empty($this->classes[$this->currentClass]['methods'][$mname]['static'])) {
            $thisSlot = $this->scope->slot('this');
            if ($this->emitMethodCallOnSlot($mname, $node->args, $thisSlot, $this->currentClass, $wantRef)) {
                return;
            }
        }
        if (!isset($this->classes[$cls]['methods'][$mname])) {
            if (isset($this->classes[$cls]['methods']['__callstatic'])) {
                $strSlot = $this->allocTemps(1)[0];
                $this->emitLiteralStringSlot($strSlot, $node->name->toString());
                $arrSlot = $this->buildArgsArray($node->args);
                $asm->movRFromBp(X64::RCX, $strSlot);
                $asm->movRFromBp(X64::RDX, $arrSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call($this->classes[$cls]['methods']['__callstatic']['label']);
                $asm->addImm(X64::RSP, 32);
                $this->emitCallResultPrepare($wantRef);
                $this->emitTempAdoptRax();
                $this->freeTemps(1);
                $this->freeTemps(1);
                return;
            }
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            if ($wantRef) { $this->emitCallResultPrepare(true); $this->emitTempAdoptRax(); }
            return;
        }
        $meta = $this->classes[$cls]['methods'][$mname];
        $methodReturnsRef = !empty($meta['byRef']);
        $accessError = $this->methodAccessError($meta, $cls);
        if ($accessError !== null) {
            $this->emitThrowMessage($accessError);
            return;
        }
        $paramNames = $this->paramNames($meta['params']);
        $variadic = !empty($meta['variadic']);
        $byRef = $this->paramByRefFlags($meta['params']);
        $spread = $this->hasSpreadArgs($node->args);
        if (!$spread) {
            $this->validateKnownTypedArguments(($meta['owner'] ?? $cls) . '::' . ($meta['name'] ?? $mname), $meta['params'], $node->args);
        }
        if (!empty($meta['static'])) {
            // Late static binding: propagate the caller's runtime class through
            // `static::` / `self::` / `parent::` static calls, save/restore the
            // frame-local LSB slot around the call so nested explicit calls do
            // not clobber it, and dispatch `static::` through the vtable so
            // overridden static methods in the called class are honored.
            $isStaticKeyword = strtolower($classRef) === 'static';
            if ($spread) {
                // Reserve the LSB save/restore slots and optional dispatch
                // target before building the args array so by-ref lvalue fixup
                // slots sit on top of the temp stack and are released cleanly.
                $oldLsb = $this->allocTemps(1)[0];
                $newLsb = $this->allocTemps(1)[0];
                $useDispatch = $isStaticKeyword && isset($this->methodSlots[$mname]);
                $targetSlot = $useDispatch ? $this->allocTemps(1)[0] : null;
                $fix = [];
                $fixBase = 0;
                $arrSlot = $this->buildArgsArray($node->args, $byRef, null, $fix, $fixBase);
                // Argument expressions evaluate before the callee's LSB class
                // is installed, matching PHP's call-time binding order.
                $this->emitBeginStaticLsb($classRef, $cls, $oldLsb, $newLsb);
                $metaVal = count($meta['params']) | ($variadic ? (1 << 20) : 0);
                if ($useDispatch) {
                    $asm->movImm(X64::R10, $this->methodSlots[$mname]);
                    $asm->movRFromBp(X64::RAX, $newLsb);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movToBp($targetSlot, X64::RAX);
                    $asm->movRFromBp(X64::RCX, $targetSlot);
                } else {
                    $asm->leaRip(X64::RCX, $meta['label']);
                }
                $asm->movRFromBp(X64::RDX, $arrSlot);
                $asm->movImm(X64::R8, $metaVal);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_apply_fn');
                $asm->addImm(X64::RSP, 32);
                $this->emitRestoreStaticLsbOnly($oldLsb);
                if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
                $this->freeTemps(1);   // args array
                if ($useDispatch) $this->freeTemps(1);   // dispatch target
                $this->freeTemps(2);   // old/new LSB slots
                if ($wantRef || $methodReturnsRef) $this->emitCallResultPrepare($wantRef);
                $this->emitTempAdoptRax();
                return;
            }
            // Static method: no $this, args in RCX,RDX,R8,R9.
            $frame = $this->emitCallArgs($node->args, [X64::RCX, X64::RDX, X64::R8, X64::R9],
                count($meta['params']), $paramNames, $variadic, $byRef);
            $fix = $this->pendingRefFixups;
            $fixBase = $this->pendingRefTempBase;
            [$oldLsb, $newLsb] = $this->emitBeginStaticLsb($classRef, $cls);
            if ($isStaticKeyword && isset($this->methodSlots[$mname])) {
                $asm->movImm(X64::R10, $this->methodSlots[$mname]);
                $asm->movRFromBp(X64::RAX, $newLsb);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_dispatch');
                $asm->addImm(X64::RSP, 32);
                $asm->callReg(X64::RAX);
            } else {
                $asm->call($meta['label']);
            }
            $this->emitEndStaticLsb($oldLsb);
            $asm->addImm(X64::RSP, $frame);
            if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
            if ($wantRef || $methodReturnsRef) $this->emitCallResultPrepare($wantRef);
            $this->emitTempAdoptRax();
            return;
        }
        // Instance method invoked via parent::/self:: — pass the current $this.
        if ($this->currentClass === null || !$this->scope->has('this')) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            if ($wantRef) { $this->emitCallResultPrepare(true); $this->emitTempAdoptRax(); }
            return;
        }
        $slot = $this->allocTemps(1)[0];
        $asm->movRFromBp(X64::RAX, $this->scope->slot('this'));
        $asm->movToBp($slot, X64::RAX);
        if ($spread) {
            $fix = [];
            $fixBase = 0;
            $arrSlot = $this->buildArgsArray($node->args, $byRef, null, $fix, $fixBase);
            $metaVal = count($meta['params']) | ($variadic ? (1 << 20) : 0);
            $asm->leaRip(X64::RCX, $meta['label']);
            $asm->movRFromBp(X64::RDX, $arrSlot);
            $asm->movImm(X64::R8, $metaVal);
            $asm->movRFromBp(X64::R9, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_apply_meth');
            $asm->addImm(X64::RSP, 32);
            if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
            if ($wantRef || $methodReturnsRef) $this->emitCallResultPrepare($wantRef);
            $this->emitTempAdoptRax();
            $this->freeTemps(2);
            return;
        }
        $frame = $this->emitCallArgs($node->args, [X64::RDX, X64::R8, X64::R9],
            count($meta['params']), $paramNames, $variadic, $byRef);
        $fix = $this->pendingRefFixups;
        $fixBase = $this->pendingRefTempBase;
        $asm->movRFromBp(X64::RCX, $slot);
        $asm->call($meta['label']);
        $asm->addImm(X64::RSP, $frame);
        if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
        if ($wantRef || $methodReturnsRef) $this->emitCallResultPrepare($wantRef);
        $this->emitTempAdoptRax();
        $this->freeTemps(1);
    }

    /**
     * $obj instanceof ClassName. Compares the object's runtime class id (stored
     * at [obj+8]) against the target class and all its ancestors.
     */
    private function compileInstanceof(Expr\Instanceof_ $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $falseLabel = $s->label('inst_false');
        $trueLabel = $s->label('inst_true');
        $end = $s->label('inst_end');

        // Unknown/builtin class name -> statically false.
        if (!($node->class instanceof Node\Name)) {
            $asm->movImm(X64::RAX, Value::FALSE_);
            return;
        }
        $cls = $node->class->toString();
        if ($cls === 'self' && $this->currentClass !== null) $cls = $this->currentClass;
        if (ltrim($cls, '\\') === 'Closure') {
            // Closure values are TYPE_CLOSURE heap objects without classId.
            $this->compileExpr($node->expr);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_type_of');
            $asm->addImm(X64::RSP, 32);
            $asm->cmpImm(X64::RAX, Value::encodeInt(6));
            $asm->je($trueLabel);
            $asm->jmp($falseLabel);
            $asm->label($trueLabel);
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->jmp($end);
            $asm->label($falseLabel);
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->label($end);
            return;
        }
        if (isset($this->classes[$cls])) {
            $descIds = $this->classes[$cls]['descendantIds'] ?? [$this->classes[$cls]['classId']];
        } elseif (isset($this->interfaces[$cls])) {
            $descIds = $this->interfaces[$cls]['descendantIds'] ?? [];
            if (empty($descIds)) {
                $this->compileExpr($node->expr);   // still evaluate LHS for side effects
                $this->asm->movImm(X64::RAX, Value::FALSE_);
                return;
            }
        } else {
            // Undefined class can never match.
            $this->compileExpr($node->expr);   // still evaluate LHS for side effects
            $this->asm->movImm(X64::RAX, Value::FALSE_);
            return;
        }

        $this->compileExpr($node->expr);       // RAX = operand
        $asm->movToBp($s->scratch(14), X64::RAX);

        // Guard: only a real heap object (TYPE_OBJECT, runtime type code 5)
        // may carry a class id in the object header. Tagged integers, immediate sentinels
        // (NULL_/TRUE_/FALSE_/UNDEF_), strings and arrays must short-circuit to
        // false; otherwise reading [value+8] on an immediate segfaults.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_type_of');
        $asm->addImm(X64::RSP, 32);
        $asm->cmpImm(X64::RAX, Value::encodeInt(5));
        $asm->jne($falseLabel);

        // Read the class id from the object header.
        $asm->movRFromBp(X64::R10, $s->scratch(14));
        $asm->movRFromMem32(X64::R10, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);

        // Compare object's concrete class id against target class + descendants.
        foreach ($descIds as $did) {
            $asm->movImm(X64::R11, $did);
            $asm->cmpRR(X64::R10, X64::R11);
            $asm->je($trueLabel);
        }
        $asm->jmp($falseLabel);

        $asm->label($trueLabel);
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp($end);
        $asm->label($falseLabel);
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label($end);
    }

    /**
     * Data label of a pre-built, immutable static string object:
     * [type][len][bytes][NUL][refs=0x20000000]. Constant string literals
     * become a single leaRip of this object instead of allocating a fresh
     * heap copy (rt_new_string) on every evaluation. The huge refcount keeps
     * rt_append2 from ever mutating the shared object in place.
     */
    private function staticStringLabel(string $value): string
    {
        $pad = (16 - ($this->data->size() & 15)) & 15;
        if ($pad !== 0) $this->data->add(str_repeat("\0", $pad));
        $blob = pack('P', Value::TYPE_STRING) . pack('P', strlen($value))
              . $value . "\0" . pack('P', 0x20000000);
        return $this->data->add($blob, 'sstr_' . ($this->anonCounter++));
    }

    /**
     * Emit (or reuse) a static float object in the data section. The object
     * is immutable and carries a saturated reference count so copies never
     * free it.
     */
    private function staticFloatLabel(float $value): string
    {
        return $this->staticFloatBits(pack('e', $value));
    }

    private function staticFloatBits(string $bits): string
    {
        if (isset($this->staticFloatLabels[$bits])) {
            return $this->staticFloatLabels[$bits];
        }
        $pad = (16 - ($this->data->size() & 15)) & 15;
        if ($pad !== 0) $this->data->add(str_repeat("\0", $pad));
        $blob = pack('P', Value::TYPE_FLOAT)
              . pack('V', 0xFFFFFFFF)
              . pack('V', 0)
              . $bits;
        $label = $this->data->add($blob, 'sflt_' . ($this->anonCounter++));
        $this->staticFloatLabels[$bits] = $label;
        return $label;
    }

    /** Emit a tagged pointer to a pre-built static float object. */
    private function emitLiteralFloat(float $value): void
    {
        $this->asm->leaRip(X64::RAX, $this->staticFloatLabel($value));
    }

    /** Emit a tagged pointer to a pre-built static string object. */
    private function emitLiteralString(string $value): void
    {
        $this->asm->leaRip(X64::RAX, $this->staticStringLabel($value));
    }

    /** True when the type name resolves to a declared class or interface. */
    private function isKnownType(?string $t): bool
    {
        return $t !== null
            && (isset($this->classes[$t]) || isset($this->rawInterfaces[$t]) || isset($this->interfaces[$t]));
    }

    /** True when the resolved class descriptor declares (or inherits) a method. */
    private function hasMethod(?string $cls, string $mname): bool
    {
        if ($cls === null) return false;
        $mname = strtolower($mname);
        if (isset($this->classes[$cls]['methods'][$mname])) return true;
        if (isset($this->interfaces[$cls]['methods'][$mname])) return true;
        if (isset($this->rawInterfaces[$cls])) {
            foreach ($this->interfaceClosure($cls) as $iname) {
                if (isset($this->rawInterfaces[$iname]['methods'][$mname])) return true;
            }
        }
        return false;
    }

    /**
     * True when $cls is the given interface, an interface extending it, or a
     * class/enum whose resolved interface closure contains it.
     */
    private function implementsInterface(?string $cls, string $iface): bool
    {
        if ($cls === null) return false;
        if ($cls === $iface) return true;
        if (isset($this->classes[$cls])) {
            return in_array($iface, $this->classes[$cls]['interfaces'] ?? [], true);
        }
        if (isset($this->rawInterfaces[$cls])) {
            return in_array($iface, $this->interfaceClosure($cls), true);
        }
        if (isset($this->interfaces[$cls])) {
            return in_array($iface, $this->interfaceClosure($cls), true);
        }
        return false;
    }

    /** Resolve a user goto/label name to a unique assembly label per routine. */
    private function gotoLabel(string $name): string
    {
        if (!isset($this->gotoLabels[$name])) {
            $this->gotoLabels[$name] = $this->scope->label('user_label');
        }
        return $this->gotoLabels[$name];
    }

    /** Create a runtime string from `$value` and store it into a stack slot. */
    private function emitLiteralStringSlot(int $slot, string $value): void
    {
        $this->emitLiteralString($value);
        $this->asm->movToBp($slot, X64::RAX);
    }

    /** Throw a runtime exception carrying a plain string message. */
    private function emitThrowMessage(string $message): void
    {
        // Exceptions caught by PHP `catch (Throwable)` must be objects with
        // runtime class metadata. Throwing a bare string here made the catch
        // dispatcher treat string storage as an object and dereference an
        // invalid class id (notably for readonly-property and visibility
        // errors). Reuse the Error-object construction used by other runtime
        // errors so every catch path receives a valid Throwable instance.
        $this->emitThrowBuiltinError($message);
    }

    /**
     * Dispatch and call a method on the object stored in $objSlot with
     * pre-evaluated argument slots (up to 3 arguments). Uses the runtime
     * classId -> vtable path so overrides and magic methods dispatch
     * virtually. Result is left in RAX.
     */
    private function emitCallOnObjSlots(string $mname, int $objSlot, array $argSlots): void
    {
        $asm = $this->asm;
        $mname = strtolower($mname);
        $asm->movRFromBp(X64::R10, $objSlot);
        $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->movImm(X64::R10, $this->methodSlots[$mname] ?? 0);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_dispatch');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::R11, X64::RAX);
        $asm->movRFromBp(X64::RCX, $objSlot);
        // Missing argument registers must carry the omitted-argument sentinel:
        // callees (notably generator wrappers) share every incoming argument
        // register, so stale caller-saved values must never look like values.
        $asm->movImm(X64::RDX, Value::UNDEF_);
        $asm->movImm(X64::R8, Value::UNDEF_);
        $asm->movImm(X64::R9, Value::UNDEF_);
        $regs = [X64::RDX, X64::R8, X64::R9];
        foreach ($argSlots as $i => $slot) {
            if ($i < 3) $asm->movRFromBp($regs[$i], $slot);
        }
        $asm->subImm(X64::RSP, 32);
        $asm->callReg(X64::R11);
        $asm->addImm(X64::RSP, 32);
        // Magic methods and property hooks normalize call results for value
        // contexts (a reference-returning hook exposes its current value).
        $this->emitCallResultPrepare(false);
        $this->emitTempAdoptRax();
    }

    /**
     * When RAX holds an object whose statically inferred class defines
     * __toString(), replace it with the result of calling that method.
     */
    private function convertRaxToString(?string $cls): void
    {
        if ($cls === null || !$this->hasMethod($cls, '__tostring')) return;
        $tmp = $this->allocTemps(1);
        $this->asm->movToBp($tmp[0], X64::RAX);
        $this->emitCallOnObjSlots('__tostring', $tmp[0], []);
        $this->freeTemps(1);
    }

    private function compileClassConstFetch(Expr\ClassConstFetch $node): void
    {
        $asm = $this->asm;
        if (!($node->class instanceof Node\Name) || !($node->name instanceof Node\Identifier)) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $rawClass = strtolower($node->class->toString());
        $cls = $this->resolveClassName($node->class);
        if ($cls === null) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $cname = $node->name->toString();
        // Foo::class yields the fully-qualified class name as a string.
        if (strtolower($cname) === 'class') {
            // Late static binding: `static::class` in an instance method must
            // yield the runtime class of $this, not the declaring class. This
            // matters for inherited methods (e.g. php-parser's createTokenMap)
            // that build strings like `static::class . '::' . $name`.
            if ($rawClass === 'static') {
                $this->emitLoadLsbClass($cls);
                $asm->movRR(X64::RCX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('__aot_class_id_name');
                $asm->addImm(X64::RSP, 32);
                return;
            }
            $this->emitLiteralString($cls);
            return;
        }
        if ($rawClass === 'static') {
            // Late static binding for class constants: resolve on the runtime
            // class of $this (or frame LSB class in static context), falling
            // back to the declaring class's constant when not overridden.
            $lsbSlot = $this->allocTemps(1)[0];
            $this->emitLoadLsbClass($cls);
            $asm->movToBp($lsbSlot, X64::RAX);
            $done = $this->scope->label('lsb_const_done');
            $idx = 0;
            foreach ($this->classes as $candidate => $info) {
                if (!isset($info['consts'][$cname])) continue;
                if (!in_array($cls, $info['ancestors'] ?? [], true)) continue;
                $cid = ($this->classIds[$candidate] ?? 0) >> 1;
                if ($cid <= 0) continue;
                $next = $this->scope->label('lsb_const_next_' . $idx);
                $idx++;
                $asm->movRFromBp(X64::R10, $lsbSlot);
                $asm->cmpImm(X64::R10, Value::encodeInt($cid));
                $asm->jne($next);
                $expr = $info['consts'][$cname];
                $prevConst = $this->constEvalClass;
                $this->constEvalClass = $candidate;
                $this->compileExpr($expr);
                $this->constEvalClass = $prevConst;
                $asm->jmp($done);
                $asm->label($next);
            }
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->label($done);
            $this->freeTemps(1);
            return;
        }
        if (isset($this->classes[$cls]) && !empty($this->classes[$cls]['enum'])
            && isset($this->enumCaseGlobals[$cls][$cname])) {
            $asm->leaRip(X64::R10, $this->enumCaseGlobals[$cls][$cname]);
            $asm->movRFromMem0(X64::RAX, X64::R10);
            return;
        }
        $consts = null;
        if (isset($this->classes[$cls]['consts']) && array_key_exists($cname, $this->classes[$cls]['consts'])) {
            $consts = $this->classes[$cls]['consts'];
        } elseif (isset($this->interfaces[$cls]['consts']) && array_key_exists($cname, $this->interfaces[$cls]['consts'])) {
            $consts = $this->interfaces[$cls]['consts'];
        }
        if ($consts === null) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $expr = $consts[$cname];
        $prevConst = $this->constEvalClass;
        $this->constEvalClass = $cls;
        $this->compileExpr($expr);
        $this->constEvalClass = $prevConst;
    }

    private function emitEnumCases(string $cls): void
    {
        $asm = $this->asm;
        $cases = $this->classes[$cls]['cases'] ?? [];
        $slot = $this->allocTemps(1)[0];
        $asm->movImm(X64::RCX, Value::encodeInt(count($cases)));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($slot, X64::RAX);
        $i = 0;
        foreach (array_keys($cases) as $cname) {
            $gl = $this->enumCaseGlobals[$cls][$cname];
            $asm->leaRip(X64::R10, $gl);
            $asm->movRFromMem0(X64::R8, X64::R10);
            $asm->movRFromBp(X64::RCX, $slot);
            $asm->movImm(X64::RDX, Value::encodeInt($i));
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_set');
            $asm->addImm(X64::RSP, 32);
            $i++;
        }
        $asm->movRFromBp(X64::RAX, $slot);
        $this->freeTemps(1);
    }

    private function emitEnumFrom(Expr\StaticCall $node, string $cls, bool $try): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $tmp = $this->allocTemps(2);
        [$vSlot, $resSlot] = $tmp;
        if (!empty($node->args) && $node->args[0] instanceof Node\Arg) {
            $this->compileExpr($node->args[0]->value);
        } else {
            $asm->movImm(X64::RAX, Value::NULL_);
        }
        $asm->movToBp($vSlot, X64::RAX);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movToBp($resSlot, X64::RAX);
        $done = $s->label('enum_from_done');
        $cases = $this->classes[$cls]['cases'] ?? [];
        foreach ($cases as $cname => $val) {
            if ($val === null) continue;
            $gl = $this->enumCaseGlobals[$cls][$cname];
            $next = $s->label('enum_from_next');
            $asm->leaRip(X64::R10, $gl);
            $asm->movRFromMem0(X64::R10, X64::R10);
            $asm->movRFromMem32(X64::RDX, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + 8);
            $asm->movRFromBp(X64::RCX, $vSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_identical');
            $asm->addImm(X64::RSP, 32);
            $asm->cmpImm(X64::RAX, Value::TRUE_);
            $asm->jne($next);
            $asm->leaRip(X64::R10, $gl);
            $asm->movRFromMem0(X64::RAX, X64::R10);
            $asm->movToBp($resSlot, X64::RAX);
            $asm->jmp($done);
            $asm->label($next);
        }
        if (!$try) {
            $msg = $this->data->addCString('Value not found', 'enum_err_' . ($this->anonCounter++));
            $asm->leaRip(X64::RCX, $msg);
            $asm->movImm(X64::RDX, 15);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_new_string');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_throw');
            $asm->addImm(X64::RSP, 32);
            $asm->movImm(X64::RAX, Value::NULL_);
        }
        $asm->label($done);
        $asm->movRFromBp(X64::RAX, $resSlot);
        $this->freeTemps(2);
    }

    // ---------------------------------------------------------------------
    // Closures
    // ---------------------------------------------------------------------
    private function compileClosureCreate(Node $node): void
    {
        $asm = $this->asm;
        $isArrow = $node instanceof Expr\ArrowFunction;
        $isStatic = !empty($node->static);
        $params = $node->params;

        if ($isArrow) {
            $captures = $this->collectFreeVars($node->expr, $params);
        } else {
            $captures = [];
            $byRefCaps = [];
            foreach ($node->uses as $use) {
                $captures[] = $use->var->name;
                if (!empty($use->byRef)) $byRefCaps[] = $use->var->name;
            }
        }
        if ($isArrow) $byRefCaps = [];
        $byRefSet = array_flip($byRefCaps);
        // Non-static closures/functions declared inside an instance method (or
        // a bound closure) automatically capture the current `$this`.
        $classScope = $this->currentClass;
        $bindsThis = !$isStatic && $this->scope->has('this');
        if ($bindsThis) $captures[] = 'this';
        $captures = array_values(array_unique($captures));
        $thisType = $bindsThis ? ($this->scope->getType('this') ?? $classScope) : null;

        $label = 'clo_' . ($this->anonCounter++);
        $this->pendingClosures[] = [
            'label'      => $label,
            'params'     => $params,
            'captures'   => $captures,
            'byRefCaps'  => $byRefCaps,
            'stmts'      => $isArrow ? null : $node->stmts,
            'arrowExpr'  => $isArrow ? $node->expr : null,
            'generator'  => !$isArrow && $this->containsYield($node->stmts),
            'byRef'      => !empty($node->byRef),
            'classScope' => $classScope,
            'traitScope' => $this->currentTraitName,
            'namespace'  => (string) ($node->getAttribute('aot_namespace') ?? ''),
            'bindsThis'  => $bindsThis,
            'thisType'   => $thisType,
        ];

        // Allocate closure with room for captured values.
        $asm->movImm(X64::RCX, Value::encodeInt(count($captures)));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_closure_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($this->scope->scratch(1), X64::RAX);
        $this->emitTempAdoptRax();

        // Write code pointer in the closure payload.
        $asm->leaRip(X64::R11, $label);
        $asm->movRFromBp(X64::R10, $this->scope->scratch(1));
        $asm->movMem32FromR(X64::R10, Value::CLOSURE_CODE_OFFSET, X64::R11);

        // Publish the by-reference parameter mask in the closure header so
        // dynamically typed calls can box the matching arguments at run time.
        $fcMask = $node->getAttribute('aot_fc_byref_mask');
        if (is_int($fcMask)) {
            $byRefMask = $fcMask;
        } else {
            $byRefMask = 0;
            foreach ($params as $paramIndex => $paramNode) {
                if (empty($paramNode->byRef)) continue;
                if (!empty($paramNode->variadic)) {
                    for ($b = $paramIndex; $b < 32; $b++) $byRefMask |= (1 << $b);
                } elseif ($paramIndex < 32) {
                    $byRefMask |= (1 << $paramIndex);
                }
            }
        }
        $asm->movRFromBp(X64::R10, $this->scope->scratch(1));
        $asm->movImm(X64::R11, $byRefMask);
        $asm->movMem32FromR32(X64::R10, Value::CLOSURE_BYREF_OFFSET, X64::R11);
        // Publish the declared parameter count so dynamic calls can pad
        // missing arguments up to the closure's real signature.
        $asm->movImm(X64::R11, count($params));
        $asm->movMem32FromR32(X64::R10, Value::CLOSURE_PARAMCOUNT_OFFSET, X64::R11);

        // Copy captured values into the closure capture area. By-reference captures share
        // a box with the enclosing scope: box the outer variable, then copy
        // the box pointer itself (not the dereferenced value).
        foreach ($captures as $i => $capName) {
            if (isset($byRefSet[$capName])) {
                $this->emitBoxVar($capName);
                $this->emitLoadVarRawIntoRax($capName);
                // The closure capture slot becomes another owner of the box.
                $this->emitShareRax();
            } else {
                $this->emitLoadVarIntoRax($capName);
                // The closure object owns its captured values: retain heap values.
                $this->emitShareRax();
            }
            $asm->movToBp($this->scope->scratch(2), X64::RAX);
            $asm->movRFromBp(X64::R10, $this->scope->scratch(1));
            $asm->movRFromBp(X64::R11, $this->scope->scratch(2));
            $asm->movMem32FromR(X64::R10, Value::CLOSURE_CAPTURES_OFFSET + $i * 8, X64::R11);
        }

        $asm->movRFromBp(X64::RAX, $this->scope->scratch(1));
    }

    /**
     * `$b = &$a`: bind both variables to a shared heap box. The source is
     * boxed if needed (preserving its current value), then the target's
     * storage is pointed at the same box. Only plain variables are supported;
     * references to array elements / properties remain unsupported.
     */
    /** Emit a temp slot holding the address of a declared property slot, or null. */
    private function emitRefPropSlotAddress(Node $target): ?int
    {
        $asm = $this->asm;
        if ($target instanceof Expr\StaticPropertyFetch) {
            if (!($target->class instanceof Node\Name)
                || !($target->name instanceof Node\Identifier)) return null;
            $label = $this->staticPropLabel($target);
            if ($label === null) return null;
            $className = $this->resolveClassName($target->class);
            $propertyName = $target->name->toString();
            $meta = $className !== null ? ($this->classes[$className]['staticProps'][$propertyName] ?? null) : null;
            if ($meta !== null) {
                $accessError = $this->propertyAccessError([
                    'propVisibility' => [$propertyName => $meta['visibility'] ?? 'public'],
                    'propOwners' => [$propertyName => $meta['owner'] ?? $className],
                ], $propertyName, null);
                if ($accessError !== null) throw new \RuntimeException($accessError);
            }
            $slot = $this->allocTemps(1)[0];
            $this->emitStaticPropAddress($target, X64::R10);
            $asm->movToBp($slot, X64::R10);
            return $slot;
        }
        if ($target instanceof Expr\PropertyFetch) {
            $propName = $target->name instanceof Node\Identifier
                ? $target->name->toString()
                : $this->constStringOf($target->name);
            $cls = $this->inferClass($target->var);
            if ($propName === null || $cls === null
                || !isset($this->classes[$cls]['propIndex'][$propName])) return null;
            $accessError = $this->propertyAccessError($this->classes[$cls], $propName, $cls);
            if ($accessError !== null) throw new \RuntimeException($accessError);
            $off = Value::OBJECT_PROPERTIES_OFFSET + $this->classes[$cls]['propIndex'][$propName] * 8;
            $slot = $this->allocTemps(1)[0];
            $this->compileExpr($target->var);
            $asm->lea(X64::R10, X64::RAX, $off);
            $asm->movToBp($slot, X64::R10);
            return $slot;
        }
        return null;
    }

    /** Emit receiver+name arguments for a dynamic property reference helper. */
    private function emitRefPropDynamicArgs(Node $target): void
    {
        $asm = $this->asm;
        $tmp = $this->allocTemps(2);
        $this->compileExpr($target->var);
        $asm->movToBp($tmp[0], X64::RAX);
        if ($target->name instanceof Node\Identifier) {
            $this->emitLiteralStringSlot($tmp[1], $target->name->toString());
        } else {
            $this->compileExpr($target->name);
            $this->convertRaxToString($this->inferClass($target->name));
            $asm->movToBp($tmp[1], X64::RAX);
        }
        $asm->movRFromBp(X64::RCX, $tmp[0]);
        $asm->movRFromBp(X64::RDX, $tmp[1]);
        $this->freeTemps(2);
    }

    /** Ensure a property slot holds a reference box; RAX = owned box. */
    private function emitRefPropEnsure(Node $target): void
    {
        $asm = $this->asm;
        if ($target instanceof Expr\StaticPropertyFetch) {
            $label = $this->staticPropLabel($target);
            if ($label !== null) {
                $this->emitStaticPropAddress($target, X64::RCX);
                $asm->call('rt_prop_ref_ensure');
                return;
            }
        }
        $addrSlot = $this->emitRefPropSlotAddress($target);
        if ($addrSlot !== null) {
            $asm->movRFromBp(X64::RCX, $addrSlot);
            $asm->call('rt_prop_ref_ensure');
            $this->freeTemps(1);
            return;
        }
        $this->emitRefPropDynamicArgs($target);
        $asm->call('__aot_prop_ref_dyn');
    }

    /** Bind a property slot to a borrowed box/value in $valSlot. */
    private function emitRefPropBind(Node $target, int $valSlot): void
    {
        $asm = $this->asm;
        if ($target instanceof Expr\StaticPropertyFetch) {
            $label = $this->staticPropLabel($target);
            if ($label !== null) {
                $this->emitStaticPropAddress($target, X64::RCX);
                $asm->movRFromBp(X64::RDX, $valSlot);
                $asm->call('rt_prop_bind_ref');
                return;
            }
        }
        $addrSlot = $this->emitRefPropSlotAddress($target);
        if ($addrSlot !== null) {
            $asm->movRFromBp(X64::RCX, $addrSlot);
            $asm->movRFromBp(X64::RDX, $valSlot);
            $asm->call('rt_prop_bind_ref');
            $this->freeTemps(1);
            return;
        }
        $this->emitRefPropDynamicArgs($target);
        $asm->movRFromBp(X64::R8, $valSlot);
        $asm->call('__aot_prop_bind_ref_dyn');
    }

    /**
     * Assign-ref helper: bind an array bucket (possibly nested or append-style)
     * to a reference box inside its detached container chain. Writes the detached container
     * back through the lvalue chain and leaves the borrowed box pointer in
     * RAX. The bucket retains its own box owner, so callers only observe a
     * borrowed pointer (no extra release is needed after the pointer is
     * shared into another binding).
     */
    private function emitAssignRefArrayDimBox(Expr\ArrayDimFetch $dimNode): void
    {
        $asm = $this->asm;
        $sourceBase = $this->emitDetachContainerValue($dimNode->var);
        $sourceKey = $this->allocTemps(1)[0];
        if ($dimNode->dim !== null) {
            $this->compileExpr($dimNode->dim);
            $asm->movToBp($sourceKey, X64::RAX);
        } else {
            // A reference to $array[] creates a fresh append bucket; it
            // must use nextKey rather than aliasing integer key zero.
            $asm->movRFromBp(X64::RCX, $sourceBase);
            $asm->movRFromMem32(X64::RAX, X64::RCX, 48);
            $asm->testRR(X64::RAX, X64::RAX);
            $hasNextKey = $this->scope->label('assign_ref_source_append_has_key');
            $asm->jne($hasNextKey);
            $asm->movImm(X64::RAX, Value::encodeInt(0));
            $asm->label($hasNextKey);
            $asm->movToBp($sourceKey, X64::RAX);
            $asm->movImm(X64::RDX, Value::NULL_);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_append_arr');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($sourceBase, X64::RAX);
        }
        $asm->movRFromBp(X64::RCX, $sourceBase);
        $asm->movRFromBp(X64::RDX, $sourceKey);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_find_key');
        $asm->addImm(X64::RSP, 32);
        $sourceFound = $this->scope->label('ref_dim_source_found');
        $sourceReady = $this->scope->label('ref_dim_source_ready');
        // Both control-flow branches must write the same merge slot.
        // Allocating a second slot in the found branch made the missing
        // branch read an uninitialized box pointer after the join.
        $boxSlot = $this->allocTemps(1)[0];
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne($sourceFound);
        $asm->movRFromBp(X64::RCX, $sourceBase);
        $asm->movRFromBp(X64::RDX, $sourceKey);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_dim_get');
        $asm->addImm(X64::RSP, 32);
        $this->emitMakeBoxFromRax($boxSlot);
        $asm->movRFromBp(X64::RCX, $sourceBase);
        $asm->movRFromBp(X64::RDX, $sourceKey);
        $asm->movRFromBp(X64::R8, $boxSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_bind_ref');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($sourceBase, X64::RAX);
        // The bound bucket owns a box reference; drop the fresh temporary
        // owner so boxSlot holds only a borrowed pointer.
        $asm->movRFromBp(X64::RCX, $boxSlot);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp($sourceReady);
        $asm->label($sourceFound);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->movRFromBp(X64::RCX, $sourceBase);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_ref_at');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($boxSlot, X64::RAX);
        $asm->label($sourceReady);
        $this->emitLValueRawStore($dimNode->var, $sourceBase);
        $asm->movRFromBp(X64::RAX, $boxSlot);
    }

    private function compileAssignRef(Expr\AssignRef $node): void
    {
        // Non-variable reference bindings can alias arbitrary array buckets;
        // until those storage identities are tracked, drop all constant facts.
        if (!($node->var instanceof Expr\Variable && is_string($node->var->name)
            && $node->expr instanceof Expr\Variable && is_string($node->expr->name))) {
            $this->scope->clearConstStrings();
        }
        $asm = $this->asm;
        // Bind an array bucket to a variable's reference box. Detach the
        // container chain, then replace the bucket pointer through the COW
        // setter; do not overwrite the previous bucket's reference box.
        if ($node->var instanceof Expr\ArrayDimFetch
            && $node->expr instanceof Expr\Variable && is_string($node->expr->name)) {
            $tempBase = $this->tempTop;
            $source = $node->expr->name;
            $this->scope->setConstString($source, null);
            $this->emitBoxVar($source);
            $this->emitLoadVarRawIntoRax($source);
            $boxSlot = $this->allocTemps(1)[0];
            $asm->movToBp($boxSlot, X64::RAX);
            $baseSlot = $this->emitDetachContainerValue($node->var->var);
            $asm->movRFromBp(X64::RCX, $baseSlot);
            $asm->movRFromBp(X64::RDX, $boxSlot);
            $asm->subImm(X64::RSP, 32);
            if ($node->var->dim === null) {
                // Append a new reference bucket; key 0 would overwrite the
                // first bucket on every iteration and collapse exported aliases.
                $asm->call('rt_array_append_arr');
            } else {
                $keySlot = $this->allocTemps(1)[0];
                $this->compileExpr($node->var->dim);
                $asm->movToBp($keySlot, X64::RAX);
                $asm->movRFromBp(X64::RCX, $baseSlot);
                $asm->movRFromBp(X64::RDX, $keySlot);
                $asm->movRFromBp(X64::R8, $boxSlot);
                $asm->call('rt_array_bind_ref');
            }
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($baseSlot, X64::RAX);
            $this->emitLValueRawStore($node->var->var, $baseSlot);
            $asm->movRFromBp(X64::RAX, $boxSlot);
            $this->scope->clearPreboxedUnique($source);
            $this->tempTop = $tempBase;
            return;
        }
        // Bind a variable directly to an array bucket. Promotion must happen
        // in the detached source container so other COW copies stay isolated.
        if ($node->var instanceof Expr\Variable && is_string($node->var->name)
            && $node->expr instanceof Expr\ArrayDimFetch) {
            $tempBase = $this->tempTop;
            $target = $node->var->name;
            $this->scope->setConstString($target, null);
            $this->emitAssignRefArrayDimBox($node->expr);
            $this->scope->clearPreboxedUnique($target);
            $this->emitStoreBoxPtrToVar($target, false);
            $this->tempTop = $tempBase;
            return;
        }
        // Bind two array buckets to the same reference box. Promote the source
        // bucket in its detached container first, then install that exact box
        // in the detached target container. This preserves aliases and COW.
        if ($node->var instanceof Expr\ArrayDimFetch
            && $node->expr instanceof Expr\ArrayDimFetch) {
            $tempBase = $this->tempTop;
            $sourceBase = $this->emitDetachContainerValue($node->expr->var);
            $sourceKey = $this->allocTemps(1)[0];
            if ($node->expr->dim !== null) {
                $this->compileExpr($node->expr->dim);
                $asm->movToBp($sourceKey, X64::RAX);
            } else {
                // A reference to $array[] creates a fresh append bucket; it
                // must use nextKey rather than aliasing integer key zero.
                $asm->movRFromBp(X64::RCX, $sourceBase);
                $asm->movRFromMem32(X64::RAX, X64::RCX, 48);
                $asm->testRR(X64::RAX, X64::RAX);
                $hasNextKey = $this->scope->label('assign_ref_source_append_has_key');
                $asm->jne($hasNextKey);
                $asm->movImm(X64::RAX, Value::encodeInt(0));
                $asm->label($hasNextKey);
                $asm->movToBp($sourceKey, X64::RAX);
                $asm->movImm(X64::RDX, Value::NULL_);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_append_arr');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp($sourceBase, X64::RAX);
            }
            $asm->movRFromBp(X64::RCX, $sourceBase);
            $asm->movRFromBp(X64::RDX, $sourceKey);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_find_key');
            $asm->addImm(X64::RSP, 32);
            $sourceFound = $this->scope->label('assign_ref_source_found');
            $sourceReady = $this->scope->label('assign_ref_source_ready');
            // Keep one stable slot across the missing/existing bucket join.
            $sourceBox = $this->allocTemps(1)[0];
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne($sourceFound);
            $asm->movRFromBp(X64::RCX, $sourceBase);
            $asm->movRFromBp(X64::RDX, $sourceKey);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_dim_get');
            $asm->addImm(X64::RSP, 32);
            $this->emitMakeBoxFromRax($sourceBox);
            // A missing source dimension becomes a real reference bucket too.
            $asm->movRFromBp(X64::RCX, $sourceBase);
            $asm->movRFromBp(X64::RDX, $sourceKey);
            $asm->movRFromBp(X64::R8, $sourceBox);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_bind_ref');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($sourceBase, X64::RAX);
            // The source bucket owns its box reference; drop the fresh
            // temporary owner so sourceBox holds only a borrowed pointer.
            $asm->movRFromBp(X64::RCX, $sourceBox);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $asm->jmp($sourceReady);
            $asm->label($sourceFound);
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, $sourceBase);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_ref_at');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($sourceBox, X64::RAX);
            $asm->label($sourceReady);
            $this->emitLValueRawStore($node->expr->var, $sourceBase);

            $targetBase = $this->emitDetachContainerValue($node->var->var);
            $targetKey = $this->allocTemps(1)[0];
            if ($node->var->dim !== null) $this->compileExpr($node->var->dim);
            else $asm->movImm(X64::RAX, Value::encodeInt(0));
            $asm->movToBp($targetKey, X64::RAX);
            $asm->movRFromBp(X64::RCX, $targetBase);
            if ($node->var->dim === null) {
                // Appending a bucket reference must preserve existing numeric
                // keys; binding key 0 would silently replace the first bucket.
                $asm->movRFromBp(X64::RDX, $sourceBox);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_append_arr');
            } else {
                $asm->movRFromBp(X64::RDX, $targetKey);
                $asm->movRFromBp(X64::R8, $sourceBox);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_bind_ref');
            }
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($targetBase, X64::RAX);
            $this->emitLValueRawStore($node->var->var, $targetBase);
            $asm->movRFromBp(X64::RAX, $sourceBox);
            $this->tempTop = $tempBase;
            return;
        }
        // `$x = &foo()` / `$arr[k] = &obj->m()`: a reference-returning call
        // yields a reference box; bind it like any other reference source.
        $callRhs = ($node->expr instanceof Expr\FuncCall
            || $node->expr instanceof Expr\MethodCall
            || $node->expr instanceof Expr\StaticCall) ? $node->expr : null;
        if ($callRhs !== null) {
            if ($node->var instanceof Expr\Variable && is_string($node->var->name)) {
                $tempBase = $this->tempTop;
                $target = $node->var->name;
                $this->scope->unlinkConstRefAlias($target);
                $this->scope->clearPreboxedUnique($target);
                $this->scope->setConstString($target, null);
                $this->scope->setConstArray($target, null);
                $this->scope->setConstInt($target, null);
                $this->compileCallExprWantRef($callRhs);
                // RAX is a borrowed box owner in the temporary-owner stack;
                // the variable acquires its own shared box owner.
                $this->emitStoreBoxPtrToVar($target, false);
                $this->tempTop = $tempBase;
                return;
            }
            if ($node->var instanceof Expr\ArrayDimFetch) {
                $tempBase = $this->tempTop;
                $this->compileCallExprWantRef($callRhs);
                $boxSlot = $this->allocTemps(1)[0];
                $asm->movToBp($boxSlot, X64::RAX);
                $baseSlot = $this->emitDetachContainerValue($node->var->var);
                if ($node->var->dim === null) {
                    $asm->movRFromBp(X64::RCX, $baseSlot);
                    $asm->movRFromBp(X64::RDX, $boxSlot);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_array_append_arr');
                    $asm->addImm(X64::RSP, 32);
                } else {
                    $keySlot = $this->allocTemps(1)[0];
                    $this->compileExpr($node->var->dim);
                    $asm->movToBp($keySlot, X64::RAX);
                    $asm->movRFromBp(X64::RCX, $baseSlot);
                    $asm->movRFromBp(X64::RDX, $keySlot);
                    $asm->movRFromBp(X64::R8, $boxSlot);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_array_bind_ref');
                    $asm->addImm(X64::RSP, 32);
                }
                $asm->movToBp($baseSlot, X64::RAX);
                $this->emitLValueRawStore($node->var->var, $baseSlot);
                $asm->movRFromBp(X64::RAX, $boxSlot);
                $this->tempTop = $tempBase;
                return;
            }
        }
        // Reference binding to/from declared instance or static properties:
        // the property slot is promoted to a TYPE_REF box on first reference.
        $propTarget = ($node->var instanceof Expr\PropertyFetch
            || $node->var instanceof Expr\StaticPropertyFetch) ? $node->var : null;
        $propSource = ($node->expr instanceof Expr\PropertyFetch
            || $node->expr instanceof Expr\StaticPropertyFetch) ? $node->expr : null;
        if ($propTarget !== null) {
            $tempBase = $this->tempTop;
            if ($node->expr instanceof Expr\Variable && is_string($node->expr->name)) {
                $srcName = $node->expr->name;
                $this->scope->unlinkConstRefAlias($srcName);
                $this->scope->clearPreboxedUnique($srcName);
                $this->scope->setConstString($srcName, null);
                $this->scope->setConstArray($srcName, null);
                $this->scope->setConstInt($srcName, null);
                $this->emitBoxVar($srcName);
                $this->emitLoadVarRawIntoRax($srcName);
            } elseif ($node->expr instanceof Expr\ArrayDimFetch) {
                // Share the source bucket's own reference box so both the
                // property and the array element alias the same cell.
                $this->emitAssignRefArrayDimBox($node->expr);
            } elseif ($node->expr instanceof Expr\PropertyFetch
                || $node->expr instanceof Expr\StaticPropertyFetch) {
                // Promote the source property slot to a box and share it; the
                // temporary owner is released at statement end.
                $this->emitRefPropEnsure($node->expr);
                $this->emitTempAdoptRax();
            } elseif ($callRhs !== null) {
                $this->compileCallExprWantRef($callRhs);
            } else {
                $this->compileExpr($node->expr);
            }
            $valSlot = $this->allocTemps(1)[0];
            $asm->movToBp($valSlot, X64::RAX);
            $this->emitRefPropBind($propTarget, $valSlot);
            $this->tempTop = $tempBase;
            return;
        }
        if ($propSource !== null) {
            $tempBase = $this->tempTop;
            $this->emitRefPropEnsure($propSource);
            $this->emitTempAdoptRax();
            if ($node->var instanceof Expr\Variable && is_string($node->var->name)) {
                $target = $node->var->name;
                $this->scope->unlinkConstRefAlias($target);
                $this->scope->clearPreboxedUnique($target);
                $this->scope->setConstString($target, null);
                $this->emitStoreBoxPtrToVar($target, false);
                $this->tempTop = $tempBase;
                return;
            }
            if ($node->var instanceof Expr\ArrayDimFetch) {
                $boxSlot = $this->allocTemps(1)[0];
                $asm->movToBp($boxSlot, X64::RAX);
                $baseSlot = $this->emitDetachContainerValue($node->var->var);
                if ($node->var->dim === null) {
                    $asm->movRFromBp(X64::RCX, $baseSlot);
                    $asm->movRFromBp(X64::RDX, $boxSlot);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_array_append_arr');
                    $asm->addImm(X64::RSP, 32);
                } else {
                    $keySlot = $this->allocTemps(1)[0];
                    $this->compileExpr($node->var->dim);
                    $asm->movToBp($keySlot, X64::RAX);
                    $asm->movRFromBp(X64::RCX, $baseSlot);
                    $asm->movRFromBp(X64::RDX, $keySlot);
                    $asm->movRFromBp(X64::R8, $boxSlot);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_array_bind_ref');
                    $asm->addImm(X64::RSP, 32);
                }
                $asm->movToBp($baseSlot, X64::RAX);
                $this->emitLValueRawStore($node->var->var, $baseSlot);
                $asm->movRFromBp(X64::RAX, $boxSlot);
                $this->tempTop = $tempBase;
                return;
            }
            $this->unsupported($node);
            $this->tempTop = $tempBase;
            return;
        }
        if (!($node->var instanceof Expr\Variable) || !is_string($node->var->name)
            || !($node->expr instanceof Expr\Variable) || !is_string($node->expr->name)) {
            $this->unsupported($node);
            return;
        }
        $target = $node->var->name;
        $source = $node->expr->name;
        // Capture the source facts before linking: a newly linked reference
        // becomes boxed, so callable by-reference metadata must be treated as
        // runtime-dependent by subsequent dynamic calls.
        $sourceType = $this->scope->getType($source);
        $sourceElemType = $this->scope->getElemType($source);
        $sourceCallableReturn = $this->scope->getCallableReturn($source);
        $sourceIsClosure = $this->scope->isClosureVar($source);
        $sourceIsGeneratorClosure = $this->scope->isGeneratorClosureVar($source);
        $sourceCallableByRef = $this->scope->getCallableByRef($source);
        // Rebinding the target detaches it from its previous alias group;
        // the source group remains intact and the new pair then shares facts.
        if ($target !== $source) {
            $this->scope->unlinkConstRefAlias($target);
        }
        $this->scope->linkConstRefAliases($target, $source);
        $this->scope->clearPreboxedUnique($target);
        $this->scope->clearPreboxedUnique($source);
        $this->scope->setType($target, $sourceType);
        $this->scope->setElemType($target, $sourceElemType);
        $this->scope->setCallableReturn($target, $sourceCallableReturn);
        $this->scope->setClosureVar($target, $sourceIsClosure);
        $this->scope->setGeneratorClosureVar($target, $sourceIsGeneratorClosure);
        $this->scope->setCallableByRef($target, $sourceCallableByRef);
        $this->scope->setConstString($target, $this->scope->getConstString($source));
        $this->scope->setConstArray($target, $this->scope->getConstArray($source));
        $this->scope->setConstInt($target, $this->scope->getConstInt($source));
        $this->scope->setConstNull($target, $this->scope->isConstNull($source));
        if ($target === $source) {
            $this->emitBoxVar($target);
            return;
        }
        $this->emitBoxVar($source);
        $this->emitLoadVarRawIntoRax($source);          // box pointer (untagged)
        // The source variable owns its box; the target releases whatever it
        // previously held and acquires its own owner of the same box. When
        // both already alias the same box, the store is a no-op.
        $this->scope->clearPreboxedUnique($target);
        $this->emitStoreBoxPtrToVar($target, false);
    }

    /**
     * Compile a call expression whose raw reference-box result is wanted
     * (`$x = &call()`). The result is normalized to a borrowed reference box
     * in RAX: reference-returning routines pass their box through, ordinary
     * routines wrap the returned value in a fresh box.
     */
    private function compileCallExprWantRef(Node $expr): void
    {
        if ($expr instanceof Expr\FuncCall) {
            $this->compileFuncCall($expr, true);
            return;
        }
        if ($expr instanceof Expr\MethodCall) {
            $this->compileMethodCall($expr, true);
            return;
        }
        if ($expr instanceof Expr\StaticCall) {
            $this->compileStaticCall($expr, true);
            return;
        }
        $this->compileExpr($expr);
        $this->emitCallResultPrepare(true);
        $this->emitTempAdoptRax();
    }

    /** Case-insensitive lookup of a declared class/enum name. */
    private function findClassKey(string $name): ?string
    {
        if (isset($this->classes[$name])) return $name;
        foreach ($this->classes as $k => $_) {
            if (strcasecmp($k, $name) === 0) return $k;
        }
        return null;
    }

    /** Case-insensitive lookup of a declared interface name. */
    private function findInterfaceKey(string $name): ?string
    {
        foreach ([$this->interfaces, $this->rawInterfaces] as $map) {
            if (isset($map[$name])) return $name;
            foreach ($map as $k => $_) {
                if (strcasecmp($k, $name) === 0) return $k;
            }
        }
        return null;
    }

    /** Compile-time `is_a` relation (class/interface/enum $cls against $target). */
    private function typeIsA(string $cls, string $target): bool
    {
        $ck = $this->findClassKey($cls);
        if ($ck !== null) {
            if (strcasecmp($ck, $target) === 0) return true;
            $info = $this->classes[$ck];
            foreach ($info['ancestors'] ?? [] as $a) {
                if (strcasecmp($a, $target) === 0) return true;
            }
            foreach ($info['interfaces'] ?? [] as $i) {
                if (strcasecmp($i, $target) === 0) return true;
                if (isset($this->rawInterfaces[$i]) || isset($this->interfaces[$i])) {
                    foreach ($this->interfaceClosure($i) as $x) {
                        if (strcasecmp($x, $target) === 0) return true;
                    }
                }
            }
            return false;
        }
        $ik = $this->findInterfaceKey($cls);
        if ($ik !== null) {
            if (strcasecmp($ik, $target) === 0) return true;
            if (isset($this->rawInterfaces[$ik]) || isset($this->interfaces[$ik])) {
                foreach ($this->interfaceClosure($ik) as $x) {
                    if (strcasecmp($x, $target) === 0) return true;
                }
            }
        }
        return false;
    }

    private function typeIsSubclassOf(string $cls, string $target): bool
    {
        if (strcasecmp($cls, $target) === 0) return false;
        return $this->typeIsA($cls, $target);
    }

    private function constBoolValue(Node $expr): ?bool
    {
        if ($expr instanceof Expr\ConstFetch) {
            $l = strtolower($expr->name->toString());
            if ($l === 'true') return true;
            if ($l === 'false' || $l === 'null') return false;
        }
        return null;
    }

    /**
     * Compile get_class/get_parent_class/method_exists/property_exists/
     * is_a/is_subclass_of. Uses compile-time class metadata plus runtime
     * class-id helpers where the subject is an object expression.
     */
    private function emitStringArray(array $names, bool $assoc): void
    {
        $items = [];
        foreach ($names as $name) {
            $s = (string)$name;
            $v = new Scalar\String_($s);
            if ($assoc) $items[] = new Node\ArrayItem($v, new Scalar\String_($s));
            else $items[] = new Node\ArrayItem($v);
        }
        $this->compileExpr(new Expr\Array_($items));
    }

    private function compileClassIntrospection(Expr\FuncCall $node, string $name): bool
    {
        $asm = $this->asm;
        $args = array_values($node->args);
        if ($this->hasSpreadArgs($args)) return false;
        foreach ($args as $a) {
            if (!($a instanceof Node\Arg) || $a->name !== null) return false;
        }
        $n = count($args);

        if ($name === 'get_class') {
            if ($n === 0) {
                if ($this->currentClass !== null) $this->emitLiteralString($this->currentClass);
                else $asm->movImm(X64::RAX, Value::FALSE_);
                return true;
            }
            if ($n === 1) {
                $this->compileExpr($args[0]->value);
                $asm->movRR(X64::RCX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('__aot_class_name');
                $asm->addImm(X64::RSP, 32);
                return true;
            }
            return false;
        }

        if ($name === 'get_called_class') {
            if ($n !== 0) return false;
            if ($this->currentClass === null) {
                $asm->movImm(X64::RAX, Value::FALSE_);
                return true;
            }
            $this->emitLoadLsbClass($this->currentClass);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('__aot_class_name_id');
            $asm->addImm(X64::RSP, 32);
            return true;
        }

        if ($name === 'get_parent_class') {
            if ($n === 0) {
                $parent = ($this->currentClass !== null)
                    ? ($this->classes[$this->currentClass]['ancestors'][1] ?? null) : null;
                if ($parent !== null) $this->emitLiteralString($parent);
                else $asm->movImm(X64::RAX, Value::FALSE_);
                return true;
            }
            if ($n === 1) {
                $arg = $args[0]->value;
                if ($arg instanceof Scalar\String_) {
                    $key = $this->findClassKey(ltrim($arg->value, '\\'));
                    $parent = $key !== null ? ($this->classes[$key]['ancestors'][1] ?? null) : null;
                    if ($parent !== null) $this->emitLiteralString($parent);
                    else $asm->movImm(X64::RAX, Value::FALSE_);
                    return true;
                }
                $this->compileExpr($arg);
                $asm->movRR(X64::RCX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('__aot_class_parent');
                $asm->addImm(X64::RSP, 32);
                return true;
            }
            return false;
        }

        if ($name === 'class_uses') {
            if ($n < 1 || $n > 2) return false;
            $arg = $args[0]->value;
            if ($n === 2) $this->compileExpr($args[1]->value);
            $traits = null;
            if ($arg instanceof Scalar\String_) {
                $raw = ltrim($arg->value, '\\');
                $ck = $this->findClassKey($raw);
                if ($ck !== null) {
                    $traits = $this->directTraits[$ck] ?? [];
                } else {
                    $tk = null;
                    foreach ($this->directTraits as $k => $_) {
                        if (strcasecmp($k, $raw) === 0) { $tk = $k; break; }
                    }
                    if ($tk !== null) $traits = $this->directTraits[$tk];
                }
            } else {
                $ic = $this->inferClass($arg);
                $this->compileExpr($arg);
                if ($ic !== null) {
                    $ck = $this->findClassKey($ic);
                    if ($ck !== null) $traits = $this->directTraits[$ck] ?? [];
                }
            }
            if ($traits === null) {
                $asm->movImm(X64::RAX, Value::FALSE_);
            } else {
                $this->emitStringArray($traits, true);
            }
            return true;
        }

        if ($name === 'get_class_vars') {
            if ($n !== 1) return false;
            $arg = $args[0]->value;
            $cls = null;
            if ($arg instanceof Scalar\String_) {
                $raw = ltrim($arg->value, '\\');
                $cls = $this->findClassKey($raw);
            } else {
                $this->compileExpr($arg);
            }
            if ($cls === null) {
                $asm->movImm(X64::RAX, Value::FALSE_);
                return true;
            }
            $info = $this->classes[$cls];
            $own = [];
            $inh = [];
            foreach (($info['props'] ?? []) as $pname) {
                $vis = $info['propVisibility'][$pname] ?? 'public';
                if ($vis !== 'public') continue;
                $owner = $info['propOwners'][$pname] ?? $cls;
                if ($owner === $cls) $own[] = $pname; else $inh[] = $pname;
            }
            $ownStatic = [];
            $inhStatic = [];
            foreach (($info['staticProps'] ?? []) as $pname => $meta) {
                if (($meta['visibility'] ?? 'public') !== 'public') continue;
                if (($meta['owner'] ?? $cls) === $cls) $ownStatic[] = $pname; else $inhStatic[] = $pname;
            }
            $items = [];
            foreach (array_merge($own, $inh) as $pname) {
                $def = $info['propDefaults'][$pname] ?? null;
                if ($def === null) $def = new Expr\ConstFetch(new Node\Name('null'));
                $items[] = new Node\ArrayItem($def, new Scalar\String_($pname));
            }
            foreach (array_merge($ownStatic, $inhStatic) as $pname) {
                $meta = $info['staticProps'][$pname];
                $def = $meta['default'] ?? null;
                if ($def === null) $def = new Expr\ConstFetch(new Node\Name('null'));
                $items[] = new Node\ArrayItem($def, new Scalar\String_($pname));
            }
            $oldClassCtx = $this->currentClass;
            $this->currentClass = $cls;
            $this->compileExpr(new Expr\Array_($items));
            $this->currentClass = $oldClassCtx;
            return true;
        }

        if ($name === 'get_declared_classes') {
            if ($n !== 0) return false;
            $names = array_keys($this->classes);
            $this->emitStringArray($names, false);
            return true;
        }

        if ($name === 'get_declared_interfaces') {
            if ($n !== 0) return false;
            $names = array_keys($this->rawInterfaces);
            foreach (array_keys($this->interfaces) as $iname) {
                if (!in_array($iname, $names, true)) $names[] = $iname;
            }
            $this->emitStringArray($names, false);
            return true;
        }

        if ($name === 'get_declared_traits') {
            if ($n !== 0) return false;
            $this->emitStringArray(array_keys($this->rawTraits), false);
            return true;
        }

        if ($name === 'get_defined_functions') {
            if ($n !== 0) return false;
            $builtinNames = [
                'strlen', 'count', 'define', 'defined', 'constant', 'function_exists',
                'class_exists', 'interface_exists', 'trait_exists', 'enum_exists',
                'get_class', 'get_parent_class', 'get_called_class', 'get_class_methods',
                'get_class_vars', 'class_implements', 'class_parents', 'class_uses',
                'method_exists', 'property_exists', 'is_a', 'is_subclass_of',
                'get_declared_classes', 'get_declared_interfaces', 'get_declared_traits',
                'get_defined_functions', 'get_defined_constants', 'get_included_files', 'call_user_func',
                'call_user_func_array', 'compact', 'extract', 'get_defined_vars',
                'is_callable',
            ];
            $internalItems = [];
            foreach ($builtinNames as $bn) {
                $internalItems[] = new Node\ArrayItem(new Scalar\String_($bn));
            }
            $userItems = [];
            $seenUser = [];
            foreach ($this->userFunctionNames as $un) {
                $ul = strtolower($un);
                if (isset($seenUser[$ul])) continue;
                $seenUser[$ul] = true;
                $userItems[] = new Node\ArrayItem(new Scalar\String_($un));
            }
            $rootItems = [
                new Node\ArrayItem(new Expr\Array_($internalItems), new Scalar\String_('internal')),
                new Node\ArrayItem(new Expr\Array_($userItems), new Scalar\String_('user')),
            ];
            $this->compileExpr(new Expr\Array_($rootItems));
            return true;
        }

        if ($name === 'get_defined_constants') {
            if ($n > 1) return false;
            $flatItems = [];
            $catItems = [];
            $catOf = function (string $cname): string {
                $prefixes = [
                    'PREG_' => 'pcre', 'JSON_' => 'json', 'FILTER_' => 'filter',
                    'INPUT_' => 'filter', 'MB_CASE_' => 'mbstring', 'CAL_' => 'calendar',
                    'PASSWORD_' => 'openssl', 'OPENSSL_' => 'openssl', 'HASH_' => 'hash',
                    'INI_' => 'standard', 'ENT_' => 'standard', 'HTML_' => 'standard',
                    'FILE_' => 'standard', 'PATHINFO_' => 'standard', 'SCANDIR_' => 'standard',
                    'GLOB_' => 'standard', 'FNM_' => 'standard', 'LC_' => 'standard',
                    'STREAM_' => 'standard', 'CURL' => 'curl', 'PDO' => 'pdo',
                    'WS_' => 'sockets', 'AF_INET' => 'sockets', 'SOL_' => 'sockets',
                    'SO_' => 'sockets', 'IPPROTO_' => 'sockets',
                ];
                foreach ($prefixes as $prefix => $cat) {
                    if (strncmp($cname, $prefix, strlen($prefix)) === 0) return $cat;
                }
                return 'Core';
            };
            foreach ($this->allKnownConstantNames() as $cname) {
                $info = $this->builtinConstant($cname);
                if ($info === null) continue;
                $val = null;
                if ($info[0] === 'int') $val = new Scalar\Int_($info[1]);
                elseif ($info[0] === 'str') $val = new Scalar\String_($info[1]);
                elseif ($info[0] === 'float' && is_finite($info[1])) $val = new Scalar\Float_($info[1]);
                if ($val === null) continue;
                $flatItems[] = new Node\ArrayItem($val, new Scalar\String_($cname));
                $cat = $catOf($cname);
                if (!isset($catItems[$cat])) $catItems[$cat] = [];
                $catItems[$cat][] = new Node\ArrayItem($val, new Scalar\String_($cname));
            }
            $flatExpr = new Expr\Array_($flatItems);
            $catArray = [];
            foreach ($catItems as $cat => $items) {
                $catArray[] = new Node\ArrayItem(new Expr\Array_($items), new Scalar\String_($cat));
            }
            $catExpr = new Expr\Array_($catArray);
            if ($n === 0) {
                $this->compileExpr($flatExpr);
                return true;
            }
            $this->compileExpr($args[0]->value);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_to_bool');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $flatLabel = $this->scope->label('gdconst_flat');
            $doneLabel = $this->scope->label('gdconst_done');
            $asm->je($flatLabel);
            $this->compileExpr($catExpr);
            $asm->jmp($doneLabel);
            $asm->label($flatLabel);
            $this->compileExpr($flatExpr);
            $asm->label($doneLabel);
            return true;
        }

        if ($name === 'get_included_files') {
            if ($n !== 0) return false;
            $items = [];
            foreach ($this->includedFiles as $ifile) {
                if ($ifile === '') continue;
                $items[] = new Node\ArrayItem(new Scalar\String_($ifile));
            }
            $this->compileExpr(new Expr\Array_($items));
            return true;
        }

        if ($name === 'get_class_methods' || $name === 'class_implements' || $name === 'class_parents') {
            if ($n !== 1) return false;
            $arg = $args[0]->value;
            $cls = null;
            if ($arg instanceof Scalar\String_) {
                $raw = ltrim($arg->value, '\\');
                $cls = $this->findClassKey($raw) ?? $this->findInterfaceKey($raw);
            } else {
                $ic = $this->inferClass($arg);
                $this->compileExpr($arg);
                if ($ic !== null) $cls = $this->findClassKey($ic) ?? $this->findInterfaceKey($ic);
            }
            if ($name === 'get_class_methods') {
                $mets = [];
                if ($cls !== null) {
                    if (isset($this->classes[$cls])) $mets = $this->classes[$cls]['methods'] ?? [];
                    elseif (isset($this->interfaces[$cls])) $mets = $this->interfaces[$cls]['methods'] ?? [];
                }
                $names = [];
                $ownNames = [];
                foreach ($mets as $mkey => $meta) {
                    if (is_array($meta)) {
                        $vis = $meta['visibility'] ?? 'public';
                        if ($vis !== 'public') continue;
                        $mn = $meta['name'] ?? (string)$mkey;
                        if (($meta['owner'] ?? '') === $cls) $ownNames[] = $mn;
                        else $names[] = $mn;
                    } else {
                        $names[] = (string)$mkey;
                    }
                }
                $this->emitStringArray(array_merge($ownNames, $names), false);
                return true;
            }
            $names = [];
            if ($cls !== null) {
                if ($name === 'class_implements') {
                    if (isset($this->classes[$cls])) $names = $this->classes[$cls]['interfaces'] ?? [];
                    elseif (isset($this->interfaces[$cls])) $names = $this->interfaces[$cls]['parents'] ?? [];
                } elseif (isset($this->classes[$cls])) {
                    $anc = $this->classes[$cls]['ancestors'] ?? [];
                    $names = array_slice($anc, 1);
                }
            }
            $map = [];
            foreach ($names as $pn) $map[$pn] = true;
            $this->emitStringArray(array_keys($map), true);
            return true;
        }

        if ($name === 'method_exists' || $name === 'property_exists') {
            if ($n !== 2) return false;
            $subj = $args[0]->value;
            $mem = $args[1]->value;
            $cls = null;
            if ($subj instanceof Scalar\String_) {
                $s = ltrim($subj->value, '\\');
                $cls = $this->findClassKey($s) ?? $this->findInterfaceKey($s);
            } else {
                $cls = $this->inferClass($subj);
                if ($cls !== null) $cls = $this->findClassKey($cls) ?? $this->findInterfaceKey($cls);
                $this->compileExpr($subj);
            }
            if ($name === 'method_exists' && $mem instanceof Scalar\String_
                && $cls === null && !($subj instanceof Scalar\String_)) {
                // Runtime vtable lookup when the receiver's class is not
                // statically known (untyped variables, unserialize results...).
                $slot = $this->methodSlots[strtolower($mem->value)] ?? null;
                if ($slot !== null) {
                    $asm->movRR(X64::RCX, X64::RAX);
                    $asm->movImm(X64::RDX, $slot);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('__aot_method_exists_slot');
                    $asm->addImm(X64::RSP, 32);
                    return true;
                }
                $asm->movImm(X64::RAX, Value::FALSE_);
                return true;
            }
            if (!($mem instanceof Scalar\String_) || $cls === null) {
                if (!($mem instanceof Scalar\String_)) $this->compileExpr($mem);
                $asm->movImm(X64::RAX, Value::FALSE_);
                return true;
            }
            $ok = false;
            if ($name === 'method_exists') {
                $ok = $this->hasMethod($cls, $mem->value);
            } else {
                $info = $this->classes[$cls] ?? null;
                if ($info !== null) {
                    $ok = isset($info['propIndex'][$mem->value]) || isset($info['staticProps'][$mem->value]);
                }
            }
            $asm->movImm(X64::RAX, $ok ? Value::TRUE_ : Value::FALSE_);
            return true;
        }

        if ($name === 'is_a' || $name === 'is_subclass_of') {
            if ($n < 2 || $n > 3) return false;
            $subj = $args[0]->value;
            $tgtNode = $args[1]->value;
            $allowString = false;
            if ($n === 3) $allowString = $this->constBoolValue($args[2]->value) ?? false;
            if (!($tgtNode instanceof Scalar\String_)) {
                $this->compileExpr($subj);
                $this->compileExpr($tgtNode);
                if ($n === 3) $this->compileExpr($args[2]->value);
                $asm->movImm(X64::RAX, Value::FALSE_);
                return true;
            }
            $target = ltrim($tgtNode->value, '\\');
            $strict = ($name === 'is_subclass_of');
            $ok = false;
            if ($subj instanceof Scalar\String_) {
                $sk = $this->findClassKey($subj->value) ?? $this->findInterfaceKey($subj->value);
                if ($sk !== null && $allowString) {
                    $ok = $strict ? $this->typeIsSubclassOf($sk, $target) : $this->typeIsA($sk, $target);
                }
            } else {
                $sc = $this->inferClass($subj);
                $this->compileExpr($subj);
                if ($sc !== null) {
                    $sk = $this->findClassKey($sc) ?? $this->findInterfaceKey($sc);
                    if ($sk !== null) {
                        $ok = $strict ? $this->typeIsSubclassOf($sk, $target) : $this->typeIsA($sk, $target);
                    }
                }
            }
            $asm->movImm(X64::RAX, $ok ? Value::TRUE_ : Value::FALSE_);
            return true;
        }
        return false;
    }

    /**
     * call_user_func() / call_user_func_array() lowered to a direct or
     * dynamic call. Supports literal function names, literal [obj/class,
     * method] arrays, closures/arrow functions, first-class callables and
     * variables known to hold a closure.
     */
    private function compileCallUserFunc(Expr\FuncCall $node, bool $arrayArgs, bool $wantRef = false): bool
    {
        $args = array_values($node->args);
        if (empty($args) || !($args[0] instanceof Node\Arg)
            || $args[0]->unpack || $args[0]->name !== null) {
            return false;
        }
        $cb = $args[0]->value;
        $rest = array_slice($args, 1);
        if ($arrayArgs) {
            if (count($rest) !== 1 || !($rest[0] instanceof Node\Arg)
                || $rest[0]->name !== null || $rest[0]->unpack) {
                return false;
            }
            $callArgs = [new Node\Arg($rest[0]->value, false, true)];
        } else {
            $callArgs = $rest;
        }
        $cbStr = $this->constStringOf($cb);
        if ($cbStr !== null) {
            $fn = ltrim($cbStr, '\\');
            if ($fn === '') return false;
            $this->compileFuncCall(new Expr\FuncCall(new Node\Name($fn), $callArgs), $wantRef);
            return true;
        }
        if ($cb instanceof Expr\Array_ && count($cb->items) === 2
            && $cb->items[0] instanceof Node\ArrayItem && $cb->items[1] instanceof Node\ArrayItem
            && empty($cb->items[0]->unpack) && empty($cb->items[1]->unpack)) {
            $receiver = $cb->items[0]->value;
            $mname = $cb->items[1]->value instanceof Scalar\String_
                ? $cb->items[1]->value->value
                : $this->constStringOf($cb->items[1]->value);
            if ($mname === null || $mname === '') return false;
            $recvStr = $receiver instanceof Scalar\String_
                ? $receiver->value
                : $this->constStringOf($receiver);
            // A [SomeClass::class, 'method'] callable is a static callback.
            // Treat the ::class expression as its class name rather than
            // compiling it as an object receiver for an instance method call.
            if ($recvStr === null && $receiver instanceof Expr\ClassConstFetch
                && $receiver->name instanceof Node\Identifier
                && strtolower($receiver->name->toString()) === 'class'
                && $receiver->class instanceof Node\Name) {
                $recvStr = $receiver->class->toString();
            }
            if ($recvStr !== null) {
                $this->compileStaticCall(new Expr\StaticCall(
                    new Node\Name(ltrim($recvStr, '\\')),
                    new Node\Identifier($mname), $callArgs), $wantRef);
                return true;
            }
            $this->compileMethodCall(new Expr\MethodCall($receiver, new Node\Identifier($mname), $callArgs), $wantRef);
            return true;
        }
        $invokeCls = $this->inferClass($cb);
        $isCallableExpr = $cb instanceof Expr\Closure || $cb instanceof Expr\ArrowFunction
            || $this->isFirstClassCallableExpr($cb)
            || ($cb instanceof Expr\Variable && is_string($cb->name))
            || ($invokeCls !== null && isset($this->classes[$invokeCls]['methods']['__invoke']));
        if ($isCallableExpr) {
            $this->compileFuncCall(new Expr\FuncCall($cb, $callArgs), $wantRef);
            return true;
        }
        return false;
    }

    /** Collect free variables in $node that exist in scope and aren't params. */
    private function collectFreeVars(Node $node, array $params): array
    {
        $paramNames = [];
        foreach ($params as $p) $paramNames[] = $p->var->name;

        $found = [];
        $stack = [$node];
        while (!empty($stack)) {
            $n = array_pop($stack);
            if ($n instanceof Expr\Variable && is_string($n->name)) {
                $found[$n->name] = true;
                continue; // don't descend into variable name
            }
            foreach ($this->subNodeNames($n) as $sub) {
                $v = $n->$sub;
                if ($v instanceof Node) {
                    $stack[] = $v;
                } elseif (is_array($v)) {
                    foreach ($v as $item) if ($item instanceof Node) $stack[] = $item;
                }
            }
        }

        $out = [];
        foreach ($found as $name => $_) {
            if (in_array($name, $paramNames, true)) continue;
            if (strpos($name, '__scratch') === 0) continue;
            if ($this->scope->has($name)) $out[] = $name;
        }
        return $out;
    }

    // ---------------------------------------------------------------------
    // Exceptions: try / catch / finally / throw
    // ---------------------------------------------------------------------

    /** Pop $this->tryDepth - $targetDepth active exception handlers. */
    private function emitTryPops(int $targetDepth): void
    {
        for ($n = $this->tryDepth - $targetDepth; $n > 0; $n--) {
            $this->asm->subImm(X64::RSP, 32);
            $this->asm->call('rt_try_pop');
            $this->asm->addImm(X64::RSP, 32);
        }
    }

    /**
     * Unwind handlers from the current depth down to $targetDepth. When an
     * inline `finally` body is pending, pop the handler and execute that body
     * before continuing. If $preserveRax is set the pending return value is
     * saved in a scratch slot and restored after all finally bodies finish.
     * Compile-time tryDepth is preserved so subsequent (possibly unreachable)
     * statements still see the lexical nesting.
     */
    private function emitUnwind(
        int $targetDepth,
        bool $preserveRax = false,
        bool $sharePendingReturn = false
    ): void
    {
        $asm = $this->asm;
        $savedDepth = $this->tryDepth;
        $needsFinally = false;
        for ($d = $savedDepth; $d > $targetDepth; $d--) {
            if (isset($this->finallyByDepth[$d])) { $needsFinally = true; break; }
        }
        $valueSlot = null;
        if ($preserveRax && $needsFinally) {
            $slotIndex = 120 + $this->pendingReturnDepth;
            if ($slotIndex >= 160) {
                throw new \RuntimeException('Nested pending return owner depth exceeds the reserved scratch slots');
            }
            $valueSlot = $this->scope->scratch($slotIndex);
            $this->pendingReturnDepth++;
            $asm->movToBp($valueSlot, X64::RAX);
            // Borrowed storage reads need an extra owner while finally code
            // may mutate the source. Fresh expression results already carry one.
            if ($sharePendingReturn) $this->emitShareSlot($valueSlot);
        }
        for ($d = $savedDepth; $d > $targetDepth; $d--) {
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_try_pop');
            $asm->addImm(X64::RSP, 32);
            if (isset($this->finallyByDepth[$d])) {
                $stmts = $this->finallyByDepth[$d];
                unset($this->finallyByDepth[$d]);
                $this->tryDepth = $d - 1;
                $this->compileStatements($stmts);
                $this->tryDepth = $d - 1;
                $this->finallyByDepth[$d] = $stmts;
            }
        }
        if ($valueSlot !== null) {
            // Transfer the pending owner back to RAX and clear its frame slot.
            $asm->movRFromBp(X64::RAX, $valueSlot);
            $asm->movImm(X64::R10, Value::NULL_);
            $asm->movToBp($valueSlot, X64::R10);
            $this->pendingReturnDepth--;
        }
        $this->tryDepth = $savedDepth;
    }

    /**
     * Reserve independent exception-state slots for every try node in this
     * frame before frameSize() is emitted. Nested routines own their slots.
     */
    private function reserveTryExceptionSlots(array $nodes, Scope $scope): void
    {
        // Count try nodes, but do not assign slots in traversal order. The
        // self-hosted runtime must reserve identical frame offsets even if
        // associative-array iteration details differ between host and stage1.
        $count = 0;
        $stack = [];
        foreach ($nodes as $node) {
            if ($node instanceof Node) $stack[] = $node;
        }

        while (!empty($stack)) {
            $node = array_pop($stack);
            if ($node instanceof Stmt\Function_ || $node instanceof Stmt\ClassMethod
                || $node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction
                || $node instanceof Stmt\ClassLike) {
                continue;
            }
            if ($node instanceof Stmt\TryCatch
                && (!empty($node->catches) || $node->finally !== null)) {
                $count++;
            }
            foreach ($this->subNodeNames($node) as $name) {
                $value = $node->$name;
                if ($value instanceof Node) {
                    $stack[] = $value;
                } elseif (is_array($value)) {
                    foreach ($value as $child) {
                        if ($child instanceof Node) $stack[] = $child;
                    }
                }
            }
        }

        // Slots are keyed by compile-time nesting depth. Sibling try nodes
        // safely reuse a pair; nested try/finally constructs never do.
        for ($depth = 0; $depth < $count; $depth++) {
            $key = 'try:depth:' . $depth;
            $scope->reserveTempSlot($key . ':exception');
            $scope->reserveTempSlot($key . ':saved_exception');
        }
    }

    private function compileTryCatch(Stmt\TryCatch $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $outerDepth = $this->tryDepth;
        $hasCatch = !empty($node->catches);
        $hasFinally = $node->finally !== null;

        if (!$hasCatch && !$hasFinally) {
            $this->compileStatements($node->stmts);
            return;
        }

        // Reuse slots across siblings, but keep every nested try independent.
        $slotDepth = $this->trySlotDepth;
        $slotKey = 'try:depth:' . $slotDepth;
        $excSlot = $s->tempSlot($slotKey . ':exception');
        $savedExcSlot = $s->tempSlot($slotKey . ':saved_exception');
        // savedExcSlot owns the pending exception while a finally body runs
        // (including across a yield); excSlot is a borrowed catch-handler copy
        // and must not be subtracted as an ownership edge.
        $s->markGcTempSlot($savedExcSlot);
        $this->trySlotDepth++;

        $end = $s->label('try_end');
        $catchLabel = $s->label('try_catch');
        $finallyNormal = $s->label('finally_normal');
        $finallyExc = $s->label('finally_exc');

        $handlerTarget = $hasCatch ? $catchLabel : $finallyExc;

        // Install handler: rt_try_push(target address in RCX).
        $asm->leaRip(X64::RCX, $handlerTarget);
        $asm->zero(X64::RDX); // ordinary try/catch has no close continuation
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_try_push');
        $asm->addImm(X64::RSP, 32);

        $this->tryDepth = $outerDepth + 1;
        if ($hasFinally) $this->finallyByDepth[$outerDepth + 1] = $node->finally->stmts;
        $this->compileStatements($node->stmts);
        if ($hasFinally) unset($this->finallyByDepth[$outerDepth + 1]);

        // Normal completion: remove handler.
        $this->emitTryPops($outerDepth);
        $this->tryDepth = $outerDepth;
        if ($hasFinally) $asm->jmp($finallyNormal);
        else $asm->jmp($end);

        if ($hasCatch) {
            $asm->label($catchLabel);
            // A throw may have bypassed statement-end cleanup; drop owners
            // created by the failing statement before running catch code.
            $this->emitTempRestoreStatement();
            // Exception value was saved globally by rt_throw.
            $asm->leaRip(X64::R10, '__aot_exc');
            $asm->movRFromMem0(X64::RAX, X64::R10);
            $asm->movToBp($excSlot, X64::RAX);

            $catches = [];
            foreach ($node->catches as $catch) {
                $catches[] = [$catch, $s->label('catch_body')];
            }
            // A generator close unwind token must bypass catch matching and
            // flow straight to the finally/cleanup path. It is not a PHP
            // exception and user catches must never observe it.
            $catchNoMatch = $s->label('catch_no_match');
            $asm->movRFromBp(X64::RAX, $excSlot);
            $asm->cmpImm(X64::RAX, Value::CLOSE_TOKEN);
            $asm->je($catchNoMatch);
            // Type dispatch.
            foreach ($catches as [$catch, $bodyLabel]) {
                $this->compileCatchCheck($catch, $bodyLabel, $excSlot);
            }
            // No catch matched.
            $asm->label($catchNoMatch);
            if ($hasFinally) {
                $asm->jmp($finallyExc);
            } else {
                $asm->movRFromBp(X64::RCX, $excSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_throw');
                $asm->addImm(X64::RSP, 32);
            }

            // Catch bodies.
            foreach ($catches as [$catch, $bodyLabel]) {
                $asm->label($bodyLabel);
                if ($hasFinally) {
                    // Install finally before binding the catch variable: replacing
                    // an existing local can run its destructor, which may throw.
                    $asm->leaRip(X64::RCX, $finallyExc);
                    $asm->zero(X64::RDX); // ordinary exception continuation only
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_try_push');
                    $asm->addImm(X64::RSP, 32);
                    $this->tryDepth = $outerDepth + 1;
                    $this->finallyByDepth[$outerDepth + 1] = $node->finally->stmts;
                }
                if ($catch->var instanceof Expr\Variable && is_string($catch->var->name)) {
                    $s->declare($catch->var->name);
                    $asm->movRFromBp(X64::RAX, $excSlot);
                    $this->emitStoreRaxToVar($catch->var->name);
                    // The catch variable now owns the exception; release the
                    // pending-exception cell's owner so the object can be
                    // destroyed when the catch variable leaves scope.
                    $asm->leaRip(X64::R10, '__aot_exc');
                    $asm->movRFromMem0(X64::RCX, X64::R10);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_release');
                    $asm->addImm(X64::RSP, 32);
                    $asm->leaRip(X64::R10, '__aot_exc');
                    $asm->movImm(X64::R11, Value::NULL_);
                    $asm->movMem0FromR(X64::R10, X64::R11);
                    $s->setConstString($catch->var->name, null);
                    // Infer a declared catch type for static method dispatch.
                    $catchType = null;
                    foreach ($catch->types as $t) {
                        if (!($t instanceof Node\Name)) continue;
                        $tn = $t->toString();
                        if ($tn === 'self' && $this->currentClass !== null) $tn = $this->currentClass;
                        if (isset($this->classes[$tn])) { $catchType = $tn; break; }
                    }
                    $s->setType($catch->var->name, $catchType);
                }
                if ($hasFinally) {
                    $this->compileStatements($catch->stmts);
                    unset($this->finallyByDepth[$outerDepth + 1]);
                    $this->emitTryPops($outerDepth);
                    $this->tryDepth = $outerDepth;
                    $asm->jmp($finallyNormal);
                } else {
                    $this->compileStatements($catch->stmts);
                    $asm->jmp($end);
                }
            }
        }

        if ($hasFinally) {
            $asm->label($finallyNormal);
            $this->compileStatements($node->finally->stmts);
            $asm->jmp($end);

            $asm->label($finallyExc);
            $this->emitTempRestoreStatement();
            // PHP 8.6 clears the active exception while a finally body runs.
            // Throws caught inside finally therefore do not chain the saved
            // exception; only an exception escaping finally receives it as
            // Throwable::previous.
            $asm->leaRip(X64::R10, '__aot_exc');
            $asm->movRFromMem0(X64::RAX, X64::R10);
            $asm->movToBp($savedExcSlot, X64::RAX);
            $this->emitShareSlot($savedExcSlot);
            $asm->leaRip(X64::R10, '__aot_exc');
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->movMem0FromR(X64::R10, X64::RAX);
            $finallyEscape = $s->label('finally_escape');
            $asm->leaRip(X64::RCX, $finallyEscape);
            $asm->zero(X64::RDX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_try_push');
            $asm->addImm(X64::RSP, 32);
            $this->compileStatements($node->finally->stmts);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_try_pop');
            $asm->addImm(X64::RSP, 32);
            // Finally completed normally: restore the saved exception.
            $asm->movRFromBp(X64::RCX, $savedExcSlot);
            $asm->movImm(X64::R10, Value::NULL_);
            $asm->movToBp($savedExcSlot, X64::R10);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_throw_take');
            $asm->addImm(X64::RSP, 32);
            // Finally exited by throwing: chain the saved exception as
            // previous of the escaping exception and release the saved owner.
            $asm->label($finallyEscape);
            $asm->movRFromBp(X64::R10, $savedExcSlot);
            $asm->movImm(X64::R11, Value::NULL_);
            $asm->movToBp($savedExcSlot, X64::R11);
            $asm->leaRip(X64::R11, '__aot_exc');
            $asm->movRFromMem0(X64::RCX, X64::R11); // new exception
            $asm->movRR(X64::RDX, X64::R10);        // saved exception
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_exception_set_previous');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::RCX, X64::R10);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $asm->leaRip(X64::R10, '__aot_exc');
            $asm->movRFromMem0(X64::RCX, X64::R10);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_throw');
            $asm->addImm(X64::RSP, 32);
            $asm->int3();
        }
        $asm->label($end);
        $this->trySlotDepth--;
    }

    /**
     * Emit a check for one catch clause. Jumps to $matchLabel on match, falls
     * through otherwise. Unknown / builtin exception class names match any
     * thrown value; declared classes compare runtime classId + descendants.
     */
    private function compileCatchCheck(Stmt\Catch_ $catch, string $matchLabel, int $excSlot): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $next = $s->label('catch_type_next');

        $known = [];
        foreach ($catch->types as $type) {
            if (!($type instanceof Node\Name)) {
                $asm->jmp($matchLabel);
                return;
            }
            $name = $type->toString();
            if ($name === 'self' && $this->currentClass !== null) $name = $this->currentClass;
            if (!isset($this->classes[$name])) {
                // Builtin/unknown exception class: match any value.
                $asm->jmp($matchLabel);
                return;
            }
            $known[] = $name;
        }
        if (empty($known)) {
            $asm->jmp($matchLabel);
            return;
        }

        $asm->movRFromBp(X64::RAX, $excSlot);
        // Non-object thrown values (our relaxed throw permits any value) match
        // the first catch clause.
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->jne($matchLabel);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je($matchLabel);
        // Must be an object (type tag 3), not string/array/closure.
        $asm->movRFromMem0(X64::R10, X64::RAX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->jne($matchLabel);
        $asm->movRFromMem32(X64::R10, X64::RAX, Value::OBJECT_CLASS_ID_OFFSET); // runtime classId
        foreach ($known as $cls) {
            $ids = $this->classes[$cls]['descendantIds'] ?? [$this->classes[$cls]['classId']];
            foreach ($ids as $did) {
                $asm->movImm(X64::R11, $did);
                $asm->cmpRR(X64::R10, X64::R11);
                $asm->je($matchLabel);
            }
        }
        $asm->label($next);
    }

    // ---------------------------------------------------------------------
    // Compile-time include / require resolution
    // ---------------------------------------------------------------------

    /**
     * Prepend minimal built-in declarations (exception classes and core
     * interfaces) when the program does not declare them itself.
     */
    /** Build the lower-case symbol/prefix maps used for lazy runtime injection. */
    private static function injectedSymbolMaps(): array
    {
        if (self::$injectedSymbolGroup === null) {
            $groups = [
                'async' => [
                    'CancelledException', 'CancellationToken', 'Future', 'Promise',
                    'Timer', 'Channel', 'Task', 'Scheduler', 'EventLoop',
                ],
                'thread' => [
                    'Mutex', 'ConditionVariable', 'Atomic', 'ThreadLocal', 'Thread',
                ],
                'pdo' => [
                    'PDO', 'PDOStatement', 'PDOException',
                ],
                'redis' => [
                    'Redis', 'RedisException', 'RedisCluster', 'RedisArray', 'RedisSentinel',
                ],
                'net' => [
                    '_aot_sock_addr', '_aot_sock_addr6', '_aot_sock_resolve_addr',
                    '_aot_sock_strip_brackets', '_aot_sock_url_host', '_aot_sock_af_inet6',
                    '_aot_h2_request', '_aot_h2_decode_headers', '_aot_h2_huff_decode',
                    '_aot_h2_huff_encode', '_aot_h2_encode_headers', '_aot_h2_encode_header',
                    '_aot_h2_settings_b64', '_aot_h2_find_static', '_aot_h2_find_dyn',
                    '_aot_h3_qpack_decode', '_aot_h3_qpack_encode', '_aot_h3_qpack_static',
                    '_aot_h3_qpack_dec_init', '_aot_h3_qpack_dec_insert',
                    '_aot_h3_qpack_dec_instruction', '_aot_h3_qdec_feed', '_aot_h3_qdec_feed_all',
                    '_aot_h3_request', '_aot_h3_parse_response_stream',
                    'Socket', 'Http', 'HttpRequest', 'HttpServer', 'Http3Server', 'CurlHandle',
                    'WebSocketConnection', 'WebSocketServer', 'WebSocketClient',
                    'socket_create', 'socket_bind', 'socket_listen', 'socket_accept',
                    'socket_connect', 'socket_read', 'socket_write', 'socket_send',
                    'socket_recv', 'socket_set_option', 'socket_get_option',
                    'socket_set_block', 'socket_set_nonblock', 'socket_poll',
                    'socket_shutdown', 'socket_close', 'socket_last_error',
                    'socket_strerror', 'fsockopen', 'pfsockopen', 'stream_socket_client',
                    'stream_socket_server', 'stream_socket_accept', 'stream_socket_shutdown',
                    'stream_socket_pair', 'stream_socket_recvfrom', 'stream_socket_sendto',
                    'stream_socket_get_name', 'stream_socket_enable_crypto',
                    'gethostbyname', 'gethostbynamel', 'get_headers',
                    'checkdnsrr', 'dns_check_record', 'dns_get_record', 'dns_get_mx',
                    'getmxrr', 'gethostbyaddr', 'gethostname',
                    'http_request', 'http_get', 'http_post',
                    'http_put', 'http_delete', 'curl_init', 'curl_setopt',
                    'curl_setopt_array', 'curl_exec', 'curl_getinfo', 'curl_errno',
                    'curl_error', 'curl_close', 'curl_version', 'curl_reset', 'curl_pause',
                    'curl_escape', 'curl_unescape', 'curl_strerror', 'curl_multi_strerror',
                    'curl_file_create', 'curl_share_init', 'curl_share_setopt',
                    'curl_share_close', 'curl_share_errno', 'curl_share_strerror',
                    'curl_multi_init', 'curl_multi_add_handle', 'curl_multi_remove_handle',
                    'curl_multi_exec', 'curl_multi_select', 'curl_multi_getcontent',
                    'curl_multi_info_read', 'curl_multi_errno', 'curl_multi_setopt',
                    'curl_multi_close', 'CURLFile', 'CurlShareHandle', 'CurlMultiHandle',
                    'websocket_accept_key',
                    'websocket_generate_key', 'websocket_encode_frame',
                ],
            ];
            $sym = [];
            $pre = [];
            foreach ($groups as $g => $names) {
                foreach ($names as $name) {
                    $l = strtolower($name);
                    $sym[$l] = $g;
                    if (strlen($l) >= 5) {
                        $p = substr($l, 0, 5);
                        if (!isset($pre[$p])) $pre[$p] = $g;
                    }
                }
            }
            self::$injectedSymbolGroup = $sym;
            self::$injectedPrefixGroup = $pre;
        }
        return [self::$injectedSymbolGroup, self::$injectedPrefixGroup];
    }

    /** Parse and cache one injected runtime declaration group. */
    private static function injectedGroupAst(string $group): array
    {
        if (isset(self::$injectedGroupAst[$group])) return self::$injectedGroupAst[$group];
        $src = '';
        if ($group === 'async') $src = AsyncRuntime::source();
        elseif ($group === 'thread') $src = ThreadRuntime::source();
        elseif ($group === 'net') $src = NetRuntime::source();
        elseif ($group === 'pdo') $src = PdoRuntime::source();
        elseif ($group === 'redis') $src = RedisRuntime::source();
        if (strncmp($src, '<?php', 5) === 0) $src = substr($src, 5);
        // Keep runtime injection on the same non-Emulative PHP 8 parser used
        // by parseIncludedFile(). The newest-version Emulative lexer can
        // retag fully-qualified names in these runtime sources and make the
        // Php8 grammar reject the injected declarations.
        $parser = new \PhpParser\Parser\Php8(new \PhpParser\Lexer());
        try {
            $nodes = $parser->parse('<?php' . "\n" . $src) ?? [];
        } catch (\PhpParser\Error $e) {
            throw new \RuntimeException(
                "Unable to parse injected runtime group '{$group}': " . $e->getMessage(),
                0,
                $e
            );
        }

        // A successful parser return is not sufficient: self-host compilation
        // must not silently accept an incomplete Redis declaration group.
        if ($group === 'redis') {
            $declared = [];
            foreach ($nodes as $node) {
                if ($node instanceof Stmt\ClassLike && $node->name !== null) {
                    $declared[strtolower($node->name->toString())] = true;
                }
            }
            $required = ['redisexception', '_aotrediserrorreply', 'redis', 'rediscluster', 'redisarray', 'redissentinel'];
            $missing = [];
            foreach ($required as $name) {
                if (!isset($declared[$name])) $missing[] = $name;
            }
            if (!empty($missing)) {
                throw new \RuntimeException(
                    "Injected runtime group 'redis' is missing declarations: " . implode(', ', $missing)
                );
            }
        }

        return self::$injectedGroupAst[$group] = $nodes;
    }

    /**
     * Determine which optional runtime declaration groups the program can
     * reference. Unused groups are neither parsed nor compiled, which saves
     * compile time, peak memory and generated binary size for ordinary
     * programs that do not use async/thread/network/PDO APIs.
     */
    private function detectInjectedGroups(array $ast): array
    {
        [$sym, $pre] = self::injectedSymbolMaps();
        $needed = ['async' => false, 'thread' => false, 'net' => false, 'pdo' => false, 'redis' => false];
        $stack = [];
        foreach ($ast as $root) if ($root instanceof Node) $stack[] = $root;
        while (!empty($stack)) {
            $n = array_pop($stack);
            if (!($n instanceof Node)) continue;
            if ($n instanceof Node\Name) {
                $lname = strtolower(ltrim($n->toString(), '\\'));
                $short = $lname;
                $pos = strrpos($lname, '\\');
                if ($pos !== false) $short = substr($lname, $pos + 1);
                if (isset($sym[$lname])) $needed[$sym[$lname]] = true;
                elseif (isset($sym[$short])) $needed[$sym[$short]] = true;
            } elseif ($n instanceof Scalar\String_) {
                $lval = strtolower($n->value);
                if (isset($sym[$lval])) {
                    $needed[$sym[$lval]] = true;
                } else {
                    $cpp = strpos($lval, '::');
                    if ($cpp !== false) {
                        $head = substr($lval, 0, $cpp);
                        if (isset($sym[$head])) $needed[$sym[$head]] = true;
                    }
                    if (strlen($lval) >= 5) {
                        $p5 = substr($lval, 0, 5);
                        if (isset($pre[$p5])) $needed[$pre[$p5]] = true;
                    }
                }
            } elseif (($n instanceof Expr\New_ && !($n->class instanceof Node\Name))
                || ($n instanceof Expr\StaticCall && !($n->class instanceof Node\Name))
                || ($n instanceof Expr\StaticPropertyFetch && !($n->class instanceof Node\Name))
                || ($n instanceof Expr\ClassConstFetch && !($n->class instanceof Node\Name))
                || ($n instanceof Expr\Instanceof_ && !($n->class instanceof Node\Name))) {
                // A runtime-selected class name could resolve to any injected
                // class; include all groups to preserve dynamic dispatch.
                return ['async' => true, 'thread' => true, 'net' => true, 'pdo' => true, 'redis' => true];
            }
            foreach ($this->subNodeNames($n) as $sub) {
                $v = $n->$sub;
                if ($v instanceof Node) $stack[] = $v;
                elseif (is_array($v)) {
                    foreach ($v as $child) if ($child instanceof Node) $stack[] = $child;
                }
            }
        }
        if ($needed['pdo'] || $needed['redis']) $needed['net'] = true;
        return $needed;
    }

    private function injectBuiltinExceptions(array $ast): array
    {
        $existing = [];
        $existingFns = [];
        foreach ($ast as $n) {
            if ($n instanceof Stmt\ClassLike) $existing[$n->name->toString()] = true;
            if ($n instanceof Stmt\Function_) $existingFns[strtolower($n->name->toString())] = true;
        }
        $needDt = false;
        $dtTriggers = [
            'datetime' => true, 'datetimeimmutable' => true, 'datetimeinterface' => true,
            'dateinterval' => true, 'datetimezone' => true,
            'date_create' => true, 'date_create_immutable' => true,
            'date_create_from_format' => true, 'date_format' => true,
            'date_add' => true, 'date_sub' => true, 'date_diff' => true,
            'date_interval_create_from_date_string' => true,
            'date_interval_format' => true, 'date_timestamp_get' => true,
            'date_timestamp_set' => true, 'date_date_set' => true,
            'date_time_set' => true, 'date_modify' => true,
            'date_offset_get' => true, 'date_timezone_get' => true,
            'date_timezone_set' => true, 'timezone_open' => true,
            'timezone_name_get' => true, 'timezone_offset_get' => true,
            'timezone_identifiers_list' => true,
        ];
        $todoDt = $ast;
        while ($todoDt && !$needDt) {
            $nd = array_pop($todoDt);
            if (!($nd instanceof Node)) continue;
            if ($nd instanceof Node\Name) {
                $ln = strtolower(ltrim($nd->toString(), '\\'));
                $pdot = strrpos($ln, '\\');
                if ($pdot !== false) $ln = substr($ln, $pdot + 1);
                if (isset($dtTriggers[$ln])) $needDt = true;
            } elseif ($nd instanceof Scalar\String_) {
                $ls = strtolower(ltrim($nd->value, '\\'));
                $pdot = strrpos($ls, '\\');
                if ($pdot !== false) $ls = substr($ls, $pdot + 1);
                if (isset($dtTriggers[$ls])) $needDt = true;
            } elseif ($nd instanceof Expr\FuncCall && $nd->name instanceof Node\Name) {
                $fn = strtolower($nd->name->toString());
                if (isset($dtTriggers[$fn])) $needDt = true;
            }
            foreach ($this->subNodeNames($nd) as $subName) {
                $ch = $nd->$subName;
                if ($ch instanceof Node) $todoDt[] = $ch;
                elseif (is_array($ch)) {
                    foreach ($ch as $item) if ($item instanceof Node) $todoDt[] = $item;
                }
            }
        }
        $src = '<?php'
            . ' interface Throwable { public function getMessage(); public function getCode(); public function getFile(); public function getLine(); public function getTrace(); public function getTraceAsString(); public function getPrevious(); }'
            . ' class Exception implements Throwable {'
            . '   public $message; public $code; public $file; public $line; public $previous; public $trace;'
            . '   function __construct($message = "", $code = 0, $previous = null) { $this->message = "" . $message; $this->code = $code; $this->previous = $previous; }'
            . '   function getMessage() { return $this->message; }'
            . '   function getCode() { return $this->code; }'
            . '   function getFile() { return $this->file; }'
            . '   function getLine() { return $this->line; }'
            . '   function getPrevious() { return $this->previous; }'
            . '   function getTrace() { return []; }'
            . '   function getTraceAsString() { return "#0 {main}"; }'
            . ' }'
            . ' class RuntimeException extends Exception {}'
            . ' class LogicException extends Exception {}'
            . ' class InvalidArgumentException extends LogicException {}'
            . ' class Error implements Throwable {'
            . '   public $message; public $code; public $file; public $line; public $previous; public $trace;'
            . '   function __construct($message = "", $code = 0, $previous = null) { $this->message = "" . $message; $this->code = $code; $this->previous = $previous; }'
            . '   function getMessage() { return $this->message; }'
            . '   function getCode() { return $this->code; }'
            . '   function getFile() { return $this->file; }'
            . '   function getLine() { return $this->line; }'
            . '   function getPrevious() { return $this->previous; }'
            . '   function getTrace() { return []; }'
            . '   function getTraceAsString() { return "#0 {main}"; }'
            . ' }'
            . ' class TypeError extends Error {}'
            . ' class stdClass {}'
            . ' interface Countable { public function count(): int; }'
            . ' interface ArrayAccess {'
            . '   public function offsetExists($offset): bool;'
            . '   public function offsetGet($offset): mixed;'
            . '   public function offsetSet($offset, $value): void;'
            . '   public function offsetUnset($offset): void;'
            . ' }'
            . ' interface Stringable { public function __toString(): string; }'
            . ' interface Traversable {}'
            . ' interface Iterator extends Traversable {'
            . '   public function current(): mixed;'
            . '   public function key(): mixed;'
            . '   public function next(): void;'
            . '   public function rewind(): void;'
            . '   public function valid(): bool;'
            . ' }'
            . ' interface IteratorAggregate extends Traversable {'
            . '   public function getIterator(): Traversable;'
            . ' }'
            . ' class Generator implements Iterator {'
            . '   public $__g_state; public $__g_rsp; public $__g_callerRsp;'
            . '   public $__g_stack; public $__g_body;'
            . '   public $__g_arg0; public $__g_arg1; public $__g_arg2; public $__g_arg3;'
            . '   public $__g_stackArgs; public $__g_stackArgN;'
            . '   public $__g_current; public $__g_key; public $__g_autoKey;'
            . '   public $__g_return; public $__g_sent; public $__g_action;'
            . '   public $__g_head; public $__g_callerHead; public $__g_primed;'
            . '   public $__g_advanced; public $__g_barrier; public $__g_busy;'
            . '   public $__g_frameHead; public $__g_callerFrameHead; public $__g_byRef;'
            . '   public function rewind(): void { __aot_gen_rewind($this); }'
            . '   public function valid(): bool { return __aot_gen_valid($this); }'
            . '   public function current(): mixed { return __aot_gen_current($this); }'
            . '   public function key(): mixed { return __aot_gen_key($this); }'
            . '   public function next(): void { __aot_gen_next($this); }'
            . '   public function send($value) { return __aot_gen_send($this, $value); }'
            . '   public function throw($exception) { return __aot_gen_throw($this, $exception); }'
            . '   public function getReturn() { return __aot_gen_getreturn($this); }'
            . '   public function close(): void { __aot_gen_close($this); }'
            . ' }'
            // Minimal SplObjectStorage shim used by php-parser to track object
            // sets (createdArrays / parenthesizedArrowFunctions). Only the API
            // php-parser needs is provided: offsetSet/offsetUnset/offsetExists
            // and Iterator-style foreach by object identity.
            . ' class SplObjectStorage implements Iterator {'
            . '   private $items; private $pos;'
            . '   function __construct() { $this->items = []; $this->pos = 0; }'
            . '   function offsetSet($obj) {'
            . '     foreach ($this->items as $x) { if ($x === $obj) return; }'
            . '     $this->items[] = $obj;'
            . '   }'
            . '   function offsetUnset($obj) {'
            . '     $out = [];'
            . '     foreach ($this->items as $x) { if ($x !== $obj) { $out[] = $x; } }'
            . '     $this->items = $out; if ($this->pos > count($out)) $this->pos = count($out);'
            . '   }'
            . '   function offsetExists($obj) {'
            . '     foreach ($this->items as $x) { if ($x === $obj) return true; }'
            . '     return false;'
            . '   }'
            . '   function rewind() { $this->pos = 0; }'
            . '   function valid() { return $this->pos < count($this->items); }'
            . '   function current() { return $this->items[$this->pos]; }'
            . '   function key() { return $this->pos; }'
            . '   function next() { $this->pos = $this->pos + 1; }'
            . ' }';
        // Parse only the always-present core declarations plus runtime groups
        // the program can actually reference. Parsed group ASTs are cached for
        // subsequent compilations in the same process (and user classes with
        // the same names still win via the $existing filter).
        $parseError = '';
        if (self::$injectedCoreAst === null) {
            // Keep runtime injection on the same non-Emulative PHP 8 parser used
            // by parseIncludedFile(). The newest-version Emulative lexer can
            // retag fully-qualified names in these runtime sources and make the
            // Php8 grammar reject the injected declarations.
            $parser = new \PhpParser\Parser\Php8(new \PhpParser\Lexer());
            try {
                self::$injectedCoreAst = $parser->parse($src) ?? [];
            } catch (\PhpParser\Error $e) {
                $parseError = $e->getMessage();
                self::$injectedCoreAst = [];
            }
        }
        $extra = self::$injectedCoreAst;
        if ($needDt) {
            if (self::$injectedDateTimeAst === null) {
                $dtParser = new \PhpParser\Parser\Php8(new \PhpParser\Lexer());
                $dtSource = <<<'AOT_DT_SRC'
<?php
interface DateTimeInterface {}
class DateTimeZone {
    public $tzName;
    public $tzOffset;
    function __construct($timezone) {
        $tz = '' . $timezone;
        $off = _aot_tz_parse($tz);
        if ($off === null) throw new Exception('DateTimeZone::__construct(): Unknown or bad timezone (' . $tz . ')');
        $this->tzName = $tz;
        $this->tzOffset = $off;
    }
    function getName() { return $this->tzName; }
    function getOffset($datetime = null) { return $this->tzOffset; }
    static function listIdentifiers($timezoneGroup = 2047, $countryCode = null) { return timezone_identifiers_list(); }
}
class DateInterval {
    public $y = 0;
    public $m = 0;
    public $d = 0;
    public $h = 0;
    public $i = 0;
    public $s = 0;
    public $f = 0.0;
    public $invert = 0;
    public $days = false;
    function __construct($duration = 'P0D') {
        $p = _aot_interval_parse_iso($duration);
        if ($p === null) throw new Exception('DateInterval::__construct(): Unknown or bad format (' . $duration . ')');
        $this->y = $p[0]; $this->m = $p[1]; $this->d = $p[2];
        $this->h = $p[3]; $this->i = $p[4]; $this->s = $p[5];
        $this->invert = 0; $this->days = false;
    }
    function format($format) { return _aot_interval_format($this, $format); }
    static function createFromDateString($datetime) { return _aot_interval_from_string($datetime); }
}
class DateTime implements DateTimeInterface {
    public $ts;
    public $tzName;
    public $tzOffset;
    function __construct($time = 'now', $timezone = null) {
        $this->tzName = null;
        $this->tzOffset = null;
        if ($timezone !== null) {
            if ($timezone instanceof DateTimeZone) {
                $this->tzName = $timezone->tzName;
                $this->tzOffset = $timezone->tzOffset;
            } elseif (is_string($timezone)) {
                $o = _aot_tz_parse($timezone);
                if ($o !== null) { $this->tzName = $timezone; $this->tzOffset = $o; }
            }
        }
        if ($this->tzOffset === null) {
            $this->tzOffset = __aot_tz_offset();
            $this->tzName = __aot_tz_name();
        }
        if (is_int($time)) { $this->ts = $time; return; }
        $s = '' . $time;
        $t = strtotime($s);
        if ($t === false) { $this->ts = 0; return; }
        $goff = __aot_tz_offset();
        if ($this->tzOffset !== $goff && $s !== '' && $s[0] !== '@') {
            $t = $t + $goff - $this->tzOffset;
        }
        $this->ts = $t;
    }
    function format($format) { return _aot_format_date('' . $format, $this->ts, $this->tzOffset, $this->tzName); }
    function getTimestamp() { return $this->ts; }
    function setTimestamp($timestamp) { $this->ts = intval($timestamp); return $this; }
    function getOffset() { return $this->tzOffset; }
    function getTimezone() { return new DateTimeZone($this->tzName); }
    function setTimezone($timezone) {
        $off = null;
        $name = null;
        if ($timezone instanceof DateTimeZone) {
            $off = $timezone->tzOffset;
            $name = $timezone->tzName;
        } elseif (is_string($timezone)) {
            $o = _aot_tz_parse($timezone);
            if ($o !== null) { $off = $o; $name = $timezone; }
        }
        if ($off === null) return false;
        $this->tzOffset = $off;
        $this->tzName = $name;
        return $this;
    }
    function modify($modifier) {
        $goff = __aot_tz_offset();
        $adj = $this->tzOffset - $goff;
        $t = strtotime('' . $modifier, $this->ts + $adj);
        if ($t !== false) $this->ts = $t - $adj;
        return $this;
    }
    function add($interval) {
        $eff = 1;
        if ($interval->invert) $eff = -1;
        $this->ts = _aot_datetime_shift($this->ts, $this->tzOffset, $interval->y, $interval->m, $interval->d, $interval->h, $interval->i, $interval->s, $eff);
        return $this;
    }
    function sub($interval) {
        $eff = -1;
        if ($interval->invert) $eff = 1;
        $this->ts = _aot_datetime_shift($this->ts, $this->tzOffset, $interval->y, $interval->m, $interval->d, $interval->h, $interval->i, $interval->s, $eff);
        return $this;
    }
    function setDate($year, $month, $day) {
        $this->ts = _aot_datetime_set_date($this->ts, $this->tzOffset, intval($year), intval($month), intval($day));
        return $this;
    }
    function setTime($hour, $minute, $second = 0, $microsecond = 0) {
        $this->ts = _aot_datetime_set_time($this->ts, $this->tzOffset, intval($hour), intval($minute), intval($second));
        return $this;
    }
    function setISODate($year, $week, $dayOfWeek = 1) {
        $this->ts = _aot_datetime_set_isodate($this->ts, $this->tzOffset, intval($year), intval($week), intval($dayOfWeek));
        return $this;
    }
    function diff($target, $absolute = false) { return _aot_datetime_diff_obj($this->ts, $this->tzOffset, $target, $absolute); }
    static function createFromFormat($format, $datetime, $timezone = null) {
        $off = __aot_tz_offset();
        $tzn = __aot_tz_name();
        if ($timezone !== null) {
            if ($timezone instanceof DateTimeZone) { $off = $timezone->tzOffset; $tzn = $timezone->tzName; }
            elseif (is_string($timezone)) { $o = _aot_tz_parse($timezone); if ($o !== null) { $off = $o; $tzn = $timezone; } }
        }
        $ts = _aot_datetime_parse_format('' . $format, '' . $datetime, $off);
        if ($ts === false) return false;
        $d = new DateTime($ts);
        $d->tzOffset = $off;
        $d->tzName = $tzn;
        return $d;
    }
    static function getLastErrors() { return date_get_last_errors(); }
}
class DateTimeImmutable implements DateTimeInterface {
    public $ts;
    public $tzName;
    public $tzOffset;
    function __construct($time = 'now', $timezone = null) {
        $this->tzName = null;
        $this->tzOffset = null;
        if ($timezone !== null) {
            if ($timezone instanceof DateTimeZone) {
                $this->tzName = $timezone->tzName;
                $this->tzOffset = $timezone->tzOffset;
            } elseif (is_string($timezone)) {
                $o = _aot_tz_parse($timezone);
                if ($o !== null) { $this->tzName = $timezone; $this->tzOffset = $o; }
            }
        }
        if ($this->tzOffset === null) {
            $this->tzOffset = __aot_tz_offset();
            $this->tzName = __aot_tz_name();
        }
        if (is_int($time)) { $this->ts = $time; return; }
        $s = '' . $time;
        $t = strtotime($s);
        if ($t === false) { $this->ts = 0; return; }
        $goff = __aot_tz_offset();
        if ($this->tzOffset !== $goff && $s !== '' && $s[0] !== '@') {
            $t = $t + $goff - $this->tzOffset;
        }
        $this->ts = $t;
    }
    function format($format) { return _aot_format_date('' . $format, $this->ts, $this->tzOffset, $this->tzName); }
    function getTimestamp() { return $this->ts; }
    function getOffset() { return $this->tzOffset; }
    function getTimezone() { return new DateTimeZone($this->tzName); }
    function setTimestamp($timestamp) {
        $n = clone $this;
        $n->ts = intval($timestamp);
        return $n;
    }
    function setTimezone($timezone) {
        $off = null;
        $name = null;
        if ($timezone instanceof DateTimeZone) {
            $off = $timezone->tzOffset;
            $name = $timezone->tzName;
        } elseif (is_string($timezone)) {
            $o = _aot_tz_parse($timezone);
            if ($o !== null) { $off = $o; $name = $timezone; }
        }
        if ($off === null) return false;
        $n = clone $this;
        $n->tzOffset = $off;
        $n->tzName = $name;
        return $n;
    }
    function modify($modifier) {
        $goff = __aot_tz_offset();
        $adj = $this->tzOffset - $goff;
        $t = strtotime('' . $modifier, $this->ts + $adj);
        $n = clone $this;
        if ($t !== false) $n->ts = $t - $adj;
        return $n;
    }
    function add($interval) {
        $eff = 1;
        if ($interval->invert) $eff = -1;
        $n = clone $this;
        $n->ts = _aot_datetime_shift($this->ts, $this->tzOffset, $interval->y, $interval->m, $interval->d, $interval->h, $interval->i, $interval->s, $eff);
        return $n;
    }
    function sub($interval) {
        $eff = -1;
        if ($interval->invert) $eff = 1;
        $n = clone $this;
        $n->ts = _aot_datetime_shift($this->ts, $this->tzOffset, $interval->y, $interval->m, $interval->d, $interval->h, $interval->i, $interval->s, $eff);
        return $n;
    }
    function setDate($year, $month, $day) {
        $n = clone $this;
        $n->ts = _aot_datetime_set_date($this->ts, $this->tzOffset, intval($year), intval($month), intval($day));
        return $n;
    }
    function setTime($hour, $minute, $second = 0, $microsecond = 0) {
        $n = clone $this;
        $n->ts = _aot_datetime_set_time($this->ts, $this->tzOffset, intval($hour), intval($minute), intval($second));
        return $n;
    }
    function setISODate($year, $week, $dayOfWeek = 1) {
        $n = clone $this;
        $n->ts = _aot_datetime_set_isodate($this->ts, $this->tzOffset, intval($year), intval($week), intval($dayOfWeek));
        return $n;
    }
    function diff($target, $absolute = false) { return _aot_datetime_diff_obj($this->ts, $this->tzOffset, $target, $absolute); }
    static function createFromFormat($format, $datetime, $timezone = null) {
        $off = __aot_tz_offset();
        $tzn = __aot_tz_name();
        if ($timezone !== null) {
            if ($timezone instanceof DateTimeZone) { $off = $timezone->tzOffset; $tzn = $timezone->tzName; }
            elseif (is_string($timezone)) { $o = _aot_tz_parse($timezone); if ($o !== null) { $off = $o; $tzn = $timezone; } }
        }
        $ts = _aot_datetime_parse_format('' . $format, '' . $datetime, $off);
        if ($ts === false) return false;
        $d = new DateTimeImmutable($ts);
        $d->tzOffset = $off;
        $d->tzName = $tzn;
        return $d;
    }
    static function getLastErrors() { return date_get_last_errors(); }
}
AOT_DT_SRC;
                try {
                    self::$injectedDateTimeAst = $dtParser->parse($dtSource) ?? [];
                } catch (\PhpParser\Error $e) {
                    self::$injectedDateTimeAst = [];
                }
            }
            foreach (self::$injectedDateTimeAst as $dn) $extra[] = $dn;
        }
        $needAo = false;
        $todoAo = $ast;
        while ($todoAo && !$needAo) {
            $na = array_pop($todoAo);
            if (!($na instanceof Node)) continue;
            if ($na instanceof Node\Name) {
                $lna = strtolower(ltrim($na->toString(), '\\'));
                $pa = strrpos($lna, '\\');
                if ($pa !== false) $lna = substr($lna, $pa + 1);
                if ($lna === 'arrayobject' || $lna === 'arrayiterator') $needAo = true;
            } elseif ($na instanceof Scalar\String_) {
                $lva = strtolower(ltrim($na->value, '\\'));
                $pa = strrpos($lva, '\\');
                if ($pa !== false) $lva = substr($lva, $pa + 1);
                if ($lva === 'arrayobject' || $lva === 'arrayiterator') $needAo = true;
            }
            foreach ($this->subNodeNames($na) as $subName) {
                $ch = $na->$subName;
                if ($ch instanceof Node) $todoAo[] = $ch;
                elseif (is_array($ch)) {
                    foreach ($ch as $item) if ($item instanceof Node) $todoAo[] = $item;
                }
            }
        }
        if ($needAo) {
            if (self::$injectedArrayObjAst === null) {
                $aoParser = new \PhpParser\Parser\Php8(new \PhpParser\Lexer());
                $aoSource = '<?php'
                    . ' class ArrayIterator implements Iterator, ArrayAccess, Countable {'
                    . '   private $items; private $pos; private $flags;'
                    . '   function __construct($array = [], $flags = 0) {'
                    . '     if (is_array($array)) { $this->items = $array; } else { $this->items = []; }'
                    . '     $this->pos = 0; $this->flags = intval($flags);'
                    . '   }'
                    . '   function rewind() { $this->pos = 0; }'
                    . '   function valid() { $k = array_keys($this->items); return $this->pos >= 0 && $this->pos < count($k); }'
                    . '   function current() { $k = array_keys($this->items); if ($this->pos < 0 || $this->pos >= count($k)) return null; return $this->items[$k[$this->pos]]; }'
                    . '   function key() { $k = array_keys($this->items); if ($this->pos < 0 || $this->pos >= count($k)) return null; return $k[$this->pos]; }'
                    . '   function next() { $this->pos = $this->pos + 1; }'
                    . '   function seek($position) { $this->pos = intval($position); }'
                    . '   function count() { return count($this->items); }'
                    . '   function offsetExists($key) { return array_key_exists($key, $this->items); }'
                    . '   function offsetGet($key) { if (array_key_exists($key, $this->items)) return $this->items[$key]; return null; }'
                    . '   function offsetSet($key, $value) { if ($key === null) { $this->items[] = $value; } else { $this->items[$key] = $value; } }'
                    . '   function offsetUnset($key) { if (array_key_exists($key, $this->items)) { unset($this->items[$key]); } }'
                    . '   function append($value) { $this->items[] = $value; }'
                    . '   function getArrayCopy() { return $this->items; }'
                    . '   function getFlags() { return $this->flags; }'
                    . '   function setFlags($flags = 0) { $this->flags = intval($flags); }'
                    . '   function asort($flags = 0) { $t = $this->items; asort($t, $flags); $this->items = $t; }'
                    . '   function ksort($flags = 0) { $t = $this->items; ksort($t, $flags); $this->items = $t; }'
                    . '   function uasort($callback) { $t = $this->items; uasort($t, $callback); $this->items = $t; }'
                    . '   function uksort($callback) { $t = $this->items; uksort($t, $callback); $this->items = $t; }'
                    . '   function natsort() { $t = $this->items; natsort($t); $this->items = $t; }'
                    . '   function natcasesort() { $t = $this->items; natcasesort($t); $this->items = $t; }'
                    . '   function serialize() { return serialize($this->items); }'
                    . '   function unserialize($data) { $v = @unserialize($data); $this->items = is_array($v) ? $v : []; $this->pos = 0; }'
                    . ' }'
                    . ' class ArrayObject implements IteratorAggregate, ArrayAccess, Countable {'
                    . '   const STD_PROP_LIST = 1; const ARRAY_AS_PROPS = 2;'
                    . '   private $items; private $flags; private $iteratorClass;'
                    . '   function __construct($array = [], $flags = 0, $iteratorClass = "ArrayIterator") {'
                    . '     if (is_array($array)) { $this->items = $array; } else { $this->items = []; }'
                    . '     $this->flags = intval($flags); $this->iteratorClass = "" . $iteratorClass;'
                    . '   }'
                    . '   function count() { return count($this->items); }'
                    . '   function offsetExists($key) { return array_key_exists($key, $this->items); }'
                    . '   function offsetGet($key) { if (array_key_exists($key, $this->items)) return $this->items[$key]; return null; }'
                    . '   function offsetSet($key, $value) { if ($key === null) { $this->items[] = $value; } else { $this->items[$key] = $value; } }'
                    . '   function offsetUnset($key) { if (array_key_exists($key, $this->items)) { unset($this->items[$key]); } }'
                    . '   function append($value) { $this->items[] = $value; }'
                    . '   function getArrayCopy() { return $this->items; }'
                    . '   function exchangeArray($array) { $old = $this->items; if (is_array($array)) { $this->items = $array; } else { $this->items = []; } return $old; }'
                    . '   function getIterator() { return new ArrayIterator($this->items, $this->flags); }'
                    . '   function getIteratorClass() { return $this->iteratorClass; }'
                    . '   function setIteratorClass($iteratorClass) { $this->iteratorClass = "" . $iteratorClass; }'
                    . '   function getFlags() { return $this->flags; }'
                    . '   function setFlags($flags = 0) { $this->flags = intval($flags); }'
                    . '   function asort($flags = 0) { $t = $this->items; asort($t, $flags); $this->items = $t; }'
                    . '   function ksort($flags = 0) { $t = $this->items; ksort($t, $flags); $this->items = $t; }'
                    . '   function uasort($callback) { $t = $this->items; uasort($t, $callback); $this->items = $t; }'
                    . '   function uksort($callback) { $t = $this->items; uksort($t, $callback); $this->items = $t; }'
                    . '   function natsort() { $t = $this->items; natsort($t); $this->items = $t; }'
                    . '   function natcasesort() { $t = $this->items; natcasesort($t); $this->items = $t; }'
                    . '   function serialize() { return serialize($this->items); }'
                    . '   function unserialize($data) { $v = @unserialize($data); $this->items = is_array($v) ? $v : []; }'
                    . ' }';
                try {
                    self::$injectedArrayObjAst = $aoParser->parse($aoSource) ?? [];
                } catch (\PhpParser\Error $e) {
                    self::$injectedArrayObjAst = [];
                }
            }
            foreach (self::$injectedArrayObjAst as $an) $extra[] = $an;
        }
        $needSpl = false;
        $splTriggers = [
            'splfixedarray' => true, 'spldoublylinkedlist' => true, 'splstack' => true,
            'splqueue' => true, 'splminheap' => true, 'splmaxheap' => true,
            'splpriorityqueue' => true, 'splheap' => true,
        ];
        $todoSpl = $ast;
        while ($todoSpl && !$needSpl) {
            $ns = array_pop($todoSpl);
            if (!($ns instanceof Node)) continue;
            if ($ns instanceof Node\Name) {
                $lns = strtolower(ltrim($ns->toString(), '\\'));
                $ps = strrpos($lns, '\\');
                if ($ps !== false) $lns = substr($lns, $ps + 1);
                if (isset($splTriggers[$lns])) $needSpl = true;
            } elseif ($ns instanceof Scalar\String_) {
                $lss = strtolower(ltrim($ns->value, '\\'));
                $ps = strrpos($lss, '\\');
                if ($ps !== false) $lss = substr($lss, $ps + 1);
                if (isset($splTriggers[$lss])) $needSpl = true;
            }
            foreach ($this->subNodeNames($ns) as $subName) {
                $ch = $ns->$subName;
                if ($ch instanceof Node) $todoSpl[] = $ch;
                elseif (is_array($ch)) {
                    foreach ($ch as $item) if ($item instanceof Node) $todoSpl[] = $item;
                }
            }
        }
        if ($needSpl) {
            if (self::$injectedSplAst === null) {
                $splParser = new \PhpParser\Parser\Php8(new \PhpParser\Lexer());
                $splSource = <<<'AOT_SPL_SRC'
<?php
class SplFixedArray implements ArrayAccess, Countable, Iterator {
    private $data;
    private $size;
    private $pos;
    function __construct($size = 0) {
        $n = intval($size);
        if ($n < 0) throw new InvalidArgumentException('SplFixedArray::__construct(): Argument #1 ($size) must be greater than or equal to 0');
        $this->data = [];
        for ($i = 0; $i < $n; $i++) $this->data[$i] = null;
        $this->size = $n;
        $this->pos = 0;
    }
    function count() { return $this->size; }
    function getSize() { return $this->size; }
    function setSize($size) {
        $n = intval($size);
        if ($n < 0) throw new InvalidArgumentException('SplFixedArray::setSize(): Argument #1 ($size) must be greater than or equal to 0');
        if ($n > $this->size) {
            for ($i = $this->size; $i < $n; $i++) $this->data[$i] = null;
        } elseif ($n < $this->size) {
            for ($i = $n; $i < $this->size; $i++) unset($this->data[$i]);
        }
        $this->size = $n;
        if ($this->pos > $n) $this->pos = $n;
        return true;
    }
    function toArray() { return $this->data; }
    static function fromArray($array, $preserveKeys = true) {
        $vals = [];
        foreach ($array as $v) $vals[] = $v;
        $n = count($vals);
        $o = new SplFixedArray($n);
        for ($i = 0; $i < $n; $i++) $o[$i] = $vals[$i];
        return $o;
    }
    function offsetExists($index) {
        if (!is_int($index) && !is_numeric($index)) return false;
        $i = intval($index);
        return $i >= 0 && $i < $this->size;
    }
    function offsetGet($index) {
        $i = intval($index);
        if ($i < 0 || $i >= $this->size) return null;
        return $this->data[$i];
    }
    function offsetSet($index, $value) {
        if ($index === null) throw new RuntimeException('SplFixedArray::offsetSet(): Cannot append to a fixed array');
        $i = intval($index);
        if ($i < 0 || $i >= $this->size) throw new RuntimeException('Index invalid or out of range');
        $this->data[$i] = $value;
    }
    function offsetUnset($index) {
        $i = intval($index);
        if ($i < 0 || $i >= $this->size) throw new RuntimeException('Index invalid or out of range');
        $this->data[$i] = null;
    }
    function rewind() { $this->pos = 0; }
    function valid() { return $this->pos >= 0 && $this->pos < $this->size; }
    function current() { if ($this->pos < 0 || $this->pos >= $this->size) return null; return $this->data[$this->pos]; }
    function key() { return $this->pos; }
    function next() { $this->pos = $this->pos + 1; }
}
class SplDoublyLinkedList implements Iterator, ArrayAccess, Countable {
    const IT_MODE_LIFO = 2;
    const IT_MODE_FIFO = 0;
    const IT_MODE_KEEP = 0;
    const IT_MODE_DELETE = 1;
    protected $items;
    protected $pos;
    protected $mode;
    function __construct() {
        $this->items = [];
        $this->pos = 0;
        $this->mode = 0;
    }
    function push($value) { $this->items[] = $value; }
    function pop() {
        $n = count($this->items);
        if ($n === 0) return null;
        $v = $this->items[$n - 1];
        unset($this->items[$n - 1]);
        return $v;
    }
    function shift() {
        if (count($this->items) === 0) return null;
        $v = $this->items[0];
        $t = $this->items;
        array_shift($t);
        $this->items = $t;
        return $v;
    }
    function unshift($value) {
        $t = [];
        $t[] = $value;
        foreach ($this->items as $it) $t[] = $it;
        $this->items = $t;
    }
    function top() {
        $n = count($this->items);
        if ($n === 0) return null;
        return $this->items[$n - 1];
    }
    function bottom() {
        if (count($this->items) === 0) return null;
        return $this->items[0];
    }
    function isEmpty() { return count($this->items) === 0; }
    function count() { return count($this->items); }
    function offsetExists($index) {
        $i = intval($index);
        return array_key_exists($i, $this->items);
    }
    function offsetGet($index) {
        $i = intval($index);
        if (!array_key_exists($i, $this->items)) return null;
        return $this->items[$i];
    }
    function offsetSet($index, $value) {
        if ($index === null) { $this->items[] = $value; return; }
        $this->items[intval($index)] = $value;
    }
    function offsetUnset($index) {
        $i = intval($index);
        if (!array_key_exists($i, $this->items)) return;
        $out = [];
        $n = count($this->items);
        for ($k = 0; $k < $n; $k++) {
            if ($k === $i) continue;
            $out[] = $this->items[$k];
        }
        $this->items = $out;
    }
    function add($index, $value) {
        $i = intval($index);
        $n = count($this->items);
        if ($i < 0 || $i > $n) throw new OutOfRangeException('SplDoublyLinkedList::add(): Argument #1 ($index) must be contained in [0, ' . $n . ']');
        $out = [];
        for ($k = 0; $k <= $n; $k++) {
            if ($k === $i) $out[] = $value;
            if ($k < $n) $out[] = $this->items[$k];
        }
        $this->items = $out;
    }
    function rewind() {
        if (($this->mode & 2) !== 0) $this->pos = count($this->items) - 1;
        else $this->pos = 0;
    }
    function valid() {
        $n = count($this->items);
        return $this->pos >= 0 && $this->pos < $n;
    }
    function current() {
        if (!$this->valid()) return null;
        return $this->items[$this->pos];
    }
    function key() { return $this->pos; }
    function next() {
        if (($this->mode & 1) !== 0 && $this->valid()) {
            if (($this->mode & 2) !== 0) {
                $v = $this->items[$this->pos];
                unset($this->items[$this->pos]);
                $this->items = array_values($this->items);
                $this->pos = count($this->items) - 1;
                return;
            }
            $t = $this->items;
            array_shift($t);
            $this->items = $t;
            return;
        }
        if (($this->mode & 2) !== 0) $this->pos = $this->pos - 1;
        else $this->pos = $this->pos + 1;
    }
    function prev() {
        if (($this->mode & 2) !== 0) $this->pos = $this->pos + 1;
        else $this->pos = $this->pos - 1;
    }
    function setIteratorMode($mode) {
        $this->mode = intval($mode);
        return $this->mode;
    }
    function getIteratorMode() { return $this->mode; }
    function serialize() { return serialize([$this->items, $this->mode]); }
    function unserialize($data) {
        $v = @unserialize($data);
        if (is_array($v) && count($v) === 2) {
            $this->items = is_array($v[0]) ? $v[0] : [];
            $this->mode = intval($v[1]);
        }
    }
}
class SplStack extends SplDoublyLinkedList {
    function __construct() {
        $this->items = [];
        $this->pos = 0;
        $this->mode = 2;
    }
}
class SplQueue extends SplDoublyLinkedList {
    function __construct() {
        $this->items = [];
        $this->pos = 0;
        $this->mode = 0;
    }
    function enqueue($value) { $this->push($value); }
    function dequeue() { return $this->shift(); }
}
abstract class SplHeap implements Iterator, Countable {
    protected $items;
    protected $pos;
    function __construct() {
        $this->items = [];
        $this->pos = 0;
    }
    abstract protected function compare($value1, $value2);
    private function _resort() {
        $n = count($this->items);
        for ($i = 0; $i < $n; $i++) {
            for ($j = $i + 1; $j < $n; $j++) {
                if ($this->compare($this->items[$i], $this->items[$j]) < 0) {
                    $tmp = $this->items[$i];
                    $this->items[$i] = $this->items[$j];
                    $this->items[$j] = $tmp;
                }
            }
        }
    }
    function insert($value) {
        $this->items[] = $value;
        $this->_resort();
        return true;
    }
    function extract() {
        if (count($this->items) === 0) throw new RuntimeException("Can't extract from an empty heap");
        $v = $this->items[0];
        $t = $this->items;
        array_shift($t);
        $this->items = $t;
        return $v;
    }
    function top() {
        if (count($this->items) === 0) throw new RuntimeException("Can't peek at an empty heap");
        return $this->items[0];
    }
    function count() { return count($this->items); }
    function isEmpty() { return count($this->items) === 0; }
    function rewind() { $this->pos = 0; }
    function valid() { return $this->pos >= 0 && $this->pos < count($this->items); }
    function current() {
        if (!$this->valid()) return null;
        return $this->items[$this->pos];
    }
    function key() { return count($this->items) - 1 - $this->pos; }
    function next() { $this->pos = $this->pos + 1; }
    function recoverFromCorruption() { return true; }
    function isCorrupted() { return false; }
}
class SplMinHeap extends SplHeap {
    protected function compare($value1, $value2) {
        if ($value1 < $value2) return 1;
        if ($value1 > $value2) return -1;
        return 0;
    }
}
class SplMaxHeap extends SplHeap {
    protected function compare($value1, $value2) {
        if ($value1 > $value2) return 1;
        if ($value1 < $value2) return -1;
        return 0;
    }
}
class SplPriorityQueue implements Iterator, Countable {
    const EXTR_DATA = 1;
    const EXTR_PRIORITY = 2;
    const EXTR_BOTH = 3;
    private $items;
    private $flags;
    private $pos;
    function __construct() {
        $this->items = [];
        $this->flags = 1;
        $this->pos = 0;
    }
    function compare($priority1, $priority2) {
        if ($priority1 > $priority2) return 1;
        if ($priority1 < $priority2) return -1;
        return 0;
    }
    function insert($value, $priority) {
        $this->items[] = ['data' => $value, 'priority' => $priority];
        $n = count($this->items);
        for ($i = 0; $i < $n; $i++) {
            for ($j = $i + 1; $j < $n; $j++) {
                if ($this->items[$j]['priority'] > $this->items[$i]['priority']) {
                    $tmp = $this->items[$i];
                    $this->items[$i] = $this->items[$j];
                    $this->items[$j] = $tmp;
                }
            }
        }
        return true;
    }
    private function _format($item) {
        if ($this->flags === 2) return $item['priority'];
        if ($this->flags === 3) return ['data' => $item['data'], 'priority' => $item['priority']];
        return $item['data'];
    }
    function top() {
        if (count($this->items) === 0) throw new RuntimeException("Can't peek at an empty priority queue");
        return $this->_format($this->items[0]);
    }
    function extract() {
        if (count($this->items) === 0) throw new RuntimeException("Can't extract from an empty priority queue");
        $v = $this->_format($this->items[0]);
        $t = $this->items;
        array_shift($t);
        $this->items = $t;
        return $v;
    }
    function setExtractFlags($flags) {
        $this->flags = intval($flags);
        return $this->flags;
    }
    function getExtractFlags() { return $this->flags; }
    function count() { return count($this->items); }
    function isEmpty() { return count($this->items) === 0; }
    function rewind() { $this->pos = 0; }
    function valid() { return $this->pos >= 0 && $this->pos < count($this->items); }
    function current() {
        if (!$this->valid()) return null;
        return $this->_format($this->items[$this->pos]);
    }
    function key() { return count($this->items) - 1 - $this->pos; }
    function next() { $this->pos = $this->pos + 1; }
    function recoverFromCorruption() { return true; }
    function isCorrupted() { return false; }
}
AOT_SPL_SRC;
                try {
                    self::$injectedSplAst = $splParser->parse($splSource) ?? [];
                } catch (\PhpParser\Error $e) {
                    self::$injectedSplAst = [];
                }
            }
            foreach (self::$injectedSplAst as $sn) $extra[] = $sn;
        }
        $neededGroups = $this->detectInjectedGroups($ast);
        foreach (['async', 'thread', 'net', 'pdo', 'redis'] as $groupName) {
            if (empty($neededGroups[$groupName])) continue;
            foreach (self::injectedGroupAst($groupName) as $gn) $extra[] = $gn;
        }
        $prepend = [];
        foreach ($extra as $n) {
            if ($n instanceof Stmt\ClassLike && !isset($existing[$n->name->toString()])) {
                $prepend[] = $n;
            } elseif ($n instanceof Stmt\Function_) {
                $fn = strtolower($n->name->toString());
                if (!isset($existingFns[$fn]) && !Stdlib::has($fn)) {
                    $prepend[] = $n;
                }
            }
        }
        if (getenv('AOT_DEBUG_TRACE')) {
            $activeGroups = [];
            foreach ($neededGroups as $g => $on) if ($on) $activeGroups[] = $g;
            echo 'AOT_RUNTIME_INJECTION:parsed=' . count($extra) .
                ':classes=' . count($prepend) .
                ':groups=' . implode('+', $activeGroups) .
                ':error=' . str_replace("\n", ' ', $parseError) . "\n";
        }
        return array_merge($prepend, $ast);
    }

    /** Record the source directory on every Include_ node for later use. */
    private function annotateIncludes(Node $node, string $dir): void
    {
        if ($node instanceof Expr\Include_) {
            $node->setAttribute('aot_dir', $dir);
        }
        foreach ($this->subNodeNames($node) as $name) {
            $v = $node->$name;
            if ($v instanceof Node) {
                $this->annotateIncludes($v, $dir);
            } elseif (is_array($v)) {
                foreach ($v as $item) {
                    if ($item instanceof Node) $this->annotateIncludes($item, $dir);
                }
            }
        }
    }

    /** Expand include/require statements into the statements they load. */
    private function expandIncludes(array $stmts, string $dir): array
    {
        $out = [];
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Stmt\Expression && $stmt->expr instanceof Expr\Include_) {
                foreach ($this->loadIncludeStatements($stmt->expr, $dir) as $expanded) {
                    $out[] = $expanded;
                }
                continue;
            }
            if ($stmt instanceof Node) $this->expandNestedIncludes($stmt, $dir);
            $out[] = $stmt;
        }
        return $out;
    }

    private function expandNestedIncludes(Node $node, string $dir): void
    {
        foreach ($this->subNodeNames($node) as $name) {
            $v = $node->$name;
            if (is_array($v) && !empty($v)) {
                $allStmts = true;
                foreach ($v as $item) {
                    if (!($item instanceof Stmt)) { $allStmts = false; break; }
                }
                if ($allStmts) {
                    $node->$name = $this->expandIncludes($v, $dir);
                } else {
                    foreach ($v as $item) {
                        if ($item instanceof Node) $this->expandNestedIncludes($item, $dir);
                    }
                }
            } elseif ($v instanceof Node) {
                $this->expandNestedIncludes($v, $dir);
            }
        }
    }

    /** @return Node[] */
    private function loadIncludeStatements(Expr\Include_ $inc, string $dir): array
    {
        $kind = $inc->type;
        $isRequire = $kind === Expr\Include_::TYPE_REQUIRE || $kind === Expr\Include_::TYPE_REQUIRE_ONCE;
        $isOnce = $kind === Expr\Include_::TYPE_INCLUDE_ONCE || $kind === Expr\Include_::TYPE_REQUIRE_ONCE;
        $nodeDir = $inc->getAttribute('aot_dir', $dir);
        $path = $this->evalStaticString($inc->expr, $nodeDir);

        if ($path === null) {
            // Dynamic include path: leave for runtime compile (returns false /
            // compile-time error for require).
            return [new Stmt\Expression($inc)];
        }
        $resolved = $this->resolveIncludePath($path, $nodeDir);
        if ($resolved === null) {
            if ($isRequire) {
                throw new \RuntimeException("require: cannot find file '{$path}'");
            }
            return [new Stmt\Expression($inc)];
        }
        $real = realpath($resolved);
        if ($real === false) $real = $resolved; else $real = str_replace("\\", "/", $real);
        if (!in_array($real, $this->includedFiles, true)) $this->includedFiles[] = $real;
        if ($isOnce) {
            if (isset($this->includedOnce[$real])) return [];
            $this->includedOnce[$real] = true;
        }
        $fileAst = $this->parseIncludedFile($resolved);
        $subDir = dirname($resolved);
        foreach ($fileAst as $n) if ($n instanceof Node) $this->annotateIncludes($n, $subDir);
        return $this->expandIncludes($fileAst, $subDir);
    }

    private function parseIncludedFile(string $path): array
    {
        $code = @file_get_contents($path);
        if ($code === false) {
            throw new \RuntimeException("include: cannot read file '{$path}'");
        }
        // Stdlib.php embeds the entire standard-library source in one
        // heredoc. The native lexer currently crashes while tokenizing that
        // unusually large literal. Parse a short placeholder, then restore
        // the exact heredoc value in the AST before compilation.
        $embeddedStdlib = null;
        $embeddedRuntimeSource = null;
        if (strpos($path, 'AsyncRuntime.php') !== false
            || strpos($path, 'ThreadRuntime.php') !== false
            || strpos($path, 'RedisRuntime.php') !== false) {
            // The self-hosted parser currently tokenizes long runtime nowdocs
            // but drops their literal AST value. Parse a short placeholder and
            // restore the exact source string before compiling the included
            // class, just as we do for Stdlib::SOURCE below.
            $runtimeLabel = strpos($path, 'AsyncRuntime.php') !== false
                ? 'AOT_ASYNC'
                : (strpos($path, 'ThreadRuntime.php') !== false ? 'AOT_THREAD' : 'AOT_REDIS');
            $marker = "<<<'" . $runtimeLabel . "'\n";
            $markerPos = strpos($code, $marker);
            if ($markerPos !== false) {
                $bodyStart = $markerPos + strlen($marker);
                $endMarker = "\n" . $runtimeLabel . ';';
                $end = strpos($code, $endMarker, $bodyStart);
                if ($end !== false) {
                    $embeddedRuntimeSource = substr($code, $bodyStart, $end - $bodyStart + 1);
                    $code = substr($code, 0, $markerPos)
                        . "'__AOT_EMBEDDED_RUNTIME_SOURCE__';"
                        . substr($code, $end + strlen($endMarker));
                }
            }
        }
        if (strpos($path, 'Stdlib.php') !== false) {
            $marker = "<<<'PHP'\n";
            $markerPos = strpos($code, $marker);
            if ($markerPos !== false) {
                $bodyStart = $markerPos + strlen($marker);
                $end = strpos($code, "\nPHP;", $bodyStart);
                if ($end !== false) {
                    $embeddedStdlib = substr($code, $bodyStart, $end - $bodyStart + 1);
                    $code = substr($code, 0, $markerPos)
                        . "'__AOT_EMBEDDED_STDLIB_SOURCE__';"
                        . substr($code, $end + strlen("\nPHP;"));
                }
            }
        }

        if (getenv('AOT_DEBUG_TRACE')
            && (strpos($path, 'AsyncRuntime.php') !== false || strpos($path, 'ThreadRuntime.php') !== false)) {
            $debugTokens = token_get_all($code);
            foreach ($debugTokens as $debugToken) {
                if (!is_array($debugToken)) continue;
                $debugTokenName = token_name($debugToken[0]);
                if ($debugTokenName === 'T_START_HEREDOC'
                    || $debugTokenName === 'T_END_HEREDOC'
                    || $debugTokenName === 'T_ENCAPSED_AND_WHITESPACE') {
                    echo 'RUNTIME_HEREDOC_TOKEN:file=' . basename($path)
                        . ':name=' . $debugTokenName
                        . ':id=' . $debugToken[0]
                        . ':len=' . strlen($debugToken[1])
                        . ':prefix=' . bin2hex(substr($debugToken[1], 0, 24)) . "\\n";
                }
            }
        }

        // Use the same non-Emulative parser as the stage1 entry point. In the
        // native runtime, ParserFactory::createForNewestSupportedVersion()
        // builds a Lexer\Emulative(8.5), whose token-emulator chain mis-tags
        // fully-qualified names (\preg_match) as T_NAME_FULLY_QUALIFIED that
        // the Php8 parser cannot consume. The plain Php8 + Lexer combination
        // parses all PHP 8+ sources here without token emulation.
        if ($this->cachedParser === null) {
            $this->cachedParser = new \PhpParser\Parser\Php8(new \PhpParser\Lexer());
        }
        $parser = $this->cachedParser;
        try {
            $ast = $parser->parse($code);
        } catch (\PhpParser\Error $e) {
            throw new \RuntimeException("include parse error in '{$path}': " . $e->getMessage());
        }
        if ($embeddedStdlib !== null || $embeddedRuntimeSource !== null) {
            // Included files may wrap declarations in Stmt\Namespace_ nodes;
            // walk the complete AST rather than inspecting only top-level
            // statements, otherwise Stdlib::SOURCE remains the placeholder.
            $restoreStack = $ast ?? [];
            while (!empty($restoreStack)) {
                $candidate = array_pop($restoreStack);
                if (!($candidate instanceof Node)) continue;
                if ($embeddedRuntimeSource !== null
                    && $candidate instanceof Scalar\String_
                    && $candidate->value === '__AOT_EMBEDDED_RUNTIME_SOURCE__') {
                    $candidate->value = $embeddedRuntimeSource;
                }
                if ($candidate instanceof Stmt\Class_
                    && strtolower($candidate->name->toString()) === 'stdlib') {
                    foreach ($candidate->stmts as $member) {
                        if (!($member instanceof Stmt\ClassConst)) continue;
                        foreach ($member->consts as $constant) {
                            if ($constant->name->toString() === 'SOURCE'
                                && $constant->value instanceof Scalar\String_) {
                                $constant->value->value = $embeddedStdlib;
                            }
                        }
                    }
                }
                foreach ($this->subNodeNames($candidate) as $subName) {
                    $child = $candidate->$subName;
                    if ($child instanceof Node) {
                        $restoreStack[] = $child;
                    } elseif (is_array($child)) {
                        foreach ($child as $item) {
                            if ($item instanceof Node) $restoreStack[] = $item;
                        }
                    }
                }
            }
        }
        $ast = $this->resolveNamespaces($ast ?? []);
        $real = realpath($path);
        if ($real === false) $real = $path; else $real = str_replace("\\", "/", $real);
        $dir = dirname($real);
        foreach ($ast as $n) {
            if ($n instanceof Node) {
                $n->setAttribute('aot_src_file', $real);
                $n->setAttribute('aot_src_dir', $dir);
                $this->annotateSourceInfo($n, $real, $dir);
            }
        }
        return $ast;
    }

    /** Propagate source file/directory attributes (for __FILE__/__DIR__ in includes). */
    private function annotateSourceInfo(Node $node, string $file, string $dir): void
    {
        // Expr\List_ (short array destructuring `[$a, $b] = ...`) is emitted by
        // php-parser with a pre-seeded `kind` attribute. In native stage1 a
        // setAttribute() on that specific node faults while writing into its
        // attributes array. Source-location attributes are not needed on the
        // destructuring target itself, so skip them here but keep recursing
        // into its children (which still carry useful file/dir info).
        if (!($node instanceof Expr\List_)) {
            $node->setAttribute('aot_src_file', $file);
            $node->setAttribute('aot_src_dir', $dir);
        }
        foreach ($this->subNodeNames($node) as $name) {
            $v = $node->$name;
            if ($v instanceof Node) {
                $this->annotateSourceInfo($v, $file, $dir);
            } elseif (is_array($v)) {
                foreach ($v as $item) {
                    if ($item instanceof Node) $this->annotateSourceInfo($item, $file, $dir);
                }
            }
        }
    }

    /** Evaluate an include path expression at compile time, or null. */
    private function evalStaticString(Node $expr, string $dir): ?string
    {
        if ($expr instanceof Scalar\String_) return $expr->value;
        if ($expr instanceof Scalar\InterpolatedString) {
            $out = '';
            foreach ($expr->parts as $part) {
                if (!($part instanceof Node\InterpolatedStringPart)) return null;
                $out .= $part->value;
            }
            return $out;
        }
        if ($expr instanceof Expr\BinaryOp\Concat) {
            $l = $this->evalStaticString($expr->left, $dir);
            $r = $this->evalStaticString($expr->right, $dir);
            if ($l === null || $r === null) return null;
            return $l . $r;
        }
        if ($expr instanceof Scalar\MagicConst\Dir) return $dir;
        if ($expr instanceof Scalar\MagicConst\File) return $this->sourceFile;
        if ($expr instanceof Expr\ConstFetch) {
            $n = $expr->name->toString();
            if ($n === 'DIRECTORY_SEPARATOR') return DIRECTORY_SEPARATOR;
            if ($n === '__DIR__') return $dir;
            if ($n === '__FILE__') return $this->sourceFile;
            return null;
        }
        if ($expr instanceof Expr\FuncCall && $expr->name instanceof Node\Name
            && strtolower($expr->name->toString()) === 'dirname' && !empty($expr->args)) {
            $v = $this->evalStaticString($expr->args[0]->value, $dir);
            if ($v === null) return null;
            $levels = 1;
            if (isset($expr->args[1])
                && ($expr->args[1]->value instanceof Scalar\Int_)) {
                $levels = max(1, (int) $expr->args[1]->value->value);
            }
            for ($i = 0; $i < $levels; $i++) $v = dirname($v);
            return $v;
        }
        return null;
    }

    private function resolveIncludePath(string $path, string $dir): ?string
    {
        // Absolute path (Windows drive, UNC or POSIX root).
        if (preg_match('/^(?:[A-Za-z]:[\\\\\\/]|[\\\\\\/])/', $path)) {
            return is_file($path) ? $path : null;
        }
        $candidates = [
            rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . $path,
            (string) getcwd() . DIRECTORY_SEPARATOR . $path,
        ];
        foreach ($candidates as $c) {
            if (is_file($c)) return $c;
        }
        return null;
    }

    /**
     * Include used as an expression (e.g. `$cfg = include 'cfg.php';`).
     * Statements are emitted inline; the included file's top-level `return`
     * supplies the expression value (default 1, missing include -> false).
     */
    private function compileIncludeExpr(Expr\Include_ $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $kind = $node->type;
        $isRequire = $kind === Expr\Include_::TYPE_REQUIRE || $kind === Expr\Include_::TYPE_REQUIRE_ONCE;
        $isOnce = $kind === Expr\Include_::TYPE_INCLUDE_ONCE || $kind === Expr\Include_::TYPE_REQUIRE_ONCE;
        $dir = $node->getAttribute('aot_dir', $this->baseDir ?? (string) getcwd());
        $path = $this->evalStaticString($node->expr, $dir);
        if ($path !== null) {
            $resolved = $this->resolveIncludePath($path, $dir);
            if ($resolved !== null) {
                $real = realpath($resolved);
                if ($real === false) $real = $resolved; else $real = str_replace('\\', '/', $real);
                if (!in_array($real, $this->includedFiles, true)) $this->includedFiles[] = $real;
                if ($isOnce && isset($this->includedOnce[$real])) {
                    $asm->movImm(X64::RAX, Value::TRUE_);
                    return;
                }
                if ($isOnce) $this->includedOnce[$real] = true;

                $fileAst = $this->parseIncludedFile($resolved);
                foreach ($fileAst as $n) if ($n instanceof Node) $this->annotateIncludes($n, dirname($resolved));
                $endLabel = $s->label('inc_end');
                $retLabel = $s->label('inc_ret');
                $oldReturn = $this->currentReturnLabel;
                $this->currentReturnLabel = $retLabel;
                foreach ($fileAst as $stmt) {
                    if ($stmt instanceof Stmt\Function_ || $stmt instanceof Stmt\Class_
                        || $stmt instanceof Stmt\Namespace_) {
                        continue; // declarations handled at top-level compile
                    }
                    $this->compileStatement($stmt);
                }
                $this->currentReturnLabel = $oldReturn;
                $asm->movImm(X64::RAX, Value::encodeInt(1));
                $asm->jmp($endLabel);
                $asm->label($retLabel);
                $asm->label($endLabel);
                return;
            }
        }
        if ($isRequire) {
            throw new \RuntimeException('require: cannot resolve include path at compile time');
        }
        $asm->movImm(X64::RAX, Value::FALSE_);
    }

    /**
     * Box every variable that is passed by reference anywhere in this scope
     * (by-ref call arguments, `&` captures, `=&` assignments) at routine
     * entry. Boxing lazily at the first use inside a loop would re-box on
     * every iteration and code emitted before the box point would still read
     * the slot as a plain value.
     */
    private function preboxByRefVars(array $nodes, Scope $scope): void
    {
        $names = [];
        $stack = [];
        foreach ($nodes as $n) if ($n instanceof Node) $stack[] = $n;
        while (!empty($stack)) {
            $n = array_pop($stack);
            if (!($n instanceof Node)) continue;
            if ($n instanceof Stmt\Function_ || $n instanceof Stmt\Class_
                || $n instanceof Stmt\Interface_ || $n instanceof Stmt\Trait_
                || $n instanceof Stmt\Enum_) {
                continue;
            }
            if ($n instanceof Expr\Closure) {
                foreach ($n->uses as $use) {
                    if (!empty($use->byRef) && $use->var instanceof Expr\Variable
                        && is_string($use->var->name)) {
                        $names[$use->var->name] = true;
                    }
                }
                continue;
            }
            if ($n instanceof Expr\ArrowFunction) {
                continue;
            }
            if ($n instanceof Expr\AssignRef) {
                if ($n->var instanceof Expr\Variable && is_string($n->var->name)) $names[$n->var->name] = true;
                if ($n->expr instanceof Expr\Variable && is_string($n->expr->name)) $names[$n->expr->name] = true;
            } elseif ($n instanceof Expr\FuncCall && $n->name instanceof Node\Name) {
                $lname = strtolower($n->name->toString());
                $flags = $this->functionParamByRef[$lname] ?? [];
                $nsAttr = $n->name->getAttribute('namespacedName');
                if ($nsAttr instanceof Node\Name) {
                    $nsLower = strtolower($nsAttr->toString());
                    if (isset($this->functionParamByRef[$nsLower])) {
                        $flags = $flags + $this->functionParamByRef[$nsLower];
                    }
                }
                if (!empty($flags)) {
                    foreach ($n->args as $i => $arg) {
                        if ($arg instanceof Node\Arg && !empty($flags[$i])
                            && $arg->value instanceof Expr\Variable && is_string($arg->value->name)) {
                            $names[$arg->value->name] = true;
                        }
                    }
                }
                if ($lname === 'call_user_func' || $lname === 'call_user_func_array') {
                    // Lowered to a dynamic callable invocation; its arguments
                    // may be boxed at the call site, so pre-box variables here
                    // to keep compile-time boxed state valid on every branch.
                    foreach (array_slice($n->args, 1) as $arg) {
                        if ($arg instanceof Node\Arg && !$arg->unpack
                            && $arg->value instanceof Expr\Variable && is_string($arg->value->name)) {
                            $names[$arg->value->name] = true;
                        }
                    }
                }
            } elseif ($n instanceof Expr\FuncCall) {
                // Dynamic callable call (`$cb(...)`, `($factory())(...)`):
                // the callee's by-reference parameter mask is only known at
                // run time, so box plain variable arguments at routine entry
                // instead of emitting a conditional in-place box later.
                foreach ($n->args as $arg) {
                    if ($arg instanceof Node\Arg && !$arg->unpack
                        && $arg->value instanceof Expr\Variable && is_string($arg->value->name)) {
                        $names[$arg->value->name] = true;
                    }
                }
            } elseif ($n instanceof Expr\MethodCall || $n instanceof Expr\NullsafeMethodCall
                || $n instanceof Expr\StaticCall) {
                if ($n->name instanceof Node\Identifier) {
                    $any = $this->methodByRefUnion(strtolower($n->name->toString()));
                    if (!empty($any)) {
                        foreach ($n->args as $i => $arg) {
                            if ($arg instanceof Node\Arg && !$arg->unpack
                                && $this->argMayBeByRef($any, $i)
                                && $arg->value instanceof Expr\Variable && is_string($arg->value->name)) {
                                $names[$arg->value->name] = true;
                            }
                        }
                    }
                } else {
                    // Dynamic method name: the target signature is only known
                    // at run time, and its call site may box variable
                    // arguments. Pre-box them at routine entry so the compiler's
                    // boxed-variable state is valid on every control-flow path.
                    foreach ($n->args as $arg) {
                        if ($arg instanceof Node\Arg && !$arg->unpack
                            && $arg->value instanceof Expr\Variable && is_string($arg->value->name)
                            && $arg->value->name !== 'this') {
                            $names[$arg->value->name] = true;
                        }
                    }
                }
            } elseif ($n instanceof Expr\New_) {
                if ($n->class instanceof Node\Name) {
                    $cn = $this->resolveClassName($n->class);
                    if ($cn === null) $cn = $n->class->toString();
                    $info = $this->classes[$cn] ?? null;
                    $ctor = $info !== null ? ($info['methods']['__construct'] ?? null) : null;
                    if ($ctor !== null) {
                        $fl = $this->paramByRefFlags($ctor['params']);
                        if (!empty($fl)) {
                            foreach ($n->args as $i => $arg) {
                                if ($arg instanceof Node\Arg && !empty($fl[$i])
                                    && $arg->value instanceof Expr\Variable && is_string($arg->value->name)) {
                                    $names[$arg->value->name] = true;
                                }
                            }
                        }
                    }
                }
            }
            foreach ($this->subNodeNames($n) as $sub) {
                $v = $n->$sub;
                if ($v instanceof Node) $stack[] = $v;
                elseif (is_array($v)) {
                    foreach ($v as $item) if ($item instanceof Node) $stack[] = $item;
                }
            }
        }
        foreach ($names as $name => $_) {
            if ($name === 'this') continue;
            if (!$scope->has($name)) continue;
            if (!$scope->isBoxed($name)) {
                $this->emitBoxVar($name);
                $scope->markPreboxedUnique($name);
            }
        }
    }

    /**
     * Pre-box variables that a `function &` routine returns directly.
     * A conditional `return $x;` must not leave later code compiled with a
     * boxed-variable assumption on a branch where the return never executed,
     * so boxing happens unconditionally at routine entry like =& targets.
     */
    private function preboxReturnedRefVars(array $nodes, Scope $scope): void
    {
        $names = [];
        $globalNames = [];
        $stack = [];
        foreach ($nodes as $n) if ($n instanceof Node) $stack[] = $n;
        while (!empty($stack)) {
            $n = array_pop($stack);
            if (!($n instanceof Node)) continue;
            if ($n instanceof Stmt\Function_ || $n instanceof Stmt\Class_
                || $n instanceof Stmt\Interface_ || $n instanceof Stmt\Trait_
                || $n instanceof Stmt\Enum_) {
                continue;
            }
            if ($n instanceof Expr\Closure || $n instanceof Expr\ArrowFunction) {
                continue;
            }
            if ($n instanceof Stmt\Return_ && $n->expr instanceof Expr\Variable
                && is_string($n->expr->name)) {
                $names[$n->expr->name] = true;
            }
            foreach ($this->subNodeNames($n) as $sub) {
                $v = $n->$sub;
                if ($v instanceof Node) $stack[] = $v;
                elseif (is_array($v)) {
                    foreach ($v as $item) if ($item instanceof Node) $stack[] = $item;
                }
            }
        }
        foreach ($names as $name => $_) {
            if ($name === 'this' || isset($globalNames[$name])) continue;
            if (!$scope->has($name)) continue;
            if ($scope->isBoxed($name)) continue;
            $label = $scope->getGlobalAlias($name);
            if ($label !== null && isset($this->staticLocalDefaults[$label])) {
                // Static locals are lazily initialized at their declaration
                // site from a zero sentinel. Marking the variable boxed now
                // makes the static initializer create the box once, without
                // boxing the not-yet-initialized zero slot in the prologue.
                $scope->markBoxed($name);
                continue;
            }
            $this->emitBoxVar($name);
        }
    }

    /**
     * Pre-box variables yielded by reference inside a `function &` generator.
     * A conditional `yield $x;` must not leave later code compiled with a
     * boxed-variable assumption on a branch where that yield never executed,
     * so boxing happens unconditionally at generator entry.
     */
    private function preboxYieldRefVars(array $nodes, Scope $scope): void
    {
        $names = [];
        $globalNames = [];
        $stack = [];
        foreach ($nodes as $n) if ($n instanceof Node) $stack[] = $n;
        while (!empty($stack)) {
            $n = array_pop($stack);
            if (!($n instanceof Node)) continue;
            if ($n instanceof Stmt\Function_ || $n instanceof Stmt\Class_
                || $n instanceof Stmt\Interface_ || $n instanceof Stmt\Trait_
                || $n instanceof Stmt\Enum_) {
                continue;
            }
            if ($n instanceof Expr\Closure || $n instanceof Expr\ArrowFunction) {
                continue;
            }
            if ($n instanceof Expr\Yield_ && $n->value instanceof Expr\Variable
                && is_string($n->value->name)) {
                $names[$n->value->name] = true;
            }
            foreach ($this->subNodeNames($n) as $sub) {
                $v = $n->$sub;
                if ($v instanceof Node) $stack[] = $v;
                elseif (is_array($v)) {
                    foreach ($v as $item) if ($item instanceof Node) $stack[] = $item;
                }
            }
        }
        foreach ($names as $name => $_) {
            if ($name === 'this' || isset($globalNames[$name])) continue;
            if (!$scope->has($name)) continue;
            if ($scope->isBoxed($name)) continue;
            $label = $scope->getGlobalAlias($name);
            if ($label !== null && isset($this->staticLocalDefaults[$label])) {
                // Static locals lazily initialize at their declaration site;
                // marking them boxed makes that initializer create the box.
                $scope->markBoxed($name);
                continue;
            }
            $this->emitBoxVar($name);
        }
    }

    /** Pre-declare every variable referenced in a routine so the frame fits. */
    private function predeclareVariables(array $nodes, Scope $scope): void
    {
        // Copy before destructive traversal: native array assignment aliases
        // the value, so array_pop() here would empty the caller's AST.
        $stack = [];
        foreach ($nodes as $sn) $stack[] = $sn;
        while (!empty($stack)) {
            $n = array_pop($stack);
            if (!($n instanceof Node)) continue;
            if ($n instanceof Expr\Variable && is_string($n->name)) {
                if (strpos($n->name, '__scratch') !== 0 && $n->name !== 'this') {
                    $scope->declare($n->name);
                }
                continue;
            }
            foreach ($this->subNodeNames($n) as $sub) {
                $v = $n->$sub;
                if ($v instanceof Node) $stack[] = $v;
                elseif (is_array($v)) {
                    foreach ($v as $item) if ($item instanceof Node) $stack[] = $item;
                }
            }
        }
    }

    public function asm(): X64 { return $this->asm; }
}
