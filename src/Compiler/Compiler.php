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
 *   - Object memory: [type=3][classId][prop0][prop1]...  classId at +8,
 *     property i at +16+i*8. Runtime object helpers and generated property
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
    /** @var array<int,Node[]> active finally bodies keyed by handler depth */
    private $finallyByDepth = [];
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
    /** @var array<string,array<int,bool>> method name => union of by-ref parameter positions */
    private $methodByRefCache = [];
    /** @var array<string,array<int,Node|null>> declared parameter types for known functions */
    private $functionParamTypes = [];
    /** @var array<string,int> method name => vtable slot index */
    private $methodSlots = [];
    /** @var array<string,bool> method label => body contains static-context `new static` */
    private $methodsNeedingLsb = [];
    /** @var string|null property whose backing store is accessed inside a hook body */
    private $hookBackingProp = null;
    /** @var array<string,bool> realpaths already included with *_once */
    private $includedOnce = [];
    /** @var array<string,?Node> static property global label => default expr */
    private $staticPropDefaults = [];
    /** @var array<string,string> top-level const name => writable global label */
    private $globalConsts = [];
    /** @var array<string,Node> global const label => initializer expression */
    private $globalConstDefaults = [];
    /** @var array<string,?Node> static local label => initializer expression */
    private $staticLocalDefaults = [];
    /** @var array<string,string> global variable name => writable global label */
    private $globalVars = [];
    /** @var array<string,string> label => user label name (goto targets) */
    private $gotoLabels = [];
    /** @var string|null class context while evaluating a class/interface constant */
    private $constEvalClass = null;
    /** @var int active nested foreach depth (for scratch slot selection) */
    private $foreachDepth = 0;
    /** @var array<string,bool> function name => generator (contains yield) */
    private $functionGenerators = [];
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
        $this->baseDir = rtrim($dir, '/\\');
        $this->sourceFile = $file !== null ? $file : $this->baseDir . DIRECTORY_SEPARATOR . 'main.php';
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
                $type = $node->returnType;
                if ($type instanceof Node\Identifier || $type instanceof Node\Name) {
                    $kind = strtolower($type->toString());
                    $label = $node instanceof Stmt\ClassMethod
                        ? 'method ' . $node->name->toString()
                        : ($node instanceof Stmt\Function_
                            ? 'function ' . $node->name->toString() : 'closure');
                    if ($kind === 'never') {
                        throw new \RuntimeException(
                            "Return type never on {$label} is not supported until all exit paths are verified"
                        );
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

    /**
     * Return only standard-library functions reachable from source-level calls.
     * User AST is scanned conservatively (including all declared bodies), then
     * each reachable library body is scanned for its own dependencies. This
     * avoids emitting hundreds of unused helpers for small applications.
     *
     * @param array<string,Stmt\Function_> $stdlib
     * @return array<string,bool>
     */
    private function reachableStdlibFunctions(array $ast, array $stdlib): array
    {
        $known = array_fill_keys(array_keys($stdlib), true);
        $reachable = [];
        $queue = [];
        $scan = function (array $roots) use (&$queue, $known): void {
            $todo = $roots;
            while ($todo) {
                $node = array_pop($todo);
                if (!($node instanceof Node)) continue;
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
        foreach (['__aot_is_abs_path', '__aot_sanitize_ident', 'intval', 'stripcslashes'] as $internalName) {
            if (isset($known[$internalName])) $queue[$internalName] = true;
        }
        while ($queue) {
            $name = array_key_first($queue);
            unset($queue[$name]);
            if (isset($reachable[$name])) continue;
            $reachable[$name] = true;
            $scan([$stdlib[$name]]);
        }
        return $reachable;
    }

    public function compileProgram(array $ast): void
    {
        if ($this->baseDir === null) $this->setBaseDir((string) getcwd());
        // Late-static-binding slot: emitStaticCall stores the called class id
        // here before invoking a static method, so `new static` inside a static
        // method (which has no $this) can allocate the correct runtime class.
        $this->data->add(str_repeat("\0", 8), '__aot_lsb_class');
        $tc = $this->traceCb; if ($tc !== null) $tc('P0');
        $ast = $this->resolveNamespaces($ast);
        foreach ($ast as $node) {
            if ($node instanceof Node) $this->annotateIncludes($node, $this->baseDir);
        }
        $tc = $this->traceCb; if ($tc !== null) $tc('P1');
        $ast = $this->expandIncludes($ast, $this->baseDir);
        $tc = $this->traceCb; if ($tc !== null) $tc('P2');
        $ast = $this->injectBuiltinExceptions($ast);
        $ast = $this->rewriteAnonymousClasses($ast);
        $this->validateReturnContracts($ast);
        $tc = $this->traceCb; if ($tc !== null) $tc('P3');
        $this->mainAst = $ast;
        $this->collectGlobalVars($ast);
        $tc = $this->traceCb; if ($tc !== null) $tc('P3g');

        $this->collectDeclarations($ast);
        $tc = $this->traceCb; if ($tc !== null) $tc('P4');
        $this->collectDefineConsts($ast);
        $this->scanMethodsNeedingLsb();
        $tc = $this->traceCb; if ($tc !== null) $tc('P5');

        // Register the built-in library. A user function with the same name
        // wins; otherwise the standard library implementation is emitted.
        $stdlibToEmit = [];
        // Keep the parsed function table in a local: iterating a call result
        // directly uses a temporary whose lifetime differs in native code.
        $sf = Stdlib::functions();
        // Emit only standard-library functions reachable from user code and
        // their transitive library dependencies. This reduces generated code
        // size and avoids compiling unrelated library bodies.
        $stdlibReachable = $this->reachableStdlibFunctions($ast, $sf);
        foreach ($sf as $lower => $fn) {
            if (isset($this->functions[$lower])) continue;
            $this->functions[$lower] = 'uf_' . $fn->name->toString();
            $this->functionParamCounts[$lower] = count($fn->params);
            $this->functionParams[$lower] = $this->paramNames($fn->params);
            $this->functionVariadic[$lower] = $this->hasVariadic($fn->params);
            $this->functionParamByRef[$lower] = $this->paramByRefFlags($fn->params);
            $this->functionParamTypes[$lower] = $this->paramTypes($fn->params);
            if (isset($stdlibReachable[$lower])) $stdlibToEmit[] = $fn;
        }

        $tc = $this->traceCb; if ($tc !== null) $tc('P6');
        Runtime::emit($this->asm, $this->data, $this->target);
        $tc = $this->traceCb; if ($tc !== null) $tc('P7');

        // User functions first.
        foreach ($ast as $node) {
            if ($node instanceof Stmt\Function_) {
                $this->emitUserFunction($node);
            }
        }
        $tc = $this->traceCb; if ($tc !== null) $tc('P8');
        foreach ($stdlibToEmit as $fn) {
            $tc = $this->traceCb; if ($tc !== null) $tc('F:' . $fn->name->toString());
            $this->emitUserFunction($fn);
        }
        // The standard-library AST is no longer needed once its reachable
        // function bodies have been emitted.
        unset($sf, $stdlibReachable, $stdlibToEmit, $fn);
        $tc = $this->traceCb; if ($tc !== null) $tc('P9');

        // Class methods. Inherited methods keep the declaring class as owner,
        // so each method body is emitted once under its own label.
        foreach ($this->classes as $className => $info) {
            foreach ($info['methods'] as $methodName => $meta) {
                if (($meta['owner'] ?? $className) !== $className) continue;
                if (!empty($meta['abstract'])) continue;
                $this->emitMethod($className, $methodName, $meta);
            }
        }
        // Foreach variables otherwise keep the final class/method descriptor
        // (and its AST nodes) alive even after the metadata arrays are cleared.
        unset($info, $meta);

        $tc = $this->traceCb; if ($tc !== null) $tc('P10');
        $this->scope = new Scope('main');
        $this->emitUserMain();
        // Main statements have been emitted. Drop both the property and
        // compileProgram's local AST references; clearing only mainAst would
        // leave the same top-level tree reachable until this method returns.
        $this->mainAst = [];
        unset($ast, $node);
        $tc = $this->traceCb; if ($tc !== null) $tc('P11');

        // Closure bodies may themselves create closures -> drain the queue.
        // Index walk instead of array_shift(): shift is O(n) per call in the
        // runtime, and the queue holds ~1000 entries.
        $ci = 0;
        while ($ci < count($this->pendingClosures)) {
            $clo = $this->pendingClosures[$ci];
            $ci++;
            $this->emitClosureBody($clo);
        }
        // Closure AST nodes are no longer needed once the queue is drained.
        $this->pendingClosures = [];
        unset($clo);

        $this->emitEnumInit();
        $this->emitStaticInit();
        $this->emitEntryPoint();
        $this->emitDispatchTables();
        $tc = $this->traceCb; if ($tc !== null) $tc('P12');

        // Code and data sections now contain the complete output. Release
        // compile-only metadata that retains AST nodes so long-lived callers
        // do not keep the full source tree alive after a large compilation.
        $this->classes = [];
        $this->rawClasses = [];
        $this->interfaces = [];
        $this->rawInterfaces = [];
        $this->rawTraits = [];
        $this->functions = [];
        $this->functionParamTypes = [];
        $this->functionParamCounts = [];
        $this->functionParams = [];
        $this->functionParamByRef = [];
        $this->functionVariadic = [];
        $this->functionGenerators = [];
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
        $this->globalVars = [];
        $this->globalConsts = [];
        $this->defineConsts = [];
        $this->includedOnce = [];
        $this->gotoLabels = [];
        $this->enumCaseGlobals = [];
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

                // value property at offset 24 for backed enums.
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
                    $asm->movMem32FromR(X64::R10, 24, X64::R11);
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
            && empty($this->staticLocalDefaults) && empty($this->globalVars)) return;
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
        foreach ($this->globalConstDefaults as $label => $defaultExpr) {
            $this->compileExpr($defaultExpr);
            $this->emitShareRax();
            $asm->leaRip(X64::R10, $label);
            $asm->movMem0FromR(X64::R10, X64::RAX);
        }
        foreach ($this->globalVars as $label) {
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->leaRip(X64::R10, $label);
            $asm->movMem0FromR(X64::R10, X64::RAX);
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

        // Compute each class's vtable bytes first to know their offsets.
        $vtables = [];
        foreach ($byId as $id => $className) {
            $info = $this->classes[$className];
            $bytes = '';
            $methods = $info['methods'];
            for ($si = 0; $si < $slotCount; $si++) {
                $mname = $slotNames[$si];
                $delta = 0;
                if (isset($methods[$mname])) {
                    $mlabel = $methods[$mname]['label'];
                    $off = $this->asm->labelOffset($mlabel);
                    if ($off >= 0) {
                        $delta = $off - $anchor;
                    }
                }
                if ($delta === 0) {
                    $delta = $missingDelta;
                }
                $bytes .= pack('q', $delta);
            }
            $vtables[$id] = $bytes;
        }
        // Unused slots when a method name list is empty still produce nothing.
        $vtableSize = $slotCount * 8;
        $tableSize = ($maxId + 1) * 8;
        $table = '';
        foreach (range(0, $maxId) as $id) {
            if ($id === 0) { $table .= pack('q', 0); continue; }
            $off = $tableSize + ($id - 1) * $vtableSize;
            $table .= pack('q', $off);
        }
        $blob = $table;
        foreach ($byId as $id => $className) {
            $blob .= $vtables[$id];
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
        $this->emitClassNameHelpers($byId);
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
                $asm->movToBp(-32, X64::R11);
                $asm->movRFromBp(X64::RCX, -16);
                $asm->movRFromBp(X64::RDX, -24);
                $asm->movRFromBp(X64::R8, -32);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_set');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp(-16, X64::RAX);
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
                    $asm->movRFromMem32(X64::R11, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8);
                    $asm->movToBp(-24, X64::R11);
                }
                $asm->jmp('__aot_pg_done');
                $asm->label('__aot_pg_try_' . $id . '_' . ($pi + 1));
                $pi++;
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
        $asm->label('__aot_prop_set_dyn');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);            // object
        $asm->movToBp(-16, X64::RDX);           // name string
        $asm->movToBp(-24, X64::R8);            // value (return value)
        $asm->movToBp(-32, X64::R9);            // 1 when caller shared the incoming value
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('__aot_ps_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('__aot_ps_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->jne('__aot_ps_done');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET); // tagged class id
        foreach ($byId as $id => $className) {
            $next = '__aot_ps_next_' . $id;
            $asm->cmpImm(X64::R10, Value::encodeInt($id));
            $asm->jne($next);
            $asm->jmp('__aot_ps_class_' . $id);
            $asm->label($next);
        }
        $asm->jmp('__aot_ps_done');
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
                    $asm->movRR(X64::R11, X64::RAX);
                    $asm->movRFromBp(X64::RCX, -8);
                    $asm->movRFromBp(X64::RDX, -24);
                    $asm->subImm(X64::RSP, 32);
                    $asm->callReg(X64::R11);
                    $asm->addImm(X64::RSP, 32);
                    $asm->jmp('__aot_ps_done');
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
                    $asm->movRR(X64::RCX, X64::RAX);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_throw');
                    $asm->addImm(X64::RSP, 32);
                    $asm->label($rawAllowed);
                }
                $sameValue = '__aot_ps_same_' . $id . '_' . $pi;
                $releaseOld = '__aot_ps_release_' . $id . '_' . $pi;
                $asm->movRFromBp(X64::R10, -8);       // object
                $asm->movRFromMem32(X64::RCX, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8);
                $asm->movRFromBp(X64::R11, -24);     // replacement value
                $asm->cmpRR(X64::RCX, X64::R11);
                $asm->jne($releaseOld);
                // A regular assignment shared its borrowed RHS before this
                // call, so even an identical pointer must drop the old owner.
                // A raw COW write transfers ownership and must keep it.
                $asm->movRFromBp(X64::R10, -32);
                $asm->testRR(X64::R10, X64::R10);
                $asm->je($sameValue);
                $asm->label($releaseOld);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_release');
                $asm->addImm(X64::RSP, 32);
                $asm->label($sameValue);
                $asm->movRFromBp(X64::R10, -8);
                $asm->movRFromBp(X64::R11, -24);
                $asm->movMem32FromR(X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8, X64::R11);
                $asm->jmp('__aot_ps_done');
                $asm->label('__aot_ps_try_' . $id . '_' . ($pi + 1));
                $pi++;
            }
            $asm->jmp('__aot_ps_done');
        }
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
                $this->functions[$lower] = 'uf_' . $node->name->toString();
                $this->functionParamCounts[$lower] = count($node->params);
                $this->functionParams[$lower] = $this->paramNames($node->params);
                $this->functionVariadic[$lower] = $this->hasVariadic($node->params);
                $this->functionParamByRef[$lower] = $this->paramByRefFlags($node->params);
                $this->functionParamTypes[$lower] = $this->paramTypes($node->params);
                $this->functionGenerators[$lower] = $this->containsYield($node->stmts);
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

    /** Box by-reference parameters after defaults so writes go through the box. */
    private function boxByRefParams(array $params, Scope $scope): void
    {
        $asm = $this->asm;
        foreach ($params as $param) {
            if (empty($param->byRef) || !empty($param->variadic)) continue;
            if (!($param->var instanceof Expr\Variable) || !is_string($param->var->name)) continue;
            $name = $param->var->name;
            $slot = $scope->slot($name);
            $asm->movRFromBp(X64::RCX, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_box_arg');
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
                            'label'   => $label,
                            'default' => $item->default,
                            'owner'   => $name,
                        ];
                        if (!array_key_exists($label, $this->staticPropDefaults)) {
                            $this->staticPropDefaults[$label] = $item->default;
                            $this->data->add(str_repeat("\0", 8), $label);
                        }
                        if ($ptype !== null) $staticPropTypes[$pname] = $ptype;
                        continue;
                    }
                    if (!in_array($pname, $props, true)) $props[] = $pname;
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
                    'generator'  => $this->containsYield($member->stmts ?? []),
                ];
            } elseif ($member instanceof Stmt\ClassConst) {
                foreach ($member->consts as $c) {
                    $consts[$c->name->toString()] = $c->value;
                }
            }
        }

        $this->rawClasses[$name] = [
            'parent'       => $parent,
            'abstract'     => $isAbstract,
            'final'        => ($node->flags & Stmt\Class_::MODIFIER_FINAL) !== 0,
            'implements'   => $implements,
            'props'        => $props,
            'propDefaults' => $propDefaults,
            'propTypes'    => $propTypes,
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
        if ($expr instanceof Scalar\LNumber || $expr instanceof Scalar\Int_) {
            return ['type' => 'int', 'value' => $expr->value];
        }
        if ($expr instanceof Scalar\String_) {
            return ['type' => 'string', 'value' => $expr->value];
        }
        if ($expr instanceof Expr\UnaryMinus
            && ($expr->expr instanceof Scalar\LNumber || $expr->expr instanceof Scalar\Int_)) {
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
                    'propTypes' => [], 'readonlyProps' => [], 'hooks' => [],
                    'staticProps' => [], 'staticPropTypes' => [],
                    'methods' => [], 'consts' => [],
                    'abstract' => false, 'interfaces' => [], 'enum' => false];
        }
        $seen[] = $name;
        $raw = $this->rawClasses[$name];

        $props = [];
        $propDefaults = [];
        $propTypes = [];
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
        } else {
            $asm->subImm(X64::RSP, 40);
        }
        if (!empty($this->enumCaseGlobals)) $asm->call('__aot_enum_init');
        if (!empty($this->staticPropDefaults) || !empty($this->globalConstDefaults)
            || !empty($this->staticLocalDefaults) || !empty($this->globalVars)) $asm->call('__aot_static_init');
        $asm->call('module_main');
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->call('rt_exit_code');
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->call('rt_os_exit');
        $asm->ret();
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
        bool $isGenerator = false
    ): void {
        $asm = $this->asm;
        $scope = new Scope($prefix);
        $oldScope = $this->scope;
        $this->scope = $scope;
        $oldGenBody = $this->inGeneratorBody;
        $this->inGeneratorBody = $isGenerator;

        foreach ($params as $param) {
            $scope->declare($param->var->name);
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

        $retLabel = $scope->label('epilogue');
        $fallLabel = $scope->label('fallthrough');
        $oldReturn = $this->currentReturnLabel;
        $this->currentReturnLabel = $retLabel;
        $oldTryDepth = $this->tryDepth;
        $this->tryDepth = 0;
        $scanNodes = $stmts ?? [];
        foreach ($params as $param) {
            if ($param->default !== null) $scanNodes[] = $param->default;
        }
        $this->predeclareVariables($scanNodes, $scope);

        $oldGoto = $this->gotoLabels;
        $this->gotoLabels = [];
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

        if ($thisSlot !== null) {
            $asm->movToBp($scope->slot($thisSlot), X64::RCX);
        }
        $this->emitParamBinding($params, $scope, $argRegs);
        if ($isGenerator) {
            // Parameter slots now own their bound values; release the
            // generator wrapper's temporary argument snapshots.
            $asm->movRR(X64::RCX, X64::R13);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_gen_release_args');
            $asm->addImm(X64::RSP, 32);
        }
        $this->applyParamDefaults($params, $scope);
        $this->boxByRefParams($params, $scope);
        $this->preboxByRefVars($stmts ?? [], $scope);

        $this->compileStatements($stmts);

        $asm->jmp($fallLabel);
        $asm->label($fallLabel);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label($retLabel);
        // Drop this frame's refcounts on arrays/strings held by its locals.
        $relSlots = $scope->releaseSlots();
        if (!empty($relSlots)) {
            $asm->subImm(X64::RSP, 48);
            $asm->movToRsp32(32, X64::RAX);
            foreach ($relSlots as $relEntry) {
                if ($relEntry[1]) continue;   // boxed: box contents owned elsewhere
                $relSlot = $relEntry[0];
                $asm->movRFromBp(X64::RCX, $relSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_release');
                $asm->addImm(X64::RSP, 32);
            }
            $asm->movRFromRsp32(X64::RAX, 32);
            $asm->addImm(X64::RSP, 48);
        }
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $this->currentReturnLabel = $oldReturn;
        $this->tryDepth = $oldTryDepth;
        $this->gotoLabels = $oldGoto;
        $this->scope = $oldScope;
        $this->inGeneratorBody = $oldGenBody;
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
            if ($i < $argRegCount) {
                $asm->movToBp($slot, $argRegs[$i]);
            } else {
                // Beyond-register args live after the 32-byte shadow space.
                $asm->movRFromBp(X64::R10, 48 + ($i - $argRegCount) * 8);
                $asm->movToBp($slot, X64::R10);
            }
            // The callee's parameter slot is a new owner of an array argument.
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
        // the stack scan below is skipped.
        $done = $scope->label('vararg_done');
        for ($i = $varIdx; $i < $argRegCount; $i++) {
            $saved = $scope->scratch(110 + ($i - $varIdx));
            $asm->movRFromBp(X64::RAX, $saved);
            $asm->cmpImm(X64::RAX, Value::UNDEF_);
            $asm->je($done);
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
                'uf_' . $fn->name->toString()
            );
            $this->emitRoutine($bodyLabel, 'uf_' . $fn->name->toString(), $fn->params,
                $fn->stmts, [X64::RCX, X64::RDX, X64::R8, X64::R9],
                null, null, true);
        } else {
            $this->emitRoutine($label, 'uf_' . $fn->name->toString(), $fn->params,
                $fn->stmts, [X64::RCX, X64::RDX, X64::R8, X64::R9]);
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
        string $prefix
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

        // Raw zero fields.
        $zeroProps = [
            GeneratorRuntime::OFF_STATE, GeneratorRuntime::OFF_RSP,
            GeneratorRuntime::OFF_CRSP, GeneratorRuntime::OFF_STACK,
            GeneratorRuntime::OFF_SARGS, GeneratorRuntime::OFF_SARGN,
            GeneratorRuntime::OFF_AUTOKEY, GeneratorRuntime::OFF_ACTION,
            GeneratorRuntime::OFF_HEAD, GeneratorRuntime::OFF_CHEAD,
            GeneratorRuntime::OFF_PRIMED, GeneratorRuntime::OFF_ADV,
            GeneratorRuntime::OFF_BARRIER, GeneratorRuntime::OFF_BUSY,
        ];
        $asm->movRFromBp(X64::R10, $obj);
        $asm->zero(X64::R11);
        foreach ($zeroProps as $off) {
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
        }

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

        // Private stack.
        $asm->movImm(X64::RCX, GeneratorRuntime::STACK_SIZE);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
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
                $static ? 4 : 3, 'cm_' . $className . '_' . $methodName
            );
            $label = $bodyLabel;
        }
        if (!empty($meta['static'])) {
            // Static method: no $this; user args start at RCX.
            $this->emitRoutine($label, 'cm_' . $className . '_' . $methodName,
                $meta['params'], $meta['stmts'] ?? [],
                [X64::RCX, X64::RDX, X64::R8, X64::R9], null, null, $isGen);
        } else {
            // $this occupies RCX; user args start at RDX.
            $this->emitRoutine($label, 'cm_' . $className . '_' . $methodName,
                $meta['params'], $meta['stmts'] ?? [],
                [X64::RDX, X64::R8, X64::R9], 'this', $className, $isGen);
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

    /** Release the previous value of variable storage (before overwriting). */
    private function emitReleaseVarOld(string $name): void
    {
        $asm = $this->asm;
        if ($this->scope->isBoxed($name)) {
            $skip = $this->scope->label('rel_box_skip');
            if (($label = $this->scope->getGlobalAlias($name)) !== null) {
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromMem0(X64::R10, X64::R10);
            } else {
                $asm->movRFromBp(X64::R10, $this->scope->slot($name));
            }
            $asm->testRR(X64::R10, X64::R10);
            $asm->je($skip);
            $asm->movRFromMem32(X64::RCX, X64::R10, Value::REF_VALUE_OFFSET);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $asm->label($skip);
            return;
        }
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

    private function emitStoreRaxToVar(string $name): void
    {
        $asm = $this->asm;
        // Save the incoming value, drop the old owner's ref, then share.
        $asm->subImm(X64::RSP, 48);
        $asm->movToRsp32(32, X64::RAX);
        $this->emitReleaseVarOld($name);
        $asm->movRFromRsp32(X64::RAX, 32);
        $asm->addImm(X64::RSP, 48);
        // Variable storage becomes a counted owner of an array value.
        $this->emitShareRax();
        if ($this->scope->isBoxed($name)) {
            if (($label = $this->scope->getGlobalAlias($name)) !== null) {
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromMem0(X64::R10, X64::R10);
            } else {
                $asm->movRFromBp(X64::R10, $this->scope->slot($name));
            }
            $asm->movMem32FromR(X64::R10, Value::REF_VALUE_OFFSET, X64::RAX);
            return;
        }
        $this->emitStoreRaxRawToVar($name);
    }

    /** RAX = rt_share(RAX): bump the array refcount if RAX holds an array. */
    private function emitShareRax(): void
    {
        $asm = $this->asm;
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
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

    /** slot value = rt_share(slot value): register one more array owner. */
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
     * without bumping array refcounts. Used to write a copy-on-write result
     * (or already-owned value) back after an in-place array mutation.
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
                $asm->movRFromBp(X64::R11, $valSlot);
                $asm->movMem0FromR(X64::R10, X64::R11);
                return;
            }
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
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromMem0(X64::RCX, X64::R10);
                $asm->movRFromBp(X64::R11, $valSlot);
                $sameValue = $this->scope->label('static_prop_raw_same');
                $asm->cmpRR(X64::RCX, X64::R11);
                $asm->je($sameValue);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_release');
                $asm->addImm(X64::RSP, 32);
                $asm->label($sameValue);
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromBp(X64::R11, $valSlot);
                $asm->movMem0FromR(X64::R10, X64::R11);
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
            $off = Value::OBJECT_PROPERTIES_OFFSET + $info['propIndex'][$propName] * 8;
            $hookSet = $info['hooks'][$propName]['set'] ?? null;
            if ($hookSet !== null && $this->hookBackingProp !== $propName) {
                $this->emitCallOnObjSlots($hookSet, $objSlot, [$valSlot]);
                $this->freeTemps(2);
                return;
            }
            // A detached COW value replaces the property's previous owner.
            // Release the old slot only when the pointer actually changes:
            // rt_array_cow returns the same pointer for an already-unique array.
            $sameValue = $this->scope->label('prop_raw_store_same');
            $asm->movRFromBp(X64::R10, $objSlot);
            $asm->movRFromMem32(X64::RCX, X64::R10, $off);
            $asm->movRFromBp(X64::R11, $valSlot);
            $asm->cmpRR(X64::RCX, X64::R11);
            $asm->je($sameValue);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $asm->label($sameValue);
            $asm->movRFromBp(X64::R10, $objSlot);
            $asm->movRFromBp(X64::R11, $valSlot);
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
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
     * No-op when already boxed. The box is a single 8-byte cell allocated
     * from the runtime heap; references alias the cell, not the value.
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
        $asm->movImm(X64::RCX, 16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::R10, Value::TYPE_REF);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movMem32FromR(X64::RAX, Value::REF_VALUE_OFFSET, X64::R10);
        $this->emitStoreRaxRawToVar($name);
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
                $this->hasVariadic($clo['params']), 3, $label
            );
            $label = $bodyLabel;
        }
        $scope = new Scope($label);
        $oldScope = $this->scope;
        $this->scope = $scope;
        $oldGenBody = $this->inGeneratorBody;
        $this->inGeneratorBody = $isGen;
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
            if (isset($byRefSet[$capName])) $scope->markBoxed($capName);
        }
        if (!empty($clo['bindsThis']) && !empty($clo['thisType'])) {
            $scope->setType('this', $clo['thisType']);
        }
        foreach ($clo['params'] as $param) {
            $scope->declare($param->var->name);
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
        $scanNodes = $clo['stmts'] ?? [];
        if (isset($clo['arrowExpr']) && $clo['arrowExpr'] !== null) {
            $scanNodes = array_merge($scanNodes, [$clo['arrowExpr']]);
        }
        foreach ($clo['params'] as $param) {
            if ($param->default !== null) $scanNodes[] = $param->default;
        }
        $this->predeclareVariables($scanNodes, $scope);

        $oldGoto = $this->gotoLabels;
        $this->gotoLabels = [];
        $asm->label($label);
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $frame = $scope->frameSize();
        if ($frame > 0) $asm->subImm(X64::RSP, $frame);
        foreach ($scope->userSlots() as $slot) {
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->movToBp($slot, X64::RAX);
        }

        // RCX = closure object. Save it, then load captures into named slots.
        $asm->movToBp($scope->slot('__closure'), X64::RCX);
        foreach ($clo['captures'] as $i => $capName) {
            $asm->movRFromBp(X64::R10, $scope->slot('__closure'));
            $asm->movRFromMem32(X64::R10, X64::R10, Value::CLOSURE_CAPTURES_OFFSET + $i * 8);
            $asm->movToBp($scope->slot($capName), X64::R10);
            if (!isset($byRefSet[$capName]) && $capName !== 'this') {
                // The local slot becomes another owner of the captured array.
                $this->emitShareSlot($scope->slot($capName));
            }
        }
        // User args in RDX,R8,R9.
        $this->emitParamBinding($clo['params'], $scope, [X64::RDX, X64::R8, X64::R9]);
        $this->applyParamDefaults($clo['params'], $scope);
        $this->boxByRefParams($clo['params'], $scope);
        $scan = $clo['stmts'] ?? [];
        if (isset($clo['arrowExpr']) && $clo['arrowExpr'] !== null) $scan[] = $clo['arrowExpr'];
        $this->preboxByRefVars($scan, $scope);

        if ($clo['arrowExpr'] !== null) {
            // Arrow function: the single expression IS the return value.
            $this->compileExpr($clo['arrowExpr']);
            $asm->jmp($retLabel);
        } else {
            $this->compileStatements($clo['stmts']);
            $asm->jmp($fallLabel);
        }

        $asm->label($fallLabel);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label($retLabel);
        // Closures own their parameter, capture, and local slots just like
        // ordinary functions. Preserve the expression result while dropping
        // those frame owners so repeated closure calls do not leak refcounts.
        $relSlots = $scope->releaseSlots();
        if (!empty($relSlots)) {
            $asm->subImm(X64::RSP, 48);
            $asm->movToRsp32(32, X64::RAX);
            foreach ($relSlots as $relEntry) {
                if ($relEntry[1]) continue;   // boxed: box contents owned elsewhere
                $asm->movRFromBp(X64::RCX, $relEntry[0]);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_release');
                $asm->addImm(X64::RSP, 32);
            }
            $asm->movRFromRsp32(X64::RAX, 32);
            $asm->addImm(X64::RSP, 48);
        }
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $this->currentReturnLabel = $oldReturn;
        $this->tryDepth = $oldTryDepth;
        $this->gotoLabels = $oldGoto;
        $this->scope = $oldScope;
        $this->inGeneratorBody = $oldGenBody;
        $this->currentClass = $oldClass;
        $this->currentFunctionName = $oldFnName;
        $this->currentMethodName = $oldMethodName;
        $this->currentTraitName = $oldTraitName;
    }

    private function emitUserMain(): void
    {
        $asm = $this->asm;
        $scope = new Scope('main');
        $this->scope = $scope;
        $retLabel = $scope->label('epilogue');
        $fallLabel = $scope->label('fallthrough');
        $oldReturn = $this->currentReturnLabel;
        $this->currentReturnLabel = $retLabel;
        $oldTryDepth = $this->tryDepth;
        $this->tryDepth = 0;
        $this->predeclareVariables($this->mainAst, $scope);
        foreach ($this->globalVars as $gname => $glabel) {
            $scope->aliasGlobal($gname, $glabel);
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
        $this->preboxByRefVars($this->mainAst, $scope);

        foreach ($this->mainAst as $node) {
            if ($node instanceof Stmt\Function_) continue;
            if ($node instanceof Stmt\Class_) continue;
            if ($node instanceof Stmt\Trait_) continue;
            if ($node instanceof Stmt\Interface_) continue;
            if ($node instanceof Stmt\Enum_) continue;
            $this->compileStatement($node);
        }

        $asm->jmp($fallLabel);
        $asm->label($fallLabel);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label($retLabel);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $this->currentReturnLabel = $oldReturn;
        $this->tryDepth = $oldTryDepth;
        $this->gotoLabels = $oldGoto;
    }

    // ---------------------------------------------------------------------
    // Statements
    // ---------------------------------------------------------------------
    private function compileStatements(array $stmts): void
    {
        foreach ($stmts as $stmt) $this->compileStatement($stmt);
    }

    private function compileStatement(Node $node): void
    {
        $asm = $this->asm;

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

        if ($node instanceof Stmt\Expression) {
            $this->compileExpr($node->expr);
            return;
        }

        if ($node instanceof Stmt\Return_) {
            if ($node->expr !== null) $this->compileExpr($node->expr);
            else $asm->movImm(X64::RAX, Value::NULL_);
            $this->emitUnwind(0, true);
            $asm->jmp($this->currentReturnLabel);
            return;
        }

        if ($node instanceof Stmt\If_) { $this->compileIf($node); return; }
        if ($node instanceof Stmt\While_) { $this->compileWhile($node); return; }
        if ($node instanceof Stmt\Do_) { $this->compileDo($node); return; }
        if ($node instanceof Stmt\For_) { $this->compileFor($node); return; }
        if ($node instanceof Stmt\Foreach_) { $this->compileForeach($node); return; }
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
                        $this->compileExpr($var->var);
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
                } elseif ($var instanceof Expr\PropertyFetch) {
                    $cls = $this->inferClass($var->var);
                    $pname = $var->name instanceof Node\Identifier
                        ? $var->name->toString()
                        : $this->constStringOf($var->name);
                    if ($pname === null) {
                        $this->unsupported($var);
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
                        $this->compilePropertyAssign($var, null, null);
                    }
                } else {
                    $this->unsupported($var);
                }
            }
            return;
        }

        if ($node instanceof Stmt\Break_) {
            if (!empty($this->breakStack)) {
                $depth = !empty($this->breakDepthStack) ? end($this->breakDepthStack) : 0;
                $this->emitUnwind($depth);
                $asm->jmp(end($this->breakStack));
            }
            return;
        }
        if ($node instanceof Stmt\Continue_) {
            if (!empty($this->continueStack)) {
                $depth = !empty($this->continueDepthStack) ? end($this->continueDepthStack) : 0;
                $this->emitUnwind($depth);
                $asm->jmp(end($this->continueStack));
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
        if ($node instanceof Stmt\Global_) {
            foreach ($node->vars as $var) {
                if ($var instanceof Expr\Variable && is_string($var->name)) {
                    $label = $this->globalVars[$var->name] ?? null;
                    if ($label === null) {
                        $label = '__aot_global_' . ($this->anonCounter++);
                        $this->globalVars[$var->name] = $label;
                        $this->data->add(str_repeat("\0", 8), $label);
                    }
                    $this->scope->aliasGlobal($var->name, $label);
                } else {
                    $this->unsupported($var);
                }
            }
            return;
        }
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
        $elseifs = $node instanceof Stmt\If_ ? $node->elseifs : [];
        $else = $node instanceof Stmt\If_ ? $node->else : null;
        $hasElse = !empty($elseifs) || $else !== null;
        $endLabel = $s->label('endif');
        $nextLabel = $hasElse ? $s->label('ifnext') : null;
        $s->clearConstStrings();

        $this->compileExpr($node->cond);
        $this->compileToBool();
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
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->je($body);
        $asm->label($end);
        $s->clearConstStrings();
    }

    private function compileFor(Stmt\For_ $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        foreach ($node->init as $e) $this->compileExpr($e);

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
        foreach ($node->loop as $e) $this->compileExpr($e);
        $asm->label($cond);
        $s->clearConstStrings();
        if (!empty($node->cond)) {
            $this->compileExpr($node->cond[0]);
            $this->compileToBool();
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

        $this->emitCallOnObjSlots('rewind', $ptrSlot, []);
        $asm->jmp($cond);

        $asm->label($body);
        $this->breakStack[] = $end;
        $this->continueStack[] = $inc;
        $this->breakDepthStack[] = $this->tryDepth;
        $this->continueDepthStack[] = $this->tryDepth;

        $this->emitCallOnObjSlots('current', $ptrSlot, []);
        $tmp = $this->allocTemps(2);
        $asm->movToBp($tmp[0], X64::RAX);
        $this->emitCallOnObjSlots('key', $ptrSlot, []);
        $asm->movToBp($tmp[1], X64::RAX);

        if ($node->valueVar instanceof Expr\Variable && is_string($node->valueVar->name)) {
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
        $this->freeTemps(2);

        $this->compileStatements($node->stmts);
        $this->foreachDepth = $depth;
        array_pop($this->breakStack);
        array_pop($this->continueStack);
        array_pop($this->breakDepthStack);
        array_pop($this->continueDepthStack);

        $asm->label($inc);
        $this->emitCallOnObjSlots('next', $ptrSlot, []);

        $asm->label($cond);
        $this->emitCallOnObjSlots('valid', $ptrSlot, []);
        $this->compileToBool();
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->je($body);
        $asm->label($end);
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
            $this->emitStoreRaxRawToVar($node->valueVar->name);
            $s->markBoxed($node->valueVar->name);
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
        $nextTest = $s->label('sw_first_test');

        $this->compileExpr($node->cond);
        $asm->movToBp($subjSlot, X64::RAX);
        $asm->jmp($nextTest);

        $defaultLabel = null;
        $caseBodies = [];
        foreach ($node->cases as $case) {
            if ($case->cond === null) { $defaultLabel = $s->label('sw_default'); continue; }
            $testLabel = $nextTest;
            $bodyLabel = $s->label('sw_case_body');
            $nextTest = $s->label('sw_next_test');

            $asm->label($testLabel);
            // R10 = subject (saved), RAX = case value
            $asm->movRFromBp(X64::R10, $subjSlot);
            $this->compileExpr($case->cond);   // RAX = case value
            $asm->cmpRR(X64::R10, X64::RAX);   // subject - case
            $asm->je($bodyLabel);
            $asm->jmp($nextTest);
            $caseBodies[] = [$bodyLabel, $case->stmts];
        }
        // fallthrough for no match: default or end
        $asm->label($nextTest);
        if ($defaultLabel !== null) $asm->jmp($defaultLabel);
        else $asm->jmp($end);

        $this->breakStack[] = $end;
        $this->breakDepthStack[] = $this->tryDepth;
        foreach ($caseBodies as [$bodyLabel, $stmts]) {
            $asm->label($bodyLabel);
            $this->compileStatements($stmts);
        }
        if ($defaultLabel !== null) {
            $asm->label($defaultLabel);
            foreach ($node->cases as $case) {
                if ($case->cond === null) $this->compileStatements($case->stmts);
            }
        }
        array_pop($this->breakStack);
        array_pop($this->breakDepthStack);
        $asm->label($end);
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
        if ($expr instanceof Scalar\LNumber || $expr instanceof Scalar\Int_) return $expr->value;
        if ($expr instanceof Expr\UnaryMinus) {
            $v = $this->constIntOf($expr->expr);
            return $v === null ? null : -$v;
        }
        if ($expr instanceof Expr\Variable && is_string($expr->name)) {
            return $this->scope->getConstInt($expr->name);
        }
        return null;
    }

    /** Variable name of a Variable node, resolving `$$expr` when constant. */
    private function varNameOf(Node $node): ?string
    {
        if (!($node instanceof Expr\Variable)) return null;
        if (is_string($node->name)) return $node->name;
        return $this->constStringOf($node->name);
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
        $this->scope->clearConstArrayRefVars($name);
        $this->scope->setConstString($name, $this->constStringOf($expr));
        $this->scope->setConstInt($name, $this->constIntOf($expr));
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
            $this->scope->clearConstArrayRefVars($name);
        }
    }

    private function compileExpr(Node $node): void
    {
        $asm = $this->asm;

        if ($node instanceof Scalar\MagicConst) {
            $this->compileMagicConstant($node);
            return;
        }

        // php-parser v5 emits Scalar\Int_; LNumber is only a class_alias in
        // host PHP. Native stage1 lowers class_alias to a no-op, so checking
        // both explicitly is required for self-hosting.
        if ($node instanceof Scalar\LNumber || $node instanceof Scalar\Int_) {
            $asm->movImm(X64::RAX, Value::encodeInt($node->value));
            return;
        }

        if ($node instanceof Scalar\String_) {
            // Pre-built static string object: no heap copy per evaluation.
            $asm->leaRip(X64::RAX, $this->staticStringLabel($node->value));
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

        if ($node instanceof Expr\Variable) {
            $vn = $this->varNameOf($node);
            if ($vn !== null) {
                $this->emitLoadVarIntoRax($vn);
                return;
            }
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
                        $this->scope->setClosureVar($targetName, false);
                        $this->scope->setType($targetName, null);
                        $this->scope->setElemType($targetName, null);
                        $this->scope->setCallableReturn($targetName, null);
                        $this->scope->setConstString($targetName, null);
                        $this->scope->setConstArray($targetName, null);
                        $this->scope->setConstInt($targetName, null);
                        return;
                    }
                }
                $this->compileExpr($node->expr);
                $this->emitStoreRaxToVar($targetName);
                $holdsClosure = $node->expr instanceof Expr\Closure || $node->expr instanceof Expr\ArrowFunction
                    || $this->isFirstClassCallableExpr($node->expr)
                    || ($node->expr instanceof Expr\Variable && is_string($node->expr->name)
                        && $this->scope->isClosureVar($node->expr->name));
                $this->scope->setClosureVar($targetName, $holdsClosure);
                // Preserve the callable's by-reference parameter contract for
                // direct closure assignments and copies. Dynamic closure calls
                // otherwise cannot know which arguments must be boxed.
                $callableByRef = null;
                if ($node->expr instanceof Expr\Closure || $node->expr instanceof Expr\ArrowFunction) {
                    $callableByRef = [];
                    foreach ($node->expr->params as $paramIndex => $param) {
                        if (!empty($param->byRef)) $callableByRef[$paramIndex] = true;
                        if (!empty($param->variadic) && !empty($param->byRef)) {
                            $callableByRef['variadic_from'] = $paramIndex;
                        }
                    }
                } elseif ($node->expr instanceof Expr\Variable && is_string($node->expr->name)) {
                    $callableByRef = $this->scope->getCallableByRef($node->expr->name);
                }
                $this->scope->setCallableByRef($targetName, $holdsClosure ? $callableByRef : null);
                // Propagate inferred class for `new` / variable copies.
                if ($this->isFirstClassCallableExpr($node->expr)) {
                    $this->scope->setType($targetName, null);
                    $this->scope->setElemType($targetName, null);
                    $this->scope->setCallableReturn(
                        $targetName,
                        $this->inferFirstClassReturn($node->expr)
                    );
                } else {
                    $cls = $this->inferClass($node->expr);
                    $this->scope->setType($targetName, $cls);
                    $this->scope->setElemType($targetName, $this->inferElemClass($node->expr));
                    $this->scope->setCallableReturn($targetName, null);
                }
                $this->recordVarStringAssign($targetName, $node->expr);
                return;
            }
            if ($node->var instanceof Expr\ArrayDimFetch) {
                $this->compileArrayDimAssign($node->var, $node->expr);
                return;
            }
            if ($node->var instanceof Expr\PropertyFetch) {
                $this->compilePropertyAssign($node->var, $node->expr);
                return;
            }
            if ($node->var instanceof Expr\StaticPropertyFetch) {
                $this->compileStaticPropertyAssign($node->var, $node->expr);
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
            $asm->sarImm(X64::RAX, 1);
            $asm->neg(X64::RAX);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            return;
        }
        if ($node instanceof Expr\UnaryPlus) {
            $this->compileExpr($node->expr);
            return;
        }
        if ($node instanceof Expr\BitwiseNot) {
            $this->compileExpr($node->expr);
            $asm->sarImm(X64::RAX, 1);
            $asm->not(X64::RAX);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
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

        if ($node instanceof Expr\Cast\Int_ || $node instanceof Expr\Cast\String_ ||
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

        $this->unsupported($node);
        $asm->movImm(X64::RAX, Value::NULL_);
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
        $tmp = $this->allocTemps(2);
        [$keySlot, $valSlot] = $tmp;
        if ($node->key !== null) {
            $this->compileExpr($node->key);
            $asm->movToBp($keySlot, X64::RAX);
        } else {
            $asm->movImm(X64::RAX, Value::UNDEF_);
            $asm->movToBp($keySlot, X64::RAX);
        }
        if ($node->value !== null) {
            $this->compileExpr($node->value);
        } else {
            $asm->movImm(X64::RAX, Value::NULL_);
        }
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->movRFromBp(X64::R8, $keySlot);
        $asm->movRR(X64::RCX, X64::R13);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_yield');
        $asm->addImm(X64::RSP, 32);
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
        $asm = $this->asm;
        $msgSlot = $this->allocTemps(1)[0];
        $this->emitLiteralString($message);
        $asm->movToBp($msgSlot, X64::RAX);
        $errorInfo = $this->classes['Error'] ?? null;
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
            $intval = $this->functions['intval'] ?? null;
            if ($intval === null) {
                $this->unsupported($node);
                $asm->movImm(X64::RAX, Value::encodeInt(0));
                return;
            }
            $arg = new Node\Arg($node->expr);
            $frame = $this->emitCallArgs([$arg], [X64::RCX, X64::RDX, X64::R8, X64::R9], 1, ['v'], false);
            $asm->call($intval);
            $asm->addImm(X64::RSP, $frame);
            return;
        }
        if ($node instanceof Expr\Cast\String_) {
            $this->compileExpr($node->expr);
            $this->convertRaxToString($this->inferClass($node->expr));
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_to_string');
            $asm->addImm(X64::RSP, 32);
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

    /** Built-in compile-time constant table: returns [kind, value] or null. */
    private function builtinConstant(string $raw): ?array
    {
        if (isset(self::TOKEN_CONSTS[$raw])) return ['int', self::TOKEN_CONSTS[$raw]];
        $ints = [
            'STR_PAD_LEFT' => 0,
            'STR_PAD_RIGHT' => 1,
            'STR_PAD_BOTH' => 2,
            'PHP_INT_SIZE' => 8,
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
            'SORT_REGULAR' => 0,
            'SORT_NUMERIC' => 1,
            'SORT_STRING' => 2,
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
            'ENT_HTML5' => 48,
            'ENT_XHTML' => 32,
            'ENT_XML1' => 16,
            'ENT_COMPAT' => 2,
            'ENT_QUOTES' => 3,
            'ENT_IGNORE' => 4,
            'ENT_SUBSTITUTE' => 8,
            'PHP_QUERY_RFC1738' => 1,
            'PHP_QUERY_RFC3986' => 2,
        ];
        if (isset($ints[$raw])) return ['int', $ints[$raw]];
        // Platform-specific string constants. The compiled program must match
        // the target OS, not the host that drives the compiler: a Linux ELF
        // uses "/" and ":" while a Windows PE uses "\" and ";".
        $strs = [
            'PHP_EOL' => ($this->target === 'elf') ? "\n" : "\r\n",
            'DIRECTORY_SEPARATOR' => ($this->target === 'elf') ? '/' : '\\',
            'PATH_SEPARATOR' => ($this->target === 'elf') ? ':' : ';',
        ];
        if (isset($strs[$raw])) return ['str', $strs[$raw]];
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
            'PHP_EOL', 'DIRECTORY_SEPARATOR', 'PATH_SEPARATOR',
            'SORT_REGULAR', 'SORT_NUMERIC', 'SORT_STRING', 'SORT_LOCALE_STRING',
            'SORT_NATURAL', 'SORT_FLAG_CASE',
            'ARRAY_FILTER_USE_BOTH', 'ARRAY_FILTER_USE_KEY',
            'CASE_LOWER', 'CASE_UPPER',
            'JSON_HEX_TAG', 'JSON_HEX_AMP', 'JSON_HEX_APOS', 'JSON_HEX_QUOT',
            'JSON_FORCE_OBJECT', 'JSON_NUMERIC_CHECK', 'JSON_UNESCAPED_SLASHES',
            'JSON_PRETTY_PRINT', 'JSON_UNESCAPED_UNICODE', 'JSON_OBJECT_AS_ARRAY',
            'JSON_BIGINT_AS_STRING', 'JSON_INVALID_UTF8_IGNORE',
            'JSON_INVALID_UTF8_SUBSTITUTE', 'JSON_THROW_ON_ERROR',
            'ENT_NOQUOTES', 'ENT_HTML401', 'ENT_HTML5', 'ENT_XHTML', 'ENT_XML1', 'ENT_COMPAT', 'ENT_QUOTES',
            'ENT_IGNORE', 'ENT_SUBSTITUTE', 'PHP_QUERY_RFC1738', 'PHP_QUERY_RFC3986',
        ];
        foreach (array_keys(self::TOKEN_CONSTS) as $n) $names[] = $n;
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
    private function compileCoalesce(Expr\BinaryOp\Coalesce $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $useRight = $s->label('coal_right');
        $end = $s->label('coal_end');

        $this->compileExpr($node->left);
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
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->jne($done);

        $slot = $this->allocTemps(1)[0];
        $this->compileExpr($node->expr);
        $asm->movToBp($slot, X64::RAX);
        if ($targetVar !== null) {
            $this->emitStoreRaxToVar($targetVar);
            $s->setType($targetVar, $this->inferClass($node->expr));
            $this->recordVarStringAssign($targetVar, $node->expr);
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
                if ($pname === null) {
                    $this->compileExpr($var->var);
                    $asm->jmp($falseLabel);
                    continue;
                }
                $cls = $this->inferClass($var->var);
                if ($cls !== null && isset($this->classes[$cls])
                    && !isset($this->classes[$cls]['propIndex'][$pname])) {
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
                        $this->compileExpr($var->var);   // evaluate receiver for side effects
                        $asm->jmp($falseLabel);
                    }
                    continue;
                }
            }
            $this->compileExpr($var);
            $asm->cmpImm(X64::RAX, Value::NULL_);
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
        $this->compileExpr($node->expr);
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
        } else {
            $asm->sarImm(X64::RAX, 1);
            $asm->sarImm(X64::R10, 1);
            if ($node instanceof Expr\AssignOp\Minus)    $asm->subRR(X64::RAX, X64::R10);
            elseif ($node instanceof Expr\AssignOp\Mul)      $asm->imulRR(X64::RAX, X64::R10);
            elseif ($node instanceof Expr\AssignOp\Div)      { $asm->cqo(); $asm->idiv(X64::R10); }
            elseif ($node instanceof Expr\AssignOp\Mod)      { $asm->cqo(); $asm->idiv(X64::R10); $asm->movRR(X64::RAX, X64::RDX); }
            elseif ($node instanceof Expr\AssignOp\BitwiseAnd) $asm->andRR(X64::RAX, X64::R10);
            elseif ($node instanceof Expr\AssignOp\BitwiseOr)  $asm->orRR(X64::RAX, X64::R10);
            elseif ($node instanceof Expr\AssignOp\BitwiseXor) $asm->xorRR(X64::RAX, X64::R10);
            elseif ($node instanceof Expr\AssignOp\ShiftLeft)  { $asm->movRR(X64::RCX, X64::R10); $asm->shlCL(X64::RAX); }
            elseif ($node instanceof Expr\AssignOp\ShiftRight) { $asm->movRR(X64::RCX, X64::R10); $asm->sarCL(X64::RAX); }
            else { $this->unsupported($node); }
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
            $this->scope->setConstString($targetVar, null);
        } elseif ($target instanceof Expr\ArrayDimFetch) {
            $asm->movToBp($this->scope->scratch(7), X64::RAX);
            $this->compileArrayDimAssign($target, null, $this->scope->scratch(7));
        } elseif ($target instanceof Expr\PropertyFetch) {
            $asm->movToBp($this->scope->scratch(7), X64::RAX);
            $this->compilePropertyAssign($target, null, $this->scope->scratch(7), !$isAppend);
        } elseif ($target instanceof Expr\StaticPropertyFetch) {
            $asm->movToBp($this->scope->scratch(7), X64::RAX);
            $this->compileStaticPropertyAssign($target, null, $this->scope->scratch(7), !$isAppend);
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
        $asm->sarImm(X64::RAX, 1);
        if ($isInc) $asm->addImm(X64::RAX, 1);
        else        $asm->subImm(X64::RAX, 1);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);          // RAX = new value
        $asm->movToBp($this->scope->scratch(8), X64::RAX);

        // Store new value.
        if ($targetVar !== null) {
            $this->emitStoreRaxToVar($targetVar);
            $this->scope->setConstString($targetVar, null);
        } elseif ($target instanceof Expr\ArrayDimFetch) {
            $this->compileArrayDimAssign($target, null, $this->scope->scratch(8));
        } elseif ($target instanceof Expr\PropertyFetch) {
            $this->compilePropertyAssign($target, null, $this->scope->scratch(8));
        } elseif ($target instanceof Expr\StaticPropertyFetch) {
            $this->compileStaticPropertyAssign($target, null, $this->scope->scratch(8));
        }

        // Result: pre -> new value; post -> old value (new-1 / new+1).
        if (!$isPre) {
            $asm->movRFromBp(X64::RAX, $this->scope->scratch(8));
            $asm->sarImm(X64::RAX, 1);
            if ($isInc) $asm->subImm(X64::RAX, 1);
            else        $asm->addImm(X64::RAX, 1);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
        }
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
    private function emitCallArgs(array $args, array $regs, ?int $targetParams = null, ?array $paramNames = null, bool $variadic = false, ?array $byRef = null): int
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
            return $this->emitCallArgsSlots($args, $regs, $total, true, $byRef ?? []);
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
     */
    private function buildArgsArray(array $args): int
    {
        $asm = $this->asm;
        $tmp = $this->allocTemps(2);
        [$arrSlot, $valueSlot] = $tmp;
        $asm->movImm(X64::RCX, Value::encodeInt(count($args)));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($arrSlot, X64::RAX);
        foreach ($args as $arg) {
            if (!($arg instanceof Node\Arg)) continue;
            $this->compileExpr($arg->value);
            if ($arg->name !== null) {
                // Preserve explicit named arguments as string-keyed entries.
                // rt_apply_* currently reports unsupported named unpacking at
                // runtime, which is catchable by PHP code; do not reject the
                // whole source file during compilation.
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
            } else {
                $asm->movRR(X64::RDX, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->subImm(X64::RSP, 32);
                // rt_array_append returns the element; this builder needs the updated array pointer.
                $asm->call($arg->unpack ? 'rt_array_extend' : 'rt_array_append_arr');
                $asm->addImm(X64::RSP, 32);
            }
            // Helpers return the current destination pointer after COW.
            $asm->movToBp($arrSlot, X64::RAX);
        }
        $this->freeTemps(1);
        return $arrSlot;
    }

    /** Dynamic call of a code label with arguments built at runtime. */
    private function emitApplyFn(string $label, array $args, int $targetParams, bool $variadic): void
    {
        $asm = $this->asm;
        $arrSlot = $this->buildArgsArray($args);
        $meta = $targetParams | ($variadic ? (1 << 20) : 0);
        $asm->leaRip(X64::RCX, $label);
        $asm->movRFromBp(X64::RDX, $arrSlot);
        $asm->movImm(X64::R8, $meta);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_apply_fn');
        $asm->addImm(X64::RSP, 32);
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
    private function emitCallArgsSlots(array $args, array $regs, int $total, bool $positional, array $byRef = []): int
    {
        $asm = $this->asm;
        $regCount = count($regs);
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
        $tempBase = $this->tempTop;
        $fixups = [];
        $asm->subImm(X64::RSP, $area);
        $regBase = 32 + $extra * 8;
        // Evaluate in source order (the insertion order of $args), not
        // parameter-slot order: named arguments may arrive out of order.
        $written = [];
        foreach ($args as $i => $arg) {
            if (!is_int($i) || $i < 0 || $i >= $total) continue;
            if ($arg instanceof Node\Arg) {
                $isByRefArg = !empty($byRef[$i])
                    || (isset($byRef['variadic_from']) && $i >= $byRef['variadic_from']);
                if ($isByRefArg && $arg->value instanceof Expr\Variable && is_string($arg->value->name)) {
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
            $off = $i >= $regCount ? 32 + ($i - $regCount) * 8 : $regBase + $i * 8;
            $asm->movToRsp32($off, X64::RAX);
            $written[$i] = true;
        }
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
    private function emitByRefLvalueBind(Node $lv, array &$fixups): int
    {
        $asm = $this->asm;
        if ($lv instanceof Expr\PropertyFetch) {
            $boxSlot = $this->allocTemps(1)[0];
            $objSlot = $this->allocTemps(1)[0];
            $this->compileExpr($lv->var);
            $asm->movToBp($objSlot, X64::RAX);
            // Alias a synthetic variable onto the saved receiver slot so the
            // existing property fetch/store paths work without re-evaluating
            // the receiver expression.
            $refVar = '__aot_ref_' . ($this->anonCounter++);
            $this->scope->aliasSlot($refVar, $objSlot);
            $cls = $this->inferClass($lv->var);
            if ($cls !== null) $this->scope->setType($refVar, $cls);
            $synth = new Expr\PropertyFetch(new Expr\Variable($refVar), $lv->name);
            $this->compileExpr($synth);
            $this->emitMakeBoxFromRax($boxSlot);
            $fixups[] = ['kind' => 'lv', 'lv' => $synth, 'box' => $boxSlot];
            return $boxSlot;
        }
        if ($lv instanceof Expr\StaticPropertyFetch) {
            $boxSlot = $this->allocTemps(1)[0];
            $this->compileExpr($lv);
            $this->emitMakeBoxFromRax($boxSlot);
            $fixups[] = ['kind' => 'lv', 'lv' => $lv, 'box' => $boxSlot];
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
        $fixups[] = ['kind' => 'dim', 'base' => $baseSlot, 'key' => $keySlot, 'box' => $boxSlot, 'container' => $lv->var];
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
            $valSlot = $this->allocTemps(1)[0];
            if ($f['kind'] === 'dim') {
                // A missing dimension passed by reference must become a
                // reference bucket, not a plain value bucket. Keeping the
                // box itself in the array preserves aliases after the call
                // and makes subsequent writes through either name visible.
                $asm->movRFromBp(X64::RCX, $f['base']);
                $asm->movRFromBp(X64::RDX, $f['key']);
                $asm->movRFromBp(X64::R8, $f['box']);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_bind_ref');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp($f['base'], X64::RAX);
                // rt_array_bind_ref may detach a shared container. Persist
                // that returned pointer through the original parent lvalue;
                // updating only the temporary slot loses the new bucket.
                $this->emitLValueRawStore($f['container'], $f['base']);
            } else {
                $asm->movRFromBp(X64::R10, $f['box']);
                $asm->movRFromMem32(X64::R11, X64::R10, Value::REF_VALUE_OFFSET);
                $asm->movToBp($valSlot, X64::R11);
                $this->emitLValueRawStore($f['lv'], $valSlot);
            }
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
        $params = [new Node\Param(new Expr\Variable($argsName), null, null, false, true)];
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
                $this->scope->aliasSlot($cap, $tmp);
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
        ]);
        $this->compileClosureCreate($closure);
        if ($tmp !== null) $this->freeTemps(1);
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

    private function compileFuncCall(Expr\FuncCall $node): void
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
                    new Node\Name(ltrim($constFn, '\\')), $node->args));
                return;
            }
            $varCls = $this->inferClass($node->name);
            if ($varCls !== null && isset($this->classes[$varCls])
                && isset($this->classes[$varCls]['methods']['__invoke'])) {
                $slot = $this->allocTemps(1)[0];
                $this->compileExpr($node->name);
                $asm->movToBp($slot, X64::RAX);
                if (!$this->emitMethodCallOnSlot('__invoke', $node->args, $slot, $varCls)) {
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
            $asm->cmpImm(X64::RAX, Value::encodeInt(6));   // TYPE_CLOSURE per rt_type_of
            $asm->jne($degrade);

            if ($this->hasSpreadArgs($node->args)) {
                // Reuse the dynamic-apply runtime for unpacked closure arguments.
                // The closure object is also the receiver expected in RCX.
                $arrSlot = $this->buildArgsArray($node->args);
                $asm->movRFromBp(X64::R11, $slot);
                $asm->movRFromMem32(X64::RCX, X64::R11, Value::CLOSURE_CODE_OFFSET); // closure code pointer
                $asm->movRFromBp(X64::RDX, $arrSlot);
                $asm->movImm(X64::R8, 8 | (1 << 20)); // closure ABI: variadic sentinel
                $asm->movRFromBp(X64::R9, $slot); // closure receiver
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_apply_meth');
                $asm->addImm(X64::RSP, 32);
                $this->freeTemps(2);
                $asm->jmp($done);
            } else {
                $byRef = ($node->name instanceof Expr\Variable && is_string($node->name->name))
                    ? $this->scope->getCallableByRef($node->name->name)
                    : null;
                $frame = $this->emitCallArgs(
                    $node->args, [X64::RDX, X64::R8, X64::R9], 8, null, true, $byRef
                );
                $asm->movRFromBp(X64::R11, $slot);
                $asm->movRFromMem32(X64::R10, X64::R11, Value::CLOSURE_CODE_OFFSET); // codeptr
                $asm->movRR(X64::RCX, X64::R11);           // $this = closure obj
                $asm->callReg(X64::R10);
                $asm->addImm(X64::RSP, $frame);
                $this->freeTemps(1);
                $asm->jmp($done);
            }

            $asm->label($degrade);
            foreach ($node->args as $arg) {
                if ($arg instanceof Node\Arg) $this->compileExpr($arg->value);
            }
            $asm->movImm(X64::RAX, Value::NULL_);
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
        // php-parser's String_::parseEscapeSequences() uses one fixed
        // preg_replace_callback() pattern to decode PHP string escapes. The
        // AOT runtime has no PCRE engine, and a skipped call would leave the
        // node value NULL (making strlen() crash). Lower that exact pattern
        // to the byte-level stripcslashes() stdlib helper instead.
        if ($name === 'preg_replace_callback' && count($node->args) >= 3
            && $node->args[1]->value instanceof Expr\Closure
            && empty($node->args[1]->value->uses)
            && isset($this->functions['stripcslashes'])) {
            // The escape-decoding callback is the only preg_replace_callback()
            // in php-parser whose closure captures no outer variables. The
            // heredoc-indent callback in ParserAbstract has `use (...)`, so it
            // is left on the generic (skipped) path.
            $frame = $this->emitCallArgs(
                [$node->args[2]], [X64::RCX, X64::RDX, X64::R8, X64::R9], 1);
            $asm->call($this->functions['stripcslashes']);
            $asm->addImm(X64::RSP, $frame);
            return;
        }

        $internal = [
            '__aot_type_of'   => 'rt_type_of',
            '__aot_class_name' => '__aot_class_name',
            '__aot_class_parent' => '__aot_class_parent',
            '__aot_object_vars' => '__aot_object_vars',
            '__aot_ord'       => 'rt_ord',
            '__aot_byte'      => 'rt_byte',
            '__aot_chr'       => 'rt_chr',
            '__aot_str_slice' => 'rt_str_slice',
            '__aot_str_pos'   => 'rt_str_pos',
            '__aot_str_pos_off' => 'rt_str_pos_from',
            '__aot_file_read' => 'rt_file_read',
            '__aot_file_write'=> 'rt_file_write',
            '__aot_file_exists'=> 'rt_file_exists',
            '__aot_file_size' => 'rt_file_size',
            '__aot_cmdline'   => 'rt_cmdline',
            '__aot_cwd'       => 'rt_cwd',
            '__aot_realpath'  => 'rt_realpath',
            '__aot_array_has' => 'rt_array_has',
            '__aot_array_raw_at' => 'rt_array_raw_at',
            '__aot_array_pop' => 'rt_array_pop',
            '__aot_array_pop_fix' => 'rt_array_pop_fix',
            '__aot_array_last_key' => 'rt_array_last_key',
            '__aot_mem' => 'rt_mem_total',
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
        ];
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
                    $exists = isset($this->functions[$lowerSym]);
                    if (!$exists) {
                        $builtinFns = [
                            'strlen', 'count', 'function_exists', 'class_exists',
                            'interface_exists', 'trait_exists', 'enum_exists',
                            'define', 'defined', 'constant',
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

        // Symbol/class introspection helpers evaluated at compile time or via
        // runtime class-id helpers.
        if (in_array($name, ['get_class', 'get_parent_class', 'method_exists', 'property_exists', 'is_a', 'is_subclass_of'], true)) {
            if ($this->compileClassIntrospection($node, $name)) return;
        }
        if (($name === 'call_user_func' || $name === 'call_user_func_array') && !$spread) {
            if ($this->compileCallUserFunc($node, $name === 'call_user_func_array')) return;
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
            if ($spread) { $this->emitApplyFn($internal[$name], $node->args, 0, false); return; }
            $frame = $this->emitCallArgs($node->args, [X64::RCX, X64::RDX, X64::R8, X64::R9], null);
            $asm->call($internal[$name]);
            $asm->addImm(X64::RSP, $frame);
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
            if ($spread) { $this->emitApplyFn($name === 'strlen' ? 'rt_strlen' : 'rt_array_len', $node->args, 1, false); return; }
            $frame = $this->emitCallArgs($node->args, [X64::RCX, X64::RDX, X64::R8, X64::R9], null);
            $asm->call($name === 'strlen' ? 'rt_strlen' : 'rt_array_len');
            $asm->addImm(X64::RSP, $frame);
            return;
        }
        if (isset($this->functions[$name])) {
            if (!$spread) $this->validateKnownFunctionArgumentTypes($name, $node->args);
            $variadic = $this->functionVariadic[$name] ?? false;
            if ($spread) {
                $this->emitApplyFn($this->functions[$name], $node->args,
                    $this->functionParamCounts[$name] ?? 0, $variadic);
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
            return;
        }

        $this->unsupported($node);
        $asm->movImm(X64::RAX, Value::NULL_);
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
            if ($idx >= 128) {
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
        $asm->movToBp($arrSlot, X64::RAX);

        foreach ($node->items as $i => $item) {
            if ($item === null) continue;
            if (!empty($item->unpack)) {
                $this->compileExpr($item->value);
                $asm->movRR(X64::RDX, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_extend');
                $asm->addImm(X64::RSP, 32);
                continue;
            }
            if ($item->key !== null) {
                $this->compileExpr($item->key);
                $asm->movToBp($keySlot, X64::RAX);
            }
            // A by-reference array item must store the shared TYPE_REF box,
            // not the variable's current value. Otherwise later writes through
            // either alias are invisible to the array (and COW copies).
            if (!empty($item->byRef)) {
                if (!($item->value instanceof Expr\Variable) || !is_string($item->value->name)) {
                    throw new \RuntimeException('By-reference array items currently require a simple variable');
                }
                $refName = $item->value->name;
                $this->scope->setConstString($refName, null);
                $this->emitBoxVar($refName);
                $this->emitLoadVarRawIntoRax($refName);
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
                continue;
            }
            $asm->movRR(X64::R8, X64::RAX);
            $asm->movRFromBp(X64::RCX, $arrSlot);
            $asm->movRFromBp(X64::RDX, $keySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call(!empty($item->byRef) ? 'rt_array_bind_ref' : 'rt_array_set');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($arrSlot, X64::RAX);
        }
        $this->arrayBuildDepth--;
        $asm->movRFromBp(X64::RAX, $arrSlot);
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
                $this->emitStoreRaxRawToVar($target->name);
                $s->markBoxed($target->name);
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
                $asm->movRR(X64::R8, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->movRFromBp(X64::RDX, $keySlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_bind_ref');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp($arrSlot, X64::RAX);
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
                $this->emitStoreRaxRawToVar($target->name);
                $asm->label($refKeyDone);
                $s->markBoxed($target->name);
                // The destructured variable now aliases an array bucket;
                // detach its previous fact/alias state like a direct by-ref loop.
                $s->unlinkConstRefAlias($target->name);
                $s->setType($target->name, null);
                $s->setConstString($target->name, null);
                $s->setConstArray($target->name, null);
                $s->setConstInt($target->name, null);
                continue;
            }
            $asm->movRFromBp(X64::RCX, $arrSlot);
            $asm->movRFromBp(X64::RDX, $keySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_get');
            $asm->addImm(X64::RSP, 32);
            if ($target instanceof Expr\Variable && is_string($target->name)) {
                $this->emitStoreRaxToVar($target->name);
                $s->setType($target->name, null);
                $s->setConstString($target->name, null);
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
            $asm->movRFromBp(X64::RAX, $valSlot);
        }
        $this->freeTemps(3);
    }

    // ---------------------------------------------------------------------
    // Objects: new, properties, methods
    // ---------------------------------------------------------------------
    /** @var array<string,string[]> enum name => implicit interfaces (UnitEnum/BackedEnum) */
    private $enumInterfaces = [];
    /** @var array<string,array<string,string>> enum name => case name => global data label */
    private $enumCaseGlobals = [];

    private function compileNew(Expr\New_ $node): void
    {
        $asm = $this->asm;
        if (!($node->class instanceof Node\Name)) {
            $cs = $this->constStringOf($node->class);
            if ($cs === null || $cs === '') {
                $this->unsupported($node);
                $asm->movImm(X64::RAX, Value::NULL_);
                return;
            }
            $node = new Expr\New_(new Node\Name(ltrim($cs, '\\')), $node->args);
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
        $this->currentClass = $oldClassCtx;
        $this->currentFunctionName = $oldFnCtx;
        $this->currentMethodName = $oldMethodCtx;
        $this->currentTraitName = $oldTraitCtx;

        // Constructor: $this in RCX, user args in RDX,R8,R9.
        if (isset($info['methods']['__construct'])) {
            $ctor = $info['methods']['__construct'];
            $ctorVariadic = !empty($ctor['variadic']);
            if ($this->hasSpreadArgs($node->args)) {
                $arrSlot = $this->buildArgsArray($node->args);
                $metaVal = count($ctor['params']) | ($ctorVariadic ? (1 << 20) : 0);
                $asm->leaRip(X64::RCX, $ctor['label']);
                $asm->movRFromBp(X64::RDX, $arrSlot);
                $asm->movImm(X64::R8, $metaVal);
                $asm->movRFromBp(X64::R9, $objSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_apply_meth');
                $asm->addImm(X64::RSP, 32);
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
                    $arrSlot = $this->buildArgsArray($node->args);
                    $targetSlot = $this->allocTemps(1)[0];
                    $asm->movRFromBp(X64::R10, $objSlot);
                    $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
                    $asm->movImm(X64::R10, $this->methodSlots['__construct']);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movToBp($targetSlot, X64::RAX);
                    $meta = count($ctorParams) | ($variadic ? (1 << 20) : 0);
                    $this->emitApplyMeth($targetSlot, $arrSlot, $objSlot, $meta);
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
                    $arrSlot = $this->buildArgsArray($node->args);
                    $targetSlot = $this->allocTemps(1)[0];
                    $asm->movRFromBp(X64::RAX, $clsSlot);
                    $asm->movImm(X64::R10, $this->methodSlots['__construct']);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movToBp($targetSlot, X64::RAX);
                    $meta = count($ctorParams) | ($variadic ? (1 << 20) : 0);
                    $this->emitApplyMeth($targetSlot, $arrSlot, $objSlot, $meta);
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

    private function compileStaticPropertyFetch(Expr\StaticPropertyFetch $node): void
    {
        $asm = $this->asm;
        $label = $this->staticPropLabel($node);
        if ($label === null) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $asm->leaRip(X64::R10, $label);
        $asm->movRFromMem0(X64::RAX, X64::R10);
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

    private function compileStaticPropertyAssign(Expr\StaticPropertyFetch $target, ?Node $valueExpr, ?int $valueSlot = null, bool $share = true): void
    {
        $asm = $this->asm;
        $label = $this->staticPropLabel($target);
        $this->validateKnownStaticPropertyClassAssignment($target, $valueExpr);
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
        if ($share) {
            $asm->subImm(X64::RSP, 48);
            $asm->movToRsp32(32, X64::RAX);
            $asm->leaRip(X64::R10, $label);
            $asm->movRFromMem0(X64::RCX, X64::R10);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $asm->movRFromRsp32(X64::RAX, 32);
            $asm->addImm(X64::RSP, 48);
        }
        // The static property cell becomes an owner of an array/string value
        // unless the value already belongs to this write (ownership transfer).
        if ($share) $this->emitShareRax();
        $asm->leaRip(X64::R10, $label);
        $asm->movMem0FromR(X64::R10, X64::RAX);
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
            // Dynamic property name ($obj->$expr): compile the name to a
            // tagged string and use the same runtime by-name dispatcher.
            $tmp = $this->allocTemps(2);
            $this->compileExpr($node->var);
            $asm->movToBp($tmp[0], X64::RAX);
            $this->compileExpr($node->name);
            $this->convertRaxToString($this->inferClass($node->name));
            $asm->movToBp($tmp[1], X64::RAX);
            $asm->movRFromBp(X64::RCX, $tmp[0]);
            $asm->movRFromBp(X64::RDX, $tmp[1]);
            $asm->subImm(X64::RSP, 32);
            $asm->call('__aot_prop_get_dyn');
            $asm->addImm(X64::RSP, 32);
            $this->freeTemps(2);
            return;
        }
        $info = $this->classes[$cls];
        if (isset($info['propIndex'][$propName])) {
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
            $asm->movRFromMem32(X64::RAX, X64::RAX, $off);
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

    private function compilePropertyAssign(Expr\PropertyFetch $target, ?Node $valueExpr, ?int $valueSlot = null, bool $share = true): void
    {
        $asm = $this->asm;
        $propName = $target->name instanceof Node\Identifier
            ? $target->name->toString()
            : $this->constStringOf($target->name);
        $cls = $this->inferClass($target->var);
        if ($propName !== null && $cls !== null && isset($this->classes[$cls])) {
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
        // The property slot becomes an owner of an array/string value unless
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
                if ($share) {
                    $this->emitShareSlot($valSlot);
                    // emitShareSlot may clobber volatile registers. Reload the
                    // receiver before writing the first initialized value.
                    $asm->movRFromBp(X64::R10, $objSlot);
                }
                $asm->movRFromBp(X64::R11, $valSlot);
                $asm->movMem32FromR(X64::R10, $off, X64::R11);
                $asm->jmp($done);
                $asm->label($err);
                $this->emitThrowMessage("Cannot modify readonly property {$cls}::\${$propName}");
                $asm->label($done);
            } else {
                if ($share) {
                    $asm->movRFromBp(X64::R10, $objSlot);
                    $asm->movRFromMem32(X64::RCX, X64::R10, $off);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_release');
                    $asm->addImm(X64::RSP, 32);
                }
                $asm->movRFromBp(X64::R10, $objSlot);
                $asm->movRFromBp(X64::R11, $valSlot);
                $asm->movMem32FromR(X64::R10, $off, X64::R11);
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

    private function compileMethodCall(Expr\MethodCall $node): void
    {
        $asm = $this->asm;
        if ($this->isFirstClassCallable($node->args)) {
            $this->compileFirstClassCallable($node);
            return;
        }
        if (!($node->name instanceof Node\Identifier)) {
            $dynName = $this->constStringOf($node->name);
            if ($dynName === null || $dynName === '') {
                $this->unsupported($node);
                $asm->movImm(X64::RAX, Value::NULL_);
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
            $this->freeTemps(1);           // args array temp
            $this->freeTemps(2);
            return;
        }
        if (!isset($this->methodSlots[$mname])) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $slot = $this->allocTemps(1)[0];
        $this->compileExpr($node->var);            // RAX = object ptr
        $asm->movToBp($slot, X64::RAX);
        if (!$this->emitMethodCallOnSlot($mname, $node->args, $slot, $cls)) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
        }
        $this->freeTemps(1);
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
    private function emitMethodCallOnSlot(string $mname, array $args, int $objSlot, ?string $cls): bool
    {
        $asm = $this->asm;
        $mname = strtolower($mname);
        if (!isset($this->methodSlots[$mname])) return false;
        $meta = null;
        if ($cls !== null && isset($this->classes[$cls]['methods'][$mname])) {
            $meta = $this->classes[$cls]['methods'][$mname];
        }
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
            if ($cls !== null) $byRef = $this->paramByRefFlags($meta['params']);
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
            $arrSlot = $this->buildArgsArray($args);
            $meta = $targetParams | ($variadic ? (1 << 20) : 0);
            $this->emitApplyMeth($targetSlot, $arrSlot, $objSlot, $meta);
            $this->freeTemps(2);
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

    private function compileStaticCall(Expr\StaticCall $node): void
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
                    return;
                }
                $clsExpr = new Node\Name(ltrim($cs, '\\'));
            }
            if (!($nameExpr instanceof Node\Identifier)) {
                $ns = $this->constStringOf($nameExpr);
                if ($ns === null || $ns === '') {
                    $this->unsupported($node);
                    $asm->movImm(X64::RAX, Value::NULL_);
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
            if ($this->emitMethodCallOnSlot($mname, $node->args, $thisSlot, $this->currentClass)) {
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
                $this->freeTemps(1);
                $this->freeTemps(1);
                return;
            }
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $meta = $this->classes[$cls]['methods'][$mname];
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
            // Late static binding: only methods whose body contains `new static`
            // consume the LSB class. Writing it here for every static call would
            // be clobbered by unrelated calls (e.g. self::init()).
            if (isset($this->methodsNeedingLsb[$meta['label']])) {
                $lsbId = $this->classes[$cls]['classId'] ?? Value::encodeInt(0);
                $asm->leaRip(X64::R10, '__aot_lsb_class');
                $asm->movImm(X64::RAX, $lsbId);
                $asm->movMem0FromR(X64::R10, X64::RAX);
            }
            if ($spread) {
                $this->emitApplyFn($meta['label'], $node->args, count($meta['params']), $variadic);
                return;
            }
            // Static method: no $this, args in RCX,RDX,R8,R9.
            $frame = $this->emitCallArgs($node->args, [X64::RCX, X64::RDX, X64::R8, X64::R9],
                count($meta['params']), $paramNames, $variadic, $byRef);
            $fix = $this->pendingRefFixups;
            $fixBase = $this->pendingRefTempBase;
            $asm->call($meta['label']);
            $asm->addImm(X64::RSP, $frame);
            if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
            return;
        }
        // Instance method invoked via parent::/self:: — pass the current $this.
        if ($this->currentClass === null || !$this->scope->has('this')) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $slot = $this->allocTemps(1)[0];
        $asm->movRFromBp(X64::RAX, $this->scope->slot('this'));
        $asm->movToBp($slot, X64::RAX);
        if ($spread) {
            $arrSlot = $this->buildArgsArray($node->args);
            $metaVal = count($meta['params']) | ($variadic ? (1 << 20) : 0);
            $asm->leaRip(X64::RCX, $meta['label']);
            $asm->movRFromBp(X64::RDX, $arrSlot);
            $asm->movImm(X64::R8, $metaVal);
            $asm->movRFromBp(X64::R9, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_apply_meth');
            $asm->addImm(X64::RSP, 32);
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
        $regs = [X64::RDX, X64::R8, X64::R9];
        foreach ($argSlots as $i => $slot) {
            if ($i < 3) $asm->movRFromBp($regs[$i], $slot);
        }
        $asm->subImm(X64::RSP, 32);
        $asm->callReg(X64::R11);
        $asm->addImm(X64::RSP, 32);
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
            if ($rawClass === 'static' && $this->scope->has('this')) {
                $this->compileExpr(new Expr\Variable('this'));
                $asm->movRR(X64::RCX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('__aot_class_name');
                $asm->addImm(X64::RSP, 32);
                return;
            }
            $this->emitLiteralString($cls);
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
            $asm->movRFromMem32(X64::RDX, X64::R10, 24);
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

        // Write code pointer in the closure payload.
        $asm->leaRip(X64::R11, $label);
        $asm->movRFromBp(X64::R10, $this->scope->scratch(1));
        $asm->movMem32FromR(X64::R10, Value::CLOSURE_CODE_OFFSET, X64::R11);

        // Copy captured values into the closure capture area. By-reference captures share
        // a box with the enclosing scope: box the outer variable, then copy
        // the box pointer itself (not the dereferenced value).
        foreach ($captures as $i => $capName) {
            if (isset($byRefSet[$capName])) {
                $this->emitBoxVar($capName);
                $this->emitLoadVarRawIntoRax($capName);
            } else {
                $this->emitLoadVarIntoRax($capName);
                // The closure object owns its captured values: share arrays.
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
            $sourceFound = $this->scope->label('assign_ref_var_source_found');
            $sourceReady = $this->scope->label('assign_ref_var_source_ready');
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
            $asm->jmp($sourceReady);
            $asm->label($sourceFound);
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, $sourceBase);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_ref_at');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($boxSlot, X64::RAX);
            $asm->label($sourceReady);
            $this->emitLValueRawStore($node->expr->var, $sourceBase);
            $asm->movRFromBp(X64::RAX, $boxSlot);
            if ($this->scope->getGlobalAlias($target) !== null) {
                $this->emitStoreRaxRawToVar($target);
            } else {
                $asm->movToBp($this->scope->slot($target), X64::RAX);
            }
            $this->scope->markBoxed($target);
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
        if (!($node->var instanceof Expr\Variable) || !is_string($node->var->name)
            || !($node->expr instanceof Expr\Variable) || !is_string($node->expr->name)) {
            $this->unsupported($node);
            return;
        }
        $target = $node->var->name;
        $source = $node->expr->name;
        // Rebinding the target detaches it from its previous alias group;
        // the source group remains intact and the new pair then shares facts.
        if ($target !== $source) {
            $this->scope->unlinkConstRefAlias($target);
        }
        $this->scope->linkConstRefAliases($target, $source);
        $this->scope->setConstString($target, $this->scope->getConstString($source));
        $this->scope->setConstArray($target, $this->scope->getConstArray($source));
        $this->scope->setConstInt($target, $this->scope->getConstInt($source));
        if ($target === $source) {
            $this->emitBoxVar($target);
            return;
        }
        $this->emitBoxVar($source);
        $this->emitLoadVarRawIntoRax($source);          // box pointer (untagged)
        if ($this->scope->getGlobalAlias($target) !== null) {
            $this->emitStoreRaxRawToVar($target);
        } else {
            $asm->movToBp($this->scope->slot($target), X64::RAX);
        }
        $this->scope->markBoxed($target);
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
    private function compileCallUserFunc(Expr\FuncCall $node, bool $arrayArgs): bool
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
            $this->compileFuncCall(new Expr\FuncCall(new Node\Name($fn), $callArgs));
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
                    new Node\Identifier($mname), $callArgs));
                return true;
            }
            $this->compileMethodCall(new Expr\MethodCall($receiver, new Node\Identifier($mname), $callArgs));
            return true;
        }
        $invokeCls = $this->inferClass($cb);
        $isCallableExpr = $cb instanceof Expr\Closure || $cb instanceof Expr\ArrowFunction
            || $this->isFirstClassCallableExpr($cb)
            || ($cb instanceof Expr\Variable && is_string($cb->name) && $this->scope->isClosureVar($cb->name))
            || ($invokeCls !== null && isset($this->classes[$invokeCls]['methods']['__invoke']));
        if ($isCallableExpr) {
            $this->compileFuncCall(new Expr\FuncCall($cb, $callArgs));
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
    private function emitUnwind(int $targetDepth, bool $preserveRax = false): void
    {
        $asm = $this->asm;
        $savedDepth = $this->tryDepth;
        $needsFinally = false;
        for ($d = $savedDepth; $d > $targetDepth; $d--) {
            if (isset($this->finallyByDepth[$d])) { $needsFinally = true; break; }
        }
        $valueSlot = null;
        if ($preserveRax && $needsFinally) {
            $valueSlot = $this->scope->scratch(3);
            $asm->movToBp($valueSlot, X64::RAX);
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
        if ($valueSlot !== null) $asm->movRFromBp(X64::RAX, $valueSlot);
        $this->tryDepth = $savedDepth;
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

        $depthIndex = min($outerDepth, 4);
        $excSlot = $s->scratch(20 + $depthIndex * 2);
        $savedExcSlot = $s->scratch(21 + $depthIndex * 2);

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
            // Exception value was saved globally by rt_throw.
            $asm->leaRip(X64::R10, '__aot_exc');
            $asm->movRFromMem0(X64::RAX, X64::R10);
            $asm->movToBp($excSlot, X64::RAX);

            $catches = [];
            foreach ($node->catches as $catch) {
                $catches[] = [$catch, $s->label('catch_body')];
            }
            // Type dispatch.
            foreach ($catches as [$catch, $bodyLabel]) {
                $this->compileCatchCheck($catch, $bodyLabel, $excSlot);
            }
            // No catch matched.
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
                if ($catch->var instanceof Expr\Variable && is_string($catch->var->name)) {
                    $s->declare($catch->var->name);
                    $asm->movRFromBp(X64::RAX, $excSlot);
                    $this->emitStoreRaxToVar($catch->var->name);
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
                    // Exceptions inside catch still need to run finally.
                    $asm->leaRip(X64::RCX, $finallyExc);
                    $asm->zero(X64::RDX); // ordinary exception continuation only
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_try_push');
                    $asm->addImm(X64::RSP, 32);
                    $this->tryDepth = $outerDepth + 1;
                    $this->finallyByDepth[$outerDepth + 1] = $node->finally->stmts;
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
            $asm->leaRip(X64::R10, '__aot_exc');
            $asm->movRFromMem0(X64::RAX, X64::R10);
            $asm->movToBp($savedExcSlot, X64::RAX);
            $this->compileStatements($node->finally->stmts);
            $asm->movRFromBp(X64::RCX, $savedExcSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_throw');
            $asm->addImm(X64::RSP, 32);
        }
        $asm->label($end);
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
    private function injectBuiltinExceptions(array $ast): array
    {
        $existing = [];
        foreach ($ast as $n) {
            if ($n instanceof Stmt\ClassLike) $existing[$n->name->toString()] = true;
        }
        $src = '<?php'
            . ' interface Throwable { public function getMessage(); public function getCode(); }'
            . ' class Exception implements Throwable {'
            . '   public $message; public $code;'
            . '   function __construct($message) { $this->message = $message; }'
            . '   function getMessage() { return $this->message; }'
            . '   function getCode() { return $this->code; }'
            . ' }'
            . ' class RuntimeException extends Exception {}'
            . ' class LogicException extends Exception {}'
            . ' class InvalidArgumentException extends LogicException {}'
            . ' class Error implements Throwable {'
            . '   public $message; public $code;'
            . '   function __construct($message) { $this->message = $message; }'
            . '   function getMessage() { return $this->message; }'
            . '   function getCode() { return 0; }'
            . ' }'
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
            . '   public function rewind(): void { __aot_gen_rewind($this); }'
            . '   public function valid(): bool { return __aot_gen_valid($this); }'
            . '   public function current(): mixed { return __aot_gen_current($this); }'
            . '   public function key(): mixed { return __aot_gen_key($this); }'
            . '   public function next(): void { __aot_gen_next($this); }'
            . '   public function send($value) { return __aot_gen_send($this, $value); }'
            . '   public function throw($exception) { return __aot_gen_throw($this, $exception); }'
            . '   public function getReturn() { return __aot_gen_getreturn($this); }'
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
        $parser = (new \PhpParser\ParserFactory())->createForNewestSupportedVersion();
        try {
            $extra = $parser->parse($src) ?? [];
        } catch (\PhpParser\Error $e) {
            $extra = [];
        }
        $prepend = [];
        foreach ($extra as $n) {
            if ($n instanceof Stmt\ClassLike && !isset($existing[$n->name->toString()])) {
                $prepend[] = $n;
            }
        }
        return array_merge($prepend, $ast);
    }

    /**
     * Collect variable names referenced by `global $x;` anywhere in the
     * program (functions, methods, closures) and assign each a writable data
     * slot shared between top-level code and routines.
     */
    private function collectGlobalVars(array $ast): void
    {
        $stack = [];
        foreach ($ast as $sn) $stack[] = $sn;
        while (!empty($stack)) {
            $n = array_pop($stack);
            if (!($n instanceof Node)) continue;
            if ($n instanceof Stmt\Global_) {
                foreach ($n->vars as $v) {
                    if ($v instanceof Expr\Variable && is_string($v->name)) {
                        $name = $v->name;
                        if (!isset($this->globalVars[$name])) {
                            $label = '__aot_global_' . ($this->anonCounter++);
                            $this->globalVars[$name] = $label;
                            $this->data->add(str_repeat("\0", 8), $label);
                        }
                    }
                }
            }
            foreach ($this->subNodeNames($n) as $sub) {
                $vv = $n->$sub;
                if ($vv instanceof Node) $stack[] = $vv;
                elseif (is_array($vv)) {
                    foreach ($vv as $item) if ($item instanceof Node) $stack[] = $item;
                }
            }
        }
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
        if ($real === false) $real = $resolved;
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
        if ($embeddedStdlib !== null) {
            // Included files may wrap declarations in Stmt\Namespace_ nodes;
            // walk the complete AST rather than inspecting only top-level
            // statements, otherwise Stdlib::SOURCE remains the placeholder.
            $restoreStack = $ast ?? [];
            while (!empty($restoreStack)) {
                $candidate = array_pop($restoreStack);
                if (!($candidate instanceof Node)) continue;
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
        if ($real === false) $real = $path;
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
                && ($expr->args[1]->value instanceof Scalar\LNumber
                    || $expr->args[1]->value instanceof Scalar\Int_)) {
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
                if ($real === false) $real = $resolved;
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
            } elseif ($n instanceof Expr\MethodCall || $n instanceof Expr\NullsafeMethodCall
                || $n instanceof Expr\StaticCall) {
                if ($n->name instanceof Node\Identifier) {
                    $m = strtolower($n->name->toString());
                    // The same method name can occur at many call sites. Its
                    // conservative by-reference signature is the union across
                    // all known classes, so compute it once per compilation.
                    if (!isset($this->methodByRefCache[$m])) {
                        $any = [];
                        foreach ($this->classes as $info) {
                            if (isset($info['methods'][$m])) {
                                $fl = $this->paramByRefFlags($info['methods'][$m]['params']);
                                foreach ($fl as $idx => $b) if ($b) $any[$idx] = true;
                            }
                        }
                        $this->methodByRefCache[$m] = $any;
                    }
                    $any = $this->methodByRefCache[$m];
                    if (!empty($any)) {
                        foreach ($n->args as $i => $arg) {
                            if ($arg instanceof Node\Arg && !empty($any[$i])
                                && $arg->value instanceof Expr\Variable && is_string($arg->value->name)) {
                                $names[$arg->value->name] = true;
                            }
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
            if (!$scope->isBoxed($name)) $this->emitBoxVar($name);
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
 . $pname . ' is not allowed';
                    $msg = $this->data->addCString($message, '__aot_ps_indirect_' . $id . '_' . $pi);
                    $asm->leaRip(X64::RCX, $msg);
                    $asm->movImm(X64::RDX, strlen($message));
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_new_string');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movRR(X64::RCX, X64::RAX);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_throw');
                    $asm->addImm(X64::RSP, 32);
                    $asm->label($rawAllowed);
                }
                $sameValue = '__aot_ps_same_' . $id . '_' . $pi;
                $releaseOld = '__aot_ps_release_' . $id . '_' . $pi;
                $asm->movRFromBp(X64::R10, -8);       // object
                $asm->movRFromMem32(X64::RCX, X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8);
                $asm->movRFromBp(X64::R11, -24);     // replacement value
                $asm->cmpRR(X64::RCX, X64::R11);
                $asm->jne($releaseOld);
                // A regular assignment shared its borrowed RHS before this
                // call, so even an identical pointer must drop the old owner.
                // A raw COW write transfers ownership and must keep it.
                $asm->movRFromBp(X64::R10, -32);
                $asm->testRR(X64::R10, X64::R10);
                $asm->je($sameValue);
                $asm->label($releaseOld);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_release');
                $asm->addImm(X64::RSP, 32);
                $asm->label($sameValue);
                $asm->movRFromBp(X64::R10, -8);
                $asm->movRFromBp(X64::R11, -24);
                $asm->movMem32FromR(X64::R10, Value::OBJECT_PROPERTIES_OFFSET + $slot * 8, X64::R11);
                $asm->jmp('__aot_ps_done');
                $asm->label('__aot_ps_try_' . $id . '_' . ($pi + 1));
                $pi++;
            }
            $asm->jmp('__aot_ps_done');
        }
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
                $this->functions[$lower] = 'uf_' . $node->name->toString();
                $this->functionParamCounts[$lower] = count($node->params);
                $this->functionParams[$lower] = $this->paramNames($node->params);
                $this->functionVariadic[$lower] = $this->hasVariadic($node->params);
                $this->functionParamByRef[$lower] = $this->paramByRefFlags($node->params);
                $this->functionParamTypes[$lower] = $this->paramTypes($node->params);
                $this->functionGenerators[$lower] = $this->containsYield($node->stmts);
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

    /** Box by-reference parameters after defaults so writes go through the box. */
    private function boxByRefParams(array $params, Scope $scope): void
    {
        $asm = $this->asm;
        foreach ($params as $param) {
            if (empty($param->byRef) || !empty($param->variadic)) continue;
            if (!($param->var instanceof Expr\Variable) || !is_string($param->var->name)) continue;
            $name = $param->var->name;
            $slot = $scope->slot($name);
            $asm->movRFromBp(X64::RCX, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_box_arg');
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
                            'label'   => $label,
                            'default' => $item->default,
                            'owner'   => $name,
                        ];
                        if (!array_key_exists($label, $this->staticPropDefaults)) {
                            $this->staticPropDefaults[$label] = $item->default;
                            $this->data->add(str_repeat("\0", 8), $label);
                        }
                        if ($ptype !== null) $staticPropTypes[$pname] = $ptype;
                        continue;
                    }
                    if (!in_array($pname, $props, true)) $props[] = $pname;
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
                    'generator'  => $this->containsYield($member->stmts ?? []),
                ];
            } elseif ($member instanceof Stmt\ClassConst) {
                foreach ($member->consts as $c) {
                    $consts[$c->name->toString()] = $c->value;
                }
            }
        }

        $this->rawClasses[$name] = [
            'parent'       => $parent,
            'abstract'     => $isAbstract,
            'final'        => ($node->flags & Stmt\Class_::MODIFIER_FINAL) !== 0,
            'implements'   => $implements,
            'props'        => $props,
            'propDefaults' => $propDefaults,
            'propTypes'    => $propTypes,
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
        if ($expr instanceof Scalar\LNumber || $expr instanceof Scalar\Int_) {
            return ['type' => 'int', 'value' => $expr->value];
        }
        if ($expr instanceof Scalar\String_) {
            return ['type' => 'string', 'value' => $expr->value];
        }
        if ($expr instanceof Expr\UnaryMinus
            && ($expr->expr instanceof Scalar\LNumber || $expr->expr instanceof Scalar\Int_)) {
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
                    'propTypes' => [], 'readonlyProps' => [], 'hooks' => [],
                    'staticProps' => [], 'staticPropTypes' => [],
                    'methods' => [], 'consts' => [],
                    'abstract' => false, 'interfaces' => [], 'enum' => false];
        }
        $seen[] = $name;
        $raw = $this->rawClasses[$name];

        $props = [];
        $propDefaults = [];
        $propTypes = [];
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
        } else {
            $asm->subImm(X64::RSP, 40);
        }
        if (!empty($this->enumCaseGlobals)) $asm->call('__aot_enum_init');
        if (!empty($this->staticPropDefaults) || !empty($this->globalConstDefaults)
            || !empty($this->staticLocalDefaults) || !empty($this->globalVars)) $asm->call('__aot_static_init');
        $asm->call('module_main');
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->call('rt_exit_code');
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->call('rt_os_exit');
        $asm->ret();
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
        bool $isGenerator = false
    ): void {
        $asm = $this->asm;
        $scope = new Scope($prefix);
        $oldScope = $this->scope;
        $this->scope = $scope;
        $oldGenBody = $this->inGeneratorBody;
        $this->inGeneratorBody = $isGenerator;

        foreach ($params as $param) {
            $scope->declare($param->var->name);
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

        $retLabel = $scope->label('epilogue');
        $fallLabel = $scope->label('fallthrough');
        $oldReturn = $this->currentReturnLabel;
        $this->currentReturnLabel = $retLabel;
        $oldTryDepth = $this->tryDepth;
        $this->tryDepth = 0;
        $scanNodes = $stmts ?? [];
        foreach ($params as $param) {
            if ($param->default !== null) $scanNodes[] = $param->default;
        }
        $this->predeclareVariables($scanNodes, $scope);

        $oldGoto = $this->gotoLabels;
        $this->gotoLabels = [];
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

        if ($thisSlot !== null) {
            $asm->movToBp($scope->slot($thisSlot), X64::RCX);
        }
        $this->emitParamBinding($params, $scope, $argRegs);
        if ($isGenerator) {
            // Parameter slots now own their bound values; release the
            // generator wrapper's temporary argument snapshots.
            $asm->movRR(X64::RCX, X64::R13);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_gen_release_args');
            $asm->addImm(X64::RSP, 32);
        }
        $this->applyParamDefaults($params, $scope);
        $this->boxByRefParams($params, $scope);
        $this->preboxByRefVars($stmts ?? [], $scope);

        $this->compileStatements($stmts);

        $asm->jmp($fallLabel);
        $asm->label($fallLabel);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label($retLabel);
        // Drop this frame's refcounts on arrays/strings held by its locals.
        $relSlots = $scope->releaseSlots();
        if (!empty($relSlots)) {
            $asm->subImm(X64::RSP, 48);
            $asm->movToRsp32(32, X64::RAX);
            foreach ($relSlots as $relEntry) {
                if ($relEntry[1]) continue;   // boxed: box contents owned elsewhere
                $relSlot = $relEntry[0];
                $asm->movRFromBp(X64::RCX, $relSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_release');
                $asm->addImm(X64::RSP, 32);
            }
            $asm->movRFromRsp32(X64::RAX, 32);
            $asm->addImm(X64::RSP, 48);
        }
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $this->currentReturnLabel = $oldReturn;
        $this->tryDepth = $oldTryDepth;
        $this->gotoLabels = $oldGoto;
        $this->scope = $oldScope;
        $this->inGeneratorBody = $oldGenBody;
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
            if ($i < $argRegCount) {
                $asm->movToBp($slot, $argRegs[$i]);
            } else {
                // Beyond-register args live after the 32-byte shadow space.
                $asm->movRFromBp(X64::R10, 48 + ($i - $argRegCount) * 8);
                $asm->movToBp($slot, X64::R10);
            }
            // The callee's parameter slot is a new owner of an array argument.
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
        // the stack scan below is skipped.
        $done = $scope->label('vararg_done');
        for ($i = $varIdx; $i < $argRegCount; $i++) {
            $saved = $scope->scratch(110 + ($i - $varIdx));
            $asm->movRFromBp(X64::RAX, $saved);
            $asm->cmpImm(X64::RAX, Value::UNDEF_);
            $asm->je($done);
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
                'uf_' . $fn->name->toString()
            );
            $this->emitRoutine($bodyLabel, 'uf_' . $fn->name->toString(), $fn->params,
                $fn->stmts, [X64::RCX, X64::RDX, X64::R8, X64::R9],
                null, null, true);
        } else {
            $this->emitRoutine($label, 'uf_' . $fn->name->toString(), $fn->params,
                $fn->stmts, [X64::RCX, X64::RDX, X64::R8, X64::R9]);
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
        string $prefix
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

        // Raw zero fields.
        $zeroProps = [
            GeneratorRuntime::OFF_STATE, GeneratorRuntime::OFF_RSP,
            GeneratorRuntime::OFF_CRSP, GeneratorRuntime::OFF_STACK,
            GeneratorRuntime::OFF_SARGS, GeneratorRuntime::OFF_SARGN,
            GeneratorRuntime::OFF_AUTOKEY, GeneratorRuntime::OFF_ACTION,
            GeneratorRuntime::OFF_HEAD, GeneratorRuntime::OFF_CHEAD,
            GeneratorRuntime::OFF_PRIMED, GeneratorRuntime::OFF_ADV,
            GeneratorRuntime::OFF_BARRIER, GeneratorRuntime::OFF_BUSY,
        ];
        $asm->movRFromBp(X64::R10, $obj);
        $asm->zero(X64::R11);
        foreach ($zeroProps as $off) {
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
        }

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

        // Private stack.
        $asm->movImm(X64::RCX, GeneratorRuntime::STACK_SIZE);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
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
                $static ? 4 : 3, 'cm_' . $className . '_' . $methodName
            );
            $label = $bodyLabel;
        }
        if (!empty($meta['static'])) {
            // Static method: no $this; user args start at RCX.
            $this->emitRoutine($label, 'cm_' . $className . '_' . $methodName,
                $meta['params'], $meta['stmts'] ?? [],
                [X64::RCX, X64::RDX, X64::R8, X64::R9], null, null, $isGen);
        } else {
            // $this occupies RCX; user args start at RDX.
            $this->emitRoutine($label, 'cm_' . $className . '_' . $methodName,
                $meta['params'], $meta['stmts'] ?? [],
                [X64::RDX, X64::R8, X64::R9], 'this', $className, $isGen);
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

    /** Release the previous value of variable storage (before overwriting). */
    private function emitReleaseVarOld(string $name): void
    {
        $asm = $this->asm;
        if ($this->scope->isBoxed($name)) {
            $skip = $this->scope->label('rel_box_skip');
            if (($label = $this->scope->getGlobalAlias($name)) !== null) {
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromMem0(X64::R10, X64::R10);
            } else {
                $asm->movRFromBp(X64::R10, $this->scope->slot($name));
            }
            $asm->testRR(X64::R10, X64::R10);
            $asm->je($skip);
            $asm->movRFromMem32(X64::RCX, X64::R10, Value::REF_VALUE_OFFSET);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $asm->label($skip);
            return;
        }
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

    private function emitStoreRaxToVar(string $name): void
    {
        $asm = $this->asm;
        // Save the incoming value, drop the old owner's ref, then share.
        $asm->subImm(X64::RSP, 48);
        $asm->movToRsp32(32, X64::RAX);
        $this->emitReleaseVarOld($name);
        $asm->movRFromRsp32(X64::RAX, 32);
        $asm->addImm(X64::RSP, 48);
        // Variable storage becomes a counted owner of an array value.
        $this->emitShareRax();
        if ($this->scope->isBoxed($name)) {
            if (($label = $this->scope->getGlobalAlias($name)) !== null) {
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromMem0(X64::R10, X64::R10);
            } else {
                $asm->movRFromBp(X64::R10, $this->scope->slot($name));
            }
            $asm->movMem32FromR(X64::R10, Value::REF_VALUE_OFFSET, X64::RAX);
            return;
        }
        $this->emitStoreRaxRawToVar($name);
    }

    /** RAX = rt_share(RAX): bump the array refcount if RAX holds an array. */
    private function emitShareRax(): void
    {
        $asm = $this->asm;
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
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

    /** slot value = rt_share(slot value): register one more array owner. */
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
     * without bumping array refcounts. Used to write a copy-on-write result
     * (or already-owned value) back after an in-place array mutation.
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
                $asm->movRFromBp(X64::R11, $valSlot);
                $asm->movMem0FromR(X64::R10, X64::R11);
                return;
            }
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
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromMem0(X64::RCX, X64::R10);
                $asm->movRFromBp(X64::R11, $valSlot);
                $sameValue = $this->scope->label('static_prop_raw_same');
                $asm->cmpRR(X64::RCX, X64::R11);
                $asm->je($sameValue);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_release');
                $asm->addImm(X64::RSP, 32);
                $asm->label($sameValue);
                $asm->leaRip(X64::R10, $label);
                $asm->movRFromBp(X64::R11, $valSlot);
                $asm->movMem0FromR(X64::R10, X64::R11);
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
            $off = Value::OBJECT_PROPERTIES_OFFSET + $info['propIndex'][$propName] * 8;
            $hookSet = $info['hooks'][$propName]['set'] ?? null;
            if ($hookSet !== null && $this->hookBackingProp !== $propName) {
                $this->emitCallOnObjSlots($hookSet, $objSlot, [$valSlot]);
                $this->freeTemps(2);
                return;
            }
            // A detached COW value replaces the property's previous owner.
            // Release the old slot only when the pointer actually changes:
            // rt_array_cow returns the same pointer for an already-unique array.
            $sameValue = $this->scope->label('prop_raw_store_same');
            $asm->movRFromBp(X64::R10, $objSlot);
            $asm->movRFromMem32(X64::RCX, X64::R10, $off);
            $asm->movRFromBp(X64::R11, $valSlot);
            $asm->cmpRR(X64::RCX, X64::R11);
            $asm->je($sameValue);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $asm->label($sameValue);
            $asm->movRFromBp(X64::R10, $objSlot);
            $asm->movRFromBp(X64::R11, $valSlot);
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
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
     * No-op when already boxed. The box is a single 8-byte cell allocated
     * from the runtime heap; references alias the cell, not the value.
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
        $asm->movImm(X64::RCX, 16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::R10, Value::TYPE_REF);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movMem32FromR(X64::RAX, Value::REF_VALUE_OFFSET, X64::R10);
        $this->emitStoreRaxRawToVar($name);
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
                $this->hasVariadic($clo['params']), 3, $label
            );
            $label = $bodyLabel;
        }
        $scope = new Scope($label);
        $oldScope = $this->scope;
        $this->scope = $scope;
        $oldGenBody = $this->inGeneratorBody;
        $this->inGeneratorBody = $isGen;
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
            if (isset($byRefSet[$capName])) $scope->markBoxed($capName);
        }
        if (!empty($clo['bindsThis']) && !empty($clo['thisType'])) {
            $scope->setType('this', $clo['thisType']);
        }
        foreach ($clo['params'] as $param) {
            $scope->declare($param->var->name);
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
        $scanNodes = $clo['stmts'] ?? [];
        if (isset($clo['arrowExpr']) && $clo['arrowExpr'] !== null) {
            $scanNodes = array_merge($scanNodes, [$clo['arrowExpr']]);
        }
        foreach ($clo['params'] as $param) {
            if ($param->default !== null) $scanNodes[] = $param->default;
        }
        $this->predeclareVariables($scanNodes, $scope);

        $oldGoto = $this->gotoLabels;
        $this->gotoLabels = [];
        $asm->label($label);
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $frame = $scope->frameSize();
        if ($frame > 0) $asm->subImm(X64::RSP, $frame);
        foreach ($scope->userSlots() as $slot) {
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->movToBp($slot, X64::RAX);
        }

        // RCX = closure object. Save it, then load captures into named slots.
        $asm->movToBp($scope->slot('__closure'), X64::RCX);
        foreach ($clo['captures'] as $i => $capName) {
            $asm->movRFromBp(X64::R10, $scope->slot('__closure'));
            $asm->movRFromMem32(X64::R10, X64::R10, Value::CLOSURE_CAPTURES_OFFSET + $i * 8);
            $asm->movToBp($scope->slot($capName), X64::R10);
            if (!isset($byRefSet[$capName]) && $capName !== 'this') {
                // The local slot becomes another owner of the captured array.
                $this->emitShareSlot($scope->slot($capName));
            }
        }
        // User args in RDX,R8,R9.
        $this->emitParamBinding($clo['params'], $scope, [X64::RDX, X64::R8, X64::R9]);
        $this->applyParamDefaults($clo['params'], $scope);
        $this->boxByRefParams($clo['params'], $scope);
        $scan = $clo['stmts'] ?? [];
        if (isset($clo['arrowExpr']) && $clo['arrowExpr'] !== null) $scan[] = $clo['arrowExpr'];
        $this->preboxByRefVars($scan, $scope);

        if ($clo['arrowExpr'] !== null) {
            // Arrow function: the single expression IS the return value.
            $this->compileExpr($clo['arrowExpr']);
            $asm->jmp($retLabel);
        } else {
            $this->compileStatements($clo['stmts']);
            $asm->jmp($fallLabel);
        }

        $asm->label($fallLabel);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label($retLabel);
        // Closures own their parameter, capture, and local slots just like
        // ordinary functions. Preserve the expression result while dropping
        // those frame owners so repeated closure calls do not leak refcounts.
        $relSlots = $scope->releaseSlots();
        if (!empty($relSlots)) {
            $asm->subImm(X64::RSP, 48);
            $asm->movToRsp32(32, X64::RAX);
            foreach ($relSlots as $relEntry) {
                if ($relEntry[1]) continue;   // boxed: box contents owned elsewhere
                $asm->movRFromBp(X64::RCX, $relEntry[0]);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_release');
                $asm->addImm(X64::RSP, 32);
            }
            $asm->movRFromRsp32(X64::RAX, 32);
            $asm->addImm(X64::RSP, 48);
        }
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $this->currentReturnLabel = $oldReturn;
        $this->tryDepth = $oldTryDepth;
        $this->gotoLabels = $oldGoto;
        $this->scope = $oldScope;
        $this->inGeneratorBody = $oldGenBody;
        $this->currentClass = $oldClass;
        $this->currentFunctionName = $oldFnName;
        $this->currentMethodName = $oldMethodName;
        $this->currentTraitName = $oldTraitName;
    }

    private function emitUserMain(): void
    {
        $asm = $this->asm;
        $scope = new Scope('main');
        $this->scope = $scope;
        $retLabel = $scope->label('epilogue');
        $fallLabel = $scope->label('fallthrough');
        $oldReturn = $this->currentReturnLabel;
        $this->currentReturnLabel = $retLabel;
        $oldTryDepth = $this->tryDepth;
        $this->tryDepth = 0;
        $this->predeclareVariables($this->mainAst, $scope);
        foreach ($this->globalVars as $gname => $glabel) {
            $scope->aliasGlobal($gname, $glabel);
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
        $this->preboxByRefVars($this->mainAst, $scope);

        foreach ($this->mainAst as $node) {
            if ($node instanceof Stmt\Function_) continue;
            if ($node instanceof Stmt\Class_) continue;
            if ($node instanceof Stmt\Trait_) continue;
            if ($node instanceof Stmt\Interface_) continue;
            if ($node instanceof Stmt\Enum_) continue;
            $this->compileStatement($node);
        }

        $asm->jmp($fallLabel);
        $asm->label($fallLabel);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label($retLabel);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $this->currentReturnLabel = $oldReturn;
        $this->tryDepth = $oldTryDepth;
        $this->gotoLabels = $oldGoto;
    }

    // ---------------------------------------------------------------------
    // Statements
    // ---------------------------------------------------------------------
    private function compileStatements(array $stmts): void
    {
        foreach ($stmts as $stmt) $this->compileStatement($stmt);
    }

    private function compileStatement(Node $node): void
    {
        $asm = $this->asm;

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

        if ($node instanceof Stmt\Expression) {
            $this->compileExpr($node->expr);
            return;
        }

        if ($node instanceof Stmt\Return_) {
            if ($node->expr !== null) $this->compileExpr($node->expr);
            else $asm->movImm(X64::RAX, Value::NULL_);
            $this->emitUnwind(0, true);
            $asm->jmp($this->currentReturnLabel);
            return;
        }

        if ($node instanceof Stmt\If_) { $this->compileIf($node); return; }
        if ($node instanceof Stmt\While_) { $this->compileWhile($node); return; }
        if ($node instanceof Stmt\Do_) { $this->compileDo($node); return; }
        if ($node instanceof Stmt\For_) { $this->compileFor($node); return; }
        if ($node instanceof Stmt\Foreach_) { $this->compileForeach($node); return; }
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
                        $this->compileExpr($var->var);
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
                } elseif ($var instanceof Expr\PropertyFetch) {
                    $cls = $this->inferClass($var->var);
                    $pname = $var->name instanceof Node\Identifier
                        ? $var->name->toString()
                        : $this->constStringOf($var->name);
                    if ($pname === null) {
                        $this->unsupported($var);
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
                        $this->compilePropertyAssign($var, null, null);
                    }
                } else {
                    $this->unsupported($var);
                }
            }
            return;
        }

        if ($node instanceof Stmt\Break_) {
            if (!empty($this->breakStack)) {
                $depth = !empty($this->breakDepthStack) ? end($this->breakDepthStack) : 0;
                $this->emitUnwind($depth);
                $asm->jmp(end($this->breakStack));
            }
            return;
        }
        if ($node instanceof Stmt\Continue_) {
            if (!empty($this->continueStack)) {
                $depth = !empty($this->continueDepthStack) ? end($this->continueDepthStack) : 0;
                $this->emitUnwind($depth);
                $asm->jmp(end($this->continueStack));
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
        if ($node instanceof Stmt\Global_) {
            foreach ($node->vars as $var) {
                if ($var instanceof Expr\Variable && is_string($var->name)) {
                    $label = $this->globalVars[$var->name] ?? null;
                    if ($label === null) {
                        $label = '__aot_global_' . ($this->anonCounter++);
                        $this->globalVars[$var->name] = $label;
                        $this->data->add(str_repeat("\0", 8), $label);
                    }
                    $this->scope->aliasGlobal($var->name, $label);
                } else {
                    $this->unsupported($var);
                }
            }
            return;
        }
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
        $elseifs = $node instanceof Stmt\If_ ? $node->elseifs : [];
        $else = $node instanceof Stmt\If_ ? $node->else : null;
        $hasElse = !empty($elseifs) || $else !== null;
        $endLabel = $s->label('endif');
        $nextLabel = $hasElse ? $s->label('ifnext') : null;
        $s->clearConstStrings();

        $this->compileExpr($node->cond);
        $this->compileToBool();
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
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->je($body);
        $asm->label($end);
        $s->clearConstStrings();
    }

    private function compileFor(Stmt\For_ $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        foreach ($node->init as $e) $this->compileExpr($e);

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
        foreach ($node->loop as $e) $this->compileExpr($e);
        $asm->label($cond);
        $s->clearConstStrings();
        if (!empty($node->cond)) {
            $this->compileExpr($node->cond[0]);
            $this->compileToBool();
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

        $this->emitCallOnObjSlots('rewind', $ptrSlot, []);
        $asm->jmp($cond);

        $asm->label($body);
        $this->breakStack[] = $end;
        $this->continueStack[] = $inc;
        $this->breakDepthStack[] = $this->tryDepth;
        $this->continueDepthStack[] = $this->tryDepth;

        $this->emitCallOnObjSlots('current', $ptrSlot, []);
        $tmp = $this->allocTemps(2);
        $asm->movToBp($tmp[0], X64::RAX);
        $this->emitCallOnObjSlots('key', $ptrSlot, []);
        $asm->movToBp($tmp[1], X64::RAX);

        if ($node->valueVar instanceof Expr\Variable && is_string($node->valueVar->name)) {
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
        $this->freeTemps(2);

        $this->compileStatements($node->stmts);
        $this->foreachDepth = $depth;
        array_pop($this->breakStack);
        array_pop($this->continueStack);
        array_pop($this->breakDepthStack);
        array_pop($this->continueDepthStack);

        $asm->label($inc);
        $this->emitCallOnObjSlots('next', $ptrSlot, []);

        $asm->label($cond);
        $this->emitCallOnObjSlots('valid', $ptrSlot, []);
        $this->compileToBool();
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->je($body);
        $asm->label($end);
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
            $this->emitStoreRaxRawToVar($node->valueVar->name);
            $s->markBoxed($node->valueVar->name);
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
        $nextTest = $s->label('sw_first_test');

        $this->compileExpr($node->cond);
        $asm->movToBp($subjSlot, X64::RAX);
        $asm->jmp($nextTest);

        $defaultLabel = null;
        $caseBodies = [];
        foreach ($node->cases as $case) {
            if ($case->cond === null) { $defaultLabel = $s->label('sw_default'); continue; }
            $testLabel = $nextTest;
            $bodyLabel = $s->label('sw_case_body');
            $nextTest = $s->label('sw_next_test');

            $asm->label($testLabel);
            // R10 = subject (saved), RAX = case value
            $asm->movRFromBp(X64::R10, $subjSlot);
            $this->compileExpr($case->cond);   // RAX = case value
            $asm->cmpRR(X64::R10, X64::RAX);   // subject - case
            $asm->je($bodyLabel);
            $asm->jmp($nextTest);
            $caseBodies[] = [$bodyLabel, $case->stmts];
        }
        // fallthrough for no match: default or end
        $asm->label($nextTest);
        if ($defaultLabel !== null) $asm->jmp($defaultLabel);
        else $asm->jmp($end);

        $this->breakStack[] = $end;
        $this->breakDepthStack[] = $this->tryDepth;
        foreach ($caseBodies as [$bodyLabel, $stmts]) {
            $asm->label($bodyLabel);
            $this->compileStatements($stmts);
        }
        if ($defaultLabel !== null) {
            $asm->label($defaultLabel);
            foreach ($node->cases as $case) {
                if ($case->cond === null) $this->compileStatements($case->stmts);
            }
        }
        array_pop($this->breakStack);
        array_pop($this->breakDepthStack);
        $asm->label($end);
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
        if ($expr instanceof Scalar\LNumber || $expr instanceof Scalar\Int_) return $expr->value;
        if ($expr instanceof Expr\UnaryMinus) {
            $v = $this->constIntOf($expr->expr);
            return $v === null ? null : -$v;
        }
        if ($expr instanceof Expr\Variable && is_string($expr->name)) {
            return $this->scope->getConstInt($expr->name);
        }
        return null;
    }

    /** Variable name of a Variable node, resolving `$$expr` when constant. */
    private function varNameOf(Node $node): ?string
    {
        if (!($node instanceof Expr\Variable)) return null;
        if (is_string($node->name)) return $node->name;
        return $this->constStringOf($node->name);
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
        $this->scope->clearConstArrayRefVars($name);
        $this->scope->setConstString($name, $this->constStringOf($expr));
        $this->scope->setConstInt($name, $this->constIntOf($expr));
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
            $this->scope->clearConstArrayRefVars($name);
        }
    }

    private function compileExpr(Node $node): void
    {
        $asm = $this->asm;

        if ($node instanceof Scalar\MagicConst) {
            $this->compileMagicConstant($node);
            return;
        }

        // php-parser v5 emits Scalar\Int_; LNumber is only a class_alias in
        // host PHP. Native stage1 lowers class_alias to a no-op, so checking
        // both explicitly is required for self-hosting.
        if ($node instanceof Scalar\LNumber || $node instanceof Scalar\Int_) {
            $asm->movImm(X64::RAX, Value::encodeInt($node->value));
            return;
        }

        if ($node instanceof Scalar\String_) {
            // Pre-built static string object: no heap copy per evaluation.
            $asm->leaRip(X64::RAX, $this->staticStringLabel($node->value));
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

        if ($node instanceof Expr\Variable) {
            $vn = $this->varNameOf($node);
            if ($vn !== null) {
                $this->emitLoadVarIntoRax($vn);
                return;
            }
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
                        $this->scope->setClosureVar($targetName, false);
                        $this->scope->setType($targetName, null);
                        $this->scope->setElemType($targetName, null);
                        $this->scope->setCallableReturn($targetName, null);
                        $this->scope->setConstString($targetName, null);
                        $this->scope->setConstArray($targetName, null);
                        $this->scope->setConstInt($targetName, null);
                        return;
                    }
                }
                $this->compileExpr($node->expr);
                $this->emitStoreRaxToVar($targetName);
                $holdsClosure = $node->expr instanceof Expr\Closure || $node->expr instanceof Expr\ArrowFunction
                    || $this->isFirstClassCallableExpr($node->expr)
                    || ($node->expr instanceof Expr\Variable && is_string($node->expr->name)
                        && $this->scope->isClosureVar($node->expr->name));
                $this->scope->setClosureVar($targetName, $holdsClosure);
                // Preserve the callable's by-reference parameter contract for
                // direct closure assignments and copies. Dynamic closure calls
                // otherwise cannot know which arguments must be boxed.
                $callableByRef = null;
                if ($node->expr instanceof Expr\Closure || $node->expr instanceof Expr\ArrowFunction) {
                    $callableByRef = [];
                    foreach ($node->expr->params as $paramIndex => $param) {
                        if (!empty($param->byRef)) $callableByRef[$paramIndex] = true;
                        if (!empty($param->variadic) && !empty($param->byRef)) {
                            $callableByRef['variadic_from'] = $paramIndex;
                        }
                    }
                } elseif ($node->expr instanceof Expr\Variable && is_string($node->expr->name)) {
                    $callableByRef = $this->scope->getCallableByRef($node->expr->name);
                }
                $this->scope->setCallableByRef($targetName, $holdsClosure ? $callableByRef : null);
                // Propagate inferred class for `new` / variable copies.
                if ($this->isFirstClassCallableExpr($node->expr)) {
                    $this->scope->setType($targetName, null);
                    $this->scope->setElemType($targetName, null);
                    $this->scope->setCallableReturn(
                        $targetName,
                        $this->inferFirstClassReturn($node->expr)
                    );
                } else {
                    $cls = $this->inferClass($node->expr);
                    $this->scope->setType($targetName, $cls);
                    $this->scope->setElemType($targetName, $this->inferElemClass($node->expr));
                    $this->scope->setCallableReturn($targetName, null);
                }
                $this->recordVarStringAssign($targetName, $node->expr);
                return;
            }
            if ($node->var instanceof Expr\ArrayDimFetch) {
                $this->compileArrayDimAssign($node->var, $node->expr);
                return;
            }
            if ($node->var instanceof Expr\PropertyFetch) {
                $this->compilePropertyAssign($node->var, $node->expr);
                return;
            }
            if ($node->var instanceof Expr\StaticPropertyFetch) {
                $this->compileStaticPropertyAssign($node->var, $node->expr);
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
            $asm->sarImm(X64::RAX, 1);
            $asm->neg(X64::RAX);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            return;
        }
        if ($node instanceof Expr\UnaryPlus) {
            $this->compileExpr($node->expr);
            return;
        }
        if ($node instanceof Expr\BitwiseNot) {
            $this->compileExpr($node->expr);
            $asm->sarImm(X64::RAX, 1);
            $asm->not(X64::RAX);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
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

        if ($node instanceof Expr\Cast\Int_ || $node instanceof Expr\Cast\String_ ||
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

        $this->unsupported($node);
        $asm->movImm(X64::RAX, Value::NULL_);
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
        $tmp = $this->allocTemps(2);
        [$keySlot, $valSlot] = $tmp;
        if ($node->key !== null) {
            $this->compileExpr($node->key);
            $asm->movToBp($keySlot, X64::RAX);
        } else {
            $asm->movImm(X64::RAX, Value::UNDEF_);
            $asm->movToBp($keySlot, X64::RAX);
        }
        if ($node->value !== null) {
            $this->compileExpr($node->value);
        } else {
            $asm->movImm(X64::RAX, Value::NULL_);
        }
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->movRFromBp(X64::R8, $keySlot);
        $asm->movRR(X64::RCX, X64::R13);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_yield');
        $asm->addImm(X64::RSP, 32);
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
        $asm = $this->asm;
        $msgSlot = $this->allocTemps(1)[0];
        $this->emitLiteralString($message);
        $asm->movToBp($msgSlot, X64::RAX);
        $errorInfo = $this->classes['Error'] ?? null;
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
            $intval = $this->functions['intval'] ?? null;
            if ($intval === null) {
                $this->unsupported($node);
                $asm->movImm(X64::RAX, Value::encodeInt(0));
                return;
            }
            $arg = new Node\Arg($node->expr);
            $frame = $this->emitCallArgs([$arg], [X64::RCX, X64::RDX, X64::R8, X64::R9], 1, ['v'], false);
            $asm->call($intval);
            $asm->addImm(X64::RSP, $frame);
            return;
        }
        if ($node instanceof Expr\Cast\String_) {
            $this->compileExpr($node->expr);
            $this->convertRaxToString($this->inferClass($node->expr));
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_to_string');
            $asm->addImm(X64::RSP, 32);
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

    /** Built-in compile-time constant table: returns [kind, value] or null. */
    private function builtinConstant(string $raw): ?array
    {
        if (isset(self::TOKEN_CONSTS[$raw])) return ['int', self::TOKEN_CONSTS[$raw]];
        $ints = [
            'STR_PAD_LEFT' => 0,
            'STR_PAD_RIGHT' => 1,
            'STR_PAD_BOTH' => 2,
            'PHP_INT_SIZE' => 8,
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
            'SORT_REGULAR' => 0,
            'SORT_NUMERIC' => 1,
            'SORT_STRING' => 2,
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
            'ENT_HTML5' => 48,
            'ENT_XHTML' => 32,
            'ENT_XML1' => 16,
            'ENT_COMPAT' => 2,
            'ENT_QUOTES' => 3,
            'ENT_IGNORE' => 4,
            'ENT_SUBSTITUTE' => 8,
            'PHP_QUERY_RFC1738' => 1,
            'PHP_QUERY_RFC3986' => 2,
        ];
        if (isset($ints[$raw])) return ['int', $ints[$raw]];
        // Platform-specific string constants. The compiled program must match
        // the target OS, not the host that drives the compiler: a Linux ELF
        // uses "/" and ":" while a Windows PE uses "\" and ";".
        $strs = [
            'PHP_EOL' => ($this->target === 'elf') ? "\n" : "\r\n",
            'DIRECTORY_SEPARATOR' => ($this->target === 'elf') ? '/' : '\\',
            'PATH_SEPARATOR' => ($this->target === 'elf') ? ':' : ';',
        ];
        if (isset($strs[$raw])) return ['str', $strs[$raw]];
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
            'PHP_EOL', 'DIRECTORY_SEPARATOR', 'PATH_SEPARATOR',
            'SORT_REGULAR', 'SORT_NUMERIC', 'SORT_STRING', 'SORT_LOCALE_STRING',
            'SORT_NATURAL', 'SORT_FLAG_CASE',
            'ARRAY_FILTER_USE_BOTH', 'ARRAY_FILTER_USE_KEY',
            'CASE_LOWER', 'CASE_UPPER',
            'JSON_HEX_TAG', 'JSON_HEX_AMP', 'JSON_HEX_APOS', 'JSON_HEX_QUOT',
            'JSON_FORCE_OBJECT', 'JSON_NUMERIC_CHECK', 'JSON_UNESCAPED_SLASHES',
            'JSON_PRETTY_PRINT', 'JSON_UNESCAPED_UNICODE', 'JSON_OBJECT_AS_ARRAY',
            'JSON_BIGINT_AS_STRING', 'JSON_INVALID_UTF8_IGNORE',
            'JSON_INVALID_UTF8_SUBSTITUTE', 'JSON_THROW_ON_ERROR',
            'ENT_NOQUOTES', 'ENT_HTML401', 'ENT_HTML5', 'ENT_XHTML', 'ENT_XML1', 'ENT_COMPAT', 'ENT_QUOTES',
            'ENT_IGNORE', 'ENT_SUBSTITUTE', 'PHP_QUERY_RFC1738', 'PHP_QUERY_RFC3986',
        ];
        foreach (array_keys(self::TOKEN_CONSTS) as $n) $names[] = $n;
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
    private function compileCoalesce(Expr\BinaryOp\Coalesce $node): void
    {
        $asm = $this->asm;
        $s = $this->scope;
        $useRight = $s->label('coal_right');
        $end = $s->label('coal_end');

        $this->compileExpr($node->left);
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
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->jne($done);

        $slot = $this->allocTemps(1)[0];
        $this->compileExpr($node->expr);
        $asm->movToBp($slot, X64::RAX);
        if ($targetVar !== null) {
            $this->emitStoreRaxToVar($targetVar);
            $s->setType($targetVar, $this->inferClass($node->expr));
            $this->recordVarStringAssign($targetVar, $node->expr);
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
                if ($pname === null) {
                    $this->compileExpr($var->var);
                    $asm->jmp($falseLabel);
                    continue;
                }
                $cls = $this->inferClass($var->var);
                if ($cls !== null && isset($this->classes[$cls])
                    && !isset($this->classes[$cls]['propIndex'][$pname])) {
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
                        $this->compileExpr($var->var);   // evaluate receiver for side effects
                        $asm->jmp($falseLabel);
                    }
                    continue;
                }
            }
            $this->compileExpr($var);
            $asm->cmpImm(X64::RAX, Value::NULL_);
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
        $this->compileExpr($node->expr);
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
        } else {
            $asm->sarImm(X64::RAX, 1);
            $asm->sarImm(X64::R10, 1);
            if ($node instanceof Expr\AssignOp\Minus)    $asm->subRR(X64::RAX, X64::R10);
            elseif ($node instanceof Expr\AssignOp\Mul)      $asm->imulRR(X64::RAX, X64::R10);
            elseif ($node instanceof Expr\AssignOp\Div)      { $asm->cqo(); $asm->idiv(X64::R10); }
            elseif ($node instanceof Expr\AssignOp\Mod)      { $asm->cqo(); $asm->idiv(X64::R10); $asm->movRR(X64::RAX, X64::RDX); }
            elseif ($node instanceof Expr\AssignOp\BitwiseAnd) $asm->andRR(X64::RAX, X64::R10);
            elseif ($node instanceof Expr\AssignOp\BitwiseOr)  $asm->orRR(X64::RAX, X64::R10);
            elseif ($node instanceof Expr\AssignOp\BitwiseXor) $asm->xorRR(X64::RAX, X64::R10);
            elseif ($node instanceof Expr\AssignOp\ShiftLeft)  { $asm->movRR(X64::RCX, X64::R10); $asm->shlCL(X64::RAX); }
            elseif ($node instanceof Expr\AssignOp\ShiftRight) { $asm->movRR(X64::RCX, X64::R10); $asm->sarCL(X64::RAX); }
            else { $this->unsupported($node); }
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
            $this->scope->setConstString($targetVar, null);
        } elseif ($target instanceof Expr\ArrayDimFetch) {
            $asm->movToBp($this->scope->scratch(7), X64::RAX);
            $this->compileArrayDimAssign($target, null, $this->scope->scratch(7));
        } elseif ($target instanceof Expr\PropertyFetch) {
            $asm->movToBp($this->scope->scratch(7), X64::RAX);
            $this->compilePropertyAssign($target, null, $this->scope->scratch(7), !$isAppend);
        } elseif ($target instanceof Expr\StaticPropertyFetch) {
            $asm->movToBp($this->scope->scratch(7), X64::RAX);
            $this->compileStaticPropertyAssign($target, null, $this->scope->scratch(7), !$isAppend);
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
        $asm->sarImm(X64::RAX, 1);
        if ($isInc) $asm->addImm(X64::RAX, 1);
        else        $asm->subImm(X64::RAX, 1);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);          // RAX = new value
        $asm->movToBp($this->scope->scratch(8), X64::RAX);

        // Store new value.
        if ($targetVar !== null) {
            $this->emitStoreRaxToVar($targetVar);
            $this->scope->setConstString($targetVar, null);
        } elseif ($target instanceof Expr\ArrayDimFetch) {
            $this->compileArrayDimAssign($target, null, $this->scope->scratch(8));
        } elseif ($target instanceof Expr\PropertyFetch) {
            $this->compilePropertyAssign($target, null, $this->scope->scratch(8));
        } elseif ($target instanceof Expr\StaticPropertyFetch) {
            $this->compileStaticPropertyAssign($target, null, $this->scope->scratch(8));
        }

        // Result: pre -> new value; post -> old value (new-1 / new+1).
        if (!$isPre) {
            $asm->movRFromBp(X64::RAX, $this->scope->scratch(8));
            $asm->sarImm(X64::RAX, 1);
            if ($isInc) $asm->subImm(X64::RAX, 1);
            else        $asm->addImm(X64::RAX, 1);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
        }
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
    private function emitCallArgs(array $args, array $regs, ?int $targetParams = null, ?array $paramNames = null, bool $variadic = false, ?array $byRef = null): int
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
            return $this->emitCallArgsSlots($args, $regs, $total, true, $byRef ?? []);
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
     */
    private function buildArgsArray(array $args): int
    {
        $asm = $this->asm;
        $tmp = $this->allocTemps(2);
        [$arrSlot, $valueSlot] = $tmp;
        $asm->movImm(X64::RCX, Value::encodeInt(count($args)));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp($arrSlot, X64::RAX);
        foreach ($args as $arg) {
            if (!($arg instanceof Node\Arg)) continue;
            $this->compileExpr($arg->value);
            if ($arg->name !== null) {
                // Preserve explicit named arguments as string-keyed entries.
                // rt_apply_* currently reports unsupported named unpacking at
                // runtime, which is catchable by PHP code; do not reject the
                // whole source file during compilation.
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
            } else {
                $asm->movRR(X64::RDX, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->subImm(X64::RSP, 32);
                // rt_array_append returns the element; this builder needs the updated array pointer.
                $asm->call($arg->unpack ? 'rt_array_extend' : 'rt_array_append_arr');
                $asm->addImm(X64::RSP, 32);
            }
            // Helpers return the current destination pointer after COW.
            $asm->movToBp($arrSlot, X64::RAX);
        }
        $this->freeTemps(1);
        return $arrSlot;
    }

    /** Dynamic call of a code label with arguments built at runtime. */
    private function emitApplyFn(string $label, array $args, int $targetParams, bool $variadic): void
    {
        $asm = $this->asm;
        $arrSlot = $this->buildArgsArray($args);
        $meta = $targetParams | ($variadic ? (1 << 20) : 0);
        $asm->leaRip(X64::RCX, $label);
        $asm->movRFromBp(X64::RDX, $arrSlot);
        $asm->movImm(X64::R8, $meta);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_apply_fn');
        $asm->addImm(X64::RSP, 32);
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
    private function emitCallArgsSlots(array $args, array $regs, int $total, bool $positional, array $byRef = []): int
    {
        $asm = $this->asm;
        $regCount = count($regs);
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
        $tempBase = $this->tempTop;
        $fixups = [];
        $asm->subImm(X64::RSP, $area);
        $regBase = 32 + $extra * 8;
        // Evaluate in source order (the insertion order of $args), not
        // parameter-slot order: named arguments may arrive out of order.
        $written = [];
        foreach ($args as $i => $arg) {
            if (!is_int($i) || $i < 0 || $i >= $total) continue;
            if ($arg instanceof Node\Arg) {
                $isByRefArg = !empty($byRef[$i])
                    || (isset($byRef['variadic_from']) && $i >= $byRef['variadic_from']);
                if ($isByRefArg && $arg->value instanceof Expr\Variable && is_string($arg->value->name)) {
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
            $off = $i >= $regCount ? 32 + ($i - $regCount) * 8 : $regBase + $i * 8;
            $asm->movToRsp32($off, X64::RAX);
            $written[$i] = true;
        }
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
    private function emitByRefLvalueBind(Node $lv, array &$fixups): int
    {
        $asm = $this->asm;
        if ($lv instanceof Expr\PropertyFetch) {
            $boxSlot = $this->allocTemps(1)[0];
            $objSlot = $this->allocTemps(1)[0];
            $this->compileExpr($lv->var);
            $asm->movToBp($objSlot, X64::RAX);
            // Alias a synthetic variable onto the saved receiver slot so the
            // existing property fetch/store paths work without re-evaluating
            // the receiver expression.
            $refVar = '__aot_ref_' . ($this->anonCounter++);
            $this->scope->aliasSlot($refVar, $objSlot);
            $cls = $this->inferClass($lv->var);
            if ($cls !== null) $this->scope->setType($refVar, $cls);
            $synth = new Expr\PropertyFetch(new Expr\Variable($refVar), $lv->name);
            $this->compileExpr($synth);
            $this->emitMakeBoxFromRax($boxSlot);
            $fixups[] = ['kind' => 'lv', 'lv' => $synth, 'box' => $boxSlot];
            return $boxSlot;
        }
        if ($lv instanceof Expr\StaticPropertyFetch) {
            $boxSlot = $this->allocTemps(1)[0];
            $this->compileExpr($lv);
            $this->emitMakeBoxFromRax($boxSlot);
            $fixups[] = ['kind' => 'lv', 'lv' => $lv, 'box' => $boxSlot];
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
        $fixups[] = ['kind' => 'dim', 'base' => $baseSlot, 'key' => $keySlot, 'box' => $boxSlot, 'container' => $lv->var];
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
            $valSlot = $this->allocTemps(1)[0];
            if ($f['kind'] === 'dim') {
                // A missing dimension passed by reference must become a
                // reference bucket, not a plain value bucket. Keeping the
                // box itself in the array preserves aliases after the call
                // and makes subsequent writes through either name visible.
                $asm->movRFromBp(X64::RCX, $f['base']);
                $asm->movRFromBp(X64::RDX, $f['key']);
                $asm->movRFromBp(X64::R8, $f['box']);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_bind_ref');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp($f['base'], X64::RAX);
                // rt_array_bind_ref may detach a shared container. Persist
                // that returned pointer through the original parent lvalue;
                // updating only the temporary slot loses the new bucket.
                $this->emitLValueRawStore($f['container'], $f['base']);
            } else {
                $asm->movRFromBp(X64::R10, $f['box']);
                $asm->movRFromMem32(X64::R11, X64::R10, Value::REF_VALUE_OFFSET);
                $asm->movToBp($valSlot, X64::R11);
                $this->emitLValueRawStore($f['lv'], $valSlot);
            }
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
        $params = [new Node\Param(new Expr\Variable($argsName), null, null, false, true)];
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
                $this->scope->aliasSlot($cap, $tmp);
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
        ]);
        $this->compileClosureCreate($closure);
        if ($tmp !== null) $this->freeTemps(1);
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

    private function compileFuncCall(Expr\FuncCall $node): void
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
                    new Node\Name(ltrim($constFn, '\\')), $node->args));
                return;
            }
            $varCls = $this->inferClass($node->name);
            if ($varCls !== null && isset($this->classes[$varCls])
                && isset($this->classes[$varCls]['methods']['__invoke'])) {
                $slot = $this->allocTemps(1)[0];
                $this->compileExpr($node->name);
                $asm->movToBp($slot, X64::RAX);
                if (!$this->emitMethodCallOnSlot('__invoke', $node->args, $slot, $varCls)) {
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
            $asm->cmpImm(X64::RAX, Value::encodeInt(6));   // TYPE_CLOSURE per rt_type_of
            $asm->jne($degrade);

            if ($this->hasSpreadArgs($node->args)) {
                // Reuse the dynamic-apply runtime for unpacked closure arguments.
                // The closure object is also the receiver expected in RCX.
                $arrSlot = $this->buildArgsArray($node->args);
                $asm->movRFromBp(X64::R11, $slot);
                $asm->movRFromMem32(X64::RCX, X64::R11, Value::CLOSURE_CODE_OFFSET); // closure code pointer
                $asm->movRFromBp(X64::RDX, $arrSlot);
                $asm->movImm(X64::R8, 8 | (1 << 20)); // closure ABI: variadic sentinel
                $asm->movRFromBp(X64::R9, $slot); // closure receiver
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_apply_meth');
                $asm->addImm(X64::RSP, 32);
                $this->freeTemps(2);
                $asm->jmp($done);
            } else {
                $byRef = ($node->name instanceof Expr\Variable && is_string($node->name->name))
                    ? $this->scope->getCallableByRef($node->name->name)
                    : null;
                $frame = $this->emitCallArgs(
                    $node->args, [X64::RDX, X64::R8, X64::R9], 8, null, true, $byRef
                );
                $asm->movRFromBp(X64::R11, $slot);
                $asm->movRFromMem32(X64::R10, X64::R11, Value::CLOSURE_CODE_OFFSET); // codeptr
                $asm->movRR(X64::RCX, X64::R11);           // $this = closure obj
                $asm->callReg(X64::R10);
                $asm->addImm(X64::RSP, $frame);
                $this->freeTemps(1);
                $asm->jmp($done);
            }

            $asm->label($degrade);
            foreach ($node->args as $arg) {
                if ($arg instanceof Node\Arg) $this->compileExpr($arg->value);
            }
            $asm->movImm(X64::RAX, Value::NULL_);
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
        // php-parser's String_::parseEscapeSequences() uses one fixed
        // preg_replace_callback() pattern to decode PHP string escapes. The
        // AOT runtime has no PCRE engine, and a skipped call would leave the
        // node value NULL (making strlen() crash). Lower that exact pattern
        // to the byte-level stripcslashes() stdlib helper instead.
        if ($name === 'preg_replace_callback' && count($node->args) >= 3
            && $node->args[1]->value instanceof Expr\Closure
            && empty($node->args[1]->value->uses)
            && isset($this->functions['stripcslashes'])) {
            // The escape-decoding callback is the only preg_replace_callback()
            // in php-parser whose closure captures no outer variables. The
            // heredoc-indent callback in ParserAbstract has `use (...)`, so it
            // is left on the generic (skipped) path.
            $frame = $this->emitCallArgs(
                [$node->args[2]], [X64::RCX, X64::RDX, X64::R8, X64::R9], 1);
            $asm->call($this->functions['stripcslashes']);
            $asm->addImm(X64::RSP, $frame);
            return;
        }

        $internal = [
            '__aot_type_of'   => 'rt_type_of',
            '__aot_class_name' => '__aot_class_name',
            '__aot_class_parent' => '__aot_class_parent',
            '__aot_object_vars' => '__aot_object_vars',
            '__aot_ord'       => 'rt_ord',
            '__aot_byte'      => 'rt_byte',
            '__aot_chr'       => 'rt_chr',
            '__aot_str_slice' => 'rt_str_slice',
            '__aot_str_pos'   => 'rt_str_pos',
            '__aot_str_pos_off' => 'rt_str_pos_from',
            '__aot_file_read' => 'rt_file_read',
            '__aot_file_write'=> 'rt_file_write',
            '__aot_file_exists'=> 'rt_file_exists',
            '__aot_file_size' => 'rt_file_size',
            '__aot_cmdline'   => 'rt_cmdline',
            '__aot_cwd'       => 'rt_cwd',
            '__aot_realpath'  => 'rt_realpath',
            '__aot_array_has' => 'rt_array_has',
            '__aot_array_raw_at' => 'rt_array_raw_at',
            '__aot_array_pop' => 'rt_array_pop',
            '__aot_array_pop_fix' => 'rt_array_pop_fix',
            '__aot_array_last_key' => 'rt_array_last_key',
            '__aot_mem' => 'rt_mem_total',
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
        ];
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
                    $exists = isset($this->functions[$lowerSym]);
                    if (!$exists) {
                        $builtinFns = [
                            'strlen', 'count', 'function_exists', 'class_exists',
                            'interface_exists', 'trait_exists', 'enum_exists',
                            'define', 'defined', 'constant',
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

        // Symbol/class introspection helpers evaluated at compile time or via
        // runtime class-id helpers.
        if (in_array($name, ['get_class', 'get_parent_class', 'method_exists', 'property_exists', 'is_a', 'is_subclass_of'], true)) {
            if ($this->compileClassIntrospection($node, $name)) return;
        }
        if (($name === 'call_user_func' || $name === 'call_user_func_array') && !$spread) {
            if ($this->compileCallUserFunc($node, $name === 'call_user_func_array')) return;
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
            if ($spread) { $this->emitApplyFn($internal[$name], $node->args, 0, false); return; }
            $frame = $this->emitCallArgs($node->args, [X64::RCX, X64::RDX, X64::R8, X64::R9], null);
            $asm->call($internal[$name]);
            $asm->addImm(X64::RSP, $frame);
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
            if ($spread) { $this->emitApplyFn($name === 'strlen' ? 'rt_strlen' : 'rt_array_len', $node->args, 1, false); return; }
            $frame = $this->emitCallArgs($node->args, [X64::RCX, X64::RDX, X64::R8, X64::R9], null);
            $asm->call($name === 'strlen' ? 'rt_strlen' : 'rt_array_len');
            $asm->addImm(X64::RSP, $frame);
            return;
        }
        if (isset($this->functions[$name])) {
            if (!$spread) $this->validateKnownFunctionArgumentTypes($name, $node->args);
            $variadic = $this->functionVariadic[$name] ?? false;
            if ($spread) {
                $this->emitApplyFn($this->functions[$name], $node->args,
                    $this->functionParamCounts[$name] ?? 0, $variadic);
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
            return;
        }

        $this->unsupported($node);
        $asm->movImm(X64::RAX, Value::NULL_);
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
            if ($idx >= 128) {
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
        $asm->movToBp($arrSlot, X64::RAX);

        foreach ($node->items as $i => $item) {
            if ($item === null) continue;
            if (!empty($item->unpack)) {
                $this->compileExpr($item->value);
                $asm->movRR(X64::RDX, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_extend');
                $asm->addImm(X64::RSP, 32);
                continue;
            }
            if ($item->key !== null) {
                $this->compileExpr($item->key);
                $asm->movToBp($keySlot, X64::RAX);
            }
            // A by-reference array item must store the shared TYPE_REF box,
            // not the variable's current value. Otherwise later writes through
            // either alias are invisible to the array (and COW copies).
            if (!empty($item->byRef)) {
                if (!($item->value instanceof Expr\Variable) || !is_string($item->value->name)) {
                    throw new \RuntimeException('By-reference array items currently require a simple variable');
                }
                $refName = $item->value->name;
                $this->scope->setConstString($refName, null);
                $this->emitBoxVar($refName);
                $this->emitLoadVarRawIntoRax($refName);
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
                continue;
            }
            $asm->movRR(X64::R8, X64::RAX);
            $asm->movRFromBp(X64::RCX, $arrSlot);
            $asm->movRFromBp(X64::RDX, $keySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call(!empty($item->byRef) ? 'rt_array_bind_ref' : 'rt_array_set');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($arrSlot, X64::RAX);
        }
        $this->arrayBuildDepth--;
        $asm->movRFromBp(X64::RAX, $arrSlot);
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
                $this->emitStoreRaxRawToVar($target->name);
                $s->markBoxed($target->name);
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
                $asm->movRR(X64::R8, X64::RAX);
                $asm->movRFromBp(X64::RCX, $arrSlot);
                $asm->movRFromBp(X64::RDX, $keySlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_array_bind_ref');
                $asm->addImm(X64::RSP, 32);
                $asm->movToBp($arrSlot, X64::RAX);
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
                $this->emitStoreRaxRawToVar($target->name);
                $asm->label($refKeyDone);
                $s->markBoxed($target->name);
                // The destructured variable now aliases an array bucket;
                // detach its previous fact/alias state like a direct by-ref loop.
                $s->unlinkConstRefAlias($target->name);
                $s->setType($target->name, null);
                $s->setConstString($target->name, null);
                $s->setConstArray($target->name, null);
                $s->setConstInt($target->name, null);
                continue;
            }
            $asm->movRFromBp(X64::RCX, $arrSlot);
            $asm->movRFromBp(X64::RDX, $keySlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_get');
            $asm->addImm(X64::RSP, 32);
            if ($target instanceof Expr\Variable && is_string($target->name)) {
                $this->emitStoreRaxToVar($target->name);
                $s->setType($target->name, null);
                $s->setConstString($target->name, null);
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
            $asm->movRFromBp(X64::RAX, $valSlot);
        }
        $this->freeTemps(3);
    }

    // ---------------------------------------------------------------------
    // Objects: new, properties, methods
    // ---------------------------------------------------------------------
    /** @var array<string,string[]> enum name => implicit interfaces (UnitEnum/BackedEnum) */
    private $enumInterfaces = [];
    /** @var array<string,array<string,string>> enum name => case name => global data label */
    private $enumCaseGlobals = [];

    private function compileNew(Expr\New_ $node): void
    {
        $asm = $this->asm;
        if (!($node->class instanceof Node\Name)) {
            $cs = $this->constStringOf($node->class);
            if ($cs === null || $cs === '') {
                $this->unsupported($node);
                $asm->movImm(X64::RAX, Value::NULL_);
                return;
            }
            $node = new Expr\New_(new Node\Name(ltrim($cs, '\\')), $node->args);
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
        $this->currentClass = $oldClassCtx;
        $this->currentFunctionName = $oldFnCtx;
        $this->currentMethodName = $oldMethodCtx;
        $this->currentTraitName = $oldTraitCtx;

        // Constructor: $this in RCX, user args in RDX,R8,R9.
        if (isset($info['methods']['__construct'])) {
            $ctor = $info['methods']['__construct'];
            $ctorVariadic = !empty($ctor['variadic']);
            if ($this->hasSpreadArgs($node->args)) {
                $arrSlot = $this->buildArgsArray($node->args);
                $metaVal = count($ctor['params']) | ($ctorVariadic ? (1 << 20) : 0);
                $asm->leaRip(X64::RCX, $ctor['label']);
                $asm->movRFromBp(X64::RDX, $arrSlot);
                $asm->movImm(X64::R8, $metaVal);
                $asm->movRFromBp(X64::R9, $objSlot);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_apply_meth');
                $asm->addImm(X64::RSP, 32);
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
                    $arrSlot = $this->buildArgsArray($node->args);
                    $targetSlot = $this->allocTemps(1)[0];
                    $asm->movRFromBp(X64::R10, $objSlot);
                    $asm->movRFromMem32(X64::RAX, X64::R10, Value::OBJECT_CLASS_ID_OFFSET);
                    $asm->movImm(X64::R10, $this->methodSlots['__construct']);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movToBp($targetSlot, X64::RAX);
                    $meta = count($ctorParams) | ($variadic ? (1 << 20) : 0);
                    $this->emitApplyMeth($targetSlot, $arrSlot, $objSlot, $meta);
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
                    $arrSlot = $this->buildArgsArray($node->args);
                    $targetSlot = $this->allocTemps(1)[0];
                    $asm->movRFromBp(X64::RAX, $clsSlot);
                    $asm->movImm(X64::R10, $this->methodSlots['__construct']);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_dispatch');
                    $asm->addImm(X64::RSP, 32);
                    $asm->movToBp($targetSlot, X64::RAX);
                    $meta = count($ctorParams) | ($variadic ? (1 << 20) : 0);
                    $this->emitApplyMeth($targetSlot, $arrSlot, $objSlot, $meta);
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

    private function compileStaticPropertyFetch(Expr\StaticPropertyFetch $node): void
    {
        $asm = $this->asm;
        $label = $this->staticPropLabel($node);
        if ($label === null) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $asm->leaRip(X64::R10, $label);
        $asm->movRFromMem0(X64::RAX, X64::R10);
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

    private function compileStaticPropertyAssign(Expr\StaticPropertyFetch $target, ?Node $valueExpr, ?int $valueSlot = null, bool $share = true): void
    {
        $asm = $this->asm;
        $label = $this->staticPropLabel($target);
        $this->validateKnownStaticPropertyClassAssignment($target, $valueExpr);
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
        if ($share) {
            $asm->subImm(X64::RSP, 48);
            $asm->movToRsp32(32, X64::RAX);
            $asm->leaRip(X64::R10, $label);
            $asm->movRFromMem0(X64::RCX, X64::R10);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
            $asm->movRFromRsp32(X64::RAX, 32);
            $asm->addImm(X64::RSP, 48);
        }
        // The static property cell becomes an owner of an array/string value
        // unless the value already belongs to this write (ownership transfer).
        if ($share) $this->emitShareRax();
        $asm->leaRip(X64::R10, $label);
        $asm->movMem0FromR(X64::R10, X64::RAX);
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
            // Dynamic property name ($obj->$expr): compile the name to a
            // tagged string and use the same runtime by-name dispatcher.
            $tmp = $this->allocTemps(2);
            $this->compileExpr($node->var);
            $asm->movToBp($tmp[0], X64::RAX);
            $this->compileExpr($node->name);
            $this->convertRaxToString($this->inferClass($node->name));
            $asm->movToBp($tmp[1], X64::RAX);
            $asm->movRFromBp(X64::RCX, $tmp[0]);
            $asm->movRFromBp(X64::RDX, $tmp[1]);
            $asm->subImm(X64::RSP, 32);
            $asm->call('__aot_prop_get_dyn');
            $asm->addImm(X64::RSP, 32);
            $this->freeTemps(2);
            return;
        }
        $info = $this->classes[$cls];
        if (isset($info['propIndex'][$propName])) {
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
            $asm->movRFromMem32(X64::RAX, X64::RAX, $off);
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

    private function compilePropertyAssign(Expr\PropertyFetch $target, ?Node $valueExpr, ?int $valueSlot = null, bool $share = true): void
    {
        $asm = $this->asm;
        $propName = $target->name instanceof Node\Identifier
            ? $target->name->toString()
            : $this->constStringOf($target->name);
        $cls = $this->inferClass($target->var);
        if ($propName !== null && $cls !== null && isset($this->classes[$cls])) {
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
        // The property slot becomes an owner of an array/string value unless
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
                if ($share) {
                    $this->emitShareSlot($valSlot);
                    // emitShareSlot may clobber volatile registers. Reload the
                    // receiver before writing the first initialized value.
                    $asm->movRFromBp(X64::R10, $objSlot);
                }
                $asm->movRFromBp(X64::R11, $valSlot);
                $asm->movMem32FromR(X64::R10, $off, X64::R11);
                $asm->jmp($done);
                $asm->label($err);
                $this->emitThrowMessage("Cannot modify readonly property {$cls}::\${$propName}");
                $asm->label($done);
            } else {
                if ($share) {
                    $asm->movRFromBp(X64::R10, $objSlot);
                    $asm->movRFromMem32(X64::RCX, X64::R10, $off);
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_release');
                    $asm->addImm(X64::RSP, 32);
                }
                $asm->movRFromBp(X64::R10, $objSlot);
                $asm->movRFromBp(X64::R11, $valSlot);
                $asm->movMem32FromR(X64::R10, $off, X64::R11);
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

    private function compileMethodCall(Expr\MethodCall $node): void
    {
        $asm = $this->asm;
        if ($this->isFirstClassCallable($node->args)) {
            $this->compileFirstClassCallable($node);
            return;
        }
        if (!($node->name instanceof Node\Identifier)) {
            $dynName = $this->constStringOf($node->name);
            if ($dynName === null || $dynName === '') {
                $this->unsupported($node);
                $asm->movImm(X64::RAX, Value::NULL_);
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
            $this->freeTemps(1);           // args array temp
            $this->freeTemps(2);
            return;
        }
        if (!isset($this->methodSlots[$mname])) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $slot = $this->allocTemps(1)[0];
        $this->compileExpr($node->var);            // RAX = object ptr
        $asm->movToBp($slot, X64::RAX);
        if (!$this->emitMethodCallOnSlot($mname, $node->args, $slot, $cls)) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
        }
        $this->freeTemps(1);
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
    private function emitMethodCallOnSlot(string $mname, array $args, int $objSlot, ?string $cls): bool
    {
        $asm = $this->asm;
        $mname = strtolower($mname);
        if (!isset($this->methodSlots[$mname])) return false;
        $meta = null;
        if ($cls !== null && isset($this->classes[$cls]['methods'][$mname])) {
            $meta = $this->classes[$cls]['methods'][$mname];
        }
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
            if ($cls !== null) $byRef = $this->paramByRefFlags($meta['params']);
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
            $arrSlot = $this->buildArgsArray($args);
            $meta = $targetParams | ($variadic ? (1 << 20) : 0);
            $this->emitApplyMeth($targetSlot, $arrSlot, $objSlot, $meta);
            $this->freeTemps(2);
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

    private function compileStaticCall(Expr\StaticCall $node): void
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
                    return;
                }
                $clsExpr = new Node\Name(ltrim($cs, '\\'));
            }
            if (!($nameExpr instanceof Node\Identifier)) {
                $ns = $this->constStringOf($nameExpr);
                if ($ns === null || $ns === '') {
                    $this->unsupported($node);
                    $asm->movImm(X64::RAX, Value::NULL_);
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
            if ($this->emitMethodCallOnSlot($mname, $node->args, $thisSlot, $this->currentClass)) {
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
                $this->freeTemps(1);
                $this->freeTemps(1);
                return;
            }
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $meta = $this->classes[$cls]['methods'][$mname];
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
            // Late static binding: only methods whose body contains `new static`
            // consume the LSB class. Writing it here for every static call would
            // be clobbered by unrelated calls (e.g. self::init()).
            if (isset($this->methodsNeedingLsb[$meta['label']])) {
                $lsbId = $this->classes[$cls]['classId'] ?? Value::encodeInt(0);
                $asm->leaRip(X64::R10, '__aot_lsb_class');
                $asm->movImm(X64::RAX, $lsbId);
                $asm->movMem0FromR(X64::R10, X64::RAX);
            }
            if ($spread) {
                $this->emitApplyFn($meta['label'], $node->args, count($meta['params']), $variadic);
                return;
            }
            // Static method: no $this, args in RCX,RDX,R8,R9.
            $frame = $this->emitCallArgs($node->args, [X64::RCX, X64::RDX, X64::R8, X64::R9],
                count($meta['params']), $paramNames, $variadic, $byRef);
            $fix = $this->pendingRefFixups;
            $fixBase = $this->pendingRefTempBase;
            $asm->call($meta['label']);
            $asm->addImm(X64::RSP, $frame);
            if (!empty($fix)) $this->emitByRefFixups($fix, $fixBase);
            return;
        }
        // Instance method invoked via parent::/self:: — pass the current $this.
        if ($this->currentClass === null || !$this->scope->has('this')) {
            $this->unsupported($node);
            $asm->movImm(X64::RAX, Value::NULL_);
            return;
        }
        $slot = $this->allocTemps(1)[0];
        $asm->movRFromBp(X64::RAX, $this->scope->slot('this'));
        $asm->movToBp($slot, X64::RAX);
        if ($spread) {
            $arrSlot = $this->buildArgsArray($node->args);
            $metaVal = count($meta['params']) | ($variadic ? (1 << 20) : 0);
            $asm->leaRip(X64::RCX, $meta['label']);
            $asm->movRFromBp(X64::RDX, $arrSlot);
            $asm->movImm(X64::R8, $metaVal);
            $asm->movRFromBp(X64::R9, $slot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_apply_meth');
            $asm->addImm(X64::RSP, 32);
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
        $regs = [X64::RDX, X64::R8, X64::R9];
        foreach ($argSlots as $i => $slot) {
            if ($i < 3) $asm->movRFromBp($regs[$i], $slot);
        }
        $asm->subImm(X64::RSP, 32);
        $asm->callReg(X64::R11);
        $asm->addImm(X64::RSP, 32);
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
            if ($rawClass === 'static' && $this->scope->has('this')) {
                $this->compileExpr(new Expr\Variable('this'));
                $asm->movRR(X64::RCX, X64::RAX);
                $asm->subImm(X64::RSP, 32);
                $asm->call('__aot_class_name');
                $asm->addImm(X64::RSP, 32);
                return;
            }
            $this->emitLiteralString($cls);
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
            $asm->movRFromMem32(X64::RDX, X64::R10, 24);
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

        // Write code pointer in the closure payload.
        $asm->leaRip(X64::R11, $label);
        $asm->movRFromBp(X64::R10, $this->scope->scratch(1));
        $asm->movMem32FromR(X64::R10, Value::CLOSURE_CODE_OFFSET, X64::R11);

        // Copy captured values into the closure capture area. By-reference captures share
        // a box with the enclosing scope: box the outer variable, then copy
        // the box pointer itself (not the dereferenced value).
        foreach ($captures as $i => $capName) {
            if (isset($byRefSet[$capName])) {
                $this->emitBoxVar($capName);
                $this->emitLoadVarRawIntoRax($capName);
            } else {
                $this->emitLoadVarIntoRax($capName);
                // The closure object owns its captured values: share arrays.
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
            $sourceFound = $this->scope->label('assign_ref_var_source_found');
            $sourceReady = $this->scope->label('assign_ref_var_source_ready');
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
            $asm->jmp($sourceReady);
            $asm->label($sourceFound);
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, $sourceBase);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_array_ref_at');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp($boxSlot, X64::RAX);
            $asm->label($sourceReady);
            $this->emitLValueRawStore($node->expr->var, $sourceBase);
            $asm->movRFromBp(X64::RAX, $boxSlot);
            if ($this->scope->getGlobalAlias($target) !== null) {
                $this->emitStoreRaxRawToVar($target);
            } else {
                $asm->movToBp($this->scope->slot($target), X64::RAX);
            }
            $this->scope->markBoxed($target);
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
        if (!($node->var instanceof Expr\Variable) || !is_string($node->var->name)
            || !($node->expr instanceof Expr\Variable) || !is_string($node->expr->name)) {
            $this->unsupported($node);
            return;
        }
        $target = $node->var->name;
        $source = $node->expr->name;
        // Rebinding the target detaches it from its previous alias group;
        // the source group remains intact and the new pair then shares facts.
        if ($target !== $source) {
            $this->scope->unlinkConstRefAlias($target);
        }
        $this->scope->linkConstRefAliases($target, $source);
        $this->scope->setConstString($target, $this->scope->getConstString($source));
        $this->scope->setConstArray($target, $this->scope->getConstArray($source));
        $this->scope->setConstInt($target, $this->scope->getConstInt($source));
        if ($target === $source) {
            $this->emitBoxVar($target);
            return;
        }
        $this->emitBoxVar($source);
        $this->emitLoadVarRawIntoRax($source);          // box pointer (untagged)
        if ($this->scope->getGlobalAlias($target) !== null) {
            $this->emitStoreRaxRawToVar($target);
        } else {
            $asm->movToBp($this->scope->slot($target), X64::RAX);
        }
        $this->scope->markBoxed($target);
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
    private function compileCallUserFunc(Expr\FuncCall $node, bool $arrayArgs): bool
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
            $this->compileFuncCall(new Expr\FuncCall(new Node\Name($fn), $callArgs));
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
                    new Node\Identifier($mname), $callArgs));
                return true;
            }
            $this->compileMethodCall(new Expr\MethodCall($receiver, new Node\Identifier($mname), $callArgs));
            return true;
        }
        $invokeCls = $this->inferClass($cb);
        $isCallableExpr = $cb instanceof Expr\Closure || $cb instanceof Expr\ArrowFunction
            || $this->isFirstClassCallableExpr($cb)
            || ($cb instanceof Expr\Variable && is_string($cb->name) && $this->scope->isClosureVar($cb->name))
            || ($invokeCls !== null && isset($this->classes[$invokeCls]['methods']['__invoke']));
        if ($isCallableExpr) {
            $this->compileFuncCall(new Expr\FuncCall($cb, $callArgs));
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
    private function emitUnwind(int $targetDepth, bool $preserveRax = false): void
    {
        $asm = $this->asm;
        $savedDepth = $this->tryDepth;
        $needsFinally = false;
        for ($d = $savedDepth; $d > $targetDepth; $d--) {
            if (isset($this->finallyByDepth[$d])) { $needsFinally = true; break; }
        }
        $valueSlot = null;
        if ($preserveRax && $needsFinally) {
            $valueSlot = $this->scope->scratch(3);
            $asm->movToBp($valueSlot, X64::RAX);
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
        if ($valueSlot !== null) $asm->movRFromBp(X64::RAX, $valueSlot);
        $this->tryDepth = $savedDepth;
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

        $depthIndex = min($outerDepth, 4);
        $excSlot = $s->scratch(20 + $depthIndex * 2);
        $savedExcSlot = $s->scratch(21 + $depthIndex * 2);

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
            // Exception value was saved globally by rt_throw.
            $asm->leaRip(X64::R10, '__aot_exc');
            $asm->movRFromMem0(X64::RAX, X64::R10);
            $asm->movToBp($excSlot, X64::RAX);

            $catches = [];
            foreach ($node->catches as $catch) {
                $catches[] = [$catch, $s->label('catch_body')];
            }
            // Type dispatch.
            foreach ($catches as [$catch, $bodyLabel]) {
                $this->compileCatchCheck($catch, $bodyLabel, $excSlot);
            }
            // No catch matched.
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
                if ($catch->var instanceof Expr\Variable && is_string($catch->var->name)) {
                    $s->declare($catch->var->name);
                    $asm->movRFromBp(X64::RAX, $excSlot);
                    $this->emitStoreRaxToVar($catch->var->name);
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
                    // Exceptions inside catch still need to run finally.
                    $asm->leaRip(X64::RCX, $finallyExc);
                    $asm->zero(X64::RDX); // ordinary exception continuation only
                    $asm->subImm(X64::RSP, 32);
                    $asm->call('rt_try_push');
                    $asm->addImm(X64::RSP, 32);
                    $this->tryDepth = $outerDepth + 1;
                    $this->finallyByDepth[$outerDepth + 1] = $node->finally->stmts;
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
            $asm->leaRip(X64::R10, '__aot_exc');
            $asm->movRFromMem0(X64::RAX, X64::R10);
            $asm->movToBp($savedExcSlot, X64::RAX);
            $this->compileStatements($node->finally->stmts);
            $asm->movRFromBp(X64::RCX, $savedExcSlot);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_throw');
            $asm->addImm(X64::RSP, 32);
        }
        $asm->label($end);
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
    private function injectBuiltinExceptions(array $ast): array
    {
        $existing = [];
        foreach ($ast as $n) {
            if ($n instanceof Stmt\ClassLike) $existing[$n->name->toString()] = true;
        }
        $src = '<?php'
            . ' interface Throwable { public function getMessage(); public function getCode(); }'
            . ' class Exception implements Throwable {'
            . '   public $message; public $code;'
            . '   function __construct($message) { $this->message = $message; }'
            . '   function getMessage() { return $this->message; }'
            . '   function getCode() { return $this->code; }'
            . ' }'
            . ' class RuntimeException extends Exception {}'
            . ' class LogicException extends Exception {}'
            . ' class InvalidArgumentException extends LogicException {}'
            . ' class Error implements Throwable {'
            . '   public $message; public $code;'
            . '   function __construct($message) { $this->message = $message; }'
            . '   function getMessage() { return $this->message; }'
            . '   function getCode() { return 0; }'
            . ' }'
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
            . '   public function rewind(): void { __aot_gen_rewind($this); }'
            . '   public function valid(): bool { return __aot_gen_valid($this); }'
            . '   public function current(): mixed { return __aot_gen_current($this); }'
            . '   public function key(): mixed { return __aot_gen_key($this); }'
            . '   public function next(): void { __aot_gen_next($this); }'
            . '   public function send($value) { return __aot_gen_send($this, $value); }'
            . '   public function throw($exception) { return __aot_gen_throw($this, $exception); }'
            . '   public function getReturn() { return __aot_gen_getreturn($this); }'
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
        $parser = (new \PhpParser\ParserFactory())->createForNewestSupportedVersion();
        try {
            $extra = $parser->parse($src) ?? [];
        } catch (\PhpParser\Error $e) {
            $extra = [];
        }
        $prepend = [];
        foreach ($extra as $n) {
            if ($n instanceof Stmt\ClassLike && !isset($existing[$n->name->toString()])) {
                $prepend[] = $n;
            }
        }
        return array_merge($prepend, $ast);
    }

    /**
     * Collect variable names referenced by `global $x;` anywhere in the
     * program (functions, methods, closures) and assign each a writable data
     * slot shared between top-level code and routines.
     */
    private function collectGlobalVars(array $ast): void
    {
        $stack = [];
        foreach ($ast as $sn) $stack[] = $sn;
        while (!empty($stack)) {
            $n = array_pop($stack);
            if (!($n instanceof Node)) continue;
            if ($n instanceof Stmt\Global_) {
                foreach ($n->vars as $v) {
                    if ($v instanceof Expr\Variable && is_string($v->name)) {
                        $name = $v->name;
                        if (!isset($this->globalVars[$name])) {
                            $label = '__aot_global_' . ($this->anonCounter++);
                            $this->globalVars[$name] = $label;
                            $this->data->add(str_repeat("\0", 8), $label);
                        }
                    }
                }
            }
            foreach ($this->subNodeNames($n) as $sub) {
                $vv = $n->$sub;
                if ($vv instanceof Node) $stack[] = $vv;
                elseif (is_array($vv)) {
                    foreach ($vv as $item) if ($item instanceof Node) $stack[] = $item;
                }
            }
        }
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
        if ($real === false) $real = $resolved;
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
        if ($embeddedStdlib !== null) {
            // Included files may wrap declarations in Stmt\Namespace_ nodes;
            // walk the complete AST rather than inspecting only top-level
            // statements, otherwise Stdlib::SOURCE remains the placeholder.
            $restoreStack = $ast ?? [];
            while (!empty($restoreStack)) {
                $candidate = array_pop($restoreStack);
                if (!($candidate instanceof Node)) continue;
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
        if ($real === false) $real = $path;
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
                && ($expr->args[1]->value instanceof Scalar\LNumber
                    || $expr->args[1]->value instanceof Scalar\Int_)) {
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
                if ($real === false) $real = $resolved;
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
            } elseif ($n instanceof Expr\MethodCall || $n instanceof Expr\NullsafeMethodCall
                || $n instanceof Expr\StaticCall) {
                if ($n->name instanceof Node\Identifier) {
                    $m = strtolower($n->name->toString());
                    // The same method name can occur at many call sites. Its
                    // conservative by-reference signature is the union across
                    // all known classes, so compute it once per compilation.
                    if (!isset($this->methodByRefCache[$m])) {
                        $any = [];
                        foreach ($this->classes as $info) {
                            if (isset($info['methods'][$m])) {
                                $fl = $this->paramByRefFlags($info['methods'][$m]['params']);
                                foreach ($fl as $idx => $b) if ($b) $any[$idx] = true;
                            }
                        }
                        $this->methodByRefCache[$m] = $any;
                    }
                    $any = $this->methodByRefCache[$m];
                    if (!empty($any)) {
                        foreach ($n->args as $i => $arg) {
                            if ($arg instanceof Node\Arg && !empty($any[$i])
                                && $arg->value instanceof Expr\Variable && is_string($arg->value->name)) {
                                $names[$arg->value->name] = true;
                            }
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
            if (!$scope->isBoxed($name)) $this->emitBoxVar($name);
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
