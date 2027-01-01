<?php
require '../vendor/nikic/php-parser/lib/PhpParser/Comment.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Comment/Doc.php';
require '../vendor/nikic/php-parser/lib/PhpParser/ConstExprEvaluationException.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Error.php';
require '../vendor/nikic/php-parser/lib/PhpParser/ErrorHandler.php';
require '../vendor/nikic/php-parser/lib/PhpParser/ErrorHandler/Collecting.php';
require '../vendor/nikic/php-parser/lib/PhpParser/ErrorHandler/Throwing.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Internal/DiffElem.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Internal/Differ.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Internal/TokenPolyfill.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Internal/TokenStream.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/Emulative.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/AsymmetricVisibilityTokenEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/AttributeEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/EnumTokenEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/ExplicitOctalEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/FnTokenEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/KeywordEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/MatchTokenEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/NullsafeTokenEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/PipeOperatorEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/PropertyTokenEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/ReadonlyFunctionTokenEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/ReadonlyTokenEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/ReverseEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/TokenEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Lexer/TokenEmulator/VoidCastEmulator.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Modifiers.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NameContext.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Arg.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/ArgPlaceholder.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/ArrayItem.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Attribute.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/AttributeGroup.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/ClosureUse.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/ComplexType.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Const_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/DeclareItem.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/ArrayDimFetch.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/ArrayItem.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Array_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/ArrowFunction.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Assign.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp/BitwiseAnd.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp/BitwiseOr.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp/BitwiseXor.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp/Coalesce.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp/Concat.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp/Div.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp/Minus.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp/Mod.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp/Mul.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp/Plus.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp/Pow.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp/ShiftLeft.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignOp/ShiftRight.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/AssignRef.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/BitwiseAnd.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/BitwiseOr.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/BitwiseXor.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/BooleanAnd.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/BooleanOr.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Coalesce.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Concat.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Div.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Equal.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Greater.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/GreaterOrEqual.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Identical.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/LogicalAnd.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/LogicalOr.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/LogicalXor.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Minus.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Mod.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Mul.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/NotEqual.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/NotIdentical.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Pipe.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Plus.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Pow.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/ShiftLeft.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/ShiftRight.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Smaller.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/SmallerOrEqual.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BinaryOp/Spaceship.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BitwiseNot.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/BooleanNot.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/CallLike.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Cast.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Cast/Array_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Cast/Bool_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Cast/Double.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Cast/Int_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Cast/Object_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Cast/String_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Cast/Unset_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Cast/Void_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/ClassConstFetch.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Clone_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Closure.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/ClosureUse.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/ConstFetch.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Empty_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Error.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/ErrorSuppress.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Eval_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Exit_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/FuncCall.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Include_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Instanceof_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Isset_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/List_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Match_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/MethodCall.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/New_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/NullsafeMethodCall.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/NullsafePropertyFetch.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/PostDec.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/PostInc.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/PreDec.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/PreInc.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Print_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/PropertyFetch.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/ShellExec.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/StaticCall.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/StaticPropertyFetch.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Ternary.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Throw_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/UnaryMinus.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/UnaryPlus.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Variable.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/YieldFrom.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Expr/Yield_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/FunctionLike.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Identifier.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/InterpolatedStringPart.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/IntersectionType.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/MatchArm.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Name.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Name/FullyQualified.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Name/Relative.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/NullableType.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Param.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/PropertyHook.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/PropertyItem.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/DNumber.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/Encapsed.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/EncapsedStringPart.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/Float_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/Int_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/InterpolatedString.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/LNumber.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/MagicConst.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/MagicConst/Class_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/MagicConst/Dir.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/MagicConst/File.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/MagicConst/Function_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/MagicConst/Line.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/MagicConst/Method.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/MagicConst/Namespace_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/MagicConst/Property.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/MagicConst/Trait_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Scalar/String_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/StaticVar.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Block.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Break_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Case_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Catch_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/ClassConst.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/ClassLike.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/ClassMethod.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Class_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Const_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Continue_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/DeclareDeclare.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Declare_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Do_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Echo_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/ElseIf_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Else_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/EnumCase.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Enum_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Expression.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Finally_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/For_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Foreach_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Function_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Global_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Goto_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/GroupUse.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/HaltCompiler.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/If_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/InlineHTML.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Interface_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Label.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Namespace_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Nop.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Property.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/PropertyProperty.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Return_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/StaticVar.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Static_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Switch_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/TraitUse.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/TraitUseAdaptation.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/TraitUseAdaptation/Alias.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/TraitUseAdaptation/Precedence.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Trait_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/TryCatch.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Unset_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/UseUse.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/Use_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/Stmt/While_.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/UnionType.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/UseItem.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/VarLikeIdentifier.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Node/VariadicPlaceholder.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NodeAbstract.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NodeFinder.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NodeTraverser.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NodeTraverserInterface.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NodeVisitor.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NodeVisitor/CloningVisitor.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NodeVisitor/CommentAnnotatingVisitor.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NodeVisitor/FindingVisitor.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NodeVisitor/FirstFindingVisitor.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NodeVisitor/NameResolver.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NodeVisitor/NodeConnectingVisitor.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NodeVisitor/ParentConnectingVisitor.php';
require '../vendor/nikic/php-parser/lib/PhpParser/NodeVisitorAbstract.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Parser.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Parser/Php7.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Parser/Php8.php';
require '../vendor/nikic/php-parser/lib/PhpParser/ParserAbstract.php';
require '../vendor/nikic/php-parser/lib/PhpParser/ParserFactory.php';
require '../vendor/nikic/php-parser/lib/PhpParser/PhpVersion.php';
require '../vendor/nikic/php-parser/lib/PhpParser/Token.php';
require '../vendor/nikic/php-parser/lib/PhpParser/compatibility_tokens.php';
require '../src/Compiler/Value.php';
require '../src/Compiler/Scope.php';
require '../src/Compiler/DataSection.php';
require '../src/Backend/Buffer.php';
require '../src/Backend/X64.php';
require '../src/Backend/PE.php';
require '../src/Backend/ELF.php';
require '../src/Compiler/Runtime.php';
require '../src/Compiler/GeneratorRuntime.php';
require '../src/Compiler/AsyncRuntime.php';
require '../src/Compiler/ThreadRuntime.php';
require '../src/Compiler/SocketRuntime.php';
require '../src/Compiler/NetRuntime.php';
require '../src/Compiler/PdoRuntime.php';
require '../src/Compiler/RedisRuntime.php';
require '../src/Compiler/FloatRuntime.php';
require '../src/Compiler/ObRuntime.php';
require '../src/Compiler/FsMetaRuntime.php';
require '../src/Compiler/ProcRuntime.php';
require '../src/Compiler/Stdlib.php';
require '../src/Compiler/Compiler.php';
$av = argv();
// Optional --target=linux|elf|pe|windows and --timings flags; remaining args are input, output.
$target = 'pe';
$timingEnabled = false;
$pos = [];
foreach ($av as $a) {
    if ($a === '--timings') { $timingEnabled = true; continue; }
    if ($a === '--target=linux' || $a === '--target=elf') { $target = 'elf'; continue; }
    if ($a === '--target=pe' || $a === '--target=windows') { $target = 'pe'; continue; }
    $pos[] = $a;
}
$input = isset($pos[1]) ? $pos[1] : 'tests/_stage2_target.php';
$out = isset($pos[2]) ? $pos[2] : 'tests/_stage2.exe';
$root = ($target === 'elf') ? '' : 'E:/study/aot/';
$compilePhase = 'START';
$compilePhaseAt = microtime(true);
$traceCompilePhase = function ($event) use (&$compilePhase, &$compilePhaseAt, $timingEnabled) {
    if (!$timingEnabled) return;
    $now = microtime(true);
    echo 'AOT_COMPILE_PHASE:' . $compilePhase . '->' . $event . ':' .
        ($now - $compilePhaseAt) . ';';
    $compilePhase = $event;
    $compilePhaseAt = $now;
};
$traceCompilePhase('READ');
$code = file_get_contents($root . $input);
if ($code === false) { echo 'NOINPUT:' . $input . ';'; exit(1); }
$traceCompilePhase('LEXER');
$lexer = new \PhpParser\Lexer();
$parser = new \PhpParser\Parser\Php8($lexer);
$traceCompilePhase('PARSE');
try {
    $ast = $parser->parse($code);
} catch (\Throwable $e) {
    echo 'PARSEFAIL:' . $e->getMessage() . ';';
    exit(2);
}
if ($ast === null) { echo 'PARSEFAIL;'; exit(1); }
$traceCompilePhase('PARSED');
$asm = new \Aot\Backend\X64();
$data = new \Aot\Compiler\DataSection();
$compiler = new \Aot\Compiler\Compiler($asm, $data, $target);
// One-shot CLI build: skip compile-only metadata teardown and exit directly
// via the OS so the native runtime does not walk and release ~400k entries.
$compiler->releaseCompileMetadata = false;
// Resolve __DIR__-relative includes against the target's own directory, like
// bin/aot does. Using a fixed directory breaks any target whose requires use
// __DIR__ (e.g. vendor/nikic/php-parser/Lexer.php).
$realInput = $root . $input;
$compiler->setBaseDir(dirname($realInput), $realInput);
// Optional phase timing for the native self-host compiler. Keep this disabled
// by default so ordinary builds and fixed-point output remain unchanged.
$traceCompilePhase('COMPILER_SETUP');
if ($timingEnabled) {
    $compiler->phaseTraceCb = function ($event) use ($traceCompilePhase) {
        if (strncmp($event, 'P', 1) === 0) $traceCompilePhase($event);
    };
}
// Optional method-level profiling to identify expensive class-method emission
// inside P9->P10. Disabled by default; it does not affect generated output.
if (getenv('AOT_METHOD_TIMINGS') === '1') {
    $methodStarted = 0.0;
    $methodName = '';
    $methodProfile = [];
    $routinePhaseStarted = 0.0;
    $routinePhaseName = '';
    $routinePhaseProfile = [];
    $routinePhaseCounts = [];
    $routinePhaseMethodProfile = [];
    $routinePhaseMethodCounts = [];
    $closureStarted = 0.0;
    $closureIndex = -1;
    $closureProfile = [];
    $initStarted = 0.0;
    $initName = '';
    $initProfile = [];
    $statementStack = [];
    $statementProfile = [];
    $statementExclusiveProfile = [];
    $statementCounts = [];
    $expressionStack = [];
    $expressionProfile = [];
    $expressionExclusiveProfile = [];
    $expressionCounts = [];
    $dynamicDispatchProfile = [];
    $compiler->traceCb = function ($event) use (
        &$methodStarted, &$methodName, &$methodProfile,
        &$routinePhaseStarted, &$routinePhaseName, &$routinePhaseProfile, &$routinePhaseCounts,
        &$routinePhaseMethodProfile, &$routinePhaseMethodCounts,
        &$closureStarted, &$closureIndex, &$closureProfile,
        &$initStarted, &$initName, &$initProfile,
        &$statementStack, &$statementProfile, &$statementExclusiveProfile, &$statementCounts,
        &$expressionStack, &$expressionProfile, &$expressionExclusiveProfile, &$expressionCounts,
        &$dynamicDispatchProfile
    ) {
        $now = microtime(true);
        if (strncmp($event, 'DY:', 3) === 0) {
            $parts = explode(':', $event, 3);
            $key = ($parts[1] ?? 'unknown') . ':' . ($parts[2] ?? '0');
            $dynamicDispatchProfile[$key] = ($dynamicDispatchProfile[$key] ?? 0) + 1;
        }
        // Nested statement/expression stacks separate inclusive cost from the
        // time spent in the node itself, excluding descendants of the same kind.
        if (strncmp($event, 'ST+', 3) === 0) {
            $statementStack[] = [substr($event, 3), $now, 0.0];
        } elseif ($event === 'ST-' && $statementStack !== []) {
            $frame = array_pop($statementStack);
            $statementClass = $frame[0];
            $elapsed = $now - $frame[1];
            $exclusive = max(0.0, $elapsed - $frame[2]);
            if (!isset($statementProfile[$statementClass])) $statementProfile[$statementClass] = 0.0;
            if (!isset($statementExclusiveProfile[$statementClass])) $statementExclusiveProfile[$statementClass] = 0.0;
            if (!isset($statementCounts[$statementClass])) $statementCounts[$statementClass] = 0;
            $statementProfile[$statementClass] += $elapsed;
            $statementExclusiveProfile[$statementClass] += $exclusive;
            $statementCounts[$statementClass]++;
            $parentIndex = count($statementStack) - 1;
            if ($parentIndex >= 0) $statementStack[$parentIndex][2] += $elapsed;
        } elseif (strncmp($event, 'EX+', 3) === 0) {
            $expressionStack[] = [substr($event, 3), $now, 0.0];
        } elseif (strncmp($event, 'EX-', 3) === 0 && $expressionStack !== []) {
            $frame = array_pop($expressionStack);
            $expressionClass = $frame[0];
            $elapsed = $now - $frame[1];
            $exclusive = max(0.0, $elapsed - $frame[2]);
            if (!isset($expressionProfile[$expressionClass])) $expressionProfile[$expressionClass] = 0.0;
            if (!isset($expressionExclusiveProfile[$expressionClass])) $expressionExclusiveProfile[$expressionClass] = 0.0;
            if (!isset($expressionCounts[$expressionClass])) $expressionCounts[$expressionClass] = 0;
            $expressionProfile[$expressionClass] += $elapsed;
            $expressionExclusiveProfile[$expressionClass] += $exclusive;
            $expressionCounts[$expressionClass]++;
            $parentIndex = count($expressionStack) - 1;
            if ($parentIndex >= 0) $expressionStack[$parentIndex][2] += $elapsed;
        }
        if (strncmp($event, 'M+', 2) === 0) {
            $methodName = substr($event, 2);
            $methodStarted = $now;
            $routinePhaseStarted = 0.0;
            $routinePhaseName = '';
        } elseif (strncmp($event, 'R', 1) === 0 && $methodStarted > 0.0) {
            if ($routinePhaseName !== '' && $routinePhaseStarted > 0.0) {
                if (!isset($routinePhaseProfile[$routinePhaseName])) $routinePhaseProfile[$routinePhaseName] = 0.0;
                if (!isset($routinePhaseCounts[$routinePhaseName])) $routinePhaseCounts[$routinePhaseName] = 0;
                $elapsed = $now - $routinePhaseStarted;
                $routinePhaseProfile[$routinePhaseName] += $elapsed;
                $routinePhaseCounts[$routinePhaseName]++;
                if (!isset($routinePhaseMethodProfile[$routinePhaseName])) $routinePhaseMethodProfile[$routinePhaseName] = [];
                if (!isset($routinePhaseMethodCounts[$routinePhaseName])) $routinePhaseMethodCounts[$routinePhaseName] = [];
                $routinePhaseMethodProfile[$routinePhaseName][$methodName] =
                    ($routinePhaseMethodProfile[$routinePhaseName][$methodName] ?? 0.0) + $elapsed;
                $routinePhaseMethodCounts[$routinePhaseName][$methodName] =
                    ($routinePhaseMethodCounts[$routinePhaseName][$methodName] ?? 0) + 1;
            }
            $routinePhaseName = $event;
            $routinePhaseStarted = $now;
        } elseif ($event === 'M-' && $methodStarted > 0.0) {
            if ($routinePhaseName !== '' && $routinePhaseStarted > 0.0) {
                if (!isset($routinePhaseProfile[$routinePhaseName])) $routinePhaseProfile[$routinePhaseName] = 0.0;
                if (!isset($routinePhaseCounts[$routinePhaseName])) $routinePhaseCounts[$routinePhaseName] = 0;
                $elapsed = $now - $routinePhaseStarted;
                $routinePhaseProfile[$routinePhaseName] += $elapsed;
                $routinePhaseCounts[$routinePhaseName]++;
                if (!isset($routinePhaseMethodProfile[$routinePhaseName])) $routinePhaseMethodProfile[$routinePhaseName] = [];
                if (!isset($routinePhaseMethodCounts[$routinePhaseName])) $routinePhaseMethodCounts[$routinePhaseName] = [];
                $routinePhaseMethodProfile[$routinePhaseName][$methodName] =
                    ($routinePhaseMethodProfile[$routinePhaseName][$methodName] ?? 0.0) + $elapsed;
                $routinePhaseMethodCounts[$routinePhaseName][$methodName] =
                    ($routinePhaseMethodCounts[$routinePhaseName][$methodName] ?? 0) + 1;
            }
            $routinePhaseStarted = 0.0;
            $routinePhaseName = '';
            $elapsed = $now - $methodStarted;
            if (!isset($methodProfile[$methodName])) $methodProfile[$methodName] = 0.0;
            $methodProfile[$methodName] += $elapsed;
            $methodStarted = 0.0;
        } elseif (strncmp($event, 'C+', 2) === 0) {
            $closureIndex = (int) substr($event, 2);
            $closureStarted = $now;
        } elseif ($event === 'C-' && $closureStarted > 0.0) {
            $closureProfile[$closureIndex] = $now - $closureStarted;
            $closureStarted = 0.0;
        } elseif (strncmp($event, 'I+', 2) === 0) {
            $initName = substr($event, 2);
            $initStarted = $now;
        } elseif (strncmp($event, 'I-', 2) === 0 && $initStarted > 0.0) {
            $initProfile[$initName] = $now - $initStarted;
            $initStarted = 0.0;
        }
    };
}
try {
    $compiler->compileProgram($ast);
    if (isset($methodProfile)) {
        arsort($methodProfile, SORT_NUMERIC);
        $shown = 0;
        foreach ($methodProfile as $name => $seconds) {
            echo 'AOT_METHOD_TIMING:' . $seconds . ':' . $name . ';';
            if (++$shown >= 25) break;
        }
        echo 'AOT_METHOD_TIMING_COUNT:' . count($methodProfile) . ';';
        arsort($statementProfile, SORT_NUMERIC);
        $shown = 0;
        foreach ($statementProfile as $name => $seconds) {
            echo 'AOT_STATEMENT_TIMING_INCLUSIVE:' . $seconds . ':' . $name . ':' .
                ($statementCounts[$name] ?? 0) . ';';
            if (++$shown >= 30) break;
        }
        arsort($statementExclusiveProfile, SORT_NUMERIC);
        $shown = 0;
        foreach ($statementExclusiveProfile as $name => $seconds) {
            echo 'AOT_STATEMENT_TIMING_EXCLUSIVE:' . $seconds . ':' . $name . ':' .
                ($statementCounts[$name] ?? 0) . ';';
            if (++$shown >= 30) break;
        }
        echo 'AOT_STATEMENT_TIMING_COUNT:' . array_sum($statementCounts) . ';';
        arsort($expressionProfile, SORT_NUMERIC);
        $shown = 0;
        foreach ($expressionProfile as $name => $seconds) {
            echo 'AOT_EXPRESSION_TIMING_INCLUSIVE:' . $seconds . ':' . $name . ':' .
                ($expressionCounts[$name] ?? 0) . ';';
            if (++$shown >= 30) break;
        }
        arsort($expressionExclusiveProfile, SORT_NUMERIC);
        $shown = 0;
        foreach ($expressionExclusiveProfile as $name => $seconds) {
            echo 'AOT_EXPRESSION_TIMING_EXCLUSIVE:' . $seconds . ':' . $name . ':' .
                ($expressionCounts[$name] ?? 0) . ';';
            if (++$shown >= 30) break;
        }
        echo 'AOT_EXPRESSION_TIMING_COUNT:' . array_sum($expressionCounts) . ';';
        foreach ($dynamicDispatchProfile as $key => $count) {
            echo 'AOT_DYNAMIC_DISPATCH_PROFILE:' . $count . ':' . $key . ';';
        }
        foreach ($routinePhaseProfile as $name => $seconds) {
            echo 'AOT_ROUTINE_PHASE_TIMING:' . $seconds . ':' . $name . ':' .
                ($routinePhaseCounts[$name] ?? 0) . ';';
        }
        // Identify the individual routines dominating body lowering and GC metadata.
        foreach (['R4', 'R6'] as $phaseName) {
            $phaseProfile = $routinePhaseMethodProfile[$phaseName] ?? [];
            arsort($phaseProfile, SORT_NUMERIC);
            $shown = 0;
            foreach ($phaseProfile as $name => $seconds) {
                echo 'AOT_ROUTINE_PHASE_METHOD_TIMING:' . $phaseName . ':' . $seconds . ':' . $name . ':' .
                    ($routinePhaseMethodCounts[$phaseName][$name] ?? 0) . ';';
                if (++$shown >= 20) break;
            }
        }
        arsort($closureProfile, SORT_NUMERIC);
        $shown = 0;
        foreach ($closureProfile as $index => $seconds) {
            echo 'AOT_CLOSURE_TIMING:' . $seconds . ':' . $index . ';';
            if (++$shown >= 20) break;
        }
        echo 'AOT_CLOSURE_TIMING_COUNT:' . count($closureProfile) . ';';
        foreach ($initProfile as $name => $seconds) {
            echo 'AOT_INIT_TIMING:' . $seconds . ':' . $name . ';';
        }
    }
} catch (\Throwable $e) {
    echo 'CFAIL:' . $e->getMessage() . ';';
    exit(2);
}
$imports = \Aot\Compiler\Runtime::imports($target);
$code2 = $asm->code();

        echo 'STAGE2_LAYOUT:code_bytes=' . strlen($code2) .
    ' data_bytes=' . strlen($data->blob()) .
    ' data_size=' . $data->size() .
    ' data_items=' . count($data->labelNames()) .
    ' imports=' . count($imports) .
    ' labels=' . $asm->labelCount() . ';';
if (getenv('AOT_DEBUG_TRACE')) {
    echo "\n";
    $traceNames = $data->labelNames();
    $traceOffsets = $data->labelOffsetList();
    $traceCount = count($traceNames);
    for ($traceIndex = 0; $traceIndex < $traceCount; $traceIndex++) {
        // The first layout divergence is within the first 32 data entries.
        // Emit that prefix in full, then retain sparse checkpoints to keep
        // large self-host diagnostic logs bounded.
        if ($traceIndex >= 64 && ($traceIndex % 16) !== 0) continue;
        $traceNext = ($traceIndex + 1 < $traceCount) ? $traceOffsets[$traceIndex + 1] : $data->size();
        echo 'AOT_DATA_CHECKPOINT:' . $traceIndex . ':' . $traceNames[$traceIndex] . ':' .
            $traceOffsets[$traceIndex] . ':' . ($traceNext - $traceOffsets[$traceIndex]) . ";\n";
    }
    echo 'AOT_TRACE code_bytes=' . strlen($code2) .
        ' data_bytes=' . strlen($data->blob()) .
        ' data_size=' . $data->size() .
        ' data_items=' . $traceCount .
        ' imports=' . count($imports) .
        ' labels=' . $asm->labelCount() . ";\n";
}
if ($target === 'elf') {
    $traceCompilePhase('ELF_LAYOUT');
    $layout = \Aot\Backend\ELF::layout($imports, strlen($code2), strlen($data->blob()));
    $dataBase = $layout['dataFileOff'];
    // DataSection::offsets() builds a string-keyed PHP array, which is O(n^2)
    // in the native runtime and stalls on ~400k self-host data labels. Pass
    // the parallel vectors directly to X64::link()'s O(n) hash index instead.
    $traceCompilePhase('LINK');
    $asm->link(0x1000, [], $data->labelNames(), $data->labelOffsetList(), $dataBase);
    $traceCompilePhase('CODE');
    $code2 = $asm->code();
    $traceCompilePhase('ELF_BUILD');
    $exe = \Aot\Backend\ELF::build($code2, $imports, $data->blob(), $asm->labelOffset('_start'));
    $traceCompilePhase('WRITE');
} else {
    $layout = \Aot\Backend\PE::layout($imports, strlen($code2));
    $ov = $layout['iatRvas'];
    $dataBase = $layout['rdataRva'] + $layout['userDataOffset'];
    $asm->link(0x1000, $ov, $data->labelNames(), $data->labelOffsetList(), $dataBase);
    $code2 = $asm->code();
    $exe = \Aot\Backend\PE::build($code2, $imports, $data->blob(), $layout['iatRvas'], $asm->labelOffset('_start'));
}
file_put_contents($root . $out, $exe);
echo 'STAGE2:' . strlen($exe) . ';';
exit(0);
