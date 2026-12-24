# 设计说明

## 1. 为什么是"机器码"而不是字节码

用户要求"像汇编一样，直接执行"。因此本项目的产物是**原生 x86-64 指令**，由 CPU 直接执行，不存在操作码分发循环（没有 VM）。每条指令由 `X64` 编码器逐字节生成，例如：

- `mov rax, imm64` → `48 B8 <8 bytes>`
- `add rax, r10` → `4C 01 D0`（使用 r/m←r 形式，ModRM 中 reg=src, rm=dst）
- `call rel32` → `E8 <disp32>`

## 2. 调用约定

生成代码与运行时统一使用 Windows x64 ABI 的寄存器传参顺序：`RCX, RDX, R8, R9`，返回值 `RAX`，调用方预留 32 字节 shadow space。

栈对齐规则（这是实现中最易出错的地方）：
- 函数入口 `RSP ≡ 8 (mod 16)`（CALL 压入了返回地址）
- 带 `push rbp` prologue 的函数，prologue 后 `RSP ≡ 0`，因此调用点用 `sub rsp, 32` 保持对齐
- 无 prologue 的叶子辅助函数，用 `sub rsp, 40` 从 8 对齐到 0

**多参数与默认参数**：
- 超过寄存器数量的参数（用户函数第 5 个起；实例方法/构造器第 4 个用户参数起；闭包第 4 个参数起）放在调用方 32 字节 shadow space 之后：callee 通过 `[rbp + 48 + k*8]` 读取。若栈参数个数为奇数，调用方在求值前先 `sub rsp, 8` 补对齐，使 `call` 前仍满足 `RSP ≡ 0 (mod 16)`。
- 缺失的尾部参数（含超过 4 个的栈参数）由调用方填入哨兵 `Value::UNDEF_ (0x0E)`；调用点能从静态函数/方法签名得到参数总数时，会补齐到声明个数。被调函数入口先把所有参数槽从寄存器/栈载入，再对所有 `UNDEF_` 槽按声明顺序求值默认表达式（因此默认表达式可引用前面的参数）；无默认值的未传参数归一为 `NULL`。
- 默认表达式中的变量会加入 `predeclareVariables` 扫描，避免访问未分配槽位。

**可变参数与实参展开**：
- 声明末尾 `...$rest` 的被调函数在入口统一经 `emitParamBinding()` 绑定参数：普通参数按寄存器/栈读取，variadic 参数创建数组后依次追加寄存器暂存值与栈槽实参，遇 `UNDEF_` 哨兵立即结束；`applyParamDefaults()` 跳过 variadic 参数。
- 调用点参数含 `unpack`（`f(...$arr)`）时，先逐实参构造 PHP 实参数组（`rt_array_append` 追加单值、`rt_array_extend` 展开数组），再调用运行时 `rt_apply_fn`（函数/闭包/静态方法）或 `rt_apply_meth`（实例方法）。`rt_apply_fn(code, argsArray, meta, extra)` / `rt_apply_meth(code, argsArray, meta, thisObj)` 由 `meta = targetParams | (variadic ? 1<<20 : 0)` 与 `argsArray` 实际条目数决定寄存器与栈槽布局：缺失槽位填 `UNDEF_`，超出 `targetParams` 的实参（variadic 时）继续压栈。实例方法展开前先经 `rt_dispatch` 取目标代码地址。`[...$arr]` 由 `rt_array_extend` 合并（整数键按 `rt_array_append` 重排，字符串键保留）。

## 3. 重定位与布局

`X64::link()` 把所有相对跳转/调用按 **RVA** 解析：

```
disp32 = targetRva - (codeBaseRva + dispFieldOffset + 4)
```

外部目标（导入的 IAT 槽、字符串字面量）通过 `$rvaOverrides` 注入。`PE::layout()` 与 `PE::build()` 共享同一套布局计算，保证链接期与文件生成期的 RVA 一致。

**入口点**：`AddressOfEntryPoint = 0x1000 + offset(_start)`。注意运行时辅助函数排在代码段前部，`_start` 在末尾，因此必须显式传入入口偏移——这是早期一个隐蔽 bug 的来源。

## 4. 值表示

64 位标签值（见 `Value.php`）让整数运算可以直接落在硬件整数上，无需装箱/拆箱对象：

- 整数 `n` → `n<<1 | 1`；运算前 `sar 1` 还原，运算后 `shl 1 | 1` 重新标签
- 对象指针 16 字节对齐（低 4 位为 0），因此不会与奇数整数标签或 `0x2/0x6/0xA` 冲突
- 比较结果直接构造 `TRUE_/FALSE_` 立即数
- `UNDEF_ = 0x0E` 是仅用于“调用参数缺失”的哨兵，不可能由任何合法 PHP 值产生，不参与常规值运算
- 引用 box：`TYPE_REF = 6`，对象布局 `[type=6][value]`（数据在 +8）；参与引用（`=&`、按引用参数、按引用捕获）的变量槽保存未打标签的 box 指针（8 字节对齐），读取时解引用 `[box+8]`，写入时写 `[box+8]`；`rt_box_arg` 对已是 box 的实参直接复用，否则分配新 box（因此非引用实参按值传递不会被被调方改写）

## 5. 已知的正确性坑（均已修复，供维护者参考）

| 问题 | 原因 | 修复 |
|------|------|------|
| 算术结果写错寄存器 | 用了 `03 /r`（reg←r/m）但 ModRM 把 src 放 reg | 改用 `01/29/31/09/21/39`（r/m←r） |
| `movImm` 对 R8–R15 编码错误 | `B8+rd` 的寄存器扩展位是 REX.B，不是 REX.R | 单独构造 REX |
| `cmovne rax,r11` 反了 | CMOVcc 的 reg 是目的操作数 | 用 `49 0F 45 C3` |
| `return` 值被覆盖 | epilogue 前无条件 `mov rax,NULL` | 分离 fallthrough 与 epilogue 标签 |
| 字符串尾部杂字符 | HeapAlloc 未清零，未写 `\0` | 显式写 NUL 终止符 |
| 数组元素丢失 | `rt_array_set` 破坏 R10（数组指针） | 数组指针改存 R12 |
| concat 长度错误 | `rt_alloc` 破坏 R11（lenB） | 从栈槽重新加载 |
| 嵌套数组字面量错乱 | `compileArrayCreate` 用单个 R12 保存外层数组，内层字面量覆盖 | 按递归深度改用 scratch 槽保存 |
| 解构写入栈外崩溃 | `listSlots` 返回 scratch 编号而非 RBP 负偏移 | 经 `Scope::scratch()` 转成真实偏移 |
| 解构空位越界 / 追加不可见 | `rt_array_get` 无边界检查、`rt_array_set` 不更新长度 | 越界返回 `null`，写入更新 `count` |
| 未定义局部变量读到栈垃圾 | 栈帧分配后未初始化局部槽 | 例程入口将所有用户变量槽清零为 `null` |
| 关联数组扩容后别名悬空 | 数组内联槽位重分配会移动对象指针 | 头部保持稳定，仅 `HeapReAlloc` 独立 entries 缓冲区并更新头部指针 |
| 字符串 `==`/`===` 永远不等 | 比较运算只对标签右移后比较指针 | `rt_eqv`（`==`）复用 `rt_key_eq` 按内容比较；`rt_identical`（`===`）再加类型/立即数判定 |
| 继承方法被重复发射 / 重写不生效 | 每个类的解析结果都包含父类方法导致重复标签；调用点直接 `call` 静态标签 | 方法按 `owner` 仅发射一次；实例方法改走 `classId → vtable → slot` 的 `rt_dispatch` 虚分派 |
| `match` 无匹配时静默返回 null | 未实现无匹配语义 | 无 `default` 且无匹配时 `rt_throw("Unhandled match")` |
| `if/while/for` 条件按整数/字符串恒假 | 条件直接 `cmp TRUE_`，未做真值归一化 | 条件处统一调用 `compileToBool()`（`rt_to_bool`） |
| `elseif` 分支被忽略 | php-parser v5 的属性名是 `elseifs`，代码误写为 `elseif` 且 `ElseIf_` 不继承 `If_` | `compileIf` 接受 `Node`、读取 `elseifs` |
| 混用显式键与自动键的输出不同 | 数组字面量无键项用书写位置 `$i` 作键 | 无键项改走 `rt_array_append`（最大整数键+1） |
| `rt_eqv` 恒返回真 | `test` 后用了 `cmove`（非零结果的 ZF=0） | 改为 `cmovne rax, r11` |
| 枚举变量/接口返回值访问属性输出 `NULL` 并跳过节点 | `cases()`、`foreach`、`from()/tryFrom()`、静态返回与数组下标元素类型未纳入推断，属性访问落入 unsupported | `Scope` 增加元素类型 `elemTypes` 与 `setElemType()`；`inferClass`/`inferElemClass` 覆盖 `ArrayDimFetch`、`cases()`、枚举 `ClassConstFetch`、枚举静态调用；`typeToClass` 支持带 owner 的 `self`/`static`/`parent` |
| 可变参数/展开调用参数错位或读取垃圾 | 展开调用实参个数动态，被调方按固定寄存器/栈偏移读取 | 调用点走 `rt_apply_fn`/`rt_apply_meth` 动态装配参数并用 `UNDEF_` 兜底；被调方入口统一 `emitParamBinding()` 聚合 variadic 并跳过哨兵 |
| 嵌套 `foreach` 内层提前结束/迭代错乱 | 内外层共用固定 scratch 槽 9–11，内层覆盖外层数组指针/下标/长度 | 按 `foreachDepth` 动态分配 `100 + depth*3` 起的三个 scratch 槽 |
| `new self` / `new parent` 生成无属性空对象 | `compileNew()` 直接按 `self` 字面类名查表失败 | 统一用 `resolveClassName()` 解析 `self`/`static`/`parent` 后再做接口/抽象类/枚举检查与构造 |
| `(string)null` / `"." . null` 输出 `"NULL"` | `rt_to_string` 的 `rts_null` 分支使用字面 `"NULL"`（长度 4） | 改为空串（`s_false` 标签 + 长度 0），与 PHP 的 null→`""` 一致 |
| 属性钩子读写自身属性无限递归 | 钩子体内 `$this->prop` 再次命中钩子分派 | `emitMethod()` 保存/设置 `$hookBackingProp`，钩子体内对该属性走底层槽位，不触发自身钩子 |
| 钩子/魔术方法分派时目标地址被破坏 | `rt_dispatch` 会改写 `RAX/RCX/R10/R11` | 调用前把分派得到的目标地址先存入临时 scratch 槽，重新装载参数寄存器后再 `call reg` |
| `readonly` 二次写入无法检测 | 属性槽无“已初始化”状态位 | `compileNew()` 将 `readonlyProps` 预填哨兵 `UNDEF_`，首次写入允许并覆盖，之后检测到非 `UNDEF_` 即内联抛 `Cannot modify readonly property Class::$prop` |
| `static::m()` / `new static` 固定按声明类 | 静态解析未使用运行时类 | 实例方法内 `static::m()` 取 `$this` 的 classId 走 vtable；`new static` 经 `__aot_class_props` 取属性数分配对象、复制 classId、套声明类默认值，再虚分派 `__construct` |
| 函数内 `static` 局部变量每次调用被重置 | 局部变量分配在栈帧槽 | 编译期扫描 `static $x = expr;`，在 `Scope::aliasGlobal()` 中把变量绑定到 data 段全局标签并在 `__aot_static_init` 按默认值初始化；变量读写统一经 `emitLoadVarIntoRax()`/`emitStoreRaxToVar()` |
| 命名空间文件中的声明/引用被跳过或找不到 | 后端未建模 `namespace`/`use` | `resolveNamespaces()` 用 `NameResolver` 展平命名空间语句并把声明重命名为 FQN、引用改写为 FQN；`Use_`/`GroupUse` 丢弃；函数与常量解析优先命名空间声明再回退全局名 |
| `unset($a[$k])` 仅把值写成 `null`，键仍存在 | 编译期复用数组赋值路径 | 新增运行时 `rt_array_unset`：按 key 线性查找并左移后续 `[key,value]` 槽、计数减一；`unset` 对非 `ArrayAccess` 的数组下标调用它 |
| `global` 语句与 `$$name` 动态变量 | 不支持 `global` 与动态变量名（对应节点按 unsupported 跳过） | 已移除支持：`Stmt\Global_` 不再绑定共享槽，非字符串变量名不再解析；`static` 局部变量仍通过 `Scope::aliasGlobal` 使用可写数据标签 |
| `ArrayAccess` 对象下标仍走数组路径崩溃/返回 `null` | 下标编译只识别数组/字符串 | 依据推断类型是否实现 `ArrayAccess` 选择 `offsetGet/offsetSet/offsetExists/offsetUnset` 虚分派；`compileIsset`/`unset` 同步处理；`$obj[]` 传 `null` 键 |
| `foreach` 对象被当作数组遍历（不迭代） | `compileForeach` 只调用 `rt_array_len`/`rt_array_val_at` | 若推断类型实现 `Iterator` 或 `IteratorAggregate`，编译为 `rewind/valid/current/key/next`（或先 `getIterator`）虚分派循环，沿用按深度分配的 scratch 槽与 `break/continue` 栈 |
| 内置接口未声明导致 `implements Countable` 无校验、`instanceof` 失败 | 无内置接口桩 | `injectBuiltinExceptions()` 额外注入 `Countable`、`ArrayAccess`、`Stringable`、`Traversable`、`Iterator`、`IteratorAggregate` 接口声明；类含 `__toString` 时自动把 `Stringable` 加入其接口闭包 |
| `Stringable` 类型参数拼接/转换不调用 `__toString`，接口返回类型推断失效 | `hasMethod` 与 `inferClass` 仅查具体类表 | `hasMethod`/`implementsInterface` 同时检查接口与原接口闭包；`inferClass` 对属性/方法/静态返回类型改走 `isKnownType()`，允许接口类型名保留 |
| `count($obj)` 对 `Countable` 读取对象头垃圾值；非数组 `count` 可能解引用非法指针 | 仅调用 `rt_array_len` | 静态已知 `Countable` 直接虚分派 `count()`；静态类型未知且存在 `count` 槽时按 `rt_type_of` 运行时判定对象→虚分派，否则退回 `rt_array_len`；`rt_array_len` 增加非指针/非数组保护返回 0 |
| 生成器首次启动崩溃 / 无法恢复 | `rt_gen_resume` 中切换上下文时把生成器 RSP 槽与调用者保存槽写反（`RCX` 指向 `OFF_RSP`、`RDX` 读 `OFF_CRSP`） | 改为 `RCX = gen + OFF_CRSP`（写入调用者 RSP）、`RDX = [gen+OFF_RSP]`（目标生成器栈），启动与恢复恢复正常 |
| `(function(){ yield ...; })()` 等可调用表达式调用生成器失败 | `compileFuncCall` 动态闭包分支只接受 `Expr\Variable`，其余非 `Node\Name` 被调用者落入 unsupported | 分支条件改为 `!($node->name instanceof Node\Name)`，任意可调用表达式均走闭包对象 ABI；删除重复兜底块 |
| 重构 `compileForeach` 后所有数组 `foreach` 提前退出（码 255） | 动态分派时数组路径结束后顺序跌入 `$objPath` 标签，对数组再执行对象迭代 | 对象路径前 `jmp($after)`，在 `emitForeachObject` 后放 `$after` 标签 |
| 生成器自动键从 0 重新计数（`yield 7 => 9; yield 8;` 第二键为 1） | 显式整数键分支先用 `and rax, 1` 判标签位，随后直接 `sar rax, 1`，此时 rax 只剩 1，右移得 0，`autoKey` 被写成 1 | 判类型后从 `R10` 重新载入 tagged key 到 `RAX` 再 `sar 1`，再按 `key >= autoKey` 规则更新为 `key+1` |
| `yield from` 委托无法转发 `send()`/`throw()`，或返回值丢失 | 普通 yield 在恢复时直接把 `throw` 抛入生成器体，委托层无法截获动作 | `rt_gen_yield` 增加模式：0 普通自动键、1 raw（数组/Iterator，跳过 autoKey 更新但保持普通 throw 语义）、2 delegate（返回 `RAX=sent`、`RDX=action` 给委托循环）；`rt_gen_yield_from` 循环驱动内层 Generator 并按动作转发 `send/throw`，内层结束后返回 `OFF_RET` |
| `yield from` 委托后外层自动键偏移，或委托给已结束/运行中的生成器行为错误 | 委托键被当作外层显式键更新 `autoKey`；无运行状态标记无法区分已挂起与正在执行 | raw/delegate 模式跳过外层 `autoKey`；新增 `OFF_BUSY` 属性（`GEN_PROPS=23`，启动/恢复置 1、yield/结束/异常 barrier 置 0），进入委托时检查 `OFF_BUSY` 与 `OFF_STATE==2` 并分别抛 `Impossible to yield from the Generator being currently run` / `Generator passed to yield from was aborted without proper return and is unable to continue` |
| `yield from` 非法操作数未按 PHP 抛 `Error` | 初版计入 unsupported 直接返回 `NULL` | `compileYieldFrom()` 运行时用 `rt_type_of` 分派：数组走 `rt_array_len/val_at/key_at` + `rt_gen_yield_raw` 循环；Generator 走 `rt_gen_yield_from`；Traversable 经 `getIterator`（IteratorAggregate）+ `rewind/valid/current/key/next` 协议 + raw yield；其余走 `emitThrowBuiltinError()` 构造注入的 `Error` 对象抛 `Can use "yield from" only with arrays and Traversables` |
| 实例方法内闭包使用 `$this` 被跳过（输出 `NULL`，报 unsupported PropertyFetch） | `emitClosureBody()` 将 `currentClass` 置空且未捕获/声明 `$this`，闭包作用域没有 `this` 变量与类型 | `compileClosureCreate()` 对实例作用域内的非静态闭包/箭头函数追加捕获 `this` 并记录 `classScope`/`thisType`；`emitClosureBody()` 保存/恢复 `currentClass` 为创建类，声明捕获槽并为 `this` 设置类型 |
| `exit`/`die` 在表达式中无法立即终止，`exit("msg")` 消息被丢弃 | php-parser v5 将 `exit`/`die` 解析为 `Expr\Exit_`，旧代码只处理 `Stmt\Exit_` 且仅"跳转 epilogue"（函数内被当成 return） | `compileExpr()` 接管 `Expr\Exit_`：整数走 `rt_exit` 直接 `ExitProcess(code&0xFF)`，其他值经 `rt_to_string`+`rt_print` 后退出 0；同时删除 `Stmt\Exit_` 分支 |
| 所有 `if/elseif/else` 链分支串落、跳转目标错误 | php-parser v5 的 `If_::$elseifs` 是扁平数组，每项 `stmts` 直接为 body 且自身无 `elseifs`/`else`，旧 `compileIf` 递归 `compileIf($elseif)` 丢弃标签 | 重写 `compileIf()` 为顺序链：`ifnext`/`endLabel` 动态分配，最后一项无 `else` 时假分支直跳 `endLabel` |
| `< <= > >=` 字符串按指针比较、类型混用结果错误 | 旧实现只对 tagged int 直接 `sar 1` 比较，字符串未比较内容 | 新增运行时 `rt_compare`（+ `rt_str_to_int`）：分类 int/string/bool-null/other，字符串全数值则按数值比较否则字典序，数值与字符串按 PHP 7.4 规则解析，bool/null 经 `rt_to_bool` 归一；X64 增加 `jae`/`jbe` |
| 标准库缺 `sprintf` 家族与常用字符串/数组函数、内置常量 | — | `Stdlib.php` 增加 `sprintf/vsprintf/printf/vprintf`（`%s %d %u %x %X %o %b %c %f %F %e %E %%`、位置 `N$` 与顺序参数混合、宽度/对齐/零填充/自定义填充、`%s` 精度截断、整数格式精度不补零——与 PHP 7.4 一致）、`str_pad/strrev/strstr/array_key_first/array_key_last/array_fill_keys/array_product`；`Compiler::emitBuiltinConstant()` 发射 `STR_PAD_LEFT/RIGHT/BOTH`、`PHP_EOL`、`DIRECTORY_SEPARATOR`、`PATH_SEPARATOR`、`PHP_INT_SIZE` |
| 魔术常量 `__LINE__`/`__FILE__`/`__DIR__`/`__NAMESPACE__`/`__FUNCTION__`/`__METHOD__`/`__CLASS__`/`__TRAIT__` 均被跳过（输出空） | `compileExpr()` 不处理 `Scalar\MagicConst\*` 节点（php-parser 将其归入 `Scalar\MagicConst`） | 新增 `compileMagicConstant()`：`__LINE__` 用 `getStartLine()`；`__FILE__`/`__DIR__` 读节点属性 `aot_src_file`/`aot_src_dir`（`parseIncludedFile` 递归 `annotateSourceInfo` 标注，缺省回落 `$sourceFile` 与其 `dirname`）；`__NAMESPACE__` 读 `aot_namespace`（`resolveNamespaces` 递归 `annotateNamespace`）；routine 类用 `currentFunctionName`/`currentMethodName`，`__CLASS__`/`__TRAIT__` 用 `currentClass`/`currentTraitName`（类常量/属性默认值求值临时设置 `currentClass`）；闭包内 `__FUNCTION__`/`__METHOD__` 为 `Ns\{closure}` 或 `{closure}` |
| 匿名类 `new class(args) extends X implements Y { ... }` 无法编译 | `Expr\New_::$class` 可为 `Stmt\Class_`（name 为 null），既有 `classMap`/`compileNew` 只接受 `Name` | `compileProgram()` 先 `rewriteAnonymousClasses($ast)`：为每个匿名类生成 `__aot_anon_N` 类名、写入 `$node->class = new Name($anonName)` 并把 `Stmt\Class_` 追加到顶层 `$ast`，复用既有类收集/实例化流程 |
| `define()`/`defined()`/`constant()` 未支持（含动态名与重复定义语义） | 将 `define` 误以为 `const` 声明 | `collectDefineConsts($ast)` 扫描字面量 `define('NAME', ...)` 分配数据槽（值 + 已定义标志）；运行时 `define` 已定义返 `FALSE_`，否则存值置标志返 `TRUE_`；`defined('LIT')`/`constant('LIT')` 走 `emitDefinedLiteral`/`emitConstantFetchByName`；动态参数走 `emitDefinedDynamic`/`emitConstantDynamic` 在 `allKnownConstantNames()`（内置 + `globalConsts` + `defineConsts` + 类常量）中逐个 `rt_compare` 匹配；`ConstFetch` 查 `defineConsts`；`constant('C::class')` 与 PHP 7.4 一致返回 false |
| 符号存在性内省 `function_exists`/`class_exists`/`interface_exists`/`trait_exists`/`enum_exists`、`gettype()`、`intdiv()` 缺失 | 无对应内置实现 | `compileFuncCall()` 对字面量名在编译期查 `functions`（含内置函数名）/`classes`/`interfaces`/`rawTraits`/枚举，动态名求值后回退 `FALSE_`；`Stdlib.php` 增加 `gettype()`（经 `__aot_type_of` 映射 null/boolean/integer/string/array/object）与 `intdiv()` |
| `**` 幂运算（含 `**=`）缺失、`and/or/xor` 与 `<=>` 无法编译 | `compileBinaryOp`/`compileAssignOp`/`compileExpr` 无对应节点分支（php-parser 的 `BooleanAnd/Or` 与 `LogicalAnd/Or` 分开，另有 `LogicalXor`） | 运行时新增 `rt_pow`（去标签、负指数返 0、`imul` 循环、重新打标签）；`compileBinaryOp`/`compileAssignOp` 接入 `Pow`；`compileLogicalOp` 同时匹配 `Boolean*` 与 `Logical*`；新增 `compileLogicalXor()`；`Spaceship` 经 `rt_compare` 后结果打整数标签 |
| 标准库第二批字符串/数组/排序/`print_r` 缺失 | `Stdlib.php` 仅覆盖第一批函数 | 字符串新增 `strcmp/strcasecmp/strncmp/strncasecmp/stripos/strripos/ucwords/substr_count/substr_replace/chunk_split/str_ireplace/addslashes/stripslashes/nl2br/htmlspecialchars/htmlspecialchars_decode/number_format/strtr`（双参+数组映射最长匹配）；数组新增 `array_shift/array_unshift/array_reduce/array_chunk/array_diff/array_intersect/array_diff_key/array_intersect_key/array_count_values/array_column/array_pad/array_replace/array_is_list` 及排序 `sort/rsort/asort/arsort/ksort/krsort/usort`（冒泡实现，原地修改 `$array` 参数）与 `print_r`（`Array\n(\n    [k] => v\n)\n` 缩进格式）；`array_unshift` 用 `array_keys/array_values` + `unset` 整表重写避免整数键错位 |
| `do ... while` 语句被跳过、`print expr` 不输出 | `compileStatement()` 无 `Stmt\Do_` 分支；`compileExpr()` 无 `Expr\Print_` 分支（PHP `print` 是表达式） | 新增 `compileDo()`（`break`→end、`continue`→条件，循环体至少执行一次，复用 `tryDepth` 深度栈）；`compileExpr()` 接管 `Expr\Print_`：求值→对象 `__toString` 转换→`rt_print`→返回整数 1（整数输出沿用 `echo` 带换行约定） |
| `foreach ($arr as &$v)` 写法没有写回、修改丢失 | `emitForeachArray()` 只把元素拷贝进变量，`$node->byRef` 被忽略 | `emitForeachArray()` 检测 `byRef` + 简单变量：`continue` 跳到写回标签，普通迭代在递增前写回（`rt_array_key_at` 取当前键再 `rt_array_set`），`break` 走独立写回路径；嵌套用各层独立 scratch 槽；仅数组路径生效，Iterator 对象仍按值拷贝 |
| 第三批字符串函数与数组语义缺失 | `array_slice` 未保留字符串键/无 `$preserve_keys`；`array_map` 丢键且不处理多数组；`array_filter` 无模式；`array_unique` 严格比较且无 flags；`str_replace` 仅支持单个搜索串 | `array_slice()` 支持 `$preserve_keys` 且默认保留字符串键；`array_map($cb, ...$arrays)` 单数组保留键、多数组取最长以 `null` 补齐、`null` 回调返回分组行；`array_filter()` 支持 `ARRAY_FILTER_USE_KEY/BOTH`；`array_unique()`/`sort` 族接入 `SORT_*` 标志（`_aot_sort_cmp`/`_aot_unique_eq`/`_aot_loose_eq`/`_aot_natcmp`）；`str_replace`/`str_ireplace` 支持搜索/替换/主题数组（顺序逐个替换、缺少替换项用空串，与 PHP 7.4 一致）；新增 `strpbrk/strspn/strcspn/str_rot13/quotemeta/count_chars/str_word_count/strip_tags/wordwrap/strnatcmp/strnatcasecmp`、`array_merge_recursive/array_replace_recursive/array_diff_assoc/array_intersect_assoc/array_change_key_case`；`array_sum/array_product` 改经 `intval()` 处理数值字符串/布尔；数学新增 `pow` 与 `decbin/decoct/dechex/bindec/octdec/hexdec/base_convert`（负数按 64 位补码位串分组输出）；`builtinConstant()` 增加 `SORT_*`/`ARRAY_FILTER_USE_*`/`CASE_*` 常量 |
| 引用语义（`=&`、按引用参数、按引用捕获）缺失，`&$x` 参数与 `use (&$x)` 被忽略或按值传递 | 变量槽仅存值，参数/捕获无共享存储 | 新增 `TYPE_REF=6` box 与 `Scope::boxedStorage`：`emitBoxVar()` 分配 box 并改写槽；`emitLoadVarIntoRax()`/`emitStoreRaxToVar()` 自动解引用/写入 `[box+8]`；`compileAssignRef()` 共享 box；`paramByRefFlags()`/`boxByRefParams()` 在调用点对普通变量实参先装箱、被调方经 `rt_box_arg()` 复用共享 box（用户函数/方法/静态方法/构造器/闭包）；`use (&$x)` 创建时共享外层 box；`unset($x)` 为 boxed 变量分配新 box（`emitResetBoxedVar()`）以断开当前绑定而不影响别名 |
| 动态调用（`call_user_func`/`call_user_func_array`）与类/符号内省缺失 | 无对应内置实现与运行时类名表 | `compileCallUserFunc()` 将已知形式下移为普通 `FuncCall`/`StaticCall`/`MethodCall`（字面量函数名、`[类或对象, 方法]`、闭包/箭头函数/第一类可调用/含 `__invoke` 类型；`_array` 将参数数组包装为 unpack）；新增 `get_class`/`get_parent_class`/`method_exists`/`property_exists`/`is_a`/`is_subclass_of`（`compileClassIntrospection()`，编译期用 `findClassKey`/`findInterfaceKey`/`typeIsA`/`typeIsSubclassOf` 判定，表达式走运行时 `__aot_class_name`/`__aot_class_parent` 并在 `emitDispatchTables()` 末尾发射类名表与辅助代码） |
| 第四批标准库缺失（`substr_compare`/`strrchr`/`stristr`/`strchr`/`array_splice`/`natsort`/`natcasesort`/`uasort`/`uksort`/`var_dump`/`var_export`） | `Stdlib.php` 尚无实现 | 以 PHP 子集新增上述函数：`substr_compare` 对齐 PHP 7.4 返回值（长度给定时截断、越界返回 false）、`strrchr/stristr/strchr`、`array_splice`（数字键重排/字符串键保留/返回被删元素）、`natsort/natcasesort/uasort/uksort`（`_aot_nat_sort` 比较与冒泡）、`_aot_var_dump_fmt`/`var_dump`（`int(N)`/`string(N) "s"`/`bool(...)`/`NULL`/`array(N) {...}` 缩进格式）、`_aot_export_str`/`_aot_var_export`/`var_export`（`array (\n  0 => 1,\n)` 与 `\'`/`\\` 转义）；对象输出为简化占位 |
| 类/符号内省与对象属性枚举缺失（`Throwable`/`Closure`/`get_object_vars`/属性顺序） | 内置异常 `Error extends Exception` 与 PHP 不符；闭包无类名/非 `Closure`；`get_object_vars()` 无运行时属性名/值表；对象存储父类属性在前，但 PHP 属性枚举为子类自有属性在前 | 注入 `interface Throwable { getMessage(); getCode(); }`，`Exception`/`Error` 各自实现（`Error instanceof Exception` 为 false）；`compileInstanceof()` 对 `Closure` 特判 `rt_type_of == 6`，`__aot_class_name` 对 `TYPE_CLOSURE` 返回 `"Closure"`，`class_exists('Closure')` 编译期特判；`emitClassNameHelpers()` 追加 `__aot_object_vars(RCX)`：按运行时 classId 查各属性名 C 串并逐个 `rt_new_string`+`rt_array_set` 构造数组，属性枚举顺序按子类自有 raw props → 父类递归（读取仍用原 `propIndex` 偏移）；`Stdlib::is_object()` 纳入闭包类型 |
| 第五批工具函数缺失（JSON/Base64/URL/实体解码/CSV/编辑距离/正则转义） | `Stdlib.php` 无对应实现；且标准库函数注册未写入 `functionParamByRef`，递归按引用解析器无法传递位置参数 | 注册循环补 `$this->functionParamByRef[$lower] = $this->paramByRefFlags($fn->params)`；新增 `json_encode`（`_aot_json_str` 处理引号/反斜杠/控制字符/`\/` 与 UTF-8→`\uXXXX`/代理对，`_aot_json_val`/`_aot_json_enc_obj` 处理数组列表/关联/对象、`JSON_UNESCAPED_*`/`JSON_FORCE_OBJECT`/`JSON_PRETTY_PRINT`，对象经 `__aot_object_vars`）、`json_decode`（递归下降 `_aot_json_parse` 通过 `&$i`/`&$ok` 共享位置，支持字符串转义含 `\uXXXX` 代理对→UTF-8、整数、数组/对象→关联数组，小数为整数截断）；`base64_encode`/`base64_decode`、`urlencode`/`urldecode`/`rawurlencode`/`rawurldecode`、`html_entity_decode`、`str_getcsv`、`levenshtein`、`preg_quote`；`builtinConstant()` 增加 `JSON_*/ENT_*/PHP_QUERY_*` 常量 |
| 哈希与序列化缺失；大整数转字符串时数字缓冲区覆盖保存的局部槽 | 第六批新增 `crc32`（逐位 CRC-32，poly `0xEDB88320`，对齐 PHP 64 位无符号返回）、`serialize`/`unserialize`（null/bool/int/string/数组/公开属性对象，格式对齐 PHP 7.4，递归下降解析器用 `&$pos` 游标）；修复 `rt_to_string` 整数转换：数字缓冲区起点由 `rbp-1` 下移到 `rbp-41`，避让 `[-32,-8]` 的 `n`/neg/ptr 局部变量槽，长度计算同步改为减 41，使 8 位及以上整数（如 `891568578`、`3964322768`）在 `echo`/拼接/序列化中正确转换 |
| 动态名（函数/方法/静态/类/属性）无法静态解析 | 编译器过早不支持，运行时字符串名被当闭包对象解引用 `[ptr+8]` 作代码指针直接段错误 | `Scope` 增加 `constStrings`/`constArrays`/`constInts` 事实表，`constStringOf()` 递归求值字面量/变量/拼接/数组元素，`varNameOf()` 仅接受字符串变量名（`$$name` 不支持）；`if/while/do/for/foreach/switch` 合并点 `clearConstStrings()` 失效以保证正确性；动态函数调用前用 `rt_type_of` 运行时判断，仅真闭包走闭包 ABI，其它值安全降级为 `NULL` 读实参副作用，动态方法/静态调用无法解析名时降级 `NULL` 并计入 unsupported |
| 宽松相等 `==` 对数字字符串/布尔/null 的隐式转换缺失（`1 == "1"`、`null == false` 等为假） | `rt_eqv` 仅调用 `rt_key_eq`（按标签/字符串内容比较），无 PHP 类型转换 | 验证 PHP 7.4 中 `a == b` 等价于 `(a <=> b) == 0`（33 组边界逐一一致）；`rt_eqv` 改为调用 `rt_compare`（已实现 int/string/bool/null 分类，`rt_str_to_int`/`rt_to_bool` 转换），按返回值是否为 0 生成 tagged 布尔（`test rax,rax` + `cmovne rax,r11`）；`rt_key_eq` 保留供数组键与 `===` 使用。新增 `looseeq` 用例 32 组表达式 |
| `ctype_*` 字符类别函数缺失 | 标准库无对应实现 | `Stdlib.php` 用受支持 PHP 子集新增 `_aot_ctype_byte($c,$kind)`（按 ASCII 字节分类 12 类）与 `_aot_ctype($s,$kind)`（空串为 false、整数参数 0~255 按 ASCII），薄封装 `ctype_digit/alpha/alnum/space/xdigit/lower/upper/punct/cntrl/graph/print/blank`；`ctype_blank` 为 PHP 8.1+ 函数按 8.1 语义实现 |
| 二进制/十六进制编码与 C 风格转义函数缺失 | 标准库无 `bin2hex`/`hex2bin`/`addcslashes`/`stripcslashes` | `Stdlib.php` 新增 `_aot_hex_lower`（查表小写 hex）实现 `bin2hex`（逐字节 `ord` 转两位 hex）；`hex2bin` 用 `_aot_hex_digit` 逐对解析、奇数长度或非 hex 返回 `false`；`_aot_oct3`（三位八进制）支撑 `addcslashes`（解析 `X..Y` 递增范围为字节集合、`\a\b\t\n\v\f\r` 简写、其余不可打印字节三位八进制、可打印字节反斜杠前缀）；`stripcslashes` 处理简写转义、`\NNN`（1~3 位八进制）、`\xHH`（1~2 位 hex）、`\\\$"'` 与未知转义去反斜杠 |
| 语音编码与日期校验函数缺失 | 标准库无 `soundex`/`checkdate` | `Stdlib.php` 新增 `_aot_soundex_code($c)` 把字母映射到 `0`~`6`（`bfpv`=1、`cgjkqsxz`=2、`dt`=3、`l`=4、`mn`=5、`r`=6，其余为 0），`soundex` 跳过前导非字母、以首字母大写为输出首字符且首字母编码参与重复合并、`0` 编码（元音/`h`/`w`）打断连续编码、不足补 `0` 至 4 位、空串返回 `false`、非空无字母返回 `0000`；`checkdate($m,$d,$y)` 校验年 1~32767、月 1~12、日按当月天数（2 月闰年按 `$y%4==0 && ($y%100!=0 || $y%400==0)`） |
| full bootstrap 阶段 A：原生文件 I/O 与 argv 缺失 | 运行时仅 HeapAlloc/printf/memcpy，无文件 API；产物无法读写文件、无法接收命令行参数 | `Runtime::imports()` 新增 `CreateFileA/ReadFile/WriteFile/GetFileSize/CloseHandle/GetCommandLineA/lstrlenA`（kernel32）；`Runtime::emitFileIO()` 手写 `rt_file_read/write/exists/size/cmdline`（framed helper `sub rsp,96`、32 字节 shadow、`CreateFileA` 第 5~7 参走 `[rsp+32/40/48]`、tagged string 字节区 `[obj+16]` 作 `char*`；关键坑：`GetFileSize` 后 RCX 被 callee 破坏须从 RAX 重载 size，调用 `rt_new_string` 前须 `sub rsp,32` 留 shadow）；`Stdlib.php` 薄封装 `file_get_contents/file_put_contents/file_exists/is_file/filesize/argv()`；`Compiler` 的 `$internal` 映射注册 `__aot_file_*`/`__aot_cmdline`。实测 exe 完成 argv→读源文件→写产物闭环；阶段 B/C/D 见第 8 节路线图 |
| 表达式内函数调用崩溃（ExitProcess 二分定位到 `CreateFileA` 处入口 RSP≡0 而非 8） | `compileAssignOp`（`.=` 等复合赋值）与通用二元运算用 `push(RAX)` 保存左值跨越整个 RHS 编译，RSP 错位 8 字节，RHS 内含函数调用时 Win64 栈对齐（call 前 RSP≡0 mod16）被破坏致 WinAPI 段错误 | `compileAssignOp`/通用二元运算改用 `allocTemps` temp slot 保存左值（`movToBp`/`movRFromBp`），不触碰 RSP；`stack_align` 用例（`.=` 拼接与 `1+(call)` 中直接调文件 helper）回归，与 PHP 一致 |
| full bootstrap 阶段 B：静态类型推断失败的属性访问被跳过（PropertyFetch×963） | `compilePropertyFetch` 依赖 `inferClass()` 推断接收者类，无类型标注参数/数组元素/动态属性名（`$obj->$name`）推断不出即降级 `NULL` | `Runtime` 新增 `rt_str_eq_cstr`（tagged string 字节 vs C 字面量逐字节比较，返回裸 0/1）；`emitClassNameHelpers` 追加 `__aot_prop_get_dyn`（按 `[obj+8]` classId 分支遍历属性名字面量匹配，命中读 `[obj+16+slot*8]`，未命中 `NULL_`）；`compilePropertyFetch` 三处降级路径统一走该分派。编译器源码整体编译 PropertyFetch 跳过 963→12；`dyn_prop` 用例覆盖动态名/继承覆盖/未知属性 |

## 6. 扩展到更多语法的路径

1. **新表达式**：在 `Compiler::compileExpr()` 增加节点分支，结果放入 `RAX`（标签值）。
2. **新语句**：在 `compileStatement()` 增加分支，标签用 `Scope::label()` 保证唯一。
3. **新运行时能力**：在 `Runtime::emit()` 追加机器码辅助函数，并在 `Runtime::imports()` 登记所需 DLL 函数。
4. **新目标平台**：新增 `src/Backend/ELF.php` 之类，并提供对应的 syscall/ABI 运行时；`Compiler` 前端无需改动。
5. **自托管（Full bootstrap）**：**阶段 A/B/C/D 已全部完成并经三阶段字节级固定点验证**（见第 8 节路线图）：`stage1`（宿主机构建）编译自身完整源码（255 个 require：php-parser 全库 + 编译器全部源文件）得 `stage2`、`stage2` 再编一次得 `stage3`，三者 MD5 完全相同（`0cd4d5f500b59f027319d0273f646417`，11,042,816 字节；单次自编译约 6.5 秒、峰值工作集约 0.86GB）；`token_get_all` 由标准库中的原生 tokenizer 子集实现（产出 PHP 8 格式 token，与 `Token::tokenize()` 一致），`Parser/Php8` 完整 LALR 解析器可原生运行。

## 8. 类与对象的实现（虚方法分派 + 静态属性偏移）

对象内存 `[type=3][classId][prop0][prop1]...`，属性在编译期按"父类优先、子类追加"的顺序展平编号，因此 `$obj->prop` 被编译成一条 `mov rax,[obj + 16 + idx*8]`。`[obj+8]` 保存运行时 classId（tagged int），同时供 `instanceof` 与虚方法分派使用。

- **类型推断**：`Scope::setType()` 记录变量类名，来源是 `new X()`、参数类型声明、属性类型声明、方法返回类型声明、方法内的 `$this`（`compileExpr(Assign)` 会把 RHS 推断结果写入变量类型）。属性访问仍需推断出接收者类型才能确定偏移；方法调用即使接收者类型未知，只要方法名已注册在 vtable 槽位中也可按运行时 `classId` 分派。
- **虚方法分派（vtable）**：
  - 所有类的方法名去重后分配全局槽位 `0..S-1`（`Compiler::$methodSlots`）。
  - `emitDispatchTables()` 在全部例程发射完成后（所有标签偏移已确定）把两张表追加到 `.rdata`：`__aot_class_table[id]` 为该类 vtable 相对表基址的偏移；每类 vtable 每个槽位保存目标方法代码相对 `rt_dispatch` 的**相对偏移**（无槽位时指向 `rt_method_missing`，以退出码 255 结束）。全部为位置无关的相对量，无需 PE 重定位。
  - `rt_dispatch` 输入 `RAX = tagged classId`、`R10 = slot`：右移取 id → 查类表得 vtable → 查槽位得相对偏移 → 加 `rt_dispatch` 自身 RIP 得目标地址并返回，只破坏 `RAX/RCX/R11`。
  - 实例方法调用点先保存对象指针，按 `emitCallArgs` 准备参数寄存器（`$this` 之外的实参在 RDX/R8/R9），再调用 `rt_dispatch` 取得目标地址，最后 `mov rcx, obj; call r11`。因此父类方法体内 `$this->virtualMethod()`、父类类型参数/属性上的调用都会落到子类重写实现。
  - 继承解析时子类方法覆盖同名方法；被继承的方法保留 `owner`，发射阶段每个方法体只按声明类发射一次（避免重复标签与体积膨胀）。
- **方法 ABI**：实例方法 `$this` 占 RCX，用户参数依次 RDX/R8/R9；静态方法无 `$this`，参数从 RCX 起——因此 `compileStaticCall` 与 `emitMethod(static)` 必须使用同一套约定（早期不一致导致参数错位）。`parent::`/`self::` 调用在 `compileStaticCall` 中解析：静态方法直接调用；实例方法（如 `parent::__construct`）从当前作用域取 `$this` 放 RCX 后直接调用父类标签（非虚）。
- **继承**：`resolveClass()` 递归合并父类属性/方法/常量（以及静态属性、静态属性类型），子类覆盖同名成员。
- **静态属性**：`collectClass()` 将 `static` 属性与实例属性分开收集，每个声明类分配 writable 全局槽 `__aot_static_{Class}_{prop}` 并记录默认表达式；`resolveClass()` 继承父类静态属性映射（标签相同即共享），子类重声明则覆盖为新标签（独立存储）。`emitStaticInit()` 发射 `__aot_static_init`，在 `_start` 中紧随枚举初始化之后、`module_main` 之前按默认表达式（无默认值写 `NULL_`）初始化各槽。读写经 `compileStaticPropertyFetch()` / `compileStaticPropertyAssign()` 直接访问全局槽；复合赋值、`++/--`、`??=` 与 `isset` 也已接入；静态属性类型声明写入 `staticPropTypes` 供 `inferClass()` 推断。
- **接口常量**：`collectInterface()` 收集接口常量，`resolveInterface()` 按父接口优先、子接口覆盖展平；`resolveClass()` 把实现接口闭包内的全部常量并入类的常量表（类自身常量再覆盖）。`compileClassConstFetch()` 支持 `::class`（含 `self`/`static`/`parent`，返回 FQN 字符串）、枚举 case、类常量与接口常量，并在求值常量表达式时设置 `constEvalClass` 让嵌套 `self::OTHER` 按声明类解析。
- **clone**：`rt_clone_object()` 按 `[obj+8]` 的 classId 查 `__aot_class_props` 表得到属性个数，调用 `rt_object_new` 分配同尺寸对象并逐 qword 复制 classId 与属性（浅拷贝）；`compileClone()` 在复制后若全局存在 `__clone` 方法槽，则经 `rt_dispatch` 虚分派并跳过缺失槽（`rt_method_missing`），再以新对象为 `$this` 调用 `__clone()`。
- **第一类可调用语法**：`compileFirstClassCallable()` 将 `f(...)`、`$fn(...)`、`C::m(...)`、`$obj->m(...)` 脱糖为合成的 `function(...$args) { return <call>(...$args); }` 闭包；方法接收者表达式在创建时求值一次并存入临时槽，通过 `Scope::aliasSlot()` 以合成变量名捕获进闭包；`self`/`static`/`parent` 在创建时解析为具体类名。赋值给变量时 `Scope::setCallableReturn()` 记录目标声明的返回类（若为类类型），`inferClass()` 对闭包变量调用返回该类型，使 `$mk(9)->prop` 等链式访问可推断。
- **嵌套 foreach**：`compileForeach()` 用 `$foreachDepth` 为每层分配独立的数组指针/下标/长度 scratch 槽（`100 + depth*3`），避免内层循环覆盖外层迭代状态。
- **接口与抽象类**：`collectInterface()`/`resolveInterface()` 展平接口的多级 `extends`；`collectClass()` 记录 `abstract` 标志与 `implements` 列表；`collectDeclarations()` 在类解析完成后校验每个具体类是否实现了全部接口方法及自身未覆盖的抽象方法，缺失则抛出编译期 `RuntimeException`（`Class X must implement method y() required by Z`）；`new` 接口、抽象类、枚举在 `compileNew()` 中直接报错（`Cannot instantiate ...`）。接口不发射方法体，接口类型参数/属性的方法调用按 name→全局 vtable 槽位虚分派；`instanceof` 接口用接口的 `descendantIds`（实现类的 classId 集合）判定。
- **枚举**：`collectEnum()` 将 `enum` 收集为特殊类：解析 `Case` 列表与可选 backing 类型（`int`/`string`，支持 `LNumber`、`String_`、负 `UnaryMinus` 常量表达式）、枚举方法与常量、显式 `implements`，并隐式加入 `UnitEnum`（backed 时再加 `BackedEnum`）；属性为 `name`（backed 时追加 `value`）。每个 case 在 data 段分配全局槽 `__aot_enum_{Enum}_{Case}`；`emitEnumInit()` 发射 `__aot_enum_init`，在 `_start` 中先于 `module_main` 执行，为每个 case 用 `rt_object_new` 创建单例对象并写入 `classId`、`name`、`value` 与全局槽。`E::Case` 直接读取全局槽；`E::cases()` 在 `emitEnumCases()` 中构造数组；`E::from()`/`tryFrom()` 遍历各 case 的 `value` 并用 `rt_identical` 比较（失败时 `from()` 以 `rt_throw("Value not found")` 抛出可捕获异常，`tryFrom()` 返回 `null`）。枚举方法按类方法发射，`$this` 类型为枚举类，支持 `match($this)` 与 `self` 返回类型。
- **构造器属性提升**：`collectClass` 检查 `__construct` 参数的 `flags`（可见性修饰），把对应参数名追加为类属性，并在构造器体最前面注入 `$this->prop = $prop`（参数默认值在 `emitRoutine` 中先经 `applyParamDefaults` 套用，因此提升属性会得到默认值）。
- **trait**：`collectDeclarations` 先收集所有 `Trait_` 语句体；`collectClass` 遇到 `TraitUse` 时通过 `expandTraitUse`/`expandTraitStmts` 递归展平成员（支持嵌套 `use`、`insteadof` 排除、`as` 生成别名副本），再按类自身成员覆盖 trait 成员的顺序处理。trait 方法以使用类为 `owner` 生成独立标签（`cm_<Class>_<method>`），从而 `$this` 类型与虚分派均以该类为准。
- **闭包**：`[type=4][codeptr][cap0]...`，创建时用 `leaRip` 把闭包体标签地址写入 codeptr；捕获按值复制（`use` 显式列出，箭头函数自动扫描自由变量）。调用时从对象取出 codeptr 执行 `call reg`，闭包对象本身放 RCX（对齐方法 ABI）。箭头函数的唯一表达式即返回值，必须直接跳 epilogue——否则会落入 `mov rax,NULL` 覆盖返回值（已修复）。非静态闭包/箭头函数在实例方法（或已绑定 `$this` 的闭包）内创建时自动额外捕获 `$this`（隐藏捕获名 `this`），方法体保存创建时的 `classScope` 与 `thisType` 并在 `emitClosureBody()` 中恢复 `currentClass`、声明 `this` 槽并写入类型，因此闭包内 `$this->prop`/`$this->method()`/`self::`/`parent::`/`static::` 均可用；`static` 闭包/箭头函数不捕获 `$this` 但保留 `classScope` 供 `self::` 解析；嵌套闭包与生成器闭包沿用同一捕获与类作用域机制。

### PHP 8 语法实现要点

- **`match`**：`compileMatch` 单次求值 subject 存 scratch 槽；每个非 default 臂的 cond 逐个用 `rt_identical`（严格 `===`）比较并 `je` 到臂体标签；所有臂体在分派链之后发射并 `jmp` 到结束标签；无匹配且无 default 时构造 `"Unhandled match"` 字符串并走 `rt_throw`。
- **严格相等 `===` / `!==`**：`Runtime::emitIdentical` 实现严格类型+值比较：字相同→真；一方为整数（奇）或立即数（<16）而另一字不同→假；双方均为堆对象时类型必须相同，字符串按长度+字节内容比较，其余对象按指针身份。`==`/`!=` 走 `rt_eqv`，其复用 `rt_compare` 实现 PHP 7.4 宽松相等（数字字符串与整数按数值、布尔/null 按 PHP 真值转换），等价于 `($a <=> $b) == 0`；两个不同数组/对象仍按指针身份比较。
- **nullsafe `?->`**：`NullsafePropertyFetch`/`NullsafeMethodCall` 先求值接收者，若为 `NULL_` 跳过属性加载/实参求值与调用并保持 `RAX = NULL_`；非空则复用普通属性/方法（动态分派）路径。
- **`??=`**：`compileCoalesceAssign` 读取左值（变量/数组下标/属性），若不为 `NULL_` 直接跳到结束保留当前值；否则求值 RHS 并写回。数组基变量未定义时 `compileArrayDimAssign` 会自动创建空数组；`rt_array_get` 对非数组/立即数基值返回 `null`。
- **命名参数**：`emitCallArgs` 在存在 `Arg->name` 时按被调方参数名列表把实参映射到参数槽位（支持跳位与乱序，缺失槽位填 `UNDEF_` 触发默认值）；用户函数、标准库函数、方法、构造器均传入参数名表。接收者类型未知的方法调用使用同名方法的最大签名。
- **命名空间/类型提示**：参数类型、属性类型、返回类型中的类名被记录用于类型推断与属性偏移；`self`/`static` 解析为当前类，`parent` 解析为直接父类。
- **命名空间（编译期解析）**：`resolveNamespaces()` 在编译前检测 `Stmt\Namespace_`/`Use_`/`GroupUse`，运行 nikic/php-parser 的 `NodeTraverser` + `NameResolver`（保留原节点名选项），随后把 `Namespace_` 展平为单语句序列、丢弃 `Use_`/`GroupUse`，并以解析出的 `namespacedName`（FQN 字符串）重命名类/接口/trait/枚举/函数/顶层常量声明。引用侧由 `NameResolver` 改写后的 `Name` 节点给出全限定名；`compileFuncCall()` 优先尝试 `namespacedName` 对应的函数（用户/标准库），否则回退全局名；`ConstFetch` 优先按 `namespacedName` 查找 `$globalConsts`，再回退原名与全局小写名。这样覆盖 `namespace`、`use X as Y`、`use function`、`use const` 与组 `use` 的常见用法，无需运行时命名空间表。
- **属性钩子**：`collectClass()` 读取 `Stmt\Property` 的 `hooks` 与构造器提升参数的 `hooks`，由 `buildPropertyHooks()` 生成隐藏实例方法 `__aot_get_<prop>` / `__aot_set_<prop>`（方法描述带 `hook` 元数据），并在类描述记录 `hooks[prop] => ['get'=>method, 'set'=>method]`；`resolveClass()` 合并父类钩子，子类重声明属性且无自身钩子时清除继承的钩子。`emitMethod()` 在编译钩子方法体时用 `$hookBackingProp` 标记当前属性，使钩子体内访问同名属性绕过钩子直接读写底层槽以防递归。属性读取/写入命中钩子时经 `emitCallOnObjSlots()` 走 `rt_dispatch` 虚分派（因此子类可重写/补充钩子）；箭头 `get => expr` 转成 `return expr;`，`set => expr` 转成 `$this->prop = expr;`，无参数 `set` 自动补 `$value` 参数。
- **readonly**：类与属性的 `readonly` 修饰符（含构造器提升参数）记入类描述 `readonlyProps`；`compileNew()` 在套用默认值后为每个只读属性槽预填 `Value::UNDEF_`。`compilePropertyAssign()` 对只读属性检查当前槽值：若为 `UNDEF_` 允许写入，否则内联抛 `Cannot modify readonly property Class::$prop`（可被 `try/catch` 捕获）；因此首次构造/声明初始化可写入，后续修改被拒绝。
- **魔术方法**：`compilePropertyFetch()`/`compilePropertyAssign()` 在属性不存在（或运行时按类无该属性）时分别回退调用 `__get`/`__set`（只读属性或缺失属性的 `isset`/`unset` 分别回退 `__isset`/`__unset`）；`compileMethodCall()` 在类不含目标方法且有 `__call` 时构造 `[obj, methodNameString, argsArray]` 调用之；`compileStaticCall()` 在缺方法且有 `__callStatic` 时以 `[methodNameString, argsArray]` 调用；`compileFuncCall()` 对 `$var(...)` 推断类型含 `__invoke` 时转成 `__invoke` 方法调用；`__toString` 经 `convertRaxToString()` 在 `echo`、`.`/`.=`、插值、`(string)`、`strval()` 路径上自动调用（静态类型推断含 `__toString` 时）。参数打包复用 `buildArgsArray()` 生成数组。
- **基本后期静态绑定**：`compileStaticCall()` 遇到 `static::m()` 且当前位于实例方法（作用域有 `$this`）时，取 `$this` 对象并按运行时 classId 经 `rt_dispatch` 分派（与 `$this->m()` 同机制）；静态上下文无 `$this` 时从 `__aot_lsb_class` 读取运行时 LSB 类（保存/恢复于静态调用前后），`static::m()` 经 vtable 分派、`static::class` 经 `__aot_class_id_name` 取名。`compileNewStatic()` 用于 `new static`：读取 `__aot_class_props` 表中运行时 classId 的属性数分配对象、写入 `[obj+8]` 的 classId、套用声明类的属性默认值，再按 `__construct` 方法槽经 vtable 分派构造器（支持参数展开与默认参数）。
- **类型转换**：`compileCast()` 处理 `(int)`/`(string)`/`(bool)`/`(array)`：`(int)` 调用内置 `intval()`（其标准库实现补充了数组非空→1/空→0、对象→1 分支）；`(string)` 调用 `rt_to_string`（对象先尝试 `__toString`，`null` 为空串）；`(bool)` 复用 `compileToBool()`（PHP 真值规则）；`(array)` 用 `rt_type_of` 判定，`null` 得空数组、已是数组原样返回、其他值构造单元素数组 `[$v]`。`rt_to_string` 的整数分支用 `[rbp-41]` 起的向下数字缓冲区（原先 `rbp-1` 会与 `[-32,-8]` 的局部槽重叠，导致 8 位及以上整数转换出错），长度公式同步改为 `(rbp-41)-ptr`。
- **顶层 `const` 与 `static` 局部变量**：`collectDeclarations()` 为每个 `Stmt\Const_` 常量分配 data 标签 `__aot_const_N`，记录 `$globalConsts[name]` 与默认表达式；`collectStaticLocals()` 递归扫描函数/方法/闭包体中的 `Stmt\Static_`（不进入嵌套闭包），通过 `Scope::aliasGlobal()` 把变量绑定到 data 标签 `__aot_slocal_<prefix>_<name>` 并记录默认表达式；两者都在 `__aot_static_init` 中按声明顺序求值初始化。变量读写统一经新增的 `emitLoadVarIntoRax()`/`emitStoreRaxToVar()`，普通局部变量仍走栈槽，别名变量从对应 data 标签读写。
- **`declare` 与 `@`**：`Stmt\Declare_` 递归编译其语句（忽略指令）；`Expr\ErrorSuppress` 直接编译内部表达式（无运行时错误通道可抑制）。`Stmt\Use_`/`GroupUse` 与 `Stmt\Const_`/`Static_` 在语句分发中为编译期 no-op。
- **变量作用域限制**：不支持 `global` 语句（`Stmt\Global_` 按 unsupported 跳过）、动态变量名 `$$name`、`$GLOBALS` 超全局数组以及 `compact`/`extract`；顶层变量只保存在模块主作用域栈槽，`static` 局部变量仍通过 `Scope::aliasGlobal()`/`getGlobalAlias()` 使用可写数据标签。
- **`goto` 与标签**：`Stmt\Label` 发射标签、`Stmt\Goto_` 发射无条件跳转；`gotoLabel()` 在例程局部的 `$this->gotoLabels` 映射中为标签名分配 `Scope::label('user_label')`（支持前向引用）。每个函数/方法/闭包/主程序发射时保存并重置该映射，保证不同例程同名标签不冲突；不处理跨 `try/finally` 的处理器清理（PHP 本身也禁止跳入循环/从 finally 跳出）。
- **内置协议接口**：`injectBuiltinExceptions()` 额外注入 `Countable`、`ArrayAccess`、`Stringable`、`Traversable`、`Iterator`、`IteratorAggregate` 的接口 AST（若用户已声明同名 classlike 则跳过）。`resolveClass()` 合并方法后若存在 `__tostring` 自动把 `Stringable` 追加到类接口闭包（`instanceof Stringable` 成立）。`implementsInterface()` 同时支持具体类（查其 `interfaces` 集合）与接口类型（查 `interfaceClosure()`）；`hasMethod()` 也检查接口方法表，使 `Stringable`/`Countable` 等接口类型参数上的 `(string)`/拼接/`strval()`/`count()` 能触发虚分派。
- **`ArrayAccess` / `Countable` / 迭代器协议**：
  - `compileArrayDimFetch()` 若接收者类型实现 `ArrayAccess`，将 `$obj[$k]` 编译为对 `offsetGet($k)` 的虚分派；没有下标（`$obj[]`）时传 `NULL_`。
  - `compileArrayDimAssign()` 对 `ArrayAccess` 调用 `offsetSet($k, $v)`（`$obj[]` 的键为 `NULL_`），表达式结果为右值；`compileIsset()` 调用 `offsetExists($k)` 并转真值；`Stmt\Unset_` 调用 `offsetUnset($k)`。`??=` 复用上述读取与写入路径。
  - `count($x)`：静态推断实现 `Countable` 时直接虚分派 `count()`；静态类型未知且存在 `count` vtable 槽时，运行时用 `rt_type_of` 判定（类型码 5 对象）后分派，否则走 `rt_array_len`。`rt_array_len` 增加保护：非指针/非数组返回值 0，避免对立即数解引用。
  - `compileForeach()`：若被迭代表达式类型实现 `IteratorAggregate`，先调用 `getIterator()` 取迭代器对象；若实现 `Iterator`，直接使用该对象。循环体前调用 `rewind()`，每轮条件调用 `valid()`，值/键分别经 `current()`/`key()` 虚分派并写入目标变量（支持 `list` 解构），递增段调用 `next()`；复用 foreach 深度 scratch 槽与 `break`/`continue` 栈，因此嵌套、`continue`、`break` 与数组 `foreach` 语义一致。
  - 数组 `unset($a[$k])` 改用新增机器码运行时 `rt_array_unset(array, key)`：线性比较键，找到后将后续 `[key,value]` 对逐个左移 16 字节并递减 `count`；缺失键或非数组为 no-op。`rt_dim_get` 等其余数组辅助函数保持不变。
- **运行时函数更新**：`rt_array_unset` 使用 framed 栈帧与 `rt_key_eq` 比较键；左移采用前向逐槽复制（dst < src，无需额外导入 `memmove`）；`rt_array_len` 增加类型/指针校验。

### 生成器（栈式协程）

生成器不改造为状态机，而采用**每个生成器对象一个私有栈的栈式协程**，从而对任意嵌套表达式（`$x = yield`、循环、`try/catch/finally`、闭包内 yield）透明挂起与恢复：

- **对象与状态**：编译期向程序注入内置类 `class Generator implements Iterator`（若用户已声明同名类则跳过注入）。生成器对象是普通堆对象，26 个属性依次保存（偏移常量见 `GeneratorRuntime::OFF_*`，与属性声明顺序严格一致）：`state`（0 创建/1 挂起/2 结束）、`rsp`（生成器栈保存的 RSP）、`callerRsp`、`stack`（256 KiB 堆栈基址）、`body`（原始函数体代码地址）、`arg0..3`（原始 4 个入参寄存器）、`stackArgs/stackArgN`（被调用者栈参数副本）、`current/key/autoKey/return/sent/action/head/callerHead/primed/advanced/barrier/busy/frameHead/callerFrameHead/byRef`（`busy` 标记函数体正在执行，用于拒绝向运行中的生成器 `yield from`；`byRef` 记录 `function &` 声明，供按引用 `yield` 与 `foreach (&$v)` 使用）。由于它是 `Iterator` 的实现，`instanceof Generator/Iterator/Traversable` 与 `foreach` 迭代天然可用。
- **识别生成器**：`Compiler::containsYield()` 递归扫描函数/方法/闭包体（不进入嵌套闭包/箭头函数/类声明），函数级记录在 `$this->functionGenerators`，方法元数据记 `'generator'`，闭包 pending 项同理；`inferClass()` 对生成器调用/方法调用/静态调用返回 `'Generator'`，使 `$g->current()` 等方法与 `foreach` 类型推断正确。
- **包装器 + 原始 body**：被调用例程若是生成器，先发射**包装器**（与普通函数同 ABI 和标签），把原始 4 个入参寄存器与栈参数捕获到对象（定长参数用 `rt_gen_capture_fixed`，可变参数用 `rt_gen_capture_variadic` 扫描 `UNDEF_` 哨兵），`rt_alloc` 分配 256 KiB 栈并调用 `rt_gen_init_ctx` 在栈顶构造初始上下文（8 个被调者保存寄存器槽、R13=生成器对象、返回地址 `rt_gen_start`），返回对象；原始函数体以 `label$body` 另行发射。`rt_gen_start` 在生成器栈上放置 shadow space 与复制的栈参数，恢复原始入参寄存器后 `call body`；body 返回时把返回值写入 `OFF_RET`、置状态结束并切回调用者。
- **上下文切换**：`rt_switch_ctx(RCX=&save_slot, RDX=new_rsp)` 将 RBP/RBX/RSI/RDI/R12–R15 压到当前栈并把 RSP 保存到 `save_slot`，换到目标栈后逆序弹回寄存器并 `ret`，直接返回到目标上下文的挂起点。R13 是当前生成器对象（编译代码不使用 R13，运行时辅助函数保留它）。`rt_gen_resume(gen)` 把调用者 RSP 存入 `OFF_CRSP`，切换到 `OFF_RSP`。
- **`rt_gen_yield`**：`compileYield()` 求值键（缺省存 `UNDEF_`）与值后调用 `rt_gen_yield(RCX=gen, RDX=value, R8=key)`。自动键与数组一致按“当前自动键”维护：自动 yield 取 `OFF_AUTOKEY` 并 +1；显式整数键（tagged 值最低位为 1 且 `(key>>1) >= autoKey`）则把 `autoKey` 更新为 `key+1`；字符串键不更新。注意显式键路径需先用 `and 1` 判类型，判完必须从保存的键值重新取整数再 `sar 1`，否则会把键截成 1 再右移得 0（早期自动键 bug）。随后把键值、当前值写入 `OFF_KEY/OFF_CUR`、状态置挂起、记录当前 handler 链并恢复调用者 head，切回调用者；恢复后按 `OFF_ACTION` 返回 `OFF_SENT` 或 `rt_throw`（处理 `throw()`）。
- **primed 语义**：未启动的生成器上首次 `send()`/`throw()` 由 `OFF_PRIMED` 标记（1=send，2=throw），首次 yield 入口即按此返回/抛出；`rewind()` 仅在创建或未前进的挂起状态允许（`OFF_ADV` 记录已越过首个 yield），否则抛 `Cannot rewind a generator that was already run`；`getReturn()` 未完成时抛 `Cannot get return value of a generator that hasn't returned`；`next()` 首次会先启动到首 yield 再前进。
- **异常隔离**：每次 resume 在生成器活动 handler 链底部安装一个 barrier 节点（目标 `rt_gen_exc_exit`），把调用者链保存到 `OFF_CHEAD`；yield 挂起时把生成器维护的链从全局头摘下保存到 `OFF_HEAD` 并恢复调用者链，resume 时反向接回。若异常逃出生成器体，barrier 把状态置结束、恢复调用者链并 `rt_throw` 到调用者，保证异常不污染调用者 handler 栈。
- **迭代 API**：`Generator` 的方法体为对内部函数 `__aot_gen_rewind/valid/current/key/next/send/throw/getreturn` 的调用，`compileFuncCall()` 将它们映射到 `rt_gen_*`。`__aot_gen_*` 是编译期注入类里定义的普通方法，`foreach` 生成器走既有的对象迭代路径（`rewind/valid/current/key/next`）。`compileNew()` 拒绝直接 `new Generator()`。闭包生成器同样以包装器 + `label$body` 发射；`compileFuncCall()` 对任意非 `Node\Name` 被调用者表达式都按闭包对象 ABI 间接调用，因此 `(function(){ yield 1; })()`、`(gen())->m()` 等可用。
- **按引用生成器**：`function &` 生成器在包装器中写入 `OFF_BYREF`；`compileYield()` 将左值 `yield` 值装箱（变量 `rt_box_ensure`、数组元素经 `emitRefArrayDimBox` 写回、属性 `rt_prop_ref_ensure`，非左值用私有临时盒），`OFF_CUR` 持有盒所有者；`rt_gen_current`/`rt_gen_send`/`rt_gen_throw` 经 `rt_gen_deref_cur` 解引用返回按值结果；`rt_gen_current_ref` 返回拥有所有者的盒供 `foreach ($gen as &$v)` 绑定（`emitForeachObject` 校验对象为 Generator 且 `OFF_BYREF` 非零，否则抛 `Error`/`Exception`）；生成器入口用 `preboxYieldRefVars` 预装箱条件 `yield` 变量；按引用生成器内 `yield from` 编译期拒绝。
- **`yield from` 委托**：`compileYieldFrom()` 先求值操作数存入临时槽，用 `rt_type_of` 运行时判定：类型码 4（数组）走数组循环（`rt_array_len`、`rt_array_val_at`、`rt_array_key_at`，按 tagged 下标步进 2），每次调用 `rt_gen_yield_raw(gen, value, key)`；类型码 5（对象）先在运行时 classId 中匹配 `Generator` 后代集合，命中则调用 `rt_gen_yield_from(outer, inner, ErrorClassId)`；否则匹配 `Traversable` 后代集合，若为 `IteratorAggregate` 先虚分派 `getIterator()` 取得迭代器（返回生成器时按普通 `Iterator` 协议驱动，`send()` 忽略），再按 `rewind/valid/current/key/next` 虚分派循环并调用 `rt_gen_yield_raw`；其余类型经 `emitThrowBuiltinError()` 构造 `Error` 对象抛出 `Can use "yield from" only with arrays and Traversables`。数组/迭代器路径的 `yield from` 表达式求值为 `NULL_`。
  - `rt_gen_yield` 拆成共享核心 + 三个入口：`rt_gen_yield`（模式 0，原有自动键规则）、`rt_gen_yield_raw`（模式 1，键强制显式、不更新外层 `autoKey`，恢复时 `throw` 仍抛入生成器体，供数组/迭代器委托）、`rt_gen_yield_delegate`（模式 2，不更新 `autoKey`，primed/恢复后的动作不抛入外层体，而是返回 `RAX=sent/exception, RDX=action` 给委托循环）。
  - `rt_gen_yield_from` 在生成器栈上循环：内层 state 0 时以 `rt_gen_resume` 启动；state 1 时取 `OFF_CUR/OFF_KEY` 调 `rt_gen_yield_delegate`，按 `RDX` 将 `RAX` 写入内层 `OFF_SENT`、设置 `OFF_ACTION`/`OFF_ADV` 并再次 `rt_gen_resume`（即转发 `send/throw`）；内层 state 2 时返回 `OFF_RET`。内层未捕获异常经内层 barrier 恢复到外层 handler 链，可被外层 `try/catch` 捕获或继续上抛；委托键完全不改外层自动键（外层 `autoKey` 保持委托前的值）。进入委托前检查自委托/`OFF_BUSY`（抛 `Impossible to yield from the Generator being currently run`）与 `state==2`（抛 `Generator passed to yield from was aborted without proper return and is unable to continue`）。
- **与 `foreach` 的交互**：`compileForeach()` 先求值可迭代表达式，静态推断为 `Iterator`/`IteratorAggregate` 时直接走对象迭代；已知为数组走数组迭代；推断未知时用 `rt_type_of` 运行时判断对象类型码（5）动态分派到对象或数组路径（对象路径后必须 `jmp` 跳过数组路径，否则数组迭代结束会跌入对象迭代）。`yield from` 的委托分派同样基于 `rt_type_of` 与运行时 classId 后代集合（见上一条）。

### 距离完整 bootstrap 还有多远（量化）

第一轮补齐了表达式与语句构造后，对编译器自身约 2900 行源码重新做 AST 节点统计。下表是**第一轮之前**的主要障碍与本轮的处理结果：

| 构造 | 原次数 | 本轮结果 |
|------|--------|----------|
| `Instanceof_` | 83 | ✅ 已实现（运行时 classId + 后代集合） |
| `BitwiseAnd/Or/Xor/Not` | 128 | ✅ 已实现 |
| `Foreach_` | 55 | ✅ 已实现（`=>` 与 break/continue） |
| `UnaryMinus` | 52 | ✅ 已实现 |
| `BooleanOr/And/Not` | 66 | ✅ 已实现（短路） |
| `ShiftLeft/Right` | 33 | ✅ 已实现 |
| `Isset_` / `Empty_` | 27 | ✅ 已实现（PHP 真值规则） |
| `InterpolatedString` | 23 | ✅ 已实现（含 int→string 转换） |
| `PostInc/Dec` | 13 | ✅ 已实现 |
| `Ternary` / `Coalesce` | 18 | ✅ 已实现 |
| `Exit_` | 5 | ✅ 已实现（`Expr\Exit_` 立即终止：整数为退出码、其余打印后退出 0） |
| `AssignOp` 系列 | 大量 | ✅ 已实现 |
| `Switch_` | 有 | ✅ 已实现（跳转链 + break） |

**已补齐的构造（原统计共 35 个节点）**：

| 构造 | 次数 | 状态 |
|------|------|------|
| `Throw_` | 5 | ✅ 已实现（运行时 handler 栈 + 非本地跳转） |
| `Include_` | 2 | ✅ 已实现（编译期静态路径展开，支持 once/require） |
| `List_` | 1 | ✅ 已实现（变量/嵌套/空位/整数键/foreach/数组与属性目标） |
| `InlineHTML` | 1 | ✅ 已实现（`?>` 与 `<?=` 输出） |
| `Use_` / `UseItem` | 13 / 13 | ☑️ 编译期语法糖（解析器已把类名解析为 FQN），运行时无需支持 |

> 本轮进一步补齐属性钩子、`readonly`、常用魔术方法、基本后期静态绑定、类型转换、顶层 `const`、`static` 局部变量、`goto`、内置协议接口（`Countable`/`ArrayAccess`/`Stringable`/`Iterator`/`IteratorAggregate`）、数组键 `unset`、`declare`/`@` 与命名空间/`use` 编译期解析后，编译器自身常用语法（含命名空间声明与导入）已能继续由自身前端处理。

#### Full bootstrap 四阶段路线图与阶段 A 实测

按用户确认的路线，full bootstrap 拆为四阶段推进：

- **阶段 A（原生基础设施）✅ 已完成**：`Runtime::imports()` 新增 `CreateFileA/ReadFile/WriteFile/GetFileSize/CloseHandle/GetCommandLineA/lstrlenA`（均 kernel32）；`Runtime::emitFileIO()` 手写机器码 helper `rt_file_read`/`rt_file_write`/`rt_file_exists`/`rt_file_size`/`rt_cmdline`，均遵循 Win64 ABI（framed helper `sub rsp,96`，32 字节 shadow + 24 栈参 + locals，`CreateFileA` 第 5~7 参走 `[rsp+32/40/48]`），tagged string 字节区 `[obj+16]` NUL 结尾可直接作 `char*`。`Stdlib.php` 用受支持子集实现薄封装 `file_get_contents`/`file_put_contents`/`file_exists`/`is_file`/`filesize`/`argv()`（后者解析 `GetCommandLineA` 整串、支持双引号）。编译器 `$internal` 映射表注册 `__aot_file_*`/`__aot_cmdline` 到对应 runtime label。实测原生 exe 能用 `argv()` 接收参数并完成"读源文件→写产物"闭环，selftest 新增 `fileio`/`argv` 两例。
- **阶段 B（进行中）· 动态分派与类型推断**：已交付**运行时按名属性分派**：`emitClassNameHelpers` 追加 `__aot_prop_get_dyn`（按对象 `[obj+8]` 的 classId 分支，遍历该类 `propIndex` 的属性名 C 字面量，调用 `rt_str_eq_cstr`（Runtime 新增，tagged string 字节 vs C 字符串逐字节比较，返回裸 0/1）匹配，命中读 `[obj+16+slot*8]`，未命中返回 `NULL_`）；`compilePropertyFetch` 三处降级路径（`inferClass` 失败、属性名为运行时表达式、二者兼备）统一走该分派，不再跳过。实测编译器源码整体编译 PropertyFetch 跳过 **963→12**；`dyn_prop` 用例覆盖无类型标注参数/动态属性名/继承覆盖/未知属性返回 null，与 PHP 一致。同时修复**编译器通用栈对齐 bug**：`compileAssignOp` 与通用二元运算原用 `push(RAX)` 保存左值跨越 RHS 编译，RSP 错位 8 字节致 RHS 内函数调用（含 WinAPI）崩溃；改用 `allocTemps` temp slot（不动 RSP）后消除，`stack_align` 用例回归。随后补齐**按名属性写分派**：`emitClassNameHelpers` 追加 `__aot_prop_set_dyn`（RCX=对象、RDX=属性名 tagged string、R8=待写 tagged 值，按 classId + `rt_str_eq_cstr` 匹配后写 `[obj+16+slot*8]`，返回所写值），`compilePropertyAssign` 在接收者类推断失败/动态属性名/静态类中无该属性时统一走该 helper；`compilePropertyFetch` 对已知类上的未知属性也改走 `__aot_prop_get_dyn`（PHP 语义返回 null，不产生 notice）。selftest 新增 `dyn_prop_set`。**全量量化**（完整 `src/` + php-parser 全库共 281 文件，单次 `compileProgram`，通过 require 入口递归展开）结果：PropertyFetch 跳过 **1086→0**，整体跳过节点 **5076→185**（FuncCall 149 / MethodCall 13 / Class_ 11 / StaticCall 4 / 其余 18）。MethodCall 缺口仅剩 4 个方法名（`offsetset`/`offsetunset`/`offsetexists`/`newinstancewithoutconstructor`，共 9 处），源于未收集的 ArrayAccess 实现类；FuncCall 高频缺口为 `assert`(43)/`preg_match`(23)/`pack`(12)/`preg_replace`(10)/`class_alias`(10)。剩余：跨文件类型推断、高频函数降级、入口原生化。
- **阶段 C（高频函数降级完成 + 入口原生化部分完成）**：
  - 去反射：`bin/aot` 与 `tests/selftest.php` 改用 `DataSection::offsets()` 公开访问器，`Compiler::unsupported()` 改用 `get_class()` + 命名空间截取；全项目仅 php-parser 的 `JsonDecoder` 保留反射（编译器路径不用）。同时新增 `unsupportedFuncs()` 诊断报告，记录被跳过的函数名与次数。
  - 高频函数降级（Stdlib 受支持子集）：`assert`/`class_alias`/`ini_set`/`ini_get`/`set_error_handler`/`restore_error_handler`/`json_last_error`/`json_last_error_msg`/`is_finite`/`is_nan`/`is_infinite`/`mt_rand`/`rand`/`token_name`/`defineCompatibilityTokens` 为语义降级；`pack` 为真实实现（`_aot_pack_le` 逐字节掩码+算术右移，支持 `q/Q/P/p/J`=8、`v/s/S`=2、`V/l/L/N`=4、`C/c`=1 与 `a/A/Z` 原始串、重复计数，字节输出与 PHP 7.4 一致）；数组指针 `end`/`current`/`next`/`key`/`reset`/`prev` 为无状态近似（数组对象无内部指针字段，`end` 精确、`current/next/key` 取前几位）。
  - 路径 helper：`Runtime::imports()` 新增 `GetCurrentDirectoryA`/`GetFullPathNameA`；`emitFileIO()` 追加 `rt_cwd`（`GetCurrentDirectoryA` → `rt_new_string`）与 `rt_realpath`（`GetFullPathNameA` 规范化，失败回退输入路径）；`$internal` 注册 `__aot_cwd`/`__aot_realpath`；Stdlib 封装 `getcwd`/`realpath`（后者仅规范化、不校验存在性）。
  - 正则特判：`Compiler::compileFuncCall` 对编译器自身源码使用的两种字面量模式做编译期降级——`preg_replace('/[^A-Za-z0-9_]/','_',$s)` → `__aot_sanitize_ident`（逐字节判断是否 `[A-Za-z0-9_]`，否则替换 `_`）；`preg_match` 绝对路径模式 → `__aot_is_abs_path`（返回裸 1/0，对齐 PHP `preg_match` 的 int 返回）。通用 PCRE 引擎不实现，php-parser 中的其余正则（PrettyPrinter/注释路径，stage1 核心不依赖）降级为 NULL。
  - **量化**：全量 281 文件 FuncCall 跳过 **150→46**、总缺口 **186→82**（剩余 `preg_match`24/`preg_replace`10/`end`5 等已在库代码路径降级或近似）。selftest 新增 `pack_assert`/`path_regex`/`array_ptr`（用例 186 全通过）。
  - **实测里程碑**：编译器自身全部源码（完整 `src/` 10 文件）可整体编译成 **2.2MB exe 并原生运行**（退出码 0，`file_exists`/`strlen` 输出正确），但核心类方法调用仍有 `MethodCall×209`/`ClassConstFetch×15` 被跳过（编译期类型推断依赖未编译进来的 php-parser 类）。
  - **原生 tokenizer（优先 PHP 8+）**：用受支持 PHP 子集在标准库写出 `__aot_tokenize`（7 个函数：`_tk_is_alpha/alnum/digit/space`、`_tk_keyword`、`_tk_op2/op3/op3eq`、`token_get_all`），逐字节扫描并产出 **PHP 8 格式** token 数组（多字符 token `[id,text,line]`、单字符运算符为字符串）。覆盖开放标签（含尾随空白）、空白、三种注释 + 文档注释、heredoc/nowdoc、单/双引号字符串与插值（`$var`/`{$a[0]}`)、变量、整数/浮点/十六进制、全部关键字、`T_NAME_*` 命名空间名合并、多字符运算符。与 php-parser `Token::tokenize()` 在混合样本上 **token 流逐项一致**（diff 0）。同时把 **153 个 `T_*` 常量**（PHP 7.4 ID + PHP 8 兼容负数 ID）固化到 `Compiler::TOKEN_CONSTS`，`builtinConstant()` 与 `allKnownConstantNames()` 均纳入，使 php-parser 源码编译时 `\T_WHITESPACE` 等不再是 NULL。`token_get_all` 作为标准库函数注册，php-parser 的 `\token_get_all()` 自动分派。selftest 新增 `tokenizer`（用例 187 全通过）。
  - **stage1 Lexer 实测**：编译器自身源码 + php-parser 的 `compatibility_tokens`/`TokenPolyfill`/`Token`/`Error*`/`Lexer` 可整体编译成 **662KB exe**，其中 `Lexer::tokenize()` 能原生产出 token 数组（跳过仅 `FuncCall×1`/`StaticCall×1`/`Function_×1`/`Class_×1`）。
- **阶段 D（进行中·固定点验证未完成）**：stage0（宿主编译自身）→ stage1.exe → stage2.exe 的固定点验证尚未完成。本轮进展：
  - **修复通用 LSB bug（阻塞 stage1 的关键）**：静态方法中的 `new static` 原先被静态绑定为定义类。php-parser 的 `Token::tokenize()` 是继承自 `TokenPolyfill` 的静态方法，内部 `new static` 错误地造出 `TokenPolyfill` 对象（缺 `Token::getEndPos()`/`getEndLine()`），导致 `Lexer::tokenize()` 的 `postprocessTokens` 分派到 `rt_method_missing` 而崩溃。修复：`Compiler::compileProgram` 分配全局 `__aot_lsb_class` 槽；新增 `scanMethodsNeedingLsb()`/`bodyHasNewStatic()` 在 `collectDeclarations` 后预扫描并按方法 label 标记"体内含静态上下文 `new static`"的静态方法；`emitStaticCall` 仅对这些方法在调用前把被调类 classId 写入该槽（避免被 `self::init()` 等无关静态调用覆盖）；`compileNewStaticLsb()` 在静态上下文（无 `$this`）从该槽读 classId 分配正确运行时类并分派构造器。`compileNew` 据此分流：实例方法 `new static` 仍走 `compileNewStatic`（读 `$this`），静态方法走 `compileNewStaticLsb`。selftest 新增 `lsb_new_static`。
  - **实测里程碑**：编译器 + php-parser 全部 parse 依赖（约 244 文件）整体编译成 8.3MB exe，`token_get_all` 与 `Lexer::tokenize()`（含 `Token` 对象方法）原生正确执行；15 文件/2.5MB exe 的 tokenize 闭环亦通过。
  - **剩余障碍（如实说明）**：`ParserAbstract::doParse()`（生成的 LALR 循环 + 数百 reduce 回调闭包）在该 exe 内运行仍崩溃。经二分定位：崩溃在 `doParse()` 循环/表访问基础结构而非词法阶段——空文件 `<?php ` 即崩、禁用全部 reduce 回调后仍崩、`P3:7`（tokenize 得 7 token）后进入 `doParse` 即崩；且对该热路径插桩会把编译时间从约 5 分钟恶化到 20 分钟以上，说明生成代码规模超出当前编译器高效处理范围。另有 `AssignRef×2`/`WeakReference::create×4`/`static::T_ECHO×1`/`Double×1` 等少量节点降级（非致命或对非目标路径）。stage1→stage2 固定点验证仍未完成，full bootstrap 未达成。

  - **原生解析器内存失控根因（已修复）**：完整 stage1 运行时曾以约 500MB/秒持续分配并拖垮整机（WorkBuddy 退出）。宿主侧编译 stage1 峰值实测仅 292MB，排除宿主泄漏；根因在生成程序：① Stdlib 的 `current()/next()/key()` 原为无状态近似，`next()` 永远返回第二个元素，使 php-parser `CommentAnnotatingVisitor` 在含两个以上注释的文件里无限构造 Comment 对象；现数组头扩为 40 字节并保存 cursor，新增 `rt_array_cur/next/prev/reset/end/key` 原生 helper（`__aot_array_*`），语义对齐 PHP。② `token_get_all` 把插值串中普通 `{` 误认为 `{$`，内层循环不推进 `$i` 而死循环；现仅 `{$` 触发插值。修复后 138KB 标准库源码原生解析 23 秒、峰值约 170MB。另为 `ParserFactory` 补 `PHP_MAJOR_VERSION/PHP_MINOR_VERSION=8.5` 使其走普通 Lexer；**故意不定义 `PHP_VERSION_ID`**，否则 php-parser `TokenPolyfill.php` 顶部 `return` 会提前结束 stage1 主程序。③ **（本轮）裸 `$` 插值死循环**：双引号字符串插值检测原先对任意 `$`（`ord===36`）都设 `$interp=true`；裸 `$`（如 `"'$'"`、`"cost: $5"`，后不跟标识符）在 PHP 中不是插值起点，进入插值循环后通用文本分支在 `$`（`$o2===36`）处 break 但不 emit、不推进 `$i`，外层 `while` 无限循环持续分配，是"完善功能时整机内存被打爆/WorkBuddy 退出"的真正根因（触发文件 `Parser/Php7.php` 第 352 行 `"'$'"`）。修复：检测只在 `$name`（下一字符为字母）或 `{$` 时进入插值；插值体内裸 `$` 也作为字面文本 emit 并推进。宿主诊断 `tests/_diag_tokenize.php` 复现/验证：Php7.php 由 30s 超时降为 0.048s/22MB/64946 tokens；原生探针重复 tokenize 稳定。`bare_dollar_interp_tokens` 回归。
  - **当前障碍**：完整 stage1.exe 约 8.8MB 可编译，应用级 stage1→stage2 固定点已通过；full 版自编译时相位 trace 显示越过 Php7.php 后在 `Stdlib.php` 的 `parseIncludedFile()`→`parse()` 阶段段错误（exit=139，trace 停在 `INC:Stdlib.php` 未到 `LEXPARSED:`）。独立原生探针确认 `Parser\Php8::parse()` 在原生运行时抛出 `Closure` 对象（AOT 异常表示），且对异常取 `getMessage()`/走 catch 路径会再次崩溃（exit=147），属独立运行时缺陷。严格 stage1→stage2 编译器自举固定点仍未完成。
  - **原生 stage1 四个新增根因与修复（本轮）**：① 原生数组赋值别名使 `predeclareVariables()` 的 `array_pop()` 掏空主 AST，stage2 空输出；改为先复制再遍历，主语句存 `$this->mainAst`。② `Backend\Buffer` 属性 `.=` 走分配式 `rt_concat`，逐字节发射机器码时 O(n²) 泄漏，约 130 个函数后崩溃；属性/静态属性 `.=` 改走 `rt_append2`（`HeapReAlloc` 原地扩展）。③ `X64::link()` 的 `patchI32()` 每次用 `substr_replace()` 重分配整段代码，fixup 多时崩溃；新增 `rt_patch_i32` 原地写 4 字节，由 `Buffer::patchI32()` 静态调用特判降级。④ php-parser v5 的 `Scalar\Int_` 与旧 `Scalar\LNumber` 在宿主由 `class_alias()` 统一，但原生模式 `class_alias` 是空操作，导致整数字面量编译为 NULL；编译器现同时识别两者。另修正 tokenizer：`->` 后的保留字按 PHP 8 规则记为 `T_STRING`（`$this->new` 等 vendor 属性）。
  - **固定点验证结果（应用级）**：stage1 编译目标程序成功（约 13~21 秒，退出码 0），stage2 输出与宿主机编译同一目标的产物逐字节一致：`BOOTOK:42\r\n;`、文件写入 marker `C`、以及 `1,2,3,|42\r\n;`（含函数、数组、`sort`、`foreach`、`.=`）。这说明 stage0→stage1→stage2 对当前受支持目标已经闭环。**严格 full bootstrap 已在后续完成**：stage1 编译编译器自身源码的崩溃经多轮修复（tokenizer、nowdoc、PCRE 降级、数组/字符串内存与 `rt_release` 引用计数、接口 `instanceof`、`setBaseDir` 等，详见 README 第 7 条）后打通，stage1==stage2==stage3 字节级固定点成立（v40 MD5 `0cd4d5f500b59f027319d0273f646417`，10,902,016 字节，单次自编译约 6.5 秒、峰值工作集约 0.81GB；v33 通过静态字符串对象、单字节字符串驻留、`pack` 降级、nowdoc 按行去缩进、数组头+entries 单次分配、PE user-data 16 字节对齐、数组元素覆盖 `rt_release` 修复引用计数泄漏，将峰值工作集从 v32 的 4.05GB 降到 1.37GB；v34 新增 `rt_str_pos_from` 让 `strpos($s,$needle,$offset)` 不再 `substr` 拷贝剩余串，消除了 `substr_count`/`strrpos` 循环在 147KB nowdoc token 上的约 166MB O(n²) 分配，峰值进一步降到 1.04GB；v35 新增固定块 bump 分配器、数组字面量精确容量、`rt_byte` 字节原语、`rt_array_unset` 尾元素 O(1) 快路径、数组扫描内联键比较与 `rt_share`/`rt_release` 整型快路径，峰值降到约 0.83GB、自编译降到约 6.5 秒）。
仍缺浮点/正则引擎、php-parser 完整 Parser 原生化、完整可见性检查与写时复制语义。本版本如实标注：full bootstrap 已达成三阶段字节级固定点（阶段 A/B/C/D 全部完成）；仍缺浮点/正则引擎、完整可见性检查与写时复制语义。另注：早期"文件函数结果在复杂表达式内部直接调用崩溃"的问题已定位为编译器通用栈对齐 bug（`push` 跨越 RHS 使 RSP 错位），已在阶段 B 用 temp slot 修复（`stack_align` 回归），但 tokenizer 结果 + 循环的新场景经二分定位后确认**并非栈对齐问题**：`file_get_contents`/`foreach` 单独均正常，崩溃只发生在长循环 `.=` 累计——`rt_concat` 每次 `HeapAlloc` 新字符串且旧对象不释放，总分配量 O(n²)，约 7 万次后堆耗尽、`HeapAlloc` 返回 NULL 并向其写入而段错误。已修复：`Runtime::emitAppend` 新增 `rt_append2(old, rhs)`，用 `HeapReAlloc` 就地扩展左字符串（先 `rt_to_string` 规范化两操作数、自追加检测并回退 `rt_concat`、`HeapReAlloc` 失败回退 `rt_concat`），`compileAssignOp` 对简单变量左值的 Concat 改调它；selftest 新增 `concat_growth`（7.2 万次拼接 + 整数 token 混合 + 自追加），用例 187→188→189→193，全通过（193 含 LSB、`static::class`、`instanceof` 标量守卫、原生数组指针与注释 token 回归）。限制：无引用计数，共享别名的字符串被原地扩展后内容可能改变（实测常见样本仍与 PHP 一致）。

### 异常模型（throw / try / catch / finally）

不使用 `setjmp/longjmp` 或 C 运行时，异常处理完全由手写机器码实现：

- 可写全局区（数据段中追加的 `__aot_handler_head`、`__aot_exc`；PE 数据段标志改为可写 `0xC0000040`）。
- `rt_try_push(target)` 在堆上分配 handler 节点并压入链表，节点保存 `prev`、跳转目标、调用方稳定 `RSP`/`RBP` 以及非易失寄存器 `R12–R15/RBX/RSI/RDI`。
- `rt_throw(value)` 将异常值写入 `__aot_exc`，弹出链头节点，恢复 `RSP/RBP` 与非易失寄存器后 `jmp reg` 到处理器标签；无处理器时 `ExitProcess(255)`。
- `rt_try_pop()` 在正常路径、`return`、`break`、`continue`、`exit` 时弹出处理器集合（编译期按词法 `tryDepth` 与循环入口深度计算弹出数量），保留 `RAX` 返回值。
- **控制转移跨 `finally`**：编译期用 `finallyByDepth` 记录各 handler 深度对应的 `finally` 语句。`return`/`break`/`continue` 通过 `emitUnwind(targetDepth)` 逐个弹出 handler，并在跨出深度处**内联展开**该层 `finally` 体后再跳到最终目标；`return` 先把待返回值存入 scratch 槽，`finally` 正常结束后恢复。若 `finally` 内 `return`/`throw`，则直接覆盖原控制转移；若无 `finally` 则退化为纯弹栈，不产生额外代码。`exit` 保持立即终止语义，不执行未运行的 `finally`。
- `list()`/`[]` 解构复用 `rt_array_get`：按深度使用独立 scratch 槽保存中间数组（支持嵌套、空位、字符串/整数键和 `foreach (... as [$a,$b])`）；目标可为变量、数组元素或对象属性，未定义数组基变量自动创建空数组。例程入口把全部用户变量槽初始化为 `null`，缺失键由 `rt_array_get` 返回 `null`。
- **关联数组运行时**：数组对象是稳定头部 `[type=2][count][capacity][entriesPtr]`，entries 为 `[key][value]` 键值对序列（插入顺序即遍历顺序）。`rt_array_new` 按提示容量分配 entries；`rt_key_eq` 对整数键按标签值、对字符串键按长度+逐字节比较；`rt_array_get/set` 线性查找并更新或追加，容量满时仅 `HeapReAlloc` entries 缓冲区，因此数组头部指针（可能被多个变量共享）保持不变；`rt_array_key_at/val_at` 供 `foreach` 按位置取键值，`rt_array_append` 扫描最大整数键后调用 set，`rt_array_len` 返回条目数。当前语义限制：数字字符串键不自动归一化为整数键，数组赋值共享同一可变对象（无写时复制/引用）。
- 编译期 `catch` 类型检查：未声明的异常类名匹配任意值；非对象抛出值匹配第一个 catch；已声明类按运行时 `classId` + 后代集合判断。内置简化 `Exception/RuntimeException/LogicException/InvalidArgumentException/Error` 在编译期注入。

### 内置标准库（Stdlib）

`src/Compiler/Stdlib.php` 以受支持的 PHP 子集编写了常用函数（类型判断/转换、字符串、数组、基础数学），在 `compileProgram` 中由宿主 `php-parser` 解析为 AST，与用户函数同等发射为机器码（用户同名函数优先，标准库版本不发射）。这样既快速扩充内建函数，也作为对编译器自身能力的持续自测。

只读/写标签布局的基础操作由机器码原语提供，PHP 层通过 `__aot_*` 内部函数名调用（在 `compileFuncCall` 中分派到 `rt_*`）：

| 内部名 | 运行时 | 语义 |
|--------|--------|------|
| `__aot_type_of` | `rt_type_of` | 返回类型码标签整数：0 null/1 bool/2 int/3 string/4 array/5 object/6 closure |
| `__aot_str_slice` | `rt_str_slice` | 按起始/长度切片字符串（两端夹取） |
| `__aot_str_pos` | `rt_str_pos` | 字节子串查找，返回偏移或 `FALSE_` |
| `__aot_ord` / `__aot_chr` | `rt_ord` / `rt_chr` | 首字节码 / 单字节字符串 |
| `__aot_array_has` / `__aot_array_pop` | `rt_array_has` / `rt_array_pop` | 键存在性（区分缺失与 null 值）/ 弹出末尾条目 |
| `rt_array_extend` | （`[...$arr]` 与展开调用参数构造） | 将源数组条目合并进目标数组：整数键走 `rt_array_append` 重排，字符串键保留 |
| `rt_apply_fn` / `rt_apply_meth` | （展开调用的运行时装配） | 按 `argsArray` 与 `meta` 动态摆放寄存器/栈参数，实例方法版额外接收 `thisObj` |
| `rt_clone_object` | （`clone` 对象浅拷贝） | 按 classId 查 `__aot_class_props` 得到属性数并复制 classId 与全部属性槽 |
| `__aot_class_props` | （`emitDispatchTables` 追加的数据表） | 以 classId 为下标的类属性个数表（普通 qword） |
| `rt_dim_get` | （数组下标与字符串下标统一入口） | 动态下标：数组走 `rt_array_get`，字符串按字节返回单字符字符串 |
| `rt_str_to_int` | （字符串数值解析） | 跳过首尾空白、可选符号，按十进制累加；返回 `RAX=前缀数值`、`RDX=是否完整数值`（供 `rt_compare` 判定数值字符串） |
| `rt_compare` | （`< <= > >=` 关系比较） | 分类 int/string/bool-null/other：全数值或数值字符串按数值比较，字符串按字典序；null 与字符串按空串长度；其余经 `rt_to_bool` 后比较。返回 `RAX ∈ {-1,0,1}` |
| `rt_pow` | （`**` / `**=` 幂运算） | 去标签后以 `imul` 循环乘基（指数为 0 得 1，负指数返回 0），结果重新打整数标签返回 `RAX` |
| `rt_exit` | （`exit`/`die` 立即终止） | 整数（粗标签）取 `(v>>1)&0xFF` 直接 `ExitProcess`；其他值 `rt_to_string`+`rt_print` 后 `ExitProcess(0)`；永不返回 |
| `rt_box_arg` | （按引用参数入口 `boxByRefParams`） | 若传入值为堆指针且 `[ptr] == TYPE_REF`（低 4 位为 0）直接返回同一 box；否则 `rt_alloc(16)` 新建 `[TYPE_REF][value]` 并返回，实现引用实参共享、非引用实参按值隔离 |
| `__aot_class_name` | （`emitClassNameHelpers` 发射，供 `get_class($value)`） | 校验对象标签/`TYPE_OBJECT`，读 classId 后匹配类名表 `__aot_cn_<id>`，返回新字符串；非对象返回 `''` |
| `__aot_class_parent` | （同上，供 `get_parent_class($value)`） | 同上取 classId 匹配 `__aot_cp_<id>` 返回父类名字符串；无父类返回 `FALSE_` |
| `__aot_object_vars` | （`emitClassNameHelpers` 发射，供 `get_object_vars`/`json_encode`） | 校验对象标签/`TYPE_OBJECT`，按 classId 遍历 `__aot_ovp_<id>_<n>` 属性名 C 串（子类自有属性优先顺序）逐个 `rt_new_string` 并调用 `rt_array_set` 构造 `prop => value` 数组；非对象返回 `FALSE_` |

限制：`str_replace` 等为常用简化版；`min/max`、`array_push`、`array_merge` 已使用可变参数实现；`sprintf` 家族为整数/字符串格式子集（`%f/%e/%g` 仅按近似整数值格式化，不支持真正浮点）；暂无浮点类型、正则（文件 I/O 已通过阶段 A 的 kernel32 原生 helper 支持：`file_get_contents`/`file_put_contents`/`file_exists`/`is_file`/`filesize`/`argv()`，见第 8 节）。比较运算 `rt_compare` 已按 PHP 7.4 处理数值/数值字符串/字典序/bool/null，`==`/`!=`（`rt_eqv`）复用它实现 PHP 7.4 宽松相等（`a == b` 等价于 `($a <=> $b) == 0`，数字字符串/布尔/null 隐式转换均一致）；但两个不同数组/对象仍按指针身份比较（不像 PHP 递归比较元素/属性），含浮点样式字符串比较按整数解析结果判定，与 PHP 数值比较可能有差异。`ctype_*` 按 C locale 单字节分类（空串 false、整数参数 0~255 按 ASCII），`ctype_blank`（PHP 8.1+）按 8.1 语义实现。`hex2bin` 对奇数长度/非 hex 返回 false、不产出宿主 Warning；`addcslashes` 的 `X..Y` 仅处理递增范围（逆序按字面字符、不产出 Warning）；`stripcslashes` 不支持 `\uHHHH`/UTF-8 多字节。`define()` 仅支持字面量常量名，动态 `defined()`/`constant()` 仅在编译期已知常量名集合中匹配；`constant('C::class')` 与 PHP 7.4 一致返回 `false`。`sort` 族/`usort`/`array_shift`/`array_unshift` 依赖数组按引用共享同一可变数组（未模拟写时复制）；`sort` 族比较规则简化，`array_diff` 族按字符串化值比较，`array_column` 只支持标量下标列。`array_is_list` 等 PHP 8.1+ 函数已内置实现，但宿主机 PHP 7.4 无此函数（差分测试需规避）。`echo` 整数按项目约定输出带换行（`rt_print` `'%lld\n'`），自测期望与此一致。第三批补充：`pow()` 负指数返回 0（无浮点）；`decbin/decoct/dechex` 负数按 64 位补码输出，`bindec/octdec/hexdec/base_convert` 忽略非法字符但不模拟浮点溢出；`strnatcmp` 对前导零等边界简化；`array_unique(SORT_REGULAR)` 的宽松相等为近似实现；`array_map` 多数组按最长数组 `null` 补齐；`strip_tags`/`wordwrap`/`str_word_count` 为常用简化实现；`foreach (&$v)` 仅支持数组路径，循环结束后变量不复绑定到末尾元素；`count()` 仅支持单参数。引用赋值 `=&` 支持变量、数组元素（含嵌套/追加桶）、实例/静态属性（含动态属性名与未知接收类）与按引用返回/普通调用结果之间的组合，属性槽按需惰性提升为 `TYPE_REF` 盒并共享（属性绑定数组桶时复用桶自身的盒；普通按值调用结果包入新盒）；`unset()` 属性槽会解除该槽的盒绑定而保留其它别名，`unset` 普通变量仍为其分配新 box 解绑当前变量；按引用实参支持变量与数组元素/属性左值（非变量实参用临时盒并在调用后写回，非左值表达式用 `rt_box_arg` 新装箱按值隔离）。`get_class()` 无参仅在类上下文可用（类外返回空串）；`method_exists`/`property_exists`/`is_a`/`is_subclass_of` 的目标类名须为字符串字面量，接收者表达式依赖编译期类型推断，推断不出时返回 `false`；`call_user_func*` 仅支持下移的已知函数名/`[类或对象, 方法]`/闭包与第一类可调用，动态拼接名不支持。`substr_compare` 无宿主 Warning 输出；`natsort`/`natcasesort`/`uasort`/`uksort` 用冒泡实现；`array_splice` 重建数组；`var_dump` 对象只输出类名与 0 属性占位、`var_export` 对象输出 `Class::__set_state(array(\n))` 占位，两者均不标注引用 `&`。`json_decode` 恒将对象解析为关联数组（无 `stdClass` 动态属性、忽略 `$associative` 对象区别），小数/指数为整数截断，忽略深度与多数标志；`json_encode` 仅实现默认转义与 `JSON_UNESCAPED_SLASHES`/`JSON_UNESCAPED_UNICODE`/`JSON_FORCE_OBJECT`/`JSON_PRETTY_PRINT`，对象包含全部已声明属性（不区分可见性）；`html_entity_decode` 仅解码 `amp/lt/gt/quot/apos/nbsp` 与数字实体；`str_getcsv` 单行简化解析；`levenshtein` 按字节动态规划；`preg_quote` 转义 ASCII 元字符与分隔符；`get_object_vars` 返回全部已声明属性且子类自有属性在前，非对象返回 `null` 不输出警告；`Error` 独立实现 `Throwable`（非 `Exception` 子类），`Closure` 仅特判 `instanceof`/`get_class`/`class_exists` 而非真实可实例化类。动态名解析仅在名字可静态求值（字面量/变量/拼接/常量数组元素）或编译期常量传播命中时成立；运行时才知道名字时降级为 `NULL`（动态方法/静态调用计入 unsupported，动态函数调用经 `rt_type_of` 只放行真闭包），不构建运行时函数名按名分派表。`serialize`/`unserialize` 仅覆盖 null/bool/int/string/数组与公开属性对象，浮点 `d:` 与受保护/私有属性的可见性前缀（如 `\0*\0`、`\0Class\0`）未覆盖；`unserialize` 遇未知类型返回 `null`。`array_walk`/`array_walk_recursive` 已实现（动态闭包调用按闭包头 `CLOSURE_BYREF_OFFSET` 的按引用参数掩码在调用点装箱实参，第一类可调用转发目标引用掩码；掩码仅覆盖前 32 个参数）；`global` 语句、`$$name` 动态变量名、`compact`/`extract` 均不支持（节点/调用按 unsupported 跳过，`compact`/`extract` 不会生成运行时代码）。`soundex` 按 ASCII 单字节实现经典编码（空串 `false`、非空无字母 `0000`、首字母编码参与重复合并、元音/`h`/`w` 打断连续编码），非 ASCII 字节不可编码；`checkdate` 参数按整数处理（年 1~32767、月 1~12、日按闰年当月天数），不模拟 PHP 对非整数参数的隐式转换。文件 I/O（`file_get_contents`/`file_put_contents`/`file_exists`/`is_file`/`filesize`/`argv()`）经 kernel32 原生 helper 实现：`file_get_contents` 读失败返回 `false`、`file_put_contents` 返回写入字节数（`CREATE_ALWAYS` 覆盖、`shareMode=0`）、`filesize` 为 DWORD（>4GB 截断），不支持 PHP 的流上下文/远程协议/追加模式；`argv()` 解析命令行按空白与双引号切分（不处理 Windows 反斜杠转义与 `\"`），argv[0] 为 exe 路径。早期文件函数结果在复杂表达式内调用的栈帧崩溃已修复（见第 8 节阶段 B 栈对齐修复）。按名属性分派 `__aot_prop_get_dyn` 仅在已发射的类上工作：属性名比较为单字节精确匹配，未命中返回 `NULL_`、不触发 `__get` 魔术方法（静态已知类且属性缺失时仍走 `__get`）。

### 编译期 include / require

`include` 等不是运行时文件读取，而是在编译前由 AST 预处理展开：

- `annotateIncludes` 记录每个 `Include_` 所在文件目录；`expandIncludes` 将语句位置的 include 替换为被包含文件的 AST（递归展开）。
- 路径静态求值支持字符串字面量、拼接、`__DIR__`、`__FILE__`、`dirname()`、相对路径（优先相对当前文件目录，再回退 cwd）。
- `*_once` 按 `realpath` 在编译期去重；缺失 `require` 编译时报错，缺失 `include` 表达式求值为 `false`。
- 表达式位置（如 `$v = include 'x.php'`）内联编译文件语句，并把顶层 `return` 重定向到表达式结果标签（默认值 1）。
- 被包含文件顶层声明的函数/类参与 `collectDeclarations`；表达式位置内联文件中的声明暂不注册全局符号表。

## 7. 测试策略

- `tests/smoke_pe.php`：手动发射一小段机器码调用 `ExitProcess(37)`，验证 Buffer+X64+PE 最小闭环。
- `tests/selftest.php`：205 个端到端用例，编译→执行→比对 stdout 与退出码。覆盖基础运算、位运算/移位、一元/逻辑短路、三元/`??`/`??=`、复合赋值/自增自减、`isset/empty`、`foreach`（含 `=>`、解构与嵌套）、`switch`、字符串插值、`instanceof`（含继承与接口）、类/继承/常量、静态属性（共享/重声明/复合赋值/自增/`??=`）、接口常量与 `::class`、`clone`/`__clone`、第一类可调用、闭包/静态方法/嵌套闭包、虚方法分派/重写/`parent::`、构造器属性提升、命名参数、可变参数与实参展开（函数/方法/静态/构造器/闭包、混合定长与数组展开、`[...$arr]`）、接口与抽象类（多级 extends、多 implements、接口类型提示虚分派、`instanceof` 接口）、枚举（单元/backed、`cases()`、`from()/tryFrom()`、枚举方法、实现接口、`instanceof UnitEnum/BackedEnum`）、`match`（含严格比较与未匹配异常）、nullsafe、严格相等、trait（冲突/别名/嵌套）、属性钩子（get/set、箭头简写、递归保护、继承覆盖）、`readonly` 属性/类、魔术方法（`__toString`/`__get`/`__set`/`__isset`/`__unset`/`__call`/`__callStatic`/`__invoke`）、基本后期静态绑定（`static::`/`new static`）、类型转换（`(int)/(string)/(bool)/(array)`，含 null/数组/对象）、顶层 `const`、`static` 局部变量、`declare`/`@`、命名空间/`use` 基本语义、内置协议（`ArrayAccess` 读写/`isset`/`unset`/`??=`/`$obj[]`、`Countable` 静态与动态 `count($x)`、`Stringable` 隐式接口与类型提示、`Iterator`/`IteratorAggregate` `foreach` 含 `break`/`continue`/嵌套）、`goto`/标签、数组键 `unset` 真正删除条目、生成器（基础迭代/current/key/valid/getReturn、primed send/throw、生成器内 catch 与上抛、finally、自动键/字符串键规则、方法/静态方法/闭包生成器与立即调用、`yield from` 委托数组/生成器/Iterator/IteratorAggregate 与返回值/异常转发、非法操作数/已结束/自委托错误）、闭包/箭头函数/嵌套闭包/生成器闭包中的 `$this` 自动绑定与 `self::`/`parent::`/`static::` 解析，异常（跨函数 throw、catch 类型匹配、finally、return/break 时处理器弹栈与 `finally` 执行、finally 覆盖返回、嵌套 finally、未捕获码 255、内置异常类）、include（语句/表达式/once/相对路径/嵌套/函数内/缺失）、`list()`/`[]` 解构（嵌套/字符串与整数键/空位/缺省/数组目标）、关联数组（字符串键读写/遍历/追加/扩容/键内容比较/共享别名）、内联 HTML，以及默认参数/多参数/闭包默认参数、标准库字符串/数组函数（可变参数 `array_push`/`array_merge`/`min`/`max`、`str_pad`/`strrev`/`strstr`/`array_key_first`/`array_key_last`/`array_fill_keys`/`array_product`、`sprintf`/`vsprintf`/`printf`/`vprintf` 位置与顺序参数混合及各类格式）、`exit`/`die`（表达式形态：整数退出码、消息输出、bool/null 参数）、`if/elseif/else` 多级链、关系比较 `</<=/>/>=`（整数、负数、字符串字典序、数值字符串、字符串与整数比较、bool/null 混合）、内置常量（`STR_PAD_*`/`PHP_EOL`/`DIRECTORY_SEPARATOR`/`PATH_SEPARATOR`/`PHP_INT_SIZE`）、字符串内容比较、真值判断、数组字面量自动键、魔术常量（`__LINE__`/`__FILE__`/`__DIR__`/`__NAMESPACE__`/`__FUNCTION__`/`__METHOD__`/`__CLASS__`/`__TRAIT__` 于命名空间/trait/类/函数/闭包上下文）、匿名类（继承/接口/方法）、`define`/`defined`/`constant` 与重复定义、符号存在性内省（`function_exists`/`class_exists`/`interface_exists`/`trait_exists`/`enum_exists`）、`gettype`/`intdiv`、幂运算 `**`/`**=`、逻辑词 `and/or/xor`、太空船 `<=>`、第二批标准库字符串函数（`strcmp` 族/`stripos`/`strripos`/`ucwords`/`substr_count`/`substr_replace`/`chunk_split`/`str_ireplace`/`addslashes`/`stripslashes`/`nl2br`/`htmlspecialchars`/`htmlspecialchars_decode`/`number_format`/`strtr`）、数组/排序/调试函数（`array_shift`/`array_unshift`/`array_reduce`/`array_chunk`/`array_diff`/`array_intersect`/`array_diff_key`/`array_intersect_key`/`array_count_values`/`array_column`/`array_pad`/`array_replace`/`array_is_list`/`sort` 族/`usort`/`print_r`）、第三批语言与标准库函数（`do ... while`/`break`/`continue`/嵌套、`print` 表达式、数组按引用 `foreach (&$v)` 写回、`array_slice` 键保留、`array_map` 多数组与 `null` 回调、`array_filter` 模式、递归合并/替换、关联差集、`array_change_key_case`、`SORT_*`/`ARRAY_FILTER_USE_*`/`CASE_*` 常量、`str_replace/str_ireplace` 数组参数、`strpbrk/strspn/strcspn/str_rot13/quotemeta/count_chars/str_word_count/strip_tags/wordwrap/strnatcmp/strnatcasecmp`、`pow/decbin/decoct/dechex/bindec/octdec/hexdec/base_convert`），另有 PHP 引用（`=&`、按引用参数与默认值、方法/静态方法/构造器按引用传参、`use (&$x)` 按引用捕获、boxing 共享与 `unset` 解绑）、类/符号内省（`get_class`/`get_parent_class`/`method_exists`/`property_exists`/`is_a`/`is_subclass_of` 含 `$allow_string`/表达式与字符串形式）、动态调用（`call_user_func`/`call_user_func_array` 支持函数/静态方法/实例方法/闭包与第一类可调用）、第四批标准库（`substr_compare`/`strrchr`/`stristr`/`strchr`/`array_splice`/`natsort`/`natcasesort`/`uasort`/`uksort`/`var_dump`/`var_export` 的格式与排序语义）、第五批工具函数与内省（`json_encode`/`json_decode` 标量/数组/对象/转义/Unicode/`JSON_*` 标志与 pretty 输出、`base64_encode`/`base64_decode`、URL 编解码、`html_entity_decode` 实体与标志、`str_getcsv`、`levenshtein`、`preg_quote`、`get_object_vars` 含继承属性枚举顺序、`Throwable`/`Error` 层级与 `Closure` 的 `instanceof`/`get_class`/`class_exists`）、动态名解析（`dynamic_names`：动态函数/方法/静态/类名、动态属性读写、数组元素名、常量传播与失效、非闭包安全降级）、`hash_serialize`（`crc32`、`serialize`/`unserialize` 标量/数组/对象与特殊字符）、`bigint_tostring`（1~11 位及负数整数转字符串正确性）、`ctype`（12 类字符判断与整数 ASCII 参数）、`looseeq`（`==`/`!=` 宽松相等 32 组表达式对齐 PHP 7.4）、`bytes_codec`（`bin2hex`/`hex2bin`/`addcslashes`/`stripcslashes` 二进制字节与 C 转义边界）、`soundex`（语音编码，含空串 `false`/前导非字母/重复编码压缩）、`checkdate`（年 1~32767、月 1~12、闰年当月天数）、`fileio`（原生文件读写/存在性/大小）、`argv`（命令行解析）、`stack_align`（复合赋值/二元运算 RHS 内函数调用的栈对齐回归）、`dyn_prop`（运行时按名属性分派：无类型标注参数/动态属性名/继承覆盖/未知属性）、`dyn_prop_set`（按名属性写分派：无类型参数对象/动态属性名/继承覆盖/复合赋值）、`pack_assert`（`pack` 字节输出对齐 PHP 与 assert/is_finite/json_last_error 降级）、`path_regex`（`getcwd`/`realpath` 与编译器自身正则模式的编译期特判）、`array_ptr`（数组指针 end/current/next/key 近似）、`tokenizer`（原生 token_get_all：开放标签/关键字/命名空间合并 `T_NAME_*`/字符串插值/注释/运算符的 token ID 流），另有 4 项编译期错误用例（实例化抽象类/接口/枚举、缺失接口方法实现须在编译期报错）。
- `tests/fixtures/`：综合示例——`features.php`（基础）、`expr.php`（表达式）、`flow2.php`（foreach/switch/插值/instanceof）、`oop.php`、`advanced.php`、`closure.php`。

### 已解决（原已知缺口）：暂停 Generator 销毁时的 finally 展开（2026-12-20 审计，后续已实现）

> 说明：本节保留当时的审计记录。后续已实现独立的 close 控制流（内部 `CLOSE_TOKEN` 绕过 catch、LIFO finally、`yield from` 递归关闭、`rt_gen_close` 幂等状态机）、对象最后所有者析构与生成器栈物理回收。两个原已知失败夹具已迁入 `tests/selftest.php`（`generator_suspended_destroy_unwind`、`generator_nested_yield_from_destroy_unwind`），`tests/known_failures/` 目录已移除。

当前生成器运行时有独立的 rt_gen_resume / rt_gen_yield / rt_gen_yield_from 状态机，并在暂停时把生成器自己的异常 handler 链保存在 OFF_HEAD；恢复时再把该链接接回当前执行上下文。GeneratorRuntime::emit() 没有生成器 close/destroy/finalize 入口。rt_gen_release_args 只释放首次恢复前保存的参数快照，不会恢复协程，也不会展开挂起栈上的 handler/finally。

因此，暂停状态的 Generator 被销毁时，当前实现没有执行其挂起栈中的 finally 的机制。嵌套 yield from 会进一步要求按委托关系从外向内正确关闭子生成器，并保持异常 handler 链、按引用参数和数组 COW 所有权一致。此行为尚未实现，不得将它描述为 PHP 兼容。

当时的证据保存在 `tests/known_failures/generator_nested_yield_from_destroy_finally.php`（现已迁入 `tests/selftest.php` 的 `generator_nested_yield_from_destroy_unwind` 用例）。其期望输出为 `1,1:7:1:2`：销毁外层暂停生成器后，最深层 finally 必须把引用数组第二项改为 7，同时不能修改 COW 兄弟副本。

正确修复不能只在 unset 处直接执行一个 finally，也不能把普通异常随意注入生成器（用户 catch 可能捕获它）。需要一个专用、不可被用户 catch 截获的 close/unwind 路径：在生成器仍暂停且不处于 busy 状态时，恢复其协程上下文，按 PHP 的非局部退出规则展开当前 handler/finally 链；对 yield from 递归关闭被委托生成器；保证 finally 中新抛出的异常按关闭期间的异常传播规则处理；最后释放生成器保留的参数快照和委托引用。运行中的生成器、循环委托、重复关闭及 finally 再次触发对象销毁都必须有明确的状态转换和防重入保护。

上述机制实现后，该复现已作为正式通过用例纳入自测；下面的审计内容仅作历史记录保留。

### Generator close/unwind implementation audit (2026-12-20)

本轮对 `GeneratorRuntime`, `Runtime::emitTryPush/emitThrow`, `Compiler::compileTryCatch` 和对象/值释放路径完成交叉审计。结论：不能只在 GeneratorRuntime 增加 close 标签并复用 `rt_throw`。

#### 当前可验证的结构

- Generator 对象固定属性布局：`OFF_STATE`（0 created / 1 suspended / 2 finished）、`OFF_RSP`、`OFF_HEAD`、`OFF_CHEAD`、`OFF_BARRIER`、`OFF_BUSY`。目前没有 closing/closed 状态位。
- `rt_gen_resume` 在 generator handler 链底部安装 barrier；yield 时从全局 handler 链剪下 barrier，并将 generator handler head 保存在 `OFF_HEAD`。
- `rt_gen_yield_from` 的委托循环把 inner Generator 指针保存在挂起的 outer native stack frame 的局部槽（其 `rbp-16`），每次恢复时重新驱动 inner；没有独立的持久 delegate 属性。
- `rt_try_push` 分配 88 字节节点，布局为 `[prev,target,savedRsp,savedRbp,r12,r13,r14,r15,rbx,rsi,rdi]`。节点没有 handler kind 或 close/finally 专用目标。
- `rt_throw` 无条件弹出当前 handler 并跳到其唯一 target。`compileTryCatch` 对有 catch 的 try 将 target 指向 catch dispatch；finally 通过 catch 不匹配、异常路径或正常路径中的编译代码执行。因而把 close 当普通异常抛出会进入用户 catch，不能表达 PHP Generator close。
- `rt_release` 目前只调整数组和字符串的引用计数；对象没有引用计数/销毁入口，数组/对象存储也没有通用析构队列。对象由 `rt_object_new` 的 bump allocator 分配，不会因普通值释放而执行 `__destruct`。因此“最后一个 Generator 引用消失时触发 close”还依赖通用对象生命周期机制，不是一个现成 hook。

#### 必须按层实现，不能跳步

1. **异常 handler 元数据**：扩展 try handler 节点，保留现有普通异常 target，并额外记录 handler kind 与 close target（或等价的 unwind continuation）。`compileTryCatch` 必须分别发射 catch dispatch、finally-only close continuation；仅有 finally 的 try 也必须可识别。更新分配大小、所有偏移注释、Generator barrier 初始化和所有节点访问点。
2. **不可捕获的 close reason**：新增独立的 close 状态/continuation，不复用用户异常对象或 `rt_throw`。关闭遍历时跳过 catch-only 节点，执行 finally 节点；finally 内新抛出的真实异常必须切换到异常传播模式，并按 PHP 语义决定外层 finally 和调用者传播，不能吞掉或被同一生成器的 catch 错误捕获。
3. **协程恢复与防重入**：区分 created、suspended、running、closing、closed/finished；设置 closing 必须发生在恢复协程之前。对 running/self-close、重复 close、异常 barrier、正常 return、finally 中重入等路径定义幂等状态转换。不要在 busy generator 上交换栈。
4. **yield from 递归关闭**：当 outer 的挂起点位于 `rt_gen_yield_from` 时，必须从 outer 保存栈帧中识别 delegate，先关闭当前 inner，再继续 outer 的 finally 链；处理多层委托、已经结束的 inner、inner close 期间抛出的异常和重复委托。
5. **引用/COW 与资源释放**：close continuation 运行时必须仍处在 generator 原始栈和 handler 链上下文中，让按引用参数、引用盒、嵌套数组写回按既有写屏障路径执行；完成后释放参数快照、当前值/键/返回值、委托保留值和栈资源，且每个 owner 只 release 一次。
6. **对象生命周期集成**：在普通对象最终释放处触发析构，必须有防重入和析构期间保活规则；不能对每个 `rt_release` 盲目执行析构，也不能仅靠 `unset` 语句做语法层特判。Generator close 应成为对象析构协议的一部分。

#### 本轮实现边界

本轮（2026-12-20 审计时）没有虚构 `rt_gen_close` 已经正确实现，也没有把普通 throw 作为关闭信号；这些前提后来通过 handler close token、对象生命周期和独立 close 状态机补齐，`generator_nested_yield_from_destroy_finally` 已启用为正式回归用例。

#### 并行审计结果

- Compiler：`compileProgram()` 已清除大部分 AST-bearing descriptors；`unsupportedDetail` 只保存 type/line/file/name 标量，不是隐藏 AST 引用链。本轮额外重置 break/continue/try/foreach 及 routine emission context，避免长生命周期 Compiler 对象携带残留状态。新增 Reflection 回归检查。
- X64：`link()` 每次调用都会重建 external override/data label 的 open-addressing index；没有跨调用复用外部索引，因此不会把上次 RVA 带入下一次链接。内部 label index 持久化，label 重定义会更新 offset。data label 同名覆盖 override 是现有有意优先级。本轮增加重复 link、override 更新、data 优先级测试，并对 dataNames/dataOffsets 长度不一致提前抛出 InvalidArgumentException。
- 大型项目峰值内存：本轮只验证元数据释放边界，没有声称已降低峰值。要继续测量，必须在固定 self-host 输入上记录各编译阶段峰值，并区分 PHP allocator 保留内存与 AST 对象仍可达；不能仅以 `memory_get_usage()` 的单次下降证明引用链消失。
