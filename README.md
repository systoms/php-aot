# aot — 纯 PHP 自托管 AOT 编译器

一个**完全用 PHP 编写**的 AOT（Ahead-Of-Time）编译器：把 PHP 源码编译成 **x86-64 原生机器码**，封装为可直接执行的 Windows PE（`.exe`）或 Linux ELF 原生程序，由 CPU 直接执行。

- ❌ 不使用 `eval` / 可变变量 / 动态函数调用
- ❌ 不使用字节码、不使用 VM 解释执行
- ❌ 不依赖 VC / Clang / GCC / 任何外部汇编器或链接器
- ✅ AST 解析使用开源库 `nikic/php-parser`（可解析最新 PHP 语法）
- ✅ 机器码发射器、PE/ELF 封装、运行时全部为纯 PHP 手写

## 目录

- [工作原理](#工作原理)
- [快速开始](#快速开始)
- [已支持的语法与函数](#已支持的语法与函数)
- [内存管理与运行时保证](#内存管理与运行时保证)
- [当前限制（重要，请如实知悉）](#当前限制重要请如实知悉)
- [运行时扩展功能与用法](#运行时扩展功能与用法)
- [平台 I/O 多路复用：epoll 与 WSAPoll](#平台-io-多路复用epoll-与-wsapoll)
- [自托管、测试与编译性能](#自托管测试与编译性能)
- [项目结构](#项目结构)
- [扩展指引](#扩展指引)

## 工作原理

```
PHP 源码
   │  nikic/php-parser（开源 AST，支持最新语法）
   ▼
AST
   │  Aot\Compiler\Compiler（递归遍历，操作数栈 + RBP 栈帧）
   ▼
x86-64 机器码  ←── Aot\Backend\X64（逐字节发射指令）
   │  Aot\Backend\PE（手写 DOS/PE/COFF/Optional/Section 头 + 导入表）
   ▼
.exe  ──CPU 直接执行──▶ 输出
```

值采用 **64 位标签表示**（`src/Compiler/Value.php`）：
- 整数：`word = n<<1 | 1`（小整数，直接内联）
- 对象：16 字节对齐堆指针 `[type][payload...]`
  - type=1 字符串 `[len][bytes][\0]`
  - type=2 数组 `[count][capacity][entriesPtr]`；entries 为保序的 `[key][value]` 键值对数组，支持整数/字符串键与动态扩容
  - type=3 对象 `[classId][prop0][prop1]...`（属性按声明顺序静态编号；`classId` 供 `instanceof` 运行时判定）
  - type=4 闭包 `[codeptr][cap0][cap1]...`（捕获值按值传递）
  - type=6 引用 box `[type=6][value]`（`=&`、按引用参数、`use (&$x)` 共享的堆单元，8 字节对齐数据在 +8）
  - type=7 浮点 `[type=7][refs][flags][bits:u64]`（IEEE 754 双精度，24 字节不可变对象，引用计数共享；编译期字面量与内置常量以静态对象嵌入 data section）
- 浮点运算由 SSE2（`movsd`/`addsd`/`subsd`/`mulsd`/`divsd`/`sqrtsd`/`ucomisd`/`cvtsi2sd`/`cvttsd2si`）机器码运行时实现（`src/Compiler/FloatRuntime.php`），整数快路径仍保持内联
- 立即数：`NULL=0x02`、`TRUE=0x06`、`FALSE=0x0A`；`UNDEF=0x0E` 仅作调用时“未传参数”的哨兵，供被调函数套用默认参数
- 真值与字符串转换由机器码运行时辅助函数 `rt_to_bool` / `rt_to_string` 完成（后者含整数→十进制）。

运行时辅助函数（打印、分配、字符串、数组）本身也是用同一个机器码发射器写出来的机器码（`src/Compiler/Runtime.php`），因此整条工具链自包含。

## 快速开始

### 环境与安装

- 宿主机：PHP 8.6+（CLI）、Composer。
- 唯一第三方依赖：`nikic/php-parser`。

```bash
composer install
```

### CLI 用法

```bash
# 编译为 Windows PE（默认目标）
php bin/aot compile tests/fixtures/hello.php -o hello.exe

# 编译为 Linux ELF（无扩展名产物，直接执行）
php bin/aot compile tests/fixtures/hello.php --target linux -o hello

# 编译并立即运行（退出码即程序返回值）
php bin/aot run tests/fixtures/t_ret.php

# 运行全量自测（支持分片并行）
php tests/selftest.php
php tests/selftest.php --shard=0/8

# Linux 目标自测入口
php tests/selftest.php --target linux --shard=0/8
```

- `compile` 未指定 `-o` 时，Windows 目标输出同目录同名 `.exe`，Linux 目标输出同目录同名无后缀文件。
- `run` 会先编译再执行生成产物，并把产物退出码作为自身退出码。
- `bin/aot selftest` 等价于执行 `tests/selftest.php`。
- 编译目标参数：`--target pe`（默认，别名 `windows`/`win`）、`--target linux`（别名 `elf`）。
- 可用 `AOT_DEBUG_TRACE=1` 打开调试追踪（运行时注入分组、数据段/代码段统计等）。
- 编译报告会列出被跳过的未支持 AST 节点计数（`skipped unsupported nodes: ...`）。

### 编译管线

```
PHP 源码
  │ nikic/php-parser (PHP 8 解析器)
  ▼
AST 预处理：命名空间展平、include/require 编译期展开、
            运行时注入（核心类 + 按需运行时组）、匿名类改写、返回契约检查
  ▼
声明收集、常量/全局槽、动态可调用表、可达标准库解析
  ▼
机器码发射：用户函数/方法/闭包/生成器 + 运行时 helper
  ▼
X64::link() 重定位（HostLink::linkFast）
  ▼
PE / ELF 文件封装
```

### 值表示、调用约定与内存模型

- 64 位标签值：
  - 整数：`(n << 1) | 1`
  - 指针：16 字节对齐堆对象指针
  - 立即数：`NULL=0x02`、`TRUE=0x06`、`FALSE=0x0A`，`UNDEF=0x0E` 仅作缺参哨兵
- 堆对象类型：字符串 `type=1`、数组 `type=2`、对象 `type=3`、闭包 `type=4`、引用盒 `type=6`。
- 对象布局：`[type=3][classId][prop0][prop1]...`，属性按“父类在前、子类追加”静态编号；`classId` 驱动 `instanceof` 与 vtable 虚分派。
- 调用约定：生成代码内部统一使用 Windows x64 风格寄存器传参（`RCX/RDX/R8/R9`），多于 4 个参数经栈传递；调用点预留 32 字节 shadow space，满足 16 字节栈对齐。Linux ELF 目标上的运行时同时使用 System V syscall ABI（`RAX` 系统调用号，`RDI/RSI/RDX/R10/R8/R9` 参数）。
- 引用：引用变量槽保存 `TYPE_REF` 盒指针，读写经盒转发；`=&`、按引用参数、`use (&$x)`、属性提升引用共享同一盒。
- 数组：保序键值表，整数/字符串键；写入前经 `rt_array_cow` 写时复制（引用计数为 1 时原地修改）；自增键维护 `nextKey`。
- 内存回收：引用计数 + 周期回收（trial-deletion GC，可显式调用 `gc_collect_cycles()`）；最后所有者释放时调用 `__destruct()` 并递归释放内容；bump 分配器带统一块头与尺寸类空闲链表复用。

---

## 已支持的语法与函数

| 类别 | 支持内容 |
|------|----------|
| 字面量 | 整数、浮点数（含指数写法与 `_` 分隔符）、字符串、字符串插值、true/false/null、魔术常量（`__LINE__`/`__FILE__`/`__DIR__`/`__NAMESPACE__`/`__FUNCTION__`/`__METHOD__`/`__CLASS__`/`__TRAIT__`，按所在命名空间/函数/方法/trait/闭包与文件上下文取值） |
| 算术/位运算 | `+ - * / %`、`**`（幂，负指数/分数指数返回浮点）、`& \| ^ ~`（两个字符串操作数或一元 `~` 作用于字符串时按字节逐位运算，其余按整数）、`<< >>`（PHP 7.4 语义：移位计数 ≥64 或负数返回 0，64 位回绕整数）；整数与浮点混合运算按 PHP 规则提升为浮点，`/` 整除时返回整数、否则浮点，`%` 先转整数（与 PHP 7.4 一致） |
| 比较 | `== !=`（字符串按内容；数字与数值字符串按数值比较，浮点 NaN 不相等）、`=== !==`（严格类型+值，字符串仍按内容；NaN !== NaN）、`< <= > >=`（整数/浮点/数值字符串按数值比较、非数值字符串按字节字典序、字符串与数值按前导数值转换、涉及 bool/null 按 PHP 真值规则；`rt_compare` 运行时实现，涉及 NaN 的关系比较恒为 false）、`<=>` 太空船（NaN 参与时按 PHP 7.4 返回 1） |
| 一元/逻辑 | `!`、`unary +/-`、`&& \|\|` 与 `and or xor`（短路）、`?:`、`??`、`?->`（nullsafe 属性/方法，可链式） |
| 赋值 | `=`、`+= -= *= /= %= **= .= &= \|= ^= <<= >>= ??=`、`++ --`（前/后） |
| match | `match ($x) { c1, c2 => expr, default => expr }`，严格 `===` 比较、多条件、单次求值、无匹配（无 default）抛出 `Unhandled match` |
| 真值相关 | `isset()`、`empty()`（PHP 真值规则） |
| 控制流 | `if / else / elseif`（含单语句分支与扁平 elseif 链）、`while`、`do ... while`、`for`、`foreach`（含 `=>` 与数组按引用 `&$v` 写回，支持 `break`/`continue` 与嵌套）、`switch/case/default`、`break`、`continue`、`return`、`exit`/`die`（表达式或语句，立即终止进程：整数作退出码，字符串/布尔等转字符串打印后退出 0，不执行 `finally`）、`goto` 与标签（同一例程内跳转） |
| 异常 | `throw`（抛出对象或任意值）、`try / catch / finally`、多 `catch` 类型、跨函数栈展开；`return`/`break`/`continue` 会先执行跨出的 `finally`；内置 `Exception`、`RuntimeException`、`LogicException`、`InvalidArgumentException`、`Error`（构造器 `($message="", $code=0, $previous=null)`，支持 `getMessage()`/`getCode()`/`getFile()`/`getLine()`/`getPrevious()`/`getTrace()`/`getTraceAsString()`） |
| 包含文件 | 编译期展开 `include`、`include_once`、`require`、`require_once`（支持字符串字面量、`.` 拼接、`__DIR__`、`__FILE__`、`dirname()` 与相对路径；`include` 也可作表达式取其 `return` 值） |
| 函数 | 用户自定义函数、默认参数（默认表达式可引用前面参数）、任意多参数（前 4 个走寄存器，其余按 Win64 约定经栈传递）、命名参数（按参数名重排/跳位）、可变参数 `...$rest`、实参展开 `f(...$arr)`（普通/方法/静态/构造器/闭包调用，支持定长与动态数组混合展开）、按引用参数 `function f(&$x)` 与按引用返回实参（跨函数/方法/静态方法/构造器传递共享 box）、返回值 |
| 数组 | 索引/字符串键关联数组（保序、动态扩容）、数组字面量显式键与嵌套、`[...$arr]` 数组展开（整数键重排、字符串键保留）、自动数字键按“当前最大整数键+1”编号、`$a[$k]` 与 `$a[]` 读写、越界/缺失键返回 `null`、`count()`、`unset($a[$k])` 真正删除键并保持后续条目顺序、`list()`/`[]` 解构（含嵌套、空位、字符串/整数键、`foreach (... as [$a,$b])`、数组/属性目标与未定义数组基变量自动创建） |
| 类与对象 | `class`、`new`（含 `new self` / `new parent`、匿名类 `new class(args) extends X implements Y { ... }`，编译期改名为顶层声明类）、构造器、属性读写、实例方法、`$this`、单继承、类常量、**静态属性**（声明/默认值/启动初始化、子类共享、子类重声明独立、读写/复合赋值/自增/`??=`）、`ClassName::class`（含 `self::class` / `static::class` / `parent::class`）、`clone` 与 `__clone()`、类常量表达式内 `self::`、`static` 静态方法、`instanceof`（含继承与接口）、**运行时虚方法分派**（vtable，支持重写与父类引用调用子类方法）、`parent::`/`self::` 调用（含 `parent::__construct`）、构造器属性提升（`public string $name` 参数自动建属性并赋值）、方法与构造器支持默认参数、多参数、命名参数与可变参数、属性/返回类型声明用于类型推断（含 `self`/`static`/`parent`） |
| 接口与抽象类 | `interface`（含多级 `extends` 与**接口常量**，常量可经实现类访问）、`implements`（可多个）、编译期校验具体类实现全部接口/抽象方法、禁止实例化接口与抽象类、抽象类/抽象方法、以接口为类型提示的参数/属性进行虚分派、`instanceof 接口` |
| 内置协议接口 | 注入 `Countable`、`ArrayAccess`、`Stringable`、`Traversable`、`Iterator`、`IteratorAggregate` 定义：`count($obj)` 对实现 `Countable` 的对象调用 `count()`（静态已知或运行时判定）；实现 `ArrayAccess` 的对象支持 `$obj[$k]` 读写、`$obj[] =`（传 `null` 键）、`isset($obj[$k])` 调用 `offsetExists`、`unset($obj[$k])` 调用 `offsetUnset`、`??=` 等；含 `__toString()` 的类自动满足 `instanceof Stringable`（`Stringable` 类型参数/属性也参与自动转字符串）；`foreach` 支持实现 `Iterator` 或 `IteratorAggregate` 的对象（虚分派 `rewind/valid/current/key/next/getIterator`，支持 `=>`、`continue`/`break`、嵌套循环） |
| 枚举 | 单元枚举与 backed 枚举（`enum E: int|string`）、`Case` 单例（`E::Case` 按身份比较）、`->name` / `->value`、`E::cases()`、`E::from()`（失败抛出可捕获的 `Value not found`）、`E::tryFrom()`（失败返回 `null`）、枚举方法（含 `match($this)`、`self` 返回类型）、枚举实现接口、`instanceof UnitEnum` / `BackedEnum` |
| trait | `trait` 定义与 `use`（编译期展平进类，含属性/方法/静态方法/常量、嵌套 trait `use`、`insteadof` 优先级与 `as` 别名）；方法体以使用类为上下文编译，支持多个类复用同一 trait |
| 属性钩子 / readonly | 属性钩子 `get`/`set`（含箭头简写、`set` 省略参数自动补 `$value`、钩子体内读写同名属性走底层槽防递归、继承覆盖与虚分派）；`readonly` 属性、`readonly class` 与构造器 `readonly` 提升参数（初始化后再次写入抛出可捕获错误 `Cannot modify readonly property Class::$prop`） |
| 魔术方法 | `__toString`（`echo`/`.`/字符串插值/`.=`/`(string)`/`strval()` 自动转换）、`__get`/`__set`/`__isset`/`__unset`（缺失属性读写与 `isset`/`unset`）、`__call`（实例方法缺失时以方法名 + 参数数组调用）、`__callStatic`（静态方法缺失时调用）、`__invoke`（`$obj(...)` 调用） |
| 后期静态绑定 | 实例方法内 `static::m()` 按 `$this` 运行时类经 vtable 虚分派；`new static` 按运行时类创建对象、复制 classId、套用声明类默认值并经 vtable 分派 `__construct`；静态上下文中的 `static::` / `static::class` / `new static` 通过帧级 LSB 类槽按运行时类解析 |
| 类型转换 | `(int)`、`(float)`/`(double)`、`(string)`、`(bool)`、`(array)`；`(int)` 覆盖字符串前缀（含小数与科学计数法，如 `"1e2"`→100、`"1.5abc"`→1）、浮点截断、布尔、数组（非空 1/空 0）与对象；`(float)` 覆盖数值字符串（取合法前缀，如 `"1.5abc"`→1.5）、布尔、null 与数组；`(string)` 对对象先调 `__toString`，`null` 转为空串，浮点按 PHP 7.4 精度 14 格式化（科学计数阈值与 `1.0E+20` 风格一致）；`(array)null` 得空数组、`(array)$v` 得 `[$v]`、数组原样返回 |
| 变量作用域与常量 | 顶层 `const`（编译期分配全局槽，启动时按顺序求值，支持常量表达式与跨常量引用）；`define()`（字面量名，重复定义返回 `false`）、`defined()` / `constant()`（字面量名与动态字符串名，含内置常量/`const`/`define`/类常量 `Class::CONST`）；编译期符号内省 `function_exists`/`class_exists`/`interface_exists`/`trait_exists`/`enum_exists`（字面量名编译期判定，动态名返回 `false`）；函数/方法内 `static $x = expr;` 局部变量（跨调用保持，默认值在启动时按表达式初始化）；`declare(...)` 递归编译其语句，`@expr` 求值表达式并抑制错误；**PHP 引用**：`$b = &$a`（`Expr\AssignRef`，两侧普通变量）、按引用参数 `&$x`（含默认值、方法/静态方法/构造器）、闭包 `use (&$x)` 按引用捕获；引用变量以堆上共享 box（type=6）表示，`unset($x)` 断开当前变量绑定而其它别名保持原值；**动态名解析**：`$f(...)` 支持运行时字符串函数名（按 PHP 规则大小写不敏感分派到本程序中以字符串形式引用且已编译的函数体），`$o->$m(...)`、`$c::$m(...)`、`new $cls`、`$o->$prop` 读写，名字可由字符串字面量/变量/拼接/常量数组元素静态求值（含编译期常量传播与控制流合并点失效）；运行时无法确定名字时安全降级为 `NULL` |
| 命名空间 | 基本 `namespace`、`use` / `use ... as` 别名、`use function`、`use const` 与组 `use`：编译期由 `NameResolver` 展平命名空间、将类/接口/trait/枚举/函数/常量声明重命名为全限定名并改写引用；函数调用与常量引用优先匹配命名空间内声明，再回退全局名 |
| 闭包 | 箭头函数 `fn()=>`（自动按值捕获）、匿名函数 `function() use()`、嵌套闭包、闭包变量调用、闭包默认参数、可变参数与参数展开、**第一类可调用语法**（`add(...)`、`$fn(...)`、`C::m(...)`、`$obj->m(...)`，支持任意实参转发与返回类型推断）；**自动绑定 `$this`**（实例方法内创建的非静态闭包/箭头函数自动捕获 `$this`，支持 `$this` 属性/方法、`self::`/`parent::`/`static::`，嵌套闭包与生成器闭包继承绑定，`static` 闭包不绑定 `$this`）、按引用捕获 `use (&$x)`；闭包/函数/方法/静态方法均可为生成器 |
| 生成器 | `yield` 表达式（带/不带键，自动键规则同 PHP：显式整数键 ≥ 当前自动键时更新自动键为键+1，字符串键不更新自动键）、`Generator` 对象（`implements Iterator`，`instanceof Generator/Iterator/Traversable` 成立）、`rewind/valid/current/key/next/send/throw/getReturn`、首次启动的 primed `send()`/`throw()`、`throw()` 在生成器内被 `try/catch` 捕获或上抛调用者、生成器内 `try/finally`、`return` 值经 `getReturn()` 获取、未启动/已结束语义错误（`rewind`/`getReturn` 抛可捕获异常）、函数/方法/静态方法/闭包（含立即调用 `(function(){ yield ...; })()`）形式的生成器、参数默认值/可变参数/闭包捕获；`foreach` 直接迭代生成器对象；**`yield from` 委托**：数组、`Iterator`/`IteratorAggregate`（`getIterator()` 返回生成器时按普通 `Iterator` 驱动，`send()` 忽略）与 `Generator`（转发 `send()`/`throw()`、透传返回值、primed 语义、异常穿透与生成器内 `catch/finally`），委托键不改变外层自动键，非法操作数/已结束/运行中的生成器抛可捕获 `Error`；**按引用生成器**（`function &`）：`yield` 变量/数组元素/属性/静态属性以引用盒暴露，`foreach ($gen as &$v)` 写回原存储，按引用生成器内 `yield from` 编译期拒绝 |
| 其他 | `?>` 内联 HTML 输出（`InlineHTML` / `<?=`）、字符串下标 `$s[$i]` 读单字节串、`print expr` 表达式（返回 1，输出约定同 `echo`）、内置常量（`STR_PAD_*`/`PHP_EOL`/`DIRECTORY_SEPARATOR`/`PATH_SEPARATOR`/`PHP_INT_SIZE`、`SORT_REGULAR`/`SORT_NUMERIC`/`SORT_STRING`/`SORT_LOCALE_STRING`/`SORT_NATURAL`/`SORT_FLAG_CASE`、`ARRAY_FILTER_USE_BOTH`/`ARRAY_FILTER_USE_KEY`、`CASE_LOWER`/`CASE_UPPER`） |
| 内置函数 | `strlen()`、`count()`、`echo`，以及以 PHP 子集编写并随程序编译的标准库：类型判断/转换（`is_int/is_float/is_double/is_string/is_array/is_bool/is_null/is_object/is_numeric/is_scalar/is_callable/is_nan/is_finite/is_infinite/boolval/intval/floatval/doubleval/strval/gettype/intdiv`）、字符串（`substr/strpos/strrpos/str_contains/str_starts_with/str_ends_with/strtolower/strtoupper/ucfirst/lcfirst/ucwords/trim/ltrim/rtrim/str_repeat/str_replace/str_ireplace`（均支持搜索/替换/主题数组）、`explode/implode/join/str_split/str_pad/strrev/strstr/strcmp/strcasecmp/strncmp/strncasecmp/stripos/strripos/substr_count/substr_replace/chunk_split/nl2br/addslashes/stripslashes/htmlspecialchars/htmlspecialchars_decode/number_format/strtr/strpbrk/strspn/strcspn/str_rot13/quotemeta/count_chars/str_word_count/strip_tags/wordwrap/strnatcmp/strnatcasecmp/ord/chr/dirname/basename`）、格式化（`sprintf/vsprintf/printf/vprintf`：`%s %d %u %x %X %o %b %c %f %F %e %E %g %G %%`、宽度/对齐/零填充/自定义填充字符/精度/位置参数 `N$`，`%f` 按 C 语言 half-even 舍入、`%e`/`%g` 对齐 PHP 7.4）、数组（`in_array/array_search/array_keys/array_values/array_key_exists/array_key_first/array_key_last/array_pop/array_push/array_shift/array_unshift/array_merge/array_merge_recursive/array_slice`（保留字符串键、支持 `$preserve_keys`）、`array_reverse/array_sum/array_product/array_map`（单数组保留键、多数组按 PHP 7.4 以 `null` 补齐、`null` 回调并行分组）、`array_filter`（支持 `ARRAY_FILTER_USE_KEY/BOTH`）、`array_reduce/array_fill/array_fill_keys/array_combine/array_flip/array_unique`（支持 `SORT_*` 标志）、`array_chunk/array_diff/array_diff_assoc/array_intersect/array_intersect_assoc/array_udiff/array_uintersect（支持值比较回调）、array_diff_ukey/array_intersect_ukey（支持键比较回调）、array_diff_uassoc/array_intersect_uassoc（支持键回调与值比较）/array_diff_key/array_intersect_key/array_count_values/array_column（支持数组行及公开属性对象行）/array_pad/array_replace/array_replace_recursive/array_change_key_case/array_is_list/range`，其中 `array_push` 支持多值、`array_merge` 支持任意数量数组、`min/max` 支持可变参数）、排序/调试（`sort/rsort/asort/arsort/ksort/krsort`（支持 `SORT_*` 标志）、`usort/print_r`）与数学（`abs/min/max/pow/floor/ceil/round/sqrt/fmod/decbin/decoct/dechex/bindec/octdec/hexdec/base_convert`，float 参数与返回语义对齐 PHP 7.4）、第四批字符串/数组/调试（`substr_compare/strrchr/stristr/strchr/array_splice/natsort/natcasesort/uasort/uksort/var_dump/var_export`）、对象/符号内省（`get_object_vars/get_class/get_parent_class/method_exists/property_exists/is_a/is_subclass_of`）与动态调用（`call_user_func/call_user_func_array`）、编码与数据工具（`json_encode/json_decode/json_validate`（`json_validate` 为 PHP 8.3） 、`base64_encode/base64_decode`、`urlencode/urldecode/rawurlencode/rawurldecode`、`html_entity_decode`、`str_getcsv`、`levenshtein`、`preg_quote`、`crc32`、`serialize`/`unserialize`（标量/数组/对象，格式对齐 PHP 7.4）、`bin2hex`/`hex2bin`、`addcslashes`/`stripcslashes`（含 `X..Y` 范围与 C 风格转义））、字符类别判断 `ctype_digit/ctype_alpha/ctype_alnum/ctype_space/ctype_xdigit/ctype_lower/ctype_upper/ctype_punct/ctype_cntrl/ctype_graph/ctype_print/ctype_blank`（按 C locale 字节分类，空串为 `false`，整数参数按 ASCII）、语音编码与日期校验 `soundex`/`checkdate`、原生文件 I/O（`file_get_contents`/`file_put_contents`（支持 `FILE_APPEND`）/`file`（支持 `FILE_IGNORE_NEW_LINES`/`FILE_SKIP_EMPTY_LINES`）/`file_exists`/`is_file`/`filesize`，经 kernel32 直接读写）与命令行参数 `argv()`、时间日期（`time`/`microtime`/`date`/`gmdate`/`mktime`/`gmmktime`/`strtotime`/`date_default_timezone_set`/`date_default_timezone_get`）、哈希（`md5`/`sha1`/`hash`/`hash_hmac`/`md5_file`/`sha1_file`/`hash_file`/`hash_equals`）、随机数与洗牌（`mt_srand`/`srand`/`mt_rand`/`rand`/`mt_getrandmax`/`getrandmax`/`random_int`/`random_bytes`/`uniqid`/`str_shuffle`/`shuffle`/`array_rand`）、正则（`preg_match`/`preg_match_all`/`preg_replace`/`preg_replace_callback`/`preg_split`/`preg_grep`/`preg_quote`，子集与限制见第 19 条）扩展数学（`pi/deg2rad/rad2deg/exp/expm1/log/log10/log2/log1p/sin/cos/tan/asin/acos/atan/atan2/sinh/cosh/tanh/hypot/fdiv/lcg_value`）、URL 与查询（`http_build_query/parse_str/parse_url`）、IP 转换（`ip2long/long2ip/inet_pton/inet_ntop`）、类型/过滤/通配工具（`strcoll/is_iterable/is_countable/get_debug_type/settype/preg_last_error/preg_last_error_msg/fnmatch/filter_var/filter_var_array`）、解包与扩展打包（`unpack`，`pack` 新增 `n/N/J` 大端与 `*` 重复计数）、文件管理（`unlink/rename/mkdir/rmdir/is_dir/copy/touch/is_readable/is_writable/pathinfo/readfile`）、文件流与目录（`fopen/fclose/fgets/fgetc/fread/fwrite/fputs/feof/fseek/ftell/rewind/fflush/fgetcsv/fputcsv/fpassthru/fstat/flock/tmpfile/scandir/glob/tempnam/sys_get_temp_dir/chdir`）、运行环境与内省（`getenv/putenv/getmypid/memory_get_usage/memory_get_peak_usage/sleep/usleep/time_nanosleep/php_sapi_name/php_uname/phpversion/header/header_remove/headers_sent/http_response_code/error_reporting/error_get_last/error_log/trigger_error/user_error/set_exception_handler/restore_exception_handler/register_shutdown_function/spl_autoload_register/spl_autoload_unregister/spl_autoload_call/spl_autoload_functions/gc_enable/gc_disable/gc_enabled/spl_object_id/spl_object_hash/get_class_methods/class_implements/class_parents`）、字符串与版本（`htmlentities/quoted_printable_encode/similar_text/metaphone/version_compare/sscanf/idn_to_ascii`）、日期对象（`DateTime`/`date_create`/`date_format`）与 `array_multisort`（`compact`/`extract` 支持编译期可判定子集）及内置常量（`JSON_*`/`ENT_*`/`PHP_QUERY_*`/`PREG_*`/`FILE_*`/`PHP_URL_*`/`FILTER_*`/`FNM_*`/`PHP_ROUND_*`/`PATHINFO_*`） |
| 扩展标准库（第六批） | 哈希流式与 KDF（`hash_init/hash_update/hash_final/hash_copy/hash_algos/hash_pbkdf2/hash_hkdf`，支持 `md5/sha1/sha256/crc32` 与 `HASH_HMAC`）、`quoted_printable_decode`；UTF-8 多字节（`mb_strlen/mb_substr/mb_strpos/mb_strrpos/mb_stripos/mb_strripos/mb_strtolower/mb_strtoupper/mb_convert_case/mb_str_split/mb_substr_count/mb_check_encoding/mb_detect_encoding/mb_convert_encoding/mb_internal_encoding/iconv`，UTF-8/ISO-8859-1/ASCII/UTF-16 系）；INI（`parse_ini_string/parse_ini_file`，`INI_SCANNER_NORMAL/RAW/TYPED`、节、数组键、引号与注释）；日期分解与格式化（`getdate/localtime/strftime/gmstrftime/hrtime`）；正则补充（`preg_replace_callback_array/preg_filter`）；`fscanf`；兼容/环境 helper（`stream_context_*`、`headers_list/setcookie/setrawcookie/getallheaders`、`extension_loaded/get_loaded_extensions`、`gc_status/error_clear_last/ini_get_all/ini_restore/get_include_path/set_include_path` 等） |
| 扩展标准库（第七批） | 输出缓冲 `ob_start/ob_get_contents/ob_get_clean/ob_end_clean/ob_get_flush/ob_end_flush/ob_flush/ob_clean/ob_get_level/ob_get_length/ob_get_status/ob_implicit_flush`（挂接 `rt_os_put`，支持嵌套缓冲与脚本结束/`exit` 自动刷新）；文件元数据与权限 `filemtime/fileperms/fileowner/filegroup/filetype/is_link/chmod/chown/umask/symlink/readlink/link/disk_free_space/is_readable/is_writable`；`iconv_strlen/iconv_substr/iconv_strpos/iconv_strrpos/iconv`；`fsockopen/pfsockopen/stream_socket_client`（TCP 流式句柄）；locale（`setlocale/localeconv/nl_langinfo/money_format`）；`password_hash/password_verify/password_get_info/password_needs_rehash/password_algos`；`openssl_encrypt/openssl_decrypt/openssl_cipher_iv_length/openssl_get_cipher_methods/openssl_random_pseudo_bytes`；`highlight_string/highlight_file/php_strip_whitespace`；`uuid_create/uuid_is_valid/uuid_compare`；`debug_backtrace/debug_print_backtrace`、`get_extension_funcs`、`get_defined_vars`、`posix_*/pcntl_*` 兼容函数及 `LC_*/PASSWORD_*/OPENSSL_*` 常量 |
| 扩展标准库（第八批） | `count($v, COUNT_RECURSIVE)` 递归计数（`COUNT_NORMAL/COUNT_RECURSIVE` 常量）；`convert_uuencode/convert_uudecode`；`ftruncate`；`clearstatcache`；`fileatime/filectime`（Windows `GetFileAttributesExA` / Linux `newfstatat`）；`disk_total_space`；`opendir/readdir/rewinddir/closedir`；原生 `touch($file, $mtime, $atime)` 时间设置（Windows `CreateFileA/SetFileTime`、Linux `utimensat`）；`escapeshellarg/escapeshellcmd`；`filter_list/filter_id`；`posix_getcwd/posix_uname`；`is_callable([$target, 'method'][, true])` 编译期解析（类名字符串、`new C`、已推断类变量；可见性、`__call`/`__callStatic` 与 `syntax_only` 对齐 PHP 7.4）。另：Windows 标准输出改为 `WriteFile` 字节写入（Linux 保持 `write` syscall），`echo`/`var_dump` 等可无损输出含 NUL 的二进制字符串。 |
| 扩展标准库（第九批） | 迭代器工具 `iterator_to_array/iterator_count/iterator_apply`（对数组、生成器、`Iterator`/`IteratorAggregate` 以通用 `foreach` 实现）；trait 内省 `class_uses`（返回直接使用的 trait 映射，类/trait/对象/`$autoload` 参数忽略）；后期静态绑定 `get_called_class`（实例方法取对象类，静态方法经 `__aot_lsb_class` 与 `static::`/继承链解析，类外返回 `false`）。 |
| 扩展标准库（第十批） | 文件元数据 `stat/lstat/linkinfo/is_executable`（`stat/lstat` 返回 13 个数字键 + 13 个字符串键，Windows/Linux 下 `size/mode/atime/mtime/ctime/uid/gid` 取真实值，`dev/ino/rdev` 为 0、`nlink=1`）；类/声明内省 `get_class_vars`（编译期生成公共默认属性数组，含继承、静态与 trait 属性）、`get_declared_classes/get_declared_interfaces/get_declared_traits/get_defined_functions/get_included_files`；`utf8_encode/utf8_decode`、`fprintf/vfprintf`；流工具 `stream_get_contents/stream_get_line/stream_copy_to_stream`；CLI 参数 `getopt`（短选项 `-a`、必选/可选参数 `-b val`/`-bval`/`-copt`、长选项 `--foo`/`--bar=x`/`--bar x`/`--baz=y`、聚合短选项、重复选项数组、`$rest_index`）；`idate/gettimeofday`；`hash_hmac_file/hash_update_file/hash_update_stream`；`filter_input/filter_input_array/filter_has_var` 与 `INPUT_*` 常量；别名 `chop/sizeof/key_exists/is_long/is_real/pos/diskfreespace/ini_alter/show_source`；BCMath 任意精度十进制 `bcadd/bcsub/bcmul/bcdiv/bcmod/bcpow/bcpowmod/bcsqrt/bccomp/bcscale`（自实现字符串大数加减乘除、整数平方根与模幂，截断语义对齐 PHP 7.4）。另修复 Windows `file_exists()` 对目录返回 `false`（改用 `GetFileAttributesA`）。 |
| 扩展标准库（第十一批） | 按需注入 `ArrayObject`/`ArrayIterator`（实现 `ArrayAccess`/`Countable`/`Iterator`/`IteratorAggregate`，含偏移读写、`append`、`getArrayCopy`、`exchangeArray`、`count`、`seek`、`asort/ksort/uasort/uksort/natsort/natcasesort`、`getIterator`、`get/setFlags`、`STD_PROP_LIST/ARRAY_AS_PROPS` 常量）；mbstring 补充 `mb_ord/mb_chr/mb_strwidth/mb_strimwidth/mb_strcut/mb_strstr/mb_stristr/mb_strrchr/mb_strrichr/mb_list_encodings/mb_encoding_aliases/mb_scrub/mb_http_output/mb_detect_order/mb_substitute_character/mb_language`；资源与流元数据 `is_resource/get_resource_type/stream_get_meta_data/stream_set_blocking/stream_set_timeout/stream_set_read_buffer/stream_set_write_buffer/stream_isatty/stream_get_wrappers/stream_get_transports/stream_get_filters/stream_resolve_include_path/stream_context_get_default/stream_context_set_default`；服务端流 `stream_socket_server/stream_socket_accept/stream_socket_shutdown`（基于原生 TCP socket 原语，`stream_socket_accept` 返回可用于 `fread/fwrite/fclose` 的流句柄）；`gethostbyname/gethostbynamel`（IPv4 DNS 解析，`localhost` 特判）与 `STREAM_*` 常量。 |
| 扩展标准库（第十二批） | 日期对象扩展：`DateTimeZone`（时区名/固定偏移校验、`getName`、`getOffset`、`listIdentifiers`）、`DateInterval`（ISO 8601 `P…T…` 解析、`format` 全格式符、`createFromDateString`）、`DateTime`/`DateTimeImmutable`（`add/sub` 接受 `DateInterval` 并尊重 `invert`、`diff` 返回带 `days/invert` 的 `DateInterval`、`setDate/setTime/setISODate`、`modify`、`setTimestamp`、`getOffset/getTimezone/setTimezone`、`createFromFormat` 常见数字格式、独立时区存储）；`DateTimeInterface` 空接口；过程式 `date_create_immutable/date_create_from_format/date_add/date_sub/date_diff/date_interval_create_from_date_string/date_interval_format/date_timestamp_get/date_timestamp_set/date_date_set/date_time_set/date_modify/date_offset_get/date_timezone_get/date_timezone_set/timezone_open/timezone_name_get/timezone_offset_get/timezone_identifiers_list`。 |
| 扩展标准库（第十三批） | 按需注入 SPL 容器：`SplFixedArray`（固定大小数组：`count/getSize/setSize/toArray/fromArray`、偏移读写删、迭代）；`SplDoublyLinkedList`（`push/pop/shift/unshift/top/bottom/add/isEmpty`、偏移访问、FIFO/LIFO 迭代模式、`set/getIteratorMode`、`IT_MODE_*` 常量）；`SplStack`（LIFO 栈）与 `SplQueue`（`enqueue/dequeue` FIFO 队列）；抽象堆 `SplHeap`（`insert/extract/top/count/isEmpty`、`compare` 虚分派支持用户子类、迭代器）、`SplMinHeap`/`SplMaxHeap`；`SplPriorityQueue`（`insert($value,$priority)`、`top/extract/setExtractFlags/getExtractFlags`、`EXTR_DATA/EXTR_PRIORITY/EXTR_BOTH` 常量）。 |
| 扩展标准库（第十四批） | 遗留与编码工具：`strtok`（有状态分词器，支持 `strtok($s,$delim)` 与后续 `strtok($delim)`）、`each`（基于数组内部指针返回 `[1,value,0,key]` 并前进）；哈希/OpenSSL：`hash_hmac_algos`、`openssl_digest`、`openssl_pbkdf2`、`openssl_get_md_methods`；iconv：`iconv_get_encoding/iconv_set_encoding`（`internal_encoding/input_encoding/output_encoding/all`）、`iconv_mime_decode`、`iconv_mime_decode_headers`（B/Q 编码字解码、重复头合并为数组、折行续行合并）、`iconv_mime_encode`（B/Q 方案、`scheme/input-charset/output-charset/line-length/line-break-chars` 选项与换行折行）；mbstring 补充：`mb_parse_str`、`mb_http_input`、`mb_get_info`、`mb_preferred_mime_name`、`mb_output_handler`。 |
| 扩展标准库（第十五批） | 日期解析与日历：`date_parse`（`YYYY-MM-DD`/`YYYY/MM/DD` 日期、可选 `T`/空格分隔的 `HH:MM[:SS[.frac]]` 时间、仅时间串，以及 `Z`/`±HH:MM`/`±HHMM`/`UTC`/`GMT` 时区后缀，返回宿主同序字段 `year..fraction/warning_count/warnings/error_count/errors/is_localtime` 及 `zone_type/zone/is_dst/tz_abbr/tz_id`）、`date_parse_from_format`（数字日期时间记号 `Y y m n d j H G h g i s u`、`A/a` 上下午、`!`/`|` 与字面分隔符，含 `Data missing`/`A four digit year could not be found` 错误定位）、`date_get_last_errors`、`DateTime::getLastErrors`、`date_isodate_set`、`date_create_immutable_from_format`；`easter_days`/`easter_date`（公历与儒略复活节算法，支持 `CAL_EASTER_*` 模式，`easter_date` 范围 1970–2037）；纯公历/儒略历 `gregoriantojd/jdtogregorian/juliantojd/jdtojulian/jddayofweek/jdmonthname/jdtounix/unixtojd`、`cal_days_in_month/cal_to_jd/cal_from_jd/cal_info` 与 `CAL_*` 常量（含 `CAL_DOW_*`/`CAL_MONTH_*`）。 |
| 扩展标准库（第十六批） | mbstring 收尾：`mb_convert_kana`（全角→半角/半角→全角字母数字 `a/A`、空格 `s/S`、片假名 `k/K`、平假名↔半角片假名 `h/H`、片假名↔平假名 `c/C`，含浊音/半浊音组合与分解）；`mb_encode_numericentity`/`mb_decode_numericentity`（4 元组 convmap `[start,end,offset,mask]`，支持 `&#dec;`/`&#xhex;` 实体）；`mb_convert_variables`（按引用递归转换字符串/数组，返回源编码名）；`mb_encode_mimeheader`（按词切分，ASCII 保留、非 ASCII 词转码后按 `B`/`Q` 编码为 RFC 2047 编码字）、`mb_decode_mimeheader`（复用 iconv MIME 解码，合并相邻编码字间的空白）；`mb_split`（基于内置 PCRE 的字节级分割，支持 limit）、`mb_regex_encoding`/`mb_regex_set_options`（进程内状态）。 |
| 扩展标准库（第十七批） | 进程执行（运行时新增 `ProcRuntime`）：`shell_exec`、`exec`（行数组/退出码/末行返回）、`system`、`passthru`、`popen`（读模式，`fread/fgets/stream_get_contents/pclose`）、`pclose`、`proc_open`（同步捕获子集：stdout 管道/文件重定向、stdin 管道写入缓冲、`proc_close/proc_get_status/proc_terminate/proc_nice`），以及反引号 `` `cmd` `` 运算符编译为 `shell_exec`。PE 经 `cmd.exe /c` + 临时文件重定向（`CreateProcessA`/`GetExitCodeProcess`/`SetFilePointer`/`GetTempFileNameA`/`SetHandleInformation`），ELF 经 `pipe/fork/dup2/execve("/bin/sh","-c")/wait4` 管道捕获。另修复 ELF 入口 `__aot_envp` 计算（原实现对 `&argv[0]` 多解引用一次导致 `getenv()` 读取异常，现按 `&argv[0] + (argc+1)*8` 计算，`getenv` 与子进程环境继承均正常）。 |
| 扩展标准库（第十八批） | 就绪选择：`stream_select`（流句柄数组按引用原地筛选可读/可写子集，普通文件恒就绪、socket 由 WSAPoll/epoll 1ms 轮询判定）、`socket_select`（`Socket` 对象数组）；流/套接字状态 `stream_is_local`、`stream_set_chunk_size`（返回旧值 8192）、`stream_supports_lock`、`set_file_buffer`、`stream_set_read_buffer`/`stream_set_write_buffer` 校验、`stream_set_blocking` 记录阻塞状态、`socket_get_status`、`socket_set_blocking`、`socket_set_timeout`、`socket_clear_error`、`output_add_rewrite_var`/`output_reset_rewrite_vars`；新增 `SOL_TCP`/`SOL_UDP` 常量。 |
| 扩展标准库（第十九批） | HTML 实体与内省：`get_html_translation_table`（`HTML_SPECIALCHARS` 按 `ENT_COMPAT`/`ENT_QUOTES`/`ENT_NOQUOTES` 与 `ENT_HTML5` 引号实体、`HTML_ENTITIES` 返回 252 项 HTML401 实体表）；`get_defined_constants` 编译期生成真实内置常量表（含 `$categorize=true` 按前缀分类，如 `Core`/`pcre`/`json`/`filter`/`calendar`/`standard`/`mbstring`/`openssl`/`sockets`）；`spl_classes`（按需注入的 SPL/内置类名列表）；`get_resources`（句柄表枚举，支持 `stream` 类型过滤）；新增 `HTML_SPECIALCHARS`/`HTML_ENTITIES` 常量。 |
| 扩展标准库（第二十批） | HTTP 响应头 `get_headers($url, $format = 0, $context = null)`：通过 TCP socket 发送 `GET` 请求并解析响应头，支持重定向跟随（最多 20 跳）、`$format=0` 返回原始头行数组、`$format=1` 返回保留大小写的关联数组（重复头合并为数组、状态行按数字键依次存放）；调用 `get_headers` 会触发网络运行时注入。已集成到端到端网络自测（HTTP/重定向/cURL/WebSocket 同套件）。 |
| 扩展标准库（第二十一批） | zlib/gzip 内存压缩：`gzencode`/`gzcompress`/`gzdeflate`/`zlib_encode`（DEFLATE stored 块编码 + gzip/zlib 头与 Adler32/CRC32 校验）、`gzdecode`/`gzuncompress`/`gzinflate`/`zlib_decode`（完整 inflate：stored、fixed Huffman、dynamic Huffman、LZ77 回溯，校验 gzip 可选头 FEXTRA/FNAME/FCOMMENT/FHCRC 与 zlib/gzip 尾部校验和，`$maxlen` 限制输出，自动识别 `zlib_decode` 封装格式），新增 `ZLIB_ENCODING_RAW`/`DEFLATE`/`GZIP` 常量。 |
| 扩展标准库（第二十二批） | gzip 文件流（复用句柄表）：`gzopen`/`gzclose`/`gzread`/`gzgets`/`gzgetc`/`gzwrite`/`gzputs`/`gzeof`/`gztell`/`gzrewind`/`gzseek`/`gzpassthru`/`gzfile`；读模式透明读取 gzip/zlib 与明文文件，写模式缓冲明文并在 `gzclose` 时以 gzip 格式落盘，`a` 模式追加、`w` 模式截断。 |
| 扩展标准库（第二十三批） | 核心高优先缺口：反双曲数学 `atanh`/`asinh`/`acosh`；日照天文 `date_sunrise`/`date_sunset`/`date_sun_info` 与 `SUNFUNCS_RET_*` 常量（按 PHP 7.4 timelib 天文公式）；`forward_static_call`/`forward_static_call_array`；服务/协议表 `getservbyname`/`getservbyport`/`getprotobyname`/`getprotobynumber`；系统与内省 `get_current_user`/`get_cfg_var`/`get_mangled_object_vars`/`gc_mem_caches`/`ob_list_handlers`/`pdo_drivers`/`spl_autoload`/`spl_autoload_extensions`/`openlog`/`syslog`/`closelog`/`ftok`/`fileinode`/`chgrp`/`readgzfile` 与 `LOG_*` 常量；DNS 与主机名 `checkdnsrr`/`dns_check_record`/`dns_get_record`/`dns_get_mx`/`getmxrr`/`gethostbyaddr`/`gethostname` 与 `DNS_*` 常量（真实 UDP DNS 查询，支持 A/AAAA/CNAME/MX/NS/PTR/SOA/TXT 与压缩指针）；过程式 socket 补充 `socket_create_listen`/`socket_create_pair`/`socket_import_stream`/`socket_export_stream`/`socket_getopt`/`socket_setopt`；zlib 增量压缩 `deflate_init`/`deflate_add`/`inflate_init`/`inflate_add`/`inflate_get_status`/`inflate_get_read_len`/`zlib_get_coding_type`/`gzgetss`/`ob_gzhandler` 与 `ZLIB_*` 常量。 |
| 扩展标准库（第二十四批） | 兼容函数补全：`mb_ereg*` 系列（`mb_ereg`/`mb_eregi`/`mb_ereg_match`/`mb_ereg_replace`/`mb_eregi_replace`/`mb_ereg_replace_callback` 与 `mb_ereg_search_init/search/search_pos/search_regs/getregs/getpos/setpos`，基于内置 preg 引擎，含 `mbereg*`/`mbsplit` 旧别名）；`mhash` 系列（`mhash`/`mhash_count`/`mhash_get_hash_name`/`mhash_get_block_size`/`mhash_keygen_s2k`，S2K 按 PHP 7.4 8 字节 padded salt 算法对齐）；`fileinfo` 过程式（`finfo_open`/`finfo_close`/`finfo_set_flags`/`finfo_buffer`/`finfo_file`/`mime_content_type`，按魔数识别 PNG/JPEG/GIF/ZIP/GZIP/PDF 与文本/JSON/HTML/PHP/XML）；时区补充 `timezone_version_get`/`timezone_name_from_abbr`/`timezone_location_get`/`timezone_transitions_get`/`timezone_abbreviations_list`；流注册兼容 `stream_filter_append`/`stream_filter_prepend`/`stream_filter_remove`/`stream_filter_register`/`stream_wrapper_register`/`stream_wrapper_unregister`/`stream_wrapper_restore`/`stream_register_wrapper`；新增 `MHASH_*`/`FILEINFO_*`/`STREAM_FILTER_*` 常量。 |
| 扩展标准库（第二十五批） | 图像元数据与工具函数：`getimagesize`/`getimagesizefromstring`（GIF/PNG/JPEG/BMP 头解析，返回宽高/类型/`bits`/`channels`/`mime`）、`image_type_to_mime_type`/`image_type_to_extension`（`IMAGETYPE_*`）；`get_meta_tags`（HTML `<meta name content>` 解析，支持属性任意顺序/单双引号/无引号）；`hebrev`/`hebrevc`；`convert_cyr_string`（w/i/k 三字符集互转）；`cli_set_process_title`/`cli_get_process_title`；`assert_options`（`ASSERT_*`）；流套接字补充 `stream_socket_pair`（loopback TCP 近似）/`stream_socket_recvfrom`/`stream_socket_sendto`/`stream_socket_get_name`/`stream_socket_enable_crypto` 与 `STREAM_PF_*`/`STREAM_SOCK_*`/`STREAM_IPPROTO_*` 常量。 |
| 扩展标准库（第二十六批） | cURL multi 与辅助函数：`curl_multi_init`/`curl_multi_add_handle`/`curl_multi_remove_handle`/`curl_multi_exec`（按引用输出 `$still_running`）/`curl_multi_select`/`curl_multi_getcontent`/`curl_multi_info_read`（按引用输出 `$queued_messages`，返回 `msg`/`result`/`handle`）/`curl_multi_errno`/`curl_multi_setopt`/`curl_multi_close`；`curl_escape`/`curl_unescape`、`curl_pause`、`curl_reset`、`curl_file_create`/`CURLFile`、`curl_share_init`/`curl_share_setopt`/`curl_share_close`/`curl_share_errno`/`curl_share_strerror`、`curl_strerror`/`curl_multi_strerror`；`curl_version()` 补齐结构键；修正 `CURLOPT_WRITEFUNCTION`/`CURLOPT_VERBOSE`/`CURLINFO_CONTENT_TYPE`/`CURLINFO_REDIRECT_COUNT`/`CURLINFO_SIZE_DOWNLOAD` 常量值与 `CURLINFO_*` 查询映射，新增 `CURLM_*`/`CURLMOPT_*`/`CURLPAUSE_*`/`CURLMSG_*`/`CURLSHOPT_*`/`CURL_LOCK_DATA_*`/`CURLE_*` 等常量，无 URL 执行错误信息对齐为 `No URL set!`。 |
| 扩展标准库（第二十七批） | OpenSSL RSA 非对称加密：PEM/DER 密钥解析与 `openssl_pkey_get_private`/`openssl_get_privatekey`/`openssl_pkey_get_public`/`openssl_get_publickey`（PKCS#1 `RSA PRIVATE KEY`、PKCS#8 `PRIVATE KEY`、SPKI `PUBLIC KEY`、PKCS#1 `RSA PUBLIC KEY` 与 X.509 `CERTIFICATE` 公钥提取）、`openssl_pkey_get_details`（`bits`/`key`/`rsa` 各分量，字段与顺序对齐宿主）、`openssl_pkey_free`/`openssl_free_key`、`openssl_pkey_export`/`openssl_pkey_export_to_file`（未加密 PKCS#8 PEM）、`openssl_sign`/`openssl_verify`（PKCS#1 v1.5 + MD5/SHA1/SHA256 DigestInfo）、`openssl_private_encrypt`/`openssl_private_decrypt`/`openssl_public_encrypt`/`openssl_public_decrypt`（PKCS#1 v1.5；公钥加密另支持 SHA-1 OAEP）；纯 PHP 16 位 limb Montgomery 模幂；新增 `OPENSSL_ALGO_*`/`OPENSSL_KEYTYPE_*`/`OPENSSL_SSLV23_PADDING`/`OPENSSL_PKCS1_OAEP_PADDING` 常量。 |
| 扩展标准库（第二十八批） | X.509 证书与 CSR 解析：`openssl_x509_read`/`openssl_x509_free`/`openssl_x509_export`/`openssl_x509_export_to_file`、`openssl_x509_fingerprint`（md5/sha1/sha256，支持 `$raw_output`）、`openssl_x509_parse`（`name`/`subject`/`issuer`/`version`/`serialNumber`/`serialNumberHex`/`validFrom`/`validTo`/`validFrom_time_t`/`validTo_time_t`/`signatureTypeSN`/`signatureTypeLN`/`signatureTypeNID`，支持 `$short_names` 开关）、`openssl_x509_check_private_key`、`openssl_x509_verify`（按证书签名算法校验 TBS 签名）；`openssl_csr_get_subject`/`openssl_csr_get_public_key`（PKCS#10 `CERTIFICATE REQUEST`）。 |
| 扩展标准库（第三十批） | XMLWriter 过程式 API：`xmlwriter_open_memory`/`xmlwriter_open_uri`、`xmlwriter_set_indent`/`xmlwriter_set_indent_string`、`xmlwriter_start_document`/`xmlwriter_end_document`、`xmlwriter_start_element`/`xmlwriter_end_element`/`xmlwriter_full_end_element`/`xmlwriter_start_element_ns`、`xmlwriter_write_element`/`xmlwriter_write_element_ns`、`xmlwriter_start_attribute`/`xmlwriter_end_attribute`/`xmlwriter_write_attribute`/`xmlwriter_start_attribute_ns`/`xmlwriter_write_attribute_ns`、`xmlwriter_text`、`xmlwriter_write_raw`/`xmlwriter_write_cdata`/`xmlwriter_start_cdata`/`xmlwriter_end_cdata`、`xmlwriter_write_comment`/`xmlwriter_start_comment`/`xmlwriter_end_comment`、`xmlwriter_start_pi`/`xmlwriter_end_pi`/`xmlwriter_write_pi`、`xmlwriter_start_dtd`/`xmlwriter_end_dtd`/`xmlwriter_write_dtd`、DTD 元素/属性表/实体 `start_/end_/write_` 9 个函数、`xmlwriter_output_memory`/`xmlwriter_flush`；统一转义 `& < > "`、缩进与命名空间声明顺序对齐宿主。 |
| 扩展标准库（第三十一批） | expat 风格 XML 解析器：`xml_parser_create`/`xml_parser_create_ns`、`xml_parser_free`、`xml_set_element_handler`/`xml_set_character_data_handler`/`xml_set_default_handler`/`xml_set_processing_instruction_handler`/`xml_set_object` 及其余 handler 设置函数、`xml_parse`（可增量分片，按引用事件回调）、`xml_parse_into_struct`（`open`/`complete`/`cdata`/`close` 结构数组与 `index` 索引、`XML_OPTION_SKIP_WHITE`）、`xml_parser_set_option`/`xml_parser_get_option`、`xml_get_error_code`/`xml_error_string`/`xml_get_current_line_number`/`xml_get_current_column_number`/`xml_get_current_byte_index`；新增 `XML_OPTION_*` 常量。 |

示例见 `tests/fixtures/`：
- `features.php`（基础）、`expr.php`（表达式）、`flow2.php`（foreach/switch/插值/instanceof）
- `oop.php`、`advanced.php`（类与对象/静态方法）、`closure.php`（闭包）
- `inc_lib.php`/`inc_outer.php`/`inc_ret.php`/`inc_frag.php`（include 与 require_once 测试辅助）
- `tests/selftest.php` 覆盖 613 个端到端用例：异常/include/`finally` 控制流、解构、关联数组、命名参数与参数展开、字符串比较与严格相等、内联 HTML、OOP（虚方法分派/重写、`parent::`、构造器属性提升、静态属性、接口/抽象类/枚举/trait、魔术方法、属性钩子、`readonly`）、生成器、闭包与按引用 `foreach`、文件系统与进程、JSON/正则/mbstring/日期/时区/哈希/加密/OpenSSL RSA 与 X.509/CSR、cURL/Socket/PDO/异步与线程运行时、XMLWriter 与 expat XML 解析、图像元数据 `getimagesize` 等标准库函数。

### 关于分派方式

- **方法调用**：采用**运行时虚分派**。编译期为所有方法名分配全局 vtable 槽位，并为每个类在 `.rdata` 生成 vtable；对象 `[obj+8]` 保存运行时 `classId`，调用点通过 `rt_dispatch` 按 `classId → vtable → slot` 取出代码地址间接调用。因此子类重写的方法即使在父类方法体（`$this->speak()`）、父类类型参数或父类类型属性上调用，也会执行子类实现。
- **属性访问**：优先按编译期推断的接收者类型确定属性偏移（继承时父类属性在前、子类追加，子类对象与父类方法使用同一偏移表）；推断不出接收者类型、属性名为运行时表达式、或静态推断的类中没有该属性时，走运行时 `__aot_prop_get_dyn`/`__aot_prop_set_dyn` 按名分派（`obj+8` 的 classId → 属性名字符串比较 → `obj+16+slot*8`）。未知属性读返回 `null`（不产出宿主 notice），写在固定布局之外静默忽略。类型推断来源包括 `new X()`、参数类型声明、属性类型声明、方法返回类型声明、`$this`。
- 不支持动态方法名：方法名须为字面量（属性钩子与 `__get`/`__set`/`__isset`/`__unset`/`__call`/`__callStatic` 以字面名回退，动态拼接的名字不在此列）；接收者类型未知时，只要方法名存在于某个类，仍会按 vtable 分派（参数个数取同名方法中的最大签名以补齐缺失实参默认值）。

## 内存管理与运行时保证

- 所有堆对象带引用计数；变量覆盖、属性覆盖、函数尾声、`foreach` 结束等路径递减计数，为 0 时释放。
- 数组写时复制（COW）嵌套数组与属性引用盒均已覆盖；`array_shift`/`array_push`/`$obj->prop[]` 写回经 `rt_prop_raw_store` 识别引用盒，避免别名断开。
- 周期回收：`gc_collect_cycles()` 使用 trial-deletion，覆盖对象、数组、闭包、引用盒与挂起生成器栈帧；支持执行期显式回收及模块退出清理。
- 最后所有者释放时会调用 `__destruct()`；属性、数组元素、闭包捕获与引用盒负载递归释放。
- 生成器使用独立 256 KiB 栈帧，正常结束/异常/关闭后归还；每个生成器对象按需分配。
- 异常安全：栈帧、生成器参数快照、boxed 参数、闭包捕获在异常展开路径均按所有权协议清理。

---

## 当前限制（重要，请如实知悉）

为保证交付物真实可用，以下是**尚未实现**的部分，而非隐藏缺陷：
- **GD 支持已移除**：不再提供 GD 图像函数及 `IMG_*` / `GD_*` / `PNG_*_FILTER` 常量；仅保留不依赖 GD 的 `getimagesize`/`getimagesizefromstring` 文件头解析与 `image_type_to_mime_type`/`image_type_to_extension` 映射。

0. **明确禁用范围（设计决策，后续不再支持/不再扩展）**：动态变量名 `$$name`（含 `global $$name`）、`compact`、`extract`。`compact`/`extract` 仅保留此前已实现的编译期字面量键兼容行为，不再支持动态键或其他扩展；动态变量名与通过动态键创建全新全局变量不予实现，不列入后续补齐计划。
1. **目标平台**：Windows x86-64 的 PE32+ 后端已完整自托管；另已加入**Linux x86-64 ELF64 后端**（`--target linux`，静态 ET_EXEC、无 libc、直接 `syscall`，已在 WSL/Linux 内实测运行）。macOS Mach-O 未实现。后端接口是分离的（`src/Backend/`），可扩展。
2. **语法子集**：已覆盖大部分日常语法（见上表），包括位运算、移位、逻辑短路、幂运算 `**`、`and/or/xor`、太空船 `<=>`、三元/`??`/`??=`、nullsafe `?->`、`match`、`foreach`（数组与 `Iterator`/`IteratorAggregate` 对象；数组支持按引用 `&$v` 写回）、`do ... while`、`print` 表达式、`switch`、字符串插值、`instanceof`、复合赋值、自增自减、`isset/empty`、`throw/try/catch/finally`、编译期 `include/require`、`list()`/`[]` 解构、关联数组、数组展开、内联 HTML、trait、匿名类、魔术常量、构造器属性提升、命名参数、可变参数与实参展开、运行时虚方法分派、接口/抽象类、内置协议接口（`Countable`/`ArrayAccess`/`Stringable`/`Iterator`/`IteratorAggregate`）、枚举、属性钩子、`readonly` 属性/类、常用魔术方法、基本后期静态绑定、类型转换、顶层 `const`、`define/defined/constant`、符号存在性内省、`static` 局部变量、`goto`/标签、`declare`/`@`、生成器 `yield`/`yield from`/`send`/`throw`/`getReturn` 与命名空间/`use` 基本语义。支持 `global` 全局变量（每个全局变量在启动时初始化为共享引用盒，跨函数/方法/闭包/生成器读写一致，`$r = &$g` 引用绑定可用）与 `$GLOBALS`：字面量 `$GLOBALS['name']` 编译期改写为共享全局槽的合成变量；整数组 `$GLOBALS`（`foreach ($GLOBALS as $k => $v)`、按引用 `foreach ($GLOBALS as $k => &$v)` 修改、`array_keys($GLOBALS)`、`count($GLOBALS)`、`isset`、`$c = $GLOBALS` 引用拷贝、`$GLOBALS[$k]` 动态键读写已有全局名）以带引用元素的全局快照数组实现，函数内同名局部变量保持独立。仍不支持：动态变量名 `$$name`（含 `global $$name`）、通过动态键创建全新的全局变量（动态键仅对编译期已知全局名生效）、快照不含 PHP 超全局（`_GET`/`_POST`/`_SERVER`/`argv`/`argc`/`GLOBALS` 自身），且尚未赋值的已知全局名会以 `null` 预出现在快照中、`compact`/`extract` 的动态键部分、完整运行时命名空间能力（运行时命名空间表/回退链建模；`new $class` 字符串动态类名与 PDO `FETCH_CLASS` 已支持（大小写不敏感，含数组/常量表达式属性默认值与 `FETCH_CLASSTYPE`/`FETCH_FUNC`））、可见性与非对称可见性的运行时访问检查、接口静态方法调用、枚举上的属性钩子/魔术方法覆盖等。`goto` 仅实现同一例程内的普通跳转，不处理跨 `try/finally` 的处理器清理（PHP 亦禁止从 `finally` 跳出）。按引用 `foreach` 支持数组与 `function &` 声明的生成器（生成器按引用 `yield` 的变量/数组元素/属性/静态属性可经 `foreach ($gen as &$v)` 写回；普通 `Iterator` 按引用迭代按 PHP 抛 `Error`）；数组循环结束后 `$v` 不会继续绑定到最后一个数组元素（PHP 中后续修改 `$v` 会写回数组，本实现不会）；循环体中 `return`/未捕获异常导致的中途退出同样不会立即写回当前元素。php-parser 能解析这些语法，但后端会跳过并在编译报告里列出节点数。
3. **异常模型限制**：异常处理器以运行时链表保存 `RSP/RBP` 与非易失寄存器，`throw` 会展开到最近处理器；未捕获异常以退出码 255 结束。为支持日常写法，允许 `throw` 任意值（非对象值会匹配第一个 `catch`），内置异常类仅提供简化实现（`message`/`getCode()`）。`finally` 在正常流程、异常传播、`catch` 内再次抛出以及 `try`/`catch` 中的 `return`、`break`、`continue` 时都会执行（控制转移会在跨出点内联展开待执行的 `finally`；若 `finally` 内 `return`/`throw` 则覆盖原控制流）；`exit` 为立即终止语义，不执行尚未运行的 `finally`。
4. **`include` 限制**：为 AOT 编译，`include/require` 在编译期按静态路径展开（支持字面量、`.`、`__DIR__`、`__FILE__`、`dirname()` 与相对路径）；动态路径、按运行时条件才决定的文件无法加载。`include_once/require_once` 按真实路径在编译期去重。作为表达式使用时内联执行文件语句，并取顶层 `return` 的值（默认 1，缺失返回 false）；表达式位置内联文件中的类/函数声明不会注册到全局符号表。缺少 `require` 文件会在编译期报错。
5. **字符串/数组语义**：数组为保序键值映射，整数键与字符串键均可（字符串键按内容比较；数组字面量与运行时动态下标键均按 PHP 规则归一化——规范十进制整数串（无前导 `0`/`+`、非 `-0`，处于带标签整数范围 `[-2^62, 2^62-1]`）转 int、浮点截断为 int、bool 转 0/1、`null` 转空串、非有限浮点转 0，运行时读写/`isset`/`array_key_exists`/`unset` 统一经 `rt_key_normalize` 处理；超出带标签整数范围的数值串/浮点键保持原类型，属 62 位整数表示边界；引用赋值 `&`、一般数组赋值的写时复制尚未完整模拟；目前仅覆盖若干 `foreach` 按引用嵌套解构场景，其他数组赋值仍可能共享同一可变数组）；字符串下标读写（`$s[$i]`、负数 `$s[-1]`、越界读取返回空串、写入单字节截断、越界写入以空格补齐、数值字符串键、`isset`/`??`/`??=`；`$s[] =` 与 `unset($s[$i])` 保持原串不崩溃）已支持并与 PHP 7.4 行为对齐；字符串为不可变字节序列；`.=` 在**简单变量左值**上走运行时 `rt_append2`，用 `HeapReAlloc` 就地扩展左字符串以避免长循环中每次 `HeapAlloc` 新字符串导致的 O(n²) 堆分配爆炸（约 7 万次拼接后堆耗尽、`HeapAlloc` 返回 NULL 而段错误），数组元素/属性左值仍走分配式 `rt_concat`；`rt_append2` 会原地改写左侧堆对象，因此**若同一字符串被多个变量共享（无写时复制），别名的后续内容可能随原地扩展改变**，自追加 `$x .= $x` 因源字节会被重分配移动而自动回退到 `rt_concat`（自测别名、大扩展、自追加样本均与 PHP 一致，但未做引用计数）；`.` 与插值对整数等类型做 PHP 风格的自动转字符串，`null` 转为空串（与 PHP 一致）；关系比较 `< <= > >=` 已按 PHP 7.4 规则实现（数值、数值字符串、字典序、bool/null 转换），宽松相等 `==`/`!=` 也复用同一比较表实现 PHP 7.4 隐式转换（`a == b` 等价于 `($a <=> $b) == 0`）；但两个不同数组/对象间仍按指针身份比较（不做 PHP 的递归元素/属性比较）。缺失键与越界读取返回 `null`，`$a[]` 按最大整数键+1 追加，容量不足时运行时自动扩容；`unset($a[$k])` 真正删除匹配条目（运行时 `rt_array_unset` 将后续条目左移并减少计数），数组基变量未定义时，`list($a[0]) = ...` 会自动创建数组。`sort` 族/`usort`/`array_shift`/`array_unshift` 等整体重排类函数已实现，但依赖当前“数组赋值共享同一可变数组”的语义（未模拟 PHP 的写时复制）；`array_diff` 族仅按字符串化后的值比较、`sort` 族比较规则简化（整数/字符串默认比较，`SORT_*` 常量未提供完整语义），`array_column` 仅支持标量下标列且可空 `index_key`。
6. **对象模型限制**：实例方法已支持运行时虚分派（单继承链上的重写）；接口与抽象方法已做**编译期存在性校验**（具体类必须实现全部接口方法与未覆盖的抽象方法，接口/抽象类/枚举禁止 `new`），但未校验签名兼容性（参数个数/类型、返回类型协变）与 trait 抽象成员；静态属性按声明类共享（子类重声明则独立），`static::$prop` 在实例/静态方法中按运行时后期静态绑定类（`$this` 运行时类或静态调用传播的类）解析到对应子类槽位（支持子类重声明、多级继承、trait 方法、复合赋值/自增/数组追加/引用绑定）；`unset(Class::$prop)` 按 PHP 抛 `Error`。后期静态绑定已实现基本形态：实例方法中的 `static::m()` 按 `$this` 运行时类虚分派，`new static` 按运行时类创建并分派 `__construct`；静态上下文中的 `static::` / `static::class` / `new static` 亦按运行时 LSB 类解析（`static::m()` 经 vtable 分派，静态调用保存/恢复帧级 LSB 槽）。属性访问仍依赖编译期类型推断（枚举变量、`cases()` 返回值、接口/枚举方法返回值、带返回类型声明的第一类可调用结果已纳入推断），属性钩子与 `__get`/`__set`/`__isset`/`__unset`/`__call`/`__callStatic`/`__invoke` 按字面名回退；内置协议（`Countable`/`ArrayAccess`/`Iterator`/`IteratorAggregate`/`Stringable`）按 `implements` / 接口类型声明触发，不做方法名 duck typing；`IteratorAggregate::getIterator()` 必须返回实现 `Iterator` 的对象（含 `Generator`，因注入其 `implements Iterator`）；动态属性名读写已支持（运行时按 classId + 属性名分派，未知属性读返回 `null`、写忽略固定布局之外的槽）；动态方法名、接口静态方法调用、枚举上的钩子/魔术方法覆盖仍不支持；`readonly` 属性/类与构造器提升参数已做运行时写入约束（首次写入后再次修改抛错），但可见性（public/protected/private）与非对称可见性仍仅按语法接受、不做运行时访问检查；`__clone` 之外的魔术方法已按上表实现；trait 冲突需按 PHP 语法显式 `insteadof`/`as` 处理（未处理时同名方法后者覆盖前者）。继承仅展平单链父类，接口可多级 `extends` 且 `instanceof` 按运行时 classId + 接口实现集合判定。
7. **"自托管"的准确含义与 full bootstrap 路线图**：本项目的**编译器实现语言是 PHP，产物是可以运行 PHP 的原生程序**。严格意义上的"编译器把自身完整源码编译成原生可执行文件并正确运行"（full bootstrap）**已通过三阶段固定点验证（字节级一致）**，按四阶段路线推进，其中**阶段 A（原生基础设施）已完成**：
   - **阶段 A ✅ 已完成**：运行时通过 kernel32 直接导入文件 API（`CreateFileA/ReadFile/WriteFile/GetFileSize/CloseHandle/GetCommandLineA/lstrlenA`），手写机器码 helper 实现 `file_get_contents`/`file_put_contents`/`file_exists`/`is_file`/`filesize` 与 `argv()`（解析命令行、支持双引号）。已实测一个原生 exe 能用 `argv()` 接收参数、`file_get_contents` 读源文件、`file_put_contents` 写产物——即 bootstrap 入口所需的"读输入→写输出"最小闭环。实测数据：编译器全部源码 + php-parser 全库（271 文件/25K 行）可整体编译出 7.6MB exe，但跳过 `PropertyFetch×2495`、`FuncCall×151`、`Class×11` 等（见下）。
   - **阶段 B（主要部分完成）· 动态分派与类型推断**：已实现**运行时按名属性读/写分派**——发射 `__aot_prop_get_dyn`/`__aot_prop_set_dyn`（按对象运行时 classId 遍历属性名 C 字面量，用 `rt_str_eq_cstr` 比较 name 字符串），`compilePropertyFetch`/`compilePropertyAssign` 在 `inferClass()` 推断失败、属性名是运行时表达式（`$obj->$name`）或属性不在静态推断类中时不再降级。读命中 `obj+16+slot*8`、未命中返回 `NULL_`，写命中改槽、未命中忽略。本阶段还修复了**编译器通用栈对齐 bug**（`compileAssignOp`/二元运算用 `push(RAX)` 跨越 RHS 使 RSP 错位，改用 temp slot，selftest `stack_align`）。selftest 新增 `dyn_prop`、`dyn_prop_set`。剩余：跨文件类型推断。
   - **阶段 C（高频函数降级已完成，入口原生化部分完成）**：已去掉运行时反射依赖（`DataSection::offsets()`、`get_class()`）；已补齐 20 个高频函数——`assert`/`class_alias`/`ini_set`/`ini_get`/`set_error_handler`/`restore_error_handler`/`json_last_error*`/`is_finite`/`is_nan`/`is_infinite`/`mt_rand`/`rand`/`token_name`/`defineCompatibilityTokens` 做语义降级，`pack`（覆盖 `q/Q/P/v/V/C` 格式，字节输出与 PHP 一致）、`getcwd`/`realpath`（kernel32 `GetCurrentDirectoryA`/`GetFullPathNameA` 手写机器码 helper）、数组指针 `end`/`current`/`next`/`key`/`reset`/`prev`（无状态近似）。编译器自身源码用的 2 种正则模式做编译期特判（`__aot_sanitize_ident`/`__aot_is_abs_path`）。全量量化（281 文件）：FuncCall 跳过 **150→46**、总缺口 **186→82**，剩余集中在 php-parser 的 `preg_*`（PrettyPrinter/注释路径，stage1 核心不依赖，安全降级为 NULL）与 1 个 `token_get_all`。**实测里程碑**：编译器自身全部源码（10 文件）可整体编译成 2.2MB exe 并原生运行（退出码 0，`file_exists`/`strlen` 等正常），但核心类方法调用仍有 MethodCall×209 被跳过（编译期类型推断依赖未编译进来的 php-parser 类）。
   - **阶段 C 续（原生 tokenizer 已实现，优先 PHP 8+）**：已用**受支持 PHP 子集**在标准库中写出完整词法分析器 `__aot_tokenize`（7 个函数），覆盖开放标签（含尾随空白）、空白、`//`/`#`/`/* */` 注释、`/** */` 文档注释、heredoc/nowdoc、单/双引号字符串（含 `$var`/`{$...}`/`[0]` 插值）、变量、整数/浮点/十六进制数、全部 PHP 关键字、命名空间名（`T_NAME_QUALIFIED`/`T_NAME_FULLY_QUALIFIED`/`T_NAME_RELATIVE`）、多字符运算符与单字符 token。产出 **PHP 8 格式**（名字已合并、注释不含尾随换行），与 php-parser `Token::tokenize()` 的 token 流**逐 token 完全一致**（对典型混合样本 diff 为 0）。同时把 **153 个 `T_*` 常量**（含 PHP 8 兼容负数 ID）固化进 `builtinConstant()`/`allKnownConstantNames()`，使 php-parser 源码编译时不再把 `\T_WHITESPACE` 等解析为 NULL。`token_get_all` 直接作为标准库函数注册，php-parser `Lexer` 中的 `\token_get_all()` 调用自动分派到它。selftest 新增 `tokenizer` 用例。**实测**：编译器自身全部源码 + php-parser 的 `Lexer`/`Token`/`compatibility_tokens` 可整体编译成 662KB exe，其中的 `Lexer::tokenize()` 能原生产出 token 数组。
   - **阶段 D ✅ 已完成（三阶段字节级固定点）**：`stage0`（宿主机 PHP 运行的 `src/Compiler`，经 `tests/_build_stage1.php` 一次性链接）编译 `tests/_stage1_full.php` 得到 `stage1.exe`（11,042,816 字节）；`stage1.exe` 编译同一文件得到 `stage2.exe`；`stage2.exe` 再编一次得到 `stage3.exe`。三者 **MD5 完全相同**（`0cd4d5f500b59f027319d0273f646417`），即编译器已能把自身完整源码（255 个 require：php-parser 全库 + 编译器全部源文件）编译成与宿主构建逐字节一致的原生程序并自我复制。实测单次自编译：约 6.5 秒（v35；v34 约 7.5 秒、v33 约 7.2 秒、v32 约 11 秒、v30 约 30 秒、v28/v29 约 56 秒）、Windows 工作集峰值约 0.83GB（v35；v34 约 1.04GB、v33 约 1.37GB、v32 约 4.05GB）、退出码 0 并输出 `STAGE2:11042816;`。本轮打通固定点的关键修复：
     ① **数组/字符串内存与速率**：数组头新增 `nextKey` 字段把追加降为 O(1)，整数键走下标快路径；`array_pop` 改为 O(1)（`__aot_array_last_key` + unset + `__aot_array_pop_fix`）；单字节字符串驻留表（`__aot_char_table`）；`$v = $v . ...` 链接降级为 `rt_append2` 原地追加（`str_repeat` 40 万字符内存 7638MB→1.6MB）；
     ② **引用计数修复**：`rt_share` 只增不减导致数组 refs 只涨不落、每次修改都整数组 COW 拷贝；新增 `rt_release` 并在变量覆盖、属性覆盖、函数尾声（跳过 boxed 槽）、`foreach` 结束时递减（`_p_micro3` 的 `array_pop` 循环分配 655MB→29 字节），自编译峰值 15.6GB→4.5GB；
     ③ **缓存复用**：`Compiler::$cachedParser` 复用同一个 `Php8` 解析器（每个构造约 5MB 闭包回调表），`_tk_keyword` 的关键字表改为 `static` 只建一次；
     ④ **入口 `setBaseDir` 修正**：`_stage1_full.php` 原写死 `E:/study/aot/tests`，导致 `require __DIR__ . "/..."` 的 vendor 文件（如 `Lexer.php`）编译期找不到依赖；改为按目标文件所在目录解析；
     ⑤ **接口 `instanceof` 修复**：`collectDeclarations()` 里 `foreach ($this->interfaces as $iname => &$idesc)` 对对象属性按引用遍历在原生运行时不写回，导致接口 `descendantIds` 为空、`instanceof 接口` 被常量折叠为 `false`；stage2 自编时因此 `$node instanceof Node` 恒假、跳过全部命名空间重写（类/函数全变短名）。改为按值遍历直接写回 `$this->interfaces[$iname]["descendantIds"]`，`instanceof` 与命名空间解析随之恢复，固定点达成。
     ⑥ 排查工具：RIP 采样剖析（`tests/_samp.py`）、内存监控（`tests/_psmon.py`）、分阶段分配探针（`tests/_p_mem*.php`）与按阶段打点钩子 `Compiler::$traceCb`。
     **固定点后的收尾修复**：`foreach ($obj->prop as &$v)` / `foreach ($arr["k"] as &$v)` 的按引用迭代现在对属性、静态属性、数组元素同样走 `emitDetachContainerValue` 容器写回（此前只处理普通变量，写回落到临时数组丢失），selftest 新增 `foreach_ref_property_writeback`；`rt_array_set` 维护 `nextKey` 时只接受非负整数键候选（`$g[-5]="m"; $g[]="n"` 现与 PHP 一致得键 0），selftest 新增 `nextkey_edge_cases`；selftest 新增 `iface_instanceof`（接口 `instanceof` 回归）。以上改动后再次重建并复验：三阶段仍 MD5 相同（`85b8485d5a8da6dc89cdeda771c92c51`），`php tests/selftest.php` 为 **204 passed, 0 failed**。**符号内省与前导反斜杠**：`function_exists`/`class_exists`/`interface_exists`/`trait_exists`/`enum_exists` 的编译期字面量判定现对名字先做 `ltrim($sym, "\\")` 归一化，`class_exists("\Foo\Bar\A")` 这类带前导反斜杠的全限定名与 PHP 行为一致（此前返回 `false`）；selftest 新增 `symbol_exists_leading_backslash`（命名空间内类/接口/trait/enum/函数 + 内置 `\strlen`，期望 `11011111`）。**tokenizer 全量对齐验证**：对 `_stage1_full.php` 的 255 个 require 源文件（约 93 万 token）逐 token 对比原生 `\PhpParser\Lexer::tokenize()` 与宿主 PHP 的同一调用：247 个文件完全一致；其余 8 个文件仅有的差异是 `readonly` 的 token id——原生 tokenizer 直接产出 `T_READONLY`（-10，PHP 8.1+ 格式，与内置 `PHP_MAJOR_VERSION=8`/`PHP_MINOR_VERSION=5` 自洽），而宿主 PHP 7.4 的基类 `Lexer` 产出 `T_STRING`（311）再靠 Emulative 转换。此为宿主版本差异而非缺陷，原生侧与 `Php8` 解析器语义一致。**再次重建与清理**：上述改动后重建三阶段（`_stage1_v29.exe`/`_stage2_v29.exe`/`_stage3_v29.exe`，10,758,144 字节）仍 MD5 相同（`d8c3d652cb4f468e5a7f2c7909a12d19`），每次自编译约 56 秒；`php tests/selftest.php` 为 **205 passed, 0 failed**；`tests/` 下 590 余个临时探针/备份已清理，仅保留正式文件（`selftest.php`、`smoke_pe.php`、`fixtures/`、`_stage1_full.php`、`_build_stage1.php`、内存/采样脚本与三阶段 exe）。**v30 性能修复（自编译 56 秒 → 30 秒）**：用 `$compiler->traceCb` 与外部工作集采样打点发现，`X64::link()` 耗时 35.3 秒（总 56 秒的 63%）：原生运行时字符串键数组查找是线性扫描，224k 个 fixup 每个都要在 18,393 项 `$rvaOverrides` 和数万项 `$this->labels` 中逐项 `rt_key_eq`，合计约 20 亿次比较。`X64::link()` 现自建扁平开放寻址哈希索引（`hashKey()` djb2 + 顺序整数键数组 `$keys`/`$vals`/`$slots`，overrides 优先、labels 补充），每个查找 O(1)，link 降到 8.7 秒，三阶段重建复验 MD5 相同（`1f287235cfc3c2933eb7106fe262b1e3`，10,774,528 字节），每次自编译 30.3 秒，`php tests/selftest.php` 仍 205 passed。当前 30 秒的分布：include 解析 ~2.7s（分配 1.2GB）、声明收集 1.2s、类方法发射 P9→P10 9.6s、闭包/静态表 P11→P12 5.5s、link 8.7s、PE 打包 <0.1s。**v31/v32 运行时与查表优化（自编译 30 秒 → 11 秒；类方法发射 9.6→3.8 秒、闭包/静态表 5.5→1.6 秒）**：用 `tests/_samp.py` 调用栈采样（配合 `tests/_dumplabels.php` 生成的 `tests/_labels.txt`）定位到剩余时间仍集中在"原生运行时字符串键数组线性查找/去重扫描"：① `rt_array_set` 的顺次整数键写入此前为 O(n²)（`for($i=0;$i<$n;$i++) $a[$i]=0;` 40k 次 1.63s）：现在 key 为整数、`key == count` 且 header 的 `nextKey == key`（数组是 0..count-1 连续列表）时直接跳 `rt_array_set_append` 免去全表扫描，同一基准 0.023s（70×），link 的 `$slots` 初始化等顺次写全部受益。② `X64` 的 label 表改为并行整数下标列表（`labelNames`/`labelOffsets`）+ 开放寻址哈希 `labelSlots`：`X64::label()` 写入 O(1)（原 `$this->labels[$name]=...` 线性去重扫描 ≈7% 总时间）；新增 `labelOffset()`/`hasLabel()` 供原生代码 O(1) 查询，`labels()` 仅在宿主机（bin/aot、测试）组装普通映射；`link()` 直接遍历内部列表。③ `DataSection` 改为并行列表（`names`/`datas`/`offs`）+ 开放寻址哈希：`add()`/`addCString()`/`offset()` 全部 O(1)（原 `blobs`/`offsets` 两个字符串键 assoc 写入线性扫描）；新增 `labelNames()`/`labelOffsetList()`，`offsets()` 仅宿主机使用。④ `X64::link()` 新增可选参数 `$dataNames, $dataOffsets, $dataBaseRva`：`_stage1_full.php` 直接传入 data label 列表，不再构建 18k 项 `$ov` 字符串键数组（原构建 O(n²) ≈1.2s）；同名优先级 overrides > data > 内部 labels。⑤ `Compiler::emitDispatchTables()` 改用 `labelOffset()`（class×slot 循环内不再线性查 36k 项 labels 数组）、`array_keys($this->methodSlots)` 提到循环外、`rt_method_missing` 差值预计算一次（dispatch 表 2.2s→0.4s）。⑥ `Compiler::splitClassConstant()` 用小写类名索引缓存（原每个 `Class::CONST` 名对全部类 `strcasecmp` 扫描，strcasecmp 每次分配两个小写字符串，占 7% 时间）；`allKnownConstantNames()` 记忆化（`emitConstantDynamic` 枚举时避免反复建表 + `array_unique`）；闭包队列改用索引遍历替代 `array_shift`（原生 O(n)/次，`uf_array_pop` 占 3.2%）。效果：P9→P10 类方法发射 9.9s → 3.78s（`ParserAbstract` 60 个方法 3.14s→0.39s），P11→P12 闭包/静态表 5.7s → 1.57s（闭包 3.56s→1.15s、dispatch 表 →0.42s），`X64::link` 8.7s → <0.7s（含 PE 打包），总自编译 30.3s → 10.8s（相对 v28 的 56s 提速 5.2×），峰值工作集 4.5GB → 4.05GB。重建三阶段 `_stage1_v32.exe`==`_stage2_v32.exe`==`_stage3_v32.exe`（10,807,808 字节，MD5 `0fd5b5f111d888f27b0f159fd258c38f`），`php tests/selftest.php` 205 passed。当前 10.8 秒分布：include 解析 ~2.7s（分配 1.2GB）、声明收集 ~1.5s、类方法发射 3.8s、main 0.63s、闭包+静态表 1.6s、link+PE 打包 0.67s。**如实说明（剩余已知问题）**：峰值内存仍约 4.05GB（分配不回收：解析期 AST/Token 等约 1.2GB 常驻 + 代码发射期临时字符串/数组累计约 3GB 堆分配），单次自编译约 11 秒；解析阶段（~2.7s）与类方法发射（~3.8s）是剩余主要耗时。早前阶段 D 的演进记录：本轮修复了一个阻塞 stage1 的**通用编译器 bug**——静态方法中的后期静态绑定 `new static`。原先 `new static` 在静态方法（无 `$this`）中会被静态绑定为定义类；php-parser 的 `Token::tokenize()` 是从 `TokenPolyfill` 继承的静态方法，内部用 `new static` 造 token，绑定错误导致造出 `TokenPolyfill` 而非 `Token` 对象，缺少 `Token::getEndPos()`/`getEndLine()` 方法而在 `Lexer::tokenize()` 的 `postprocessTokens` 分派到 `rt_method_missing` 崩溃（退出码 255/139）。修复：`compileProgram` 分配全局 `__aot_lsb_class` 槽，`emitStaticCall` 仅对"方法体内确含 `new static`"的静态方法（`scanMethodsNeedingLsb` 预扫描并按方法 label 标记）在调用前写入被调类的 classId，`compileNewStaticLsb` 在静态上下文中从该槽读取 classId 分配正确运行时类；用 label 精确标记是为了避免被 `self::init()` 等无关静态调用覆盖。selftest 新增 `lsb_new_static`（继承静态方法 `new static` + 子类方法重写 + `get_class`）回归。**实测里程碑**：编译器自身全部源码 + php-parser 全部 parse 依赖（约 244 文件）可整体编译成 8.3MB exe，其 `token_get_all` 与 `Lexer::tokenize()`（含 `Token` 对象的 `is()`/`getEndLine()`）均可原生正确执行；此前 15 文件的 2.5MB exe 也已验证 tokenize 闭环。**剩余障碍（如实说明）**：php-parser 的 `ParserAbstract::doParse()`（生成的 LALR 解析循环 + 数百个 reduce 回调闭包）在该 exe 内运行时仍崩溃——已精确定位崩溃在 `doParse()` 的循环/表访问基础结构（连空文件 `<?php ` 与禁用全部 reduce 回调后仍崩），不在词法阶段；且对该热路径插桩会使编译时间从约 5 分钟恶化到 20 分钟以上，表明生成代码规模超出当前编译器高效处理范围。另 `AssignRef`/`WeakReference::create`/`static::T_ECHO` 等少量节点仍降级。阶段 D 的 stage1→stage2 固定点验证因此**仍未完成**，full bootstrap 仍**未达成**。**本轮续进展（如实）**：又修复了四个原生 stage1 专属缺陷：① `predeclareVariables()` 等遍历在原生数组赋值别名语义下被 `array_pop()` 掏空主 AST，导致 stage2 空输出；改为先逐元素复制再遍历，并把主程序语句保存在 `$this->mainAst`。② `Backend\Buffer` 逐字节 `.=` 写属性时仍走分配式 `rt_concat`，约 130 个函数后堆耗尽；让属性/静态属性 `.=` 也走 `rt_append2` 原地 `HeapReAlloc`。③ `X64::link()` 每次 `patchI32()` 用 `substr_replace` 重分配整段机器码，fixup 多时 O(n²) 崩溃；新增 `rt_patch_i32` 原地写 4 字节并由 `Buffer::patchI32()` 静态调用降级。④ php-parser v5 产出 `Scalar\Int_`，而 `class_alias()` 在原生模式下是空操作，编译器只认 `Scalar\LNumber` 会把整数字面量编译为 NULL；现已同时识别 `Int_`。另外 tokenizer 在 `->` 后把保留字 `new` 按 PHP 8 规则标为 `T_STRING`，解决 vendor 属性 `$this->new` 的解析。**实测**：stage1 编译简单/较复杂目标（字符串、整数加法、函数、数组、`sort`、`foreach`、文件写入）均成功退出 0，生成的 stage2 输出与宿主机编译产物**逐字节一致**（如 `BOOTOK:42\r\n;`、`1,2,3,|42\r\n;`）。但 stage1 编译**编译器自身源码**仍崩溃（修 tokenizer 后由解析错误变为 exit=139），所以严格意义上的 full bootstrap（stage2 编译器能继续自举）**仍未完成**。**本轮续（内存耗尽根因）**：tokenizer 的双引号插值检测原先对任意 `$` 都进入插值模式，裸 `$`（如 `"'$'"`、`"cost: $5"`，后不跟标识符）在 PHP 中并非插值起点，导致插值循环在 `$` 上不推进 `$i` 而死循环、持续分配并拖垮整机；现只在 `$name`/`{$` 时进入插值，裸 `$` 保持整串为单个 `T_CONSTANT_ENCAPSED_STRING`。另补齐 cast 单 token、`{$obj->method()}` 递归插值 token 化、`Expr\List_` 跳过源位置属性写入。`Parser/Php7.php`（194KB）原生 tokenize 从 30s 超时降为 0.05s/22MB（`bare_dollar_interp_tokens` 回归）。修复后 stage1 自编译越过 Php7.php，但仍在 `Stdlib.php` 的 `parse()` 阶段 exit=139（原生异常以 `Closure` 对象抛出，异常处理路径本身也崩溃 exit=147）。**本轮续（nowdoc + PCRE 降级）**：① 定位到 AOT tokenizer 的 nowdoc 三个 bug——`<<<'PHP'` 的 label 提取因引号偏移算出 `'PH`（多字符 label 永远匹配不上结束行）、`T_END_HEREDOC` token text 为空且吞掉结束行 `;`、结束行匹配 `substr($trim,0,1)===$label` 只取 1 字符；修复后 Stdlib.php 经 AOT token 流可被宿主 parser 正确解析（`nowdoc_end_label_tokens` 回归）。② 定位到原生 `ParserAbstract::parseDocString()`/`stripIndentation()` 的 5 处 PCRE 调用（heredoc label/缩进提取、去缩进回调、去尾换行）在 AOT 运行时无 PCRE 引擎、未降级 → 段错误；用纯字符串 helper（`aotDocLabel`/`aotStripIndentation`/`aotRtrimNewline`）等价替换，原生探针确认 heredoc/nowdoc parse 从必崩变为 rc=0。③ echo 相位 trace 确认 255 个 require 文件全部 parse 成功，崩溃前移到 `collectDeclarations()` 接口验证：`Class Function_ must implement method getline() required by Node`——根因是 php-parser 多个同名短类 `Function_` 互相覆盖，而原生 `NameResolver` 未设置 `namespacedName`（dump 显示 `nn=NONE`），导致类名未完全限定；已加多种 fallback（aot_namespace 属性/$nsName 参数/具体类 instanceof 判断），但被一个**对代码布局极度敏感的原生 ABI bug**掩盖（改一行 echo/instanceof 会让崩溃点在 0s/4s/65s 间乱跳），无法可靠验证。selftest 现为 **199 passed, 0 failed**；stage1 干净重建后能编译简单目标（stage2 输出与宿主一致），但编译自身仍 exit=139，严格 full bootstrap **仍未达成**，如实标注。 **v33 内存优化（自编译峰值工作集 4.05GB → 1.37GB、11 秒 → 7.2 秒）**：① **静态字符串对象**：`Compiler::staticStringLabel()` 把字符串字面量（`Scalar\String_`、插值片段、`emitLiteralString`）一次性放进 PE 数据段（16 字节对齐、`refs=0x20000000` 防原地改写），编译期与运行期都不再为字面量分配堆字符串；② **单字节字符串驻留**：`rt_chr` 改查 `__aot_char_table[byte]`，`rt_str_slice` 单字节路径同样返回共享对象（refs 巨大），字节扫描器（tokenizer）不再为 `$s[$i]` 分配；③ **`pack` 降级**：`pack('v'|'V'|'P'|'C'|'c', $x)` 直接降级到 `rt_pack_u16/u32/u64`/`rt_chr`，省掉变参调用与临时 args 数组；④ **nowdoc/heredoc 去缩进**：`ParserAbstract::aotStripIndentation()` 由逐字节 `.=`（Stdlib 147KB 内嵌 nowdoc 上 O(n²) 临时分配约 330MB）改为 `strpos` 按行 `substr` 切片；⑤ **小数组单次分配**：`rt_array_new` 初始容量 8→4，并把 64 字节数组头与 entries 缓冲合并为一次 `rt_alloc`（entries 内联在头部后 +64；扩容时 `rt_array_set_append`/`rt_array_append_arr` 检测内联指针，改为新分配+拷贝，其余仍走 `HeapReAlloc`），每次解析/编译少一半小数组堆分配；⑥ **PE user-data 对齐**：`PE::layout()` 把 user-data 起点按 16 字节对齐（不足补 NUL），使静态对象低 4 位为 0，与 tagged 指针的 `& 0xF` 堆指针判定兼容；⑦ **数组元素覆盖释放**：`rt_array_set`/`rt_array_set_raw` 的 found 路径对旧值调用 `rt_release`，修复覆盖导致的引用计数泄漏（此前旧数组 refs 只增不减，之后每次修改都整数组 COW 拷贝；修复后 Php7/Php8 解析期 COW 拷贝由约 58MB 降至不足 1MB、单文件解析分配约 75/77MB → 17/18MB）。临时直方图/相位探针已清理。重建三阶段固定点：`_stage1_v33.exe` == `_stage2_v33.exe` == `_stage3_v33.exe`（10,892,800 字节，MD5 `0083ca61bef52fd87ac86c702bd7c3d4`），stage2 自编译实测 7.15s、工作集峰值 1372MB；`php tests/selftest.php` **205 passed, 0 failed**；COW 语义探针（数组赋值/元素改写/追加后源数组不变）在宿主与 stage2 编译产物上输出一致且逐字节相同。**剩余已知问题（如实）**：峰值内存仍约 1.37GB，其中解析期 AST/Token 常驻与数百万小数组是主要部分（分配不回收，堆未释放）；自编译约 7.2 秒，解析阶段（~2.5s）与类方法发射仍是主要耗时。 **v34 继续压内存（峰值工作集 1.37GB → 1.04GB）**：定位到标准库 `strpos($haystack, $needle, $offset)` 在 `$offset > 0` 时用 `substr($haystack, $offset)` 拷贝剩余字符串再调用 `__aot_str_pos`——`substr_count`/`strrpos`/`stripos` 等带递增偏移的循环在 147KB 的 nowdoc token 上造成约 166MB 的 O(n²) 分配（2 千余次 >16KB 分配）。新增运行时 `rt_str_pos_from(haystack, needle, offset)`（`__aot_str_pos_off` intrinsic，第三参走 R8）复用 `rt_str_pos` 的扫描主体，直接从偏移处扫描原串并返回绝对偏移，`Stdlib::strpos` 改为直接调用；解析期 Stdlib tokenize 分配从约 166MB 降到不足 1MB。此时累计 `__aot_mem` 约 416MB（解析 P2 约 191MB、收集 P2→P8 约 70MB、发射 P8→P12 约 155MB），COW 合计仅 2.9MB/2.7 万次。重建三阶段固定点：`_stage1_v34.exe` == `_stage2_v34.exe` == `_stage3_v34.exe`（10,875,904 字节，MD5 `ebd4adee90217987f1027e1fb48b8475`），stage2 自编译实测 7.45s、峰值工作集 1040MB；`php tests/selftest.php` **205 passed, 0 failed**。**剩余如实说明**：峰值约 1.04GB 中约 416MB 为 `rt_alloc` 累计请求字节，其余主要是 `HeapReAlloc`（字符串 `.=`/数组 entries 扩容）占用的堆工作集与 Windows 堆块开销；分配仍不回收。 **v35 内存/速度继续优化（峰值 1.04GB → 0.83GB、7.5 秒 → 6.5 秒）**：① **bump 分配器**：新增 `Runtime::emitAllocBump()`（`rt_alloc_bump`，与 `rt_alloc` 相同 ABI），为不会被 `HeapReAlloc` 的固定块（数组头+内联 entries、对象、闭包、引用盒、try 处理节点）从 256KiB 分块中顺序切分，>=16KiB 的大块走独立 `HeapAlloc` 避免浪费块尾；小块每次分配省掉一次 `GetProcessHeap`+`HeapAlloc` 调用及 Windows 堆块头/对齐开销（仅字符串、可扩容的独立 entries 缓冲仍走 `rt_alloc` 堆）。② **数组字面量精确容量**：`rt_array_new` 不再向上取整 2 的幂/最小 4，改为按字面量实际元素数精确分配（0 元素用 1 槽）：128B 的小数组缩到 80/96/112B，减少内联块与堆占用；增长路径仍按容量翻倍迁移。③ **字节读取原语**：新增 `rt_byte(string, index)`（intrinsic `__aot_byte`）直接取字符串字节并返回 tagged 整数，替代 tokenizer 中 76 处 `ord($code[$i])`（原本每次经 `rt_dim_get` 单字节驻留 + `ord()` 两次调用）及 3 处字符比较。④ **`rt_array_unset` 尾元素快路径**：删除最后一个条目（`array_pop` 模式）时直接递减 count，不再线性扫描+整表左移；同时 `rt_array_get/set/unset` 扫描循环内联 `cmp` 键快路径，整型键不匹配或同指针键命中时跳过 `rt_key_eq` 调用。⑤ **`rt_share`/`rt_release` 整型快路径**：把低位奇数（tagged int）检查提前到最前，整型赋值 3 条指令直接返回。重建三阶段固定点：`_stage1_v35.exe` == `_stage2_v35.exe` == `_stage3_v35.exe`（10,900,992 字节，MD5 `93eb3bb6d8dfa04bb259aeec778331d3`），stage2 自编译实测 6.47s、峰值工作集 832MB；`php tests/selftest.php` **205 passed, 0 failed**。**如实说明**：本轮输出语义不变（固定点验证 + selftest + 数组/字符串边界探针与宿主一致），但运行时体积因新增辅助函数略增（+25KB）；bump 分配块不参与释放（与本项目此前"只分配不释放"模型一致）。 **v36 微优化**：`rt_key_eq` 对 >=8 字节的字符串键先用一次 8 字节 qword 比较做快速否决（同一长度、内容不同的键大多在首 8 字节内即判定不相等）；`compileExpr` 把高频节点类型（`FuncCall`/`MethodCall`/`ArrayDimFetch`/`PropertyFetch`/`StaticPropertyFetch`/`StaticCall`/`ClassConstFetch`/`New_`/`Array_` 及通用 `BinaryOp`）的 `instanceof` 分派前移，减少每次表达式编译的平均类型判断次数。重建三阶段固定点：`_stage1_v36.exe` == `_stage2_v36.exe` == `_stage3_v36.exe`（10,902,016 字节，MD5 `197c7ab78f3c09436457bfc090cad335`），stage2 自编译实测 6.55s、峰值工作集 813MB；`php tests/selftest.php` **205 passed, 0 failed**。 **Linux/ELF 支持（实验性，开始）**：新增 `Backend/ELF.php`（纯 PHP 写静态 ET_EXEC 的 ELF64 镜像，单 RWX PT_LOAD、无 libc/无动态链接）；`Compiler` 增加 `target`（默认 `pe`）、`Runtime::imports($target)`/`emit(...,$target)`，并把运行时对 `ExitProcess`/`GetProcessHeap+HeapAlloc/HeapReAlloc`/`memcpy` 的调用收敛为内部 `rt_os_exit`/`rt_os_alloc`/`rt_os_realloc`/`rt_os_memcpy` 叶子（PE 仍走 kernel32/msvcrt，ELF 走原始 `syscall`）。ELF 侧已实现：`exit_group` 退出、`mmap` 分块分配器（`rt_os_alloc`/`rt_os_realloc`=alloc+copy）、字节 `memcpy`、基于 `write` 的 `rt_print`（字符串/十进制整数/bool/null/字面量），`_start` 做 RSP 对齐归一化。**已实现**（Linux）：文件 I/O（`openat/read/write/lseek/close` 实现 `file_get/put/exists/size`）、`argv()`（`_start` 保存 argc/argv 到全局，`rt_cmdline` 用空格拼接重建命令行字符串）、`getcwd()`（`syscall 79`）。**已实现**：`realpath()`（`rt_realpath` 的 ELF 版：先 `getcwd` 绝对化，再文本折叠 `.`/`..`/重复 `/`；不校验存在、不解析 symlink，与 PE 侧 `GetFullPathNameA` 语义对齐）。Linux 分支代码会被嵌入 Windows 自举产物（编译器源码含全部 target 分支），使 Windows 自举二进制体积约 +37KB，但不改变 Windows 行为。用法：`php bin/aot compile <file.php> -o out --target linux`；冒烟脚本 `tests/linux_smoke.sh`（需在 WSL 内运行验证，本会话受沙箱限制未能直接执行 Linux 二进制）。Windows 回归：三阶段固定点 `_stage1_v37.exe`==`_stage2_v37.exe`==`_stage3_v37.exe`（10,960,896 字节，MD5 `8a874d1ddca705adf4efac58fa498dd0`），`php tests/selftest.php` **205 passed, 0 failed**。 **v40 补齐 Linux 自托管闭环（尚未在 Linux 实跑）**：① `rt_realpath` 的 ELF 版实现（`emitRealpathLinux`：绝对化 + `.`/`..`/`//` 文本折叠，算法经宿主侧参考实现验证）；② `tests/selftest.php` 增加 `--target=linux`（`compileSource`/`runExe` target 感知）；③ `tests/_stage1_full.php` 的 255 个 require 由绝对 `E:/study/aot/...` 改为相对 `../...`（平台无关，宿主与 Linux 自托管解析一致），内嵌主程序加 `--target=linux` 解析 + ELF 发射分支；④ `tests/_build_stage1.php` 增加 `--target=linux` 快速构建（沿用反射单遍 patch，避免 host PHP `patchI32` 的 O(n²)）；新增 `tests/linux_full.sh`（Linux 侧自托管固定点）与扩展 `tests/linux_smoke.sh`（计算/文件 I/O/argv/getcwd/realpath）。Windows 回归：三阶段固定点 `_stage1_v40.exe`==`_stage2_v40.exe`==`_stage3_v40.exe`（11,042,816 字节，MD5 `0cd4d5f500b59f027319d0273f646417`），自编译 6.55s、峰值 858MB，`php tests/selftest.php` **205 passed, 0 failed**。Linux 侧：`_stage1_linux`（ELF）可由宿主快速构建（11,047,229 字节、34 处 `syscall`），但**沙箱屏蔽 `wsl.exe`，本会话无法执行 Linux 二进制**，真实运行与 Linux 自托管固定点需在 WSL 内 `bash tests/linux_full.sh` 验证。 **v41 宿主快速链接器（bin/aot 编译大文件 5 分钟 → 3 秒）**：宿主 PHP 下 `X64::link()` 逐 fixup 调 `Buffer::patchI32()`，其 `substr_replace` 每次整体拷贝代码缓冲，编译自身源码 O(n²)（约 5 分钟）。先尝试直接改 `X64::link()` 为单遍拼接，宿主侧提速 100×，但原生侧丢失原地 `rt_patch_i32`、自编译 6.55s 退化到 7.75s（+18%）而回退。改为新增**宿主专用** `Backend/HostLink.php`（`HostLink::linkFast()`：用 Reflection 取 fixup 列表，利用 fixup 天然按 offset 递增做单遍拼接，O(n)；该文件不被 `_stage1_full.php` 引用、绝不编译进原生二进制），`bin/aot` 改用 `HostLink::linkFast()` 替代 `$asm->link()`。原生 `X64::link()` 保持不变（仍走原地 `rt_patch_i32`），因此**无原生回归**。实测 `bin/aot compile tests/_stage1_full.php --target linux` 2.9s（原 ~300s），且产物与 `_build_stage1.php` 输出逐字节一致（PE/ELF 均 MD5 相同）。
   
   目前编译器已能解析并编译命名空间声明、`use` 导入、属性钩子、`readonly`、常用魔术方法、基本后期静态绑定、类型转换、顶层 `const`、`static` 局部变量、生成器 `yield`/`yield from` 等自身常用语法。仍缺完整正则语法（见第 19 条）、完整可见性检查与完整写时复制语义（目前仅覆盖若干 `foreach` 按引用嵌套解构场景）。详见下文「自托管、测试与编译性能」。
8. **内存管理**：值使用引用计数与周期回收（`gc_collect_cycles()`，基于 trial-deletion，支持对象/数组/闭包/引用盒及挂起生成器栈帧）；最后所有者释放会执行 `__destruct()` 并递归释放属性/元素/捕获/引用盒负载。堆字符串、数组外部条目缓冲、容器头（对象/数组/闭包/引用盒）、GC 注册表节点、异常处理器节点与生成器私有 256 KiB 栈通过 `rt_free`/`rt_free_bump` 实际回收；bump 分配器采用统一 32 字节块头与 12 个尺寸类空闲链表复用，PE/ELF 侧均为分块管理，空 chunk 保留一个缓存后其余归还 OS（ELF 的 rt_os_alloc 共享 1 MiB chunk 暂不单独归还）。循环引用在模块退出时清扫，也可在执行期显式调用 `gc_collect_cycles()`。详见下文「内存管理与运行时保证」。
9. **内置标准库**：标准库函数（见上表）以本项目支持的语言子集编写（`src/Compiler/Stdlib.php`），随用户程序一起编译为机器码；用户自定义同名函数优先，命名参数同样适用。**浮点支持**：已完整支持 IEEE 754 双精度值、字面量、算术/比较/逻辑/位运算（按 PHP 规则转整数）、`(float)`/`(string)` 转换、`var_dump`/`var_export`/`print_r`/`json_encode`/`serialize`/`number_format`/`sprintf`（`%f %F %e %E %g %G`）格式化、数学函数 `floor/ceil/round/sqrt/fmod/abs/min/max/pow`、`is_float/is_double/is_nan/is_finite/is_infinite/floatval/doubleval` 及内置常量 `NAN`/`INF`/`M_PI`/`PHP_FLOAT_*` 等。部分函数仍为简化实现：`sprintf` 家族支持位置参数与顺序参数混合、宽度/对齐/填充/精度，精度不作用于整数格式，负数 `%u` 与负数十六/八/二进制按简单带符号形式输出；已内置轻量正则引擎（`preg_*`，支持子集与限制见第 19 条）；文件 I/O 见第 7 条阶段 A，已通过 kernel32 原生支持。`(int)` 转换走内置 `intval()`（已支持数组/对象分支），`(string)` 转换走 `rt_to_string`（对象先调用 `__toString`，`null` 为空串）；标准库函数若不慎使用后端未支持的语法会被跳过并计入编译报告。`define()` 仅支持字面量常量名（动态名跳过）；动态 `defined($name)`/`constant($name)` 仅在编译期已知常量名集合（内置/`const`/`define`/类常量）中线性匹配；`constant('C::class')` 与 PHP 7.4 一致返回 `false`（`C::class` 仅作静态语法解析）；`sort` 族/`usort`/`array_shift`/`array_unshift` 等原地修改函数依赖数组按引用共享；`gettype()`/`intdiv()` 已提供；`array_is_list()` 为 PHP 8.1+ 函数，本项目已内置实现可用（宿主机 PHP 7.4 对比测试时需注意）。标准库简化说明：`pow()` 支持整数与浮点指数（负指数/分数指数返回浮点，底层通过 x87 `fyl2x` 计算）；`decbin/decoct/dechex` 对负数按 64 位补码输出（与 PHP 7.4 一致），`bindec/octdec/hexdec/base_convert` 忽略非法字符但不模拟溢出为浮点；`sort/array_unique` 的 `SORT_NATURAL`/`SORT_FLAG_CASE`/`SORT_NUMERIC` 标志与 PHP 7.4 常见行为一致，`strnatcmp`/`strnatcasecmp` 已按 PHP 7.4 `strnatcmp_ex` 完整实现（字符串起始前导零跳过、零开头数字段左对齐比较、普通数字段长度优先并记录首位偏置、小数段与连续空白处理）；`array_unique(..., SORT_REGULAR)` 的宽松相等对数值字符串/整数/布尔做了近似（未实现完整 PHP 7.4 隐式数值转换）；`array_map` 多数组与 PHP 7.4 一样按最长数组并以 `null` 补齐；`str_word_count`/`strip_tags`/`wordwrap` 为常用简化实现（例如连续空白/复杂标签/畸形 HTML 有差异）；`count()` 支持 `COUNT_NORMAL` 与 `COUNT_RECURSIVE`（嵌套数组逐层计数，Countable 对象直接调用其 `count()`）。

10. **生成器限制**：生成器以栈式协程实现（每个生成器对象在堆上分配 256 KiB 私有栈），支持挂起/恢复任意嵌套调用；支持 `yield from` 委托数组、`Iterator`/`IteratorAggregate` 与 `Generator`（生成器转发 `send()`/`throw()` 并透传返回值，委托键不影响外层自动键；非法操作数、已结束或正在运行的生成器抛 `Error`）。支持 `function &` 声明的按引用生成器（`yield $var` / 数组元素 / 属性 / 静态属性按引用暴露，`foreach ($gen as &$v)` 可写回原存储；按引用生成器内 `yield from` 按 PHP 7.4 在编译期拒绝；非按引用生成器或普通 `Iterator` 按引用迭代分别抛 `Exception`/`Error`）。仍不支持：生成器对象序列化/克隆、`getIterator()` 返回非 `Iterator` 可迭代物（如直接返回数组）；`yield from` 委托给生成器时若外层与内层存在循环引用（互相委托）只检测直接运行中的生成器，复杂交叉驱动行为未定义。每个生成器对象固定占用约 256 KiB 堆栈，在生成器正常结束、异常失败或关闭后物理归还（见第 8 条）。

11. **可变参数与展开的细节**：`...$rest` 与 `f(...$arr)` 完整支持（调用点通过运行时 `rt_apply_fn`/`rt_apply_meth` 动态装配寄存器与栈参数，并用 `UNDEF_` 哨兵标明参数末尾）；`[...$arr]` 展开时整数键按顺序重排、字符串键保留；函数调用展开中的字符串键按位置参数顺序传入（未实现 PHP 的字符串键命名参数展开）；可变参数函数暂不接收命名参数（命名实参不会收集进 `...$rest` 数组）。

12. **引用/内省/新增标准库的简化说明**：引用采用堆上共享 box（type=6）模型，支持 `$b = &$a`、按引用参数（含默认值与跨方法/静态/构造器）与 `use (&$x)` 按引用捕获；引用赋值 `=&` 支持变量、数组元素（含嵌套与 `$arr[]` 追加桶）、实例/静态属性（含动态属性名与未知接收类）以及按引用返回/普通调用结果之间的任意组合，属性槽按需惰性提升为 `TYPE_REF` 盒并共享（属性绑定数组桶时复用桶自身的盒；普通按值调用结果包入新盒），`unset()` 属性只解除该属性槽的绑定而保留其它别名；按引用实参支持变量与数组元素/属性左值（属性/数组元素左值用临时盒在调用后写回，非左值表达式用 `rt_box_arg` 新装箱按值隔离，不产生 PHP 7.4 的 Notice/Fatal）；引用只影响变量语义，数组内部元素仍按“共享可变数组”模型。符号内省中 `get_class()` 无参返回当前类名（类上下文外返回空串而非 PHP 的 Warning/false），`get_parent_class()` 无父类返回 `false`；`method_exists`/`property_exists`/`is_a`/`is_subclass_of` 对接收者表达式依赖编译期类型推断（推断不出时可能返回 `false`），目标类名须为字符串字面量；`call_user_func`/`call_user_func_array` 仅支持下移为已知函数名/字符串 `[类或对象, 方法]`/闭包或第一类可调用，动态拼接函数名/动态数组调用仍不支持。`substr_compare` 按 PHP 7.4 数值返回（长度给定时截断到剩余长度、不产出宿主 Warning）；`strrchr/stristr/strchr` 与 `array_splice`、`natsort/natcasesort/uasort/uksort` 为常用简化实现（排序用冒泡、`array_splice` 重建目标数组）；`var_dump` 对象仅输出类名与 0 属性占位、数组/字符串/整数/布尔/null 格式对齐 PHP 7.4；`var_export` 数组/标量格式对齐 PHP 7.4，对象仅输出 `Class::__set_state(array(\n))` 占位；`var_dump`/`var_export` 不输出引用标记 `&`。
13. **动态名的降级边界**：动态函数/方法/静态/类名与动态属性仅在名字能被静态求值（字面量、变量、拼接、常量数组元素）或编译期常量传播命中时解析为直接调用；控制流合并点会清除常量事实以保证正确性。运行时才知道名字且无法推断时降级：动态方法/静态调用返回 `NULL` 并计入 unsupported 提示，动态函数调用经运行时 `rt_type_of` 检查——仅真正的闭包对象走闭包 ABI，其它可调用值（如运行时字符串函数名）安全返回 `NULL`（不再因把字符串当函数指针而崩溃）。

14. **第五批工具函数与内省简化说明**：`json_encode` 支持默认转义（含 `\/` 与 `\uXXXX`/代理对）、`JSON_UNESCAPED_SLASHES`/`JSON_UNESCAPED_UNICODE`/`JSON_FORCE_OBJECT`/`JSON_PRETTY_PRINT`，其余标志（如 `JSON_HEX_*`/`JSON_NUMERIC_CHECK`/`JSON_THROW_ON_ERROR`）忽略；对象序列化包含全部已声明属性（不区分 public/protected/private，闭包为 `{}`），属性枚举按 PHP 的“子类自有属性先于继承属性”顺序。`json_encode` 对浮点按 PHP 7.4 输出（含小数/科学计数 `e` 格式，遇 `NAN`/`INF` 等非有限值返回 `false`）；`json_decode` 对对象返回关联数组（忽略 `$associative=false` 与 `JSON_OBJECT_AS_ARRAY` 区分，无 `stdClass` 动态属性），数值支持整数与浮点（含小数/指数），超大整数按浮点解析；非法 UTF-8 用 `\ufffd` 替代，不实现 `json_last_error()`/深度限制；`json_decode` 的字符串转义支持 `\" \\ \/ \b \f \n \r \t \uXXXX` 与代理对并输出 UTF-8。`base64_decode` 对非严格模式忽略非法字符、严格模式遇非字母表字符返回 `false`，填充 `=` 仅作忽略/简化校验。`html_entity_decode` 使用与 `htmlentities` 相同的 HTML 4.01 命名实体表解码（默认 `ENT_QUOTES`/`ENT_SUBSTITUTE`/`ENT_HTML401`，`&quot;`/数字单双引号按 `ENT_NOQUOTES/ENT_COMPAT/ENT_QUOTES` 处理，`&apos;` 需 `ENT_QUOTES` 且带 XHTML/HTML5 标志），另有十进制/十六进制数字实体；HTML5 独有命名实体未收录。`str_getcsv` 仅解析单行、基础引号/双引号转义/转义字符；`levenshtein` 为按字节的通用动态规划（无 PHP 255 字节限制校验）；`preg_quote` 转义 ASCII 正则元字符与传入分隔符。`get_object_vars` 返回全部已声明属性（不做可见性过滤），非对象返回 `null`（不产出宿主 Warning），闭包返回 `[]`；`Error` 与 `Exception` 并列实现注入的 `Throwable` 接口（`Error instanceof Exception` 为 `false`，与 PHP 一致），内置异常的 `getFile()`/`getLine()` 在编译期可知的 `new`/`throw` 位置记录（运行时内部抛出的错误可能为空/0），`getTrace()` 恒为空数组、`getTraceAsString()` 固定返回 `#0 {main}`；`Closure` 非真实类声明，仅特判 `instanceof Closure`、`class_exists('Closure')` 与 `get_class($closure) === 'Closure'`，`is_object(closure)` 为 `true`。`crc32` 用逐位 CRC-32（poly `0xEDB88320`）计算，对齐 PHP 64 位无符号返回值；`serialize`/`unserialize` 支持 null/bool/int/float（`d:`）/string/数组与公开属性的对象，格式对齐 PHP 7.4；`unserialize` 的对象通过运行时类名构造（不调用 `__construct`，按列设置公开属性后调用 `__wakeup`），受保护/私有属性的可见性修饰符序列化尚未覆盖；`unserialize` 对长度、定界符、字符串引号与数组/对象元素个数做严格校验，遇到未知/畸形类型返回 `false`（与 PHP 一致，不产生 Warning）。`method_exists()` 在接收者静态类型未知且方法名为字面量时通过运行时 vtable 槽位判定（支持继承/私有/大小写不敏感，且仅存在 `__call` 时仍返回 `false`）；动态方法名变量仍返回 `false`。整数转字符串已修正大整数（8 位及以上）数字缓冲区与局部槽重叠的缺陷，`echo`/拼接/序列化均正确。
15. **宽松相等与 `ctype` 说明**：`==`/`!=` 已按 PHP 7.4 规则改用与关系比较相同的比较表（等价于 `($a <=> $b) == 0`），因此 `1 == "1"`、`0 == "abc"`、`null == ""`、`null == false`、`true == "abc"` 等隐式转换均与 PHP 一致；但两个不同数组/对象之间仍按指针身份比较（不像 PHP 递归比较元素/属性，即 `[1] == [1]` 为 `false`），含浮点样式的字符串（如 `"0.0"`、`"1.5e2"`）按数值解析参与比较，与 PHP 7.4 一致；`ctype_*` 系列按 C locale 单字节分类（非字节参数、空串返回 `false`，整数参数仅在 0~255 时按 ASCII 解释），`ctype_blank` 为 PHP 8.1+ 函数、宿主 PHP 7.4 不含，按 PHP 8.1 语义实现。`bin2hex`/`hex2bin` 按字节与小写十六进制互转，`hex2bin` 对奇数长度或非十六进制输入返回 `false`（不产出宿主 Warning）。`addcslashes` 支持 `X..Y` 递增范围与 `\a \b \t \n \v \f \r` 简写、其余不可打印字节用三位八进制转义（不模拟 PHP 对逆序范围的 Warning，逆序按字面字符处理）；`stripcslashes` 支持 `\a \b \v \f \e`、`\NNN`（1~3 位八进制）、`\xHH`（1~2 位十六进制）、`\\ \$ \" \'` 与未知转义去反斜杠（不处理 `\uHHHH` 与 UTF-8 多字节）。`soundex` 按 ASCII 单字节实现经典编码（首字母编码参与重复合并、`h`/`w` 与元音作分隔符并打断连续编码、非字母跳过、空串返回 `false`、无字母但非空返回 `0000`），非 ASCII 字节按 PHP 7.4 一致处理为不可编码；`checkdate` 参数按整数处理（月 1~12、日按闰年当月天数、年 1~32767），不做 PHP 对非整数参数的隐式转换。
16. **原生文件 I/O 说明**：`file_get_contents`/`file_put_contents`/`file_exists`/`is_file`/`filesize` 与 `argv()` 由运行时手写机器码 helper 经 kernel32（`CreateFileA`/`ReadFile`/`WriteFile`/`GetFileSize`/`GetCommandLineA` 等）直接实现，产物为可独立读写文件的原生程序（full bootstrap 阶段 A 的核心闭环）。`file_get_contents` 读失败返回 `false`、`file_put_contents` 返回写入字节数（`CREATE_ALWAYS` 覆盖、独占写；`FILE_APPEND` 通过读入旧内容后整体重写实现，非原子追加）、`filesize` 为 DWORD（>4GB 截断），不支持 PHP 流上下文/远程协议/fopen 系列流式 API；`file()` 按行读取并支持 `FILE_IGNORE_NEW_LINES`/`FILE_SKIP_EMPTY_LINES`；另提供 `unlink`/`rename`/`mkdir`（可选递归）/`rmdir`/`is_dir`/`copy`/`touch`/`pathinfo`/`readfile`：其中 `unlink`/`rename`/`mkdir`/`rmdir`/`is_dir` 由原生 helper 经 Windows `DeleteFileA`/`MoveFileExA`/`CreateDirectoryA`/`RemoveDirectoryA`/`GetFileAttributesA` 与 Linux `unlink`/`rename`/`mkdir`/`rmdir`/`newfstatat` 系统调用实现，`copy`/`touch` 基于整文件读写，`is_readable`/`is_writable` 以存在性近似；流式 `fopen` 系列、`scandir`/`glob` 与 `DateTime` 等已补齐，子集与降级见第 21 条；`argv()` 按空白与双引号切分命令行（不处理 Windows 反斜杠转义与 `\"`），argv[0] 为 exe 路径。早期版本存在"文件函数结果在复杂表达式内部直接调用会崩溃"的问题，根因是编译器用 `push` 跨越 RHS 编译导致 RSP 错位（非文件 helper 独有），已在阶段 B 通过 temp slot 修复，`stack_align` 用例回归保护。

17. **高频兼容函数与正则降级说明**：为编译编译器自身源码，标准库补充了一批兼容函数，其中多处为**有意降级**，行为与 PHP 有差异：`assert($v)` 恒返回 `true`（不求值失败路径， php-parser 的内建断言均为真）；`class_alias`/`defineCompatibilityTokens` 恒返回 `true`（不真正建别名）；`ini_set` 恒返回 `false`、`ini_get` 返回空串；`set_error_handler`/`restore_error_handler` 为空操作；`json_last_error()` 恒为 0、`json_last_error_msg()` 恒为 `'No error'`；`is_finite`/`is_nan`/`is_infinite` 按浮点语义判断（整数与字符串参数按 PHP 规则转换）；`mt_rand`/`rand`/`mt_srand` 已是完整 MT19937 实现（见第 19 条）；`token_name` 返回空串；`getcwd` 经 `GetCurrentDirectoryA` 返回真实工作目录、`realpath` 经 `GetFullPathNameA` **仅做路径规范化、不校验文件是否存在**。`pack` 支持 `q/Q/P/p`(8 字节小端)、`J`(8 字节大端)、`v/s/S`(2 字节小端)、`n`(2 字节大端)、`V/l/L`(4 字节小端)、`N`(4 字节大端)、`C/c`(1 字节)、`d`(机器序 double)、`e/E`(小端/大端 double)、`g/G/f`(小端/大端/机器序 float) 与 `a/A/Z` 填充/截断串（按 PHP 规则非递归，嵌套数组元素转为 `"Array"`）、`x/X/@` 空字节/回退/绝对定位、`h/H` 十六进制半字节打包及重复计数与 `*`，字节输出与 PHP 一致（含 subnormal/Inf/NaN 与 `q/Q` 64 位高低半拆分）；不支持数组/`p` 指针等格式；`unpack` 支持上述整数与浮点格式、`a/A/Z`（`Z` 为 NUL 终止串，值截到首个 NUL 但消耗完整字段宽度）与 `h/H` 十六进制格式、命名/重复/`*` 与 `$offset`（无名重复段的键按 PHP 7.4 规则从 1 重新编号）。`end`/`current`/`next`/`key`/`reset`/`prev` 已改为**真实数组内部指针**：数组头新增 cursor 字段，配合 `rt_array_cur/next/prev/reset/end/key` 原生 helper，顺序遍历与多次 `next()` 行为对齐 PHP（此前无状态近似会让 php-parser 的 `CommentAnnotatingVisitor` 死循环并耗尽内存）。正则引擎：标准库内置一个用受支持 PHP 子集编写的轻量回溯引擎（`preg_match`/`preg_match_all`/`preg_replace`/`preg_replace_callback`/`preg_split`/`preg_grep`），编译器仍保留两个字面量模式的编译期快速路径（`__aot_sanitize_ident`/`__aot_is_abs_path`），其余调用走通用引擎（支持子集与限制见第 19 条）。**`token_get_all` 已由标准库中的原生 tokenizer 子集实现**（见阶段 C 续），产出 PHP 8 格式 token，与 `Token::tokenize()` 一致；此前它返回 `NULL`。
18. **运行时扩展**：HTTP/HTTPS 已支持 TLS 1.2/1.3、IPv4/IPv6、HTTP/2（TLS ALPN `h2`、明文 h2c 先验知识与 HTTP/1.1 `Upgrade: h2c`，HPACK 编解码、多路复用、服务端推送 `PUSH_PROMISE` 与 CONNECT 隧道）与 HTTP/3（QUIC v1 + TLS 1.3 + QPACK，客户端与原生 `Http3Server` 服务端）；`curl_multi*` 在 HTTP/2 同源请求下复用单连接并发执行（`curl_multi_exec` 仍为同步阻塞调用，HTTP/1.1 下按顺序执行，`curl_multi_select` 恒返回 0）；WebSocket 无压缩扩展；内置 SQLite PDO 引擎不支持 JOIN/聚合/索引/约束且不与 SQLite C 库文件互通；PDO（SQLite/MySQL）支持 `FETCH_CLASS`/`FETCH_INTO`/`FETCH_CLASSTYPE`/`FETCH_FUNC` 对象水合与回调行映射；PDO MySQL 支持 TCP/Unix socket、MySQL wire protocol、预处理模拟与真实预处理、多结果集（`CLIENT_MULTI_STATEMENTS`/`CLIENT_MULTI_RESULTS` + `PDOStatement::nextRowset()`/`closeCursor()`）、`caching_sha2_password` 完整认证（通过 MySQL RSA 公钥交换）与 TLS（SSLRequest + TLS 1.2/1.3 + `PDO::MYSQL_ATTR_SSL_*`，含 `MYSQL_ATTR_SSL_CAPATH` 目录 CA 打包）；Redis 使用 RESP2/TCP；异步为单线程协作式（无抢占）；线程全局令牌保证同一时刻只有一个编译代码线程执行。
19. **时间日期、哈希、随机数与正则引擎说明**：
    - 时间：`time()`/`microtime()` 由原生机器码 helper 实现（Windows `GetSystemTimeAsFileTime`、Linux `clock_gettime`/`SYS_time`），`microtime()` 为毫秒精度；`date`/`gmdate`/`mktime`/`gmmktime`/`strtotime` 支持常用格式字符（`d D j l N S w z W o m M n t L Y y a A g G h H i s u v e T O P Z U I B c r` 等，含 `B` 斯沃琪互联网时间）；`strtotime` 支持 `now/today/tomorrow/yesterday/noon/midnight`、`±N day/week/hour/minute/month/year`、`@timestamp`、`YYYY-MM-DD`/`YYYY/MM/DD`/`MM/DD/YYYY`/`DD-Mon-YYYY`/`YYYYMMDD` 及可选 `HH:MM[:SS]`，并支持 `UTC`/`GMT`/`Z` 与 `±HH:MM`/`±HHMM`/`±HH` 时区后缀（独立 token 或紧贴 ISO 时间，且 ISO `T` 分隔符仅在数字之间归一化，不会破坏 `UTC`/`GMT` 字面量），不支持自然语言长句、命名时区、`next Monday` 等 PHP 完整语法。
    - 时区：默认 UTC；`date_default_timezone_set` 接受约 35 个常见时区名（`UTC`、`Asia/Shanghai`、`Asia/Tokyo`、`Europe/London`、`America/New_York` 等，见 `Stdlib.php` 的 `_aot_tz_known` 表）并记录时区名；该表为固定偏移，不处理夏令时（DST）与历史时区规则；`date_default_timezone_set('+08:00')` 等偏移串按 PHP 7.4 行为返回 `false`。
    - 哈希：支持 `md5`/`sha1`/`sha256`、`md5_file`/`sha1_file`/`hash_file`、`hash`（仅 `md5`/`sha1`/`sha256`/`crc32`，其它算法返回 `false`）、`hash_hmac`（同算法集合，块长 64）与 `hash_equals`；`hash('crc32', ...)` 对齐 PHP `hash` 扩展的 CRC32 变体（与 `crc32()`/`hash('crc32b')` 的输出不同）；字符串与二进制数据均按字节处理；新增流式 `hash_init/hash_update/hash_final/hash_copy`（累积数据到句柄表，`HASH_HMAC` 支持密钥，`hash_final` 后上下文失效返回 `null`）、`hash_pbkdf2`（长度语义对齐 PHP 7.4：非二进制时返回前 `length` 个十六进制字符）、`hash_hkdf`（返回原始字节）、`hash_algos`（仅返回 `md5/sha1/sha256/crc32` 4 种受支持算法）；`quoted_printable_decode` 解码 `=XX` 与软换行。
    - 随机：`mt_srand`/`mt_rand`/`rand` 实现标准 MT19937，`mt_srand` 后输出序列与 PHP 7.4 对齐，`mt_rand($min,$max)` 使用 32 位原始输出对区间取模（与 PHP 7.4 实测一致）；提供 `shuffle`/`str_shuffle`/`array_rand`/`uniqid`；`random_int`/`random_bytes` 复用同一 PRNG，**不是密码学安全随机源**。
    - 正则：支持字面量、`.`、字符类 `[...]`（范围、`^` 取反、`\d \D \w \W \s \S`）、转义（`\n \r \t \f \v \e \xHH`、八进制、元字符）、锚点 `^ $ \A \z \Z \b \B`、捕获/非捕获/命名分组（命名分组仅按编号捕获，不写入命名键）、内联 `(?i:...)`、分支 `|`、贪婪/懒惰量词 `* + ? {m} {m,} {m,n}`（含 `?` 懒惰后缀）、反向引用 `\1..\9`、标志 `i m s x U`（`u A D S X J` 接受但按字节处理）；`preg_match` 支持 `PREG_OFFSET_CAPTURE`/`PREG_UNMATCHED_AS_NULL`，`preg_match_all` 额外支持 `PREG_SET_ORDER`/`PREG_PATTERN_ORDER`，`preg_replace` 支持模式/替换/主题数组、`$n`/`\n`/`${n}` 替换、`limit`/`count`，`preg_replace_callback` 支持闭包或函数名字符串回调与 `flags`，`preg_split` 支持 `PREG_SPLIT_NO_EMPTY`/`DELIM_CAPTURE`/`OFFSET_CAPTURE`（零宽分隔符按简化规则推进），`preg_grep` 支持 `PREG_GREP_INVERT`。**不支持**：前后瞻 `(?=)`/`(?<=)`、条件组、递归、`\p{}` Unicode 属性、占有量词语义（后缀 `+` 按贪婪处理）、`/u` Unicode 字符语义；无效或不支持的模式返回 `false`；无回溯步数/递归深度限制，灾难性回溯模式可能耗时或耗尽栈。字符串函数名回调与 `is_callable`：闭包恒为 `true`，字符串按已编译动态可调用函数表（含 `strlen`/`count` 内建）大小写不敏感匹配；`[类/对象, 方法]` 数组形式在字面量数组（类名字符串、`new C`、已推断类变量）下编译期解析并检查 public 可见性与 `__call`/`__callStatic`，运行时动态数组仍返回 `false`（`syntax_only=true` 对变量做运行时 string/object 类型检查）。
20. **数学、URL/过滤与文件管理补充说明**：
    - 数学：`exp`/`log` 用区间归约加泰勒级数，`sin`/`cos`/`tan` 用 `π/2` 二段高精度归约，`asin`/`acos`/`atan2` 由 `atan` 推导，`sinh`/`cosh`/`tanh`/`hypot`/`log1p`/`log10`/`deg2rad`/`rad2deg` 为浮点算法组合；常见输入与宿主 PHP 7.4 输出到 14 位有效数字一致，极端边界值的舍入可能略有差异；`expm1` 按宿主行为实现为 `exp(x)-1`；`log2` 为额外提供（宿主 PHP 7.4 Windows 无此函数）；`fdiv` 使用浮点除法（`/0` 得 `INF`，`0/0` 得 `NAN`）；`lcg_value` 以 MT 随机数近似。`round()` 支持正/负 `$precision` 与 `PHP_ROUND_HALF_UP`/`HALF_DOWN`/`HALF_EVEN`/`HALF_ODD` 四种 mode（含 `-0.0` 符号与半值舍入，输出与 PHP 7.4 对齐；非法 mode 回退为 `HALF_UP`）。
    - URL/查询：`parse_url` 支持 scheme/user/pass/host/port（IPv6 保留方括号）/path/query/fragment 与 `PHP_URL_*` 组件查询；`parse_str` 按 `&` 分隔（不含 `arg_separator.input` 配置）、顶层名中的点/空格转下划线、`[]` 追加与嵌套键赋值；`http_build_query` 支持数组/对象（经 `get_object_vars`）、嵌套键、数字前缀、自定义分隔符与 RFC1738/RFC3986 编码；`get_debug_type` 返回 `int/float/string/bool/null/array/类名/Closure`（PHP 8 函数，PHP 7.4 宿主无）。
    - 过滤与通配：`filter_var` 支持 `FILTER_VALIDATE_INT/BOOLEAN/FLOAT/REGEXP/URL/EMAIL/IP/MAC/DOMAIN`（含 `FILTER_FLAG_ALLOW_OCTAL/HEX`、`ALLOW_THOUSAND`、`IPV4/IPV6/NO_PRIV_RANGE`、`NULL_ON_FAILURE`、range options）及常见 `FILTER_SANITIZE_*`；`filter_var` 对数组输入返回 `false`（`filter_var_array` 为透传占位）；不实现 DNS/IDN 校验与 `FILTER_REQUIRE_ARRAY` 递归过滤。`fnmatch` 通过转换成正则实现 `* ? [...] [!...]`、转义、`FNM_NOESCAPE`/`FNM_PATHNAME`/`FNM_CASEFOLD`，未实现 `FNM_PERIOD` 特殊前导点规则；`preg_last_error()` 恒返回 0、`preg_last_error_msg()` 恒返回 `No error`。
    - 类型与转换：`settype(&$var,$type)` 支持 `int/integer/float/double/string/bool/boolean/array/null`；`is_iterable`/`is_countable` 识别数组与 `Traversable`/`Countable` 对象；`strcoll` 等价 `strcmp`（字节序，不做 locale 排序）；`unpack` 支持 `a/A/Z`、`c/C/s/S/v/n/l/L/V/N/q/Q/P/J`、`d/e/E/g/G/f` 浮点、`h/H`、重复计数/`*`/名称与偏移。
    - 文件管理：`unlink`/`rename`/`mkdir`（可递归）/`rmdir`/`is_dir` 由原生 helper 实现（Windows kernel32 / Linux syscall）；`copy`/`touch`/`readfile` 基于整文件读写；`pathinfo` 支持 `PATHINFO_*` 位标志与单个组件查询；`is_readable`/`is_writable` 以存在性近似；流式与目录函数的子集能力和降级细节见第 21 条。
21. **剩余函数补全与降级说明**：原缺口清单中的常见函数已补齐，语义为子集或近似的情况如下：
    - 流式文件：`fopen/fclose/fgets/fgetc/fread/fwrite/fputs/feof/fseek/ftell/rewind/fflush/fgetcsv/fputcsv/fpassthru/fstat/flock/tmpfile` 以整文件内容缓存在标准库句柄表中（写入时同步整文件重写；`fstat` 仅 `size` 有意义，其余字段占位；`flock` 恒 true；不支持流过滤器/上下文/网络流；`fscanf` 按行读取（每次调用先 `fgets` 一行再委托 `sscanf`，不跨行拼接））；`fputcsv` 空字段不加引号、引号双写转义；`fopen('x')` 文件已存在时返回 `false` 但不产生宿主 Warning；模式 `r/r+/w/w+/a/a+/x/x+/c/c+` 支持，二进制标志忽略。
    - 目录：`scandir/glob/sys_get_temp_dir/chdir/tempnam` 使用原生 helper（Windows `FindFirstFileA/GetTempPathA/SetCurrentDirectoryA`，Linux `open/getdents64/chdir`）；`scandir` 含 `.`/`..` 并按 `SORT_*` 排序；`glob` 支持单层目录通配（`* ? [...]`、`GLOB_ONLYDIR/MARK/NOCHECK/NOSORT/NOESCAPE`），不支持 `GLOB_BRACE` 与跨目录 `**`；`tempnam` 使用 PRNG 生成唯一名；`is_readable/is_writable` 以存在性近似。
    - 环境/进程：`getenv($name)` 先查 `putenv` 运行期覆盖表再查原生环境（Windows `GetEnvironmentVariableA`、Linux 保存的 `envp`）；`getenv()` 无参返回 `[]`；`putenv` 只影响本进程内的 `getenv`，不修改 OS 环境；`sleep/usleep/time_nanosleep` 为原生睡眠；`getmypid` 原生 PID；`memory_get_usage`/`memory_get_peak_usage` 返回运行时堆累计字节（两者同值）；`php_sapi_name` 恒 `cli`、`php_uname` 返回简化平台串、`phpversion` 返回 `7.4.3`（扩展名仅常见列表）；`header/header_remove/headers_sent/http_response_code` 为 CLI 无操作近似（`headers_sent` 恒 false、`http_response_code()` 无参返回 false）；`error_reporting` 恒 32767、`trigger_error` 非致命级别静默返回 true、`E_USER_ERROR` 抛 `Error`；`set_exception_handler/restore_exception_handler/register_shutdown_function/spl_autoload_register/unregister/call` 为兼容占位（不执行/不注册回调），`spl_autoload_functions` 返回 `[]`；`gc_enable/gc_disable/gc_enabled` 为占位。
    - 字符串/版本：`htmlentities` 按 HTML401 命名实体表（252 项，含 Latin-1 与常见符号）编码 UTF-8 及常见 flags（`ENT_COMPAT/ENT_QUOTES`、`ENT_HTML5` 的 `&apos;`、`ENT_SUBSTITUTE/ENT_IGNORE`、`double_encode`），`ENT_HTML5` 额外实体未全收录；`quoted_printable_encode` 按 75 列软换行与 `=XX` 大写十六进制；`similar_text` 按 PHP 的最长公共子串递归算法；`metaphone` 覆盖常见英语发音规则（`TH→0`、`GH/PH→F`、`CH/SH→X`、`DGE/GI/GE→J`、`TION/SION→X`、`SC+E/I/Y` 静音、`MB` 尾 B 静音等，`max_phonemes` 截断），罕见词边界可能偏离宿主；`version_compare` 按 token 化与 `unknown<dev<alpha<beta<rc<neutral<pl` 排序并支持比较操作符；`sscanf` 支持 `%d %i %u %x %X %o %f %e %E %g %G %s %c %%`、宽度、`*` 抑制，第三参起按引用可变参数，不支持 `%[...]` 与 `%n`；`idn_to_ascii` 仅接受 ASCII 域名原样返回，非 ASCII 返回 `false`。
    - 日期对象/数组/内省：`DateTime`/`DateTimeImmutable`/`DateInterval`/`DateTimeZone` 按需注入（见第十二批补充）；`get_class_methods/class_implements/class_parents` 基于编译期已知类/接口（动态未知接收者返回空数组），`get_class_methods` 仅列 public 方法且自身类方法优先；`spl_object_id/spl_object_hash` 由对象地址派生；`array_multisort` 支持多数组按列排序与 `SORT_ASC/DESC`、`SORT_REGULAR/NUMERIC/STRING/NATURAL/FLAG_CASE`，按首数组长度对齐、字符串键保留/数字键重排；`compact` 支持字面量/数组字面量变量名，`extract` 仅支持字面量数组的常量字符串键赋值，动态变量名与 `EXTR_*` 标志不支持。
    - 哈希流式/UTF-8/INI/日期分解与兼容：`hash_init/hash_update/hash_final/hash_copy` 句柄表在标准库内保存累积字节（`hash_final` 后失效，重复 `final`/无效句柄返回 `null`）；`hash_algos()` 仅列受支持的 `md5/sha1/sha256/crc32`；`mb_*` 支持 UTF-8/ISO-8859-1/ASCII 三种编码，大小写映射覆盖 ASCII、Latin-1、Latin Extended-A 常用区间、希腊字母（含重音与末尾 sigma）与西里尔字母（`ß→SS`、`Œ/œ`、`ſ`），无完整 Unicode case folding/组合字符处理；`mb_convert_encoding`/`iconv` 支持 UTF-8/ISO-8859-1/ASCII 与 UTF-16BE/UTF-16LE/UTF-16（代理对与 BOM 自动识别，非法字节/孤立代理/结尾残字节用 `?` 替换，非 ASCII 目标用 `?` 替换，支持 `//IGNORE` 等修饰符中的转码部分）互转；`mb_detect_encoding` 只识别 ASCII/UTF-8/ISO-8859-1；`parse_ini_string/parse_ini_file` 支持 `[section]`（重复节重置）、`key[]`/`key[idx]`、双/单引号、`;` 注释、`INI_SCANNER_NORMAL/RAW/TYPED`（typed 布尔/null/整数/无符号小数；整数超出 63 位保留字符串），不解析 PHP 常量引用，非法行忽略；`getdate`/`localtime` 基于当前时区，`strftime/gmstrftime` 使用 C locale 英文名并支持常用格式（`%Y %m %d %H %M %S %j %a %A %b %B %e %I %p %C %D %F %R %T %V %U %W %G %g %c %x %X %z %Z %n %t %%`），`%Z` 取 AOT 时区名（与宿主 libc 时区可能不同）；`hrtime` 基于毫秒单调时钟（纳秒部分为 `1e6` 的倍数）；`preg_replace_callback_array`/`preg_filter` 复用现有正则引擎；`stream_context_*` 返回数组而非资源且文件函数不消费上下文，`headers_list/getallheaders` 返回 `[]`，`setcookie/setrawcookie` 恒 true，`extension_loaded` 仅识别标准库模拟扩展列表；`get_defined_constants` 仍为简化返回（类/接口/trait/函数/包含文件内省已在第十批补齐）。
    - 输出缓冲/文件元数据/网络流/加密与密码（第七批）：`ob_*` 通过 `rt_os_put` 包装层在运行时维护嵌套分块缓冲，输出经 `echo`/`print`/`printf`/`var_dump` 等全部进入当前缓冲；`ob_start` 的 `$callback`/`$chunk_size`/`$flags` 忽略，`ob_get_status` 返回简化字段，脚本结束与 `exit/die` 时自动逐层刷新剩余缓冲。文件元数据：Windows 用 `GetFileAttributes(A/ExA)`/`GetDiskFreeSpaceExA`/`SetFileAttributesA`/`CreateHardLinkA`/`CreateSymbolicLinkA`（`fileperms` 固定 `0100666`/`040777`，`fileowner/filegroup` 返回 `0`，`chown` 返回 `false`，`readlink` 返回 `false`，`chmod` 仅切换只读属性）；Linux 用 `newfstatat`/`chmod`/`umask`/`symlink`/`link`/`readlink`/`statfs`/`access`/`chown` 系统调用；`disk_free_space` 返回可用字节浮点数；`is_readable`/`is_writable` 现走实际访问检查（Windows 只读属性 / Linux `access`）。网络流：`fsockopen`/`pfsockopen` 与 `stream_socket_client` 支持 TCP 及 Unix stream socket（暂不支持 `ssl://`/`udp://`，`$timeout` 被忽略、无持久连接复用），复用 socket 原语创建阻塞句柄，`fread/fgets/fgetc/fwrite/fputs/fpassthru/feof/fclose/fflush` 支持该句柄（`fseek/ftell/rewind` 为近似），`fstat`/`flock` 仍按整文件缓存语义。编码/区域：`iconv_*` 委托 `mb_*`（仅 UTF-8/ISO-8859-1/ASCII，UTF-8 非法输入返回 `false`）；`setlocale` 仅支持 `C`/`POSIX`（返回 `C`，其它返回 `false`），`localeconv` 返回 C locale 固定表，`nl_langinfo(14)` 返回 `UTF-8`，`money_format` 为 `%i`/`%n` 的简化版本。密码：`password_hash` 生成自定义 `$aotpbkdf2$sha256$<iterations>$<salt>$<hash>` 格式（**不是 bcrypt 兼容格式**，不能用于校验宿主 PHP 生成的 `$2y$` 哈希；`cost` 映射为 `iterations = cost * 1000`，盐来自 PRNG `random_bytes`，非密码学安全随机源），`password_verify` 仅校验该格式，`password_get_info`/`password_needs_rehash`/`password_algos` 相应适配。OpenSSL：`openssl_encrypt/decrypt` 实现 `aes-128/192/256-cbc/ecb/ctr/gcm`，GCM 支持 AEAD tag 与 AAD，RSA 非对称与 OAEP 见第二十七批；不依赖系统 OpenSSL；`openssl_random_pseudo_bytes` 复用 PRNG。高亮/空白：`php_strip_whitespace` 基于 `token_get_all` 去除注释并压缩空白为单空格；`highlight_string/highlight_file` 按 PHP 默认颜色（注释 `#FF8000`、变量/数字/标签 `#0000BB`、关键字 `#007700`、字符串 `#DD0000`）生成 `<code><span>` HTML，`T_WHITESPACE` 沿用前一个 token 的颜色并按 PHP 规则转义 `& < >`、空格 `&nbsp;`、换行 `<br />`；`uuid_create` 生成随机 v4 UUID（PRNG），`uuid_is_valid`/`uuid_compare` 为纯字符串校验/比较；`debug_backtrace`/`debug_print_backtrace` 返回空/无操作，`get_defined_vars` 在编译期返回当前已赋值局部变量（不含全局/超全局，`unset` 不移除），`get_extension_funcs` 返回常见扩展函数子集列表，`posix_getpid` 等同 `getmypid`、`posix_geteuid/getuid/getgid/getegid` 返回 `0`、`posix_kill` 返回 `false`、`pcntl_fork` 返回 `-1`、`pcntl_wait/waitpid/signal/alarm` 为兼容空操作。
    - 安全随机数更新（替代以上第七批中关于 `random_bytes`/UUID 使用 PRNG 的旧说明）：`random_bytes` 使用 Linux `getrandom` 或 Windows `BCryptGenRandom`，OS 熵源失败会抛异常；`openssl_random_pseudo_bytes`、OAEP 种子、密码盐与 UUID 使用该随机源。`mt_rand`/`random_int` 仍是独立的 MT19937 伪随机数生成器（`random_int` 暂未改为密码学安全实现）。
    - 第八批补充：`convert_uuencode` 按 45 字节分行、6 位零值编码为反引号、空串返回 `false`；`convert_uudecode` 支持反引号/空格零值与换行，畸形输入按行尽力解码；`ftruncate` 同步更新句柄缓存与文件内容（继续写入按新内容覆盖，不移动读写指针）；`touch` 支持 `$mtime`/`$atime` 设置（Windows `SetFileTime` / Linux `utimensat`，新建文件先创建空文件再设时间）；`fileatime/filectime` 返回整数时间戳（Windows ctime 取创建时间），`disk_total_space` 返回 float 总字节数或 `false`；`opendir/readdir/rewinddir/closedir` 基于目录快照（`.`/`..` 在前，句柄为整数编号，非真实目录流，打开后的目录变化不可见）；`escapeshellarg` 在 Windows 将 `! " %` 替换为空格并加双引号（POSIX 用单引号），`escapeshellcmd` 对特殊字符加 `^` 前缀（含换行）；`filter_list`/`filter_id` 覆盖常见过滤器名称与 ID；`posix_getcwd`/`posix_uname` 由 `getcwd`/`php_uname` 合成。
    - 第九批补充：`iterator_to_array($it, $preserve_keys=true)`/`iterator_count($it)`/`iterator_apply($it, $fn, $args=null)` 通过 `foreach` 遍历，支持数组（比宿主 PHP 7.4 更宽松，宿主对数组会抛 `TypeError`）、生成器与迭代器对象；`iterator_apply` 将 `$args` 作为回调实参调用并在回调返回 `false` 时停止，返回已迭代次数；`class_uses` 在编译期根据类/trait 声明的直接 `TraitUse` 返回 `['Trait'=>'Trait']` 映射（不含父类 trait 与 trait 内部嵌套 trait，与 PHP 7.4 一致；传入对象或类型已推断的表达式可用，未知类字面量返回 `false`，动态类名字符串未支持）；`get_called_class()` 通过对象 classId 或 `__aot_lsb_class` 映射类名，支持继承静态调用与 `static::` 转发，类外调用返回 `false`。
    - 第十批补充：`stat/lstat` 的 `dev/ino/rdev` 固定为 0、`blksize/blocks` 固定为 -1、`nlink` 固定为 1（Windows 与 Linux 目标统一近似，目录 `size` 可能为 0），`lstat` 不区分符号链接与目标，`linkinfo` 成功返回 0、失败返回 -1；`is_executable` 在 Windows 按扩展名（`exe/com/bat/cmd/pif/scr`）判断，Linux 用 `access(X_OK)`；BCMath 支持任意精度十进制四则运算/取模/幂/模幂/平方根/比较，`bcdiv`/`bcmod` 除零或 `bcsqrt` 负数返回 `null`，`bcpowmod` 对负数指数或零模返回 `false` 并将小数操作数截断为整数，畸形数字串按 0 处理（不产出宿主 Warning），指数按实用上限截断；`get_class_vars` 仅支持字符串字面量类名（未知类返回 `false`，动态类名/对象实参返回 `false` 而非宿主 `null`），属性默认值在调用点编译求值，顺序为自身实例属性、继承实例属性、自身静态属性、继承静态属性（与宿主 hash 顺序可能不同）；`get_declared_classes`/`interfaces`/`traits` 只含本程序声明的类（加注入的内置类/接口）而非宿主全部扩展类；`get_defined_functions()` 的 `user` 仅含源码声明的函数（不含标准库），`internal` 为固定内置名列表；`get_included_files()` 返回主源文件与编译期展开的包含文件（按首次出现去重，动态 include 不记录）；`utf8_decode` 将超出 U+00FF 的合法序列、非法/截断字节映射为 `?`；`stream_get_contents`/`stream_copy_to_stream` 对文件句柄使用整文件缓存，对 socket 阻塞读取直到 EOF 或长度上限，`stream_get_line` 逐字节读取并在长度内匹配结尾（socket 上为逐字节 `recv`）；`getopt` 从 `argv()`（程序名之后）解析并按 PHP 规则忽略未知短/长选项；`filter_input*` 在 CLI 二进制中无请求输入，恒返回 `null`/`false`（忽略 `INPUT_SERVER`/`INPUT_ENV`）；`gettimeofday` 微秒部分来自毫秒级时钟（`usec` 为 1000 的倍数），`minuteswest/dsttime` 恒 0。
    - 第十一批补充：`ArrayObject`/`ArrayIterator` 为按需注入的 PHP 子集类（源码引用这两个名字时才注入），支持构造数组与常用方法；`ArrayObject::getIterator()` 返回 `ArrayIterator` 并复制当前 `$items` 数组（受数组共享/写时复制简化影响，不保证与宿主相同的双向实时同步），`setIteratorClass` 仅记录类名不实际实例化自定义类；未实现 `ARRAY_AS_PROPS` 的属性访问魔法与 `SeekableIterator`/`Serializable` 接口声明，构造参数传入对象时忽略其属性；`mb_list_encodings()` 仅列出 `ASCII/ISO-8859-1/UTF-8`，`mb_encoding_aliases()` 仅覆盖这三种编码；`mb_strwidth` 按近似东亚宽字符区间（CJK/全角/假名/谚文等为 2，其余含 emoji 与组合记号均为 1，与宿主 PHP 7.4 测试样本一致）；`mb_strimwidth` 按列宽累计并附加 trim marker，`mb_strcut` 按字节切并在字符边界处回退；`mb_scrub` 以当前 `mb_substitute_character` 设置替换非法 UTF-8 字节（`none/long/entity` 支持简化语义）；`mb_http_output`/`mb_detect_order`/`mb_substitute_character`/`mb_language` 维护进程内状态并返回旧值/布尔；`is_resource` 仅对句柄表中未关闭的文件/目录/socket 句柄返回 `true`（哈希上下文与 stream context 在 AOT 中为对象/数组），`get_resource_type` 对有效句柄返回 `stream`、否则 `null`；`stream_get_meta_data` 仅对文件/socket 返回近似字段（socket 的 `stream_type` 固定 `tcp_socket/ssl`、`wrapper_type=tcp`）；`stream_set_timeout`/`stream_set_blocking`/`stream_set_read_buffer`/`stream_set_write_buffer` 为兼容空操作，`stream_isatty` 恒 `false`；`stream_get_wrappers()` 返回 `['file']`、`stream_get_transports()` 返回 `['tcp']`、`stream_get_filters()` 返回 `[]`；`stream_resolve_include_path` 通过 `file_exists` + `get_include_path` 查找并 `realpath` 规范化；`stream_get_default` 相关上下文以数组表示；`stream_socket_server` 支持 `tcp://IPv4:port` 与 `tcp://[IPv6]:port`（不支持 UDP/Unix/`STREAM_SERVER_*` 标志语义，先 bind 再 listen），`stream_socket_accept` 忽略 `$timeout` 且 `$peer_name` 置空串，`stream_socket_shutdown` 委托原生 socket shutdown；`gethostbyname/gethostbynamel` 仅做 IPv4 A 记录 DNS 查询（`localhost` 特判 127.0.0.1；解析失败时 `gethostbyname` 原样返回主机名、`gethostbynamel` 返回 `false`；无 IPv6/PTR/MX 查询）。
    - 第十二批补充：`DateTime`/`DateTimeImmutable` 的时区为固定偏移存储（复用 Stdlib 的约 37 个代表时区与 `±HH:MM` 解析，无夏令时/历史时区规则）；带显式 `$timezone` 构造无时区后缀的日期时间串时按 `默认偏移 - 目标偏移` 校正时间戳，含时区后缀的字符串未解析；`modify` 复用 `strtotime` 子集（仅 `+N day/month...` 等）；`diff` 用贪心日历单位回退算法匹配宿主样本（跨不同时区对象时以调用方时区计算本地组件），`days` 为绝对时间戳差整除 86400，`invert` 表示目标早于调用方，`$absolute=true` 仅清零 `invert`；`createFromFormat` 支持数字记号 `Y y m n d j H G h g i s u U A a`、`!`/`|` 与字面分隔符，不支持文本月/星期/时区缩写及尾随数据容错；`DateInterval` 不支持小数秒/负 ISO 周期，`%F/%f` 恒为 0，`%Y` 按宿主 PHP 7.4 行为补足 2 位；`DateInterval::createFromDateString` 仅解析 `N unit(s)` 组合（year/month/week/day/hour/minute/minute/second）；`timezone_identifiers_list()`/`DateTimeZone::listIdentifiers()` 仅返回内置代表时区列表（首项与宿主完整 tzdb 不同，仅保证成员查询）；`timezone_open` 对未知时区返回 `false`，`new DateTimeZone` 未知时区抛 `Exception`；`DateTimeInterface` 为空接口用于 `instanceof`；未实现 `DateTime::getLastErrors`、`date_parse/date_parse_from_format`、`DatePeriod`。
    - 第十三批补充：SPL 容器为按需注入的 PHP 子集类（源码引用相关类名时才注入），`SplFixedArray` 的 `offsetUnset` 将槽位置为 `null`、`fromArray` 忽略 `$preserveKeys` 仅按值顺序填充、未实现 `JsonSerializable`（`json_encode($fa)` 按普通对象属性输出而非数字键数组）、越界/追加抛 `RuntimeException`、`setSize` 缩容直接丢弃尾部槽位；`SplDoublyLinkedList`/`SplStack`/`SplQueue` 以 PHP 数组存储（`IT_MODE_DELETE` 仅在 `next()` 近似删除已迭代元素，`serialize/unserialize` 使用内部简化格式不与宿主互通，`offsetUnset` 后重建索引），LIFO 迭代键为原存储索引降序（与宿主常见行为一致）；`SplHeap` 以每次插入/取出后 `O(n²)` 冒泡排序维护顺序（无二叉堆内部结构与损坏检测：`isCorrupted()` 恒 `false`、`recoverFromCorruption()` 恒 `true`，迭代按键 `count-1-pos` 降序近似，空堆 `top/extract` 抛 `RuntimeException`），子类覆盖 `compare($a,$b)` 时约定返回值大者优先出堆（`SplMinHeap`/`SplMaxHeap` 已按此实现）；`SplPriorityQueue` 插入时按优先级降序稳定排序（相同优先级保持插入顺序），`setExtractFlags` 返回设置后的标志值，无序列化支持；`SplObjectStorage` 仍为此前的最小 shim（按对象身份存集合，`offsetSet($obj)` 单参数）。
    - 第十四批补充：`strtok` 使用进程内单一静态游标（两参调用重置字符串，单参调用仅更新分隔符；空分隔符返回剩余整串，连续分隔符跳过）；`each` 依赖数组内部指针，遍历结束后返回 `false`，仅支持数组（对象/非数组返回 `false`）；`hash_hmac_algos()` 仅返回受支持的 `md5/sha1/sha256`（不含 `crc32`）；`openssl_digest`/`openssl_pbkdf2` 复用内部哈希引擎（仅 `md5/sha1/sha256/crc32`，PBKDF2 需 4 个必选参数且 `$length <= 0` 返回 `false`），`openssl_get_md_methods()` 仅列上述摘要方法及常见大小写别名；`iconv_get_encoding/set_encoding` 维护三种编码状态（默认均 `UTF-8`，仅接受 UTF-8/ISO-8859-1/ASCII），`iconv_mime_decode` 仅处理首行字符串（与宿主样本一致），`iconv_mime_decode_headers` 支持重复头合并与简单续行合并，编码字仅支持 `B`/`Q` 且字符集限定在三种受支持编码（其它字符集原样保留），未知/非法编码字原样输出；`iconv_mime_encode` 支持 `B`/`Q` 方案、`scheme/input-charset/output-charset/line-length/line-break-chars` 选项，折行按编码字载荷贪心切分（与宿主长串折行位置可能略有差异）；`mb_parse_str` 委托 `parse_str` 并返回 `true`，`mb_http_input()` 无参返回 `UTF-8`、给定 `$type` 返回 `false`，`mb_get_info` 返回与宿主同键名的 15 项运行状态（可按单键取值），`mb_preferred_mime_name` 仅映射 UTF-8/ISO-8859-1/ASCII，`mb_output_handler` 原样返回字符串；未实现 `mb_convert_variables`、`mb_decode/encode_numericentity`、`mb_convert_kana` 等剩余扩展函数。
    - 第十五批补充：`date_parse` 仅覆盖 ISO 风格日期/时间/时区后缀（日、月是否合法/溢出归一化、自然语言相对时间如 `tomorrow`/`next monday` 均不支持，非法串统一返回 `The timezone could not be found in the database` 与 `zone_type=0`）；`date_parse_from_format` 复用 `_aot_dt_parse_core`，支持数字记号与 `A/a`，不支持 `D/l/M/F/T/P/O/e` 文本月/星期/时区缩写及 `U` 的 `relative` 扩展输出（`U` 仅对 `DateTime::createFromFormat` 生效），错误定位仅实现 `Data missing`/`A four digit year could not be found`/`Unexpected data found.`/`Trailing data` 四类消息，`error_count` 在年份缺失时按宿主多计 1；`date_get_last_errors` 仅反映最近一次 `DateTime/DateTimeImmutable::createFromFormat`/`date_create*_from_format` 的结果（初始为 `false`，成功为零错误数组），`date_parse*` 不更新该状态；`date_isodate_set` 额外支持 `DateTimeImmutable`（宿主 7.4 仅接受 `DateTime`）；`easter_date` 按运行时默认时区午夜计算时间戳（宿主 CLI 受 ini `date.timezone` 影响），支持公历与 `ALWAYS_JULIAN`（后者以儒略历日期直接映射为公历日期时间戳，与宿主一致），`CAL_EASTER_ROMAN` 与默认同算法；`gregoriantojd`/`jdtogregorian` 为纯外推公历、`juliantojd`/`jdtojulian` 为纯儒略历（不处理 1582 年历法切换），仅支持正年份范围；`jdtounix` 采用文档范围 2440588–2465440（部分宿主构建上界更小），`unixtojd(0)` 同宿主按当前时间处理、负数返回 `false`、`timestamp` 为整秒截断；`jdmonthname` 模式 4/5（犹太历/法国共和历）返回空串，`cal_info`/`cal_to_jd`/`cal_from_jd`/`cal_days_in_month` 仅支持 `CAL_GREGORIAN`/`CAL_JULIAN`，`cal_info()` 全量调用仅返回 0、1 两项。
    - 第十六批补充：`mb_convert_kana` 仅支持 `a/A/s/S/k/K/h/H/c/C` 模式（`r/R` 全角半角互转、`n/N` 数字互转、`v/V` 结合浊音互转未实现，传入时字符原样返回；`K/H` 按宿主 7.4 行为逐字映射，不将 `ﾞ`/`ﾟ` 合成到前一字，`k/h` 则会将浊音/半浊音组合为两个半角字符；`kW` 一类转全角片假名标记未覆盖）；`mb_encode_numericentity`/`mb_decode_numericentity` 仅接受 4 元组 convmap 并按 `(cp+offset)&mask` 编解码、越界实体原样保留，不处理 HTML 实体名/命名实体，只支持 UTF-8/ISO-8859-1/ASCII 三种编码的码点枚举；`mb_convert_variables` 仅转换字符串与数组值（不转换数组键与对象属性），返回传入的第一个 `$from_encoding`（不做编码自动检测），多变量通过引用变参逐个处理；`mb_encode_mimeheader` 按空白切分单词，仅对含非 ASCII 字节的词编码，不做宿主的长行折行与 `$indent`/`$linefeed` 处理，Q 编码中空格不特殊压缩；`mb_decode_mimeheader` 复用 `_aot_iconv_mime_decode_line`（编码字仅支持 B/Q 与三种受支持字符集）；`mb_split` 将模式直接交给自实现 PCRE 字节引擎（多字节字面量可正常匹配，但 `.`/字符类对多字节字符按字节而非按字符匹配，返回 false 表示模式非法）；`mb_regex_encoding`/`mb_regex_set_options` 维护进程内字符串状态，`mb_regex_set_options` 返回设置后的规范串（末尾恒带 `r`，仅保留 `imsxplne` 去重后的标志）；`mb_ereg*`/`mb_eregi*`/`mb_ereg_search*`/`mbregex_*` 与 `mb_send_mail` 仍未实现。
    - 第十七批补充：进程执行统一为**同步捕获**模型——命令在调用时即运行完成，`__aot_proc_run` 返回捕获的 stdout 字符串、退出码经 `__aot_proc_last_exit` 取回；stderr 直接继承父进程（不并入 stdout）；PE 以 `cmd.exe /c "..."` 解释命令（Windows shell 语法，输出保留 `\r\n`），ELF 以 `/bin/sh -c` 解释；`exec` 对每行做尾部空白裁剪并丢弃尾部空行（与宿主 Windows 7.4 样本一致），`$output`/`$result_code` 总会写入（即使调用方未传）；`system`/`passthru` 用 `echo` 输出捕获内容（受输出缓冲影响，宿主直写 stdout），`system` 返回末行、`passthru` 返回 `null`；`shell_exec` 在输出为空时返回 `null`；`popen` 仅支持读模式（写模式直接返回 `false`），读取内容来自调用时已完成的捕获输出，退出码由 `pclose` 返回；`proc_open` 为同步捕获子集：命令在调用时执行，`1 => ['pipe','w']` 管道返回完整 stdout，`2 => ['pipe','w']` 恒为空串，`0 => ['pipe','r']` 管道仅接受 `fwrite` 缓冲（不会写入子进程），`['file', path, mode]` 仅对 fd 1 支持（`w` 覆盖、`a` 追加），`proc_get_status` 返回 `running=false` 与已完成退出码（`pid=0`、`command` 为命令串），`proc_terminate` 对未关闭句柄返回 `true`（无实际信号），`$cwd`/`$env`/`$options` 及数组形式命令（按空格拼接）均忽略；反引号支持字面量与插值片段并映射到 `shell_exec`；`proc_nice` 为无操作返回 `true`。
    - 第十八批补充：`stream_select`/`socket_select` 仅实现**读就绪**判定（socket 经 `__aot_sock_poll` 以 1ms 轮转轮询，PE 为 WSAPoll、ELF 为 epoll；写集合按所有合法句柄恒就绪、异常集合恒空；`$seconds=null` 表示无限等待，微秒按毫秒级截断；`$write`/`$except` 中的非法句柄返回 `false`）；`stream_set_blocking` 仅更新句柄元数据中的 `blocked` 标志（不改变底层 socket 阻塞模式），`stream_get_meta_data`/`socket_get_status` 返回该标志；`stream_set_chunk_size` 为兼容空操作并返回旧值 8192，`stream_set_read_buffer` 返回 0、`stream_set_write_buffer`/`set_file_buffer` 对合法句柄返回 -1（与宿主 Windows 7.4 一致）；`output_add_rewrite_var`/`output_reset_rewrite_vars` 维护变量名表但不实际重写输出；`socket_set_timeout` 委托 `stream_set_timeout`（仅适用于流句柄，不适用于 `Socket` 对象）。
    - 第十九批补充：`get_html_translation_table` 的 `ENT_HTML5` 仅影响引号实体（`&apos;`），仍使用 HTML401 的 252 项实体表而非宿主 HTML5 的 1511 项；`get_defined_constants` 返回编译期已知的内置常量（不含运行期 `define()` 动态定义的常量、非有限浮点常量如 `NAN`/`INF` 及各扩展完整常量集），`$categorize=true` 按常量名前缀归类（与宿主按扩展归类的分组略有差异，如 `ENT_*`/`STREAM_*` 归入 `standard`）；`spl_classes` 返回本编译器按需注入的 SPL 类名及常见内置异常类名子集（非宿主完整 55 项 SPL 列表）；`get_resources` 返回句柄表整数 id（非宿主 resource 对象），仅覆盖本程序通过 `fopen`/`fsockopen`/`stream_socket_*`/`opendir`/`popen`/`proc_open` 创建的句柄，不含标准输入/输出/错误流；未知类型参数返回 `false`（与宿主一致）。
    - 第二十批补充：`get_headers` 使用 `GET` 请求（非 `HEAD`），忽略 `$context` 与自定义请求方法；跟随 301/302/303/307/308 的 `Location`（支持相对路径，最多 20 跳），每次重定向重新建立 TCP 连接；只读取首个响应头块（每行上限 64KB），不解析 chunked 或压缩传输编码；HTTP/1.1 多行头/状态行按行切分；`$format=1` 保留响应头原始大小写（与宿主一致），重复头合并为数组；主机名为 IPv4/IPv6 字面量（`http://[::1]:8080/`）/`localhost` 或经内置 DNS A/AAAA 记录解析，支持 HTTPS（TLS 1.2/1.3）。
    - 第二十一批补充：压缩函数采用 DEFLATE **stored（未压缩）块**编码，输出与宿主 zlib 的压缩字节序列不同（压缩率更低），但符合 RFC 1950/1951/1952 规范，可被宿主 `gzdecode`/`gzuncompress`/`gzinflate`/`zlib_decode` 正常解压；`$level` 仅影响 zlib/gzip 头中的 FLEVEL/XFL 标志，不改变实际压缩算法；`gzinflate`/`gzuncompress`/`gzdecode` 严格校验对应封装格式与尾部校验和（Adler32/CRC32/ISIZE），失败返回 `false`（不输出 PHP Warning）；`zlib_decode` 自动识别 gzip/zlib/raw 三种格式；`$maxlen > 0` 且输出超出上限时返回 `false`。
    - 第二十二批补充：gzip 文件流采用整文件缓冲模型——`gzopen` 读取时一次性解压整个文件到内存，`gzclose` 写模式一次性压缩落盘（未调用 `gzclose` 前写模式内容不会自动写盘）；模式支持 `r`/`w`/`a` 及可选 `b`/`t`/`0`–`9`，不支持 `+`（读写同时）与非法模式；读模式自动兼容 gzip/zlib/明文文件；`gzseek` 仅支持 `SEEK_SET`/`SEEK_CUR`（`SEEK_END` 返回 -1，与宿主一致），`gzgets` 默认长度 1024；`gzfile` 第二参仅作 `use_include_path` 兼容、不处理 `FILE_*` 行标志，始终保留换行。
    - 第二十三批补充：`date_sunrise`/`date_sunset` 按 PHP 7.4 默认 zenith `90.583333`、默认经纬度 `31.7667/35.2333` 与当前时区偏移计算，极昼/极夜返回 `false`；`date_sun_info` 按 timelib 天文公式返回 9 个字段（极昼/极夜为布尔值）；DNS 通过 UDP 53 直连系统解析器（Windows 从 `ipconfig /all` 提取 DNS 服务器、Linux 读 `/etc/resolv.conf`，兜底公共 DNS），支持 A/AAAA/MX/NS/CNAME/PTR/SOA/TXT 与 DNS 名称压缩指针，不支持 DNSSEC/EDNS/TCP 回退、CNAME 递归跟随及 `dns_get_record` 的 `$authns`/`$addtl` 权威附加段；`localhost` 在 `checkdnsrr(...,'A')`/`gethostbyname` 特判为 `127.0.0.1`，而 `dns_get_record('localhost', ...)` 与宿主一致返回空数组；`gethostbyaddr` 先读本机 hosts 文件再做 PTR 反查，`gethostname` 取 `COMPUTERNAME`/`HOSTNAME` 环境变量；`socket_create_listen`/`socket_create_pair`/`socket_import_stream`/`socket_export_stream` 返回 AOT `Socket` 对象或整数句柄（与宿主 resource 对象类型不同），`socket_create_pair` 用本机 loopback TCP 对实现；`deflate_init`/`deflate_add` 与 `inflate_init`/`inflate_add` 基于 stored 块与整流解压，每次 flush 输出可独立解压的完整封装流（非严格 zlib 增量字节流）；`crypt` 因 MD5/DES crypt 变体兼容限制返回 `false`；`forward_static_call(_array)` 仅支持字符串函数名与闭包回调（动态数组回调仍降级）；`fcntl`/`stream_filter_*`/`stream_wrapper_*`/`mb_ereg*`/大扩展（MySQLi/OpenSSL PKI 等）仍未实现。
    - 第二十四批补充：`mb_ereg*` 基于内置 preg 引擎并转义 `/` 分隔符，替换串按 `[\\1]` 风格传给 `preg_replace`（`$1` 与 `\\1` 均可）；`mb_ereg_search*` 状态保存在句柄表（`_aot_fs_op` 保留 id -999），每次从当前 `pos` 搜索并把 `pos` 更新为匹配结束偏移，失败时清空 regs；`mhash` 仅支持 `MHASH_MD5`/`SHA1`/`SHA256`/`CRC32` 四种算法（其余返回 false），带 `$key` 时按 HMAC 计算，`mhash_count()` 固定返回 34；`mhash_keygen_s2k` 与 PHP 7.4 一致（salt 截断/零填充到 8 字节，第 i 块为 `H(i 个 NUL . padded_salt . password)`）；`fileinfo` 仅提供过程式函数与内置魔数/文本嗅探子集（不依赖 libmagic，`new finfo` OO 接口未注入），`FILEINFO_EXTENSION` 返回常见扩展名、`FILEINFO_MIME_TYPE` 返回类型、默认返回 `text/plain; charset=us-ascii` 风格的简短串；时区 `timezone_location_get` 仅内置 UTC/Asia/Shanghai/Asia/Tokyo/America/New_York/Europe/London/Europe/Berlin 位置表（其余返回默认 `??` 占位）；`timezone_transitions_get` 仅返回当前固定偏移的单条转换记录（不支持完整历史 DST 转换表）；`timezone_abbreviations_list` 返回 12 个常用缩写子集（宿主机为 144 项）；`stream_filter_append/prepend` 仅登记过滤器句柄（不实际改写流数据），`stream_wrapper_register/unregister/restore` 仅维护注册表（不参与 `fopen` 协议分派，注册时不校验类是否存在）。
    - 第二十五批补充：`getimagesize*` 仅解析 GIF/PNG/JPEG/BMP 文件头（不解析 `$imageinfo` 的 APPn/EXIF 扩展信息，`$imageinfo` 恒为空数组；WebP/ICO/其他格式返回 false），字段与宿主对齐（PNG 无 `channels`、GIF 含 `channels=3`）；`get_meta_tags` 仅识别 `<meta>` 的 `name` 与 `content` 属性（不处理 `property`/http-equiv、不下载远程文件、不解码 HTML 实体）；`hebrev`/`hebrevc` 对纯 ASCII 原样返回、对含非 ASCII 字节的行按 UTF-8 字符反转（非完整希伯来语双向算法）；`convert_cyr_string` 仅支持 `w`/`i`/`k` 三种编码互转（其他编码名原样返回）；`cli_set_process_title`/`cli_get_process_title` 仅维护进程内字符串状态（不修改操作系统进程标题）；`stream_socket_pair` 仅支持 `STREAM_PF_INET` + `STREAM_SOCK_STREAM`（用本机 loopback TCP 对近似，不支持 `STREAM_PF_UNIX`），返回流句柄 id 数组；`stream_socket_recvfrom`/`sendto` 只对已连接流句柄读写（忽略 flags 与地址参数）；`stream_socket_get_name` 仅能从客户端句柄 URI 解析 `host:port`（accept 得到的句柄或伪句柄返回 false）；`stream_socket_enable_crypto()` 已支持 TLS 1.3 客户端/服务端握手，`ssl://` 与 `tls://` 传输可用。
    - 第二十六批补充：`curl_multi*` 为同步批量实现：`curl_multi_exec` 首次调用即处理全部尚未完成的 easy handle 并立即把 `$still_running` 置 0，`curl_multi_select` 恒返回 0，`curl_multi_info_read` 按 handle 添加顺序返回完成消息（`msg` 恒为 `CURLMSG_DONE`，`result` 为 easy errno）；同源且启用 HTTP/2 的 handle 经 `Http::multi()` 在单连接上多路复用（HTTPS 通过 ALPN 协商 h2，明文 http 通过 h2c 先验知识或 `CURL_HTTP_VERSION_2_0` 的 Upgrade 流程），HTTP/1.1 或跨源请求仍逐条顺序执行；`curl_multi_getcontent` 仅在设置 `CURLOPT_RETURNTRANSFER` 且未设置 `CURLOPT_WRITEFUNCTION` 时返回响应体（否则返回 `null`），重复添加同一 handle 返回 `CURLM_ADDED_ALREADY`；`curl_share*` 仅登记/清除共享选项，不与 easy handle 实际联动（不共享 cookie/DNS/连接）；`CURLFile`（`curl_file_create`）仅保存 `name`/`mime`/`postname` 属性，`CURLOPT_POSTFIELDS` 不会按 multipart 上传；`curl_escape`/`curl_unescape` 等价于 `rawurlencode`/`rawurldecode`（未知 handle 返回 `null`）；`curl_pause` 记录位掩码并返回 0（无实际暂停）；`curl_reset` 清空 URL/选项/错误/状态并返回 `null`；`curl_version()` 返回固定的 `aot-curl/1.0` 兼容结构（`features` 含 `CURL_VERSION_HTTP2`(65536) 与 `CURL_VERSION_HTTP3`(131072)，`protocols` 仅 `http`，不含宿主 libcurl 版本号）；`curl_exec` 对未知协议返回 `CURLE_UNSUPPORTED_PROTOCOL`(1)；`CURL_HTTP_VERSION_1_0`/`1_1` 强制 HTTP/1.1，`CURL_HTTP_VERSION_2_0`(3) 自动（http 走 Upgrade、https 走 ALPN），`CURL_HTTP_VERSION_2TLS`(4) 仅 TLS 上协商 h2，`CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE`(5) 明文 h2c，`CURL_HTTP_VERSION_3`/`3ONLY`(30/31) 对 HTTPS 走内置 HTTP/3（QUIC）客户端、对明文 http 返回 `CURLE_UNSUPPORTED_PROTOCOL` 与 `HTTP/3 requires https`；`CURLINFO_HTTP_VERSION` 在 h2 响应后返回 3、HTTP/1.1 返回 2、h3 返回 4；multi 中协议不支持的消息 `handle` 仍返回原 handle 对象（宿主为 `null`）。
    - 第二十七批补充：RSA 非对称仅支持 **RSA 密钥**（PKCS#1/PKCS#8 私钥、SPKI/PKCS#1 公钥及从 X.509 证书中提取公钥）；`openssl_pkey_get_private($pem)` 不接受加密私钥（`ENCRYPTED PRIVATE KEY` 或含 `Proc-Type` 头返回 false）并忽略 `$passphrase`；`openssl_pkey_get_public` 支持 `PUBLIC KEY`/`RSA PUBLIC KEY`/`CERTIFICATE`（宿主 7.4 对 `RSA PUBLIC KEY` 报 `no start line`，AOT 额外支持）；`openssl_pkey_get_details` 的 `rsa` 为去除前导零的原始大端字节，字段顺序与宿主一致（`bits,key,rsa,type` 与 `n,e,d,p,q,dmp1,dmq1,iqmp`），`key` 为重建的公钥 PEM（与宿主 `openssl rsa -pubout` 输出逐字节一致）；`openssl_pkey_export` 仅输出未加口令的 PKCS#8 `PRIVATE KEY` PEM（传入非空 `$passphrase` 返回 false；本机宿主 PHP 因缺少 OpenSSL 配置文件导出恒失败，故成功路径以 OpenSSL CLI 校验，输出与 `openssl pkcs8 -topk8 -nocrypt` 逐字节一致）；`openssl_sign`/`openssl_verify` 仅支持 `OPENSSL_ALGO_MD5`/`SHA1`/`SHA256`（其它算法返回 false/0），PKCS#1 v1.5 填充；`openssl_private_encrypt`/`private_decrypt`/`public_decrypt` 仅支持 `OPENSSL_PKCS1_PADDING`，`openssl_public_encrypt` 另支持 SHA-1 OAEP；`public_encrypt` 的 type 2 填充使用固定 `0x01` 字节（非随机，故密文可预测、与宿主不同，但可被私钥解密）；`openssl_error_string` 仍返回 false（不记录错误队列）；`openssl_pkey_new`/`openssl_csr_*`/`openssl_x509_*`（通过 `openssl_pkey_get_public` 从证书取公钥除外）/`openssl_seal`/`openssl_open`/`openssl_pkcs7_*`/`openssl_pkcs12_*`/`openssl_spki_*` 未实现；模幂采用 16 位 limb Montgomery 乘法纯 PHP 实现，1024 位私钥运算约 0.7 秒/次。
    - 第三十批补充：XMLWriter 仅实现**过程式函数**（OO 类 `XMLWriter`、`XMLReader`、DOM、SimpleXML、expat 式 `xml_*` 解析器仍未实现）；转义统一处理 `&`/`<`/`>`/`"`（属性与文本一致，单引号不转义，与宿主一致），`write_cdata` 不拆分 `]]>`、`write_comment` 不校验 `--`（均与宿主一致）；`write_pi($target,'')` 保留目标名后的空格（`<?t ?>`）而 `start_pi`/`end_pi` 无数据时输出 `<?t?>`；`start_document` 默认 version `1.0`，可带 encoding/standalone，`encoding=""` 返回 false（与宿主一致）；`end_document` 在非缩进模式追加 `\n`（即使未调用 `start_document`），缩进模式下不追加（根元素关闭时自动补 `\n`）；缩进默认字符串为单个空格，`start_element` 在父元素有文本时仅补缩进不加换行，结构化嵌套/纯文本叶子/文本起头+子元素与 libxml2 输出一致，**混合内容（子元素关闭后继续追加文本）的换行细节可能与 libxml2 不同**；命名空间声明 `xmlns` 出现在当前元素属性之后（`write_attribute_ns` 紧跟该属性后输出），与宿主顺序一致且同名命名空间会重复声明；`open_uri` 仅支持本地路径与 `file://` 本地 URI（打开时截断文件，`flush(true)` 追加并返回写入字节数；`flush(false)` 返回未清空字符串）；`output_memory($w,false)` 返回内容不清空，`true` 返回并清空；DTD 仅支持根元素前的基础 `DOCTYPE`（`start_dtd` 在元素内返回 false），`write_dtd_entity` 忽略 public/system/ndata 参数，DTD 项文本内容按原样缓冲（实体文本用双引号包裹，与宿主一致）；不支持 XML 声明编码转换（统一按 UTF-8 字节输出）、schema/RelaxNG 校验、XMLWriter 内存/文件以外的目标（如 `php://memory` 之外的流包装器未测试）。
    - 第三十一批补充：XML 解析器对齐 PHP 7.4 libxml 后端的 expat 过程式接口：属性与元素名默认大写折叠（`XML_OPTION_CASE_FOLDING=0` 保留原样）；命名空间模式名称解析为 `uri + separator + local`，默认命名空间作用于无前缀元素、不作用于无前缀属性，`xmlns*` 声明从属性中剔除（普通模式保留并折叠为 `XMLNS`/`XMLNS:P`）；文本按实体边界拆分为多次字符回调（如 `hi &amp; bye` 依次回调 `hi `、`&`、` bye`），字符实体仅支持 5 个预定义实体与十进制/十六进制数字实体，未知实体报错误码 26；不展开 DTD 自定义实体（`DOCTYPE` 被跳过）；注释、无 PI 处理器时的 PI 走默认处理器，元素标签仅在未设置元素处理器时原样交给默认处理器；空元素先 start 后立即 end；`xml_parse` 支持分片与非 final 回调，非 final 时末尾未遇标记的文本会缓冲到后续数据或 final，final 后 parser 完成再调用返回 0；`xml_parse_into_struct` 合并文本实体、文本在首个子元素前并入父 `open`条目的 `value`、子元素后的文本生成父标签同级的 `cdata` 条目（键顺序 `tag,value,type,level` 与宿主一致），注释/PI 不入结构，`XML_OPTION_SKIP_WHITE` 仅影响该函数的空白文本条目；错误码/字符串覆盖常见 libxml 错误（4/5/26/42/73/76，其余为 `Unknown error`），行/列/字节位置按已消费字节跟踪（错误 5 对齐宿主重置为 1/1/0）；`xml_set_unparsed_entity_decl_handler`/`xml_set_notation_decl_handler`/`xml_set_external_entity_ref_handler`/`xml_set_start_namespace_decl_handler`/`xml_set_end_namespace_decl_handler` 仅保存状态不触发回调（与宿主 7.4 实测一致）；回调支持闭包、函数名字符串与 `xml_set_object` 对象方法，但**类字符串静态方法数组回调**因编译器对动态静态调用的限制未实现；输入统一按 UTF-8 字节处理，`XML_OPTION_TARGET_ENCODING` 仅存储/返回不转码；`XML_OPTION_SKIP_TAGSTART` 按字符裁剪名称；仅 `xml_*` 过程式解析器，DOM/SimpleXML/XMLReader 仍未实现。
    - 第四十八批补充：`imageinterlace($im, true)` 时 `imagejpeg` 输出 8 位渐进式 JPEG（SOF2）：复用 Baseline 的 RGB→YCbCr、h2v2 下采样、整数 FDCT 与倒数整除量化得到逐分量系数网格，再按 4 扫描渐进脚本（DC 首次 `Ss=0,Se=0,Al=0` + Y/Cb/Cr 各一次 AC 首次 `Ss=1,Se=63,Al=0`）逐扫描执行频率统计、libjpeg-turbo `jpeg_gen_optimal_table` 最优 Huffman 表生成、EOBRUN 与熵编码，并在每个 SOS 前输出该扫描的 DHT。12 组渐进式编码结果与自身 Baseline 编码逐像素/逐系数一致（含奇数尺寸与质量 -1..100），宿主 `imagecreatefromstring` 可正常解码；灰度/常量色度场景与宿主渐进式解码逐像素一致。已知边界：采用 4 扫描简化脚本（无逐次逼近细化扫描），而宿主 `jpeg_simple_progression` 使用 10 扫描含 AC/DC 细化，因此渐进式 JPEG 字节与宿主不同；高质量/高频色度 AC 场景仍受第四十六批宿主非标准色度下采样边界影响。

## 运行时扩展功能与用法

运行时类/函数会由编译器自动注入到编译产物中（源码位于 `src/Compiler/*Runtime.php`，本身用受支持 PHP 子集编写并编译为机器码）。**未使用的运行时分组不会注入**：编译器检测程序对 `async/thread/net/pdo` 的引用，仅解析并注入所需分组；同名用户声明优先。

### 异步运行时（Future / Promise / Task / Channel / EventLoop）

协作式单线程异步模型；`yield` 在任务函数中等待（毫秒延迟或 `Future`/`Channel` 等待）。

#### Future / Promise

```php
$f = new Future();
$f->then(function ($v) {
    echo "value: $v\n";
    return $v + 1;
})->then(function ($v) {
    echo "chained: $v\n";
});

$f->resolve(10);          // 完成；重复 resolve 被忽略
$p = new Promise();       // Promise extends Future
$p->reject('boom');       // 失败；catch / then(null, fn) 恢复
```

- 静态构造：`Future::resolved($v)`、`Future::rejected($e)`、`Future::completed($v)`。
- 查询：`isPending()/isFulfilled()/isRejected()/isDone()/getState()/getResult()/getException()`。
- 链式：`then($onFulfilled, $onRejected)` 返回新 Future；`catch($cb)`、`finally($cb)`；`subscribe/unsubscribe`、`getSubscriberCount/hasSubscribers/setOnNoSubscribers`。
- `resolve` 支持采纳另一个 Future，拒绝自引用与循环采纳。

#### Scheduler / Task / EventLoop / Timer

```php
$loop = new EventLoop();

$task = $loop->spawn(function () use (&$log) {
    $log[] = 'start';
    yield 5;                       // 等待 5 ms
    $log[] = 'after';
    return 'done';
});
$task->onComplete(function ($t) use (&$log) {
    $log[] = 'complete:' . $t->getResult();
});
$loop->addTimer(3, function () use (&$log) { $log[] = 't3'; });
$loop->run();

// Task 状态：CREATED/READY/RUNNING/SUSPENDED/COMPLETED/FAILED/CANCELLED
echo $task->getStateName();
```

- `Scheduler`：`spawn/submit($callable, $token = null)`、`enqueue/schedule($task)`、`addTimer($ms, $cb)`、`scheduleAfter($task, $ms)`、`tick()/run()/runUntilIdle()`、`isEmpty/queueSize/pendingCount/hasTimers/now()`、`getCallbackErrors()/drainCallbackErrors()`。
- `EventLoop extends Scheduler`：额外支持 `stop()/reset()/poll($timeoutMs)/runOnce()/defer()`，以及文件描述符/可读事件注册：
  - `registerReadable($id, $cb)/unregisterReadable($id)/notifyReadable($id)`
  - `registerFd($fd, $cb)/addFd($fd, $cb)/unregisterFd($fd)/watchFile($path, $cb)`
  - `waitReadable($fd, $timeoutMs)`、`pollIoReady()`、`pollIo($timeoutMs)`
- 任务中等待 Future：`$value = yield $future;`；等待 Channel：`$value = yield $channel->receiveAsync();`。
- 任务可用 `CancellationToken` 取消，取消会执行生成器 `finally` 清理。

#### Channel

```php
$ch = new Channel(2);            // capacity=0 为无缓冲 rendezvous
$ch->send('a');                  // 满/无缓冲时返回 false
$v = $ch->receive();             // 关闭后返回 null
$ch->sendAsync('x')->then(...);  // 异步发送 Future
$ch->receiveAsync()->then(...);  // 异步接收 Future
$ch->close();                    // 唤醒等待中的接收者（resolve null），拒绝发送者
```

- 查询：`capacity()/count()/length()/isEmpty()/isFull()/isClosed()`；别名 `trySend/put/take/recv/offer`。
- 关闭后 `send` 返回 `false`；等待中的发送者收到 `Channel closed` 异常。

#### CancellationToken

```php
$token = new CancellationToken();
$task = $loop->spawn(function () use ($token) {
    try {
        yield 1000;
    } finally {
        echo "cleanup\n";
    }
}, $token);
$loop->addTimer(5, function () use ($token) { $token->cancel(); });
$loop->run();
// $task->getStateName() === 'CANCELLED'
```

- API：`cancel()/isCancelled()/isCancellationRequested()/throwIfCancelled()/onCancel($cb)/unregister($id)/register($cb)`，`CancellationToken::none()`。

### 线程与同步（Thread / Mutex / ConditionVariable / Atomic / ThreadLocal）

运行时使用真实 OS 线程（Windows `CreateThread` / Linux `clone`）与协作式全局执行令牌：同一时刻只有持有令牌的线程运行编译代码，在阻塞点（spawn 握手、`yield/sleep`、竞争锁、条件变量等待、`join`）移交令牌，从而避免共享堆结构的数据竞争。

```php
$m = new Mutex();
$cv = new ConditionVariable();
$ready = 0;
$woke = [];
$workers = [];
for ($i = 0; $i < 2; $i++) {
    $workers[$i] = new Thread(function () use ($cv, $m, &$ready, &$woke, $i) {
        $m->lock();
        $ready = $ready + 1;
        if ($cv->wait($m, 1000)) $woke[] = $i;
        $m->unlock();
    });
    $workers[$i]->start();
}
for ($spin = 0; $spin < 1000 && $ready < 2; $spin++) Thread::sleep(1);
$m->lock();
$cv->notifyOne();
$m->unlock();
Thread::sleep(3);
$m->lock();
$cv->notifyAll();
$m->unlock();
foreach ($workers as $w) $w->join();
echo count($woke);
```

- `Thread($callable)`：`start()/join()/wait()/detach()/isStarted()/isRunning()/isFinished()/isAlive()/isDetached()/getState()/getResult()/getException()/getExitStatus()/exitStatus()`；静态 `Thread::sleep($ms)`（真实毫秒睡眠并让出令牌）、`Thread::yieldNow()`、`Thread::reapDetached()`。
- `Mutex`：`lock()/unlock()/tryLock()/isLocked()/synchronized($callback)`（可重入）。
- `ConditionVariable`：`wait($mutex, $timeoutMs = null)/notifyOne()/notify()/notifyAll()/getSequence()`；`wait` 期间释放互斥锁并在唤醒后重新获取，返回是否被通知。
- `Atomic`：`get/set/add/sub/increment/decrement/inc/dec/exchange/swap/compareAndSet/compareExchange/getAndAdd`。
- `ThreadLocal`：`set/get/has/remove`（按 OS 线程 id 隔离）。

### Socket

原生 socket 机器码 helper 位于 `src/Compiler/SocketRuntime.php`，PHP 层 API 位于 `src/Compiler/NetRuntime.php`。

#### 过程式 API

```php
$srv = socket_create(AF_INET, SOCK_STREAM, 0);
socket_set_option($srv, SOL_SOCKET, SO_REUSEADDR, 1);
socket_bind($srv, '127.0.0.1', 19000);
socket_listen($srv, 8);

$cli = socket_create(AF_INET, SOCK_STREAM, 0);
socket_connect($cli, '127.0.0.1', 19000);
if (socket_poll($srv, 1000) === 1) {
    $acc = socket_accept($srv);
    socket_write($cli, "ping");
    echo socket_read($acc, 16);   // ping
    socket_close($acc);
}
socket_close($cli);
socket_close($srv);
```

- 函数：`socket_create/bind/listen/accept/connect/read/write/send/recv/set_option/get_option/set_block/set_nonblock/poll/shutdown/close/last_error/strerror`。
- 对象 API `Socket`：同名方法 `bind/listen/accept/connect/send/write/sendAll/recv/read/readExactly/setOption/getOption/setBlocking/poll/shutdown/close/isValid/lastError`。
- 常量：`AF_INET`、`SOCK_STREAM`、`SOCK_DGRAM`、`SOCK_RAW`、`SOL_SOCKET`、`SO_REUSEADDR`、`SO_BROADCAST`、`SO_ERROR`、`IPPROTO_*`、`TCP_NODELAY`、`SHUT_*`（随目标平台取正确数值）。
- 支持 IPv4 字面量与 DNS 主机名（UDP A 记录解析，Linux 读取 `/etc/resolv.conf`，默认回退 8.8.8.8）。
- 收发为阻塞式原生调用；就绪等待使用 `Socket::poll($timeoutMs)` / `socket_poll($sock, $timeoutMs)`（见第 6 节多路复用实现）。

### HTTP/1.1、HTTP/2 与 HTTP/3 客户端与服务端

```php
// 客户端（HTTP/1.1 或 HTTP/2：HTTPS 默认经 ALPN 协商，失败回退 HTTP/1.1）
$res = http_get('http://127.0.0.1:18771/hello', ['Accept' => 'text/plain']);
echo $res['status'], ' ', $res['httpVersion'], ' ', $res['body'];
$res = http_request('DELETE', 'http://127.0.0.1:18771/item', [], '', [
    'followLocation' => true, 'timeoutMs' => 3000, 'maxRedirects' => 5,
]);

// HTTP/2 多路复用（同源请求共用一条连接）
$results = Http::multi([
    ['method' => 'GET', 'url' => 'https://127.0.0.1:8443/a', 'headers' => [], 'body' => ''],
    ['method' => 'GET', 'url' => 'https://127.0.0.1:8443/b', 'headers' => [], 'body' => ''],
], ['cafile' => 'ca.pem', 'http2' => true, 'timeoutMs' => 5000]);
foreach ($results as $res) echo $res['status'], ' ', $res['httpVersion'], "\n";

// HTTP/3（QUIC，仅 HTTPS；无回退，服务器不支持时返回错误）
$res = Http::request('GET', 'https://cdn.example.com/a', [], '',
    ['http3' => true, 'cafile' => 'ca.pem', 'timeoutMs' => 5000]);
echo $res['httpVersion'];  // '3.0'

// HTTP/3 服务端（原生 QUIC 服务器：TLS 1.3 握手、H3 请求分发）
$h3 = new Http3Server('127.0.0.1', 4433, [
    'local_cert' => 'chain.pem', 'local_pk' => 'leaf.key',
]);
$h3->serve(function ($req) {           // $req = ['method','path','query','authority','headers','body','httpVersion']
    return ['status' => 200, 'body' => 'hello ' . $req['path'],
        'headers' => ['Content-Type' => 'text/plain']];
}, 12, 30000);
$h3->close();

// HTTP/2 服务端推送（客户端）与 CONNECT 隧道
$res = Http::request('GET', 'https://127.0.0.1:8443/page', [], '',
    ['http2' => true, 'cafile' => 'ca.pem',
     'push' => function ($pushed) { echo 'pushed ', $pushed['path'], ' ', $pushed['body']; }]);
foreach ($res['pushes'] as $p) echo $p['path'], '=', $p['status'], "\n";
$t = Http::connect('https://proxy.example.com:8443', ['target' => 'origin.internal:80', 'cafile' => 'ca.pem']);
$t->write('GET / HTTP/1.1\r\nHost: origin.internal\r\n\r\n');
$data = $t->read(65536, 3000);
$t->close();

// 服务端（HttpServer 同时支持 HTTP/1.1 与明文 h2c：先验知识 + Upgrade）
$http = new HttpServer('127.0.0.1', 18771);
$http->serve(function ($req) {
    if ($req->path === '/hello') {
        return ['status' => 200, 'body' => 'hello', 'headers' => ['Content-Type' => 'text/plain'],
            'push' => [['path' => '/style.css', 'body' => 'body{}', 'status' => 200]]];
    }
    if ($req->method === 'CONNECT') {
        $req->respond(200, '', []);            // 建立 CONNECT 隧道
        $data = $req->readData(65536, 3000);   // 读取隧道数据（双向任意长度）
        $req->writeData('tun:' . $data);       // 写回隧道数据
        $req->endTunnel();                     // 关闭发送方向
        return null;
    }
    return ['status' => 404, 'body' => 'nope'];
}, 7, 5000);       // 最多处理 7 个请求，accept 超时 5000ms
$http->close();
```

- 客户端函数：`http_request($method, $url, $headers = [], $body = '', $options = [])`、`http_get/http_post/http_put/http_delete`、`Http::request()`、`Http::multi($requests, $options = [])`、`Http::connect($url, $options = [])`（CONNECT 隧道，返回 `HttpTunnel`）。
- 返回数组键：`status`、`reason`、`headers`、`body`、`headerSize`、`effectiveUrl`、`error`、`httpVersion`（`'1.1'`/`'2.0'`/`'3.0'`）、`trailers`（HTTP/2 尾部头）、`pushes`（收到的服务端推送数组，每项 `path/status/headers/body`）。
- 选项：`followLocation`、`maxRedirects`、`timeoutMs`、`cafile`、`verifyPeer`、`verifyPeerName`、`local_cert`、`local_pk`；`http3`（`true` 时走 HTTP/3，仅 HTTPS，无回退）；`push`（`true` 收集推送进 `pushes`，或回调逐条通知）；`http2` 取值：`true`/省略（HTTPS 经 ALPN 协商 h2，服务器不支持时回退 HTTP/1.1；明文 http 仍为 HTTP/1.1）、`'tls'`（仅 TLS 上协商 h2）、`'prior'`（h2c 先验知识；明文直接发连接前导，HTTPS 强制要求 ALPN 为 h2）、`'upgrade'`（明文先发 `Upgrade: h2c` + `HTTP2-Settings`，收到 101 后接管为 h2 并在 stream 1 完成原请求，否则回退 HTTP/1.1）、`'auto'`（明文同 `'upgrade'`，HTTPS 同 `true`）、`false`/`'none'`（强制 HTTP/1.1）。`Http::multi()` 将协议、主机、端口、TLS 选项与 `http2` 选项相同的请求合并到一条连接上多路复用（返回顺序与输入一致）；遇到单条请求、`http2` 关闭、`followLocation`、`upgrade`、明文 `auto` 或 `http3` 请求时自动退化为逐条 `Http::request()`。
- 服务端：`HttpServer($host, $port)`；`accept($timeoutMs)` 返回 `HttpRequest`（`method/path/query/headers/body/socket/httpVersion`，`respond($status, $body, $headers)`）；`serve($callback, $maxRequests, $timeoutMs)` 回调返回 `['status'=>..., 'body'=>..., 'headers'=>...]`（可选 `'push' => [['path'=>..., 'body'=>..., 'headers'=>..., 'method'=>..., 'status'=>...], ...]` 触发 HTTP/2 服务端推送）；`HttpRequest` 在 CONNECT 请求上提供 `respond(2xx)` 建隧道 + `readData($maxLen, $timeoutMs)`/`writeData($data)`/`endTunnel()` 隧道 IO，以及 `push($path, $body, $headers, $method, $status)` 手动推送；`http2` 属性（默认 `true`）控制是否接受 `Upgrade: h2c`；`close()`。`serve()` 自动嗅探 HTTP/2 连接前导并处理 `Upgrade: h2c`，支持 h2c 多流并发、流控与 `HEAD`/204/304 无响应体；`HttpServer` 只监听明文 TCP，不提供 TLS 服务端（TLS 服务端请用 `stream_socket_server('tls://...')`）。
- 支持 Content-Length、chunked 解码、重定向跟随；支持 HTTP 与 HTTPS（TLS 1.2/1.3）；HTTP/2 支持 HPACK 静态/动态表与 Huffman 编解码、SETTINGS/PING/WINDOW_UPDATE/RST_STREAM/GOAWAY/CONTINUATION、连接级与流级流量控制、trailers 与 1xx 中间响应、服务端推送（`PUSH_PROMISE`）与 CONNECT（RFC 8441 扩展语义：`:method: CONNECT` + `:authority`，隧道流双向传输任意数据）；HTTP/3 客户端与服务端基于内置 QUIC v1（RFC 9000/9001：Initial/Handshake/1-RTT 包与密钥分级、ACK 帧真实范围确认与解析、CRYPTO/STREAM 帧、流量控制、连接关闭；丢包恢复：RTT 估计 + 包阈值快速重传 + RTO 指数退避重传，收到的重复包会触发立即 ACK 以防对端退避等待，ACK-only 包不参与重传）+ TLS 1.3 握手（X25519 + AES-128-GCM，服务器侧证书链与 CertificateVerify 签名支持 RSA-PSS/ECDSA）+ QPACK（RFC 9204：静态表 + Huffman + 动态表——SETTINGS 广播 4096 容量/16 阻塞流，解码端完整实现编码器流指令（Set Capacity/Insert/Duplicate）、驱逐、环绕 RIC 解码、动态与 post-base 字段行、RIC 未满足时阻塞等待，与 aioquic/pylsqpack 双向互通；编码端使用静态表与字面量）；`Http3Server($host, $port, $options)`（`local_cert`/`local_pk`）原生实现 QUIC 服务端握手（transport params 含 original_destination/initial_source_connection_id 等）并在 1-RTT 上分发 H3 请求，与 aioquic/标准 QUIC 栈互通。

### cURL 兼容接口

```php
$ch = curl_init('http://127.0.0.1:18771/hello');
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_TIMEOUT_MS, 2000);
$body = curl_exec($ch);
if (curl_errno($ch) !== 0) {
    echo curl_error($ch);
} else {
    echo curl_getinfo($ch, CURLINFO_HTTP_CODE), $body;
}
curl_close($ch);
```

- 函数：`curl_init/curl_setopt/curl_setopt_array/curl_exec/curl_getinfo/curl_errno/curl_error/curl_close/curl_version`。
- 支持常量：`CURLOPT_URL/RETURNTRANSFER/HEADER/POST/POSTFIELDS/HTTPHEADER/CUSTOMREQUEST/TIMEOUT/TIMEOUT_MS/CONNECTTIMEOUT/CONNECTTIMEOUT_MS/FOLLOWLOCATION/MAXREDIRS/USERAGENT/NOBODY/HTTPGET/FAILONERROR/PORT/PROXY/COOKIE/REFERER/USERPWD/...`，`CURLINFO_*`，`CURLE_*`。
- 支持表单数组 POST、自定义头、响应头、回调、重定向；`curl_version()` 返回无 SSL 支持信息。

### WebSocket（RFC 6455）

```php
// 服务端
$ws = new WebSocketServer('127.0.0.1', 18772);
$ws->serve(function ($conn) {
    $msg = $conn->recv();               // ['type'=>'text','data'=>...] 或 false
    if ($msg !== false && $msg['type'] === 'text') {
        $conn->send('echo:' . $msg['data']);
    }
    $conn->close();
}, 1, 5000);
$ws->close();

// 客户端
$ws = new WebSocketClient();
if ($ws->connect('ws://127.0.0.1:18772/chat')) {
    $ws->send('hi');
    $reply = $ws->recv();
    $ws->close();
}
```

- 类：`WebSocketServer`（`accept/serve/close`）、`WebSocketClient`（`connect/send/sendBinary/recv/ping/close`）、`WebSocketConnection`（`send/sendBinary/ping/pong/recv/close/sendFrame`）。
- 辅助函数：`websocket_accept_key/generate_key/encode_frame`；内置纯 PHP SHA-1。
- 支持握手校验、客户端帧掩码、文本/二进制/Ping/Pong/Close 控制帧、分片合并。

### Redis 与 PDO (SQLite/MySQL)

```php
$db = new PDO('sqlite:' . __DIR__ . '/app.db');          // 文件库
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->exec('CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, qty INTEGER)');
$ins = $db->prepare('INSERT INTO items (name, qty) VALUES (?, ?)');
$ins->execute(['apple', 5]);
$sel = $db->prepare('SELECT id, name, qty FROM items WHERE qty >= ? ORDER BY qty ASC LIMIT 10');
$sel->execute([3]);
$rows = $sel->fetchAll(PDO::FETCH_ASSOC);

$db->beginTransaction();
$db->exec("UPDATE items SET qty = 7 WHERE name = 'apple'");
$db->commit();

$mem = new PDO('sqlite::memory:');                        // 内存库

$redis = new Redis();
$redis->connect('127.0.0.1', 6379, 1.0);
$redis->set('visits', 1, ['ex' => 60]);
$redis->incr('visits');

$mysql = new PDO('mysql:host=127.0.0.1;port=3306;dbname=app;charset=utf8mb4', 'user', 'password');
$query = $mysql->prepare('SELECT id, name FROM items WHERE id = :id');
$query->execute(['id' => 1]);
$row = $query->fetch(PDO::FETCH_ASSOC);

$localMysql = new PDO('mysql:unix_socket=/run/mysqld/mysqld.sock;dbname=app', 'user', 'password');
```

- 类：`PDO`、`PDOStatement`、`PDOException`。
- 支持 DSN：`sqlite:<path>`、`sqlite::memory:` 与 MySQL TCP (`host=...;port=...`) / Unix socket (`unix_socket=...`)；`PDO::getAvailableDrivers()` / `pdo_drivers()` 返回 `['sqlite', 'mysql']`。
- 方法：`prepare/query/exec/quote/lastInsertId/beginTransaction/commit/rollBack/inTransaction/setAttribute/getAttribute/errorCode/errorInfo`。
- `PDOStatement`：`bindValue/bindParam/execute($params)/fetch($mode)/fetchAll($mode)/fetchColumn($col)/rowCount/columnCount/setFetchMode/errorCode/errorInfo`；支持占位符 `?` 与 `:name`。MySQL 的 `prepare/execute` 使用 `COM_STMT_PREPARE/COM_STMT_EXECUTE` 与二进制结果行；`query/exec` 使用 `COM_QUERY`。支持事务、错误信息、行数/插入 ID 和常见整数、浮点、字符串及时间列。
- 支持 SQL：`CREATE TABLE`、`DROP TABLE`、`INSERT`、`SELECT`（`WHERE`/`ORDER BY`/`LIMIT`/`OFFSET`、列投影/别名）、`UPDATE`、`DELETE`、`BEGIN/COMMIT/ROLLBACK`；表达式支持整数运算、比较、`AND/OR/NOT`、`IS NULL`、`LIKE`。
- 文件库以 JSON 文件保存在 DSN 路径旁（`<path>.<table>.json`）。
- Redis 提供 `Redis`（RESP2 常用命令）、`RedisCluster`（CRC16 槽路由及 MOVED/ASK 重定向）、`RedisArray`（按键分片）和 `RedisSentinel`（主节点发现）的初步实现。
- 限制：SQLite 内置引擎无 JOIN、聚合、索引、UNIQUE/FOREIGN KEY 约束，不与 SQLite C 库文件格式互通。TLS 已实现客户端与服务端完整状态机：TLS 1.3（TLS_AES_128_GCM_SHA256 / X25519，含增量 Transcript Hash、HelloRetryRequest、PSK 会话恢复与 0-RTT early data、NewSessionTicket 生命周期校验/KeyUpdate、闭式告警）与 TLS 1.2（ECDHE_RSA/ECDHE_ECDSA + AES-128-GCM-SHA256、PRF、ClientKeyExchange、ChangeCipherSpec、session_id 会话恢复与 OCSP stapling）；CertificateVerify 支持 `rsa_pss_rsae_sha256`、`ecdsa_secp256r1_sha256`、`ecdsa_secp384r1_sha384`（P-256/P-384 纯 PHP 有限域与 ECDSA 实现），并支持双向客户端证书认证（mTLS，校验 clientAuth EKU）；证书链支持无序中间证书 issuer 搜索与回溯、AKI/SKI、BasicConstraints/pathLen、KeyUsage、EKU、NameConstraints（DNS/IP/email/directoryName 子树匹配）、有效期、未知关键扩展，以及 OCSP stapling / OCSP GET 与 CRL 吊销检查（`verify_revocation` 开启时 fail-closed）；`ssl://`/`tls://` 流、`stream_socket_enable_crypto()`、`Http::request()` 与 cURL HTTPS（含 `CURLOPT_SSLCERT`/`CURLOPT_SSLKEY`）已打通；PDO MySQL 通过 `PDO::MYSQL_ATTR_SSL_CA`/`SSL_CERT`/`SSL_KEY`/`SSL_VERIFY_SERVER_CERT` 在 SSLRequest 后升级 TLS 并校验服务器证书；Windows PE 下通过 CryptoAPI `CertOpenSystemStoreW` 自动加载系统 ROOT 根证书库（无需显式 `cafile`），Linux 下加载 `/etc/ssl/certs/ca-certificates.crt` 等系统 CA bundle。HTTP/2：`Http::request()`（以及复用它的 `curl_*`）在 HTTPS 握手时通过 ALPN 提供 `h2,http/1.1`，协商为 `h2` 时使用内置 HTTP/2 客户端（连接前导、SETTINGS/HEADERS/CONTINUATION/DATA/PING/WINDOW_UPDATE/GOAWAY、HPACK 静态/动态表与 RFC 7541 Huffman 编解码、请求/响应体分帧与流量控制、trailers/1xx），否则回退 HTTP/1.1；明文支持 h2c 先验知识（`['http2' => 'prior']`）与 HTTP/1.1 `Upgrade: h2c`（`['http2' => 'upgrade']`，失败回退 HTTP/1.1）；`Http::multi()` 与 `curl_multi_*` 将同源请求复用到一条 HTTP/2 连接并并发多路复用（HTTPS 与明文 h2c 均支持）；`HttpServer` 原生支持 h2c 服务端（连接前导嗅探 + Upgrade，自动 HTTP/1.1 兼容）；cURL 支持 `CURL_HTTP_VERSION_1_0`/`1_1`/`2_0`/`2TLS`/`2_PRIOR_KNOWLEDGE`/`2_3`/`3ONLY`、`CURLINFO_HTTP_VERSION`（1.1→2、2.0→3、3.0→4）与 `curl_version()['features']` 的 `CURL_VERSION_HTTP2`/`CURL_VERSION_HTTP3` 位；服务端推送：客户端 `['push' => true|callable]` 接收 `PUSH_PROMISE`（结果入 `pushes` 数组），服务端经回调返回值的 `push` 键或 `HttpRequest::push()` 发起；CONNECT：客户端 `Http::connect()` 支持 HTTP/1.1 与 HTTP/2 隧道（h2 经 `:method: CONNECT`，HTTP/1.1 经传统 CONNECT 方法），返回 `HttpTunnel`（`read`/`write`/`close`）；TLS 1.3 会话恢复（PSK/NewSessionTicket/binder）与 OpenSSL 互通。HTTP/3：`['http3' => true]` 或 `CURL_HTTP_VERSION_3` 走内置 QUIC 客户端（RFC 9000/9001/9114/9204：X25519+AES-128-GCM、Initial/Handshake/1-RTT 密钥分级、CRYPTO/STREAM/ACK/CONNECTION_CLOSE/PATH_CHALLENGE/PATH_RESPONSE 帧、真实 ACK 范围、QPACK 动态表与 Huffman），对 aioquic/Go 等标准服务器互通；支持 TLS 1.3 会话恢复与 0-RTT early data（客户端解析服务器 NewSessionTicket 并在后续连接自动 resume；当票据允许 0-RTT 且记忆的传输参数满足流控时，请求在首个飞行包即经 0-RTT 密钥发出，与 aioquic 服务器互通）；支持 QUIC 连接迁移（PATH_CHALLENGE/PATH_RESPONSE 双向路径探测）；HTTP/3 仅支持 HTTPS 且无回退。限制：`HttpServer` 只提供明文 h2c 服务端（TLS 仍需 `stream_socket_server('tls://...')`；HTTP/3 服务端由 `Http3Server` 提供，支持无 0-RTT 的 PSK 会话恢复（握手完成后经 1-RTT CRYPTO 签发 NewSessionTicket，客户端按 `h3|host:port` 缓存并在后续连接自动 resume；请求对象 `resumed` 字段标识恢复会话；支持 0-RTT early data（服务器 NewSessionTicket 携带 early_data 扩展，客户端按记忆的服务器传输参数在首个飞行包中即发送 H3 控制流与请求，服务器以单次票据防重放校验后解密 0-RTT 包并对端 ACK）；支持连接迁移（RFC 9000 §9 PATH_CHALLENGE/PATH_RESPONSE 路径探测，客户端 `['migrate' => true]` 切换本地 UDP 端口后继续同一 QUIC 连接，服务器探测新对端地址后再切换路径，请求对象 `migrated` 字段标识迁移后的连接））；HTTP/2 客户端不发送 `PRIORITY` 帧（RFC 9113 已弃用）；HTTP/3 编码端不向动态表写入条目（仅静态表与字面量编码，解码端完整支持对端动态表）；纯 PHP TLS 的 AES-GCM 解密/加密较慢（每 16KB TLS 记录约 1 秒，大响应需放宽 `timeoutMs`）；吊销检查依赖可访问的 OCSP/CRL HTTP 服务。IPv6：`fsockopen`/`stream_socket_client`/`stream_socket_server`/`Socket` 支持 `[::1]` 等 IPv6 字面量、AAAA DNS 解析（Windows `AF_INET6=23`，Linux `AF_INET6=10`）、IPv6 SAN 证书校验（`peer_name='::1'`）以及 `http://[::1]:port/`、`https://[::1]:port/`、PDO MySQL `host=::1`。Redis 客户端仍未完整兼容 phpredis：仅支持 TCP/RESP2，Cluster 支持 CLUSTER SLOTS 槽映射、MOVED/ASK 多跳重定向与槽查询 API，但完整槽迁移/故障转移、Array/Sentinel 的选项、多键语义及扩展 API 尚不完整。

---

示例见 `tests/fixtures/net_server.php`、`tests/fixtures/net_client.php`；`tests/selftest.php` 中的 `native_socket_loopback`、`pdo_sqlite_engine`、`redis_wire_protocol`、`redis_cluster_array_sentinel`、`pdo_mysql_wire_protocol`、`pdo_mysql_binary_prepared`、`pdo_mysql_unix_socket`、`pdo_mysql_caching_sha2_full_auth`、`openssl_aes_gcm`、`unpack_ieee_float`、`net_socket_http_curl_websocket` 为端到端回归用例；TLS 1.3 真实服务端互通验证见 `tests/tls_interop.sh`，Linux(ELF) 互通见 `tests/tls_interop_linux.sh`（先在宿主执行 `bin/aot compile ... --target elf` 生成 `tests/_tls_client_linux` / `tests/_tls_server_linux`），证书生成脚本为 `tests/gen_tls_certs.sh`。

## 平台 I/O 多路复用：epoll 与 WSAPoll

网络就绪等待在两端使用各自平台的原生事件多路复用接口，**不再使用 `select()`**：

| 平台 | 套接字就绪等待（`__aot_sock_poll` / `Socket::poll`） | 普通文件描述符/管道等待（`EventLoop::watchFile` / `waitReadable` / `__aot_poll_wait`） |
|------|------------------------------------------------------|--------------------------------------------------------------------------------------------|
| Linux ELF | **epoll**：`epoll_create1`（syscall 291）延迟创建常驻 epoll 实例 `__aot_epoll_fd`；每次 poll 用 `epoll_ctl(EPOLL_CTL_ADD)`（syscall 233）注册目标 fd、`epoll_wait`（syscall 232）等待 `EPOLLIN/EPOLLERR/EPOLLHUP`、返回前 `epoll_ctl(EPOLL_CTL_DEL)` 移除，避免常驻实例串扰其他调用 | `poll` 系统调用（syscall 7）：普通文件/管道/终端并非全部适合 epoll（普通文件加入 epoll 会返回 `EPERM`），因此通用描述符仍走 `poll` |
| Windows PE | **WSAPoll**：从 `ws2_32.dll` 导入 `WSAPoll`；构造单个 `WSAPOLLFD{SOCKET fd; SHORT events; SHORT revents;}`，事件 `POLLRDNORM|POLLRDBAND`（`0x0300`），返回后检查 `POLLRDNORM|POLLRDBAND|POLLERR|POLLHUP`；超时为毫秒 `INT`；错误经 `WSAGetLastError()` | 文件/管道句柄不是套接字，`WSAPoll` 不适用：使用 kernel32 `CreateFileA/PeekNamedPipe/WaitForSingleObject/CloseHandle` 实现可读等待与多句柄轮询 |

实现要点：

- `src/Compiler/SocketRuntime.php` 的 `emitPoll()` 分别生成 ELF 与 PE 两套机器码；PE 导入表包含 `WSAPoll`，不再导入 `select`。
- `rt_sock_poll` 返回值（标签整数）：`1` 可读、`0` 超时、`-1` 出错；错误码存于 `__aot_sock_errno`，可由 `socket_last_error()/socket_strerror()` 获取。
- Linux epoll 使用常驻实例并在每次调用结束后删除注册；epoll 事件为水平触发，`EPOLLIN` 表示可读/可 accept。
- 编译产物的可执行文件可直接运行验证：PE 导入表包含 `WSAPoll`；ELF 机器码包含 `epoll_create1/epoll_ctl/epoll_wait` 系统调用。
- 复现验证：
  ```bash
  php tests/selftest.php --shard=0/8       # 含 native_socket_loopback / net_socket_http_curl_websocket
  php bin/aot compile your_socket_test.php --target linux -o /tmp/sock_test
  # 在 Linux/WSL 中执行 /tmp/sock_test
  ```

---

## 自托管、测试与编译性能

### 自托管（Full bootstrap）

编译器自身源码（`src/Compiler` + `vendor/nikic/php-parser` 全库，约 255 个 require）可被自身编译为原生程序，并完成三阶段字节级固定点：

1. `stage0`：宿主机 PHP 运行编译器，编译 `tests/_stage1_full.php` → `stage1.exe`
2. `stage1.exe` 编译同一文件 → `stage2.exe`
3. `stage2.exe` 再编译同一文件 → `stage3.exe`

三份产物 MD5 一致；自编译耗时约数秒、工作集约 0.8GB（视版本与优化变化）。相关脚本：`tests/_build_stage1.php`、`tests/_stage1_full.php`。

### 自测

```bash
php tests/selftest.php                    # 全量 1230 个用例（默认自动多进程分片并行）
AOT_SELFTEST_SHARDS=16 php tests/selftest.php  # 指定并行度，1 表示串行
php tests/selftest.php --shard=0/8        # 手动跑单片（CI 并行方式）
AOT_SELFTEST_TIMINGS=1 php tests/selftest.php   # 阶段计时
php tests/bench_compile.php 3             # 编译基准
```

覆盖范围包括语法/表达式/控制流、类与接口、trait/枚举/属性钩子/readonly、闭包/生成器/`yield from`、异常/`finally`、引用与属性引用盒、数组 COW 与解构、标准库、异步 Future/Channel/Task/EventLoop、线程与同步、原生 socket 回环、HTTP/cURL/WebSocket 端到端、Redis/PDO 文件/内存与 MySQL wire-protocol、命名空间、include/require、自举相关回归等。

### 编译性能与内存

- 运行时注入按需解析：核心声明与 `async/thread/net/pdo` 分组 AST 静态缓存，只解析程序引用到的分组。
- 标准库按需解析：`Stdlib` 仅建立轻量索引，按可达性逐个解析函数体；不可达函数不占编译内存、不生成代码。
- 基准参考（具体数值随机器变化）：`tests/bench_compile.php 3` 总编译耗时约 2.2s（15 fixtures × 3 次），峰值内存约 30MB；小示例冷编译约 0.14s、峰值约 18MB。

---

## 项目结构

```
bin/aot                      CLI 入口
src/Backend/
  Buffer.php                 字节缓冲（小端读写、原地补丁）
  X64.php                    x86-64 指令编码器与标签重定位
  PE.php                     PE32+ 封装与导入表
  ELF.php                    静态 ELF64 封装
  HostLink.php               链接期重定位（哈希索引）
src/Compiler/
  Compiler.php               AST → 机器码主编译器
  Runtime.php                机器码运行时辅助函数（值/数组/字符串/GC/文件/描述符等）
  PdoRuntime.php             SQLite 引擎、MySQL wire-protocol 与 PDO 接口
  RedisRuntime.php           RESP2 Redis 客户端
  SocketRuntime.php          原生 socket 机器码 helper（Winsock / Linux syscall）
  Stdlib.php                 以受支持 PHP 子集编写的标准库（按需按函数解析）
  AsyncRuntime.php           协程/异步运行时（Future/Task/Channel/EventLoop）
  ThreadRuntime.php          线程与同步（Thread/Mutex/Condvar/Atomic/ThreadLocal）
  NetRuntime.php             Socket/HTTP/cURL/WebSocket PHP 子集运行时
  PdoRuntime.php             内置 SQLite 兼容引擎与 PDO 接口
  Scope.php / Value.php / DataSection.php
tests/
  selftest.php               端到端自测
  smoke_pe.php               最小 PE 冒烟测试
  _stage1_full.php / _build_stage1.php  自托管三阶段构建脚本
  fixtures/                  示例程序与网络夹具
```

## 扩展指引

- **新增表达式/语句**：在 `Compiler::compileExpr()` / `compileStatement()` 增加 AST 分支，结果约定放入 `RAX`（标签值），标签用 `Scope::label()` 保持唯一。
- **新增运行时 helper**：在 `src/Compiler/Runtime.php` 的 `emit()` 中加入机器码发射，并在 `Runtime::imports()` 登记所需系统 DLL 函数（PE）或直接使用 Linux syscall（ELF）。
- **新增运行时类/函数组**：在对应 `*Runtime.php` 的 `source()` 中编写受支持 PHP 子集代码；如为新分组，在 `Compiler::injectedSymbolMaps()` / `injectBuiltinExceptions()` 注册组名与前缀映射。
- **新增目标平台**：在 `src/Backend/` 实现平台封装/布局，在 `Compiler` 中提供该平台的 ABI/syscall 运行时分支。
- **新增标准库函数**：在 `Stdlib.php` 的 `SOURCE` 中以受支持 PHP 子集实现，顶层 `function name(...)` 定义会被索引并在调用时按需解析。
