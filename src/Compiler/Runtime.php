<?php

namespace Aot\Compiler;

use Aot\Backend\X64;

/**
 * Native runtime helpers emitted as x86-64 machine code by the same encoder.
 * Keeps the toolchain 100% PHP.
 *
 * Win64 ABI: RCX,RDX,R8,R9 carry the first four args; RAX returns.
 * At function entry RSP = 8 (mod 16).
 *   - Leaf helpers (no prologue) reserve 40 bytes before a CALL to align to 16.
 *   - Framed helpers (push rbp) are already 16-aligned; they reserve an extra
 *     32 bytes before a CALL so the 32-byte shadow space never overlaps locals.
 */
final class Runtime
{
    /** @var string 'pe' | 'elf' — selects OS-specific leaf helpers. */
    private static $target = 'pe';

    public static function imports(string $target = 'pe'): array
    {
        if ($target === 'elf') return [];
        return [
            'GetProcessHeap' => 'kernel32.dll',
            'HeapAlloc'      => 'kernel32.dll',
            'HeapReAlloc'    => 'kernel32.dll',
            'HeapFree'       => 'kernel32.dll',
            'ExitProcess'    => 'kernel32.dll',
            'CreateFileA'    => 'kernel32.dll',
            'ReadFile'       => 'kernel32.dll',
            'WriteFile'      => 'kernel32.dll',
            'GetFileSize'    => 'kernel32.dll',
            'CloseHandle'    => 'kernel32.dll',
            'GetCommandLineA'=> 'kernel32.dll',
            'GetCurrentDirectoryA' => 'kernel32.dll',
            'GetFullPathNameA' => 'kernel32.dll',
            'lstrlenA'       => 'kernel32.dll',
            'printf'         => 'msvcrt.dll',
            'fflush'         => 'msvcrt.dll',
            'memcpy'         => 'msvcrt.dll',
        ];
    }

    public static function emit(X64 $asm, DataSection $data, string $target = 'pe'): void
    {
        self::$target = $target;

        // Writable globals used by the exception machinery. They live in the
        // appended user-data area of the (writable) data section.
        $data->add(str_repeat("\0", 8), '__aot_handler_head');
        $data->add(str_repeat("\0", 8), '__aot_exc');
        // Interned single-byte strings (256 pointers, filled lazily by
        // rt_str_slice): makes `$s[$i]` / 1-byte substr allocation-free,
        // which matters for byte-wise scanners such as the tokenizer.
        $data->add(str_repeat("\0", 2048), '__aot_char_table');
        // Debug: cumulative bytes requested through rt_alloc (read via __aot_mem).
        $data->add(str_repeat("\0", 8), '__aot_mem_total');
        $data->add(str_repeat("\0", 8), '__aot_cow_bytes');
        $data->add(str_repeat("\0", 8), '__aot_cow_count');
        // Bump arena for fixed-size heap blocks (array headers+inline entries,
        // objects, closures, boxes). These blocks are never HeapReAlloc'ed, so
        // carving them from large chunks removes the per-allocation allocator
        // header/rounding and the HeapAlloc call on the hot allocation path.
        // Reallocatable buffers (strings, standalone array entries) keep using
        // rt_alloc (HeapAlloc).
        $data->add(str_repeat("\0", 8), '__aot_bump_cur');
        $data->add(str_repeat("\0", 8), '__aot_bump_end');
        // Linux mmap bump arena (unused on PE).
        $data->add(str_repeat("\0", 8), '__aot_linux_cur');
        $data->add(str_repeat("\0", 8), '__aot_linux_end');
        // Linux argv (argc + pointer to the kernel argv array), saved at entry.
        if (self::$target === 'elf') {
            $data->add(str_repeat("\0", 8), '__aot_argc');
            $data->add(str_repeat("\0", 8), '__aot_argv');
        }

        self::emitExitCode($asm);
        self::emitExit($asm);
        self::emitAlloc($asm);
        self::emitRealloc($asm);
        self::emitAllocBump($asm);
        self::emitFreeBump($asm);
        self::emitOsHelpers($asm);
        self::emitMemTotal($asm);
        self::emitPrint($asm, $data);
        self::emitNewString($asm);
        self::emitConcat($asm);
        self::emitAppend($asm);
        self::emitPlus($asm);
        self::emitPatchI32($asm);
        self::emitStringLen($asm);
        self::emitPackHelpers($asm);
        self::emitArrayNew($asm);
        self::emitArrayCursor($asm);
        self::emitKeyEq($asm);
        self::emitArrayFindKey($asm);
        self::emitArrayGet($asm);
        self::emitArraySet($asm);
        self::emitArrayLen($asm);
        self::emitArrayKeyAt($asm);
        self::emitArrayValAt($asm);
        self::emitArrayRawAt($asm);
        self::emitArrayRefAt($asm);
        self::emitArrayAppend($asm);
        self::emitArrayAppendArr($asm);
        self::emitArrayExtend($asm, $data);
        $namedArgError = $data->addCString(
            'Named arguments from unpacked arrays are not supported by dynamic calls',
            'err_dynamic_unpack_named'
        );
        self::emitApplyFn($asm, $data, $namedArgError);
        self::emitApplyMeth($asm, $data, $namedArgError);
        self::emitEq($asm);
        self::emitEqv($asm);
        self::emitIdentical($asm);
        self::emitStrToInt($asm);
        self::emitCompare($asm);
        self::emitPow($asm);
        self::emitTypeOf($asm);
        self::emitDimGet($asm);
        self::emitStrSlice($asm);
        self::emitOrd($asm);
        self::emitByte($asm);
        self::emitChr($asm);
        self::emitStrPos($asm);
        self::emitStrEqCStr($asm);
        self::emitFileIO($asm);
        self::emitArrayHas($asm);
        self::emitDimIsset($asm);
        self::emitArrayPop($asm);
        self::emitArrayLastKey($asm);
        self::emitArrayPopFix($asm);
        self::emitArrayUnset($asm);
        self::emitObjectNew($asm);
        self::emitCloneObject($asm);
        self::emitClosureNew($asm);
        self::emitBoxArg($asm);
        self::emitBoxEnsure($asm);
        self::emitShare($asm);
        self::emitEnsureOwned($asm);
        self::emitRelease($asm);
        self::emitArrayCow($asm);
        self::emitArraySetRaw($asm);
        self::emitToBool($asm);
        self::emitToString($asm, $data);
        self::emitTryPush($asm);
        self::emitTryPop($asm);
        self::emitThrow($asm);
        self::emitDispatch($asm);
        self::emitMethodMissing($asm);
        GeneratorRuntime::emit($asm, $data);
    }

    /**
     * Virtual dispatch: RAX = tagged class id, R10 = method slot index.
     * Returns the target code address in RAX. The class table and each
     * per-class vtable store signed offsets relative to their bases (the
     * vtable entries are relative to rt_dispatch itself), so the tables are
     * position independent and need no loader relocations.
     */
    private static function emitDispatch(X64 $asm): void
    {
        $asm->label('rt_dispatch');
        $asm->sarImm(X64::RAX, 1);                 // 1-based class id
        $asm->leaRip(X64::RCX, '__aot_class_table');
        $asm->movRScaled0(X64::R11, X64::RCX, X64::RAX, 8); // table[id] = vtable offset
        $asm->addRR(X64::RCX, X64::R11);           // RCX = &vtable[0]
        $asm->movRScaled0(X64::R11, X64::RCX, X64::R10, 8); // vtable[slot] = delta
        $asm->leaRip(X64::RAX, 'rt_dispatch');
        $asm->addRR(X64::RAX, X64::R11);
        $asm->ret();
    }

    /** Called when a virtual method slot is empty for the receiver's class. */
    private static function emitMethodMissing(X64 $asm): void
    {
        $asm->label('rt_method_missing');
        $asm->subImm(X64::RSP, 40);
        $asm->movImm(X64::RCX, 255);
        $asm->call('rt_os_exit');
        $asm->int3();
    }

    // ---------------------------------------------------------------------
    // Exception handler stack.
    //
    // A handler node is a 96-byte heap block:
    // [prev][ordinary target][savedRsp][savedRbp][r12][r13][r14][r15]
    // [rbx][rsi][rdi][close continuation].
    // The head pointer lives in __aot_handler_head. rt_throw deliberately
    // selects only the ordinary target at offset 8; the close continuation at
    // offset 88 is reserved for a separate generator-close unwinder and is
    // currently stored as zero by all active call sites.
    // ---------------------------------------------------------------------
    private static function emitTryPush(X64 $asm): void
    {
        $asm->label('rt_try_push');
        // Caller uses the standard "sub rsp,32; call; add rsp,32" pattern, so
        // the caller's stable RSP is entry_RSP + 8 (return addr) + 32.
        $asm->movRR(X64::RAX, X64::RSP);
        $asm->addImm(X64::RAX, 40);
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);            // handler target
        $asm->movToBp(-16, X64::RAX);           // caller stable RSP
        $asm->movRFromMem(X64::R10, X64::RBP, 0); // caller RBP ([rbp+0]; mod=01)
        $asm->movToBp(-24, X64::R10);
        $asm->movToBp(-40, X64::RDX);           // preserve close continuation across allocator call

        $asm->movImm(X64::RCX, Value::HANDLER_NODE_SIZE); // 12 qwords
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-32, X64::RAX);           // node

        $asm->movRFromBp(X64::R10, -32);        // node
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromMem0(X64::RAX, X64::R11); // old head
        $asm->movMem0FromR(X64::R10, X64::RAX); // node[0] = old head
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_TARGET_OFFSET, X64::RAX);  // node[1] = target
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RSP_OFFSET, X64::RAX); // node[2] = rsp
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RBP_OFFSET, X64::RAX); // node[3] = rbp
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_R12_OFFSET, X64::R12);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_R13_OFFSET, X64::R13);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_R14_OFFSET, X64::R14);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_R15_OFFSET, X64::R15);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RBX_OFFSET, X64::RBX);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RSI_OFFSET, X64::RSI);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RDI_OFFSET, X64::RDI);
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_CLOSE_OFFSET, X64::RAX); // reserved close continuation
        $asm->movMem0FromR(X64::R11, X64::R10); // head = node

        $asm->movRR(X64::RAX, X64::R10);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitTryPop(X64 $asm): void
    {
        // Leaf helper; preserves RAX so a pending return value survives.
        $asm->label('rt_try_pop');
        $asm->leaRip(X64::R10, '__aot_handler_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_try_pop_done');
        $asm->movRFromMem32(X64::R11, X64::R11, Value::HANDLER_PREV_OFFSET);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->label('rt_try_pop_done');
        $asm->ret();
    }

    private static function emitThrow(X64 $asm): void
    {
        $asm->label('rt_throw');
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movMem0FromR(X64::R10, X64::RCX); // save thrown value
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromMem0(X64::R10, X64::R11); // node
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_throw_uncaught');

        // Pop the handler before transferring control.
        $asm->movRFromMem32(X64::RDX, X64::R10, Value::HANDLER_PREV_OFFSET); // prev
        $asm->movMem0FromR(X64::R11, X64::RDX);

        // Restore callee-saved registers and frame pointers from the node.
        $asm->movRFromMem32(X64::RAX, X64::R10, Value::HANDLER_TARGET_OFFSET);   // target
        $asm->movRFromMem32(X64::R12, X64::R10, Value::HANDLER_SAVED_R12_OFFSET);
        $asm->movRFromMem32(X64::R13, X64::R10, Value::HANDLER_SAVED_R13_OFFSET);
        $asm->movRFromMem32(X64::R14, X64::R10, Value::HANDLER_SAVED_R14_OFFSET);
        $asm->movRFromMem32(X64::R15, X64::R10, Value::HANDLER_SAVED_R15_OFFSET);
        $asm->movRFromMem32(X64::RBX, X64::R10, Value::HANDLER_SAVED_RBX_OFFSET);
        $asm->movRFromMem32(X64::RSI, X64::R10, Value::HANDLER_SAVED_RSI_OFFSET);
        $asm->movRFromMem32(X64::RDI, X64::R10, Value::HANDLER_SAVED_RDI_OFFSET);
        $asm->movRFromMem32(X64::RBP, X64::R10, Value::HANDLER_SAVED_RBP_OFFSET);
        $asm->movRFromMem32(X64::RSP, X64::R10, Value::HANDLER_SAVED_RSP_OFFSET);
        $asm->jmpReg(X64::RAX);

        $asm->label('rt_throw_uncaught');
        $asm->movImm(X64::RCX, 255);
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_os_exit');
        $asm->addImm(X64::RSP, 40);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_to_string(tagged in RCX) -> tagged string in RAX
    // Converts any tagged value to its PHP string representation. Integers get
    // decimal conversion via a stack buffer; other types map to fixed labels.
    // ---------------------------------------------------------------------
    private static function emitToString(X64 $asm, DataSection $data): void
    {
        $data->addCString('0', 's_zero');

        $asm->label('rt_to_string');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 80);                 // 64-byte digit buffer + align

        // A reference box is an implementation detail, not a PHP object.
        // Unwrap it before scalar/heap-type dispatch so string coercion of
        // foreach-by-reference values and array buckets sees the real value.
        // Only aligned heap pointers may be dereferenced. Tagged integers
        // can be numerically larger than 16, so a magnitude check is unsafe.
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rts_unbox_done');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rts_unbox_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rts_unbox_done');
        $asm->movRFromMem32(X64::RCX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->label('rts_unbox_done');
        $asm->movToBp(-8, X64::RCX);                // save unboxed tagged arg

        // Is it an integer?
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rts_int');

        // Immediates & heap types.
        $asm->cmpImm(X64::RCX, Value::NULL_);
        $asm->je('rts_null');
        $asm->cmpImm(X64::RCX, Value::TRUE_);
        $asm->je('rts_true');
        $asm->cmpImm(X64::RCX, Value::FALSE_);
        $asm->je('rts_false');
        $asm->cmpImm(X64::RCX, 0);
        $asm->je('rts_null');
        $asm->movRFromMem0(X64::R10, X64::RCX);     // type tag
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rts_string');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rts_array');
        $asm->jmp('rts_object');

        $asm->label('rts_string');                  // already a tagged string
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->jmp('rts_done');

        $asm->label('rts_null');
        // PHP casts null to the empty string, so echo "x", null yields "x".
        $asm->leaRip(X64::RCX, 's_false');
        $asm->movImm(X64::RDX, 0);
        $asm->jmp('rts_newstr');
        $asm->label('rts_true');
        $asm->leaRip(X64::RCX, 's_true');
        $asm->movImm(X64::RDX, 1);
        $asm->jmp('rts_newstr');
        $asm->label('rts_false');
        $asm->leaRip(X64::RCX, 's_false');
        $asm->movImm(X64::RDX, 0);
        $asm->jmp('rts_newstr');
        $asm->label('rts_array');
        $asm->leaRip(X64::RCX, 's_array');
        $asm->movImm(X64::RDX, 5);
        $asm->jmp('rts_newstr');
        $asm->label('rts_object');
        $asm->leaRip(X64::RCX, 's_object');
        $asm->movImm(X64::RDX, 6);

        $asm->label('rts_newstr');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rts_done');

        // ---- integer to decimal ----
        $asm->label('rts_int');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->sarImm(X64::RAX, 1);                  // untag
        $asm->movToBp(-16, X64::RAX);               // n
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rts_int_nonzero');
        // zero -> "0"
        $asm->leaRip(X64::RCX, 's_zero');
        $asm->movImm(X64::RDX, 1);
        $asm->jmp('rts_newstr');
        $asm->label('rts_int_nonzero');
        $asm->movImm(X64::R11, 0);                  // negative flag
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jge('rts_int_loop');
        $asm->neg(X64::RAX);                        // n = abs(n)
        $asm->movToBp(-16, X64::RAX);
        $asm->movImm(X64::R11, 1);
        $asm->label('rts_int_loop');
        $asm->movToBp(-24, X64::R11);               // save neg flag
        // Start the digit buffer at rbp-41 so that writing digits leftward
        // never clobbers the saved locals in [-32,-8] (n, neg flag, ptr).
        // A 20-digit int64 reaches only rbp-61, still inside the 80-byte frame.
        $asm->lea(X64::R9, X64::RBP, -41);          // ptr = &buf[rbp-41]
        $asm->movToBp(-32, X64::R9);                // save ptr base (unused)

        $asm->label('rts_digit_loop');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rts_digit_done');
        $asm->cqo();
        $asm->movImm(X64::R10, 10);
        $asm->idiv(X64::R10);                       // RAX=q, RDX=rem
        $asm->movToBp(-16, X64::RAX);
        $asm->addImm(X64::RDX, 0x30);               // ascii digit in DL
        $asm->movRFromBp(X64::R9, -32);
        $asm->subImm(X64::R9, 1);
        $asm->movByteFromDL(X64::R9);               // *--ptr = digit
        $asm->movToBp(-32, X64::R9);
        $asm->jmp('rts_digit_loop');

        $asm->label('rts_digit_done');
        $asm->movRFromBp(X64::R11, -24);            // neg flag
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rts_int_mkstr');
        $asm->movRFromBp(X64::R9, -32);
        $asm->subImm(X64::R9, 1);
        $asm->movImm(X64::RDX, 0x2D);               // '-'
        $asm->movByteFromDL(X64::R9);
        $asm->movToBp(-32, X64::R9);

        $asm->label('rts_int_mkstr');
        $asm->movRFromBp(X64::R9, -32);             // ptr points at first digit written
        $asm->movRR(X64::RCX, X64::R9);             // src = ptr
        $asm->movRR(X64::RAX, X64::RBP);
        $asm->subRR(X64::RAX, X64::R9);
        $asm->subImm(X64::RAX, 41);                 // len = (rbp-41) - ptr
        $asm->movRR(X64::RDX, X64::RAX);            // len
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);

        $asm->label('rts_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_to_bool(tagged in RCX) -> tagged bool in RAX
    // PHP truthiness: null/false/0/""/"0"/[] are falsy; everything else truthy.
    // ---------------------------------------------------------------------
    private static function emitToBool(X64 $asm): void
    {
        $asm->label('rt_to_bool');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_to_bool_int');              // low bit set -> integer

        $asm->cmpImm(X64::RCX, Value::NULL_);
        $asm->je('rt_to_bool_false');
        $asm->cmpImm(X64::RCX, Value::FALSE_);
        $asm->je('rt_to_bool_false');
        $asm->cmpImm(X64::RCX, Value::TRUE_);
        $asm->je('rt_to_bool_true');

        $asm->movRFromMem0(X64::R10, X64::RCX);   // heap object: read type tag
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_to_bool_string');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_to_bool_array');
        $asm->jmp('rt_to_bool_true');             // object/closure -> truthy

        $asm->label('rt_to_bool_int');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->sarImm(X64::RAX, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_to_bool_true');
        $asm->jmp('rt_to_bool_false');

        $asm->label('rt_to_bool_string');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);   // length
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_to_bool_false');
        $asm->cmpImm(X64::R10, 1);
        $asm->jne('rt_to_bool_true');
        $asm->movRFromMem32(X64::RAX, X64::RCX, 16);  // first byte (NUL-padded)
        $asm->andImm(X64::RAX, 0xFF);
        $asm->cmpImm(X64::RAX, 0x30);                 // '0' -> falsy
        $asm->je('rt_to_bool_false');
        $asm->jmp('rt_to_bool_true');

        $asm->label('rt_to_bool_array');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);   // count
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_to_bool_false');
        $asm->jmp('rt_to_bool_true');

        $asm->label('rt_to_bool_true');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();
        $asm->label('rt_to_bool_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_object_new(propCount tagged in RCX) -> tagged object
    // layout: [type=3][refs][classId][prop0][prop1]...; props start at OBJECT_PROPERTIES_OFFSET
    // ---------------------------------------------------------------------
    private static function emitObjectNew(X64 $asm): void
    {
        $asm->label('rt_object_new');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);

        $asm->sarImm(X64::RCX, 1);              // prop count
        $asm->movToBp(-8, X64::RCX);            // n
        // size = object header + property slots.
        $asm->movRR(X64::R10, X64::RCX);
        $asm->shlImm(X64::R10, 3);
        $asm->addImm(X64::R10, Value::OBJECT_HEADER_SIZE);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);           // obj

        $asm->movImm(X64::R10, Value::TYPE_OBJECT);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movMem0FromR(X64::RAX, X64::R10);  // [obj] = type

        // Every newly allocated object starts with one owning reference.
        // rt_share/rt_release maintain this count across owning value slots;
        // final-release destruction is handled by the later lifecycle layer.
        $asm->movImm(X64::R10, 1);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movMem32FromR(X64::RAX, Value::OBJECT_REFS_OFFSET, X64::R10);

        // Initialise the class-id slot as well: callers publish the concrete
        // class immediately after allocation, but no object header word should
        // contain uninitialised arena memory during that transition.
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movMem32FromR(X64::RAX, Value::OBJECT_CLASS_ID_OFFSET, X64::R10);

        // init props to NULL after the class id.
        $asm->zero(X64::R11);                   // i
        $asm->label('rt_obj_init_loop');
        $asm->movRFromBp(X64::R10, -8);
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jge('rt_obj_init_done');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::R10, X64::R11);
        $asm->shlImm(X64::R10, 3);
        $asm->addImm(X64::R10, Value::OBJECT_PROPERTIES_OFFSET); // props start
        $asm->addRR(X64::R10, X64::RAX);        // &prop[i]
        $asm->movImm(X64::R8, Value::NULL_);
        $asm->movMem0FromR(X64::R10, X64::R8);
        $asm->addImm(X64::R11, 1);
        $asm->jmp('rt_obj_init_loop');
        $asm->label('rt_obj_init_done');

        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_clone_object(object in RCX) -> shallow copy in RAX
    // Copies the classId and all property slots. The property count comes
    // from __aot_class_props[classId], emitted alongside the dispatch tables.
    // ---------------------------------------------------------------------
    private static function emitCloneObject(X64 $asm): void
    {
        $asm->label('rt_clone_object');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);            // src object
        $asm->movRFromMem32(X64::RAX, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET); // tagged class id
        $asm->sarImm(X64::RAX, 1);              // class id
        $asm->leaRip(X64::R10, '__aot_class_props');
        $asm->movRScaled0(X64::R11, X64::R10, X64::RAX, 8);
        $asm->movToBp(-24, X64::R11);           // property count (plain)

        // Allocate the destination object with the same property count.
        $asm->movRR(X64::RCX, X64::R11);
        $asm->shlImm(X64::RCX, 1);
        $asm->orImm(X64::RCX, 1);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_object_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);           // dst object

        // Copy classId + props: (count + 1) qwords starting at OBJECT_CLASS_ID_OFFSET.
        $asm->zero(X64::R11);                   // i = 0
        $asm->label('rt_clone_copy_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jg('rt_clone_copy_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRR(X64::R9, X64::R11);
        $asm->shlImm(X64::R9, 3);
        $asm->addImm(X64::R9, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->addRR(X64::RAX, X64::R9);
        $asm->addRR(X64::R10, X64::R9);
        $asm->movRFromMem0(X64::R8, X64::RAX);
        $asm->movToBp(-32, X64::R10);
        $asm->movRR(X64::RCX, X64::R8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -32);
        $asm->movMem0FromR(X64::R10, X64::RAX);
        $asm->addImm(X64::R11, 1);
        $asm->jmp('rt_clone_copy_loop');
        $asm->label('rt_clone_copy_done');

        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_box_arg(RCX=value) -> RAX = untagged box pointer.
     * Used when binding a by-reference parameter: an already-boxed argument
     * (caller passed a reference) is reused so writes propagate; otherwise a
     * fresh local box is allocated so the callee still has reference storage
     * without corrupting a non-box value. Box layout: [type=6][value].
     */
    private static function emitBoxArg(X64 $asm): void
    {
        $asm->label('rt_box_arg');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_box_arg_alloc');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_box_arg_alloc');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_box_arg_alloc');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_box_arg_alloc');
        $asm->movImm(X64::RCX, Value::REF_VALUE_OFFSET + Value::HEAP_HEADER_SIZE);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);           // box ptr
        $asm->movImm(X64::R10, Value::TYPE_REF);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -16);
        $asm->movMem32FromR(X64::R10, Value::REF_VALUE_OFFSET, X64::RAX);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_box_ensure(RCX=raw slot value) -> RAX=box pointer.
     * If RCX already holds a TYPE_REF box pointer it is returned unchanged
     * (idempotent boxing, safe to execute again on loop iterations or static
     * storage), otherwise a fresh box is allocated holding the value.
     */
    private static function emitBoxEnsure(X64 $asm): void
    {
        $asm->label('rt_box_ensure');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_box_ensure_new');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_box_ensure_new');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_box_ensure_new');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_box_ensure_new');
        $asm->movImm(X64::RCX, Value::REF_VALUE_OFFSET + Value::HEAP_HEADER_SIZE);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::R10, Value::TYPE_REF);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movRFromBp(X64::R11, -8);
        $asm->movMem32FromR(X64::RAX, Value::REF_VALUE_OFFSET, X64::R11);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_share(RCX=tagged value) -> RAX=same value.
     * Records one more owner of an array, string, or object value (refs++).
     * Counters saturate at their maximum and then become immortal, avoiding
     * wraparound into a false unique-owner state. Other values pass through.
     * Leaf helper: clobbers only RAX/R10/RCX.
     * String refs live at [obj+17+len] (after the NUL terminator); array refs
     * at [obj+40].
     */
    private static function emitShare(X64 $asm): void
    {
        $asm->label('rt_share');
        $asm->movRR(X64::RAX, X64::RCX);
        // Tagged integers (low bit 1) can never own heap payloads; check that
        // first so the overwhelmingly common integer store exits in 3 insns.
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_share_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_share_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_share_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je('rt_share_object');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_share_array');
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_share_done');
        // String: refs at ptr + len + 17. Only RAX/R10/RCX are clobbered.
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);   // len
        $asm->addRR(X64::R10, X64::RCX);
        $asm->addImm(X64::R10, 17);                   // &refs
        $asm->movRFromMem0(X64::RAX, X64::R10);
        // Saturate at UINT64_MAX. A saturated count is treated as immortal:
        // later releases must not make it appear uniquely owned.
        $asm->cmpImm(X64::RAX, -1);
        $asm->je('rt_share_string_saturated');
        $asm->addImm(X64::RAX, 1);
        $asm->movMem0FromR(X64::R10, X64::RAX);
        $asm->label('rt_share_string_saturated');
        $asm->movRR(X64::RAX, X64::RCX);              // restore return value
        $asm->jmp('rt_share_done');
        $asm->label('rt_share_array');
        $asm->movRFromMem32(X64::R10, X64::RCX, 40);
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_share_array_saturated');
        $asm->addImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, 40, X64::R10);
        $asm->label('rt_share_array_saturated');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->jmp('rt_share_done');
        $asm->label('rt_share_object');
        // Objects are identity values, not COW payloads. Track each owning
        // slot so the final release can become the destructor entry point.
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::OBJECT_REFS_OFFSET);
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_share_object_saturated');
        $asm->addImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, Value::OBJECT_REFS_OFFSET, X64::R10);
        $asm->label('rt_share_object_saturated');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->label('rt_share_done');
        $asm->ret();
    }

    /**
     * rt_ensure_owned(RCX=value): establish one owner only when the value
     * currently has no counted owner. Used when a runtime slot takes a return
     * value whose expression may be a fresh, refs=0 allocation.
     */
    private static function emitEnsureOwned(X64 $asm): void
    {
        $asm->label('rt_ensure_owned');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_ensure_owned_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_ensure_owned_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_ensure_owned_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_ensure_owned_array');
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je('rt_ensure_owned_object');
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_ensure_owned_done');

        // String refs live immediately after the NUL-terminated payload.
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->addRR(X64::R10, X64::RCX);
        $asm->addImm(X64::R10, 17);
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_ensure_owned_done');
        $asm->movImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->jmp('rt_ensure_owned_done');

        $asm->label('rt_ensure_owned_array');
        $asm->movRFromMem32(X64::R10, X64::RCX, 40);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_ensure_owned_done');
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, 40, X64::R10);
        $asm->jmp('rt_ensure_owned_done');

        $asm->label('rt_ensure_owned_object');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::OBJECT_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_ensure_owned_done');
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, Value::OBJECT_REFS_OFFSET, X64::R10);

        $asm->label('rt_ensure_owned_done');
        $asm->ret();
    }

    /**
     * rt_release(RCX=tagged value): drop one owner of an array/string/object.
     * Decrements refs when > 0 (never frees). Saturated counters are immortal
     * and remain saturated, preserving safe sharing after counter exhaustion.
     * Clobbers RAX/R10.
     */
    private static function emitRelease(X64 $asm): void
    {
        $asm->label('rt_release');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_release_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_release_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_release_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je('rt_release_object');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_release_array');
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_release_done');
        // String: refs at ptr + len + 17 (u64).
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->addRR(X64::R10, X64::RCX);
        $asm->addImm(X64::R10, 17);
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_release_done');
        $asm->cmpImm(X64::RAX, -1);
        $asm->je('rt_release_done');                  // saturated => immortal
        $asm->subImm(X64::RAX, 1);
        $asm->movMem0FromR(X64::R10, X64::RAX);
        $asm->jmp('rt_release_done');
        $asm->label('rt_release_array');
        $asm->movRFromMem32(X64::R10, X64::RCX, 40);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_release_done');
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_release_done');                  // saturated => immortal
        $asm->subImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, 40, X64::R10);
        $asm->jmp('rt_release_done');
        $asm->label('rt_release_object');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::OBJECT_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_release_done');
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_release_done');                  // saturated => immortal
        $asm->subImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, Value::OBJECT_REFS_OFFSET, X64::R10);
        // Reclamation/destruction is intentionally a separate phase: the
        // bump allocator cannot free this object. This counter reflects the
        // retain/release operations emitted for owning slots, not reclamation.
        $asm->label('rt_release_done');
        $asm->ret();
    }

    /**
     * rt_array_cow(RCX=tagged value) -> RAX=value safe to mutate in place.
     * If the value is an array with refs <= 1 it is returned unchanged.
     * Otherwise the header and entries are copied (refs=1 for the new owner,
     * old refs decremented by one), nested array element values are shared,
     * and the fresh array pointer is returned.
     */
    private static function emitArrayCow(X64 $asm): void
    {
        $asm->label('rt_array_cow');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_cow_same');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_cow_same');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_array_cow_same');

        $asm->movToBp(-8, X64::RCX);              // old header
        $asm->movRFromMem32(X64::R10, X64::RCX, 40);
        $asm->movToBp(-16, X64::R10);             // old refs
        $asm->cmpImm(X64::R10, 1);
        $asm->jle('rt_array_cow_same');

        // Allocate the copy's header (64 bytes).
        $asm->movImm(X64::RCX, 64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);             // new header

        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RAX, X64::R10, 8);
        $asm->movToBp(-40, X64::RAX);             // count
        $asm->movRFromMem32(X64::RAX, X64::R10, 16);
        $asm->movToBp(-48, X64::RAX);             // capacity
        $asm->movRFromMem32(X64::RAX, X64::R10, 24);
        $asm->movToBp(-72, X64::RAX);             // old entries
        $asm->movRFromMem32(X64::RAX, X64::R10, 32);
        $asm->movToBp(-56, X64::RAX);             // cursor
        $asm->movRFromMem32(X64::RAX, X64::R10, 48);
        $asm->movToBp(-64, X64::RAX);             // nextKey

        // Allocate the copy's entries buffer (capacity * 16).
        $asm->movRFromBp(X64::RCX, -48);
        $asm->shlImm(X64::RCX, 4);
        $asm->leaRip(X64::R10, '__aot_cow_bytes');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->leaRip(X64::R10, '__aot_cow_count');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->addImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-32, X64::RAX);             // new entries

        // Copy count entries (16 bytes each).
        $asm->movRFromBp(X64::R8, -32);           // new entries base
        $asm->movRFromBp(X64::R9, -72);           // old entries base
        $asm->movImm(X64::R11, 0);                // byte offset
        $asm->movRFromBp(X64::R10, -40);
        $asm->shlImm(X64::R10, 4);                // total bytes
        $asm->label('rt_array_cow_cploop');
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jge('rt_array_cow_cpdone');
        $asm->movRR(X64::RAX, X64::R9);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromMem32(X64::RDX, X64::RAX, 8);
        $asm->movRR(X64::RAX, X64::R8);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movMem0FromR(X64::RAX, X64::RCX);
        $asm->movMem32FromR(X64::RAX, 8, X64::RDX);
        $asm->addImm(X64::R11, 16);
        $asm->jmp('rt_array_cow_cploop');
        $asm->label('rt_array_cow_cpdone');

        // Share array-valued entries: both arrays now own a reference.
        $asm->movImm(X64::R11, 0);                // entry index
        $asm->label('rt_array_cow_shloop');
        $asm->movRFromBp(X64::R10, -40);          // count
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jge('rt_array_cow_shdone');
        $asm->movRFromBp(X64::RCX, -32);          // new entries
        $asm->movRR(X64::RAX, X64::R11);
        $asm->shlImm(X64::RAX, 4);
        $asm->addRR(X64::RCX, X64::RAX);
        // A copied string key is another owner just like its value. Integer
        // keys are immediate tagged values, so rt_share leaves them alone.
        $asm->movRFromMem0(X64::RCX, X64::RCX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -32);
        $asm->movRR(X64::R9, X64::R11);
        $asm->shlImm(X64::R9, 4);
        $asm->addRR(X64::RCX, X64::R9);
        $asm->movMem0FromR(X64::RCX, X64::RAX);
        $asm->movRFromMem32(X64::RCX, X64::RCX, 8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -32);
        $asm->movRR(X64::R9, X64::R11);
        $asm->shlImm(X64::R9, 4);
        $asm->addRR(X64::RCX, X64::R9);
        $asm->movMem32FromR(X64::RCX, 8, X64::RAX);
        $asm->addImm(X64::R11, 1);
        $asm->jmp('rt_array_cow_shloop');
        $asm->label('rt_array_cow_shdone');

        // Fill the new header.
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movImm(X64::R10, Value::TYPE_ARRAY);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movRFromBp(X64::R10, -40);
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);
        $asm->movRFromBp(X64::R10, -48);
        $asm->movMem32FromR(X64::RAX, 16, X64::R10);
        $asm->movRFromBp(X64::R10, -32);
        $asm->movMem32FromR(X64::RAX, 24, X64::R10);
        $asm->movRFromBp(X64::R10, -56);
        $asm->movMem32FromR(X64::RAX, 32, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RAX, 40, X64::R10);
        $asm->movRFromBp(X64::R10, -64);
        $asm->movMem32FromR(X64::RAX, 48, X64::R10);

        // Release the old owner's reference and return the copy.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromBp(X64::R10, -16);
        $asm->subImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RAX, 40, X64::R10);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_array_cow_same');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_array_set_raw(RCX=array, RDX=key, R8=value) -> RAX=array.
     * Copy-on-write detach + overwrite an existing entry with ownership
     * transfer: the value's reference count is NOT bumped (the caller moved
     * its reference into this slot, typically after rt_array_cow on a nested
     * container). Missing keys fall back to a sharing insert.
     */
    private static function emitArraySetRaw(X64 $asm): void
    {
        $asm->label('rt_array_set_raw');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-24, X64::R8);
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_set_raw_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_set_raw_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_array_set_raw_done');

        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_cow');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);              // array
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->movToBp(-32, X64::RAX);             // count
        // Fast path for integer keys stored at their own slot (lists).
        $asm->movRFromBp(X64::RAX, -16);          // key
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_array_set_raw_scan');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->sarImm(X64::R10, 1);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jl('rt_array_set_raw_scan');
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_set_raw_scan');
        $asm->movRFromBp(X64::R11, -8);
        $asm->movRFromMem32(X64::R11, X64::R11, 24);
        $asm->movRR(X64::R9, X64::R10);
        $asm->shlImm(X64::R9, 4);
        $asm->addRR(X64::R11, X64::R9);           // entry ptr
        $asm->movRFromMem0(X64::R9, X64::R11);    // entry key
        $asm->cmpRR(X64::R9, X64::RAX);
        $asm->jne('rt_array_set_raw_scan');
        $asm->movToBp(-40, X64::R10);
        $asm->movToBp(-48, X64::R11);
        $asm->jmp('rt_array_set_raw_found');
        $asm->label('rt_array_set_raw_scan');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-40, X64::RAX);             // idx

        $asm->label('rt_array_set_raw_loop');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_set_raw_missing');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -40);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-48, X64::RAX);             // entry ptr
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_array_set_raw_found');
        $asm->movRFromBp(X64::RAX, -40);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-40, X64::RAX);
        $asm->jmp('rt_array_set_raw_loop');

        $asm->label('rt_array_set_raw_found');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::RCX, X64::RAX, 8); // existing entry value
        // If the entry is a reference box, assignment updates its contents
        // rather than replacing the box and severing all aliases.
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_set_raw_replace');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_set_raw_replace');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_array_set_raw_replace');
        $asm->movToBp(-56, X64::RCX); // reference box
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->movRFromBp(X64::R11, -24);
        // Raw stores transfer an existing owner. If the payload is unchanged,
        // releasing the old slot would undercount its references.
        $sameRefValue = 'rt_array_set_raw_same_ref_value';
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->je($sameRefValue);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->label($sameRefValue);
        $asm->movRFromBp(X64::R10, -56);
        $asm->movRFromBp(X64::R11, -24);
        $asm->movMem32FromR(X64::R10, 8, X64::R11);
        $asm->jmp('rt_array_set_raw_done');
        $asm->label('rt_array_set_raw_replace');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::R10, X64::RAX, 8);
        $asm->movRFromBp(X64::R11, -24);
        $sameSlotValue = 'rt_array_set_raw_same_slot_value';
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->je($sameSlotValue);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->label($sameSlotValue);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromBp(X64::R10, -24);
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);
        $asm->jmp('rt_array_set_raw_done');

        $asm->label('rt_array_set_raw_missing');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromBp(X64::R8, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_set');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);
        $asm->jmp('rt_array_set_raw_done');

        $asm->label('rt_array_set_raw_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_closure_new(capCount tagged in RCX) -> tagged closure
    // layout: [type=4][codeptr][cap0][cap1]...  caps initialised to NULL
    // Caller writes the code pointer and capture values into their named payload offsets.
    // ---------------------------------------------------------------------
    private static function emitClosureNew(X64 $asm): void
    {
        $asm->label('rt_closure_new');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);

        $asm->sarImm(X64::RCX, 1);              // cap count
        $asm->movToBp(-8, X64::RCX);
        // size = closure code-pointer header + capture slots.
        $asm->movRR(X64::R10, X64::RCX);
        $asm->shlImm(X64::R10, 3);
        $asm->addImm(X64::R10, Value::CLOSURE_CAPTURES_OFFSET);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);           // obj

        $asm->movImm(X64::R10, Value::TYPE_CLOSURE);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movMem0FromR(X64::RAX, X64::R10);

        $asm->zero(X64::R11);                   // i
        $asm->label('rt_clo_init_loop');
        $asm->movRFromBp(X64::R10, -8);
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jge('rt_clo_init_done');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::R10, X64::R11);
        $asm->shlImm(X64::R10, 3);
        $asm->addImm(X64::R10, Value::CLOSURE_CAPTURES_OFFSET);
        $asm->addRR(X64::R10, X64::RAX);
        $asm->movImm(X64::R8, Value::NULL_);
        $asm->movMem0FromR(X64::R10, X64::R8);
        $asm->addImm(X64::R11, 1);
        $asm->jmp('rt_clo_init_loop');
        $asm->label('rt_clo_init_done');

        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_exit_code(tagged in RCX) -> untagged int in RAX
    // ---------------------------------------------------------------------
    private static function emitExitCode(X64 $asm): void
    {
        $asm->label('rt_exit_code');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jmp('rt_exit_code_check');
        $asm->label('rt_exit_code_check');
        // if low bit set -> integer
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_exit_code_int');
        $asm->zero(X64::RAX);
        $asm->ret();
        $asm->label('rt_exit_code_int');
        $asm->sarImm(X64::RAX, 1);
        $asm->andImm(X64::RAX, 0xFF);   // exit codes are 0..255
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_exit(tagged value in RCX) -> never returns.
    // Integer values become the process exit status; any other value is
    // stringified and printed (PHP 7.4 exit("msg")/exit(true) behaviour),
    // then the process exits with status 0.
    // ---------------------------------------------------------------------
    private static function emitExit(X64 $asm): void
    {
        $asm->label('rt_exit');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_exit_int');
        // Non-integer: print its string form and exit 0.
        $asm->call('rt_to_string');
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->call('rt_print');
        $asm->zero(X64::RCX);
        $asm->call('rt_os_exit');
        $asm->int3();

        $asm->label('rt_exit_int');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->sarImm(X64::RAX, 1);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->call('rt_os_exit');
        $asm->int3();
    }

    // ---------------------------------------------------------------------
    // OS-specific leaf helpers. Internal label-based indirection so the rest
    // of the runtime is target-agnostic. PE uses kernel32/msvcrt imports;
    // ELF uses raw Linux syscalls (never links against libc).
    // ---------------------------------------------------------------------
    private static function emitOsHelpers(X64 $asm): void
    {
        // ---- rt_os_put(RCX=buf, RDX=len): write len bytes to stdout ----
        if (self::$target === 'elf') {
            $asm->label('rt_os_put');
            $asm->push(X64::RDI);
            $asm->push(X64::RSI);
            $asm->movRR(X64::RSI, X64::RCX);      // buf
            $asm->movImm(X64::RDI, 1);            // fd = stdout
            $asm->movImm(X64::RAX, 1);            // SYS_write
            $asm->syscall();
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->ret();
        } else {
            $asm->label('rt_os_put');
            $asm->subImm(X64::RSP, 40);
            $asm->movRR(X64::R8, X64::RDX);       // len -> printf %.*s
            $asm->leaRip(X64::RDX, 'fmt_str');    // "%s" but we want raw bytes
            $asm->callIndirectRip('printf');
            $asm->zero(X64::RCX);
            $asm->callIndirectRip('fflush');
            $asm->addImm(X64::RSP, 40);
            $asm->ret();
        }

        // ---- rt_os_alloc(RCX=size) -> 16-byte-aligned pointer with 32-byte ELF header ----
        if (self::$target === 'elf') {
            $asm->label('rt_os_alloc');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->push(X64::RDI);
            $asm->push(X64::RSI);
            $asm->push(X64::RBX);
            // size_class = next power of two >= requested size (min 32). The
            // 32-byte header in front of the block stores capacity and mapping provenance so
            // rt_os_realloc can grow in place instead of alloc+copy+leak on
            // every append (the byte-by-byte code buffer would leak O(n^2)).
            $asm->movImm(X64::RBX, 32);
            $asm->label('rt_os_alloc_class');
            $asm->cmpRR(X64::RBX, X64::RCX);
            $asm->jae('rt_os_alloc_class_done');
            $asm->shlImm(X64::RBX, 1);
            $asm->testRR(X64::RBX, X64::RBX);
            $asm->je('rt_os_alloc_size_overflow');
            $asm->jmp('rt_os_alloc_class');
            $asm->label('rt_os_alloc_class_done');
            // total = size_class + 32 (capacity and provenance header; payload stays 16-aligned).
            $asm->movRR(X64::R10, X64::RBX);
            $asm->addImm(X64::R10, 32);
            $asm->leaRip(X64::R9, '__aot_linux_cur');
            $asm->movRFromMem0(X64::R11, X64::R9);
            $asm->movRR(X64::RAX, X64::R11);
            $asm->addRR(X64::RAX, X64::R10);
            $asm->jb('rt_os_alloc_slow');
            $asm->leaRip(X64::R8, '__aot_linux_end');
            $asm->movRFromMem0(X64::RDI, X64::R8);
            $asm->cmpRR(X64::RAX, X64::RDI);
            $asm->ja('rt_os_alloc_slow');
            $asm->movMem0FromR(X64::R9, X64::RAX);   // cur += total
            $asm->movMem0FromR(X64::R11, X64::RBX);  // [block] = size_class
            // Existing-chunk allocations have no independently releasable mapping.
            $asm->zero(X64::R10);
            $asm->movMem32FromR(X64::R11, 8, X64::R10);  // mapping base = 0
            $asm->movMem32FromR(X64::R11, 16, X64::R10); // mapping length = 0
            $asm->movMem32FromR(X64::R11, 24, X64::R10); // kind = shared chunk
            $asm->movRR(X64::RAX, X64::R11);
            $asm->addImm(X64::RAX, 32);              // return block + 32
            $asm->pop(X64::RBX);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
            $asm->label('rt_os_alloc_slow');
            // chunk = max(size_class + 32, 1 MiB)
            $asm->movRR(X64::R11, X64::RBX);
            $asm->addImm(X64::R11, 32);
            $asm->movImm(X64::R8, 1048576);
            $asm->cmpRR(X64::R11, X64::R8);
            $asm->jae('rt_os_alloc_big');
            $asm->movRR(X64::R11, X64::R8);
            $asm->label('rt_os_alloc_big');
            // The raw syscall clobbers RCX and R11; stash the chunk length on
            // the stack and read it back afterwards. RBX (size_class) survives
            // the syscall untouched.
            $asm->push(X64::R11);                 // save chunk length
            // mmap(0, chunk, PROT_READ|WRITE, MAP_PRIVATE|ANON, -1, 0)
            $asm->movImm(X64::RAX, 9);            // SYS_mmap
            $asm->zero(X64::RDI);                 // addr = NULL
            $asm->movRR(X64::RSI, X64::R11);      // length = chunk
            $asm->movImm(X64::RDX, 3);            // PROT_READ|WRITE
            $asm->movImm(X64::R10, 0x22);         // MAP_PRIVATE|MAP_ANONYMOUS
            $asm->movImm(X64::R8, -1);            // fd = -1
            $asm->zero(X64::R9);                  // offset = 0
            $asm->syscall();
            // Linux reports mmap errors as pointers in [-4095, -1].
            $asm->cmpImm(X64::RAX, -4095);
            $asm->jae('rt_os_alloc_mmap_failed');
            $asm->movRR(X64::R8, X64::RAX);       // block
            $asm->movRR(X64::R9, X64::R8);
            $asm->addRR(X64::R9, X64::RBX);       // block + size_class
            $asm->addImm(X64::R9, 32);            // + header = cur
            $asm->leaRip(X64::RDI, '__aot_linux_cur');
            $asm->movMem0FromR(X64::RDI, X64::R9);
            $asm->movRR(X64::R9, X64::R8);
            $asm->movRFromMem0(X64::R10, X64::RSP); // chunk (saved on stack)
            $asm->addRR(X64::R9, X64::R10);       // end = block + chunk
            $asm->leaRip(X64::RDI, '__aot_linux_end');
            $asm->movMem0FromR(X64::RDI, X64::R9);
            $asm->movMem0FromR(X64::R8, X64::RBX);// [block] = size_class
            // A mapping larger than the shared 1 MiB chunk is dedicated to this block.
            // Record its exact mmap provenance; shared chunks carry zeroes.
            $asm->cmpImm(X64::R10, 1048576);
            $asm->ja('rt_os_alloc_record_standalone');
            $asm->zero(X64::R10);
            $asm->movMem32FromR(X64::R8, 8, X64::R10);
            $asm->movMem32FromR(X64::R8, 16, X64::R10);
            $asm->movMem32FromR(X64::R8, 24, X64::R10);
            $asm->jmp('rt_os_alloc_header_done');
            $asm->label('rt_os_alloc_record_standalone');
            $asm->movMem32FromR(X64::R8, 8, X64::R8);  // mapping base
            $asm->movRFromMem0(X64::R10, X64::RSP);    // mapping length
            $asm->movMem32FromR(X64::R8, 16, X64::R10);
            $asm->movImm(X64::R10, 1);
            $asm->movMem32FromR(X64::R8, 24, X64::R10); // dedicated mapping
            $asm->label('rt_os_alloc_header_done');
            $asm->movRR(X64::RAX, X64::R8);
            $asm->addImm(X64::RAX, 32);           // return block + 32
            $asm->addImm(X64::RSP, 8);            // pop saved chunk
            $asm->pop(X64::RBX);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
            $asm->label('rt_os_alloc_mmap_failed');
            $asm->addImm(X64::RSP, 8);            // discard saved chunk length
            $asm->zero(X64::RAX);
            $asm->pop(X64::RBX);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
            $asm->label('rt_os_alloc_size_overflow');
            $asm->zero(X64::RAX);
            $asm->pop(X64::RBX);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
        } else {
            $asm->label('rt_os_alloc');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->push(X64::RDI);
            $asm->push(X64::RSI);
            $asm->movRR(X64::R10, X64::RCX);
            $asm->subImm(X64::RSP, 40);
            $asm->callIndirectRip('GetProcessHeap');
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->zero(X64::RDX);
            $asm->movRR(X64::R8, X64::R10);
            $asm->callIndirectRip('HeapAlloc');
            $asm->addImm(X64::RSP, 40);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
        }

        // ---- rt_os_realloc(RCX=ptr, RDX=oldsize, R8=newsize) -> ptr|0 ----
        if (self::$target === 'elf') {
            $asm->label('rt_os_realloc');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->push(X64::RDI);
            $asm->push(X64::RSI);
            $asm->push(X64::RBX);
            $asm->push(X64::R12);
            $asm->push(X64::R13);
            // Preserve old requested copy length and validate dedicated-map provenance.
            $asm->movRR(X64::RSI, X64::RDX);
            $asm->movRR(X64::R12, X64::RCX);
            $asm->subImm(X64::R12, 32);
            $asm->movRFromMem0(X64::R10, X64::R12); // old capacity
            $asm->movRFromMem32(X64::R13, X64::R12, 8); // mapping base
            $asm->movRFromMem32(X64::R11, X64::R12, 24); // allocation kind
            $asm->cmpImm(X64::R11, 1);
            $asm->jne('rt_os_realloc_no_old_mapping');
            $asm->cmpRR(X64::R13, X64::R12);
            $asm->jne('rt_os_realloc_no_old_mapping');
            $asm->movRFromMem32(X64::R11, X64::R12, 16); // mapping length
            $asm->movRR(X64::RDX, X64::R10);
            $asm->addImm(X64::RDX, 32);
            $asm->jb('rt_os_realloc_no_old_mapping');
            $asm->cmpRR(X64::R11, X64::RDX);
            $asm->jne('rt_os_realloc_no_old_mapping');
            $asm->jmp('rt_os_realloc_mapping_checked');
            $asm->label('rt_os_realloc_no_old_mapping');
            $asm->zero(X64::R13); // shared chunks are never unmapped
            $asm->label('rt_os_realloc_mapping_checked');
            // If newsize fits the current class, grow in place (no copy/release).
            $asm->cmpRR(X64::R10, X64::R8);
            $asm->jae('rt_os_realloc_inplace');
            $asm->movRR(X64::RDI, X64::RCX);      // ptr
            $asm->movRR(X64::RCX, X64::R8);       // newsize
            $asm->subImm(X64::RSP, 32);             // keep SysV call-site RSP 16-byte aligned
            $asm->call('rt_os_alloc');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_os_realloc_done');
            $asm->movRR(X64::RBX, X64::RAX);      // new ptr
            $asm->movRR(X64::R8, X64::RSI);       // n = oldsize
            $asm->movRR(X64::RDX, X64::RDI);      // src = ptr
            $asm->movRR(X64::RCX, X64::RBX);      // dst = new
            $asm->subImm(X64::RSP, 32);             // keep SysV call-site RSP 16-byte aligned
            $asm->call('rt_os_memcpy');
            $asm->addImm(X64::RSP, 32);
            // The replacement is populated; now release only a verified old dedicated mapping.
            $asm->testRR(X64::R13, X64::R13);
            $asm->je('rt_os_realloc_old_mapping_done');
            $asm->movRFromMem32(X64::RSI, X64::R12, 16);
            $asm->movRR(X64::RDI, X64::R13);
            $asm->movImm(X64::RAX, 11); // SYS_munmap
            $asm->syscall();             // failure leaves a safe leak, not a failed realloc
            $asm->label('rt_os_realloc_old_mapping_done');
            $asm->movRR(X64::RAX, X64::RBX);
            $asm->jmp('rt_os_realloc_done');
            $asm->label('rt_os_realloc_inplace');
            $asm->movRR(X64::RAX, X64::RCX);      // return ptr unchanged
            $asm->label('rt_os_realloc_done');
            $asm->pop(X64::R13);
            $asm->pop(X64::R12);
            $asm->pop(X64::RBX);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
        } else {
            $asm->label('rt_os_realloc');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->push(X64::RDI);
            $asm->push(X64::RSI);
            $asm->movRR(X64::R10, X64::R8);       // newsize
            $asm->movRR(X64::R11, X64::RCX);      // ptr
            $asm->subImm(X64::RSP, 40);
            $asm->callIndirectRip('GetProcessHeap');
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->zero(X64::RDX);
            $asm->movRR(X64::R8, X64::R11);
            $asm->movRR(X64::R9, X64::R10);
            $asm->callIndirectRip('HeapReAlloc');
            $asm->addImm(X64::RSP, 40);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
        }

        // ---- rt_os_memcpy(RCX=dst, RDX=src, R8=n) ----
        if (self::$target === 'elf') {
            $asm->label('rt_os_memcpy');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->zero(X64::R9);                  // i
            $asm->testRR(X64::R8, X64::R8);
            $asm->je('rt_os_memcpy_done');
            $asm->label('rt_os_memcpy_loop');
            $asm->cmpRR(X64::R9, X64::R8);
            $asm->jae('rt_os_memcpy_done');
            $asm->movRR(X64::R10, X64::RDX);
            $asm->addRR(X64::R10, X64::R9);       // src + i
            $asm->movzxByteFromMem(X64::RAX, X64::R10, 0);
            $asm->movRR(X64::R11, X64::RCX);
            $asm->addRR(X64::R11, X64::R9);       // dst + i
            $asm->movByteFromAl(X64::R11, 0);
            $asm->addImm(X64::R9, 1);
            $asm->jmp('rt_os_memcpy_loop');
            $asm->label('rt_os_memcpy_done');
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
        } else {
            $asm->label('rt_os_memcpy');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->subImm(X64::RSP, 40);
            $asm->callIndirectRip('memcpy');
            $asm->addImm(X64::RSP, 40);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
        }

        // ---- rt_os_exit(RCX=exit status 0..255) ----
        if (self::$target === 'elf') {
            $asm->label('rt_os_exit');
            $asm->movImm(X64::RAX, 231);          // SYS_exit_group
            $asm->movRR(X64::RDI, X64::RCX);
            $asm->syscall();
            $asm->int3();
        } else {
            $asm->label('rt_os_exit');
            $asm->subImm(X64::RSP, 40);
            $asm->callIndirectRip('ExitProcess');
            $asm->int3();
        }
    }

    // ---------------------------------------------------------------------
    // rt_alloc(size in RCX) -> void* (HeapAlloc, 16-byte aligned on x64)
    // Clobbers RCX,RDX,R8,R10,RAX. Callers must preserve their own values.
    // ---------------------------------------------------------------------
    private static function emitAlloc(X64 $asm): void
    {
        $asm->label('rt_alloc');
        $asm->push(X64::R9);
        $asm->push(X64::R11);
        $asm->push(X64::RCX);                 // preserve requested payload size
        // __aot_mem_total counts requested payload bytes, not metadata.
        $asm->leaRip(X64::R9, '__aot_mem_total');
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->movMem0FromR(X64::R9, X64::R11);
        // Reallocatable blocks carry a 32-byte Runtime header before payload.
        // The OS allocator's own capacity header (ELF) remains below this one.
        $asm->addImm(X64::RCX, 32);
        $asm->jb('rt_alloc_size_overflow');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_alloc_header_done');
        $asm->movImm(X64::R10, 0x544F4154);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movRFromMem0(X64::R10, X64::RSP);  // original requested payload size
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RAX, 16, X64::R10);
        $asm->zero(X64::R10);
        $asm->movMem32FromR(X64::RAX, 24, X64::R10);
        $asm->addImm(X64::RAX, 32);
        $asm->jmp('rt_alloc_header_done');
        $asm->label('rt_alloc_size_overflow');
        $asm->zero(X64::RAX);
        $asm->label('rt_alloc_header_done');
        $asm->addImm(X64::RSP, 8);            // discard saved requested size
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();
    }

    /**
     * rt_realloc(RCX=payload, RDX=legacy old-size ignored, R8=new payload size).
     * Validates the Runtime header and preserves it across the OS realloc.
     * Only rt_alloc blocks are accepted; arena/bump blocks are never movable.
     */
    private static function emitRealloc(X64 $asm): void
    {
        $asm->label('rt_realloc');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::R8);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_realloc_invalid');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->subImm(X64::R10, 32);
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, 0x544F4154);
        $asm->jne('rt_realloc_invalid');
        $asm->movRFromMem32(X64::R11, X64::RCX, -24);
        $asm->addImm(X64::R11, 32);
        $asm->jb('rt_realloc_invalid');
        $asm->movToBp(-24, X64::R11);
        $asm->movRFromMem32(X64::R11, X64::RCX, -16);
        $asm->cmpImm(X64::R11, 1);
        $asm->jne('rt_realloc_invalid');
        $asm->movToBp(-32, X64::R11);
        $asm->movRFromMem32(X64::R11, X64::RCX, -8);
        $asm->movToBp(-40, X64::R11);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->subImm(X64::R10, 32);
        $asm->movToBp(-48, X64::R10);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->movRFromBp(X64::RDX, -24);
        $asm->movRFromBp(X64::R8, -16);
        $asm->addImm(X64::R8, 32);
        $asm->jb('rt_realloc_invalid');
        $asm->subImm(X64::RSP, 32);             // nested call shadow space / alignment
        $asm->call('rt_os_realloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_realloc_invalid');
        $asm->movImm(X64::R10, 0x544F4154);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movRFromBp(X64::R11, -16);
        $asm->movMem32FromR(X64::RAX, 8, X64::R11);
        $asm->movRFromBp(X64::R11, -32);
        $asm->movMem32FromR(X64::RAX, 16, X64::R11);
        $asm->movRFromBp(X64::R11, -40);
        $asm->movMem32FromR(X64::RAX, 24, X64::R11);
        $asm->addImm(X64::RAX, 32);
        $asm->jmp('rt_realloc_done');
        $asm->label('rt_realloc_invalid');
        $asm->zero(X64::RAX);
        $asm->label('rt_realloc_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_alloc_bump(size in RCX) -> 16-byte aligned pointer from a bump arena.
     * Same ABI as rt_alloc (clobbers RCX,RDX,R8,R10,RAX; preserves R9,R11).
     * Only for blocks that are never passed to HeapReAlloc: array headers
     * (with inline entries), objects, closures, reference boxes.
     * Small allocations are carved from 256 KiB chunks; allocations >= 16 KiB
     * get their own HeapAlloc block so large arrays do not strand chunk tails.
     */
    private static function emitAllocBump(X64 $asm): void
    {
        if (self::$target === 'elf') {
            // Linux: same mmap arena as rt_alloc; realloc-able strings/entries
            // never reuse this pointer (rt_os_realloc always copies).
            $asm->label('rt_alloc_bump');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->leaRip(X64::R9, '__aot_mem_total');
            $asm->movRFromMem0(X64::R11, X64::R9);
            $asm->addRR(X64::R11, X64::RCX);
            $asm->movMem0FromR(X64::R9, X64::R11);
            $asm->subImm(X64::RSP, 40);
            $asm->call('rt_os_alloc');
            $asm->addImm(X64::RSP, 40);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
            return;
        }
        $asm->label('rt_alloc_bump');
        $asm->push(X64::R9);
        $asm->push(X64::R11);
        // __aot_mem_total += requested size
        $asm->leaRip(X64::R9, '__aot_mem_total');
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->movMem0FromR(X64::R9, X64::R11);
        // aligned size = (size + 15) & ~15
        $asm->movRR(X64::R10, X64::RCX);
        $asm->addImm(X64::R10, 15);
        $asm->jb('rt_alloc_bump_early_failed');
        $asm->andImm(X64::R10, -16);
        // Large allocations must bypass an existing bump chunk. Otherwise a
        // request at or above the standalone threshold can be carved from a
        // previous chunk and will not carry the descriptor required by
        // rt_free_bump.
        $asm->movImm(X64::R8, 16384);
        $asm->cmpRR(X64::R10, X64::R8);
        $asm->jae('rt_alloc_bump_slow');
        // fast path: cur + size <= end (small allocations only)
        $asm->leaRip(X64::R9, '__aot_bump_cur');
        $asm->movRFromMem0(X64::RAX, X64::R9);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->addRR(X64::RDX, X64::R10);
        $asm->jb('rt_alloc_bump_early_failed');
        $asm->leaRip(X64::R8, '__aot_bump_end');
        $asm->movRFromMem0(X64::R11, X64::R8);
        $asm->cmpRR(X64::RDX, X64::R11);
        $asm->ja('rt_alloc_bump_slow');
        $asm->movMem0FromR(X64::R9, X64::RDX);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();

        $asm->label('rt_alloc_bump_slow');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 80);
        $asm->movToBp(-8, X64::R10);             // aligned size
        $asm->movImm(X64::R8, 16384);
        $asm->cmpRR(X64::R10, X64::R8);
        $asm->jae('rt_alloc_bump_big');
        $asm->movImm(X64::R11, 262144);          // chunk size
        $asm->movToBp(-16, X64::R11);
        $asm->callIndirectRip('GetProcessHeap');
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->zero(X64::RDX);
        $asm->movRFromBp(X64::R8, -16);
        $asm->callIndirectRip('HeapAlloc');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_alloc_bump_chunk_failed');
        $asm->movToBp(-24, X64::RAX);            // block
        // cur = block + aligned_size
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->addRR(X64::RDX, X64::R10);
        $asm->leaRip(X64::R9, '__aot_bump_cur');
        $asm->movMem0FromR(X64::R9, X64::RDX);
        // end = block + chunk_size
        $asm->movRFromBp(X64::R11, -16);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->addRR(X64::RDX, X64::R11);
        $asm->leaRip(X64::R9, '__aot_bump_end');
        $asm->movMem0FromR(X64::R9, X64::RDX);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->jmp('rt_alloc_bump_slow_done');

        $asm->label('rt_alloc_bump_big');
        // Standalone blocks carry a 32-byte descriptor. Unlike chunk
        // allocations, these blocks can be returned through rt_free_bump.
        $asm->movRFromBp(X64::R10, -8);
        $asm->addImm(X64::R10, 32);
        $asm->jb('rt_alloc_bump_big_failed');
        $asm->movToBp(-40, X64::R10);            // total HeapAlloc size
        $asm->callIndirectRip('GetProcessHeap');
        $asm->movToBp(-32, X64::RAX);            // owning process heap
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->zero(X64::RDX);
        $asm->movRFromBp(X64::R8, -40);
        $asm->callIndirectRip('HeapAlloc');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_alloc_bump_slow_done');
        $asm->movToBp(-24, X64::RAX);            // raw block
        $asm->movImm(X64::R10, 0x42554D50);      // descriptor magic
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR(X64::RAX, 8, X64::R10); // aligned payload size
        $asm->movImm(X64::R10, 2);               // standalone bump allocation
        $asm->movMem32FromR(X64::RAX, 16, X64::R10);
        $asm->movRFromBp(X64::R10, -32);
        $asm->movMem32FromR(X64::RAX, 24, X64::R10); // owner heap
        $asm->addImm(X64::RAX, 32);              // preserve 16-byte payload alignment
        $asm->jmp('rt_alloc_bump_slow_done');

        $asm->label('rt_alloc_bump_big_failed');
        $asm->zero(X64::RAX);
        $asm->jmp('rt_alloc_bump_slow_done');

        // A failed chunk allocation must not publish low/invalid arena
        // pointers. Leave the previous arena globals untouched and return 0.
        $asm->label('rt_alloc_bump_chunk_failed');
        $asm->zero(X64::RAX);
        $asm->label('rt_alloc_bump_slow_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();
        $asm->label('rt_alloc_bump_early_failed');
        $asm->zero(X64::RAX);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();
    }

    /**
     * rt_free_bump(RCX=payload) -> 1 on release, zero if unsupported/failed.
     * PE accepts standalone HeapAlloc descriptors; ELF accepts only dedicated
     * mmap blocks with matching base/length metadata. Shared chunks are rejected.
     */
    private static function emitFreeBump(X64 $asm): void
    {
        $asm->label('rt_free_bump');
        if (self::$target === 'elf') {
            // Only a live dedicated mapping can be released. Shared-chunk
            // payloads have zero provenance and must never reach munmap.
            $asm->push(X64::RDI);
            $asm->push(X64::RSI);
            $asm->zero(X64::RAX);
            $asm->movRR(X64::R10, X64::RCX);
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_free_bump_elf_done');
            $asm->subImm(X64::R10, 32);
            $asm->movRFromMem32(X64::RDI, X64::R10, 8);
            $asm->cmpRR(X64::RDI, X64::R10);
            $asm->jne('rt_free_bump_elf_done');
            $asm->movRFromMem32(X64::RSI, X64::R10, 16);
            $asm->testRR(X64::RSI, X64::RSI);
            $asm->je('rt_free_bump_elf_done');
            $asm->movRFromMem0(X64::R8, X64::R10);
            $asm->addImm(X64::R8, 32);
            $asm->jb('rt_free_bump_elf_done');
            $asm->cmpRR(X64::RSI, X64::R8);
            $asm->jne('rt_free_bump_elf_done');
            $asm->movRFromMem32(X64::R11, X64::R10, 24);
            $asm->cmpImm(X64::R11, 1);
            $asm->jne('rt_free_bump_elf_done');
            $asm->movImm(X64::RAX, 11);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_free_bump_elf_done');
            $asm->movImm(X64::RAX, 1);
            $asm->label('rt_free_bump_elf_done');
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->ret();
            return;
        }
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->zero(X64::RAX);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_free_bump_done');
        $asm->subImm(X64::R10, 32);
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, 0x42554D50);
        $asm->jne('rt_free_bump_done');
        $asm->movRFromMem32(X64::R11, X64::R10, 16);
        $asm->cmpImm(X64::R11, 2);
        $asm->jne('rt_free_bump_done');
        $asm->movRFromMem32(X64::RCX, X64::R10, 24);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_free_bump_done');
        $asm->movRR(X64::R8, X64::R10);
        $asm->zero(X64::RDX);
        $asm->subImm(X64::RSP, 32);
        $asm->callIndirectRip('HeapFree');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_free_bump_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // rt_mem_total() -> tagged int: cumulative bytes allocated via rt_alloc.
    private static function emitMemTotal(X64 $asm): void
    {
        $asm->label('rt_mem_total');
        $asm->leaRip(X64::R10, '__aot_mem_total');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->addRR(X64::RAX, X64::RAX);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_cow_bytes');
        $asm->leaRip(X64::R10, '__aot_cow_bytes');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->addRR(X64::RAX, X64::RAX);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_cow_count');
        $asm->leaRip(X64::R10, '__aot_cow_count');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->addRR(X64::RAX, X64::RAX);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_print(tagged value in RCX)
    // ---------------------------------------------------------------------
    private static function emitPrint(X64 $asm, DataSection $data): void
    {
        $data->addCString('%lld', 'fmt_int');
        $data->addCString('%s', 'fmt_str');
        $data->addCString('NULL', 's_null');
        $data->addCString('1', 's_true');
        $data->addCString('', 's_false');
        $data->addCString('Array', 's_array');
        $data->addCString('Object', 's_object');
        $data->addCString('Closure', 's_closure');

        if (self::$target === 'elf') {
            // Linux rt_print: write() based. Strings print their bytes,
            // integers print a decimal, null/bool/literals print their word.
            $asm->label('rt_print');
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->push(X64::RBX);
            $asm->push(X64::RSI);
            $asm->push(X64::RDI);
            $asm->subImm(X64::RSP, 64);
            $asm->movToBp(-8, X64::RCX);            // tagged value
            $asm->testRR(X64::RCX, X64::RCX);
            $asm->jne('lrt_notnull');
            $asm->leaRip(X64::RCX, 's_null');
            $asm->movImm(X64::RDX, 4);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_notnull');
            $asm->movRR(X64::R10, X64::RCX);
            $asm->andImm(X64::R10, 1);
            $asm->jne('lrt_int');
            $asm->cmpImm(X64::RCX, Value::NULL_);
            $asm->je('lrt_null');
            $asm->cmpImm(X64::RCX, Value::TRUE_);
            $asm->je('lrt_true');
            $asm->cmpImm(X64::RCX, Value::FALSE_);
            $asm->je('lrt_false');
            $asm->movRFromMem0(X64::R10, X64::RCX);
            $asm->cmpImm(X64::R10, Value::TYPE_STRING);
            $asm->je('lrt_str');
            $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
            $asm->je('lrt_arr');
            $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
            $asm->je('lrt_obj');
            $asm->cmpImm(X64::R10, Value::TYPE_CLOSURE);
            $asm->je('lrt_clo');
            $asm->jmp('lrt_done');
            $asm->label('lrt_null');
            $asm->leaRip(X64::RCX, 's_null'); $asm->movImm(X64::RDX, 4);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_true');
            $asm->leaRip(X64::RCX, 's_true'); $asm->movImm(X64::RDX, 1);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_false');
            $asm->leaRip(X64::RCX, 's_false'); $asm->movImm(X64::RDX, 0);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_arr');
            $asm->leaRip(X64::RCX, 's_array'); $asm->movImm(X64::RDX, 5);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_obj');
            $asm->leaRip(X64::RCX, 's_object'); $asm->movImm(X64::RDX, 6);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_clo');
            $asm->leaRip(X64::RCX, 's_closure'); $asm->movImm(X64::RDX, 7);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_str');
            $asm->movRFromMem32(X64::RDX, X64::RCX, 8);   // len
            $asm->lea(X64::RCX, X64::RCX, 16);            // bytes
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_int');
            $asm->movRFromBp(X64::RAX, -8);
            $asm->sarImm(X64::RAX, 1);                     // signed int
            $asm->movRR(X64::RBX, X64::RAX);
            $asm->zero(X64::R10);                          // negative flag
            $asm->testRR(X64::RBX, X64::RBX);
            $asm->jge('lrt_abs');
            $asm->neg(X64::RBX);
            $asm->movImm(X64::R10, 1);
            $asm->label('lrt_abs');
            $asm->zero(X64::RSI);                          // digit count
            $asm->movRR(X64::RAX, X64::RBX);
            $asm->movImm(X64::R8, 10);
            $asm->label('lrt_div');
            $asm->cqo();
            $asm->idiv(X64::R8);                           // RAX=q, RDX=r
            $asm->movToBp(-16, X64::RAX);                  // save q
            $asm->movRR(X64::RAX, X64::RDX);
            $asm->addImm(X64::RAX, 48);                    // '0'+r
            $asm->movRR(X64::R11, X64::RBP);
            $asm->addRR(X64::R11, X64::RSI);
            $asm->subImm(X64::R11, 40);
            $asm->movByteFromAl(X64::R11, 0);
            $asm->addImm(X64::RSI, 1);
            $asm->movRFromBp(X64::RAX, -16);               // restore q
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('lrt_div');
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('lrt_wr');
            $asm->movImm(X64::RAX, 45);                    // '-'
            $asm->movRR(X64::R11, X64::RBP);
            $asm->addRR(X64::R11, X64::RSI);
            $asm->subImm(X64::R11, 40);
            $asm->movByteFromAl(X64::R11, 0);
            $asm->addImm(X64::RSI, 1);
            $asm->label('lrt_wr');
            $asm->testRR(X64::RSI, X64::RSI);
            $asm->je('lrt_done');
            $asm->subImm(X64::RSI, 1);
            $asm->movRR(X64::R11, X64::RBP);
            $asm->addRR(X64::R11, X64::RSI);
            $asm->subImm(X64::R11, 40);
            $asm->movRR(X64::RCX, X64::R11);
            $asm->movImm(X64::RDX, 1);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_wr');
            $asm->label('lrt_done');
            // Reclaim the 64-byte local area, then pop the saved regs in the
            // reverse of their push order (rbp, rbx, rsi, rdi). A naive
            // `mov rsp,rbp; pop rbp` would skip rbx/rsi/rdi; popping rdi/rsi/
            // rbx/rbp after mov rsp,rbp reads the wrong slots and corrupts the
            // return address (the original epilogue segfaulted on return).
            $asm->addImm(X64::RSP, 64);
            $asm->pop(X64::RDI);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RBX);
            $asm->pop(X64::RBP);
            $asm->ret();
            return;
        }

        $asm->label('rt_print');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->jne('rt_print_check_imm');
        $asm->leaRip(X64::RCX, 's_null');
        $asm->jmp('rt_print_fmt');

        $asm->label('rt_print_check_imm');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_print_int');

        $asm->cmpImm(X64::RCX, Value::NULL_);
        $asm->je('rt_print_null');
        $asm->cmpImm(X64::RCX, Value::TRUE_);
        $asm->je('rt_print_true');
        $asm->cmpImm(X64::RCX, Value::FALSE_);
        $asm->je('rt_print_false');

        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_print_string');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_print_array');
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je('rt_print_object');
        $asm->cmpImm(X64::R10, Value::TYPE_CLOSURE);
        $asm->je('rt_print_closure');
        $asm->ret();

        $asm->label('rt_print_null');
        $asm->leaRip(X64::RCX, 's_null');
        $asm->jmp('rt_print_fmt');
        $asm->label('rt_print_true');
        $asm->leaRip(X64::RCX, 's_true');
        $asm->jmp('rt_print_fmt');
        $asm->label('rt_print_false');
        $asm->leaRip(X64::RCX, 's_false');
        $asm->jmp('rt_print_fmt');
        $asm->label('rt_print_array');
        $asm->leaRip(X64::RCX, 's_array');
        $asm->jmp('rt_print_fmt');
        $asm->label('rt_print_object');
        $asm->leaRip(X64::RCX, 's_object');
        $asm->jmp('rt_print_fmt');
        $asm->label('rt_print_closure');
        $asm->leaRip(X64::RCX, 's_closure');
        $asm->jmp('rt_print_fmt');

        $asm->label('rt_print_int');
        $asm->sarImm(X64::RCX, 1);
        $asm->movRR(X64::RDX, X64::RCX);
        $asm->leaRip(X64::RCX, 'fmt_int');
        $asm->jmp('rt_print_call');

        $asm->label('rt_print_string');
        $asm->lea(X64::RDX, X64::RCX, 16);
        $asm->leaRip(X64::RCX, 'fmt_str');
        $asm->jmp('rt_print_call');

        $asm->label('rt_print_fmt');
        $asm->movRR(X64::RDX, X64::RCX);   // fmt into RDX
        $asm->movRR(X64::RCX, X64::RDX);   // fmt into RCX
        $asm->jmp('rt_print_call');

        $asm->label('rt_print_call');
        $asm->subImm(X64::RSP, 40);
        $asm->callIndirectRip('printf');
        // fflush(NULL) flushes all output streams before ExitProcess.
        $asm->zero(X64::RCX);
        $asm->callIndirectRip('fflush');
        $asm->addImm(X64::RSP, 40);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_new_string(char* src in RCX, len in RDX) -> tagged string
    // Layout: [0]=type(1) [8]=len [16..16+len)=bytes [16+len]=NUL
    //         [17+len]=refs (u64, starts at 0 = unowned)
    // refs mirrors the array header's refs field: rt_share() bumps it for
    // every additional owner, rt_append2() only mutates in place when
    // refs == 1 (copy-on-write otherwise, matching PHP string semantics).
    // ---------------------------------------------------------------------
    private static function emitNewString(X64 $asm): void
    {
        $asm->label('rt_new_string');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);              // 32 shadow + slots, 16-aligned
        $asm->movToBp(-8, X64::RCX);             // src
        $asm->movToBp(-16, X64::RDX);            // len

        $asm->movRR(X64::RCX, X64::RDX);
        $asm->addImm(X64::RCX, 25);              // 16 header + 1 NUL + 8 refs
        $asm->subImm(X64::RSP, 32);              // shadow, keep aligned
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);            // obj

        $asm->movImm(X64::R10, Value::TYPE_STRING);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movRFromBp(X64::R10, -16);
        $asm->lea(X64::R11, X64::RAX, 8);
        $asm->movMem0FromR(X64::R11, X64::R10);

        $asm->movRFromBp(X64::RAX, -24);
        $asm->lea(X64::RCX, X64::RAX, 16);       // dst
        $asm->movRFromBp(X64::RDX, -8);          // src
        $asm->movRFromBp(X64::R8, -16);          // n
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_memcpy');
        $asm->addImm(X64::RSP, 32);

        // Write the NUL terminator at obj+16+len (HeapAlloc is uninitialized).
        $asm->movRFromBp(X64::RAX, -24);        // obj
        $asm->movRFromBp(X64::R10, -16);        // len
        $asm->lea(X64::R11, X64::RAX, 16);
        $asm->addRR(X64::R11, X64::R10);        // &bytes[len]
        $asm->movByteImm(X64::R11, 0, 0);       // *p = '\0'
        // refs = 0 at obj+17+len.
        $asm->lea(X64::R11, X64::RAX, 17);
        $asm->addRR(X64::R11, X64::R10);
        $asm->zero(X64::R10);
        $asm->movMem0FromR(X64::R11, X64::R10);

        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_concat(str a in RCX, str b in RDX) -> tagged string
    // ---------------------------------------------------------------------
    private static function emitConcat(X64 $asm): void
    {
        $asm->label('rt_concat');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-56, X64::RCX);            // original a
        $asm->movToBp(-64, X64::RDX);            // original b

        // Normalize both operands to tagged strings (PHP coercion).
        $asm->movRFromBp(X64::RCX, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);             // a as tagged string
        $asm->movRFromBp(X64::RCX, -64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);            // b as tagged string

        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R10, X64::R10, 8);
        $asm->movRFromBp(X64::R11, -16);
        $asm->movRFromMem32(X64::R11, X64::R11, 8);
        $asm->movToBp(-24, X64::R10);            // lenA
        $asm->movToBp(-32, X64::R11);            // lenB

        $asm->movRR(X64::R12, X64::R10);
        $asm->addRR(X64::R12, X64::R11);
        $asm->movRR(X64::RCX, X64::R12);
        $asm->addImm(X64::RCX, 25);              // +16 header +1 NUL +8 refs
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-40, X64::RAX);            // obj

        $asm->movImm(X64::R10, Value::TYPE_STRING);
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movMem0FromR(X64::RAX, X64::R10);          // [obj] = type
        // Reload BOTH lengths from stack: rt_alloc clobbers R10/R11.
        $asm->movRFromBp(X64::R10, -24);                 // lenA
        $asm->movRFromBp(X64::R11, -32);                 // lenB
        $asm->addRR(X64::R10, X64::R11);                 // total length
        $asm->lea(X64::R11, X64::RAX, 8);
        $asm->movMem0FromR(X64::R11, X64::R10);          // [obj+8] = total len

        // copy a: dst = newObj+16, src = a+16, n = lenA
        $asm->movRFromBp(X64::RAX, -40);         // new obj
        $asm->lea(X64::RCX, X64::RAX, 16);       // dst
        $asm->movRFromBp(X64::RDX, -8);          // a
        $asm->lea(X64::RDX, X64::RDX, 16);       // src
        $asm->movRFromBp(X64::R8, -24);          // n = lenA
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_memcpy');
        $asm->addImm(X64::RSP, 32);

        // copy b
        $asm->movRFromBp(X64::RAX, -40);
        $asm->lea(X64::RCX, X64::RAX, 16);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addRR(X64::RCX, X64::R10);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->lea(X64::RDX, X64::RDX, 16);
        $asm->movRFromBp(X64::R8, -32);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_memcpy');
        $asm->addImm(X64::RSP, 32);

        // NUL terminator at newObj+16+lenA+lenB, refs=0 at +17+lenA+lenB.
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->addRR(X64::R10, X64::R11);         // total len
        $asm->lea(X64::R11, X64::RAX, 16);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movByteImm(X64::R11, 0, 0);
        $asm->lea(X64::R11, X64::RAX, 17);
        $asm->addRR(X64::R11, X64::R10);
        $asm->zero(X64::R10);
        $asm->movMem0FromR(X64::R11, X64::R10);

        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_append2(old tagged in RCX, rhs tagged in RDX) -> tagged string in RAX.
     *
     * In-place string append used for `$x .= $y`. Allocating a fresh string on
     * every `.=` makes a long loop O(n^2) and exhausts the process heap, so
     * the common unshared case grows the left operand with HeapReAlloc.
     *
     * Copy-on-write: string headers carry an owner count at [obj+17+len]
     * (after the NUL terminator), bumped by rt_share() on every store into a
     * variable/array/property slot. We only mutate in place when refs == 1;
     * when the string is shared with another value (or is the rhs itself) a
     * fresh copy is built via rt_concat and the result is returned with
     * refs == 1, ready for an ownership-transfer store back to the lvalue
     * (compileAssignOp stores `.=` results without another rt_share bump).
     */
    private static function emitAppend(X64 $asm): void
    {
        $asm->label('rt_append2');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);              // 16-aligned framed helper
        $asm->movToBp(-56, X64::RCX);            // old tagged (pre-coercion)
        $asm->movToBp(-64, X64::RDX);            // rhs tagged (pre-coercion)

        // Coerce both operands to tagged strings (no-op if already strings).
        $asm->movRFromBp(X64::RCX, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);             // old string obj
        $asm->movRFromBp(X64::RCX, -64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);            // rhs string obj

        // lenA = [old+8], lenB = [rhs+8].
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R10, X64::R10, 8);   // R10 = lenA
        $asm->movToBp(-24, X64::R10);
        $asm->movRFromBp(X64::R11, -16);
        $asm->movRFromMem32(X64::R11, X64::R11, 8);   // R11 = lenB
        $asm->movToBp(-32, X64::R11);

        // oldRefs = *(old + lenA + 17).
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R11, -24);
        $asm->addRR(X64::R10, X64::R11);
        $asm->addImm(X64::R10, 17);
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->movToBp(-72, X64::RAX);            // oldRefs
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_append2_copy');

        // Self-append: realloc may move the buffer, so copy instead.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->je('rt_append2_copy');

        // total allocation size = lenA + lenB + 25.
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->addRR(X64::R10, X64::R11);
        $asm->addImm(X64::R10, 25);
        $asm->movToBp(-40, X64::R10);

        // newObj = rt_realloc(old, oldsize=lenA+25, newsize=total).
        $asm->movRFromBp(X64::RCX, -8);          // old
        $asm->movRFromBp(X64::RDX, -24);         // lenA
        $asm->addImm(X64::RDX, 25);              // header+NUL+refs
        $asm->movRFromBp(X64::R8, -40);          // total
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_realloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_append2_ok');

        // HeapReAlloc failed: build a fresh copy instead (old stays intact).
        $asm->jmp('rt_append2_copy');

        $asm->label('rt_append2_ok');
        $asm->movToBp(-48, X64::RAX);            // newObj
        // memcpy(newObj+16+lenA, rhs+16, lenB): HeapReAlloc preserved old bytes.
        $asm->movRFromBp(X64::RCX, -48);
        $asm->lea(X64::RCX, X64::RCX, 16);
        $asm->movRFromBp(X64::R10, -24);         // lenA
        $asm->addRR(X64::RCX, X64::R10);
        $asm->movRFromBp(X64::RDX, -16);         // rhs
        $asm->lea(X64::RDX, X64::RDX, 16);
        $asm->movRFromBp(X64::R8, -32);          // lenB
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_memcpy');
        $asm->addImm(X64::RSP, 32);
        // newLen = lenA + lenB; [newObj+8] = newLen; NUL; refs stays 1.
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);
        $asm->lea(X64::R11, X64::RAX, 16);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movByteImm(X64::R11, 0, 0);
        $asm->lea(X64::R11, X64::RAX, 17);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->jmp('rt_append2_done');

        // Copy path: fresh string via rt_concat, release the target's old
        // ownership, and mark the result as owned solely by the destination.
        $asm->label('rt_append2_copy');
        $asm->movRFromBp(X64::RCX, -56);
        $asm->movRFromBp(X64::RDX, -64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_concat');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-48, X64::RAX);            // new string (refs == 0)
        $asm->movRFromBp(X64::R10, -72);         // oldRefs
        $asm->cmpImm(X64::R10, 0);
        $asm->jle('rt_append2_copy_setrefs');
        $asm->movRFromBp(X64::R11, -8);          // old obj
        $asm->movRFromBp(X64::R9, -24);          // lenA
        $asm->addRR(X64::R11, X64::R9);
        $asm->addImm(X64::R11, 17);
        $asm->subImm(X64::R10, 1);
        $asm->movMem0FromR(X64::R11, X64::R10);  // old refs--
        $asm->label('rt_append2_copy_setrefs');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::R10, X64::RAX, 8);   // newLen
        $asm->lea(X64::R11, X64::RAX, 17);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movMem0FromR(X64::R11, X64::R10);  // result refs = 1
        $asm->movRFromBp(X64::RAX, -48);
        $asm->label('rt_append2_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_patch_i32(tagged string in RCX, offset in RDX, value in R8)
     *     -> same tagged string in RAX.
     *
     * Writes four bytes into an existing string heap object. Used by
     * X64::link() to patch relocations; allocating a new string for every
     * fixup is O(n^2) in native stage1 and exhausted the process heap.
     */
    /**
     * rt_plus(RCX=left tagged, RDX=right tagged) -> tagged result.
     * If both operands are arrays this implements PHP's array union (`+`):
     * keys from the left array are kept, keys only present on the right are
     * appended. Otherwise falls back to the integer addition the compiler
     * previously emitted inline.
     */
    private static function emitPlus(X64 $asm): void
    {
        $asm->label('rt_plus');
        // Type check: both must be tagged pointers to array objects.
        $asm->movImm(X64::RAX, 16);
        $asm->cmpRR(X64::RCX, X64::RAX);
        $asm->jb('rt_plus_numeric');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_plus_numeric');
        $asm->cmpRR(X64::RDX, X64::RAX);
        $asm->jb('rt_plus_numeric');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_plus_numeric');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_plus_numeric');
        $asm->movRFromMem0(X64::R10, X64::RDX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_plus_numeric');

        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        $asm->movToBp(-8, X64::RCX);              // left
        $asm->movToBp(-16, X64::RDX);             // right

        // Allocate a fresh result array with capacity hint = lcount + rcount.
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->movRFromMem32(X64::R10, X64::RDX, 8);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);             // result

        // Phase 1: copy every entry of left, preserving keys.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movToBp(-48, X64::RAX);             // src
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->movToBp(-40, X64::RAX);             // count
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);             // i
        $asm->label('rt_plus_left_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -40);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_plus_left_done');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromMem0(X64::RDX, X64::RAX);   // key
        $asm->movRFromMem32(X64::R8, X64::RAX, 8); // value
        $asm->movRFromBp(X64::RCX, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_set');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_plus_left_loop');
        $asm->label('rt_plus_left_done');

        // Phase 2: add right entries whose keys are missing from the result.
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movToBp(-48, X64::RAX);             // src
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->movToBp(-40, X64::RAX);             // count
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);             // i
        $asm->label('rt_plus_right_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -40);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_plus_done');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromMem0(X64::RDX, X64::RAX);
        $asm->movToBp(-64, X64::RDX);             // key
        $asm->movRFromMem32(X64::R8, X64::RAX, 8);
        $asm->movToBp(-72, X64::R8);              // value
        $asm->movRFromBp(X64::RCX, -24);
        $asm->movRFromBp(X64::RDX, -64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_has');
        $asm->addImm(X64::RSP, 32);
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->je('rt_plus_right_next');
        $asm->movRFromBp(X64::RCX, -24);
        $asm->movRFromBp(X64::RDX, -64);
        $asm->movRFromBp(X64::R8, -72);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_set');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);
        $asm->label('rt_plus_right_next');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_plus_right_loop');

        $asm->label('rt_plus_done');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_plus_numeric');
        $asm->sarImm(X64::RCX, 1);
        $asm->sarImm(X64::RDX, 1);
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->addRR(X64::RAX, X64::RDX);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
    }

    private static function emitPatchI32(X64 $asm): void
    {
        $asm->label('rt_patch_i32');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);              // shadow space + 8-byte value
        $asm->movToBp(-8, X64::RCX);             // tagged string
        $asm->sarImm(X64::RDX, 1);
        $asm->sarImm(X64::R8, 1);                // raw int value

        // Bounds check: 0 <= offset && offset + 4 <= strlen(bytes).
        $asm->cmpImm(X64::RDX, 0);
        $asm->jl('rt_patch_i32_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::R9, X64::RAX, 8);   // length
        $asm->movRR(X64::R10, X64::RDX);
        $asm->addImm(X64::R10, 4);
        $asm->cmpRR(X64::R10, X64::R9);
        $asm->jg('rt_patch_i32_done');

        // Store the little-endian value in the local slot, then memcpy it
        // into bytes+16+offset (string payload starts at object+16).
        $asm->movMemFromR(X64::RBP, -16, X64::R8);
        $asm->movRFromBp(X64::RAX, -8);
        $asm->lea(X64::R10, X64::RAX, 16);
        $asm->addRR(X64::R10, X64::RDX);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->lea(X64::RDX, X64::RBP, -16);
        $asm->movImm(X64::R8, 4);
        $asm->call('rt_os_memcpy');

        $asm->label('rt_patch_i32_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitStringLen(X64 $asm): void
    {
        $asm->label('rt_strlen');
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // Ordered mixed-key arrays (PHP-style maps).
    //
    // Array object (stable header, 32 bytes):
    //   [0] type=2
    //   [8] count (entries used)
    //   [16] capacity
    //   [24] entries pointer -> heap block of capacity * 16 bytes
    // Each entry: [key tagged][value tagged].  Integer keys are tagged
    // integers; string keys are tagged string objects compared by content.
    // Insertion order is preserved; entries[0..count-1] drive foreach.
    // ---------------------------------------------------------------------
    private static function emitArrayNew(X64 $asm): void
    {
        $asm->label('rt_array_new');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);

        // Decode capacity hint (tagged count). Literal arrays with 1-2 items
        // get an exact 1/2-slot inline block (80/96 bytes instead of 128);
        // empty arrays keep 4 slots because `$a = []; $a[] = ...` patterns
        // would otherwise pay two extra migrations. Larger counts round up
        // to the next power of two as before.
        $asm->sarImm(X64::RCX, 1);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_array_new_capdone');
        $asm->movImm(X64::R10, 1);
        $asm->label('rt_array_new_capdone');
        $asm->movToBp(-16, X64::R10);            // capacity

        // Allocate header: type, count, capacity, entries, cursor, refs.
        // The cursor backs PHP's internal array pointer (current/next/prev/
        // reset/key); without a real cursor, php-parser's comment visitor
        // loops forever on files with two or more comments.
        // refs[40] implements copy-on-write value semantics for arrays:
        // rt_share() bumps it whenever another storage location receives the
        // array, and rt_array_cow() clones the array before an in-place edit
        // when refs > 1 (arrays are value types in PHP).
        // [48] nextKey: next auto-assigned integer key (tagged; 0 = unset).
        // Kept up to date by rt_array_set/rt_array_append_arr/rt_array_pop so
        // `$a[] = $v` is O(1) instead of scanning every key for the max.
        // One combined allocation: header (64 bytes) followed inline by the
        // entries buffer (capacity * 16 bytes). Most arrays (token arrays,
        // AST node child lists, argument arrays) stay at the initial capacity
        // of 4, so folding both blocks into a single block removes one heap
        // allocation and one allocator header per array; growth later moves
        // the entries to a separate buffer (rt_array_set_append /
        // rt_array_append_arr).
        $asm->movRFromBp(X64::RCX, -16);
        $asm->shlImm(X64::RCX, 4);
        $asm->addImm(X64::RCX, 64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);            // header
        $asm->addImm(X64::RAX, 64);
        $asm->movToBp(-32, X64::RAX);            // inline entries

        $asm->movRFromBp(X64::R10, -24);
        $asm->movImm(X64::R11, Value::TYPE_ARRAY);
        $asm->movMem0FromR(X64::R10, X64::R11);          // type
        $asm->movImm(X64::R11, 0);
        $asm->movMem32FromR(X64::R10, 8, X64::R11);      // count = 0
        $asm->movRFromBp(X64::R11, -16);
        $asm->movMem32FromR(X64::R10, 16, X64::R11);     // capacity
        $asm->movRFromBp(X64::R11, -32);
        $asm->movMem32FromR(X64::R10, 24, X64::R11);     // entries ptr
        $asm->movImm(X64::R11, 0);
        $asm->movMem32FromR(X64::R10, 32, X64::R11);     // cursor = 0
        $asm->movMem32FromR(X64::R10, 40, X64::R11);     // refs = 0 (unowned)
        $asm->movMem32FromR(X64::R10, 48, X64::R11);     // nextKey = 0 (unset)

        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_pack_u16/u32/u64(RCX = tagged int) -> tagged little-endian string.
     * Compiler lowers one-value pack('v'|'V'|'P', $x) to these to skip the
     * variadic Stdlib pack() call, which allocated an args array plus several
     * temporary strings on every emitted machine-code operand.
     */
    private static function emitPackHelpers(X64 $asm): void
    {
        $specs = [['rt_pack_u16', 2], ['rt_pack_u32', 4], ['rt_pack_u64', 8]];
        foreach ($specs as $sp) {
            $label = $sp[0];
            $len = $sp[1];
            $asm->label($label);
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 48);
            $asm->movRR(X64::RAX, X64::RCX);
            $asm->sarImm(X64::RAX, 1);
            $asm->movToBp(-8, X64::RAX);
            $asm->movImm(X64::RCX, 25 + $len);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_alloc');
            $asm->addImm(X64::RSP, 32);
            $asm->movToBp(-16, X64::RAX);
            $asm->movImm(X64::R10, Value::TYPE_STRING);
            $asm->movMem0FromR(X64::RAX, X64::R10);
            $asm->movImm(X64::R10, $len);
            $asm->lea(X64::R11, X64::RAX, 8);
            $asm->movMem0FromR(X64::R11, X64::R10);
            $asm->movRFromBp(X64::RDX, -8);
            $asm->movRFromBp(X64::R11, -16);
            $asm->lea(X64::R11, X64::R11, 16);
            $asm->movByteFromDL(X64::R11);
            for ($i = 1; $i < $len; $i++) {
                if ($i < $len) { $asm->sarImm(X64::RDX, 8); }
                $asm->addImm(X64::R11, 1);
                $asm->movByteFromDL(X64::R11);
            }
            $asm->movRFromBp(X64::RAX, -16);
            $asm->lea(X64::R11, X64::RAX, 16 + $len);
            $asm->movByteImm(X64::R11, 0, 0);
            $asm->lea(X64::R11, X64::RAX, 17 + $len);
            $asm->zero(X64::R10);
            $asm->movMem0FromR(X64::R11, X64::R10);
            $asm->movRFromBp(X64::RAX, -16);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }
    }

    /** rt_key_eq(a in RCX, b in RDX) -> RAX = 1 if equal else 0 (leaf). */
    /**
     * PHP internal array pointer helpers. RCX is the tagged array; the cursor
     * lives in the array header at offset 32. Each entry is [key][value], so
     * value = entries + cursor*16 + 8 and key = entries + cursor*16.
     */
    private static function emitArrayCursor(X64 $asm): void
    {
        $modes = [
            'rt_array_cur'   => ['delta' => 0,  'key' => false],
            'rt_array_next'  => ['delta' => 1,  'key' => false],
            'rt_array_prev'  => ['delta' => -1, 'key' => false],
            'rt_array_reset' => ['delta' => 0,  'key' => false, 'set' => 0],
            'rt_array_end'   => ['delta' => 0,  'key' => false, 'end' => true],
            'rt_array_key'   => ['delta' => 0,  'key' => true],
        ];
        foreach ($modes as $label => $mode) {
            $fail = $label . '_fail';
            $asm->label($label);
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 32);
            $asm->movToBp(-8, X64::RCX);                  // array

            // Must be a real array object.
            $asm->movImm(X64::R10, 16);
            $asm->cmpRR(X64::RCX, X64::R10);
            $asm->jb($fail);
            $asm->movRFromMem0(X64::R10, X64::RCX);
            $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
            $asm->jne($fail);

            $asm->movRFromBp(X64::R11, -8);
            $asm->movRFromMem32(X64::R10, X64::R11, 8);   // count
            $asm->movToBp(-16, X64::R10);
            $asm->movRFromMem32(X64::R9, X64::R11, 32);   // cursor

            if (!empty($mode['end'])) {
                $asm->movRR(X64::R9, X64::R10);
                $asm->subImm(X64::R9, 1);
            } elseif (isset($mode['set'])) {
                $asm->movImm(X64::R9, $mode['set']);
            } elseif ($mode['delta'] !== 0) {
                $asm->addImm(X64::R9, $mode['delta']);
            }
            // Persist the cursor even when it lands past the end, then
            // range-check. PHP's next() leaves the pointer past the last
            // element, and key() must then report null.
            $asm->movRFromBp(X64::R10, -8);
            $asm->movMem32FromR(X64::R10, 32, X64::R9);   // persist cursor
            $asm->cmpImm(X64::R9, 0);
            $asm->jl($fail);
            $asm->movRFromBp(X64::R10, -16);
            $asm->cmpRR(X64::R9, X64::R10);
            $asm->jge($fail);
            $asm->movRFromMem32(X64::R11, X64::R11, 24);  // entries (R11 = array)
            $asm->movRR(X64::R10, X64::R9);
            $asm->shlImm(X64::R10, 4);                    // cursor * 16
            $asm->addRR(X64::R11, X64::R10);
            if (!empty($mode['key'])) {
                $asm->movRFromMem0(X64::RAX, X64::R11);
            } else {
                $asm->movRFromMem32(X64::RAX, X64::R11, 8);
            }
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();

            $asm->label($fail);
            $asm->movImm(X64::RAX, $mode['key'] ? Value::NULL_ : Value::FALSE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }
    }

    private static function emitKeyEq(X64 $asm): void
    {
        $asm->label('rt_key_eq');
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->je('rt_key_eq_same');
        // If either side is a tagged integer (odd), they differ.
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_key_eq_false');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_key_eq_false');
        // Non-pointer immediates (NULL/TRUE/FALSE < 16) never compare equal.
        $asm->movImm(X64::RAX, 16);
        $asm->cmpRR(X64::RCX, X64::RAX);
        $asm->jb('rt_key_eq_false');
        $asm->cmpRR(X64::RDX, X64::RAX);
        $asm->jb('rt_key_eq_false');
        // Both must be string objects.
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_key_eq_false');
        $asm->movRFromMem0(X64::R10, X64::RDX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_key_eq_false');
        // Compare lengths then bytes.
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->movRFromMem32(X64::R11, X64::RDX, 8);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jne('rt_key_eq_false');
        $asm->lea(X64::R8, X64::RCX, 16);        // bytesA
        $asm->lea(X64::R9, X64::RDX, 16);        // bytesB
        // Fast reject: for >= 8-byte keys compare the first qword in one shot
        // (safe: each string object owns >= len bytes). Most unequal same-
        // length keys differ within the first 8 bytes.
        $asm->cmpImm(X64::R10, 8);
        $asm->jl('rt_key_eq_loop0');
        $asm->movRFromMem0(X64::RAX, X64::R8);
        $asm->movRFromMem0(X64::RCX, X64::R9);
        $asm->cmpRR(X64::RAX, X64::RCX);
        $asm->jne('rt_key_eq_false');
        $asm->movImm(X64::R11, 8);               // index
        $asm->jmp('rt_key_eq_loop');
        $asm->label('rt_key_eq_loop0');
        $asm->movImm(X64::R11, 0);               // index
        $asm->label('rt_key_eq_loop');
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jge('rt_key_eq_same');
        $asm->movRR(X64::RAX, X64::R8);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movzxByteFromMem(X64::RAX, X64::RAX, 0);
        $asm->movRR(X64::RCX, X64::R9);
        $asm->addRR(X64::RCX, X64::R11);
        $asm->movzxByteFromMem(X64::RCX, X64::RCX, 0);
        $asm->cmpRR(X64::RAX, X64::RCX);
        $asm->jne('rt_key_eq_false');
        $asm->addImm(X64::R11, 1);
        $asm->jmp('rt_key_eq_loop');
        $asm->label('rt_key_eq_same');
        $asm->movImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_key_eq_false');
        $asm->movImm(X64::RAX, 0);
        $asm->ret();
    }

    /** rt_array_find_key(array in RCX, key in RDX) -> tagged position, or 0 when absent. */
    private static function emitArrayFindKey(X64 $asm): void
    {
        $asm->label('rt_array_find_key');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->movToBp(-24, X64::RAX);
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);
        $asm->label('rt_array_find_key_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_find_key_missing');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_array_find_key_found');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_array_find_key_loop');
        $asm->label('rt_array_find_key_found');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->shlImm(X64::RAX, 1);
        $asm->addImm(X64::RAX, 1);
        $asm->jmp('rt_array_find_key_done');
        $asm->label('rt_array_find_key_missing');
        $asm->movImm(X64::RAX, 0);
        $asm->label('rt_array_find_key_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** rt_array_get(array in RCX, key in RDX) -> value or NULL. */
    private static function emitArrayGet(X64 $asm): void
    {
        $asm->label('rt_array_get');
        // Non-array / immediate operands behave like an empty array -> null.
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_array_get_null_guard');
        $asm->movImm(X64::RAX, 16);
        $asm->cmpRR(X64::RCX, X64::RAX);
        $asm->jb('rt_array_get_null_guard');
        $asm->movRFromMem0(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::TYPE_ARRAY);
        $asm->jne('rt_array_get_null_guard');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 80);
        $asm->movToBp(-8, X64::RCX);             // array
        $asm->movToBp(-16, X64::RDX);            // key
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->movToBp(-24, X64::RAX);            // count
        // Fast path: integer key k stored at slot k (the common list layout:
        // token arrays, parser stacks, fixup lists) is O(1) instead of a
        // linear scan. Non-matching keys fall through to the full scan.
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->je('rt_array_get_scan');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->sarImm(X64::RAX, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_array_get_scan');
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::RAX, X64::R11);
        $asm->jge('rt_array_get_scan');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R10, X64::R10, 24);   // entries
        $asm->movRR(X64::R11, X64::RAX);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::R10, X64::R11);               // entry ptr
        $asm->movRFromMem0(X64::R8, X64::R10);         // entry key
        $asm->movRFromBp(X64::R9, -16);                // requested key
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jne('rt_array_get_scan');
        $asm->movToBp(-32, X64::RAX);
        $asm->movToBp(-40, X64::R10);
        $asm->jmp('rt_array_get_found');
        $asm->label('rt_array_get_scan');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);            // idx

        $asm->label('rt_array_get_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_get_missing');
        // entry = entries + idx*16
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-40, X64::RAX);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        // Inline fast path: identical tagged key, or a non-matching tagged
        // integer (cannot equal a string key) skips the rt_key_eq call.
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->je('rt_array_get_found');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_array_get_next');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_array_get_found');
        $asm->label('rt_array_get_next');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_array_get_loop');

        $asm->label('rt_array_get_found');
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        // Array entries may hold reference boxes. Reads expose the referenced
        // value, never the internal TYPE_REF pointer.
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_get_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->jb('rt_array_get_done');
        $asm->movRFromMem0(X64::R10, X64::RAX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_array_get_done');
        $asm->movRFromMem32(X64::RAX, X64::RAX, Value::REF_VALUE_OFFSET);
        $asm->jmp('rt_array_get_done');
        $asm->label('rt_array_get_missing');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label('rt_array_get_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_array_get_null_guard');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
    }

    /** rt_array_set(array in RCX, key in RDX, value in R8) -> array. */
    private static function emitArraySet(X64 $asm): void
    {
        // Internal variant used only when binding a bucket to a reference
        // box: replace the bucket pointer even if its old value is a box.
        $asm->label('rt_array_bind_ref');
        $asm->movImm(X64::R9, 1);
        $asm->jmp('rt_array_set_impl');

        $asm->label('rt_array_set');
        // R9 is volatile and ordinary callers only pass RCX/RDX/R8.
        // Never let stale caller state accidentally enable bind-ref mode.
        $asm->movImm(X64::R9, 0);
        $asm->label('rt_array_set_impl');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);             // array
        $asm->movToBp(-16, X64::RDX);            // key
        $asm->movToBp(-24, X64::R8);             // value
        $asm->movToBp(-80, X64::R9);             // bind-ref mode
        // Copy-on-write: detach a shared receiver, and register the stored
        // value as an owner of its (possibly array) payload.
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_cow');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);
        $asm->movRFromBp(X64::RCX, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->movToBp(-32, X64::RAX);            // count
        // Fast path for integer keys stored at their own slot (lists).
        $asm->movRFromBp(X64::RAX, -16);         // key
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_array_set_scan');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->sarImm(X64::R10, 1);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jl('rt_array_set_scan');
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jl('rt_array_set_slotchk');
        $asm->jne('rt_array_set_scan');
        // Appending at key == count: if the tracked next auto key equals this
        // key the array is a contiguous 0..count-1 list, so the key cannot
        // exist yet and the linear duplicate scan is unnecessary. Without
        // this, `for ($i=0;$i<$n;$i++) $a[$i]=0;` was O(n^2) in the runtime.
        $asm->movRFromBp(X64::R9, -8);
        $asm->movRFromMem32(X64::R9, X64::R9, 48);
        $asm->cmpRR(X64::R9, X64::RAX);
        $asm->je('rt_array_set_append');
        $asm->jmp('rt_array_set_scan');
        $asm->label('rt_array_set_slotchk');
        $asm->movRFromBp(X64::R11, -8);
        $asm->movRFromMem32(X64::R11, X64::R11, 24);
        $asm->movRR(X64::R9, X64::R10);
        $asm->shlImm(X64::R9, 4);
        $asm->addRR(X64::R11, X64::R9);          // entry ptr
        $asm->movRFromMem0(X64::R9, X64::R11);   // entry key
        $asm->cmpRR(X64::R9, X64::RAX);
        $asm->jne('rt_array_set_scan');
        $asm->movToBp(-40, X64::R10);
        $asm->movToBp(-48, X64::R11);
        $asm->jmp('rt_array_set_found');
        $asm->label('rt_array_set_scan');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-40, X64::RAX);            // idx

        $asm->label('rt_array_set_loop');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_set_append');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -40);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-48, X64::RAX);            // entry ptr
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->je('rt_array_set_found');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_array_set_next');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_array_set_found');
        $asm->label('rt_array_set_next');
        $asm->movRFromBp(X64::RAX, -40);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-40, X64::RAX);
        $asm->jmp('rt_array_set_loop');

        $asm->label('rt_array_set_found');
        $asm->movRFromBp(X64::R10, -80);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_array_set_replace');
        // A reference-valued entry is an alias shared by every array copy.
        // Update its box contents instead of replacing the entry pointer.
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::RCX, X64::RAX, 8);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_set_replace');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_set_replace');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_array_set_replace');
        $asm->movToBp(-56, X64::RCX);             // reference box
        $asm->movRFromMem32(X64::RCX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -56);
        $asm->movRFromBp(X64::R11, -24);
        $asm->movMem32FromR(X64::R10, 8, X64::R11);
        $asm->movRFromBp(X64::RAX, -8);          // updated array
        $asm->jmp('rt_array_set_done');

        $asm->label('rt_array_set_replace');
        // Ordinary slots drop their previous value and take the shared value.
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::RCX, X64::RAX, 8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromBp(X64::R10, -24);
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);
        $asm->movRFromBp(X64::RAX, -8);          // updated (possibly copied) array
        $asm->jmp('rt_array_set_done');

        $asm->label('rt_array_set_append');
        // Grow entries when count == capacity.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::R11, X64::RAX, 16);  // capacity
        $asm->movRFromBp(X64::R10, -32);               // count
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jl('rt_array_set_no_grow');
        $asm->shlImm(X64::R11, 1);                     // new capacity
        $asm->movToBp(-64, X64::R11);
        // Entries initially live inline right after the 64-byte header; such
        // a pointer is not a heap block base, so HeapReAlloc cannot be used.
        // Move them to a standalone buffer (alloc + copy) in that case.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::R8, X64::RAX, 24);
        $asm->addImm(X64::RAX, 64);
        $asm->cmpRR(X64::R8, X64::RAX);
        $asm->jne('rt_array_set_grow_realloc');
        $asm->label('rt_array_set_grow_copy_alloc');
        $asm->movRFromBp(X64::RCX, -64);
        $asm->shlImm(X64::RCX, 4);                     // new bytes
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-72, X64::RAX);                  // new entries
        $asm->movRFromBp(X64::RCX, -64);
        $asm->shlImm(X64::RCX, 3);                     // old bytes (cap/2 * 16)
        $asm->movRFromBp(X64::R8, -8);
        $asm->movRFromMem32(X64::R8, X64::R8, 24);
        $asm->movRFromBp(X64::R9, -72);
        $asm->label('rt_array_set_grow_copy');
        $asm->movRFromMem0(X64::R10, X64::R8);
        $asm->movMem0FromR(X64::R9, X64::R10);
        $asm->addImm(X64::R8, 8);
        $asm->addImm(X64::R9, 8);
        $asm->subImm(X64::RCX, 8);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->jne('rt_array_set_grow_copy');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::RAX, -72);
        $asm->movMem32FromR(X64::R10, 24, X64::RAX);   // entries
        $asm->movRFromBp(X64::R11, -64);
        $asm->movMem32FromR(X64::R10, 16, X64::R11);   // capacity
        $asm->jmp('rt_array_set_no_grow');
        $asm->label('rt_array_set_grow_realloc');
        // rt_realloc(entries, oldsize=newcap*8, newsize=newcap*16)
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RCX, X64::R10, 24);   // old entries
        $asm->movRFromBp(X64::R11, -64);               // newcap
        $asm->movRR(X64::RDX, X64::R11);
        $asm->shlImm(X64::RDX, 3);                     // oldsize
        $asm->movRR(X64::R8, X64::R11);
        $asm->shlImm(X64::R8, 4);                      // newsize
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_realloc');
        $asm->addImm(X64::RSP, 32);
        // On failure, keep the old buffer and retry via allocate-and-copy.
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_array_set_grow_copy_alloc');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR(X64::R10, 24, X64::RAX);   // update entries ptr
        $asm->movRFromBp(X64::R11, -64);
        $asm->movMem32FromR(X64::R10, 16, X64::R11);   // update capacity

        $asm->label('rt_array_set_no_grow');
        // A newly inserted string key is owned by the array independently
        // of the caller's temporary key value. Tagged integer keys are no-op.
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);
        // entry = entries + count*16; store key/value; count++.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromBp(X64::R10, -16);
        $asm->movMem0FromR(X64::RAX, X64::R10);        // key
        $asm->movRFromBp(X64::R10, -24);
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);    // value
        $asm->movRFromBp(X64::R11, -32);
        $asm->addImm(X64::R11, 1);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR(X64::R10, 8, X64::R11);    // count
        // Maintain the next auto-increment integer key (tagged) for O(1)
        // appends: candidate = key + 2 when key is an int and larger.
        $asm->movRFromBp(X64::R11, -16);               // key
        $asm->movRR(X64::R8, X64::R11);
        $asm->andImm(X64::R8, 1);
        $asm->je('rt_array_set_nk_done');
        $asm->addImm(X64::R11, 2);
        // PHP only raises the next free key for non-negative integer keys:
        // `$a[-5]='m'; $a[]='n'` appends at key 0, not -4. Tagged candidate
        // for key k is 2*(k+2)+1; for k < -1 that is <= 0, so skip those.
        $asm->testRR(X64::R11, X64::R11);
        $asm->jle('rt_array_set_nk_done');
        $asm->movRFromMem32(X64::R8, X64::R10, 48);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_array_set_nk_store');
        $asm->cmpRR(X64::R11, X64::R8);
        $asm->jle('rt_array_set_nk_done');
        $asm->label('rt_array_set_nk_store');
        $asm->movMem32FromR(X64::R10, 48, X64::R11);
        $asm->label('rt_array_set_nk_done');
        $asm->movRR(X64::RAX, X64::R10);

        $asm->label('rt_array_set_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitArrayLen(X64 $asm): void
    {
        $asm->label('rt_array_len');
        // Non-array values (including immediates) count as zero rather than
        // dereferencing an invalid pointer.
        $asm->movImm(X64::RAX, 16);
        $asm->cmpRR(X64::RCX, X64::RAX);
        $asm->jb('rt_array_len_zero');
        $asm->movRFromMem0(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::TYPE_ARRAY);
        $asm->jne('rt_array_len_zero');
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_array_len_zero');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();
    }

    /** rt_array_key_at(array in RCX, tagged position in RDX) -> key / NULL. */
    private static function emitArrayKeyAt(X64 $asm): void
    {
        $asm->label('rt_array_key_at');
        $asm->sarImm(X64::RDX, 1);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->cmpRR(X64::RDX, X64::R10);
        $asm->jb('rt_array_key_at_ok');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
        $asm->label('rt_array_key_at_ok');
        $asm->movRFromMem32(X64::RAX, X64::RCX, 24);
        $asm->shlImm(X64::RDX, 4);
        $asm->addRR(X64::RAX, X64::RDX);
        $asm->movRFromMem0(X64::RAX, X64::RAX);
        $asm->ret();
    }

    /** rt_array_val_at(array in RCX, tagged position in RDX) -> value / NULL. */
    private static function emitArrayValAt(X64 $asm): void
    {
        $asm->label('rt_array_val_at');
        $asm->sarImm(X64::RDX, 1);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->cmpRR(X64::RDX, X64::R10);
        $asm->jb('rt_array_val_at_ok');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
        $asm->label('rt_array_val_at_ok');
        $asm->movRFromMem32(X64::RAX, X64::RCX, 24);
        $asm->shlImm(X64::RDX, 4);
        $asm->addRR(X64::RAX, X64::RDX);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->ret();
    }

    /** Return the raw stored bucket value, preserving TYPE_REF box identity. */
    private static function emitArrayRawAt(X64 $asm): void
    {
        $asm->label('rt_array_raw_at');
        $asm->sarImm(X64::RDX, 1);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->cmpRR(X64::RDX, X64::R10);
        $asm->jb('rt_array_raw_at_ok');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
        $asm->label('rt_array_raw_at_ok');
        $asm->movRFromMem32(X64::RAX, X64::RCX, 24);
        $asm->shlImm(X64::RDX, 4);
        $asm->addRR(X64::RAX, X64::RDX);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->ret();
    }

    /** Promote one array bucket to a persistent reference box. */
    private static function emitArrayRefAt(X64 $asm): void
    {
        $asm->label('rt_array_ref_at');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->sarImm(X64::RDX, 1);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->cmpRR(X64::RDX, X64::R10);
        $asm->jae('rt_array_ref_at_missing');
        $asm->movRFromMem32(X64::R10, X64::RCX, 24);
        $asm->movRR(X64::R11, X64::RDX);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movToBp(-24, X64::R10);
        $asm->movRFromMem32(X64::RCX, X64::R10, 8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_ensure');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->movMem32FromR(X64::R10, 8, X64::RAX);
        $asm->jmp('rt_array_ref_at_done');
        $asm->label('rt_array_ref_at_missing');
        $asm->movImm(X64::RAX, 0);
        $asm->label('rt_array_ref_at_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }


    /** rt_array_append(array in RCX, value in RDX) -> assigned value. */
    private static function emitArrayAppend(X64 $asm): void
    {
        $asm->label('rt_array_append');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RDX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_append_arr');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_array_append_arr(array in RCX, value in RDX) -> updated array.
     * Uses the header's nextKey field (next auto integer key, tagged) so an
     * append is O(1): copy-on-write detach, share the value, grow if needed,
     * store key/value at entries[count], bump count and nextKey. Returns the
     * (possibly detached) array pointer so callers can store it back.
     */
    private static function emitArrayAppendArr(X64 $asm): void
    {
        $asm->label('rt_array_append_arr');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);             // array
        $asm->movToBp(-16, X64::RDX);            // value

        // Detach a shared receiver (rt_array_cow returns RCX unchanged when
        // refs <= 1 or the value is not an array).
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_cow');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);

        // Register the stored value as an owner of its payload.
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);

        // key = header->nextKey, defaulting to tagged 0 when unset.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R11, X64::R10, 48);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_array_append_arr_havekey');
        $asm->movImm(X64::R11, Value::encodeInt(0));
        $asm->label('rt_array_append_arr_havekey');
        $asm->movToBp(-24, X64::R11);            // key (tagged)

        $asm->movRFromMem32(X64::R10, X64::R10, 8);
        $asm->movToBp(-32, X64::R10);            // count

        // Grow entries (capacity *= 2) when full.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R11, X64::R10, 16);   // capacity
        $asm->movRFromBp(X64::R9, -32);                // count
        $asm->cmpRR(X64::R9, X64::R11);
        $asm->jl('rt_array_append_arr_nogrow');
        $asm->shlImm(X64::R11, 1);
        $asm->movToBp(-40, X64::R11);                  // new capacity
        // Inline entries (header + 64) cannot be HeapReAlloc'ed; move them to
        // a fresh standalone buffer and copy the old contents.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::R8, X64::RAX, 24);
        $asm->addImm(X64::RAX, 64);
        $asm->cmpRR(X64::R8, X64::RAX);
        $asm->jne('rt_array_append_arr_grow_realloc');
        $asm->label('rt_array_append_arr_grow_copy_alloc');
        $asm->movRFromBp(X64::RCX, -40);
        $asm->shlImm(X64::RCX, 4);                     // new bytes
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-72, X64::RAX);                  // new entries
        $asm->movRFromBp(X64::RCX, -40);
        $asm->shlImm(X64::RCX, 3);                     // old bytes (cap/2 * 16)
        $asm->movRFromBp(X64::R8, -8);
        $asm->movRFromMem32(X64::R8, X64::R8, 24);
        $asm->movRFromBp(X64::R9, -72);
        $asm->label('rt_array_append_arr_grow_copy');
        $asm->movRFromMem0(X64::R10, X64::R8);
        $asm->movMem0FromR(X64::R9, X64::R10);
        $asm->addImm(X64::R8, 8);
        $asm->addImm(X64::R9, 8);
        $asm->subImm(X64::RCX, 8);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->jne('rt_array_append_arr_grow_copy');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::RAX, -72);
        $asm->movMem32FromR(X64::R10, 24, X64::RAX);   // entries
        $asm->movRFromBp(X64::R11, -40);
        $asm->movMem32FromR(X64::R10, 16, X64::R11);   // capacity
        $asm->jmp('rt_array_append_arr_nogrow');
        $asm->label('rt_array_append_arr_grow_realloc');
        // rt_realloc(entries, oldsize=newcap*8, newsize=newcap*16)
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RCX, X64::R10, 24);   // old entries
        $asm->movRFromBp(X64::R11, -40);               // newcap
        $asm->movRR(X64::RDX, X64::R11);
        $asm->shlImm(X64::RDX, 3);
        $asm->movRR(X64::R8, X64::R11);
        $asm->shlImm(X64::R8, 4);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_realloc');
        $asm->addImm(X64::RSP, 32);
        // Keep the old buffer valid and fall back to allocate-and-copy.
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_array_append_arr_grow_copy_alloc');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR(X64::R10, 24, X64::RAX);   // entries
        $asm->movRFromBp(X64::R11, -40);
        $asm->movMem32FromR(X64::R10, 16, X64::R11);   // capacity

        $asm->label('rt_array_append_arr_nogrow');
        // entry = entries + count*16; store key/value; count++.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RAX, X64::R10, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromBp(X64::R8, -24);
        $asm->movMem0FromR(X64::RAX, X64::R8);         // key
        $asm->movRFromBp(X64::R8, -16);
        $asm->movMem32FromR(X64::RAX, 8, X64::R8);     // value
        $asm->movRFromBp(X64::R11, -32);
        $asm->addImm(X64::R11, 1);
        $asm->movMem32FromR(X64::R10, 8, X64::R11);    // count
        // nextKey = key + 2.
        $asm->movRFromBp(X64::R8, -24);
        $asm->addImm(X64::R8, 2);
        $asm->movMem32FromR(X64::R10, 48, X64::R8);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_array_extend(dst array in RCX, src array in RDX) -> dst.
     * Appends every element of src to dst in order. Integer keys are
     * reindexed (append), string keys are preserved (matching PHP spread).
     */
    private static function emitArrayExtend(X64 $asm, DataSection $data): void
    {
        $spreadError = $data->addCString('Only arrays and Traversables can be unpacked', 'err_unpack_type');
        $asm->label('rt_array_extend');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);              // dst
        $asm->movToBp(-16, X64::RDX);             // src

        // The destination is an internal array; an invalid spread source throws.
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_extend_done');
        $asm->cmpRR(X64::RDX, X64::R10);
        $asm->jb('rt_array_extend_invalid');
        $asm->movRFromMem0(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::TYPE_ARRAY);
        $asm->jne('rt_array_extend_done');
        $asm->movRFromMem0(X64::RAX, X64::RDX);
        $asm->cmpImm(X64::RAX, Value::TYPE_ARRAY);
        $asm->jne('rt_array_extend_invalid');

        // Detach a shared destination before appending to it.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_cow');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);
        // rt_array_cow is a normal Win64 call and may clobber every volatile
        // register, including RDX. Reload the source header before reading it.
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromMem32(X64::RAX, X64::RDX, 8);
        $asm->movToBp(-24, X64::RAX);             // src count
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);             // i

        $asm->label('rt_array_extend_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_extend_done');
        // entry = src.entries + i*16
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-40, X64::RAX);             // entry ptr
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->movToBp(-48, X64::RAX);             // value
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRFromMem0(X64::R10, X64::RAX);   // key
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, 1);
        $asm->je('rt_array_extend_keyed');
        // Integer key: append (reindex).
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_append_arr');
        $asm->addImm(X64::RSP, 32);
        // The internal append helper returns the possibly detached destination array.
        // Keep the same updated-pointer contract as the string-keyed set path.
        $asm->movToBp(-8, X64::RAX);
        $asm->jmp('rt_array_extend_next');
        $asm->label('rt_array_extend_keyed');
        // String key: preserve key.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -40);
        $asm->movRFromMem0(X64::RDX, X64::RDX);
        $asm->movRFromBp(X64::R8, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_set');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);
        $asm->label('rt_array_extend_next');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_array_extend_loop');

        $asm->label('rt_array_extend_invalid');
        // Unpacking a non-array is a runtime error, not an empty spread.
        // Throw a readable runtime error through the active exception handler.
        $asm->leaRip(X64::RCX, $spreadError);
        $asm->movImm(X64::RDX, strlen('Only arrays and Traversables can be unpacked'));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);

        $asm->label('rt_array_extend_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * Dynamic call with arguments supplied as an array.
     *
     *   rt_apply_fn  : RCX = code address, RDX = args array, R8 = meta
     *   rt_apply_meth: RCX = code address, RDX = args array, R8 = meta,
     *                  R9 = receiver ($this / closure object, goes in RCX)
     *
     * meta = targetParams | (variadic << 20). Missing slots are padded with
     * UNDEF so callees can apply defaults; when the variadic bit is set one
     * extra trailing UNDEF terminator is always supplied so the callee can
     * find the end of the argument list on the stack.
     */
    private static function emitApplyFn(X64 $asm, DataSection $data, string $namedArgError): void
    {
        self::emitApplyBody($asm, $data, 'rt_apply_fn', [X64::RCX, X64::RDX, X64::R8, X64::R9], false, $namedArgError);
    }

    private static function emitApplyMeth(X64 $asm, DataSection $data, string $namedArgError): void
    {
        self::emitApplyBody($asm, $data, 'rt_apply_meth', [X64::RDX, X64::R8, X64::R9], true, $namedArgError);
    }

    private static function emitApplyBody(X64 $asm, DataSection $data, string $label, array $argRegs, bool $hasThis, string $namedArgError): void
    {
        $regCount = count($argRegs);
        $asm->label($label);
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        $asm->movToBp(-8, X64::RCX);              // target
        $asm->movToBp(-16, X64::RDX);             // args array
        $asm->movToBp(-24, X64::R8);              // meta
        if ($hasThis) $asm->movToBp(-32, X64::R9);
        $asm->movRFromMem32(X64::RAX, X64::RDX, 8);
        $asm->movToBp(-40, X64::RAX);             // n
        $asm->movRFromMem32(X64::RAX, X64::RDX, 24);
        $asm->movToBp(-48, X64::RAX);             // entries ptr

        // Do not silently reinterpret PHP string-keyed unpack entries as
        // positional arguments. Full name-to-parameter binding requires
        // per-callable parameter metadata; until that exists, fail explicitly.
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-88, X64::RAX);             // i
        $asm->label($label . '_check_named_loop');
        $asm->movRFromBp(X64::R10, -88);
        $asm->movRFromBp(X64::R11, -40);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge($label . '_check_named_done');
        $asm->shlImm(X64::R10, 4);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movRFromMem0(X64::R11, X64::RAX);   // tagged array key
        $asm->andImm(X64::R11, 1);
        $asm->je($label . '_named_arg_error');    // string key
        $asm->movRFromBp(X64::RAX, -88);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-88, X64::RAX);
        $asm->jmp($label . '_check_named_loop');
        $asm->label($label . '_named_arg_error');
        $asm->leaRip(X64::RCX, $namedArgError);
        $asm->movImm(X64::RDX, strlen('Named arguments from unpacked arrays are not supported by dynamic calls'));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->label($label . '_check_named_done');

        // total = max(n, targetParams) + (variadic ? 1 : 0)
        $asm->movRFromBp(X64::R10, -24);
        $asm->andImm(X64::R10, 0xFFFFF);
        $asm->movRFromBp(X64::RAX, -40);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->jge($label . '_tp_done');
        $asm->movRR(X64::RAX, X64::R10);
        $asm->label($label . '_tp_done');
        $asm->movRFromBp(X64::R10, -24);
        $asm->andImm(X64::R10, 1 << 20);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je($label . '_novar');
        $asm->addImm(X64::RAX, 1);
        $asm->label($label . '_novar');
        // slots = max(total, regCount)
        $asm->cmpImm(X64::RAX, $regCount);
        $asm->jge($label . '_slots_ok');
        $asm->movImm(X64::RAX, $regCount);
        $asm->label($label . '_slots_ok');
        // k = slots - regCount
        $asm->subImm(X64::RAX, $regCount);
        $asm->movToBp(-64, X64::RAX);
        // alloc = align16(32 + k*8)
        $asm->movRR(X64::R10, X64::RAX);
        $asm->shlImm(X64::R10, 3);
        $asm->addImm(X64::R10, 32 + 15);
        $asm->andImm(X64::R10, -16);
        $asm->movToBp(-72, X64::R10);
        $asm->subRR(X64::RSP, X64::R10);

        // Fill stack-resident arguments (indices regCount..slots-1) right to left.
        $asm->movRFromBp(X64::RAX, -64);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je($label . '_fill_done');
        $asm->subImm(X64::RAX, 1);
        $asm->movToBp(-80, X64::RAX);             // j = k-1
        $asm->label($label . '_fill_loop');
        $asm->movRFromBp(X64::R10, -80);
        $asm->addImm(X64::R10, $regCount);        // idx = regCount + j
        $asm->movRFromBp(X64::R11, -40);          // n
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge($label . '_fill_undef');
        $asm->movRR(X64::RAX, X64::R10);
        $asm->shlImm(X64::RAX, 4);
        $asm->movRFromBp(X64::R11, -48);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->jmp($label . '_fill_store');
        $asm->label($label . '_fill_undef');
        $asm->movImm(X64::RAX, Value::UNDEF_);
        $asm->label($label . '_fill_store');
        $asm->movRFromBp(X64::R10, -80);
        $asm->shlImm(X64::R10, 3);
        $asm->addImm(X64::R10, 32);
        $asm->movRR(X64::R11, X64::RSP);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movMem0FromR(X64::R11, X64::RAX);
        $asm->movRFromBp(X64::RAX, -80);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je($label . '_fill_done');
        $asm->subImm(X64::RAX, 1);
        $asm->movToBp(-80, X64::RAX);
        $asm->jmp($label . '_fill_loop');
        $asm->label($label . '_fill_done');

        // Register arguments.
        if ($hasThis) {
            $asm->movRFromBp(X64::RCX, -32);
        }
        foreach ($argRegs as $i => $dest) {
            $undefLabel = $label . '_arg' . $i . '_undef';
            $storeLabel = $label . '_arg' . $i . '_store';
            $asm->movRFromBp(X64::R10, -40);       // n
            $asm->cmpImm(X64::R10, $i);
            $asm->jle($undefLabel);                // n <= i -> missing
            $asm->movRFromBp(X64::R10, -48);       // entries
            $asm->movRFromMem32(X64::RAX, X64::R10, $i * 16 + 8);
            $asm->jmp($storeLabel);
            $asm->label($undefLabel);
            $asm->movImm(X64::RAX, Value::UNDEF_);
            $asm->label($storeLabel);
            $asm->movRR($dest, X64::RAX);
        }

        $asm->movRFromBp(X64::R11, -8);
        $asm->callReg(X64::R11);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_eq(a in RCX, b in RDX) -> tagged bool
    // ---------------------------------------------------------------------
    private static function emitEq(X64 $asm): void
    {
        $asm->label('rt_eq');
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movImm(X64::R11, Value::TRUE_);
        $asm->raw("\x49\x0F\x44\xC3");  // cmove rax, r11 (dest=rax, src=r11)
        $asm->ret();
    }

    /**
     * rt_eqv(a in RCX, b in RDX) -> tagged bool.
     * PHP 7.4 loose equality uses the same comparison table as relational
     * operators (a == b  <=>  compare(a, b) == 0), so delegate to rt_compare
     * to obtain the implicit conversions for numeric strings, bool and null.
     * rt_key_eq (pure tag/content equality) is kept for array keys and ===.
     */
    private static function emitEqv(X64 $asm): void
    {
        $asm->label('rt_eqv');
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_compare');
        $asm->addImm(X64::RSP, 40);
        // rt_compare returns untagged 0 when the two values compare equal.
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->movImm(X64::R11, Value::FALSE_);
        $asm->raw("\x49\x0F\x45\xC3");  // cmovne rax, r11 (nonzero compare => false)
        $asm->ret();
    }

    /**
     * Strict identity (===): integers and immediates must be the same word,
     * strings compare by length+bytes, other heap objects by pointer.
     */
    private static function emitIdentical(X64 $asm): void
    {
        $asm->label('rt_identical');
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->je('rt_identical_true');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_identical_false');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_identical_false');
        $asm->movImm(X64::RAX, 16);
        $asm->cmpRR(X64::RCX, X64::RAX);
        $asm->jb('rt_identical_false');
        $asm->cmpRR(X64::RDX, X64::RAX);
        $asm->jb('rt_identical_false');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->movRFromMem0(X64::R11, X64::RDX);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jne('rt_identical_false');
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_identical_false');
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 40);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movImm(X64::R11, Value::TRUE_);
        $asm->raw("\x49\x0F\x45\xC3");  // cmovne rax, r11
        $asm->ret();
        $asm->label('rt_identical_true');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();
        $asm->label('rt_identical_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();
    }

    /**
     * rt_str_to_int(RCX = tagged string) -> RAX = parsed signed int,
     * RDX = 1 when the whole string is numeric (optional whitespace and
     * sign allowed), else 0. Only volatile registers are touched.
     */
    private static function emitStrToInt(X64 $asm): void
    {
        $asm->label('rt_str_to_int');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);   // length
        $asm->lea(X64::R8, X64::RCX, 16);             // current pointer
        $asm->movRR(X64::R9, X64::R8);
        $asm->addRR(X64::R9, X64::R10);               // end pointer
        $asm->zero(X64::RCX);                         // accumulator
        $asm->zero(X64::R11);                         // flags: 1 neg, 2 hasdigit
        $asm->zero(X64::RDX);                         // numeric flag

        // Skip leading whitespace.
        $asm->label('rt_sti_ws1');
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jae('rt_sti_sign');
        $asm->movzxByteFromMem(X64::R10, X64::R8);
        $asm->cmpImm(X64::R10, 32); $asm->je('rt_sti_ws1n');
        $asm->cmpImm(X64::R10, 9);  $asm->je('rt_sti_ws1n');
        $asm->cmpImm(X64::R10, 10); $asm->je('rt_sti_ws1n');
        $asm->cmpImm(X64::R10, 13); $asm->je('rt_sti_ws1n');
        $asm->jmp('rt_sti_sign');
        $asm->label('rt_sti_ws1n');
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_sti_ws1');

        // Optional sign.
        $asm->label('rt_sti_sign');
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jae('rt_sti_digits');
        $asm->movzxByteFromMem(X64::R10, X64::R8);
        $asm->cmpImm(X64::R10, 45);
        $asm->jne('rt_sti_plus');
        $asm->orImm(X64::R11, 1);
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_sti_digits');
        $asm->label('rt_sti_plus');
        $asm->cmpImm(X64::R10, 43);
        $asm->jne('rt_sti_digits');
        $asm->addImm(X64::R8, 1);

        // Digits (value = value*10 + digit).
        $asm->label('rt_sti_digits');
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jae('rt_sti_after');
        $asm->movzxByteFromMem(X64::R10, X64::R8);
        $asm->cmpImm(X64::R10, 48);
        $asm->jl('rt_sti_after');
        $asm->cmpImm(X64::R10, 57);
        $asm->jg('rt_sti_after');
        $asm->orImm(X64::R11, 2);
        $asm->subImm(X64::R10, 48);
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->shlImm(X64::RAX, 2);
        $asm->addRR(X64::RCX, X64::RAX);
        $asm->shlImm(X64::RCX, 1);
        $asm->addRR(X64::RCX, X64::R10);
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_sti_digits');

        // Require at least one digit; only trailing whitespace may follow.
        $asm->label('rt_sti_after');
        $asm->movRR(X64::RAX, X64::R11);
        $asm->andImm(X64::RAX, 2);
        $asm->je('rt_sti_done');
        $asm->label('rt_sti_ws2');
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jae('rt_sti_numeric');
        $asm->movzxByteFromMem(X64::R10, X64::R8);
        $asm->cmpImm(X64::R10, 32); $asm->je('rt_sti_ws2n');
        $asm->cmpImm(X64::R10, 9);  $asm->je('rt_sti_ws2n');
        $asm->cmpImm(X64::R10, 10); $asm->je('rt_sti_ws2n');
        $asm->cmpImm(X64::R10, 13); $asm->je('rt_sti_ws2n');
        $asm->jmp('rt_sti_done');
        $asm->label('rt_sti_ws2n');
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_sti_ws2');
        $asm->label('rt_sti_numeric');
        $asm->movImm(X64::RDX, 1);

        $asm->label('rt_sti_done');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->movRR(X64::R10, X64::R11);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_sti_ret');
        $asm->neg(X64::RAX);
        $asm->label('rt_sti_ret');
        $asm->ret();
    }

    /**
     * rt_compare(RCX = a, RDX = b) -> untagged signed RAX (-1/0/1).
     * Implements PHP 7.4 relational comparison for ints, numeric strings,
     * literals and lexicographic string comparison otherwise.
     */
    private static function emitCompare(X64 $asm): void
    {
        $asm->label('rt_compare');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);    // original a
        $asm->movToBp(-16, X64::RDX);   // original b

        // Classify a: kind 0=int (numeric value in -24), 1=string, 2=other.
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_cmp_a_int');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 0xF);
        $asm->jne('rt_cmp_a_imm');
        $asm->movRFromMem0(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::TYPE_STRING);
        $asm->je('rt_cmp_a_str');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movToBp(-24, X64::RAX);
        $asm->movImm(X64::RAX, 3);
        $asm->movToBp(-40, X64::RAX);
        $asm->jmp('rt_cmp_class_b');

        $asm->label('rt_cmp_a_int');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->sarImm(X64::RAX, 1);
        $asm->movToBp(-24, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movToBp(-40, X64::RAX);   // kind 0
        $asm->jmp('rt_cmp_class_b');

        $asm->label('rt_cmp_a_str');
        $asm->movImm(X64::RAX, 1);
        $asm->movToBp(-40, X64::RAX);   // kind 1
        $asm->jmp('rt_cmp_class_b');

        $asm->label('rt_cmp_a_imm');
        // true -> 1, false/null/undef -> 0
        $asm->zero(X64::RAX);
        $asm->cmpImm(X64::RCX, Value::TRUE_);
        $asm->jne('rt_cmp_a_imm_store');
        $asm->movImm(X64::RAX, 1);
        $asm->label('rt_cmp_a_imm_store');
        $asm->movToBp(-24, X64::RAX);
        $asm->movImm(X64::RAX, 2);
        $asm->movToBp(-40, X64::RAX);

        // Classify b: kind in -48, numeric/pointer in -32.
        $asm->label('rt_cmp_class_b');
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_cmp_b_int');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 0xF);
        $asm->jne('rt_cmp_b_imm');
        $asm->movRFromMem0(X64::RAX, X64::RDX);
        $asm->cmpImm(X64::RAX, Value::TYPE_STRING);
        $asm->je('rt_cmp_b_str');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movToBp(-32, X64::RAX);
        $asm->movImm(X64::RAX, 3);
        $asm->movToBp(-48, X64::RAX);
        $asm->jmp('rt_cmp_dispatch');

        $asm->label('rt_cmp_b_int');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->sarImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movToBp(-48, X64::RAX);
        $asm->jmp('rt_cmp_dispatch');

        $asm->label('rt_cmp_b_str');
        $asm->movImm(X64::RAX, 1);
        $asm->movToBp(-48, X64::RAX);
        $asm->jmp('rt_cmp_dispatch');

        $asm->label('rt_cmp_b_imm');
        $asm->zero(X64::RAX);
        $asm->cmpImm(X64::RDX, Value::TRUE_);
        $asm->jne('rt_cmp_b_imm_store');
        $asm->movImm(X64::RAX, 1);
        $asm->label('rt_cmp_b_imm_store');
        $asm->movToBp(-32, X64::RAX);
        $asm->movImm(X64::RAX, 2);
        $asm->movToBp(-48, X64::RAX);

        $asm->label('rt_cmp_dispatch');
        $asm->movRFromBp(X64::R10, -40);  // kindA
        $asm->movRFromBp(X64::R11, -48);  // kindB
        $asm->cmpImm(X64::R10, 2);
        $asm->je('rt_cmp_bool_case');
        $asm->cmpImm(X64::R11, 2);
        $asm->je('rt_cmp_bool_case');
        $asm->cmpImm(X64::R10, 1);
        $asm->jne('rt_cmp_maybe_b_str');
        $asm->cmpImm(X64::R11, 1);
        $asm->je('rt_cmp_both_str');
        // a string, b numeric: parse a.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->call('rt_str_to_int');
        $asm->movToBp(-24, X64::RAX);
        $asm->jmp('rt_cmp_do_num');

        $asm->label('rt_cmp_maybe_b_str');
        $asm->cmpImm(X64::R11, 1);
        $asm->jne('rt_cmp_do_num');
        // b string, a numeric: parse b.
        $asm->movRFromBp(X64::RCX, -16);
        $asm->call('rt_str_to_int');
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_cmp_do_num');

        $asm->label('rt_cmp_both_str');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->call('rt_str_to_int');
        $asm->movToBp(-24, X64::RAX);
        $asm->movToBp(-40, X64::RDX);     // flagA
        $asm->movRFromBp(X64::RCX, -16);
        $asm->call('rt_str_to_int');
        $asm->movToBp(-32, X64::RAX);
        $asm->movToBp(-48, X64::RDX);     // flagB
        $asm->movRFromBp(X64::RAX, -40);
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_cmp_lex');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_cmp_lex');

        $asm->label('rt_cmp_do_num');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRFromBp(X64::RDX, -32);
        $asm->cmpRR(X64::RAX, X64::RDX);
        $asm->jl('rt_cmp_neg');
        $asm->jg('rt_cmp_pos');
        $asm->zero(X64::RAX);
        $asm->jmp('rt_cmp_epilogue');

        // Lexicographic byte comparison for two non-numeric/one-nonnumeric strings.
        $asm->label('rt_cmp_lex');
        $asm->movRFromBp(X64::R8, -8);    // string A object
        $asm->movRFromMem32(X64::RAX, X64::R8, 8);
        $asm->lea(X64::R8, X64::R8, 16);  // curA
        $asm->movRR(X64::R9, X64::R8);
        $asm->addRR(X64::R9, X64::RAX);   // endA
        $asm->movRFromBp(X64::R10, -16);  // string B object
        $asm->movRFromMem32(X64::RAX, X64::R10, 8);
        $asm->lea(X64::R10, X64::R10, 16); // curB
        $asm->movRR(X64::R11, X64::R10);
        $asm->addRR(X64::R11, X64::RAX);  // endB
        $asm->label('rt_cmp_lex_loop');
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jae('rt_cmp_lex_aend');
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jae('rt_cmp_pos');
        $asm->movzxByteFromMem(X64::RCX, X64::R8);
        $asm->movzxByteFromMem(X64::RDX, X64::R10);
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->jl('rt_cmp_neg');
        $asm->jg('rt_cmp_pos');
        $asm->addImm(X64::R8, 1);
        $asm->addImm(X64::R10, 1);
        $asm->jmp('rt_cmp_lex_loop');
        $asm->label('rt_cmp_lex_aend');
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jb('rt_cmp_neg');
        $asm->zero(X64::RAX);
        $asm->jmp('rt_cmp_epilogue');

        // Null/bool operand handling (PHP converts to bool, except null vs
        // string which compares as an empty string).
        $asm->label('rt_cmp_bool_case');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->jne('rt_cmp_bool_check_bnull');
        $asm->movRFromBp(X64::R10, -48);
        $asm->cmpImm(X64::R10, 1);
        $asm->jne('rt_cmp_bool_conv');
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromMem32(X64::RDX, X64::RDX, 8);
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_cmp_zero');
        $asm->jmp('rt_cmp_neg');
        $asm->label('rt_cmp_bool_check_bnull');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->jne('rt_cmp_bool_conv');
        $asm->movRFromBp(X64::R10, -40);
        $asm->cmpImm(X64::R10, 1);
        $asm->jne('rt_cmp_bool_conv');
        $asm->movRFromBp(X64::RDX, -8);
        $asm->movRFromMem32(X64::RDX, X64::RDX, 8);
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_cmp_zero');
        $asm->jmp('rt_cmp_pos');
        $asm->label('rt_cmp_bool_conv');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->call('rt_to_bool');
        $asm->zero(X64::R10);
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->jne('rt_cmp_bool_a_store');
        $asm->movImm(X64::R10, 1);
        $asm->label('rt_cmp_bool_a_store');
        $asm->movToBp(-24, X64::R10);
        $asm->movRFromBp(X64::RCX, -16);
        $asm->call('rt_to_bool');
        $asm->zero(X64::R10);
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->jne('rt_cmp_bool_b_store');
        $asm->movImm(X64::R10, 1);
        $asm->label('rt_cmp_bool_b_store');
        $asm->movToBp(-32, X64::R10);
        $asm->jmp('rt_cmp_do_num');

        $asm->label('rt_cmp_zero');
        $asm->zero(X64::RAX);
        $asm->jmp('rt_cmp_epilogue');
        $asm->label('rt_cmp_neg');
        $asm->movImm(X64::RAX, -1);
        $asm->jmp('rt_cmp_epilogue');
        $asm->label('rt_cmp_pos');
        $asm->movImm(X64::RAX, 1);
        $asm->label('rt_cmp_epilogue');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_type_of(value in RCX) -> tagged int:
     * 0 null, 1 bool, 2 int, 3 string, 4 array, 5 object, 6 closure.
     */
    private static function emitTypeOf(X64 $asm): void
    {
        $asm->label('rt_type_of');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je('rt_type_of_null');
        $asm->cmpImm(X64::RAX, Value::UNDEF_);
        $asm->je('rt_type_of_null');
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->je('rt_type_of_bool');
        $asm->cmpImm(X64::RAX, Value::FALSE_);
        $asm->je('rt_type_of_bool');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_type_of_int');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_type_of_null');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_type_of_null');
        $asm->movRFromMem0(X64::R10, X64::RAX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_type_of_string');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_type_of_array');
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je('rt_type_of_object');
        $asm->cmpImm(X64::R10, Value::TYPE_CLOSURE);
        $asm->je('rt_type_of_closure');
        $asm->label('rt_type_of_null');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();
        $asm->label('rt_type_of_bool');
        $asm->movImm(X64::RAX, Value::encodeInt(1));
        $asm->ret();
        $asm->label('rt_type_of_int');
        $asm->movImm(X64::RAX, Value::encodeInt(2));
        $asm->ret();
        $asm->label('rt_type_of_string');
        $asm->movImm(X64::RAX, Value::encodeInt(3));
        $asm->ret();
        $asm->label('rt_type_of_array');
        $asm->movImm(X64::RAX, Value::encodeInt(4));
        $asm->ret();
        $asm->label('rt_type_of_object');
        $asm->movImm(X64::RAX, Value::encodeInt(5));
        $asm->ret();
        $asm->label('rt_type_of_closure');
        $asm->movImm(X64::RAX, Value::encodeInt(6));
        $asm->ret();
    }

    /**
     * rt_dim_get(target in RCX, key in RDX) -> value.
     * Handles arrays and byte-indexing of strings; everything else is null.
     */
    private static function emitDimGet(X64 $asm): void
    {
        $asm->label('rt_dim_get');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_dim_get_null');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_dim_get_null');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_dim_get_string');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_array_get');
        $asm->label('rt_dim_get_null');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
        $asm->label('rt_dim_get_string');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_dim_get_empty');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->sarImm(X64::R10, 1);
        $asm->movRFromMem32(X64::R11, X64::RCX, 8);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jb('rt_dim_get_string_ok');
        $asm->label('rt_dim_get_empty');
        $asm->lea(X64::RCX, X64::RCX, 16);
        $asm->movImm(X64::RDX, 0);
        $asm->jmp('rt_new_string');
        $asm->label('rt_dim_get_string_ok');
        $asm->movImm(X64::R8, Value::encodeInt(1));
        $asm->jmp('rt_str_slice');
    }

    /**
     * rt_str_slice(str in RCX, tagged start in RDX, tagged len in R8) -> str.
     * Non-negative range already clamped at both ends (safe on any input).
     */
    private static function emitStrSlice(X64 $asm): void
    {
        $asm->label('rt_str_slice');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->sarImm(X64::RAX, 1);
        $asm->movToBp(-16, X64::RAX);
        $asm->movRR(X64::RAX, X64::R8);
        $asm->sarImm(X64::RAX, 1);
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->movToBp(-32, X64::R10);

        $asm->movRFromBp(X64::RAX, -16);
        $asm->cmpImm(X64::RAX, 0);
        $asm->jge('rt_str_slice_start_nonneg');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-16, X64::RAX);
        $asm->label('rt_str_slice_start_nonneg');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRFromBp(X64::R10, -32);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->jle('rt_str_slice_start_ok');
        $asm->movToBp(-16, X64::R10);
        $asm->label('rt_str_slice_start_ok');

        $asm->movRFromBp(X64::RAX, -24);
        $asm->cmpImm(X64::RAX, 0);
        $asm->jge('rt_str_slice_len_nonneg');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-24, X64::RAX);
        $asm->label('rt_str_slice_len_nonneg');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -16);
        $asm->subRR(X64::R10, X64::R11);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->jle('rt_str_slice_len_ok');
        $asm->movToBp(-24, X64::R10);
        $asm->label('rt_str_slice_len_ok');

        // Single-byte results come from the interned char table (no heap
        // allocation; the cached object carries refs = 1 so an in-place
        // string append on a copy still takes the copy-on-write path).
        $asm->movRFromBp(X64::RAX, -24);
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_str_slice_alloc');
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::R10, X64::R10, 16);
        $asm->movRFromBp(X64::R11, -16);
        $asm->addRR(X64::R10, X64::R11);                 // &s[start]
        $asm->movzxByteFromMem(X64::R11, X64::R10, 0);   // byte value
        $asm->leaRip(X64::R9, '__aot_char_table');
        $asm->movRR(X64::R8, X64::R11);
        $asm->shlImm(X64::R8, 3);
        $asm->addRR(X64::R9, X64::R8);                   // &table[byte]
        $asm->movRFromMem0(X64::RAX, X64::R9);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_str_slice_done');
        $asm->movToBp(-40, X64::R9);                     // save slot ptr across call
        $asm->movRR(X64::RCX, X64::R10);
        $asm->movImm(X64::RDX, 1);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->lea(X64::R10, X64::RAX, 18);               // refs at 17+len(1)
        $asm->movImm(X64::R11, 0x20000000);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movRFromBp(X64::R9, -40);
        $asm->movMem0FromR(X64::R9, X64::RAX);
        $asm->jmp('rt_str_slice_done');
        $asm->label('rt_str_slice_alloc');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->lea(X64::RCX, X64::RCX, 16);
        $asm->movRFromBp(X64::R10, -16);
        $asm->addRR(X64::RCX, X64::R10);
        $asm->movRFromBp(X64::RDX, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_str_slice_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_pow(tagged base in RCX, tagged exponent in RDX) -> tagged RAX.
     * Integer exponentiation by repeated multiplication. A negative exponent
     * would produce a float in PHP, which this runtime does not represent,
     * so it yields 0 (documented approximation).
     */
    private static function emitPow(X64 $asm): void
    {
        $asm->label('rt_pow');
        $asm->sarImm(X64::RCX, 1);
        $asm->sarImm(X64::RDX, 1);
        $asm->movImm(X64::RAX, 1);
        $asm->cmpImm(X64::RDX, 0);
        $asm->jl('rt_pow_neg');
        $asm->je('rt_pow_done');
        $asm->label('rt_pow_loop');
        $asm->imulRR(X64::RAX, X64::RCX);
        $asm->subImm(X64::RDX, 1);
        $asm->cmpImm(X64::RDX, 0);
        $asm->jg('rt_pow_loop');
        $asm->jmp('rt_pow_done');
        $asm->label('rt_pow_neg');
        $asm->xorRR(X64::RAX, X64::RAX);
        $asm->label('rt_pow_done');
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
    }

    /** rt_ord(str in RCX) -> tagged int of first byte (0 for empty). */
    /**
     * rt_byte(RCX=string, RDX=tagged index) -> tagged int byte value (0..255),
     * or 0 when out of range / non-string. Avoids the rt_dim_get + ord()
     * two-call path (which interned a 1-byte string object per character)
     * for byte-oriented scanners such as the native tokenizer.
     */
    private static function emitByte(X64 $asm): void
    {
        $asm->label('rt_byte');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_byte_zero');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_byte_zero');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_byte_zero');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->sarImm(X64::R10, 1);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jl('rt_byte_zero');
        $asm->movRFromMem32(X64::R11, X64::RCX, 8);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_byte_zero');
        $asm->lea(X64::R11, X64::RCX, 16);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movzxByteFromMem(X64::RAX, X64::R11, 0);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_byte_zero');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();
    }

    private static function emitOrd(X64 $asm): void
    {
        $asm->label('rt_ord');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_ord_empty');
        $asm->movzxByteFromMem(X64::RAX, X64::RCX, 16);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_ord_empty');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();
    }

    /** rt_chr(tagged code in RCX) -> tagged one-byte string. */
    private static function emitChr(X64 $asm): void
    {
        // rt_chr returns an interned single-byte string from __aot_char_table:
        // the byte-wise scanner / machine-code emitter calls chr() millions of
        // times, and a fresh 32-byte allocation each time dominated heap use.
        $asm->label('rt_chr');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->sarImm(X64::RAX, 1);
        $asm->andImm(X64::RAX, 0xFF);
        $asm->movToBp(-8, X64::RAX);             // byte
        $asm->leaRip(X64::R9, '__aot_char_table');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->shlImm(X64::R10, 3);
        $asm->addRR(X64::R9, X64::R10);
        $asm->movToBp(-16, X64::R9);             // slot ptr
        $asm->movRFromMem0(X64::RAX, X64::R9);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_chr_done');
        $asm->movImm(X64::RCX, 32);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);
        $asm->movImm(X64::R10, Value::TYPE_STRING);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->lea(X64::R11, X64::RAX, 8);
        $asm->movMem0FromR(X64::R11, X64::R10);  // len = 1
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRFromBp(X64::RDX, -8);
        $asm->lea(X64::R11, X64::RAX, 16);
        $asm->movByteFromDL(X64::R11);           // text byte
        $asm->movRFromBp(X64::RAX, -24);
        $asm->lea(X64::R11, X64::RAX, 17);
        $asm->movByteImm(X64::R11, 0, 0);        // NUL
        // Huge refs keeps rt_append2 from mutating the interned string.
        $asm->lea(X64::R11, X64::RAX, 18);
        $asm->movImm(X64::R10, 0x20000000);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movRFromBp(X64::R9, -16);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movMem0FromR(X64::R9, X64::RAX);
        $asm->label('rt_chr_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // Native file I/O helpers (kernel32). All take/return tagged values.
    //
    // CreateFileA(HANDLE): RCX=name(char*), RDX=access, R8=share, R9=NULL,
    //   [rsp+32]=creationDisposition, [rsp+40]=flags, [rsp+48]=hTemplate.
    // A framed helper has RSP=rbp-N at the call site, so the 5th stack arg
    // lives at [rsp+32] (the 32-byte shadow occupies [rsp+0..31]).
    // We reserve 96 bytes: 32 shadow + 24 stack args + 40 locals, keeping
    // RSP 16-byte aligned at each CALL (entry RSP==8, push rbp -> 0, sub 96 -> 0).
    // Tagged strings store bytes at obj+16, NUL-terminated -> usable as char*.
    // ---------------------------------------------------------------------
    /** Linux syscall implementations of file I/O, argv reconstruction and getcwd. */
    private static function emitFileIOLinux(X64 $asm): void
    {
        // ---- rt_cstrlen(RCX=char*) -> RAX=length ----
        $asm->label('rt_cstrlen');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 16);
        $asm->movToBp(-8, X64::RCX);
        $asm->zero(X64::RAX);
        $asm->label('rt_cstrlen_loop');
        $asm->movRFromBp(X64::R11, -8);
        $asm->addRR(X64::R11, X64::RAX);
        $asm->movzxByteFromMem(X64::R10, X64::R11, 0);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_cstrlen_done');
        $asm->addImm(X64::RAX, 1);
        $asm->jmp('rt_cstrlen_loop');
        $asm->label('rt_cstrlen_done');
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        // ---- rt_cmdline() -> tagged string joined from saved argv ----
        // Each argv[i] that contains a space, tab or quote is wrapped in
        // double quotes before joining, so the Stdlib argv() re-parser (the
        // Windows GetCommandLineA-style tokenizer) reconstructs the original
        // argument verbatim instead of splitting a space-containing path into
        // two bogus arguments.
        $asm->label('rt_cmdline');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 96);
        $asm->leaRip(X64::R10, '__aot_argc'); $asm->movRFromMem0(X64::R10, X64::R10); $asm->movToBp(-8, X64::R10);
        $asm->leaRip(X64::R10, '__aot_argv'); $asm->movRFromMem0(X64::R10, X64::R10); $asm->movToBp(-16, X64::R10);
        $asm->zero(X64::R10); $asm->movToBp(-24, X64::R10);   // total
        $asm->zero(X64::R10); $asm->movToBp(-32, X64::R10);   // i
        $asm->label('rt_cmdline_len');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -8);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jae('rt_cmdline_len_done');
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_cmdline_len_nosep');
        $asm->movRFromBp(X64::R10, -24); $asm->addImm(X64::R10, 1); $asm->movToBp(-24, X64::R10);
        $asm->label('rt_cmdline_len_nosep');
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 3);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::R10);        // argv[i]
        $asm->subImm(X64::RSP, 32); $asm->call('rt_cstrlen'); $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-88, X64::RAX);                   // arglen
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 3);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::R10);        // argv[i]
        $asm->subImm(X64::RSP, 32); $asm->call('rt_cmdline_needq'); $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-96, X64::RAX);                   // needq (0/1)
        $asm->movRFromBp(X64::R10, -24);                // total
        $asm->movRFromBp(X64::R11, -88);                // arglen
        $asm->addRR(X64::R10, X64::R11);
        $asm->movRFromBp(X64::R11, -96);                // needq
        $asm->shlImm(X64::R11, 1);                      // needq*2
        $asm->addRR(X64::R10, X64::R11);
        $asm->movToBp(-24, X64::R10);
        $asm->movRFromBp(X64::R10, -32); $asm->addImm(X64::R10, 1); $asm->movToBp(-32, X64::R10);
        $asm->jmp('rt_cmdline_len');
        $asm->label('rt_cmdline_len_done');
        $asm->movRFromBp(X64::RCX, -24); $asm->addImm(X64::RCX, 1);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_alloc'); $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-40, X64::RAX);                   // buffer
        $asm->zero(X64::R10); $asm->movToBp(-32, X64::R10);   // i = 0
        $asm->zero(X64::R10); $asm->movToBp(-48, X64::R10);   // pos = 0
        $asm->label('rt_cmdline_copy');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -8);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jae('rt_cmdline_copy_done');
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_cmdline_c_nosep');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -48);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movByteImm(X64::R10, 0, 32);
        $asm->movRFromBp(X64::R10, -48); $asm->addImm(X64::R10, 1); $asm->movToBp(-48, X64::R10);
        $asm->label('rt_cmdline_c_nosep');
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 3);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::R10);        // argv[i]
        $asm->subImm(X64::RSP, 32); $asm->call('rt_cmdline_needq'); $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-96, X64::RAX);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_cmdline_c_noq');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -48);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movByteImm(X64::R10, 0, 0x22);           // opening quote
        $asm->movRFromBp(X64::R10, -48); $asm->addImm(X64::R10, 1); $asm->movToBp(-48, X64::R10);
        $asm->label('rt_cmdline_c_noq');
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 3);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movRFromMem0(X64::R10, X64::R10);          // argv[i]
        $asm->movToBp(-56, X64::R10);                    // src
        $asm->label('rt_cmdline_ch');
        $asm->movRFromBp(X64::R10, -56);
        $asm->movzxByteFromMem(X64::R11, X64::R10, 0);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_cmdline_ch_done');
        $asm->movRR(X64::RAX, X64::R11);
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R9, -48);
        $asm->addRR(X64::R10, X64::R9);
        $asm->movByteFromAl(X64::R10, 0);
        $asm->movRFromBp(X64::R10, -48); $asm->addImm(X64::R10, 1); $asm->movToBp(-48, X64::R10);
        $asm->movRFromBp(X64::R10, -56); $asm->addImm(X64::R10, 1); $asm->movToBp(-56, X64::R10);
        $asm->jmp('rt_cmdline_ch');
        $asm->label('rt_cmdline_ch_done');
        $asm->movRFromBp(X64::R10, -96);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_cmdline_c_next');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -48);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movByteImm(X64::R10, 0, 0x22);           // closing quote
        $asm->movRFromBp(X64::R10, -48); $asm->addImm(X64::R10, 1); $asm->movToBp(-48, X64::R10);
        $asm->label('rt_cmdline_c_next');
        $asm->movRFromBp(X64::R10, -32); $asm->addImm(X64::R10, 1); $asm->movToBp(-32, X64::R10);
        $asm->jmp('rt_cmdline_copy');
        $asm->label('rt_cmdline_copy_done');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -24);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movByteImm(X64::R10, 0, 0);
        $asm->movRFromBp(X64::RCX, -40);
        $asm->movRFromBp(X64::RDX, -24);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_new_string'); $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        // ---- rt_cmdline_needq(RCX=char*) -> RAX = 1 if arg needs quoting ----
        // True when the argument contains a space, tab or double quote, which
        // the Stdlib argv() tokenizer would otherwise treat as a separator.
        $asm->label('rt_cmdline_needq');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->label('rt_cmdline_needq_loop');
        $asm->movzxByteFromMem(X64::RAX, X64::R10, 0);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_cmdline_needq_no');
        $asm->cmpImm(X64::RAX, 0x20);
        $asm->je('rt_cmdline_needq_yes');
        $asm->cmpImm(X64::RAX, 0x09);
        $asm->je('rt_cmdline_needq_yes');
        $asm->cmpImm(X64::RAX, 0x22);
        $asm->je('rt_cmdline_needq_yes');
        $asm->addImm(X64::R10, 1);
        $asm->jmp('rt_cmdline_needq_loop');
        $asm->label('rt_cmdline_needq_no');
        $asm->zero(X64::RAX);
        $asm->ret();
        $asm->label('rt_cmdline_needq_yes');
        $asm->movImm(X64::RAX, 1);
        $asm->ret();

        // ---- rt_file_read(RCX=path) -> tagged string | FALSE_ ----
        $asm->label('rt_file_read');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movImm(X64::RAX, 257); $asm->movImm(X64::RDI, -100);
        $asm->movRR(X64::RSI, X64::RCX); $asm->addImm(X64::RSI, 16);
        $asm->zero(X64::RDX); $asm->zero(X64::R10);
        $asm->syscall();
        $asm->movToBp(-16, X64::RAX);
        $asm->testRR(X64::RAX, X64::RAX); $asm->jl('rt_file_read_fail');
        $asm->movRR(X64::RDI, X64::RAX); $asm->zero(X64::RSI); $asm->movImm(X64::RDX, 2); $asm->movImm(X64::RAX, 8); $asm->syscall();
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromBp(X64::RDI, -16); $asm->zero(X64::RSI); $asm->zero(X64::RDX); $asm->movImm(X64::RAX, 8); $asm->syscall();
        $asm->movRFromBp(X64::RCX, -24); $asm->addImm(X64::RCX, 1);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_alloc'); $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-32, X64::RAX);
        $asm->movRFromBp(X64::RDI, -16); $asm->movRR(X64::RSI, X64::RAX); $asm->movRFromBp(X64::RDX, -24); $asm->movImm(X64::RAX, 0); $asm->syscall();
        $asm->movRFromBp(X64::RDI, -16); $asm->movImm(X64::RAX, 3); $asm->syscall();
        $asm->movRFromBp(X64::R10, -32); $asm->movRFromBp(X64::R11, -24); $asm->addRR(X64::R10, X64::R11); $asm->movByteImm(X64::R10, 0, 0);
        $asm->movRFromBp(X64::RCX, -32); $asm->movRFromBp(X64::RDX, -24);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_new_string'); $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();
        $asm->label('rt_file_read_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        // ---- rt_file_write(RCX=path, RDX=data) -> tagged bytes | FALSE_ ----
        $asm->label('rt_file_write');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX); $asm->movToBp(-16, X64::RDX);
        $asm->movImm(X64::RAX, 257); $asm->movImm(X64::RDI, -100);
        $asm->movRR(X64::RSI, X64::RCX); $asm->addImm(X64::RSI, 16);
        $asm->movImm(X64::RDX, 0x241); $asm->movImm(X64::R10, 0x1A4);
        $asm->syscall();
        $asm->movToBp(-24, X64::RAX);
        $asm->testRR(X64::RAX, X64::RAX); $asm->jl('rt_file_write_fail');
        $asm->movRR(X64::RDI, X64::RAX);
        $asm->movRFromBp(X64::RSI, -16); $asm->addImm(X64::RSI, 16);
        $asm->movRFromBp(X64::R10, -16); $asm->movRFromMem32(X64::RDX, X64::R10, 8);
        $asm->movImm(X64::RAX, 1); $asm->syscall();
        $asm->movToBp(-32, X64::RAX);
        $asm->movRFromBp(X64::RDI, -24); $asm->movImm(X64::RAX, 3); $asm->syscall();
        $asm->movRFromBp(X64::RAX, -32); $asm->shlImm(X64::RAX, 1); $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();
        $asm->label('rt_file_write_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        // ---- rt_file_exists(RCX=path) -> tagged bool ----
        $asm->label('rt_file_exists');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 48);
        $asm->movImm(X64::RAX, 257); $asm->movImm(X64::RDI, -100);
        $asm->movRR(X64::RSI, X64::RCX); $asm->addImm(X64::RSI, 16);
        $asm->zero(X64::RDX); $asm->zero(X64::R10);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX); $asm->jl('rt_file_exists_not');
        $asm->movRR(X64::RDI, X64::RAX); $asm->movImm(X64::RAX, 3); $asm->syscall();
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();
        $asm->label('rt_file_exists_not');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        // ---- rt_file_size(RCX=path) -> tagged int | FALSE_ ----
        $asm->label('rt_file_size');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 48);
        $asm->movImm(X64::RAX, 257); $asm->movImm(X64::RDI, -100);
        $asm->movRR(X64::RSI, X64::RCX); $asm->addImm(X64::RSI, 16);
        $asm->zero(X64::RDX); $asm->zero(X64::R10);
        $asm->syscall();
        $asm->movToBp(-8, X64::RAX);
        $asm->testRR(X64::RAX, X64::RAX); $asm->jl('rt_file_size_fail');
        $asm->movRR(X64::RDI, X64::RAX); $asm->zero(X64::RSI); $asm->movImm(X64::RDX, 2); $asm->movImm(X64::RAX, 8); $asm->syscall();
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::RDI, -8); $asm->movImm(X64::RAX, 3); $asm->syscall();
        $asm->movRFromBp(X64::RAX, -16); $asm->shlImm(X64::RAX, 1); $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();
        $asm->label('rt_file_size_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        // ---- rt_cwd() -> tagged string | FALSE_ ----
        $asm->label('rt_cwd');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 4128);
        $asm->movRR(X64::RDI, X64::RBP); $asm->subImm(X64::RDI, 4096);
        $asm->movImm(X64::RSI, 4096);
        $asm->movImm(X64::RAX, 79);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX); $asm->jl('rt_cwd_fail');
        // getcwd returns the buffer pointer on success, NOT a length; measure
        // the NUL-terminated string explicitly before wrapping it.
        $asm->movRR(X64::RCX, X64::RBP); $asm->subImm(X64::RCX, 4096);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_cstrlen'); $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->movRR(X64::RCX, X64::RBP); $asm->subImm(X64::RCX, 4096);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_new_string'); $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();
        $asm->label('rt_cwd_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        self::emitRealpathLinux($asm);
    }

    /**
     * rt_realpath(RCX=tagged path) -> tagged absolute normalized path, or the
     * input path on failure. Equivalent in spirit to the PE backend's
     * GetFullPathNameA: makes the path absolute and resolves '.', '..' and
     * repeated '/' textually. It does not require the path to exist and does
     * not resolve symlinks (the compiler only needs canonicalization).
     */
    private static function emitRealpathLinux(X64 $asm): void
    {
        $asm->label('rt_realpath');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 160);
        $asm->movToBp(-8, X64::RCX);                     // path obj
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);     // pathlen
        $asm->movToBp(-88, X64::R10);                    // pathlen
        $asm->lea(X64::R11, X64::RCX, 16);               // path bytes
        $asm->movToBp(-16, X64::R11);                    // src (tentative)
        $asm->movToBp(-24, X64::R10);                    // srclen (tentative)
        $asm->movzxByteFromMem(X64::RAX, X64::R11, 0);
        $asm->cmpImm(X64::RAX, 0x2F);                    // '/'
        $asm->je('rt_rp_alloc_out');

        // Relative: build "cwd + '/' + path" into a fresh buffer.
        $asm->subImm(X64::RSP, 32); $asm->call('rt_cwd'); $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-64, X64::RAX);                    // cwd obj | FALSE_
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_rp_fallback');
        $asm->movRFromMem0(X64::R10, X64::RAX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_rp_fallback');
        $asm->movRFromMem32(X64::R10, X64::RAX, 8);      // cwdlen
        $asm->movRFromBp(X64::R11, -88);                 // pathlen
        $asm->addRR(X64::R10, X64::R11);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);                    // srclen = cwdlen+1+pathlen
        $asm->addImm(X64::R10, 1);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_alloc'); $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);                    // src buffer
        $asm->movRFromBp(X64::R10, -64);                 // cwd obj
        $asm->movRFromMem32(X64::R11, X64::R10, 8);      // cwdlen
        $asm->movToBp(-72, X64::R11);
        $asm->lea(X64::R11, X64::R10, 16);               // cwd bytes
        $asm->zero(X64::R8);                             // k
        $asm->label('rt_rp_cpycwd');
        $asm->movRFromBp(X64::R10, -72);                 // cwdlen
        $asm->cmpRR(X64::R8, X64::R10);
        $asm->jae('rt_rp_cpycwd_done');
        $asm->movRR(X64::R9, X64::R8);
        $asm->addRR(X64::R9, X64::R11);                  // &cwd[k]
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
        $asm->movRFromBp(X64::R9, -16);                  // src
        $asm->addRR(X64::R9, X64::R8);                   // &src[k]
        $asm->movByteFromAl(X64::R9, 0);
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_rp_cpycwd');
        $asm->label('rt_rp_cpycwd_done');
        $asm->movRFromBp(X64::R9, -16);                  // src
        $asm->movRFromBp(X64::R10, -72);                 // cwdlen
        $asm->addRR(X64::R9, X64::R10);                  // &src[cwdlen]
        $asm->movByteImm(X64::R9, 0, 0x2F);              // '/'
        $asm->zero(X64::R8);                             // k
        $asm->label('rt_rp_cpypath');
        $asm->movRFromBp(X64::R10, -88);                 // pathlen
        $asm->cmpRR(X64::R8, X64::R10);
        $asm->jae('rt_rp_cpypath_done');
        $asm->movRFromBp(X64::R11, -8);                  // path obj
        $asm->lea(X64::R11, X64::R11, 16);               // path bytes
        $asm->movRR(X64::R9, X64::R8);
        $asm->addRR(X64::R9, X64::R11);                  // &path[k]
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
        $asm->movRFromBp(X64::R11, -72);                 // cwdlen
        $asm->addImm(X64::R11, 1);
        $asm->addRR(X64::R11, X64::R8);                  // cwdlen+1+k
        $asm->movRFromBp(X64::R9, -16);                  // src
        $asm->addRR(X64::R9, X64::R11);                  // &src[cwdlen+1+k]
        $asm->movByteFromAl(X64::R9, 0);
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_rp_cpypath');
        $asm->label('rt_rp_cpypath_done');

        // Allocate output, seed with root '/', then normalize.
        $asm->label('rt_rp_alloc_out');
        $asm->movRFromBp(X64::R10, -24);                 // srclen
        $asm->addImm(X64::R10, 1);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_alloc'); $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-32, X64::RAX);                    // out
        $asm->movByteImm(X64::RAX, 0, 0x2F);             // out[0] = '/'
        $asm->movImm(X64::R10, 1);
        $asm->movToBp(-40, X64::R10);                    // outlen = 1
        $asm->zero(X64::R10);
        $asm->movToBp(-48, X64::R10);                    // i = 0

        // Skip run of slashes.
        $asm->label('rt_rp_norm');
        $asm->movRFromBp(X64::R10, -48);                 // i
        $asm->movRFromBp(X64::R11, -24);                 // srclen
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jae('rt_rp_end');
        $asm->movRFromBp(X64::R11, -16);                 // src
        $asm->addRR(X64::R11, X64::R10);                 // &src[i]
        $asm->movzxByteFromMem(X64::RAX, X64::R11, 0);
        $asm->cmpImm(X64::RAX, 0x2F);
        $asm->jne('rt_rp_comp');
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-48, X64::R10);
        $asm->jmp('rt_rp_norm');

        // Component [start, i).
        $asm->label('rt_rp_comp');
        $asm->movToBp(-56, X64::R10);                    // start = i
        $asm->label('rt_rp_compscan');
        $asm->movRFromBp(X64::R10, -48);                 // i
        $asm->movRFromBp(X64::R11, -24);                 // srclen
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jae('rt_rp_compdone');
        $asm->movRFromBp(X64::R11, -16);                 // src
        $asm->addRR(X64::R11, X64::R10);
        $asm->movzxByteFromMem(X64::RAX, X64::R11, 0);
        $asm->cmpImm(X64::RAX, 0x2F);
        $asm->je('rt_rp_compdone');
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-48, X64::R10);
        $asm->jmp('rt_rp_compscan');
        $asm->label('rt_rp_compdone');
        $asm->movRFromBp(X64::R10, -48);                 // i
        $asm->movRFromBp(X64::R11, -56);                 // start
        $asm->subRR(X64::R10, X64::R11);                 // comp_len
        $asm->movToBp(-80, X64::R10);
        $asm->cmpImm(X64::R10, 1);
        $asm->jne('rt_rp_dotdot');
        $asm->movRFromBp(X64::R11, -56);
        $asm->movRFromBp(X64::R9, -16);
        $asm->addRR(X64::R9, X64::R11);                  // &src[start]
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
        $asm->cmpImm(X64::RAX, 0x2E);                    // '.'
        $asm->jne('rt_rp_append');
        $asm->jmp('rt_rp_norm');                         // skip "."
        $asm->label('rt_rp_dotdot');
        $asm->cmpImm(X64::R10, 2);
        $asm->jne('rt_rp_append');
        $asm->movRFromBp(X64::R11, -56);
        $asm->movRFromBp(X64::R9, -16);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
        $asm->cmpImm(X64::RAX, 0x2E);
        $asm->jne('rt_rp_append');
        $asm->addImm(X64::R9, 1);
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
        $asm->cmpImm(X64::RAX, 0x2E);
        $asm->jne('rt_rp_append');
        $asm->jmp('rt_rp_pop');

        // Pop the last component from the output ("..").
        $asm->label('rt_rp_pop');
        $asm->movRFromBp(X64::R10, -40);                 // outlen
        $asm->cmpImm(X64::R10, 1);
        $asm->jle('rt_rp_norm');
        $asm->subImm(X64::R10, 1);
        $asm->movToBp(-40, X64::R10);
        $asm->label('rt_rp_popback');
        $asm->movRFromBp(X64::R10, -40);
        $asm->cmpImm(X64::R10, 1);
        $asm->jle('rt_rp_norm');
        $asm->movRFromBp(X64::R11, -32);                 // out
        $asm->addRR(X64::R11, X64::R10);
        $asm->subImm(X64::R11, 1);                       // &out[outlen-1]
        $asm->movzxByteFromMem(X64::RAX, X64::R11, 0);
        $asm->cmpImm(X64::RAX, 0x2F);
        $asm->je('rt_rp_norm');
        $asm->subImm(X64::R10, 1);
        $asm->movToBp(-40, X64::R10);
        $asm->jmp('rt_rp_popback');

        // Append component to output.
        $asm->label('rt_rp_append');
        $asm->movRFromBp(X64::R10, -40);                 // outlen
        $asm->movRFromBp(X64::R11, -32);                 // out
        $asm->movRR(X64::R9, X64::R11);
        $asm->addRR(X64::R9, X64::R10);
        $asm->subImm(X64::R9, 1);                        // &out[outlen-1]
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
        $asm->cmpImm(X64::RAX, 0x2F);
        $asm->je('rt_rp_appendcopy');
        $asm->movByteImm(X64::R9, 1, 0x2F);              // out[outlen] = '/'
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-40, X64::R10);
        $asm->label('rt_rp_appendcopy');
        $asm->zero(X64::R8);                             // k
        $asm->label('rt_rp_copyk');
        $asm->movRFromBp(X64::R10, -80);                 // comp_len
        $asm->cmpRR(X64::R8, X64::R10);
        $asm->jae('rt_rp_copydone');
        $asm->movRFromBp(X64::R9, -56);                  // start
        $asm->addRR(X64::R9, X64::R8);                   // start+k
        $asm->movRFromBp(X64::R10, -16);                 // src
        $asm->addRR(X64::R10, X64::R9);                  // &src[start+k]
        $asm->movzxByteFromMem(X64::RAX, X64::R10, 0);
        $asm->movRFromBp(X64::R11, -32);                 // out
        $asm->movRFromBp(X64::R9, -40);                  // outlen
        $asm->addRR(X64::R11, X64::R9);                  // out+outlen
        $asm->addRR(X64::R11, X64::R8);                  // out+outlen+k
        $asm->movByteFromAl(X64::R11, 0);
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_rp_copyk');
        $asm->label('rt_rp_copydone');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -80);                 // comp_len
        $asm->addRR(X64::R10, X64::R11);
        $asm->movToBp(-40, X64::R10);
        $asm->jmp('rt_rp_norm');

        $asm->label('rt_rp_end');
        $asm->movRFromBp(X64::R10, -32);                 // out
        $asm->movRFromBp(X64::R11, -40);                 // outlen
        $asm->addRR(X64::R10, X64::R11);                 // &out[outlen]
        $asm->movByteImm(X64::R10, 0, 0);                // NUL
        $asm->movRFromBp(X64::RCX, -32);
        $asm->movRFromBp(X64::RDX, -40);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_new_string'); $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_rp_fallback');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitFileIO(X64 $asm): void

    {
        if (self::$target === 'elf') {
            self::emitFileIOLinux($asm);
            return;
        }
        // rt_file_read(tagged path in RCX) -> tagged string | FALSE_
        $asm->label('rt_file_read');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);                 // save tagged path obj
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);           // lpFileName = &bytes
        $asm->movImm(X64::RDX, 0x80000000);          // GENERIC_READ
        $asm->movImm(X64::R8, 1);                    // FILE_SHARE_READ
        $asm->zero(X64::R9);                         // lpSecurityAttributes
        $asm->movImm(X64::R10, 3);                   // OPEN_EXISTING
        $asm->movToRsp32(32, X64::R10);
        $asm->movImm(X64::R10, 0x80);                // FILE_ATTRIBUTE_NORMAL
        $asm->movToRsp32(40, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToRsp32(48, X64::R10);              // hTemplateFile = NULL
        $asm->callIndirectRip('CreateFileA');
        $asm->movToBp(-16, X64::RAX);                // hFile
        $asm->movImm(X64::R10, -1);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_file_read_fail');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_file_read_fail');
        // GetFileSize(hFile, NULL) -> size in EAX (low 32 bits)
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->zero(X64::RDX);
        $asm->callIndirectRip('GetFileSize');
        $asm->movImm(X64::R10, 0xFFFFFFFF);
        $asm->andRR(X64::RAX, X64::R10);             // zero-extend DWORD
        $asm->movToBp(-24, X64::RAX);                // size
        $asm->movRR(X64::RCX, X64::RAX);             // RCX is volatile across GetFileSize
        $asm->addImm(X64::RCX, 1);                   // size+1 for NUL
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-32, X64::RAX);                // buffer
        // ReadFile(hFile, buf, size, &bytesRead, NULL)
        $asm->movRFromBp(X64::RCX, -16);
        $asm->movRFromBp(X64::RDX, -32);
        $asm->movRFromBp(X64::R8, -24);
        $asm->lea(X64::R9, X64::RBP, -40);
        // ReadFile writes only a 4-byte DWORD; clear the whole qword slot
        // first so the upper 32 bits loaded later are never stack garbage.
        $asm->zero(X64::R10);
        $asm->movToBp(-40, X64::R10);
        $asm->movToRsp32(32, X64::R10);              // lpOverlapped = NULL
        $asm->callIndirectRip('ReadFile');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->callIndirectRip('CloseHandle');
        $asm->movRFromBp(X64::RCX, -32);
        $asm->movRFromBp(X64::RDX, -40);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_file_read_done');
        $asm->label('rt_file_read_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_file_read_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_file_write(tagged path in RCX, tagged data in RDX) -> tagged int | FALSE_
        $asm->label('rt_file_write');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);                 // path obj
        $asm->movToBp(-16, X64::RDX);                // data obj
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->movImm(X64::RDX, 0x40000000);          // GENERIC_WRITE
        $asm->movImm(X64::R8, 0);                    // shareMode = 0
        $asm->zero(X64::R9);
        $asm->movImm(X64::R10, 2);                   // CREATE_ALWAYS
        $asm->movToRsp32(32, X64::R10);
        $asm->movImm(X64::R10, 0x80);
        $asm->movToRsp32(40, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToRsp32(48, X64::R10);
        $asm->callIndirectRip('CreateFileA');
        $asm->movToBp(-24, X64::RAX);
        $asm->movImm(X64::R10, -1);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_file_write_fail');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_file_write_fail');
        // WriteFile(hFile, dataBytes, len, &written, NULL)
        $asm->movRFromBp(X64::RCX, -24);
        $asm->movRR(X64::R10, X64::RBP);
        $asm->movRFromBp(X64::R10, -16);
        $asm->lea(X64::RDX, X64::R10, 16);
        $asm->movRFromMem(X64::R8, X64::R10, 8);      // len at obj+8
        $asm->lea(X64::R9, X64::RBP, -32);
        // WriteFile writes only a 4-byte DWORD; zero the qword slot so the
        // later 64-bit load is not polluted by stack garbage.
        $asm->zero(X64::R10);
        $asm->movToBp(-32, X64::R10);
        $asm->movToRsp32(32, X64::R10);
        $asm->callIndirectRip('WriteFile');
        $asm->movRFromBp(X64::RCX, -24);
        $asm->callIndirectRip('CloseHandle');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_file_write_done');
        $asm->label('rt_file_write_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_file_write_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_file_exists(tagged path in RCX) -> tagged bool
        $asm->label('rt_file_exists');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->movImm(X64::RDX, 0x80000000);
        $asm->movImm(X64::R8, 7);
        $asm->zero(X64::R9);
        $asm->movImm(X64::R10, 3);
        $asm->movToRsp32(32, X64::R10);
        $asm->movImm(X64::R10, 0x80);
        $asm->movToRsp32(40, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToRsp32(48, X64::R10);
        $asm->callIndirectRip('CreateFileA');
        $asm->movToBp(-8, X64::RAX);
        $asm->movImm(X64::R10, -1);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_file_exists_false');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_file_exists_false');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->callIndirectRip('CloseHandle');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_file_exists_done');
        $asm->label('rt_file_exists_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_file_exists_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_file_size(tagged path in RCX) -> tagged int | FALSE_
        $asm->label('rt_file_size');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->movImm(X64::RDX, 0x80000000);
        $asm->movImm(X64::R8, 1);
        $asm->zero(X64::R9);
        $asm->movImm(X64::R10, 3);
        $asm->movToRsp32(32, X64::R10);
        $asm->movImm(X64::R10, 0x80);
        $asm->movToRsp32(40, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToRsp32(48, X64::R10);
        $asm->callIndirectRip('CreateFileA');
        $asm->movToBp(-8, X64::RAX);
        $asm->movImm(X64::R10, -1);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_file_size_fail');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_file_size_fail');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->zero(X64::RDX);
        $asm->callIndirectRip('GetFileSize');
        $asm->movImm(X64::R10, 0xFFFFFFFF);
        $asm->andRR(X64::RAX, X64::R10);
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->callIndirectRip('CloseHandle');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_file_size_done');
        $asm->label('rt_file_size_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_file_size_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_cmdline() -> tagged string of GetCommandLineA()
        $asm->label('rt_cmdline');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->callIndirectRip('GetCommandLineA');
        $asm->movToBp(-8, X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->callIndirectRip('lstrlenA');
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_cwd() -> tagged string of the current working directory.
        $asm->label('rt_cwd');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 320);              // 264-byte path buffer + shadow
        $asm->movImm(X64::RCX, 260);              // nBufferLength = MAX_PATH
        $asm->lea(X64::RDX, X64::RBP, -264);
        $asm->callIndirectRip('GetCurrentDirectoryA');
        $asm->movToBp(-8, X64::RAX);              // length (0 on failure)
        $asm->movRR(X64::RCX, X64::RBP);
        $asm->subImm(X64::RCX, 264);
        $asm->movRFromBp(X64::RDX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_realpath(tagged path in RCX) -> tagged normalized path string,
        // or the input path on failure. GetFullPathNameA only normalizes; it
        // does not require the file to exist (PHP realpath does, but the
        // compiler's include resolution only needs canonicalization).
        $asm->label('rt_realpath');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 320);
        $asm->movToBp(-8, X64::RCX);              // tagged path obj
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);        // lpFileName
        $asm->movImm(X64::RDX, 260);              // nBufferLength
        $asm->lea(X64::R8, X64::RBP, -264);       // lpBuffer
        $asm->zero(X64::R9);                      // lpFilePart
        $asm->callIndirectRip('GetFullPathNameA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_realpath_fallback');
        $asm->movToBp(-16, X64::RAX);
        $asm->movRR(X64::RCX, X64::RBP);
        $asm->subImm(X64::RCX, 264);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_realpath_done');
        $asm->label('rt_realpath_fallback');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->label('rt_realpath_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_str_pos(haystack in RCX, needle in RDX) -> tagged offset or FALSE_.
     * Naive byte scan; empty needle yields 0.
     */
    /**
     * rt_str_eq_cstr(tag string in RCX, NUL-terminated C string in RDX)
     * -> bare 0/1 in RAX. Compares the string's byte content against a
     * compile-time C literal. Used by runtime property-name dispatch.
     */
    private static function emitStrEqCStr(X64 $asm): void
    {
        $asm->label('rt_str_eq_cstr');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);            // tagged string obj
        $asm->movToBp(-16, X64::RDX);           // C string pointer
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_sec_false');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_sec_false');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_sec_false');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);   // len
        $asm->movToBp(-24, X64::R10);
        $asm->lea(X64::R11, X64::RCX, 16);            // byte base
        $asm->movToBp(-32, X64::R11);
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-40, X64::RAX);                 // i = 0
        $asm->label('rt_sec_loop');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_sec_check_end');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movzxByteFromMem(X64::R8, X64::RAX, 0); // tagged byte
        $asm->movRFromBp(X64::R9, -16);
        $asm->addRR(X64::R9, X64::R10);
        $asm->movzxByteFromMem(X64::R9, X64::R9, 0);  // cstr byte
        $asm->testRR(X64::R9, X64::R9);
        $asm->je('rt_sec_false');                     // cstr ended early
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jne('rt_sec_false');
        $asm->movRFromBp(X64::R10, -40);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-40, X64::R10);
        $asm->jmp('rt_sec_loop');
        $asm->label('rt_sec_check_end');
        $asm->movRFromBp(X64::R10, -24);              // len
        $asm->movRFromBp(X64::R9, -16);
        $asm->addRR(X64::R9, X64::R10);
        $asm->movzxByteFromMem(X64::R9, X64::R9, 0);
        $asm->testRR(X64::R9, X64::R9);
        $asm->jne('rt_sec_false');                    // cstr longer
        $asm->movImm(X64::RAX, 1);
        $asm->jmp('rt_sec_done');
        $asm->label('rt_sec_false');
        $asm->movImm(X64::RAX, 0);
        $asm->label('rt_sec_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitStrPos(X64 $asm): void
    {
        $asm->label('rt_str_pos');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->movToBp(-24, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::RDX, 8);
        $asm->movToBp(-32, X64::R11);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_str_pos_nonempty');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->jmp('rt_str_pos_done');
        $asm->label('rt_str_pos_nonempty');
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jle('rt_str_pos_fit');
        $asm->jmp('rt_str_pos_false');
        $asm->label('rt_str_pos_fit');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->subRR(X64::R10, X64::R11);
        $asm->movToBp(-40, X64::R10);
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-48, X64::RAX);
        $asm->label('rt_str_pos_scan');
        $asm->movRFromBp(X64::RDX, -16);
        $asm->lea(X64::R11, X64::RDX, 16);
        $asm->movToBp(-72, X64::R11);
        $asm->label('rt_str_pos_outer');
        $asm->movRFromBp(X64::R10, -48);
        $asm->movRFromBp(X64::R11, -40);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jg('rt_str_pos_false');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->lea(X64::RAX, X64::RAX, 16);
        $asm->movRFromBp(X64::R10, -48);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movToBp(-64, X64::RAX);
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-56, X64::RAX);
        $asm->label('rt_str_pos_inner');
        $asm->movRFromBp(X64::R10, -56);
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_str_pos_found');
        $asm->movRFromBp(X64::RAX, -64);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movzxByteFromMem(X64::R8, X64::RAX, 0);
        $asm->movRFromBp(X64::R9, -72);
        $asm->addRR(X64::R9, X64::R10);
        $asm->movzxByteFromMem(X64::R9, X64::R9, 0);
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jne('rt_str_pos_next');
        $asm->movRFromBp(X64::R10, -56);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-56, X64::R10);
        $asm->jmp('rt_str_pos_inner');
        $asm->label('rt_str_pos_next');
        $asm->movRFromBp(X64::R10, -48);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-48, X64::R10);
        $asm->jmp('rt_str_pos_outer');
        $asm->label('rt_str_pos_found');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_str_pos_done');
        $asm->label('rt_str_pos_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_str_pos_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_str_pos_from(haystack RCX, needle RDX, offset R8 tagged) -> tagged
        // absolute offset or FALSE_. Same scan body as rt_str_pos but starts at
        // a byte offset without slicing the haystack (Stdlib strpos($s,$n,$off)
        // used substr($s,$off) before, which made strrpos/substr_count loops
        // O(n^2) in both time and allocated memory).
        $asm->label('rt_str_pos_from');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->movToBp(-24, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::RDX, 8);
        $asm->movToBp(-32, X64::R11);
        $asm->movRR(X64::R10, X64::R8);
        $asm->sarImm(X64::R10, 1);                // start byte offset
        $asm->testRR(X64::R10, X64::R10);
        $asm->jge('rt_str_pos_from_nonneg');
        $asm->zero(X64::R10);
        $asm->label('rt_str_pos_from_nonneg');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->jg('rt_str_pos_false');
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_str_pos_from_nonempty');
        $asm->movRR(X64::RAX, X64::R10);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_str_pos_done');
        $asm->label('rt_str_pos_from_nonempty');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->subRR(X64::RAX, X64::R11);          // max start = lenH - lenN
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->jg('rt_str_pos_false');
        $asm->movToBp(-40, X64::RAX);
        $asm->movToBp(-48, X64::R10);
        $asm->jmp('rt_str_pos_scan');
    }

    /** rt_array_has(array in RCX, key in RDX) -> tagged bool. */
    private static function emitArrayHas(X64 $asm): void
    {
        $asm->label('rt_array_has');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 80);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->movToBp(-24, X64::RAX);
        // Fast path for integer keys stored at their own slot (lists).
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->je('rt_array_has_scan');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->sarImm(X64::RAX, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_array_has_scan');
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::RAX, X64::R11);
        $asm->jge('rt_array_has_scan');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R10, X64::R10, 24);
        $asm->movRR(X64::R11, X64::RAX);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movRFromMem0(X64::R8, X64::R10);
        $asm->movRFromBp(X64::R9, -16);
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jne('rt_array_has_scan');
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_array_has_found');
        $asm->label('rt_array_has_scan');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);
        $asm->label('rt_array_has_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_has_missing');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_array_has_found');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_array_has_loop');
        $asm->label('rt_array_has_found');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_array_has_done');
        $asm->label('rt_array_has_missing');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_array_has_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_isset_dim(base in RCX, key in RDX) -> TRUE_/FALSE_.
     * Implements isset() for a dimension fetch. Unlike a plain fetch, an
     * out-of-range string offset must be "not set" (a fetch yields ""),
     * and an array element holding null is also "not set".
     */
    private static function emitDimIsset(X64 $asm): void
    {
        $asm->label('rt_isset_dim');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_dim_isset_false');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_dim_isset_false');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_dim_isset_string');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_dim_isset_array');
        $asm->jmp('rt_dim_isset_false');

        $asm->label('rt_dim_isset_string');
        // Key must be a tagged integer.
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_dim_isset_false');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->sarImm(X64::R10, 1);
        $asm->movRFromMem32(X64::R11, X64::RCX, 8);   // len
        // Negative offsets count from the end (PHP 7.1+).
        $asm->testRR(X64::R10, X64::R10);
        $asm->jge('rt_dim_isset_str_nonneg');
        $asm->addRR(X64::R10, X64::R11);
        $asm->label('rt_dim_isset_str_nonneg');
        $asm->cmpImm(X64::R10, 0);
        $asm->jl('rt_dim_isset_false');
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_dim_isset_false');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();

        $asm->label('rt_dim_isset_array');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_get');
        $asm->addImm(X64::RSP, 32);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je('rt_dim_isset_arr_false');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_dim_isset_arr_done');
        $asm->label('rt_dim_isset_arr_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_dim_isset_arr_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_dim_isset_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();
    }

    /** rt_array_pop(array in RCX) -> last value (removes it) or NULL_. */
    private static function emitArrayPop(X64 $asm): void
    {
        $asm->label('rt_array_pop');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_array_pop_nonempty');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->jmp('rt_array_pop_done');
        $asm->label('rt_array_pop_nonempty');
        $asm->subImm(X64::R10, 1);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movMem32FromR(X64::RCX, 8, X64::R10);
        $asm->movRFromMem32(X64::RAX, X64::RCX, 24);
        $asm->shlImm(X64::R10, 4);
        $asm->addRR(X64::RAX, X64::R10);
        // PHP reuses the popped element's index for the next append when it
        // was the highest integer key (nextKey == key + 2).
        $asm->movRFromMem0(X64::R8, X64::RAX);         // popped key
        $asm->movRR(X64::R9, X64::R8);
        $asm->andImm(X64::R9, 1);
        $asm->je('rt_array_pop_nk');
        $asm->movRR(X64::R11, X64::R8);
        $asm->addImm(X64::R11, 2);
        $asm->movRFromMem32(X64::R9, X64::RCX, 48);
        $asm->cmpRR(X64::R11, X64::R9);
        $asm->jne('rt_array_pop_nk');
        $asm->movMem32FromR(X64::RCX, 48, X64::R8);
        $asm->label('rt_array_pop_nk');
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->label('rt_array_pop_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_array_last_key(array in RCX) -> tagged key of the last entry, or
     * NULL_ for empty/non-array values. O(1); lets stdlib array_pop() avoid
     * materialising array_keys() (which was O(n) per pop on node stacks).
     */
    private static function emitArrayLastKey(X64 $asm): void
    {
        $asm->label('rt_array_last_key');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_last_key_fail');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_last_key_fail');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_array_last_key_fail');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_array_last_key_fail');
        $asm->subImm(X64::R10, 1);
        $asm->shlImm(X64::R10, 4);
        $asm->movRFromMem32(X64::R11, X64::RCX, 24);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movRFromMem0(X64::RAX, X64::R11);
        $asm->ret();
        $asm->label('rt_array_last_key_fail');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
    }

    /**
     * rt_array_pop_fix(array in RCX, removed key in RDX): when the highest
     * integer key was removed (key + 2 == header.nextKey) lower nextKey back
     * to the removed key, matching PHP's array_pop() index reuse. Used by
     * stdlib array_pop(), which removes elements through unset().
     */
    private static function emitArrayPopFix(X64 $asm): void
    {
        $asm->label('rt_array_pop_fix');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_pop_fix_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_pop_fix_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_array_pop_fix_done');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_array_pop_fix_done');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->addImm(X64::R10, 2);
        $asm->movRFromMem32(X64::R11, X64::RCX, 48);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jne('rt_array_pop_fix_done');
        $asm->movMem32FromR(X64::RCX, 48, X64::RDX);
        $asm->label('rt_array_pop_fix_done');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
    }

    /**
     * rt_array_unset(array in RCX, key in RDX): remove the entry matching
     * key, shifting later entries left and decrementing the count. Missing
     * keys and non-array values are a no-op.
     */
    private static function emitArrayUnset(X64 $asm): void
    {
        $asm->label('rt_array_unset');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);              // array
        $asm->movToBp(-16, X64::RDX);             // key

        // Ignore immediate/null values and non-array heap objects.
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_unset_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_array_unset_done');

        // Detach a shared receiver; return the (possibly copied) pointer.
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_cow');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);

        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->movToBp(-24, X64::RAX);             // count
        // Fast path: removing the last entry (the array_pop() pattern) only
        // has to decrement count instead of scanning + shifting the whole list.
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_array_unset_done');
        $asm->subImm(X64::RAX, 1);
        $asm->movToBp(-56, X64::RAX);             // last idx
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R10, X64::R10, 24);
        $asm->movRR(X64::R11, X64::RAX);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::R10, X64::R11);          // &last entry
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_array_unset_slow');
        // Removing the final entry drops ownership of both its key and value.
        // Recompute the entry address because rt_key_eq may clobber volatile regs.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R10, -56);
        $asm->shlImm(X64::R10, 4);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R10, -56);
        $asm->shlImm(X64::R10, 4);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movRFromMem32(X64::RCX, X64::RAX, 8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -56);
        $asm->movRFromBp(X64::R11, -8);
        $asm->movMem32FromR(X64::R11, 8, X64::R10); // count = last idx
        $asm->jmp('rt_array_unset_done');
        $asm->label('rt_array_unset_slow');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);             // idx

        $asm->label('rt_array_unset_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_unset_done');
        // entry = entries + idx*16
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-40, X64::RAX);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->je('rt_array_unset_found');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_array_unset_next');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_array_unset_found');
        $asm->label('rt_array_unset_next');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_array_unset_loop');

        $asm->label('rt_array_unset_found');
        // The removed entry no longer belongs to this array. Release both
        // its key and value before compacting the remaining entries.
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRFromMem32(X64::RCX, X64::RAX, 8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        // remaining = count - idx - 1
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->subRR(X64::R10, X64::R11);
        $asm->subImm(X64::R10, 1);
        $asm->movToBp(-48, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jle('rt_array_unset_after_shift');
        // dst = entries + idx*16; shift entry pairs left one slot.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::R8, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::R8, X64::R11);
        $asm->movRR(X64::R9, X64::R8);
        $asm->addImm(X64::R9, 16);
        $asm->movRFromBp(X64::R10, -48);
        $asm->label('rt_array_unset_shift');
        $asm->testRR(X64::R10, X64::R10);
        $asm->jle('rt_array_unset_after_shift');
        $asm->movRFromMem0(X64::RAX, X64::R9);
        $asm->movMem0FromR(X64::R8, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::R9, 8);
        $asm->movMem32FromR(X64::R8, 8, X64::RAX);
        $asm->addImm(X64::R8, 16);
        $asm->addImm(X64::R9, 16);
        $asm->subImm(X64::R10, 1);
        $asm->jmp('rt_array_unset_shift');

        $asm->label('rt_array_unset_after_shift');
        $asm->movRFromBp(X64::R10, -24);
        $asm->subImm(X64::R10, 1);
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);

        $asm->label('rt_array_unset_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }
}
