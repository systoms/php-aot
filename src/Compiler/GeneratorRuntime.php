<?php

namespace Aot\Compiler;

use Aot\Backend\X64;

/**
 * Stackful coroutine runtime for PHP generators (`yield`).
 *
 * A generator is an ordinary object of the injected `Generator` class (so it
 * participates in vtables, `instanceof Iterator` and foreach). Its internal
 * state lives in a fixed set of properties (offsets below must match the
 * property order declared in Compiler::injectBuiltinExceptions()).
 *
 * Each generator owns a 256 KiB heap stack. `rt_switch_ctx` saves/restores
 * the Win64 callee-saved registers and swaps RSP, which lets a `yield` deep
 * inside nested expressions suspend the whole native call stack and later
 * resume exactly where it stopped. R13 holds the current generator pointer
 * while its body runs (compiled code never touches R13 and runtime helpers
 * preserve it).
 *
 * Exception handlers: the global handler list head is per generator. A resume
 * installs a barrier handler at the bottom of the generator's active handler
 * chain; if an exception escapes the generator body, the barrier restores
 * the caller's frame, marks the generator finished and rethrows into the
 * caller's handler chain.
 */
final class GeneratorRuntime
{
    // Generator fields are ordinary object properties. Derive every slot from
    // the shared object-property base so object-header changes cannot desync
    // the generator runtime's private field offsets from Compiler.php.
    const OFF_STATE  = Value::OBJECT_PROPERTIES_OFFSET + 0 * 8;  // raw: 0 created / 1 suspended / 2 returned / 3 failed
    const OFF_RSP    = Value::OBJECT_PROPERTIES_OFFSET + 1 * 8;  // raw saved generator RSP
    const OFF_CRSP   = Value::OBJECT_PROPERTIES_OFFSET + 2 * 8;  // raw saved caller RSP
    const OFF_STACK  = Value::OBJECT_PROPERTIES_OFFSET + 3 * 8;  // raw heap stack base
    const OFF_BODY   = Value::OBJECT_PROPERTIES_OFFSET + 4 * 8;  // raw code address of generator body
    const OFF_ARG0   = Value::OBJECT_PROPERTIES_OFFSET + 5 * 8;  // raw incoming RCX
    const OFF_ARG1   = Value::OBJECT_PROPERTIES_OFFSET + 6 * 8;  // raw incoming RDX
    const OFF_ARG2   = Value::OBJECT_PROPERTIES_OFFSET + 7 * 8;  // raw incoming R8
    const OFF_ARG3   = Value::OBJECT_PROPERTIES_OFFSET + 8 * 8;  // raw incoming R9
    const OFF_SARGS  = Value::OBJECT_PROPERTIES_OFFSET + 9 * 8;  // raw pointer to copied stack args
    const OFF_SARGN  = Value::OBJECT_PROPERTIES_OFFSET + 10 * 8;  // raw count of copied stack args
    const OFF_CUR    = Value::OBJECT_PROPERTIES_OFFSET + 11 * 8;  // tagged current value
    const OFF_KEY    = Value::OBJECT_PROPERTIES_OFFSET + 12 * 8;  // tagged current key
    const OFF_AUTOKEY = Value::OBJECT_PROPERTIES_OFFSET + 13 * 8;  // raw next auto integer key
    const OFF_RET    = Value::OBJECT_PROPERTIES_OFFSET + 14 * 8;  // tagged generator return value
    const OFF_SENT   = Value::OBJECT_PROPERTIES_OFFSET + 15 * 8;  // tagged sent value / exception for throw()
    const OFF_ACTION = Value::OBJECT_PROPERTIES_OFFSET + 16 * 8;  // raw 0 normal resolve / 1 throw at yield
    const OFF_HEAD   = Value::OBJECT_PROPERTIES_OFFSET + 17 * 8;  // raw saved handler head while suspended
    const OFF_CHEAD  = Value::OBJECT_PROPERTIES_OFFSET + 18 * 8;  // raw caller handler head while running
    const OFF_PRIMED = Value::OBJECT_PROPERTIES_OFFSET + 19 * 8;  // raw 0 none / 1 send / 2 throw on first start
    const OFF_ADV    = Value::OBJECT_PROPERTIES_OFFSET + 20 * 8;  // raw 1 once advanced past first yield
    const OFF_BARRIER = Value::OBJECT_PROPERTIES_OFFSET + 21 * 8;  // raw resume barrier handler node
    const OFF_BUSY   = Value::OBJECT_PROPERTIES_OFFSET + 22 * 8;  // raw 1 while the generator body is executing
    const OFF_FHEAD  = Value::OBJECT_PROPERTIES_OFFSET + 23 * 8;  // raw suspended GC frame-descriptor head
    const OFF_CFHEAD = Value::OBJECT_PROPERTIES_OFFSET + 24 * 8;  // raw caller GC frame-descriptor head while running
    const OFF_BYREF  = Value::OBJECT_PROPERTIES_OFFSET + 25 * 8;  // raw 1 when declared `function &` (yields by reference)

    const GEN_PROPS = 26;
    const STACK_SIZE = 262144;

    public static function emit(X64 $asm, DataSection $data): void
    {
        $data->addCString('Cannot rewind a generator that was already run', 's_gen_rewind_err');
        $data->addCString("Cannot get return value of a generator that hasn't returned", 's_gen_getreturn_err');
        $data->addCString('Generator passed to yield from was aborted without proper return and is unable to continue', 's_gen_yf_aborted');
        $data->addCString('Impossible to yield from the Generator being currently run', 's_gen_yf_running');
        $data->addCString('Cannot resume a generator that is already running', 's_gen_reentrant_err');
        $data->addCString('Cannot close a generator that is already running', 's_gen_close_running_err');
        $data->addCString('Cannot yield from finally in a force-closed generator', 's_gen_yield_closed_err');

        self::emitSwitch($asm);
        self::emitError($asm);
        self::emitInitCtx($asm);
        self::emitCaptureFixed($asm);
        self::emitCaptureVariadic($asm);
        self::emitReleaseArgs($asm);
        self::emitReleaseSlots($asm);
        self::emitFreeStack($asm);
        self::emitClose($asm);
        self::emitResume($asm);
        self::emitStart($asm);
        self::emitYield($asm);
        self::emitYieldFrom($asm);
        self::emitDerefCurrent($asm);
        self::emitRewind($asm);
        self::emitValid($asm);
        self::emitCurrent($asm);
        self::emitCurrentRef($asm);
        self::emitKey($asm);
        self::emitNext($asm);
        self::emitSend($asm);
        self::emitThrowInto($asm);
        self::emitGetReturn($asm);
    }

    /**
     * rt_switch_ctx(RCX = &save_rsp_slot, RDX = new_rsp).
     * Pushes callee-saved registers, stores current RSP through RCX, loads
     * the target stack, pops registers and returns into the target context.
     */
    private static function emitSwitch(X64 $asm): void
    {
        $asm->label('rt_switch_ctx');
        foreach ([X64::RBP, X64::RBX, X64::RSI, X64::RDI, X64::R12, X64::R13, X64::R14, X64::R15] as $r) {
            $asm->push($r);
        }
        $asm->movMem0FromR(X64::RCX, X64::RSP);
        $asm->movRR(X64::RSP, X64::RDX);
        foreach ([X64::R15, X64::R14, X64::R13, X64::R12, X64::RDI, X64::RSI, X64::RBX, X64::RBP] as $r) {
            $asm->pop($r);
        }
        $asm->ret();
    }

    /** rt_gen_error(RCX = message bytes, RDX = length): throw as a string value. */
    private static function emitError(X64 $asm): void
    {
        $asm->label('rt_gen_error');
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 40);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 40);
        $asm->int3();
    }

    /**
     * rt_gen_init_ctx(RCX = generator object): build the synthetic initial
     * context on the generator's own stack. Layout expected by rt_switch_ctx:
     * [0..56] saved regs (r15..rbp), [16] r13 = generator, [64] return
     * address = rt_gen_start.
     */
    private static function emitInitCtx(X64 $asm): void
    {
        $asm->label('rt_gen_init_ctx');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::OFF_STACK);
        $asm->addImm(X64::R10, self::STACK_SIZE);
        $asm->andImm(X64::R10, -16);
        $asm->subImm(X64::R10, 80);
        $asm->zero(X64::RAX);
        for ($i = 0; $i < 9; $i++) {
            $asm->movMem32FromR(X64::R10, $i * 8, X64::RAX);
        }
        $asm->movMem32FromR(X64::R10, 16, X64::RCX);   // r13 = gen
        $asm->leaRip(X64::R11, 'rt_gen_start');
        $asm->movMem32FromR(X64::R10, 64, X64::R11);   // return address
        $asm->movMem32FromR(X64::RCX, self::OFF_RSP, X64::R10);
        $asm->ret();
    }

    /**
     * rt_gen_capture_fixed(RCX = gen, RDX = srcPtr, R8 = n):
     * copy n raw qwords from the wrapper's incoming stack argument area.
     */
    private static function emitCaptureFixed(X64 $asm): void
    {
        $asm->label('rt_gen_capture_fixed');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);    // gen
        $asm->movToBp(-16, X64::RDX);   // src
        $asm->movToBp(-24, X64::R8);    // n
        $asm->testRR(X64::R8, X64::R8);
        $asm->jg('rt_gen_capf_alloc');
        $asm->movRFromBp(X64::R10, -8);
        $asm->zero(X64::RAX);
        $asm->movMem32FromR(X64::R10, self::OFF_SARGS, X64::RAX);
        $asm->movMem32FromR(X64::R10, self::OFF_SARGN, X64::RAX);
        $asm->jmp('rt_gen_capf_done');

        $asm->label('rt_gen_capf_alloc');
        $asm->movRFromBp(X64::RCX, -24);
        $asm->shlImm(X64::RCX, 3);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-32, X64::RAX);   // dst
        $asm->zero(X64::R10);
        $asm->movToBp(-40, X64::R10);   // i

        $asm->label('rt_gen_capf_loop');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_gen_capf_copied');
        $asm->movRR(X64::R9, X64::R10);
        $asm->shlImm(X64::R9, 3);
        $asm->movRFromBp(X64::R8, -16);
        $asm->addRR(X64::R8, X64::R9);
        $asm->movRFromMem0(X64::RAX, X64::R8);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRR(X64::R9, X64::R10);
        $asm->shlImm(X64::R9, 3);
        $asm->movRFromBp(X64::R8, -16);
        $asm->addRR(X64::R8, X64::R9);
        $asm->movRFromBp(X64::R11, -32);
        $asm->addRR(X64::R11, X64::R9);
        $asm->movMem0FromR(X64::R11, X64::RAX);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-40, X64::R10);
        $asm->jmp('rt_gen_capf_loop');

        $asm->label('rt_gen_capf_copied');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::RAX, -32);
        $asm->movMem32FromR(X64::R10, self::OFF_SARGS, X64::RAX);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movMem32FromR(X64::R10, self::OFF_SARGN, X64::RAX);

        $asm->label('rt_gen_capf_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_gen_capture_variadic(RCX = gen, RDX = srcPtr, R8 = vIdx, R9 = base)
     * base = 4 - regArgCount (raw incoming arg registers available).
     * Copies the stack-resident arguments required by the body's variadic
     * parameter binding (including the trailing UNDEF terminator).
     */
    private static function emitCaptureVariadic(X64 $asm): void
    {
        $asm->label('rt_gen_capture_variadic');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        $asm->movToBp(-8, X64::RCX);    // gen
        $asm->movToBp(-16, X64::RDX);   // src
        $asm->movToBp(-24, X64::R8);    // vIdx
        $asm->movToBp(-32, X64::R9);    // base
        // regArgCount = 4 - base
        $asm->movImm(X64::RAX, 4);
        $asm->movRFromBp(X64::R10, -32);
        $asm->subRR(X64::RAX, X64::R10);
        $asm->movToBp(-40, X64::RAX);

        // If vIdx < regArgCount, scan argument registers for the sentinel.
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -40);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_gen_capv_pre');
        $asm->movToBp(-48, X64::R10);   // j = vIdx
        $asm->label('rt_gen_capv_regcheck');
        $asm->movRFromBp(X64::R10, -48);
        $asm->movRFromBp(X64::R11, -40);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_gen_capv_pre0');
        // raw register slot: OFF_ARG0 + base*8 + j*8
        $asm->movRFromBp(X64::R8, -32);
        $asm->shlImm(X64::R8, 3);
        $asm->addImm(X64::R8, self::OFF_ARG0);
        $asm->movRR(X64::R9, X64::R10);
        $asm->shlImm(X64::R9, 3);
        $asm->addRR(X64::R8, X64::R9);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->addRR(X64::R8, X64::RCX);
        $asm->movRFromMem0(X64::RAX, X64::R8);
        $asm->cmpImm(X64::RAX, Value::UNDEF_);
        $asm->je('rt_gen_capv_none');
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-48, X64::R10);
        $asm->jmp('rt_gen_capv_regcheck');

        // pre = max(0, vIdx - regArgCount) fixed stack parameters before rest.
        $asm->label('rt_gen_capv_pre');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRFromBp(X64::R10, -40);
        $asm->subRR(X64::RAX, X64::R10);
        $asm->movToBp(-56, X64::RAX);   // pre
        $asm->jmp('rt_gen_capv_scan');
        $asm->label('rt_gen_capv_pre0');
        $asm->zero(X64::RAX);
        $asm->movToBp(-56, X64::RAX);

        // Scan from src + pre*8 until UNDEF inclusive.
        $asm->label('rt_gen_capv_scan');
        $asm->movRFromBp(X64::R10, -16);      // ptr
        $asm->movRFromBp(X64::R11, -56);
        $asm->shlImm(X64::R11, 3);
        $asm->addRR(X64::R10, X64::R11);      // ptr = src + pre*8
        $asm->zero(X64::R11);                 // extra count
        $asm->movImm(X64::R9, Value::UNDEF_);
        $asm->label('rt_gen_capv_scan_loop');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->addImm(X64::R11, 1);
        $asm->addImm(X64::R10, 8);
        $asm->cmpRR(X64::RAX, X64::R9);
        $asm->jne('rt_gen_capv_scan_loop');
        // n = pre + extra
        $asm->movRFromBp(X64::RAX, -56);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-64, X64::RAX);   // n
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->shlImm(X64::RCX, 3);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-72, X64::RAX);   // dst
        $asm->zero(X64::R10);
        $asm->movToBp(-80, X64::R10);   // i
        $asm->label('rt_gen_capv_copy');
        $asm->movRFromBp(X64::R10, -80);
        $asm->movRFromBp(X64::R11, -64);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_gen_capv_store');
        $asm->movRR(X64::R8, X64::R10);
        $asm->shlImm(X64::R8, 3);
        $asm->movRFromBp(X64::R9, -16);
        $asm->addRR(X64::R9, X64::R8);
        $asm->movRFromMem0(X64::RAX, X64::R9);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -80);
        $asm->movRR(X64::R8, X64::R10);
        $asm->shlImm(X64::R8, 3);
        $asm->movRFromBp(X64::R9, -72);
        $asm->addRR(X64::R9, X64::R8);
        $asm->movMem0FromR(X64::R9, X64::RAX);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-80, X64::R10);
        $asm->jmp('rt_gen_capv_copy');

        $asm->label('rt_gen_capv_store');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::RAX, -72);
        $asm->movMem32FromR(X64::R10, self::OFF_SARGS, X64::RAX);
        $asm->movRFromBp(X64::RAX, -64);
        $asm->movMem32FromR(X64::R10, self::OFF_SARGN, X64::RAX);
        $asm->jmp('rt_gen_capv_done');

        $asm->label('rt_gen_capv_none');
        $asm->movRFromBp(X64::R10, -8);
        $asm->zero(X64::RAX);
        $asm->movMem32FromR(X64::R10, self::OFF_SARGS, X64::RAX);
        $asm->movMem32FromR(X64::R10, self::OFF_SARGN, X64::RAX);

        $asm->label('rt_gen_capv_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * Drop the temporary argument snapshots after the body has bound its
     * parameters. Parameter slots have already taken their own shares.
     */
    private static function emitReleaseArgs(X64 $asm): void
    {
        $asm->label('rt_gen_release_args');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 176);            // 96-byte local handler at [rbp-176]
        $asm->movToBp(-8, X64::RCX);
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movToBp(-48, X64::R10);            // saved destructor exception
        $asm->zero(X64::R10);
        $asm->movToBp(-56, X64::R10);            // 1 when handler was popped by rt_throw
        $asm->zero(X64::R10);
        $asm->movToBp(-16, X64::R10);
        $asm->leaRip(X64::RCX, 'rt_gen_rel_args_exc');
        $asm->lea(X64::RDX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_push_local');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_gen_rel_regs');
        $asm->movRFromBp(X64::R10, -16);
        $asm->cmpImm(X64::R10, 4);
        $asm->jge('rt_gen_rel_stack_init');
        $asm->movRR(X64::R11, X64::R10);
        $asm->shlImm(X64::R11, 3);
        $asm->addImm(X64::R11, self::OFF_ARG0);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->movRR(X64::RCX, X64::R11);         // &arg[i]
        $asm->lea(X64::RDX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -16);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-16, X64::R10);
        $asm->jmp('rt_gen_rel_regs');

        $asm->label('rt_gen_rel_stack_init');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R11, X64::R10, self::OFF_SARGS);
        $asm->movToBp(-24, X64::R11);
        $asm->movRFromMem32(X64::R10, X64::R10, self::OFF_SARGN);
        $asm->movToBp(-32, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToBp(-16, X64::R10);
        $asm->label('rt_gen_rel_stack');
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_gen_rel_done');
        $asm->movRR(X64::R11, X64::R10);
        $asm->shlImm(X64::R11, 3);
        $asm->movRFromBp(X64::RCX, -24);
        $asm->addRR(X64::RCX, X64::R11);         // &sargs[i]
        $asm->lea(X64::RDX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -16);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-16, X64::R10);
        $asm->jmp('rt_gen_rel_stack');
        $asm->label('rt_gen_rel_done');
        $asm->movRFromBp(X64::R10, -8);
        $asm->zero(X64::R11);
        foreach ([self::OFF_ARG0,self::OFF_ARG1,self::OFF_ARG2,self::OFF_ARG3,self::OFF_SARGS,self::OFF_SARGN] as $off) {
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
        }
        $asm->movRFromBp(X64::R10, -56);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_gen_rel_finish');
        $asm->lea(X64::RCX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_pop_local');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_gen_rel_finish');
        $asm->movRFromBp(X64::R10, -48);
        $asm->cmpImm(X64::R10, Value::NULL_);
        $asm->je('rt_gen_rel_args_return');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_rel_args_exc');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_save_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::R10, 1);
        $asm->movToBp(-56, X64::R10);
        $asm->jmp('rt_gen_rel_done');
        $asm->label('rt_gen_rel_args_return');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_gen_release_slots(RCX = generator): release the owning tagged slots
     * (current/key/return/sent) and captured argument snapshots, clearing them
     * so repeated cleanup is idempotent.
     */
    private static function emitReleaseSlots(X64 $asm): void
    {
        $asm->label('rt_gen_release_slots');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 176);            // 96-byte local handler at [rbp-176]
        $asm->movToBp(-8, X64::RCX);
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movToBp(-48, X64::R10);            // saved destructor exception
        $asm->zero(X64::R10);
        $asm->movToBp(-56, X64::R10);            // 1 when handler was popped by rt_throw
        $asm->leaRip(X64::RCX, 'rt_gen_rel_slots_exc');
        $asm->lea(X64::RDX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_push_local');
        $asm->addImm(X64::RSP, 32);
        foreach ([self::OFF_CUR, self::OFF_KEY, self::OFF_SENT, self::OFF_RET] as $off) {
            $asm->movRFromBp(X64::R10, -8);
            $asm->lea(X64::RCX, X64::R10, $off);
            $asm->lea(X64::RDX, X64::RBP, -48);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release_slot_guard');
            $asm->addImm(X64::RSP, 32);
        }
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_release_args');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -56);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_gen_rel_slots_finish');
        $asm->lea(X64::RCX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_pop_local');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_gen_rel_slots_finish');
        $asm->movRFromBp(X64::R10, -48);
        $asm->cmpImm(X64::R10, Value::NULL_);
        $asm->je('rt_gen_rel_slots_return');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_rel_slots_exc');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_save_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::R10, 1);
        $asm->movToBp(-56, X64::R10);
        $asm->jmp('rt_gen_rel_slots_finish');
        $asm->label('rt_gen_rel_slots_return');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_gen_free_stack(RCX = generator): release the private 256 KiB stack
     * once the generator is terminal (returned/failed/closed). Created and
     * suspended generators keep their stack. The pointer is cleared before
     * rt_free_bump so repeated/terminal cleanup cannot double-release.
     */
    private static function emitFreeStack(X64 $asm): void
    {
        $asm->label('rt_gen_free_stack');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_gen_fs_done');
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 2);
        $asm->jl('rt_gen_fs_done');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::OFF_STACK);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gen_fs_barrier');
        $asm->movToBp(-16, X64::R10);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::RCX, self::OFF_STACK, X64::R11);
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free_bump');
        $asm->addImm(X64::RSP, 32);
        // Release the resume barrier node (marked with header aux=1) once the
        // generator is terminal; clear the field so repeated cleanup is safe.
        $asm->label('rt_gen_fs_barrier');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R11, X64::R10, self::OFF_BARRIER);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_gen_fs_done');
        $asm->movToBp(-16, X64::R11);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::R10, self::OFF_BARRIER, X64::R11);
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_gen_fs_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_gen_close(RCX = generator object): idempotent close.
     *   CREATED    -> mark CLOSED and release owned slots without entering body
     *   SUSPENDED  -> enter the suspended stack with a close unwind token; the
     *                 token runs pending finally blocks in LIFO order, skips
     *                 catch clauses, and terminates at the resume barrier
     *   RUNNING    -> reject with an error instead of re-entering the stack
     *   COMPLETED / FAILED / CLOSED -> no-op
     */
    private static function emitClose(X64 $asm): void
    {
        $asm->label('rt_gen_close');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        // Completed (2), failed (3) and closed (4) are terminal no-ops.
        $asm->cmpImm(X64::RAX, 2);
        $asm->jge('rt_gen_close_done');
        // Re-entrant close while the body is executing is rejected.
        $asm->movRFromMem32(X64::R10, X64::RCX, self::OFF_BUSY);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_gen_close_running');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_gen_close_suspended');

        // CREATED: never enter the body or run its finally blocks.
        $asm->movImm(X64::R10, 4);
        $asm->movMem32FromR(X64::RCX, self::OFF_STATE, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, self::OFF_ADV, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_release_slots');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_free_stack');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gen_close_done');

        $asm->label('rt_gen_close_suspended');
        // Mark CLOSED/CLOSING before re-entering the stack. rt_gen_yield_core
        // rejects a yield executed by finally code in this state, matching
        // PHP's "Cannot yield from finally in a force-closed generator".
        $asm->movImm(X64::R10, 4);
        $asm->movMem32FromR(X64::RCX, self::OFF_STATE, X64::R10);
        $asm->movImm(X64::R10, 2);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_resume');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gen_close_done');

        $asm->label('rt_gen_close_running');
        $asm->leaRip(X64::RCX, 's_gen_close_running_err');
        $asm->movImm(X64::RDX, strlen('Cannot close a generator that is already running'));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_error');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();

        $asm->label('rt_gen_close_done');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_gen_resume(RCX = generator object): switch into the generator.
     * Installs an exception barrier beneath the generator's handler chain,
     * saves the caller handler head, and swaps to the saved generator stack.
     */
    private static function emitResume(X64 $asm): void
    {
        $asm->label('rt_gen_resume');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);          // gen
        $asm->movToBp(-40, X64::RCX);         // gen survives barrier register restore
        $asm->zero(X64::R10);
        $asm->movToBp(-56, X64::R10);        // exceptional exit is not a normal close

        // A generator may not resume itself (directly or through a nested
        // call) while its body is active. Check before replacing the caller's
        // handler head or switching stacks; the error is thrown on the
        // currently active generator stack so an enclosing try/catch can
        // handle it without corrupting the suspended context.
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_BUSY);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_gen_res_not_busy');
        $asm->leaRip(X64::RCX, 's_gen_reentrant_err');
        $asm->movImm(X64::RDX, strlen('Cannot resume a generator that is already running'));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_error');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_res_not_busy');

        $asm->leaRip(X64::R10, '__aot_handler_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movToBp(-16, X64::R11);         // H
        $asm->movRFromBp(X64::RDX, -8);
        $asm->movRFromBp(X64::R11, -16);
        $asm->movMem32FromR(X64::RDX, self::OFF_CHEAD, X64::R11);

        // Swap the active GC frame-descriptor chain to this generator's
        // suspended stack. While running its frame head stays in the global
        // chain (0 when never started); a suspend saves it back.
        $asm->leaRip(X64::R10, '__aot_gc_frames_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movRFromBp(X64::RDX, -8);
        $asm->movMem32FromR(X64::RDX, self::OFF_CFHEAD, X64::R11);
        $asm->movRFromMem32(X64::RAX, X64::RDX, self::OFF_FHEAD);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::RDX, self::OFF_FHEAD, X64::R11);
        $asm->movMem0FromR(X64::R10, X64::RAX);

        // Allocate the barrier once per generator and reuse it on later
        // resumes. A yielded generator has detached this node from the
        // active handler chain; an escaping exception consumes it before
        // control returns to the caller. In both cases it is safe to rebuild
        // the node on the next resume.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RAX, X64::R10, self::OFF_BARRIER);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_gen_res_barrier_ready');
        $asm->movImm(X64::RCX, Value::HANDLER_NODE_SIZE);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        // Mark the barrier node (header aux=1) so handler pop/throw paths do
        // not free it; rt_gen_free_stack releases it when terminal.
        $asm->lea(X64::R10, X64::RAX, -24);
        $asm->movImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->label('rt_gen_res_barrier_ready');
        $asm->movToBp(-24, X64::RAX);         // B
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_PREV_OFFSET, X64::R11);   // prev = H
        $asm->leaRip(X64::R11, 'rt_gen_exc_exit');
        $asm->movMem32FromR(X64::R10, Value::HANDLER_TARGET_OFFSET, X64::R11);   // target
        $asm->movRR(X64::R11, X64::RBP);
        $asm->subImm(X64::R11, Value::HANDLER_NODE_SIZE);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RSP_OFFSET, X64::R11);  // saved rsp
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RBP_OFFSET, X64::RBP);  // saved rbp
        // Preserve the resumer's callee-saved registers like rt_try_push so
        // a normal close completion can return to the resumer with its
        // register state intact. The barrier target reloads the generator
        // pointer from the frame's -40 slot.
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_R12_OFFSET, X64::R12);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_R13_OFFSET, X64::R13);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_R14_OFFSET, X64::R14);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_R15_OFFSET, X64::R15);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RBX_OFFSET, X64::RBX);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RSI_OFFSET, X64::RSI);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RDI_OFFSET, X64::RDI);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_CLOSE_OFFSET, X64::R11); // close continuation disabled on barrier
        $asm->movRFromBp(X64::RDX, -8);
        $asm->movRFromBp(X64::R11, -24);
        $asm->movMem32FromR(X64::RDX, self::OFF_BARRIER, X64::R11);

        // Link barrier beneath the generator's active handler chain.
        $asm->movRFromMem32(X64::R10, X64::RDX, self::OFF_HEAD);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_gen_res_has');
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->jmp('rt_gen_res_switch');

        $asm->label('rt_gen_res_has');
        $asm->movToBp(-32, X64::R10);         // genHead
        $asm->movRR(X64::R11, X64::R10);
        $asm->label('rt_gen_res_walk');
        $asm->movRFromMem32(X64::RAX, X64::R11, Value::HANDLER_PREV_OFFSET);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_gen_res_walk_done');
        $asm->movRR(X64::R11, X64::RAX);
        $asm->jmp('rt_gen_res_walk');
        $asm->label('rt_gen_res_walk_done');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movMem0FromR(X64::R11, X64::RAX);
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movMem0FromR(X64::R11, X64::R10);

        $asm->label('rt_gen_res_switch');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->addImm(X64::RCX, self::OFF_CRSP);
        $asm->movRFromMem32(X64::RDX, X64::R10, self::OFF_RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_switch_ctx');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_gen_res_after_call');
        // Generator yielded or finished: restore caller handler and frame heads.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R11, X64::R10, self::OFF_CHEAD);
        $asm->leaRip(X64::RDX, '__aot_handler_head');
        $asm->movMem0FromR(X64::RDX, X64::R11);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R11, X64::R10, self::OFF_CFHEAD);
        $asm->leaRip(X64::RDX, '__aot_gc_frames_head');
        $asm->movMem0FromR(X64::RDX, X64::R11);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_free_stack');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // Barrier target: exception escaped the generator. R13 = gen.
        $asm->label('rt_gen_exc_exit');
        // rt_throw restored the resumer's callee-saved registers (including
        // its R13). Stash R13 and load the generator pointer for cleanup.
        $asm->movToBp(-64, X64::R13);
        $asm->movRFromBp(X64::R13, -40);
        // Frames have unwound back to the resume boundary: restore the
        // resumer's frame chain and drop the dead generator's saved chain.
        $asm->leaRip(X64::R10, '__aot_gc_frames_head');
        $asm->movRFromMem32(X64::R11, X64::R13, self::OFF_CFHEAD);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::R13, self::OFF_FHEAD, X64::R11);
        // Cleanup runs on the resumer's stack with a stack-local handler so
        // destructor throws cannot leave slots half-released or skip the
        // handler/frame restoration needed before propagating to the resumer.
        $asm->subImm(X64::RSP, 176);            // 96-byte local handler at [rbp-176]
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movToBp(-48, X64::R10);            // saved destructor exception
        $asm->zero(X64::R10);
        $asm->movToBp(-72, X64::R10);            // 1 when handler was popped by rt_throw
        $asm->leaRip(X64::RCX, 'rt_gen_exc_cleanup_err');
        $asm->lea(X64::RDX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_push_local');
        $asm->addImm(X64::RSP, 32);
        // The internal close token is not an error: it means every pending
        // finally block finished and close can complete normally, returning
        // to the close caller without rethrowing.
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, Value::CLOSE_TOKEN);
        $asm->jne('rt_gen_exc_real');
        $asm->movImm(X64::R10, 1);
        $asm->movToBp(-56, X64::R10);            // mode: normal close
        $asm->movImm(X64::RAX, 4);
        $asm->movMem32FromR(X64::R13, self::OFF_STATE, X64::RAX);
        $asm->movImm(X64::RAX, 1);
        $asm->movMem32FromR(X64::R13, self::OFF_ADV, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movMem32FromR(X64::R13, self::OFF_BUSY, X64::RAX);
        $asm->movMem32FromR(X64::R13, self::OFF_HEAD, X64::RAX);
        $asm->movRR(X64::RCX, X64::R13);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_release_slots');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gen_exc_cleanup_done');

        $asm->label('rt_gen_exc_real');
        // Keep exceptional termination distinct from normal return: getReturn()
        // is valid only for a generator that actually returned.
        $asm->zero(X64::R10);
        $asm->movToBp(-56, X64::R10);            // mode: exceptional
        $asm->movImm(X64::RAX, 3);
        $asm->movMem32FromR(X64::R13, self::OFF_STATE, X64::RAX);
        $asm->movImm(X64::RAX, 1);
        $asm->movMem32FromR(X64::R13, self::OFF_ADV, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movMem32FromR(X64::R13, self::OFF_BUSY, X64::RAX);
        $asm->movMem32FromR(X64::R13, self::OFF_HEAD, X64::RAX);

        // Exceptional termination invalidates the yielded pair, the pending
        // send/throw owner, and captured arguments. Guarded release clears
        // each slot first and chains destructor exceptions so all remaining
        // owners are still released.
        foreach ([self::OFF_CUR, self::OFF_KEY, self::OFF_SENT] as $off) {
            $asm->movRFromBp(X64::R10, -40);
            $asm->lea(X64::RCX, X64::R10, $off);
            $asm->lea(X64::RDX, X64::RBP, -48);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release_slot_guard');
            $asm->addImm(X64::RSP, 32);
        }
        $asm->movRR(X64::RCX, X64::R13);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_release_args');
        $asm->addImm(X64::RSP, 32);

        $asm->label('rt_gen_exc_cleanup_done');
        $asm->movRFromBp(X64::R10, -72);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_gen_exc_cleanup_unlinked');
        $asm->lea(X64::RCX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_pop_local');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_gen_exc_cleanup_unlinked');
        $asm->movRFromMem32(X64::R11, X64::R13, self::OFF_CHEAD);
        $asm->leaRip(X64::RDX, '__aot_handler_head');
        $asm->movMem0FromR(X64::RDX, X64::R11);
        $asm->leaRip(X64::R10, '__aot_gc_frames_head');
        $asm->movRFromMem32(X64::R11, X64::R13, self::OFF_CFHEAD);
        $asm->movMem0FromR(X64::R10, X64::R11);
        // State is now 3 (failed) or 4 (closed) and the generator stack has
        // unwound; release it before returning to / propagating through the
        // resumer.
        $asm->movRR(X64::RCX, X64::R13);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_free_stack');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R13, -64);
        $asm->movRFromBp(X64::R10, -48);
        $asm->cmpImm(X64::R10, Value::NULL_);
        $asm->je('rt_gen_exc_no_cleanup_exc');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_exc_no_cleanup_exc');
        $asm->movRFromBp(X64::R10, -56);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gen_exc_rethrow_orig');
        // Normal close completion: resume after the context switch call.
        $asm->addImm(X64::RSP, 176);
        $asm->jmp('rt_gen_res_after_call');
        $asm->label('rt_gen_exc_rethrow_orig');
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_exc_cleanup_err');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_save_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::R10, 1);
        $asm->movToBp(-72, X64::R10);
        $asm->jmp('rt_gen_exc_cleanup_done');
    }

    /**
     * rt_gen_start: entered via rt_switch_ctx on the generator stack once.
     * Builds the shadow space + stack arguments, restores the original four
     * incoming register values and calls the compiled generator body. When
     * the body returns, the return value is stored and control switches back
     * to the resumer.
     */
    private static function emitStart(X64 $asm): void
    {
        $asm->label('rt_gen_start');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        // S = align16(32 + n*8)
        $asm->movRFromMem32(X64::R10, X64::R13, self::OFF_SARGN);
        $asm->shlImm(X64::R10, 3);
        $asm->addImm(X64::R10, 32);
        $asm->addImm(X64::R10, 15);
        $asm->andImm(X64::R10, -16);
        $asm->subRR(X64::RSP, X64::R10);

        // Copy stack arguments to [rsp + 32].
        $asm->movRFromMem32(X64::R8, X64::R13, self::OFF_SARGS);
        $asm->movRFromMem32(X64::R9, X64::R13, self::OFF_SARGN);
        $asm->testRR(X64::R9, X64::R9);
        $asm->je('rt_gen_start_copy_done');
        $asm->movRR(X64::R11, X64::RSP);
        $asm->addImm(X64::R11, 32);
        $asm->label('rt_gen_start_copy_loop');
        $asm->movRFromMem0(X64::RAX, X64::R8);
        $asm->movMem0FromR(X64::R11, X64::RAX);
        $asm->addImm(X64::R8, 8);
        $asm->addImm(X64::R11, 8);
        $asm->subImm(X64::R9, 1);
        $asm->jne('rt_gen_start_copy_loop');
        $asm->label('rt_gen_start_copy_done');

        $asm->movRFromMem32(X64::RCX, X64::R13, self::OFF_ARG0);
        $asm->movRFromMem32(X64::RDX, X64::R13, self::OFF_ARG1);
        $asm->movRFromMem32(X64::R8, X64::R13, self::OFF_ARG2);
        $asm->movRFromMem32(X64::R9, X64::R13, self::OFF_ARG3);
        $asm->movRFromMem32(X64::R11, X64::R13, self::OFF_BODY);
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::R13, self::OFF_BUSY, X64::R10);
        $asm->callReg(X64::R11);

        // The body has now bound its parameter slots and completed. Drop the
        // generator's temporary argument snapshots on both normal and
        // exceptional exits; preserve the body's return value across cleanup.
        $asm->movToBp(-8, X64::RAX);
        $asm->movRR(X64::RCX, X64::R13);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_release_args');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -8);

        // Body returned: OFF_RET must own the value after the body frame
        // exits. Fresh arrays/strings can have refs=0, while a returned local
        // may already carry an owner; adopt exactly one without over-counting.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_ensure_owned');
        $asm->addImm(X64::RSP, 32);
        $asm->zero(X64::R10);
        $asm->movMem32FromR(X64::R13, self::OFF_BUSY, X64::R10);
        $asm->movMem32FromR(X64::R13, self::OFF_RET, X64::RAX);

        // A completed generator no longer exposes current()/key(); drop the
        // retained yield-slot owners instead of keeping the last pair alive.
        // Clear each owning slot before releasing it. If a yielded value's
        // destructor throws, the resume barrier performs exceptional cleanup;
        // leaving the old pointer in the slot would release that owner twice.
        foreach ([self::OFF_CUR, self::OFF_KEY, self::OFF_SENT] as $off) {
            $asm->movRFromMem32(X64::RCX, X64::R13, $off);
            $asm->movImm(X64::RAX, Value::NULL_);
            $asm->movMem32FromR(X64::R13, $off, X64::RAX);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_release');
            $asm->addImm(X64::RSP, 32);
        }

        $asm->movImm(X64::R10, 2);
        $asm->movMem32FromR(X64::R13, self::OFF_STATE, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::R13, self::OFF_ADV, X64::R10);
        // The body frame has unwound: save the empty chain and restore the
        // resumer's chain before switching back.
        $asm->leaRip(X64::R10, '__aot_gc_frames_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movMem32FromR(X64::R13, self::OFF_FHEAD, X64::R11);
        $asm->movRFromMem32(X64::R11, X64::R13, self::OFF_CFHEAD);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movRR(X64::RCX, X64::R13);
        $asm->addImm(X64::RCX, self::OFF_RSP);
        $asm->movRFromMem32(X64::RDX, X64::R13, self::OFF_CRSP);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_switch_ctx');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
    }

    /**
     * rt_gen_yield(RCX = gen, RDX = value, R8 = key or UNDEF for auto):
     * called by compiled generator bodies. Suspends and later returns the
     * value sent into the generator (or throws for throw()).
     */
    private static function emitYield(X64 $asm): void
    {
        $asm->label('rt_gen_yield');
        $asm->movImm(X64::R9, 0);
        $asm->jmp('rt_gen_yield_core');
        $asm->label('rt_gen_yield_raw');
        $asm->movImm(X64::R9, 1);
        $asm->jmp('rt_gen_yield_core');
        $asm->label('rt_gen_yield_delegate');
        $asm->movImm(X64::R9, 2);

        $asm->label('rt_gen_yield_core');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-24, X64::R8);
        $asm->movToBp(-32, X64::R9);     // 0 normal / 1 raw / 2 delegate
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movToBp(-56, X64::RAX);    // saved slot-release exception

        // A generator being force-closed cannot execute a new yield from its
        // finally blocks; report the same error PHP uses for this case.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 4);
        $asm->jne('rt_gen_y_not_closed');
        $asm->leaRip(X64::RCX, 's_gen_yield_closed_err');
        $asm->movImm(X64::RDX, strlen('Cannot yield from finally in a force-closed generator'));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_error');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_y_not_closed');

        // Primed first-yield handling (send()/throw() on an unstarted gen).
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_PRIMED);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_gen_y_normal');
        $asm->zero(X64::R10);
        $asm->movMem32FromR(X64::RCX, self::OFF_PRIMED, X64::R10);
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_gen_y_primed_throw');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, self::OFF_ADV, X64::R10);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_SENT);
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpImm(X64::R11, 2);
        $asm->jne('rt_gen_y_epilogue');
        $asm->zero(X64::RDX);
        $asm->jmp('rt_gen_y_epilogue');

        $asm->label('rt_gen_y_primed_throw');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, self::OFF_ADV, X64::R10);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_SENT);
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpImm(X64::R11, 2);
        $asm->jne('rt_gen_y_pt_body');
        $asm->movImm(X64::RDX, 1);
        $asm->jmp('rt_gen_y_epilogue');
        $asm->label('rt_gen_y_pt_body');
        // rt_throw publishes a borrowed exception pointer in __aot_exc;
        // OFF_SENT remains the owning generator slot until its normal cleanup.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();

        $asm->label('rt_gen_y_normal');
        // Modes 1/2 always carry an explicit key and never touch autoKey.
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R9, -32);
        $asm->testRR(X64::R9, X64::R9);
        $asm->jne('rt_gen_y_raw_key');
        // Resolve key (auto keys follow "max integer key + 1" like arrays).
        $asm->cmpImm(X64::R10, Value::UNDEF_);
        $asm->jne('rt_gen_y_explicit_key');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_AUTOKEY);
        $asm->movRR(X64::R11, X64::RAX);
        $asm->shlImm(X64::R11, 1);
        $asm->orImm(X64::R11, 1);
        $asm->addImm(X64::RAX, 1);
        $asm->movMem32FromR(X64::RCX, self::OFF_AUTOKEY, X64::RAX);
        $asm->jmp('rt_gen_y_store_key');

        $asm->label('rt_gen_y_explicit_key');
        $asm->movRR(X64::R11, X64::R10);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->andImm(X64::RAX, 1);
        $asm->je('rt_gen_y_store_key');
        $asm->movRR(X64::RAX, X64::R10);
        $asm->sarImm(X64::RAX, 1);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromMem32(X64::RDX, X64::RCX, self::OFF_AUTOKEY);
        $asm->cmpRR(X64::RAX, X64::RDX);
        $asm->jl('rt_gen_y_store_key');
        $asm->addImm(X64::RAX, 1);
        $asm->movMem32FromR(X64::RCX, self::OFF_AUTOKEY, X64::RAX);
        $asm->jmp('rt_gen_y_store_key');

        $asm->label('rt_gen_y_raw_key');
        $asm->movRR(X64::R11, X64::R10);

        $asm->label('rt_gen_y_store_key');
        // The generator slots become additional owners of the yielded values
        // (strings are copy-on-write keyed on this count).
        $asm->movToBp(-40, X64::R11);

        // Replace key/current owners transactionally: publish each new slot
        // before releasing the detached old value. Share one saved-exception
        // slot so a finalizer exception cannot interrupt cleanup of the pair.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RAX, X64::R10, self::OFF_KEY);
        $asm->movToBp(-48, X64::RAX);
        $asm->movRFromBp(X64::RCX, -40);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR(X64::R10, self::OFF_KEY, X64::RAX);
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->lea(X64::RDX, X64::RBP, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);

        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RAX, X64::R10, self::OFF_CUR);
        $asm->movToBp(-64, X64::RAX);
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR(X64::R10, self::OFF_CUR, X64::RAX);
        $asm->lea(X64::RCX, X64::RBP, -64);
        $asm->lea(X64::RDX, X64::RBP, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);

        $asm->movRFromBp(X64::RAX, -56);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je('rt_gen_y_slots_released');
        $asm->lea(X64::RCX, X64::RBP, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_y_slots_released');

        // Parameters have been bound before the body can reach yield. Release
        // the constructor-time snapshots now, rather than retaining a second
        // set of owners for the entire suspended lifetime. The helper clears
        // its slots, so repeated yields and terminal cleanup are idempotent.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_release_args');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movImm(X64::R11, 1);
        $asm->movMem32FromR(X64::R10, self::OFF_STATE, X64::R11);
        $asm->movRR(X64::RCX, X64::R10);   // following code reads gen from RCX

        // Detach the active generator handler chain from the resume barrier.
        $asm->leaRip(X64::RDX, '__aot_handler_head');
        $asm->movRFromMem0(X64::R10, X64::RDX);       // global head
        $asm->movRFromMem32(X64::R11, X64::RCX, self::OFF_BARRIER);
        $asm->zero(X64::RAX);                         // genHead = 0
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gen_y_detached');
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->je('rt_gen_y_detached');
        $asm->movRR(X64::R8, X64::R10);
        $asm->label('rt_gen_y_walk');
        $asm->movRFromMem32(X64::R9, X64::R8, Value::HANDLER_PREV_OFFSET);
        $asm->cmpRR(X64::R9, X64::R11);
        $asm->je('rt_gen_y_cut');
        $asm->testRR(X64::R9, X64::R9);
        $asm->je('rt_gen_y_no_barrier');
        $asm->movRR(X64::R8, X64::R9);
        $asm->jmp('rt_gen_y_walk');
        $asm->label('rt_gen_y_cut');
        $asm->zero(X64::R9);
        $asm->movMem0FromR(X64::R8, X64::R9);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->jmp('rt_gen_y_detached');
        $asm->label('rt_gen_y_no_barrier');
        $asm->movRR(X64::RAX, X64::R10);
        $asm->label('rt_gen_y_detached');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movMem32FromR(X64::RCX, self::OFF_HEAD, X64::RAX);
        $asm->movRFromMem32(X64::R11, X64::RCX, self::OFF_CHEAD);
        $asm->leaRip(X64::RDX, '__aot_handler_head');
        $asm->movMem0FromR(X64::RDX, X64::R11);
        $asm->zero(X64::R10);
        $asm->movMem32FromR(X64::RCX, self::OFF_BUSY, X64::R10);

        // Save this generator's active frame-descriptor chain into the
        // generator object and restore the caller's chain before switching.
        $asm->leaRip(X64::R10, '__aot_gc_frames_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movMem32FromR(X64::RCX, self::OFF_FHEAD, X64::R11);
        $asm->movRFromMem32(X64::R11, X64::RCX, self::OFF_CFHEAD);
        $asm->movMem0FromR(X64::R10, X64::R11);

        // Switch back to the caller.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->addImm(X64::RCX, self::OFF_RSP);
        $asm->movRFromMem32(X64::RDX, X64::R10, self::OFF_CRSP);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_switch_ctx');
        $asm->addImm(X64::RSP, 32);

        // Resumed: either return the sent value or throw into the generator.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, self::OFF_BUSY, X64::R10);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_ACTION);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_gen_y_resumed');
        $asm->movToBp(-48, X64::RAX);          // preserve action kind
        $asm->zero(X64::R10);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::R10);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->cmpImm(X64::RAX, 2);
        $asm->je('rt_gen_y_close_action');
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_SENT);
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpImm(X64::R11, 2);
        $asm->jne('rt_gen_y_res_throw');
        $asm->movImm(X64::RDX, 1);
        $asm->jmp('rt_gen_y_epilogue');
        $asm->label('rt_gen_y_close_action');
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpImm(X64::R11, 2);
        $asm->jne('rt_gen_y_close_throw');
        // Delegated yield: tell rt_gen_yield_from to close the inner generator.
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movImm(X64::RDX, 2);
        $asm->jmp('rt_gen_y_epilogue');
        $asm->label('rt_gen_y_close_throw');
        // Ordinary/raw yield: throw the close token so pending finally blocks
        // run while catch clauses are bypassed by the compiler.
        $asm->movImm(X64::RCX, Value::CLOSE_TOKEN);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_y_res_throw');
        // rt_throw publishes a borrowed pointer; OFF_SENT retains ownership.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_y_resumed');
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_SENT);
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpImm(X64::R11, 2);
        $asm->jne('rt_gen_y_epilogue');
        $asm->zero(X64::RDX);
        $asm->label('rt_gen_y_epilogue');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_gen_yield_from(RCX = outer, RDX = inner generator, R8 = Error classId):
     * delegates the outer generator to an inner Generator, forwarding
     * send()/throw() and returning the inner return value. Delegated keys do
     * not modify the outer generator's auto key.
     */
    private static function emitYieldFrom(X64 $asm): void
    {
        $asm->label('rt_gen_yield_from');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 112);
        $asm->movToBp(-8, X64::RCX);       // outer
        $asm->movToBp(-16, X64::RDX);      // inner
        $asm->movToBp(-24, X64::R8);       // Error classId
        $asm->movToBp(-48, X64::R9);       // Error property count (tagged)
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movToBp(-56, X64::RAX);      // saved forwarded-slot release exception

        // A generator that is already completed or exceptionally terminated
        // cannot be delegated again. Only a fresh or suspended generator is valid.
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->je('rt_gen_yf_err_running');
        $asm->movRFromMem32(X64::RAX, X64::RDX, self::OFF_BUSY);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_gen_yf_err_running');
        $asm->movRFromMem32(X64::RAX, X64::RDX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 2);
        $asm->je('rt_gen_yf_err_aborted');
        $asm->cmpImm(X64::RAX, 3);
        $asm->je('rt_gen_yf_err_aborted');
        $asm->cmpImm(X64::RAX, 4);
        $asm->je('rt_gen_yf_err_aborted');
        $asm->jmp('rt_gen_yf_loop');

        $asm->label('rt_gen_yf_err_running');
        $asm->leaRip(X64::RCX, 's_gen_yf_running');
        $asm->movImm(X64::RDX, strlen('Impossible to yield from the Generator being currently run'));
        $asm->jmp('rt_gen_yf_build_err');

        $asm->label('rt_gen_yf_err_aborted');
        $asm->leaRip(X64::RCX, 's_gen_yf_aborted');
        $asm->movImm(X64::RDX, strlen('Generator passed to yield from was aborted without proper return and is unable to continue'));

        $asm->label('rt_gen_yf_build_err');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-32, X64::RAX);      // message string
        $asm->movRFromBp(X64::RCX, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_object_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-40, X64::RAX);      // Error object
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -24);
        $asm->movMem32FromR(X64::R10, Value::OBJECT_CLASS_ID_OFFSET, X64::R11);
        $asm->movRFromBp(X64::R11, -32);
        $asm->movMem32FromR(X64::R10, Value::OBJECT_PROPERTIES_OFFSET, X64::R11);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();

        $asm->label('rt_gen_yf_loop');
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromMem32(X64::RAX, X64::R10, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 2);
        $asm->je('rt_gen_yf_done');
        $asm->cmpImm(X64::RAX, 3);
        $asm->je('rt_gen_yf_err_aborted');
        $asm->cmpImm(X64::RAX, 4);
        $asm->je('rt_gen_yf_err_aborted');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_gen_yf_start_inner');

        // Inner is suspended: delegate its current pair to the outer caller.
        $asm->movRFromMem32(X64::RDX, X64::R10, self::OFF_CUR);
        $asm->movRFromMem32(X64::R8, X64::R10, self::OFF_KEY);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_yield_delegate');
        $asm->addImm(X64::RSP, 32);
        // RAX = sent value / exception, RDX = 0 send / 1 throw / 2 close.
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_gen_yf_fwd_send');
        $asm->cmpImm(X64::RDX, 2);
        $asm->je('rt_gen_yf_fwd_close');
        $asm->jmp('rt_gen_yf_fwd_throw');

        $asm->label('rt_gen_yf_fwd_close');
        // Close the delegated inner generator first, then continue the close
        // unwind in the outer generator's handler chain.
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_close');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::RCX, Value::CLOSE_TOKEN);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();

        $asm->label('rt_gen_yf_fwd_send');
        // The outer OFF_SENT retains this value; acquire an independent
        // owner for the inner generator before forwarding it.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-48, X64::RAX);
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromMem32(X64::RAX, X64::R10, self::OFF_SENT);
        $asm->movToBp(-64, X64::RAX);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movMem32FromR(X64::R10, self::OFF_SENT, X64::RAX);
        // Install the new owner before releasing the detached previous value.
        // A throwing finalizer must not leave OFF_SENT pointing at freed data.
        $asm->lea(X64::RCX, X64::RBP, -64);
        $asm->lea(X64::RDX, X64::RBP, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -56);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je('rt_gen_yf_send_old_released');
        // The exception came while replacing a delegated inner slot. Mark both
        // sides of the delegation as failed before unwinding, and invalidate
        // all retained pairs so the resume barriers cannot release the same
        // owners a second time.
        $asm->movRFromBp(X64::R10, -16);
        $asm->movImm(X64::R11, 3);
        $asm->movMem32FromR(X64::R10, self::OFF_STATE, X64::R11);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::R10, self::OFF_BUSY, X64::R11);
        $asm->movMem32FromR(X64::R10, self::OFF_HEAD, X64::R11);
        $asm->movImm(X64::R11, 1);
        $asm->movMem32FromR(X64::R10, self::OFF_ADV, X64::R11);
        foreach ([self::OFF_CUR, self::OFF_KEY, self::OFF_SENT] as $off) {
            $asm->movImm(X64::R11, Value::NULL_);
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
        }
        $asm->movRFromBp(X64::R10, -8);
        $asm->movImm(X64::R11, 3);
        $asm->movMem32FromR(X64::R10, self::OFF_STATE, X64::R11);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::R10, self::OFF_BUSY, X64::R11);
        $asm->movMem32FromR(X64::R10, self::OFF_HEAD, X64::R11);
        $asm->movImm(X64::R11, 1);
        $asm->movMem32FromR(X64::R10, self::OFF_ADV, X64::R11);
        foreach ([self::OFF_CUR, self::OFF_KEY, self::OFF_SENT] as $off) {
            $asm->movImm(X64::R11, Value::NULL_);
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
        }
        $asm->lea(X64::RCX, X64::RBP, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_yf_send_old_released');
        $asm->movRFromBp(X64::R10, -16);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::R10, self::OFF_ACTION, X64::R11);
        $asm->movImm(X64::R11, 1);
        $asm->movMem32FromR(X64::R10, self::OFF_ADV, X64::R11);
        $asm->jmp('rt_gen_yf_resume_inner');

        $asm->label('rt_gen_yf_fwd_throw');
        // A forwarded exception has the same two-owner relationship as
        // a forwarded send value: outer and inner each retain one reference.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-48, X64::RAX);
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromMem32(X64::RAX, X64::R10, self::OFF_SENT);
        $asm->movToBp(-64, X64::RAX);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movMem32FromR(X64::R10, self::OFF_SENT, X64::RAX);
        // Install the new owner before releasing the detached previous value.
        // A throwing finalizer must not leave OFF_SENT pointing at freed data.
        $asm->lea(X64::RCX, X64::RBP, -64);
        $asm->lea(X64::RDX, X64::RBP, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -56);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je('rt_gen_yf_throw_old_released');
        // Forwarded throw uses the same terminal ownership boundary as send.
        $asm->movRFromBp(X64::R10, -16);
        $asm->movImm(X64::R11, 3);
        $asm->movMem32FromR(X64::R10, self::OFF_STATE, X64::R11);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::R10, self::OFF_BUSY, X64::R11);
        $asm->movMem32FromR(X64::R10, self::OFF_HEAD, X64::R11);
        $asm->movImm(X64::R11, 1);
        $asm->movMem32FromR(X64::R10, self::OFF_ADV, X64::R11);
        foreach ([self::OFF_CUR, self::OFF_KEY, self::OFF_SENT] as $off) {
            $asm->movImm(X64::R11, Value::NULL_);
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
        }
        $asm->movRFromBp(X64::R10, -8);
        $asm->movImm(X64::R11, 3);
        $asm->movMem32FromR(X64::R10, self::OFF_STATE, X64::R11);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::R10, self::OFF_BUSY, X64::R11);
        $asm->movMem32FromR(X64::R10, self::OFF_HEAD, X64::R11);
        $asm->movImm(X64::R11, 1);
        $asm->movMem32FromR(X64::R10, self::OFF_ADV, X64::R11);
        foreach ([self::OFF_CUR, self::OFF_KEY, self::OFF_SENT] as $off) {
            $asm->movImm(X64::R11, Value::NULL_);
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
        }
        $asm->lea(X64::RCX, X64::RBP, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_yf_throw_old_released');
        $asm->movRFromBp(X64::R10, -16);
        $asm->movImm(X64::R11, 1);
        $asm->movMem32FromR(X64::R10, self::OFF_ACTION, X64::R11);
        $asm->movMem32FromR(X64::R10, self::OFF_ADV, X64::R11);
        $asm->jmp('rt_gen_yf_resume_inner');

        $asm->label('rt_gen_yf_start_inner');
        // A created inner generator may already be primed by send()/throw().
        // Preserve OFF_SENT/OFF_PRIMED so its first reachable yield consumes
        // the queued operation instead of silently replacing it with null.

        $asm->label('rt_gen_yf_resume_inner');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_resume');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gen_yf_loop');

        $asm->label('rt_gen_yf_done');
        $asm->movRFromBp(X64::R10, -16);
        // Borrowed result: the delegated generator retains its return slot.
        // Consumers that store or return the value acquire their own owner.
        $asm->movRFromMem32(X64::RAX, X64::R10, self::OFF_RET);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** rt_gen_rewind(RCX = gen) -> null. */
    private static function emitRewind(X64 $asm): void
    {
        $asm->label('rt_gen_rewind');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_gen_rw_start');
        $asm->cmpImm(X64::RAX, 1);
        $asm->je('rt_gen_rw_adv');
        $asm->jmp('rt_gen_rw_err');
        $asm->label('rt_gen_rw_adv');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_ADV);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_gen_rw_null');
        $asm->label('rt_gen_rw_err');
        $asm->leaRip(X64::RCX, 's_gen_rewind_err');
        $asm->movImm(X64::RDX, strlen('Cannot rewind a generator that was already run'));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_error');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_rw_start');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem32FromR(X64::RCX, self::OFF_SENT, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_resume');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_gen_rw_null');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** rt_gen_valid(RCX = gen) -> tagged bool. */
    private static function emitValid(X64 $asm): void
    {
        $asm->label('rt_gen_valid');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_gen_val_start');
        $asm->cmpImm(X64::RAX, 1);
        $asm->je('rt_gen_val_true');
        $asm->jmp('rt_gen_val_false');
        $asm->label('rt_gen_val_start');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem32FromR(X64::RCX, self::OFF_SENT, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_resume');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 1);
        $asm->je('rt_gen_val_true');
        $asm->label('rt_gen_val_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->jmp('rt_gen_val_done');
        $asm->label('rt_gen_val_true');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->label('rt_gen_val_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_gen_deref_cur(RCX = raw current-slot value) -> RAX = borrowed value.
     * A by-reference generator stores a TYPE_REF box in OFF_CUR; ordinary
     * reads (current()/send()/throw()) expose the box payload by value while
     * the generator keeps its box owner.
     */
    private static function emitDerefCurrent(X64 $asm): void
    {
        $asm->label('rt_gen_deref_cur');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_gen_dc_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_gen_dc_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_gen_dc_done');
        $asm->movRFromMem32(X64::RAX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->label('rt_gen_dc_done');
        $asm->ret();
    }

    /** rt_gen_current / rt_gen_key: start if needed, then read slot. */
    private static function emitCurrent(X64 $asm): void
    {
        $asm->label('rt_gen_current');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_gen_cur_read');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem32FromR(X64::RCX, self::OFF_SENT, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_resume');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->label('rt_gen_cur_read');
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_gen_cur_null');
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_CUR);
        // Borrowed result; the Generator::current() method returns it under
        // the owned-return contract and the generator retains OFF_CUR.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_deref_cur');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gen_cur_done');
        $asm->label('rt_gen_cur_null');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label('rt_gen_cur_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_gen_current_ref(RCX = generator) -> RAX = owned TYPE_REF box pointer.
     * Used by `foreach ($gen as &$v)`: verifies the generator declared
     * `function &`, starts a fresh generator when needed, and returns an
     * owning reference to the box behind the current yield slot.
     */
    private static function emitCurrentRef(X64 $asm): void
    {
        $asm->label('rt_gen_current_ref');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_gen_cr_read');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem32FromR(X64::RCX, self::OFF_SENT, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_resume');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->label('rt_gen_cr_read');
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_gen_cr_null');
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_BYREF);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_gen_cr_box');
        // The compiler guards this case with an Exception before the loop;
        // return null defensively if called directly on a by-value generator.
        $asm->jmp('rt_gen_cr_null');
        $asm->label('rt_gen_cr_box');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromMem32(X64::R10, X64::RCX, self::OFF_CUR);
        // Already a box (normal by-reference yield): return a shared owner.
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gen_cr_mkbox');
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, 0xF);
        $asm->jne('rt_gen_cr_mkbox');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, Value::TYPE_REF);
        $asm->jne('rt_gen_cr_mkbox');
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gen_cr_done');
        $asm->label('rt_gen_cr_mkbox');
        // Defensive fallback: wrap a non-boxed slot value in a fresh box.
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_arg');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gen_cr_done');
        $asm->label('rt_gen_cr_null');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label('rt_gen_cr_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitKey(X64 $asm): void
    {
        $asm->label('rt_gen_key');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_gen_key_read');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem32FromR(X64::RCX, self::OFF_SENT, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_resume');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->label('rt_gen_key_read');
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_gen_key_null');
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_KEY);
        // Borrowed result; OFF_KEY remains owned by the generator.
        $asm->jmp('rt_gen_key_done');
        $asm->label('rt_gen_key_null');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label('rt_gen_key_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** rt_gen_next(RCX = gen) -> null. */
    private static function emitNext(X64 $asm): void
    {
        $asm->label('rt_gen_next');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movToBp(-8, X64::RCX);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movToBp(-16, X64::RAX);            // saved destructor exception
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 2);
        $asm->je('rt_gen_next_null');
        $asm->cmpImm(X64::RAX, 3);
        $asm->je('rt_gen_next_null');
        $asm->cmpImm(X64::RAX, 4);
        $asm->je('rt_gen_next_null');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_gen_next_suspended');
        // Fresh generator: start once, then advance past the first yield.
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem32FromR(X64::RCX, self::OFF_SENT, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_resume');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_gen_next_null');
        $asm->label('rt_gen_next_suspended');
        // next() discards the previous send()/throw() result. Clear the
        // owning slot before releasing it so a throwing destructor cannot
        // make the resume barrier release the same owner a second time.
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RCX, X64::R10, self::OFF_SENT);
        $asm->lea(X64::RDX, X64::RBP, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -16);
        $asm->cmpImm(X64::R10, Value::NULL_);
        $asm->je('rt_gen_next_sent_released');
        $asm->lea(X64::RCX, X64::RBP, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_next_sent_released');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->zero(X64::RAX);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::RAX);
        $asm->movImm(X64::RAX, 1);
        $asm->movMem32FromR(X64::RCX, self::OFF_ADV, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_resume');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_gen_next_null');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** rt_gen_send(RCX = gen, RDX = value) -> current value or null. */
    private static function emitSend(X64 $asm): void
    {
        $asm->label('rt_gen_send');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        // Keep locals below the Win64 32-byte outgoing shadow space.
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movToBp(-48, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 2);
        $asm->je('rt_gen_send_null');
        $asm->cmpImm(X64::RAX, 3);
        $asm->je('rt_gen_send_null');
        $asm->cmpImm(X64::RAX, 4);
        $asm->je('rt_gen_send_null');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_gen_send_suspended');
        // Fresh: primed send wakes the first yield with the sent value.
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        // Publish the new owner first, then release the detached old owner
        // through the exception guard. A throwing finalizer cannot leave
        // OFF_SENT pointing at an already-released value.
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RAX, X64::R10, self::OFF_SENT);
        $asm->movToBp(-40, X64::RAX);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movMem32FromR(X64::R10, self::OFF_SENT, X64::RAX);
        $asm->lea(X64::RCX, X64::RBP, -40);
        $asm->lea(X64::RDX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je('rt_gen_send_fresh_old_released');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_send_fresh_old_released');
        $asm->movRFromBp(X64::R10, -8);   // restore generator after guarded release
        $asm->movRR(X64::RCX, X64::R10);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::R11);
        $asm->movImm(X64::R11, 1);
        $asm->movMem32FromR(X64::RCX, self::OFF_PRIMED, X64::R11);
        $asm->jmp('rt_gen_send_resume');
        $asm->label('rt_gen_send_suspended');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        // Publish the new owner first, then release the detached old owner
        // through the exception guard. A throwing finalizer cannot leave
        // OFF_SENT pointing at an already-released value.
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RAX, X64::R10, self::OFF_SENT);
        $asm->movToBp(-40, X64::RAX);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movMem32FromR(X64::R10, self::OFF_SENT, X64::RAX);
        $asm->lea(X64::RCX, X64::RBP, -40);
        $asm->lea(X64::RDX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je('rt_gen_send_suspended_old_released');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_send_suspended_old_released');
        $asm->movRFromBp(X64::R10, -8);   // restore generator after guarded release
        $asm->movRR(X64::RCX, X64::R10);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::R11);
        $asm->movImm(X64::R11, 1);
        $asm->movMem32FromR(X64::RCX, self::OFF_ADV, X64::R11);
        $asm->label('rt_gen_send_resume');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_resume');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_gen_send_null');
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_CUR);
        // Borrowed result; the generator keeps its current-value slot.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_deref_cur');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gen_send_done');
        $asm->label('rt_gen_send_null');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label('rt_gen_send_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** rt_gen_throw(RCX = gen, RDX = exception) -> current value or null. */
    private static function emitThrowInto(X64 $asm): void
    {
        $asm->label('rt_gen_throw');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movToBp(-48, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 2);
        $asm->je('rt_gen_throw_propagate');
        $asm->cmpImm(X64::RAX, 3);
        $asm->je('rt_gen_throw_propagate');
        $asm->cmpImm(X64::RAX, 4);
        $asm->je('rt_gen_throw_propagate');

        // OFF_SENT is an owning slot. Retain the incoming exception before
        // releasing the previous sent value, then install the new owner.
        // Keep the state and shared value in frame locals across runtime calls.
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-32, X64::RAX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RAX, X64::R10, self::OFF_SENT);
        $asm->movToBp(-40, X64::RAX);
        $asm->movRFromBp(X64::RAX, -32);
        $asm->movMem32FromR(X64::R10, self::OFF_SENT, X64::RAX);
        // The incoming exception is now owned by OFF_SENT. Release the
        // detached previous value through the destructor exception guard.
        $asm->lea(X64::RCX, X64::RBP, -40);
        $asm->lea(X64::RDX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je('rt_gen_throw_old_released');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_throw_old_released');
        $asm->movRFromBp(X64::R10, -8);   // restore generator after guarded release
        // rt_release clobbers RCX; restore the generator before touching
        // its action/primed fields below.
        $asm->movRR(X64::RCX, X64::R10);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_gen_throw_suspended');
        // Fresh: primed throw is delivered at the first yield.
        // OFF_SENT already owns the retained exception installed above.
        $asm->zero(X64::R10);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::R10);
        $asm->movImm(X64::R10, 2);
        $asm->movMem32FromR(X64::RCX, self::OFF_PRIMED, X64::R10);
        $asm->jmp('rt_gen_throw_resume');
        $asm->label('rt_gen_throw_suspended');
        // Keep the retained OFF_SENT value; only update the resume action.
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::R10);
        $asm->movMem32FromR(X64::RCX, self::OFF_ADV, X64::R10);
        $asm->label('rt_gen_throw_resume');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_resume');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_gen_throw_null');
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_CUR);
        // Borrowed result; OFF_CUR retains ownership.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_deref_cur');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gen_throw_done');
        $asm->label('rt_gen_throw_propagate');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_throw_null');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label('rt_gen_throw_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** rt_gen_getreturn(RCX = gen) -> return value (error unless finished). */
    private static function emitGetReturn(X64 $asm): void
    {
        $asm->label('rt_gen_getreturn');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 2);
        $asm->jne('rt_gen_grt_err');
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_RET);
        // Borrowed result; the generator's OFF_RET keeps ownership.
        $asm->jmp('rt_gen_grt_done');
        $asm->label('rt_gen_grt_err');
        $asm->leaRip(X64::RCX, 's_gen_getreturn_err');
        $asm->movImm(X64::RDX, strlen("Cannot get return value of a generator that hasn't returned"));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_error');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gen_grt_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }
}
