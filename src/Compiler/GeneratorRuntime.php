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

    const GEN_PROPS = 23;
    const STACK_SIZE = 262144;

    public static function emit(X64 $asm, DataSection $data): void
    {
        $data->addCString('Cannot rewind a generator that was already run', 's_gen_rewind_err');
        $data->addCString("Cannot get return value of a generator that hasn't returned", 's_gen_getreturn_err');
        $data->addCString('Generator passed to yield from was aborted without proper return and is unable to continue', 's_gen_yf_aborted');
        $data->addCString('Impossible to yield from the Generator being currently run', 's_gen_yf_running');
        $data->addCString('Cannot resume a generator that is already running', 's_gen_reentrant_err');

        self::emitSwitch($asm);
        self::emitError($asm);
        self::emitInitCtx($asm);
        self::emitCaptureFixed($asm);
        self::emitCaptureVariadic($asm);
        self::emitReleaseArgs($asm);
        self::emitResume($asm);
        self::emitStart($asm);
        self::emitYield($asm);
        self::emitYieldFrom($asm);
        self::emitRewind($asm);
        self::emitValid($asm);
        self::emitCurrent($asm);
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
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->zero(X64::R10);
        $asm->movToBp(-16, X64::R10);
        $asm->label('rt_gen_rel_regs');
        $asm->movRFromBp(X64::R10, -16);
        $asm->cmpImm(X64::R10, 4);
        $asm->jge('rt_gen_rel_stack_init');
        $asm->movRR(X64::R11, X64::R10);
        $asm->shlImm(X64::R11, 3);
        $asm->addImm(X64::R11, self::OFF_ARG0);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->movRFromMem0(X64::RCX, X64::R11);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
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
        $asm->addRR(X64::RCX, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::RCX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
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
        $asm->zero(X64::R11);
        foreach ([Value::HANDLER_SAVED_R12_OFFSET, Value::HANDLER_SAVED_R14_OFFSET, Value::HANDLER_SAVED_R15_OFFSET, Value::HANDLER_SAVED_RBX_OFFSET, Value::HANDLER_SAVED_RSI_OFFSET, Value::HANDLER_SAVED_RDI_OFFSET] as $off) {
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
        }
        $asm->movMem32FromR(X64::R10, Value::HANDLER_CLOSE_OFFSET, X64::R11); // close continuation disabled on barrier
        $asm->movRFromBp(X64::R11, -8);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_R13_OFFSET, X64::R11);  // saved r13 = gen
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
        // Generator yielded or finished: restore caller handler head.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R11, X64::R10, self::OFF_CHEAD);
        $asm->leaRip(X64::RDX, '__aot_handler_head');
        $asm->movMem0FromR(X64::RDX, X64::R11);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // Barrier target: exception escaped the generator. R13 = gen.
        $asm->label('rt_gen_exc_exit');
        // Keep exceptional termination distinct from normal return: getReturn()
        // is valid only for a generator that actually returned.
        $asm->movImm(X64::RAX, 3);
        $asm->movMem32FromR(X64::R13, self::OFF_STATE, X64::RAX);
        $asm->movImm(X64::RAX, 1);
        $asm->movMem32FromR(X64::R13, self::OFF_ADV, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movMem32FromR(X64::R13, self::OFF_BUSY, X64::RAX);
        $asm->movMem32FromR(X64::R13, self::OFF_HEAD, X64::RAX);

        // Exceptional termination also invalidates the last yielded pair.
        $asm->movRFromMem32(X64::RCX, X64::R13, self::OFF_CUR);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem32FromR(X64::R13, self::OFF_CUR, X64::RAX);
        $asm->movRFromMem32(X64::RCX, X64::R13, self::OFF_KEY);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem32FromR(X64::R13, self::OFF_KEY, X64::RAX);

        // Exceptional termination must release the pending send/throw owner
        // just like normal completion does in rt_gen_start.
        $asm->movRFromMem32(X64::RCX, X64::R13, self::OFF_SENT);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem32FromR(X64::R13, self::OFF_SENT, X64::RAX);

        // Drop captured argument owners on exceptional termination as well.
        $asm->movRR(X64::RCX, X64::R13);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_release_args');
        $asm->addImm(X64::RSP, 32);

        $asm->movRFromMem32(X64::R11, X64::R13, self::OFF_CHEAD);
        $asm->leaRip(X64::RDX, '__aot_handler_head');
        $asm->movMem0FromR(X64::RDX, X64::R11);
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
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
        $asm->movRFromMem32(X64::RCX, X64::R13, self::OFF_CUR);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem32FromR(X64::R13, self::OFF_CUR, X64::RAX);
        $asm->movRFromMem32(X64::RCX, X64::R13, self::OFF_KEY);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem32FromR(X64::R13, self::OFF_KEY, X64::RAX);

        // A completed generator cannot consume another send()/throw() value.
        // Drop the owning sent slot as part of terminal cleanup so retained
        // strings/arrays/exceptions do not outlive the generator's execution.
        $asm->movRFromMem32(X64::RCX, X64::R13, self::OFF_SENT);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem32FromR(X64::R13, self::OFF_SENT, X64::RAX);

        $asm->movImm(X64::R10, 2);
        $asm->movMem32FromR(X64::R13, self::OFF_STATE, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::R13, self::OFF_ADV, X64::R10);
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
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-24, X64::R8);
        $asm->movToBp(-32, X64::R9);     // 0 normal / 1 raw / 2 delegate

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

        // Replace the generator-owned key/current slots without leaking the
        // previous yielded values' reference-count owners. Keep the incoming
        // values in frame locals across rt_release/rt_share calls.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RCX, X64::R10, self::OFF_KEY);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -40);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR(X64::R10, self::OFF_KEY, X64::RAX);

        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RCX, X64::R10, self::OFF_CUR);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR(X64::R10, self::OFF_CUR, X64::RAX);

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
        $asm->zero(X64::R10);
        $asm->movMem32FromR(X64::RCX, self::OFF_ACTION, X64::R10);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_SENT);
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpImm(X64::R11, 2);
        $asm->jne('rt_gen_y_res_throw');
        $asm->movImm(X64::RDX, 1);
        $asm->jmp('rt_gen_y_epilogue');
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
        $asm->subImm(X64::RSP, 80);
        $asm->movToBp(-8, X64::RCX);       // outer
        $asm->movToBp(-16, X64::RDX);      // inner
        $asm->movToBp(-24, X64::R8);       // Error classId

        // Reject active or exceptionally terminated generators. A normally completed
        // generator is handled by the loop's done path and contributes getReturn().
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->je('rt_gen_yf_err_running');
        $asm->movRFromMem32(X64::RAX, X64::RDX, self::OFF_BUSY);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_gen_yf_err_running');
        $asm->movRFromMem32(X64::RAX, X64::RDX, self::OFF_STATE);
        // A normally completed inner generator is a valid empty delegation:
        // the loop's done path returns its preserved getReturn() value.
        // Only exceptional termination is aborted and cannot be delegated.
        $asm->cmpImm(X64::RAX, 3);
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
        $asm->movImm(X64::RCX, Value::encodeInt(2));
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
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_gen_yf_start_inner');

        // Inner is suspended: delegate its current pair to the outer caller.
        $asm->movRFromMem32(X64::RDX, X64::R10, self::OFF_CUR);
        $asm->movRFromMem32(X64::R8, X64::R10, self::OFF_KEY);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_yield_delegate');
        $asm->addImm(X64::RSP, 32);
        // RAX = sent value / exception, RDX = 0 send / 1 throw.
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->jne('rt_gen_yf_fwd_throw');
        // The outer OFF_SENT retains this value; acquire an independent
        // owner for the inner generator before forwarding it.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-48, X64::RAX);
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromMem32(X64::RCX, X64::R10, self::OFF_SENT);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movMem32FromR(X64::R10, self::OFF_SENT, X64::RAX);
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
        $asm->movRFromMem32(X64::RCX, X64::R10, self::OFF_SENT);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movMem32FromR(X64::R10, self::OFF_SENT, X64::RAX);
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
        $asm->movRFromMem32(X64::RAX, X64::R10, self::OFF_RET);
        // The delegated generator keeps ownership of its return slot. The
        // yield-from expression returns an independent value to its caller.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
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
        // The generator retains its own current-value slot. Return a separate
        // owned value so callers may safely mutate an array/string result.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gen_cur_done');
        $asm->label('rt_gen_cur_null');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label('rt_gen_cur_done');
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
        // The key slot remains owned by the generator after this return.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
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
        $asm->subImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 2);
        $asm->je('rt_gen_next_null');
        $asm->cmpImm(X64::RAX, 3);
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
        // next() discards the previous send()/throw() result. Release the
        // generator-owned sent slot before clearing it for a normal resume.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RCX, X64::R10, self::OFF_SENT);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem32FromR(X64::RCX, self::OFF_SENT, X64::RAX);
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
        $asm->subImm(X64::RSP, 48);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 2);
        $asm->je('rt_gen_send_null');
        $asm->cmpImm(X64::RAX, 3);
        $asm->je('rt_gen_send_null');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_gen_send_suspended');
        // Fresh: primed send wakes the first yield with the sent value.
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        // OFF_SENT owns the sent value. Release the previous owner before
        // installing the newly shared value, preserving it across the call.
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RCX, X64::R10, self::OFF_SENT);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movMem32FromR(X64::R10, self::OFF_SENT, X64::RAX);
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
        // OFF_SENT owns the sent value. Release the previous owner before
        // installing the newly shared value, preserving it across the call.
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RCX, X64::R10, self::OFF_SENT);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movMem32FromR(X64::R10, self::OFF_SENT, X64::RAX);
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
        // send() returns the current value while the generator keeps its slot.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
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
        $asm->subImm(X64::RSP, 48);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, self::OFF_STATE);
        $asm->cmpImm(X64::RAX, 2);
        $asm->je('rt_gen_throw_propagate');
        $asm->cmpImm(X64::RAX, 3);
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
        $asm->movRFromMem32(X64::RCX, X64::R10, self::OFF_SENT);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::RAX, -32);
        $asm->movMem32FromR(X64::R10, self::OFF_SENT, X64::RAX);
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
        // throw() also returns a value still retained in OFF_CUR.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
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
        // getReturn() must not transfer the generator's retained return slot.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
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
