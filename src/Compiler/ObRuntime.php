<?php

namespace Aot\Compiler;

use Aot\Backend\X64;

/**
 * Output buffering runtime support.
 *
 * All program output funnels through rt_os_put.  The wrapper emitted here
 * checks __aot_ob_top: when a buffer is active the bytes are appended to a
 * chunked list owned by the current buffer frame; when no buffer is active
 * (or a flush has temporarily popped to the outer frame) it tail-jumps to
 * rt_os_put_raw which performs the real OS write.
 *
 * Buffer frame (32 bytes):
 *   +0  previous frame pointer (0 for the outermost)
 *   +8  head chunk pointer
 *   +16 tail chunk pointer
 *   +24 total byte length
 * Chunk (16-byte header + data):
 *   +0  next chunk pointer
 *   +8  chunk data length
 *   +16 data bytes
 */
final class ObRuntime
{
    public static function emit(X64 $asm, DataSection $data, string $target): void
    {
        if (!$data->has('__aot_ob_top')) {
            $data->add(str_repeat("\0", 8), '__aot_ob_top');
            $data->add(str_repeat("\0", 8), '__aot_ob_level');
        }
        $data->addCString('', 'ob_empty_s');

        self::emitOsPutWrapper($asm);
        self::emitAppend($asm);
        self::emitBuild($asm);
        self::emitStart($asm);
        self::emitLevel($asm);
        self::emitLen($asm);
        self::emitPeek($asm);
        self::emitTake($asm, false, 'rt_ob_take');
        self::emitTake($asm, true, 'rt_ob_take_emit');
        self::emitFlush($asm);
        self::emitClear($asm);
        self::emitDiscard($asm);
        self::emitFlushAll($asm);
    }

    private static function emitOsPutWrapper(X64 $asm): void
    {
        $asm->label('rt_os_put');
        $asm->leaRip(X64::R10, '__aot_ob_top');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_os_put_raw');
        $asm->jmp('rt_ob_append');
    }

    // rt_ob_append(RCX=src, RDX=len): append bytes to the current buffer.
    private static function emitAppend(X64 $asm): void
    {
        $asm->label('rt_ob_append');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);          // src
        $asm->movToBp(-16, X64::RDX);         // len
        $asm->leaRip(X64::R10, '__aot_ob_top');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->movToBp(-24, X64::R10);         // top frame
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_ob_append_done');

        $asm->movRFromBp(X64::RCX, -16);
        $asm->addImm(X64::RCX, 16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-32, X64::RAX);         // chunk
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_ob_append_done');

        // chunk->next = 0; chunk->len = len
        $asm->zero(X64::R11);
        $asm->movMem0FromR(X64::RAX, X64::R11);
        $asm->movRFromBp(X64::R10, -32);
        $asm->lea(X64::R9, X64::R10, 8);
        $asm->movRFromBp(X64::R11, -16);
        $asm->movMem0FromR(X64::R9, X64::R11);

        // memcpy(chunk + 16, src, len)
        $asm->movRFromBp(X64::R10, -32);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->movRFromBp(X64::RDX, -8);
        $asm->movRFromBp(X64::R8, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_memcpy');
        $asm->addImm(X64::RSP, 32);

        // Link chunk into the current frame's chunk list.
        $asm->movRFromBp(X64::R10, -24);      // frame
        $asm->lea(X64::R9, X64::R10, 8);      // &head
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_ob_append_has_head');
        $asm->movRFromBp(X64::R11, -32);
        $asm->movMem0FromR(X64::R9, X64::R11); // head = chunk
        $asm->jmp('rt_ob_append_set_tail');
        $asm->label('rt_ob_append_has_head');
        $asm->lea(X64::R9, X64::R10, 16);     // &tail
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->movRFromBp(X64::R8, -32);
        $asm->movMem0FromR(X64::R11, X64::R8); // tail->next = chunk
        $asm->label('rt_ob_append_set_tail');
        $asm->movRFromBp(X64::R10, -24);
        $asm->lea(X64::R9, X64::R10, 16);
        $asm->movRFromBp(X64::R11, -32);
        $asm->movMem0FromR(X64::R9, X64::R11); // tail = chunk
        $asm->lea(X64::R9, X64::R10, 24);
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->movRFromBp(X64::R8, -16);
        $asm->addRR(X64::R11, X64::R8);
        $asm->movMem0FromR(X64::R9, X64::R11); // len += n

        $asm->label('rt_ob_append_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // rt_ob_build(RCX=frame) -> tagged string (empty string for frame 0 / len 0)
    private static function emitBuild(X64 $asm): void
    {
        $asm->label('rt_ob_build');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);          // frame
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_ob_build_empty');
        $asm->lea(X64::R9, X64::RCX, 24);
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->movToBp(-16, X64::R10);         // len
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_ob_build_empty');

        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);         // tmp
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::R9, X64::R10, 8);
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->movToBp(-32, X64::R11);         // cur chunk
        $asm->zero(X64::R10);
        $asm->movToBp(-40, X64::R10);         // offset

        $asm->label('rt_ob_build_loop');
        $asm->movRFromBp(X64::R11, -32);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_ob_build_copy');
        $asm->lea(X64::R9, X64::R11, 8);
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->movToBp(-48, X64::R10);         // chunk len
        $asm->movRFromBp(X64::RCX, -24);
        $asm->movRFromBp(X64::R11, -40);
        $asm->addRR(X64::RCX, X64::R11);      // dst = tmp + offset
        $asm->movRFromBp(X64::R11, -32);
        $asm->lea(X64::RDX, X64::R11, 16);    // src = chunk + 16
        $asm->movRFromBp(X64::R8, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_memcpy');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -48);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movToBp(-40, X64::R10);
        $asm->movRFromBp(X64::R11, -32);
        $asm->movRFromMem0(X64::R11, X64::R11);
        $asm->movToBp(-32, X64::R11);
        $asm->jmp('rt_ob_build_loop');

        $asm->label('rt_ob_build_copy');
        $asm->movRFromBp(X64::RCX, -24);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_ob_build_done');

        $asm->label('rt_ob_build_empty');
        $asm->leaRip(X64::RCX, 'ob_empty_s');
        $asm->zero(X64::RDX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);

        $asm->label('rt_ob_build_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // rt_ob_start() -> tagged new nesting level (also available as a raw int
    // through rt_ob_level_get).
    private static function emitStart(X64 $asm): void
    {
        $asm->label('rt_ob_start');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->leaRip(X64::R10, '__aot_ob_top');
        $asm->movRFromMem0(X64::R9, X64::R10);
        $asm->movToBp(-8, X64::R9);           // old top
        $asm->movImm(X64::RCX, 32);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem0FromR(X64::RAX, X64::R10); // prev
        $asm->zero(X64::R11);
        $asm->lea(X64::R9, X64::RAX, 8);
        $asm->movMem0FromR(X64::R9, X64::R11);  // head
        $asm->lea(X64::R9, X64::RAX, 16);
        $asm->movMem0FromR(X64::R9, X64::R11);  // tail
        $asm->lea(X64::R9, X64::RAX, 24);
        $asm->movMem0FromR(X64::R9, X64::R11);  // len
        $asm->leaRip(X64::R10, '__aot_ob_top');
        $asm->movMem0FromR(X64::R10, X64::RAX);
        $asm->leaRip(X64::R10, '__aot_ob_level');
        $asm->movRFromMem0(X64::R9, X64::R10);
        $asm->addImm(X64::R9, 1);
        $asm->movMem0FromR(X64::R10, X64::R9);
        $asm->movRR(X64::RAX, X64::R9);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitLevel(X64 $asm): void
    {
        $asm->label('rt_ob_level_get');
        $asm->leaRip(X64::R10, '__aot_ob_level');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
    }

    private static function emitLen(X64 $asm): void
    {
        $asm->label('rt_ob_len_get');
        $asm->leaRip(X64::R10, '__aot_ob_top');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_ob_len_zero');
        $asm->lea(X64::R9, X64::R10, 24);
        $asm->movRFromMem0(X64::RAX, X64::R9);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_ob_len_zero');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();
    }

    private static function emitPeek(X64 $asm): void
    {
        $asm->label('rt_ob_peek');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->leaRip(X64::R10, '__aot_ob_top');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->call('rt_ob_build');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitTake(X64 $asm, bool $emit, string $label): void
    {
        $asm->label($label);
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->leaRip(X64::R10, '__aot_ob_top');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je($label . '_fail');
        $asm->movToBp(-8, X64::R10);          // frame
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_ob_build');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);         // string

        // Pop the current buffer level.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->leaRip(X64::R9, '__aot_ob_top');
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->leaRip(X64::R9, '__aot_ob_level');
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->subImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R9, X64::R11);

        $asm->movRFromBp(X64::RAX, -16);
        if ($emit) {
            $asm->movRFromMem32(X64::R10, X64::RAX, 8);
            $asm->testRR(X64::R10, X64::R10);
            $asm->je($label . '_done');
            $asm->lea(X64::RCX, X64::RAX, 16);
            $asm->movRR(X64::RDX, X64::R10);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_os_put');
            $asm->addImm(X64::RSP, 32);
            $asm->movRFromBp(X64::RAX, -16);
        }
        $asm->jmp($label . '_done');
        $asm->label($label . '_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label($label . '_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitFlush(X64 $asm): void
    {
        $asm->label('rt_ob_flush');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->leaRip(X64::R10, '__aot_ob_top');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_ob_flush_fail');
        $asm->movToBp(-8, X64::R10);          // frame
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_ob_build');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);         // string

        // Clear the current frame (it stays on the stack level).
        $asm->movRFromBp(X64::R10, -8);
        $asm->zero(X64::R11);
        $asm->lea(X64::R9, X64::R10, 8);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->lea(X64::R9, X64::R10, 16);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->lea(X64::R9, X64::R10, 24);
        $asm->movMem0FromR(X64::R9, X64::R11);

        // Temporarily expose the outer frame so rt_os_put writes there.
        $asm->movRFromMem0(X64::R11, X64::R10); // prev
        $asm->leaRip(X64::R9, '__aot_ob_top');
        $asm->movMem0FromR(X64::R9, X64::R11);

        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRFromMem32(X64::R10, X64::RAX, 8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_ob_flush_restore');
        $asm->lea(X64::RCX, X64::RAX, 16);
        $asm->movRR(X64::RDX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_put');
        $asm->addImm(X64::RSP, 32);

        $asm->label('rt_ob_flush_restore');
        $asm->movRFromBp(X64::R10, -8);
        $asm->leaRip(X64::R9, '__aot_ob_top');
        $asm->movMem0FromR(X64::R9, X64::R10);
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_ob_flush_done');
        $asm->label('rt_ob_flush_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_ob_flush_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitClear(X64 $asm): void
    {
        $asm->label('rt_ob_clear');
        $asm->leaRip(X64::R10, '__aot_ob_top');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_ob_clear_fail');
        $asm->zero(X64::R11);
        $asm->lea(X64::R9, X64::R10, 8);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->lea(X64::R9, X64::R10, 16);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->lea(X64::R9, X64::R10, 24);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();
        $asm->label('rt_ob_clear_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();
    }

    // rt_ob_flush_all(): pop and emit every remaining buffer (script end / exit).
    private static function emitFlushAll(X64 $asm): void
    {
        $asm->label('rt_ob_flush_all');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->label('rt_ob_flush_all_loop');
        $asm->leaRip(X64::R10, '__aot_ob_top');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_ob_flush_all_done');
        $asm->call('rt_ob_take_emit');
        $asm->jmp('rt_ob_flush_all_loop');
        $asm->label('rt_ob_flush_all_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitDiscard(X64 $asm): void
    {
        $asm->label('rt_ob_discard');
        $asm->leaRip(X64::R10, '__aot_ob_top');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_ob_discard_fail');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->leaRip(X64::R9, '__aot_ob_top');
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->leaRip(X64::R9, '__aot_ob_level');
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->subImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();
        $asm->label('rt_ob_discard_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();
    }
}
