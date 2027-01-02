<?php

namespace Aot\Compiler;

use Aot\Backend\X64;

/**
 * Floating point runtime helpers emitted as x86-64 machine code.
 *
 * Floats are immutable boxed heap objects (TYPE_FLOAT):
 *   [type=7][refs:u32][flags:u32][bits:u64]
 * Static literal objects live in the data section with a saturated refcount.
 * Arithmetic helpers follow the Win64 convention used throughout Runtime.
 */
final class FloatRuntime
{
    public static function emit(X64 $asm, DataSection $data): void
    {
        self::emitBoxFloat($asm);
        self::emitStrToDouble($asm);
        self::emitToDouble($asm);
        self::emitNumericBinary($asm, 'rt_add_num', 'add');
        self::emitNumericBinary($asm, 'rt_sub_num', 'sub');
        self::emitNumericBinary($asm, 'rt_mul_num', 'mul');
        self::emitNumericBinary($asm, 'rt_div_num', 'div');
        self::emitMod($asm);
        self::emitNeg($asm);
        self::emitUnaryPlus($asm);
        self::emitToInt($asm);
        self::emitFloatToInt($asm);
        self::emitPow($asm);
        self::emitFloatFormat($asm, $data);
        self::emitSqrt($asm);
    }

    /** rt_sqrt(RCX tagged) -> tagged float (NAN for negatives, like PHP). */
    private static function emitSqrt(X64 $asm): void
    {
        $asm->label('rt_sqrt');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->sqrtsd(X64::XMM0, X64::XMM0);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_float');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** Append an immutable static string object to the data section. */
    private static function staticString(DataSection $data, string $value, string $label): string
    {
        $pad = (16 - ($data->size() & 15)) & 15;
        if ($pad !== 0) $data->add(str_repeat("\0", $pad));
        $blob = pack('P', Value::TYPE_STRING) . pack('P', strlen($value))
              . $value . "\0" . pack('P', 0x20000000);
        return $data->add($blob, $label);
    }

    /** rt_box_float(XMM0 double) -> RAX tagged float with refs=1. */
    private static function emitBoxFloat(X64 $asm): void
    {
        $asm->label('rt_box_float');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-8, X64::R10);
        $asm->movImm(X64::RCX, Value::FLOAT_OBJECT_SIZE);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);
        $asm->movImm(X64::R10, Value::TYPE_FLOAT);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RAX, Value::FLOAT_REFS_OFFSET, X64::R10);
        $asm->zero(X64::R10);
        $asm->movMem32FromR32(X64::RAX, Value::FLOAT_FLAGS_OFFSET, X64::R10);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR(X64::RAX, Value::FLOAT_BITS_OFFSET, X64::R10);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_str_to_double(RCX = tagged string object)
     *   -> XMM0 double value, RAX kind (0 int-like, 1 float-like), RDX valid.
     * Parses optional surrounding whitespace, sign, decimal digits, a
     * fraction and an exponent. Invalid input yields 0 with RDX=0.
     */
    private static function emitStrToDouble(X64 $asm): void
    {
        $asm->label('rt_str_to_double');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);

        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_s2d_bad');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_s2d_bad');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_s2d_bad');

        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->lea(X64::R8, X64::RCX, 16);
        $asm->movRR(X64::R9, X64::R8);
        $asm->addRR(X64::R9, X64::R10);
        $asm->movToBp(-8, X64::R8);          // current pointer
        $asm->movToBp(-16, X64::R9);         // end pointer

        // Leading whitespace.
        $asm->label('rt_s2d_ws1');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R9, -16);
        $asm->cmpRR(X64::R10, X64::R9);
        $asm->jae('rt_s2d_sign');
        $asm->movzxByteFromMem(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, 32);
        $asm->je('rt_s2d_ws1n');
        $asm->cmpImm(X64::R11, 9);
        $asm->jb('rt_s2d_sign');
        $asm->cmpImm(X64::R11, 13);
        $asm->ja('rt_s2d_sign');
        $asm->label('rt_s2d_ws1n');
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-8, X64::R10);
        $asm->jmp('rt_s2d_ws1');

        // Optional sign.
        $asm->label('rt_s2d_sign');
        $asm->zero(X64::RAX);
        $asm->movToBp(-24, X64::RAX);        // negative flag
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R9, -16);
        $asm->cmpRR(X64::R10, X64::R9);
        $asm->jae('rt_s2d_init');
        $asm->movzxByteFromMem(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, 45);
        $asm->jne('rt_s2d_plus');
        $asm->movImm(X64::RAX, 1);
        $asm->movToBp(-24, X64::RAX);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-8, X64::R10);
        $asm->jmp('rt_s2d_init');
        $asm->label('rt_s2d_plus');
        $asm->cmpImm(X64::R11, 43);
        $asm->jne('rt_s2d_init');
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-8, X64::R10);

        $asm->label('rt_s2d_init');
        $asm->xorpd(X64::XMM1, X64::XMM1);
        $asm->movImm(X64::RAX, 10);
        $asm->cvtsi2sd(X64::XMM3, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movToBp(-32, X64::RAX);        // has digit
        $asm->movToBp(-40, X64::RAX);        // kind
        $asm->movToBp(-48, X64::RAX);        // exp10

        // Integer digits.
        $asm->label('rt_s2d_int_loop');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R9, -16);
        $asm->cmpRR(X64::R10, X64::R9);
        $asm->jae('rt_s2d_after_int');
        $asm->movzxByteFromMem(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, 48);
        $asm->jb('rt_s2d_dot_check');
        $asm->cmpImm(X64::R11, 57);
        $asm->ja('rt_s2d_dot_check');
        $asm->subImm(X64::R11, 48);
        $asm->cvtsi2sd(X64::XMM2, X64::R11);
        $asm->mulsd(X64::XMM1, X64::XMM3);
        $asm->addsd(X64::XMM1, X64::XMM2);
        $asm->movImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-8, X64::R10);
        $asm->jmp('rt_s2d_int_loop');

        $asm->label('rt_s2d_dot_check');
        $asm->cmpImm(X64::R11, 46);
        $asm->jne('rt_s2d_exp_check');
        $asm->movImm(X64::RAX, 1);
        $asm->movToBp(-40, X64::RAX);        // float-like
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-8, X64::R10);
        $asm->label('rt_s2d_frac_loop');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R9, -16);
        $asm->cmpRR(X64::R10, X64::R9);
        $asm->jae('rt_s2d_after_int');
        $asm->movzxByteFromMem(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, 48);
        $asm->jb('rt_s2d_exp_check');
        $asm->cmpImm(X64::R11, 57);
        $asm->ja('rt_s2d_exp_check');
        $asm->subImm(X64::R11, 48);
        $asm->cvtsi2sd(X64::XMM2, X64::R11);
        $asm->mulsd(X64::XMM1, X64::XMM3);
        $asm->addsd(X64::XMM1, X64::XMM2);
        $asm->movImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->subImm(X64::RAX, 1);
        $asm->movToBp(-48, X64::RAX);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-8, X64::R10);
        $asm->jmp('rt_s2d_frac_loop');

        $asm->label('rt_s2d_after_int');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_s2d_bad');

        $asm->label('rt_s2d_exp_check');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_s2d_bad');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R9, -16);
        $asm->cmpRR(X64::R10, X64::R9);
        $asm->jae('rt_s2d_trailing');
        $asm->movzxByteFromMem(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, 101);
        $asm->je('rt_s2d_exp_parse');
        $asm->cmpImm(X64::R11, 69);
        $asm->jne('rt_s2d_trailing');

        $asm->label('rt_s2d_exp_parse');
        $asm->movImm(X64::RAX, 1);
        $asm->movToBp(-40, X64::RAX);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-8, X64::R10);
        $asm->cmpRR(X64::R10, X64::R9);
        $asm->jae('rt_s2d_partial');
        $asm->zero(X64::R8);                 // exp negative
        $asm->movzxByteFromMem(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, 43);
        $asm->jne('rt_s2d_exp_minus');
        $asm->addImm(X64::R10, 1);
        $asm->jmp('rt_s2d_exp_digits');
        $asm->label('rt_s2d_exp_minus');
        $asm->cmpImm(X64::R11, 45);
        $asm->jne('rt_s2d_exp_digits');
        $asm->movImm(X64::R8, 1);
        $asm->addImm(X64::R10, 1);
        $asm->label('rt_s2d_exp_digits');
        $asm->movToBp(-8, X64::R10);
        $asm->movToBp(-64, X64::R8);         // exp sign
        $asm->zero(X64::RAX);
        $asm->movToBp(-56, X64::RAX);        // exp acc
        $asm->movToBp(-72, X64::RAX);        // exp any digit
        $asm->label('rt_s2d_exp_loop');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R9, -16);
        $asm->cmpRR(X64::R10, X64::R9);
        $asm->jae('rt_s2d_exp_done');
        $asm->movzxByteFromMem(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, 48);
        $asm->jb('rt_s2d_exp_done');
        $asm->cmpImm(X64::R11, 57);
        $asm->ja('rt_s2d_exp_done');
        $asm->subImm(X64::R11, 48);
        $asm->movRFromBp(X64::RAX, -56);
        $asm->movImm(X64::R8, 10);
        $asm->imulRR(X64::RAX, X64::R8);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movImm(X64::R8, 999);
        $asm->cmpRR(X64::RAX, X64::R8);
        $asm->jle('rt_s2d_exp_store');
        $asm->movRR(X64::RAX, X64::R8);
        $asm->label('rt_s2d_exp_store');
        $asm->movToBp(-56, X64::RAX);
        $asm->movImm(X64::RAX, 1);
        $asm->movToBp(-72, X64::RAX);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-8, X64::R10);
        $asm->jmp('rt_s2d_exp_loop');

        $asm->label('rt_s2d_exp_done');
        $asm->movRFromBp(X64::RAX, -72);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_s2d_partial');
        $asm->movRFromBp(X64::RAX, -56);
        $asm->movRFromBp(X64::R8, -64);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_s2d_exp_add');
        $asm->neg(X64::RAX);
        $asm->label('rt_s2d_exp_add');
        $asm->movRFromBp(X64::R8, -48);
        $asm->addRR(X64::R8, X64::RAX);
        $asm->movToBp(-48, X64::R8);

        // Trailing whitespace must consume the rest of the string.
        $asm->label('rt_s2d_trailing');
        $asm->label('rt_s2d_ws2');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R9, -16);
        $asm->cmpRR(X64::R10, X64::R9);
        $asm->jae('rt_s2d_valid');
        $asm->movzxByteFromMem(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, 32);
        $asm->je('rt_s2d_ws2n');
        $asm->cmpImm(X64::R11, 9);
        $asm->jb('rt_s2d_partial');
        $asm->cmpImm(X64::R11, 13);
        $asm->ja('rt_s2d_partial');
        $asm->label('rt_s2d_ws2n');
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-8, X64::R10);
        $asm->jmp('rt_s2d_ws2');

        // Trailing garbage: the numeric prefix is still used by PHP's cast
        // semantics, but the string is not a well-formed numeric string.
        $asm->label('rt_s2d_partial');
        $asm->zero(X64::RAX);
        $asm->movToBp(-80, X64::RAX);
        $asm->jmp('rt_s2d_scale_start');

        $asm->label('rt_s2d_valid');
        $asm->movImm(X64::RAX, 1);
        $asm->movToBp(-80, X64::RAX);
        $asm->label('rt_s2d_scale_start');
        // Apply the decimal exponent.
        $asm->label('rt_s2d_scale_pos');
        $asm->movRFromBp(X64::RCX, -48);
        $asm->cmpImm(X64::RCX, 0);
        $asm->jle('rt_s2d_scale_neg');
        $asm->mulsd(X64::XMM1, X64::XMM3);
        $asm->subImm(X64::RCX, 1);
        $asm->movToBp(-48, X64::RCX);
        $asm->jmp('rt_s2d_scale_pos');
        $asm->label('rt_s2d_scale_neg');
        $asm->movRFromBp(X64::RCX, -48);
        $asm->cmpImm(X64::RCX, 0);
        $asm->jge('rt_s2d_finish');
        $asm->divsd(X64::XMM1, X64::XMM3);
        $asm->addImm(X64::RCX, 1);
        $asm->movToBp(-48, X64::RCX);
        $asm->jmp('rt_s2d_scale_neg');

        $asm->label('rt_s2d_finish');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_s2d_no_sign');
        // Flip the sign bit directly so -0.0 stays negative.
        $asm->movqRFromXmm(X64::R10, X64::XMM1);
        $asm->movImm(X64::RAX, 0x80000000);
        $asm->shlImm(X64::RAX, 32);
        $asm->xorRR(X64::R10, X64::RAX);
        $asm->movqXmmFromR(X64::XMM1, X64::R10);
        $asm->label('rt_s2d_no_sign');
        $asm->movsdXmmXmm(X64::XMM0, X64::XMM1);
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRFromBp(X64::RDX, -80);
        $asm->jmp('rt_s2d_ret');

        $asm->label('rt_s2d_bad');
        $asm->xorpd(X64::XMM0, X64::XMM0);
        $asm->zero(X64::RAX);
        $asm->zero(X64::RDX);
        $asm->label('rt_s2d_ret');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_to_double(RCX = tagged value) -> XMM0 double, RAX kind (0/1).
     * Integers/bools/null/numeric strings behave per PHP conversion rules.
     */
    private static function emitToDouble(X64 $asm): void
    {
        $asm->label('rt_to_double');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);

        // Unwrap reference boxes.
        $asm->label('rt_td_unbox');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_td_unboxed');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_td_unboxed');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_td_unboxed');
        $asm->movRFromMem32(X64::RCX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->movToBp(-8, X64::RCX);
        $asm->jmp('rt_td_unbox');
        $asm->label('rt_td_unboxed');

        // Tagged integer?
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_td_int');
        $asm->cmpImm(X64::RCX, Value::TRUE_);
        $asm->je('rt_td_true');
        $asm->cmpImm(X64::RCX, Value::FALSE_);
        $asm->je('rt_td_zero');
        $asm->cmpImm(X64::RCX, Value::NULL_);
        $asm->je('rt_td_zero');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 0xF);
        $asm->jne('rt_td_zero');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_td_zero');
        $asm->movRFromMem0(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::TYPE_FLOAT);
        $asm->je('rt_td_float');
        $asm->cmpImm(X64::RAX, Value::TYPE_STRING);
        $asm->je('rt_td_string');
        $asm->cmpImm(X64::RAX, Value::TYPE_ARRAY);
        $asm->je('rt_td_array');
        $asm->cmpImm(X64::RAX, Value::TYPE_OBJECT);
        $asm->je('rt_td_one');
        $asm->cmpImm(X64::RAX, Value::TYPE_CLOSURE);
        $asm->je('rt_td_one');
        $asm->jmp('rt_td_zero');

        $asm->label('rt_td_array');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);   // array count
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_td_zero');
        $asm->label('rt_td_one');
        $asm->movImm(X64::RAX, 1);
        $asm->cvtsi2sd(X64::XMM0, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->jmp('rt_td_ret');

        $asm->label('rt_td_int');
        $asm->sarImm(X64::RCX, 1);
        $asm->cvtsi2sd(X64::XMM0, X64::RCX);
        $asm->zero(X64::RAX);
        $asm->jmp('rt_td_ret');
        $asm->label('rt_td_true');
        $asm->movImm(X64::RAX, 1);
        $asm->cvtsi2sd(X64::XMM0, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->jmp('rt_td_ret');
        $asm->label('rt_td_zero');
        $asm->xorpd(X64::XMM0, X64::XMM0);
        $asm->zero(X64::RAX);
        $asm->jmp('rt_td_ret');
        $asm->label('rt_td_float');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::FLOAT_BITS_OFFSET);
        $asm->movqXmmFromR(X64::XMM0, X64::R10);
        $asm->movImm(X64::RAX, 1);
        $asm->jmp('rt_td_ret');
        $asm->label('rt_td_string');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_str_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_td_ret');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * Emit a mixed numeric binary helper.
     * $op is one of add/sub/mul/div.
     */
    private static function emitNumericBinary(X64 $asm, string $label, string $op): void
    {
        $asm->label($label);
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        if ($op !== 'div') {
            // Fast path: both tagged integers.
            $asm->movRR(X64::R10, X64::RCX);
            $asm->andImm(X64::R10, 1);
            $asm->je($label . '_slow');
            $asm->movRR(X64::R10, X64::RDX);
            $asm->andImm(X64::R10, 1);
            $asm->je($label . '_slow');
            $asm->movToBp(-8, X64::RCX);        // preserve tagged operands
            $asm->movToBp(-16, X64::RDX);
            $asm->sarImm(X64::RCX, 1);
            $asm->sarImm(X64::RDX, 1);
            $asm->movRR(X64::RAX, X64::RCX);
            if ($op === 'add') $asm->addRR(X64::RAX, X64::RDX);
            elseif ($op === 'sub') $asm->subRR(X64::RAX, X64::RDX);
            else $asm->imulRR(X64::RAX, X64::RDX);
            // PHP promotes signed 64-bit overflow to float.
            $asm->jo($label . '_overflow');
            // Tagged ints use (n<<1)|1, so representable range is
            // [-2^62, 2^62-1]; (raw + 2^62) unsigned < 2^63 checks both ends.
            $asm->movRR(X64::R10, X64::RAX);
            $asm->movImm(X64::R11, 0x1000000000000000); $asm->shlImm(X64::R11, 2); // 2^62
            $asm->addRR(X64::R10, X64::R11);
            $asm->movImm(X64::R11, 0x1000000000000000); $asm->shlImm(X64::R11, 3); // 2^63
            $asm->cmpRR(X64::R10, X64::R11);
            $asm->jae($label . '_overflow');
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label($label . '_overflow');
            $asm->movRFromBp(X64::RCX, -8);
            $asm->movRFromBp(X64::RDX, -16);
            $asm->jmp($label . '_slow');
        }

        $asm->label($label . '_slow');
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);        // left kind
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-32, X64::R10);        // left double bits
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-40, X64::RAX);        // right kind
        $asm->movRFromBp(X64::R10, -32);
        $asm->movqXmmFromR(X64::XMM1, X64::R10);
        if ($op === 'add') $asm->addsd(X64::XMM1, X64::XMM0);
        elseif ($op === 'sub') $asm->subsd(X64::XMM1, X64::XMM0);
        elseif ($op === 'mul') $asm->mulsd(X64::XMM1, X64::XMM0);
        else $asm->divsd(X64::XMM1, X64::XMM0);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRFromBp(X64::R10, -40);
        $asm->orRR(X64::RAX, X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne($label . '_float');
        if ($op === 'div') {
            $asm->cvttsd2si(X64::RAX, X64::XMM1);
            $asm->cvtsi2sd(X64::XMM2, X64::RAX);
            $asm->ucomisd(X64::XMM2, X64::XMM1);
            $asm->jp($label . '_float');
            $asm->jne($label . '_float');
        }
        $asm->cvttsd2si(X64::RAX, X64::XMM1);
        $asm->movRR(X64::R10, X64::RAX);
        $asm->movImm(X64::R11, 0x1000000000000000); $asm->shlImm(X64::R11, 2); // 2^62
        $asm->addRR(X64::R10, X64::R11);
        $asm->movImm(X64::R11, 0x1000000000000000); $asm->shlImm(X64::R11, 3); // 2^63
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jae($label . '_float');
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp($label . '_done');
        $asm->label($label . '_float');
        $asm->movsdXmmXmm(X64::XMM0, X64::XMM1);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_float');
        $asm->addImm(X64::RSP, 32);
        $asm->label($label . '_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** rt_mod_num(RCX left, RDX right) -> tagged integer remainder. */
    private static function emitMod(X64 $asm): void
    {
        $asm->label('rt_mod_num');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        // Fast integer path.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_mod_slow');
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_mod_slow');
        $asm->sarImm(X64::RAX, 1);
        $asm->sarImm(X64::RDX, 1);
        $asm->movRR(X64::RCX, X64::RDX);          // divisor must survive cqo
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_mod_zero');
        $asm->cqo();
        $asm->idiv(X64::RCX);
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_mod_done');
        $asm->label('rt_mod_slow');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-24, X64::R10);
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->movqXmmFromR(X64::XMM1, X64::R10);
        $asm->cvttsd2si(X64::RAX, X64::XMM1);
        $asm->movToBp(-32, X64::RAX);
        $asm->cvttsd2si(X64::RCX, X64::XMM0);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_mod_zero');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->cqo();
        $asm->idiv(X64::RCX);
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_mod_done');
        $asm->label('rt_mod_zero');
        $asm->movImm(X64::RAX, 1);
        $asm->label('rt_mod_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** rt_neg_num(RCX tagged) -> tagged negation. */
    private static function emitNeg(X64 $asm): void
    {
        $asm->label('rt_neg_num');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_neg_go');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_neg_int');
        $asm->label('rt_neg_go');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_neg_float');
        $asm->cvttsd2si(X64::RAX, X64::XMM0);
        $asm->neg(X64::RAX);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_neg_float');
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movImm(X64::RAX, 0x80000000);
        $asm->shlImm(X64::RAX, 32);
        $asm->xorRR(X64::R10, X64::RAX);
        $asm->movqXmmFromR(X64::XMM0, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_float');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_neg_int');
        $asm->sarImm(X64::RAX, 1);
        $asm->neg(X64::RAX);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
    }

    /** rt_unary_plus(RCX tagged) -> numeric value (int when integer-like). */
    private static function emitUnaryPlus(X64 $asm): void
    {
        $asm->label('rt_unary_plus');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_uplus_done');              // already tagged int
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_uplus_float');
        $asm->cvttsd2si(X64::RAX, X64::XMM0);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_uplus_ret');
        $asm->label('rt_uplus_float');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_float');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_uplus_ret');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->label('rt_uplus_done');
        $asm->ret();
    }

    /** rt_float_to_int(RCX tagged float) -> tagged integer. */
    private static function emitFloatToInt(X64 $asm): void
    {
        $asm->label('rt_float_to_int');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::FLOAT_BITS_OFFSET);
        $asm->movqXmmFromR(X64::XMM0, X64::R10);
        // NaN/INF exponent => 0.
        $asm->movRR(X64::RAX, X64::R10);
        $asm->shrImm(X64::RAX, 52);
        $asm->andImm(X64::RAX, 0x7FF);
        $asm->cmpImm(X64::RAX, 0x7FF);
        $asm->je('rt_fti_zero');
        $asm->cvttsd2si(X64::RAX, X64::XMM0);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_fti_zero');
        $asm->movImm(X64::RAX, 1);               // tagged 0
        $asm->ret();
    }

    /** rt_to_int_value(RCX tagged) -> tagged integer cast. */
    private static function emitToInt(X64 $asm): void
    {
        $asm->label('rt_to_int_value');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_tiv_done');
        $asm->cmpImm(X64::RCX, Value::TRUE_);
        $asm->je('rt_tiv_true');
        $asm->cmpImm(X64::RCX, Value::FALSE_);
        $asm->je('rt_tiv_zero');
        $asm->cmpImm(X64::RCX, Value::NULL_);
        $asm->je('rt_tiv_zero');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 0xF);
        $asm->jne('rt_tiv_zero');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_tiv_zero');
        $asm->movRFromMem0(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::TYPE_FLOAT);
        $asm->je('rt_float_to_int');
        $asm->cmpImm(X64::RAX, Value::TYPE_STRING);
        $asm->je('rt_tiv_string');
        $asm->cmpImm(X64::RAX, Value::TYPE_ARRAY);
        $asm->je('rt_tiv_array');
        $asm->cmpImm(X64::RAX, Value::TYPE_OBJECT);
        $asm->je('rt_tiv_one');
        $asm->cmpImm(X64::RAX, Value::TYPE_CLOSURE);
        $asm->je('rt_tiv_one');
        $asm->cmpImm(X64::RAX, Value::TYPE_REF);
        $asm->jne('rt_tiv_zero');
        $asm->movRFromMem32(X64::RCX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->jmp('rt_to_int_value');
        $asm->label('rt_tiv_string');
        // PHP's string-to-int cast accepts a leading numeric prefix including
        // decimal fractions and exponents ("1e2" -> 100, "1.5abc" -> 1).
        // rt_str_to_int handles plain decimal integer strings; anything else
        // falls back to the leading-numeric double parser.
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movToBp(-8, X64::RCX);
        $asm->call('rt_str_to_int');
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->jne('rt_tiv_str_exact');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->call('rt_str_to_double');
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->shrImm(X64::RAX, 52);
        $asm->andImm(X64::RAX, 0x7FF);
        $asm->cmpImm(X64::RAX, 0x7FF);
        $asm->je('rt_tiv_str_zero');
        $asm->cvttsd2si(X64::RAX, X64::XMM0);
        $asm->jmp('rt_tiv_str_tag');
        $asm->label('rt_tiv_str_zero');
        $asm->zero(X64::RAX);
        $asm->label('rt_tiv_str_tag');
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_tiv_str_ret');
        $asm->label('rt_tiv_str_exact');
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->label('rt_tiv_str_ret');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_tiv_array');
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_tiv_zero');
        $asm->label('rt_tiv_one');
        $asm->movImm(X64::RAX, Value::encodeInt(1));
        $asm->ret();
        $asm->label('rt_tiv_true');
        $asm->movImm(X64::RAX, Value::encodeInt(1));
        $asm->ret();
        $asm->label('rt_tiv_zero');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->label('rt_tiv_done');
        $asm->ret();
    }

    /** rt_pow_num(RCX base, RDX exponent) -> tagged result. */
    private static function emitPow(X64 $asm): void
    {
        $asm->label('rt_pow_num');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);

        // Fast path: both integers and non-negative exponent.
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_pow_slow');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_pow_slow');
        $asm->sarImm(X64::RCX, 1);
        $asm->sarImm(X64::RDX, 1);
        $asm->movRFromBp(X64::R10, -16);
        $asm->sarImm(X64::R10, 1);
        $asm->cmpImm(X64::R10, 0);
        $asm->jl('rt_pow_slow');
        $asm->movImm(X64::RAX, 1);
        $asm->cmpImm(X64::R10, 0);
        $asm->je('rt_pow_int_done');
        $asm->label('rt_pow_int_loop');
        $asm->imulRR(X64::RAX, X64::RCX);
        $asm->subImm(X64::R10, 1);
        $asm->cmpImm(X64::R10, 0);
        $asm->jg('rt_pow_int_loop');
        $asm->label('rt_pow_int_done');
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_pow_ret');

        $asm->label('rt_pow_slow');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-24, X64::R10);        // base double bits
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-32, X64::R10);        // exponent double bits

        // Integer exponent (including negative) via exponentiation by squaring.
        $asm->cvttsd2si(X64::RAX, X64::XMM0);
        $asm->cvtsi2sd(X64::XMM2, X64::RAX);
        $asm->ucomisd(X64::XMM2, X64::XMM0);
        $asm->jne('rt_pow_frac');
        $asm->jp('rt_pow_frac');
        $asm->movToBp(-40, X64::RAX);       // integer exponent
        // Magnitude saturation for huge exponents.
        $asm->movImm(X64::R10, 1000000);
        $asm->movRR(X64::R11, X64::RAX);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jge('rt_pow_abs_ok');
        $asm->neg(X64::R11);
        $asm->label('rt_pow_abs_ok');
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jle('rt_pow_exp_small');
        $asm->movRR(X64::R11, X64::R10);
        $asm->label('rt_pow_exp_small');
        $asm->movToBp(-48, X64::R11);       // loop count
        $asm->movRFromBp(X64::R10, -24);
        $asm->movqXmmFromR(X64::XMM1, X64::R10); // factor = base
        $asm->movImm(X64::RAX, 1);
        $asm->cvtsi2sd(X64::XMM2, X64::RAX);     // result = 1.0
        $asm->label('rt_pow_loop');
        $asm->movRFromBp(X64::R10, -48);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_pow_loop_done');
        // testRR's second arg is a register number (1 = RCX), not an
        // immediate: compute (count & 1) explicitly before branching.
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, 1);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_pow_skip_mul');
        $asm->mulsd(X64::XMM2, X64::XMM1);
        $asm->label('rt_pow_skip_mul');
        $asm->mulsd(X64::XMM1, X64::XMM1);
        $asm->movRFromBp(X64::R10, -48);
        $asm->shrImm(X64::R10, 1);
        $asm->movToBp(-48, X64::R10);
        $asm->jmp('rt_pow_loop');
        $asm->label('rt_pow_loop_done');
        $asm->movRFromBp(X64::RAX, -40);
        $asm->cmpImm(X64::RAX, 0);
        $asm->jge('rt_pow_box_result');
        $asm->movImm(X64::RAX, 1);
        $asm->cvtsi2sd(X64::XMM3, X64::RAX);
        $asm->divsd(X64::XMM3, X64::XMM2);
        $asm->movsdXmmXmm(X64::XMM2, X64::XMM3);
        $asm->jmp('rt_pow_box_result');

        // General power: y * log2(x), 2^f via x87, scale by integer part.
        $asm->label('rt_pow_frac');
        // base <= 0 with non-integer exponent: NaN; base == 0 handled below.
        $asm->movRFromBp(X64::R10, -24);
        $asm->movqXmmFromR(X64::XMM1, X64::R10); // x
        $asm->movRFromBp(X64::R10, -32);
        $asm->movqXmmFromR(X64::XMM4, X64::R10); // y
        $asm->xorpd(X64::XMM3, X64::XMM3);
        $asm->ucomisd(X64::XMM1, X64::XMM3);
        $asm->jbe('rt_pow_nan');
        // Store y and x for x87.
        $asm->movqRFromXmm(X64::R10, X64::XMM4);
        $asm->movToBp(-56, X64::R10);             // y at rbp-56
        $asm->movqRFromXmm(X64::R10, X64::XMM1);
        $asm->movToBp(-64, X64::R10);             // x at rbp-64
        // fld y; fld x; fyl2x  => st0 = y*log2(x)
        // DD 45 C8 = fld qword [rbp-56]; DD 45 C0 = fld qword [rbp-64]
        $asm->raw("\xDD\x45\xC8\xDD\x45\xC0\xD9\xF1");
        // fld st0; frndint; fxch st1; fsub st0,st1
        $asm->raw("\xD9\xC0\xD9\xFC\xD9\xC9\xD8\xE1");
        // st0 = frac, st1 = n
        // f2xm1 (2^f -1); fld1; faddp st1,st0; fscale; fstp st1
        $asm->raw("\xD9\xF0\xD9\xE8\xDE\xC1\xD9\xFD\xDD\xD9");
        // fstp qword [rbp-72]
        $asm->raw("\xDD\x5D\xB8");
        $asm->movRFromBp(X64::R10, -72);
        $asm->movqXmmFromR(X64::XMM2, X64::R10);
        $asm->jmp('rt_pow_box_result');
        $asm->label('rt_pow_nan');
        $asm->xorpd(X64::XMM2, X64::XMM2);
        $asm->divsd(X64::XMM2, X64::XMM2);         // NaN
        $asm->label('rt_pow_box_result');
        $asm->movsdXmmXmm(X64::XMM0, X64::XMM2);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_float');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_pow_ret');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_float_format(XMM0 double) -> RAX tagged string.
     * Formats like PHP's default precision=14, switching to scientific notation
     * for decimal exponents >= 14 or < -4.
     */
    private static function emitFloatFormat(X64 $asm, DataSection $data): void
    {
        $nanLabel = self::staticString($data, 'NAN', '__aot_fstr_nan');
        $infLabel = self::staticString($data, 'INF', '__aot_fstr_inf');
        $ninfLabel = self::staticString($data, '-INF', '__aot_fstr_ninf');
        $zeroLabel = self::staticString($data, '0', '__aot_fstr_zero');
        $nzeroLabel = self::staticString($data, '-0', '__aot_fstr_nzero');

        $asm->label('rt_float_format');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 272);

        $asm->movqRFromXmm(X64::RAX, X64::XMM0);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->shrImm(X64::RDX, 52);
        $asm->andImm(X64::RDX, 0x7FF);           // biased exponent
        $asm->movRR(X64::R8, X64::RAX);
        $asm->shrImm(X64::R8, 63);               // sign
        $asm->movToBp(-8, X64::R8);
        $asm->movImm(X64::R10, 0xFFFFFFFFFFFFF);
        $asm->movRR(X64::R9, X64::RAX);
        $asm->andRR(X64::R9, X64::R10);          // mantissa
        $asm->cmpImm(X64::RDX, 0x7FF);
        $asm->je('rt_ff_special');
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->jne('rt_ff_nonzero');
        $asm->testRR(X64::R9, X64::R9);
        $asm->jne('rt_ff_nonzero');
        // Signed zero.
        $asm->movRFromBp(X64::R8, -8);
        $asm->testRR(X64::R8, X64::R8);
        $asm->jne('rt_ff_ret_nzero');
        $asm->leaRip(X64::RAX, $zeroLabel);
        $asm->jmp('rt_ff_ret');
        $asm->label('rt_ff_ret_nzero');
        $asm->leaRip(X64::RAX, $nzeroLabel);
        $asm->jmp('rt_ff_ret');

        $asm->label('rt_ff_special');
        $asm->testRR(X64::R9, X64::R9);
        $asm->jne('rt_ff_ret_nan');
        $asm->movRFromBp(X64::R8, -8);
        $asm->testRR(X64::R8, X64::R8);
        $asm->jne('rt_ff_ret_ninf');
        $asm->leaRip(X64::RAX, $infLabel);
        $asm->jmp('rt_ff_ret');
        $asm->label('rt_ff_ret_nan');
        $asm->leaRip(X64::RAX, $nanLabel);
        $asm->jmp('rt_ff_ret');
        $asm->label('rt_ff_ret_ninf');
        $asm->leaRip(X64::RAX, $ninfLabel);
        $asm->jmp('rt_ff_ret');

        $asm->label('rt_ff_nonzero');
        // abs bits.
        $asm->movImm(X64::R10, -1);
        $asm->shrImm(X64::R10, 1);               // 0x7FFF...
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->andRR(X64::RCX, X64::R10);
        $asm->movToBp(-16, X64::RCX);
        $asm->movqXmmFromR(X64::XMM1, X64::RCX); // abs double
        $asm->movsdXmmXmm(X64::XMM2, X64::XMM1); // normalized copy
        $asm->movImm(X64::RAX, 10);
        $asm->cvtsi2sd(X64::XMM3, X64::RAX);     // ten
        $asm->movImm(X64::RAX, 1);
        $asm->cvtsi2sd(X64::XMM4, X64::RAX);     // one
        $asm->zero(X64::R8);                     // decimal exponent e
        $asm->label('rt_ff_hi');
        $asm->ucomisd(X64::XMM2, X64::XMM3);
        $asm->jb('rt_ff_hi_done');
        $asm->divsd(X64::XMM2, X64::XMM3);
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_ff_hi');
        $asm->label('rt_ff_hi_done');
        $asm->label('rt_ff_lo');
        $asm->ucomisd(X64::XMM2, X64::XMM4);
        $asm->jae('rt_ff_lo_done');
        $asm->mulsd(X64::XMM2, X64::XMM3);
        $asm->subImm(X64::R8, 1);
        $asm->jmp('rt_ff_lo');
        $asm->label('rt_ff_lo_done');
        $asm->movToBp(-24, X64::R8);             // e

        $asm->cmpImm(X64::R8, 14);
        $asm->jge('rt_ff_scientific');
        $asm->cmpImm(X64::R8, -4);
        $asm->jl('rt_ff_scientific');

        // ---------------- fixed notation ----------------
        $asm->cvttsd2si(X64::RAX, X64::XMM1);    // ip
        $asm->movToBp(-32, X64::RAX);
        $asm->cvtsi2sd(X64::XMM2, X64::RAX);
        $asm->movsdXmmXmm(X64::XMM5, X64::XMM1);
        $asm->subsd(X64::XMM5, X64::XMM2);       // frac
        // fracDigits = 13 - e
        $asm->movRFromBp(X64::R9, -24);
        $asm->neg(X64::R9);
        $asm->addImm(X64::R9, 13);
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-40, X64::RAX);            // frac int
        $asm->movToBp(-48, X64::RAX);            // fracDigits
        $asm->cmpImm(X64::R9, 0);
        $asm->jl('rt_ff_fixed_build');
        $asm->movToBp(-48, X64::R9);
        // power10 = 10^fracDigits
        $asm->movImm(X64::R10, 1);
        $asm->movRFromBp(X64::RCX, -48);
        $asm->label('rt_ff_pow10');
        $asm->cmpImm(X64::RCX, 0);
        $asm->jle('rt_ff_pow10_done');
        $asm->movImm(X64::RAX, 10);
        $asm->imulRR(X64::R10, X64::RAX);
        $asm->subImm(X64::RCX, 1);
        $asm->jmp('rt_ff_pow10');
        $asm->label('rt_ff_pow10_done');
        $asm->movToBp(-56, X64::R10);
        $asm->cvtsi2sd(X64::XMM2, X64::R10);
        $asm->mulsd(X64::XMM5, X64::XMM2);
        // + 0.5 for rounding.
        $asm->movImm(X64::RAX, 1);
        $asm->cvtsi2sd(X64::XMM2, X64::RAX);
        $asm->movImm(X64::RAX, 2);
        $asm->cvtsi2sd(X64::XMM3, X64::RAX);
        $asm->divsd(X64::XMM2, X64::XMM3);
        $asm->addsd(X64::XMM5, X64::XMM2);
        $asm->cvttsd2si(X64::RDX, X64::XMM5);
        $asm->movRFromBp(X64::R10, -56);
        $asm->cmpRR(X64::RDX, X64::R10);
        $asm->jb('rt_ff_no_carry');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->zero(X64::RDX);
        $asm->label('rt_ff_no_carry');
        $asm->movToBp(-40, X64::RDX);

        $asm->label('rt_ff_fixed_build');
        // cur = buffer base (rbp-240)
        $asm->lea(X64::RAX, X64::RBP, -240);
        $asm->movToBp(-64, X64::RAX);
        $asm->movRFromBp(X64::R8, -8);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_ff_fx_no_sign');
        $asm->movRFromBp(X64::R10, -64);
        $asm->movByteImm(X64::R10, 0, 45);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-64, X64::R10);
        $asm->label('rt_ff_fx_no_sign');
        // Convert integer part into scratch (reverse) at rbp-120.
        $asm->lea(X64::R8, X64::RBP, -120);
        $asm->zero(X64::R9);
        $asm->movRFromBp(X64::RAX, -32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_ff_ip_loop');
        $asm->subImm(X64::R8, 1);
        $asm->movImm(X64::RDX, 48);
        $asm->movByteFromDL(X64::R8);
        $asm->movImm(X64::R9, 1);
        $asm->jmp('rt_ff_ip_copy');
        $asm->label('rt_ff_ip_loop');
        $asm->xorRR(X64::RDX, X64::RDX);
        $asm->movImm(X64::R10, 10);
        $asm->div(X64::R10);
        $asm->addImm(X64::RDX, 48);
        $asm->subImm(X64::R8, 1);
        $asm->movByteFromDL(X64::R8);
        $asm->addImm(X64::R9, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_ff_ip_loop');
        $asm->label('rt_ff_ip_copy');
        $asm->movRFromBp(X64::R10, -64);
        $asm->zero(X64::RCX);
        $asm->label('rt_ff_ip_copy_loop');
        $asm->cmpRR(X64::RCX, X64::R9);
        $asm->jae('rt_ff_ip_copy_done');
        $asm->movRR(X64::R11, X64::R8);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->movzxByteFromMem(X64::RDX, X64::R11);
        $asm->movRR(X64::R11, X64::R10);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->movByteFromDL(X64::R11);
        $asm->addImm(X64::RCX, 1);
        $asm->jmp('rt_ff_ip_copy_loop');
        $asm->label('rt_ff_ip_copy_done');
        $asm->addRR(X64::R10, X64::R9);
        $asm->movToBp(-64, X64::R10);

        // Fraction, if non-zero.
        $asm->movRFromBp(X64::RDX, -40);
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_ff_fx_finish');
        $asm->movRFromBp(X64::R10, -64);
        $asm->movByteImm(X64::R10, 0, 46);       // '.'
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-64, X64::R10);
        // Format frac padded to fracDigits into [rbp-140 ..].
        $asm->movRFromBp(X64::R9, -48);
        $asm->lea(X64::R8, X64::RBP, -140);
        $asm->movRR(X64::R11, X64::R8);
        $asm->addRR(X64::R11, X64::R9);          // ptr = base+len
        $asm->movRR(X64::RCX, X64::R9);          // remaining count
        $asm->label('rt_ff_frac_loop');
        $asm->cmpImm(X64::RCX, 0);
        $asm->jle('rt_ff_frac_loop_done');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->xorRR(X64::RDX, X64::RDX);
        $asm->movImm(X64::R10, 10);
        $asm->div(X64::R10);
        $asm->addImm(X64::RDX, 48);
        $asm->subImm(X64::R11, 1);
        $asm->movByteFromDL(X64::R11);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->subImm(X64::RCX, 1);
        $asm->jmp('rt_ff_frac_loop');
        $asm->label('rt_ff_frac_loop_done');
        // Trim trailing zeros.
        $asm->movRFromBp(X64::R9, -48);
        $asm->label('rt_ff_trim');
        $asm->cmpImm(X64::R9, 0);
        $asm->jle('rt_ff_trim_done');
        $asm->movRR(X64::R11, X64::R8);
        $asm->addRR(X64::R11, X64::R9);
        $asm->subImm(X64::R11, 1);
        $asm->movzxByteFromMem(X64::RAX, X64::R11);
        $asm->cmpImm(X64::RAX, 48);
        $asm->jne('rt_ff_trim_done');
        $asm->subImm(X64::R9, 1);
        $asm->jmp('rt_ff_trim');
        $asm->label('rt_ff_trim_done');
        $asm->movRFromBp(X64::R10, -64);
        $asm->zero(X64::RCX);
        $asm->label('rt_ff_frac_copy');
        $asm->cmpRR(X64::RCX, X64::R9);
        $asm->jae('rt_ff_frac_copy_done');
        $asm->movRR(X64::R11, X64::R8);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->movzxByteFromMem(X64::RDX, X64::R11);
        $asm->movRR(X64::R11, X64::R10);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->movByteFromDL(X64::R11);
        $asm->addImm(X64::RCX, 1);
        $asm->jmp('rt_ff_frac_copy');
        $asm->label('rt_ff_frac_copy_done');
        $asm->addRR(X64::R10, X64::R9);
        $asm->movToBp(-64, X64::R10);

        $asm->label('rt_ff_fx_finish');
        $asm->lea(X64::RCX, X64::RBP, -240);
        $asm->movRFromBp(X64::RDX, -64);
        $asm->subRR(X64::RDX, X64::RCX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_ff_ret');

        // ---------------- scientific notation ----------------
        $asm->label('rt_ff_scientific');
        // Normalized mantissa xmm2 in [1,10): scale to 14 significant digits.
        $asm->movImm(X64::RAX, 10000000000000);
        $asm->cvtsi2sd(X64::XMM4, X64::RAX);
        $asm->mulsd(X64::XMM2, X64::XMM4);
        // + 0.5
        $asm->movImm(X64::RAX, 1);
        $asm->cvtsi2sd(X64::XMM5, X64::RAX);
        $asm->movImm(X64::RAX, 2);
        $asm->cvtsi2sd(X64::XMM3, X64::RAX);
        $asm->divsd(X64::XMM5, X64::XMM3);
        $asm->addsd(X64::XMM2, X64::XMM5);
        $asm->cvttsd2si(X64::RAX, X64::XMM2);
        $asm->movImm(X64::R10, 100000000000000);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->jb('rt_ff_sci_ok');
        $asm->movImm(X64::RAX, 10000000000000);
        $asm->movRFromBp(X64::R8, -24);
        $asm->addImm(X64::R8, 1);
        $asm->movToBp(-24, X64::R8);
        $asm->label('rt_ff_sci_ok');
        // Format exactly 14 digits into [rbp-134 .. rbp-120].
        $asm->lea(X64::R8, X64::RBP, -120);      // end ptr
        $asm->movImm(X64::RCX, 14);
        $asm->label('rt_ff_sig_loop');
        $asm->xorRR(X64::RDX, X64::RDX);
        $asm->movImm(X64::R10, 10);
        $asm->div(X64::R10);
        $asm->addImm(X64::RDX, 48);
        $asm->subImm(X64::R8, 1);
        $asm->movByteFromDL(X64::R8);
        $asm->subImm(X64::RCX, 1);
        $asm->cmpImm(X64::RCX, 0);
        $asm->jg('rt_ff_sig_loop');
        // Trim trailing zeros, keep at least one digit.
        $asm->movImm(X64::R9, 14);
        $asm->label('rt_ff_sig_trim');
        $asm->cmpImm(X64::R9, 1);
        $asm->jle('rt_ff_sig_trim_done');
        $asm->movRR(X64::R11, X64::R8);
        $asm->addRR(X64::R11, X64::R9);
        $asm->subImm(X64::R11, 1);
        $asm->movzxByteFromMem(X64::RAX, X64::R11);
        $asm->cmpImm(X64::RAX, 48);
        $asm->jne('rt_ff_sig_trim_done');
        $asm->subImm(X64::R9, 1);
        $asm->jmp('rt_ff_sig_trim');
        $asm->label('rt_ff_sig_trim_done');
        $asm->movToBp(-72, X64::R9);             // digit count

        $asm->lea(X64::RAX, X64::RBP, -240);
        $asm->movToBp(-64, X64::RAX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_ff_sc_no_sign');
        $asm->movRFromBp(X64::R10, -64);
        $asm->movByteImm(X64::R10, 0, 45);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-64, X64::R10);
        $asm->label('rt_ff_sc_no_sign');
        // Copy first digit, '.', remaining digits or '0'.
        $asm->movRFromBp(X64::R10, -64);
        $asm->movzxByteFromMem(X64::RDX, X64::R8);
        $asm->movByteFromDL(X64::R10);
        $asm->addImm(X64::R10, 1);
        $asm->movByteImm(X64::R10, 0, 46);
        $asm->addImm(X64::R10, 1);
        $asm->movRFromBp(X64::R9, -72);
        $asm->cmpImm(X64::R9, 1);
        $asm->jne('rt_ff_sc_frac');
        $asm->movImm(X64::RDX, 48);
        $asm->movByteFromDL(X64::R10);
        $asm->addImm(X64::R10, 1);
        $asm->jmp('rt_ff_sc_frac_done');
        $asm->label('rt_ff_sc_frac');
        $asm->movImm(X64::RCX, 1);
        $asm->label('rt_ff_sc_frac_loop');
        $asm->cmpRR(X64::RCX, X64::R9);
        $asm->jae('rt_ff_sc_frac_done');
        $asm->movRR(X64::R11, X64::R8);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->movzxByteFromMem(X64::RDX, X64::R11);
        $asm->movByteFromDL(X64::R10);
        $asm->addImm(X64::R10, 1);
        $asm->addImm(X64::RCX, 1);
        $asm->jmp('rt_ff_sc_frac_loop');
        $asm->label('rt_ff_sc_frac_done');
        // 'E' and exponent sign.
        $asm->movByteImm(X64::R10, 0, 69);
        $asm->addImm(X64::R10, 1);
        $asm->movRFromBp(X64::R8, -24);
        $asm->testRR(X64::R8, X64::R8);
        $asm->jge('rt_ff_sc_plus');
        $asm->movImm(X64::RDX, 45);
        $asm->neg(X64::R8);
        $asm->jmp('rt_ff_sc_sign_store');
        $asm->label('rt_ff_sc_plus');
        $asm->movImm(X64::RDX, 43);
        $asm->label('rt_ff_sc_sign_store');
        $asm->movByteFromDL(X64::R10);
        $asm->addImm(X64::R10, 1);
        // Format exponent digits into scratch.
        $asm->lea(X64::R9, X64::RBP, -120);
        $asm->zero(X64::RCX);
        $asm->testRR(X64::R8, X64::R8);
        $asm->jne('rt_ff_sc_exp_loop');
        $asm->subImm(X64::R9, 1);
        $asm->movImm(X64::RDX, 48);
        $asm->movByteFromDL(X64::R9);
        $asm->movImm(X64::RCX, 1);
        $asm->jmp('rt_ff_sc_exp_copy');
        $asm->label('rt_ff_sc_exp_loop');
        $asm->movRR(X64::RAX, X64::R8);
        $asm->xorRR(X64::RDX, X64::RDX);
        $asm->movImm(X64::R11, 10);
        $asm->div(X64::R11);
        $asm->movRR(X64::R8, X64::RAX);
        $asm->addImm(X64::RDX, 48);
        $asm->subImm(X64::R9, 1);
        $asm->movByteFromDL(X64::R9);
        $asm->addImm(X64::RCX, 1);
        $asm->testRR(X64::R8, X64::R8);
        $asm->jne('rt_ff_sc_exp_loop');
        $asm->label('rt_ff_sc_exp_copy');
        $asm->zero(X64::R11);
        $asm->label('rt_ff_sc_exp_copy_loop');
        $asm->cmpRR(X64::R11, X64::RCX);
        $asm->jae('rt_ff_sc_exp_copy_done');
        $asm->movRR(X64::RAX, X64::R9);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movzxByteFromMem(X64::RDX, X64::RAX);
        $asm->movByteFromDL(X64::R10);
        $asm->addImm(X64::R10, 1);
        $asm->addImm(X64::R11, 1);
        $asm->jmp('rt_ff_sc_exp_copy_loop');
        $asm->label('rt_ff_sc_exp_copy_done');
        $asm->movToBp(-64, X64::R10);
        $asm->lea(X64::RCX, X64::RBP, -240);
        $asm->movRFromBp(X64::RDX, -64);
        $asm->subRR(X64::RDX, X64::RCX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);

        $asm->label('rt_ff_ret');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }
}
