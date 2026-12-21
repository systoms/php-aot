<?php

namespace Aot\Compiler;

/**
 * Runtime value representation (64-bit tagged):
 *
 *   low 1 bit = 1  -> small integer, value = word >> 1
 *   low 2 bits = 00 -> heap object pointer (16-byte aligned)
 *      object memory: [type:u64][payload...]
 *        type 1 = String  payload: [len:u64][bytes...]
 *        type 2 = Array   payload: [count:u64][capacity:u64][entriesPtr]  (entries: [key][value] pairs)
 *        type 3 = Object  payload: [refs:u32][reserved:u32][classId:u64][prop0][prop1]... (declared order)
 *        type 4 = Closure payload: [codePtr][cap0][cap1]...
 *        type 5 = Class   (class descriptor, not exposed as a value)
 *
 *   Special immediates:
 *     null  = 0x02
 *     true  = 0x06
 *     false = 0x0A
 *
 * Because heap pointers are 16-byte aligned their low 4 bits are zero, so
 * the immediate tags (odd ints and 0x2/0x6/0xA) never collide with pointers.
 */
final class Value
{
    const TAG_INT = 1;

    const TYPE_STRING  = 1;
    const TYPE_ARRAY   = 2;
    const TYPE_OBJECT  = 3;
    const TYPE_CLOSURE = 4;
    const TYPE_CLASS   = 5;
    const TYPE_REF     = 6;   // box cell backing PHP references: [type=6][value]

    // Heap payload layout. Keep these offsets centralized: object ownership
    // metadata must be introduced without silently shifting class/property,
    // closure-capture, or reference-box accesses in generated code.
    const HEAP_TYPE_OFFSET             = 0;
    const OBJECT_REFS_OFFSET           = 8;
    const OBJECT_CLASS_ID_OFFSET       = 16;
    const OBJECT_PROPERTIES_OFFSET     = 24;
    const OBJECT_HEADER_SIZE           = 24;
    const CLOSURE_CODE_OFFSET          = 8;
    const CLOSURE_CAPTURES_OFFSET      = 16;
    const REF_VALUE_OFFSET             = 8;
    const HEAP_HEADER_SIZE             = 8;

    // Exception-handler node ABI shared by Runtime and GeneratorRuntime.
    const HANDLER_PREV_OFFSET          = 0;
    const HANDLER_TARGET_OFFSET        = 8;
    const HANDLER_SAVED_RSP_OFFSET     = 16;
    const HANDLER_SAVED_RBP_OFFSET     = 24;
    const HANDLER_SAVED_R12_OFFSET     = 32;
    const HANDLER_SAVED_R13_OFFSET     = 40;
    const HANDLER_SAVED_R14_OFFSET     = 48;
    const HANDLER_SAVED_R15_OFFSET     = 56;
    const HANDLER_SAVED_RBX_OFFSET     = 64;
    const HANDLER_SAVED_RSI_OFFSET     = 72;
    const HANDLER_SAVED_RDI_OFFSET     = 80;
    const HANDLER_CLOSE_OFFSET         = 88;
    const HANDLER_NODE_SIZE            = 96;

    /**
     * Special immediate marking an omitted call argument. Argument registers
     * and stack slots for missing parameters are filled with this sentinel so
     * a callee can apply its declared default values. It is never a valid PHP
     * value: it is not odd (not an int), not an aligned pointer, and does not
     * collide with null/true/false.
     */
    const UNDEF_ = 0x0E;

    const NULL_  = 0x02;
    const TRUE_  = 0x06;
    const FALSE_ = 0x0A;

    public static function encodeInt(int $n): int
    {
        return ($n << 1) | self::TAG_INT;
    }

    public static function isInt(int $word): bool
    {
        return ($word & 1) === 1;
    }

    public static function isObject(int $word): bool
    {
        return ($word & 0xF) === 0 && $word !== 0;
    }
}
