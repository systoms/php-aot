src = open('tests/_probe/Runtime.hardened1.php', encoding='utf-8').read()

anchor = "        $data->add(str_repeat(\"\\0\", 8), '__aot_exc');\n"
strings = """        $data->add("DBG_throw      ", 'dbg_throw');
        $data->add("DBG_dtor_exc   ", 'dbg_dtor_exc');
        $data->add("DBG_guard_exc  ", 'dbg_guard_exc');
        $data->add("DBG_cse_slot   ", 'dbg_cse_slot');
        $data->add("DBG_guard_args ", 'dbg_guard_args');
        $data->add("DBG_release    ", 'dbg_release');
        $data->add("DBG_take       ", 'dbg_take');
        $data->add("DBG_uncaught   ", 'dbg_uncaught');
        $data->add("DBG_hpush      ", 'dbg_hpush');
        $data->add("DBG_hpop       ", 'dbg_hpop');
        $data->add("DBG_trypop     ", 'dbg_trypop');
        $data->add("DBG_throwpop   ", 'dbg_throwpop');
        $data->add("DBG_after_cse  ", 'dbg_after_cse');
        $data->add("DBG_unpin      ", 'dbg_unpin');
        $data->add("DBG_dead       ", 'dbg_dead');
        $data->add("DBG_done       ", 'dbg_done');
        $data->add("DBG_cse_enter  ", 'dbg_cse_enter');
"""
src = src.replace(anchor, anchor + strings, 1)

helper = r"""    private static $dbgSeq = 0;

    /** Debug: print tag + hex of RCX, preserving all GPRs. */
    private static function emitDbgHex(X64 $asm, string $tag): void
    {
        $id = self::$dbgSeq++;
        $asm->push(X64::RCX);
        $asm->push(X64::RDX);
        $asm->push(X64::R8);
        $asm->push(X64::R9);
        $asm->push(X64::R10);
        $asm->push(X64::R11);
        $asm->push(X64::RAX);
        $asm->subImm(X64::RSP, 48);
        $asm->movRFromRsp32(X64::R11, 48 + 48);   // original RCX
        $asm->movRR(X64::R10, X64::RSP);
        $asm->addImm(X64::R10, 32);
        for ($i = 0; $i < 16; $i++) {
            $asm->movRR(X64::RAX, X64::R11);
            $asm->shrImm(X64::RAX, 60);
            $asm->cmpImm(X64::RAX, 10);
            $asm->jl("dbg_digit_{$id}_{$i}");
            $asm->addImm(X64::RAX, 55);
            $asm->jmp("dbg_store_{$id}_{$i}");
            $asm->label("dbg_digit_{$id}_{$i}");
            $asm->addImm(X64::RAX, 48);
            $asm->label("dbg_store_{$id}_{$i}");
            $asm->movByteFromAl(X64::R10, $i);
            $asm->shlImm(X64::R11, 4);
        }
        $asm->leaRip(X64::RCX, $tag);
        $asm->movImm(X64::RDX, 16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_put_raw');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RCX, X64::RSP);
        $asm->addImm(X64::RCX, 32);
        $asm->movImm(X64::RDX, 16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_put_raw');
        $asm->addImm(X64::RSP, 32);
        $asm->addImm(X64::RSP, 48);
        $asm->pop(X64::RAX);
        $asm->pop(X64::R11);
        $asm->pop(X64::R10);
        $asm->pop(X64::R9);
        $asm->pop(X64::R8);
        $asm->pop(X64::RDX);
        $asm->pop(X64::RCX);
    }

"""
src = src.replace("    private static function emitThrow(X64 $asm): void\n", helper + "    private static function emitThrow(X64 $asm): void\n", 1)

# rt_throw entry: only print RCX (preserved by emitDbgHex)
old = "        $asm->label('rt_throw');\n"
new = "        $asm->label('rt_throw');\n        self::emitDbgHex($asm, 'dbg_throw');\n"
assert old in src
src = src.replace(old, new, 1)

# rt_finalize_dtor_exc: save RCX, print RBP and [rbp-48], restore RCX
old = """        $asm->label('rt_finalize_dtor_exc');
        $asm->lea(X64::RCX, X64::RBP, -48);
"""
new = """        $asm->label('rt_finalize_dtor_exc');
        $asm->push(X64::RCX);
        $asm->movRR(X64::RCX, X64::RBP);
        self::emitDbgHex($asm, 'dbg_dtor_exc');
        $asm->movRFromBp(X64::RCX, -48);
        self::emitDbgHex($asm, 'dbg_dtor_exc');
        $asm->pop(X64::RCX);
        $asm->lea(X64::RCX, X64::RBP, -48);
"""
assert old in src
src = src.replace(old, new, 1)

# rt_release_slot_guard_exc: save RCX, print RBP, restore RCX
old = """        $asm->label('rt_release_slot_guard_exc');
        $asm->movRFromBp(X64::RCX, -16);        // caller's &savedSlot
"""
new = """        $asm->label('rt_release_slot_guard_exc');
        $asm->push(X64::RCX);
        $asm->movRR(X64::RCX, X64::RBP);
        self::emitDbgHex($asm, 'dbg_guard_exc');
        $asm->pop(X64::RCX);
        $asm->movRFromBp(X64::RCX, -16);        // caller's &savedSlot
"""
assert old in src
src = src.replace(old, new, 1)

# rt_finalize_done: save RCX, print RBP and [rbp-48], restore RCX
old = """        $asm->label('rt_finalize_done');
        $asm->movRFromBp(X64::R10, -48);
"""
new = """        $asm->label('rt_finalize_done');
        $asm->push(X64::RCX);
        $asm->movRR(X64::RCX, X64::RBP);
        self::emitDbgHex($asm, 'dbg_done');
        $asm->movRFromBp(X64::RCX, -48);
        self::emitDbgHex($asm, 'dbg_done');
        $asm->pop(X64::RCX);
        $asm->movRFromBp(X64::R10, -48);
"""
assert old in src
src = src.replace(old, new, 1)

# rt_cleanup_save_exc: print RCX at entry (preserved)
old = """        $asm->label('rt_cleanup_save_exc');
        $asm->push(X64::RBP);
"""
new = """        $asm->label('rt_cleanup_save_exc');
        self::emitDbgHex($asm, 'dbg_cse_enter');
        $asm->push(X64::RBP);
        $asm->push(X64::RCX);
        $asm->movRFromMem0(X64::RCX, X64::RCX);
        self::emitDbgHex($asm, 'dbg_cse_slot');
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_cse_slot');
        $asm->pop(X64::RCX);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_cleanup_save_exc');
        self::emitDbgHex($asm, 'dbg_cse_enter');
        $asm->push(X64::RBP);
        $asm->push(X64::RCX);
        $asm->movRFromMem0(X64::RCX, X64::RCX);
        self::emitDbgHex($asm, 'dbg_cse_slot');
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_cse_slot');
        $asm->pop(X64::RCX);
"""
new = """        $asm->label('rt_cleanup_save_exc');
        self::emitDbgHex($asm, 'dbg_cse_enter');
        $asm->push(X64::RBP);
        $asm->push(X64::RCX);
        $asm->movRFromMem0(X64::RCX, X64::RCX);
        self::emitDbgHex($asm, 'dbg_cse_slot');
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_cse_slot');
        $asm->pop(X64::RCX);
"""
assert old in src

# print saved slot after rt_cleanup_save_exc returns in rt_finalize_dtor_exc
old = """        $asm->call('rt_cleanup_save_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_finalize_unpin');
"""
new = """        $asm->call('rt_cleanup_save_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->push(X64::RCX);
        $asm->movRFromBp(X64::RCX, -48);
        self::emitDbgHex($asm, 'dbg_after_cse');
        $asm->pop(X64::RCX);
        $asm->jmp('rt_finalize_unpin');
"""
assert old in src
src = src.replace(old, new, 1)

# print saved slot at rt_finalize_unpin and before rt_finalize_done
old = """        $asm->label('rt_finalize_unpin');
        // Clear FINALIZING, then drop the pin. refs <= 1 means no
"""
new = """        $asm->label('rt_finalize_unpin');
        $asm->push(X64::RCX);
        $asm->movRR(X64::RCX, X64::RBP);
        self::emitDbgHex($asm, 'dbg_unpin');
        $asm->movRFromBp(X64::RCX, -48);
        self::emitDbgHex($asm, 'dbg_unpin');
        $asm->pop(X64::RCX);
        // Clear FINALIZING, then drop the pin. refs <= 1 means no
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_finalize_dead_free');
        // Re-check refs: a property destructor may have resurrected the object
"""
new = """        $asm->label('rt_finalize_dead_free');
        $asm->push(X64::RCX);
        $asm->movRR(X64::RCX, X64::RBP);
        self::emitDbgHex($asm, 'dbg_dead');
        $asm->movRFromBp(X64::RCX, -48);
        self::emitDbgHex($asm, 'dbg_dead');
        $asm->pop(X64::RCX);
        // Re-check refs: a property destructor may have resurrected the object
"""
assert old in src
src = src.replace(old, new, 1)


old = """        $asm->label('rt_release_slot_guard');
        $asm->push(X64::RBP);
"""
new = """        $asm->label('rt_release_slot_guard');
        self::emitDbgHex($asm, 'dbg_guard_args');
        $asm->push(X64::RBP);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_release');
        $asm->movRR(X64::R10, X64::RCX);
"""
new = """        $asm->label('rt_release');
        self::emitDbgHex($asm, 'dbg_release');
        $asm->movRR(X64::R10, X64::RCX);
"""
assert old in src
src = src.replace(old, new, 1)


old = """        $asm->label('rt_throw_take');
"""
new = """        $asm->label('rt_throw_take');
        $asm->push(X64::RCX);
        $asm->leaRip(X64::R10, '__aot_handler_head');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->movRR(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_take');
        $asm->movRFromMem32(X64::RCX, X64::R10, 8);
        self::emitDbgHex($asm, 'dbg_take');
        $asm->pop(X64::RCX);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_throw_uncaught');
"""
new = """        $asm->label('rt_throw_uncaught');
        self::emitDbgHex($asm, 'dbg_uncaught');
"""
assert old in src
src = src.replace(old, new, 1)


old = """        $asm->movMem0FromR(X64::R10, X64::RDX);
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->ret();
"""
new = """        $asm->movMem0FromR(X64::R10, X64::RDX);
        $asm->movRR(X64::RCX, X64::RDX);
        self::emitDbgHex($asm, 'dbg_hpush');
        $asm->movRFromMem32(X64::RCX, X64::RDX, 0);
        self::emitDbgHex($asm, 'dbg_hpush');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->ret();
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_handler_pop_local');
        $asm->leaRip(X64::R10, '__aot_handler_head');
        $asm->movRFromMem32(X64::R11, X64::RCX, Value::HANDLER_PREV_OFFSET);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->ret();
"""
new = """        $asm->label('rt_handler_pop_local');
        $asm->leaRip(X64::R10, '__aot_handler_head');
        $asm->movRFromMem32(X64::R11, X64::RCX, Value::HANDLER_PREV_OFFSET);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movRR(X64::RCX, X64::R11);
        self::emitDbgHex($asm, 'dbg_hpop');
        $asm->ret();
"""
assert old in src
src = src.replace(old, new, 1)


old = """        $asm->label('rt_try_pop');
        $asm->push(X64::RBP);
"""
new = """        $asm->label('rt_try_pop');
        $asm->movRFromRsp(X64::RCX, 0);
        self::emitDbgHex($asm, 'dbg_trypop');
        $asm->leaRip(X64::R10, '__aot_handler_head');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_trypop');
        $asm->push(X64::RBP);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_throw');
        self::emitDbgHex($asm, 'dbg_throw');
"""
new = """        $asm->label('rt_throw');
        self::emitDbgHex($asm, 'dbg_throw');
        $asm->leaRip(X64::R10, '__aot_handler_head');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_throwpop');
"""
assert old in src
src = src.replace(old, new, 1)

open('src/Compiler/Runtime.php', 'w', encoding='utf-8', newline='\r\n').write(src)
print('instrument3 ok')
