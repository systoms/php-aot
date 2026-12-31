import re

src = open('tests/_probe/Runtime.clean.php', encoding='utf-8').read()

anchor = "        $data->add(str_repeat(\"\\0\", 8), '__aot_exc');\n"
assert anchor in src
strings = """        $data->add("DBG_throw_enter ", 'dbg_throw_enter');
        $data->add("DBG_dtor_exc    ", 'dbg_dtor_exc');
        $data->add("DBG_cse_enter   ", 'dbg_cse_enter');
        $data->add("DBG_cse_store   ", 'dbg_cse_store');
        $data->add("DBG_fin_done    ", 'dbg_fin_done');
        $data->add("DBG_push_local  ", 'dbg_push_local');
        $data->add("DBG_gen_exc     ", 'dbg_gen_exc');
        $data->add("DBG_guard_exc   ", 'dbg_guard_exc');
        $data->add("DBG_guard_done  ", 'dbg_guard_done');
        $data->add("DBG_rethrow_exc ", 'dbg_rethrow_exc');
        $data->add("DBG_throw_store ", 'dbg_throw_store');
"""
src = src.replace(anchor, anchor + strings, 1)

helper = r"""    private static $dbgSeq = 0;

    /** Debug: print tag + 16-hex-digit RCX, preserving all registers. */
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

src = src.replace("        $asm->label('rt_throw');\n",
    "        $asm->label('rt_throw');\n        self::emitDbgHex($asm, 'dbg_throw_enter');\n", 1)

old = """        $asm->label('rt_throw_store');
        $asm->movMem0FromR(X64::R10, X64::RCX); // save thrown value
"""
new = """        $asm->label('rt_throw_store');
        self::emitDbgHex($asm, 'dbg_throw_store');
        $asm->movMem0FromR(X64::R10, X64::RCX); // save thrown value
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_finalize_dtor_exc');
        $asm->lea(X64::RCX, X64::RBP, -48);
"""
new = """        $asm->label('rt_finalize_dtor_exc');
        $asm->movRR(X64::RCX, X64::RBP);
        self::emitDbgHex($asm, 'dbg_dtor_exc');
        $asm->movRFromBp(X64::RCX, -48);
        self::emitDbgHex($asm, 'dbg_dtor_exc');
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_cse_enter');
        $asm->lea(X64::RCX, X64::RBP, -48);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_cleanup_save_exc');
        $asm->push(X64::RBP);
"""
new = """        $asm->label('rt_cleanup_save_exc');
        self::emitDbgHex($asm, 'dbg_cse_enter');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->movRR(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_cse_enter');
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_cse_enter');
        $asm->push(X64::RBP);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_finalize_done');
        $asm->movRFromBp(X64::R10, -48);
"""
new = """        $asm->label('rt_finalize_done');
        $asm->movRR(X64::RCX, X64::RBP);
        self::emitDbgHex($asm, 'dbg_fin_done');
        $asm->movRFromBp(X64::RCX, -48);
        self::emitDbgHex($asm, 'dbg_dtor_exc');
        $asm->movRFromBp(X64::R10, -48);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_handler_push_local');
        $asm->movRR(X64::RAX, X64::RSP);
"""
new = """        $asm->label('rt_handler_push_local');
        self::emitDbgHex($asm, 'dbg_guard_exc');
        $asm->movRR(X64::RCX, X64::RBP);
        self::emitDbgHex($asm, 'dbg_push_local');
        $asm->movRR(X64::RCX, X64::RDX);
        self::emitDbgHex($asm, 'dbg_push_local');
        $asm->movRR(X64::RAX, X64::RSP);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_finalize_gen_exc');
        $asm->lea(X64::RCX, X64::RBP, -48);
"""
new = """        $asm->label('rt_finalize_gen_exc');
        $asm->movRR(X64::RCX, X64::RBP);
        self::emitDbgHex($asm, 'dbg_gen_exc');
        $asm->lea(X64::RCX, X64::RBP, -48);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_release_slot_guard_exc');
        $asm->lea(X64::RCX, X64::RBP, -16);
"""
new = """        $asm->label('rt_release_slot_guard_exc');
        $asm->movRR(X64::RCX, X64::RBP);
        self::emitDbgHex($asm, 'dbg_guard_exc');
        $asm->lea(X64::RCX, X64::RBP, -16);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_release_slot_guard_done');
        $asm->movRR(X64::RSP, X64::RBP);
"""
new = """        $asm->label('rt_release_slot_guard_done');
        $asm->movRR(X64::RCX, X64::RBP);
        self::emitDbgHex($asm, 'dbg_guard_done');
        $asm->movRR(X64::RSP, X64::RBP);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_cse_store');
        $asm->movRFromBp(X64::R10, -8);
"""
new = """        $asm->label('rt_cse_store');
        $asm->movRFromBp(X64::RCX, -16);
        self::emitDbgHex($asm, 'dbg_cse_store');
        $asm->movRFromBp(X64::R10, -8);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_cleanup_rethrow_exc');
        $asm->push(X64::RBP);
"""
new = """        $asm->label('rt_cleanup_rethrow_exc');
        $asm->movRFromMem0(X64::RCX, X64::RCX);
        self::emitDbgHex($asm, 'dbg_rethrow_exc');
        $asm->push(X64::RBP);
"""
assert old in src
src = src.replace(old, new, 1)

# Trace [rsp+8] inside rt_throw at key points
old = """        $asm->movToRsp(8, X64::RCX);              // preserve new value in shadow space
        $asm->movToRsp(16, X64::R11);             // preserve old pending value
"""
new = """        $asm->movToRsp(8, X64::RCX);              // preserve new value in shadow space
        $asm->movRFromRsp(X64::RCX, 8);
        self::emitDbgHex($asm, 'dbg_cse_store');
        $asm->movToRsp(16, X64::R11);             // preserve old pending value
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->call('rt_exception_set_previous');
        $asm->addImm(X64::RSP, 40);
        $asm->movRFromRsp(X64::RCX, 16);
"""
new = """        $asm->call('rt_exception_set_previous');
        $asm->addImm(X64::RSP, 40);
        $asm->movRFromRsp(X64::RCX, 8);
        self::emitDbgHex($asm, 'dbg_cse_store');
        $asm->movRFromRsp(X64::RCX, 16);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 40);
        $asm->movRFromRsp(X64::RCX, 8);
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 40);
        $asm->movRFromRsp(X64::RCX, 8);
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->jmp('rt_throw_store');
"""
new = """        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 40);
        $asm->movRFromRsp(X64::RCX, 8);
        self::emitDbgHex($asm, 'dbg_cse_store');
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 40);
        $asm->movRFromRsp(X64::RCX, 8);
        self::emitDbgHex($asm, 'dbg_cse_store');
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->jmp('rt_throw_store');
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_throw_node_skip');
        // From here onward the node may already be unmapped. Restore only
"""
new = """        $asm->label('rt_throw_node_skip');
        $asm->movRFromRsp(X64::RCX, 32);
        self::emitDbgHex($asm, 'dbg_guard_exc');
        $asm->movRFromRsp(X64::RCX, 96);
        self::emitDbgHex($asm, 'dbg_fin_done');
        $asm->movRFromRsp(X64::RCX, 104);
        self::emitDbgHex($asm, 'dbg_fin_done');
        // From here onward the node may already be unmapped. Restore only
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->movRFromMem0(X64::R10, X64::R11); // node
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_throw_uncaught');

        // Pop the handler before transferring control.
"""
new = """        $asm->movRFromMem0(X64::R10, X64::R11); // node
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_throw_uncaught');
        $asm->movRR(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_guard_exc');
        $asm->movRFromMem32(X64::RCX, X64::R10, 8);
        self::emitDbgHex($asm, 'dbg_guard_exc');
        $asm->movRFromMem32(X64::RCX, X64::R10, 24);
        self::emitDbgHex($asm, 'dbg_push_local');
        $asm->movRFromMem32(X64::RCX, X64::R10, 16);
        self::emitDbgHex($asm, 'dbg_fin_done');

        // Pop the handler before transferring control.
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_throw');
        self::emitDbgHex($asm, 'dbg_throw_enter');
"""
new = """        $asm->label('rt_throw');
        self::emitDbgHex($asm, 'dbg_throw_enter');
        $asm->leaRip(X64::R10, '__aot_handler_head');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->movRR(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_guard_exc');
        $asm->movRFromMem32(X64::RCX, X64::R10, 8);
        self::emitDbgHex($asm, 'dbg_guard_exc');
        $asm->movRFromMem32(X64::RCX, X64::R10, 0);
        self::emitDbgHex($asm, 'dbg_push_local');
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->callReg(X64::R10);
"""
new = """        $asm->movRFromBp(X64::R10, -16);
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromMem0(X64::RCX, X64::R11);
        self::emitDbgHex($asm, 'dbg_guard_exc');
        $asm->movRFromMem32(X64::RCX, X64::R10, 0);
        self::emitDbgHex($asm, 'dbg_push_local');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->callReg(X64::R10);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->movMem0FromR(X64::R11, X64::R10); // head = node

        $asm->movRR(X64::RAX, X64::R10);
"""
new = """        $asm->movMem0FromR(X64::R11, X64::R10); // head = node
        $asm->movRR(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_gen_exc');
        $asm->movRFromBp(X64::RCX, -24);
        self::emitDbgHex($asm, 'dbg_push_local');
        $asm->movRFromBp(X64::RCX, -8);
        self::emitDbgHex($asm, 'dbg_guard_exc');

        $asm->movRR(X64::RAX, X64::R10);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->lea(X64::RCX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_pop_local');
"""
new = """        $asm->leaRip(X64::R10, '__aot_handler_head');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->movRFromMem32(X64::RCX, X64::R10, 0);
        self::emitDbgHex($asm, 'dbg_push_local');
        $asm->movRFromMem32(X64::RCX, X64::R10, 8);
        self::emitDbgHex($asm, 'dbg_guard_exc');
        $asm->lea(X64::RCX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_pop_local');
"""
# only patch the first occurrence (after __destruct call)
pos = src.find("        $asm->callReg(X64::R10);\n        $asm->addImm(X64::RSP, 32);\n        $asm->lea(X64::RCX, X64::RBP, -176);")
assert pos >= 0
insert_at = src.find("        $asm->lea(X64::RCX, X64::RBP, -176);", pos)
src = src[:insert_at] + new + src[insert_at + len(old):]

open('src/Compiler/Runtime.php', 'w', encoding='utf-8', newline='\r\n').write(src)
print('instrumented ok')
