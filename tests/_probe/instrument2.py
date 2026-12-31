src = open('tests/_probe/Runtime.clean.php', encoding='utf-8').read()

anchor = "        $data->add(str_repeat(\"\\0\", 8), '__aot_exc');\n"
strings = """        $data->add("DBG_A_try_push    ", 'dbg_a');
        $data->add("DBG_B_push_local  ", 'dbg_b');
        $data->add("DBG_C_throw       ", 'dbg_c');
        $data->add("DBG_D_field       ", 'dbg_d');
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

# 1) rt_try_push: print node, target, prev (old head), saved RBP
old = """        $asm->movMem0FromR(X64::R11, X64::R10); // head = node

        $asm->movRR(X64::RAX, X64::R10);
"""
new = """        $asm->movMem0FromR(X64::R11, X64::R10); // head = node
        $asm->movRR(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_a');
        $asm->movRFromMem32(X64::RCX, X64::R10, 8);
        self::emitDbgHex($asm, 'dbg_d');
        $asm->movRFromMem32(X64::RCX, X64::R10, 0);
        self::emitDbgHex($asm, 'dbg_d');
        $asm->movRFromMem32(X64::RCX, X64::R10, 24);
        self::emitDbgHex($asm, 'dbg_d');

        $asm->movRR(X64::RAX, X64::R10);
"""
assert old in src
src = src.replace(old, new, 1)

# 2) rt_handler_push_local: print target, node, saved RBP
old = """        $asm->label('rt_handler_push_local');
        $asm->movRR(X64::RAX, X64::RSP);
"""
new = """        $asm->label('rt_handler_push_local');
        self::emitDbgHex($asm, 'dbg_b');       // target
        $asm->movRR(X64::RCX, X64::RDX);
        self::emitDbgHex($asm, 'dbg_b');       // node
        $asm->movRR(X64::RCX, X64::RBP);
        self::emitDbgHex($asm, 'dbg_d');       // caller RBP
        $asm->movRR(X64::RAX, X64::RSP);
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->movMem0FromR(X64::R10, X64::RDX);
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->ret();
"""
new = """        $asm->movMem0FromR(X64::R10, X64::RDX);
        $asm->movRFromMem32(X64::RCX, X64::RDX, 0);
        self::emitDbgHex($asm, 'dbg_d');       // prev linked
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->ret();
"""
assert old in src
src = src.replace(old, new, 1)

# 3) rt_throw entry: print thrown RCX, then head node/target/prev/savedRBP
old = """        $asm->label('rt_throw');
"""
new = """        $asm->label('rt_throw');
        self::emitDbgHex($asm, 'dbg_c');
        $asm->push(X64::RCX);
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_c');       // __aot_exc
        $asm->pop(X64::RCX);
        $asm->leaRip(X64::R10, '__aot_handler_head');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->movRR(X64::RCX, X64::R10);
        self::emitDbgHex($asm, 'dbg_c');
        $asm->movRFromMem32(X64::RCX, X64::R10, 8);
        self::emitDbgHex($asm, 'dbg_d');
        $asm->movRFromMem32(X64::RCX, X64::R10, 0);
        self::emitDbgHex($asm, 'dbg_d');
        $asm->movRFromMem32(X64::RCX, X64::R10, 24);
        self::emitDbgHex($asm, 'dbg_d');
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->label('rt_throw_store');
        $asm->movMem0FromR(X64::R10, X64::RCX); // save thrown value
"""
new = """        $asm->label('rt_throw_store');
        $asm->movMem0FromR(X64::R10, X64::RCX); // save thrown value
        self::emitDbgHex($asm, 'dbg_c');       // stored __aot_exc
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->call('rt_exception_set_previous');
        $asm->addImm(X64::RSP, 40);
"""
new = """        $asm->call('rt_exception_set_previous');
        $asm->addImm(X64::RSP, 40);
        $asm->movRFromRsp(X64::RCX, 8);
        self::emitDbgHex($asm, 'dbg_d');       // [rsp+8] after set_previous
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 40);
        $asm->movRFromRsp(X64::RCX, 8);
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 40);
"""
new = """        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 40);
        $asm->movRFromRsp(X64::RCX, 8);
        self::emitDbgHex($asm, 'dbg_d');       // [rsp+8] after release
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 40);
        $asm->movRFromRsp(X64::RCX, 8);
        self::emitDbgHex($asm, 'dbg_d');       // [rsp+8] after share
"""
assert old in src
src = src.replace(old, new, 1)

old = """        $asm->movToRsp(8, X64::RCX);              // preserve new value in shadow space
        $asm->movToRsp(16, X64::R11);             // preserve old pending value
"""
new = """        $asm->movToRsp(8, X64::RCX);              // preserve new value in shadow space
        $asm->movRFromRsp(X64::RCX, 8);
        self::emitDbgHex($asm, 'dbg_d');          // [rsp+8] right after store
        $asm->movToRsp(16, X64::R11);             // preserve old pending value
"""
assert old in src
src = src.replace(old, new, 1)

open('src/Compiler/Runtime.php', 'w', encoding='utf-8', newline='\r\n').write(src)
print('instrument2 ok')
