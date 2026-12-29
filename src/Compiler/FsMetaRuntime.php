<?php

namespace Aot\Compiler;

use Aot\Backend\X64;

/**
 * Native file metadata / permission helpers.
 * PE: kernel32 GetFileAttributes(A/ExA), GetDiskFreeSpaceExA, SetFileAttributesA,
 *     CreateHardLinkA, CreateSymbolicLinkA.
 * ELF: newfstatat(262), chmod(90), umask(95), symlink(88), link(86),
 *     readlink(89), statfs(137).
 */
final class FsMetaRuntime
{
    public static function emit(X64 $asm, DataSection $data, string $target): void
    {
        $data->addCString('file', 'ft_file');
        $data->addCString('dir', 'ft_dir');
        $data->addCString('link', 'ft_link');
        $data->addCString('fifo', 'ft_fifo');
        $data->addCString('char', 'ft_char');
        $data->addCString('block', 'ft_block');
        $data->addCString('socket', 'ft_socket');
        $data->addCString('unknown', 'ft_unknown');

        if ($target === 'elf') {
            self::emitElf($asm);
        } else {
            self::emitPe($asm);
        }
    }

    // ------------------------------------------------------------------
    // PE implementation
    // ------------------------------------------------------------------
    private static function emitPe(X64 $asm): void
    {
        // rt_fs_mtime(RCX=tagged path) -> tagged unix timestamp | FALSE_
        $asm->label('rt_fs_mtime');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->movImm(X64::RDX, 0);
        $asm->lea(X64::R8, X64::RBP, -80);
        $asm->callIndirectRip('GetFileAttributesExA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_mtime_fail');
        $asm->movRFromMem32(X64::R10, X64::RBP, -60); // ftLastWriteTime
        $asm->movImm(X64::R11, 116444736000000000);
        $asm->subRR(X64::R10, X64::R11);
        $asm->movImm(X64::R11, 10000000);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->cqo();
        $asm->idiv(X64::R11);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_fs_mtime_done');
        $asm->label('rt_fs_mtime_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_mtime_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_perms(RCX=tagged path) -> tagged mode | FALSE_
        $asm->label('rt_fs_perms');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->callIndirectRip('GetFileAttributesA');
        $asm->movImm(X64::R10, 0xFFFFFFFF);
        $asm->andRR(X64::RAX, X64::R10);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_fs_perms_fail');
        $asm->movRR(X64::R11, X64::RAX);
        $asm->andImm(X64::R11, 16);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_fs_perms_file');
        $asm->movImm(X64::RAX, Value::encodeInt(16895)); // 040777
        $asm->jmp('rt_fs_perms_done');
        $asm->label('rt_fs_perms_file');
        $asm->movImm(X64::RAX, Value::encodeInt(33206)); // 0100666
        $asm->jmp('rt_fs_perms_done');
        $asm->label('rt_fs_perms_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_perms_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_owner / rt_fs_group: Windows reports uid/gid 0.
        foreach ([['rt_fs_owner', 'rt_fs_owner'], ['rt_fs_group', 'rt_fs_group']] as $pair) {
            $label = $pair[0];
            $asm->label($label);
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 48);
            $asm->movToBp(-8, X64::RCX);
            $asm->movRFromBp(X64::R10, -8);
            $asm->lea(X64::RCX, X64::R10, 16);
            $asm->callIndirectRip('GetFileAttributesA');
            $asm->movImm(X64::R10, 0xFFFFFFFF);
            $asm->andRR(X64::RAX, X64::R10);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je($label . '_fail');
            $asm->movImm(X64::RAX, Value::encodeInt(0));
            $asm->jmp($label . '_done');
            $asm->label($label . '_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->label($label . '_done');
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }

        // rt_fs_type(RCX=tagged path) -> tagged string | FALSE_
        $asm->label('rt_fs_type');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->callIndirectRip('GetFileAttributesA');
        $asm->movImm(X64::R10, 0xFFFFFFFF);
        $asm->andRR(X64::RAX, X64::R10);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_fs_type_fail');
        $asm->movRR(X64::R11, X64::RAX);
        $asm->andImm(X64::R11, 0x400);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_fs_type_link');
        $asm->andImm(X64::RAX, 16);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_type_file');
        $asm->leaRip(X64::RCX, 'ft_dir');
        $asm->movImm(X64::RDX, 3);
        $asm->jmp('rt_fs_type_mk');
        $asm->label('rt_fs_type_link');
        $asm->leaRip(X64::RCX, 'ft_link');
        $asm->movImm(X64::RDX, 4);
        $asm->jmp('rt_fs_type_mk');
        $asm->label('rt_fs_type_file');
        $asm->leaRip(X64::RCX, 'ft_file');
        $asm->movImm(X64::RDX, 4);
        $asm->label('rt_fs_type_mk');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_fs_type_done');
        $asm->label('rt_fs_type_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_type_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_is_link(RCX=tagged path) -> tagged bool
        $asm->label('rt_fs_is_link');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->callIndirectRip('GetFileAttributesA');
        $asm->movImm(X64::R10, 0xFFFFFFFF);
        $asm->andRR(X64::RAX, X64::R10);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_fs_is_link_no');
        $asm->andImm(X64::RAX, 0x400);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_is_link_no');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_fs_is_link_done');
        $asm->label('rt_fs_is_link_no');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_is_link_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_chmod(RCX=tagged path, RDX=tagged mode) -> tagged bool
        $asm->label('rt_fs_chmod');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->callIndirectRip('GetFileAttributesA');
        $asm->movImm(X64::R10, 0xFFFFFFFF);
        $asm->andRR(X64::RAX, X64::R10);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_fs_chmod_fail');
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromBp(X64::R10, -16);
        $asm->sarImm(X64::R10, 1);
        $asm->andImm(X64::R10, 0x80);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_fs_chmod_writable');
        $asm->movRFromBp(X64::R11, -24);
        $asm->orImm(X64::R11, 1);
        $asm->jmp('rt_fs_chmod_apply');
        $asm->label('rt_fs_chmod_writable');
        $asm->movRFromBp(X64::R11, -24);
        $asm->andImm(X64::R11, 0xFFFFFFFE);
        $asm->label('rt_fs_chmod_apply');
        $asm->movToBp(-24, X64::R11);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->movRFromBp(X64::RDX, -24);
        $asm->callIndirectRip('SetFileAttributesA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_chmod_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_fs_chmod_done');
        $asm->label('rt_fs_chmod_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_chmod_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_chown: not supported on Windows.
        $asm->label('rt_fs_chown');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();

        // rt_fs_umask: Windows has no umask; always 0.
        $asm->label('rt_fs_umask');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();

        // rt_fs_symlink(RCX=tagged target, RDX=tagged link) -> tagged bool
        $asm->label('rt_fs_symlink');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->callIndirectRip('GetFileAttributesA');
        $asm->movRR(X64::R11, X64::RAX);
        $asm->andImm(X64::R11, 0x10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_fs_symlink_file');
        $asm->movImm(X64::R8, 1);
        $asm->jmp('rt_fs_symlink_call');
        $asm->label('rt_fs_symlink_file');
        $asm->zero(X64::R8);
        $asm->label('rt_fs_symlink_call');
        $asm->movRFromBp(X64::R10, -16);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RDX, X64::R10, 16);
        $asm->callIndirectRip('CreateSymbolicLinkA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_symlink_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_fs_symlink_done');
        $asm->label('rt_fs_symlink_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_symlink_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_link(RCX=tagged target, RDX=tagged link) -> tagged bool
        $asm->label('rt_fs_hardlink');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromBp(X64::R10, -16);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RDX, X64::R10, 16);
        $asm->zero(X64::R8);
        $asm->callIndirectRip('CreateHardLinkA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_hardlink_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_fs_hardlink_done');
        $asm->label('rt_fs_hardlink_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_hardlink_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_readlink: not supported on Windows.
        $asm->label('rt_fs_readlink');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();

        // rt_fs_disk_free(RCX=tagged path) -> tagged float | FALSE_
        $asm->label('rt_fs_disk_free');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->lea(X64::RDX, X64::RBP, -16);
        $asm->lea(X64::R8, X64::RBP, -24);
        $asm->lea(X64::R9, X64::RBP, -32);
        $asm->callIndirectRip('GetDiskFreeSpaceExA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_disk_free_fail');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->cvtsi2sd(X64::XMM0, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_float');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_fs_disk_free_done');
        $asm->label('rt_fs_disk_free_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_disk_free_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_access(RCX=tagged path, RDX=mode raw 2=W,4=R) -> tagged bool
        $asm->label('rt_fs_access');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->callIndirectRip('GetFileAttributesA');
        $asm->movImm(X64::R10, 0xFFFFFFFF);
        $asm->andRR(X64::RAX, X64::R10);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_fs_access_no');
        $asm->movRFromBp(X64::R10, -16);
        $asm->sarImm(X64::R10, 1);
        $asm->andImm(X64::R10, 2);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_fs_access_yes');
        $asm->andImm(X64::RAX, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_fs_access_no');
        $asm->label('rt_fs_access_yes');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_fs_access_done');
        $asm->label('rt_fs_access_no');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_access_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_atime / rt_fs_ctime: GetFileAttributesExA FILETIME fields.
        // WIN32_FILE_ATTRIBUTE_DATA at RBP-80: creation +4 (=-76), access
        // +12 (=-68), write +20 (=-60); each FILETIME is a little-endian qword.
        foreach ([['rt_fs_atime', -68], ['rt_fs_ctime', -76]] as $entry) {
            [$label, $off] = $entry;
            $asm->label($label);
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 128);
            $asm->movToBp(-8, X64::RCX);
            $asm->movRFromBp(X64::R10, -8);
            $asm->lea(X64::RCX, X64::R10, 16);
            $asm->movImm(X64::RDX, 0);
            $asm->lea(X64::R8, X64::RBP, -80);
            $asm->callIndirectRip('GetFileAttributesExA');
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je($label . '_fail');
            $asm->movRFromMem32(X64::R10, X64::RBP, $off);
            $asm->movImm(X64::R11, 116444736000000000);
            $asm->subRR(X64::R10, X64::R11);
            $asm->movImm(X64::R11, 10000000);
            $asm->movRR(X64::RAX, X64::R10);
            $asm->cqo();
            $asm->idiv(X64::R11);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->jmp($label . '_done');
            $asm->label($label . '_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->label($label . '_done');
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }

        // rt_fs_touch(RCX=tagged path, RDX=tagged mtime, R8=tagged atime) -> bool
        $asm->label('rt_fs_touch');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-24, X64::R8);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RCX, X64::R10, 16);        // lpFileName
        $asm->movImm(X64::RDX, 0x100);            // FILE_WRITE_ATTRIBUTES
        $asm->movImm(X64::R8, 7);                 // share read/write/delete
        $asm->zero(X64::R9);                      // lpSecurityAttributes
        $asm->movImm(X64::R10, 3);                // OPEN_EXISTING
        $asm->movToRsp32(32, X64::R10);
        $asm->movImm(X64::R10, 0x80);             // FILE_ATTRIBUTE_NORMAL
        $asm->movToRsp32(40, X64::R10);
        $asm->zero(X64::R10);                     // hTemplateFile
        $asm->movToRsp32(48, X64::R10);
        $asm->callIndirectRip('CreateFileA');
        $asm->movToBp(-48, X64::RAX);             // handle
        $asm->movImm(X64::R10, -1);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_fs_touch_fail');
        // FILETIME = (unix + 11644473600) * 10000000
        $asm->movRFromBp(X64::R10, -16);          // mtime
        $asm->sarImm(X64::R10, 1);
        $asm->movImm(X64::R11, 11644473600);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movImm(X64::R11, 10000000);
        $asm->imulRR(X64::R10, X64::R11);
        $asm->movToBp(-32, X64::R10);             // mtime FILETIME
        $asm->movRFromBp(X64::R10, -24);          // atime
        $asm->sarImm(X64::R10, 1);
        $asm->movImm(X64::R11, 11644473600);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movImm(X64::R11, 10000000);
        $asm->imulRR(X64::R10, X64::R11);
        $asm->movToBp(-40, X64::R10);             // atime FILETIME
        $asm->movRFromBp(X64::RCX, -48);
        $asm->zero(X64::RDX);                     // creation time unchanged
        $asm->lea(X64::R8, X64::RBP, -40);        // lpLastAccessTime
        $asm->lea(X64::R9, X64::RBP, -32);        // lpLastWriteTime
        $asm->callIndirectRip('SetFileTime');
        $asm->movToBp(-56, X64::RAX);
        $asm->movRFromBp(X64::RCX, -48);
        $asm->callIndirectRip('CloseHandle');
        $asm->movRFromBp(X64::RAX, -56);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_touch_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_fs_touch_done');
        $asm->label('rt_fs_touch_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_touch_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_disk_total: third GetDiskFreeSpaceExA out param (total bytes).
        $asm->label('rt_fs_disk_total');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->lea(X64::RDX, X64::RBP, -16);
        $asm->lea(X64::R8, X64::RBP, -24);
        $asm->lea(X64::R9, X64::RBP, -32);
        $asm->callIndirectRip('GetDiskFreeSpaceExA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_disk_total_fail');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->cvtsi2sd(X64::XMM0, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_float');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_fs_disk_total_done');
        $asm->label('rt_fs_disk_total_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_disk_total_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ------------------------------------------------------------------
    // ELF implementation
    // ------------------------------------------------------------------
    private static function emitElf(X64 $asm): void
    {
        // rt_fs_mtime(RCX=tagged path) -> tagged timestamp | FALSE_
        $asm->label('rt_fs_mtime');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 208);
        $asm->movRR(X64::RSI, X64::RCX);
        $asm->lea(X64::RSI, X64::RSI, 16);
        $asm->movImm(X64::RDI, -100);
        $asm->lea(X64::RDX, X64::RBP, -160);
        $asm->zero(X64::R10);
        $asm->movImm(X64::RAX, 262);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_fs_mtime_fail');
        $asm->movRFromMem32(X64::RAX, X64::RBP, -72);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_fs_mtime_done');
        $asm->label('rt_fs_mtime_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_mtime_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_perms
        $asm->label('rt_fs_perms');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 208);
        $asm->movRR(X64::RSI, X64::RCX);
        $asm->lea(X64::RSI, X64::RSI, 16);
        $asm->movImm(X64::RDI, -100);
        $asm->lea(X64::RDX, X64::RBP, -160);
        $asm->zero(X64::R10);
        $asm->movImm(X64::RAX, 262);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_fs_perms_fail');
        $asm->movRFromMem32(X64::RAX, X64::RBP, -136);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_fs_perms_done');
        $asm->label('rt_fs_perms_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_perms_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // owner / group
        foreach ([['rt_fs_owner', -132], ['rt_fs_group', -128]] as $pair) {
            $label = $pair[0];
            $off = $pair[1];
            $asm->label($label);
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 208);
            $asm->movRR(X64::RSI, X64::RCX);
            $asm->lea(X64::RSI, X64::RSI, 16);
            $asm->movImm(X64::RDI, -100);
            $asm->lea(X64::RDX, X64::RBP, -160);
            $asm->zero(X64::R10);
            $asm->movImm(X64::RAX, 262);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl($label . '_fail');
            $asm->movRFromMem32(X64::RAX, X64::RBP, $off);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->jmp($label . '_done');
            $asm->label($label . '_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->label($label . '_done');
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }

        // rt_fs_type: lstat-like (AT_SYMLINK_NOFOLLOW = 0x100)
        $asm->label('rt_fs_type');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 208);
        $asm->movRR(X64::RSI, X64::RCX);
        $asm->lea(X64::RSI, X64::RSI, 16);
        $asm->movImm(X64::RDI, -100);
        $asm->lea(X64::RDX, X64::RBP, -160);
        $asm->movImm(X64::R10, 0x100);
        $asm->movImm(X64::RAX, 262);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_fs_type_fail');
        $asm->movRFromMem32(X64::RAX, X64::RBP, -136);
        $asm->andImm(X64::RAX, 0xF000);
        $asm->cmpImm(X64::RAX, 0x8000);
        $asm->jne('rt_fs_type_d');
        $asm->leaRip(X64::RCX, 'ft_file');
        $asm->movImm(X64::RDX, 4);
        $asm->jmp('rt_fs_type_mk');
        $asm->label('rt_fs_type_d');
        $asm->cmpImm(X64::RAX, 0x4000);
        $asm->jne('rt_fs_type_l');
        $asm->leaRip(X64::RCX, 'ft_dir');
        $asm->movImm(X64::RDX, 3);
        $asm->jmp('rt_fs_type_mk');
        $asm->label('rt_fs_type_l');
        $asm->cmpImm(X64::RAX, 0xA000);
        $asm->jne('rt_fs_type_p');
        $asm->leaRip(X64::RCX, 'ft_link');
        $asm->movImm(X64::RDX, 4);
        $asm->jmp('rt_fs_type_mk');
        $asm->label('rt_fs_type_p');
        $asm->cmpImm(X64::RAX, 0x1000);
        $asm->jne('rt_fs_type_c');
        $asm->leaRip(X64::RCX, 'ft_fifo');
        $asm->movImm(X64::RDX, 4);
        $asm->jmp('rt_fs_type_mk');
        $asm->label('rt_fs_type_c');
        $asm->cmpImm(X64::RAX, 0x2000);
        $asm->jne('rt_fs_type_b');
        $asm->leaRip(X64::RCX, 'ft_char');
        $asm->movImm(X64::RDX, 4);
        $asm->jmp('rt_fs_type_mk');
        $asm->label('rt_fs_type_b');
        $asm->cmpImm(X64::RAX, 0x6000);
        $asm->jne('rt_fs_type_s');
        $asm->leaRip(X64::RCX, 'ft_block');
        $asm->movImm(X64::RDX, 5);
        $asm->jmp('rt_fs_type_mk');
        $asm->label('rt_fs_type_s');
        $asm->cmpImm(X64::RAX, 0xC000);
        $asm->jne('rt_fs_type_u');
        $asm->leaRip(X64::RCX, 'ft_socket');
        $asm->movImm(X64::RDX, 6);
        $asm->jmp('rt_fs_type_mk');
        $asm->label('rt_fs_type_u');
        $asm->leaRip(X64::RCX, 'ft_unknown');
        $asm->movImm(X64::RDX, 7);
        $asm->label('rt_fs_type_mk');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_fs_type_done');
        $asm->label('rt_fs_type_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_type_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_is_link
        $asm->label('rt_fs_is_link');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 208);
        $asm->movRR(X64::RSI, X64::RCX);
        $asm->lea(X64::RSI, X64::RSI, 16);
        $asm->movImm(X64::RDI, -100);
        $asm->lea(X64::RDX, X64::RBP, -160);
        $asm->movImm(X64::R10, 0x100);
        $asm->movImm(X64::RAX, 262);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_fs_is_link_no');
        $asm->movRFromMem32(X64::RAX, X64::RBP, -136);
        $asm->andImm(X64::RAX, 0xF000);
        $asm->cmpImm(X64::RAX, 0xA000);
        $asm->jne('rt_fs_is_link_no');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_fs_is_link_done');
        $asm->label('rt_fs_is_link_no');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_is_link_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_chmod(RCX=tagged path, RDX=tagged mode)
        $asm->label('rt_fs_chmod');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RDI, X64::R10, 16);
        $asm->movRR(X64::RSI, X64::RDX);
        $asm->sarImm(X64::RSI, 1);
        $asm->movImm(X64::RAX, 90);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_fs_chmod_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();
        $asm->label('rt_fs_chmod_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();

        // rt_fs_chown(RCX=tagged path, RDX=tagged uid): chown(92), gid unchanged
        $asm->label('rt_fs_chown');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RDI, X64::R10, 16);
        $asm->movRR(X64::RSI, X64::RDX);
        $asm->sarImm(X64::RSI, 1);
        $asm->movImm(X64::RDX, -1);
        $asm->movImm(X64::RAX, 92);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_fs_chown_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();
        $asm->label('rt_fs_chown_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();

        // rt_fs_umask(RCX=tagged mode, -1 means query)
        $asm->label('rt_fs_umask');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->sarImm(X64::R10, 1);
        $asm->cmpImm(X64::R10, -1);
        $asm->jne('rt_fs_umask_set');
        $asm->zero(X64::RDI);
        $asm->movImm(X64::RAX, 95);
        $asm->syscall();
        $asm->movRR(X64::R11, X64::RAX);
        $asm->movRR(X64::RDI, X64::RAX);
        $asm->movImm(X64::RAX, 95);
        $asm->syscall();
        $asm->movRR(X64::RAX, X64::R11);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_fs_umask_set');
        $asm->movRR(X64::RDI, X64::R10);
        $asm->movImm(X64::RAX, 95);
        $asm->syscall();
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();

        // rt_fs_symlink(RCX=target, RDX=link)
        $asm->label('rt_fs_symlink');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RDI, X64::R10, 16);
        $asm->movRR(X64::R11, X64::RDX);
        $asm->lea(X64::RSI, X64::R11, 16);
        $asm->movImm(X64::RAX, 88);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_fs_symlink_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();
        $asm->label('rt_fs_symlink_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();

        // rt_fs_hardlink(RCX=target, RDX=link)
        $asm->label('rt_fs_hardlink');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RDI, X64::R10, 16);
        $asm->movRR(X64::R11, X64::RDX);
        $asm->lea(X64::RSI, X64::R11, 16);
        $asm->movImm(X64::RAX, 86);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_fs_hardlink_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();
        $asm->label('rt_fs_hardlink_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();

        // rt_fs_readlink(RCX=tagged path) -> tagged string | FALSE_
        $asm->label('rt_fs_readlink');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 4160);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RDI, X64::R10, 16);
        $asm->lea(X64::RSI, X64::RBP, -4128);
        $asm->movImm(X64::RDX, 4096);
        $asm->movImm(X64::RAX, 89);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_fs_readlink_fail');
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->lea(X64::RCX, X64::RBP, -4128);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_fs_readlink_done');
        $asm->label('rt_fs_readlink_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_readlink_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_disk_free(RCX=tagged path) -> tagged float | FALSE_
        $asm->label('rt_fs_disk_free');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 256);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RDI, X64::R10, 16);
        $asm->lea(X64::RSI, X64::RBP, -192);
        $asm->movImm(X64::RAX, 137);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_fs_disk_free_fail');
        $asm->movRFromMem32(X64::RAX, X64::RBP, -184); // f_bsize
        $asm->movRFromMem32(X64::R10, X64::RBP, -160); // f_bavail
        $asm->imulRR(X64::RAX, X64::R10);
        $asm->cvtsi2sd(X64::XMM0, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_float');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_fs_disk_free_done');
        $asm->label('rt_fs_disk_free_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_disk_free_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_access(RCX=tagged path, RDX=mode raw): access(21)
        $asm->label('rt_fs_access');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RDI, X64::R10, 16);
        $asm->movRR(X64::RSI, X64::RDX);
        $asm->sarImm(X64::RSI, 1);
        $asm->movImm(X64::RAX, 21);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_fs_access_no');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();
        $asm->label('rt_fs_access_no');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();

        // rt_fs_atime (stat+72 -> RBP-88) / rt_fs_ctime (stat+104 -> RBP-56)
        foreach ([['rt_fs_atime', -88], ['rt_fs_ctime', -56]] as $entry) {
            [$label, $off] = $entry;
            $asm->label($label);
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 208);
            $asm->movRR(X64::RSI, X64::RCX);
            $asm->lea(X64::RSI, X64::RSI, 16);
            $asm->movImm(X64::RDI, -100);
            $asm->lea(X64::RDX, X64::RBP, -160);
            $asm->zero(X64::R10);
            $asm->movImm(X64::RAX, 262);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl($label . '_fail');
            $asm->movRFromMem32(X64::RAX, X64::RBP, $off);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->jmp($label . '_done');
            $asm->label($label . '_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->label($label . '_done');
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }

        // rt_fs_touch(RCX=tagged path, RDX=tagged mtime, R8=tagged atime) -> bool
        $asm->label('rt_fs_touch');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        $asm->movToBp(-16, X64::RDX);               // mtime
        $asm->movToBp(-24, X64::R8);                // atime
        $asm->movRR(X64::RSI, X64::RCX);
        $asm->lea(X64::RSI, X64::RSI, 16);          // path
        $asm->movImm(X64::RDI, -100);               // AT_FDCWD
        // times[0] = atime at RBP-64, times[1] = mtime at RBP-48 (16 bytes each)
        $asm->movRFromBp(X64::RAX, -24);
        $asm->sarImm(X64::RAX, 1);
        $asm->movToBp(-64, X64::RAX);
        $asm->zero(X64::R10);
        $asm->movToBp(-56, X64::R10);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->sarImm(X64::RAX, 1);
        $asm->movToBp(-48, X64::RAX);
        $asm->movToBp(-40, X64::R10);
        $asm->lea(X64::RDX, X64::RBP, -64);
        $asm->zero(X64::R10);                       // flags
        $asm->movImm(X64::RAX, 280);                // utimensat
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_fs_touch_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_fs_touch_done');
        $asm->label('rt_fs_touch_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_touch_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_fs_disk_total: f_bsize * f_blocks from statfs (137).
        $asm->label('rt_fs_disk_total');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 256);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RDI, X64::R10, 16);
        $asm->lea(X64::RSI, X64::RBP, -192);
        $asm->movImm(X64::RAX, 137);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_fs_disk_total_fail');
        $asm->movRFromMem32(X64::RAX, X64::RBP, -184); // f_bsize
        $asm->movRFromMem32(X64::R10, X64::RBP, -176); // f_blocks
        $asm->imulRR(X64::RAX, X64::R10);
        $asm->cvtsi2sd(X64::XMM0, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_float');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_fs_disk_total_done');
        $asm->label('rt_fs_disk_total_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_disk_total_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }
}
