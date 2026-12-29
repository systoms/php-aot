<?php

namespace Aot\Compiler;

use Aot\Backend\X64;

/**
 * Shell command execution runtime helper.
 *
 * rt_proc_run(tagged command string in RCX) -> tagged stdout string | FALSE_
 * Exit status is stored (raw int) in __aot_proc_exit_raw, read back through
 * rt_proc_last_exit() -> tagged int.
 *
 * PE: GetTempFileNameA + CreateProcessA (cmd.exe /c "<cmd>") with stdout
 *     redirected to a temporary file through STARTUPINFO handles; the file is
 *     read back after the process exits and deleted.
 * ELF: pipe(22) + fork(57) + dup2(33) + execve(59, "/bin/sh", "-c", cmd) in
 *     the child, parent drains the pipe, then wait4(61) collects the status.
 */
final class ProcRuntime
{
    public static function emit(X64 $asm, DataSection $data, string $target): void
    {
        if (!$data->has('__aot_proc_exit_raw')) {
            $data->add(str_repeat("\0", 8), '__aot_proc_exit_raw');
        }
        if ($target === 'elf') {
            self::emitElf($asm, $data);
        } else {
            self::emitPe($asm, $data);
        }

        $asm->label('rt_proc_last_exit');
        $asm->leaRip(X64::R10, '__aot_proc_exit_raw');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->shlImm(X64::R10, 1);
        $asm->orImm(X64::R10, 1);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->ret();
    }

    // ------------------------------------------------------------------
    // PE implementation
    // ------------------------------------------------------------------
    private static function emitPe(X64 $asm, DataSection $data): void
    {
        $data->addCString('cmd.exe /c "', 'proc_cmd_prefix');
        $data->addCString('aot', 'proc_tmp_prefix');

        // Stack layout (rbp-relative, frame 1024 bytes):
        //   -8   tagged command string
        //   -16  temp file handle
        //   -24  command line buffer pointer
        //   -32  exit code (DWORD out)
        //   -40  command byte length
        //   -48  file size
        //   -56  raw read buffer pointer
        //   -64  bytes read (DWORD out, 8 bytes zeroed)
        //   -72  result tagged string
        //   -224 STARTUPINFOA (104 bytes: -224..-121)
        //   -248 PROCESS_INFORMATION (24 bytes: -248..-225)
        //   -512 temp directory buffer (260 bytes: -512..-253)
        //   -784 temp file path buffer (260 bytes: -784..-525)
        $asm->label('rt_proc_run');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 1024);
        $asm->movToBp(-8, X64::RCX);

        // GetTempPathA(260, tempDir)
        $asm->movImm(X64::RCX, 260);
        $asm->lea(X64::RDX, X64::RBP, -512);
        $asm->callIndirectRip('GetTempPathA');

        // GetTempFileNameA(tempDir, "aot", 0, tempFile)
        $asm->lea(X64::RCX, X64::RBP, -512);
        $asm->leaRip(X64::RDX, 'proc_tmp_prefix');
        $asm->zero(X64::R8);
        $asm->lea(X64::R9, X64::RBP, -784);
        $asm->callIndirectRip('GetTempFileNameA');

        // CreateFileA(tempFile, GENERIC_READ|GENERIC_WRITE, share=3, NULL,
        //             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)
        $asm->lea(X64::RCX, X64::RBP, -784);
        $asm->movImm(X64::RDX, 0xC0000000);
        $asm->movImm(X64::R8, 3);
        $asm->zero(X64::R9);
        $asm->movImm(X64::R10, 3);
        $asm->movToRsp32(32, X64::R10);
        $asm->movImm(X64::R10, 0x80);
        $asm->movToRsp32(40, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToRsp32(48, X64::R10);
        $asm->callIndirectRip('CreateFileA');
        $asm->movImm(X64::R10, -1);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('pr_pe_fail_no_file');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('pr_pe_fail_no_file');
        $asm->movToBp(-16, X64::RAX);

        // Make the file handle inheritable so cmd.exe can write to it.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->movImm(X64::RDX, 1);
        $asm->movImm(X64::R8, 1);
        $asm->callIndirectRip('SetHandleInformation');

        // Build command line: 'cmd.exe /c "' + cmd + '"' + NUL
        $asm->movRFromBp(X64::R10, -8);              // tagged string
        $asm->movRFromMem32(X64::R11, X64::R10, 8);  // length
        $asm->movToBp(-40, X64::R11);
        $asm->movRR(X64::RCX, X64::R11);
        $asm->addImm(X64::RCX, 14);                  // 12 prefix + quote + NUL
        $asm->call('rt_alloc');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('pr_pe_fail_close');
        $asm->movToBp(-24, X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->leaRip(X64::RDX, 'proc_cmd_prefix');
        $asm->movImm(X64::R8, 12);
        $asm->call('rt_os_memcpy');
        $asm->movRFromBp(X64::RCX, -24);
        $asm->addImm(X64::RCX, 12);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RDX, X64::R10, 16);
        $asm->movRFromBp(X64::R8, -40);
        $asm->call('rt_os_memcpy');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -40);
        $asm->addRR(X64::R10, X64::R11);
        $asm->addImm(X64::R10, 12);
        $asm->movByteImm(X64::R10, 0, 0x22);         // closing quote
        $asm->movByteImm(X64::R10, 1, 0);

        // Zero STARTUPINFOA (104 bytes = 13 qwords)
        $asm->lea(X64::R10, X64::RBP, -224);
        $asm->zero(X64::R11);
        for ($off = 0; $off <= 96; $off += 8) {
            $asm->movMem32FromR(X64::R10, $off, X64::R11);
        }
        $asm->movImm(X64::R11, 104);
        $asm->movMem32FromR(X64::R10, 0, X64::R11);       // cb
        $asm->movImm(X64::R11, 0x100);
        $asm->movMem32FromR(X64::R10, 60, X64::R11);      // STARTF_USESTDHANDLES
        // hStdInput = GetStdHandle(-10)
        $asm->movImm(X64::RCX, -10);
        $asm->callIndirectRip('GetStdHandle');
        $asm->lea(X64::R10, X64::RBP, -224);
        $asm->movMem32FromR(X64::R10, 80, X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->movImm(X64::RDX, 1);
        $asm->movImm(X64::R8, 1);
        $asm->callIndirectRip('SetHandleInformation');
        // hStdOutput = temp file handle
        $asm->movRFromBp(X64::RAX, -16);
        $asm->lea(X64::R10, X64::RBP, -224);
        $asm->movMem32FromR(X64::R10, 88, X64::RAX);
        // hStdError = GetStdHandle(-12)
        $asm->movImm(X64::RCX, -12);
        $asm->callIndirectRip('GetStdHandle');
        $asm->lea(X64::R10, X64::RBP, -224);
        $asm->movMem32FromR(X64::R10, 96, X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->movImm(X64::RDX, 1);
        $asm->movImm(X64::R8, 1);
        $asm->callIndirectRip('SetHandleInformation');

        // CreateProcessA(NULL, cmdLine, NULL, NULL, TRUE, 0, NULL, NULL,
        //                &startupInfo, &procInfo)
        $asm->zero(X64::RCX);
        $asm->movRFromBp(X64::RDX, -24);
        $asm->zero(X64::R8);
        $asm->zero(X64::R9);
        $asm->movImm(X64::R10, 1);
        $asm->movToRsp32(32, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToRsp32(40, X64::R10);
        $asm->movToRsp32(48, X64::R10);
        $asm->movToRsp32(56, X64::R10);
        $asm->lea(X64::R10, X64::RBP, -224);
        $asm->movToRsp32(64, X64::R10);
        $asm->lea(X64::R10, X64::RBP, -248);
        $asm->movToRsp32(72, X64::R10);
        $asm->callIndirectRip('CreateProcessA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('pr_pe_fail_close');

        // Close thread handle, wait for process, get exit code, close process.
        $asm->movRFromBp(X64::RCX, -240);
        $asm->callIndirectRip('CloseHandle');
        $asm->movRFromBp(X64::RCX, -248);
        $asm->movImm(X64::RDX, 0xFFFFFFFF);
        $asm->callIndirectRip('WaitForSingleObject');
        $asm->movRFromBp(X64::RCX, -248);
        $asm->lea(X64::RDX, X64::RBP, -32);
        $asm->callIndirectRip('GetExitCodeProcess');
        $asm->movRFromBp(X64::RCX, -248);
        $asm->callIndirectRip('CloseHandle');

        // Read back the captured output.
        $asm->movRFromBp(X64::RCX, -16);
        $asm->zero(X64::RDX);
        $asm->zero(X64::R8);
        $asm->zero(X64::R9);
        $asm->callIndirectRip('SetFilePointer');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->zero(X64::RDX);
        $asm->callIndirectRip('GetFileSize');
        $asm->movToBp(-48, X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->addImm(X64::RCX, 1);
        $asm->call('rt_alloc');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('pr_pe_fail_close');
        $asm->movToBp(-56, X64::RAX);
        $asm->zero(X64::R10);
        $asm->movToBp(-64, X64::R10);
        $asm->movRFromBp(X64::RCX, -16);
        $asm->movRFromBp(X64::RDX, -56);
        $asm->movRFromBp(X64::R8, -48);
        $asm->lea(X64::R9, X64::RBP, -64);
        $asm->zero(X64::R10);
        $asm->movToRsp32(32, X64::R10);
        $asm->callIndirectRip('ReadFile');
        $asm->movRFromBp(X64::RCX, -56);
        $asm->movRFromBp(X64::RDX, -64);
        $asm->call('rt_new_string');
        $asm->movToBp(-72, X64::RAX);

        $asm->movRFromBp(X64::RCX, -16);
        $asm->callIndirectRip('CloseHandle');
        $asm->lea(X64::RCX, X64::RBP, -784);
        $asm->callIndirectRip('DeleteFileA');

        $asm->movRFromBp(X64::R10, -32);
        $asm->leaRip(X64::R11, '__aot_proc_exit_raw');
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movRFromBp(X64::RAX, -72);
        $asm->jmp('pr_pe_done');

        $asm->label('pr_pe_fail_close');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->callIndirectRip('CloseHandle');
        $asm->lea(X64::RCX, X64::RBP, -784);
        $asm->callIndirectRip('DeleteFileA');
        $asm->label('pr_pe_fail_no_file');
        $asm->movImm(X64::R10, 1);
        $asm->leaRip(X64::R11, '__aot_proc_exit_raw');
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('pr_pe_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ------------------------------------------------------------------
    // ELF implementation
    // ------------------------------------------------------------------
    private static function emitElf(X64 $asm, DataSection $data): void
    {
        $data->addCString('/bin/sh', 'proc_sh');
        $data->addCString('-c', 'proc_c');

        // Stack layout (frame 4608 bytes):
        //   -8   tagged command string
        //   -16  read fd
        //   -24  child pid
        //   -32  wait status (int out)
        //   -40  output buffer pointer
        //   -48  output length
        //   -56  output capacity
        //   -64  pipe fds[0] (4 bytes) / fds[1] at -60
        //   -72  chunk length
        //   -80  new total length
        //   -88  new capacity
        //   -96  new buffer pointer
        //   -4200..-105: 4096-byte read chunk buffer
        $asm->label('rt_proc_run');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 4608);
        $asm->movToBp(-8, X64::RCX);

        // pipe(fds)
        $asm->lea(X64::RDI, X64::RBP, -64);
        $asm->movImm(X64::RAX, 22);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('pr_elf_fail_false');

        // fork()
        $asm->movImm(X64::RAX, 57);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('pr_elf_child');
        $asm->jl('pr_elf_fail_closeboth');
        $asm->movToBp(-24, X64::RAX);

        // Parent: close write end, remember read end.
        $asm->movR32FromMem32(X64::RDI, X64::RBP, -60);
        $asm->movImm(X64::RAX, 3);
        $asm->syscall();
        $asm->movR32FromMem32(X64::R10, X64::RBP, -64);
        $asm->movToBp(-16, X64::R10);

        // Initial 4096-byte output buffer.
        $asm->movImm(X64::RCX, 4096);
        $asm->call('rt_alloc');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('pr_elf_fail_false');
        $asm->movToBp(-40, X64::RAX);
        $asm->movImm(X64::R10, 4096);
        $asm->movToBp(-56, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToBp(-48, X64::R10);

        $asm->label('pr_elf_notify_loop');
        $asm->movImm(X64::RAX, 0);
        $asm->movRFromBp(X64::RDI, -16);
        $asm->lea(X64::RSI, X64::RBP, -4200);
        $asm->movImm(X64::RDX, 4096);
        $asm->syscall();
        $asm->cmpImm(X64::RAX, 0);
        $asm->jle('pr_elf_read_done');
        $asm->movToBp(-72, X64::RAX);
        $asm->movRFromBp(X64::R10, -48);
        $asm->addRR(X64::R10, X64::RAX);
        $asm->movToBp(-80, X64::R10);
        $asm->movRFromBp(X64::R11, -56);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jle('pr_elf_do_copy');
        $asm->movRR(X64::R12, X64::R11);
        $asm->label('pr_elf_grow_loop');
        $asm->addRR(X64::R12, X64::R12);
        $asm->cmpRR(X64::R12, X64::R10);
        $asm->jl('pr_elf_grow_loop');
        $asm->movToBp(-88, X64::R12);
        $asm->movRR(X64::RCX, X64::R12);
        $asm->call('rt_alloc');
        $asm->movToBp(-96, X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -40);
        $asm->movRFromBp(X64::R8, -48);
        $asm->call('rt_os_memcpy');
        $asm->movRFromBp(X64::RAX, -96);
        $asm->movToBp(-40, X64::RAX);
        $asm->movRFromBp(X64::R10, -88);
        $asm->movToBp(-56, X64::R10);
        $asm->label('pr_elf_do_copy');
        $asm->movRFromBp(X64::RCX, -40);
        $asm->movRFromBp(X64::R10, -48);
        $asm->addRR(X64::RCX, X64::R10);
        $asm->lea(X64::RDX, X64::RBP, -4200);
        $asm->movRFromBp(X64::R8, -72);
        $asm->call('rt_os_memcpy');
        $asm->movRFromBp(X64::R10, -80);
        $asm->movToBp(-48, X64::R10);
        $asm->jmp('pr_elf_notify_loop');

        $asm->label('pr_elf_read_done');
        $asm->movRFromBp(X64::RDI, -16);
        $asm->movImm(X64::RAX, 3);
        $asm->syscall();
        // wait4(pid, &status, 0, NULL)
        $asm->movRFromBp(X64::RDI, -24);
        $asm->lea(X64::RSI, X64::RBP, -32);
        $asm->zero(X64::RDX);
        $asm->zero(X64::R10);
        $asm->movImm(X64::RAX, 61);
        $asm->syscall();
        $asm->movRFromBp(X64::R10, -32);
        $asm->shrImm(X64::R10, 8);
        $asm->andImm(X64::R10, 0xFF);
        $asm->leaRip(X64::R11, '__aot_proc_exit_raw');
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movRFromBp(X64::RCX, -40);
        $asm->movRFromBp(X64::RDX, -48);
        $asm->call('rt_new_string');
        $asm->jmp('pr_elf_done');

        $asm->label('pr_elf_child');
        // close read end
        $asm->movR32FromMem32(X64::RDI, X64::RBP, -64);
        $asm->movImm(X64::RAX, 3);
        $asm->syscall();
        // dup2(write end, 1)
        $asm->movR32FromMem32(X64::RDI, X64::RBP, -60);
        $asm->movImm(X64::RSI, 1);
        $asm->movImm(X64::RAX, 33);
        $asm->syscall();
        // close write end
        $asm->movR32FromMem32(X64::RDI, X64::RBP, -60);
        $asm->movImm(X64::RAX, 3);
        $asm->syscall();
        // Copy command bytes onto the stack with a trailing NUL.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R11, X64::R10, 8);
        $asm->movRR(X64::R12, X64::R11);
        $asm->addImm(X64::R12, 16);
        $asm->andImm(X64::R12, -16);
        $asm->subRR(X64::RSP, X64::R12);
        $asm->movRR(X64::RCX, X64::RSP);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RDX, X64::R10, 16);
        $asm->movRR(X64::R8, X64::R11);
        $asm->call('rt_os_memcpy');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R11, X64::R10, 8);
        $asm->movRR(X64::R10, X64::RSP);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movByteImm(X64::R10, 0, 0);
        // argv = ["/bin/sh", "-c", cmd, NULL]
        $asm->movRR(X64::R12, X64::RSP);
        $asm->zero(X64::RAX);
        $asm->push(X64::RAX);
        $asm->push(X64::R12);
        $asm->leaRip(X64::RAX, 'proc_c');
        $asm->push(X64::RAX);
        $asm->leaRip(X64::RAX, 'proc_sh');
        $asm->push(X64::RAX);
        $asm->movRR(X64::RSI, X64::RSP);
        $asm->leaRip(X64::RDI, 'proc_sh');
        $asm->leaRip(X64::R10, '__aot_envp');
        $asm->movRFromMem0(X64::RDX, X64::R10);
        $asm->movImm(X64::RAX, 59);
        $asm->syscall();
        // execve failure
        $asm->movImm(X64::RDI, 127);
        $asm->movImm(X64::RAX, 60);
        $asm->syscall();

        $asm->label('pr_elf_fail_closeboth');
        $asm->movR32FromMem32(X64::RDI, X64::RBP, -64);
        $asm->movImm(X64::RAX, 3);
        $asm->syscall();
        $asm->movR32FromMem32(X64::RDI, X64::RBP, -60);
        $asm->movImm(X64::RAX, 3);
        $asm->syscall();
        $asm->label('pr_elf_fail_false');
        $asm->movImm(X64::R10, 1);
        $asm->leaRip(X64::R11, '__aot_proc_exit_raw');
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('pr_elf_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }
}
