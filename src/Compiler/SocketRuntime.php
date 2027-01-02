<?php

namespace Aot\Compiler;

use Aot\Backend\X64;

/**
 * Native TCP/UDP socket primitives emitted as x86-96 machine code.
 *
 * PE uses Winsock 2 (ws2_32.dll); ELF uses direct Linux syscalls (no libc).
 * Sockets are represented as tagged small integers ((raw<<1)|1) on both
 * targets, so PHP-level code treats them uniformly. All helpers take/return
 * tagged values and record OS errors in __aot_sock_errno.
 *
 * Win64 ABI: RCX,RDX,R8,R9 carry the first four args; RAX returns.
 * Framed helpers (push rbp) are 16-byte aligned at CALL sites and reserve
 * 32 bytes of Win64 shadow space plus locals.
 */
final class SocketRuntime
{
    /** PE imports required by the socket helpers. */
    public static function imports(string $target): array
    {
        if ($target === 'elf') return [];
        return [
            'WSAStartup'      => 'ws2_32.dll',
            'WSAGetLastError' => 'ws2_32.dll',
            'socket'          => 'ws2_32.dll',
            'closesocket'     => 'ws2_32.dll',
            'bind'            => 'ws2_32.dll',
            'listen'          => 'ws2_32.dll',
            'accept'          => 'ws2_32.dll',
            'connect'         => 'ws2_32.dll',
            'send'            => 'ws2_32.dll',
            'recv'            => 'ws2_32.dll',
            'sendto'          => 'ws2_32.dll',
            'recvfrom'        => 'ws2_32.dll',
            'setsockopt'      => 'ws2_32.dll',
            'getsockopt'      => 'ws2_32.dll',
            'shutdown'        => 'ws2_32.dll',
            'WSAPoll'         => 'ws2_32.dll',
        ];
    }

    /** Emit globals and native socket helpers. */
    public static function emit(X64 $asm, DataSection $data, string $target): void
    {
        if (!$data->has('__aot_sock_errno')) $data->add(pack('q', 1), '__aot_sock_errno'); // tagged int 0
        if (!$data->has('__aot_wsa_ready')) $data->add(str_repeat("\0", 8), '__aot_wsa_ready');
        if (!$data->has('__aot_sock_peer')) $data->add(str_repeat("\0", 32), '__aot_sock_peer');
        if (!$data->has('__aot_sock_peer_len')) $data->add(str_repeat("\0", 8), '__aot_sock_peer_len');
        // Persistent Linux epoll instance (created lazily by rt_sock_poll).
        if (!$data->has('__aot_epoll_fd')) $data->add(str_repeat("\0", 8), '__aot_epoll_fd');

        self::emitInit($asm, $target);
        self::emitOpen($asm, $target);
        self::emitClose($asm, $target);
        self::emitBindConnect($asm, $target);
        self::emitListen($asm, $target);
        self::emitAccept($asm, $target);
        self::emitSend($asm, $target);
        self::emitRecv($asm, $target);
        self::emitSendTo($asm, $target);
        self::emitRecvFrom($asm, $target);
        self::emitPeerByte($asm, $target);
        self::emitSetSockOpt($asm, $target);
        self::emitGetSockOpt($asm, $target);
        self::emitPoll($asm, $target);
        self::emitShutdown($asm, $target);
        self::emitLastError($asm);
    }

    // ---- machine-code emission utilities ---------------------------------

    private static function prologue(X64 $asm, int $frame): void
    {
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->push(X64::R12);
        $asm->push(X64::R13);
        $asm->push(X64::R14);
        $asm->push(X64::R15);
        $asm->subImm(X64::RSP, $frame);
        $asm->movToBp(-64, X64::R9);
        $asm->movToBp(-72, X64::R11);
        $asm->movToBp(-80, X64::RSI);
        $asm->movToBp(-88, X64::RDI);
    }

    private static function epilogue(X64 $asm): void
    {
        $asm->movRFromBp(X64::R9, -64);
        $asm->movRFromBp(X64::R11, -72);
        $asm->movRFromBp(X64::RSI, -80);
        $asm->movRFromBp(X64::RDI, -88);
        $asm->lea(X64::RSP, X64::RBP, -32);
        $asm->pop(X64::R15);
        $asm->pop(X64::R14);
        $asm->pop(X64::R13);
        $asm->pop(X64::R12);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** Verify a tagged small integer and put its raw value into $dst. */
    private static function untagInt(X64 $asm, int $src, int $dst, string $fail): void
    {
        $asm->movRR($dst, $src);
        $asm->testRR($dst, $dst);
        $asm->je($fail);
        $asm->movRR(X64::RAX, $dst);
        $asm->andImm(X64::RAX, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je($fail);
        $asm->subImm($dst, 1);
        $asm->sarImm($dst, 1);
    }

    /** Verify a tagged string and put its byte pointer/length into $ptr/$len. */
    private static function strPtr(X64 $asm, int $src, int $ptr, int $len, string $fail): void
    {
        $asm->testRR($src, $src);
        $asm->je($fail);
        $asm->movRR(X64::RAX, $src);
        $asm->andImm(X64::RAX, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne($fail);
        $asm->movRFromMem0(X64::RAX, $src);
        $asm->cmpImm(X64::RAX, Value::TYPE_STRING);
        $asm->jne($fail);
        $asm->movRFromMem($len, $src, 8);
        $asm->lea($ptr, $src, 16);
    }

    private static function tagRax(X64 $asm): void
    {
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
    }

    /** Store tagged -RAX (positive Linux errno) into __aot_sock_errno. */
    private static function errnoSyscall(X64 $asm): void
    {
        $asm->neg(X64::RAX);
        self::tagRax($asm);
        $asm->leaRip(X64::R10, '__aot_sock_errno');
        $asm->movMem0FromR(X64::R10, X64::RAX);
    }

    /** Store tagged WSAGetLastError() into __aot_sock_errno. */
    private static function errnoWsa(X64 $asm): void
    {
        $asm->subImm(X64::RSP, 32);
        $asm->callIndirectRip('WSAGetLastError');
        $asm->addImm(X64::RSP, 32);
        self::tagRax($asm);
        $asm->leaRip(X64::R10, '__aot_sock_errno');
        $asm->movMem0FromR(X64::R10, X64::RAX);
    }

    private static function clearErrno(X64 $asm): void
    {
        // Preserve RAX: success paths return the syscall/API result in RAX.
        $asm->leaRip(X64::R11, '__aot_sock_errno');
        $asm->zero(X64::R10);
        $asm->shlImm(X64::R10, 1);
        $asm->orImm(X64::R10, 1);
        $asm->movMem0FromR(X64::R11, X64::R10);
    }

    // ---- helpers ---------------------------------------------------------

    private static function emitInit(X64 $asm, string $target): void
    {
        $asm->label('rt_sock_init');
        if ($target === 'elf') {
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->ret();
            return;
        }
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 480);
        $asm->leaRip(X64::R10, '__aot_wsa_ready');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_sock_init_ok');
        $asm->movImm(X64::RCX, 0x0202);          // MAKEWORD(2,2)
        $asm->lea(X64::RDX, X64::RBP, -424);     // WSADATA (408 bytes)
        $asm->callIndirectRip('WSAStartup');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_sock_init_fail');
        $asm->leaRip(X64::R10, '__aot_wsa_ready');
        $asm->movImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->label('rt_sock_init_ok');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_sock_init_done');
        $asm->label('rt_sock_init_fail');
        self::errnoWsa($asm);
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_sock_init_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** rt_sock_open(domain, type, protocol) -> tagged fd | false */
    private static function emitOpen(X64 $asm, string $target): void
    {
        $asm->label('rt_sock_open');
        self::prologue($asm, 224);
        if ($target === 'pe') {
            self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_open_fail');
            self::untagInt($asm, X64::RDX, X64::R11, 'rt_sock_open_fail');
            self::untagInt($asm, X64::R8, X64::R12, 'rt_sock_open_fail');
            $asm->movToBp(-96, X64::R10);
            $asm->movToBp(-104, X64::R11);
            $asm->movToBp(-112, X64::R12);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_sock_init');
            $asm->addImm(X64::RSP, 32);
            $asm->cmpImm(X64::RAX, Value::TRUE_);
            $asm->jne('rt_sock_open_fail');
            $asm->movRFromBp(X64::RCX, -96);
            $asm->movRFromBp(X64::RDX, -104);
            $asm->movRFromBp(X64::R8, -112);
            $asm->callIndirectRip('socket');
            $asm->movImm(X64::R10, -1);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je('rt_sock_open_err');
        } else {
            self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_open_fail');
            self::untagInt($asm, X64::RDX, X64::R11, 'rt_sock_open_fail');
            self::untagInt($asm, X64::R8, X64::R12, 'rt_sock_open_fail');
            $asm->movRR(X64::RDI, X64::R10);
            $asm->movRR(X64::RSI, X64::R11);
            $asm->movRR(X64::RDX, X64::R12);
            $asm->movImm(X64::RAX, 41);          // SYS_socket
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_sock_open_err');
        }
        self::clearErrno($asm);
        self::tagRax($asm);
        $asm->jmp('rt_sock_open_done');
        $asm->label('rt_sock_open_err');
        if ($target === 'pe') self::errnoWsa($asm);
        else self::errnoSyscall($asm);
        $asm->label('rt_sock_open_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_sock_open_done');
        self::epilogue($asm);
    }

    /** rt_sock_close(fd) -> bool */
    private static function emitClose(X64 $asm, string $target): void
    {
        $asm->label('rt_sock_close');
        self::prologue($asm, 192);
        self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_close_fail');
        $asm->movToBp(-96, X64::R10);
        if ($target === 'pe') {
            $asm->movRR(X64::RCX, X64::R10);
            $asm->callIndirectRip('closesocket');
            $asm->movImm(X64::R10, 0xFFFFFFFF);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je('rt_sock_close_err');
        } else {
            $asm->movRR(X64::RDI, X64::R10);
            $asm->movImm(X64::RAX, 3);           // SYS_close
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_sock_close_err');
        }
        self::clearErrno($asm);
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_sock_close_done');
        $asm->label('rt_sock_close_err');
        if ($target === 'pe') self::errnoWsa($asm);
        else self::errnoSyscall($asm);
        $asm->label('rt_sock_close_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_sock_close_done');
        self::epilogue($asm);
    }

    /** rt_sock_bind(fd, sockaddr) / rt_sock_connect(fd, sockaddr) -> bool */
    private static function emitBindConnect(X64 $asm, string $target): void
    {
        foreach (['bind' => 49, 'connect' => 42] as $name => $sysno) {
            $label = 'rt_sock_' . $name;
            $asm->label($label);
            self::prologue($asm, 192);
            self::untagInt($asm, X64::RCX, X64::R10, $label . '_fail');
            $asm->movToBp(-96, X64::R10);
            self::strPtr($asm, X64::RDX, X64::R11, X64::R12, $label . '_fail');
            $asm->movToBp(-104, X64::R11);
            $asm->movToBp(-112, X64::R12);
            if ($target === 'pe') {
                $asm->movRFromBp(X64::RCX, -96);
                $asm->movRFromBp(X64::RDX, -104);
                $asm->movRFromBp(X64::R8, -112);
                $asm->callIndirectRip($name);
                $asm->movImm(X64::R10, 0xFFFFFFFF);
                $asm->cmpRR(X64::RAX, X64::R10);
                $asm->je($label . '_err');
            } else {
                $asm->movRFromBp(X64::RDI, -96);
                $asm->movRFromBp(X64::RSI, -104);
                $asm->movRFromBp(X64::RDX, -112);
                $asm->movImm(X64::RAX, $sysno);
                $asm->syscall();
                $asm->testRR(X64::RAX, X64::RAX);
                $asm->jl($label . '_err');
            }
            self::clearErrno($asm);
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->jmp($label . '_done');
            $asm->label($label . '_err');
            if ($target === 'pe') self::errnoWsa($asm);
            else self::errnoSyscall($asm);
            $asm->label($label . '_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->label($label . '_done');
            self::epilogue($asm);
        }
    }

    /** rt_sock_listen(fd, backlog) -> bool */
    private static function emitListen(X64 $asm, string $target): void
    {
        $asm->label('rt_sock_listen');
        self::prologue($asm, 192);
        self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_listen_fail');
        $asm->movToBp(-96, X64::R10);
        self::untagInt($asm, X64::RDX, X64::R11, 'rt_sock_listen_fail');
        $asm->movToBp(-104, X64::R11);
        if ($target === 'pe') {
            $asm->movRFromBp(X64::RCX, -96);
            $asm->movRFromBp(X64::RDX, -104);
            $asm->callIndirectRip('listen');
            $asm->movImm(X64::R10, 0xFFFFFFFF);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je('rt_sock_listen_err');
        } else {
            $asm->movRFromBp(X64::RDI, -96);
            $asm->movRFromBp(X64::RSI, -104);
            $asm->movImm(X64::RAX, 50);          // SYS_listen
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_sock_listen_err');
        }
        self::clearErrno($asm);
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_sock_listen_done');
        $asm->label('rt_sock_listen_err');
        if ($target === 'pe') self::errnoWsa($asm);
        else self::errnoSyscall($asm);
        $asm->label('rt_sock_listen_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_sock_listen_done');
        self::epilogue($asm);
    }

    /** rt_sock_accept(fd) -> tagged fd | false */
    private static function emitAccept(X64 $asm, string $target): void
    {
        $asm->label('rt_sock_accept');
        self::prologue($asm, 192);
        self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_accept_fail');
        $asm->movToBp(-96, X64::R10);
        if ($target === 'pe') {
            $asm->movRR(X64::RCX, X64::R10);
            $asm->zero(X64::RDX);
            $asm->zero(X64::R8);
            $asm->callIndirectRip('accept');
            $asm->movImm(X64::R10, -1);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je('rt_sock_accept_err');
        } else {
            $asm->movRR(X64::RDI, X64::R10);
            $asm->zero(X64::RSI);
            $asm->zero(X64::RDX);
            $asm->movImm(X64::RAX, 43);          // SYS_accept
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_sock_accept_err');
        }
        self::clearErrno($asm);
        self::tagRax($asm);
        $asm->jmp('rt_sock_accept_done');
        $asm->label('rt_sock_accept_err');
        if ($target === 'pe') self::errnoWsa($asm);
        else self::errnoSyscall($asm);
        $asm->label('rt_sock_accept_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_sock_accept_done');
        self::epilogue($asm);
    }

    /** rt_sock_send(fd, string) -> tagged byte count | false */
    private static function emitSend(X64 $asm, string $target): void
    {
        $asm->label('rt_sock_send');
        self::prologue($asm, 192);
        self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_send_fail');
        $asm->movToBp(-96, X64::R10);
        self::strPtr($asm, X64::RDX, X64::R11, X64::R12, 'rt_sock_send_fail');
        $asm->movToBp(-104, X64::R11);
        $asm->movToBp(-112, X64::R12);
        if ($target === 'pe') {
            $asm->movRFromBp(X64::RCX, -96);
            $asm->movRFromBp(X64::RDX, -104);
            $asm->movRFromBp(X64::R8, -112);
            $asm->zero(X64::R9);
            $asm->callIndirectRip('send');
            $asm->movImm(X64::R10, 0xFFFFFFFF);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je('rt_sock_send_err');
        } else {
            $asm->movRFromBp(X64::RDI, -96);
            $asm->movRFromBp(X64::RSI, -104);
            $asm->movRFromBp(X64::RDX, -112);
            $asm->zero(X64::R10);
            $asm->zero(X64::R8);
            $asm->zero(X64::R9);
            $asm->movImm(X64::RAX, 44);          // SYS_sendto
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_sock_send_err');
        }
        self::clearErrno($asm);
        self::tagRax($asm);
        $asm->jmp('rt_sock_send_done');
        $asm->label('rt_sock_send_err');
        if ($target === 'pe') self::errnoWsa($asm);
        else self::errnoSyscall($asm);
        $asm->label('rt_sock_send_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_sock_send_done');
        self::epilogue($asm);
    }

    /** rt_sock_recv(fd, maxLen) -> tagged string | false (EOF => false, errno 0) */
    private static function emitRecv(X64 $asm, string $target): void
    {
        // Allocate the tagged string object once and recv directly into its
        // payload (obj+16). No scratch buffer => no double allocation or
        // aliasing between the temporary buffer and the returned string.
        $asm->label('rt_sock_recv');
        self::prologue($asm, 224);
        self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_recv_fail');
        $asm->movToBp(-96, X64::R10);
        self::untagInt($asm, X64::RDX, X64::R11, 'rt_sock_recv_fail');
        $asm->testRR(X64::R11, X64::R11);
        $asm->jle('rt_sock_recv_fail');
        $asm->movToBp(-104, X64::R11);
        $asm->movRR(X64::RCX, X64::R11);
        $asm->addImm(X64::RCX, 25);              // [type][len][bytes...][\0][8 refs]
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_sock_recv_fail');
        $asm->movToBp(-112, X64::RAX);           // string object
        $asm->lea(X64::RDX, X64::RAX, 16);       // recv destination
        if ($target === 'pe') {
            $asm->movRFromBp(X64::RCX, -96);
            $asm->movRFromBp(X64::R8, -104);
            $asm->zero(X64::R9);
            $asm->callIndirectRip('recv');
            $asm->movImm(X64::R10, 0xFFFFFFFF);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je('rt_sock_recv_io_err');
        } else {
            $asm->movRR(X64::RSI, X64::RDX);
            $asm->movRFromBp(X64::RDI, -96);
            $asm->movRFromBp(X64::RDX, -104);
            $asm->zero(X64::R10);
            $asm->zero(X64::R8);
            $asm->zero(X64::R9);
            $asm->movImm(X64::RAX, 45);          // SYS_recvfrom
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_sock_recv_io_err');
        }
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_sock_recv_eof');
        $asm->movToBp(-120, X64::RAX);           // received bytes
        $asm->movRFromBp(X64::R10, -112);
        $asm->movImm(X64::R11, Value::TYPE_STRING);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movRFromBp(X64::R11, -120);
        $asm->lea(X64::R9, X64::R10, 8);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->lea(X64::R9, X64::R10, 16);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movByteImm(X64::R9, 0, 0);         // NUL terminator
        $asm->lea(X64::R9, X64::R10, 17);
        $asm->addRR(X64::R9, X64::R11);
        $asm->zero(X64::R8);
        $asm->movMem0FromR(X64::R9, X64::R8);    // refs = 0 at obj+17+len
        self::clearErrno($asm);
        $asm->movRFromBp(X64::RAX, -112);
        $asm->jmp('rt_sock_recv_done');
        $asm->label('rt_sock_recv_eof');
        $asm->movRFromBp(X64::RCX, -112);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        self::clearErrno($asm);
        $asm->jmp('rt_sock_recv_fail');
        $asm->label('rt_sock_recv_io_err');
        $asm->movRFromBp(X64::RCX, -112);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        if ($target === 'pe') self::errnoWsa($asm);
        else self::errnoSyscall($asm);
        $asm->label('rt_sock_recv_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_sock_recv_done');
        self::epilogue($asm);
    }

    /** rt_sock_sendto(fd, string data, string sockaddr16) -> tagged bytes | false */
    private static function emitSendTo(X64 $asm, string $target): void
    {
        $asm->label('rt_sock_sendto');
        self::prologue($asm, 224);
        self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_sendto_fail');
        $asm->movToBp(-96, X64::R10);
        self::strPtr($asm, X64::RDX, X64::R11, X64::R12, 'rt_sock_sendto_fail');
        $asm->movToBp(-104, X64::R11);
        $asm->movToBp(-112, X64::R12);
        self::strPtr($asm, X64::R8, X64::R9, X64::R13, 'rt_sock_sendto_fail');
        $asm->movToBp(-120, X64::R9);
        if ($target === 'pe') {
            $asm->movRFromBp(X64::RCX, -96);
            $asm->movRFromBp(X64::RDX, -104);
            $asm->movRFromBp(X64::R8, -112);
            $asm->zero(X64::R9);
            $asm->subImm(X64::RSP, 64);
            $asm->movRFromBp(X64::R10, -120);
            $asm->lea(X64::RAX, X64::RSP, 32);
            $asm->movMem0FromR(X64::RAX, X64::R10);
            $asm->movImm(X64::R10, 16);
            $asm->lea(X64::RAX, X64::RSP, 40);
            $asm->movMem0FromR(X64::RAX, X64::R10);
            $asm->callIndirectRip('sendto');
            $asm->addImm(X64::RSP, 64);
            $asm->movImm(X64::R10, 0xFFFFFFFF);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je('rt_sock_sendto_err');
        } else {
            $asm->movRFromBp(X64::RDI, -96);
            $asm->movRFromBp(X64::RSI, -104);
            $asm->movRFromBp(X64::RDX, -112);
            $asm->zero(X64::R10);
            $asm->movRFromBp(X64::R8, -120);
            $asm->movImm(X64::R9, 16);
            $asm->movImm(X64::RAX, 44);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_sock_sendto_err');
        }
        self::clearErrno($asm);
        self::tagRax($asm);
        $asm->jmp('rt_sock_sendto_done');
        $asm->label('rt_sock_sendto_err');
        if ($target === 'pe') self::errnoWsa($asm);
        else self::errnoSyscall($asm);
        $asm->label('rt_sock_sendto_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_sock_sendto_done');
        self::epilogue($asm);
    }

    /** rt_sock_recvfrom(fd, maxLen) -> tagged string | false (peer written to __aot_sock_peer) */
    private static function emitRecvFrom(X64 $asm, string $target): void
    {
        $asm->label('rt_sock_recvfrom');
        self::prologue($asm, 256);
        self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_recvfrom_fail');
        $asm->movToBp(-96, X64::R10);
        self::untagInt($asm, X64::RDX, X64::R11, 'rt_sock_recvfrom_fail');
        $asm->testRR(X64::R11, X64::R11);
        $asm->jle('rt_sock_recvfrom_fail');
        $asm->movToBp(-104, X64::R11);
        $asm->movRR(X64::RCX, X64::R11);
        $asm->addImm(X64::RCX, 25);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_sock_recvfrom_fail');
        $asm->movToBp(-112, X64::RAX);
        // __aot_sock_peer_len = 16
        $asm->leaRip(X64::R10, '__aot_sock_peer_len');
        $asm->movImm(X64::R11, 16);
        $asm->movMem32FromR(X64::R10, 0, X64::R11);
        $asm->movRFromBp(X64::R10, -112);
        $asm->lea(X64::R11, X64::R10, 16);
        if ($target === 'pe') {
            $asm->movRFromBp(X64::RCX, -96);
            $asm->movRR(X64::RDX, X64::R11);
            $asm->movRFromBp(X64::R8, -104);
            $asm->zero(X64::R9);
            $asm->subImm(X64::RSP, 64);
            $asm->leaRip(X64::R10, '__aot_sock_peer');
            $asm->lea(X64::RAX, X64::RSP, 32);
            $asm->movMem0FromR(X64::RAX, X64::R10);
            $asm->leaRip(X64::R10, '__aot_sock_peer_len');
            $asm->lea(X64::RAX, X64::RSP, 40);
            $asm->movMem0FromR(X64::RAX, X64::R10);
            $asm->callIndirectRip('recvfrom');
            $asm->addImm(X64::RSP, 64);
            $asm->movImm(X64::R10, 0xFFFFFFFF);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je('rt_sock_recvfrom_io_err');
        } else {
            $asm->movRFromBp(X64::RDI, -96);
            $asm->movRR(X64::RSI, X64::R11);
            $asm->movRFromBp(X64::RDX, -104);
            $asm->zero(X64::R10);
            $asm->leaRip(X64::R8, '__aot_sock_peer');
            $asm->leaRip(X64::R9, '__aot_sock_peer_len');
            $asm->movImm(X64::RAX, 45);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_sock_recvfrom_io_err');
        }
        $asm->movToBp(-120, X64::RAX);
        $asm->movRFromBp(X64::R10, -112);
        $asm->movImm(X64::R11, Value::TYPE_STRING);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movRFromBp(X64::R11, -120);
        $asm->lea(X64::R9, X64::R10, 8);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->lea(X64::R9, X64::R10, 16);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movByteImm(X64::R9, 0, 0);
        $asm->lea(X64::R9, X64::R10, 17);
        $asm->addRR(X64::R9, X64::R11);
        $asm->zero(X64::R8);
        $asm->movMem0FromR(X64::R9, X64::R8);
        self::clearErrno($asm);
        $asm->movRFromBp(X64::RAX, -112);
        $asm->jmp('rt_sock_recvfrom_done');
        $asm->label('rt_sock_recvfrom_io_err');
        $asm->movRFromBp(X64::RCX, -112);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        if ($target === 'pe') self::errnoWsa($asm);
        else self::errnoSyscall($asm);
        $asm->label('rt_sock_recvfrom_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_sock_recvfrom_done');
        self::epilogue($asm);
    }

    /** rt_sock_peer_byte(index) -> tagged byte of last recvfrom peer address */
    private static function emitPeerByte(X64 $asm, string $target): void
    {
        $asm->label('rt_sock_peer_byte');
        self::prologue($asm, 192);
        self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_peer_byte_fail');
        $asm->testRR(X64::R10, X64::R10);
        $asm->jl('rt_sock_peer_byte_fail');
        $asm->cmpImm(X64::R10, 31);
        $asm->jg('rt_sock_peer_byte_fail');
        $asm->leaRip(X64::RAX, '__aot_sock_peer');
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movzxByteFromMem(X64::RAX, X64::RAX, 0);
        self::tagRax($asm);
        $asm->jmp('rt_sock_peer_byte_done');
        $asm->label('rt_sock_peer_byte_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_sock_peer_byte_done');
        self::epilogue($asm);
    }

    /** rt_sock_setopt(fd, level, optname, value) -> bool */
    private static function emitSetSockOpt(X64 $asm, string $target): void
    {
        $asm->label('rt_sock_setopt');
        self::prologue($asm, 224);
        self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_setopt_fail');
        self::untagInt($asm, X64::RDX, X64::R11, 'rt_sock_setopt_fail');
        self::untagInt($asm, X64::R8, X64::R12, 'rt_sock_setopt_fail');
        self::untagInt($asm, X64::R9, X64::R13, 'rt_sock_setopt_fail');
        $asm->movToBp(-96, X64::R10);
        $asm->movToBp(-104, X64::R11);
        $asm->movToBp(-112, X64::R12);
        $asm->movMem32FromR32(X64::RBP, -128, X64::R13);
        if ($target === 'pe') {
            $asm->movRFromBp(X64::RCX, -96);
            $asm->movRFromBp(X64::RDX, -104);
            $asm->movRFromBp(X64::R8, -112);
            $asm->lea(X64::R9, X64::RBP, -128);
            $asm->movImm(X64::R10, 4);
            $asm->movToRsp32(32, X64::R10);
            $asm->callIndirectRip('setsockopt');
            $asm->movImm(X64::R10, 0xFFFFFFFF);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je('rt_sock_setopt_err');
        } else {
            $asm->movRFromBp(X64::RDI, -96);
            $asm->movRFromBp(X64::RSI, -104);
            $asm->movRFromBp(X64::RDX, -112);
            $asm->lea(X64::R10, X64::RBP, -128);
            $asm->movImm(X64::R8, 4);
            $asm->movImm(X64::RAX, 54);          // SYS_setsockopt
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_sock_setopt_err');
        }
        self::clearErrno($asm);
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_sock_setopt_done');
        $asm->label('rt_sock_setopt_err');
        if ($target === 'pe') self::errnoWsa($asm);
        else self::errnoSyscall($asm);
        $asm->label('rt_sock_setopt_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_sock_setopt_done');
        self::epilogue($asm);
    }

    /** rt_sock_getopt(fd, level, optname) -> tagged int | false */
    private static function emitGetSockOpt(X64 $asm, string $target): void
    {
        $asm->label('rt_sock_getopt');
        self::prologue($asm, 224);
        self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_getopt_fail');
        self::untagInt($asm, X64::RDX, X64::R11, 'rt_sock_getopt_fail');
        self::untagInt($asm, X64::R8, X64::R12, 'rt_sock_getopt_fail');
        $asm->movToBp(-96, X64::R10);
        $asm->movToBp(-104, X64::R11);
        $asm->movToBp(-112, X64::R12);
        $asm->movImm(X64::R10, 4);
        $asm->movMem32FromR32(X64::RBP, -124, X64::R10);   // optlen = 4
        if ($target === 'pe') {
            $asm->movRFromBp(X64::RCX, -96);
            $asm->movRFromBp(X64::RDX, -104);
            $asm->movRFromBp(X64::R8, -112);
            $asm->lea(X64::R9, X64::RBP, -128);
            $asm->lea(X64::R10, X64::RBP, -124);
            $asm->movToRsp32(32, X64::R10);
            $asm->callIndirectRip('getsockopt');
            $asm->movImm(X64::R10, 0xFFFFFFFF);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je('rt_sock_getopt_err');
        } else {
            $asm->movRFromBp(X64::RDI, -96);
            $asm->movRFromBp(X64::RSI, -104);
            $asm->movRFromBp(X64::RDX, -112);
            $asm->lea(X64::R10, X64::RBP, -128);
            $asm->lea(X64::R8, X64::RBP, -124);
            $asm->movImm(X64::RAX, 55);          // SYS_getsockopt
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_sock_getopt_err');
        }
        $asm->movR32FromMem32(X64::RAX, X64::RBP, -128);
        self::clearErrno($asm);
        self::tagRax($asm);
        $asm->jmp('rt_sock_getopt_done');
        $asm->label('rt_sock_getopt_err');
        if ($target === 'pe') self::errnoWsa($asm);
        else self::errnoSyscall($asm);
        $asm->label('rt_sock_getopt_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_sock_getopt_done');
        self::epilogue($asm);
    }

    /**
     * rt_sock_poll(fd, timeoutMs) -> tagged 1 (readable), 0 (timeout), -1 (err)
     *
     * Windows uses WSAPoll (ws2_32.dll) with a single WSAPOLLFD entry.
     * Linux uses epoll_wait on a lazily created persistent epoll instance:
     * the descriptor is registered with epoll_ctl before the wait and removed
     * again afterwards so the shared instance only watches this call's fd.
     */
    private static function emitPoll(X64 $asm, string $target): void
    {
        $asm->label('rt_sock_poll');
        self::prologue($asm, $target === 'pe' ? 704 : 192);
        self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_poll_fail');
        self::untagInt($asm, X64::RDX, X64::R11, 'rt_sock_poll_fail');
        $asm->movToBp(-128, X64::R10);           // raw fd
        $asm->movToBp(-136, X64::R11);           // raw timeoutMs
        if ($target === 'pe') {
            // WSAPOLLFD { SOCKET fd; SHORT events; SHORT revents; }: 16-byte
            // slot at rbp-160, with fd as a 64-bit value and events/revents
            // packed into the next 4 bytes (read back as one 32-bit word).
            $asm->movRFromBp(X64::R10, -128);
            $asm->movToBp(-160, X64::R10);
            $asm->movImm(X64::R10, 0x0300);      // POLLRDNORM | POLLRDBAND (POLLIN)
            $asm->movMem32FromR32(X64::RBP, -152, X64::R10);
            $asm->lea(X64::RCX, X64::RBP, -160);
            $asm->movImm(X64::RDX, 1);
            $asm->movRFromBp(X64::R8, -136);     // INT timeout in milliseconds
            $asm->subImm(X64::RSP, 32);
            $asm->callIndirectRip('WSAPoll');
            $asm->addImm(X64::RSP, 32);
            // SOCKET_ERROR is -1 (EAX zero-extends into RAX).
            $asm->movImm(X64::R10, 0xFFFFFFFF);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je('rt_sock_poll_err');
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_sock_poll_timeout');
            $asm->movR32FromMem32(X64::R10, X64::RBP, -152);
            $asm->shrImm(X64::R10, 16);          // revents (high 16 bits)
            $asm->andImm(X64::R10, 0x0303);      // POLLRDNORM|POLLRDBAND|POLLERR|POLLHUP
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_sock_poll_timeout');
        } else {
            // Persistent epoll descriptor, created lazily on first use.
            $asm->leaRip(X64::R10, '__aot_epoll_fd');
            $asm->movRFromMem0(X64::R11, X64::R10);
            $asm->testRR(X64::R11, X64::R11);
            $asm->jne('rt_sock_poll_ep_ready');
            $asm->movImm(X64::RAX, 291);         // SYS_epoll_create1
            $asm->zero(X64::RDI);                // flags = 0
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_sock_poll_err');
            $asm->leaRip(X64::R10, '__aot_epoll_fd');
            $asm->movMem0FromR(X64::R10, X64::RAX);
            $asm->movRR(X64::R11, X64::RAX);
            $asm->label('rt_sock_poll_ep_ready');
            $asm->movToBp(-144, X64::R11);       // epfd
            // struct epoll_event { u32 events; u64 data; } (packed, 12 bytes)
            $asm->movImm(X64::R10, 1);           // EPOLLIN
            $asm->movMem32FromR32(X64::RBP, -160, X64::R10);
            $asm->movRFromBp(X64::R10, -128);
            $asm->movMem32FromR32(X64::RBP, -156, X64::R10); // data low 32 bits
            $asm->zero(X64::R10);
            $asm->movMem32FromR32(X64::RBP, -152, X64::R10);
            // epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev)
            $asm->movRFromBp(X64::RDI, -144);
            $asm->movImm(X64::RSI, 1);           // EPOLL_CTL_ADD
            $asm->movRFromBp(X64::RDX, -128);
            $asm->lea(X64::R10, X64::RBP, -160);
            $asm->movImm(X64::RAX, 233);         // SYS_epoll_ctl
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jge('rt_sock_poll_ctl_ok');
            $asm->cmpImm(X64::RAX, -17);         // -EEXIST: already registered
            $asm->je('rt_sock_poll_ctl_ok');
            $asm->jmp('rt_sock_poll_err');
            $asm->label('rt_sock_poll_ctl_ok');
            // epoll_wait(epfd, &ev, 1, timeoutMs)
            $asm->movRFromBp(X64::RDI, -144);
            $asm->lea(X64::RSI, X64::RBP, -160);
            $asm->movImm(X64::RDX, 1);
            $asm->movRFromBp(X64::R10, -136);
            $asm->movImm(X64::RAX, 232);         // SYS_epoll_wait
            $asm->syscall();
            $asm->movToBp(-168, X64::RAX);
            // Remove the fd before returning so the shared epoll instance
            // never leaks registrations into unrelated poll calls.
            $asm->movRFromBp(X64::RDI, -144);
            $asm->movImm(X64::RSI, 2);           // EPOLL_CTL_DEL
            $asm->movRFromBp(X64::RDX, -128);
            $asm->zero(X64::R10);
            $asm->movImm(X64::RAX, 233);         // SYS_epoll_ctl
            $asm->syscall();
            $asm->movRFromBp(X64::RAX, -168);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_sock_poll_err');
            $asm->je('rt_sock_poll_timeout');
            $asm->movR32FromMem32(X64::R10, X64::RBP, -160);
            $asm->andImm(X64::R10, 0x19);        // EPOLLIN|EPOLLERR|EPOLLHUP
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_sock_poll_timeout');
        }
        self::clearErrno($asm);
        $asm->movImm(X64::RAX, 1);
        self::tagRax($asm);
        $asm->jmp('rt_sock_poll_done');
        $asm->label('rt_sock_poll_timeout');
        self::clearErrno($asm);
        $asm->zero(X64::RAX);
        self::tagRax($asm);
        $asm->jmp('rt_sock_poll_done');
        $asm->label('rt_sock_poll_err');
        if ($target === 'pe') self::errnoWsa($asm);
        else self::errnoSyscall($asm);
        $asm->label('rt_sock_poll_fail');
        $asm->movImm(X64::RAX, -1);
        self::tagRax($asm);
        $asm->label('rt_sock_poll_done');
        self::epilogue($asm);
    }

    /** rt_sock_shutdown(fd, how) -> bool */
    private static function emitShutdown(X64 $asm, string $target): void
    {
        $asm->label('rt_sock_shutdown');
        self::prologue($asm, 192);
        self::untagInt($asm, X64::RCX, X64::R10, 'rt_sock_shutdown_fail');
        self::untagInt($asm, X64::RDX, X64::R11, 'rt_sock_shutdown_fail');
        $asm->movToBp(-96, X64::R10);
        $asm->movToBp(-104, X64::R11);
        if ($target === 'pe') {
            $asm->movRFromBp(X64::RCX, -96);
            $asm->movRFromBp(X64::RDX, -104);
            $asm->callIndirectRip('shutdown');
            $asm->movImm(X64::R10, 0xFFFFFFFF);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je('rt_sock_shutdown_err');
        } else {
            $asm->movRFromBp(X64::RDI, -96);
            $asm->movRFromBp(X64::RSI, -104);
            $asm->movImm(X64::RAX, 48);          // SYS_shutdown
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_sock_shutdown_err');
        }
        self::clearErrno($asm);
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_sock_shutdown_done');
        $asm->label('rt_sock_shutdown_err');
        if ($target === 'pe') self::errnoWsa($asm);
        else self::errnoSyscall($asm);
        $asm->label('rt_sock_shutdown_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_sock_shutdown_done');
        self::epilogue($asm);
    }

    /** rt_sock_last_error() -> tagged errno */
    private static function emitLastError(X64 $asm): void
    {
        $asm->label('rt_sock_last_error');
        $asm->leaRip(X64::R10, '__aot_sock_errno');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->ret();
    }
}
