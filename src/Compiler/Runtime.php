<?php

namespace Aot\Compiler;

use Aot\Backend\X64;

/**
 * Native runtime helpers emitted as x86-64 machine code by the same encoder.
 * Keeps the toolchain 100% PHP.
 *
 * Win64 ABI: RCX,RDX,R8,R9 carry the first four args; RAX returns.
 * At function entry RSP = 8 (mod 16).
 *   - Leaf helpers (no prologue) reserve 40 bytes before a CALL to align to 16.
 *   - Framed helpers (push rbp) are already 16-aligned; they reserve an extra
 *     32 bytes before a CALL so the 32-byte shadow space never overlaps locals.
 */
final class Runtime
{
    /** @var string 'pe' | 'elf' — selects OS-specific leaf helpers. */
    private static $target = 'pe';

    // Per-thread runtime context layout (112 bytes via rt_alloc_bump).
    private const TH_HEAD      = 0;   // saved __aot_handler_head
    private const TH_EXC       = 8;   // saved __aot_exc
    private const TH_GCF       = 16;  // saved __aot_gc_frames_head
    private const TH_LSB       = 24;  // saved __aot_lsb_class
    private const TH_STACK     = 32;  // ELF thread stack mapping base
    private const TH_STACKLEN  = 40;  // ELF thread stack mapping length
    private const TH_HANDLE    = 48;  // PE thread handle / ELF tid
    private const TH_CLOSURE   = 56;  // shared closure object executed by worker
    private const TH_EXITED    = 64;  // worker finished its runtime epilogue
    private const TH_STARTED   = 72;  // worker acquired the runtime token once
    private const TH_RELEASED  = 80;  // join cleanup already done
    private const TH_NEXT      = 88;  // link in __aot_thread_all
    private const TH_CTX_SIZE  = 112;

    public static function imports(string $target = 'pe'): array
    {
        if ($target === 'elf') return [];
        return array_merge([
            'GetProcessHeap' => 'kernel32.dll',
            'HeapAlloc'      => 'kernel32.dll',
            'HeapReAlloc'    => 'kernel32.dll',
            'HeapFree'       => 'kernel32.dll',
            'ExitProcess'    => 'kernel32.dll',
            'CreateFileA'    => 'kernel32.dll',
            'ReadFile'       => 'kernel32.dll',
            'WriteFile'      => 'kernel32.dll',
            'GetFileSize'    => 'kernel32.dll',
            'CloseHandle'    => 'kernel32.dll',
            'GetCommandLineA'=> 'kernel32.dll',
            'GetCurrentDirectoryA' => 'kernel32.dll',
            'GetFullPathNameA' => 'kernel32.dll',
            'lstrlenA'       => 'kernel32.dll',
            'WaitForSingleObject' => 'kernel32.dll',
            'CreatePipe'      => 'kernel32.dll',
            'PeekNamedPipe'   => 'kernel32.dll',
            'GetFileType'     => 'kernel32.dll',
            'Sleep'           => 'kernel32.dll',
            'GetTickCount64'   => 'kernel32.dll',
            'GetSystemTimeAsFileTime' => 'kernel32.dll',
            'BCryptGenRandom' => 'bcrypt.dll',
            'DeleteFileA'     => 'kernel32.dll',
            'MoveFileExA'     => 'kernel32.dll',
            'CreateDirectoryA' => 'kernel32.dll',
            'RemoveDirectoryA' => 'kernel32.dll',
            'GetFileAttributesA' => 'kernel32.dll',
            'GetFileAttributesExA' => 'kernel32.dll',
            'SetFileAttributesA' => 'kernel32.dll',
            'GetDiskFreeSpaceExA' => 'kernel32.dll',
            'CreateHardLinkA' => 'kernel32.dll',
            'CreateSymbolicLinkA' => 'kernel32.dll',
            'SetCurrentDirectoryA' => 'kernel32.dll',
            'GetEnvironmentVariableA' => 'kernel32.dll',
            'GetTempPathA' => 'kernel32.dll',
            'GetCurrentProcessId' => 'kernel32.dll',
            'FindFirstFileA' => 'kernel32.dll',
            'FindNextFileA' => 'kernel32.dll',
            'FindClose' => 'kernel32.dll',
            'CreateThread'    => 'kernel32.dll',
            'printf'         => 'msvcrt.dll',
            'fflush'         => 'msvcrt.dll',
            'memcpy'         => 'msvcrt.dll',
            'GetStdHandle'   => 'kernel32.dll',
            'SetFileTime'    => 'kernel32.dll',
            'CreateProcessA' => 'kernel32.dll',
            'GetExitCodeProcess' => 'kernel32.dll',
            'SetFilePointer' => 'kernel32.dll',
            'GetTempFileNameA' => 'kernel32.dll',
            'SetHandleInformation' => 'kernel32.dll',
            'LoadLibraryA' => 'kernel32.dll',
            'GetProcAddress' => 'kernel32.dll',
        ], SocketRuntime::imports($target));
    }

    public static function emit(X64 $asm, DataSection $data, string $target = 'pe'): void
    {
        self::$target = $target;

        // Writable globals used by the exception machinery. They live in the
        // appended user-data area of the (writable) data section.
        $data->add(str_repeat("\0", 8), '__aot_handler_head');
        $data->add(str_repeat("\0", 8), '__aot_exc');
        // Head/tail of the container allocation registry used by the shutdown
        // cycle sweep (see rt_gc_register / rt_gc_sweep). Appending in creation
        // order makes shutdown destruction follow allocation order.
        $data->add(str_repeat("\0", 8), '__aot_gc_head');
        $data->add(str_repeat("\0", 8), '__aot_gc_tail');
        // Re-entrancy guard for mid-execution cycle collection.
        $data->add(str_repeat("\0", 8), '__aot_gc_running');
        // Active frame-descriptor chain head. Generator context switches
        // swap this chain so suspended-generator frames can be attributed to
        // their Generator object during trial-deletion collection.
        $data->add(str_repeat("\0", 8), '__aot_gc_frames_head');
        // __destruct vtable slot used by the object finalizer. Compiler
        // installs the real slot before Runtime::emit; standalone runtime
        // probes without a compiler get the "no destructor" sentinel.
        if (!$data->has('__aot_dtor_slot')) {
            $data->add(pack('q', -1), '__aot_dtor_slot');
        }
        // Per-class index of the Throwable::$previous property (-1 when the
        // class does not implement Throwable). Compiler installs the real
        // table before Runtime::emit; standalone probes get the sentinel.
        if (!$data->has('__aot_exception_prev_slot')) {
            $data->add(pack('q', -1), '__aot_exception_prev_slot');
        }
        // Compiler normally installs the late-static-binding class slot;
        // standalone runtime probes still need the per-thread save/restore
        // helpers to resolve it.
        if (!$data->has('__aot_lsb_class')) {
            $data->add(str_repeat("\0", 8), '__aot_lsb_class');
        }
        // Interned single-byte strings (256 pointers, filled lazily by
        // rt_str_slice): makes `$s[$i]` / 1-byte substr allocation-free,
        // which matters for byte-wise scanners such as the tokenizer.
        $data->add(str_repeat("\0", 2048), '__aot_char_table');
        // Static immutable empty string object used when a dynamic array key
        // is null (PHP normalizes null keys to ""). 16-byte aligned so the
        // tagged pointer keeps its low 4 bits clear, with a saturated refcount
        // right after the NUL terminator (offset 17, length 0).
        if (!$data->has('__aot_empty_str_obj')) {
            $pad = (16 - ($data->size() & 15)) & 15;
            if ($pad !== 0) $data->add(str_repeat("\0", $pad));
            $data->add(
                pack('P', Value::TYPE_STRING) . pack('P', 0) . "\0"
                    . pack('P', 0x20000000) . str_repeat("\0", 7),
                '__aot_empty_str_obj'
            );
        }
        // Debug: cumulative bytes requested through rt_alloc (read via __aot_mem).
        $data->add(str_repeat("\0", 8), '__aot_mem_total');
        $data->add(str_repeat("\0", 8), '__aot_cow_bytes');
        $data->add(str_repeat("\0", 8), '__aot_cow_count');
        // Bump arena for fixed-size heap blocks (array headers+inline entries,
        // objects, closures, boxes). These blocks are never HeapReAlloc'ed, so
        // carving them from large chunks removes the per-allocation allocator
        // header/rounding and the HeapAlloc call on the hot allocation path.
        // Reallocatable buffers (strings, standalone array entries) keep using
        // rt_alloc (HeapAlloc).
        // Per-size-class free lists for reusable bump cells (12 classes:
        // 32,64,...,65536 payload bytes). Freed cells are pushed here and
        // popped before carving a new cell from a chunk.
        $data->add(str_repeat("\0", 96), '__aot_bump_free');
        // Head of the PE bump-chunk linked list and number of live PE bump
        // chunks (1 cached empty chunk is retained; extra empty chunks are
        // returned to the OS). Each chunk header records its own carve tail.
        $data->add(str_repeat("\0", 8), '__aot_bump_list');
        $data->add(str_repeat("\0", 8), '__aot_bump_chunks');
        // Registry-iteration deferral: while GC sweeps/collects, container
        // frees clear their registry node's container pointer and queue the
        // node here so the active list walk is never invalidated.
        $data->add(str_repeat("\0", 8), '__aot_gc_defer');
        $data->add(str_repeat("\0", 8), '__aot_gc_deferred');
        // Linux shared 1 MiB chunk allocator (unused on PE): per-size-class
        // free lists for recycled blocks, the chunk-list head and live count.
        $data->add(str_repeat("\0", 96), '__aot_linux_free');
        $data->add(str_repeat("\0", 8), '__aot_linux_list');
        $data->add(str_repeat("\0", 8), '__aot_linux_chunks');
        // Cooperative OS-thread backend state: current runtime-token owner,
        // lazily created main-thread context, and live worker count.
        $data->add(str_repeat("\0", 8), '__aot_thread_token');
        $data->add(str_repeat("\0", 8), '__aot_thread_main');
        $data->add(str_repeat("\0", 8), '__aot_thread_count');
        $data->add(str_repeat("\0", 8), '__aot_thread_all');
        // Set during module shutdown teardown so ref-box-aware property writes
        // do not dereference stale pointers left by destroyed containers.
        $data->add(str_repeat("\0", 8), '__aot_shutdown');
        // Timezone state for date()/date_default_timezone_set(): signed
        // offset in seconds and a retained tagged string pointer for the name.
        $data->add(str_repeat("\0", 8), '__aot_tz_off');
        $data->add(str_repeat("\0", 8), '__aot_tz_name');
        // Linux argv (argc + pointer to the kernel argv array), saved at entry.
        if (self::$target === 'elf') {
            $data->add(str_repeat("\0", 8), '__aot_argc');
            $data->add(str_repeat("\0", 8), '__aot_argv');
            $data->add(str_repeat("\0", 8), '__aot_envp');
            $data->add("/tmp\0", '__aot_tmp_dir');
        }

        self::emitExitCode($asm);
        self::emitExit($asm);
        self::emitAlloc($asm);
        self::emitRealloc($asm);
        self::emitAllocBump($asm);
        self::emitFreeBump($asm);
        self::emitFree($asm);
        self::emitBumpChunks($asm);
        self::emitBumpTrim($asm);
        self::emitLinuxTrim($asm);
        self::emitOsHelpers($asm);
        self::emitWinRootCerts($asm, $data);
        self::emitSleep1ms($asm);
        self::emitMonotonicMs($asm);
        self::emitTimeHelpers($asm, $data);
        self::emitRandomU32($asm);
        self::emitThreads($asm);
        self::emitMemTotal($asm);
        $asm->label('rt_obj_refs');
        $asm->movR32FromMem32(X64::RAX, X64::RCX, Value::OBJECT_REFS_OFFSET);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();

        self::emitPrint($asm, $data);
        self::emitNewString($asm);
        self::emitConcat($asm);
        self::emitAppend($asm);
        self::emitPlus($asm);
        self::emitPatchI32($asm);
        self::emitStringLen($asm);
        self::emitPackHelpers($asm);
        self::emitArrayNew($asm);
        self::emitArrayCursor($asm);
        self::emitKeyEq($asm);
        self::emitKeyNormalize($asm);
        self::emitArrayFindKey($asm);
        self::emitArrayGet($asm);
        self::emitArraySet($asm);
        self::emitArrayLen($asm);
        self::emitCountRecursive($asm);
        self::emitArrayKeyAt($asm);
        self::emitArrayValAt($asm);
        self::emitArrayRawAt($asm);
        self::emitArrayRefAt($asm);
        self::emitArrayAppend($asm);
        self::emitArrayAppendArr($asm);
        self::emitArrayExtend($asm, $data);
        $namedArgError = $data->addCString(
            'Named arguments from unpacked arrays are not supported by dynamic calls',
            'err_dynamic_unpack_named'
        );
        self::emitApplyFn($asm, $data, $namedArgError);
        self::emitApplyMeth($asm, $data, $namedArgError);
        self::emitEq($asm);
        self::emitEqv($asm);
        self::emitIdentical($asm);
        self::emitStrToInt($asm);
        self::emitCompare($asm);
        self::emitPow($asm);
        self::emitTypeOf($asm);
        self::emitDimGet($asm);
        self::emitDimGetQ($asm);
        self::emitStrOffsetSet($asm);
        self::emitStrSlice($asm);
        self::emitOrd($asm);
        self::emitByte($asm);
        self::emitChr($asm);
        self::emitStrPos($asm);
        self::emitStrEqCStr($asm);
        self::emitStrIEqCStr($asm);
        self::emitFileIO($asm);
        self::emitFsOps($asm);
        self::emitOsExtras($asm);
        self::emitDirList($asm);
        self::emitPollIO($asm);
        self::emitFdIO($asm);
        SocketRuntime::emit($asm, $data, $target);
        self::emitArrayHas($asm);
        self::emitDimIsset($asm);
        self::emitArrayPop($asm);
        self::emitArrayLastKey($asm);
        self::emitArrayPopFix($asm);
        self::emitArrayUnset($asm);
        self::emitObjectNew($asm);
        self::emitDynamicNew($asm);
        self::emitCloneObject($asm);
        self::emitClosureNew($asm);
        self::emitBoxArg($asm);
        self::emitBoxEnsure($asm);
        self::emitRefDeref($asm);
        self::emitArgsDeref($asm);
        self::emitPropRefHelpers($asm);
        self::emitGcRegister($asm);
        self::emitContainerFree($asm);
        self::emitGcMark($asm);
        self::emitTempCleanup($asm);
        self::emitShare($asm);
        self::emitEnsureOwned($asm);
        self::emitRelease($asm);
        self::emitHandlerLocalHelpers($asm);
        self::emitExceptionChainHelpers($asm);
        self::emitFinalizeObject($asm);
        self::emitFinalizeClosure($asm);
        self::emitFinalizeRef($asm);
        self::emitFinalizeArray($asm);
        self::emitGcSweep($asm);
        self::emitGcEdgeShift($asm, 'rt_gc_edge_sub', false);
        self::emitGcEdgeShift($asm, 'rt_gc_edge_add', true);
        self::emitGcContainerShift($asm, 'rt_gc_shift_sub', 'rt_gc_edge_sub');
        self::emitGcContainerShift($asm, 'rt_gc_shift_add', 'rt_gc_edge_add');
        self::emitGcLive($asm);
        self::emitGcCollect($asm);
        self::emitArrayCow($asm);
        self::emitArraySetRaw($asm);
        self::emitToBool($asm);
        self::emitToString($asm, $data);
        self::emitIsStringLike($asm);
        self::emitIsHeapString($asm);
        self::emitTryPush($asm);
        self::emitTryPop($asm);
        self::emitThrow($asm);
        self::emitDispatch($asm);
        self::emitMethodMissing($asm);
        GeneratorRuntime::emit($asm, $data);
        FloatRuntime::emit($asm, $data);
        ObRuntime::emit($asm, $data, $target);
        FsMetaRuntime::emit($asm, $data, $target);
        ProcRuntime::emit($asm, $data, $target);
    }

    /**
     * Virtual dispatch: RAX = tagged class id, R10 = method slot index.
     * Returns the target code address in RAX. The class table and each
     * per-class vtable store signed offsets relative to their bases (the
     * vtable entries are relative to rt_dispatch itself), so the tables are
     * position independent and need no loader relocations.
     */
    private static function emitDispatch(X64 $asm): void
    {
        $asm->label('rt_dispatch');
        $asm->sarImm(X64::RAX, 1);                 // 1-based class id
        $asm->leaRip(X64::RCX, '__aot_class_table');
        $asm->movRScaled0(X64::R11, X64::RCX, X64::RAX, 8); // table[id] = vtable offset
        $asm->addRR(X64::RCX, X64::R11);           // RCX = &vtable[0]
        $asm->movRScaled0(X64::R11, X64::RCX, X64::R10, 8); // vtable[slot] = delta
        $asm->leaRip(X64::RAX, 'rt_dispatch');
        $asm->addRR(X64::RAX, X64::R11);
        $asm->ret();
    }

    /** Called when a virtual method slot is empty for the receiver's class. */
    private static function emitMethodMissing(X64 $asm): void
    {
        $asm->label('rt_method_missing');
        $asm->subImm(X64::RSP, 40);
        $asm->movImm(X64::RCX, 255);
        $asm->call('rt_os_exit');
        $asm->int3();
    }

    // ---------------------------------------------------------------------
    // Exception handler stack.
    //
    // A handler node is a 96-byte heap block:
    // [prev][ordinary target][savedRsp][savedRbp][r12][r13][r14][r15]
    // [rbx][rsi][rdi][close continuation].
    // The head pointer lives in __aot_handler_head. rt_throw deliberately
    // selects only the ordinary target at offset 8; the close continuation at
    // offset 88 is reserved for a separate generator-close unwinder and is
    // currently stored as zero by all active call sites.
    // ---------------------------------------------------------------------
    private static function emitTryPush(X64 $asm): void
    {
        $asm->label('rt_try_push');
        // Caller uses the standard "sub rsp,32; call; add rsp,32" pattern, so
        // the caller's stable RSP is entry_RSP + 8 (return addr) + 32.
        $asm->movRR(X64::RAX, X64::RSP);
        $asm->addImm(X64::RAX, 40);
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);            // handler target
        $asm->movToBp(-16, X64::RAX);           // caller stable RSP
        $asm->movRFromMem(X64::R10, X64::RBP, 0); // caller RBP ([rbp+0]; mod=01)
        $asm->movToBp(-24, X64::R10);
        $asm->movToBp(-40, X64::RDX);           // preserve close continuation across allocator call

        $asm->movImm(X64::RCX, Value::HANDLER_NODE_SIZE); // 12 qwords
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-32, X64::RAX);           // node
        // Mark bump-allocated try handler nodes (header aux = 2) so pop and
        // throw can free them while leaving stack frame handlers untouched.
        $asm->lea(X64::R10, X64::RAX, -24);
        $asm->movImm(X64::R11, 2);
        $asm->movMem0FromR(X64::R10, X64::R11);

        $asm->movRFromBp(X64::R10, -32);        // node
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromMem0(X64::RAX, X64::R11); // old head
        $asm->movMem0FromR(X64::R10, X64::RAX); // node[0] = old head
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_TARGET_OFFSET, X64::RAX);  // node[1] = target
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RSP_OFFSET, X64::RAX); // node[2] = rsp
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RBP_OFFSET, X64::RAX); // node[3] = rbp
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_R12_OFFSET, X64::R12);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_R13_OFFSET, X64::R13);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_R14_OFFSET, X64::R14);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_R15_OFFSET, X64::R15);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RBX_OFFSET, X64::RBX);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RSI_OFFSET, X64::RSI);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_SAVED_RDI_OFFSET, X64::RDI);
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movMem32FromR(X64::R10, Value::HANDLER_CLOSE_OFFSET, X64::RAX); // reserved close continuation
        $asm->movMem0FromR(X64::R11, X64::R10); // head = node

        $asm->movRR(X64::RAX, X64::R10);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitTryPop(X64 $asm): void
    {
        // Pops the current handler while preserving RAX (a pending return
        // value). Heap try nodes are returned through rt_free_bump so block
        // header clearing and chunk accounting stay consistent; stack frame
        // handlers and generator barrier nodes are never freed here.
        $asm->label('rt_try_pop');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RAX);
        $asm->leaRip(X64::R10, '__aot_handler_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_try_pop_done');
        $asm->movRFromMem32(X64::RDX, X64::R11, Value::HANDLER_PREV_OFFSET);
        $asm->movMem0FromR(X64::R10, X64::RDX);
        $asm->movRFromMem32(X64::R10, X64::R11, Value::HANDLER_CLOSE_OFFSET);
        $asm->cmpImm(X64::R10, Value::HANDLER_LOCAL_MARK);
        $asm->je('rt_try_pop_done');
        $asm->movR32FromMem32(X64::R10, X64::R11, -32);
        $asm->movImm(X64::RDX, 0x42554D50);
        $asm->cmpRR(X64::R10, X64::RDX);
        $asm->jne('rt_try_pop_done');
        $asm->movRFromMem32(X64::R10, X64::R11, -24);
        $asm->cmpImm(X64::R10, 2);
        $asm->jne('rt_try_pop_done');
        $asm->movRR(X64::RCX, X64::R11);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_try_pop_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * Stack-resident exception-handler helpers. Unlike rt_try_push these never
     * allocate, so cleanup boundaries (finalizers, GC sweeps, shutdown) remain
     * usable even under OOM. A node is a 96-byte caller-owned stack block
     * with the same layout as a heap handler node; rt_try_pop and rt_throw
     * never free it because HANDLER_CLOSE_OFFSET carries HANDLER_LOCAL_MARK.
     */
    private static function emitHandlerLocalHelpers(X64 $asm): void
    {
        // rt_handler_push_local(RCX=target, RDX=node) -> RAX=node.
        // Caller invokes with `sub rsp,32; call; add rsp,32`, so its stable
        // RSP is entry_RSP + 8 (return address) + 32 (shadow space).
        $asm->label('rt_handler_push_local');
        $asm->movRR(X64::RAX, X64::RSP);
        $asm->addImm(X64::RAX, 40);
        $asm->leaRip(X64::R10, '__aot_handler_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movMem0FromR(X64::RDX, X64::R11);
        $asm->movMem32FromR(X64::RDX, Value::HANDLER_TARGET_OFFSET, X64::RCX);
        $asm->movMem32FromR(X64::RDX, Value::HANDLER_SAVED_RSP_OFFSET, X64::RAX);
        $asm->movRR(X64::RAX, X64::RBP);
        $asm->movMem32FromR(X64::RDX, Value::HANDLER_SAVED_RBP_OFFSET, X64::RAX);
        foreach ([
            Value::HANDLER_SAVED_R12_OFFSET => X64::R12,
            Value::HANDLER_SAVED_R13_OFFSET => X64::R13,
            Value::HANDLER_SAVED_R14_OFFSET => X64::R14,
            Value::HANDLER_SAVED_R15_OFFSET => X64::R15,
            Value::HANDLER_SAVED_RBX_OFFSET => X64::RBX,
            Value::HANDLER_SAVED_RSI_OFFSET => X64::RSI,
            Value::HANDLER_SAVED_RDI_OFFSET => X64::RDI,
        ] as $offset => $register) {
            $asm->movMem32FromR(X64::RDX, $offset, $register);
        }
        $asm->movImm(X64::R11, Value::HANDLER_LOCAL_MARK);
        $asm->movMem32FromR(X64::RDX, Value::HANDLER_CLOSE_OFFSET, X64::R11);
        $asm->movMem0FromR(X64::R10, X64::RDX);
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->ret();

        // rt_handler_pop_local(RCX=node): unlink without freeing.
        $asm->label('rt_handler_pop_local');
        $asm->leaRip(X64::R10, '__aot_handler_head');
        $asm->movRFromMem32(X64::R11, X64::RCX, Value::HANDLER_PREV_OFFSET);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->ret();
    }

    /**
     * Exception-chain helpers shared by rt_throw and exception-safe cleanup.
     *
     * rt_exc_prev_slot(RCX=tagged value) -> RAX=byte offset of Throwable's
     * `previous` property, or -1 for non-Throwable / internal values.
     * rt_exception_set_previous(RCX=new, RDX=old) appends `old` to the tail
     * of `new`'s existing previous chain, preserving RCX/RDX.
     * rt_cleanup_save_exc(RCX=&savedSlot) takes ownership of __aot_exc,
     * chains it onto the saved exception, and releases the old saved owner.
     * rt_cleanup_rethrow_exc(RCX=&savedSlot) adopts and rethrows the saved
     * exception with rt_throw_take.
     * rt_release_slot_guard(RCX=&slot, RDX=&savedSlot) clears the slot before
     * releasing it and records any destructor exception without aborting the
     * caller's cleanup loop.
     */
    private static function emitExceptionChainHelpers(X64 $asm): void
    {
        $asm->label('rt_exc_prev_slot');
        $asm->movImm(X64::RAX, -1);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_eps_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_eps_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_eps_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_eps_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->jne('rt_eps_done');
        $asm->movRFromMem32(X64::RAX, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->sarImm(X64::RAX, 1);
        $asm->leaRip(X64::R10, '__aot_exception_prev_slot');
        $asm->movRScaled0(X64::R11, X64::R10, X64::RAX, 8);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jl('rt_eps_done');
        $asm->shlImm(X64::R11, 3);
        $asm->addImm(X64::R11, Value::OBJECT_PROPERTIES_OFFSET);
        $asm->movRR(X64::RAX, X64::R11);
        $asm->label('rt_eps_done');
        $asm->ret();

        $asm->label('rt_exception_set_previous');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);            // new exception
        $asm->movToBp(-16, X64::RDX);           // old pending exception
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->je('rt_esp_done');
        $asm->call('rt_exc_prev_slot');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_esp_done');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->call('rt_exc_prev_slot');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_esp_done');
        // Walk new's chain to its tail, refusing duplicates and cycles.
        // rt_exc_prev_slot clobbers R10/R11, so keep cur and the step count
        // in frame slots across the call.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movToBp(-40, X64::R10);           // cur
        $asm->zero(X64::R11);
        $asm->movToBp(-48, X64::R11);           // steps
        $asm->label('rt_esp_walk');
        $asm->movRFromBp(X64::R11, -48);
        $asm->cmpImm(X64::R11, 4096);
        $asm->jge('rt_esp_done');
        $asm->movRFromBp(X64::RCX, -40);
        $asm->call('rt_exc_prev_slot');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_esp_done');
        $asm->movRFromBp(X64::R10, -40);
        $asm->addRR(X64::RAX, X64::R10);        // &cur->previous
        $asm->movRFromMem0(X64::R9, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->cmpRR(X64::R9, X64::RDX);
        $asm->je('rt_esp_done');                // already chained / cycle
        $asm->cmpImm(X64::R9, Value::NULL_);
        $asm->je('rt_esp_append');
        $asm->movRR(X64::RCX, X64::R9);
        $asm->call('rt_exc_prev_slot');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_esp_done');                // chain ends in a non-Throwable
        $asm->movToBp(-40, X64::R9);            // cur = next
        $asm->movRFromBp(X64::R11, -48);
        $asm->addImm(X64::R11, 1);
        $asm->movToBp(-48, X64::R11);
        $asm->jmp('rt_esp_walk');
        $asm->label('rt_esp_append');
        $asm->movToBp(-32, X64::RAX);           // tail previous slot
        $asm->movRR(X64::RCX, X64::RDX);
        $asm->call('rt_share');                 // chain owns one ref to old
        $asm->movRFromBp(X64::R10, -32);
        $asm->movMem0FromR(X64::R10, X64::RAX);
        $asm->label('rt_esp_done');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_cleanup_save_exc(RCX=&savedSlot): consume __aot_exc and extend
        // the saved exception chain, releasing the previous saved owner.
        $asm->label('rt_cleanup_save_exc');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movToBp(-8, X64::RCX);
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem0FromR(X64::R10, X64::RAX);
        $asm->movToBp(-16, X64::R11);
        $asm->movRFromMem0(X64::RAX, X64::RCX);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_cse_store');
        $asm->movRR(X64::RCX, X64::R11);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->call('rt_exception_set_previous');
        $asm->label('rt_cse_store');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R11, -16);
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_cse_done');
        // Releasing the previously saved value may itself run a user
        // destructor. Route that release through the same guard so a
        // secondary destructor exception is chained and cleanup continues.
        $asm->movToBp(-24, X64::RCX);
        $asm->lea(X64::RCX, X64::RBP, -24);
        $asm->movRFromBp(X64::RDX, -8);           // &saved exception slot
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_cse_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_cleanup_rethrow_exc(RCX=&savedSlot): adopt and rethrow the last
        // saved exception (with its previous chain intact).
        $asm->label('rt_cleanup_rethrow_exc');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movMem0FromR(X64::R10, X64::RAX);
        $asm->movRR(X64::RCX, X64::R11);
        $asm->call('rt_throw_take');
        $asm->int3();

        // rt_release_slot_guard(RCX=&slot, RDX=&savedSlot): clear the slot
        // before releasing, then swallow/record any destructor exception so
        // the caller's cleanup loop can continue.
        $asm->label('rt_release_slot_guard');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 176);            // 96-byte local node at [rbp-176]
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->leaRip(X64::RCX, 'rt_release_slot_guard_exc');
        $asm->lea(X64::RDX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_push_local');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->movImm(X64::R11, Value::NULL_);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->lea(X64::RCX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_pop_local');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_release_slot_guard_done');
        $asm->label('rt_release_slot_guard_exc');
        $asm->movRFromBp(X64::RCX, -16);        // caller's &savedSlot
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_save_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_release_slot_guard_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitThrow(X64 $asm): void
    {
        $asm->label('rt_throw');
        // The pending-exception cell owns one reference to a thrown managed
        // value. Chain the old pending exception first, then publish the new
        // owner BEFORE releasing the old one: releasing an exception can run
        // user __destruct code, which may throw and re-enter rt_throw.
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->cmpRR(X64::R11, X64::RCX);
        $asm->je('rt_throw_store');
        $asm->movToRsp(8, X64::RCX);              // new value
        $asm->movToRsp(16, X64::R11);             // old pending owner
        $asm->movRFromRsp(X64::RCX, 8);
        $asm->movRFromRsp(X64::RDX, 16);
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_exception_set_previous');
        $asm->addImm(X64::RSP, 40);
        // Acquire the new pending owner before dropping the old owner.
        $asm->movRFromRsp(X64::RCX, 8);
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 40);
        $asm->movRFromRsp(X64::R11, 8);
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movMem0FromR(X64::R10, X64::R11);
        // Any exception raised by the old value's finalizer now replaces the
        // published new exception and chains it as Throwable::previous.
        $asm->movRFromRsp(X64::RCX, 16);
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 40);
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->jmp('rt_throw_dispatch');

        // Adopt an existing caller-owned reference as the pending owner.
        // Publish it before releasing the old pending value for the same
        // finalizer-reentrancy reason as rt_throw; do not add a reference.
        $asm->label('rt_throw_take');
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movToRsp(8, X64::RCX);
        $asm->movToRsp(16, X64::R11);
        $asm->movRFromRsp(X64::RCX, 8);
        $asm->movRFromRsp(X64::RDX, 16);
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_exception_set_previous');
        $asm->addImm(X64::RSP, 40);
        $asm->movRFromRsp(X64::R11, 8);
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movRFromRsp(X64::RCX, 16);
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 40);
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->jmp('rt_throw_dispatch');

        $asm->label('rt_throw_store');
        $asm->movMem0FromR(X64::R10, X64::RCX); // same pending value
        $asm->label('rt_throw_dispatch');
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromMem0(X64::R10, X64::R11); // node
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_throw_uncaught');

        // Pop the handler before transferring control.
        $asm->movRFromMem32(X64::RDX, X64::R10, Value::HANDLER_PREV_OFFSET); // prev
        $asm->movMem0FromR(X64::R11, X64::RDX);

        // Copy the complete unwind context to this stack frame before
        // releasing the heap node. rt_free_bump may return the node's entire
        // chunk to the OS, so no node field may be read after that call.
        // Keep 32 bytes of ABI shadow space and use an allocation size that
        // preserves the required 16-byte call-site alignment on both targets.
        $asm->subImm(X64::RSP, 120);
        $asm->movRFromMem32(X64::RAX, X64::R10, Value::HANDLER_TARGET_OFFSET);
        $asm->movToRsp(32, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::R10, Value::HANDLER_SAVED_R12_OFFSET);
        $asm->movToRsp(40, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::R10, Value::HANDLER_SAVED_R13_OFFSET);
        $asm->movToRsp(48, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::R10, Value::HANDLER_SAVED_R14_OFFSET);
        $asm->movToRsp(56, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::R10, Value::HANDLER_SAVED_R15_OFFSET);
        $asm->movToRsp(64, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::R10, Value::HANDLER_SAVED_RBX_OFFSET);
        $asm->movToRsp(72, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::R10, Value::HANDLER_SAVED_RSI_OFFSET);
        $asm->movToRsp(80, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::R10, Value::HANDLER_SAVED_RDI_OFFSET);
        $asm->movToRsp(88, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::R10, Value::HANDLER_SAVED_RBP_OFFSET);
        $asm->movToRsp(96, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::R10, Value::HANDLER_SAVED_RSP_OFFSET);
        $asm->movToRsp(104, X64::RAX);

        $asm->movRFromMem32(X64::RDX, X64::R10, Value::HANDLER_CLOSE_OFFSET);
        $asm->cmpImm(X64::RDX, Value::HANDLER_LOCAL_MARK);
        $asm->je('rt_throw_node_skip');
        $asm->movR32FromMem32(X64::RDX, X64::R10, -32);
        $asm->movImm(X64::R11, 0x42554D50);
        $asm->cmpRR(X64::RDX, X64::R11);
        $asm->jne('rt_throw_node_skip');
        $asm->movRFromMem32(X64::RDX, X64::R10, -24);
        $asm->cmpImm(X64::RDX, 2);
        $asm->jne('rt_throw_node_skip');
        $asm->movRR(X64::RCX, X64::R10);
        $asm->call('rt_free_bump');

        $asm->label('rt_throw_node_skip');
        // From here onward the node may already be unmapped. Restore only
        // from the stack-resident snapshot, loading RSP last.
        $asm->movRFromRsp(X64::RAX, 32);
        $asm->movRFromRsp(X64::R12, 40);
        $asm->movRFromRsp(X64::R13, 48);
        $asm->movRFromRsp(X64::R14, 56);
        $asm->movRFromRsp(X64::R15, 64);
        $asm->movRFromRsp(X64::RBX, 72);
        $asm->movRFromRsp(X64::RSI, 80);
        $asm->movRFromRsp(X64::RDI, 88);
        $asm->movRFromRsp(X64::RBP, 96);
        $asm->movRFromRsp(X64::RSP, 104);
        $asm->jmpReg(X64::RAX);

        $asm->label('rt_throw_uncaught');
        $asm->movImm(X64::RCX, 255);
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_os_exit');
        $asm->addImm(X64::RSP, 40);
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_to_string(tagged in RCX) -> tagged string in RAX
    // Converts any tagged value to its PHP string representation. Integers get
    // decimal conversion via a stack buffer; other types map to fixed labels.
    // ---------------------------------------------------------------------
    /**
     * rt_is_string_like(RCX=tagged value) -> RAX=1 if rt_to_string returns a
     * borrowed string object (an existing string or a static float spelling),
     * else 0. Used by concat/append coercion cleanup to avoid freeing borrowed
     * objects and to release freshly allocated conversion strings.
     */
    private static function emitIsStringLike(X64 $asm): void
    {
        $asm->label('rt_is_string_like');
        $asm->zero(X64::RAX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_isl_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_isl_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_isl_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_isl_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_isl_yes');
        $asm->cmpImm(X64::R10, Value::TYPE_FLOAT);
        $asm->je('rt_isl_check_float');
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_isl_done');
        $asm->movRFromMem32(X64::RCX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_isl_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_isl_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_isl_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_isl_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_isl_yes');
        $asm->cmpImm(X64::R10, Value::TYPE_FLOAT);
        $asm->jne('rt_isl_done');

        // Float formatting returns borrowed static objects for signed zero,
        // infinities and NaN. Other float values produce owned heap strings.
        $asm->label('rt_isl_check_float');
        $asm->movRFromMem32(X64::R11, X64::RCX, Value::FLOAT_BITS_OFFSET);
        $asm->movRR(X64::R9, X64::R11);
        $asm->shlImm(X64::R9, 1);
        $asm->testRR(X64::R9, X64::R9);
        $asm->je('rt_isl_yes');                 // +0.0 or -0.0
        $asm->movRR(X64::R9, X64::R11);
        $asm->shrImm(X64::R9, 52);
        $asm->andImm(X64::R9, 0x7FF);
        $asm->cmpImm(X64::R9, 0x7FF);
        $asm->je('rt_isl_yes');                 // +/-INF or NAN

        $asm->label('rt_isl_yes');
        $asm->movImm(X64::RAX, 1);
        $asm->label('rt_isl_done');
        $asm->ret();
    }


    /**
     * rt_is_heap_string(RCX=tagged value) -> RAX=1 only for an existing
     * string object (including one held by a reference box). Unlike
     * rt_is_string_like, this deliberately excludes floats whose string
     * coercion is a borrowed static spelling: those objects have no mutable
     * string ownership/refcount to transfer during .=.
     */
    private static function emitIsHeapString(X64 $asm): void
    {
        $asm->label('rt_is_heap_string');
        $asm->zero(X64::RAX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_ihs_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_ihs_done');
        $asm->cmpImm(X64::RCX, 16);
        $asm->jb('rt_ihs_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_ihs_check_type');
        $asm->movRFromMem32(X64::RCX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_ihs_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_ihs_done');
        $asm->cmpImm(X64::RCX, 16);
        $asm->jb('rt_ihs_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->label('rt_ihs_check_type');
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_ihs_done');
        $asm->movImm(X64::RAX, 1);
        $asm->label('rt_ihs_done');
        $asm->ret();
    }

    private static function emitToString(X64 $asm, DataSection $data): void
    {
        $data->addCString('0', 's_zero');

        $asm->label('rt_to_string');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 80);                 // 64-byte digit buffer + align

        // A reference box is an implementation detail, not a PHP object.
        // Unwrap it before scalar/heap-type dispatch so string coercion of
        // foreach-by-reference values and array buckets sees the real value.
        // Only aligned heap pointers may be dereferenced. Tagged integers
        // can be numerically larger than 16, so a magnitude check is unsafe.
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rts_unbox_done');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rts_unbox_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rts_unbox_done');
        $asm->movRFromMem32(X64::RCX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->label('rts_unbox_done');
        $asm->movToBp(-8, X64::RCX);                // save unboxed tagged arg

        // Is it an integer?
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rts_int');

        // Immediates & heap types.
        $asm->cmpImm(X64::RCX, Value::NULL_);
        $asm->je('rts_null');
        $asm->cmpImm(X64::RCX, Value::TRUE_);
        $asm->je('rts_true');
        $asm->cmpImm(X64::RCX, Value::FALSE_);
        $asm->je('rts_false');
        $asm->cmpImm(X64::RCX, 0);
        $asm->je('rts_null');
        $asm->movRFromMem0(X64::R10, X64::RCX);     // type tag
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rts_string');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rts_array');
        $asm->cmpImm(X64::R10, Value::TYPE_FLOAT);
        $asm->je('rts_float');
        $asm->jmp('rts_object');

        $asm->label('rts_float');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::FLOAT_BITS_OFFSET);
        $asm->movqXmmFromR(X64::XMM0, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_float_format');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rts_done');

        $asm->label('rts_string');                  // already a tagged string
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->jmp('rts_done');

        $asm->label('rts_null');
        // PHP casts null to the empty string, so echo "x", null yields "x".
        $asm->leaRip(X64::RCX, 's_false');
        $asm->movImm(X64::RDX, 0);
        $asm->jmp('rts_newstr');
        $asm->label('rts_true');
        $asm->leaRip(X64::RCX, 's_true');
        $asm->movImm(X64::RDX, 1);
        $asm->jmp('rts_newstr');
        $asm->label('rts_false');
        $asm->leaRip(X64::RCX, 's_false');
        $asm->movImm(X64::RDX, 0);
        $asm->jmp('rts_newstr');
        $asm->label('rts_array');
        $asm->leaRip(X64::RCX, 's_array');
        $asm->movImm(X64::RDX, 5);
        $asm->jmp('rts_newstr');
        $asm->label('rts_object');
        $asm->leaRip(X64::RCX, 's_object');
        $asm->movImm(X64::RDX, 6);

        $asm->label('rts_newstr');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rts_done');

        // ---- integer to decimal ----
        $asm->label('rts_int');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->sarImm(X64::RAX, 1);                  // untag
        $asm->movToBp(-16, X64::RAX);               // n
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rts_int_nonzero');
        // zero -> "0"
        $asm->leaRip(X64::RCX, 's_zero');
        $asm->movImm(X64::RDX, 1);
        $asm->jmp('rts_newstr');
        $asm->label('rts_int_nonzero');
        $asm->movImm(X64::R11, 0);                  // negative flag
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jge('rts_int_loop');
        $asm->neg(X64::RAX);                        // n = abs(n)
        $asm->movToBp(-16, X64::RAX);
        $asm->movImm(X64::R11, 1);
        $asm->label('rts_int_loop');
        $asm->movToBp(-24, X64::R11);               // save neg flag
        // Start the digit buffer at rbp-41 so that writing digits leftward
        // never clobbers the saved locals in [-32,-8] (n, neg flag, ptr).
        // A 20-digit int64 reaches only rbp-61, still inside the 80-byte frame.
        $asm->lea(X64::R9, X64::RBP, -41);          // ptr = &buf[rbp-41]
        $asm->movToBp(-32, X64::R9);                // save ptr base (unused)

        $asm->label('rts_digit_loop');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rts_digit_done');
        $asm->cqo();
        $asm->movImm(X64::R10, 10);
        $asm->idiv(X64::R10);                       // RAX=q, RDX=rem
        $asm->movToBp(-16, X64::RAX);
        $asm->addImm(X64::RDX, 0x30);               // ascii digit in DL
        $asm->movRFromBp(X64::R9, -32);
        $asm->subImm(X64::R9, 1);
        $asm->movByteFromDL(X64::R9);               // *--ptr = digit
        $asm->movToBp(-32, X64::R9);
        $asm->jmp('rts_digit_loop');

        $asm->label('rts_digit_done');
        $asm->movRFromBp(X64::R11, -24);            // neg flag
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rts_int_mkstr');
        $asm->movRFromBp(X64::R9, -32);
        $asm->subImm(X64::R9, 1);
        $asm->movImm(X64::RDX, 0x2D);               // '-'
        $asm->movByteFromDL(X64::R9);
        $asm->movToBp(-32, X64::R9);

        $asm->label('rts_int_mkstr');
        $asm->movRFromBp(X64::R9, -32);             // ptr points at first digit written
        $asm->movRR(X64::RCX, X64::R9);             // src = ptr
        $asm->movRR(X64::RAX, X64::RBP);
        $asm->subRR(X64::RAX, X64::R9);
        $asm->subImm(X64::RAX, 41);                 // len = (rbp-41) - ptr
        $asm->movRR(X64::RDX, X64::RAX);            // len
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);

        $asm->label('rts_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_to_bool(tagged in RCX) -> tagged bool in RAX
    // PHP truthiness: null/false/0/""/"0"/[] are falsy; everything else truthy.
    // ---------------------------------------------------------------------
    private static function emitToBool(X64 $asm): void
    {
        $asm->label('rt_to_bool');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_to_bool_int');              // low bit set -> integer

        $asm->cmpImm(X64::RCX, Value::NULL_);
        $asm->je('rt_to_bool_false');
        $asm->cmpImm(X64::RCX, Value::FALSE_);
        $asm->je('rt_to_bool_false');
        $asm->cmpImm(X64::RCX, Value::TRUE_);
        $asm->je('rt_to_bool_true');

        $asm->movRFromMem0(X64::R10, X64::RCX);   // heap object: read type tag
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_to_bool_string');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_to_bool_array');
        $asm->cmpImm(X64::R10, Value::TYPE_FLOAT);
        $asm->je('rt_to_bool_float');
        $asm->jmp('rt_to_bool_true');             // object/closure -> truthy

        $asm->label('rt_to_bool_float');
        // +0.0 and -0.0 are falsy; every other value (including NaN) is truthy.
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::FLOAT_BITS_OFFSET);
        $asm->shlImm(X64::R10, 1);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_to_bool_false');
        $asm->jmp('rt_to_bool_true');

        $asm->label('rt_to_bool_int');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->sarImm(X64::RAX, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_to_bool_true');
        $asm->jmp('rt_to_bool_false');

        $asm->label('rt_to_bool_string');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);   // length
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_to_bool_false');
        $asm->cmpImm(X64::R10, 1);
        $asm->jne('rt_to_bool_true');
        $asm->movRFromMem32(X64::RAX, X64::RCX, 16);  // first byte (NUL-padded)
        $asm->andImm(X64::RAX, 0xFF);
        $asm->cmpImm(X64::RAX, 0x30);                 // '0' -> falsy
        $asm->je('rt_to_bool_false');
        $asm->jmp('rt_to_bool_true');

        $asm->label('rt_to_bool_array');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);   // count
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_to_bool_false');
        $asm->jmp('rt_to_bool_true');

        $asm->label('rt_to_bool_true');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();
        $asm->label('rt_to_bool_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_object_new(propCount tagged in RCX) -> tagged object
    // layout: [type=3][refs][classId][prop0][prop1]...; props start at OBJECT_PROPERTIES_OFFSET
    // ---------------------------------------------------------------------
    private static function emitObjectNew(X64 $asm): void
    {
        $asm->label('rt_object_new');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);

        $asm->sarImm(X64::RCX, 1);              // prop count
        $asm->movToBp(-8, X64::RCX);            // n
        // size = object header + property slots.
        // Reject counts that cannot be represented as an allocation size
        // before shifting; otherwise the byte count can wrap to a small value.
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->jl('rt_oom');
        $asm->movRR(X64::R11, X64::RCX);
        $asm->shrImm(X64::R11, 61);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_oom');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->shlImm(X64::R10, 3);
        $asm->addImm(X64::R10, Value::OBJECT_HEADER_SIZE);
        $asm->jb('rt_oom');
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-16, X64::RAX);           // obj

        $asm->movImm(X64::R10, Value::TYPE_OBJECT);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movMem0FromR(X64::RAX, X64::R10);  // [obj] = type

        // Every newly allocated object starts with one owning reference,
        // representing the fresh expression result. Direct assignment of a
        // fresh new/clone/generator result transfers that owner; copies share
        // it. Dropping the last owner triggers lifecycle finalization.
        $asm->movImm(X64::R10, 1);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movMem32FromR32(X64::RAX, Value::OBJECT_REFS_OFFSET, X64::R10);
        $asm->movByteImm(X64::RAX, Value::OBJECT_FLAGS_OFFSET, 0);

        // Initialise the class-id slot as well: callers publish the concrete
        // class immediately after allocation, but no object header word should
        // contain uninitialised arena memory during that transition.
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movMem32FromR(X64::RAX, Value::OBJECT_CLASS_ID_OFFSET, X64::R10);

        // init props to NULL after the class id.
        $asm->zero(X64::R11);                   // i
        $asm->label('rt_obj_init_loop');
        $asm->movRFromBp(X64::R10, -8);
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jge('rt_obj_init_done');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::R10, X64::R11);
        $asm->shlImm(X64::R10, 3);
        $asm->addImm(X64::R10, Value::OBJECT_PROPERTIES_OFFSET); // props start
        $asm->addRR(X64::R10, X64::RAX);        // &prop[i]
        $asm->movImm(X64::R8, Value::NULL_);
        $asm->movMem0FromR(X64::R10, X64::R8);
        $asm->addImm(X64::R11, 1);
        $asm->jmp('rt_obj_init_loop');
        $asm->label('rt_obj_init_done');

        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_register');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * Dynamic instantiation by runtime class name (used for `new $class(...)`
     * and PDO FETCH_CLASS). Args are supplied as a tagged array.
     *
     *   __aot_new_object_by_name(RCX=tagged name, RDX=tagged args array,
     *                           R8=tagged deferCtor flag) -> object|NULL_
     *   __aot_invoke_ctor(RCX=tagged object, RDX=tagged args array) -> void
     */
    private static function emitDynamicNew(X64 $asm): void
    {
        // __aot_invoke_ctor: run __construct via vtable using rt_apply_meth.
        $asm->label('__aot_invoke_ctor');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);            // obj
        $asm->movToBp(-16, X64::RDX);           // args array
        $asm->movRFromMem32(X64::R11, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->movToBp(-24, X64::R11);           // tagged class id
        $asm->leaRip(X64::R10, '__aot_ctor_slot');
        $asm->movRFromMem0(X64::R10, X64::R10); // R10 = __construct slot index
        $asm->movRR(X64::RAX, X64::R11);        // RAX = tagged class id
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_dispatch');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-32, X64::RAX);           // target code addr
        $asm->movRFromBp(X64::R11, -24);
        $asm->sarImm(X64::R11, 1);              // raw class id
        $asm->leaRip(X64::R10, '__aot_class_ctor_meta');
        $asm->movRScaled0(X64::R8, X64::R10, X64::R11, 8);
        $asm->movRFromBp(X64::RCX, -32);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromBp(X64::R9, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_apply_meth');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // __aot_new_object_by_name
        $asm->label('__aot_new_object_by_name');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);            // tagged name
        $asm->movToBp(-16, X64::RDX);           // tagged args
        $asm->movToBp(-40, X64::R8);            // deferCtor flag
        $asm->movRR(X64::RCX, X64::RCX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('__aot_class_id_by_name');
        $asm->addImm(X64::RSP, 32);
        $asm->cmpImm(X64::RAX, Value::FALSE_);
        $asm->je('__aot_dynnew_fail');
        $asm->movToBp(-24, X64::RAX);           // tagged class id

        // propCount = __aot_class_props[rawId]
        $asm->movRR(X64::R11, X64::RAX);
        $asm->sarImm(X64::R11, 1);
        $asm->leaRip(X64::R10, '__aot_class_props');
        $asm->movRScaled0(X64::RCX, X64::R10, X64::R11, 8);
        $asm->shlImm(X64::RCX, 1);
        $asm->orImm(X64::RCX, 1);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_object_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-32, X64::RAX);           // obj
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->movMem32FromR(X64::R10, Value::OBJECT_CLASS_ID_OFFSET, X64::R11);

        // Apply scalar property defaults / readonly sentinels.
        $asm->movRFromBp(X64::RCX, -32);
        $asm->movRFromBp(X64::RDX, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('__aot_apply_prop_defaults');
        $asm->addImm(X64::RSP, 32);

        // Only invoke __construct when the class has one (ctor meta != 0).
        $asm->movRFromBp(X64::R10, -24);
        $asm->sarImm(X64::R10, 1);
        $asm->leaRip(X64::R11, '__aot_class_ctor_meta');
        $asm->movRScaled0(X64::R8, X64::R11, X64::R10, 8);
        $asm->movRFromBp(X64::R8, -40);
        // deferCtor is a PHP tagged int: encodeInt(0) means call now.
        $asm->cmpImm(X64::R8, Value::encodeInt(0));
        $asm->je('__aot_dynnew_call_ctor');
        $asm->jmp('__aot_dynnew_done');
        $asm->label('__aot_dynnew_call_ctor');
        // Call the shared ctor invoker.
        $asm->movRFromBp(X64::RCX, -32);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('__aot_invoke_ctor');
        $asm->addImm(X64::RSP, 32);

        $asm->label('__aot_dynnew_done');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('__aot_dynnew_fail');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_clone_object(object in RCX) -> shallow copy in RAX
    // Copies the classId and all property slots. The property count comes
    // from __aot_class_props[classId], emitted alongside the dispatch tables.
    // ---------------------------------------------------------------------
    private static function emitCloneObject(X64 $asm): void
    {
        $asm->label('rt_clone_object');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);            // src object
        $asm->movRFromMem32(X64::RAX, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET); // tagged class id
        $asm->sarImm(X64::RAX, 1);              // class id
        $asm->leaRip(X64::R10, '__aot_class_props');
        $asm->movRScaled0(X64::R11, X64::R10, X64::RAX, 8);
        $asm->movToBp(-24, X64::R11);           // property count (plain)

        // Allocate the destination object with the same property count.
        $asm->movRR(X64::RCX, X64::R11);
        $asm->shlImm(X64::RCX, 1);
        $asm->orImm(X64::RCX, 1);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_object_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);           // dst object

        // Copy classId + props: (count + 1) qwords starting at OBJECT_CLASS_ID_OFFSET.
        $asm->zero(X64::R11);                   // i = 0
        $asm->label('rt_clone_copy_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jg('rt_clone_copy_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRR(X64::R9, X64::R11);
        $asm->shlImm(X64::R9, 3);
        $asm->addImm(X64::R9, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->addRR(X64::RAX, X64::R9);
        $asm->addRR(X64::R10, X64::R9);
        $asm->movRFromMem0(X64::R8, X64::RAX);
        $asm->movToBp(-32, X64::R10);
        $asm->movRR(X64::RCX, X64::R8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -32);
        $asm->movMem0FromR(X64::R10, X64::RAX);
        $asm->addImm(X64::R11, 1);
        $asm->jmp('rt_clone_copy_loop');
        $asm->label('rt_clone_copy_done');

        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_box_arg(RCX=value) -> RAX = untagged box pointer.
     * Used when binding a by-reference parameter: an already-boxed argument
     * (caller passed a reference) is reused so writes propagate; otherwise a
     * fresh local box is allocated so the callee still has reference storage
     * without corrupting a non-box value. Box layout: [type=6][value].
     */
    private static function emitBoxArg(X64 $asm): void
    {
        $asm->label('rt_box_arg');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_box_arg_alloc');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_box_arg_alloc');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_box_arg_alloc');
        // Passing an existing box pointer to a new by-reference binding makes
        // that binding another owner of the box.
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::REF_REFS_OFFSET);
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_box_arg_reuse_done');
        $asm->addImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RCX, Value::REF_REFS_OFFSET, X64::R10);
        $asm->label('rt_box_arg_reuse_done');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_box_arg_alloc');
        $asm->movImm(X64::RCX, Value::REF_BOX_SIZE);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-16, X64::RAX);           // box ptr
        $asm->movImm(X64::R10, Value::TYPE_REF);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        // Fresh box owns one reference for the caller's new binding.
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RAX, Value::REF_REFS_OFFSET, X64::R10);
        $asm->zero(X64::R10);
        $asm->movMem32FromR32(X64::RAX, Value::REF_FLAGS_OFFSET, X64::R10);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -16);
        $asm->movMem32FromR(X64::R10, Value::REF_VALUE_OFFSET, X64::RAX);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_register');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_box_ensure(RCX=raw slot value) -> RAX=box pointer.
     * If RCX already holds a TYPE_REF box pointer it is returned unchanged
     * (idempotent boxing, safe to execute again on loop iterations or static
     * storage), otherwise a fresh box is allocated holding the value.
     */
    private static function emitBoxEnsure(X64 $asm): void
    {
        $asm->label('rt_box_ensure');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_box_ensure_new');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_box_ensure_new');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_box_ensure_new');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_box_ensure_new');
        $asm->movImm(X64::RCX, Value::REF_BOX_SIZE);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movImm(X64::R10, Value::TYPE_REF);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        // In-place promotion transfers the slot's value owner into the box.
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RAX, Value::REF_REFS_OFFSET, X64::R10);
        $asm->zero(X64::R10);
        $asm->movMem32FromR32(X64::RAX, Value::REF_FLAGS_OFFSET, X64::R10);
        $asm->movRFromBp(X64::R11, -8);
        $asm->movMem32FromR(X64::RAX, Value::REF_VALUE_OFFSET, X64::R11);
        $asm->movToBp(-16, X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_register');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_ref_deref(RCX=call result) -> RAX=value.
     * Reference-returning callables return a TYPE_REF box pointer carrying one
     * owner for the caller. For ordinary call results this is a fast pass-
     * through. For a box it shares the payload (caller-owned), releases the
     * box owner, and returns the payload value, so callers can consume
     * by-reference results through the ordinary owned-value contract.
     */
    private static function emitRefDeref(X64 $asm): void
    {
        $asm->label('rt_ref_deref');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_ref_deref_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_ref_deref_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_ref_deref_done');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);                  // box pointer
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->movToBp(-16, X64::R10);                 // borrowed payload
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);                 // caller-owned payload
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->label('rt_ref_deref_done');
        $asm->ret();
    }

    /**
     * rt_args_deref(RCX=array): replace any TYPE_REF entries in an argument
     * snapshot with their dereferenced payload owners. Used before applying a
     * spread call to runtime helpers that have no parameter-binding prologue
     * (strlen/count/internal __aot_* intrinsics), so reference boxes carried
     * by an unpacked array are seen as values by those helpers.
     */
    private static function emitArgsDeref(X64 $asm): void
    {
        $asm->label('rt_args_deref');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);              // array
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->movToBp(-16, X64::RAX);             // count
        $asm->zero(X64::R10);
        $asm->movToBp(-24, X64::R10);             // i
        $asm->label('rt_args_deref_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_args_deref_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -24);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-32, X64::RAX);             // entry ptr
        $asm->movRFromMem32(X64::RCX, X64::RAX, 8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_ref_deref');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -32);
        $asm->movMem32FromR(X64::R10, 8, X64::RAX);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp('rt_args_deref_loop');
        $asm->label('rt_args_deref_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * Property reference-box helpers. A declared/static property slot normally
     * holds a tagged value; once a reference is taken to it the slot holds a
     * raw TYPE_REF box pointer (which GC/refcount helpers already understand).
     * Reads dereference the box without changing ownership, writes store into
     * the box payload when boxed, and binding installs a shared reference box.
     */
    private static function emitPropRefHelpers(X64 $asm): void
    {
        // rt_prop_ref_ensure(RCX=address of property slot) -> RAX=owned box ptr.
        $asm->label('rt_prop_ref_ensure');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, 0xF);
        $asm->jne('rt_pre_new');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, Value::TYPE_REF);
        $asm->jne('rt_pre_new');
        $asm->movRR(X64::RCX, X64::R10);
        $asm->call('rt_share');
        $asm->jmp('rt_pre_done');
        $asm->label('rt_pre_new');
        $asm->movRR(X64::RCX, X64::R10);
        $asm->call('rt_box_ensure');         // box with one owner for the slot
        $asm->movRFromBp(X64::R11, -8);
        $asm->movMem0FromR(X64::R11, X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->call('rt_share');              // independent owner for the caller
        $asm->label('rt_pre_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_ref_read(RCX=raw value) -> RAX=borrowed value (payload if boxed).
        // Generic borrowed dereference used by by-value parameter binding so a
        // reference box coming from an unpacked argument array is copied by
        // value instead of leaking its box into a plain parameter slot.
        // rt_prop_read is the property-specific alias of the same helper.
        $asm->label('rt_ref_read');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_pr_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_pr_done');
        $asm->movRFromMem0(X64::R11, X64::RCX);
        $asm->cmpImm(X64::R11, Value::TYPE_REF);
        $asm->jne('rt_pr_done');
        $asm->movRFromMem32(X64::RAX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->label('rt_pr_done');
        $asm->ret();

        // Property-specific read: unset static property slots hold UNDEF_,
        // which must surface as null. Keep rt_ref_read untouched so omitted
        // argument sentinels survive by-value parameter binding for defaults.
        $asm->label('rt_prop_read');
        $asm->cmpImm(X64::RCX, Value::UNDEF_);
        $asm->je('rt_pr_undef');
        $asm->jmp('rt_ref_read');
        $asm->label('rt_pr_undef');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();

        // rt_prop_store(RCX=slot address, RDX=owned value, R8=releaseOld)
        // Consumes the incoming value owner; when boxed, replaces the box
        // payload instead of the slot pointer.
        $asm->label('rt_prop_store');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-24, X64::R8);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_ps_raw');
        // During teardown/GC sweep a property slot may hold a stale pointer
        // whose chunk was already released; publish the incoming value without
        // inspecting the old cell in those phases.
        $asm->leaRip(X64::R10, '__aot_shutdown');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_ps_raw');
        $asm->leaRip(X64::R10, '__aot_gc_defer');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_ps_raw');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, 0xF);
        $asm->jne('rt_ps_plain');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, Value::TYPE_REF);
        $asm->jne('rt_ps_plain');
        $asm->movRFromMem32(X64::R11, X64::R10, Value::REF_VALUE_OFFSET);
        // Assigning UNDEF_ is the compiler's unset sentinel. For a boxed
        // property this must detach the slot from its reference cell (other
        // aliases keep the box and its payload), not overwrite the shared
        // payload with UNDEF and leave a dangling reference.
        $asm->cmpImm(X64::RDX, Value::UNDEF_);
        $asm->je('rt_ps_unset');
        $asm->cmpRR(X64::R11, X64::RDX);
        $asm->je('rt_ps_same');
        $asm->movMem32FromR(X64::R10, Value::REF_VALUE_OFFSET, X64::RDX);
        $asm->movRR(X64::RCX, X64::R11);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_ps_done');
        $asm->label('rt_ps_unset');
        // R10 still holds the box pointer and slot is at [rbp-8].
        $asm->movRFromBp(X64::R11, -8);
        $asm->movImm(X64::R9, Value::UNDEF_);
        $asm->movMem0FromR(X64::R11, X64::R9);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_ps_done');
        $asm->label('rt_ps_plain');
        $asm->cmpRR(X64::R10, X64::RDX);
        $asm->je('rt_ps_same');
        $asm->movRFromBp(X64::R11, -8);
        $asm->movMem0FromR(X64::R11, X64::RDX);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_ps_done');
        $asm->label('rt_ps_same');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_ps_raw');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R11, -16);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->jmp('rt_ps_done');
        $asm->label('rt_ps_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_prop_raw_store(RCX=slot address, RDX=new array) -> void.
        // Raw COW writeback: transfer ownership of a freshly detached value
        // only when it differs from the current slot payload. If the slot
        // holds a TYPE_REF box (property bound by reference), update the box
        // payload instead of overwriting the box pointer; otherwise aliases
        // would be severed and the box leaked. Identical pointers are no-ops
        // because COW returns the existing value unchanged when refs <= 1.
        $asm->label('rt_prop_raw_store');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->leaRip(X64::R10, '__aot_shutdown');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_prs_raw');
        $asm->leaRip(X64::R10, '__aot_gc_defer');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_prs_raw');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem0(X64::R10, X64::R10);     // old slot value
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, 0xF);
        $asm->jne('rt_prs_plain');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, Value::TYPE_REF);
        $asm->jne('rt_prs_plain');
        // Boxed: compare the current payload against the incoming value.
        $asm->movRFromMem32(X64::R11, X64::R10, Value::REF_VALUE_OFFSET);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->cmpRR(X64::R11, X64::RDX);
        $asm->je('rt_prs_done');
        $asm->movRR(X64::RCX, X64::R11);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem0(X64::R10, X64::R10);     // reload the box pointer
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movMem32FromR(X64::R10, Value::REF_VALUE_OFFSET, X64::RDX);
        $asm->jmp('rt_prs_done');
        $asm->label('rt_prs_plain');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->cmpRR(X64::R10, X64::RDX);
        $asm->je('rt_prs_done');
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movMem0FromR(X64::R10, X64::RDX);
        $asm->jmp('rt_prs_done');
        $asm->label('rt_prs_raw');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movMem0FromR(X64::R10, X64::RDX);
        $asm->label('rt_prs_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_prop_append2(RCX=slot address, RDX=rhs) -> new string (refs=1).
        // Performs in-place `rt_append2` on the referenced destination (box
        // payload when the property holds a TYPE_REF box, otherwise the slot),
        // so `.=` on a reference-bound property preserves the alias with O(n)
        // append performance.
        $asm->label('rt_prop_append2');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);              // slot address
        $asm->movToBp(-16, X64::RDX);             // rhs
        $asm->movRFromMem0(X64::R10, X64::RCX);   // current slot value
        $asm->lea(X64::R11, X64::R10, Value::REF_VALUE_OFFSET);
        $asm->movRR(X64::R8, X64::R10);
        $asm->andImm(X64::R8, 0xF);
        $asm->jne('rt_ppa_plain');
        $asm->movRFromMem0(X64::R8, X64::R10);
        $asm->cmpImm(X64::R8, Value::TYPE_REF);
        $asm->jne('rt_ppa_plain');
        // Boxed property: append onto the payload and publish into the box.
        $asm->movRFromMem32(X64::R10, X64::R11, 0);
        $asm->jmp('rt_ppa_call');
        $asm->label('rt_ppa_plain');
        $asm->movRR(X64::R11, X64::RCX);
        $asm->label('rt_ppa_call');
        $asm->movToBp(-24, X64::R11);             // destination address
        $asm->movRR(X64::RCX, X64::R10);          // old value
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_append2');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->movMem0FromR(X64::R11, X64::RAX);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_prop_bind_ref(RCX=slot address, RDX=borrowed source value)
        // -> RAX=borrowed reference box now stored in the slot.
        $asm->label('rt_prop_bind_ref');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRR(X64::RCX, X64::RDX);
        $asm->call('rt_box_arg');            // new shared box owner for the slot
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');            // drop old slot cell after box share
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R11, -16);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movRR(X64::RAX, X64::R11);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_gc_register(RCX=container pointer): prepend a registry node so the
     * shutdown cycle sweep can find containers that remain referenced only
     * from cycles. Nodes themselves are plain arena blocks (not containers)
     * and are never removed; finalizers mark dead headers with refs == 0.
     */
    private static function emitGcRegister(X64 $asm): void
    {
        $asm->label('rt_gc_register');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        // Node layout: [container][next][prev][deferredNext].
        $asm->movImm(X64::RCX, 32);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_gc_register_done');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem0FromR(X64::RAX, X64::R10);       // node.container
        $asm->zero(X64::R10);
        $asm->lea(X64::R11, X64::RAX, 8);
        $asm->movMem0FromR(X64::R11, X64::R10);       // node.next
        $asm->lea(X64::R11, X64::RAX, 16);
        $asm->movMem0FromR(X64::R11, X64::R10);       // node.prev
        $asm->lea(X64::R11, X64::RAX, 24);
        $asm->movMem0FromR(X64::R11, X64::R10);       // node.deferredNext
        // Container header aux stores its registry node for O(1) removal.
        $asm->movRFromBp(X64::R11, -8);
        $asm->subImm(X64::R11, 24);                   // header + 8
        $asm->movMem0FromR(X64::R11, X64::RAX);
        // Append to tail, keeping prev links.
        $asm->leaRip(X64::R11, '__aot_gc_head');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_gc_register_have_head');
        $asm->movMem0FromR(X64::R11, X64::RAX);       // head = node
        $asm->leaRip(X64::R11, '__aot_gc_tail');
        $asm->movMem0FromR(X64::R11, X64::RAX);       // tail = node
        $asm->jmp('rt_gc_register_done');
        $asm->label('rt_gc_register_have_head');
        $asm->leaRip(X64::R11, '__aot_gc_tail');
        $asm->movRFromMem0(X64::R10, X64::R11);       // old tail
        $asm->lea(X64::RDX, X64::R10, 8);
        $asm->movRFromBp(X64::R8, -16);
        $asm->movMem0FromR(X64::RDX, X64::R8);        // tail.next = node
        $asm->lea(X64::RDX, X64::R8, 16);
        $asm->movMem0FromR(X64::RDX, X64::R10);       // node.prev = tail
        $asm->leaRip(X64::R11, '__aot_gc_tail');
        $asm->movMem0FromR(X64::R11, X64::R8);        // tail = node
        $asm->label('rt_gc_register_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_container_free(RCX=container payload): physically reclaim a truly
     * dead container header. Unlinks its GC registry node (or, while a
     * registry walk is active, clears the node's container pointer and
     * queues it on the deferred list for rt_gc_flush_deferred), frees the
     * node, and returns the container block to its bump free list. Preserves
     * the volatile scratch registers used by the finalizers.
     */
    private static function emitContainerFree(X64 $asm): void
    {
        $asm->label('rt_container_free');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-24, X64::R8);
        $asm->movToBp(-32, X64::R9);
        $asm->movToBp(-40, X64::R11);
        $asm->zero(X64::RAX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_container_free_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->subImm(X64::R10, 32);
        $asm->movR32FromMem32(X64::RDX, X64::R10, 0);
        $asm->movImm(X64::R11, 0x42554D50);
        $asm->cmpRR(X64::RDX, X64::R11);
        $asm->jne('rt_container_free_done');
        $asm->lea(X64::RDX, X64::R10, 8);
        $asm->movRFromMem0(X64::R11, X64::RDX);       // node
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_container_free_block');
        $asm->movToBp(-48, X64::R11);
        $asm->leaRip(X64::R9, '__aot_gc_defer');
        $asm->movRFromMem0(X64::R8, X64::R9);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_container_free_unlink');
        // Defer removal: clear node.container and queue node.
        $asm->zero(X64::RDX);
        $asm->movMem0FromR(X64::R11, X64::RDX);
        $asm->leaRip(X64::R9, '__aot_gc_deferred');
        $asm->movRFromMem0(X64::RDX, X64::R9);
        $asm->lea(X64::R8, X64::R11, 24);
        $asm->movMem0FromR(X64::R8, X64::RDX);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->jmp('rt_container_free_block');
        $asm->label('rt_container_free_unlink');
        $asm->lea(X64::R9, X64::R11, 16);
        $asm->movRFromMem0(X64::RDX, X64::R9);        // prev
        $asm->lea(X64::R9, X64::R11, 8);
        $asm->movRFromMem0(X64::R8, X64::R9);         // next
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_container_free_head');
        $asm->lea(X64::R9, X64::RDX, 8);
        $asm->movMem0FromR(X64::R9, X64::R8);         // prev.next = next
        $asm->jmp('rt_container_free_next');
        $asm->label('rt_container_free_head');
        $asm->leaRip(X64::R9, '__aot_gc_head');
        $asm->movMem0FromR(X64::R9, X64::R8);
        $asm->label('rt_container_free_next');
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_container_free_tail');
        $asm->lea(X64::R9, X64::R8, 16);
        $asm->movMem0FromR(X64::R9, X64::RDX);        // next.prev = prev
        $asm->jmp('rt_container_free_node');
        $asm->label('rt_container_free_tail');
        $asm->leaRip(X64::R9, '__aot_gc_tail');
        $asm->movMem0FromR(X64::R9, X64::RDX);
        $asm->label('rt_container_free_node');
        $asm->movRFromBp(X64::RCX, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_container_free_block');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::RAX, 1);
        $asm->label('rt_container_free_done');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromBp(X64::R8, -24);
        $asm->movRFromBp(X64::R9, -32);
        $asm->movRFromBp(X64::R11, -40);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_gc_flush_deferred(): unlink and free nodes queued while a GC
        // registry walk was active. Node.prev/next are read at flush time so
        // adjacent deferred nodes update each other correctly.
        $asm->label('rt_gc_flush_deferred');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-24, X64::R8);
        $asm->movToBp(-32, X64::R9);
        $asm->movToBp(-40, X64::R11);
        $asm->label('rt_gc_flush_deferred_loop');
        $asm->leaRip(X64::R10, '__aot_gc_deferred');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_gc_flush_deferred_done');
        $asm->lea(X64::R9, X64::R11, 24);
        $asm->movRFromMem0(X64::RDX, X64::R9);
        $asm->movMem0FromR(X64::R10, X64::RDX);       // head = deferredNext
        $asm->movToBp(-48, X64::R11);
        $asm->lea(X64::R9, X64::R11, 16);
        $asm->movRFromMem0(X64::RDX, X64::R9);        // prev
        $asm->lea(X64::R9, X64::R11, 8);
        $asm->movRFromMem0(X64::R8, X64::R9);         // next
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_gc_flush_deferred_head');
        $asm->lea(X64::R9, X64::RDX, 8);
        $asm->movMem0FromR(X64::R9, X64::R8);
        $asm->jmp('rt_gc_flush_deferred_next');
        $asm->label('rt_gc_flush_deferred_head');
        $asm->leaRip(X64::R9, '__aot_gc_head');
        $asm->movMem0FromR(X64::R9, X64::R8);
        $asm->label('rt_gc_flush_deferred_next');
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_gc_flush_deferred_tail');
        $asm->lea(X64::R9, X64::R8, 16);
        $asm->movMem0FromR(X64::R9, X64::RDX);
        $asm->jmp('rt_gc_flush_deferred_free');
        $asm->label('rt_gc_flush_deferred_tail');
        $asm->leaRip(X64::R9, '__aot_gc_tail');
        $asm->movMem0FromR(X64::R9, X64::RDX);
        $asm->label('rt_gc_flush_deferred_free');
        $asm->movRFromBp(X64::RCX, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gc_flush_deferred_loop');
        $asm->label('rt_gc_flush_deferred_done');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromBp(X64::R8, -24);
        $asm->movRFromBp(X64::R9, -32);
        $asm->movRFromBp(X64::R11, -40);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_temp_cleanup(RCX=&temp_slot[0], RDX=count): release `count` frame
     * temporary-owner slots starting at RCX and walking downward (slot i is
     * at RCX - i*8), clearing each slot to NULL. Called by statement cleanup
     * and by frame epilogue/exception cleanup; the compiler resets the frame
     * watermark separately.
     */
    private static function emitTempCleanup(X64 $asm): void
    {
        $asm->label('rt_temp_cleanup');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 80);
        $asm->movToBp(-8, X64::RCX);              // &slot[0] to release
        $asm->movToBp(-16, X64::RDX);             // count
        $asm->zero(X64::R10);
        $asm->movToBp(-24, X64::R10);             // index
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movToBp(-32, X64::R10);             // saved destructor exception
        $asm->label('rt_temp_cleanup_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_temp_cleanup_done');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->shlImm(X64::RAX, 3);
        $asm->movRFromBp(X64::R10, -8);
        $asm->subRR(X64::R10, X64::RAX);          // &slot[i]
        $asm->movRR(X64::RCX, X64::R10);
        $asm->lea(X64::RDX, X64::RBP, -32);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp('rt_temp_cleanup_loop');
        $asm->label('rt_temp_cleanup_done');
        $asm->movRFromBp(X64::R10, -32);
        $asm->cmpImm(X64::R10, Value::NULL_);
        $asm->je('rt_temp_cleanup_return');
        $asm->lea(X64::RCX, X64::RBP, -32);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_temp_cleanup_return');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_share(RCX=tagged value) -> RAX=same value.
     * Records one more owner of an array, string, or object value (refs++).
     * Counters saturate at their maximum and then become immortal, avoiding
     * wraparound into a false unique-owner state. Other values pass through.
     * Leaf helper: clobbers only RAX/R10/RCX.
     * String refs live at [obj+17+len] (after the NUL terminator); array refs
     * at [obj+40].
     */
    private static function emitShare(X64 $asm): void
    {
        $asm->label('rt_share');
        $asm->movRR(X64::RAX, X64::RCX);
        // Tagged integers (low bit 1) can never own heap payloads; check that
        // first so the overwhelmingly common integer store exits in 3 insns.
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_share_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_share_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_share_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je('rt_share_object');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_share_array');
        $asm->cmpImm(X64::R10, Value::TYPE_CLOSURE);
        $asm->je('rt_share_closure');
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->je('rt_share_ref');
        $asm->cmpImm(X64::R10, Value::TYPE_FLOAT);
        $asm->je('rt_share_ref');
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_share_done');
        // String: refs at ptr + len + 17. Only RAX/R10/RCX are clobbered.
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);   // len
        $asm->addRR(X64::R10, X64::RCX);
        $asm->addImm(X64::R10, 17);                   // &refs
        $asm->movRFromMem0(X64::RAX, X64::R10);
        // Saturate at UINT64_MAX. A saturated count is treated as immortal:
        // later releases must not make it appear uniquely owned.
        $asm->cmpImm(X64::RAX, -1);
        $asm->je('rt_share_string_saturated');
        $asm->addImm(X64::RAX, 1);
        $asm->movMem0FromR(X64::R10, X64::RAX);
        $asm->label('rt_share_string_saturated');
        $asm->movRR(X64::RAX, X64::RCX);              // restore return value
        $asm->jmp('rt_share_done');
        $asm->label('rt_share_array');
        $asm->movRFromMem32(X64::R10, X64::RCX, 40);
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_share_array_saturated');
        $asm->addImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, 40, X64::R10);
        $asm->label('rt_share_array_saturated');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->jmp('rt_share_done');
        $asm->label('rt_share_object');
        // Objects are identity values, not COW payloads. Track each owning
        // slot so the final release can become the destructor entry point.
        // The counter is a 32-bit field so the lifecycle flags byte at +12
        // stays independent of reference-count updates.
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::OBJECT_REFS_OFFSET);
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_share_object_saturated');
        $asm->addImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RCX, Value::OBJECT_REFS_OFFSET, X64::R10);
        $asm->label('rt_share_object_saturated');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->jmp('rt_share_done');
        $asm->label('rt_share_closure');
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::CLOSURE_REFS_OFFSET);
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_share_closure_saturated');
        $asm->addImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RCX, Value::CLOSURE_REFS_OFFSET, X64::R10);
        $asm->label('rt_share_closure_saturated');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->jmp('rt_share_done');
        $asm->label('rt_share_ref');
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::REF_REFS_OFFSET);
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_share_ref_saturated');
        $asm->addImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RCX, Value::REF_REFS_OFFSET, X64::R10);
        $asm->label('rt_share_ref_saturated');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->label('rt_share_done');
        $asm->ret();
    }

    /**
     * rt_ensure_owned(RCX=value): establish one owner only when the value
     * currently has no counted owner. Used when a runtime slot takes a return
     * value whose expression may be a fresh, refs=0 allocation.
     */
    private static function emitEnsureOwned(X64 $asm): void
    {
        $asm->label('rt_ensure_owned');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_ensure_owned_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_ensure_owned_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_ensure_owned_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_ensure_owned_array');
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je('rt_ensure_owned_object');
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_ensure_owned_done');

        // String refs live immediately after the NUL-terminated payload.
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->addRR(X64::R10, X64::RCX);
        $asm->addImm(X64::R10, 17);
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_ensure_owned_done');
        $asm->movImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->jmp('rt_ensure_owned_done');

        $asm->label('rt_ensure_owned_array');
        $asm->movRFromMem32(X64::R10, X64::RCX, 40);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_ensure_owned_done');
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, 40, X64::R10);
        $asm->jmp('rt_ensure_owned_done');

        $asm->label('rt_ensure_owned_object');
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::OBJECT_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_ensure_owned_done');
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RCX, Value::OBJECT_REFS_OFFSET, X64::R10);

        $asm->label('rt_ensure_owned_done');
        $asm->ret();
    }

    /**
     * rt_release(RCX=tagged value): drop one owner of an array/string/object.
     * Decrements refs when > 0 (never frees). Saturated counters are immortal
     * and remain saturated, preserving safe sharing after counter exhaustion.
     * Clobbers RAX/R10.
     */
    private static function emitRelease(X64 $asm): void
    {
        $asm->label('rt_release');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_release_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_release_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_release_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je('rt_release_object');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_release_array');
        $asm->cmpImm(X64::R10, Value::TYPE_CLOSURE);
        $asm->je('rt_release_closure');
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->je('rt_release_ref');
        $asm->cmpImm(X64::R10, Value::TYPE_FLOAT);
        $asm->je('rt_release_float');
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_release_done');
        // String: refs at ptr + len + 17 (u64).
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->addRR(X64::R10, X64::RCX);
        $asm->addImm(X64::R10, 17);
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_release_done');
        $asm->cmpImm(X64::RAX, -1);
        $asm->je('rt_release_done');                  // saturated => immortal
        $asm->subImm(X64::RAX, 1);
        $asm->movMem0FromR(X64::R10, X64::RAX);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_release_string_free');
        $asm->jmp('rt_release_done');
        $asm->label('rt_release_string_free');
        // Last owner dropped: release the heap string cell. Static literal
        // string objects carry a huge refcount and never reach zero; even if
        // one did, rt_free validates the Runtime allocation header first.
        $asm->jmp('rt_free');
        $asm->label('rt_release_array');
        $asm->movRFromMem32(X64::R10, X64::RCX, 40);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_release_done');
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_release_done');                  // saturated => immortal
        $asm->subImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, 40, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_release_done');
        // Last array owner dropped: release nested keys/values exactly once.
        $asm->jmp('rt_finalize_array');
        $asm->label('rt_release_object');
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::OBJECT_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_release_done');
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_release_done');                  // saturated => immortal
        $asm->subImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RCX, Value::OBJECT_REFS_OFFSET, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_release_done');
        // Re-entrant release while the finalizer is active must not start a
        // second finalization pass; the active finalizer will unpin.
        $asm->movzxByteFromMem(X64::R11, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R11, Value::OBJ_FLAG_FINALIZING);
        $asm->jne('rt_release_done');
        // Last owner dropped: hand the pinned object to the lifecycle
        // finalizer (generator close or user __destruct + property release).
        // rt_finalize_object returns directly to this helper's caller.
        $asm->jmp('rt_finalize_object');
        $asm->label('rt_release_closure');
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::CLOSURE_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_release_done');
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_release_done');
        $asm->subImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RCX, Value::CLOSURE_REFS_OFFSET, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_release_done');
        $asm->jmp('rt_finalize_closure');
        $asm->label('rt_release_ref');
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::REF_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_release_done');
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_release_done');
        $asm->subImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RCX, Value::REF_REFS_OFFSET, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_release_done');
        // Re-entrant release while the box finalizer is unpinning is a no-op.
        $asm->movR32FromMem32(X64::R11, X64::RCX, Value::REF_FLAGS_OFFSET);
        $asm->andImm(X64::R11, Value::REF_FLAG_FINALIZING);
        $asm->jne('rt_release_done');
        $asm->jmp('rt_finalize_ref');
        $asm->label('rt_release_float');
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::FLOAT_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_release_done');
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_release_done');
        $asm->subImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RCX, Value::FLOAT_REFS_OFFSET, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_release_done');
        $asm->jmp('rt_free');
        $asm->label('rt_release_done');
        $asm->ret();
    }

    /**
     * rt_finalize_object(RCX=tagged object): invoked with RCX=object when its
     * reference count reaches zero. The object is pinned with a finalizing
     * flag while its destructor / generator close runs, so recursive releases
     * cannot re-enter finalization and a resurrected object stays alive.
     *
     * Generator objects (flag bit 0) are closed through rt_gen_close instead
     * of walking their mixed raw/tagged property area. Ordinary objects call
     * the resolved __destruct() vtable entry (if any) while their properties
     * are still intact, then release each declared property once.
     */
    private static function emitFinalizeObject(X64 $asm): void
    {
        $asm->label('rt_finalize_object');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 176);            // 96-byte local handler at [rbp-176]
        $asm->movToBp(-8, X64::RCX);              // tagged object
        // Destructor / generator-close exceptions accumulate at -48.
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movToBp(-48, X64::R10);

        // Pin the object: refs was zero, restore one owner while finalizing.
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RCX, Value::OBJECT_REFS_OFFSET, X64::R10);
        // Set FINALIZING while preserving the generator bit.
        $asm->movzxByteFromMem(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->orImm(X64::R10, Value::OBJ_FLAG_FINALIZING);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->movByteFromAl(X64::RCX, Value::OBJECT_FLAGS_OFFSET);

        // Generator close takes precedence and must not walk raw metadata.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movzxByteFromMem(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::OBJ_FLAG_GENERATOR);
        $asm->je('rt_finalize_not_generator');
        $asm->leaRip(X64::RCX, 'rt_finalize_gen_exc');
        $asm->lea(X64::RDX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_push_local');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gen_close');
        $asm->addImm(X64::RSP, 32);
        $asm->lea(X64::RCX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_pop_local');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_finalize_unpin');
        $asm->label('rt_finalize_gen_exc');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_save_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_finalize_unpin');

        $asm->label('rt_finalize_not_generator');
        // Skip destructor when it already ran (resurrected object).
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movzxByteFromMem(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::OBJ_FLAG_DESTRUCTED);
        $asm->jne('rt_finalize_unpin');
        // Mark destroyed before invoking user code: a throwing destructor
        // must not run a second time when the pinned object is later seen.
        $asm->movzxByteFromMem(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->orImm(X64::R10, Value::OBJ_FLAG_DESTRUCTED);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->movByteFromAl(X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        // No __destruct slot declared anywhere: release properties.
        $asm->leaRip(X64::R10, '__aot_dtor_slot');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, -1);
        $asm->je('rt_finalize_unpin');

        // Resolve __destruct through the runtime class's vtable. An absent
        // entry points at rt_method_missing and is skipped.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->sarImm(X64::RAX, 1);
        $asm->leaRip(X64::R10, '__aot_class_table');
        $asm->movRScaled0(X64::R11, X64::R10, X64::RAX, 8);
        $asm->addRR(X64::R10, X64::R11);          // vtable base
        $asm->leaRip(X64::R11, '__aot_dtor_slot');
        $asm->movRFromMem0(X64::R11, X64::R11);   // slot index
        $asm->movRScaled0(X64::R11, X64::R10, X64::R11, 8); // code delta
        $asm->leaRip(X64::R10, 'rt_dispatch');
        $asm->addRR(X64::R10, X64::R11);          // target address
        $asm->leaRip(X64::R11, 'rt_method_missing');
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->je('rt_finalize_unpin');
        // Call __destruct($this) with the receiver in RCX. A stack-local
        // handler records a thrown exception so the object is still unpinned
        // and its properties released before the exception propagates.
        $asm->movToBp(-16, X64::R10);
        $asm->leaRip(X64::RCX, 'rt_finalize_dtor_exc');
        $asm->lea(X64::RDX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_push_local');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->callReg(X64::R10);
        $asm->addImm(X64::RSP, 32);
        $asm->lea(X64::RCX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_pop_local');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_finalize_unpin');

        $asm->label('rt_finalize_dtor_exc');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_save_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_finalize_unpin');

        $asm->label('rt_finalize_unpin');
        // Clear FINALIZING, then drop the pin. refs <= 1 means no
        // resurrection: mark zero and release declared property slots once.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movzxByteFromMem(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R10, ~Value::OBJ_FLAG_FINALIZING);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->movByteFromAl(X64::RCX, Value::OBJECT_FLAGS_OFFSET);

        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::OBJECT_REFS_OFFSET);
        $asm->cmpImm(X64::R10, 1);
        $asm->ja('rt_finalize_resurrected');
        // Truly dead: zero the count (recursive releases of this object from
        // its own properties then become no-ops instead of recursing).
        $asm->zero(X64::R10);
        $asm->movMem32FromR32(X64::RCX, Value::OBJECT_REFS_OFFSET, X64::R10);

        // Generator objects do not have a generic PHP property area.
        $asm->movzxByteFromMem(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::OBJ_FLAG_GENERATOR);
        $asm->jne('rt_finalize_dead_free');

        // Release declared property slots in declaration order.
        $asm->movRFromMem32(X64::RAX, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->sarImm(X64::RAX, 1);
        $asm->leaRip(X64::R10, '__aot_class_props');
        $asm->movRScaled0(X64::R11, X64::R10, X64::RAX, 8);
        $asm->movToBp(-24, X64::R11);             // property count
        $asm->zero(X64::R11);
        $asm->movToBp(-32, X64::R11);             // index
        $asm->label('rt_finalize_prop_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_finalize_dead_free');
        $asm->movRR(X64::R9, X64::R10);
        $asm->shlImm(X64::R9, 3);
        $asm->addImm(X64::R9, Value::OBJECT_PROPERTIES_OFFSET);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->addRR(X64::RCX, X64::R9);           // &prop[i]
        $asm->movToBp(-64, X64::RCX);
        $asm->movRFromBp(X64::RCX, -64);          // &prop[i]
        $asm->lea(X64::RDX, X64::RBP, -48);       // &saved destructor exception
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_finalize_prop_next');
        $asm->movRFromBp(X64::R10, -32);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-32, X64::R10);
        $asm->jmp('rt_finalize_prop_loop');

        $asm->label('rt_finalize_dead_free');
        // Re-check refs: a property destructor may have resurrected the object
        // by acquiring a fresh owner (refs incremented from zero).
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::OBJECT_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_finalize_done');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_container_free');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_finalize_done');

        $asm->label('rt_finalize_resurrected');
        // A destructor stored the object somewhere: drop only the pin owner.
        $asm->subImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RCX, Value::OBJECT_REFS_OFFSET, X64::R10);
        $asm->label('rt_finalize_done');
        $asm->movRFromBp(X64::R10, -48);
        $asm->cmpImm(X64::R10, Value::NULL_);
        $asm->je('rt_finalize_return');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_finalize_return');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_finalize_ref(RCX=box pointer): last-owner reference-box finalization.
     * Pins the box with FINALIZING and refs=1, transfers the payload out and
     * releases it exactly once. The payload is cleared first so recursive
     * releases (e.g. a destructor touching an alias) cannot double-release.
     */
    private static function emitFinalizeRef(X64 $asm): void
    {
        $asm->label('rt_finalize_ref');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 176);            // 96-byte local handler at [rbp-176]
        $asm->movToBp(-8, X64::RCX);
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movToBp(-48, X64::R10);             // saved payload exception
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RCX, Value::REF_REFS_OFFSET, X64::R10);
        $asm->movImm(X64::R10, Value::REF_FLAG_FINALIZING);
        $asm->movMem32FromR32(X64::RCX, Value::REF_FLAGS_OFFSET, X64::R10);
        $asm->movRFromMem32(X64::RDX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->movImm(X64::R11, Value::NULL_);
        $asm->movMem32FromR(X64::RCX, Value::REF_VALUE_OFFSET, X64::R11);
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_fin_ref_no_payload');
        $asm->movToBp(-16, X64::RDX);             // payload in guarded slot
        $asm->lea(X64::RCX, X64::RBP, -16);
        $asm->lea(X64::RDX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_fin_ref_no_payload');
        // If payload destruction somehow resurrected the box, keep the live
        // count; otherwise mark the header fully dead.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::REF_REFS_OFFSET);
        $asm->cmpImm(X64::R10, 1);
        $asm->ja('rt_fin_ref_keep_refs');
        $asm->zero(X64::R10);
        $asm->movMem32FromR32(X64::RCX, Value::REF_REFS_OFFSET, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_container_free');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_fin_ref_done');
        $asm->label('rt_fin_ref_keep_refs');
        $asm->zero(X64::R11);
        $asm->movMem32FromR32(X64::RCX, Value::REF_FLAGS_OFFSET, X64::R11);
        $asm->label('rt_fin_ref_done');
        $asm->movRFromBp(X64::R10, -48);
        $asm->cmpImm(X64::R10, Value::NULL_);
        $asm->je('rt_fin_ref_return');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_fin_ref_return');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_finalize_closure(RCX=closure): last-owner closure finalization.
     * Clears the reference count, then releases each captured value exactly
     * once. By-reference captures hold TYPE_REF box pointers, which rt_release
     * drops like any other counted owner.
     */
    private static function emitFinalizeClosure(X64 $asm): void
    {
        $asm->label('rt_finalize_closure');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 176);            // 96-byte local handler at [rbp-176]
        $asm->movToBp(-8, X64::RCX);
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movToBp(-48, X64::R10);             // saved capture exception
        $asm->zero(X64::R10);
        $asm->movMem32FromR32(X64::RCX, Value::CLOSURE_REFS_OFFSET, X64::R10);
        $asm->movR32FromMem32(X64::R11, X64::RCX, Value::CLOSURE_CAPCOUNT_OFFSET);
        $asm->movToBp(-16, X64::R11);
        $asm->zero(X64::R10);
        $asm->movToBp(-24, X64::R10);
        $asm->label('rt_fin_clo_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_fin_clo_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromBp(X64::R11, -24);
        $asm->shlImm(X64::R11, 3);
        $asm->addImm(X64::R11, Value::CLOSURE_CAPTURES_OFFSET);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-32, X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);          // &capture[i]
        $asm->lea(X64::RDX, X64::RBP, -48);       // &saved exception
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp('rt_fin_clo_loop');
        $asm->label('rt_fin_clo_done');
        // Free the closure block only when no capture destructor resurrected
        // it (the zeroed refcount would have been bumped by such an owner).
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::CLOSURE_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_fin_clo_ret');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_container_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_fin_clo_ret');
        $asm->movRFromBp(X64::R10, -48);
        $asm->cmpImm(X64::R10, Value::NULL_);
        $asm->je('rt_fin_clo_return');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_fin_clo_return');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * Adjust the reference count of a managed container edge by one. Used by
     * mid-execution trial-deletion cycle detection: outgoing edges are
     * subtracted before liveness marking and added back before sweeping.
     * Non-container values (ints, strings, null, immediates) are ignored.
     */
    private static function emitGcEdgeShift(X64 $asm, string $label, bool $add): void
    {
        $asm->label($label);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je($label . '_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne($label . '_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb($label . '_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne($label . '_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je($label . '_object');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je($label . '_array');
        $asm->cmpImm(X64::R10, Value::TYPE_CLOSURE);
        $asm->je($label . '_closure');
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->je($label . '_ref');
        $asm->jmp($label . '_done');

        foreach ([
            'object' => Value::OBJECT_REFS_OFFSET,
            'array' => 40,
            'closure' => Value::CLOSURE_REFS_OFFSET,
            'ref' => Value::REF_REFS_OFFSET,
        ] as $kind => $offset) {
            $asm->label($label . '_' . $kind);
            $asm->movR32FromMem32(X64::R10, X64::RCX, $offset);
            if (!$add) {
                $asm->testRR(X64::R10, X64::R10);
                $asm->je($label . '_done');
            }
            $asm->movImm(X64::RAX, 0xFFFFFFFF);
            $asm->cmpRR(X64::R10, X64::RAX);
            $asm->je($label . '_done');
            if ($add) $asm->addImm(X64::R10, 1);
            else $asm->subImm(X64::R10, 1);
            $asm->movMem32FromR32(X64::RCX, $offset, X64::R10);
            $asm->jmp($label . '_done');
        }
        $asm->label($label . '_done');
        $asm->ret();
    }

    /**
     * Enumerate every owned outgoing container edge of one container and pass
     * it to the edge-shift helper. Generator objects have raw runtime fields,
     * so their owned tagged slots and captured stack-argument snapshot are
     * walked explicitly instead of using the declared-property table.
     */
    private static function emitGcContainerShift(X64 $asm, string $label, string $edgeFn): void
    {
        $asm->label($label);
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je($label . '_object');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je($label . '_array');
        $asm->cmpImm(X64::R10, Value::TYPE_CLOSURE);
        $asm->je($label . '_closure');
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->je($label . '_ref');
        $asm->jmp($label . '_done');

        $asm->label($label . '_object');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movzxByteFromMem(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::OBJ_FLAG_GENERATOR);
        $asm->jne($label . '_generator');
        $asm->movRFromMem32(X64::RAX, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->sarImm(X64::RAX, 1);
        $asm->leaRip(X64::R10, '__aot_class_props');
        $asm->movRScaled0(X64::R11, X64::R10, X64::RAX, 8);
        $asm->movToBp(-16, X64::R11);
        $asm->zero(X64::R10);
        $asm->movToBp(-24, X64::R10);
        $asm->label($label . '_prop_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge($label . '_done');
        $asm->movRFromBp(X64::R9, -8);
        $asm->movRR(X64::R11, X64::R10);
        $asm->shlImm(X64::R11, 3);
        $asm->addImm(X64::R11, Value::OBJECT_PROPERTIES_OFFSET);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::R9);
        $asm->subImm(X64::RSP, 32);
        $asm->call($edgeFn);
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp($label . '_prop_loop');

        $asm->label($label . '_generator');
        foreach ([
            GeneratorRuntime::OFF_ARG0, GeneratorRuntime::OFF_ARG1,
            GeneratorRuntime::OFF_ARG2, GeneratorRuntime::OFF_ARG3,
            GeneratorRuntime::OFF_CUR, GeneratorRuntime::OFF_KEY,
            GeneratorRuntime::OFF_RET, GeneratorRuntime::OFF_SENT,
        ] as $off) {
            $asm->movRFromBp(X64::R10, -8);
            $asm->movRFromMem32(X64::RCX, X64::R10, $off);
            $asm->subImm(X64::RSP, 32);
            $asm->call($edgeFn);
            $asm->addImm(X64::RSP, 32);
        }
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R9, X64::R10, GeneratorRuntime::OFF_SARGS);
        $asm->movToBp(-32, X64::R9);
        $asm->movRFromMem32(X64::R11, X64::R10, GeneratorRuntime::OFF_SARGN);
        $asm->movToBp(-40, X64::R11);
        $asm->zero(X64::R10);
        $asm->movToBp(-24, X64::R10);
        $asm->label($label . '_sargs_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -40);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge($label . '_gen_frames');
        $asm->movRFromBp(X64::R9, -32);
        $asm->testRR(X64::R9, X64::R9);
        $asm->je($label . '_gen_frames');
        $asm->movRR(X64::R11, X64::R10);
        $asm->shlImm(X64::R11, 3);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::R9);
        $asm->subImm(X64::RSP, 32);
        $asm->call($edgeFn);
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp($label . '_sargs_loop');

        // Suspended generator frames: attribute each frame's owned root slots
        // and active temporary-owner stack to the generator object.
        $asm->label($label . '_gen_frames');
        $wmOffset = -8 - Scope::TEMP_WATERMARK_SLOT * 8;
        $ownerOffset = -8 - Scope::TEMP_OWNER_BASE * 8;
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R9, X64::R10, GeneratorRuntime::OFF_FHEAD);
        $asm->movToBp(-48, X64::R9);
        $asm->label($label . '_gen_frame_loop');
        $asm->movRFromBp(X64::R9, -48);
        $asm->testRR(X64::R9, X64::R9);
        $asm->je($label . '_done');
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->movToBp(-48, X64::R10);
        $asm->movRFromMem32(X64::R10, X64::R9, 8);
        $asm->movToBp(-56, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::R9, 16);
        $asm->movToBp(-64, X64::R11);
        $asm->label($label . '_gen_meta_loop');
        $asm->movRFromBp(X64::R9, -64);
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je($label . '_gen_temp_init');
        $asm->addImm(X64::R9, 8);
        $asm->movToBp(-64, X64::R9);
        $asm->movRFromBp(X64::RCX, -56);
        $asm->addRR(X64::RCX, X64::R10);
        $asm->movRFromMem0(X64::RCX, X64::RCX);
        $asm->subImm(X64::RSP, 32);
        $asm->call($edgeFn);
        $asm->addImm(X64::RSP, 32);
        $asm->jmp($label . '_gen_meta_loop');
        $asm->label($label . '_gen_temp_init');
        $asm->movRFromBp(X64::R10, -56);
        $asm->movRFromMem32(X64::R11, X64::R10, $wmOffset);
        $asm->cmpImm(X64::R11, Scope::TEMP_OWNER_SLOTS);
        $asm->jle($label . '_gen_wm_ok');
        $asm->movImm(X64::R11, Scope::TEMP_OWNER_SLOTS);
        $asm->label($label . '_gen_wm_ok');
        $asm->movToBp(-72, X64::R11);
        $asm->zero(X64::R10);
        $asm->movToBp(-80, X64::R10);
        $asm->label($label . '_gen_temp_loop');
        $asm->movRFromBp(X64::R10, -80);
        $asm->movRFromBp(X64::R11, -72);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge($label . '_gen_frame_loop');
        $asm->movRFromBp(X64::R9, -56);
        $asm->lea(X64::RCX, X64::R9, $ownerOffset);
        $asm->movRR(X64::R11, X64::R10);
        $asm->shlImm(X64::R11, 3);
        $asm->subRR(X64::RCX, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::RCX);
        $asm->subImm(X64::RSP, 32);
        $asm->call($edgeFn);
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -80);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-80, X64::R10);
        $asm->jmp($label . '_gen_temp_loop');

        $asm->label($label . '_array');
        $asm->movRFromBp(X64::R9, -8);
        $asm->movRFromMem32(X64::R11, X64::R9, 8);
        $asm->movToBp(-16, X64::R11);
        $asm->movRFromMem32(X64::R9, X64::R9, 24);
        $asm->movToBp(-32, X64::R9);
        $asm->zero(X64::R10);
        $asm->movToBp(-24, X64::R10);
        $asm->label($label . '_arr_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge($label . '_done');
        $asm->movRFromBp(X64::R9, -32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movRFromMem32(X64::RCX, X64::R9, 8);
        $asm->subImm(X64::RSP, 32);
        $asm->call($edgeFn);
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp($label . '_arr_loop');

        $asm->label($label . '_closure');
        $asm->movRFromBp(X64::R9, -8);
        $asm->movR32FromMem32(X64::R11, X64::R9, Value::CLOSURE_CAPCOUNT_OFFSET);
        $asm->movToBp(-16, X64::R11);
        $asm->zero(X64::R10);
        $asm->movToBp(-24, X64::R10);
        $asm->label($label . '_clo_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge($label . '_done');
        $asm->movRFromBp(X64::R9, -8);
        $asm->movRFromBp(X64::R11, -24);
        $asm->shlImm(X64::R11, 3);
        $asm->addImm(X64::R11, Value::CLOSURE_CAPTURES_OFFSET);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::R9);
        $asm->subImm(X64::RSP, 32);
        $asm->call($edgeFn);
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp($label . '_clo_loop');

        $asm->label($label . '_ref');
        $asm->movRFromBp(X64::R9, -8);
        $asm->movRFromMem32(X64::RCX, X64::R9, Value::REF_VALUE_OFFSET);
        $asm->subImm(X64::RSP, 32);
        $asm->call($edgeFn);
        $asm->addImm(X64::RSP, 32);

        $asm->label($label . '_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_gc_live(RCX=tagged value or raw box pointer): propagate the
     * mid-execution LIVE mark through owned container edges. Unlike the
     * shutdown mark pass this walks generator-owned fields and snapshots.
     */
    private static function emitGcLive(X64 $asm): void
    {
        $asm->label('rt_gc_live');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_gc_live_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_gc_live_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_gc_live_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_gc_live_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je('rt_gc_live_object');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_gc_live_array');
        $asm->cmpImm(X64::R10, Value::TYPE_CLOSURE);
        $asm->je('rt_gc_live_closure');
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->je('rt_gc_live_ref');
        $asm->jmp('rt_gc_live_done');

        $asm->label('rt_gc_live_object');
        $asm->movzxByteFromMem(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::OBJ_FLAG_GC_LIVE);
        $asm->jne('rt_gc_live_done');
        $asm->movzxByteFromMem(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->orImm(X64::R10, Value::OBJ_FLAG_GC_LIVE);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->movByteFromAl(X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->movzxByteFromMem(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::OBJ_FLAG_GENERATOR);
        $asm->jne('rt_gc_live_generator');
        $asm->movRFromMem32(X64::RAX, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->sarImm(X64::RAX, 1);
        $asm->leaRip(X64::R10, '__aot_class_props');
        $asm->movRScaled0(X64::R11, X64::R10, X64::RAX, 8);
        $asm->movToBp(-16, X64::R11);
        $asm->zero(X64::R10);
        $asm->movToBp(-24, X64::R10);
        $asm->label('rt_gc_live_obj_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_gc_live_done');
        $asm->movRFromBp(X64::R9, -8);
        $asm->movRR(X64::R11, X64::R10);
        $asm->shlImm(X64::R11, 3);
        $asm->addImm(X64::R11, Value::OBJECT_PROPERTIES_OFFSET);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::R9);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_live');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp('rt_gc_live_obj_loop');

        $asm->label('rt_gc_live_generator');
        foreach ([
            GeneratorRuntime::OFF_ARG0, GeneratorRuntime::OFF_ARG1,
            GeneratorRuntime::OFF_ARG2, GeneratorRuntime::OFF_ARG3,
            GeneratorRuntime::OFF_CUR, GeneratorRuntime::OFF_KEY,
            GeneratorRuntime::OFF_RET, GeneratorRuntime::OFF_SENT,
        ] as $off) {
            $asm->movRFromBp(X64::R10, -8);
            $asm->movRFromMem32(X64::RCX, X64::R10, $off);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_gc_live');
            $asm->addImm(X64::RSP, 32);
        }
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R9, X64::R10, GeneratorRuntime::OFF_SARGS);
        $asm->movToBp(-32, X64::R9);
        $asm->movRFromMem32(X64::R11, X64::R10, GeneratorRuntime::OFF_SARGN);
        $asm->movToBp(-16, X64::R11);
        $asm->zero(X64::R10);
        $asm->movToBp(-24, X64::R10);
        $asm->label('rt_gc_live_gen_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_gc_live_gen_frames');
        $asm->movRFromBp(X64::R9, -32);
        $asm->testRR(X64::R9, X64::R9);
        $asm->je('rt_gc_live_gen_frames');
        $asm->movRR(X64::R11, X64::R10);
        $asm->shlImm(X64::R11, 3);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::R9);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_live');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp('rt_gc_live_gen_loop');

        // Live propagation through suspended generator frame roots.
        $asm->label('rt_gc_live_gen_frames');
        $wmOffset = -8 - Scope::TEMP_WATERMARK_SLOT * 8;
        $ownerOffset = -8 - Scope::TEMP_OWNER_BASE * 8;
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R9, X64::R10, GeneratorRuntime::OFF_FHEAD);
        $asm->movToBp(-48, X64::R9);
        $asm->label('rt_gc_live_gen_frame_loop');
        $asm->movRFromBp(X64::R9, -48);
        $asm->testRR(X64::R9, X64::R9);
        $asm->je('rt_gc_live_done');
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->movToBp(-48, X64::R10);
        $asm->movRFromMem32(X64::R10, X64::R9, 8);
        $asm->movToBp(-56, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::R9, 16);
        $asm->movToBp(-64, X64::R11);
        $asm->label('rt_gc_live_gen_meta_loop');
        $asm->movRFromBp(X64::R9, -64);
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_live_gen_temp_init');
        $asm->addImm(X64::R9, 8);
        $asm->movToBp(-64, X64::R9);
        $asm->movRFromBp(X64::RCX, -56);
        $asm->addRR(X64::RCX, X64::R10);
        $asm->movRFromMem0(X64::RCX, X64::RCX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_live');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gc_live_gen_meta_loop');
        $asm->label('rt_gc_live_gen_temp_init');
        $asm->movRFromBp(X64::R10, -56);
        $asm->movRFromMem32(X64::R11, X64::R10, $wmOffset);
        $asm->cmpImm(X64::R11, Scope::TEMP_OWNER_SLOTS);
        $asm->jle('rt_gc_live_gen_wm_ok');
        $asm->movImm(X64::R11, Scope::TEMP_OWNER_SLOTS);
        $asm->label('rt_gc_live_gen_wm_ok');
        $asm->movToBp(-72, X64::R11);
        $asm->zero(X64::R10);
        $asm->movToBp(-80, X64::R10);
        $asm->label('rt_gc_live_gen_temp_loop');
        $asm->movRFromBp(X64::R10, -80);
        $asm->movRFromBp(X64::R11, -72);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_gc_live_gen_frame_loop');
        $asm->movRFromBp(X64::R9, -56);
        $asm->lea(X64::RCX, X64::R9, $ownerOffset);
        $asm->movRR(X64::R11, X64::R10);
        $asm->shlImm(X64::R11, 3);
        $asm->subRR(X64::RCX, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::RCX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_live');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -80);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-80, X64::R10);
        $asm->jmp('rt_gc_live_gen_temp_loop');

        $asm->label('rt_gc_live_array');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::ARRAY_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::ARRAY_FLAG_GC_LIVE);
        $asm->jne('rt_gc_live_done');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::ARRAY_FLAGS_OFFSET);
        $asm->orImm(X64::R10, Value::ARRAY_FLAG_GC_LIVE);
        $asm->movMem32FromR(X64::RCX, Value::ARRAY_FLAGS_OFFSET, X64::R10);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->movToBp(-16, X64::R10);
        $asm->movRFromMem32(X64::R10, X64::RCX, 24);
        $asm->movToBp(-32, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToBp(-24, X64::R10);
        $asm->label('rt_gc_live_arr_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_gc_live_done');
        $asm->movRFromBp(X64::R9, -32);
        $asm->movRR(X64::R11, X64::R10);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movRFromMem32(X64::RCX, X64::R9, 8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_live');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp('rt_gc_live_arr_loop');

        $asm->label('rt_gc_live_closure');
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::CLOSURE_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::CLOSURE_FLAG_GC_LIVE);
        $asm->jne('rt_gc_live_done');
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::CLOSURE_FLAGS_OFFSET);
        $asm->orImm(X64::R10, Value::CLOSURE_FLAG_GC_LIVE);
        $asm->movMem32FromR32(X64::RCX, Value::CLOSURE_FLAGS_OFFSET, X64::R10);
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::CLOSURE_CAPCOUNT_OFFSET);
        $asm->movToBp(-16, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToBp(-24, X64::R10);
        $asm->label('rt_gc_live_clo_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_gc_live_done');
        $asm->movRFromBp(X64::R9, -8);
        $asm->movRFromBp(X64::R11, -24);
        $asm->shlImm(X64::R11, 3);
        $asm->addImm(X64::R11, Value::CLOSURE_CAPTURES_OFFSET);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::R9);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_live');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp('rt_gc_live_clo_loop');

        $asm->label('rt_gc_live_ref');
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::REF_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::REF_FLAG_GC_LIVE);
        $asm->jne('rt_gc_live_done');
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::REF_FLAGS_OFFSET);
        $asm->orImm(X64::R10, Value::REF_FLAG_GC_LIVE);
        $asm->movMem32FromR32(X64::RCX, Value::REF_FLAGS_OFFSET, X64::R10);
        $asm->movRFromMem32(X64::RCX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_live');
        $asm->addImm(X64::RSP, 32);

        $asm->label('rt_gc_live_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_gc_collect(): mid-execution unreachable-cycle collection.
     *
     * Trial deletion uses reference counts plus the container graph instead of
     * scanning runtime stack roots: every ownership reference that does not
     * come from another managed container remains in the trial count and marks
     * the target live. Outgoing edges of every collectible container are
     * subtracted, live marking starts from nodes with a positive remaining
     * count, outgoing edges are restored, and unmarked candidates are handed
     * to the existing finalizers. Containers that are finalizing or have a
     * saturated count are never candidates and keep their edges unmodified.
     * The collector is non-reentrant; a destructor calling gc_collect_cycles()
     * while the sweep runs observes a no-op.
     */
    private static function emitGcCollect(X64 $asm): void
    {
        $asm->label('rt_gc_collect');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 176);            // 96-byte local handler at [rbp-176]
        // Cycle collection subtracts container edges using global trial
        // counts and walks only the current thread's frame roots. While
        // worker threads exist (possibly blocked with live stack roots),
        // defer collection to keep those roots safe.
        $asm->leaRip(X64::R10, '__aot_thread_count');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_gc_collect_single_thread');
        $asm->movImm(X64::RAX, 0);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_gc_collect_single_thread');
        $asm->leaRip(X64::R10, '__aot_gc_running');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_gc_collect_start');
        $asm->movImm(X64::RAX, 1);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_gc_collect_start');
        $asm->movImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);
        // Registry iteration: defer node removal until collection finishes.
        $asm->leaRip(X64::R10, '__aot_gc_defer');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->addImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);

        // Phase 1: classify live-counted containers and subtract internal edges.
        $asm->leaRip(X64::R10, '__aot_gc_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movToBp(-8, X64::R11);
        $asm->label('rt_gc_collect_p1');
        $asm->movRFromBp(X64::R10, -8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_p1b_init');
        $asm->movRFromMem0(X64::R8, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::R10, 8);
        $asm->movToBp(-8, X64::R11);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_gc_collect_p1');
        $asm->movRR(X64::R9, X64::R8);
        $asm->andImm(X64::R9, 0xF);
        $asm->jne('rt_gc_collect_p1');
        $asm->movImm(X64::R9, 16);
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jb('rt_gc_collect_p1');
        $asm->movRFromMem0(X64::R9, X64::R8);
        $asm->cmpImm(X64::R9, Value::TYPE_OBJECT);
        $asm->je('rt_gc_collect_p1_object');
        $asm->cmpImm(X64::R9, Value::TYPE_ARRAY);
        $asm->je('rt_gc_collect_p1_array');
        $asm->cmpImm(X64::R9, Value::TYPE_CLOSURE);
        $asm->je('rt_gc_collect_p1_closure');
        $asm->cmpImm(X64::R9, Value::TYPE_REF);
        $asm->je('rt_gc_collect_p1_ref');
        $asm->jmp('rt_gc_collect_p1');

        $asm->label('rt_gc_collect_p1_object');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::OBJECT_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_p1');
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_gc_collect_p1');
        $asm->movzxByteFromMem(X64::R11, X64::R8, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R11, Value::OBJ_FLAG_FINALIZING);
        $asm->jne('rt_gc_collect_p1');
        $asm->movzxByteFromMem(X64::R11, X64::R8, Value::OBJECT_FLAGS_OFFSET);
        $asm->orImm(X64::R11, Value::OBJ_FLAG_GC_CAND);
        $asm->movRR(X64::RAX, X64::R11);
        $asm->movByteFromAl(X64::R8, Value::OBJECT_FLAGS_OFFSET);
        $asm->jmp('rt_gc_collect_p1');

        $asm->label('rt_gc_collect_p1_array');
        $asm->movRFromMem32(X64::R10, X64::R8, 40);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_p1');
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_gc_collect_p1');
        $asm->movRFromMem32(X64::R11, X64::R8, Value::ARRAY_FLAGS_OFFSET);
        $asm->andImm(X64::R11, Value::ARRAY_FLAG_FINALIZING);
        $asm->jne('rt_gc_collect_p1');
        $asm->movRFromMem32(X64::R11, X64::R8, Value::ARRAY_FLAGS_OFFSET);
        $asm->orImm(X64::R11, Value::ARRAY_FLAG_GC_CAND);
        $asm->movMem32FromR(X64::R8, Value::ARRAY_FLAGS_OFFSET, X64::R11);
        $asm->jmp('rt_gc_collect_p1');

        $asm->label('rt_gc_collect_p1_closure');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::CLOSURE_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_p1');
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_gc_collect_p1');
        $asm->movR32FromMem32(X64::R11, X64::R8, Value::CLOSURE_FLAGS_OFFSET);
        $asm->orImm(X64::R11, Value::CLOSURE_FLAG_GC_CAND);
        $asm->movMem32FromR32(X64::R8, Value::CLOSURE_FLAGS_OFFSET, X64::R11);
        $asm->jmp('rt_gc_collect_p1');

        $asm->label('rt_gc_collect_p1_ref');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::REF_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_p1');
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->je('rt_gc_collect_p1');
        $asm->movR32FromMem32(X64::R11, X64::R8, Value::REF_FLAGS_OFFSET);
        $asm->andImm(X64::R11, Value::REF_FLAG_FINALIZING);
        $asm->jne('rt_gc_collect_p1');
        $asm->movR32FromMem32(X64::R11, X64::R8, Value::REF_FLAGS_OFFSET);
        $asm->orImm(X64::R11, Value::REF_FLAG_GC_CAND);
        $asm->movMem32FromR32(X64::R8, Value::REF_FLAGS_OFFSET, X64::R11);
        $asm->jmp('rt_gc_collect_p1');

        // Phase 1b: subtract outgoing edges only after every candidate has
        // been classified from its original reference count. Doing both in a
        // single pass would let an earlier edge subtraction reduce a later
        // container's count to zero before it was marked as a candidate.
        $asm->label('rt_gc_collect_p1b_init');
        $asm->leaRip(X64::R10, '__aot_gc_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movToBp(-8, X64::R11);
        $asm->label('rt_gc_collect_p1b');
        $asm->movRFromBp(X64::R10, -8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_p2_init');
        $asm->movRFromMem0(X64::R8, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::R10, 8);
        $asm->movToBp(-8, X64::R11);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_gc_collect_p1b');
        $asm->movRR(X64::R9, X64::R8);
        $asm->andImm(X64::R9, 0xF);
        $asm->jne('rt_gc_collect_p1b');
        $asm->movImm(X64::R9, 16);
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jb('rt_gc_collect_p1b');
        $asm->movRFromMem0(X64::R9, X64::R8);
        $asm->cmpImm(X64::R9, Value::TYPE_OBJECT);
        $asm->je('rt_gc_collect_p1b_object');
        $asm->cmpImm(X64::R9, Value::TYPE_ARRAY);
        $asm->je('rt_gc_collect_p1b_array');
        $asm->cmpImm(X64::R9, Value::TYPE_CLOSURE);
        $asm->je('rt_gc_collect_p1b_closure');
        $asm->cmpImm(X64::R9, Value::TYPE_REF);
        $asm->je('rt_gc_collect_p1b_ref');
        $asm->jmp('rt_gc_collect_p1b');
        $asm->label('rt_gc_collect_p1b_object');
        $asm->movzxByteFromMem(X64::R11, X64::R8, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R11, Value::OBJ_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_p1b');
        $asm->jmp('rt_gc_collect_p1b_call');
        $asm->label('rt_gc_collect_p1b_array');
        $asm->movRFromMem32(X64::R11, X64::R8, Value::ARRAY_FLAGS_OFFSET);
        $asm->andImm(X64::R11, Value::ARRAY_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_p1b');
        $asm->jmp('rt_gc_collect_p1b_call');
        $asm->label('rt_gc_collect_p1b_closure');
        $asm->movR32FromMem32(X64::R11, X64::R8, Value::CLOSURE_FLAGS_OFFSET);
        $asm->andImm(X64::R11, Value::CLOSURE_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_p1b');
        $asm->jmp('rt_gc_collect_p1b_call');
        $asm->label('rt_gc_collect_p1b_ref');
        $asm->movR32FromMem32(X64::R11, X64::R8, Value::REF_FLAGS_OFFSET);
        $asm->andImm(X64::R11, Value::REF_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_p1b');
        $asm->label('rt_gc_collect_p1b_call');
        $asm->movRR(X64::RCX, X64::R8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_shift_sub');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gc_collect_p1b');

        // Phase 2: containers with a positive remaining count are externally
        // rooted; propagate LIVE through their owned edges.
        $asm->label('rt_gc_collect_p2_init');
        $asm->leaRip(X64::R10, '__aot_gc_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movToBp(-8, X64::R11);
        $asm->label('rt_gc_collect_p2');
        $asm->movRFromBp(X64::R10, -8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_p3_init');
        $asm->movRFromMem0(X64::R8, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::R10, 8);
        $asm->movToBp(-8, X64::R11);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_gc_collect_p2');
        $asm->movRR(X64::R9, X64::R8);
        $asm->andImm(X64::R9, 0xF);
        $asm->jne('rt_gc_collect_p2');
        $asm->movImm(X64::R9, 16);
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jb('rt_gc_collect_p2');
        $asm->movRFromMem0(X64::R9, X64::R8);
        $asm->cmpImm(X64::R9, Value::TYPE_OBJECT);
        $asm->je('rt_gc_collect_p2_object');
        $asm->cmpImm(X64::R9, Value::TYPE_ARRAY);
        $asm->je('rt_gc_collect_p2_array');
        $asm->cmpImm(X64::R9, Value::TYPE_CLOSURE);
        $asm->je('rt_gc_collect_p2_closure');
        $asm->cmpImm(X64::R9, Value::TYPE_REF);
        $asm->je('rt_gc_collect_p2_ref');
        $asm->jmp('rt_gc_collect_p2');
        foreach ([
            ['object', Value::OBJECT_REFS_OFFSET],
            ['array', 40],
            ['closure', Value::CLOSURE_REFS_OFFSET],
            ['ref', Value::REF_REFS_OFFSET],
        ] as [$kind, $offset]) {
            $asm->label('rt_gc_collect_p2_' . $kind);
            if ($kind === 'array') {
                $asm->movRFromMem32(X64::R10, X64::R8, $offset);
            } else {
                $asm->movR32FromMem32(X64::R10, X64::R8, $offset);
            }
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_gc_collect_p2');
            $asm->movRR(X64::RCX, X64::R8);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_gc_live');
            $asm->addImm(X64::RSP, 32);
            $asm->jmp('rt_gc_collect_p2');
        }

        // Phase 3: restore the internal edge counts subtracted in phase 1.
        $asm->label('rt_gc_collect_p3_init');
        $asm->leaRip(X64::R10, '__aot_gc_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movToBp(-8, X64::R11);
        $asm->label('rt_gc_collect_p3');
        $asm->movRFromBp(X64::R10, -8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_p4_count_init');
        $asm->movRFromMem0(X64::R8, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::R10, 8);
        $asm->movToBp(-8, X64::R11);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_gc_collect_p3');
        $asm->movRR(X64::R9, X64::R8);
        $asm->andImm(X64::R9, 0xF);
        $asm->jne('rt_gc_collect_p3');
        $asm->movImm(X64::R9, 16);
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jb('rt_gc_collect_p3');
        $asm->movRFromMem0(X64::R9, X64::R8);
        $asm->cmpImm(X64::R9, Value::TYPE_OBJECT);
        $asm->je('rt_gc_collect_p3_object');
        $asm->cmpImm(X64::R9, Value::TYPE_ARRAY);
        $asm->je('rt_gc_collect_p3_array');
        $asm->cmpImm(X64::R9, Value::TYPE_CLOSURE);
        $asm->je('rt_gc_collect_p3_closure');
        $asm->cmpImm(X64::R9, Value::TYPE_REF);
        $asm->je('rt_gc_collect_p3_ref');
        $asm->jmp('rt_gc_collect_p3');
        $asm->label('rt_gc_collect_p3_object');
        $asm->movzxByteFromMem(X64::R11, X64::R8, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R11, Value::OBJ_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_p3');
        $asm->movRR(X64::RCX, X64::R8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_shift_add');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gc_collect_p3');
        $asm->label('rt_gc_collect_p3_array');
        $asm->movRFromMem32(X64::R11, X64::R8, Value::ARRAY_FLAGS_OFFSET);
        $asm->andImm(X64::R11, Value::ARRAY_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_p3');
        $asm->movRR(X64::RCX, X64::R8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_shift_add');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gc_collect_p3');
        $asm->label('rt_gc_collect_p3_closure');
        $asm->movR32FromMem32(X64::R11, X64::R8, Value::CLOSURE_FLAGS_OFFSET);
        $asm->andImm(X64::R11, Value::CLOSURE_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_p3');
        $asm->movRR(X64::RCX, X64::R8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_shift_add');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gc_collect_p3');
        $asm->label('rt_gc_collect_p3_ref');
        $asm->movR32FromMem32(X64::R11, X64::R8, Value::REF_FLAGS_OFFSET);
        $asm->andImm(X64::R11, Value::REF_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_p3');
        $asm->movRR(X64::RCX, X64::R8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_shift_add');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gc_collect_p3');

        // Phase 4a: count unmarked candidates before any destructor runs.
        $asm->label('rt_gc_collect_p4_count_init');
        $asm->zero(X64::R10);
        $asm->movToBp(-16, X64::R10);
        $asm->leaRip(X64::R10, '__aot_gc_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movToBp(-8, X64::R11);
        $asm->label('rt_gc_collect_count_loop');
        $asm->movRFromBp(X64::R10, -8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_sweep_init');
        $asm->movRFromMem0(X64::R8, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::R10, 8);
        $asm->movToBp(-8, X64::R11);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_gc_collect_count_loop');
        $asm->movRR(X64::R9, X64::R8);
        $asm->andImm(X64::R9, 0xF);
        $asm->jne('rt_gc_collect_count_loop');
        $asm->movImm(X64::R9, 16);
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jb('rt_gc_collect_count_loop');
        $asm->movRFromMem0(X64::R9, X64::R8);
        $asm->cmpImm(X64::R9, Value::TYPE_OBJECT);
        $asm->je('rt_gc_collect_count_object');
        $asm->cmpImm(X64::R9, Value::TYPE_ARRAY);
        $asm->je('rt_gc_collect_count_array');
        $asm->cmpImm(X64::R9, Value::TYPE_CLOSURE);
        $asm->je('rt_gc_collect_count_closure');
        $asm->cmpImm(X64::R9, Value::TYPE_REF);
        $asm->je('rt_gc_collect_count_ref');
        $asm->jmp('rt_gc_collect_count_loop');

        $asm->label('rt_gc_collect_count_object');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::OBJECT_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_count_loop');
        $asm->movzxByteFromMem(X64::R10, X64::R8, Value::OBJECT_FLAGS_OFFSET);
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, Value::OBJ_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_count_loop');
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, Value::OBJ_FLAG_GC_LIVE | Value::OBJ_FLAG_FINALIZING);
        $asm->jne('rt_gc_collect_count_loop');
        $asm->movRFromBp(X64::R11, -16);
        $asm->addImm(X64::R11, 1);
        $asm->movToBp(-16, X64::R11);
        $asm->jmp('rt_gc_collect_count_loop');

        $asm->label('rt_gc_collect_count_array');
        $asm->movRFromMem32(X64::R10, X64::R8, 40);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_count_loop');
        $asm->movRFromMem32(X64::R10, X64::R8, Value::ARRAY_FLAGS_OFFSET);
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, Value::ARRAY_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_count_loop');
        $asm->andImm(X64::R10, Value::ARRAY_FLAG_GC_LIVE | Value::ARRAY_FLAG_FINALIZING);
        $asm->jne('rt_gc_collect_count_loop');
        $asm->movRFromBp(X64::R11, -16);
        $asm->addImm(X64::R11, 1);
        $asm->movToBp(-16, X64::R11);
        $asm->jmp('rt_gc_collect_count_loop');

        $asm->label('rt_gc_collect_count_closure');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::CLOSURE_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_count_loop');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::CLOSURE_FLAGS_OFFSET);
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, Value::CLOSURE_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_count_loop');
        $asm->andImm(X64::R10, Value::CLOSURE_FLAG_GC_LIVE);
        $asm->jne('rt_gc_collect_count_loop');
        $asm->movRFromBp(X64::R11, -16);
        $asm->addImm(X64::R11, 1);
        $asm->movToBp(-16, X64::R11);
        $asm->jmp('rt_gc_collect_count_loop');

        $asm->label('rt_gc_collect_count_ref');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::REF_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_count_loop');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::REF_FLAGS_OFFSET);
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, Value::REF_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_count_loop');
        $asm->andImm(X64::R10, Value::REF_FLAG_GC_LIVE | Value::REF_FLAG_FINALIZING);
        $asm->jne('rt_gc_collect_count_loop');
        $asm->movRFromBp(X64::R11, -16);
        $asm->addImm(X64::R11, 1);
        $asm->movToBp(-16, X64::R11);
        $asm->jmp('rt_gc_collect_count_loop');

        // Phase 4b: sweep unmarked candidates (containers, then ref boxes).
        // A local handler resets flags and the re-entrancy guard if a
        // destructor throws while the sweep is active.
        $asm->label('rt_gc_collect_sweep_init');
        $asm->leaRip(X64::RCX, 'rt_gc_collect_exc');
        $asm->lea(X64::RDX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_push_local');
        $asm->addImm(X64::RSP, 32);
        $asm->leaRip(X64::R10, '__aot_gc_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movToBp(-8, X64::R11);
        $asm->label('rt_gc_collect_sweep1');
        $asm->movRFromBp(X64::R10, -8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_sweep2_init');
        $asm->movRFromMem0(X64::R8, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::R10, 8);
        $asm->movToBp(-8, X64::R11);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_gc_collect_sweep1');
        $asm->movRR(X64::R9, X64::R8);
        $asm->andImm(X64::R9, 0xF);
        $asm->jne('rt_gc_collect_sweep1');
        $asm->movImm(X64::R9, 16);
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jb('rt_gc_collect_sweep1');
        $asm->movRFromMem0(X64::R9, X64::R8);
        $asm->cmpImm(X64::R9, Value::TYPE_OBJECT);
        $asm->je('rt_gc_collect_sweep_object');
        $asm->cmpImm(X64::R9, Value::TYPE_ARRAY);
        $asm->je('rt_gc_collect_sweep_array');
        $asm->cmpImm(X64::R9, Value::TYPE_CLOSURE);
        $asm->je('rt_gc_collect_sweep_closure');
        $asm->jmp('rt_gc_collect_sweep1');

        $asm->label('rt_gc_collect_sweep_object');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::OBJECT_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_sweep1');
        $asm->movzxByteFromMem(X64::R10, X64::R8, Value::OBJECT_FLAGS_OFFSET);
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, Value::OBJ_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_sweep1');
        $asm->andImm(X64::R10, Value::OBJ_FLAG_GC_LIVE | Value::OBJ_FLAG_FINALIZING);
        $asm->jne('rt_gc_collect_sweep1');
        $asm->movRR(X64::RCX, X64::R8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_finalize_object');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gc_collect_sweep1');

        $asm->label('rt_gc_collect_sweep_array');
        $asm->movRFromMem32(X64::R10, X64::R8, 40);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_sweep1');
        $asm->movRFromMem32(X64::R10, X64::R8, Value::ARRAY_FLAGS_OFFSET);
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, Value::ARRAY_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_sweep1');
        $asm->andImm(X64::R10, Value::ARRAY_FLAG_GC_LIVE | Value::ARRAY_FLAG_FINALIZING);
        $asm->jne('rt_gc_collect_sweep1');
        $asm->movRR(X64::RCX, X64::R8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_finalize_array');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gc_collect_sweep1');

        $asm->label('rt_gc_collect_sweep_closure');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::CLOSURE_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_sweep1');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::CLOSURE_FLAGS_OFFSET);
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, Value::CLOSURE_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_sweep1');
        $asm->andImm(X64::R10, Value::CLOSURE_FLAG_GC_LIVE);
        $asm->jne('rt_gc_collect_sweep1');
        $asm->movRR(X64::RCX, X64::R8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_finalize_closure');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gc_collect_sweep1');

        $asm->label('rt_gc_collect_sweep2_init');
        $asm->leaRip(X64::R10, '__aot_gc_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movToBp(-8, X64::R11);
        $asm->label('rt_gc_collect_sweep2');
        $asm->movRFromBp(X64::R10, -8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_sweep_done');
        $asm->movRFromMem0(X64::R8, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::R10, 8);
        $asm->movToBp(-8, X64::R11);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_gc_collect_sweep2');
        $asm->movRR(X64::R9, X64::R8);
        $asm->andImm(X64::R9, 0xF);
        $asm->jne('rt_gc_collect_sweep2');
        $asm->movImm(X64::R9, 16);
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jb('rt_gc_collect_sweep2');
        $asm->movRFromMem0(X64::R9, X64::R8);
        $asm->cmpImm(X64::R9, Value::TYPE_REF);
        $asm->jne('rt_gc_collect_sweep2');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::REF_REFS_OFFSET);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_sweep2');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::REF_FLAGS_OFFSET);
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, Value::REF_FLAG_GC_CAND);
        $asm->je('rt_gc_collect_sweep2');
        $asm->andImm(X64::R10, Value::REF_FLAG_GC_LIVE | Value::REF_FLAG_FINALIZING);
        $asm->jne('rt_gc_collect_sweep2');
        $asm->movRR(X64::RCX, X64::R8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_finalize_ref');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gc_collect_sweep2');

        $asm->label('rt_gc_collect_sweep_done');
        $asm->lea(X64::RCX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_pop_local');
        $asm->addImm(X64::RSP, 32);

        // Phase 5: clear transient CAND/LIVE bits and the guard.
        $asm->label('rt_gc_collect_cleanup');
        $asm->leaRip(X64::R10, '__aot_gc_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movToBp(-8, X64::R11);
        $asm->label('rt_gc_collect_cleanup_loop');
        $asm->movRFromBp(X64::R10, -8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_finish');
        $asm->movRFromMem0(X64::R8, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::R10, 8);
        $asm->movToBp(-8, X64::R11);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_gc_collect_cleanup_loop');
        $asm->movRR(X64::R9, X64::R8);
        $asm->andImm(X64::R9, 0xF);
        $asm->jne('rt_gc_collect_cleanup_loop');
        $asm->movImm(X64::R9, 16);
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jb('rt_gc_collect_cleanup_loop');
        $asm->movRFromMem0(X64::R9, X64::R8);
        $asm->cmpImm(X64::R9, Value::TYPE_OBJECT);
        $asm->je('rt_gc_collect_cleanup_object');
        $asm->cmpImm(X64::R9, Value::TYPE_ARRAY);
        $asm->je('rt_gc_collect_cleanup_array');
        $asm->cmpImm(X64::R9, Value::TYPE_CLOSURE);
        $asm->je('rt_gc_collect_cleanup_closure');
        $asm->cmpImm(X64::R9, Value::TYPE_REF);
        $asm->je('rt_gc_collect_cleanup_ref');
        $asm->jmp('rt_gc_collect_cleanup_loop');

        $asm->label('rt_gc_collect_cleanup_object');
        $asm->movzxByteFromMem(X64::R10, X64::R8, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R10, ~(Value::OBJ_FLAG_GC_CAND | Value::OBJ_FLAG_GC_LIVE));
        $asm->movRR(X64::RAX, X64::R10);
        $asm->movByteFromAl(X64::R8, Value::OBJECT_FLAGS_OFFSET);
        $asm->jmp('rt_gc_collect_cleanup_loop');
        $asm->label('rt_gc_collect_cleanup_array');
        $asm->movRFromMem32(X64::R10, X64::R8, Value::ARRAY_FLAGS_OFFSET);
        $asm->andImm(X64::R10, ~(Value::ARRAY_FLAG_GC_CAND | Value::ARRAY_FLAG_GC_LIVE));
        $asm->movMem32FromR(X64::R8, Value::ARRAY_FLAGS_OFFSET, X64::R10);
        $asm->jmp('rt_gc_collect_cleanup_loop');
        $asm->label('rt_gc_collect_cleanup_closure');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::CLOSURE_FLAGS_OFFSET);
        $asm->andImm(X64::R10, ~(Value::CLOSURE_FLAG_GC_CAND | Value::CLOSURE_FLAG_GC_LIVE));
        $asm->movMem32FromR32(X64::R8, Value::CLOSURE_FLAGS_OFFSET, X64::R10);
        $asm->jmp('rt_gc_collect_cleanup_loop');
        $asm->label('rt_gc_collect_cleanup_ref');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::REF_FLAGS_OFFSET);
        $asm->andImm(X64::R10, ~(Value::REF_FLAG_GC_CAND | Value::REF_FLAG_GC_LIVE));
        $asm->movMem32FromR32(X64::R8, Value::REF_FLAGS_OFFSET, X64::R10);
        $asm->jmp('rt_gc_collect_cleanup_loop');

        $asm->label('rt_gc_collect_finish');
        $asm->leaRip(X64::R10, '__aot_gc_running');
        $asm->zero(X64::R11);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->leaRip(X64::R10, '__aot_gc_defer');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->subImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_gc_collect_noflush');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_flush_deferred');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_gc_collect_noflush');
        // Trim idle cached allocator chunks after cycle collection so memory
        // from dropped cycles is actually returned to the OS.
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_bump_trim');
        if (self::$target === 'elf') {
            $asm->call('rt_linux_trim');
        }
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // Exceptional sweep exit: clear transient flags and guard, then
        // continue propagating the pending exception to the caller.
        $asm->label('rt_gc_collect_exc');
        $asm->leaRip(X64::R10, '__aot_gc_head');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->movToBp(-8, X64::R11);
        $asm->label('rt_gc_collect_exc_loop');
        $asm->movRFromBp(X64::R10, -8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_collect_exc_finish');
        $asm->movRFromMem0(X64::R8, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::R10, 8);
        $asm->movToBp(-8, X64::R11);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_gc_collect_exc_loop');
        $asm->movRR(X64::R9, X64::R8);
        $asm->andImm(X64::R9, 0xF);
        $asm->jne('rt_gc_collect_exc_loop');
        $asm->movImm(X64::R9, 16);
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jb('rt_gc_collect_exc_loop');
        $asm->movRFromMem0(X64::R9, X64::R8);
        $asm->cmpImm(X64::R9, Value::TYPE_OBJECT);
        $asm->je('rt_gc_collect_exc_object');
        $asm->cmpImm(X64::R9, Value::TYPE_ARRAY);
        $asm->je('rt_gc_collect_exc_array');
        $asm->cmpImm(X64::R9, Value::TYPE_CLOSURE);
        $asm->je('rt_gc_collect_exc_closure');
        $asm->cmpImm(X64::R9, Value::TYPE_REF);
        $asm->je('rt_gc_collect_exc_ref');
        $asm->jmp('rt_gc_collect_exc_loop');
        $asm->label('rt_gc_collect_exc_object');
        $asm->movzxByteFromMem(X64::R10, X64::R8, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R10, ~(Value::OBJ_FLAG_GC_CAND | Value::OBJ_FLAG_GC_LIVE));
        $asm->movRR(X64::RAX, X64::R10);
        $asm->movByteFromAl(X64::R8, Value::OBJECT_FLAGS_OFFSET);
        $asm->jmp('rt_gc_collect_exc_loop');
        $asm->label('rt_gc_collect_exc_array');
        $asm->movRFromMem32(X64::R10, X64::R8, Value::ARRAY_FLAGS_OFFSET);
        $asm->andImm(X64::R10, ~(Value::ARRAY_FLAG_GC_CAND | Value::ARRAY_FLAG_GC_LIVE));
        $asm->movMem32FromR(X64::R8, Value::ARRAY_FLAGS_OFFSET, X64::R10);
        $asm->jmp('rt_gc_collect_exc_loop');
        $asm->label('rt_gc_collect_exc_closure');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::CLOSURE_FLAGS_OFFSET);
        $asm->andImm(X64::R10, ~(Value::CLOSURE_FLAG_GC_CAND | Value::CLOSURE_FLAG_GC_LIVE));
        $asm->movMem32FromR32(X64::R8, Value::CLOSURE_FLAGS_OFFSET, X64::R10);
        $asm->jmp('rt_gc_collect_exc_loop');
        $asm->label('rt_gc_collect_exc_ref');
        $asm->movR32FromMem32(X64::R10, X64::R8, Value::REF_FLAGS_OFFSET);
        $asm->andImm(X64::R10, ~(Value::REF_FLAG_GC_CAND | Value::REF_FLAG_GC_LIVE));
        $asm->movMem32FromR32(X64::R8, Value::REF_FLAGS_OFFSET, X64::R10);
        $asm->jmp('rt_gc_collect_exc_loop');
        $asm->label('rt_gc_collect_exc_finish');
        $asm->leaRip(X64::R10, '__aot_gc_running');
        $asm->zero(X64::R11);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->leaRip(X64::R10, '__aot_gc_defer');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->subImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_gc_collect_exc_noflush');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_flush_deferred');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_gc_collect_exc_noflush');
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
    }

    /**
     * rt_gc_mark(RCX=tagged value or raw box pointer): mark the container and
     * everything reachable from it as live for the shutdown sweep. Only called
     * after user roots have been released, to protect containers still owned
     * by declared constants and enum case singletons. Mark bits live in each
     * container's flags word (objects 0x80, arrays 2, closures 1, boxes 2).
     */
    private static function emitGcMark(X64 $asm): void
    {
        $asm->label('rt_gc_mark');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_gc_mark_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_gc_mark_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_gc_mark_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_gc_mark_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);   // type
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je('rt_gc_mark_object');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_gc_mark_array');
        $asm->cmpImm(X64::R10, Value::TYPE_CLOSURE);
        $asm->je('rt_gc_mark_closure');
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->je('rt_gc_mark_ref');
        $asm->jmp('rt_gc_mark_done');

        $asm->label('rt_gc_mark_object');
        $asm->movzxByteFromMem(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::OBJ_FLAG_MARK);
        $asm->jne('rt_gc_mark_done');
        $asm->movzxByteFromMem(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->orImm(X64::R10, Value::OBJ_FLAG_MARK);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->movByteFromAl(X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        // Generator objects carry internal raw fields; leave them unmarked
        // rather than treating metadata as tagged values.
        $asm->movzxByteFromMem(X64::R10, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::OBJ_FLAG_GENERATOR);
        $asm->jne('rt_gc_mark_done');
        $asm->movRFromMem32(X64::RAX, X64::RCX, Value::OBJECT_CLASS_ID_OFFSET);
        $asm->sarImm(X64::RAX, 1);
        $asm->leaRip(X64::R10, '__aot_class_props');
        $asm->movRScaled0(X64::R11, X64::R10, X64::RAX, 8);
        $asm->movToBp(-16, X64::R11);             // property count
        $asm->zero(X64::R10);
        $asm->movToBp(-24, X64::R10);             // index
        $asm->label('rt_gc_mark_obj_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_gc_mark_done');
        $asm->movRR(X64::R9, X64::R10);
        $asm->shlImm(X64::R9, 3);
        $asm->addImm(X64::R9, Value::OBJECT_PROPERTIES_OFFSET);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->addRR(X64::RCX, X64::R9);
        $asm->movRFromMem0(X64::RCX, X64::RCX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_mark');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp('rt_gc_mark_obj_loop');

        $asm->label('rt_gc_mark_array');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::ARRAY_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::ARRAY_FLAG_MARK);
        $asm->jne('rt_gc_mark_done');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::ARRAY_FLAGS_OFFSET);
        $asm->orImm(X64::R10, Value::ARRAY_FLAG_MARK);
        $asm->movMem32FromR(X64::RCX, Value::ARRAY_FLAGS_OFFSET, X64::R10);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->movToBp(-16, X64::R10);             // count
        $asm->movRFromMem32(X64::R10, X64::RCX, 24);
        $asm->movToBp(-24, X64::R10);             // entries base
        $asm->zero(X64::R10);
        $asm->movToBp(-32, X64::R10);             // index
        $asm->label('rt_gc_mark_arr_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_gc_mark_done');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::R11, X64::R10);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-40, X64::RAX);             // entry ptr
        $asm->movRFromMem0(X64::RCX, X64::RAX);   // key
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_mark');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRFromMem32(X64::RCX, X64::RAX, 8); // value
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_mark');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -32);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-32, X64::R10);
        $asm->jmp('rt_gc_mark_arr_loop');

        $asm->label('rt_gc_mark_closure');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::CLOSURE_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::CLOSURE_FLAG_MARK);
        $asm->jne('rt_gc_mark_done');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::CLOSURE_FLAGS_OFFSET);
        $asm->orImm(X64::R10, Value::CLOSURE_FLAG_MARK);
        $asm->movMem32FromR(X64::RCX, Value::CLOSURE_FLAGS_OFFSET, X64::R10);
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::CLOSURE_CAPCOUNT_OFFSET);
        $asm->movToBp(-16, X64::R10);             // cap count
        $asm->zero(X64::R10);
        $asm->movToBp(-24, X64::R10);             // index
        $asm->label('rt_gc_mark_clo_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_gc_mark_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromBp(X64::R11, -24);
        $asm->shlImm(X64::R11, 3);
        $asm->addImm(X64::R11, Value::CLOSURE_CAPTURES_OFFSET);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_mark');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp('rt_gc_mark_clo_loop');

        $asm->label('rt_gc_mark_ref');
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::REF_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::REF_FLAG_MARK);
        $asm->jne('rt_gc_mark_done');
        $asm->movR32FromMem32(X64::R10, X64::RCX, Value::REF_FLAGS_OFFSET);
        $asm->orImm(X64::R10, Value::REF_FLAG_MARK);
        $asm->movMem32FromR(X64::RCX, Value::REF_FLAGS_OFFSET, X64::R10);
        $asm->movRFromMem32(X64::RCX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_gc_mark_done');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_mark');
        $asm->addImm(X64::RSP, 32);

        $asm->label('rt_gc_mark_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_gc_sweep(): shutdown cycle sweep. Invoked after all module/global/
     * static roots have been released, so any registered container that still
     * has a non-zero reference count is only reachable from a cycle (or was
     * resurrected during shutdown). Each such container is handed to its
     * existing last-owner finalizer; the finalizers clear outgoing references
     * before releasing them, and re-entrant releases are guarded by the
     * FINALIZING/dead checks, so each member of a cycle is finalized once.
     */
    private static function emitGcSweep(X64 $asm): void
    {
        $asm->label('rt_gc_sweep');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 176);            // 96-byte local handler at [rbp-176]
        $asm->zero(X64::R10);
        $asm->movToBp(-56, X64::R10);            // exceptional exit flag
        // Registry iteration: defer node removal until the walk finishes.
        $asm->leaRip(X64::R10, '__aot_gc_defer');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->addImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);
        // A stack-local handler bounds the sweep without dynamic allocation,
        // so a destructor exception still unwinds through the defer-counter
        // cleanup. PHP 8.6 aborts shutdown on an uncaught destructor throw,
        // so we propagate rather than continuing to sweep remaining cycles.
        $asm->leaRip(X64::RCX, 'rt_gc_sweep_exc');
        $asm->lea(X64::RDX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_push_local');
        $asm->addImm(X64::RSP, 32);
        // Two passes: containers (objects/arrays/closures) in creation order,
        // then reference boxes. Reference boxes are internal cycle links; a
        // box holding an array cycle is finalized after the array itself, so
        // destructors of user-visible objects keep natural allocation order.
        foreach ([1 => false, 2 => true] as $pass => $boxesOnly) {
            $p = (string) $pass;
            $asm->leaRip(X64::R10, '__aot_gc_head');
            $asm->movRFromMem0(X64::R10, X64::R10);
            $asm->movToBp(-16, X64::R10);         // node cursor
            $asm->label('rt_gc_sweep_loop' . $p);
            $asm->movRFromBp(X64::R10, -16);
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_gc_sweep_done' . $p);
            $asm->movRFromMem0(X64::RCX, X64::R10);   // container pointer
            $asm->movRFromMem32(X64::R11, X64::R10, 8);
            $asm->movToBp(-16, X64::R11);         // advance before finalizer
            $asm->testRR(X64::RCX, X64::RCX);
            $asm->je('rt_gc_sweep_loop' . $p);
            $asm->movRR(X64::R9, X64::RCX);
            $asm->andImm(X64::R9, 0xF);
            $asm->jne('rt_gc_sweep_loop' . $p);
            $asm->movImm(X64::R9, 16);
            $asm->cmpRR(X64::RCX, X64::R9);
            $asm->jb('rt_gc_sweep_loop' . $p);
            $asm->movRFromMem0(X64::RAX, X64::RCX);   // type
            if ($boxesOnly) {
                $asm->cmpImm(X64::RAX, Value::TYPE_REF);
                $asm->jne('rt_gc_sweep_loop' . $p);
                $asm->movR32FromMem32(X64::R10, X64::RCX, Value::REF_REFS_OFFSET);
                $asm->testRR(X64::R10, X64::R10);
                $asm->je('rt_gc_sweep_loop' . $p);
                $asm->movR32FromMem32(X64::R11, X64::RCX, Value::REF_FLAGS_OFFSET);
                $asm->andImm(X64::R11, Value::REF_FLAG_MARK | Value::REF_FLAG_FINALIZING);
                $asm->jne('rt_gc_sweep_loop' . $p);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_finalize_ref');
                $asm->addImm(X64::RSP, 32);
                $asm->jmp('rt_gc_sweep_loop' . $p);
            } else {
                $asm->cmpImm(X64::RAX, Value::TYPE_OBJECT);
                $asm->je('rt_gc_sweep_object' . $p);
                $asm->cmpImm(X64::RAX, Value::TYPE_ARRAY);
                $asm->je('rt_gc_sweep_array' . $p);
                $asm->cmpImm(X64::RAX, Value::TYPE_CLOSURE);
                $asm->je('rt_gc_sweep_closure' . $p);
                $asm->jmp('rt_gc_sweep_loop' . $p);

                $asm->label('rt_gc_sweep_object' . $p);
                $asm->movR32FromMem32(X64::R10, X64::RCX, Value::OBJECT_REFS_OFFSET);
                $asm->testRR(X64::R10, X64::R10);
                $asm->je('rt_gc_sweep_loop' . $p);
                $asm->movzxByteFromMem(X64::R11, X64::RCX, Value::OBJECT_FLAGS_OFFSET);
                $asm->andImm(X64::R11, Value::OBJ_FLAG_FINALIZING | Value::OBJ_FLAG_MARK);
                $asm->jne('rt_gc_sweep_loop' . $p);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_finalize_object');
                $asm->addImm(X64::RSP, 32);
                $asm->jmp('rt_gc_sweep_loop' . $p);

                $asm->label('rt_gc_sweep_array' . $p);
                $asm->movRFromMem32(X64::R10, X64::RCX, 40);
                $asm->testRR(X64::R10, X64::R10);
                $asm->je('rt_gc_sweep_loop' . $p);
                $asm->movRFromMem32(X64::R11, X64::RCX, Value::ARRAY_FLAGS_OFFSET);
                $asm->andImm(X64::R11, Value::ARRAY_FLAG_FINALIZING | Value::ARRAY_FLAG_MARK);
                $asm->jne('rt_gc_sweep_loop' . $p);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_finalize_array');
                $asm->addImm(X64::RSP, 32);
                $asm->jmp('rt_gc_sweep_loop' . $p);

                $asm->label('rt_gc_sweep_closure' . $p);
                $asm->movR32FromMem32(X64::R10, X64::RCX, Value::CLOSURE_REFS_OFFSET);
                $asm->testRR(X64::R10, X64::R10);
                $asm->je('rt_gc_sweep_loop' . $p);
                $asm->movR32FromMem32(X64::R11, X64::RCX, Value::CLOSURE_FLAGS_OFFSET);
                $asm->andImm(X64::R11, Value::CLOSURE_FLAG_MARK);
                $asm->jne('rt_gc_sweep_loop' . $p);
                $asm->subImm(X64::RSP, 32);
                $asm->call('rt_finalize_closure');
                $asm->addImm(X64::RSP, 32);
                $asm->jmp('rt_gc_sweep_loop' . $p);
            }
            $asm->label('rt_gc_sweep_done' . $p);
        }
        $asm->lea(X64::RCX, X64::RBP, -176);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_handler_pop_local');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_gc_sweep_finish');
        $asm->label('rt_gc_sweep_exc');
        $asm->movImm(X64::R10, 1);
        $asm->movToBp(-56, X64::R10);
        $asm->label('rt_gc_sweep_finish');
        $asm->leaRip(X64::R10, '__aot_gc_defer');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->subImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_gc_sweep_noflush');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_flush_deferred');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_gc_sweep_noflush');
        $asm->movRFromBp(X64::R10, -56);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_gc_sweep_return');
        $asm->leaRip(X64::R10, '__aot_exc');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_gc_sweep_return');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_finalize_array(RCX=array): reached from rt_release when an array's
     * reference count reaches zero. Pins the header with a FINALIZING flag,
     * snapshots and clears the entry table, then releases each key/value
     * exactly once. Recursive release back to this array is a guarded no-op.
     * Entry storage itself is not physically reclaimed.
     */
    private static function emitFinalizeArray(X64 $asm): void
    {
        $asm->label('rt_finalize_array');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 176);            // 96-byte local handler at [rbp-176]
        $asm->movToBp(-8, X64::RCX);              // array header
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movToBp(-48, X64::R10);             // saved destructor exception
        // Re-entrant finalization is ignored; the active frame will finish.
        // Only the FINALIZING bit guards re-entry (a GC mark bit may coexist).
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::ARRAY_FLAGS_OFFSET);
        $asm->andImm(X64::R10, Value::ARRAY_FLAG_FINALIZING);
        $asm->jne('rt_fin_arr_done');
        $asm->movImm(X64::R10, Value::ARRAY_FLAG_FINALIZING);
        $asm->movMem32FromR(X64::RCX, Value::ARRAY_FLAGS_OFFSET, X64::R10);
        // Pin one owner while destructors / nested releases run.
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RCX, 40, X64::R10);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->movToBp(-16, X64::R10);             // snapshot count
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::RCX, 8, X64::R11); // count = 0 while dead
        $asm->movToBp(-24, X64::R11);             // index
        $asm->label('rt_fin_arr_loop');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_fin_arr_release_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24); // entries base
        $asm->movRFromBp(X64::R11, -24);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);          // &entry.key
        $asm->movToBp(-32, X64::RAX);
        // rt_release_slot_guard clears each slot before releasing it, so a
        // cycle back to this array cannot observe or release a payload twice.
        $asm->movRR(X64::RCX, X64::RAX);          // &key
        $asm->lea(X64::RDX, X64::RBP, -48);       // &saved exception
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -32);
        $asm->addImm(X64::RCX, 8);                // &value
        $asm->lea(X64::RDX, X64::RBP, -48);       // &saved exception
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release_slot_guard');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp('rt_fin_arr_loop');
        $asm->label('rt_fin_arr_release_done');
        $asm->movRFromBp(X64::RCX, -8);
        // Keep the count if a destructor resurrected the array by acquiring
        // a new owner; otherwise mark it fully dead (refs = 0).
        $asm->movR32FromMem32(X64::R10, X64::RCX, 40);
        $asm->cmpImm(X64::R10, 1);
        $asm->ja('rt_fin_arr_keep_refs');
        $asm->zero(X64::R10);
        $asm->movMem32FromR(X64::RCX, 40, X64::R10);
        // Truly dead: an external entry buffer (anything other than the
        // inline header+64 region) can now be returned to the allocator.
        $asm->movRFromMem32(X64::RCX, X64::RCX, 24);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_fin_arr_dead_free');
        $asm->movRFromBp(X64::R11, -8);
        $asm->addImm(X64::R11, 64);
        $asm->cmpRR(X64::RCX, X64::R11);
        $asm->je('rt_fin_arr_dead_free');
        $asm->movRFromBp(X64::R10, -8);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::R10, 16, X64::R11); // capacity = 0
        $asm->movMem32FromR(X64::R10, 24, X64::R11); // entries = null
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_fin_arr_dead_free');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_container_free');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_fin_arr_done');
        $asm->label('rt_fin_arr_keep_refs');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->zero(X64::R11);
        $asm->movMem32FromR(X64::RCX, Value::ARRAY_FLAGS_OFFSET, X64::R11);
        $asm->label('rt_fin_arr_done');
        $asm->movRFromBp(X64::R10, -48);
        $asm->cmpImm(X64::R10, Value::NULL_);
        $asm->je('rt_fin_arr_return');
        $asm->lea(X64::RCX, X64::RBP, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_cleanup_rethrow_exc');
        $asm->addImm(X64::RSP, 32);
        $asm->int3();
        $asm->label('rt_fin_arr_return');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_array_cow(RCX=tagged value) -> RAX=value safe to mutate in place.
     * If the value is an array with refs <= 1 it is returned unchanged.
     * Otherwise the header and entries are copied (refs=1 for the new owner,
     * old refs decremented by one), nested array element values are shared,
     * and the fresh array pointer is returned.
     */
    private static function emitArrayCow(X64 $asm): void
    {
        $asm->label('rt_array_cow');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_cow_same');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_cow_same');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_array_cow_same');

        $asm->movToBp(-8, X64::RCX);              // old header
        $asm->movRFromMem32(X64::R10, X64::RCX, 40);
        $asm->movToBp(-16, X64::R10);             // old refs
        $asm->cmpImm(X64::R10, 1);
        $asm->jle('rt_array_cow_same');

        // Allocate the copy's header (64 bytes).
        $asm->movImm(X64::RCX, 64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-24, X64::RAX);             // new header

        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RAX, X64::R10, 8);
        $asm->movToBp(-40, X64::RAX);             // count
        $asm->movRFromMem32(X64::RAX, X64::R10, 16);
        $asm->movToBp(-48, X64::RAX);             // capacity
        $asm->movRFromMem32(X64::RAX, X64::R10, 24);
        $asm->movToBp(-72, X64::RAX);             // old entries
        $asm->movRFromMem32(X64::RAX, X64::R10, 32);
        $asm->movToBp(-56, X64::RAX);             // cursor
        $asm->movRFromMem32(X64::RAX, X64::R10, 48);
        $asm->movToBp(-64, X64::RAX);             // nextKey

        // Allocate the copy's entries buffer (capacity * 16).
        $asm->movRFromBp(X64::RCX, -48);
        $asm->shlImm(X64::RCX, 4);
        // These counters are exposed as tagged integers, so keep their raw
        // values within the positive tagged-integer range instead of wrapping.
        $asm->leaRip(X64::R9, '__aot_cow_bytes');
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->jb('rt_array_cow_bytes_saturate');
        $asm->movImm(X64::R10, -1);
        $asm->shrImm(X64::R10, 2); // largest positive tagged-integer payload
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jbe('rt_array_cow_bytes_store');
        $asm->label('rt_array_cow_bytes_saturate');
        $asm->movImm(X64::R11, -1);
        $asm->shrImm(X64::R11, 2); // largest positive tagged-integer payload
        $asm->label('rt_array_cow_bytes_store');
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->leaRip(X64::R9, '__aot_cow_count');
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->addImm(X64::R11, 1);
        $asm->jb('rt_array_cow_count_saturate');
        $asm->movImm(X64::R10, -1);
        $asm->shrImm(X64::R10, 2); // largest positive tagged-integer payload
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jbe('rt_array_cow_count_store');
        $asm->label('rt_array_cow_count_saturate');
        $asm->movImm(X64::R11, -1);
        $asm->shrImm(X64::R11, 2); // largest positive tagged-integer payload
        $asm->label('rt_array_cow_count_store');
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-32, X64::RAX);             // new entries

        // Copy count entries (16 bytes each).
        $asm->movRFromBp(X64::R8, -32);           // new entries base
        $asm->movRFromBp(X64::R9, -72);           // old entries base
        $asm->movImm(X64::R11, 0);                // byte offset
        $asm->movRFromBp(X64::R10, -40);
        $asm->shlImm(X64::R10, 4);                // total bytes
        $asm->label('rt_array_cow_cploop');
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jge('rt_array_cow_cpdone');
        $asm->movRR(X64::RAX, X64::R9);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromMem32(X64::RDX, X64::RAX, 8);
        $asm->movRR(X64::RAX, X64::R8);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movMem0FromR(X64::RAX, X64::RCX);
        $asm->movMem32FromR(X64::RAX, 8, X64::RDX);
        $asm->addImm(X64::R11, 16);
        $asm->jmp('rt_array_cow_cploop');
        $asm->label('rt_array_cow_cpdone');

        // Share array-valued entries: both arrays now own a reference.
        $asm->movImm(X64::R11, 0);                // entry index
        $asm->label('rt_array_cow_shloop');
        $asm->movRFromBp(X64::R10, -40);          // count
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jge('rt_array_cow_shdone');
        $asm->movRFromBp(X64::RCX, -32);          // new entries
        $asm->movRR(X64::RAX, X64::R11);
        $asm->shlImm(X64::RAX, 4);
        $asm->addRR(X64::RCX, X64::RAX);
        // A copied string key is another owner just like its value. Integer
        // keys are immediate tagged values, so rt_share leaves them alone.
        $asm->movRFromMem0(X64::RCX, X64::RCX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -32);
        $asm->movRR(X64::R9, X64::R11);
        $asm->shlImm(X64::R9, 4);
        $asm->addRR(X64::RCX, X64::R9);
        $asm->movMem0FromR(X64::RCX, X64::RAX);
        $asm->movRFromMem32(X64::RCX, X64::RCX, 8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -32);
        $asm->movRR(X64::R9, X64::R11);
        $asm->shlImm(X64::R9, 4);
        $asm->addRR(X64::RCX, X64::R9);
        $asm->movMem32FromR(X64::RCX, 8, X64::RAX);
        $asm->addImm(X64::R11, 1);
        $asm->jmp('rt_array_cow_shloop');
        $asm->label('rt_array_cow_shdone');

        // Fill the new header.
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movImm(X64::R10, Value::TYPE_ARRAY);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movRFromBp(X64::R10, -40);
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);
        $asm->movRFromBp(X64::R10, -48);
        $asm->movMem32FromR(X64::RAX, 16, X64::R10);
        $asm->movRFromBp(X64::R10, -32);
        $asm->movMem32FromR(X64::RAX, 24, X64::R10);
        $asm->movRFromBp(X64::R10, -56);
        $asm->movMem32FromR(X64::RAX, 32, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RAX, 40, X64::R10);
        $asm->movRFromBp(X64::R10, -64);
        $asm->movMem32FromR(X64::RAX, 48, X64::R10);
        $asm->zero(X64::R10);
        $asm->movMem32FromR(X64::RAX, Value::ARRAY_FLAGS_OFFSET, X64::R10);

        // The detached copy represents the caller's slot owner (refs=1).
        // The old header keeps its count until the caller's raw writeback
        // replaces the slot and releases the old owner exactly once. Doing
        // the decrement here as well would double-release the old array.
        $asm->movRFromBp(X64::RCX, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_register');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_array_cow_same');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_array_set_raw(RCX=array, RDX=key, R8=value) -> RAX=array.
     * Copy-on-write detach + overwrite an existing entry with ownership
     * transfer: the value's reference count is NOT bumped (the caller moved
     * its reference into this slot, typically after rt_array_cow on a nested
     * container). Missing keys fall back to a sharing insert.
     */
    private static function emitArraySetRaw(X64 $asm): void
    {
        $asm->label('rt_array_set_raw');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-24, X64::R8);
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_set_raw_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_set_raw_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_array_set_raw_done');

        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_normalize');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::RCX, -8);

        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_cow');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);              // array
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->movToBp(-32, X64::RAX);             // count
        // Fast path for integer keys stored at their own slot (lists).
        $asm->movRFromBp(X64::RAX, -16);          // key
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_array_set_raw_scan');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->sarImm(X64::R10, 1);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jl('rt_array_set_raw_scan');
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_set_raw_scan');
        $asm->movRFromBp(X64::R11, -8);
        $asm->movRFromMem32(X64::R11, X64::R11, 24);
        $asm->movRR(X64::R9, X64::R10);
        $asm->shlImm(X64::R9, 4);
        $asm->addRR(X64::R11, X64::R9);           // entry ptr
        $asm->movRFromMem0(X64::R9, X64::R11);    // entry key
        $asm->cmpRR(X64::R9, X64::RAX);
        $asm->jne('rt_array_set_raw_scan');
        $asm->movToBp(-40, X64::R10);
        $asm->movToBp(-48, X64::R11);
        $asm->jmp('rt_array_set_raw_found');
        $asm->label('rt_array_set_raw_scan');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-40, X64::RAX);             // idx

        $asm->label('rt_array_set_raw_loop');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_set_raw_missing');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -40);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-48, X64::RAX);             // entry ptr
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_array_set_raw_found');
        $asm->movRFromBp(X64::RAX, -40);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-40, X64::RAX);
        $asm->jmp('rt_array_set_raw_loop');

        $asm->label('rt_array_set_raw_found');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::RCX, X64::RAX, 8); // existing entry value
        // If the entry is a reference box, assignment updates its contents
        // rather than replacing the box and severing all aliases.
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_set_raw_replace');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_set_raw_replace');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_array_set_raw_replace');
        $asm->movToBp(-56, X64::RCX); // reference box
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->movRFromBp(X64::R11, -24);
        // Raw stores transfer an existing owner. If the payload is unchanged,
        // releasing the old slot would undercount its references.
        $sameRefValue = 'rt_array_set_raw_same_ref_value';
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->je($sameRefValue);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->label($sameRefValue);
        $asm->movRFromBp(X64::R10, -56);
        $asm->movRFromBp(X64::R11, -24);
        $asm->movMem32FromR(X64::R10, Value::REF_VALUE_OFFSET, X64::R11);
        $asm->jmp('rt_array_set_raw_done');
        $asm->label('rt_array_set_raw_replace');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::R10, X64::RAX, 8);
        $asm->movRFromBp(X64::R11, -24);
        $sameSlotValue = 'rt_array_set_raw_same_slot_value';
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->je($sameSlotValue);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->label($sameSlotValue);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromBp(X64::R10, -24);
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);
        $asm->jmp('rt_array_set_raw_done');

        $asm->label('rt_array_set_raw_missing');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromBp(X64::R8, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_set');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);
        $asm->jmp('rt_array_set_raw_done');

        $asm->label('rt_array_set_raw_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_closure_new(capCount tagged in RCX) -> tagged closure
    // layout: [type=4][codeptr][cap0][cap1]...  caps initialised to NULL
    // Caller writes the code pointer and capture values into their named payload offsets.
    // ---------------------------------------------------------------------
    private static function emitClosureNew(X64 $asm): void
    {
        $asm->label('rt_closure_new');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);

        $asm->sarImm(X64::RCX, 1);              // cap count
        $asm->movToBp(-8, X64::RCX);
        // size = closure code-pointer header + refs/capCount + capture slots.
        // Keep capture-slot sizing in range before allocating or iterating.
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->jl('rt_oom');
        $asm->movRR(X64::R11, X64::RCX);
        $asm->shrImm(X64::R11, 61);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_oom');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->shlImm(X64::R10, 3);
        $asm->addImm(X64::R10, Value::CLOSURE_CAPTURES_OFFSET);
        $asm->jb('rt_oom');
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-16, X64::RAX);           // obj

        $asm->movImm(X64::R10, Value::TYPE_CLOSURE);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        // Fresh closure starts with one owning reference (transferred to a
        // temporary owner by the compiler) and stores its raw capture count
        // so the last-owner finalizer can release captured values.
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR32(X64::RAX, Value::CLOSURE_REFS_OFFSET, X64::R10);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR32(X64::RAX, Value::CLOSURE_CAPCOUNT_OFFSET, X64::R10);
        $asm->zero(X64::R10);
        $asm->movMem32FromR32(X64::RAX, Value::CLOSURE_FLAGS_OFFSET, X64::R10);
        $asm->movMem32FromR32(X64::RAX, Value::CLOSURE_BYREF_OFFSET, X64::R10);
        $asm->movMem32FromR32(X64::RAX, Value::CLOSURE_PARAMCOUNT_OFFSET, X64::R10);

        $asm->zero(X64::R11);                   // i
        $asm->label('rt_clo_init_loop');
        $asm->movRFromBp(X64::R10, -8);
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jge('rt_clo_init_done');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::R10, X64::R11);
        $asm->shlImm(X64::R10, 3);
        $asm->addImm(X64::R10, Value::CLOSURE_CAPTURES_OFFSET);
        $asm->addRR(X64::R10, X64::RAX);
        $asm->movImm(X64::R8, Value::NULL_);
        $asm->movMem0FromR(X64::R10, X64::R8);
        $asm->addImm(X64::R11, 1);
        $asm->jmp('rt_clo_init_loop');
        $asm->label('rt_clo_init_done');

        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_register');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_exit_code(tagged in RCX) -> untagged int in RAX
    // ---------------------------------------------------------------------
    private static function emitExitCode(X64 $asm): void
    {
        $asm->label('rt_exit_code');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jmp('rt_exit_code_check');
        $asm->label('rt_exit_code_check');
        // if low bit set -> integer
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_exit_code_int');
        $asm->zero(X64::RAX);
        $asm->ret();
        $asm->label('rt_exit_code_int');
        $asm->sarImm(X64::RAX, 1);
        $asm->andImm(X64::RAX, 0xFF);   // exit codes are 0..255
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_exit(tagged value in RCX) -> never returns.
    // Integer values become the process exit status; any other value is
    // stringified and printed (PHP 7.4 exit("msg")/exit(true) behaviour),
    // then the process exits with status 0.
    // ---------------------------------------------------------------------
    private static function emitExit(X64 $asm): void
    {
        $asm->label('rt_exit');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RCX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_ob_flush_all');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_exit_int');
        // Non-integer: print its string form and exit 0.
        $asm->call('rt_to_string');
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->call('rt_print');
        $asm->zero(X64::RCX);
        $asm->call('rt_os_exit');
        $asm->int3();

        $asm->label('rt_exit_int');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->sarImm(X64::RAX, 1);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->call('rt_os_exit');
        $asm->int3();
    }

    // ---------------------------------------------------------------------
    // Cooperative OS-thread runtime.
    //
    // Exactly one thread holds the runtime token (__aot_thread_token) while
    // executing compiled code, so refcounts, allocator structures, GC and
    // shared objects stay race-free. Threads hand the token off only inside
    // the blocking primitives below (yield/poll/sleep/join/wait); a worker
    // keeps its exception-handler, exception, GC-frame and late-static-
    // binding slots in its per-thread context across handoffs.
    // ---------------------------------------------------------------------
    /**
     * A bounded wall-clock pause used by timed synchronization waits.
     * Keeping this separate from rt_thread_yield preserves the fast handoff
     * semantics of ordinary cooperative scheduling.
     */
    private static function emitSleep1ms(X64 $asm): void
    {
        $asm->label('rt_thread_sleep_1ms');
        if (self::$target === 'elf') {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 32);
            $asm->zero(X64::RAX);
            $asm->movToBp(-16, X64::RAX); // struct timespec.tv_sec
            $asm->movImm(X64::RAX, 1000000);
            $asm->movToBp(-8, X64::RAX);  // struct timespec.tv_nsec
            $asm->movImm(X64::RAX, 35);   // SYS_nanosleep
            $asm->lea(X64::RDI, X64::RBP, -16);
            $asm->zero(X64::RSI);
            $asm->syscall();
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        } else {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 32);
            $asm->movImm(X64::RCX, 1);
            $asm->callIndirectRip('Sleep');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }
    }

    /**
     * rt_monotonic_ms() -> tagged integer milliseconds from a monotonic OS clock.
     * The EventLoop uses this instead of virtual time so timers remain correct
     * while tasks are running and when I/O wakes before a timeout.
     */
    private static function emitMonotonicMs(X64 $asm): void
    {
        $asm->label('rt_monotonic_ms');
        if (self::$target === 'elf') {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 32);
            $asm->zero(X64::RAX);
            $asm->movToBp(-16, X64::RAX);
            $asm->movToBp(-8, X64::RAX);
            $asm->movImm(X64::RAX, 228); // SYS_clock_gettime
            $asm->movImm(X64::RDI, 1);   // CLOCK_MONOTONIC
            $asm->lea(X64::RSI, X64::RBP, -16);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_monotonic_ms_fail_elf');
            $asm->movRFromBp(X64::R10, -8);
            $asm->movRR(X64::RAX, X64::R10);
            $asm->zero(X64::RDX);
            $asm->movImm(X64::RCX, 1000000);
            $asm->idiv(X64::RCX);
            $asm->movRR(X64::R10, X64::RAX);
            $asm->movRFromBp(X64::RAX, -16);
            $asm->movImm(X64::RCX, 1000);
            $asm->imulRR(X64::RAX, X64::RCX);
            $asm->addRR(X64::RAX, X64::R10);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label('rt_monotonic_ms_fail_elf');
            $asm->movImm(X64::RAX, Value::encodeInt(0));
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        } else {
            $asm->subImm(X64::RSP, 40);
            $asm->callIndirectRip('GetTickCount64');
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->addImm(X64::RSP, 40);
            $asm->ret();
        }
    }

    /**
     * Time helpers: rt_time() returns Unix seconds, rt_time_ms() returns
     * Unix milliseconds, and the rt_tz_* trio reads/writes the process-wide
     * timezone offset/name slots in the data section.
     */
    private static function emitTimeHelpers(X64 $asm, DataSection $data): void
    {
        $asm->label('rt_time');
        if (self::$target === 'elf') {
            $asm->movImm(X64::RAX, 201); // SYS_time
            $asm->xorRR(X64::RDI, X64::RDI);
            $asm->syscall();
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->ret();
        } else {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 48);
            $asm->lea(X64::RCX, X64::RBP, -8);
            $asm->callIndirectRip('GetSystemTimeAsFileTime');
            $asm->movRFromBp(X64::RAX, -8);
            $asm->zero(X64::RDX);
            $asm->movImm(X64::RCX, 10000000);
            $asm->div(X64::RCX);
            $asm->movImm(X64::R10, 11644473600);
            $asm->subRR(X64::RAX, X64::R10);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }

        $asm->label('rt_time_ms');
        if (self::$target === 'elf') {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 32);
            $asm->zero(X64::RAX);
            $asm->movToBp(-16, X64::RAX);
            $asm->movToBp(-8, X64::RAX);
            $asm->movImm(X64::RAX, 228); // SYS_clock_gettime
            $asm->zero(X64::RDI);        // CLOCK_REALTIME
            $asm->lea(X64::RSI, X64::RBP, -16);
            $asm->syscall();
            $asm->movRFromBp(X64::RAX, -16);
            $asm->movImm(X64::RCX, 1000);
            $asm->imulRR(X64::RAX, X64::RCX);
            $asm->movToBp(-24, X64::RAX);
            $asm->movRFromBp(X64::RAX, -8);
            $asm->zero(X64::RDX);
            $asm->movImm(X64::RCX, 1000000);
            $asm->div(X64::RCX);
            $asm->movRFromBp(X64::R10, -24);
            $asm->addRR(X64::RAX, X64::R10);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        } else {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 48);
            $asm->lea(X64::RCX, X64::RBP, -8);
            $asm->callIndirectRip('GetSystemTimeAsFileTime');
            $asm->movRFromBp(X64::RAX, -8);
            $asm->zero(X64::RDX);
            $asm->movImm(X64::RCX, 10000);
            $asm->div(X64::RCX);
            $asm->movImm(X64::R10, 11644473600000);
            $asm->subRR(X64::RAX, X64::R10);
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }

        $asm->label('rt_tz_offset');
        $asm->leaRip(X64::R10, '__aot_tz_off');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();

        $pad = (16 - ($data->size() & 15)) & 15;
        if ($pad !== 0) $data->add(str_repeat("\0", $pad));
        $data->add(pack('P', Value::TYPE_STRING) . pack('P', 3) . "UTC\0" . pack('P', 0x20000000), '__aot_tz_utc');

        $asm->label('rt_tz_name');
        $asm->leaRip(X64::R10, '__aot_tz_name');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_tz_name_done');
        $asm->leaRip(X64::RAX, '__aot_tz_utc');
        $asm->label('rt_tz_name_done');
        $asm->ret();

        // rt_tz_set(RCX=tagged offset seconds, RDX=tagged name string | NULL)
        $asm->label('rt_tz_set');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->sarImm(X64::RCX, 1);
        $asm->leaRip(X64::R10, '__aot_tz_off');
        $asm->movMem0FromR(X64::R10, X64::RCX);
        $asm->cmpImm(X64::RDX, Value::NULL_);
        $asm->je('rt_tz_set_done');
        $asm->movToBp(-8, X64::RDX);
        $asm->movRR(X64::RCX, X64::RDX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -8);
        $asm->leaRip(X64::R11, '__aot_tz_name');
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->label('rt_tz_set_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitThreads(X64 $asm): void
    {
        self::emitThreadEnsureMain($asm);
        self::emitThreadSleepHelpers($asm);
        self::emitThreadYield($asm);
        self::emitThreadId($asm);
        self::emitThreadSpawn($asm);
        self::emitThreadEntry($asm);
        self::emitThreadRelease($asm);
        self::emitThreadCleanupCtx($asm);
        self::emitThreadReapAll($asm);
    }

    private static function emitThreadEnsureMain(X64 $asm): void
    {
        $asm->label('rt_thread_ensure_main');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->leaRip(X64::R10, '__aot_thread_main');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_tem_have');
        $asm->movImm(X64::RCX, self::TH_CTX_SIZE);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_tem_fail');
        $asm->movRR(X64::R11, X64::RAX);
        $asm->zero(X64::R10);
        foreach ([self::TH_HEAD, self::TH_GCF, self::TH_LSB, self::TH_STACK,
                   self::TH_STACKLEN, self::TH_HANDLE, self::TH_CLOSURE,
                   self::TH_EXITED, self::TH_STARTED, self::TH_RELEASED,
                   self::TH_NEXT] as $off) {
            $asm->movMem32FromR(X64::R11, $off, X64::R10);
        }
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movMem32FromR(X64::R11, self::TH_EXC, X64::R10);
        $asm->leaRip(X64::R10, '__aot_thread_main');
        $asm->movMem0FromR(X64::R10, X64::RAX);
        $asm->label('rt_tem_have');
        $asm->leaRip(X64::R10, '__aot_thread_token');
        $asm->movMem0FromR(X64::R10, X64::RAX);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_tem_fail');
        $asm->zero(X64::RAX);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitRandomU32(X64 $asm): void
    {
        $asm->label('rt_random_u32');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->zero(X64::RAX);
        $asm->movToBp(-8, X64::RAX);
        $asm->movToBp(-16, X64::RAX);

        if (self::$target === 'elf') {
            $asm->label('rt_random_u32_read');
            $asm->movRFromBp(X64::R10, -16);
            $asm->lea(X64::RDI, X64::RBP, -8);
            $asm->addRR(X64::RDI, X64::R10);
            $asm->movImm(X64::RSI, 4);
            $asm->subRR(X64::RSI, X64::R10);
            $asm->zero(X64::RDX);
            $asm->movImm(X64::RAX, 318); // SYS_getrandom
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jg('rt_random_u32_received');
            $asm->cmpImm(X64::RAX, -4); // EINTR
            $asm->je('rt_random_u32_read');
            $asm->jmp('rt_random_u32_fail');
            $asm->label('rt_random_u32_received');
            $asm->movRFromBp(X64::R10, -16);
            $asm->addRR(X64::RAX, X64::R10);
            $asm->movToBp(-16, X64::RAX);
            $asm->cmpImm(X64::RAX, 4);
            $asm->jne('rt_random_u32_read');
        } else {
            $asm->zero(X64::RCX);
            $asm->lea(X64::RDX, X64::RBP, -8);
            $asm->movImm(X64::R8, 4);
            $asm->movImm(X64::R9, 2); // BCRYPT_USE_SYSTEM_PREFERRED_RNG
            $asm->callIndirectRip('BCryptGenRandom');
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_random_u32_fail');
        }

        $asm->movRFromBp(X64::RAX, -8);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_random_u32_done');
        $asm->label('rt_random_u32_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_random_u32_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitThreadSleepHelpers(X64 $asm): void
    {
        $pair = [
            'rt_os_sleep_1ms' => 1,
            'rt_os_yield_pause' => 2,
        ];
        foreach ($pair as $label => $ms) {
            $asm->label($label);
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            if (self::$target === 'elf') {
                $asm->subImm(X64::RSP, 64);
                $asm->zero(X64::R10);
                $asm->movToBp(-16, X64::R10);           // tv_sec = 0
                $asm->movImm(X64::R10, $ms * 1000000);
                $asm->movToBp(-8, X64::R10);            // tv_nsec
                $asm->lea(X64::RDI, X64::RBP, -16);
                $asm->zero(X64::RSI);
                $asm->movImm(X64::RAX, 35);             // SYS_nanosleep
                $asm->syscall();
            } else {
                $asm->subImm(X64::RSP, 32);
                $asm->movImm(X64::RCX, $ms);
                $asm->callIndirectRip('Sleep');
            }
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }
    }

    private static function emitThreadYield(X64 $asm): void
    {
        $asm->label('rt_thread_yield');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->leaRip(X64::R10, '__aot_thread_token');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_ty_have');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_thread_ensure_main');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_ty_have');
        $asm->movToBp(-8, X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RCX, self::TH_HEAD, X64::R10);
        $asm->leaRip(X64::R11, '__aot_exc');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RCX, self::TH_EXC, X64::R10);
        $asm->leaRip(X64::R11, '__aot_gc_frames_head');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RCX, self::TH_GCF, X64::R10);
        $asm->leaRip(X64::R11, '__aot_lsb_class');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RCX, self::TH_LSB, X64::R10);
        $asm->leaRip(X64::R11, '__aot_thread_token');
        $asm->zero(X64::R10);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->label('rt_ty_retry');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_yield_pause');
        $asm->addImm(X64::RSP, 32);
        $asm->zero(X64::RAX);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->leaRip(X64::R11, '__aot_thread_token');
        $asm->raw("\xF0\x49\x0F\xB1\x0B");
        $asm->jne('rt_ty_retry');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_HEAD);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->leaRip(X64::R11, '__aot_exc');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_EXC);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->leaRip(X64::R11, '__aot_gc_frames_head');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_GCF);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->leaRip(X64::R11, '__aot_lsb_class');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_LSB);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitThreadId(X64 $asm): void
    {
        $asm->label('rt_thread_id');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->leaRip(X64::R10, '__aot_thread_token');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_tid_have');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_thread_ensure_main');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_tid_have');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->sarImm(X64::R10, 4);
        $asm->shlImm(X64::R10, 1);
        $asm->orImm(X64::R10, 1);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitThreadSpawn(X64 $asm): void
    {
        $asm->label('rt_thread_spawn');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        $asm->movToBp(-8, X64::RCX);                    // closure argument
        $asm->leaRip(X64::R10, '__aot_thread_token');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_ts_have_cur');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_thread_ensure_main');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_ts_have_cur');
        $asm->movToBp(-16, X64::RAX);                   // current ctx
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);                    // shared closure owner
        $asm->movImm(X64::RCX, self::TH_CTX_SIZE);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_thread_spawn_fail');
        $asm->movToBp(-24, X64::RAX);                   // new ctx
        $asm->movRR(X64::R11, X64::RAX);
        $asm->zero(X64::R10);
        foreach ([self::TH_HEAD, self::TH_GCF, self::TH_LSB, self::TH_STACK,
                   self::TH_STACKLEN, self::TH_HANDLE, self::TH_EXITED,
                   self::TH_STARTED, self::TH_RELEASED, self::TH_NEXT] as $off) {
            $asm->movMem32FromR(X64::R11, $off, X64::R10);
        }
        $asm->movImm(X64::R10, Value::NULL_);
        $asm->movMem32FromR(X64::R11, self::TH_EXC, X64::R10);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR(X64::R11, self::TH_CLOSURE, X64::R10);
        if (self::$target === 'elf') {
            // Dedicated 1 MiB thread stack via raw mmap.
            $asm->movImm(X64::RAX, 9);
            $asm->zero(X64::RDI);
            $asm->movImm(X64::RSI, 1048576);
            $asm->movImm(X64::RDX, 3);
            $asm->movImm(X64::R10, 0x22);
            $asm->movImm(X64::R8, -1);
            $asm->zero(X64::R9);
            $asm->syscall();
            $asm->cmpImm(X64::RAX, -4095);
            $asm->jae('rt_thread_spawn_fail');
            $asm->movRFromBp(X64::R11, -24);
            $asm->movMem32FromR(X64::R11, self::TH_STACK, X64::RAX);
            $asm->movImm(X64::R10, 1048576);
            $asm->movMem32FromR(X64::R11, self::TH_STACKLEN, X64::R10);
            $asm->addRR(X64::RAX, X64::R10);
            $asm->andImm(X64::RAX, -16);
            $asm->movRR(X64::RSI, X64::RAX);
            $asm->push(X64::R12);
            $asm->movRFromBp(X64::R12, -24);
            $asm->movImm(X64::RDI, 0x50F00);
            $asm->zero(X64::RDX);
            $asm->zero(X64::R10);
            $asm->zero(X64::R8);
            $asm->movImm(X64::RAX, 56);              // SYS_clone
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_thread_spawn_clone_failed');
            $asm->jne('rt_thread_spawn_parent_ok');
            // Child path: stack already switched to the new thread stack.
            $asm->zero(X64::RBP);
            $asm->movRR(X64::RCX, X64::R12);
            $asm->andImm(X64::RSP, -16);
            $asm->call('rt_thread_entry');
            $asm->int3();
            $asm->label('rt_thread_spawn_parent_ok');
            $asm->pop(X64::R12);
            $asm->jmp('rt_thread_spawn_common_ok');
            $asm->label('rt_thread_spawn_clone_failed');
            $asm->pop(X64::R12);
            $asm->jmp('rt_thread_spawn_fail');
        } else {
            $asm->subImm(X64::RSP, 48);
            $asm->zero(X64::R10);
            $asm->movToRsp32(32, X64::R10);
            $asm->movToRsp32(40, X64::R10);
            $asm->movImm(X64::RCX, 0);
            $asm->movImm(X64::RDX, 0);
            $asm->leaRip(X64::R8, 'rt_thread_entry');
            $asm->movRFromBp(X64::R9, -24);
            $asm->callIndirectRip('CreateThread');
            $asm->addImm(X64::RSP, 48);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_thread_spawn_fail');
            $asm->movRFromBp(X64::R11, -24);
            $asm->movMem32FromR(X64::R11, self::TH_HANDLE, X64::RAX);
            $asm->jmp('rt_thread_spawn_common_ok');
        }
        $asm->label('rt_thread_spawn_common_ok');
        // Register the context for shutdown/explicit detachment reaping.
        $asm->leaRip(X64::R9, '__aot_thread_all');
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->movRFromBp(X64::R8, -24);
        $asm->movMem32FromR(X64::R8, self::TH_NEXT, X64::R10);
        $asm->movMem0FromR(X64::R9, X64::R8);
        $asm->leaRip(X64::R11, '__aot_thread_count');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->addImm(X64::R10, 1);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movRFromBp(X64::R11, -24);
        $asm->movRR(X64::R10, X64::R11);
        $asm->sarImm(X64::R10, 4);
        $asm->shlImm(X64::R10, 1);
        $asm->orImm(X64::R10, 1);
        $asm->movToBp(-32, X64::R10);                   // encoded handle
        // Handshake: save current thread state, release token, wait until the
        // worker has taken the token once, then reacquire it.
        $asm->movRFromBp(X64::RCX, -16);
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RCX, self::TH_HEAD, X64::R10);
        $asm->leaRip(X64::R11, '__aot_exc');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RCX, self::TH_EXC, X64::R10);
        $asm->leaRip(X64::R11, '__aot_gc_frames_head');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RCX, self::TH_GCF, X64::R10);
        $asm->leaRip(X64::R11, '__aot_lsb_class');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RCX, self::TH_LSB, X64::R10);
        $asm->leaRip(X64::R11, '__aot_thread_token');
        $asm->zero(X64::R10);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->label('rt_ts_wait_started');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_sleep_1ms');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromMem32(X64::R11, X64::R10, self::TH_STARTED);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_ts_wait_started');
        $asm->label('rt_ts_acquire');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_sleep_1ms');
        $asm->addImm(X64::RSP, 32);
        $asm->zero(X64::RAX);
        $asm->movRFromBp(X64::RCX, -16);
        $asm->leaRip(X64::R11, '__aot_thread_token');
        $asm->raw("\xF0\x49\x0F\xB1\x0B");
        $asm->jne('rt_ts_acquire');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_HEAD);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->leaRip(X64::R11, '__aot_exc');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_EXC);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->leaRip(X64::R11, '__aot_gc_frames_head');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_GCF);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->leaRip(X64::R11, '__aot_lsb_class');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_LSB);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movRFromBp(X64::RAX, -32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_thread_spawn_fail');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitThreadEntry(X64 $asm): void
    {
        $asm->label('rt_thread_entry');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);                    // ctx
        $asm->label('rt_te_acquire');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_sleep_1ms');
        $asm->addImm(X64::RSP, 32);
        $asm->zero(X64::RAX);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->leaRip(X64::R11, '__aot_thread_token');
        $asm->raw("\xF0\x49\x0F\xB1\x0B");
        $asm->jne('rt_te_acquire');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_HEAD);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->leaRip(X64::R11, '__aot_exc');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_EXC);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->leaRip(X64::R11, '__aot_gc_frames_head');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_GCF);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->leaRip(X64::R11, '__aot_lsb_class');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_LSB);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movRFromBp(X64::R11, -8);
        $asm->movMem32FromR(X64::R11, self::TH_STARTED, X64::R10);
        // Call the shared worker closure with the closure ABI.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_CLOSURE);
        $asm->movRFromMem32(X64::R11, X64::R10, Value::CLOSURE_CODE_OFFSET);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->movImm(X64::RDX, Value::UNDEF_);
        $asm->movImm(X64::R8, Value::UNDEF_);
        $asm->movImm(X64::R9, Value::UNDEF_);
        $asm->subImm(X64::RSP, 32);
        $asm->callReg(X64::R11);
        $asm->addImm(X64::RSP, 32);
        // Drop the worker closure result and the context's closure owner.
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromMem32(X64::RCX, X64::RCX, self::TH_CLOSURE);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R11, -8);
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::R11, self::TH_EXITED, X64::R10);
        $asm->leaRip(X64::R11, '__aot_thread_count');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->subImm(X64::R10, 1);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->leaRip(X64::R11, '__aot_thread_token');
        $asm->zero(X64::R10);
        $asm->movMem0FromR(X64::R11, X64::R10);
        if (self::$target === 'elf') {
            // No stack/register accesses after the token release: the joining
            // thread may unmap this worker stack as soon as TH_EXITED is set.
            $asm->movImm(X64::RAX, 60);             // SYS_exit (single thread)
            $asm->zero(X64::RDI);
            $asm->syscall();
            $asm->int3();
        } else {
            $asm->zero(X64::RAX);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }
    }

    private static function emitThreadRelease(X64 $asm): void
    {
        $asm->label('rt_thread_release');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->sarImm(X64::RAX, 1);
        $asm->shlImm(X64::RAX, 4);
        $asm->movToBp(-8, X64::RAX);                    // ctx
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_tr_fail');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_tr_fail');
        $asm->movRFromMem32(X64::R10, X64::RAX, self::TH_EXITED);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_tr_false');
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->call('rt_thread_cleanup_ctx');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_tr_done');
        $asm->label('rt_tr_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->jmp('rt_tr_done');
        $asm->label('rt_tr_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_tr_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_thread_cleanup_ctx(RCX=ctx): release OS resources for a finished
     * worker, unlink it from __aot_thread_all and mark TH_RELEASED. Idempotent
     * and called only while holding the runtime token.
     */
    private static function emitThreadCleanupCtx(X64 $asm): void
    {
        $asm->label('rt_thread_cleanup_ctx');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_RELEASED);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_tc_done');
        if (self::$target === 'elf') {
            $asm->movRFromMem32(X64::RDI, X64::RCX, self::TH_STACK);
            $asm->movRFromMem32(X64::RSI, X64::RCX, self::TH_STACKLEN);
            $asm->testRR(X64::RDI, X64::RDI);
            $asm->je('rt_tc_unlink');
            $asm->testRR(X64::RSI, X64::RSI);
            $asm->je('rt_tc_unlink');
            $asm->movImm(X64::RAX, 11);             // SYS_munmap
            $asm->syscall();
            $asm->movRFromBp(X64::R10, -8);
            $asm->zero(X64::R11);
            $asm->movMem32FromR(X64::R10, self::TH_STACK, X64::R11);
            $asm->movMem32FromR(X64::R10, self::TH_STACKLEN, X64::R11);
        } else {
            $asm->movRFromMem32(X64::RCX, X64::RCX, self::TH_HANDLE);
            $asm->testRR(X64::RCX, X64::RCX);
            $asm->je('rt_tc_unlink');
            $asm->subImm(X64::RSP, 32);
            $asm->callIndirectRip('CloseHandle');
            $asm->addImm(X64::RSP, 32);
            $asm->movRFromBp(X64::R10, -8);
            $asm->zero(X64::R11);
            $asm->movMem32FromR(X64::R10, self::TH_HANDLE, X64::R11);
        }
        $asm->label('rt_tc_unlink');
        $asm->leaRip(X64::R9, '__aot_thread_all');
        $asm->label('rt_tc_unlink_loop');
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_tc_unlink_done');
        $asm->movRFromBp(X64::R11, -8);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jne('rt_tc_unlink_next');
        $asm->movRFromMem32(X64::R8, X64::R10, self::TH_NEXT);
        $asm->movMem0FromR(X64::R9, X64::R8);
        $asm->jmp('rt_tc_unlink_done');
        $asm->label('rt_tc_unlink_next');
        $asm->lea(X64::R9, X64::R10, self::TH_NEXT);
        $asm->jmp('rt_tc_unlink_loop');
        $asm->label('rt_tc_unlink_done');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movImm(X64::R11, 1);
        $asm->movMem32FromR(X64::R10, self::TH_RELEASED, X64::R11);
        $asm->label('rt_tc_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_thread_reap_all() -> tagged int count of finished, previously
     * unreleased worker contexts reclaimed. Waits briefly (up to ~1 s of
     * token handoffs) for live workers to finish, then cleans up all finished
     * contexts still linked in __aot_thread_all (detached or abandoned
     * threads) so their ELF stacks and PE handles are not leaked.
     */
    private static function emitThreadReapAll(X64 $asm): void
    {
        $asm->label('rt_thread_reap_all');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movImm(X64::R10, 1000);
        $asm->movToBp(-8, X64::R10);                    // remaining waits
        $asm->zero(X64::R10);
        $asm->movToBp(-16, X64::R10);                   // reaped count
        $asm->leaRip(X64::R10, '__aot_thread_token');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_reap_have_token');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_thread_ensure_main');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_reap_have_token');
        $asm->label('rt_reap_wait_loop');
        // Scan for any unfinished context.
        $asm->leaRip(X64::R9, '__aot_thread_all');
        $asm->label('rt_reap_scan_live');
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_reap_sweep');
        $asm->movRFromMem32(X64::R11, X64::R10, self::TH_EXITED);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_reap_handoff');
        $asm->movRR(X64::R9, X64::R10);
        $asm->addImm(X64::R9, self::TH_NEXT);
        $asm->jmp('rt_reap_scan_live');
        $asm->label('rt_reap_handoff');
        $asm->movRFromBp(X64::R10, -8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_reap_sweep');
        $asm->subImm(X64::R10, 1);
        $asm->movToBp(-8, X64::R10);
        // Save current thread globals into the main context and hand off the
        // token so a worker can progress, then restore on reacquisition.
        $asm->leaRip(X64::R10, '__aot_thread_main');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RCX, self::TH_HEAD, X64::R10);
        $asm->leaRip(X64::R11, '__aot_exc');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RCX, self::TH_EXC, X64::R10);
        $asm->leaRip(X64::R11, '__aot_gc_frames_head');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RCX, self::TH_GCF, X64::R10);
        $asm->leaRip(X64::R11, '__aot_lsb_class');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RCX, self::TH_LSB, X64::R10);
        $asm->leaRip(X64::R11, '__aot_thread_token');
        $asm->zero(X64::R10);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_sleep_1ms');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_reap_acquire');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_sleep_1ms');
        $asm->addImm(X64::RSP, 32);
        $asm->leaRip(X64::R10, '__aot_thread_main');
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->zero(X64::RAX);
        $asm->leaRip(X64::R11, '__aot_thread_token');
        $asm->raw("\xF0\x49\x0F\xB1\x0B");   // lock cmpxchg [r11], rcx
        $asm->jne('rt_reap_acquire');
        $asm->leaRip(X64::R11, '__aot_handler_head');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_HEAD);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->leaRip(X64::R11, '__aot_exc');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_EXC);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->leaRip(X64::R11, '__aot_gc_frames_head');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_GCF);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->leaRip(X64::R11, '__aot_lsb_class');
        $asm->movRFromMem32(X64::R10, X64::RCX, self::TH_LSB);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->jmp('rt_reap_wait_loop');
        $asm->label('rt_reap_sweep');
        $asm->leaRip(X64::R9, '__aot_thread_all');
        $asm->label('rt_reap_sweep_loop');
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_reap_done');
        $asm->movRFromMem32(X64::R11, X64::R10, self::TH_EXITED);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_reap_skip');
        $asm->movRR(X64::RCX, X64::R10);
        $asm->call('rt_thread_cleanup_ctx');
        $asm->movRFromBp(X64::R10, -16);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-16, X64::R10);
        $asm->leaRip(X64::R9, '__aot_thread_all');
        $asm->jmp('rt_reap_sweep_loop');
        $asm->label('rt_reap_skip');
        $asm->lea(X64::R9, X64::R10, self::TH_NEXT);
        $asm->jmp('rt_reap_sweep_loop');
        $asm->label('rt_reap_done');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // OS-specific leaf helpers. Internal label-based indirection so the rest
    // of the runtime is target-agnostic. PE uses kernel32/msvcrt imports;
    // ELF uses raw Linux syscalls (never links against libc).
    // ---------------------------------------------------------------------
    private static function emitOsHelpers(X64 $asm): void
    {
        // ---- rt_os_put(RCX=buf, RDX=len): write len bytes to stdout ----
        if (self::$target === 'elf') {
            $asm->label('rt_os_put_raw');
            $asm->push(X64::RDI);
            $asm->push(X64::RSI);
            $asm->movRR(X64::RSI, X64::RCX);      // buf
            $asm->movImm(X64::RDI, 1);            // fd = stdout
            $asm->movImm(X64::RAX, 1);            // SYS_write
            $asm->syscall();
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->ret();
        } else {
            // WriteFile keeps the byte stream binary-safe (printf's %s/%.\*s
            // would truncate at the first NUL byte, corrupting binary strings).
            $asm->label('rt_os_put_raw');
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 80);
            $asm->movToBp(-8, X64::RCX);          // buf
            $asm->movToBp(-16, X64::RDX);         // len
            $asm->movImm(X64::RCX, -11);          // STD_OUTPUT_HANDLE
            $asm->callIndirectRip('GetStdHandle');
            $asm->movToBp(-24, X64::RAX);         // handle
            $asm->movRFromBp(X64::RCX, -24);
            $asm->movRFromBp(X64::RDX, -8);
            $asm->movRFromBp(X64::R8, -16);
            $asm->lea(X64::R9, X64::RBP, -32);    // &written
            $asm->zero(X64::R10);
            $asm->movToRsp32(32, X64::R10);       // lpOverlapped = NULL
            $asm->callIndirectRip('WriteFile');
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }

        // ---- rt_os_alloc(RCX=size) -> 16-byte-aligned pointer with 32-byte ELF header ----
        if (self::$target === 'elf') {
            // Shared blocks (size classes <= 64 KiB) are carved from 1 MiB
            // mmap chunks with a 48-byte chunk header and recycled through
            // twelve size-class free lists. Each block carries a 32-byte OS
            // header [capacity][next-free while free][chunk base while free]
            // [kind]: kind 0 = shared allocated, 1 = dedicated mmap,
            // 2 = shared freed. Fresh shared blocks keep slots 8/16/24 zero
            // so their provenance looks exactly like the former shared
            // chunk header; only freed blocks store free-list links.
            $asm->label('rt_os_alloc');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->push(X64::RDI);
            $asm->push(X64::RSI);
            $asm->push(X64::RBX);
            // size_class = next power of two >= requested size (min 32).
            $asm->movImm(X64::RBX, 32);
            $asm->label('rt_os_alloc_class');
            $asm->cmpRR(X64::RBX, X64::RCX);
            $asm->jae('rt_os_alloc_class_done');
            $asm->shlImm(X64::RBX, 1);
            $asm->testRR(X64::RBX, X64::RBX);
            $asm->je('rt_os_alloc_size_overflow');
            $asm->jmp('rt_os_alloc_class');
            $asm->label('rt_os_alloc_class_done');
            // Classes >= 128 KiB (generator stacks, bump chunks) need their
            // own dedicated mapping so they can be munmapped individually.
            $asm->movImm(X64::R8, 131072);
            $asm->cmpRR(X64::RBX, X64::R8);
            $asm->jae('rt_os_alloc_dedicated');

            // Reuse a recycled block from the matching size-class free list.
            $asm->movRR(X64::RDX, X64::RBX);
            $asm->bsrRR(X64::RDX, X64::RDX);
            $asm->subImm(X64::RDX, 5);            // class index 0..11
            $asm->leaRip(X64::R9, '__aot_linux_free');
            $asm->movRR(X64::R10, X64::RDX);
            $asm->shlImm(X64::R10, 3);
            $asm->addRR(X64::R9, X64::R10);
            $asm->movRFromMem0(X64::RAX, X64::R9);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_os_alloc_carve');
            // Pop free block H=RAX: read chunk base before clearing slots.
            $asm->movRFromMem(X64::R8, X64::RAX, 16);
            $asm->movRFromMem(X64::R10, X64::RAX, 8);
            $asm->movMem0FromR(X64::R9, X64::R10);
            $asm->zero(X64::R11);
            $asm->movMemFromR(X64::RAX, 8, X64::R11);
            $asm->movMemFromR(X64::RAX, 16, X64::R11);
            $asm->movMemFromR(X64::RAX, 24, X64::R11);
            $asm->testRR(X64::R8, X64::R8);
            $asm->je('rt_os_alloc_pop_nochunk');
            $asm->movR32FromMem32(X64::R11, X64::R8, 8);
            $asm->addImm(X64::R11, 1);
            $asm->movMem32FromR32(X64::R8, 8, X64::R11);
            $asm->label('rt_os_alloc_pop_nochunk');
            $asm->addImm(X64::RAX, 32);
            $asm->jmp('rt_os_alloc_done');

            // Scan the chunk list for a chunk whose carve tail can hold the
            // block; create a new 1 MiB chunk only when no existing chunk fits.
            $asm->label('rt_os_alloc_carve');
            $asm->leaRip(X64::R9, '__aot_linux_list');
            $asm->movRFromMem0(X64::R10, X64::R9);
            $asm->movRR(X64::R11, X64::RBX);
            $asm->addImm(X64::R11, 32);           // need = header + class
            $asm->label('rt_os_alloc_scan');
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_os_alloc_newchunk');
            $asm->movRFromMem(X64::RAX, X64::R10, 16); // cursor
            $asm->movRR(X64::R8, X64::RAX);
            $asm->addRR(X64::R8, X64::R11);
            $asm->jb('rt_os_alloc_scan_next');
            $asm->movRFromMem(X64::RDI, X64::R10, 24); // end
            $asm->cmpRR(X64::R8, X64::RDI);
            $asm->ja('rt_os_alloc_scan_next');
            $asm->movMemFromR(X64::R10, 16, X64::R8);
            $asm->movR32FromMem32(X64::RDI, X64::R10, 8);
            $asm->addImm(X64::RDI, 1);
            $asm->movMem32FromR32(X64::R10, 8, X64::RDI);
            $asm->movMem0FromR(X64::RAX, X64::RBX);
            $asm->zero(X64::R11);
            $asm->movMemFromR(X64::RAX, 8, X64::R11);
            $asm->movMemFromR(X64::RAX, 16, X64::R11);
            $asm->movMemFromR(X64::RAX, 24, X64::R11);
            $asm->addImm(X64::RAX, 32);
            $asm->jmp('rt_os_alloc_done');
            $asm->label('rt_os_alloc_scan_next');
            $asm->movRFromMem0(X64::R10, X64::R10);
            $asm->jmp('rt_os_alloc_scan');

            $asm->label('rt_os_alloc_newchunk');
            $asm->movImm(X64::RAX, 9);            // SYS_mmap
            $asm->zero(X64::RDI);                 // addr = NULL
            $asm->movImm(X64::RSI, 1048576);
            $asm->movImm(X64::RDX, 3);            // PROT_READ|WRITE
            $asm->movImm(X64::R10, 0x22);         // MAP_PRIVATE|MAP_ANONYMOUS
            $asm->movImm(X64::R8, -1);
            $asm->zero(X64::R9);
            $asm->syscall();
            $asm->cmpImm(X64::RAX, -4095);
            $asm->jae('rt_os_alloc_mmap_failed');
            // RAX = chunk base (also mapping base). Link it into the list.
            $asm->leaRip(X64::R9, '__aot_linux_list');
            $asm->movRFromMem0(X64::R10, X64::R9);
            $asm->movMem0FromR(X64::RAX, X64::R10);
            $asm->movMem0FromR(X64::R9, X64::RAX);
            $asm->movImm(X64::R11, 1);
            $asm->movMem32FromR32(X64::RAX, 8, X64::R11); // live = 1
            $asm->movRR(X64::R10, X64::RAX);
            $asm->addImm(X64::R10, 48);           // first block header
            $asm->movRR(X64::R8, X64::R10);
            $asm->addImm(X64::R8, 32);
            $asm->addRR(X64::R8, X64::RBX);
            $asm->movMemFromR(X64::RAX, 16, X64::R8);     // cursor
            $asm->movRR(X64::R8, X64::RAX);
            $asm->addImm(X64::R8, 1048576);
            $asm->movMemFromR(X64::RAX, 24, X64::R8);     // end
            $asm->movImm(X64::R11, 1048528);      // 1 MiB - 48 header bytes
            $asm->movMem32FromR32(X64::RAX, 32, X64::R11);
            $asm->movImm(X64::R11, 0x43484E4B);   // 'CHNK'
            $asm->movMem32FromR32(X64::RAX, 40, X64::R11);
            $asm->leaRip(X64::R9, '__aot_linux_chunks');
            $asm->movRFromMem0(X64::R8, X64::R9);
            $asm->addImm(X64::R8, 1);
            $asm->movMem0FromR(X64::R9, X64::R8);
            // First block header at RAX + 48 (R10).
            $asm->movMem0FromR(X64::R10, X64::RBX);
            $asm->zero(X64::R11);
            $asm->movMemFromR(X64::R10, 8, X64::R11);
            $asm->movMemFromR(X64::R10, 16, X64::R11);
            $asm->movMemFromR(X64::R10, 24, X64::R11);
            $asm->movRR(X64::RAX, X64::R10);
            $asm->addImm(X64::RAX, 32);
            $asm->jmp('rt_os_alloc_done');

            // Dedicated mapping for classes >= 128 KiB: record exact mmap
            // provenance so rt_os_release can validate and munmap it.
            $asm->label('rt_os_alloc_dedicated');
            $asm->movImm(X64::RAX, 9);            // SYS_mmap
            $asm->zero(X64::RDI);
            $asm->movRR(X64::RSI, X64::RBX);
            $asm->addImm(X64::RSI, 32);
            $asm->movImm(X64::RDX, 3);
            $asm->movImm(X64::R10, 0x22);
            $asm->movImm(X64::R8, -1);
            $asm->zero(X64::R9);
            $asm->syscall();
            $asm->cmpImm(X64::RAX, -4095);
            $asm->jae('rt_os_alloc_mmap_failed');
            $asm->movMem0FromR(X64::RAX, X64::RBX);   // capacity
            $asm->movMemFromR(X64::RAX, 8, X64::RAX); // mapping base = H
            $asm->movRR(X64::R11, X64::RBX);
            $asm->addImm(X64::R11, 32);
            $asm->movMemFromR(X64::RAX, 16, X64::R11); // mapping length
            $asm->movImm(X64::R11, 1);
            $asm->movMemFromR(X64::RAX, 24, X64::R11); // kind = dedicated
            $asm->addImm(X64::RAX, 32);
            $asm->jmp('rt_os_alloc_done');

            $asm->label('rt_os_alloc_mmap_failed');
            $asm->zero(X64::RAX);
            $asm->jmp('rt_os_alloc_done');
            $asm->label('rt_os_alloc_size_overflow');
            $asm->zero(X64::RAX);
            $asm->label('rt_os_alloc_done');
            $asm->pop(X64::RBX);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();

            // ---- rt_os_release(RCX=os payload pointer) -> 1 released, 0 invalid ----
            // Accepts shared blocks (kind 0: recycle into the size-class free
            // list and release emptied extra 1 MiB chunks) and dedicated
            // mappings (kind 1: validate provenance and munmap). Freed shared
            // blocks carry kind 2 so a repeated release is rejected.
            $asm->label('rt_os_release');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->push(X64::RDI);
            $asm->push(X64::RSI);
            $asm->push(X64::RBX);
            $asm->zero(X64::RAX);
            $asm->testRR(X64::RCX, X64::RCX);
            $asm->je('rt_os_release_restore');
            $asm->movRR(X64::R10, X64::RCX);
            $asm->subImm(X64::R10, 32);           // H = OS header base
            $asm->movR32FromMem32(X64::R11, X64::R10, 24);
            $asm->testRR(X64::R11, X64::R11);
            $asm->je('rt_os_release_shared');
            $asm->cmpImm(X64::R11, 1);
            $asm->je('rt_os_release_dedicated');
            $asm->jmp('rt_os_release_restore');   // kind 2 (double free) or invalid

            $asm->label('rt_os_release_shared');
            // Locate the owning 1 MiB chunk by address range.
            $asm->leaRip(X64::R9, '__aot_linux_list');
            $asm->movRFromMem0(X64::R8, X64::R9);
            $asm->label('rt_os_release_find_chunk');
            $asm->testRR(X64::R8, X64::R8);
            $asm->je('rt_os_release_restore');
            $asm->cmpRR(X64::R10, X64::R8);
            $asm->jb('rt_os_release_find_next');
            $asm->movRFromMem(X64::R11, X64::R8, 24);
            $asm->cmpRR(X64::R10, X64::R11);
            $asm->jb('rt_os_release_owner_found');
            $asm->label('rt_os_release_find_next');
            $asm->movRFromMem0(X64::R8, X64::R8);
            $asm->jmp('rt_os_release_find_chunk');
            $asm->label('rt_os_release_owner_found');
            $asm->movR32FromMem32(X64::R11, X64::R8, 40);
            $asm->cmpImm(X64::R11, 0x43484E4B);
            $asm->jne('rt_os_release_restore');
            // Push the block onto its size-class free list. Slot +16 records
            // the owning chunk base while the block is free.
            $asm->movRFromMem0(X64::R11, X64::R10);
            $asm->movRR(X64::R9, X64::R11);
            $asm->bsrRR(X64::R9, X64::R9);
            $asm->subImm(X64::R9, 5);
            $asm->leaRip(X64::RDI, '__aot_linux_free');
            $asm->shlImm(X64::R9, 3);
            $asm->addRR(X64::RDI, X64::R9);
            $asm->movRFromMem0(X64::RSI, X64::RDI);
            $asm->movMemFromR(X64::R10, 8, X64::RSI);
            $asm->movMemFromR(X64::R10, 16, X64::R8);
            $asm->movImm(X64::R9, 2);
            $asm->movMemFromR(X64::R10, 24, X64::R9); // kind = shared freed
            $asm->movMem0FromR(X64::RDI, X64::R10);
            // Decrement chunk live count; keep one cached empty chunk.
            $asm->movR32FromMem32(X64::R11, X64::R8, 8);
            $asm->subImm(X64::R11, 1);
            $asm->movMem32FromR32(X64::R8, 8, X64::R11);
            $asm->testRR(X64::R11, X64::R11);
            $asm->jne('rt_os_release_ok');
            $asm->leaRip(X64::R9, '__aot_gc_defer');
            $asm->movRFromMem0(X64::R11, X64::R9);
            $asm->testRR(X64::R11, X64::R11);
            $asm->jne('rt_os_release_ok');
            $asm->leaRip(X64::R9, '__aot_linux_chunks');
            $asm->movRFromMem0(X64::R11, X64::R9);
            $asm->cmpImm(X64::R11, 1);
            $asm->jle('rt_os_release_ok');

            $asm->label('rt_os_release_chunk_release');
            // Unlink every free cell of this chunk from all 12 free lists.
            $asm->leaRip(X64::R9, '__aot_linux_free');
            $asm->zero(X64::R11);
            $asm->label('rt_os_release_rc_class');
            $asm->cmpImm(X64::R11, 12);
            $asm->jge('rt_os_release_rc_scan_done');
            $asm->movRR(X64::RDX, X64::R11);
            $asm->shlImm(X64::RDX, 3);
            $asm->addRR(X64::RDX, X64::R9);       // RDX = link slot
            $asm->movRFromMem0(X64::RDI, X64::RDX);
            $asm->label('rt_os_release_rc_node');
            $asm->testRR(X64::RDI, X64::RDI);
            $asm->je('rt_os_release_rc_next_class');
            $asm->movRFromMem(X64::RSI, X64::RDI, 8);
            $asm->movRFromMem(X64::R10, X64::RDI, 16);
            $asm->cmpRR(X64::R10, X64::R8);
            $asm->je('rt_os_release_rc_unlink');
            $asm->lea(X64::RDX, X64::RDI, 8);
            $asm->movRR(X64::RDI, X64::RSI);
            $asm->jmp('rt_os_release_rc_node');
            $asm->label('rt_os_release_rc_unlink');
            $asm->movMem0FromR(X64::RDX, X64::RSI);
            $asm->movRR(X64::RDI, X64::RSI);
            $asm->jmp('rt_os_release_rc_node');
            $asm->label('rt_os_release_rc_next_class');
            $asm->addImm(X64::R11, 1);
            $asm->jmp('rt_os_release_rc_class');
            $asm->label('rt_os_release_rc_scan_done');
            // Unlink the emptied chunk from the chunk list.
            $asm->leaRip(X64::R9, '__aot_linux_list');
            $asm->movRR(X64::RDX, X64::R9);
            $asm->movRFromMem0(X64::RDI, X64::R9);
            $asm->label('rt_os_release_rc_find');
            $asm->testRR(X64::RDI, X64::RDI);
            $asm->je('rt_os_release_rc_orphan');
            $asm->cmpRR(X64::RDI, X64::R8);
            $asm->je('rt_os_release_rc_found');
            $asm->movRR(X64::RDX, X64::RDI);
            $asm->movRFromMem0(X64::RDI, X64::RDI);
            $asm->jmp('rt_os_release_rc_find');
            $asm->label('rt_os_release_rc_found');
            $asm->movRFromMem0(X64::RSI, X64::RDI);
            $asm->movMem0FromR(X64::RDX, X64::RSI);
            $asm->zero(X64::R11);
            $asm->movMem32FromR32(X64::R8, 40, X64::R11);
            $asm->leaRip(X64::R9, '__aot_linux_chunks');
            $asm->movRFromMem0(X64::R10, X64::R9);
            $asm->subImm(X64::R10, 1);
            $asm->movMem0FromR(X64::R9, X64::R10);
            $asm->movRR(X64::RDI, X64::R8);
            $asm->movImm(X64::RSI, 1048576);
            $asm->movImm(X64::RAX, 11);           // SYS_munmap
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_os_release_munmap_ok');
            $asm->zero(X64::RAX);
            $asm->jmp('rt_os_release_restore');
            $asm->label('rt_os_release_rc_orphan');
            $asm->zero(X64::R11);
            $asm->movMem32FromR32(X64::R8, 40, X64::R11);
            $asm->leaRip(X64::R9, '__aot_linux_chunks');
            $asm->movRFromMem0(X64::R10, X64::R9);
            $asm->subImm(X64::R10, 1);
            $asm->movMem0FromR(X64::R9, X64::R10);
            $asm->movImm(X64::RAX, 1);
            $asm->jmp('rt_os_release_restore');

            $asm->label('rt_os_release_dedicated');
            // H = R10; validate mapping base == H and length == capacity + 32.
            $asm->movRFromMem(X64::R8, X64::R10, 8);
            $asm->cmpRR(X64::R8, X64::R10);
            $asm->jne('rt_os_release_restore');
            $asm->movRFromMem(X64::RSI, X64::R10, 16);
            $asm->testRR(X64::RSI, X64::RSI);
            $asm->je('rt_os_release_restore');
            $asm->movRFromMem0(X64::R11, X64::R10);
            $asm->addImm(X64::R11, 32);
            $asm->cmpRR(X64::RSI, X64::R11);
            $asm->jne('rt_os_release_restore');
            $asm->zero(X64::R11);
            $asm->movMemFromR(X64::R10, 24, X64::R11);
            $asm->leaRip(X64::R9, '__aot_gc_defer');
            $asm->movRFromMem0(X64::R11, X64::R9);
            $asm->testRR(X64::R11, X64::R11);
            $asm->jne('rt_os_release_munmap_ok');
            $asm->movRR(X64::RDI, X64::R10);
            $asm->movImm(X64::RAX, 11);           // SYS_munmap
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_os_release_munmap_ok');
            $asm->zero(X64::RAX);
            $asm->jmp('rt_os_release_restore');

            $asm->label('rt_os_release_ok');
            $asm->movImm(X64::RAX, 1);
            $asm->jmp('rt_os_release_restore');
            $asm->label('rt_os_release_munmap_ok');
            $asm->movImm(X64::RAX, 1);
            $asm->label('rt_os_release_restore');
            $asm->pop(X64::RBX);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
        } else {
            $asm->label('rt_os_alloc');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->push(X64::RDI);
            $asm->push(X64::RSI);
            $asm->movRR(X64::R10, X64::RCX);
            $asm->subImm(X64::RSP, 40);
            $asm->callIndirectRip('GetProcessHeap');
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->zero(X64::RDX);
            $asm->movRR(X64::R8, X64::R10);
            $asm->callIndirectRip('HeapAlloc');
            $asm->addImm(X64::RSP, 40);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
        }

        // ---- rt_os_realloc(RCX=ptr, RDX=oldsize, R8=newsize) -> ptr|0 ----
        if (self::$target === 'elf') {
            $asm->label('rt_os_realloc');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->push(X64::RDI);
            $asm->push(X64::RSI);
            $asm->push(X64::RBX);
            // capacity = [ptr - 32]; the remaining header words record mapping provenance.
            $asm->movRR(X64::R10, X64::RCX);
            $asm->subImm(X64::R10, 32);
            $asm->movRFromMem0(X64::R10, X64::R10);
            // If newsize fits the current class, grow in place (no copy/leak).
            $asm->cmpRR(X64::R10, X64::R8);
            $asm->jae('rt_os_realloc_inplace');
            $asm->movRR(X64::RDI, X64::RCX);      // ptr
            $asm->movRR(X64::RSI, X64::RDX);      // oldsize
            $asm->movRR(X64::RCX, X64::R8);       // newsize
            $asm->subImm(X64::RSP, 32);             // keep SysV call-site RSP 16-byte aligned
            $asm->call('rt_os_alloc');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_os_realloc_done');
            $asm->movRR(X64::RBX, X64::RAX);      // new ptr
            $asm->movRR(X64::R8, X64::RSI);       // n = oldsize
            $asm->movRR(X64::RDX, X64::RDI);      // src = ptr
            $asm->movRR(X64::RCX, X64::RBX);      // dst = new
            $asm->subImm(X64::RSP, 32);             // keep SysV call-site RSP 16-byte aligned
            $asm->call('rt_os_memcpy');
            $asm->addImm(X64::RSP, 32);
            // Return the old block: after the move no owner references it.
            $asm->movRR(X64::RCX, X64::RDI);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_os_release');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::RAX, X64::RBX);
            $asm->jmp('rt_os_realloc_done');
            $asm->label('rt_os_realloc_inplace');
            $asm->movRR(X64::RAX, X64::RCX);      // return ptr unchanged
            $asm->label('rt_os_realloc_done');
            $asm->pop(X64::RBX);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
        } else {
            $asm->label('rt_os_realloc');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->push(X64::RDI);
            $asm->push(X64::RSI);
            $asm->movRR(X64::R10, X64::R8);       // newsize
            $asm->movRR(X64::R11, X64::RCX);      // ptr
            $asm->subImm(X64::RSP, 40);
            $asm->callIndirectRip('GetProcessHeap');
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->zero(X64::RDX);
            $asm->movRR(X64::R8, X64::R11);
            $asm->movRR(X64::R9, X64::R10);
            $asm->callIndirectRip('HeapReAlloc');
            $asm->addImm(X64::RSP, 40);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RDI);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
        }

        // ---- rt_os_memcpy(RCX=dst, RDX=src, R8=n) ----
        if (self::$target === 'elf') {
            $asm->label('rt_os_memcpy');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->zero(X64::R9);                  // i
            $asm->testRR(X64::R8, X64::R8);
            $asm->je('rt_os_memcpy_done');
            $asm->label('rt_os_memcpy_loop');
            $asm->cmpRR(X64::R9, X64::R8);
            $asm->jae('rt_os_memcpy_done');
            $asm->movRR(X64::R10, X64::RDX);
            $asm->addRR(X64::R10, X64::R9);       // src + i
            $asm->movzxByteFromMem(X64::RAX, X64::R10, 0);
            $asm->movRR(X64::R11, X64::RCX);
            $asm->addRR(X64::R11, X64::R9);       // dst + i
            $asm->movByteFromAl(X64::R11, 0);
            $asm->addImm(X64::R9, 1);
            $asm->jmp('rt_os_memcpy_loop');
            $asm->label('rt_os_memcpy_done');
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
        } else {
            $asm->label('rt_os_memcpy');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->subImm(X64::RSP, 40);
            $asm->callIndirectRip('memcpy');
            $asm->addImm(X64::RSP, 40);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
        }

        // OOM cannot be recovered from safely: terminate before a caller dereferences NULL.
        $asm->label('rt_oom');
        $asm->movImm(X64::RCX, 254);
        // OOM can be reached from frames with different temporary stack depths.
        // Align explicitly before entering the platform exit helper.
        $asm->andImm(X64::RSP, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_exit');
        $asm->int3();

        // ---- rt_os_exit(RCX=exit status 0..255) ----
        if (self::$target === 'elf') {
            $asm->label('rt_os_exit');
            $asm->movImm(X64::RAX, 231);          // SYS_exit_group
            $asm->movRR(X64::RDI, X64::RCX);
            $asm->syscall();
            $asm->int3();
        } else {
            $asm->label('rt_os_exit');
            $asm->subImm(X64::RSP, 40);
            $asm->callIndirectRip('ExitProcess');
            $asm->int3();
        }
    }

    // ---------------------------------------------------------------------
    // rt_alloc(size in RCX) -> void* (HeapAlloc, 16-byte aligned on x64)
    // Clobbers RCX,RDX,R8,R10,RAX. Callers must preserve their own values.
    // ---------------------------------------------------------------------
    private static function emitAlloc(X64 $asm): void
    {
        $asm->label('rt_alloc');
        $asm->push(X64::R9);
        $asm->push(X64::R11);
        $asm->push(X64::RCX);                 // preserve requested payload size
        // __aot_mem_total counts requested payload bytes, not metadata.
        $asm->leaRip(X64::R9, '__aot_mem_total');
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->jb('rt_alloc_total_saturate_1');
        $asm->movImm(X64::R10, -1);
        $asm->shrImm(X64::R10, 2); // largest positive tagged-integer payload
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jbe('rt_alloc_total_store');
        $asm->label('rt_alloc_total_saturate_1');
        $asm->movImm(X64::R11, -1);
        $asm->shrImm(X64::R11, 2); // largest positive tagged-integer payload
        $asm->label('rt_alloc_total_store');
        $asm->movMem0FromR(X64::R9, X64::R11);
        // Reallocatable blocks carry a 32-byte Runtime header before payload.
        // The OS allocator's own capacity header (ELF) remains below this one.
        $asm->addImm(X64::RCX, 32);
        $asm->jb('rt_alloc_size_overflow');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_alloc_header_done');
        $asm->movImm(X64::R10, 0x544F4154);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movRFromMem0(X64::R10, X64::RSP);  // original requested payload size
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movMem32FromR(X64::RAX, 16, X64::R10);
        $asm->zero(X64::R10);
        $asm->movMem32FromR(X64::RAX, 24, X64::R10);
        $asm->addImm(X64::RAX, 32);
        $asm->jmp('rt_alloc_header_done');
        $asm->label('rt_alloc_size_overflow');
        $asm->zero(X64::RAX);
        $asm->label('rt_alloc_header_done');
        $asm->addImm(X64::RSP, 8);            // discard saved requested size
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();
    }

    /**
     * rt_realloc(RCX=payload, RDX=legacy old-size ignored, R8=new payload size).
     * Validates the Runtime header and preserves it across the OS realloc.
     * Only rt_alloc blocks are accepted; arena/bump blocks are never movable.
     */
    private static function emitRealloc(X64 $asm): void
    {
        $asm->label('rt_realloc');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::R8);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_realloc_invalid');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->subImm(X64::R10, 32);
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, 0x544F4154);
        $asm->jne('rt_realloc_invalid');
        $asm->movRFromMem32(X64::R11, X64::RCX, -24);
        $asm->addImm(X64::R11, 32);
        $asm->jb('rt_realloc_invalid');
        $asm->movToBp(-24, X64::R11);
        $asm->movRFromMem32(X64::R11, X64::RCX, -16);
        $asm->cmpImm(X64::R11, 1);
        $asm->jne('rt_realloc_invalid');
        $asm->movToBp(-32, X64::R11);
        $asm->movRFromMem32(X64::R11, X64::RCX, -8);
        $asm->movToBp(-40, X64::R11);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->subImm(X64::R10, 32);
        $asm->movToBp(-48, X64::R10);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->movRFromBp(X64::RDX, -24);
        $asm->movRFromBp(X64::R8, -16);
        $asm->addImm(X64::R8, 32);
        $asm->jb('rt_realloc_invalid');
        $asm->subImm(X64::RSP, 32);             // nested call shadow space / alignment
        $asm->call('rt_os_realloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_realloc_invalid');
        $asm->movImm(X64::R10, 0x544F4154);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movRFromBp(X64::R11, -16);
        $asm->movMem32FromR(X64::RAX, 8, X64::R11);
        $asm->movRFromBp(X64::R11, -32);
        $asm->movMem32FromR(X64::RAX, 16, X64::R11);
        $asm->movRFromBp(X64::R11, -40);
        $asm->movMem32FromR(X64::RAX, 24, X64::R11);
        $asm->addImm(X64::RAX, 32);
        $asm->jmp('rt_realloc_done');
        $asm->label('rt_realloc_invalid');
        $asm->zero(X64::RAX);
        $asm->label('rt_realloc_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_alloc_bump(size in RCX) -> 16-byte aligned pointer from the managed
     * bump/size-class arena. Every payload is preceded by a 32-byte block
     * header: [magic u32][info u32 = classIndex | (kind<<8)][aux u64]
     * [aux2 u64][aux3 u64]. kind 0 cells are chunk/size-class allocations
     * that rt_free_bump returns to a per-class free list for reuse; kind 1
     * (ELF dedicated mapping) and kind 2 (PE standalone HeapAlloc) are
     * released to the OS. `aux` stores the GC registry node for containers.
     * Payloads <= 64 KiB are rounded to a power-of-two class (32..65536);
     * larger blocks use standalone storage. Same ABI as rt_alloc (clobbers
     * RCX,RDX,R8,R10,RAX; preserves R9,R11).
     */
    private static function emitAllocBump(X64 $asm): void
    {
        $hdr = 32;
        $magic = 0x42554D50;

        if (self::$target === 'elf') {
            $asm->label('rt_alloc_bump');
            $asm->push(X64::R9);
            $asm->push(X64::R11);
            $asm->leaRip(X64::R9, '__aot_mem_total');
            $asm->movRFromMem0(X64::R11, X64::R9);
            $asm->addRR(X64::R11, X64::RCX);
            $asm->jb('rt_alloc_total_saturate_2');
            $asm->movImm(X64::R10, -1);
            $asm->shrImm(X64::R10, 2); // largest positive tagged-integer payload
            $asm->cmpRR(X64::R11, X64::R10);
            $asm->jbe('rt_alloc_bump_elf_total_store');
            $asm->label('rt_alloc_total_saturate_2');
            $asm->movImm(X64::R11, -1);
            $asm->shrImm(X64::R11, 2); // largest positive tagged-integer payload
            $asm->label('rt_alloc_bump_elf_total_store');
            $asm->movMem0FromR(X64::R9, X64::R11);
            $asm->movRR(X64::R10, X64::RCX);
            $asm->addImm(X64::R10, 15);
            $asm->jb('rt_alloc_bump_fail');
            $asm->andImm(X64::R10, -16);
            $asm->movImm(X64::R8, 65536);
            $asm->cmpRR(X64::R10, X64::R8);
            $asm->ja('rt_alloc_bump_elf_large');
            // class index (RDX) = max(0, ceil(log2(aligned))-5)
            $asm->movImm(X64::R8, 32);
            $asm->cmpRR(X64::R10, X64::R8);
            $asm->jbe('rt_alloc_bump_elf_cls0');
            $asm->movRR(X64::RDX, X64::R10);
            $asm->subImm(X64::RDX, 1);
            $asm->bsrRR(X64::RDX, X64::RDX);
            $asm->subImm(X64::RDX, 4);
            $asm->jmp('rt_alloc_bump_elf_clsok');
            $asm->label('rt_alloc_bump_elf_cls0');
            $asm->zero(X64::RDX);
            $asm->label('rt_alloc_bump_elf_clsok');
            // class size = 32 << idx
            $asm->movRR(X64::RCX, X64::RDX);
            $asm->movImm(X64::R8, 32);
            $asm->shlCL(X64::R8);
        // free-list pop
        $asm->leaRip(X64::R9, '__aot_bump_free');
        $asm->movRR(X64::R11, X64::RDX);
        $asm->shlImm(X64::R11, 3);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movRFromMem0(X64::RAX, X64::R9);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_alloc_bump_elf_carve');
        $asm->movRFromMem0(X64::R11, X64::RAX);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->movRR(X64::R10, X64::RAX);
        $asm->subImm(X64::R10, $hdr);
        // Reused chunk cell: recover its owning chunk from header aux2 and
        // raise the chunk's live-cell count.
        $asm->movRFromMem(X64::R8, X64::R10, 16);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_alloc_bump_elf_pop_nochunk');
        $asm->movR32FromMem32(X64::R11, X64::R8, 8);
        $asm->addImm(X64::R11, 1);
        $asm->movMem32FromR32(X64::R8, 8, X64::R11);
        $asm->label('rt_alloc_bump_elf_pop_nochunk');
        $asm->movImm(X64::R11, $magic);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movMem32FromR32(X64::R10, 4, X64::RDX);
        $asm->zero(X64::R11);
        $asm->lea(X64::R9, X64::R10, 8);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->lea(X64::R9, X64::R10, 24);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();

        // Scan the chunk list for a chunk whose carve tail can hold the cell;
        // create a new 256 KiB chunk only when no existing chunk fits.
        $asm->label('rt_alloc_bump_elf_carve');
        $asm->movRR(X64::RCX, X64::R8);
        $asm->addImm(X64::RCX, $hdr);
        $asm->leaRip(X64::R9, '__aot_bump_list');
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->label('rt_alloc_bump_elf_scan');
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_alloc_bump_elf_newchunk');
        $asm->movRFromMem(X64::RAX, X64::R10, 16);
        $asm->movRR(X64::R11, X64::RAX);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->jb('rt_alloc_bump_elf_scan_next');
        $asm->movRFromMem(X64::R9, X64::R10, 24);
        $asm->cmpRR(X64::R11, X64::R9);
        $asm->ja('rt_alloc_bump_elf_scan_next');
        $asm->movMemFromR(X64::R10, 16, X64::R11);
        $asm->movR32FromMem32(X64::R11, X64::R10, 8);
        $asm->addImm(X64::R11, 1);
        $asm->movMem32FromR32(X64::R10, 8, X64::R11);
        $asm->movImm(X64::R11, $magic);
        $asm->movMem0FromR(X64::RAX, X64::R11);
        $asm->movMem32FromR32(X64::RAX, 4, X64::RDX);
        $asm->zero(X64::R11);
        $asm->movMemFromR(X64::RAX, 8, X64::R11);
        $asm->movMemFromR(X64::RAX, 16, X64::R10);
        $asm->movMemFromR(X64::RAX, 24, X64::R11);
        $asm->addImm(X64::RAX, $hdr);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();
        $asm->label('rt_alloc_bump_elf_scan_next');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->jmp('rt_alloc_bump_elf_scan');

        $asm->label('rt_alloc_bump_elf_newchunk');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 80);
        $asm->movToBp(-8, X64::RDX);
        $asm->movImm(X64::RCX, 262144);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_alloc_bump_elf_newchunk_fail');
        $asm->movToBp(-24, X64::RAX);
        $asm->leaRip(X64::R9, '__aot_bump_list');
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->movMemFromR(X64::RAX, 0, X64::R10);
        $asm->movMem0FromR(X64::R9, X64::RAX);
        $asm->movImm(X64::R11, 1);
        $asm->movMem32FromR32(X64::RAX, 8, X64::R11);
        $asm->movImm(X64::R11, 262096);
        $asm->movMem32FromR32(X64::RAX, 32, X64::R11);
        $asm->movImm(X64::R11, 0x43484E4B);
        $asm->movMem32FromR32(X64::RAX, 40, X64::R11);
        $asm->leaRip(X64::R10, '__aot_bump_chunks');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->addImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movRFromBp(X64::RDX, -8);
        $asm->movRR(X64::RCX, X64::RDX);
        $asm->movImm(X64::R8, 32);
        $asm->shlCL(X64::R8);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 48);
        $asm->movRR(X64::R11, X64::R10);
        $asm->addImm(X64::R11, $hdr);
        $asm->movToBp(-32, X64::R11);
        $asm->movRR(X64::R9, X64::R11);
        $asm->addRR(X64::R9, X64::R8);
        $asm->movMemFromR(X64::RAX, 16, X64::R9);
        $asm->movRFromBp(X64::R9, -24);
        $asm->addImm(X64::R9, 262144);
        $asm->movMemFromR(X64::RAX, 24, X64::R9);
        $asm->movImm(X64::R11, $magic);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movMem32FromR32(X64::R10, 4, X64::RDX);
        $asm->zero(X64::R11);
        $asm->movMemFromR(X64::R10, 8, X64::R11);
        $asm->movRFromBp(X64::R9, -24);
        $asm->movMemFromR(X64::R10, 16, X64::R9);
        $asm->movMemFromR(X64::R10, 24, X64::R11);
        $asm->movRFromBp(X64::RAX, -32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();

        $asm->label('rt_alloc_bump_elf_newchunk_fail');
        $asm->zero(X64::RAX);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();

            // Dedicated standalone allocation (aligned > 64 KiB).
            $asm->label('rt_alloc_bump_elf_large');
            $asm->movRR(X64::R11, X64::R10);
            $asm->movRR(X64::RCX, X64::R10);
            $asm->addImm(X64::RCX, $hdr);
            $asm->jb('rt_alloc_bump_fail');
            $asm->subImm(X64::RSP, 40);
            $asm->call('rt_os_alloc');
            $asm->addImm(X64::RSP, 40);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_alloc_bump_fail');
            $asm->movRR(X64::R10, X64::RAX);
            $asm->movImm(X64::RCX, $magic);
            $asm->movMem0FromR(X64::R10, X64::RCX);
            $asm->movImm(X64::RCX, 0x100);
            $asm->movMem32FromR32(X64::R10, 4, X64::RCX);
            $asm->zero(X64::RDX);
            $asm->lea(X64::R9, X64::R10, 8);
            $asm->movMem0FromR(X64::R9, X64::RDX);
            $asm->lea(X64::R9, X64::R10, 16);
            $asm->movMem0FromR(X64::R9, X64::RDX);
            $asm->lea(X64::R9, X64::R10, 24);
            $asm->movMem0FromR(X64::R9, X64::R11);
            $asm->addImm(X64::RAX, $hdr);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();

            $asm->label('rt_alloc_bump_fail');
            $asm->zero(X64::RAX);
            $asm->pop(X64::R11);
            $asm->pop(X64::R9);
            $asm->ret();
            return;
        }

        // ---- PE ----
        $asm->label('rt_alloc_bump');
        $asm->push(X64::R9);
        $asm->push(X64::R11);
        $asm->leaRip(X64::R9, '__aot_mem_total');
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->jb('rt_alloc_total_saturate_3');
        $asm->movImm(X64::R10, -1);
        $asm->shrImm(X64::R10, 2); // largest positive tagged-integer payload
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jbe('rt_alloc_bump_pe_total_store');
        $asm->label('rt_alloc_total_saturate_3');
        $asm->movImm(X64::R11, -1);
        $asm->shrImm(X64::R11, 2); // largest positive tagged-integer payload
        $asm->label('rt_alloc_bump_pe_total_store');
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->addImm(X64::R10, 15);
        $asm->jb('rt_alloc_bump_pe_fail');
        $asm->andImm(X64::R10, -16);
        $asm->movImm(X64::R8, 65536);
        $asm->cmpRR(X64::R10, X64::R8);
        $asm->ja('rt_alloc_bump_pe_large');
        // class index (RDX)
        $asm->movImm(X64::R8, 32);
        $asm->cmpRR(X64::R10, X64::R8);
        $asm->jbe('rt_alloc_bump_pe_cls0');
        $asm->movRR(X64::RDX, X64::R10);
        $asm->subImm(X64::RDX, 1);
        $asm->bsrRR(X64::RDX, X64::RDX);
        $asm->subImm(X64::RDX, 4);
        $asm->jmp('rt_alloc_bump_pe_clsok');
        $asm->label('rt_alloc_bump_pe_cls0');
        $asm->zero(X64::RDX);
        $asm->label('rt_alloc_bump_pe_clsok');
        $asm->movRR(X64::RCX, X64::RDX);
        $asm->movImm(X64::R8, 32);
        $asm->shlCL(X64::R8);
        // free-list pop
        $asm->leaRip(X64::R9, '__aot_bump_free');
        $asm->movRR(X64::R11, X64::RDX);
        $asm->shlImm(X64::R11, 3);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movRFromMem0(X64::RAX, X64::R9);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_alloc_bump_pe_carve');
        $asm->movRFromMem0(X64::R11, X64::RAX);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->movRR(X64::R10, X64::RAX);
        $asm->subImm(X64::R10, $hdr);
        // Reused chunk cell: recover its owning chunk from header aux2 and
        // raise the chunk's live-cell count.
        $asm->movRFromMem(X64::R8, X64::R10, 16);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_alloc_bump_pe_pop_nochunk');
        $asm->movR32FromMem32(X64::R11, X64::R8, 8);
        $asm->addImm(X64::R11, 1);
        $asm->movMem32FromR32(X64::R8, 8, X64::R11);
        $asm->label('rt_alloc_bump_pe_pop_nochunk');
        $asm->movImm(X64::R11, $magic);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movMem32FromR32(X64::R10, 4, X64::RDX);
        $asm->zero(X64::R11);
        $asm->lea(X64::R9, X64::R10, 8);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->lea(X64::R9, X64::R10, 24);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();

        // Scan the chunk list for a chunk whose carve tail can hold the cell;
        // create a new 256 KiB chunk only when no existing chunk fits.
        $asm->label('rt_alloc_bump_pe_carve');
        $asm->movRR(X64::RCX, X64::R8);
        $asm->addImm(X64::RCX, $hdr);
        $asm->leaRip(X64::R9, '__aot_bump_list');
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->label('rt_alloc_bump_pe_scan');
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_alloc_bump_pe_newchunk');
        $asm->movRFromMem(X64::RAX, X64::R10, 16);
        $asm->movRR(X64::R11, X64::RAX);
        $asm->addRR(X64::R11, X64::RCX);
        $asm->jb('rt_alloc_bump_pe_scan_next');
        $asm->movRFromMem(X64::R9, X64::R10, 24);
        $asm->cmpRR(X64::R11, X64::R9);
        $asm->ja('rt_alloc_bump_pe_scan_next');
        $asm->movMemFromR(X64::R10, 16, X64::R11);
        $asm->movR32FromMem32(X64::R11, X64::R10, 8);
        $asm->addImm(X64::R11, 1);
        $asm->movMem32FromR32(X64::R10, 8, X64::R11);
        $asm->movImm(X64::R11, $magic);
        $asm->movMem0FromR(X64::RAX, X64::R11);
        $asm->movMem32FromR32(X64::RAX, 4, X64::RDX);
        $asm->zero(X64::R11);
        $asm->movMemFromR(X64::RAX, 8, X64::R11);
        $asm->movMemFromR(X64::RAX, 16, X64::R10);
        $asm->movMemFromR(X64::RAX, 24, X64::R11);
        $asm->addImm(X64::RAX, $hdr);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();
        $asm->label('rt_alloc_bump_pe_scan_next');
        $asm->movRFromMem0(X64::R10, X64::R10);
        $asm->jmp('rt_alloc_bump_pe_scan');

        $asm->label('rt_alloc_bump_pe_newchunk');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 80);
        $asm->movToBp(-8, X64::RDX);
        $asm->movImm(X64::R8, 262144);
        $asm->movToBp(-16, X64::R8);
        $asm->subImm(X64::RSP, 32);
        $asm->callIndirectRip('GetProcessHeap');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->zero(X64::RDX);
        $asm->movRFromBp(X64::R8, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->callIndirectRip('HeapAlloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_alloc_bump_pe_newchunk_fail');
        $asm->movToBp(-24, X64::RAX);
        $asm->leaRip(X64::R9, '__aot_bump_list');
        $asm->movRFromMem0(X64::R10, X64::R9);
        $asm->movMemFromR(X64::RAX, 0, X64::R10);
        $asm->movMem0FromR(X64::R9, X64::RAX);
        $asm->movImm(X64::R11, 1);
        $asm->movMem32FromR32(X64::RAX, 8, X64::R11);
        $asm->movImm(X64::R11, 262096);
        $asm->movMem32FromR32(X64::RAX, 32, X64::R11);
        $asm->movImm(X64::R11, 0x43484E4B);
        $asm->movMem32FromR32(X64::RAX, 40, X64::R11);
        $asm->leaRip(X64::R10, '__aot_bump_chunks');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->addImm(X64::R11, 1);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movRFromBp(X64::RDX, -8);
        $asm->movRR(X64::RCX, X64::RDX);
        $asm->movImm(X64::R8, 32);
        $asm->shlCL(X64::R8);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addImm(X64::R10, 48);
        $asm->movRR(X64::R11, X64::R10);
        $asm->addImm(X64::R11, $hdr);
        $asm->movToBp(-32, X64::R11);
        $asm->movRR(X64::R9, X64::R11);
        $asm->addRR(X64::R9, X64::R8);
        $asm->movMemFromR(X64::RAX, 16, X64::R9);
        $asm->movRFromBp(X64::R9, -24);
        $asm->addImm(X64::R9, 262144);
        $asm->movMemFromR(X64::RAX, 24, X64::R9);
        $asm->movImm(X64::R11, $magic);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movMem32FromR32(X64::R10, 4, X64::RDX);
        $asm->zero(X64::R11);
        $asm->movMemFromR(X64::R10, 8, X64::R11);
        $asm->movRFromBp(X64::R9, -24);
        $asm->movMemFromR(X64::R10, 16, X64::R9);
        $asm->movMemFromR(X64::R10, 24, X64::R11);
        $asm->movRFromBp(X64::RAX, -32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();

        $asm->label('rt_alloc_bump_pe_newchunk_fail');
        $asm->zero(X64::RAX);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();

        $asm->label('rt_alloc_bump_pe_large');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 80);
        $asm->movToBp(-8, X64::R10);          // aligned size
        $asm->movRR(X64::R11, X64::R10);
        $asm->addImm(X64::R11, $hdr);
        $asm->jb('rt_alloc_bump_pe_large_fail');
        $asm->movToBp(-16, X64::R11);         // total
        $asm->subImm(X64::RSP, 32);
        $asm->callIndirectRip('GetProcessHeap');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);         // owner heap
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->zero(X64::RDX);
        $asm->movRFromBp(X64::R8, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->callIndirectRip('HeapAlloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_alloc_bump_pe_large_fail');
        $asm->movToBp(-32, X64::RAX);
        $asm->movImm(X64::R10, $magic);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movImm(X64::R10, 0x200);
        $asm->movMem32FromR32(X64::RAX, 4, X64::R10);
        $asm->zero(X64::R10);
        $asm->lea(X64::R11, X64::RAX, 8);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movRFromBp(X64::R10, -24);
        $asm->lea(X64::R11, X64::RAX, 16);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::R11, X64::RAX, 24);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->addImm(X64::RAX, $hdr);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();

        $asm->label('rt_alloc_bump_pe_large_fail');
        $asm->zero(X64::RAX);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();

        $asm->label('rt_alloc_bump_pe_fail');
        $asm->zero(X64::RAX);
        $asm->pop(X64::R11);
        $asm->pop(X64::R9);
        $asm->ret();
    }

    /**
     * rt_free_bump(RCX=payload) -> 1 on release/queue, 0 if invalid.
     * kind 0 cells are pushed onto their per-class free list; kind 2 (PE)
     * standalone blocks go back to their owning heap; kind 1 (ELF) dedicated
     * mappings are validated against the OS provenance header and munmapped.
     * Preserves the volatile scratch registers relied on by callers.
     */
    private static function emitFreeBump(X64 $asm): void
    {
        $hdr = 32;
        $magic = 0x42554D50;
        $asm->label('rt_free_bump');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 112);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-24, X64::R8);
        $asm->movToBp(-32, X64::R9);
        $asm->movToBp(-40, X64::R11);
        if (self::$target === 'elf') {
            $asm->movToBp(-48, X64::RSI);
            $asm->movToBp(-56, X64::RDI);
        }
        $asm->zero(X64::RAX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_free_bump_restore');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->subImm(X64::R10, $hdr);
        $asm->movR32FromMem32(X64::R11, X64::R10, 0);
        $asm->movImm(X64::R9, $magic);
        $asm->cmpRR(X64::R11, X64::R9);
        $asm->jne('rt_free_bump_restore');
        $asm->movR32FromMem32(X64::R11, X64::R10, 4);
        $asm->movRR(X64::RDX, X64::R11);
        $asm->andImm(X64::RDX, 0xFF);
        $asm->andImm(X64::R11, 0xFF00);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_free_bump_chunk');
        if (self::$target === 'elf') {
            $asm->cmpImm(X64::R11, 0x100);
            $asm->je('rt_free_bump_elf_dedicated');
        } else {
            $asm->cmpImm(X64::R11, 0x200);
            $asm->je('rt_free_bump_pe_standalone');
        }
        $asm->jmp('rt_free_bump_restore');

        $asm->label('rt_free_bump_chunk');
        // Clear the block magic first: a repeated free of the same cell then
        // fails the magic check above and returns 0 instead of being inserted
        // into a free list twice (double-free detection for reusable cells).
        $asm->zero(X64::R11);
        $asm->movMem32FromR32(X64::R10, 0, X64::R11);
        if (true) {
            // PE/ELF chunk cells carry their owning chunk base in aux2. Decrement
            // the chunk's live-cell count; an emptied chunk is returned to the
            // OS except for one cached empty chunk retained for amortization.
            $asm->movRFromMem(X64::R8, X64::R10, 16);
            $asm->testRR(X64::R8, X64::R8);
            $asm->je('rt_free_bump_push');
            $asm->movR32FromMem32(X64::R11, X64::R8, 8);
            $asm->subImm(X64::R11, 1);
            $asm->movMem32FromR32(X64::R8, 8, X64::R11);
            $asm->testRR(X64::R11, X64::R11);
            $asm->jne('rt_free_bump_push');
            // During a GC sweep finalizers may still release stale pointers
            // to cells freed earlier in the same walk; keep emptied chunks
            // mapped until the sweep (__aot_gc_defer) finishes.
            $asm->leaRip(X64::R11, '__aot_gc_defer');
            $asm->movRFromMem0(X64::R11, X64::R11);
            $asm->testRR(X64::R11, X64::R11);
            $asm->jne('rt_free_bump_push');
            $asm->leaRip(X64::R11, '__aot_bump_chunks');
            $asm->movRFromMem0(X64::R11, X64::R11);
            $asm->cmpImm(X64::R11, 1);
            $asm->jle('rt_free_bump_push');
            $asm->jmp('rt_free_bump_pe_release');

            $asm->label('rt_free_bump_pe_release');
            $asm->movToBp(-64, X64::R8);
            // Unlink every free cell belonging to this chunk from all 12
            // size-class free lists before releasing the chunk block.
            $asm->leaRip(X64::R9, '__aot_bump_free');
            $asm->zero(X64::R11);
            $asm->label('rt_free_bump_pe_rc_class');
            $asm->cmpImm(X64::R11, 12);
            $asm->jge('rt_free_bump_pe_rc_scan_done');
            $asm->movRR(X64::RAX, X64::R11);
            $asm->shlImm(X64::RAX, 3);
            $asm->addRR(X64::RAX, X64::R9);
            $asm->movRFromMem0(X64::RCX, X64::RAX);
            $asm->label('rt_free_bump_pe_rc_node');
            $asm->testRR(X64::RCX, X64::RCX);
            $asm->je('rt_free_bump_pe_rc_next_class');
            $asm->movRR(X64::RDX, X64::RCX);
            $asm->subImm(X64::RDX, 32);
            $asm->movRFromMem(X64::RDX, X64::RDX, 16);
            $asm->cmpRR(X64::RDX, X64::R8);
            $asm->je('rt_free_bump_pe_rc_unlink');
            $asm->movRR(X64::RAX, X64::RCX);
            $asm->movRFromMem0(X64::RCX, X64::RCX);
            $asm->jmp('rt_free_bump_pe_rc_node');
            $asm->label('rt_free_bump_pe_rc_unlink');
            $asm->movRFromMem0(X64::RDX, X64::RCX);
            $asm->movMem0FromR(X64::RAX, X64::RDX);
            $asm->movRR(X64::RCX, X64::RDX);
            $asm->jmp('rt_free_bump_pe_rc_node');
            $asm->label('rt_free_bump_pe_rc_next_class');
            $asm->addImm(X64::R11, 1);
            $asm->jmp('rt_free_bump_pe_rc_class');
            $asm->label('rt_free_bump_pe_rc_scan_done');
            // Unlink the emptied chunk from the chunk list.
            $asm->leaRip(X64::R9, '__aot_bump_list');
            $asm->movRR(X64::R10, X64::R9);
            $asm->movRFromMem0(X64::RCX, X64::R10);
            $asm->label('rt_free_bump_pe_rc_find');
            $asm->testRR(X64::RCX, X64::RCX);
            $asm->je('rt_free_bump_pe_rc_orphan');
            $asm->cmpRR(X64::RCX, X64::R8);
            $asm->je('rt_free_bump_pe_rc_found');
            $asm->movRR(X64::R10, X64::RCX);
            $asm->movRFromMem0(X64::RCX, X64::RCX);
            $asm->jmp('rt_free_bump_pe_rc_find');
            $asm->label('rt_free_bump_pe_rc_found');
            $asm->movRFromMem0(X64::RDX, X64::RCX);
            $asm->movMem0FromR(X64::R10, X64::RDX);
            $asm->jmp('rt_free_bump_pe_rc_unlinked');
            $asm->label('rt_free_bump_pe_rc_orphan');
            $asm->zero(X64::R11);
            $asm->movMem32FromR32(X64::R8, 40, X64::R11);
            $asm->leaRip(X64::R10, '__aot_bump_chunks');
            $asm->movRFromMem0(X64::R11, X64::R10);
            $asm->subImm(X64::R11, 1);
            $asm->movMem0FromR(X64::R10, X64::R11);
            $asm->movImm(X64::RAX, 1);
            $asm->jmp('rt_free_bump_restore');
            $asm->label('rt_free_bump_pe_rc_unlinked');
            $asm->leaRip(X64::R10, '__aot_bump_chunks');
            $asm->movRFromMem0(X64::R11, X64::R10);
            $asm->subImm(X64::R11, 1);
            $asm->movMem0FromR(X64::R10, X64::R11);
            if (self::$target === 'elf') {
                // Chunk base B is the mmap payload (OS header at B-32); unmap
                // the whole dedicated mapping recorded by rt_os_alloc.
                $asm->movRFromBp(X64::RDI, -64);
                $asm->subImm(X64::RDI, 32);
                $asm->movRFromMem32(X64::RSI, X64::RDI, 16);
                $asm->movImm(X64::RAX, 11);
                $asm->syscall();
                $asm->testRR(X64::RAX, X64::RAX);
                $asm->jne('rt_free_bump_restore');
                $asm->movImm(X64::RAX, 1);
                $asm->jmp('rt_free_bump_restore');
            } else {
            $asm->subImm(X64::RSP, 32);
            $asm->callIndirectRip('GetProcessHeap');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->zero(X64::RDX);
            $asm->movRFromBp(X64::R8, -64);
            $asm->subImm(X64::RSP, 32);
            $asm->callIndirectRip('HeapFree');
            $asm->addImm(X64::RSP, 32);
            $asm->movImm(X64::RAX, 1);
            $asm->jmp('rt_free_bump_restore');
            }
        }

        $asm->label('rt_free_bump_push');
        $asm->leaRip(X64::R9, '__aot_bump_free');
        $asm->shlImm(X64::RDX, 3);
        $asm->addRR(X64::R9, X64::RDX);
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->movMem0FromR(X64::RCX, X64::R11);
        $asm->movMem0FromR(X64::R9, X64::RCX);
        $asm->movImm(X64::RAX, 1);
        $asm->jmp('rt_free_bump_restore');

        if (self::$target === 'elf') {
            $asm->label('rt_free_bump_elf_dedicated');
            $asm->leaRip(X64::R9, '__aot_gc_defer');
            $asm->movRFromMem0(X64::R11, X64::R9);
            $asm->testRR(X64::R11, X64::R11);
            $asm->jne('rt_free_bump_restore');
            $asm->movRR(X64::R8, X64::R10);
            $asm->subImm(X64::R8, 32);
            $asm->movRFromMem32(X64::R9, X64::R8, 8);
            $asm->cmpRR(X64::R9, X64::R8);
            $asm->jne('rt_free_bump_restore');
            $asm->movRFromMem32(X64::RSI, X64::R8, 16);
            $asm->testRR(X64::RSI, X64::RSI);
            $asm->je('rt_free_bump_restore');
            $asm->movR32FromMem32(X64::R11, X64::R8, 24);
            $asm->cmpImm(X64::R11, 1);
            $asm->jne('rt_free_bump_restore');
            $asm->movRFromMem0(X64::R11, X64::R8);
            $asm->addImm(X64::R11, 32);
            $asm->cmpRR(X64::RSI, X64::R11);
            $asm->jne('rt_free_bump_restore');
            $asm->zero(X64::R11);
            $asm->movMem32FromR32(X64::R10, 0, X64::R11);
            $asm->movRR(X64::RDI, X64::R8);
            $asm->movImm(X64::RAX, 11);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_free_bump_restore');
            $asm->movImm(X64::RAX, 1);
            $asm->jmp('rt_free_bump_restore');
        } else {
            $asm->label('rt_free_bump_pe_standalone');
            $asm->leaRip(X64::R9, '__aot_gc_defer');
            $asm->movRFromMem0(X64::R11, X64::R9);
            $asm->testRR(X64::R11, X64::R11);
            $asm->jne('rt_free_bump_restore');
            $asm->lea(X64::R9, X64::R10, 16);
            $asm->movRFromMem0(X64::RCX, X64::R9);
            $asm->testRR(X64::RCX, X64::RCX);
            $asm->je('rt_free_bump_restore');
            $asm->zero(X64::R11);
            $asm->movMem32FromR32(X64::R10, 0, X64::R11);
            $asm->movRR(X64::R8, X64::R10);
            $asm->zero(X64::RDX);
            $asm->subImm(X64::RSP, 32);
            $asm->callIndirectRip('HeapFree');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_free_bump_restore');
            $asm->movImm(X64::RAX, 1);
            $asm->jmp('rt_free_bump_restore');
        }

        $asm->label('rt_free_bump_restore');
        if (self::$target === 'elf') {
            $asm->movRFromBp(X64::RSI, -48);
            $asm->movRFromBp(X64::RDI, -56);
        }
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromBp(X64::R8, -24);
        $asm->movRFromBp(X64::R9, -32);
        $asm->movRFromBp(X64::R11, -40);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** rt_bump_chunks() -> tagged int: number of live bump chunks. */
    private static function emitBumpChunks(X64 $asm): void
    {
        $asm->label('rt_bump_chunks');
        $asm->leaRip(X64::R10, '__aot_bump_chunks');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
    }

    /**
     * rt_bump_trim() -> tagged int: 1 when the single cached empty bump chunk
     * was unlinked and returned to the OS, otherwise 0. Free cells of the
     * trimmed chunk are removed from all 12 size-class free lists first.
     */
    private static function emitBumpTrim(X64 $asm): void
    {
        $asm->label('rt_bump_trim');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 112);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-24, X64::R8);
        $asm->movToBp(-32, X64::R9);
        $asm->movToBp(-40, X64::R11);
        $asm->movToBp(-48, X64::RSI);
        $asm->movToBp(-56, X64::RDI);
        $asm->movImm(X64::RAX, 1);            // tagged int 0
        $asm->leaRip(X64::R10, '__aot_gc_defer');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_bump_trim_restore');
        $asm->leaRip(X64::R10, '__aot_bump_chunks');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, 1);
        $asm->jne('rt_bump_trim_restore');
        $asm->leaRip(X64::R9, '__aot_bump_list');
        $asm->movRFromMem0(X64::R8, X64::R9);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_bump_trim_restore');
        $asm->movR32FromMem32(X64::R11, X64::R8, 40);
        $asm->cmpImm(X64::R11, 0x43484E4B);
        $asm->jne('rt_bump_trim_restore');
        $asm->movR32FromMem32(X64::R11, X64::R8, 8);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_bump_trim_restore');
        $asm->movToBp(-64, X64::R8);
        // Unlink every free cell of the cached chunk from the size-class lists.
        $asm->leaRip(X64::R9, '__aot_bump_free');
        $asm->zero(X64::R11);
        $asm->label('rt_bump_trim_class');
        $asm->cmpImm(X64::R11, 12);
        $asm->jge('rt_bump_trim_scan_done');
        $asm->movRR(X64::RDX, X64::R11);
        $asm->shlImm(X64::RDX, 3);
        $asm->addRR(X64::RDX, X64::R9);       // link slot
        $asm->movRFromMem0(X64::RDI, X64::RDX);
        $asm->label('rt_bump_trim_node');
        $asm->testRR(X64::RDI, X64::RDI);
        $asm->je('rt_bump_trim_next_class');
        $asm->movRFromMem0(X64::RSI, X64::RDI);
        $asm->movRR(X64::R10, X64::RDI);
        $asm->subImm(X64::R10, 32);
        $asm->movRFromMem(X64::R10, X64::R10, 16);
        $asm->cmpRR(X64::R10, X64::R8);
        $asm->je('rt_bump_trim_unlink');
        $asm->movRR(X64::RDX, X64::RDI);
        $asm->movRR(X64::RDI, X64::RSI);
        $asm->jmp('rt_bump_trim_node');
        $asm->label('rt_bump_trim_unlink');
        $asm->movMem0FromR(X64::RDX, X64::RSI);
        $asm->movRR(X64::RDI, X64::RSI);
        $asm->jmp('rt_bump_trim_node');
        $asm->label('rt_bump_trim_next_class');
        $asm->addImm(X64::R11, 1);
        $asm->jmp('rt_bump_trim_class');
        $asm->label('rt_bump_trim_scan_done');
        // Unlink the cached chunk from the chunk list.
        $asm->leaRip(X64::R9, '__aot_bump_list');
        $asm->movRR(X64::RDX, X64::R9);
        $asm->movRFromMem0(X64::RDI, X64::R9);
        $asm->label('rt_bump_trim_find');
        $asm->testRR(X64::RDI, X64::RDI);
        $asm->je('rt_bump_trim_orphan');
        $asm->cmpRR(X64::RDI, X64::R8);
        $asm->je('rt_bump_trim_found');
        $asm->movRR(X64::RDX, X64::RDI);
        $asm->movRFromMem0(X64::RDI, X64::RDI);
        $asm->jmp('rt_bump_trim_find');
        $asm->label('rt_bump_trim_found');
        $asm->movRFromMem0(X64::RSI, X64::RDI);
        $asm->movMem0FromR(X64::RDX, X64::RSI);
        $asm->jmp('rt_bump_trim_release');
        $asm->label('rt_bump_trim_orphan');
        $asm->zero(X64::R11);
        $asm->movMem32FromR32(X64::R8, 40, X64::R11);
        $asm->leaRip(X64::R10, '__aot_bump_chunks');
        $asm->zero(X64::R11);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movImm(X64::RAX, 1);
        $asm->jmp('rt_bump_trim_restore');
        $asm->label('rt_bump_trim_release');
        $asm->zero(X64::R11);
        $asm->movMem32FromR32(X64::R8, 40, X64::R11);
        $asm->leaRip(X64::R10, '__aot_bump_chunks');
        $asm->zero(X64::R11);
        $asm->movMem0FromR(X64::R10, X64::R11);
        if (self::$target === 'elf') {
            $asm->movRFromBp(X64::RDI, -64);
            $asm->subImm(X64::RDI, 32);
            $asm->movRFromMem32(X64::RSI, X64::RDI, 16);
            $asm->movImm(X64::RAX, 11);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_bump_trim_fail');
            $asm->movImm(X64::RAX, 3);
            $asm->jmp('rt_bump_trim_restore');
            $asm->label('rt_bump_trim_fail');
            $asm->movImm(X64::RAX, 1);
            $asm->jmp('rt_bump_trim_restore');
        } else {
            $asm->subImm(X64::RSP, 32);
            $asm->callIndirectRip('GetProcessHeap');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->zero(X64::RDX);
            $asm->movRFromBp(X64::R8, -64);
            $asm->subImm(X64::RSP, 32);
            $asm->callIndirectRip('HeapFree');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_bump_trim_fail');
            $asm->movImm(X64::RAX, 3);
            $asm->jmp('rt_bump_trim_restore');
            $asm->label('rt_bump_trim_fail');
            $asm->movImm(X64::RAX, 1);
        }
        $asm->label('rt_bump_trim_restore');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromBp(X64::R8, -24);
        $asm->movRFromBp(X64::R9, -32);
        $asm->movRFromBp(X64::R11, -40);
        $asm->movRFromBp(X64::RSI, -48);
        $asm->movRFromBp(X64::RDI, -56);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_linux_trim() -> tagged int: 1 when the single cached empty 1 MiB ELF
     * shared chunk was returned to the OS, otherwise 0. Non-ELF targets get a
     * stub returning 0.
     */
    private static function emitLinuxTrim(X64 $asm): void
    {
        $asm->label('rt_linux_trim');
        if (self::$target !== 'elf') {
            $asm->movImm(X64::RAX, 1);
            $asm->ret();
            return;
        }
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 112);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-24, X64::R8);
        $asm->movToBp(-32, X64::R9);
        $asm->movToBp(-40, X64::R11);
        $asm->movToBp(-48, X64::RSI);
        $asm->movToBp(-56, X64::RDI);
        $asm->movImm(X64::RAX, 1);
        $asm->leaRip(X64::R10, '__aot_gc_defer');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_linux_trim_restore');
        $asm->leaRip(X64::R9, '__aot_linux_chunks');
        $asm->movRFromMem0(X64::R11, X64::R9);
        $asm->cmpImm(X64::R11, 1);
        $asm->jne('rt_linux_trim_restore');
        $asm->leaRip(X64::R9, '__aot_linux_list');
        $asm->movRFromMem0(X64::R8, X64::R9);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_linux_trim_restore');
        $asm->movR32FromMem32(X64::R11, X64::R8, 40);
        $asm->cmpImm(X64::R11, 0x43484E4B);
        $asm->jne('rt_linux_trim_restore');
        $asm->movR32FromMem32(X64::R11, X64::R8, 8);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_linux_trim_restore');
        $asm->movToBp(-64, X64::R8);
        // Free-list nodes are OS headers: next at +8, chunk base at +16.
        $asm->leaRip(X64::R9, '__aot_linux_free');
        $asm->zero(X64::R11);
        $asm->label('rt_linux_trim_class');
        $asm->cmpImm(X64::R11, 12);
        $asm->jge('rt_linux_trim_scan_done');
        $asm->movRR(X64::RDX, X64::R11);
        $asm->shlImm(X64::RDX, 3);
        $asm->addRR(X64::RDX, X64::R9);
        $asm->movRFromMem0(X64::RDI, X64::RDX);
        $asm->label('rt_linux_trim_node');
        $asm->testRR(X64::RDI, X64::RDI);
        $asm->je('rt_linux_trim_next_class');
        $asm->movRFromMem(X64::RSI, X64::RDI, 8);
        $asm->movRFromMem(X64::R10, X64::RDI, 16);
        $asm->cmpRR(X64::R10, X64::R8);
        $asm->je('rt_linux_trim_unlink');
        $asm->lea(X64::RDX, X64::RDI, 8);
        $asm->movRR(X64::RDI, X64::RSI);
        $asm->jmp('rt_linux_trim_node');
        $asm->label('rt_linux_trim_unlink');
        $asm->movMem0FromR(X64::RDX, X64::RSI);
        $asm->movRR(X64::RDI, X64::RSI);
        $asm->jmp('rt_linux_trim_node');
        $asm->label('rt_linux_trim_next_class');
        $asm->addImm(X64::R11, 1);
        $asm->jmp('rt_linux_trim_class');
        $asm->label('rt_linux_trim_scan_done');
        $asm->leaRip(X64::R9, '__aot_linux_list');
        $asm->movRR(X64::RDX, X64::R9);
        $asm->movRFromMem0(X64::RDI, X64::R9);
        $asm->label('rt_linux_trim_find');
        $asm->testRR(X64::RDI, X64::RDI);
        $asm->je('rt_linux_trim_orphan');
        $asm->cmpRR(X64::RDI, X64::R8);
        $asm->je('rt_linux_trim_found');
        $asm->movRR(X64::RDX, X64::RDI);
        $asm->movRFromMem0(X64::RDI, X64::RDI);
        $asm->jmp('rt_linux_trim_find');
        $asm->label('rt_linux_trim_found');
        $asm->movRFromMem0(X64::RSI, X64::RDI);
        $asm->movMem0FromR(X64::RDX, X64::RSI);
        $asm->jmp('rt_linux_trim_release');
        $asm->label('rt_linux_trim_orphan');
        $asm->zero(X64::R11);
        $asm->movMem32FromR32(X64::R8, 40, X64::R11);
        $asm->leaRip(X64::R9, '__aot_linux_chunks');
        $asm->zero(X64::R11);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->movImm(X64::RAX, 1);
        $asm->jmp('rt_linux_trim_restore');
        $asm->label('rt_linux_trim_release');
        $asm->zero(X64::R11);
        $asm->movMem32FromR32(X64::R8, 40, X64::R11);
        $asm->leaRip(X64::R9, '__aot_linux_chunks');
        $asm->zero(X64::R11);
        $asm->movMem0FromR(X64::R9, X64::R11);
        $asm->movRFromBp(X64::RDI, -64);
        $asm->movImm(X64::RSI, 1048576);
        $asm->movImm(X64::RAX, 11);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_linux_trim_fail');
        $asm->movImm(X64::RAX, 3);
        $asm->jmp('rt_linux_trim_restore');
        $asm->label('rt_linux_trim_fail');
        $asm->movImm(X64::RAX, 1);
        $asm->label('rt_linux_trim_restore');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromBp(X64::R8, -24);
        $asm->movRFromBp(X64::R9, -32);
        $asm->movRFromBp(X64::R11, -40);
        $asm->movRFromBp(X64::RSI, -48);
        $asm->movRFromBp(X64::RDI, -56);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_free(RCX=payload) -> 1 when a live rt_alloc cell was released, else 0.
     * Validates the 32-byte Runtime header (magic + kind=1) before touching
     * the platform allocator. PE returns the block with HeapFree; ELF hands the
     * block to rt_os_release, which recycles shared 1 MiB-chunk blocks through
     * their size-class free lists (releasing emptied extra chunks) and munmaps
     * dedicated mappings after validating provenance. Static literal strings
     * have no Runtime header and are rejected safely. Volatile scratch
     * registers that rt_release previously preserved (RCX/RDX/R8/R9/R11, plus
     * RDI/RSI on ELF) are saved and restored.
     */
    private static function emitFree(X64 $asm): void
    {
        $asm->label('rt_free');
        if (self::$target === 'elf') {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 96);
            $asm->movToBp(-8, X64::RCX);
            $asm->movToBp(-16, X64::RDX);
            $asm->movToBp(-24, X64::R8);
            $asm->movToBp(-32, X64::R9);
            $asm->movToBp(-40, X64::R11);
            $asm->movToBp(-48, X64::RSI);
            $asm->movToBp(-56, X64::RDI);
            $asm->zero(X64::RAX);
            $asm->testRR(X64::RCX, X64::RCX);
            $asm->je('rt_free_elf_restore');
            // Runtime header at payload-32: magic and kind 1.
            $asm->movRFromMem32(X64::R10, X64::RCX, -32);
            $asm->cmpImm(X64::R10, 0x544F4154);
            $asm->jne('rt_free_elf_restore');
            $asm->movRFromMem32(X64::R10, X64::RCX, -16);
            $asm->cmpImm(X64::R10, 1);
            $asm->jne('rt_free_elf_restore');
            // Clear the Runtime magic so a repeated free is rejected even when
            // the released block is sitting in a size-class free list.
            $asm->zero(X64::R10);
            $asm->movMem32FromR(X64::RCX, -32, X64::R10);
            // Release the OS block (the OS header sits at payload-64).
            $asm->subImm(X64::RCX, 32);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_os_release');
            $asm->addImm(X64::RSP, 32);
            $asm->label('rt_free_elf_restore');
            $asm->movRFromBp(X64::RCX, -8);
            $asm->movRFromBp(X64::RDX, -16);
            $asm->movRFromBp(X64::R8, -24);
            $asm->movRFromBp(X64::R9, -32);
            $asm->movRFromBp(X64::R11, -40);
            $asm->movRFromBp(X64::RSI, -48);
            $asm->movRFromBp(X64::RDI, -56);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            return;
        }
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movToBp(-24, X64::R8);
        $asm->movToBp(-32, X64::R9);
        $asm->movToBp(-40, X64::R11);
        $asm->zero(X64::RAX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_free_pe_restore');
        $asm->movRFromMem32(X64::R10, X64::RCX, -32);
        $asm->cmpImm(X64::R10, 0x544F4154);
        $asm->jne('rt_free_pe_restore');
        $asm->movRFromMem32(X64::R10, X64::RCX, -16);
        $asm->cmpImm(X64::R10, 1);
        $asm->jne('rt_free_pe_restore');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->subImm(X64::R10, 32);
        $asm->movToBp(-48, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->callIndirectRip('GetProcessHeap');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->zero(X64::RDX);
        $asm->movRFromBp(X64::R8, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->callIndirectRip('HeapFree');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_free_pe_restore');
        $asm->movImm(X64::RAX, 1);
        $asm->label('rt_free_pe_restore');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromBp(X64::R8, -24);
        $asm->movRFromBp(X64::R9, -32);
        $asm->movRFromBp(X64::R11, -40);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // rt_mem_total() -> tagged int: cumulative bytes allocated via rt_alloc.
    private static function emitMemTotal(X64 $asm): void
    {
        $asm->label('rt_mem_total');
        $asm->leaRip(X64::R10, '__aot_mem_total');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->addRR(X64::RAX, X64::RAX);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_cow_bytes');
        $asm->leaRip(X64::R10, '__aot_cow_bytes');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->addRR(X64::RAX, X64::RAX);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_cow_count');
        $asm->leaRip(X64::R10, '__aot_cow_count');
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->addRR(X64::RAX, X64::RAX);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_print(tagged value in RCX)
    // ---------------------------------------------------------------------
    private static function emitPrint(X64 $asm, DataSection $data): void
    {
        $data->addCString('%lld', 'fmt_int');
        $data->addCString('%s', 'fmt_str');
        $data->addCString('%.*s', 'fmt_bytes');
        $data->addCString('NULL', 's_null');
        $data->addCString('1', 's_true');
        $data->addCString('', 's_false');
        $data->addCString('Array', 's_array');
        $data->addCString('Object', 's_object');
        $data->addCString('Closure', 's_closure');

        if (true) { // unified print path (both PE and ELF go through rt_os_put)
            // Linux rt_print: write() based. Strings print their bytes,
            // integers print a decimal, null/bool/literals print their word.
            $asm->label('rt_print');
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->push(X64::RBX);
            $asm->push(X64::RSI);
            $asm->push(X64::RDI);
            $asm->subImm(X64::RSP, 64);
            $asm->movToBp(-8, X64::RCX);            // tagged value
            $asm->testRR(X64::RCX, X64::RCX);
            $asm->jne('lrt_notnull');
            $asm->leaRip(X64::RCX, 's_null');
            $asm->movImm(X64::RDX, 4);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_notnull');
            $asm->movRR(X64::R10, X64::RCX);
            $asm->andImm(X64::R10, 1);
            $asm->jne('lrt_int');
            $asm->cmpImm(X64::RCX, Value::NULL_);
            $asm->je('lrt_null');
            $asm->cmpImm(X64::RCX, Value::TRUE_);
            $asm->je('lrt_true');
            $asm->cmpImm(X64::RCX, Value::FALSE_);
            $asm->je('lrt_false');
            $asm->movRFromMem0(X64::R10, X64::RCX);
            $asm->cmpImm(X64::R10, Value::TYPE_STRING);
            $asm->je('lrt_str');
            $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
            $asm->je('lrt_arr');
            $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
            $asm->je('lrt_obj');
            $asm->cmpImm(X64::R10, Value::TYPE_CLOSURE);
            $asm->je('lrt_clo');
            $asm->cmpImm(X64::R10, Value::TYPE_FLOAT);
            $asm->je('lrt_flt');
            $asm->jmp('lrt_done');
            $asm->label('lrt_flt');
            $asm->movRFromMem32(X64::R10, X64::RCX, Value::FLOAT_BITS_OFFSET);
            $asm->movqXmmFromR(X64::XMM0, X64::R10);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_float_format'); $asm->addImm(X64::RSP, 40);
            $asm->movToBp(-16, X64::RAX);             // formatted string
            $asm->movRR(X64::RCX, X64::RAX);
            $asm->movRFromMem32(X64::RDX, X64::RCX, 8);
            $asm->lea(X64::RCX, X64::RCX, 16);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);

            // Finite non-zero formatting allocates a temporary string.
            // Signed zero, INF and NAN are static data-section strings.
            $asm->movRFromBp(X64::R10, -8);
            $asm->movRFromMem32(X64::R10, X64::R10, Value::FLOAT_BITS_OFFSET);
            $asm->movRR(X64::R11, X64::R10);
            $asm->shlImm(X64::R11, 1);
            $asm->testRR(X64::R11, X64::R11);
            $asm->je('lrt_flt_done');
            $asm->shrImm(X64::R10, 52);
            $asm->andImm(X64::R10, 0x7FF);
            $asm->cmpImm(X64::R10, 0x7FF);
            $asm->je('lrt_flt_done');
            $asm->movRFromBp(X64::RCX, -16);
            $asm->subImm(X64::RSP, 40);
            $asm->call('rt_free');
            $asm->addImm(X64::RSP, 40);
            $asm->label('lrt_flt_done');
            $asm->jmp('lrt_done');
            $asm->label('lrt_null');
            $asm->leaRip(X64::RCX, 's_null'); $asm->movImm(X64::RDX, 4);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_true');
            $asm->leaRip(X64::RCX, 's_true'); $asm->movImm(X64::RDX, 1);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_false');
            $asm->leaRip(X64::RCX, 's_false'); $asm->movImm(X64::RDX, 0);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_arr');
            $asm->leaRip(X64::RCX, 's_array'); $asm->movImm(X64::RDX, 5);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_obj');
            $asm->leaRip(X64::RCX, 's_object'); $asm->movImm(X64::RDX, 6);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_clo');
            $asm->leaRip(X64::RCX, 's_closure'); $asm->movImm(X64::RDX, 7);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_str');
            $asm->movRFromMem32(X64::RDX, X64::RCX, 8);   // len
            $asm->lea(X64::RCX, X64::RCX, 16);            // bytes
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_done');
            $asm->label('lrt_int');
            $asm->movRFromBp(X64::RAX, -8);
            $asm->sarImm(X64::RAX, 1);                     // signed int
            $asm->movRR(X64::RBX, X64::RAX);
            $asm->zero(X64::R10);                          // negative flag
            $asm->testRR(X64::RBX, X64::RBX);
            $asm->jge('lrt_abs');
            $asm->neg(X64::RBX);
            $asm->movImm(X64::R10, 1);
            $asm->label('lrt_abs');
            $asm->zero(X64::RSI);                          // digit count
            $asm->movRR(X64::RAX, X64::RBX);
            $asm->movImm(X64::R8, 10);
            $asm->label('lrt_div');
            $asm->cqo();
            $asm->idiv(X64::R8);                           // RAX=q, RDX=r
            $asm->movToBp(-16, X64::RAX);                  // save q
            $asm->movRR(X64::RAX, X64::RDX);
            $asm->addImm(X64::RAX, 48);                    // '0'+r
            $asm->movRR(X64::R11, X64::RBP);
            $asm->addRR(X64::R11, X64::RSI);
            $asm->subImm(X64::R11, 40);
            $asm->movByteFromAl(X64::R11, 0);
            $asm->addImm(X64::RSI, 1);
            $asm->movRFromBp(X64::RAX, -16);               // restore q
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('lrt_div');
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('lrt_wr');
            $asm->movImm(X64::RAX, 45);                    // '-'
            $asm->movRR(X64::R11, X64::RBP);
            $asm->addRR(X64::R11, X64::RSI);
            $asm->subImm(X64::R11, 40);
            $asm->movByteFromAl(X64::R11, 0);
            $asm->addImm(X64::RSI, 1);
            $asm->label('lrt_wr');
            $asm->testRR(X64::RSI, X64::RSI);
            $asm->je('lrt_done');
            $asm->subImm(X64::RSI, 1);
            $asm->movRR(X64::R11, X64::RBP);
            $asm->addRR(X64::R11, X64::RSI);
            $asm->subImm(X64::R11, 40);
            $asm->movRR(X64::RCX, X64::R11);
            $asm->movImm(X64::RDX, 1);
            $asm->subImm(X64::RSP, 40); $asm->call('rt_os_put'); $asm->addImm(X64::RSP, 40);
            $asm->jmp('lrt_wr');
            $asm->label('lrt_done');
            // Reclaim the 64-byte local area, then pop the saved regs in the
            // reverse of their push order (rbp, rbx, rsi, rdi). A naive
            // `mov rsp,rbp; pop rbp` would skip rbx/rsi/rdi; popping rdi/rsi/
            // rbx/rbp after mov rsp,rbp reads the wrong slots and corrupts the
            // return address (the original epilogue segfaulted on return).
            $asm->addImm(X64::RSP, 64);
            $asm->pop(X64::RDI);
            $asm->pop(X64::RSI);
            $asm->pop(X64::RBX);
            $asm->pop(X64::RBP);
            $asm->ret();
            return;
        }

        $asm->label('rt_print');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->jne('rt_print_check_imm');
        $asm->leaRip(X64::RCX, 's_null');
        $asm->jmp('rt_print_fmt');

        $asm->label('rt_print_check_imm');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_print_int');

        $asm->cmpImm(X64::RCX, Value::NULL_);
        $asm->je('rt_print_null');
        $asm->cmpImm(X64::RCX, Value::TRUE_);
        $asm->je('rt_print_true');
        $asm->cmpImm(X64::RCX, Value::FALSE_);
        $asm->je('rt_print_false');

        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_print_string');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_print_array');
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je('rt_print_object');
        $asm->cmpImm(X64::R10, Value::TYPE_CLOSURE);
        $asm->je('rt_print_closure');
        $asm->cmpImm(X64::R10, Value::TYPE_FLOAT);
        $asm->je('rt_print_float');
        $asm->ret();

        $asm->label('rt_print_float');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::FLOAT_BITS_OFFSET);
        $asm->movqXmmFromR(X64::XMM0, X64::R10);
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_float_format');
        $asm->addImm(X64::RSP, 40);
        $asm->lea(X64::RDX, X64::RAX, 16);
        $asm->leaRip(X64::RCX, 'fmt_str');
        $asm->jmp('rt_print_call');

        $asm->label('rt_print_null');
        $asm->leaRip(X64::RCX, 's_null');
        $asm->jmp('rt_print_fmt');
        $asm->label('rt_print_true');
        $asm->leaRip(X64::RCX, 's_true');
        $asm->jmp('rt_print_fmt');
        $asm->label('rt_print_false');
        $asm->leaRip(X64::RCX, 's_false');
        $asm->jmp('rt_print_fmt');
        $asm->label('rt_print_array');
        $asm->leaRip(X64::RCX, 's_array');
        $asm->jmp('rt_print_fmt');
        $asm->label('rt_print_object');
        $asm->leaRip(X64::RCX, 's_object');
        $asm->jmp('rt_print_fmt');
        $asm->label('rt_print_closure');
        $asm->leaRip(X64::RCX, 's_closure');
        $asm->jmp('rt_print_fmt');

        $asm->label('rt_print_int');
        $asm->sarImm(X64::RCX, 1);
        $asm->movRR(X64::RDX, X64::RCX);
        $asm->leaRip(X64::RCX, 'fmt_int');
        $asm->jmp('rt_print_call');

        $asm->label('rt_print_string');
        $asm->lea(X64::RDX, X64::RCX, 16);
        $asm->leaRip(X64::RCX, 'fmt_str');
        $asm->jmp('rt_print_call');

        $asm->label('rt_print_fmt');
        $asm->movRR(X64::RDX, X64::RCX);   // fmt into RDX
        $asm->movRR(X64::RCX, X64::RDX);   // fmt into RCX
        $asm->jmp('rt_print_call');

        $asm->label('rt_print_call');
        $asm->subImm(X64::RSP, 40);
        $asm->callIndirectRip('printf');
        // fflush(NULL) flushes all output streams before ExitProcess.
        $asm->zero(X64::RCX);
        $asm->callIndirectRip('fflush');
        $asm->addImm(X64::RSP, 40);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_new_string(char* src in RCX, len in RDX) -> tagged string
    // Layout: [0]=type(1) [8]=len [16..16+len)=bytes [16+len]=NUL
    //         [17+len]=refs (u64, starts at 0 = unowned)
    // refs mirrors the array header's refs field: rt_share() bumps it for
    // every additional owner, rt_append2() only mutates in place when
    // refs == 1 (copy-on-write otherwise, matching PHP string semantics).
    // ---------------------------------------------------------------------
    private static function emitNewString(X64 $asm): void
    {
        $asm->label('rt_new_string');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);              // 32 shadow + slots, 16-aligned
        $asm->movToBp(-8, X64::RCX);             // src
        $asm->movToBp(-16, X64::RDX);            // len

        $asm->movRR(X64::RCX, X64::RDX);
        $asm->addImm(X64::RCX, 25);              // 16 header + 1 NUL + 8 refs
        $asm->jb('rt_new_string_alloc_fail');
        $asm->subImm(X64::RSP, 32);              // shadow, keep aligned
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_new_string_alloc_fail');
        $asm->movToBp(-24, X64::RAX);            // obj

        $asm->movImm(X64::R10, Value::TYPE_STRING);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movRFromBp(X64::R10, -16);
        $asm->lea(X64::R11, X64::RAX, 8);
        $asm->movMem0FromR(X64::R11, X64::R10);

        $asm->movRFromBp(X64::RAX, -24);
        $asm->lea(X64::RCX, X64::RAX, 16);       // dst
        $asm->movRFromBp(X64::RDX, -8);          // src
        $asm->movRFromBp(X64::R8, -16);          // n
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_memcpy');
        $asm->addImm(X64::RSP, 32);

        // Write the NUL terminator at obj+16+len (HeapAlloc is uninitialized).
        $asm->movRFromBp(X64::RAX, -24);        // obj
        $asm->movRFromBp(X64::R10, -16);        // len
        $asm->lea(X64::R11, X64::RAX, 16);
        $asm->addRR(X64::R11, X64::R10);        // &bytes[len]
        $asm->movByteImm(X64::R11, 0, 0);       // *p = '\0'
        // refs = 0 at obj+17+len.
        $asm->lea(X64::R11, X64::RAX, 17);
        $asm->addRR(X64::R11, X64::R10);
        $asm->zero(X64::R10);
        $asm->movMem0FromR(X64::R11, X64::R10);

        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // Allocation failure is represented by NULL_ so callers can bail out
        // without dereferencing an invalid heap pointer.
        $asm->label('rt_new_string_alloc_fail');
        $asm->zero(X64::RAX);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_concat(str a in RCX, str b in RDX) -> tagged string
    // ---------------------------------------------------------------------
    private static function emitConcat(X64 $asm): void
    {
        $asm->label('rt_concat');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-56, X64::RCX);            // original a
        $asm->movToBp(-64, X64::RDX);            // original b
        // Remember whether each operand was already string-like so fresh
        // coercion temporaries can be returned to the allocator below.
        $asm->movRFromBp(X64::RCX, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_is_string_like');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-72, X64::RAX);
        $asm->movRFromBp(X64::RCX, -64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_is_string_like');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-80, X64::RAX);

        // Normalize both operands to tagged strings (PHP coercion).
        $asm->movRFromBp(X64::RCX, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);             // a as tagged string
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_concat_fail_first');
        $asm->movRFromBp(X64::RCX, -64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);            // b as tagged string
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_concat_fail_second');

        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R10, X64::R10, 8);
        $asm->movRFromBp(X64::R11, -16);
        $asm->movRFromMem32(X64::R11, X64::R11, 8);
        $asm->movToBp(-24, X64::R10);            // lenA
        $asm->movToBp(-32, X64::R11);            // lenB

        $asm->movRR(X64::RCX, X64::R10);
        $asm->addRR(X64::RCX, X64::R11);
        $asm->jb('rt_concat_fail_alloc');        // combined length overflow
        $asm->addImm(X64::RCX, 25);              // +16 header +1 NUL +8 refs
        $asm->jb('rt_concat_fail_alloc');        // object-size overflow
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_concat_fail_alloc');
        $asm->movToBp(-40, X64::RAX);            // obj

        $asm->movImm(X64::R10, Value::TYPE_STRING);
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movMem0FromR(X64::RAX, X64::R10);          // [obj] = type
        // Reload BOTH lengths from stack: rt_alloc clobbers R10/R11.
        $asm->movRFromBp(X64::R10, -24);                 // lenA
        $asm->movRFromBp(X64::R11, -32);                 // lenB
        $asm->addRR(X64::R10, X64::R11);                 // total length
        $asm->lea(X64::R11, X64::RAX, 8);
        $asm->movMem0FromR(X64::R11, X64::R10);          // [obj+8] = total len

        // copy a: dst = newObj+16, src = a+16, n = lenA
        $asm->movRFromBp(X64::RAX, -40);         // new obj
        $asm->lea(X64::RCX, X64::RAX, 16);       // dst
        $asm->movRFromBp(X64::RDX, -8);          // a
        $asm->lea(X64::RDX, X64::RDX, 16);       // src
        $asm->movRFromBp(X64::R8, -24);          // n = lenA
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_memcpy');
        $asm->addImm(X64::RSP, 32);

        // copy b
        $asm->movRFromBp(X64::RAX, -40);
        $asm->lea(X64::RCX, X64::RAX, 16);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addRR(X64::RCX, X64::R10);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->lea(X64::RDX, X64::RDX, 16);
        $asm->movRFromBp(X64::R8, -32);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_memcpy');
        $asm->addImm(X64::RSP, 32);

        // NUL terminator at newObj+16+lenA+lenB, refs=0 at +17+lenA+lenB.
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->addRR(X64::R10, X64::R11);         // total len
        $asm->lea(X64::R11, X64::RAX, 16);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movByteImm(X64::R11, 0, 0);
        $asm->lea(X64::R11, X64::RAX, 17);
        $asm->addRR(X64::R11, X64::R10);
        $asm->zero(X64::R10);
        $asm->movMem0FromR(X64::R11, X64::R10);

        // Return freshly coerced operand strings (refs == 0, owned only by
        // this conversion) to the allocator; string-like inputs are borrowed.
        $asm->movRFromBp(X64::R10, -72);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_concat_no_rel_a');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_concat_no_rel_a');
        $asm->movRFromBp(X64::R10, -80);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_concat_no_rel_b');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_concat_no_rel_b');
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // A failed coercion or allocation must not dereference a null block.
        // Release any owned temporary conversions before returning NULL_.
        $asm->label('rt_concat_fail_first');
        $asm->jmp('rt_concat_fail_return');
        $asm->label('rt_concat_fail_second');
        $asm->movRFromBp(X64::R10, -72);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_concat_fail_return');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_concat_fail_return');
        $asm->label('rt_concat_fail_alloc');
        $asm->movRFromBp(X64::R10, -80);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_concat_fail_alloc_a');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_concat_fail_alloc_a');
        $asm->movRFromBp(X64::R10, -72);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_concat_fail_return');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_concat_fail_return');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_append2(old tagged in RCX, rhs tagged in RDX) -> tagged string in RAX.
     *
     * In-place string append used for `$x .= $y`. Allocating a fresh string on
     * every `.=` makes a long loop O(n^2) and exhausts the process heap, so
     * the common unshared case grows the left operand with HeapReAlloc.
     *
     * Copy-on-write: string headers carry an owner count at [obj+17+len]
     * (after the NUL terminator), bumped by rt_share() on every store into a
     * variable/array/property slot. We only mutate in place when refs == 1;
     * when the string is shared with another value (or is the rhs itself) a
     * fresh copy is built via rt_concat and the result is returned with
     * refs == 1, ready for an ownership-transfer store back to the lvalue
     * (compileAssignOp stores `.=` results without another rt_share bump).
     */
    private static function emitAppend(X64 $asm): void
    {
        $asm->label('rt_append2');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);             // 16-aligned framed helper
        $asm->movToBp(-56, X64::RCX);            // old tagged (pre-coercion)
        $asm->movToBp(-64, X64::RDX);            // rhs tagged (pre-coercion)
        $asm->movRFromBp(X64::RCX, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_is_string_like');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-80, X64::RAX);
        $asm->movRFromBp(X64::RCX, -64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_is_string_like');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-88, X64::RAX);
        // Only an original heap string owns a mutable append refcount.
        // Static float spellings are borrowed strings, but their saturated
        // static refcount must never be decremented by the copy path.
        $asm->movRFromBp(X64::RCX, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_is_heap_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-96, X64::RAX);

        // Coerce both operands to tagged strings (no-op if already strings).
        $asm->movRFromBp(X64::RCX, -56);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);             // old string obj
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_append2_fail_first');
        $asm->movRFromBp(X64::RCX, -64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);            // rhs string obj
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_append2_fail_second');

        // lenA = [old+8], lenB = [rhs+8].
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R10, X64::R10, 8);   // R10 = lenA
        $asm->movToBp(-24, X64::R10);
        $asm->movRFromBp(X64::R11, -16);
        $asm->movRFromMem32(X64::R11, X64::R11, 8);   // R11 = lenB
        $asm->movToBp(-32, X64::R11);

        // oldRefs = *(old + lenA + 17).
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R11, -24);
        $asm->addRR(X64::R10, X64::R11);
        $asm->addImm(X64::R10, 17);
        $asm->movRFromMem0(X64::RAX, X64::R10);
        $asm->movRFromBp(X64::R10, -96);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_append2_old_refcount_ready');
        $asm->zero(X64::RAX);                   // coerced/static values have no owned refcount
        $asm->label('rt_append2_old_refcount_ready');
        $asm->movToBp(-72, X64::RAX);            // oldRefs
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_append2_copy');

        // Self-append: realloc may move the buffer, so copy instead.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->je('rt_append2_copy');

        // total allocation size = lenA + lenB + 25.
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->addRR(X64::R10, X64::R11);
        $asm->addImm(X64::R10, 25);
        $asm->movToBp(-40, X64::R10);

        // newObj = rt_realloc(old, oldsize=lenA+25, newsize=total).
        $asm->movRFromBp(X64::RCX, -8);          // old
        $asm->movRFromBp(X64::RDX, -24);         // lenA
        $asm->addImm(X64::RDX, 25);              // header+NUL+refs
        $asm->movRFromBp(X64::R8, -40);          // total
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_realloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_append2_ok');

        // HeapReAlloc failed: build a fresh copy instead (old stays intact).
        $asm->jmp('rt_append2_copy');

        $asm->label('rt_append2_ok');
        $asm->movToBp(-48, X64::RAX);            // newObj
        // memcpy(newObj+16+lenA, rhs+16, lenB): HeapReAlloc preserved old bytes.
        $asm->movRFromBp(X64::RCX, -48);
        $asm->lea(X64::RCX, X64::RCX, 16);
        $asm->movRFromBp(X64::R10, -24);         // lenA
        $asm->addRR(X64::RCX, X64::R10);
        $asm->movRFromBp(X64::RDX, -16);         // rhs
        $asm->lea(X64::RDX, X64::RDX, 16);
        $asm->movRFromBp(X64::R8, -32);          // lenB
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_memcpy');
        $asm->addImm(X64::RSP, 32);
        // newLen = lenA + lenB; [newObj+8] = newLen; NUL; refs stays 1.
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);
        $asm->lea(X64::R11, X64::RAX, 16);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movByteImm(X64::R11, 0, 0);
        $asm->lea(X64::R11, X64::RAX, 17);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->jmp('rt_append2_done');

        // Copy path: fresh string via rt_concat, release the target's old
        // ownership, and mark the result as owned solely by the destination.
        $asm->label('rt_append2_copy');
        $asm->movRFromBp(X64::RCX, -56);
        $asm->movRFromBp(X64::RDX, -64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_concat');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-48, X64::RAX);            // new string (refs == 0)
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je('rt_append2_fail_concat');
        $asm->movRFromBp(X64::R10, -72);         // oldRefs
        $asm->cmpImm(X64::R10, 0);
        $asm->jle('rt_append2_copy_setrefs');
        $asm->movRFromBp(X64::R11, -8);          // old obj
        $asm->movRFromBp(X64::R9, -24);          // lenA
        $asm->addRR(X64::R11, X64::R9);
        $asm->addImm(X64::R11, 17);
        $asm->subImm(X64::R10, 1);
        $asm->movMem0FromR(X64::R11, X64::R10);  // old refs--
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_append2_copy_setrefs');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_append2_copy_setrefs');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::R10, X64::RAX, 8);   // newLen
        $asm->lea(X64::R11, X64::RAX, 17);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movMem0FromR(X64::R11, X64::R10);  // result refs = 1
        $asm->movRFromBp(X64::RAX, -48);
        $asm->label('rt_append2_done');
        $asm->movToBp(-48, X64::RAX);
        // Release freshly coerced operand strings (unowned refs == 0 cells).
        $asm->movRFromBp(X64::R10, -80);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_append2_no_rel_a');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_append2_no_rel_a');
        $asm->movRFromBp(X64::R10, -88);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_append2_no_rel_b');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_append2_no_rel_b');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // On coercion/concatenation failure, keep the original left operand
        // intact and release only temporary strings created by this helper.
        $asm->label('rt_append2_fail_first');
        $asm->movRFromBp(X64::RAX, -56);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_append2_fail_second');
        $asm->movRFromBp(X64::R10, -80);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_append2_fail_return');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_append2_fail_return');
        $asm->label('rt_append2_fail_concat');
        $asm->movRFromBp(X64::R10, -80);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_append2_fail_concat_b');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_append2_fail_concat_b');
        $asm->movRFromBp(X64::R10, -88);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_append2_fail_return');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_append2_fail_return');
        $asm->movRFromBp(X64::RAX, -56);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_patch_i32(tagged string in RCX, offset in RDX, value in R8)
     *     -> same tagged string in RAX.
     *
     * Writes four bytes into an existing string heap object. Used by
     * X64::link() to patch relocations; allocating a new string for every
     * fixup is O(n^2) in native stage1 and exhausted the process heap.
     */
    /**
     * rt_plus(RCX=left tagged, RDX=right tagged) -> tagged result.
     * If both operands are arrays this implements PHP's array union (`+`):
     * keys from the left array are kept, keys only present on the right are
     * appended. Otherwise falls back to the integer addition the compiler
     * previously emitted inline.
     */
    private static function emitPlus(X64 $asm): void
    {
        $asm->label('rt_plus');
        // Type check: both must be tagged pointers to array objects.
        $asm->movImm(X64::RAX, 16);
        $asm->cmpRR(X64::RCX, X64::RAX);
        $asm->jb('rt_plus_numeric');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_plus_numeric');
        $asm->cmpRR(X64::RDX, X64::RAX);
        $asm->jb('rt_plus_numeric');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_plus_numeric');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_plus_numeric');
        $asm->movRFromMem0(X64::R10, X64::RDX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_plus_numeric');

        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        $asm->movToBp(-8, X64::RCX);              // left
        $asm->movToBp(-16, X64::RDX);             // right

        // Allocate a fresh result array with capacity hint = lcount + rcount.
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->movRFromMem32(X64::R10, X64::RDX, 8);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_new');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);             // result

        // Phase 1: copy every entry of left, preserving keys.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movToBp(-48, X64::RAX);             // src
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->movToBp(-40, X64::RAX);             // count
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);             // i
        $asm->label('rt_plus_left_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -40);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_plus_left_done');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromMem0(X64::RDX, X64::RAX);   // key
        $asm->movRFromMem32(X64::R8, X64::RAX, 8); // value
        $asm->movRFromBp(X64::RCX, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_set');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_plus_left_loop');
        $asm->label('rt_plus_left_done');

        // Phase 2: add right entries whose keys are missing from the result.
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movToBp(-48, X64::RAX);             // src
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->movToBp(-40, X64::RAX);             // count
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);             // i
        $asm->label('rt_plus_right_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -40);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_plus_done');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromMem0(X64::RDX, X64::RAX);
        $asm->movToBp(-64, X64::RDX);             // key
        $asm->movRFromMem32(X64::R8, X64::RAX, 8);
        $asm->movToBp(-72, X64::R8);              // value
        $asm->movRFromBp(X64::RCX, -24);
        $asm->movRFromBp(X64::RDX, -64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_has');
        $asm->addImm(X64::RSP, 32);
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->je('rt_plus_right_next');
        $asm->movRFromBp(X64::RCX, -24);
        $asm->movRFromBp(X64::RDX, -64);
        $asm->movRFromBp(X64::R8, -72);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_set');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);
        $asm->label('rt_plus_right_next');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_plus_right_loop');

        $asm->label('rt_plus_done');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_plus_numeric');
        $asm->jmp('rt_add_num');
    }

    private static function emitPatchI32(X64 $asm): void
    {
        $asm->label('rt_patch_i32');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);              // shadow space + 8-byte value
        $asm->movToBp(-8, X64::RCX);             // tagged string
        $asm->sarImm(X64::RDX, 1);
        $asm->sarImm(X64::R8, 1);                // raw int value

        // Bounds check: 0 <= offset && offset + 4 <= strlen(bytes).
        $asm->cmpImm(X64::RDX, 0);
        $asm->jl('rt_patch_i32_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::R9, X64::RAX, 8);   // length
        $asm->movRR(X64::R10, X64::RDX);
        $asm->addImm(X64::R10, 4);
        $asm->cmpRR(X64::R10, X64::R9);
        $asm->jg('rt_patch_i32_done');

        // Store the little-endian value in the local slot, then memcpy it
        // into bytes+16+offset (string payload starts at object+16).
        $asm->movMemFromR(X64::RBP, -16, X64::R8);
        $asm->movRFromBp(X64::RAX, -8);
        $asm->lea(X64::R10, X64::RAX, 16);
        $asm->addRR(X64::R10, X64::RDX);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->lea(X64::RDX, X64::RBP, -16);
        $asm->movImm(X64::R8, 4);
        $asm->call('rt_os_memcpy');

        $asm->label('rt_patch_i32_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitStringLen(X64 $asm): void
    {
        $asm->label('rt_strlen');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);

        // strlen() is weakly coercive in PHP: null/false become an empty
        // string, true becomes "1", and integers become decimal strings.
        // Do not dereference tagged immediates as though they were heap
        // strings; self-hosted compiler code legitimately calls strlen on
        // nullable values (for example an unset/optional string).
        $asm->cmpImm(X64::RCX, Value::NULL_);
        $asm->je('rt_strlen_zero');
        $asm->cmpImm(X64::RCX, Value::FALSE_);
        $asm->je('rt_strlen_zero');
        $asm->cmpImm(X64::RCX, Value::TRUE_);
        $asm->je('rt_strlen_one');

        // Unwrap a reference box before checking the underlying value.
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_strlen_scalar');
        $asm->cmpImm(X64::RCX, 16);
        $asm->jb('rt_strlen_zero');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_strlen_type');
        $asm->movRFromMem32(X64::RCX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->movToBp(-8, X64::RCX);

        $asm->label('rt_strlen_type');
        // A reference may unwrap to a special immediate (null/true/false),
        // which must be coerced before the heap-pointer/type-tag path.
        $asm->cmpImm(X64::RCX, Value::NULL_);
        $asm->je('rt_strlen_zero');
        $asm->cmpImm(X64::RCX, Value::FALSE_);
        $asm->je('rt_strlen_zero');
        $asm->cmpImm(X64::RCX, Value::TRUE_);
        $asm->je('rt_strlen_one');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_strlen_scalar');
        $asm->cmpImm(X64::RCX, 16);
        $asm->jb('rt_strlen_zero');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_strlen_string');
        $asm->cmpImm(X64::R10, Value::TYPE_FLOAT);
        $asm->je('rt_strlen_scalar');
        $asm->jmp('rt_strlen_zero');

        $asm->label('rt_strlen_string');
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->jmp('rt_strlen_tag');

        $asm->label('rt_strlen_scalar');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->movToBp(-24, X64::RAX);
        // rt_to_string creates an unowned temporary for scalar coercion;
        // rt_release intentionally ignores zero-ref strings, so free it here.
        // rt_float_format returns static strings for +/-0, INF and NAN, so
        // only free finite non-zero float conversions.
        // Tagged integers are immediates, not heap pointers. Check the
        // tag bit before reading a heap type; otherwise strlen(123) would
        // dereference the integer payload as an address.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, 1);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_strlen_heap_source');
        // rt_to_string routes integer zero through rt_new_string too:
        // s_zero is only the source bytes, not a borrowed string object.
        // Every integer coercion therefore owns a heap temporary to free.
        $asm->jmp('rt_strlen_free_temp');
        $asm->label('rt_strlen_heap_source');
        $asm->movRFromMem0(X64::R11, X64::R10);
        $asm->cmpImm(X64::R11, Value::TYPE_FLOAT);
        $asm->jne('rt_strlen_free_temp');
        $asm->movRFromMem32(X64::R10, X64::R10, Value::FLOAT_BITS_OFFSET);
        $asm->movRR(X64::R11, X64::R10);
        $asm->shlImm(X64::R11, 1);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_strlen_temp_not_owned');
        $asm->shrImm(X64::R10, 52);
        $asm->andImm(X64::R10, 0x7FF);
        $asm->cmpImm(X64::R10, 0x7FF);
        $asm->je('rt_strlen_temp_not_owned');
        $asm->label('rt_strlen_free_temp');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_strlen_temp_not_owned');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->jmp('rt_strlen_tag');

        $asm->label('rt_strlen_zero');
        $asm->zero(X64::RAX);
        $asm->jmp('rt_strlen_tag');
        $asm->label('rt_strlen_one');
        $asm->movImm(X64::RAX, 1);

        $asm->label('rt_strlen_tag');
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // Ordered mixed-key arrays (PHP-style maps).
    //
    // Array object (stable header, 32 bytes):
    //   [0] type=2
    //   [8] count (entries used)
    //   [16] capacity
    //   [24] entries pointer -> heap block of capacity * 16 bytes
    // Each entry: [key tagged][value tagged].  Integer keys are tagged
    // integers; string keys are tagged string objects compared by content.
    // Insertion order is preserved; entries[0..count-1] drive foreach.
    // ---------------------------------------------------------------------
    private static function emitArrayNew(X64 $asm): void
    {
        $asm->label('rt_array_new');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);

        // Decode capacity hint (tagged count). Literal arrays with 1-2 items
        // get an exact 1/2-slot inline block (80/96 bytes instead of 128);
        // empty arrays keep 4 slots because `$a = []; $a[] = ...` patterns
        // would otherwise pay two extra migrations. Larger counts round up
        // to the next power of two as before.
        $asm->sarImm(X64::RCX, 1);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, 0);
        $asm->jl('rt_oom');
        $asm->movImm(X64::RAX, 0xFFFFFFFF);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->ja('rt_oom');                         // capacity field is u32
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_array_new_capdone');
        $asm->movImm(X64::R10, 1);
        $asm->label('rt_array_new_capdone');
        $asm->movToBp(-16, X64::R10);            // capacity

        // Allocate header: type, count, capacity, entries, cursor, refs.
        // The cursor backs PHP's internal array pointer (current/next/prev/
        // reset/key); without a real cursor, php-parser's comment visitor
        // loops forever on files with two or more comments.
        // refs[40] implements copy-on-write value semantics for arrays:
        // rt_share() bumps it whenever another storage location receives the
        // array, and rt_array_cow() clones the array before an in-place edit
        // when refs > 1 (arrays are value types in PHP).
        // [48] nextKey: next auto-assigned integer key (tagged; 0 = unset).
        // Kept up to date by rt_array_set/rt_array_append_arr/rt_array_pop so
        // `$a[] = $v` is O(1) instead of scanning every key for the max.
        // One combined allocation: header (64 bytes) followed inline by the
        // entries buffer (capacity * 16 bytes). Most arrays (token arrays,
        // AST node child lists, argument arrays) stay at the initial capacity
        // of 4, so folding both blocks into a single block removes one heap
        // allocation and one allocator header per array; growth later moves
        // the entries to a separate buffer (rt_array_set_append /
        // rt_array_append_arr).
        $asm->movRFromBp(X64::RCX, -16);
        $asm->shlImm(X64::RCX, 4);
        $asm->addImm(X64::RCX, 64);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc_bump');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-24, X64::RAX);            // header
        $asm->addImm(X64::RAX, 64);
        $asm->movToBp(-32, X64::RAX);            // inline entries

        $asm->movRFromBp(X64::R10, -24);
        $asm->movImm(X64::R11, Value::TYPE_ARRAY);
        $asm->movMem0FromR(X64::R10, X64::R11);          // type
        $asm->movImm(X64::R11, 0);
        $asm->movMem32FromR(X64::R10, 8, X64::R11);      // count = 0
        $asm->movRFromBp(X64::R11, -16);
        $asm->movMem32FromR(X64::R10, 16, X64::R11);     // capacity
        $asm->movRFromBp(X64::R11, -32);
        $asm->movMem32FromR(X64::R10, 24, X64::R11);     // entries ptr
        $asm->movImm(X64::R11, 0);
        $asm->movMem32FromR(X64::R10, 32, X64::R11);     // cursor = 0
        $asm->movMem32FromR(X64::R10, 40, X64::R11);     // refs = 0 (unowned)
        $asm->movMem32FromR(X64::R10, 48, X64::R11);     // nextKey = 0 (unset)
        $asm->movMem32FromR(X64::R10, Value::ARRAY_FLAGS_OFFSET, X64::R11); // flags = 0

        $asm->movRFromBp(X64::RCX, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_gc_register');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_pack_u16/u32/u64(RCX = tagged int) -> tagged little-endian string.
     * Compiler lowers one-value pack('v'|'V'|'P', $x) to these to skip the
     * variadic Stdlib pack() call, which allocated an args array plus several
     * temporary strings on every emitted machine-code operand.
     */
    private static function emitPackHelpers(X64 $asm): void
    {
        $specs = [['rt_pack_u16', 2], ['rt_pack_u32', 4], ['rt_pack_u64', 8]];
        foreach ($specs as $sp) {
            $label = $sp[0];
            $len = $sp[1];
            $asm->label($label);
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 48);
            $asm->movRR(X64::RAX, X64::RCX);
            $asm->sarImm(X64::RAX, 1);
            $asm->movToBp(-8, X64::RAX);
            $asm->movImm(X64::RCX, 25 + $len);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_alloc');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_pack_alloc_fail_' . $label);
            $asm->movToBp(-16, X64::RAX);
            $asm->movImm(X64::R10, Value::TYPE_STRING);
            $asm->movMem0FromR(X64::RAX, X64::R10);
            $asm->movImm(X64::R10, $len);
            $asm->lea(X64::R11, X64::RAX, 8);
            $asm->movMem0FromR(X64::R11, X64::R10);
            $asm->movRFromBp(X64::RDX, -8);
            $asm->movRFromBp(X64::R11, -16);
            $asm->lea(X64::R11, X64::R11, 16);
            $asm->movByteFromDL(X64::R11);
            for ($i = 1; $i < $len; $i++) {
                if ($i < $len) { $asm->sarImm(X64::RDX, 8); }
                $asm->addImm(X64::R11, 1);
                $asm->movByteFromDL(X64::R11);
            }
            $asm->movRFromBp(X64::RAX, -16);
            $asm->lea(X64::R11, X64::RAX, 16 + $len);
            $asm->movByteImm(X64::R11, 0, 0);
            $asm->lea(X64::R11, X64::RAX, 17 + $len);
            $asm->zero(X64::R10);
            $asm->movMem0FromR(X64::R11, X64::R10);
            $asm->movRFromBp(X64::RAX, -16);
            $asm->jmp('rt_pack_done_' . $label);
            $asm->label('rt_pack_alloc_fail_' . $label);
            $asm->zero(X64::RAX);
            $asm->label('rt_pack_done_' . $label);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }
    }

    /** rt_key_eq(a in RCX, b in RDX) -> RAX = 1 if equal else 0 (leaf). */
    /**
     * PHP internal array pointer helpers. RCX is the tagged array; the cursor
     * lives in the array header at offset 32. Each entry is [key][value], so
     * value = entries + cursor*16 + 8 and key = entries + cursor*16.
     */
    private static function emitArrayCursor(X64 $asm): void
    {
        $modes = [
            'rt_array_cur'   => ['delta' => 0,  'key' => false],
            'rt_array_next'  => ['delta' => 1,  'key' => false],
            'rt_array_prev'  => ['delta' => -1, 'key' => false],
            'rt_array_reset' => ['delta' => 0,  'key' => false, 'set' => 0],
            'rt_array_end'   => ['delta' => 0,  'key' => false, 'end' => true],
            'rt_array_key'   => ['delta' => 0,  'key' => true],
        ];
        foreach ($modes as $label => $mode) {
            $fail = $label . '_fail';
            $asm->label($label);
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 32);
            $asm->movToBp(-8, X64::RCX);                  // array

            // Must be a real array object.
            $asm->movImm(X64::R10, 16);
            $asm->cmpRR(X64::RCX, X64::R10);
            $asm->jb($fail);
            $asm->movRFromMem0(X64::R10, X64::RCX);
            $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
            $asm->jne($fail);

            $asm->movRFromBp(X64::R11, -8);
            $asm->movRFromMem32(X64::R10, X64::R11, 8);   // count
            $asm->movToBp(-16, X64::R10);
            $asm->movRFromMem32(X64::R9, X64::R11, 32);   // cursor

            if (!empty($mode['end'])) {
                $asm->movRR(X64::R9, X64::R10);
                $asm->subImm(X64::R9, 1);
            } elseif (isset($mode['set'])) {
                $asm->movImm(X64::R9, $mode['set']);
            } elseif ($mode['delta'] !== 0) {
                $asm->addImm(X64::R9, $mode['delta']);
            }
            // Persist the cursor even when it lands past the end, then
            // range-check. PHP's next() leaves the pointer past the last
            // element, and key() must then report null.
            $asm->movRFromBp(X64::R10, -8);
            $asm->movMem32FromR(X64::R10, 32, X64::R9);   // persist cursor
            $asm->cmpImm(X64::R9, 0);
            $asm->jl($fail);
            $asm->movRFromBp(X64::R10, -16);
            $asm->cmpRR(X64::R9, X64::R10);
            $asm->jge($fail);
            $asm->movRFromMem32(X64::R11, X64::R11, 24);  // entries (R11 = array)
            $asm->movRR(X64::R10, X64::R9);
            $asm->shlImm(X64::R10, 4);                    // cursor * 16
            $asm->addRR(X64::R11, X64::R10);
            if (!empty($mode['key'])) {
                $asm->movRFromMem0(X64::RAX, X64::R11);
            } else {
                $asm->movRFromMem32(X64::RAX, X64::R11, 8);
            }
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();

            $asm->label($fail);
            $asm->movImm(X64::RAX, $mode['key'] ? Value::NULL_ : Value::FALSE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }
    }

    private static function emitKeyEq(X64 $asm): void
    {
        $asm->label('rt_key_eq');
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->je('rt_key_eq_same');
        // If either side is a tagged integer (odd), they differ.
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_key_eq_false');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_key_eq_false');
        // Non-pointer immediates (NULL/TRUE/FALSE < 16) never compare equal.
        $asm->movImm(X64::RAX, 16);
        $asm->cmpRR(X64::RCX, X64::RAX);
        $asm->jb('rt_key_eq_false');
        $asm->cmpRR(X64::RDX, X64::RAX);
        $asm->jb('rt_key_eq_false');
        // Both must be string objects.
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_key_eq_false');
        $asm->movRFromMem0(X64::R10, X64::RDX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_key_eq_false');
        // Compare lengths then bytes.
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->movRFromMem32(X64::R11, X64::RDX, 8);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jne('rt_key_eq_false');
        $asm->lea(X64::R8, X64::RCX, 16);        // bytesA
        $asm->lea(X64::R9, X64::RDX, 16);        // bytesB
        // Fast reject: for >= 8-byte keys compare the first qword in one shot
        // (safe: each string object owns >= len bytes). Most unequal same-
        // length keys differ within the first 8 bytes.
        $asm->cmpImm(X64::R10, 8);
        $asm->jl('rt_key_eq_loop0');
        $asm->movRFromMem0(X64::RAX, X64::R8);
        $asm->movRFromMem0(X64::RCX, X64::R9);
        $asm->cmpRR(X64::RAX, X64::RCX);
        $asm->jne('rt_key_eq_false');
        $asm->movImm(X64::R11, 8);               // index
        $asm->jmp('rt_key_eq_loop');
        $asm->label('rt_key_eq_loop0');
        $asm->movImm(X64::R11, 0);               // index
        $asm->label('rt_key_eq_loop');
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jge('rt_key_eq_same');
        $asm->movRR(X64::RAX, X64::R8);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movzxByteFromMem(X64::RAX, X64::RAX, 0);
        $asm->movRR(X64::RCX, X64::R9);
        $asm->addRR(X64::RCX, X64::R11);
        $asm->movzxByteFromMem(X64::RCX, X64::RCX, 0);
        $asm->cmpRR(X64::RAX, X64::RCX);
        $asm->jne('rt_key_eq_false');
        $asm->addImm(X64::R11, 1);
        $asm->jmp('rt_key_eq_loop');
        $asm->label('rt_key_eq_same');
        $asm->movImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_key_eq_false');
        $asm->movImm(X64::RAX, 0);
        $asm->ret();
    }

    /**
     * rt_key_normalize(RCX = key) -> RAX = normalized array key.
     *
     * PHP casts dynamic array keys before lookup/storage: canonical decimal
     * integer strings within the tagged-int range become int, bool becomes
     * 0/1, null becomes "", and finite floats within range truncate to int.
     * Non-finite floats become int 0 (matching the existing int cast);
     * out-of-range floats/strings stay unchanged because tagged ints only
     * cover [-2^62, 2^62-1]. Leaf helper; clobbers RAX, RCX, RDX, R8-R11,
     * XMM0. Modeled on the compile-time literal normalization in Compiler.
     */
    private static function emitKeyNormalize(X64 $asm): void
    {
        $asm->label('rt_key_normalize');
        // Tagged integers are already canonical.
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_kn_ret_input');
        // Heap pointers are >= 16 and 16-byte aligned; smaller values are
        // immediates (null/true/false/undef).
        $asm->movImm(X64::RAX, 16);
        $asm->cmpRR(X64::RCX, X64::RAX);
        $asm->jb('rt_kn_imm');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 0xF);
        $asm->jne('rt_kn_ret_input');
        $asm->movRFromMem0(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::TYPE_STRING);
        $asm->je('rt_kn_string');
        $asm->cmpImm(X64::RAX, Value::TYPE_FLOAT);
        $asm->je('rt_kn_float');
        $asm->jmp('rt_kn_ret_input');

        $asm->label('rt_kn_imm');
        $asm->cmpImm(X64::RCX, Value::TRUE_);
        $asm->je('rt_kn_true');
        $asm->cmpImm(X64::RCX, Value::FALSE_);
        $asm->je('rt_kn_false');
        $asm->cmpImm(X64::RCX, Value::NULL_);
        $asm->je('rt_kn_null');
        $asm->jmp('rt_kn_ret_input');
        $asm->label('rt_kn_true');
        $asm->movImm(X64::RAX, Value::encodeInt(1));
        $asm->ret();
        $asm->label('rt_kn_false');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();
        $asm->label('rt_kn_null');
        $asm->leaRip(X64::RAX, '__aot_empty_str_obj');
        $asm->ret();

        // Canonical decimal integer strings: optional '-', then either a
        // single '0' or [1-9][0-9]*. No '+', whitespace, leading zeros, "-0"
        // or leading zero after '-'. Values beyond 19 digits cannot fit.
        $asm->label('rt_kn_string');
        $asm->movRFromMem32(X64::R9, X64::RCX, 8);       // length
        $asm->testRR(X64::R9, X64::R9);
        $asm->je('rt_kn_ret_input');
        $asm->cmpImm(X64::R9, 20);                       // '-' + 19 digits max
        $asm->jg('rt_kn_ret_input');
        $asm->lea(X64::R8, X64::RCX, 16);                // current byte ptr
        $asm->movRR(X64::R10, X64::R8);
        $asm->addRR(X64::R10, X64::R9);                  // end ptr
        $asm->movImm(X64::RDX, 0);                       // bit0 = negative
        $asm->movzxByteFromMem(X64::R11, X64::R8, 0);
        $asm->cmpImm(X64::R11, 45);                      // '-'
        $asm->je('rt_kn_neg_start');
        $asm->cmpImm(X64::R11, 48);                      // '0'
        $asm->jne('rt_kn_pos_nonzero');
        // A leading '0' is only canonical as the entire one-byte key.
        $asm->movRR(X64::RAX, X64::R8);
        $asm->addImm(X64::RAX, 1);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->jne('rt_kn_ret_input');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();
        $asm->label('rt_kn_pos_nonzero');
        $asm->cmpImm(X64::R11, 49);                      // '1'
        $asm->jl('rt_kn_ret_input');
        $asm->cmpImm(X64::R11, 57);                      // '9'
        $asm->jg('rt_kn_ret_input');
        $asm->jmp('rt_kn_digits');

        $asm->label('rt_kn_neg_start');
        $asm->movRR(X64::RAX, X64::R8);
        $asm->addImm(X64::RAX, 1);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->jae('rt_kn_ret_input');                    // '-' alone
        $asm->movzxByteFromMem(X64::R11, X64::R8, 1);
        $asm->cmpImm(X64::R11, 49);                      // no "-0"/"-01"
        $asm->jl('rt_kn_ret_input');
        $asm->cmpImm(X64::R11, 57);
        $asm->jg('rt_kn_ret_input');
        $asm->movImm(X64::RDX, 1);
        $asm->addImm(X64::R8, 1);                        // point at first digit

        $asm->label('rt_kn_digits');
        $asm->movImm(X64::RAX, 0);
        $asm->label('rt_kn_dloop');
        $asm->cmpRR(X64::R8, X64::R10);
        $asm->jge('rt_kn_done');
        $asm->movzxByteFromMem(X64::R11, X64::R8, 0);
        $asm->cmpImm(X64::R11, 48);
        $asm->jl('rt_kn_ret_input');
        $asm->cmpImm(X64::R11, 57);
        $asm->jg('rt_kn_ret_input');
        $asm->subImm(X64::R11, 48);
        // Reject magnitudes beyond the tagged-int range before multiply/add.
        // limit = floor(2^62 / 10); when equal, digit <= 3 positive / 4 neg.
        $asm->movImm(X64::R9, 0x0666666666666666);
        $asm->cmpRR(X64::RAX, X64::R9);
        $asm->ja('rt_kn_ret_input');
        $asm->jne('rt_kn_acc');
        $asm->movRR(X64::R9, X64::RDX);
        $asm->andImm(X64::R9, 1);
        $asm->jne('rt_kn_neg_lim');
        $asm->cmpImm(X64::R11, 3);
        $asm->ja('rt_kn_ret_input');
        $asm->jmp('rt_kn_acc');
        $asm->label('rt_kn_neg_lim');
        $asm->cmpImm(X64::R11, 4);
        $asm->ja('rt_kn_ret_input');
        $asm->label('rt_kn_acc');
        // acc = acc * 10 + digit (uses R9 as temp, RDX keeps sign flag)
        $asm->movRR(X64::R9, X64::RAX);
        $asm->shlImm(X64::R9, 3);
        $asm->addRR(X64::R9, X64::RAX);
        $asm->addRR(X64::R9, X64::RAX);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movRR(X64::RAX, X64::R9);
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_kn_dloop');
        $asm->label('rt_kn_done');
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_kn_tag');
        $asm->neg(X64::RAX);
        $asm->label('rt_kn_tag');
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();

        // Float keys truncate toward zero like PHP's array-key cast. NaN/Inf
        // become 0 (matching rt_float_to_int); out-of-tagged-range finite
        // values are left unchanged rather than wrapping.
        $asm->label('rt_kn_float');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::FLOAT_BITS_OFFSET);
        $asm->movqXmmFromR(X64::XMM0, X64::R10);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->shrImm(X64::RAX, 52);
        $asm->andImm(X64::RAX, 0x7FF);
        $asm->cmpImm(X64::RAX, 0x7FF);
        $asm->je('rt_kn_flt_zero');
        $asm->cvttsd2si(X64::RAX, X64::XMM0);
        // 2^62 and -2^62 are not representable as tagged int literals in
        // self-hosted builds; construct them with runtime shifts of 2^60.
        $asm->movImm(X64::R11, 0x1000000000000000);
        $asm->shlImm(X64::R11, 2);
        $asm->cmpRR(X64::RAX, X64::R11);
        $asm->jge('rt_kn_ret_input');
        $asm->movImm(X64::R11, 0x1000000000000000);
        $asm->shlImm(X64::R11, 2);
        $asm->neg(X64::R11);
        $asm->cmpRR(X64::RAX, X64::R11);
        $asm->jl('rt_kn_ret_input');
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_kn_flt_zero');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();

        $asm->label('rt_kn_ret_input');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->ret();
    }

    /** rt_array_find_key(array in RCX, key in RDX) -> tagged position, or 0 when absent. */
    private static function emitArrayFindKey(X64 $asm): void
    {
        $asm->label('rt_array_find_key');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_normalize');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->movToBp(-24, X64::RAX);
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);
        $asm->label('rt_array_find_key_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_find_key_missing');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_array_find_key_found');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_array_find_key_loop');
        $asm->label('rt_array_find_key_found');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->shlImm(X64::RAX, 1);
        $asm->addImm(X64::RAX, 1);
        $asm->jmp('rt_array_find_key_done');
        $asm->label('rt_array_find_key_missing');
        $asm->movImm(X64::RAX, 0);
        $asm->label('rt_array_find_key_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** rt_array_get(array in RCX, key in RDX) -> value or NULL. */
    private static function emitArrayGet(X64 $asm): void
    {
        $asm->label('rt_array_get');
        // Non-array / immediate operands behave like an empty array -> null.
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_array_get_null_guard');
        $asm->movImm(X64::RAX, 16);
        $asm->cmpRR(X64::RCX, X64::RAX);
        $asm->jb('rt_array_get_null_guard');
        $asm->movRFromMem0(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::TYPE_ARRAY);
        $asm->jne('rt_array_get_null_guard');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 80);
        $asm->movToBp(-8, X64::RCX);             // array
        $asm->movToBp(-16, X64::RDX);            // key
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->movToBp(-24, X64::RAX);            // count
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_normalize');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        // Fast path: integer key k stored at slot k (the common list layout:
        // token arrays, parser stacks, fixup lists) is O(1) instead of a
        // linear scan. Non-matching keys fall through to the full scan.
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->je('rt_array_get_scan');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->sarImm(X64::RAX, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_array_get_scan');
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::RAX, X64::R11);
        $asm->jge('rt_array_get_scan');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R10, X64::R10, 24);   // entries
        $asm->movRR(X64::R11, X64::RAX);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::R10, X64::R11);               // entry ptr
        $asm->movRFromMem0(X64::R8, X64::R10);         // entry key
        $asm->movRFromBp(X64::R9, -16);                // requested key
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jne('rt_array_get_scan');
        $asm->movToBp(-32, X64::RAX);
        $asm->movToBp(-40, X64::R10);
        $asm->jmp('rt_array_get_found');
        $asm->label('rt_array_get_scan');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);            // idx

        $asm->label('rt_array_get_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_get_missing');
        // entry = entries + idx*16
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-40, X64::RAX);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        // Inline fast path: identical tagged key, or a non-matching tagged
        // integer (cannot equal a string key) skips the rt_key_eq call.
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->je('rt_array_get_found');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_array_get_next');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_array_get_found');
        $asm->label('rt_array_get_next');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_array_get_loop');

        $asm->label('rt_array_get_found');
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        // Array entries may hold reference boxes. Reads expose the referenced
        // value, never the internal TYPE_REF pointer.
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_get_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->jb('rt_array_get_done');
        $asm->movRFromMem0(X64::R10, X64::RAX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_array_get_done');
        $asm->movRFromMem32(X64::RAX, X64::RAX, Value::REF_VALUE_OFFSET);
        $asm->jmp('rt_array_get_done');
        $asm->label('rt_array_get_missing');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->label('rt_array_get_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_array_get_null_guard');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
    }

    /** rt_array_set(array in RCX, key in RDX, value in R8) -> array. */
    private static function emitArraySet(X64 $asm): void
    {
        // Internal variant used only when binding a bucket to a reference
        // box: replace the bucket pointer even if its old value is a box.
        $asm->label('rt_array_bind_ref');
        $asm->movImm(X64::R9, 1);
        $asm->jmp('rt_array_set_impl');

        $asm->label('rt_array_set');
        // A string base means PHP string offset assignment, not array update.
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_set_dispatch');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_array_set_dispatch');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_str_offset_set');
        $asm->label('rt_array_set_dispatch');
        // R9 is volatile and ordinary callers only pass RCX/RDX/R8.
        // Never let stale caller state accidentally enable bind-ref mode.
        $asm->movImm(X64::R9, 0);
        $asm->label('rt_array_set_impl');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);             // array
        $asm->movToBp(-16, X64::RDX);            // key
        $asm->movToBp(-24, X64::R8);             // value
        $asm->movToBp(-80, X64::R9);             // bind-ref mode
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_normalize');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::RCX, -8);
        // Copy-on-write: detach a shared receiver, and register the stored
        // value as an owner of its (possibly array) payload.
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_cow');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);
        $asm->movRFromBp(X64::RCX, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->movToBp(-32, X64::RAX);            // count
        // Fast path for integer keys stored at their own slot (lists).
        $asm->movRFromBp(X64::RAX, -16);         // key
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_array_set_scan');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->sarImm(X64::R10, 1);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jl('rt_array_set_scan');
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jl('rt_array_set_slotchk');
        $asm->jne('rt_array_set_scan');
        // Appending at key == count: if the tracked next auto key equals this
        // key the array is a contiguous 0..count-1 list, so the key cannot
        // exist yet and the linear duplicate scan is unnecessary. Without
        // this, `for ($i=0;$i<$n;$i++) $a[$i]=0;` was O(n^2) in the runtime.
        $asm->movRFromBp(X64::R9, -8);
        $asm->movRFromMem32(X64::R9, X64::R9, 48);
        $asm->cmpRR(X64::R9, X64::RAX);
        $asm->je('rt_array_set_append');
        $asm->jmp('rt_array_set_scan');
        $asm->label('rt_array_set_slotchk');
        $asm->movRFromBp(X64::R11, -8);
        $asm->movRFromMem32(X64::R11, X64::R11, 24);
        $asm->movRR(X64::R9, X64::R10);
        $asm->shlImm(X64::R9, 4);
        $asm->addRR(X64::R11, X64::R9);          // entry ptr
        $asm->movRFromMem0(X64::R9, X64::R11);   // entry key
        $asm->cmpRR(X64::R9, X64::RAX);
        $asm->jne('rt_array_set_scan');
        $asm->movToBp(-40, X64::R10);
        $asm->movToBp(-48, X64::R11);
        $asm->jmp('rt_array_set_found');
        $asm->label('rt_array_set_scan');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-40, X64::RAX);            // idx

        $asm->label('rt_array_set_loop');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_set_append');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -40);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-48, X64::RAX);            // entry ptr
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->je('rt_array_set_found');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_array_set_next');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_array_set_found');
        $asm->label('rt_array_set_next');
        $asm->movRFromBp(X64::RAX, -40);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-40, X64::RAX);
        $asm->jmp('rt_array_set_loop');

        $asm->label('rt_array_set_found');
        $asm->movRFromBp(X64::R10, -80);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_array_set_replace');
        // A reference-valued entry is an alias shared by every array copy.
        // Update its box contents instead of replacing the entry pointer.
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::RCX, X64::RAX, 8);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_set_replace');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_set_replace');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_array_set_replace');
        $asm->movToBp(-56, X64::RCX);             // reference box
        $asm->movRFromMem32(X64::RCX, X64::RCX, Value::REF_VALUE_OFFSET);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -56);
        $asm->movRFromBp(X64::R11, -24);
        $asm->movMem32FromR(X64::R10, Value::REF_VALUE_OFFSET, X64::R11);
        $asm->movRFromBp(X64::RAX, -8);          // updated array
        $asm->jmp('rt_array_set_done');

        $asm->label('rt_array_set_replace');
        // Ordinary slots drop their previous value and take the shared value.
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromMem32(X64::RCX, X64::RAX, 8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->movRFromBp(X64::R10, -24);
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);
        $asm->movRFromBp(X64::RAX, -8);          // updated (possibly copied) array
        $asm->jmp('rt_array_set_done');

        $asm->label('rt_array_set_append');
        // Grow entries when count == capacity.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::R11, X64::RAX, 16);  // capacity
        $asm->movRFromBp(X64::R10, -32);               // count
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jl('rt_array_set_no_grow');
        $asm->movImm(X64::RAX, 0x80000000);
        $asm->testRR(X64::R11, X64::RAX);
        $asm->jne('rt_oom');                         // capacity is stored as u32
        $asm->shlImm(X64::R11, 1);                     // new capacity
        $asm->movToBp(-64, X64::R11);
        // Entries initially live inline right after the 64-byte header; such
        // a pointer is not a heap block base, so HeapReAlloc cannot be used.
        // Move them to a standalone buffer (alloc + copy) in that case.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::R8, X64::RAX, 24);
        $asm->addImm(X64::RAX, 64);
        $asm->cmpRR(X64::R8, X64::RAX);
        $asm->jne('rt_array_set_grow_realloc');
        $asm->label('rt_array_set_grow_copy_alloc');
        $asm->movRFromBp(X64::RCX, -64);
        $asm->shlImm(X64::RCX, 4);                     // new bytes
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-72, X64::RAX);                  // new entries
        $asm->movRFromBp(X64::RCX, -64);
        $asm->shlImm(X64::RCX, 3);                     // old bytes (cap/2 * 16)
        $asm->movRFromBp(X64::R8, -8);
        $asm->movRFromMem32(X64::R8, X64::R8, 24);
        $asm->movRFromBp(X64::R9, -72);
        $asm->label('rt_array_set_grow_copy');
        $asm->movRFromMem0(X64::R10, X64::R8);
        $asm->movMem0FromR(X64::R9, X64::R10);
        $asm->addImm(X64::R8, 8);
        $asm->addImm(X64::R9, 8);
        $asm->subImm(X64::RCX, 8);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->jne('rt_array_set_grow_copy');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::RAX, -72);
        $asm->movMem32FromR(X64::R10, 24, X64::RAX);   // entries
        $asm->movRFromBp(X64::R11, -64);
        $asm->movMem32FromR(X64::R10, 16, X64::R11);   // capacity
        $asm->jmp('rt_array_set_no_grow');
        $asm->label('rt_array_set_grow_realloc');
        // rt_realloc(entries, oldsize=newcap*8, newsize=newcap*16)
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RCX, X64::R10, 24);   // old entries
        $asm->movRFromBp(X64::R11, -64);               // newcap
        $asm->movRR(X64::RDX, X64::R11);
        $asm->shlImm(X64::RDX, 3);                     // oldsize
        $asm->movRR(X64::R8, X64::R11);
        $asm->shlImm(X64::R8, 4);                      // newsize
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_realloc');
        $asm->addImm(X64::RSP, 32);
        // On failure, keep the old buffer and retry via allocate-and-copy.
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_array_set_grow_copy_alloc');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR(X64::R10, 24, X64::RAX);   // update entries ptr
        $asm->movRFromBp(X64::R11, -64);
        $asm->movMem32FromR(X64::R10, 16, X64::R11);   // update capacity

        $asm->label('rt_array_set_no_grow');
        // A newly inserted string key is owned by the array independently
        // of the caller's temporary key value. Tagged integer keys are no-op.
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);
        // entry = entries + count*16; store key/value; count++.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromBp(X64::R10, -16);
        $asm->movMem0FromR(X64::RAX, X64::R10);        // key
        $asm->movRFromBp(X64::R10, -24);
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);    // value
        $asm->movRFromBp(X64::R11, -32);
        $asm->addImm(X64::R11, 1);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR(X64::R10, 8, X64::R11);    // count
        // Maintain the next auto-increment integer key (tagged) for O(1)
        // appends: candidate = key + 2 when key is an int and larger.
        $asm->movRFromBp(X64::R11, -16);               // key
        $asm->movRR(X64::R8, X64::R11);
        $asm->andImm(X64::R8, 1);
        $asm->je('rt_array_set_nk_done');
        $asm->addImm(X64::R11, 2);
        // PHP only raises the next free key for non-negative integer keys:
        // `$a[-5]='m'; $a[]='n'` appends at key 0, not -4. Tagged candidate
        // for key k is 2*(k+2)+1; for k < -1 that is <= 0, so skip those.
        $asm->testRR(X64::R11, X64::R11);
        $asm->jle('rt_array_set_nk_done');
        $asm->movRFromMem32(X64::R8, X64::R10, 48);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_array_set_nk_store');
        $asm->cmpRR(X64::R11, X64::R8);
        $asm->jle('rt_array_set_nk_done');
        $asm->label('rt_array_set_nk_store');
        $asm->movMem32FromR(X64::R10, 48, X64::R11);
        $asm->label('rt_array_set_nk_done');
        $asm->movRR(X64::RAX, X64::R10);

        $asm->label('rt_array_set_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitArrayLen(X64 $asm): void
    {
        $asm->label('rt_array_len');
        // Tagged integers must be rejected before the pointer lower-bound
        // check: negative integers are sign-extended and otherwise look like
        // high addresses, which would make the type probe dereference them.
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_array_len_zero');
        // Non-array heap values count as zero in this internal helper.
        $asm->movImm(X64::RAX, 16);
        $asm->cmpRR(X64::RCX, X64::RAX);
        $asm->jb('rt_array_len_zero');
        $asm->movRFromMem0(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::TYPE_ARRAY);
        $asm->jne('rt_array_len_zero');
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_array_len_zero');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();
    }

    /**
     * rt_count_recursive(value in RCX) -> tagged int.
     * PHP count($v, COUNT_RECURSIVE): each element counts once; arrays nested
     * inside also contribute their own recursive count (the nested array
     * itself is already the +1 for the containing element).
     */
    private static function emitCountRecursive(X64 $asm): void
    {
        $asm->label('rt_count_recursive');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_len');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_array_len');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_array_len');

        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);             // array
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->movToBp(-16, X64::R10);            // count
        $asm->movToBp(-24, X64::R10);            // total (raw int)
        $asm->movImm(X64::R10, 0);
        $asm->movToBp(-32, X64::R10);            // i

        $asm->label('rt_count_rec_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -16);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_count_rec_done');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R11, X64::R10, 24);   // entries
        $asm->movRFromBp(X64::R10, -32);
        $asm->shlImm(X64::R10, 4);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movRFromMem32(X64::R10, X64::R11, 8);    // entry value
        // Unwrap a reference box so arrays bound by reference still count.
        $asm->movRR(X64::R9, X64::R10);
        $asm->andImm(X64::R9, 0xF);
        $asm->jne('rt_count_rec_noref');
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_count_rec_noref');
        $asm->movImm(X64::R9, 16);
        $asm->cmpRR(X64::R10, X64::R9);
        $asm->jb('rt_count_rec_noref');
        $asm->movRFromMem0(X64::R9, X64::R10);
        $asm->cmpImm(X64::R9, Value::TYPE_REF);
        $asm->jne('rt_count_rec_noref');
        $asm->movRFromMem32(X64::R10, X64::R10, Value::REF_VALUE_OFFSET);
        $asm->label('rt_count_rec_noref');
        $asm->movToBp(-40, X64::R10);
        // Descend only into arrays.
        $asm->movRR(X64::R9, X64::R10);
        $asm->andImm(X64::R9, 0xF);
        $asm->jne('rt_count_rec_next');
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_count_rec_next');
        $asm->movImm(X64::R9, 16);
        $asm->cmpRR(X64::R10, X64::R9);
        $asm->jb('rt_count_rec_next');
        $asm->movRFromMem0(X64::R9, X64::R10);
        $asm->cmpImm(X64::R9, Value::TYPE_ARRAY);
        $asm->jne('rt_count_rec_next');
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_count_recursive');
        $asm->addImm(X64::RSP, 32);
        $asm->sarImm(X64::RAX, 1);
        $asm->movRFromBp(X64::R10, -24);
        $asm->addRR(X64::R10, X64::RAX);
        $asm->movToBp(-24, X64::R10);
        $asm->label('rt_count_rec_next');
        $asm->movRFromBp(X64::R10, -32);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-32, X64::R10);
        $asm->jmp('rt_count_rec_loop');
        $asm->label('rt_count_rec_done');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /** rt_array_key_at(array in RCX, tagged position in RDX) -> key / NULL. */
    private static function emitArrayKeyAt(X64 $asm): void
    {
        $asm->label('rt_array_key_at');
        $asm->sarImm(X64::RDX, 1);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->cmpRR(X64::RDX, X64::R10);
        $asm->jb('rt_array_key_at_ok');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
        $asm->label('rt_array_key_at_ok');
        $asm->movRFromMem32(X64::RAX, X64::RCX, 24);
        $asm->shlImm(X64::RDX, 4);
        $asm->addRR(X64::RAX, X64::RDX);
        $asm->movRFromMem0(X64::RAX, X64::RAX);
        $asm->ret();
    }

    /** rt_array_val_at(array in RCX, tagged position in RDX) -> value / NULL. */
    private static function emitArrayValAt(X64 $asm): void
    {
        $asm->label('rt_array_val_at');
        $asm->sarImm(X64::RDX, 1);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->cmpRR(X64::RDX, X64::R10);
        $asm->jb('rt_array_val_at_ok');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
        $asm->label('rt_array_val_at_ok');
        $asm->movRFromMem32(X64::RAX, X64::RCX, 24);
        $asm->shlImm(X64::RDX, 4);
        $asm->addRR(X64::RAX, X64::RDX);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        // By-value reads expose the referenced value, not the box pointer.
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_val_at_done');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->jb('rt_array_val_at_done');
        $asm->movRFromMem0(X64::R10, X64::RAX);
        $asm->cmpImm(X64::R10, Value::TYPE_REF);
        $asm->jne('rt_array_val_at_done');
        $asm->movRFromMem32(X64::RAX, X64::RAX, Value::REF_VALUE_OFFSET);
        $asm->label('rt_array_val_at_done');
        $asm->ret();
    }

    /** Return the raw stored bucket value, preserving TYPE_REF box identity. */
    private static function emitArrayRawAt(X64 $asm): void
    {
        $asm->label('rt_array_raw_at');
        $asm->sarImm(X64::RDX, 1);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->cmpRR(X64::RDX, X64::R10);
        $asm->jb('rt_array_raw_at_ok');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
        $asm->label('rt_array_raw_at_ok');
        $asm->movRFromMem32(X64::RAX, X64::RCX, 24);
        $asm->shlImm(X64::RDX, 4);
        $asm->addRR(X64::RAX, X64::RDX);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->ret();
    }

    /** Promote one array bucket to a persistent reference box. */
    private static function emitArrayRefAt(X64 $asm): void
    {
        $asm->label('rt_array_ref_at');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->sarImm(X64::RDX, 1);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->cmpRR(X64::RDX, X64::R10);
        $asm->jae('rt_array_ref_at_missing');
        $asm->movRFromMem32(X64::R10, X64::RCX, 24);
        $asm->movRR(X64::R11, X64::RDX);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movToBp(-24, X64::R10);
        $asm->movRFromMem32(X64::RCX, X64::R10, 8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_box_ensure');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -24);
        $asm->movMem32FromR(X64::R10, 8, X64::RAX);
        $asm->jmp('rt_array_ref_at_done');
        $asm->label('rt_array_ref_at_missing');
        $asm->movImm(X64::RAX, 0);
        $asm->label('rt_array_ref_at_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }


    /** rt_array_append(array in RCX, value in RDX) -> assigned value. */
    private static function emitArrayAppend(X64 $asm): void
    {
        $asm->label('rt_array_append');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RDX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_append_arr');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_array_append_arr(array in RCX, value in RDX) -> updated array.
     * Uses the header's nextKey field (next auto integer key, tagged) so an
     * append is O(1): copy-on-write detach, share the value, grow if needed,
     * store key/value at entries[count], bump count and nextKey. Returns the
     * (possibly detached) array pointer so callers can store it back.
     */
    private static function emitArrayAppendArr(X64 $asm): void
    {
        $asm->label('rt_array_append_arr');
        // Non-array receivers (e.g. $string[] = x, $scalar[] = x) cannot be
        // appended to: leave the value unchanged instead of dereferencing a
        // string header as an array.
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_append_arr_nonarr');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_array_append_arr_nonarr');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_array_append_arr_isarr');
        $asm->label('rt_array_append_arr_nonarr');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->ret();
        $asm->label('rt_array_append_arr_isarr');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);             // array
        $asm->movToBp(-16, X64::RDX);            // value

        // Detach a shared receiver (rt_array_cow returns RCX unchanged when
        // refs <= 1 or the value is not an array).
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_cow');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);

        // Register the stored value as an owner of its payload.
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_share');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);

        // key = header->nextKey, defaulting to tagged 0 when unset.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R11, X64::R10, 48);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_array_append_arr_havekey');
        $asm->movImm(X64::R11, Value::encodeInt(0));
        $asm->label('rt_array_append_arr_havekey');
        $asm->movToBp(-24, X64::R11);            // key (tagged)

        $asm->movRFromMem32(X64::R10, X64::R10, 8);
        $asm->movToBp(-32, X64::R10);            // count

        // Grow entries (capacity *= 2) when full.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R11, X64::R10, 16);   // capacity
        $asm->movRFromBp(X64::R9, -32);                // count
        $asm->cmpRR(X64::R9, X64::R11);
        $asm->jl('rt_array_append_arr_nogrow');
        $asm->movImm(X64::RAX, 0x80000000);
        $asm->testRR(X64::R11, X64::RAX);
        $asm->jne('rt_oom');                         // capacity is stored as u32
        $asm->shlImm(X64::R11, 1);
        $asm->movToBp(-40, X64::R11);                  // new capacity
        // Inline entries (header + 64) cannot be HeapReAlloc'ed; move them to
        // a fresh standalone buffer and copy the old contents.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::R8, X64::RAX, 24);
        $asm->addImm(X64::RAX, 64);
        $asm->cmpRR(X64::R8, X64::RAX);
        $asm->jne('rt_array_append_arr_grow_realloc');
        $asm->label('rt_array_append_arr_grow_copy_alloc');
        $asm->movRFromBp(X64::RCX, -40);
        $asm->shlImm(X64::RCX, 4);                     // new bytes
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-72, X64::RAX);                  // new entries
        $asm->movRFromBp(X64::RCX, -40);
        $asm->shlImm(X64::RCX, 3);                     // old bytes (cap/2 * 16)
        $asm->movRFromBp(X64::R8, -8);
        $asm->movRFromMem32(X64::R8, X64::R8, 24);
        $asm->movRFromBp(X64::R9, -72);
        $asm->label('rt_array_append_arr_grow_copy');
        $asm->movRFromMem0(X64::R10, X64::R8);
        $asm->movMem0FromR(X64::R9, X64::R10);
        $asm->addImm(X64::R8, 8);
        $asm->addImm(X64::R9, 8);
        $asm->subImm(X64::RCX, 8);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->jne('rt_array_append_arr_grow_copy');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::RAX, -72);
        $asm->movMem32FromR(X64::R10, 24, X64::RAX);   // entries
        $asm->movRFromBp(X64::R11, -40);
        $asm->movMem32FromR(X64::R10, 16, X64::R11);   // capacity
        $asm->jmp('rt_array_append_arr_nogrow');
        $asm->label('rt_array_append_arr_grow_realloc');
        // rt_realloc(entries, oldsize=newcap*8, newsize=newcap*16)
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RCX, X64::R10, 24);   // old entries
        $asm->movRFromBp(X64::R11, -40);               // newcap
        $asm->movRR(X64::RDX, X64::R11);
        $asm->shlImm(X64::RDX, 3);
        $asm->movRR(X64::R8, X64::R11);
        $asm->shlImm(X64::R8, 4);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_realloc');
        $asm->addImm(X64::RSP, 32);
        // Keep the old buffer valid and fall back to allocate-and-copy.
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_array_append_arr_grow_copy_alloc');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movMem32FromR(X64::R10, 24, X64::RAX);   // entries
        $asm->movRFromBp(X64::R11, -40);
        $asm->movMem32FromR(X64::R10, 16, X64::R11);   // capacity

        $asm->label('rt_array_append_arr_nogrow');
        // entry = entries + count*16; store key/value; count++.
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::RAX, X64::R10, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromBp(X64::R8, -24);
        $asm->movMem0FromR(X64::RAX, X64::R8);         // key
        $asm->movRFromBp(X64::R8, -16);
        $asm->movMem32FromR(X64::RAX, 8, X64::R8);     // value
        $asm->movRFromBp(X64::R11, -32);
        $asm->addImm(X64::R11, 1);
        $asm->movMem32FromR(X64::R10, 8, X64::R11);    // count
        // nextKey = key + 2.
        $asm->movRFromBp(X64::R8, -24);
        $asm->addImm(X64::R8, 2);
        $asm->movMem32FromR(X64::R10, 48, X64::R8);
        $asm->movRR(X64::RAX, X64::R10);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_array_extend(dst array in RCX, src array in RDX) -> dst.
     * Appends every element of src to dst in order. Integer keys are
     * reindexed (append), string keys are preserved (matching PHP spread).
     */
    private static function emitArrayExtend(X64 $asm, DataSection $data): void
    {
        $spreadError = $data->addCString('Only arrays and Traversables can be unpacked', 'err_unpack_type');
        $asm->label('rt_array_extend');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);              // dst
        $asm->movToBp(-16, X64::RDX);             // src

        // The destination is an internal array; an invalid spread source throws.
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_extend_done');
        $asm->cmpRR(X64::RDX, X64::R10);
        $asm->jb('rt_array_extend_invalid');
        $asm->movRFromMem0(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::TYPE_ARRAY);
        $asm->jne('rt_array_extend_done');
        $asm->movRFromMem0(X64::RAX, X64::RDX);
        $asm->cmpImm(X64::RAX, Value::TYPE_ARRAY);
        $asm->jne('rt_array_extend_invalid');

        // Detach a shared destination before appending to it.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_cow');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);
        // rt_array_cow is a normal Win64 call and may clobber every volatile
        // register, including RDX. Reload the source header before reading it.
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromMem32(X64::RAX, X64::RDX, 8);
        $asm->movToBp(-24, X64::RAX);             // src count
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);             // i

        $asm->label('rt_array_extend_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_extend_done');
        // entry = src.entries + i*16
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-40, X64::RAX);             // entry ptr
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->movToBp(-48, X64::RAX);             // value
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRFromMem0(X64::R10, X64::RAX);   // key
        $asm->movRR(X64::R11, X64::R10);
        $asm->andImm(X64::R11, 1);
        $asm->je('rt_array_extend_keyed');
        // Integer key: append (reindex).
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_append_arr');
        $asm->addImm(X64::RSP, 32);
        // The internal append helper returns the possibly detached destination array.
        // Keep the same updated-pointer contract as the string-keyed set path.
        $asm->movToBp(-8, X64::RAX);
        $asm->jmp('rt_array_extend_next');
        $asm->label('rt_array_extend_keyed');
        // String key: preserve key.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -40);
        $asm->movRFromMem0(X64::RDX, X64::RDX);
        $asm->movRFromBp(X64::R8, -48);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_set');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);
        $asm->label('rt_array_extend_next');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_array_extend_loop');

        $asm->label('rt_array_extend_invalid');
        // Unpacking a non-array is a runtime error, not an empty spread.
        // Throw a readable runtime error through the active exception handler.
        $asm->leaRip(X64::RCX, $spreadError);
        $asm->movImm(X64::RDX, strlen('Only arrays and Traversables can be unpacked'));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);

        $asm->label('rt_array_extend_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * Dynamic call with arguments supplied as an array.
     *
     *   rt_apply_fn  : RCX = code address, RDX = args array, R8 = meta
     *   rt_apply_meth: RCX = code address, RDX = args array, R8 = meta,
     *                  R9 = receiver ($this / closure object, goes in RCX)
     *
     * meta = targetParams | (variadic << 20). Missing slots are padded with
     * UNDEF so callees can apply defaults; when the variadic bit is set one
     * extra trailing UNDEF terminator is always supplied so the callee can
     * find the end of the argument list on the stack.
     */
    private static function emitApplyFn(X64 $asm, DataSection $data, string $namedArgError): void
    {
        self::emitApplyBody($asm, $data, 'rt_apply_fn', [X64::RCX, X64::RDX, X64::R8, X64::R9], false, $namedArgError);
    }

    private static function emitApplyMeth(X64 $asm, DataSection $data, string $namedArgError): void
    {
        self::emitApplyBody($asm, $data, 'rt_apply_meth', [X64::RDX, X64::R8, X64::R9], true, $namedArgError);
    }

    private static function emitApplyBody(X64 $asm, DataSection $data, string $label, array $argRegs, bool $hasThis, string $namedArgError): void
    {
        $regCount = count($argRegs);
        $asm->label($label);
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        $asm->movToBp(-8, X64::RCX);              // target
        $asm->movToBp(-16, X64::RDX);             // args array
        $asm->movToBp(-24, X64::R8);              // meta
        if ($hasThis) $asm->movToBp(-32, X64::R9);
        $asm->movRFromMem32(X64::RAX, X64::RDX, 8);
        $asm->movToBp(-40, X64::RAX);             // n
        $asm->movRFromMem32(X64::RAX, X64::RDX, 24);
        $asm->movToBp(-48, X64::RAX);             // entries ptr

        // Do not silently reinterpret PHP string-keyed unpack entries as
        // positional arguments. Full name-to-parameter binding requires
        // per-callable parameter metadata; until that exists, fail explicitly.
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-88, X64::RAX);             // i
        $asm->label($label . '_check_named_loop');
        $asm->movRFromBp(X64::R10, -88);
        $asm->movRFromBp(X64::R11, -40);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge($label . '_check_named_done');
        $asm->shlImm(X64::R10, 4);
        $asm->movRFromBp(X64::RAX, -48);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movRFromMem0(X64::R11, X64::RAX);   // tagged array key
        $asm->andImm(X64::R11, 1);
        $asm->je($label . '_named_arg_error');    // string key
        $asm->movRFromBp(X64::RAX, -88);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-88, X64::RAX);
        $asm->jmp($label . '_check_named_loop');
        $asm->label($label . '_named_arg_error');
        $asm->leaRip(X64::RCX, $namedArgError);
        $asm->movImm(X64::RDX, strlen('Named arguments from unpacked arrays are not supported by dynamic calls'));
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_throw');
        $asm->addImm(X64::RSP, 32);
        $asm->label($label . '_check_named_done');

        // total = max(n, targetParams) + (variadic ? 1 : 0)
        $asm->movRFromBp(X64::R10, -24);
        $asm->andImm(X64::R10, 0xFFFFF);
        $asm->movRFromBp(X64::RAX, -40);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->jge($label . '_tp_done');
        $asm->movRR(X64::RAX, X64::R10);
        $asm->label($label . '_tp_done');
        $asm->movRFromBp(X64::R10, -24);
        $asm->andImm(X64::R10, 1 << 20);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je($label . '_novar');
        $asm->addImm(X64::RAX, 1);
        $asm->label($label . '_novar');
        // slots = max(total, regCount)
        $asm->cmpImm(X64::RAX, $regCount);
        $asm->jge($label . '_slots_ok');
        $asm->movImm(X64::RAX, $regCount);
        $asm->label($label . '_slots_ok');
        // k = slots - regCount
        $asm->subImm(X64::RAX, $regCount);
        $asm->movToBp(-64, X64::RAX);
        // alloc = align16(32 + k*8)
        $asm->movRR(X64::R10, X64::RAX);
        $asm->shlImm(X64::R10, 3);
        $asm->addImm(X64::R10, 32 + 15);
        $asm->andImm(X64::R10, -16);
        $asm->movToBp(-72, X64::R10);
        $asm->subRR(X64::RSP, X64::R10);

        // Fill stack-resident arguments (indices regCount..slots-1) right to left.
        $asm->movRFromBp(X64::RAX, -64);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je($label . '_fill_done');
        $asm->subImm(X64::RAX, 1);
        $asm->movToBp(-80, X64::RAX);             // j = k-1
        $asm->label($label . '_fill_loop');
        $asm->movRFromBp(X64::R10, -80);
        $asm->addImm(X64::R10, $regCount);        // idx = regCount + j
        $asm->movRFromBp(X64::R11, -40);          // n
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge($label . '_fill_undef');
        $asm->movRR(X64::RAX, X64::R10);
        $asm->shlImm(X64::RAX, 4);
        $asm->movRFromBp(X64::R11, -48);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->jmp($label . '_fill_store');
        $asm->label($label . '_fill_undef');
        $asm->movImm(X64::RAX, Value::UNDEF_);
        $asm->label($label . '_fill_store');
        $asm->movRFromBp(X64::R10, -80);
        $asm->shlImm(X64::R10, 3);
        $asm->addImm(X64::R10, 32);
        $asm->movRR(X64::R11, X64::RSP);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movMem0FromR(X64::R11, X64::RAX);
        $asm->movRFromBp(X64::RAX, -80);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je($label . '_fill_done');
        $asm->subImm(X64::RAX, 1);
        $asm->movToBp(-80, X64::RAX);
        $asm->jmp($label . '_fill_loop');
        $asm->label($label . '_fill_done');

        // Register arguments.
        if ($hasThis) {
            $asm->movRFromBp(X64::RCX, -32);
        }
        foreach ($argRegs as $i => $dest) {
            $undefLabel = $label . '_arg' . $i . '_undef';
            $storeLabel = $label . '_arg' . $i . '_store';
            $asm->movRFromBp(X64::R10, -40);       // n
            $asm->cmpImm(X64::R10, $i);
            $asm->jle($undefLabel);                // n <= i -> missing
            $asm->movRFromBp(X64::R10, -48);       // entries
            $asm->movRFromMem32(X64::RAX, X64::R10, $i * 16 + 8);
            $asm->jmp($storeLabel);
            $asm->label($undefLabel);
            $asm->movImm(X64::RAX, Value::UNDEF_);
            $asm->label($storeLabel);
            $asm->movRR($dest, X64::RAX);
        }

        $asm->movRFromBp(X64::R11, -8);
        $asm->callReg(X64::R11);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // rt_eq(a in RCX, b in RDX) -> tagged bool
    // ---------------------------------------------------------------------
    private static function emitEq(X64 $asm): void
    {
        $asm->label('rt_eq');
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movImm(X64::R11, Value::TRUE_);
        $asm->raw("\x49\x0F\x44\xC3");  // cmove rax, r11 (dest=rax, src=r11)
        $asm->ret();
    }

    /**
     * rt_eqv(a in RCX, b in RDX) -> tagged bool.
     * PHP 7.4 loose equality uses the same comparison table as relational
     * operators (a == b  <=>  compare(a, b) == 0), so delegate to rt_compare
     * to obtain the implicit conversions for numeric strings, bool and null.
     * rt_key_eq (pure tag/content equality) is kept for array keys and ===.
     */
    private static function emitEqv(X64 $asm): void
    {
        $asm->label('rt_eqv');
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_compare');
        $asm->addImm(X64::RSP, 40);
        // rt_compare returns untagged 0 when the two values compare equal.
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->movImm(X64::R11, Value::FALSE_);
        $asm->raw("\x49\x0F\x45\xC3");  // cmovne rax, r11 (nonzero compare => false)
        $asm->ret();
    }

    /**
     * Strict identity (===): integers and immediates must be the same word,
     * strings compare by length+bytes, other heap objects by pointer.
     */
    private static function emitIdentical(X64 $asm): void
    {
        $asm->label('rt_identical');
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->jne('rt_identical_ne');
        // Equal words: integers/immediates are identical, but a shared float
        // pointer must still be checked because NaN is not identical to itself.
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 0xF);
        $asm->jne('rt_identical_true');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_identical_true');
        $asm->movRFromMem0(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::TYPE_FLOAT);
        $asm->je('rt_identical_float');
        $asm->jmp('rt_identical_true');
        $asm->label('rt_identical_ne');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_identical_false');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_identical_false');
        $asm->movImm(X64::RAX, 16);
        $asm->cmpRR(X64::RCX, X64::RAX);
        $asm->jb('rt_identical_false');
        $asm->cmpRR(X64::RDX, X64::RAX);
        $asm->jb('rt_identical_false');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->movRFromMem0(X64::R11, X64::RDX);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jne('rt_identical_false');
        $asm->cmpImm(X64::R10, Value::TYPE_FLOAT);
        $asm->je('rt_identical_float');
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_identical_false');
        $asm->subImm(X64::RSP, 40);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 40);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movImm(X64::R11, Value::TRUE_);
        $asm->raw("\x49\x0F\x45\xC3");  // cmovne rax, r11
        $asm->ret();
        $asm->label('rt_identical_float');
        // Float identity compares values (NaN is never identical to itself).
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::FLOAT_BITS_OFFSET);
        $asm->movRFromMem32(X64::R11, X64::RDX, Value::FLOAT_BITS_OFFSET);
        $asm->movqXmmFromR(X64::XMM0, X64::R10);
        $asm->movqXmmFromR(X64::XMM1, X64::R11);
        $asm->ucomisd(X64::XMM0, X64::XMM1);
        $asm->jp('rt_identical_false');
        $asm->jne('rt_identical_false');
        $asm->jmp('rt_identical_true');
        $asm->label('rt_identical_true');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();
        $asm->label('rt_identical_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();
    }

    /**
     * rt_str_to_int(RCX = tagged string) -> RAX = parsed signed int,
     * RDX = 1 when the whole string is numeric (optional whitespace and
     * sign allowed), else 0. Only volatile registers are touched.
     */
    private static function emitStrToInt(X64 $asm): void
    {
        $asm->label('rt_str_to_int');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);   // length
        $asm->lea(X64::R8, X64::RCX, 16);             // current pointer
        $asm->movRR(X64::R9, X64::R8);
        $asm->addRR(X64::R9, X64::R10);               // end pointer
        $asm->zero(X64::RCX);                         // accumulator
        $asm->zero(X64::R11);                         // flags: 1 neg, 2 hasdigit
        $asm->zero(X64::RDX);                         // numeric flag

        // Skip leading whitespace.
        $asm->label('rt_sti_ws1');
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jae('rt_sti_sign');
        $asm->movzxByteFromMem(X64::R10, X64::R8);
        $asm->cmpImm(X64::R10, 32); $asm->je('rt_sti_ws1n');
        $asm->cmpImm(X64::R10, 9);  $asm->je('rt_sti_ws1n');
        $asm->cmpImm(X64::R10, 10); $asm->je('rt_sti_ws1n');
        $asm->cmpImm(X64::R10, 13); $asm->je('rt_sti_ws1n');
        $asm->jmp('rt_sti_sign');
        $asm->label('rt_sti_ws1n');
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_sti_ws1');

        // Optional sign.
        $asm->label('rt_sti_sign');
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jae('rt_sti_digits');
        $asm->movzxByteFromMem(X64::R10, X64::R8);
        $asm->cmpImm(X64::R10, 45);
        $asm->jne('rt_sti_plus');
        $asm->orImm(X64::R11, 1);
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_sti_digits');
        $asm->label('rt_sti_plus');
        $asm->cmpImm(X64::R10, 43);
        $asm->jne('rt_sti_digits');
        $asm->addImm(X64::R8, 1);

        // Digits (value = value*10 + digit).
        $asm->label('rt_sti_digits');
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jae('rt_sti_after');
        $asm->movzxByteFromMem(X64::R10, X64::R8);
        $asm->cmpImm(X64::R10, 48);
        $asm->jl('rt_sti_after');
        $asm->cmpImm(X64::R10, 57);
        $asm->jg('rt_sti_after');
        $asm->orImm(X64::R11, 2);
        $asm->subImm(X64::R10, 48);

        // The result is re-tagged as a 63-bit integer by string-offset
        // callers. Reject values outside that signed range before multiply
        // and add, otherwise overflow can wrap a huge key into a valid offset.
        $asm->movImm(X64::RAX, 0x0666666666666666); // floor(2^62 / 10)
        $asm->cmpRR(X64::RCX, X64::RAX);
        $asm->ja('rt_sti_overflow');
        $asm->jne('rt_sti_accumulate');
        $asm->movRR(X64::RAX, X64::R11);
        $asm->andImm(X64::RAX, 1);
        $asm->je('rt_sti_positive_limit');
        $asm->cmpImm(X64::R10, 4); // negative limit is 2^62
        $asm->ja('rt_sti_overflow');
        $asm->jmp('rt_sti_accumulate');
        $asm->label('rt_sti_positive_limit');
        $asm->cmpImm(X64::R10, 3); // positive limit is 2^62 - 1
        $asm->ja('rt_sti_overflow');

        $asm->label('rt_sti_accumulate');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->shlImm(X64::RAX, 2);
        $asm->addRR(X64::RCX, X64::RAX);
        $asm->shlImm(X64::RCX, 1);
        $asm->addRR(X64::RCX, X64::R10);
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_sti_digits');

        // Require at least one digit; only trailing whitespace may follow.
        $asm->label('rt_sti_after');
        $asm->movRR(X64::RAX, X64::R11);
        $asm->andImm(X64::RAX, 2);
        $asm->je('rt_sti_done');
        $asm->label('rt_sti_ws2');
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jae('rt_sti_numeric');
        $asm->movzxByteFromMem(X64::R10, X64::R8);
        $asm->cmpImm(X64::R10, 32); $asm->je('rt_sti_ws2n');
        $asm->cmpImm(X64::R10, 9);  $asm->je('rt_sti_ws2n');
        $asm->cmpImm(X64::R10, 10); $asm->je('rt_sti_ws2n');
        $asm->cmpImm(X64::R10, 13); $asm->je('rt_sti_ws2n');
        $asm->jmp('rt_sti_done');
        $asm->label('rt_sti_ws2n');
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_sti_ws2');
        $asm->label('rt_sti_numeric');
        $asm->movImm(X64::RDX, 1);

        $asm->label('rt_sti_done');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->movRR(X64::R10, X64::R11);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_sti_ret');
        $asm->neg(X64::RAX);
        $asm->label('rt_sti_ret');
        $asm->ret();

        // Overflowed keys are not representable as tagged integers.
        $asm->label('rt_sti_overflow');
        $asm->zero(X64::RAX);
        $asm->zero(X64::RDX);
        $asm->ret();
    }

    /**
     * rt_compare(RCX = a, RDX = b) -> untagged signed RAX (-1/0/1).
     * Implements PHP 7.4 relational comparison for ints, numeric strings,
     * literals and lexicographic string comparison otherwise.
     */
    private static function emitCompare(X64 $asm): void
    {
        $asm->label('rt_compare');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        $asm->movToBp(-8, X64::RCX);    // original a
        $asm->movToBp(-16, X64::RDX);   // original b

        // Classify a: kind 0 numeric (double bits in -24), 1 string,
        // 2 bool/null immediate, 3 other heap pointer.
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_cmp_a_int');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->andImm(X64::RAX, 0xF);
        $asm->jne('rt_cmp_a_imm');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_cmp_a_imm');
        $asm->movRFromMem0(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::TYPE_FLOAT);
        $asm->je('rt_cmp_a_float');
        $asm->cmpImm(X64::RAX, Value::TYPE_STRING);
        $asm->je('rt_cmp_a_str');
        $asm->movImm(X64::RAX, 3);
        $asm->movToBp(-40, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movToBp(-24, X64::RAX);
        $asm->jmp('rt_cmp_class_b');

        $asm->label('rt_cmp_a_int');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->sarImm(X64::RAX, 1);
        $asm->cvtsi2sd(X64::XMM0, X64::RAX);
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-24, X64::R10);
        $asm->zero(X64::RAX);
        $asm->movToBp(-40, X64::RAX);
        $asm->jmp('rt_cmp_class_b');

        $asm->label('rt_cmp_a_float');
        $asm->movRFromMem32(X64::R10, X64::RCX, Value::FLOAT_BITS_OFFSET);
        $asm->movToBp(-24, X64::R10);
        $asm->zero(X64::RAX);
        $asm->movToBp(-40, X64::RAX);
        $asm->jmp('rt_cmp_class_b');

        $asm->label('rt_cmp_a_str');
        $asm->movImm(X64::RAX, 1);
        $asm->movToBp(-40, X64::RAX);
        $asm->jmp('rt_cmp_class_b');

        $asm->label('rt_cmp_a_imm');
        $asm->zero(X64::RAX);
        $asm->cmpImm(X64::RCX, Value::TRUE_);
        $asm->jne('rt_cmp_a_imm_store');
        $asm->movImm(X64::RAX, 1);
        $asm->label('rt_cmp_a_imm_store');
        $asm->cvtsi2sd(X64::XMM0, X64::RAX);
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-24, X64::R10);
        $asm->movImm(X64::RAX, 2);
        $asm->movToBp(-40, X64::RAX);

        // Classify b into -32 (double bits) and -48 (kind).
        $asm->label('rt_cmp_class_b');
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_cmp_b_int');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 0xF);
        $asm->jne('rt_cmp_b_imm');
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_cmp_b_imm');
        $asm->movRFromMem0(X64::RAX, X64::RDX);
        $asm->cmpImm(X64::RAX, Value::TYPE_FLOAT);
        $asm->je('rt_cmp_b_float');
        $asm->cmpImm(X64::RAX, Value::TYPE_STRING);
        $asm->je('rt_cmp_b_str');
        $asm->movImm(X64::RAX, 3);
        $asm->movToBp(-48, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_cmp_dispatch');

        $asm->label('rt_cmp_b_int');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->sarImm(X64::RAX, 1);
        $asm->cvtsi2sd(X64::XMM0, X64::RAX);
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-32, X64::R10);
        $asm->zero(X64::RAX);
        $asm->movToBp(-48, X64::RAX);
        $asm->jmp('rt_cmp_dispatch');

        $asm->label('rt_cmp_b_float');
        $asm->movRFromMem32(X64::R10, X64::RDX, Value::FLOAT_BITS_OFFSET);
        $asm->movToBp(-32, X64::R10);
        $asm->zero(X64::RAX);
        $asm->movToBp(-48, X64::RAX);
        $asm->jmp('rt_cmp_dispatch');

        $asm->label('rt_cmp_b_str');
        $asm->movImm(X64::RAX, 1);
        $asm->movToBp(-48, X64::RAX);
        $asm->jmp('rt_cmp_dispatch');

        $asm->label('rt_cmp_b_imm');
        $asm->zero(X64::RAX);
        $asm->cmpImm(X64::RDX, Value::TRUE_);
        $asm->jne('rt_cmp_b_imm_store');
        $asm->movImm(X64::RAX, 1);
        $asm->label('rt_cmp_b_imm_store');
        $asm->cvtsi2sd(X64::XMM0, X64::RAX);
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-32, X64::R10);
        $asm->movImm(X64::RAX, 2);
        $asm->movToBp(-48, X64::RAX);

        $asm->label('rt_cmp_dispatch');
        $asm->movRFromBp(X64::R10, -40);  // kindA
        $asm->movRFromBp(X64::R11, -48);  // kindB
        $asm->cmpImm(X64::R10, 2);
        $asm->je('rt_cmp_bool_case');
        $asm->cmpImm(X64::R11, 2);
        $asm->je('rt_cmp_bool_case');
        $asm->cmpImm(X64::R10, 1);
        $asm->jne('rt_cmp_maybe_b_str');
        $asm->cmpImm(X64::R11, 1);
        $asm->je('rt_cmp_both_str');
        // a string, b numeric: parse a.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_str_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-24, X64::R10);
        $asm->jmp('rt_cmp_do_num');

        $asm->label('rt_cmp_maybe_b_str');
        $asm->cmpImm(X64::R11, 1);
        $asm->jne('rt_cmp_do_num');
        // b string, a numeric: parse b.
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_str_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-32, X64::R10);
        $asm->jmp('rt_cmp_do_num');

        $asm->label('rt_cmp_both_str');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_str_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-24, X64::R10);
        $asm->movToBp(-56, X64::RDX);
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_str_to_double');
        $asm->addImm(X64::RSP, 32);
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-32, X64::R10);
        $asm->movToBp(-64, X64::RDX);
        $asm->movRFromBp(X64::RAX, -56);
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_cmp_lex');
        $asm->movRFromBp(X64::RAX, -64);
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_cmp_lex');

        $asm->label('rt_cmp_do_num');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movqXmmFromR(X64::XMM0, X64::R10);
        $asm->movRFromBp(X64::R10, -32);
        $asm->movqXmmFromR(X64::XMM1, X64::R10);
        $asm->ucomisd(X64::XMM0, X64::XMM1);
        $asm->jp('rt_cmp_unordered');
        $asm->jb('rt_cmp_neg');
        $asm->ja('rt_cmp_pos');
        $asm->zero(X64::RAX);
        $asm->jmp('rt_cmp_epilogue');
        $asm->label('rt_cmp_unordered');
        $asm->movImm(X64::RAX, 2);       // NaN sentinel: all comparisons false
        $asm->jmp('rt_cmp_epilogue');

        // Lexicographic byte comparison for two non-numeric strings.
        $asm->label('rt_cmp_lex');
        $asm->movRFromBp(X64::R8, -8);
        $asm->movRFromMem32(X64::RAX, X64::R8, 8);
        $asm->lea(X64::R8, X64::R8, 16);
        $asm->movRR(X64::R9, X64::R8);
        $asm->addRR(X64::R9, X64::RAX);
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromMem32(X64::RAX, X64::R10, 8);
        $asm->lea(X64::R10, X64::R10, 16);
        $asm->movRR(X64::R11, X64::R10);
        $asm->addRR(X64::R11, X64::RAX);
        $asm->label('rt_cmp_lex_loop');
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jae('rt_cmp_lex_aend');
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jae('rt_cmp_pos');
        $asm->movzxByteFromMem(X64::RCX, X64::R8);
        $asm->movzxByteFromMem(X64::RDX, X64::R10);
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->jl('rt_cmp_neg');
        $asm->jg('rt_cmp_pos');
        $asm->addImm(X64::R8, 1);
        $asm->addImm(X64::R10, 1);
        $asm->jmp('rt_cmp_lex_loop');
        $asm->label('rt_cmp_lex_aend');
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jb('rt_cmp_neg');
        $asm->zero(X64::RAX);
        $asm->jmp('rt_cmp_epilogue');

        // Null/bool operand handling (PHP converts to bool, except null vs
        // string which compares as an empty string).
        $asm->label('rt_cmp_bool_case');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->jne('rt_cmp_bool_check_bnull');
        $asm->movRFromBp(X64::R10, -48);
        $asm->cmpImm(X64::R10, 1);
        $asm->jne('rt_cmp_bool_conv');
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromMem32(X64::RDX, X64::RDX, 8);
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_cmp_zero');
        $asm->jmp('rt_cmp_neg');
        $asm->label('rt_cmp_bool_check_bnull');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->jne('rt_cmp_bool_conv');
        $asm->movRFromBp(X64::R10, -40);
        $asm->cmpImm(X64::R10, 1);
        $asm->jne('rt_cmp_bool_conv');
        $asm->movRFromBp(X64::RDX, -8);
        $asm->movRFromMem32(X64::RDX, X64::RDX, 8);
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_cmp_zero');
        $asm->jmp('rt_cmp_pos');
        $asm->label('rt_cmp_bool_conv');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_bool');
        $asm->addImm(X64::RSP, 32);
        $asm->zero(X64::R10);
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->jne('rt_cmp_bool_a_store');
        $asm->movImm(X64::R10, 1);
        $asm->label('rt_cmp_bool_a_store');
        $asm->movToBp(-72, X64::R10);
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_bool');
        $asm->addImm(X64::RSP, 32);
        $asm->zero(X64::R10);
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->jne('rt_cmp_bool_b_store');
        $asm->movImm(X64::R10, 1);
        $asm->label('rt_cmp_bool_b_store');
        $asm->movToBp(-80, X64::R10);
        $asm->movRFromBp(X64::RAX, -72);
        $asm->cvtsi2sd(X64::XMM0, X64::RAX);
        $asm->movqRFromXmm(X64::R10, X64::XMM0);
        $asm->movToBp(-24, X64::R10);
        $asm->movRFromBp(X64::RAX, -80);
        $asm->cvtsi2sd(X64::XMM1, X64::RAX);
        $asm->movqRFromXmm(X64::R10, X64::XMM1);
        $asm->movToBp(-32, X64::R10);
        $asm->jmp('rt_cmp_do_num');

        $asm->label('rt_cmp_zero');
        $asm->zero(X64::RAX);
        $asm->jmp('rt_cmp_epilogue');
        $asm->label('rt_cmp_neg');
        $asm->movImm(X64::RAX, -1);
        $asm->jmp('rt_cmp_epilogue');
        $asm->label('rt_cmp_pos');
        $asm->movImm(X64::RAX, 1);
        $asm->label('rt_cmp_epilogue');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_type_of(value in RCX) -> tagged int:
     * 0 null, 1 bool, 2 int, 3 string, 4 array, 5 object, 6 closure.
     */
    private static function emitTypeOf(X64 $asm): void
    {
        $asm->label('rt_type_of');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je('rt_type_of_null');
        $asm->cmpImm(X64::RAX, Value::UNDEF_);
        $asm->je('rt_type_of_null');
        $asm->cmpImm(X64::RAX, Value::TRUE_);
        $asm->je('rt_type_of_bool');
        $asm->cmpImm(X64::RAX, Value::FALSE_);
        $asm->je('rt_type_of_bool');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_type_of_int');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_type_of_null');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_type_of_null');
        $asm->movRFromMem0(X64::R10, X64::RAX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_type_of_string');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_type_of_array');
        $asm->cmpImm(X64::R10, Value::TYPE_OBJECT);
        $asm->je('rt_type_of_object');
        $asm->cmpImm(X64::R10, Value::TYPE_CLOSURE);
        $asm->je('rt_type_of_closure');
        $asm->cmpImm(X64::R10, Value::TYPE_FLOAT);
        $asm->je('rt_type_of_float');
        $asm->label('rt_type_of_null');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();
        $asm->label('rt_type_of_bool');
        $asm->movImm(X64::RAX, Value::encodeInt(1));
        $asm->ret();
        $asm->label('rt_type_of_int');
        $asm->movImm(X64::RAX, Value::encodeInt(2));
        $asm->ret();
        $asm->label('rt_type_of_string');
        $asm->movImm(X64::RAX, Value::encodeInt(3));
        $asm->ret();
        $asm->label('rt_type_of_array');
        $asm->movImm(X64::RAX, Value::encodeInt(4));
        $asm->ret();
        $asm->label('rt_type_of_object');
        $asm->movImm(X64::RAX, Value::encodeInt(5));
        $asm->ret();
        $asm->label('rt_type_of_closure');
        $asm->movImm(X64::RAX, Value::encodeInt(6));
        $asm->ret();
        $asm->label('rt_type_of_float');
        $asm->movImm(X64::RAX, Value::encodeInt(7));
        $asm->ret();
    }

    /**
     * rt_dim_get(target in RCX, key in RDX) -> value.
     * Handles arrays and byte-indexing of strings; everything else is null.
     */
    private static function emitDimGet(X64 $asm): void
    {
        $asm->label('rt_dim_get');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_dim_get_null');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_dim_get_null');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_dim_get_string');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_array_get');
        $asm->label('rt_dim_get_null');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
        $asm->label('rt_dim_get_string');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_dim_get_string_key_ready');
        // PHP accepts numeric string offsets such as $s['1'] and $s['-1'].
        // Convert only actual string values; other non-integer types keep the
        // existing empty-offset behavior.
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_dim_get_empty');
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_dim_get_empty');
        $asm->movRFromMem0(X64::R10, X64::RDX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_dim_get_empty');
        $asm->push(X64::R12);
        $asm->movRR(X64::R12, X64::RCX);
        $asm->movRR(X64::RCX, X64::RDX);
        $asm->call('rt_str_to_int');
        $asm->movRR(X64::RCX, X64::R12);
        $asm->pop(X64::R12);
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_dim_get_empty');
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->label('rt_dim_get_string_key_ready');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->sarImm(X64::R10, 1);
        $asm->movRFromMem32(X64::R11, X64::RCX, 8);
        // Negative offsets count from the end of the string (PHP 7.1+).
        $asm->testRR(X64::R10, X64::R10);
        $asm->jge('rt_dim_get_str_nonneg');
        $asm->addRR(X64::R10, X64::R11);
        $asm->label('rt_dim_get_str_nonneg');
        $asm->testRR(X64::R10, X64::R10);
        $asm->jl('rt_dim_get_empty');
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jae('rt_dim_get_empty');
        $asm->movRR(X64::RDX, X64::R10);
        $asm->shlImm(X64::RDX, 1);
        $asm->orImm(X64::RDX, 1);
        $asm->label('rt_dim_get_string_ok');
        $asm->movImm(X64::R8, Value::encodeInt(1));
        $asm->jmp('rt_str_slice');
        $asm->label('rt_dim_get_empty');
        $asm->lea(X64::RCX, X64::RCX, 16);
        $asm->movImm(X64::RDX, 0);
        $asm->jmp('rt_new_string');
    }

    /**
     * rt_dim_get_q(base in RCX, key in RDX) -> value or NULL_ when missing.
     * Used by ?? / ??= so an out-of-range string offset behaves as unset
     * instead of yielding the empty string a plain fetch returns.
     */
    private static function emitDimGetQ(X64 $asm): void
    {
        $asm->label('rt_dim_get_q');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_dim_get_q_null');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_dim_get_q_null');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_dim_get');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_dim_get_q_key_ready');
        // Keep ?? / isset consistent with ordinary string offset reads.
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_dim_get_q_null');
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_dim_get_q_null');
        $asm->movRFromMem0(X64::R10, X64::RDX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_dim_get_q_null');
        $asm->push(X64::R12);
        $asm->movRR(X64::R12, X64::RCX);
        $asm->movRR(X64::RCX, X64::RDX);
        $asm->call('rt_str_to_int');
        $asm->movRR(X64::RCX, X64::R12);
        $asm->pop(X64::R12);
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_dim_get_q_null');
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->label('rt_dim_get_q_key_ready');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->sarImm(X64::R10, 1);
        $asm->movRFromMem32(X64::R11, X64::RCX, 8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jge('rt_dim_get_q_nonneg');
        $asm->addRR(X64::R10, X64::R11);
        $asm->label('rt_dim_get_q_nonneg');
        $asm->testRR(X64::R10, X64::R10);
        $asm->jl('rt_dim_get_q_null');
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jae('rt_dim_get_q_null');
        $asm->movRR(X64::RDX, X64::R10);
        $asm->shlImm(X64::RDX, 1);
        $asm->orImm(X64::RDX, 1);
        $asm->movImm(X64::R8, Value::encodeInt(1));
        $asm->jmp('rt_str_slice');
        $asm->label('rt_dim_get_q_null');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
    }

    /**
     * rt_str_offset_set(str in RCX, key in RDX, value in R8) -> RAX new string.
     * PHP string offset assignment: writes the first byte of the string
     * form of value; out-of-range non-negative offsets pad with spaces;
     * negative offsets count from the end; invalid or empty values leave the
     * original string unchanged. Dispatched from rt_array_set when the base
     * is a string (rt_array_set would otherwise misinterpret the header).
     */
    private static function emitStrOffsetSet(X64 $asm): void
    {
        $asm->label('rt_str_offset_set');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 128);
        $asm->movToBp(-8, X64::RCX);             // string
        $asm->movToBp(-24, X64::R8);             // value

        // Resolve the offset: tagged int fast path, otherwise coerce (numeric
        // strings are accepted like PHP's array-key normalization).
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_sos_key_ready');
        $asm->movRR(X64::RCX, X64::RDX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_int_value');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_sos_noop');
        $asm->label('rt_sos_key_ready');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->sarImm(X64::R10, 1);
        $asm->movToBp(-32, X64::R10);

        // Remember whether coercion borrows an existing string or creates
        // a temporary. rt_to_string returns both forms with the same ABI.
        $asm->movRFromBp(X64::RCX, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_is_string_like');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-80, X64::RAX);

        // String form of the value; only its first byte is used.
        $asm->movRFromBp(X64::RCX, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_to_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-72, X64::RAX);
        // Coercion can fail if rt_new_string cannot allocate its result.
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_sos_noop_after_convert');
        $asm->movRFromMem32(X64::R10, X64::RAX, 8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_sos_noop_after_convert');
        $asm->movzxByteFromMem(X64::R10, X64::RAX, 16);
        $asm->movToBp(-56, X64::R10);

        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R11, X64::R10, 8);   // original length
        $asm->movToBp(-40, X64::R11);

        $asm->movRFromBp(X64::R10, -32);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jge('rt_sos_idx_nonneg');
        $asm->addRR(X64::R10, X64::R11);
        $asm->label('rt_sos_idx_nonneg');
        $asm->testRR(X64::R10, X64::R10);
        // Offset validation happens after value coercion; release a fresh
        // conversion string before returning the unchanged original value.
        $asm->jl('rt_sos_noop_after_convert');
        $asm->movToBp(-32, X64::R10);

        // newLen = max(origLen, idx + 1)
        $asm->movRR(X64::R10, X64::R10);
        $asm->addImm(X64::R10, 1);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_sos_len_ok');
        $asm->movRR(X64::R10, X64::R11);
        $asm->label('rt_sos_len_ok');
        $asm->movToBp(-48, X64::R10);

        // Allocate the fresh string object: [type][len][bytes..NUL][refs]
        $asm->movRR(X64::RCX, X64::R10);
        $asm->addImm(X64::RCX, 25);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        // Allocation can fail for an unrepresentably large string offset.
        // Return the original string and release any temporary coercion value.
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_sos_noop_after_convert');
        $asm->movToBp(-64, X64::RAX);
        $asm->movImm(X64::R10, Value::TYPE_STRING);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movRFromBp(X64::R10, -48);
        $asm->lea(X64::R11, X64::RAX, 8);
        $asm->movMem0FromR(X64::R11, X64::R10);

        $asm->lea(X64::RCX, X64::RAX, 16);       // dst bytes
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::RDX, X64::R10, 16);       // src bytes
        $asm->movRFromBp(X64::R8, -40);          // origLen
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_os_memcpy');
        $asm->addImm(X64::RSP, 32);

        // Pad spaces between the old end and the target offset.
        $asm->movRFromBp(X64::R10, -40);
        $asm->label('rt_sos_pad_loop');
        $asm->movRFromBp(X64::R11, -48);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_sos_pad_done');
        $asm->movRFromBp(X64::RAX, -64);
        $asm->lea(X64::RAX, X64::RAX, 16);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movByteImm(X64::RAX, 0, 32);
        $asm->addImm(X64::R10, 1);
        $asm->jmp('rt_sos_pad_loop');
        $asm->label('rt_sos_pad_done');

        // Store the replacement byte.
        $asm->movRFromBp(X64::RAX, -64);
        $asm->lea(X64::RAX, X64::RAX, 16);
        $asm->movRFromBp(X64::R10, -32);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movRFromBp(X64::RDX, -56);
        $asm->movByteFromDL(X64::RAX);

        // NUL terminator at bytes[newLen]. The raw lvalue writeback
        // transfers this fresh allocation directly into its destination slot,
        // so it must already carry that slot's initial owner (refs = 1).
        $asm->movRFromBp(X64::RAX, -64);
        $asm->movRFromBp(X64::R10, -48);
        $asm->lea(X64::R11, X64::RAX, 16);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movByteImm(X64::R11, 0, 0);
        $asm->movRFromBp(X64::RAX, -64);
        $asm->lea(X64::R11, X64::RAX, 17);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->movMem0FromR(X64::R11, X64::R10);

        // Release only strings created by rt_to_string. Existing strings,
        // including strings unboxed from reference boxes, remain borrowed.
        $asm->movRFromBp(X64::R10, -80);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_sos_result_ready');
        $asm->movRFromBp(X64::RCX, -72);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_sos_result_ready');
        $asm->movRFromBp(X64::RAX, -64);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // Invalid key / negative-after-adjust: unchanged string. This path
        // precedes coercion and therefore has no temporary to release.
        $asm->label('rt_sos_noop');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // Empty converted value: return unchanged string after releasing any
        // temporary created by rt_to_string.
        $asm->label('rt_sos_noop_after_convert');
        $asm->movRFromBp(X64::R10, -80);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_sos_noop_after_convert_done');
        $asm->movRFromBp(X64::RCX, -72);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_sos_noop_after_convert_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_str_slice(str in RCX, tagged start in RDX, tagged len in R8) -> str.
     * Non-negative range already clamped at both ends (safe on any input).
     */
    private static function emitStrSlice(X64 $asm): void
    {
        $asm->label('rt_str_slice');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->sarImm(X64::RAX, 1);
        $asm->movToBp(-16, X64::RAX);
        $asm->movRR(X64::RAX, X64::R8);
        $asm->sarImm(X64::RAX, 1);
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->movToBp(-32, X64::R10);

        $asm->movRFromBp(X64::RAX, -16);
        $asm->cmpImm(X64::RAX, 0);
        $asm->jge('rt_str_slice_start_nonneg');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-16, X64::RAX);
        $asm->label('rt_str_slice_start_nonneg');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movRFromBp(X64::R10, -32);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->jle('rt_str_slice_start_ok');
        $asm->movToBp(-16, X64::R10);
        $asm->label('rt_str_slice_start_ok');

        $asm->movRFromBp(X64::RAX, -24);
        $asm->cmpImm(X64::RAX, 0);
        $asm->jge('rt_str_slice_len_nonneg');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-24, X64::RAX);
        $asm->label('rt_str_slice_len_nonneg');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -16);
        $asm->subRR(X64::R10, X64::R11);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->jle('rt_str_slice_len_ok');
        $asm->movToBp(-24, X64::R10);
        $asm->label('rt_str_slice_len_ok');

        // Single-byte results come from the interned char table (no heap
        // allocation; the cached object carries refs = 1 so an in-place
        // string append on a copy still takes the copy-on-write path).
        $asm->movRFromBp(X64::RAX, -24);
        $asm->cmpImm(X64::RAX, 1);
        $asm->jne('rt_str_slice_alloc');
        $asm->movRFromBp(X64::R10, -8);
        $asm->lea(X64::R10, X64::R10, 16);
        $asm->movRFromBp(X64::R11, -16);
        $asm->addRR(X64::R10, X64::R11);                 // &s[start]
        $asm->movzxByteFromMem(X64::R11, X64::R10, 0);   // byte value
        $asm->leaRip(X64::R9, '__aot_char_table');
        $asm->movRR(X64::R8, X64::R11);
        $asm->shlImm(X64::R8, 3);
        $asm->addRR(X64::R9, X64::R8);                   // &table[byte]
        $asm->movRFromMem0(X64::RAX, X64::R9);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_str_slice_done');
        $asm->movToBp(-40, X64::R9);                     // save slot ptr across call
        $asm->movRR(X64::RCX, X64::R10);
        $asm->movImm(X64::RDX, 1);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        // Allocation failure returns NULL_; do not write the char-cache
        // metadata through that null result.
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_str_slice_done');
        $asm->lea(X64::R10, X64::RAX, 18);               // refs at 17+len(1)
        $asm->movImm(X64::R11, 0x20000000);
        $asm->movMem0FromR(X64::R10, X64::R11);
        $asm->movRFromBp(X64::R9, -40);
        $asm->movMem0FromR(X64::R9, X64::RAX);
        $asm->jmp('rt_str_slice_done');
        $asm->label('rt_str_slice_alloc');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->lea(X64::RCX, X64::RCX, 16);
        $asm->movRFromBp(X64::R10, -16);
        $asm->addRR(X64::RCX, X64::R10);
        $asm->movRFromBp(X64::RDX, -24);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_str_slice_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_pow(tagged base in RCX, tagged exponent in RDX) -> tagged RAX.
     * Integer exponentiation by repeated multiplication. A negative exponent
     * would produce a float in PHP, which this runtime does not represent,
     * so it yields 0 (documented approximation).
     */
    private static function emitPow(X64 $asm): void
    {
        $asm->label('rt_pow');
        $asm->jmp('rt_pow_num');
    }

    /** rt_ord(str in RCX) -> tagged int of first byte (0 for empty). */
    /**
     * rt_byte(RCX=string, RDX=tagged index) -> tagged int byte value (0..255),
     * or 0 when out of range / non-string. Avoids the rt_dim_get + ord()
     * two-call path (which interned a 1-byte string object per character)
     * for byte-oriented scanners such as the native tokenizer.
     */
    private static function emitByte(X64 $asm): void
    {
        $asm->label('rt_byte');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_byte_zero');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_byte_zero');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_byte_zero');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->sarImm(X64::R10, 1);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jl('rt_byte_zero');
        $asm->movRFromMem32(X64::R11, X64::RCX, 8);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_byte_zero');
        $asm->lea(X64::R11, X64::RCX, 16);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movzxByteFromMem(X64::RAX, X64::R11, 0);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_byte_zero');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();
    }

    private static function emitOrd(X64 $asm): void
    {
        $asm->label('rt_ord');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_ord_empty');
        $asm->movzxByteFromMem(X64::RAX, X64::RCX, 16);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_ord_empty');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();
    }

    /** rt_chr(tagged code in RCX) -> tagged one-byte string. */
    private static function emitChr(X64 $asm): void
    {
        // rt_chr returns an interned single-byte string from __aot_char_table:
        // the byte-wise scanner / machine-code emitter calls chr() millions of
        // times, and a fresh 32-byte allocation each time dominated heap use.
        $asm->label('rt_chr');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->sarImm(X64::RAX, 1);
        $asm->andImm(X64::RAX, 0xFF);
        $asm->movToBp(-8, X64::RAX);             // byte
        $asm->leaRip(X64::R9, '__aot_char_table');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->shlImm(X64::R10, 3);
        $asm->addRR(X64::R9, X64::R10);
        $asm->movToBp(-16, X64::R9);             // slot ptr
        $asm->movRFromMem0(X64::RAX, X64::R9);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_chr_done');
        $asm->movImm(X64::RCX, 32);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_chr_done');
        $asm->movToBp(-24, X64::RAX);
        $asm->movImm(X64::R10, Value::TYPE_STRING);
        $asm->movMem0FromR(X64::RAX, X64::R10);
        $asm->movImm(X64::R10, 1);
        $asm->lea(X64::R11, X64::RAX, 8);
        $asm->movMem0FromR(X64::R11, X64::R10);  // len = 1
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movRFromBp(X64::RDX, -8);
        $asm->lea(X64::R11, X64::RAX, 16);
        $asm->movByteFromDL(X64::R11);           // text byte
        $asm->movRFromBp(X64::RAX, -24);
        $asm->lea(X64::R11, X64::RAX, 17);
        $asm->movByteImm(X64::R11, 0, 0);        // NUL
        // Huge refs keeps rt_append2 from mutating the interned string.
        $asm->lea(X64::R11, X64::RAX, 18);
        $asm->movImm(X64::R10, 0x20000000);
        $asm->movMem0FromR(X64::R11, X64::R10);
        $asm->movRFromBp(X64::R9, -16);
        $asm->movRFromBp(X64::RAX, -24);
        $asm->movMem0FromR(X64::R9, X64::RAX);
        $asm->label('rt_chr_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    // ---------------------------------------------------------------------
    // Native file I/O helpers (kernel32). All take/return tagged values.
    //
    // CreateFileA(HANDLE): RCX=name(char*), RDX=access, R8=share, R9=NULL,
    //   [rsp+32]=creationDisposition, [rsp+40]=flags, [rsp+48]=hTemplate.
    // A framed helper has RSP=rbp-N at the call site, so the 5th stack arg
    // lives at [rsp+32] (the 32-byte shadow occupies [rsp+0..31]).
    // We reserve 96 bytes: 32 shadow + 24 stack args + 40 locals, keeping
    // RSP 16-byte aligned at each CALL (entry RSP==8, push rbp -> 0, sub 96 -> 0).
    // Tagged strings store bytes at obj+16, NUL-terminated -> usable as char*.
    // ---------------------------------------------------------------------
    /** Linux syscall implementations of file I/O, argv reconstruction and getcwd. */
    private static function emitFileIOLinux(X64 $asm): void
    {
        // ---- rt_cstrlen(RCX=char*) -> RAX=length ----
        $asm->label('rt_cstrlen');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 16);
        $asm->movToBp(-8, X64::RCX);
        $asm->zero(X64::RAX);
        $asm->label('rt_cstrlen_loop');
        $asm->movRFromBp(X64::R11, -8);
        $asm->addRR(X64::R11, X64::RAX);
        $asm->movzxByteFromMem(X64::R10, X64::R11, 0);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_cstrlen_done');
        $asm->addImm(X64::RAX, 1);
        $asm->jmp('rt_cstrlen_loop');
        $asm->label('rt_cstrlen_done');
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        // ---- rt_cmdline() -> tagged string joined from saved argv ----
        // Each argv[i] that contains a space, tab or quote is wrapped in
        // double quotes before joining, so the Stdlib argv() re-parser (the
        // Windows GetCommandLineA-style tokenizer) reconstructs the original
        // argument verbatim instead of splitting a space-containing path into
        // two bogus arguments.
        $asm->label('rt_cmdline');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 96);
        $asm->leaRip(X64::R10, '__aot_argc'); $asm->movRFromMem0(X64::R10, X64::R10); $asm->movToBp(-8, X64::R10);
        $asm->leaRip(X64::R10, '__aot_argv'); $asm->movRFromMem0(X64::R10, X64::R10); $asm->movToBp(-16, X64::R10);
        $asm->zero(X64::R10); $asm->movToBp(-24, X64::R10);   // total
        $asm->zero(X64::R10); $asm->movToBp(-32, X64::R10);   // i
        $asm->label('rt_cmdline_len');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -8);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jae('rt_cmdline_len_done');
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_cmdline_len_nosep');
        $asm->movRFromBp(X64::R10, -24); $asm->addImm(X64::R10, 1); $asm->movToBp(-24, X64::R10);
        $asm->label('rt_cmdline_len_nosep');
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 3);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::R10);        // argv[i]
        $asm->subImm(X64::RSP, 32); $asm->call('rt_cstrlen'); $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-88, X64::RAX);                   // arglen
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 3);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::R10);        // argv[i]
        $asm->subImm(X64::RSP, 32); $asm->call('rt_cmdline_needq'); $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-96, X64::RAX);                   // needq (0/1)
        $asm->movRFromBp(X64::R10, -24);                // total
        $asm->movRFromBp(X64::R11, -88);                // arglen
        $asm->addRR(X64::R10, X64::R11);
        $asm->movRFromBp(X64::R11, -96);                // needq
        $asm->shlImm(X64::R11, 1);                      // needq*2
        $asm->addRR(X64::R10, X64::R11);
        $asm->movToBp(-24, X64::R10);
        $asm->movRFromBp(X64::R10, -32); $asm->addImm(X64::R10, 1); $asm->movToBp(-32, X64::R10);
        $asm->jmp('rt_cmdline_len');
        $asm->label('rt_cmdline_len_done');
        $asm->movRFromBp(X64::RCX, -24); $asm->addImm(X64::RCX, 1);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_alloc'); $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-40, X64::RAX);                   // buffer
        $asm->zero(X64::R10); $asm->movToBp(-32, X64::R10);   // i = 0
        $asm->zero(X64::R10); $asm->movToBp(-48, X64::R10);   // pos = 0
        $asm->label('rt_cmdline_copy');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -8);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jae('rt_cmdline_copy_done');
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_cmdline_c_nosep');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -48);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movByteImm(X64::R10, 0, 32);
        $asm->movRFromBp(X64::R10, -48); $asm->addImm(X64::R10, 1); $asm->movToBp(-48, X64::R10);
        $asm->label('rt_cmdline_c_nosep');
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 3);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::R10);        // argv[i]
        $asm->subImm(X64::RSP, 32); $asm->call('rt_cmdline_needq'); $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-96, X64::RAX);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_cmdline_c_noq');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -48);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movByteImm(X64::R10, 0, 0x22);           // opening quote
        $asm->movRFromBp(X64::R10, -48); $asm->addImm(X64::R10, 1); $asm->movToBp(-48, X64::R10);
        $asm->label('rt_cmdline_c_noq');
        $asm->movRFromBp(X64::R10, -16);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 3);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movRFromMem0(X64::R10, X64::R10);          // argv[i]
        $asm->movToBp(-56, X64::R10);                    // src
        $asm->label('rt_cmdline_ch');
        $asm->movRFromBp(X64::R10, -56);
        $asm->movzxByteFromMem(X64::R11, X64::R10, 0);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_cmdline_ch_done');
        $asm->movRR(X64::RAX, X64::R11);
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R9, -48);
        $asm->addRR(X64::R10, X64::R9);
        $asm->movByteFromAl(X64::R10, 0);
        $asm->movRFromBp(X64::R10, -48); $asm->addImm(X64::R10, 1); $asm->movToBp(-48, X64::R10);
        $asm->movRFromBp(X64::R10, -56); $asm->addImm(X64::R10, 1); $asm->movToBp(-56, X64::R10);
        $asm->jmp('rt_cmdline_ch');
        $asm->label('rt_cmdline_ch_done');
        $asm->movRFromBp(X64::R10, -96);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_cmdline_c_next');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -48);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movByteImm(X64::R10, 0, 0x22);           // closing quote
        $asm->movRFromBp(X64::R10, -48); $asm->addImm(X64::R10, 1); $asm->movToBp(-48, X64::R10);
        $asm->label('rt_cmdline_c_next');
        $asm->movRFromBp(X64::R10, -32); $asm->addImm(X64::R10, 1); $asm->movToBp(-32, X64::R10);
        $asm->jmp('rt_cmdline_copy');
        $asm->label('rt_cmdline_copy_done');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -24);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movByteImm(X64::R10, 0, 0);
        $asm->movRFromBp(X64::RCX, -40);
        $asm->movRFromBp(X64::RDX, -24);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_new_string'); $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        // ---- rt_cmdline_needq(RCX=char*) -> RAX = 1 if arg needs quoting ----
        // True when the argument contains a space, tab or double quote, which
        // the Stdlib argv() tokenizer would otherwise treat as a separator.
        $asm->label('rt_cmdline_needq');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->label('rt_cmdline_needq_loop');
        $asm->movzxByteFromMem(X64::RAX, X64::R10, 0);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_cmdline_needq_no');
        $asm->cmpImm(X64::RAX, 0x20);
        $asm->je('rt_cmdline_needq_yes');
        $asm->cmpImm(X64::RAX, 0x09);
        $asm->je('rt_cmdline_needq_yes');
        $asm->cmpImm(X64::RAX, 0x22);
        $asm->je('rt_cmdline_needq_yes');
        $asm->addImm(X64::R10, 1);
        $asm->jmp('rt_cmdline_needq_loop');
        $asm->label('rt_cmdline_needq_no');
        $asm->zero(X64::RAX);
        $asm->ret();
        $asm->label('rt_cmdline_needq_yes');
        $asm->movImm(X64::RAX, 1);
        $asm->ret();

        // ---- rt_file_read(RCX=path) -> tagged string | FALSE_ ----
        $asm->label('rt_file_read');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movImm(X64::RAX, 257); $asm->movImm(X64::RDI, -100);
        $asm->movRR(X64::RSI, X64::RCX); $asm->addImm(X64::RSI, 16);
        $asm->zero(X64::RDX); $asm->zero(X64::R10);
        $asm->syscall();
        $asm->movToBp(-16, X64::RAX);
        $asm->testRR(X64::RAX, X64::RAX); $asm->jl('rt_file_read_fail');
        $asm->movRR(X64::RDI, X64::RAX); $asm->zero(X64::RSI); $asm->movImm(X64::RDX, 2); $asm->movImm(X64::RAX, 8); $asm->syscall();
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromBp(X64::RDI, -16); $asm->zero(X64::RSI); $asm->zero(X64::RDX); $asm->movImm(X64::RAX, 8); $asm->syscall();
        $asm->movRFromBp(X64::RCX, -24); $asm->addImm(X64::RCX, 1);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_alloc'); $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-32, X64::RAX);
        $asm->movRFromBp(X64::RDI, -16); $asm->movRR(X64::RSI, X64::RAX); $asm->movRFromBp(X64::RDX, -24); $asm->movImm(X64::RAX, 0); $asm->syscall();
        $asm->movRFromBp(X64::RDI, -16); $asm->movImm(X64::RAX, 3); $asm->syscall();
        $asm->movRFromBp(X64::R10, -32); $asm->movRFromBp(X64::R11, -24); $asm->addRR(X64::R10, X64::R11); $asm->movByteImm(X64::R10, 0, 0);
        $asm->movRFromBp(X64::RCX, -32); $asm->movRFromBp(X64::RDX, -24);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_new_string'); $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();
        $asm->label('rt_file_read_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        // ---- rt_file_write(RCX=path, RDX=data) -> tagged bytes | FALSE_ ----
        $asm->label('rt_file_write');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX); $asm->movToBp(-16, X64::RDX);
        $asm->movImm(X64::RAX, 257); $asm->movImm(X64::RDI, -100);
        $asm->movRR(X64::RSI, X64::RCX); $asm->addImm(X64::RSI, 16);
        $asm->movImm(X64::RDX, 0x241); $asm->movImm(X64::R10, 0x1A4);
        $asm->syscall();
        $asm->movToBp(-24, X64::RAX);
        $asm->testRR(X64::RAX, X64::RAX); $asm->jl('rt_file_write_fail');
        $asm->movRR(X64::RDI, X64::RAX);
        $asm->movRFromBp(X64::RSI, -16); $asm->addImm(X64::RSI, 16);
        $asm->movRFromBp(X64::R10, -16); $asm->movRFromMem32(X64::RDX, X64::R10, 8);
        $asm->movImm(X64::RAX, 1); $asm->syscall();
        $asm->movToBp(-32, X64::RAX);
        $asm->movRFromBp(X64::RDI, -24); $asm->movImm(X64::RAX, 3); $asm->syscall();
        $asm->movRFromBp(X64::RAX, -32); $asm->shlImm(X64::RAX, 1); $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();
        $asm->label('rt_file_write_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        // ---- rt_file_exists(RCX=path) -> tagged bool ----
        $asm->label('rt_file_exists');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 48);
        $asm->movImm(X64::RAX, 257); $asm->movImm(X64::RDI, -100);
        $asm->movRR(X64::RSI, X64::RCX); $asm->addImm(X64::RSI, 16);
        $asm->zero(X64::RDX); $asm->zero(X64::R10);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX); $asm->jl('rt_file_exists_not');
        $asm->movRR(X64::RDI, X64::RAX); $asm->movImm(X64::RAX, 3); $asm->syscall();
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();
        $asm->label('rt_file_exists_not');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        // ---- rt_file_size(RCX=path) -> tagged int | FALSE_ ----
        $asm->label('rt_file_size');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 48);
        $asm->movImm(X64::RAX, 257); $asm->movImm(X64::RDI, -100);
        $asm->movRR(X64::RSI, X64::RCX); $asm->addImm(X64::RSI, 16);
        $asm->zero(X64::RDX); $asm->zero(X64::R10);
        $asm->syscall();
        $asm->movToBp(-8, X64::RAX);
        $asm->testRR(X64::RAX, X64::RAX); $asm->jl('rt_file_size_fail');
        $asm->movRR(X64::RDI, X64::RAX); $asm->zero(X64::RSI); $asm->movImm(X64::RDX, 2); $asm->movImm(X64::RAX, 8); $asm->syscall();
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::RDI, -8); $asm->movImm(X64::RAX, 3); $asm->syscall();
        $asm->movRFromBp(X64::RAX, -16); $asm->shlImm(X64::RAX, 1); $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();
        $asm->label('rt_file_size_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        // ---- rt_cwd() -> tagged string | FALSE_ ----
        $asm->label('rt_cwd');
        $asm->push(X64::RBP); $asm->movRR(X64::RBP, X64::RSP); $asm->subImm(X64::RSP, 4128);
        $asm->movRR(X64::RDI, X64::RBP); $asm->subImm(X64::RDI, 4096);
        $asm->movImm(X64::RSI, 4096);
        $asm->movImm(X64::RAX, 79);
        $asm->syscall();
        $asm->testRR(X64::RAX, X64::RAX); $asm->jl('rt_cwd_fail');
        // getcwd returns the buffer pointer on success, NOT a length; measure
        // the NUL-terminated string explicitly before wrapping it.
        $asm->movRR(X64::RCX, X64::RBP); $asm->subImm(X64::RCX, 4096);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_cstrlen'); $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->movRR(X64::RCX, X64::RBP); $asm->subImm(X64::RCX, 4096);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_new_string'); $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();
        $asm->label('rt_cwd_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->movRR(X64::RSP, X64::RBP); $asm->pop(X64::RBP); $asm->ret();

        self::emitRealpathLinux($asm);
    }

    /**
     * rt_realpath(RCX=tagged path) -> tagged absolute normalized path, or the
     * input path on failure. Equivalent in spirit to the PE backend's
     * GetFullPathNameA: makes the path absolute and resolves '.', '..' and
     * repeated '/' textually. It does not require the path to exist and does
     * not resolve symlinks (the compiler only needs canonicalization).
     */
    private static function emitRealpathLinux(X64 $asm): void
    {
        $asm->label('rt_realpath');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 160);
        $asm->movToBp(-8, X64::RCX);                     // path obj
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);     // pathlen
        $asm->movToBp(-88, X64::R10);                    // pathlen
        $asm->lea(X64::R11, X64::RCX, 16);               // path bytes
        $asm->movToBp(-16, X64::R11);                    // src (tentative)
        $asm->movToBp(-24, X64::R10);                    // srclen (tentative)
        $asm->movzxByteFromMem(X64::RAX, X64::R11, 0);
        $asm->cmpImm(X64::RAX, 0x2F);                    // '/'
        $asm->je('rt_rp_alloc_out');

        // Relative: build "cwd + '/' + path" into a fresh buffer.
        $asm->subImm(X64::RSP, 32); $asm->call('rt_cwd'); $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-64, X64::RAX);                    // cwd obj | FALSE_
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_rp_fallback');
        $asm->movRFromMem0(X64::R10, X64::RAX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_rp_fallback');
        $asm->movRFromMem32(X64::R10, X64::RAX, 8);      // cwdlen
        $asm->movRFromBp(X64::R11, -88);                 // pathlen
        $asm->addRR(X64::R10, X64::R11);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-24, X64::R10);                    // srclen = cwdlen+1+pathlen
        $asm->addImm(X64::R10, 1);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_alloc'); $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-16, X64::RAX);                    // src buffer
        $asm->movRFromBp(X64::R10, -64);                 // cwd obj
        $asm->movRFromMem32(X64::R11, X64::R10, 8);      // cwdlen
        $asm->movToBp(-72, X64::R11);
        $asm->lea(X64::R11, X64::R10, 16);               // cwd bytes
        $asm->zero(X64::R8);                             // k
        $asm->label('rt_rp_cpycwd');
        $asm->movRFromBp(X64::R10, -72);                 // cwdlen
        $asm->cmpRR(X64::R8, X64::R10);
        $asm->jae('rt_rp_cpycwd_done');
        $asm->movRR(X64::R9, X64::R8);
        $asm->addRR(X64::R9, X64::R11);                  // &cwd[k]
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
        $asm->movRFromBp(X64::R9, -16);                  // src
        $asm->addRR(X64::R9, X64::R8);                   // &src[k]
        $asm->movByteFromAl(X64::R9, 0);
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_rp_cpycwd');
        $asm->label('rt_rp_cpycwd_done');
        $asm->movRFromBp(X64::R9, -16);                  // src
        $asm->movRFromBp(X64::R10, -72);                 // cwdlen
        $asm->addRR(X64::R9, X64::R10);                  // &src[cwdlen]
        $asm->movByteImm(X64::R9, 0, 0x2F);              // '/'
        $asm->zero(X64::R8);                             // k
        $asm->label('rt_rp_cpypath');
        $asm->movRFromBp(X64::R10, -88);                 // pathlen
        $asm->cmpRR(X64::R8, X64::R10);
        $asm->jae('rt_rp_cpypath_done');
        $asm->movRFromBp(X64::R11, -8);                  // path obj
        $asm->lea(X64::R11, X64::R11, 16);               // path bytes
        $asm->movRR(X64::R9, X64::R8);
        $asm->addRR(X64::R9, X64::R11);                  // &path[k]
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
        $asm->movRFromBp(X64::R11, -72);                 // cwdlen
        $asm->addImm(X64::R11, 1);
        $asm->addRR(X64::R11, X64::R8);                  // cwdlen+1+k
        $asm->movRFromBp(X64::R9, -16);                  // src
        $asm->addRR(X64::R9, X64::R11);                  // &src[cwdlen+1+k]
        $asm->movByteFromAl(X64::R9, 0);
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_rp_cpypath');
        $asm->label('rt_rp_cpypath_done');

        // Allocate output, seed with root '/', then normalize.
        $asm->label('rt_rp_alloc_out');
        $asm->movRFromBp(X64::R10, -24);                 // srclen
        $asm->addImm(X64::R10, 1);
        $asm->movRR(X64::RCX, X64::R10);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_alloc'); $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-32, X64::RAX);                    // out
        $asm->movByteImm(X64::RAX, 0, 0x2F);             // out[0] = '/'
        $asm->movImm(X64::R10, 1);
        $asm->movToBp(-40, X64::R10);                    // outlen = 1
        $asm->zero(X64::R10);
        $asm->movToBp(-48, X64::R10);                    // i = 0

        // Skip run of slashes.
        $asm->label('rt_rp_norm');
        $asm->movRFromBp(X64::R10, -48);                 // i
        $asm->movRFromBp(X64::R11, -24);                 // srclen
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jae('rt_rp_end');
        $asm->movRFromBp(X64::R11, -16);                 // src
        $asm->addRR(X64::R11, X64::R10);                 // &src[i]
        $asm->movzxByteFromMem(X64::RAX, X64::R11, 0);
        $asm->cmpImm(X64::RAX, 0x2F);
        $asm->jne('rt_rp_comp');
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-48, X64::R10);
        $asm->jmp('rt_rp_norm');

        // Component [start, i).
        $asm->label('rt_rp_comp');
        $asm->movToBp(-56, X64::R10);                    // start = i
        $asm->label('rt_rp_compscan');
        $asm->movRFromBp(X64::R10, -48);                 // i
        $asm->movRFromBp(X64::R11, -24);                 // srclen
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jae('rt_rp_compdone');
        $asm->movRFromBp(X64::R11, -16);                 // src
        $asm->addRR(X64::R11, X64::R10);
        $asm->movzxByteFromMem(X64::RAX, X64::R11, 0);
        $asm->cmpImm(X64::RAX, 0x2F);
        $asm->je('rt_rp_compdone');
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-48, X64::R10);
        $asm->jmp('rt_rp_compscan');
        $asm->label('rt_rp_compdone');
        $asm->movRFromBp(X64::R10, -48);                 // i
        $asm->movRFromBp(X64::R11, -56);                 // start
        $asm->subRR(X64::R10, X64::R11);                 // comp_len
        $asm->movToBp(-80, X64::R10);
        $asm->cmpImm(X64::R10, 1);
        $asm->jne('rt_rp_dotdot');
        $asm->movRFromBp(X64::R11, -56);
        $asm->movRFromBp(X64::R9, -16);
        $asm->addRR(X64::R9, X64::R11);                  // &src[start]
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
        $asm->cmpImm(X64::RAX, 0x2E);                    // '.'
        $asm->jne('rt_rp_append');
        $asm->jmp('rt_rp_norm');                         // skip "."
        $asm->label('rt_rp_dotdot');
        $asm->cmpImm(X64::R10, 2);
        $asm->jne('rt_rp_append');
        $asm->movRFromBp(X64::R11, -56);
        $asm->movRFromBp(X64::R9, -16);
        $asm->addRR(X64::R9, X64::R11);
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
        $asm->cmpImm(X64::RAX, 0x2E);
        $asm->jne('rt_rp_append');
        $asm->addImm(X64::R9, 1);
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
        $asm->cmpImm(X64::RAX, 0x2E);
        $asm->jne('rt_rp_append');
        $asm->jmp('rt_rp_pop');

        // Pop the last component from the output ("..").
        $asm->label('rt_rp_pop');
        $asm->movRFromBp(X64::R10, -40);                 // outlen
        $asm->cmpImm(X64::R10, 1);
        $asm->jle('rt_rp_norm');
        $asm->subImm(X64::R10, 1);
        $asm->movToBp(-40, X64::R10);
        $asm->label('rt_rp_popback');
        $asm->movRFromBp(X64::R10, -40);
        $asm->cmpImm(X64::R10, 1);
        $asm->jle('rt_rp_norm');
        $asm->movRFromBp(X64::R11, -32);                 // out
        $asm->addRR(X64::R11, X64::R10);
        $asm->subImm(X64::R11, 1);                       // &out[outlen-1]
        $asm->movzxByteFromMem(X64::RAX, X64::R11, 0);
        $asm->cmpImm(X64::RAX, 0x2F);
        $asm->je('rt_rp_norm');
        $asm->subImm(X64::R10, 1);
        $asm->movToBp(-40, X64::R10);
        $asm->jmp('rt_rp_popback');

        // Append component to output.
        $asm->label('rt_rp_append');
        $asm->movRFromBp(X64::R10, -40);                 // outlen
        $asm->movRFromBp(X64::R11, -32);                 // out
        $asm->movRR(X64::R9, X64::R11);
        $asm->addRR(X64::R9, X64::R10);
        $asm->subImm(X64::R9, 1);                        // &out[outlen-1]
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
        $asm->cmpImm(X64::RAX, 0x2F);
        $asm->je('rt_rp_appendcopy');
        $asm->movByteImm(X64::R9, 1, 0x2F);              // out[outlen] = '/'
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-40, X64::R10);
        $asm->label('rt_rp_appendcopy');
        $asm->zero(X64::R8);                             // k
        $asm->label('rt_rp_copyk');
        $asm->movRFromBp(X64::R10, -80);                 // comp_len
        $asm->cmpRR(X64::R8, X64::R10);
        $asm->jae('rt_rp_copydone');
        $asm->movRFromBp(X64::R9, -56);                  // start
        $asm->addRR(X64::R9, X64::R8);                   // start+k
        $asm->movRFromBp(X64::R10, -16);                 // src
        $asm->addRR(X64::R10, X64::R9);                  // &src[start+k]
        $asm->movzxByteFromMem(X64::RAX, X64::R10, 0);
        $asm->movRFromBp(X64::R11, -32);                 // out
        $asm->movRFromBp(X64::R9, -40);                  // outlen
        $asm->addRR(X64::R11, X64::R9);                  // out+outlen
        $asm->addRR(X64::R11, X64::R8);                  // out+outlen+k
        $asm->movByteFromAl(X64::R11, 0);
        $asm->addImm(X64::R8, 1);
        $asm->jmp('rt_rp_copyk');
        $asm->label('rt_rp_copydone');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -80);                 // comp_len
        $asm->addRR(X64::R10, X64::R11);
        $asm->movToBp(-40, X64::R10);
        $asm->jmp('rt_rp_norm');

        $asm->label('rt_rp_end');
        $asm->movRFromBp(X64::R10, -32);                 // out
        $asm->movRFromBp(X64::R11, -40);                 // outlen
        $asm->addRR(X64::R10, X64::R11);                 // &out[outlen]
        $asm->movByteImm(X64::R10, 0, 0);                // NUL
        $asm->movRFromBp(X64::RCX, -32);
        $asm->movRFromBp(X64::RDX, -40);
        $asm->subImm(X64::RSP, 32); $asm->call('rt_new_string'); $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_rp_fallback');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * OS descriptor readiness helpers used by EventLoop's real I/O polling:
     *   rt_fd_open_read(tagged path in RCX) -> tagged descriptor | FALSE_
     *   rt_fd_close(tagged descriptor in RCX) -> tagged bool
     *   rt_fd_poll_read(tagged descriptor in RCX, tagged timeoutMs in RDX)
     *       -> tagged bool (non-blocking when timeoutMs is 0)
     * ELF uses openat/close/poll syscalls; PE uses CreateFileA/CloseHandle/
     * WaitForSingleObject. Descriptors are tagged integers.
     */
    private static function emitPollIO(X64 $asm): void
    {
        $asm->label('rt_fd_open_read');
        if (self::$target === 'elf') {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 64);
            $asm->movImm(X64::RAX, 257);          // SYS_openat
            $asm->movImm(X64::RDI, -100);         // AT_FDCWD
            $asm->lea(X64::RSI, X64::RCX, 16);    // path bytes
            $asm->zero(X64::RDX);                 // O_RDONLY
            $asm->zero(X64::R10);                 // mode
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_fd_open_read_fail_elf');
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label('rt_fd_open_read_fail_elf');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        } else {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 96);
            $asm->movRR(X64::R10, X64::RCX);
            $asm->lea(X64::RCX, X64::R10, 16);
            $asm->movImm(X64::RDX, 0x80000000);   // GENERIC_READ
            $asm->movImm(X64::R8, 1);             // FILE_SHARE_READ
            $asm->zero(X64::R9);
            $asm->movImm(X64::R10, 3);            // OPEN_EXISTING
            $asm->movToRsp32(32, X64::R10);
            $asm->movImm(X64::R10, 0x80);         // FILE_ATTRIBUTE_NORMAL
            $asm->movToRsp32(40, X64::R10);
            $asm->zero(X64::R10);
            $asm->movToRsp32(48, X64::R10);
            $asm->callIndirectRip('CreateFileA');
            $asm->movImm(X64::R10, -1);
            $asm->cmpRR(X64::RAX, X64::R10);
            $asm->je('rt_fd_open_read_fail_pe');
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_open_read_fail_pe');
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label('rt_fd_open_read_fail_pe');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }

        $asm->label('rt_fd_close');
        if (self::$target === 'elf') {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 64);
            $asm->movRR(X64::R10, X64::RCX);
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_fd_close_fail_elf');
            $asm->movRR(X64::RAX, X64::R10);
            $asm->andImm(X64::RAX, 1);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_close_fail_elf');
            $asm->movRR(X64::RDI, X64::R10);
            $asm->subImm(X64::RDI, 1);
            $asm->sarImm(X64::RDI, 1);
            $asm->movImm(X64::RAX, 3);            // SYS_close
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_fd_close_fail_elf');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label('rt_fd_close_fail_elf');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        } else {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 96);
            $asm->movRR(X64::R10, X64::RCX);
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_fd_close_fail_pe');
            $asm->movRR(X64::RAX, X64::R10);
            $asm->andImm(X64::RAX, 1);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_close_fail_pe');
            $asm->movRR(X64::RCX, X64::R10);
            $asm->subImm(X64::RCX, 1);
            $asm->sarImm(X64::RCX, 1);
            $asm->callIndirectRip('CloseHandle');
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_close_fail_pe');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label('rt_fd_close_fail_pe');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }

        $asm->label('rt_fd_poll_read');
        if (self::$target === 'elf') {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 64);
            $asm->movRR(X64::R10, X64::RCX);
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_fd_poll_read_fail');
            $asm->movRR(X64::RAX, X64::R10);
            $asm->andImm(X64::RAX, 1);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_poll_read_fail');
            $asm->subImm(X64::R10, 1);
            $asm->sarImm(X64::R10, 1);
            $asm->movMem32FromR32(X64::RBP, -32, X64::R10); // pollfd.fd
            $asm->movImm(X64::R10, 1);            // POLLIN
            $asm->movMem32FromR32(X64::RBP, -28, X64::R10); // events=1, revents=0
            $asm->movRR(X64::R11, X64::RDX);
            $asm->testRR(X64::R11, X64::R11);
            $asm->je('rt_fd_poll_read_timeout_zero');
            $asm->testRR(X64::R11, X64::R11);
            $asm->jmp('rt_fd_poll_read_timeout_dec');
            $asm->label('rt_fd_poll_read_timeout_zero');
            $asm->zero(X64::R11);
            $asm->jmp('rt_fd_poll_read_timeout_done');
            $asm->label('rt_fd_poll_read_timeout_dec');
            $asm->movRR(X64::RAX, X64::R11);
            $asm->andImm(X64::RAX, 1);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_poll_read_timeout_zero');
            $asm->subImm(X64::R11, 1);
            $asm->sarImm(X64::R11, 1);
            $asm->label('rt_fd_poll_read_timeout_done');
            $asm->movImm(X64::RAX, 7);            // SYS_poll
            $asm->lea(X64::RDI, X64::RBP, -32);
            $asm->movImm(X64::RSI, 1);
            $asm->movRR(X64::RDX, X64::R11);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jle('rt_fd_poll_read_fail');
            $asm->movR32FromMem32(X64::R10, X64::RBP, -28);
            $asm->movImm(X64::RCX, 16);
            $asm->shrCL(X64::R10);                // revents (16-bit field)
            $asm->andImm(X64::R10, 0x1F);         // readable/error/hup, not NVAL
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_fd_poll_read_fail');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label('rt_fd_poll_read_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        } else {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 96);
            $asm->movRR(X64::R10, X64::RCX);
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_fd_poll_read_fail');
            $asm->movRR(X64::RAX, X64::R10);
            $asm->andImm(X64::RAX, 1);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_poll_read_fail');
            $asm->subImm(X64::R10, 1);
            $asm->sarImm(X64::R10, 1);
            $asm->movRR(X64::RCX, X64::R10);
            $asm->movRR(X64::R11, X64::RDX);
            $asm->testRR(X64::R11, X64::R11);
            $asm->je('rt_fd_poll_read_timeout_zero');
            $asm->movRR(X64::RDX, X64::R11);
            $asm->subImm(X64::RDX, 1);
            $asm->sarImm(X64::RDX, 1);
            $asm->jmp('rt_fd_poll_read_timeout_done');
            $asm->label('rt_fd_poll_read_timeout_zero');
            $asm->zero(X64::RDX);
            $asm->label('rt_fd_poll_read_timeout_done');
            $asm->movToBp(-32, X64::RCX);         // handle
            $asm->movToBp(-40, X64::RDX);         // timeout
            $asm->movRFromBp(X64::RCX, -32);
            $asm->callIndirectRip('GetFileType');
            $asm->cmpImm(X64::RAX, 3);            // FILE_TYPE_PIPE
            $asm->jne('rt_fd_poll_read_wait');
            // Anonymous pipes have no reliable wait-signal semantics for
            // synchronous handles; PeekNamedPipe distinguishes "pipe with
            // zero bytes" from regular-file handles.
            $asm->zero(X64::R10);
            $asm->movToBp(-48, X64::R10);
            $asm->movToRsp32(40, X64::R10);       // lpBytesLeftThisMessage
            $asm->lea(X64::R10, X64::RBP, -48);
            $asm->movToRsp32(32, X64::R10);       // lpTotalBytesAvail
            $asm->movRFromBp(X64::RCX, -32);
            $asm->zero(X64::RDX);
            $asm->zero(X64::R8);
            $asm->zero(X64::R9);
            $asm->callIndirectRip('PeekNamedPipe');
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_poll_read_fail');
            $asm->movRFromBp(X64::R10, -48);
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_fd_poll_read_fail');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label('rt_fd_poll_read_wait');
            $asm->movRFromBp(X64::RCX, -32);
            $asm->movRFromBp(X64::RDX, -40);
            $asm->callIndirectRip('WaitForSingleObject');
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_fd_poll_read_fail');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label('rt_fd_poll_read_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }

        // rt_fd_poll_wait_many(tagged packed qword descriptors in RCX,
        // tagged timeoutMs in RDX) -> tagged bool. The string holds up to 64
        // little-endian tagged descriptors (pack("P", $fd)); blocks until any
        // descriptor is readable or the timeout expires.
        $asm->label('rt_fd_poll_wait_many');
        if (self::$target === 'elf') {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 640);
            $asm->testRR(X64::RCX, X64::RCX);
            $asm->je('rt_fd_poll_many_fail_elf');
            $asm->testRR(X64::RCX, X64::RCX);
            $asm->movRR(X64::RAX, X64::RCX);
            $asm->andImm(X64::RAX, 1);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_fd_poll_many_fail_elf');
            $asm->movToBp(-8, X64::RCX);
            // Decode timeout (untagged/non-int => 0).
            $asm->movRR(X64::R10, X64::RDX);
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_fd_poll_many_tzero_elf');
            $asm->movRR(X64::RAX, X64::R10);
            $asm->andImm(X64::RAX, 1);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_poll_many_tzero_elf');
            $asm->subImm(X64::R10, 1);
            $asm->sarImm(X64::R10, 1);
            $asm->jmp('rt_fd_poll_many_tdone_elf');
            $asm->label('rt_fd_poll_many_tzero_elf');
            $asm->zero(X64::R10);
            $asm->label('rt_fd_poll_many_tdone_elf');
            $asm->movToBp(-16, X64::R10);
            $asm->movRFromBp(X64::R9, -8);
            $asm->movRFromMem(X64::R10, X64::R9, 8);
            $asm->movRR(X64::RAX, X64::R10);
            $asm->andImm(X64::RAX, 7);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_fd_poll_many_fail_elf');
            $asm->movImm(X64::RCX, 3);
            $asm->shrCL(X64::R10);
            $asm->testRR(X64::R10, X64::R10);
            $asm->jle('rt_fd_poll_many_fail_elf');
            $asm->cmpImm(X64::R10, 64);
            $asm->ja('rt_fd_poll_many_fail_elf');
            $asm->movToBp(-24, X64::R10);
            $asm->zero(X64::R11);
            $asm->movToBp(-32, X64::R11);
            $asm->label('rt_fd_poll_many_build_elf');
            $asm->movRFromBp(X64::R10, -32);
            $asm->movRFromBp(X64::R11, -24);
            $asm->cmpRR(X64::R10, X64::R11);
            $asm->jae('rt_fd_poll_many_build_done_elf');
            $asm->movRR(X64::R8, X64::R10);
            $asm->shlImm(X64::R8, 3);
            $asm->movRFromBp(X64::R9, -8);
            $asm->addImm(X64::R9, 16);
            $asm->addRR(X64::R9, X64::R8);
            $asm->movRFromMem0(X64::R11, X64::R9);
            $asm->movRR(X64::R9, X64::RBP);
            $asm->subImm(X64::R9, 640);
            $asm->addRR(X64::R9, X64::R8);
            $asm->movMem32FromR32(X64::R9, 0, X64::R11);
            $asm->movImm(X64::RAX, 1);
            $asm->movMem32FromR32(X64::R9, 4, X64::RAX);
            $asm->movRFromBp(X64::R10, -32);
            $asm->addImm(X64::R10, 1);
            $asm->movToBp(-32, X64::R10);
            $asm->jmp('rt_fd_poll_many_build_elf');
            $asm->label('rt_fd_poll_many_build_done_elf');
            $asm->movImm(X64::RAX, 7);            // SYS_poll
            $asm->lea(X64::RDI, X64::RBP, -640);
            $asm->movRFromBp(X64::RSI, -24);
            $asm->movRFromBp(X64::RDX, -16);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jle('rt_fd_poll_many_fail_elf');
            $asm->zero(X64::R11);
            $asm->movToBp(-32, X64::R11);
            $asm->label('rt_fd_poll_many_scan_elf');
            $asm->movRFromBp(X64::R10, -32);
            $asm->movRFromBp(X64::R11, -24);
            $asm->cmpRR(X64::R10, X64::R11);
            $asm->jae('rt_fd_poll_many_fail_elf');
            $asm->movRR(X64::R8, X64::R10);
            $asm->shlImm(X64::R8, 3);
            $asm->movRR(X64::R9, X64::RBP);
            $asm->subImm(X64::R9, 640);
            $asm->addRR(X64::R9, X64::R8);
            $asm->movR32FromMem32(X64::R10, X64::R9, 4);
            $asm->movImm(X64::RCX, 16);
            $asm->shrCL(X64::R10);
            $asm->andImm(X64::R10, 0x1F);
            $asm->testRR(X64::R10, X64::R10);
            $asm->jne('rt_fd_poll_many_ok_elf');
            $asm->movRFromBp(X64::R10, -32);
            $asm->addImm(X64::R10, 1);
            $asm->movToBp(-32, X64::R10);
            $asm->jmp('rt_fd_poll_many_scan_elf');
            $asm->label('rt_fd_poll_many_ok_elf');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label('rt_fd_poll_many_fail_elf');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        } else {
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 704);
            $asm->testRR(X64::RCX, X64::RCX);
            $asm->je('rt_fd_poll_many_fail_pe');
            $asm->movRR(X64::RAX, X64::RCX);
            $asm->andImm(X64::RAX, 1);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_fd_poll_many_fail_pe');
            $asm->movToBp(-8, X64::RCX);
            $asm->movRR(X64::R10, X64::RDX);
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_fd_poll_many_tzero_pe');
            $asm->movRR(X64::RAX, X64::R10);
            $asm->andImm(X64::RAX, 1);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_poll_many_tzero_pe');
            $asm->subImm(X64::R10, 1);
            $asm->sarImm(X64::R10, 1);
            $asm->jmp('rt_fd_poll_many_tdone_pe');
            $asm->label('rt_fd_poll_many_tzero_pe');
            $asm->zero(X64::R10);
            $asm->label('rt_fd_poll_many_tdone_pe');
            $asm->movToBp(-16, X64::R10);
            $asm->movRFromBp(X64::R9, -8);
            $asm->movRFromMem(X64::R10, X64::R9, 8);
            $asm->movRR(X64::RAX, X64::R10);
            $asm->andImm(X64::RAX, 7);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_fd_poll_many_fail_pe');
            $asm->movImm(X64::RCX, 3);
            $asm->shrCL(X64::R10);
            $asm->testRR(X64::R10, X64::R10);
            $asm->jle('rt_fd_poll_many_fail_pe');
            $asm->cmpImm(X64::R10, 64);
            $asm->ja('rt_fd_poll_many_fail_pe');
            $asm->movToBp(-24, X64::R10);
            $asm->zero(X64::R11);
            $asm->movToBp(-32, X64::R11);
            $asm->label('rt_fd_poll_many_build_pe');
            $asm->movRFromBp(X64::R10, -32);
            $asm->movRFromBp(X64::R11, -24);
            $asm->cmpRR(X64::R10, X64::R11);
            $asm->jae('rt_fd_poll_many_scan_done_pe');
            $asm->movRR(X64::R8, X64::R10);
            $asm->shlImm(X64::R8, 3);
            $asm->movRFromBp(X64::R9, -8);
            $asm->addImm(X64::R9, 16);
            $asm->addRR(X64::R9, X64::R8);
            $asm->movRFromMem0(X64::R11, X64::R9);
            $asm->movToBp(-40, X64::R11);
            $asm->movRR(X64::RCX, X64::R11);
            $asm->callIndirectRip('GetFileType');
            $asm->cmpImm(X64::RAX, 3);            // FILE_TYPE_PIPE
            $asm->jne('rt_fd_poll_many_peek_failed_pe');
            $asm->zero(X64::R10);
            $asm->movToBp(-48, X64::R10);
            $asm->movToRsp32(40, X64::R10);
            $asm->lea(X64::R10, X64::RBP, -48);
            $asm->movToRsp32(32, X64::R10);
            $asm->movRFromBp(X64::RCX, -40);
            $asm->zero(X64::RDX);
            $asm->zero(X64::R8);
            $asm->zero(X64::R9);
            $asm->callIndirectRip('PeekNamedPipe');
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_poll_many_peek_failed_pe');
            $asm->movRFromBp(X64::R10, -48);
            $asm->testRR(X64::R10, X64::R10);
            $asm->jne('rt_fd_poll_many_ok_pe');
            $asm->jmp('rt_fd_poll_many_next_pe');
            $asm->label('rt_fd_poll_many_peek_failed_pe');
            $asm->movRFromBp(X64::RCX, -40);
            $asm->zero(X64::RDX);
            $asm->callIndirectRip('WaitForSingleObject');
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_poll_many_ok_pe');
            $asm->label('rt_fd_poll_many_next_pe');
            $asm->movRFromBp(X64::R10, -32);
            $asm->addImm(X64::R10, 1);
            $asm->movToBp(-32, X64::R10);
            $asm->jmp('rt_fd_poll_many_build_pe');
            $asm->label('rt_fd_poll_many_scan_done_pe');
            $asm->movRFromBp(X64::R10, -16);
            $asm->testRR(X64::R10, X64::R10);
            $asm->jle('rt_fd_poll_many_fail_pe');
            $asm->movImm(X64::RCX, 1);
            $asm->callIndirectRip('Sleep');
            $asm->movRFromBp(X64::R10, -16);
            $asm->subImm(X64::R10, 1);
            $asm->movToBp(-16, X64::R10);
            $asm->zero(X64::R11);
            $asm->movToBp(-32, X64::R11);
            $asm->jmp('rt_fd_poll_many_build_pe');
            $asm->label('rt_fd_poll_many_fail_pe');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label('rt_fd_poll_many_ok_pe');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
        }
    }

    /**
     * Descriptor stream helpers:
     *   rt_pipe_new() -> tagged 16-byte string holding tagged read/write
     *       descriptors (extracted with rt_pipe_read_fd / rt_pipe_write_fd)
     *   rt_fd_write(tagged fd in RCX, tagged string in RDX) -> tagged bytes | FALSE_
     *   rt_fd_read(tagged fd in RCX, tagged maxLen in RDX) -> tagged string | FALSE_
     */
    private static function emitFdIO(X64 $asm): void
    {
        $asm->label('rt_pipe_new');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 160);
        $asm->movToBp(-32, X64::R9);
        $asm->movToBp(-40, X64::R11);
        $asm->movToBp(-48, X64::RSI);
        $asm->movToBp(-56, X64::RDI);
        if (self::$target === 'elf') {
            $asm->lea(X64::RDI, X64::RBP, -112);
            $asm->movImm(X64::RAX, 22);           // SYS_pipe
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_pipe_new_fail');
            $asm->movR32FromMem32(X64::R8, X64::RBP, -112);
            $asm->movR32FromMem32(X64::R9, X64::RBP, -108);
        } else {
            $asm->lea(X64::RCX, X64::RBP, -112);
            $asm->lea(X64::RDX, X64::RBP, -104);
            $asm->zero(X64::R8);
            $asm->zero(X64::R9);
            $asm->callIndirectRip('CreatePipe');
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_pipe_new_fail');
            $asm->movRFromBp(X64::R8, -112);
            $asm->movRFromBp(X64::R9, -104);
        }
        $asm->movRR(X64::R10, X64::R8);
        $asm->shlImm(X64::R10, 1);
        $asm->orImm(X64::R10, 1);
        $asm->movToBp(-128, X64::R10);
        $asm->movRR(X64::R10, X64::R9);
        $asm->shlImm(X64::R10, 1);
        $asm->orImm(X64::R10, 1);
        $asm->movToBp(-120, X64::R10);
        $asm->lea(X64::RCX, X64::RBP, -128);
        $asm->movImm(X64::RDX, 16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_pipe_new_done');
        $asm->label('rt_pipe_new_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_pipe_new_done');
        $asm->movRFromBp(X64::R9, -32);
        $asm->movRFromBp(X64::R11, -40);
        $asm->movRFromBp(X64::RSI, -48);
        $asm->movRFromBp(X64::RDI, -56);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_pipe_read_fd');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_pipe_read_fd_fail');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_pipe_read_fd_fail');
        $asm->movRFromMem(X64::R10, X64::RCX, 8);
        $asm->cmpImm(X64::R10, 16);
        $asm->jb('rt_pipe_read_fd_fail');
        $asm->movRFromMem(X64::RAX, X64::RCX, 16);
        $asm->ret();
        $asm->label('rt_pipe_read_fd_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();

        $asm->label('rt_pipe_write_fd');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_pipe_write_fd_fail');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_pipe_write_fd_fail');
        $asm->movRFromMem(X64::R10, X64::RCX, 8);
        $asm->cmpImm(X64::R10, 16);
        $asm->jb('rt_pipe_write_fd_fail');
        $asm->movRFromMem(X64::RAX, X64::RCX, 24);
        $asm->ret();
        $asm->label('rt_pipe_write_fd_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();

        $asm->label('rt_fd_write');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 160);
        $asm->movToBp(-32, X64::R9);
        $asm->movToBp(-40, X64::R11);
        $asm->movToBp(-48, X64::RSI);
        $asm->movToBp(-56, X64::RDI);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_fd_write_fail');
        $asm->movRR(X64::RAX, X64::R10);
        $asm->andImm(X64::RAX, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fd_write_fail');
        $asm->subImm(X64::R10, 1);
        $asm->sarImm(X64::R10, 1);
        $asm->movToBp(-64, X64::R10);
        $asm->movRR(X64::R11, X64::RDX);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_fd_write_fail');
        $asm->movRR(X64::RAX, X64::R11);
        $asm->andImm(X64::RAX, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_fd_write_fail');
        $asm->movRFromMem0(X64::R10, X64::R11);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_fd_write_fail');
        $asm->movRFromMem(X64::R10, X64::R11, 8);
        $asm->movToBp(-72, X64::R10);
        $asm->addImm(X64::R11, 16);
        $asm->movToBp(-80, X64::R11);
        if (self::$target === 'elf') {
            $asm->movRFromBp(X64::RDI, -64);
            $asm->movRFromBp(X64::RSI, -80);
            $asm->movRFromBp(X64::RDX, -72);
            $asm->movImm(X64::RAX, 1);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_fd_write_fail');
        } else {
            $asm->zero(X64::R10);
            $asm->movToBp(-88, X64::R10);
            $asm->movRFromBp(X64::RCX, -64);
            $asm->movRFromBp(X64::RDX, -80);
            $asm->movRFromBp(X64::R8, -72);
            $asm->lea(X64::R9, X64::RBP, -88);
            $asm->zero(X64::R10);
            $asm->movToRsp32(32, X64::R10);
            $asm->callIndirectRip('WriteFile');
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_write_fail');
            $asm->movRFromBp(X64::RAX, -88);
        }
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_fd_write_done');
        $asm->label('rt_fd_write_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fd_write_done');
        $asm->movRFromBp(X64::R9, -32);
        $asm->movRFromBp(X64::R11, -40);
        $asm->movRFromBp(X64::RSI, -48);
        $asm->movRFromBp(X64::RDI, -56);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_fd_read');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 160);
        $asm->movToBp(-32, X64::R9);
        $asm->movToBp(-40, X64::R11);
        $asm->movToBp(-48, X64::RSI);
        $asm->movToBp(-56, X64::RDI);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_fd_read_fail');
        $asm->movRR(X64::RAX, X64::R10);
        $asm->andImm(X64::RAX, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fd_read_fail');
        $asm->subImm(X64::R10, 1);
        $asm->sarImm(X64::R10, 1);
        $asm->movToBp(-64, X64::R10);
        $asm->movRR(X64::R11, X64::RDX);
        $asm->testRR(X64::R11, X64::R11);
        $asm->je('rt_fd_read_len_zero');
        $asm->movRR(X64::RAX, X64::R11);
        $asm->andImm(X64::RAX, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fd_read_len_zero');
        $asm->subImm(X64::R11, 1);
        $asm->sarImm(X64::R11, 1);
        $asm->jmp('rt_fd_read_len_done');
        $asm->label('rt_fd_read_len_zero');
        $asm->zero(X64::R11);
        $asm->label('rt_fd_read_len_done');
        $asm->testRR(X64::R11, X64::R11);
        $asm->jle('rt_fd_read_fail');
        $asm->movToBp(-72, X64::R11);
        $asm->movRR(X64::RCX, X64::R11);
        $asm->addImm(X64::RCX, 1);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fd_read_fail');
        $asm->movToBp(-80, X64::RAX);
        if (self::$target === 'elf') {
            $asm->movRFromBp(X64::RDI, -64);
            $asm->movRFromBp(X64::RSI, -80);
            $asm->movRFromBp(X64::RDX, -72);
            $asm->movImm(X64::RAX, 0);            // SYS_read
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_fd_read_io_fail');
            $asm->movToBp(-88, X64::RAX);
        } else {
            $asm->zero(X64::R10);
            $asm->movToBp(-88, X64::R10);
            $asm->movRFromBp(X64::RCX, -64);
            $asm->movRFromBp(X64::RDX, -80);
            $asm->movRFromBp(X64::R8, -72);
            $asm->lea(X64::R9, X64::RBP, -88);
            $asm->zero(X64::R10);
            $asm->movToRsp32(32, X64::R10);
            $asm->callIndirectRip('ReadFile');
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_fd_read_io_fail');
        }
        $asm->movRFromBp(X64::RCX, -80);
        $asm->movRFromBp(X64::RDX, -88);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-96, X64::RAX);
        $asm->movRFromBp(X64::RCX, -80);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -96);
        $asm->jmp('rt_fd_read_done');
        $asm->label('rt_fd_read_io_fail');
        $asm->movRFromBp(X64::RCX, -80);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_free');
        $asm->addImm(X64::RSP, 32);
        $asm->label('rt_fd_read_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fd_read_done');
        $asm->movRFromBp(X64::R9, -32);
        $asm->movRFromBp(X64::R11, -40);
        $asm->movRFromBp(X64::RSI, -48);
        $asm->movRFromBp(X64::RDI, -56);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitOsExtras(X64 $asm): void
    {
        $asm->label('rt_object_addr');
        $asm->movRR(X64::RAX, X64::RCX);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_object_addr_bad');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_object_addr_bad');
        $asm->movRR(X64::R10, X64::RAX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_object_addr_bad');
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();
        $asm->label('rt_object_addr_bad');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->ret();

        if (self::$target === 'elf') {
            $asm->label('rt_chdir');
            $asm->movRR(X64::RDI, X64::RCX);
            $asm->addImm(X64::RDI, 16);
            $asm->movImm(X64::RAX, 80);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_chdir_fail');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->ret();
            $asm->label('rt_chdir_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->ret();

            $asm->label('rt_getpid');
            $asm->movImm(X64::RAX, 39);
            $asm->syscall();
            $asm->shlImm(X64::RAX, 1);
            $asm->orImm(X64::RAX, 1);
            $asm->ret();

            $asm->label('rt_temp_dir');
            $asm->subImm(X64::RSP, 40);
            $asm->leaRip(X64::RCX, '__aot_tmp_dir');
            $asm->movImm(X64::RDX, 4);
            $asm->call('rt_new_string');
            $asm->addImm(X64::RSP, 40);
            $asm->ret();

            $asm->label('rt_sleep_ms');
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 48);
            $asm->sarImm(X64::RCX, 1);
            $asm->movRR(X64::RAX, X64::RCX);
            $asm->zero(X64::RDX);
            $asm->movImm(X64::R10, 1000);
            $asm->div(X64::R10);
            $asm->movToBp(-16, X64::RAX);
            $asm->movRR(X64::RAX, X64::RDX);
            $asm->movImm(X64::R10, 1000000);
            $asm->imulRR(X64::RAX, X64::R10);
            $asm->movToBp(-8, X64::RAX);
            $asm->movImm(X64::RAX, 35);
            $asm->lea(X64::RDI, X64::RBP, -16);
            $asm->zero(X64::RSI);
            $asm->syscall();
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            $asm->label('rt_getenv');
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 48);
            $asm->lea(X64::R10, X64::RCX, 16);
            $asm->movToBp(-8, X64::R10);
            $asm->leaRip(X64::R10, '__aot_envp');
            $asm->movRFromMem0(X64::R11, X64::R10);
            $asm->movToBp(-16, X64::R11);
            $asm->label('rt_getenv_env');
            $asm->movRFromBp(X64::R10, -16);
            $asm->movRFromMem0(X64::R11, X64::R10);
            $asm->testRR(X64::R11, X64::R11);
            $asm->je('rt_getenv_fail');
            $asm->movToBp(-24, X64::R11);
            $asm->movRFromBp(X64::R8, -8);
            $asm->movRR(X64::R9, X64::R11);
            $asm->label('rt_getenv_ch');
            $asm->movzxByteFromMem(X64::R10, X64::R8, 0);
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_getenv_name_end');
            $asm->movzxByteFromMem(X64::RCX, X64::R9, 0);
            $asm->cmpRR(X64::R10, X64::RCX);
            $asm->jne('rt_getenv_next');
            $asm->addImm(X64::R8, 1);
            $asm->addImm(X64::R9, 1);
            $asm->jmp('rt_getenv_ch');
            $asm->label('rt_getenv_name_end');
            $asm->movzxByteFromMem(X64::RCX, X64::R9, 0);
            $asm->cmpImm(X64::RCX, 61);
            $asm->jne('rt_getenv_next');
            $asm->addImm(X64::R9, 1);
            $asm->movToBp(-32, X64::R9);
            $asm->movRR(X64::RCX, X64::R9);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_cstrlen');
            $asm->addImm(X64::RSP, 32);
            $asm->movRR(X64::RDX, X64::RAX);
            $asm->movRFromBp(X64::RCX, -32);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_new_string');
            $asm->addImm(X64::RSP, 32);
            $asm->jmp('rt_getenv_done');
            $asm->label('rt_getenv_next');
            $asm->movRFromBp(X64::R10, -16);
            $asm->addImm(X64::R10, 8);
            $asm->movToBp(-16, X64::R10);
            $asm->jmp('rt_getenv_env');
            $asm->label('rt_getenv_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->label('rt_getenv_done');
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            return;
        }
        $asm->label('rt_chdir');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->callIndirectRip('SetCurrentDirectoryA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_chdir_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_chdir_done');
        $asm->label('rt_chdir_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_chdir_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_getpid');
        $asm->subImm(X64::RSP, 40);
        $asm->callIndirectRip('GetCurrentProcessId');
        $asm->addImm(X64::RSP, 40);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->ret();

        $asm->label('rt_temp_dir');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 576);
        $asm->movImm(X64::RCX, 260);
        $asm->lea(X64::RDX, X64::RBP, -520);
        $asm->callIndirectRip('GetTempPathA');
        $asm->andImm(X64::RAX, 0xFFFFFFFF);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_temp_dir_fail');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRR(X64::R11, X64::RAX);
        $asm->subImm(X64::R11, 1);
        $asm->lea(X64::RDX, X64::RBP, -520);
        $asm->addRR(X64::RDX, X64::R11);
        $asm->movzxByteFromMem(X64::R9, X64::RDX, 0);
        $asm->cmpImm(X64::R9, 92);
        $asm->jne('rt_temp_dir_nostrip');
        $asm->subImm(X64::RAX, 1);
        $asm->label('rt_temp_dir_nostrip');
        $asm->movToBp(-8, X64::RAX);
        $asm->lea(X64::RCX, X64::RBP, -520);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_temp_dir_done');
        $asm->label('rt_temp_dir_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_temp_dir_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_getenv');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 4176);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->lea(X64::RDX, X64::RBP, -4096);
        $asm->movImm(X64::R8, 4000);
        $asm->callIndirectRip('GetEnvironmentVariableA');
        $asm->andImm(X64::RAX, 0xFFFFFFFF);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_getenv_fail');
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->lea(X64::RCX, X64::RBP, -4096);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_getenv_done');
        $asm->label('rt_getenv_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_getenv_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_sleep_ms');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->sarImm(X64::RCX, 1);
        $asm->callIndirectRip('Sleep');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitDirList(X64 $asm): void
    {
        if (self::$target === 'elf') {
            $asm->label('rt_dir_list');
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 112);
            $asm->movRR(X64::R10, X64::RCX);
            $asm->lea(X64::RDI, X64::R10, 16);
            $asm->movImm(X64::RSI, 65536);
            $asm->zero(X64::RDX);
            $asm->movImm(X64::RAX, 2);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_dir_list_open_fail');
            $asm->movToBp(-8, X64::RAX);
            $asm->movImm(X64::RCX, 65536);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_alloc');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_dir_err');
            $asm->movToBp(-16, X64::RAX);
            $asm->zero(X64::RAX);
            $asm->movToBp(-24, X64::RAX);
            $asm->movImm(X64::RCX, 8192);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_alloc');
            $asm->addImm(X64::RSP, 32);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_dir_err');
            $asm->movToBp(-40, X64::RAX);
            $asm->label('rt_dir_getdents');
            $asm->movImm(X64::RAX, 217);
            $asm->movRFromBp(X64::RDI, -8);
            $asm->movRFromBp(X64::RSI, -40);
            $asm->movImm(X64::RDX, 8192);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_dir_err');
            $asm->je('rt_dir_done');
            $asm->movRFromBp(X64::R10, -40);
            $asm->movToBp(-56, X64::R10);
            $asm->movRR(X64::R11, X64::R10);
            $asm->addRR(X64::R11, X64::RAX);
            $asm->movToBp(-64, X64::R11);
            $asm->label('rt_dir_entry');
            $asm->movRFromBp(X64::R8, -56);
            $asm->movRFromBp(X64::R11, -64);
            $asm->cmpRR(X64::R8, X64::R11);
            $asm->jae('rt_dir_getdents');
            $asm->movR32FromMem32(X64::R11, X64::R8, 16);
            $asm->andImm(X64::R11, 0xFFFF);
            $asm->movToBp(-72, X64::R11);
            $asm->lea(X64::R9, X64::R8, 19);
            $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
            $asm->cmpImm(X64::RAX, 46);
            $asm->jne('rt_dir_copy');
            $asm->movzxByteFromMem(X64::RAX, X64::R9, 1);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_dir_next_entry');
            $asm->cmpImm(X64::RAX, 46);
            $asm->jne('rt_dir_copy');
            $asm->movzxByteFromMem(X64::RAX, X64::R9, 2);
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->je('rt_dir_next_entry');
            $asm->label('rt_dir_copy');
            $asm->movRFromBp(X64::R10, -16);
            $asm->movRFromBp(X64::R11, -24);
            $asm->movRR(X64::R8, X64::R10);
            $asm->addRR(X64::R8, X64::R11);
            $asm->label('rt_dir_cch');
            $asm->movzxByteFromMem(X64::R10, X64::R9, 0);
            $asm->testRR(X64::R10, X64::R10);
            $asm->je('rt_dir_cch_done');
            $asm->movRFromBp(X64::R11, -24);
            $asm->cmpImm(X64::R11, 65536);
            $asm->jae('rt_dir_done');
            $asm->movRR(X64::RAX, X64::R10);
            $asm->movByteFromAl(X64::R8, 0);
            $asm->addImm(X64::R9, 1);
            $asm->addImm(X64::R8, 1);
            $asm->movRFromBp(X64::R10, -24);
            $asm->addImm(X64::R10, 1);
            $asm->movToBp(-24, X64::R10);
            $asm->jmp('rt_dir_cch');
            $asm->label('rt_dir_cch_done');
            $asm->movRFromBp(X64::R11, -24);
            $asm->cmpImm(X64::R11, 65536);
            $asm->jae('rt_dir_done');
            $asm->movImm(X64::RAX, 10);
            $asm->movByteFromAl(X64::R8, 0);
            $asm->movRFromBp(X64::R10, -24);
            $asm->addImm(X64::R10, 1);
            $asm->movToBp(-24, X64::R10);
            $asm->label('rt_dir_next_entry');
            $asm->movRFromBp(X64::R8, -56);
            $asm->movRFromBp(X64::R11, -72);
            $asm->addRR(X64::R8, X64::R11);
            $asm->movToBp(-56, X64::R8);
            $asm->jmp('rt_dir_entry');
            $asm->label('rt_dir_done');
            $asm->movRFromBp(X64::RDI, -8);
            $asm->movImm(X64::RAX, 3);
            $asm->syscall();
            $asm->movRFromBp(X64::RCX, -16);
            $asm->movRFromBp(X64::RDX, -24);
            $asm->subImm(X64::RSP, 32);
            $asm->call('rt_new_string');
            $asm->addImm(X64::RSP, 32);
            $asm->jmp('rt_dir_ret');
            $asm->label('rt_dir_err');
            $asm->movRFromBp(X64::RDI, -8);
            $asm->movImm(X64::RAX, 3);
            $asm->syscall();
            $asm->label('rt_dir_list_open_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->label('rt_dir_ret');
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            return;
        }
        $asm->label('rt_dir_list');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 1200);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::R10, X64::R10, 16);
        $asm->lea(X64::RDX, X64::RBP, -512);
        $asm->label('rt_dir_patcopy');
        $asm->movzxByteFromMem(X64::RAX, X64::R10, 0);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_dir_patend');
        $asm->movByteFromAl(X64::RDX, 0);
        $asm->addImm(X64::R10, 1);
        $asm->addImm(X64::RDX, 1);
        $asm->jmp('rt_dir_patcopy');
        $asm->label('rt_dir_patend');
        $asm->movImm(X64::RAX, 92);
        $asm->movByteFromAl(X64::RDX, 0);
        $asm->addImm(X64::RDX, 1);
        $asm->movImm(X64::RAX, 42);
        $asm->movByteFromAl(X64::RDX, 0);
        $asm->addImm(X64::RDX, 1);
        $asm->movByteImm(X64::RDX, 0, 0);
        $asm->lea(X64::RCX, X64::RBP, -512);
        $asm->lea(X64::RDX, X64::RBP, -832);
        $asm->callIndirectRip('FindFirstFileA');
        $asm->movImm(X64::R10, -1);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_dir_pe_fail');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_dir_pe_fail');
        $asm->movToBp(-856, X64::RAX);
        $asm->movImm(X64::RCX, 65536);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_dir_pe_alloc_fail');
        $asm->movToBp(-840, X64::RAX);
        $asm->zero(X64::RAX);
        $asm->movToBp(-848, X64::RAX);
        $asm->jmp('rt_dir_pe_entry');
        $asm->label('rt_dir_pe_entry');
        $asm->lea(X64::R9, X64::RBP, -788);
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 0);
        $asm->cmpImm(X64::RAX, 46);
        $asm->jne('rt_dir_pe_copy');
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_dir_pe_next');
        $asm->cmpImm(X64::RAX, 46);
        $asm->jne('rt_dir_pe_copy');
        $asm->movzxByteFromMem(X64::RAX, X64::R9, 2);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_dir_pe_next');
        $asm->label('rt_dir_pe_copy');
        $asm->movRFromBp(X64::R10, -840);
        $asm->movRFromBp(X64::R11, -848);
        $asm->movRR(X64::R8, X64::R10);
        $asm->addRR(X64::R8, X64::R11);
        $asm->label('rt_dir_pe_cch');
        $asm->movzxByteFromMem(X64::R10, X64::R9, 0);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_dir_pe_cdone');
        $asm->movRFromBp(X64::R11, -848);
        $asm->cmpImm(X64::R11, 65536);
        $asm->jae('rt_dir_pe_finish');
        $asm->movRR(X64::RAX, X64::R10);
        $asm->movByteFromAl(X64::R8, 0);
        $asm->addImm(X64::R9, 1);
        $asm->addImm(X64::R8, 1);
        $asm->movRFromBp(X64::R10, -848);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-848, X64::R10);
        $asm->jmp('rt_dir_pe_cch');
        $asm->label('rt_dir_pe_cdone');
        $asm->movRFromBp(X64::R11, -848);
        $asm->cmpImm(X64::R11, 65536);
        $asm->jae('rt_dir_pe_finish');
        $asm->movImm(X64::RAX, 10);
        $asm->movByteFromAl(X64::R8, 0);
        $asm->movRFromBp(X64::R10, -848);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-848, X64::R10);
        $asm->label('rt_dir_pe_next');
        $asm->movRFromBp(X64::RCX, -856);
        $asm->lea(X64::RDX, X64::RBP, -832);
        $asm->callIndirectRip('FindNextFileA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_dir_pe_entry');
        $asm->label('rt_dir_pe_finish');
        $asm->movRFromBp(X64::RCX, -856);
        $asm->callIndirectRip('FindClose');
        $asm->movRFromBp(X64::RCX, -840);
        $asm->movRFromBp(X64::RDX, -848);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_dir_pe_ret');
        $asm->jmp('rt_dir_pe_finish');
        $asm->label('rt_dir_pe_alloc_fail');
        $asm->movRFromBp(X64::RCX, -856);
        $asm->callIndirectRip('FindClose');
        $asm->label('rt_dir_pe_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_dir_pe_ret');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }


    private static function emitFsOps(X64 $asm): void
    {
        if (self::$target === 'elf') {
            $asm->label('rt_fs_unlink');
            $asm->movRR(X64::RDI, X64::RCX);
            $asm->addImm(X64::RDI, 16);
            $asm->movImm(X64::RAX, 87);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_fs_unlink_fail');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->ret();
            $asm->label('rt_fs_unlink_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->ret();

            $asm->label('rt_fs_rename');
            $asm->movRR(X64::R10, X64::RDX);
            $asm->addImm(X64::R10, 16);
            $asm->movRR(X64::RDI, X64::RCX);
            $asm->addImm(X64::RDI, 16);
            $asm->movRR(X64::RSI, X64::R10);
            $asm->movImm(X64::RAX, 82);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_fs_rename_fail');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->ret();
            $asm->label('rt_fs_rename_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->ret();

            $asm->label('rt_fs_mkdir');
            $asm->movRR(X64::RDI, X64::RCX);
            $asm->addImm(X64::RDI, 16);
            $asm->movImm(X64::RSI, 511);
            $asm->movImm(X64::RAX, 83);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_fs_mkdir_fail');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->ret();
            $asm->label('rt_fs_mkdir_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->ret();
            $asm->label('rt_fs_rmdir');
            $asm->movRR(X64::RDI, X64::RCX);
            $asm->addImm(X64::RDI, 16);
            $asm->movImm(X64::RAX, 84);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jne('rt_fs_rmdir_fail');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->ret();
            $asm->label('rt_fs_rmdir_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->ret();

            $asm->label('rt_fs_is_dir');
            $asm->push(X64::RBP);
            $asm->movRR(X64::RBP, X64::RSP);
            $asm->subImm(X64::RSP, 240);
            $asm->movRR(X64::RSI, X64::RCX);
            $asm->addImm(X64::RSI, 16);
            $asm->movImm(X64::RDI, -100);
            $asm->lea(X64::RDX, X64::RBP, -200);
            $asm->zero(X64::R10);
            $asm->movImm(X64::RAX, 262);
            $asm->syscall();
            $asm->testRR(X64::RAX, X64::RAX);
            $asm->jl('rt_fs_is_dir_fail');
            $asm->movR32FromMem32(X64::R11, X64::RBP, -176);
            $asm->andImm(X64::R11, 0xF000);
            $asm->cmpImm(X64::R11, 0x4000);
            $asm->jne('rt_fs_is_dir_fail');
            $asm->movImm(X64::RAX, Value::TRUE_);
            $asm->jmp('rt_fs_is_dir_done');
            $asm->label('rt_fs_is_dir_fail');
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->label('rt_fs_is_dir_done');
            $asm->movRR(X64::RSP, X64::RBP);
            $asm->pop(X64::RBP);
            $asm->ret();
            return;
        }
        $asm->label('rt_fs_unlink');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->callIndirectRip('DeleteFileA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_unlink_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_fs_unlink_done');
        $asm->label('rt_fs_unlink_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_unlink_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_fs_rename');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->movRR(X64::R11, X64::RDX);
        $asm->lea(X64::RDX, X64::R11, 16);
        $asm->movImm(X64::R8, 1);
        $asm->callIndirectRip('MoveFileExA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_rename_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_fs_rename_done');
        $asm->label('rt_fs_rename_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_rename_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_fs_mkdir');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->zero(X64::RDX);
        $asm->callIndirectRip('CreateDirectoryA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_mkdir_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_fs_mkdir_done');
        $asm->label('rt_fs_mkdir_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_mkdir_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_fs_rmdir');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->callIndirectRip('RemoveDirectoryA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_rmdir_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_fs_rmdir_done');
        $asm->label('rt_fs_rmdir_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_rmdir_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
        $asm->label('rt_fs_is_dir');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->callIndirectRip('GetFileAttributesA');
        $asm->movImm(X64::R10, 0xFFFFFFFF);
        $asm->andRR(X64::RAX, X64::R10);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_fs_is_dir_fail');
        $asm->andImm(X64::RAX, 16);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_fs_is_dir_fail');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_fs_is_dir_done');
        $asm->label('rt_fs_is_dir_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_fs_is_dir_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitFileIO(X64 $asm): void

    {
        if (self::$target === 'elf') {
            self::emitFileIOLinux($asm);
            return;
        }
        // rt_file_read(tagged path in RCX) -> tagged string | FALSE_
        $asm->label('rt_file_read');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);                 // save tagged path obj
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);           // lpFileName = &bytes
        $asm->movImm(X64::RDX, 0x80000000);          // GENERIC_READ
        $asm->movImm(X64::R8, 1);                    // FILE_SHARE_READ
        $asm->zero(X64::R9);                         // lpSecurityAttributes
        $asm->movImm(X64::R10, 3);                   // OPEN_EXISTING
        $asm->movToRsp32(32, X64::R10);
        $asm->movImm(X64::R10, 0x80);                // FILE_ATTRIBUTE_NORMAL
        $asm->movToRsp32(40, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToRsp32(48, X64::R10);              // hTemplateFile = NULL
        $asm->callIndirectRip('CreateFileA');
        $asm->movToBp(-16, X64::RAX);                // hFile
        $asm->movImm(X64::R10, -1);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_file_read_fail');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_file_read_fail');
        // GetFileSize(hFile, NULL) -> size in EAX (low 32 bits)
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->zero(X64::RDX);
        $asm->callIndirectRip('GetFileSize');
        $asm->movImm(X64::R10, 0xFFFFFFFF);
        $asm->andRR(X64::RAX, X64::R10);             // zero-extend DWORD
        $asm->movToBp(-24, X64::RAX);                // size
        $asm->movRR(X64::RCX, X64::RAX);             // RCX is volatile across GetFileSize
        $asm->addImm(X64::RCX, 1);                   // size+1 for NUL
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_alloc');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_oom');
        $asm->movToBp(-32, X64::RAX);                // buffer
        // ReadFile(hFile, buf, size, &bytesRead, NULL)
        $asm->movRFromBp(X64::RCX, -16);
        $asm->movRFromBp(X64::RDX, -32);
        $asm->movRFromBp(X64::R8, -24);
        $asm->lea(X64::R9, X64::RBP, -40);
        // ReadFile writes only a 4-byte DWORD; clear the whole qword slot
        // first so the upper 32 bits loaded later are never stack garbage.
        $asm->zero(X64::R10);
        $asm->movToBp(-40, X64::R10);
        $asm->movToRsp32(32, X64::R10);              // lpOverlapped = NULL
        $asm->callIndirectRip('ReadFile');
        $asm->movRFromBp(X64::RCX, -16);
        $asm->callIndirectRip('CloseHandle');
        $asm->movRFromBp(X64::RCX, -32);
        $asm->movRFromBp(X64::RDX, -40);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_file_read_done');
        $asm->label('rt_file_read_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_file_read_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_file_write(tagged path in RCX, tagged data in RDX) -> tagged int | FALSE_
        $asm->label('rt_file_write');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);                 // path obj
        $asm->movToBp(-16, X64::RDX);                // data obj
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->movImm(X64::RDX, 0x40000000);          // GENERIC_WRITE
        $asm->movImm(X64::R8, 0);                    // shareMode = 0
        $asm->zero(X64::R9);
        $asm->movImm(X64::R10, 2);                   // CREATE_ALWAYS
        $asm->movToRsp32(32, X64::R10);
        $asm->movImm(X64::R10, 0x80);
        $asm->movToRsp32(40, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToRsp32(48, X64::R10);
        $asm->callIndirectRip('CreateFileA');
        $asm->movToBp(-24, X64::RAX);
        $asm->movImm(X64::R10, -1);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_file_write_fail');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_file_write_fail');
        // WriteFile(hFile, dataBytes, len, &written, NULL)
        $asm->movRFromBp(X64::RCX, -24);
        $asm->movRR(X64::R10, X64::RBP);
        $asm->movRFromBp(X64::R10, -16);
        $asm->lea(X64::RDX, X64::R10, 16);
        $asm->movRFromMem(X64::R8, X64::R10, 8);      // len at obj+8
        $asm->lea(X64::R9, X64::RBP, -32);
        // WriteFile writes only a 4-byte DWORD; zero the qword slot so the
        // later 64-bit load is not polluted by stack garbage.
        $asm->zero(X64::R10);
        $asm->movToBp(-32, X64::R10);
        $asm->movToRsp32(32, X64::R10);
        $asm->callIndirectRip('WriteFile');
        $asm->movRFromBp(X64::RCX, -24);
        $asm->callIndirectRip('CloseHandle');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_file_write_done');
        $asm->label('rt_file_write_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_file_write_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_file_exists(tagged path in RCX) -> tagged bool
        // GetFileAttributesA reports directories and links too (CreateFileA
        // without FILE_FLAG_BACKUP_SEMANTICS fails for directories).
        $asm->label('rt_file_exists');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->callIndirectRip('GetFileAttributesA');
        $asm->movImm(X64::R10, 0xFFFFFFFF);
        $asm->andRR(X64::RAX, X64::R10);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_file_exists_false');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_file_exists_done');
        $asm->label('rt_file_exists_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_file_exists_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_file_size(tagged path in RCX) -> tagged int | FALSE_
        $asm->label('rt_file_size');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);
        $asm->movImm(X64::RDX, 0x80000000);
        $asm->movImm(X64::R8, 1);
        $asm->zero(X64::R9);
        $asm->movImm(X64::R10, 3);
        $asm->movToRsp32(32, X64::R10);
        $asm->movImm(X64::R10, 0x80);
        $asm->movToRsp32(40, X64::R10);
        $asm->zero(X64::R10);
        $asm->movToRsp32(48, X64::R10);
        $asm->callIndirectRip('CreateFileA');
        $asm->movToBp(-8, X64::RAX);
        $asm->movImm(X64::R10, -1);
        $asm->cmpRR(X64::RAX, X64::R10);
        $asm->je('rt_file_size_fail');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_file_size_fail');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->zero(X64::RDX);
        $asm->callIndirectRip('GetFileSize');
        $asm->movImm(X64::R10, 0xFFFFFFFF);
        $asm->andRR(X64::RAX, X64::R10);
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->callIndirectRip('CloseHandle');
        $asm->movRFromBp(X64::RAX, -16);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_file_size_done');
        $asm->label('rt_file_size_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_file_size_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_cmdline() -> tagged string of GetCommandLineA()
        $asm->label('rt_cmdline');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->callIndirectRip('GetCommandLineA');
        $asm->movToBp(-8, X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->callIndirectRip('lstrlenA');
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_cwd() -> tagged string of the current working directory.
        $asm->label('rt_cwd');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 320);              // 264-byte path buffer + shadow
        $asm->movImm(X64::RCX, 260);              // nBufferLength = MAX_PATH
        $asm->lea(X64::RDX, X64::RBP, -264);
        $asm->callIndirectRip('GetCurrentDirectoryA');
        $asm->movToBp(-8, X64::RAX);              // length (0 on failure)
        $asm->movRR(X64::RCX, X64::RBP);
        $asm->subImm(X64::RCX, 264);
        $asm->movRFromBp(X64::RDX, -8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_realpath(tagged path in RCX) -> tagged normalized path string,
        // or the input path on failure. GetFullPathNameA only normalizes; it
        // does not require the file to exist (PHP realpath does, but the
        // compiler's include resolution only needs canonicalization).
        $asm->label('rt_realpath');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 320);
        $asm->movToBp(-8, X64::RCX);              // tagged path obj
        $asm->movRR(X64::R10, X64::RCX);
        $asm->lea(X64::RCX, X64::R10, 16);        // lpFileName
        $asm->movImm(X64::RDX, 260);              // nBufferLength
        $asm->lea(X64::R8, X64::RBP, -264);       // lpBuffer
        $asm->zero(X64::R9);                      // lpFilePart
        $asm->callIndirectRip('GetFullPathNameA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_realpath_fallback');
        $asm->movToBp(-16, X64::RAX);
        $asm->movRR(X64::RCX, X64::RBP);
        $asm->subImm(X64::RCX, 264);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_new_string');
        $asm->addImm(X64::RSP, 32);
        $asm->jmp('rt_realpath_done');
        $asm->label('rt_realpath_fallback');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->label('rt_realpath_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_str_pos(haystack in RCX, needle in RDX) -> tagged offset or FALSE_.
     * Naive byte scan; empty needle yields 0.
     */
    /**
     * rt_str_eq_cstr(tag string in RCX, NUL-terminated C string in RDX)
     * -> bare 0/1 in RAX. Compares the string's byte content against a
     * compile-time C literal. Used by runtime property-name dispatch.
     */
    /**
     * rt_str_ieq_cstr(tag string in RCX, NUL-terminated C string in RDX)
     * -> bare 0/1 in RAX. ASCII case-insensitive compare. Used by is_callable
     * and dynamic string callable dispatch for case-insensitive PHP names.
     */
    private static function emitStrIEqCStr(X64 $asm): void
    {
        $asm->label('rt_str_ieq_cstr');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_sie_false');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_sie_false');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_sie_false');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->movToBp(-24, X64::R10);
        $asm->lea(X64::R11, X64::RCX, 16);
        $asm->movToBp(-32, X64::R11);
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-40, X64::RAX);
        $asm->label('rt_sie_loop');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_sie_end');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movzxByteFromMem(X64::R8, X64::RAX, 0);
        $asm->movRFromBp(X64::R9, -16);
        $asm->addRR(X64::R9, X64::R10);
        $asm->movzxByteFromMem(X64::R9, X64::R9, 0);
        $asm->testRR(X64::R9, X64::R9);
        $asm->je('rt_sie_false');
        $asm->cmpImm(X64::R8, 65);
        $asm->jb('rt_sie_f1');
        $asm->cmpImm(X64::R8, 90);
        $asm->ja('rt_sie_f1');
        $asm->addImm(X64::R8, 32);
        $asm->label('rt_sie_f1');
        $asm->cmpImm(X64::R9, 65);
        $asm->jb('rt_sie_f2');
        $asm->cmpImm(X64::R9, 90);
        $asm->ja('rt_sie_f2');
        $asm->addImm(X64::R9, 32);
        $asm->label('rt_sie_f2');
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jne('rt_sie_false');
        $asm->movRFromBp(X64::R10, -40);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-40, X64::R10);
        $asm->jmp('rt_sie_loop');
        $asm->label('rt_sie_end');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R9, -16);
        $asm->addRR(X64::R9, X64::R10);
        $asm->movzxByteFromMem(X64::R9, X64::R9, 0);
        $asm->testRR(X64::R9, X64::R9);
        $asm->jne('rt_sie_false');
        $asm->movImm(X64::RAX, 1);
        $asm->jmp('rt_sie_done');
        $asm->label('rt_sie_false');
        $asm->movImm(X64::RAX, 0);
        $asm->label('rt_sie_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitStrEqCStr(X64 $asm): void
    {
        $asm->label('rt_str_eq_cstr');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);            // tagged string obj
        $asm->movToBp(-16, X64::RDX);           // C string pointer
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_sec_false');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_sec_false');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_sec_false');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);   // len
        $asm->movToBp(-24, X64::R10);
        $asm->lea(X64::R11, X64::RCX, 16);            // byte base
        $asm->movToBp(-32, X64::R11);
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-40, X64::RAX);                 // i = 0
        $asm->label('rt_sec_loop');
        $asm->movRFromBp(X64::R10, -40);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_sec_check_end');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movzxByteFromMem(X64::R8, X64::RAX, 0); // tagged byte
        $asm->movRFromBp(X64::R9, -16);
        $asm->addRR(X64::R9, X64::R10);
        $asm->movzxByteFromMem(X64::R9, X64::R9, 0);  // cstr byte
        $asm->testRR(X64::R9, X64::R9);
        $asm->je('rt_sec_false');                     // cstr ended early
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jne('rt_sec_false');
        $asm->movRFromBp(X64::R10, -40);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-40, X64::R10);
        $asm->jmp('rt_sec_loop');
        $asm->label('rt_sec_check_end');
        $asm->movRFromBp(X64::R10, -24);              // len
        $asm->movRFromBp(X64::R9, -16);
        $asm->addRR(X64::R9, X64::R10);
        $asm->movzxByteFromMem(X64::R9, X64::R9, 0);
        $asm->testRR(X64::R9, X64::R9);
        $asm->jne('rt_sec_false');                    // cstr longer
        $asm->movImm(X64::RAX, 1);
        $asm->jmp('rt_sec_done');
        $asm->label('rt_sec_false');
        $asm->movImm(X64::RAX, 0);
        $asm->label('rt_sec_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    private static function emitStrPos(X64 $asm): void
    {
        $asm->label('rt_str_pos');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->movToBp(-24, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::RDX, 8);
        $asm->movToBp(-32, X64::R11);
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_str_pos_nonempty');
        $asm->movImm(X64::RAX, Value::encodeInt(0));
        $asm->jmp('rt_str_pos_done');
        $asm->label('rt_str_pos_nonempty');
        $asm->cmpRR(X64::R11, X64::R10);
        $asm->jle('rt_str_pos_fit');
        $asm->jmp('rt_str_pos_false');
        $asm->label('rt_str_pos_fit');
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->subRR(X64::R10, X64::R11);
        $asm->movToBp(-40, X64::R10);
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-48, X64::RAX);
        $asm->label('rt_str_pos_scan');
        $asm->movRFromBp(X64::RDX, -16);
        $asm->lea(X64::R11, X64::RDX, 16);
        $asm->movToBp(-72, X64::R11);
        $asm->label('rt_str_pos_outer');
        $asm->movRFromBp(X64::R10, -48);
        $asm->movRFromBp(X64::R11, -40);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jg('rt_str_pos_false');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->lea(X64::RAX, X64::RAX, 16);
        $asm->movRFromBp(X64::R10, -48);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movToBp(-64, X64::RAX);
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-56, X64::RAX);
        $asm->label('rt_str_pos_inner');
        $asm->movRFromBp(X64::R10, -56);
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_str_pos_found');
        $asm->movRFromBp(X64::RAX, -64);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movzxByteFromMem(X64::R8, X64::RAX, 0);
        $asm->movRFromBp(X64::R9, -72);
        $asm->addRR(X64::R9, X64::R10);
        $asm->movzxByteFromMem(X64::R9, X64::R9, 0);
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jne('rt_str_pos_next');
        $asm->movRFromBp(X64::R10, -56);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-56, X64::R10);
        $asm->jmp('rt_str_pos_inner');
        $asm->label('rt_str_pos_next');
        $asm->movRFromBp(X64::R10, -48);
        $asm->addImm(X64::R10, 1);
        $asm->movToBp(-48, X64::R10);
        $asm->jmp('rt_str_pos_outer');
        $asm->label('rt_str_pos_found');
        $asm->movRFromBp(X64::RAX, -48);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_str_pos_done');
        $asm->label('rt_str_pos_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_str_pos_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        // rt_str_pos_from(haystack RCX, needle RDX, offset R8 tagged) -> tagged
        // absolute offset or FALSE_. Same scan body as rt_str_pos but starts at
        // a byte offset without slicing the haystack (Stdlib strpos($s,$n,$off)
        // used substr($s,$off) before, which made strrpos/substr_count loops
        // O(n^2) in both time and allocated memory).
        $asm->label('rt_str_pos_from');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->movToBp(-24, X64::R10);
        $asm->movRFromMem32(X64::R11, X64::RDX, 8);
        $asm->movToBp(-32, X64::R11);
        $asm->movRR(X64::R10, X64::R8);
        $asm->sarImm(X64::R10, 1);                // start byte offset
        $asm->testRR(X64::R10, X64::R10);
        $asm->jge('rt_str_pos_from_nonneg');
        $asm->zero(X64::R10);
        $asm->label('rt_str_pos_from_nonneg');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->jg('rt_str_pos_false');
        $asm->testRR(X64::R11, X64::R11);
        $asm->jne('rt_str_pos_from_nonempty');
        $asm->movRR(X64::RAX, X64::R10);
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->jmp('rt_str_pos_done');
        $asm->label('rt_str_pos_from_nonempty');
        $asm->movRFromBp(X64::RAX, -24);
        $asm->subRR(X64::RAX, X64::R11);          // max start = lenH - lenN
        $asm->cmpRR(X64::R10, X64::RAX);
        $asm->jg('rt_str_pos_false');
        $asm->movToBp(-40, X64::RAX);
        $asm->movToBp(-48, X64::R10);
        $asm->jmp('rt_str_pos_scan');
    }

    /** rt_array_has(array in RCX, key in RDX) -> tagged bool. */
    private static function emitArrayHas(X64 $asm): void
    {
        $asm->label('rt_array_has');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 80);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->movRFromMem32(X64::RAX, X64::RCX, 8);
        $asm->movToBp(-24, X64::RAX);
        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_normalize');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        // Fast path for integer keys stored at their own slot (lists).
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->je('rt_array_has_scan');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->sarImm(X64::RAX, 1);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jl('rt_array_has_scan');
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::RAX, X64::R11);
        $asm->jge('rt_array_has_scan');
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R10, X64::R10, 24);
        $asm->movRR(X64::R11, X64::RAX);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::R10, X64::R11);
        $asm->movRFromMem0(X64::R8, X64::R10);
        $asm->movRFromBp(X64::R9, -16);
        $asm->cmpRR(X64::R8, X64::R9);
        $asm->jne('rt_array_has_scan');
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_array_has_found');
        $asm->label('rt_array_has_scan');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);
        $asm->label('rt_array_has_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_has_missing');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_array_has_found');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_array_has_loop');
        $asm->label('rt_array_has_found');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_array_has_done');
        $asm->label('rt_array_has_missing');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_array_has_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_isset_dim(base in RCX, key in RDX) -> TRUE_/FALSE_.
     * Implements isset() for a dimension fetch. Unlike a plain fetch, an
     * out-of-range string offset must be "not set" (a fetch yields ""),
     * and an array element holding null is also "not set".
     */
    private static function emitDimIsset(X64 $asm): void
    {
        $asm->label('rt_isset_dim');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_dim_isset_false');
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_dim_isset_false');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->je('rt_dim_isset_string');
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->je('rt_dim_isset_array');
        $asm->jmp('rt_dim_isset_false');

        $asm->label('rt_dim_isset_string');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 1);
        $asm->jne('rt_dim_isset_string_key_ready');
        // Numeric string keys must behave like integer offsets for isset().
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_dim_isset_false');
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_dim_isset_false');
        $asm->movRFromMem0(X64::R10, X64::RDX);
        $asm->cmpImm(X64::R10, Value::TYPE_STRING);
        $asm->jne('rt_dim_isset_false');
        $asm->push(X64::R12);
        $asm->movRR(X64::R12, X64::RCX);
        $asm->movRR(X64::RCX, X64::RDX);
        $asm->call('rt_str_to_int');
        $asm->movRR(X64::RCX, X64::R12);
        $asm->pop(X64::R12);
        $asm->testRR(X64::RDX, X64::RDX);
        $asm->je('rt_dim_isset_false');
        $asm->shlImm(X64::RAX, 1);
        $asm->orImm(X64::RAX, 1);
        $asm->movRR(X64::RDX, X64::RAX);
        $asm->label('rt_dim_isset_string_key_ready');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->sarImm(X64::R10, 1);
        $asm->movRFromMem32(X64::R11, X64::RCX, 8);   // len
        // Negative offsets count from the end (PHP 7.1+).
        $asm->testRR(X64::R10, X64::R10);
        $asm->jge('rt_dim_isset_str_nonneg');
        $asm->addRR(X64::R10, X64::R11);
        $asm->label('rt_dim_isset_str_nonneg');
        $asm->cmpImm(X64::R10, 0);
        $asm->jl('rt_dim_isset_false');
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_dim_isset_false');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->ret();

        $asm->label('rt_dim_isset_array');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 64);
        $asm->movToBp(-8, X64::RCX);
        $asm->movToBp(-16, X64::RDX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_get');
        $asm->addImm(X64::RSP, 32);
        $asm->cmpImm(X64::RAX, Value::NULL_);
        $asm->je('rt_dim_isset_arr_false');
        $asm->movImm(X64::RAX, Value::TRUE_);
        $asm->jmp('rt_dim_isset_arr_done');
        $asm->label('rt_dim_isset_arr_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_dim_isset_arr_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();

        $asm->label('rt_dim_isset_false');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->ret();
    }

    /** rt_array_pop(array in RCX) -> last value (removes it) or NULL_. */
    private static function emitArrayPop(X64 $asm): void
    {
        $asm->label('rt_array_pop');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 48);
        $asm->movToBp(-8, X64::RCX);
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_array_pop_nonempty');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->jmp('rt_array_pop_done');
        $asm->label('rt_array_pop_nonempty');
        $asm->subImm(X64::R10, 1);
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movMem32FromR(X64::RCX, 8, X64::R10);
        $asm->movRFromMem32(X64::RAX, X64::RCX, 24);
        $asm->shlImm(X64::R10, 4);
        $asm->addRR(X64::RAX, X64::R10);
        // PHP reuses the popped element's index for the next append when it
        // was the highest integer key (nextKey == key + 2).
        $asm->movRFromMem0(X64::R8, X64::RAX);         // popped key
        $asm->movRR(X64::R9, X64::R8);
        $asm->andImm(X64::R9, 1);
        $asm->je('rt_array_pop_nk');
        $asm->movRR(X64::R11, X64::R8);
        $asm->addImm(X64::R11, 2);
        $asm->movRFromMem32(X64::R9, X64::RCX, 48);
        $asm->cmpRR(X64::R11, X64::R9);
        $asm->jne('rt_array_pop_nk');
        $asm->movMem32FromR(X64::RCX, 48, X64::R8);
        $asm->label('rt_array_pop_nk');
        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->label('rt_array_pop_done');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * rt_array_last_key(array in RCX) -> tagged key of the last entry, or
     * NULL_ for empty/non-array values. O(1); lets stdlib array_pop() avoid
     * materialising array_keys() (which was O(n) per pop on node stacks).
     */
    private static function emitArrayLastKey(X64 $asm): void
    {
        $asm->label('rt_array_last_key');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_last_key_fail');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_last_key_fail');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_array_last_key_fail');
        $asm->movRFromMem32(X64::R10, X64::RCX, 8);
        $asm->testRR(X64::R10, X64::R10);
        $asm->je('rt_array_last_key_fail');
        $asm->subImm(X64::R10, 1);
        $asm->shlImm(X64::R10, 4);
        $asm->movRFromMem32(X64::R11, X64::RCX, 24);
        $asm->addRR(X64::R11, X64::R10);
        $asm->movRFromMem0(X64::RAX, X64::R11);
        $asm->ret();
        $asm->label('rt_array_last_key_fail');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
    }

    /**
     * rt_array_pop_fix(array in RCX, removed key in RDX): when the highest
     * integer key was removed (key + 2 == header.nextKey) lower nextKey back
     * to the removed key, matching PHP's array_pop() index reuse. Used by
     * stdlib array_pop(), which removes elements through unset().
     */
    private static function emitArrayPopFix(X64 $asm): void
    {
        $asm->label('rt_array_pop_fix');
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_pop_fix_done');
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 0xF);
        $asm->jne('rt_array_pop_fix_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_array_pop_fix_done');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->andImm(X64::R10, 1);
        $asm->je('rt_array_pop_fix_done');
        $asm->movRR(X64::R10, X64::RDX);
        $asm->addImm(X64::R10, 2);
        $asm->movRFromMem32(X64::R11, X64::RCX, 48);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jne('rt_array_pop_fix_done');
        $asm->movMem32FromR(X64::RCX, 48, X64::RDX);
        $asm->label('rt_array_pop_fix_done');
        $asm->movImm(X64::RAX, Value::NULL_);
        $asm->ret();
    }

    /**
     * rt_array_unset(array in RCX, key in RDX): remove the entry matching
     * key, shifting later entries left and decrementing the count. Missing
     * keys and non-array values are a no-op.
     */
    private static function emitArrayUnset(X64 $asm): void
    {
        $asm->label('rt_array_unset');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 96);
        $asm->movToBp(-8, X64::RCX);              // array
        $asm->movToBp(-16, X64::RDX);             // key

        // Tagged integers are odd and must be rejected before the pointer
        // lower-bound check: negative integers are sign-extended and would
        // otherwise look like high addresses, causing an invalid dereference.
        $asm->movRR(X64::R10, X64::RCX);
        $asm->andImm(X64::R10, 1);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_array_unset_done');
        // Ignore immediate/null values and non-array heap objects.
        $asm->movImm(X64::R10, 16);
        $asm->cmpRR(X64::RCX, X64::R10);
        $asm->jb('rt_array_unset_done');
        $asm->movRFromMem0(X64::R10, X64::RCX);
        $asm->cmpImm(X64::R10, Value::TYPE_ARRAY);
        $asm->jne('rt_array_unset_done');

        $asm->movRFromBp(X64::RCX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_normalize');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-16, X64::RAX);
        $asm->movRFromBp(X64::RCX, -8);

        // Detach a shared receiver; return the (possibly copied) pointer.
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_array_cow');
        $asm->addImm(X64::RSP, 32);
        $asm->movToBp(-8, X64::RAX);

        $asm->movRFromMem32(X64::RAX, X64::RAX, 8);
        $asm->movToBp(-24, X64::RAX);             // count
        // Fast path: removing the last entry (the array_pop() pattern) only
        // has to decrement count instead of scanning + shifting the whole list.
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_array_unset_done');
        $asm->subImm(X64::RAX, 1);
        $asm->movToBp(-56, X64::RAX);             // last idx
        $asm->movRFromBp(X64::R10, -8);
        $asm->movRFromMem32(X64::R10, X64::R10, 24);
        $asm->movRR(X64::R11, X64::RAX);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::R10, X64::R11);          // &last entry
        $asm->movRFromMem0(X64::RCX, X64::R10);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_array_unset_slow');
        // Removing the final entry drops ownership of both its key and value.
        // Recompute the entry address because rt_key_eq may clobber volatile regs.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R10, -56);
        $asm->shlImm(X64::R10, 4);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R10, -56);
        $asm->shlImm(X64::R10, 4);
        $asm->addRR(X64::RAX, X64::R10);
        $asm->movRFromMem32(X64::RCX, X64::RAX, 8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::R10, -56);
        $asm->movRFromBp(X64::R11, -8);
        $asm->movMem32FromR(X64::R11, 8, X64::R10); // count = last idx
        $asm->jmp('rt_array_unset_done');
        $asm->label('rt_array_unset_slow');
        $asm->movImm(X64::RAX, 0);
        $asm->movToBp(-32, X64::RAX);             // idx

        $asm->label('rt_array_unset_loop');
        $asm->movRFromBp(X64::R10, -32);
        $asm->movRFromBp(X64::R11, -24);
        $asm->cmpRR(X64::R10, X64::R11);
        $asm->jge('rt_array_unset_done');
        // entry = entries + idx*16
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::RAX, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::RAX, X64::R11);
        $asm->movToBp(-40, X64::RAX);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->cmpRR(X64::RCX, X64::RDX);
        $asm->je('rt_array_unset_found');
        $asm->movRR(X64::RAX, X64::RDX);
        $asm->andImm(X64::RAX, 1);
        $asm->jne('rt_array_unset_next');
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_key_eq');
        $asm->addImm(X64::RSP, 32);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->jne('rt_array_unset_found');
        $asm->label('rt_array_unset_next');
        $asm->movRFromBp(X64::RAX, -32);
        $asm->addImm(X64::RAX, 1);
        $asm->movToBp(-32, X64::RAX);
        $asm->jmp('rt_array_unset_loop');

        $asm->label('rt_array_unset_found');
        // The removed entry no longer belongs to this array. Release both
        // its key and value before compacting the remaining entries.
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRFromMem0(X64::RCX, X64::RAX);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        $asm->movRFromBp(X64::RAX, -40);
        $asm->movRFromMem32(X64::RCX, X64::RAX, 8);
        $asm->subImm(X64::RSP, 32);
        $asm->call('rt_release');
        $asm->addImm(X64::RSP, 32);
        // remaining = count - idx - 1
        $asm->movRFromBp(X64::R10, -24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->subRR(X64::R10, X64::R11);
        $asm->subImm(X64::R10, 1);
        $asm->movToBp(-48, X64::R10);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jle('rt_array_unset_after_shift');
        // dst = entries + idx*16; shift entry pairs left one slot.
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRFromMem32(X64::R8, X64::RAX, 24);
        $asm->movRFromBp(X64::R11, -32);
        $asm->shlImm(X64::R11, 4);
        $asm->addRR(X64::R8, X64::R11);
        $asm->movRR(X64::R9, X64::R8);
        $asm->addImm(X64::R9, 16);
        $asm->movRFromBp(X64::R10, -48);
        $asm->label('rt_array_unset_shift');
        $asm->testRR(X64::R10, X64::R10);
        $asm->jle('rt_array_unset_after_shift');
        $asm->movRFromMem0(X64::RAX, X64::R9);
        $asm->movMem0FromR(X64::R8, X64::RAX);
        $asm->movRFromMem32(X64::RAX, X64::R9, 8);
        $asm->movMem32FromR(X64::R8, 8, X64::RAX);
        $asm->addImm(X64::R8, 16);
        $asm->addImm(X64::R9, 16);
        $asm->subImm(X64::R10, 1);
        $asm->jmp('rt_array_unset_shift');

        $asm->label('rt_array_unset_after_shift');
        $asm->movRFromBp(X64::R10, -24);
        $asm->subImm(X64::R10, 1);
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movMem32FromR(X64::RAX, 8, X64::R10);

        $asm->label('rt_array_unset_done');
        $asm->movRFromBp(X64::RAX, -8);
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }

    /**
     * Enumerate the Windows system ROOT certificate store into a single DER
     * bundle string (concatenated DER certificates), or FALSE on failure.
     * Uses CryptoAPI directly so no host OpenSSL or explicit cafile is needed.
     */
    private static function emitWinRootCerts(X64 $asm, DataSection $data): void
    {
        $asm->label('rt_win_root_certs');
        if (self::$target !== 'pe') {
            $asm->movImm(X64::RAX, Value::FALSE_);
            $asm->ret();
            return;
        }
        $data->add("R\0O\0O\0T\0\0\0", '__aot_win_root_store_name');
        $data->addCString('crypt32.dll', '__aot_win_crypt32_dll');
        $data->addCString('CertOpenStore', '__aot_win_cert_open_machine');
        $data->addCString('CertOpenSystemStoreW', '__aot_win_cert_open_user');
        $data->addCString('CertEnumCertificatesInStore', '__aot_win_cert_enum');
        $data->addCString('CertCloseStore', '__aot_win_cert_close');
        $asm->push(X64::RBP);
        $asm->movRR(X64::RBP, X64::RSP);
        $asm->subImm(X64::RSP, 160); // 32-byte shadow space plus fifth argument and locals
        // -8 hStore, -16 pPrevCert, -32 capacity, -40 length, -48 buffer,
        // -56 scratch/hDll, -64 machine-open, -72 enum, -80 close,
        // -88 new capacity, -96 user-open.
        $asm->movImm(X64::RCX, 65536);
        $asm->call('rt_alloc');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_win_root_fail');
        $asm->movMemFromR(X64::RBP, -48, X64::RAX);
        $asm->zero(X64::R10);
        $asm->movMemFromR(X64::RBP, -40, X64::R10);
        $asm->movMemFromR(X64::RBP, -16, X64::R10);
        $asm->movImm(X64::R10, 65536);
        $asm->movMemFromR(X64::RBP, -32, X64::R10);
        $asm->leaRip(X64::RCX, '__aot_win_crypt32_dll');
        $asm->callIndirectRip('LoadLibraryA');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_win_root_fail');
        $asm->movToBp(-56, X64::RAX); // hDll

        $asm->movRFromBp(X64::RCX, -56);
        $asm->leaRip(X64::RDX, '__aot_win_cert_open_machine');
        $asm->callIndirectRip('GetProcAddress');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_win_root_fail');
        $asm->movMemFromR(X64::RBP, -64, X64::RAX);

        $asm->movRFromBp(X64::RCX, -56);
        $asm->leaRip(X64::RDX, '__aot_win_cert_open_user');
        $asm->callIndirectRip('GetProcAddress');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_win_root_fail');
        $asm->movMemFromR(X64::RBP, -96, X64::RAX);

        $asm->movRFromBp(X64::RCX, -56);
        $asm->leaRip(X64::RDX, '__aot_win_cert_enum');
        $asm->callIndirectRip('GetProcAddress');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_win_root_fail');
        $asm->movMemFromR(X64::RBP, -72, X64::RAX);

        $asm->movRFromBp(X64::RCX, -56);
        $asm->leaRip(X64::RDX, '__aot_win_cert_close');
        $asm->callIndirectRip('GetProcAddress');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_win_root_fail');
        $asm->movMemFromR(X64::RBP, -80, X64::RAX);

        // CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        //   CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"ROOT").
        // The fifth Win64 argument is at [rsp+32], after the 32-byte shadow area.
        $asm->movImm(X64::RCX, 10);       // CERT_STORE_PROV_SYSTEM_W
        $asm->zero(X64::RDX);             // encoding type is ignored for system stores
        $asm->zero(X64::R8);              // legacy provider handle
        $asm->movImm(X64::R9, 0x28000);   // LOCAL_MACHINE | READONLY
        $asm->leaRip(X64::RAX, '__aot_win_root_store_name');
        $asm->movMem32FromR(X64::RSP, 32, X64::RAX);
        $asm->movRFromBp(X64::R10, -64);
        $asm->callReg(X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_win_root_open_user');
        $asm->movMemFromR(X64::RBP, -8, X64::RAX);
        $asm->zero(X64::R10);
        $asm->movMemFromR(X64::RBP, -104, X64::R10); // machine store phase
        $asm->jmp('rt_win_root_next');

        // CurrentUser ROOT is also trusted by Windows and may contain
        // administrator/user-managed anchors not present in LocalMachine.
        $asm->label('rt_win_root_open_user');
        $asm->zero(X64::RCX);
        $asm->leaRip(X64::RDX, '__aot_win_root_store_name');
        $asm->movRFromBp(X64::R10, -96);
        $asm->callReg(X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_win_root_fail');
        $asm->movMemFromR(X64::RBP, -8, X64::RAX);
        $asm->movImm(X64::R10, 1);
        $asm->movMemFromR(X64::RBP, -104, X64::R10); // user store phase

        $asm->label('rt_win_root_next');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->movRFromBp(X64::RDX, -16);
        $asm->movRFromBp(X64::R10, -72);
        $asm->callReg(X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_win_root_done');
        $asm->movMemFromR(X64::RBP, -16, X64::RAX);

        $asm->movR32FromMem32(X64::R8, X64::RAX, 16); // cbCertEncoded
        $asm->movRFromMem(X64::R10, X64::RAX, 8);     // pbCertEncoded
        $asm->movRFromBp(X64::R9, -40);
        $asm->addRR(X64::R9, X64::R8);
        $asm->addImm(X64::R9, 1);
        $asm->movRFromBp(X64::R11, -32);
        $asm->cmpRR(X64::R9, X64::R11);
        $asm->jbe('rt_win_root_copy');
        $asm->label('rt_win_root_grow');
        $asm->shlImm(X64::R11, 1);
        $asm->cmpRR(X64::R9, X64::R11);
        $asm->ja('rt_win_root_grow');
        $asm->movToBp(-88, X64::R11);
        $asm->movRR(X64::RCX, X64::R11);
        $asm->call('rt_alloc');
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_win_root_close_fail');
        $asm->movToBp(-56, X64::RAX);
        $asm->movRR(X64::RCX, X64::RAX);
        $asm->movRFromBp(X64::RDX, -48);
        $asm->movRFromBp(X64::R8, -40);
        $asm->testRR(X64::R8, X64::R8);
        $asm->je('rt_win_root_grow_done');
        $asm->callIndirectRip('memcpy');
        $asm->label('rt_win_root_grow_done');
        $asm->movRFromBp(X64::RAX, -56);
        $asm->movMemFromR(X64::RBP, -48, X64::RAX);
        $asm->movRFromBp(X64::R11, -88);
        $asm->movMemFromR(X64::RBP, -32, X64::R11);
        $asm->label('rt_win_root_copy');

        $asm->movRFromBp(X64::RAX, -16);
        $asm->movR32FromMem32(X64::R8, X64::RAX, 16);
        $asm->movRFromMem(X64::RDX, X64::RAX, 8);
        $asm->movRFromBp(X64::RCX, -48);
        $asm->movRFromBp(X64::R11, -40);
        $asm->addRR(X64::RCX, X64::R11);
        $asm->callIndirectRip('memcpy');
        $asm->movRFromBp(X64::R11, -40);
        $asm->movRFromBp(X64::RAX, -16);
        $asm->movR32FromMem32(X64::R8, X64::RAX, 16);
        $asm->addRR(X64::R11, X64::R8);
        $asm->movMemFromR(X64::RBP, -40, X64::R11);
        $asm->jmp('rt_win_root_next');

        $asm->label('rt_win_root_done');
        $asm->movRFromBp(X64::R10, -104);
        $asm->testRR(X64::R10, X64::R10);
        $asm->jne('rt_win_root_finish');
        // A successfully opened machine store can still be empty on hosted
        // Windows runners. Enumerate CurrentUser ROOT as a second source.
        $asm->movRFromBp(X64::RCX, -8);
        $asm->zero(X64::RDX);
        $asm->movRFromBp(X64::R11, -80);
        $asm->callReg(X64::R11);
        $asm->zero(X64::R10);
        $asm->movMemFromR(X64::RBP, -8, X64::R10); // machine store is now closed
        $asm->movMemFromR(X64::RBP, -16, X64::R10);
        $asm->zero(X64::RCX);
        $asm->leaRip(X64::RDX, '__aot_win_root_store_name');
        $asm->movRFromBp(X64::R10, -96);
        $asm->callReg(X64::R10);
        $asm->testRR(X64::RAX, X64::RAX);
        $asm->je('rt_win_root_finish');
        $asm->movMemFromR(X64::RBP, -8, X64::RAX);
        $asm->movImm(X64::R10, 1);
        $asm->movMemFromR(X64::RBP, -104, X64::R10);
        $asm->jmp('rt_win_root_next');

        $asm->label('rt_win_root_finish');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->testRR(X64::RCX, X64::RCX);
        $asm->je('rt_win_root_finish_buffer');
        $asm->zero(X64::RDX);
        $asm->movRFromBp(X64::R10, -80);
        $asm->callReg(X64::R10);
        $asm->label('rt_win_root_finish_buffer');
        $asm->movRFromBp(X64::RCX, -48);
        $asm->movRFromBp(X64::RDX, -40);
        $asm->call('rt_new_string');
        $asm->jmp('rt_win_root_ret');

        $asm->label('rt_win_root_close_fail');
        $asm->movRFromBp(X64::RCX, -8);
        $asm->zero(X64::RDX);
        $asm->movRFromBp(X64::R10, -80);
        $asm->callReg(X64::R10);
        $asm->label('rt_win_root_fail');
        $asm->movImm(X64::RAX, Value::FALSE_);
        $asm->label('rt_win_root_ret');
        $asm->movRR(X64::RSP, X64::RBP);
        $asm->pop(X64::RBP);
        $asm->ret();
    }
}
