# Native runtime expansion plan

This document is the implementation contract for the three runtime workstreams.
It deliberately separates capabilities already present from capabilities that are
not yet implemented. The compiler currently emits x86-64 native code; it is not
a bytecode VM.

## Existing baseline

- The allocator is process-lifetime: `rt_alloc` and `rt_alloc_bump` allocate
  memory, while `rt_release` only decrements array/string ownership counters.
  It does not reclaim storage.
- Arrays and strings use reference counts for copy-on-write decisions. Objects,
  closures, reference boxes, exception-handler nodes, and generator stacks are
  not currently reclaimed.
- PHP generators use stack switching in `GeneratorRuntime`. This is synchronous
  cooperative suspension, not an async I/O event loop and not OS threading.
- Runtime state such as `__aot_handler_head`, allocator cursors, and counters is
  currently process-global. It must not be shared unsafely by multiple OS threads.

## Stage 1 — ownership, cleanup, and exception safety

### Invariants

1. Every owned heap value has one explicit ownership transition: create, share,
   transfer, or release. A slot replacement must release the old value exactly
   once and acquire the new value exactly once.
2. A value under construction is not visible to cleanup until its header and
   payload are initialized.
3. COW detachment must preserve key order, integer next-key state, cursor state,
   and nested values. A detached child must be written back through every parent
   path that was detached.
4. Exception unwinding must run registered cleanup records in reverse order
   before restoring the selected handler frame.
5. Generator completion, uncaught exception, and explicit close must converge on
   one idempotent cleanup path. Repeated cleanup must be harmless.

### Planned runtime records

- Allocation header: size, kind, flags, and allocator owner.
- Cleanup record: previous record, callback/cleanup kind, payload.
- Per-frame cleanup watermark: the record head at frame entry.
- Generator lifecycle: CREATED, RUNNING, SUSPENDED, COMPLETED, FAILED, CLOSED.

### Acceptance tests

- Releasing a slot containing a shared array/string decrements ownership once.
- Self-assignment and alias assignment do not transiently free or double-share.
- Nested COW mutation writes the detached leaf back to the root.
- Throw through nested frames executes cleanup in LIFO order.
- Generator normal completion and exception completion release stack-owned
  resources once; close is idempotent.

## Stage 2 — cooperative async runtime

The existing generator stack switch is the context primitive, but an event loop
and task lifecycle are still required. The first implementation is cooperative
and single-threaded; it must not claim parallel execution.

### API contract

- `Task`: state, result, exception, cancellation token, and completion callbacks.
- `Future` / `Promise`: one-shot settlement; resolve/reject after settlement is
  an error or a documented no-op, never a second completion.
- `Scheduler`: FIFO ready queue; a task is queued at most once.
- `EventLoop`: poll registered I/O and timers, then resume ready tasks.
- `Timer`: monotonic deadlines and stable ordering for equal deadlines.
- `Channel`: bounded/unbounded queue with explicit close semantics.
- `CancellationToken`: cooperative cancellation delivered at suspension points.

### Invariants

1. A task is never simultaneously RUNNING and READY.
2. A suspended task has exactly one wake-up owner (I/O, timer, channel, or
   cancellation), unless it is intentionally parked.
3. Completion callbacks execute once and cannot corrupt scheduler queue links.
4. Exceptions propagate through task/future boundaries without bypassing cleanup.
5. No blocking operation is allowed on the event-loop thread unless explicitly
   documented as blocking.

Async syntax is a separate compiler feature. Until parser lowering and code
generation exist, the runtime API must not advertise PHP `async/await` syntax.

## Stage 3 — OS threads and shared runtime safety

Threading is a separate capability from stackful generators and cooperative
tasks. It requires OS-specific backends and a deliberate isolation boundary.

### Required primitives

- `Thread`: create, join, detach policy, exit status.
- `Mutex`, `ConditionVariable`, `Atomic`.
- Thread-local runtime context: exception-handler head, current generator,
  current task, cleanup head, and allocator cache.
- A synchronized allocator or per-thread arenas with a safe cross-thread free
  strategy.
- A synchronized scheduler queue only if tasks may migrate between threads.

### Isolation rule

Until the per-thread runtime context and allocator rules are implemented, the
native runtime is single-thread-affine. Calling the current global-state helpers
from multiple OS threads is unsupported and must not be presented as safe.

### Platform strategy

- Windows: use Win32 thread and synchronization APIs behind a target-specific
  backend.
- Linux: use a documented pthread/libc backend or direct syscalls only where ABI,
  TLS, and synchronization semantics are fully specified. Do not assume that
  adding a `clone` syscall alone provides a safe pthread-compatible runtime.

## Implementation order and gates

1. Land ownership/cleanup instrumentation and regression tests before enabling
   reclamation.
2. Implement Task/Future/Scheduler on the existing cooperative context model;
   add timers and I/O readiness only after queue and cancellation invariants pass.
3. Implement per-thread runtime context and allocator synchronization before
   exposing Thread or allowing tasks to run concurrently.
4. Add compiler syntax only after the runtime contracts are stable.
5. Keep PE and ELF behavior behind target-specific helpers and run the same
   semantic fixtures on both targets.

A stage is not complete merely because its public class names exist. Completion
requires executable end-to-end tests, failure-path tests, and target-specific
validation.

## Generator allocation audit (current implementation)

The generator wrapper allocates the generator object with `rt_object_new`, then
allocates its private 256 KiB stack with `rt_alloc`. Fixed and variadic
stack-resident arguments are copied by `rt_gen_capture_fixed` and
`rt_gen_capture_variadic`, also through `rt_alloc`. The resume exception
barrier is allocated lazily with `rt_alloc_bump` and its pointer is cached in
`OFF_BARRIER` for reuse.

The lifecycle currently has no generator-specific deallocator. Normal return
and uncaught exception mark the generator finished, but do not free its private
stack or copied stack arguments, nor clear those pointers. This is intentional
for correctness until ownership is specified: the generator object may remain
reachable after completion, and cleanup must not invalidate any value still
observable through its public methods. The barrier is arena-owned and must not
be individually freed.

Allocator behavior also differs by target. On PE, small bump allocations share
a process-global 256 KiB chunk cursor, while allocations at or above 16 KiB
receive standalone heap blocks. On ELF, the current `rt_alloc_bump` delegates
to `rt_os_alloc` rather than using the PE chunk cursor. Both paths currently
lack a matching per-object free protocol. The global PE bump cursor is also
incompatible with concurrent allocation without synchronization or per-thread
arenas.

Before reclaiming generator resources, the implementation must establish:

1. A generator finalization path that is idempotent across normal return,
   exception escape, and any future explicit close operation.
2. A distinction between generator-owned stack/captured-argument allocations
   and arena-owned barrier nodes.
3. Target-specific allocation metadata and matching free operations, including
   the ELF allocator's actual allocation granularity.
4. Tests proving that finalization does not invalidate a still-reachable
   generator, delegated generator, yielded value, or exception path.


### Generator argument ownership audit

The two capture helpers currently allocate a private qword buffer with
`rt_alloc` and copy the raw argument words into it. The copy loops do not call
`rt_share`, and the helpers do not record an ownership bitmap or a value-kind
descriptor for the copied slots. The generator wrapper separately stores the
four register arguments directly in the generator object.

This is an observed implementation detail, not proof of a use-after-free: the
correct interpretation depends on the compiler's call-site argument ownership
convention and on how the generated generator body consumes those slots. Until
that convention is traced end-to-end, neither adding `rt_release` to capture
nor clearing argument slots at completion is safe. In particular, blindly
sharing every qword would be incorrect because raw arguments can include
non-managed values and sentinel words.

Required next checks before changing the implementation:

1. Trace ordinary function-call argument preparation, including array/string
   sharing and ownership transfer, for register and stack arguments.
2. Compare that path with generator wrapper calls for fixed, optional, and
   variadic parameters.
3. Determine whether generator-body parameter binding consumes, borrows, or
   transfers each captured value.
4. Add aliasing tests where the caller mutates or releases an array/string after
   generator creation but before its first resume, and where the generator is
   resumed more than once.
5. Only then add typed capture metadata and balanced release behavior.
