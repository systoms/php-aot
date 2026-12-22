# Native runtime expansion plan

This document is the implementation contract for the three runtime workstreams.
It deliberately separates capabilities already present from capabilities that are
not yet implemented. The compiler currently emits x86-64 native code; it is not
a bytecode VM.

## Existing baseline

- The allocator is process-lifetime: `rt_alloc` and `rt_alloc_bump` allocate
  memory, while `rt_release` only decrements managed array, string, and object
  ownership counters.
  It does not reclaim storage.
- Arrays and strings use reference counts for copy-on-write decisions. Objects,
  closures, reference boxes, exception-handler nodes, and generator stacks are
  not currently reclaimed.
- PHP generators use stack switching in `GeneratorRuntime`. This is synchronous
  cooperative suspension, not an async I/O event loop and not OS threading.
- Runtime state such as `__aot_handler_head`, allocator cursors, and counters is
  currently process-global. It must not be shared unsafely by multiple OS threads.

### Windows standalone bump-allocation descriptor (implemented)

PE bump allocations at or above 16 KiB are independent HeapAlloc blocks. They
now reserve a 32-byte descriptor immediately before the aligned payload:

| Offset | Field |
| ---: | --- |
| 0 | Descriptor magic (0x42554D50) |
| 8 | Aligned payload size |
| 16 | Allocation kind (2 = standalone bump block) |
| 24 | Owning process-heap handle |

The payload pointer remains 16-byte aligned and callers retain the existing
pointer ABI. The new `rt_free_bump` helper validates the descriptor magic and
kind before calling HeapFree with the recorded heap handle. Shared 256 KiB bump
chunks do not carry this descriptor and are not accepted by the helper.
Allocation failure and descriptor-size overflow return null.

This is a target-specific primitive, not yet a general object finalizer:
there are currently no managed-object call sites that invoke
`rt_free_bump`. The helper does not make arbitrary or stale pointers safe;
callers must provide a live pointer returned by the standalone allocation path.
ELF continues to use its mmap allocator and deliberately reports this
single-block free operation as unsupported. Chunk-level Linux reclamation and
the ownership-to-free integration remain separate work.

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

- Releasing a slot containing a shared array, string, or object decrements
  ownership once.
- Self-assignment and alias assignment do not transiently free or double-share.
- Nested COW mutation writes the detached leaf back to the root.
- Throw through nested frames executes cleanup in LIFO order.
- Generator normal completion and exception completion release stack-owned
  resources once; close is idempotent.

### Current handler and object layouts (audited baseline)

The current exception-handler node is 12 qwords (96 bytes), allocated by
both `rt_try_push` and the generator resume barrier:

| Offset | Field |
| ---: | --- |
| 0 | Previous handler |
| 8 | Ordinary exception continuation |
| 16 | Caller stable RSP |
| 24 | Caller RBP |
| 32, 40, 48, 56 | Saved R12, R13, R14, R15 |
| 64, 72, 80 | Saved RBX, RSI, RDI |
| 88 | Close continuation (reserved; currently zero) |

`rt_try_push` accepts the ordinary continuation in RCX and the optional close
continuation in RDX. It preserves RDX in its frame before calling
`rt_alloc_bump`, because the allocator may clobber volatile argument
registers, then writes the saved value to offset 88. Existing ordinary
try/catch call sites pass zero in RDX. The generator resume barrier allocates
96 bytes and explicitly initializes offset 88 to zero.

This is an ABI reservation only, not implemented close-unwind behavior.
`rt_throw` still always selects offset 8, pops the node, restores the saved
frame/register state, and jumps to the ordinary exception continuation.
There is no close-dispatch consumer of offset 88, and no generator close path
that walks handler records or executes pending finally blocks. A zero/unset
close target is therefore safe and must not be treated as an executable
address. Close dispatch must remain distinct from ordinary `rt_throw`;
reusing the exception target would not implement close/finally semantics.

The object allocation layout is
`[type tag][refs:u32][reserved:u32][class id][properties...]`. The refs word
is initialized to one by `rt_object_new`; the class/property offsets and
allocation size are centralized in `Value`. Unlike the earlier ABI-only
baseline, the current `rt_share` and `rt_release` helpers do increment and
decrement object owner counts. Saturated counters are treated as immortal.
This is ownership accounting only: the bump allocator does not reclaim object
blocks, and reaching zero does not invoke `__destruct()` or release the
object's property payloads. No destructor, resurrection, or re-entrant
destruction guarantee is currently provided.

### Nested array COW and property-unset semantics (current implementation)

The compiler now detaches each ancestor container before an unset() of a
nested array dimension. When a child array is shared through an outer array's
COW copy, the detached child is written back through its detached parent before
the leaf bucket is removed. This prevents the unset from leaking into the
sibling outer array while preserving object identity in buckets that remain
shared. The regression fixture
object_owner_count_survives_nested_array_cow_and_unset_order exercises this
interaction with two buckets pointing to the same object.

Dynamic object-property `unset()` on a statically known receiver now resolves
runtime names against the declared-property table in the caller's lexical
scope. Accessible declarations are cleared to UNDEF_ with the previous value
released; inaccessible private/protected declarations route through
`__unset()` when present, otherwise they raise an access error. Names that do
not match a declaration retain the dynamic `__unset()` behavior. Regression
fixtures cover protected-property magic dispatch, child-scope access, public
property clearing, and missing-property magic dispatch.

Declared object properties unset by the compiler are stored as UNDEF_, not
NULL_. Reads/isset checks distinguish an uninitialized property from a
property explicitly containing null, and get_object_vars() omits the
uninitialized slot. The fixture
unset_typed_object_property_becomes_uninitialized verifies omission and
subsequent reinitialization. This does not imply full PHP property-visibility
or dynamic-property compatibility; those remain separate compiler/runtime
workstreams.

### Object-value ownership audit (current implementation)

Object owner counting is now active in the generic retain/release helpers. The
following boundaries are implemented to varying degrees and must not be
confused with complete object finalization:

| Boundary | Current behavior | Limitation |
| --- | --- | --- |
| `rt_share` / `rt_release` | Dispatch by runtime type and update the object refs counter, with saturation protection. | Releasing the last owner only stores zero; it does not run a destructor or reclaim memory. |
| Object allocation | `rt_object_new` initializes refs to one and initializes property slots to NULL. | Correctness depends on every subsequent copy/transfer path balancing this initial owner. |
| Object clone | `rt_clone_object` allocates a fresh one-owner object and shares each copied property value. | Clone is shallow; nested object identity is shared. |
| Property/local/static-slot replacement | Store paths release replaced values and acquire incoming values, with same-value handling on relevant paths. | This does not finalize an overwritten object; a full audit of every slot and exceptional path remains required. |
| Object property lifetime | Property slots contain ordinary tagged values. | There is no finalizer that walks properties, releases nested managed values, or invokes PHP destructors. |
| Parameters, returns, closures, and generators | Specialized temporary, capture, and transfer paths call the generic ownership helpers in selected paths. | A complete slot-by-slot ownership matrix, including exceptional exits and generator edge cases, is still required before finalization. |

The clone path copies the class-id slot and each declared property slot,
calling `rt_share` on every copied value. For ordinary arrays, strings, and
objects this creates the clone's corresponding payload owner. `rt_share`
does not count `TYPE_REF` cells, so a reference-valued property would need to
retain the same box pointer across a shallow clone. However, the compiler does
not currently support creating reference bindings on object or static
properties. Those assignment forms now fail compilation explicitly instead of
being silently skipped; consequently this runtime path has no supported
source-level fixture yet. Array-bucket and variable reference bindings remain
separate supported paths. This limitation also means that object-property
reference alias semantics are not yet implemented or verified.

The object refs field is therefore active accounting metadata, not a complete
lifecycle protocol. Adding finalization to the zero-count path now would be
unsafe until all object-valued slot classes and transfer paths are audited.
The implementation must also define destructor re-entrancy, object
resurrection, exception propagation, and cycle behavior. Since the allocator
does not reclaim object blocks, memory reclamation is a separate prerequisite
rather than an implied consequence of a zero refcount.

### Array-container release boundary (current implementation)

Array ownership accounting is not recursive container finalization. The
`rt_release` array branch decrements the header refcount and returns; even
when the count reaches zero, it does not walk the entry buffer or release the
stored keys and values. The array header and entry storage are arena/process-
lifetime allocations, so this currently leaves nested managed payload counts
unchanged when an entire array becomes unreachable.

This differs from the implemented mutation paths. `rt_array_cow` copies
active key/value pairs and calls `rt_share` for each copied key and value,
then decrements the old array's owner count. `rt_array_unset` releases the
removed key and value when a bucket is deleted from the mutated array. A
`TYPE_REF` bucket is an important exception to ordinary payload counting:
`rt_share` and `rt_release` deliberately do not change a reference
cell's lifetime, because reference cells have no independent owner count.

Therefore, the existence of release calls in `unset` or COW replacement
paths must not be interpreted as support for releasing all contents at array
refcount zero. Enabling recursive array finalization would require a complete
owner-transfer audit for every array creation, copy, overwrite, pop/shift,
unset, and nested-container path, plus a cycle policy. Until then, zero-count
arrays are logically unowned for COW accounting but their entries and nested
payload ownership are not recursively finalized; physical storage is not
reclaimed.

### Array mutation ownership matrix (audited implementation)

The array mutation helpers have narrower, operation-specific ownership
transitions. Their current behavior is summarized below; none of these paths
implements recursive release when an array header itself reaches zero.

| Operation | Current ownership transition | Remaining boundary |
| --- | --- | --- |
| COW detach (rt_array_cow) | Copies active key/value pairs and calls rt_share for each copied key and value; initializes the new header with one owner and decrements the old header count. | The old entry buffer and its now-unowned nested payloads are not recursively reclaimed. |
| Append (rt_array_append_arr) | Calls rt_share for the inserted value before storing it in a new bucket; COW detach happens first. | The key is an immediate auto-index; this does not provide a generic owner protocol for all container builders. |
| Existing-key raw overwrite (rt_array_set_raw) | For an ordinary bucket, releases the previous value unless the tagged value is identical, then transfers the incoming owner. For a reference bucket, it updates the box payload and releases the previous payload unless unchanged. | The raw helper intentionally does not create an incoming owner; its callers must supply a transferred owner. Missing-key insertion takes a separate sharing path. |
| Unset (rt_array_unset) | Releases both key and value for the removed bucket, then compacts active entries. | The array entry buffer remains allocated; removing one bucket is not array finalization. |
| Pop (Stdlib::array_pop) | Reads the last key/value, then delegates removal to unset; the returned value has its own read/return ownership. Integer next-key state is repaired separately. | Correctness depends on the value read retaining its own owner before the bucket owner is released. |
| Shift / unshift (Stdlib) | Snapshot keys and values, unset the old buckets, then rebuild the array through ordinary assignments. | This is a multi-step rebuild, not an atomic container transfer; exceptional exits and temporary snapshot lifetimes remain part of the ownership audit. |
| Last array owner release (rt_release) | Decrements only the array header refcount. | Does not walk entries, release nested values, free the header, or free the entries buffer. |

The distinction between a raw bucket transfer and a value read is important.
rt_array_set_raw documents that it receives an already-owned value and
therefore must not retain it again. Conversely, the array_pop() wrapper first
obtains the value through normal array access, then removes the bucket; that
read must establish the return value's independent ownership before unset()
releases the bucket's owner. A future recursive-finalization design must
preserve this transfer ordering and handle exceptions during the multi-step
array_shift() / array_unshift() rebuilds.

### Required close/lifecycle regression matrix

Before enabling the close continuation or object finalization, cover at least:

- Ordinary throw still selects the ordinary continuation with nested handlers.
- Close selects only the close continuation and executes nested finally blocks
  in LIFO order, including when a finally block throws.
- A generator barrier preserves both continuation kinds across suspend/resume
  and never routes an ordinary exception into close dispatch.
- Repeated close, close after completion, and close during a running generator
  have explicitly tested outcomes.
- Object last-owner release keeps the object alive throughout its destructor;
  recursive release of the same object is guarded, and destructor exceptions
  follow a documented propagation policy.
- Arrays/strings nested in object properties are released exactly once when
  the object is finalized; cycles remain explicitly unsupported until a cycle
  strategy exists.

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


### Readonly property unset boundary

Known-class property unsets now preserve the readonly invariant: an
initialized readonly property raises an error instead of being cleared, while
an uninitialized readonly property may be unset only from the property's
declaring scope. Both literal and dynamic-name paths enforce that scope check;
selftests cover rejection from outside the declaring scope and permitted
unsetting followed by initialization from within it. Static-property and
unknown-receiver dispatch remain separate paths and are not implied by this
check.


Hooked object properties are also non-unsettable under PHP 8.4 semantics.
Both literal and known-class dynamic-name paths now throw
`Cannot unset hooked property Class::$property` for a visible hooked property;
inaccessible properties still follow the visibility/`__unset()` dispatch path.
Selftests cover literal and dynamic-name rejection.

### Generator argument ownership audit

Generator wrapper arguments now receive explicit temporary ownership holds.
For the four register argument slots, the wrapper calls `rt_share` before
returning the generator object. The fixed and variadic stack-capture loops also
call `rt_share` for each copied qword and recompute their loop addresses after
the call (the helper may clobber volatile registers).

After generator-body parameter binding has copied values into parameter slots
or the variadic parameter array, the body calls `rt_gen_release_args`. That
helper releases the wrapper's four register holds and every captured stack
argument, then zeros the corresponding fields to make repeated cleanup
idempotent. Existing aliasing tests cover register, fixed-stack, variadic-stack,
array, string, and mixed array/string arguments mutated before first resume.

This balances the temporary ownership holds; it does not reclaim the backing
generator object, private stack, copied argument buffer, or bump-allocated
barrier. `rt_release` currently adjusts managed array, string, and object
reference counts but does not free their storage. The capture buffers and generator resources
therefore remain process-lifetime allocations until a target-aware finalizer
and allocator free protocol exist.


Remaining checks include exceptional exits during parameter binding and
finalization of generators that are never resumed. Any future finalizer must
distinguish generator-owned allocations from arena-owned barrier nodes and be
idempotent across normal completion, exception escape, delegation, and close.


### Stack-frame exception cleanup (implemented)

Ordinary functions, methods, closure bodies, and generator bodies now install
an exception-handler record in a private 96-byte area reserved in their own
stack frame. The record is linked into the existing handler chain without a
bump-arena allocation, and is removed on normal return. If an exception escapes
the frame, rt_throw restores the frame's saved stack/register state and selects
the frame-local cleanup continuation; that continuation releases non-boxed
managed local slots in reverse slot order before rethrowing the same pending
exception to the caller. A suspended generator keeps its handler record on its
private stack, so the record remains valid across yield/resume and composes
with the existing generator resume barrier.

The regression fixture
frame_cleanup_rethrows_parameter_binding_exceptions exercises exceptions
raised while evaluating default parameters for an ordinary function, a closure,
and a generator. It also checks that a surrounding finally executes and that
the failed generator remains terminal. This establishes stack-frame cleanup
for the currently tracked non-boxed slots; it does not reclaim handler nodes
allocated by nested try/catch statements, free boxes, finalize objects, or
provide generator close semantics. Boxed storage and object/closure lifetime
remain separate ownership workstreams.


### Boxed parameter exception boundary

Frame cleanup deliberately excludes slots marked as boxed. A TYPE_REF slot
contains a pointer to a shared reference cell, not an ordinary tagged value.
The cell may be owned or observed by the caller, other aliases, an array
bucket, or a suspended generator. The current box representation has no
independent reference count, so frame exit cannot infer that the current frame
is the last user of the cell and must not release the cell's payload merely
because the frame is unwinding. This remains true on both normal and
exceptional exits.

The fixture
frame_cleanup_preserves_shared_reference_boxes_on_exception checks both
failure before by-reference parameter boxing (a default expression throws)
and failure from a closure body after the parameter is bound. In both cases,
the caller can continue using the reference-backed array and its sibling COW
snapshot remains separate. Existing generator by-reference exception fixtures
cover the suspended-generator variant. These tests establish preservation, not
box reclamation: safe box reclamation still requires explicit box ownership or
reference counting and an audited transfer protocol.


### Reference-box ownership audit (implementation boundary)

The current reference cell is deliberately not an independently counted
managed object. Its pointer is copied as an identity token, while ownership of
the value stored inside the cell is handled separately. The audited paths have
the following contracts:

| Path | Box-pointer behavior | Payload behavior |
| --- | --- | --- |
| `rt_box_arg` on an existing `TYPE_REF` | Reuses the exact pointer; no box retain occurs. | No payload change. |
| `rt_box_arg` on an ordinary value | Allocates a fresh cell. | Calls `rt_share` before storing the value, acquiring a cell payload owner. |
| `rt_box_ensure` on an existing `TYPE_REF` | Returns the same pointer. | No payload change. |
| `rt_box_ensure` on an ordinary slot | Allocates a cell and replaces the slot with its pointer. | Moves the slot's existing value ownership into the cell; it does not call `rt_share`. |
| Variable reference assignment and by-reference closure capture | Copies the same box pointer into the alias/capture slot. | Does not duplicate the payload owner. |
| Array reference binding and COW copy | Stores/copies the same box pointer in bucket entries. Calls to `rt_share` on a `TYPE_REF` pointer are currently no-ops. | The cell remains the single indirection point observed by all copied buckets. |
| Generator argument capture | Copies raw argument qwords; `rt_share` on a box pointer is a no-op. | The generator capture hold applies to ordinary managed values, not to a box lifetime. |
| Boxed slot frame cleanup | Skips the slot. | Does not release the cell payload during frame exit. |
| Reference-bucket value replacement | Keeps the box pointer and updates its payload. | Releases the previous payload and stores the new payload owner. |

This audit confirms that box identity and payload ownership are separate
concerns. In particular, a by-reference parameter that receives an existing
box does not create a new box owner, and array COW can create additional bucket
aliases without changing the box's lifetime. Temporary boxes used for
non-variable by-reference lvalues also remain allocated after writeback.

A box reference count cannot be added safely in isolation. It would need to
account for every pointer-producing or pointer-copying path above, including
array COW copies and generator/closure capture. It would also need matching
decrements when owners are replaced or reclaimed. Today arrays are not
physically reclaimed and their element payloads are not recursively released
at array refcount zero, so array-bucket box decrements cannot yet be tied to a
real final-owner event. The bump allocator also keeps box storage process-lived.
Consequently, this audit does not authorize box frees or payload release from
frame cleanup.

The next implementation prerequisite is a unified owner-transfer design for
reference cells and their containing storage: explicit cell ownership,
well-defined transfer versus alias operations, and recursive container
finalization. Until those pieces exist together, preserving box identity and
payload validity is the required behavior.

### Generator sent-slot ownership status

`OFF_SENT` is an owning generator slot for managed strings, arrays, and
objects. The
current implementation retains an incoming `send()` value or `throw()`
exception before replacing the previous slot, and releases the previous owner
exactly once. `yield from` establishes a separate managed-value owner in the
inner generator when forwarding a send/throw value. The slot is released and
cleared on normal completion, uncaught exception escape, and when
`next()` discards a pending send/throw value before resuming.

This is deliberately narrower than object lifetime management:
`rt_share`/`rt_release` now adjust reference counts for arrays, strings, and
objects, including exception objects stored in this slot. However, reaching
zero only updates the object's count; it does not invoke `__destruct()`, release
property payloads, or reclaim object storage. Object destruction/finalization
is therefore still not implemented. The known-failure fixture
`tests/known_failures/generator_nested_yield_from_destroy_finally.php`
therefore remains unsupported: dropping the last user-visible generator
reference does not currently close the generator or unwind delegated
generators' pending `finally` blocks.

The sent-slot changes do not reclaim the generator object, private stack,
captured-argument buffer, or arena-owned barrier. Those allocations remain
process-lifetime until a target-aware allocator/free protocol and an
idempotent generator finalizer are implemented.

### Nested delegated return ownership coverage

The delegated-return ownership regression suite also exercises two levels of
forwarding. Mutating the top-level returned array or string must leave both
the leaf generator's return slot and the intermediate generator's return slot
unchanged. This verifies that each `yield from` boundary establishes its own
managed-value ownership rather than relying only on the outermost accessor.

### Generator return/accessor ownership (implemented)

The generator body returns its final value in RAX, which is stored in the
generator's persistent OFF_RET slot. Fresh arrays and strings can still have a
zero reference count at this boundary, so `rt_gen_start` now calls
`rt_ensure_owned` before storing OFF_RET. This helper establishes one owner
only when the managed value currently has no counted owner; it does not add an
extra reference when the returned value is already owned.

Reads from `current()`, `key()`, `send()`, `throw()`, and `getReturn()` now
retain the value returned from the generator's persistent slot. This prevents
a caller's subsequent array/string copy-on-write mutation from changing the
generator's still-retained current pair or return value. Regression tests cover
array results from current/send/throw/getReturn, string results from
current/key/send/throw/getReturn, and verify that mutating the caller's copy
leaves the generator's value unchanged. Rewind tests cover the permitted
no-op before the first advance and rejection after advancing. The full
self-test suite passes on both PE/Windows PHP 8.4 and ELF/Linux.


### Delegated generator return ownership (implemented)

When `yield from` completes by delegating to another generator, the outer
expression now retains an independent owner of the inner generator's OFF_RET
value before returning it. This mirrors the ownership boundary of
`Generator::getReturn()`: callers may mutate an array or string returned by
the outer generator without changing the inner generator's persistent return
slot. Selftests cover array-element mutation and string concatenation on the
forwarded return value while verifying that the inner generator's return value
remains unchanged.

### Generator delegated-key semantics (covered)

A yield-from boundary forwards the delegated generator's current key/value
pair without consuming the outer generator's automatic-key sequence. The
inner generator continues to own its own automatic-key counter: a non-negative
integer key advances that counter when it is at least the current next key,
while a string or lower integer key does not move it backwards. After
delegation completes, the outer generator resumes with its own next automatic
key, independent of any keys emitted by the delegate.

Regression coverage includes explicit high and low integer keys mixed with
automatic keys, sparse outer keys, negative integer keys that leave the next
automatic key at zero, string keys, three-level delegation, an
empty delegate, a throw caught inside the delegated generator, send() forwarded
through a keyed delegate at two and three levels, and array payload isolation
across a delegation boundary. These are selftest additions;
they do not change the runtime implementation or claim generator finalization
support.

### Nested exception barrier re-arming (regression coverage)

A regression test now exercises a three-stage handler transition: an inner
generator throws while delegated, the outer generator catches that exception
and yields again, then the outer generator throws on a later resume. The test
checks that the caller's handler chain is restored after the nested exception,
that the outer generator's resume barrier is correctly re-established after
the intervening yield, and that the later exception reaches the caller while
the outer generator becomes invalid. This is regression coverage for handler
barrier composition; it does not by itself establish complete handler or
generator lifecycle support.

### Same-object sent-slot replacement coverage

A focused regression fixture replaces a generator's pending sent value with the
very same exception object through `throw()`. This exercises the aliasing
boundary where the incoming value must be retained before the previous
`OFF_SENT` owner is released; the yielded exception must preserve object
identity. This is a targeted ownership regression test, not evidence of
generator finalization or complete object lifecycle support.

### Same-object send replacement coverage

A second ownership regression fixture repeatedly sends the same object instance
while the generator is suspended. It checks that each returned yield preserves
object identity and that replacing the pending sent-slot owner does not
invalidate the object. This complements the same-object `throw()` case; neither
fixture claims support for generator finalization or complete GC semantics.


### Same-object send through yield-from coverage

A delegated-generator regression fixture repeatedly forwards the same object instance
through a `yield from` chain using `send()`. The first send advances the inner
generator to another suspension point; the second sends the same object again and
checks that the delegated yield returns that exact instance. This exercises
same-object replacement of the inner sent-slot owner. It is focused ownership
coverage; it does not establish generator finalization or complete
garbage-collection lifecycle support.

### Forwarded throw identity through yield-from coverage

A delegated-generator regression fixture throws an exception object into the
outer generator, lets the inner generator catch and yield that exception, and
checks that the value returned by the outer `throw()` is the exact same
instance. This covers identity preservation across the outer sent slot, the
forwarded inner sent slot, and the delegated current-value return boundary.
It is targeted ownership coverage only; it does not establish object
finalization or complete garbage-collection lifecycle support.

### Repeated forwarded throw identity through yield-from coverage

A second delegated-generator fixture throws the same exception object into
the outer generator at two successive suspension points. The inner generator
catches each throw and yields the exception object, and the test checks strict
identity on both outer `throw()` return values. This targets replacement of
the inner pending sent-slot owner across repeated delegated throws; it does
not imply generator finalization or complete object lifecycle support.

### Nested yield-from completion and exception matrix

Additional selftests cover the boundaries around a nested delegation chain:
a second throw at a later suspension must reach the delegate's next catch
handler (using distinct exception objects to separate handler routing from
same-object ownership); an uncaught exception from a leaf delegate must reach
the outer catch and allow the outer generator to resume; an empty leaf delegate
must return control to the outer body without losing its return value; and a
completed delegate must leave the outer generator able to yield and return
normally. These cases are regression coverage for nested control-flow
transitions, not claims of generator finalization, close, or complete GC
support.

The repeated-throw fixtures deliberately finish the first catch body before
suspending at the next yield. A later throw() is injected at the currently
suspended yield expression, not at a future yield after the catch block. This
keeps the test aligned with Generator throw semantics while still checking
forwarded exception identity and replacement of the inner sent-slot owner.

### Intermediate delegated exception recovery coverage

A three-level delegation regression fixture now covers the case where the
middle generator, rather than the outermost generator, catches an exception
escaping from its leaf delegate. The middle generator yields from its catch
handler, continues with a later yield, and then returns control to the outer
generator, which also continues yielding. This checks exception-barrier
restoration across both delegation boundaries after an intermediate catch.
It is regression coverage only and does not imply generator finalization,
close, or complete object-lifecycle support.

A complementary three-level case exercises the other side of intermediate
recovery: the middle generator catches the leaf exception, suspends from its
catch handler, and then throws a new exception when resumed. The outer
generator catches that replacement exception and continues yielding. This
guards both restoration after a suspended catch and propagation of a new
exception across the remaining delegation boundary.


### Intermediate delegated return propagation after catch coverage

A three-level delegation fixture now checks the return-value edge after an
intermediate generator catches an exception from its leaf delegate. The middle
generator suspends once from its catch handler and then returns a scalar; the
outer generator receives that value as the result of its `yield from`
expression, yields it onward, and retains its own final return value. This
covers value propagation across the intermediate catch boundary, in addition
to the existing cases where the middle generator resumes yielding or rethrows.
It is regression coverage only and does not imply generator finalization,
close, or complete object-lifecycle support.


### Intermediate delegated array-return ownership after catch coverage

A three-level fixture now covers the ownership boundary when a middle
generator catches an exception from its leaf delegate, yields from the catch
handler, and then returns an array. The outer generator receives the array as
the result of its `yield from` expression and mutates its local copy; the
middle generator's retained return value must remain unchanged. The fixture
also checks that the outer generator can retain and return its independently
mutated value. This is focused copy-on-write and return-slot regression
coverage, not a claim of generator finalization or complete GC support.


The same fixture also reads the outer generator's array return through
`getReturn()`, mutates the caller's copy, and verifies that a subsequent
`getReturn()` still reports the original outer return value. This checks the
outer return-slot accessor independently from the middle generator's retained
return slot.


### Object return identity through yield-from coverage

A nested delegation regression fixture now checks an object returned by the
inner generator as the value of the outer `yield from` expression. The outer
generator then returns that same object, and strict identity checks compare
both `getReturn()` results with the original instance before a mutation through
the outer return is observed through the original reference. This covers
object identity across the delegated return slot, the yield-from expression,
and the outer return slot; it is not a claim about generator finalization or
complete garbage-collection lifecycle support.


### Exceptional termination current/key slot coverage

A suspended generator that throws an uncaught exception is now checked for
terminal state consistency: `valid()` remains false, and both `current()` and
`key()` return null on repeated reads after the exception escapes. The fixture
also confirms those accessors do not restart the generator body. This is
narrow state/slot regression coverage and does not claim finalization or
complete garbage-collection lifecycle support.

### Exception identity after terminal generator failure

A terminal-state regression fixture now calls `throw()` after an uncaught
exception has already closed a suspended generator. It verifies that the newly
supplied exception is propagated to the caller as the exact same object, not
merely as an exception with an equivalent message. This supplements the
existing terminal send/throw behavior checks with an object-identity assertion;
it does not imply generator finalization or complete object-lifecycle support.

### Argument snapshot cleanup on pre-yield exceptional exit

Two fixtures exercise an exception thrown before the generator reaches its
first yield, once with a fifth fixed argument and once with variadic arguments
that occupy the stack snapshot. After catching the exception, each fixture
mutates the caller's original array and checks that the generator remains
closed. This covers the exceptional cleanup path for both snapshot layouts;
it is not a proof of exact destructor timing or complete generator GC support.

### Register-argument snapshot cleanup on pre-yield exceptional exit

A focused pre-yield failure fixture now passes an array through a register-resident
fixed parameter, throws before the first suspension, and then mutates the caller's
array after catching the exception. This complements the existing fifth-parameter
(stack snapshot) and variadic snapshot cases, covering the distinct register-slot
capture path. The assertion checks observable copy-on-write isolation and terminal
state; it does not claim exact destructor timing or complete generator GC support.

### Generator-closure stack argument snapshot coverage

Generator closures use a distinct argument-register layout because the closure
object occupies the first register. A regression fixture now passes an array as
the first stack-resident closure parameter, mutates the caller's array before
the first resume, and verifies that the closure body observes the captured
value. This complements fixed-function and variadic snapshot coverage; it is
not evidence of complete closure lifecycle or GC support.


### Generator-method stack argument snapshot coverage

Non-static generator methods use a distinct argument-register layout because
the receiver occupies the first register. A regression fixture now passes an
array as the first stack-resident method parameter, mutates the caller's array
before the first resume, and verifies that the method body observes the
captured value. This complements the corresponding closure stack-argument
case; it is focused argument-snapshot coverage, not evidence of complete
generator lifecycle or GC support.


### Static generator-method stack argument snapshot coverage

Static generator methods use all four user-argument registers, unlike
instance methods where the receiver occupies the first register. A regression
fixture passes an array as the fifth static-method parameter (the first
stack-resident parameter), mutates the caller's array before the first resume,
and verifies that the generator body observes the captured value. Together
with the instance-method and closure fixtures, this distinguishes the three
wrapper layouts without claiming broader lifecycle or GC guarantees.

### Static generator-method mixed fixed/variadic stack snapshot coverage

A static generator-method fixture now combines a fixed parameter beyond the
four register-resident user arguments with a variadic tail. Both values are
arrays passed on the stack; the caller mutates each after generator creation
but before the first resume. The generator body must still observe the
original fixed and variadic values, while the caller observes its mutations.
This specifically exercises the static-method wrapper's mixed fixed/variadic
stack capture boundary and remains focused snapshot/COW coverage, not a claim
about complete generator lifecycle or GC support.

### Static generator-method variadic register/stack boundary coverage

A static generator-method fixture with a variadic-only signature now places
variadic values across the four user-argument registers and the stack tail.
It mutates an array from the register-resident portion and another from the
stack-resident portion after generator creation but before the first resume.
The body must observe both original values while the caller retains both
mutations. This checks the variadic capture transition at the register/stack
boundary; it is not a broader lifecycle or GC guarantee.


### Instance generator-method variadic register/stack boundary coverage

An instance generator method now exercises a variadic-only signature with
three user arguments in registers and the fourth on the stack (the receiver
occupies the first argument register). The fixture mutates array values from
both sides of that boundary before the first resume and verifies that the
generator sees the original snapshots while the caller retains its mutations.
This covers the instance-method variadic capture layout specifically; it does
not imply complete generator lifecycle or GC support.


### Instance generator-method variadic early-terminator coverage

A second instance-method variadic fixture supplies only one argument, so the
remaining register argument slots contain the variadic terminator and there is
no stack-resident variadic tail. The caller mutates the supplied array before
the first resume; the generator must retain the original value. This exercises
the early-terminator path separately from the three-register-to-stack boundary
case, without making broader lifecycle or GC claims.


### Static generator-method variadic early-terminator coverage

A static generator method with a variadic-only signature now supplies a
single array argument, leaving the remaining user-argument registers
terminated without a stack-resident variadic tail. The caller mutates the
array before the generator's first resume; the body must still observe the
original value while the caller retains its mutation. This covers the
static-method early-terminator path separately from the existing
four-register-to-stack boundary case. It is focused argument-snapshot/COW
coverage, not a claim about complete generator lifecycle or GC support.


### Generator-closure variadic early-terminator coverage

A generator closure with a variadic-only signature now receives one array
argument, leaving the remaining user-argument registers terminated and no
stack-resident variadic tail. Because the closure object occupies the first
argument register, this exercises the closure wrapper's early-terminator
layout separately from the function, instance-method, and static-method
cases. Mutation before the first resume must not change the captured value.
This is focused snapshot/COW regression coverage, not a claim about complete
closure or generator lifecycle/GC support.


### Generator-closure variadic register/stack boundary coverage

A generator closure variadic-only fixture now supplies three values through
the user-argument registers and a fourth through the captured stack tail; the
closure object occupies the first physical argument register. Arrays on both
sides of that boundary are mutated before the first resume, and the body must
observe their original values while the caller retains the mutations. This
covers the closure-specific variadic transition independently from the
instance-method layout. It is focused snapshot/COW coverage, not a claim about
complete generator/closure lifecycle or GC support.


### Generator-closure mixed fixed/variadic stack snapshot coverage

A generator closure fixture now combines a fixed parameter beyond the
closure's three user-argument registers with a variadic tail. Both values
occupy the captured stack area: the fixed array is the first stack-resident
user parameter and the variadic array follows it. Mutating both caller arrays
before the first resume must leave the closure body observing their original
values. This covers the closure-specific mixed fixed/variadic capture layout;
it is focused snapshot/COW coverage, not a claim about complete generator or
closure lifecycle/GC support.


### Generator-function variadic register/stack boundary coverage

A generator function with a variadic-only signature now supplies values across
all four user-argument registers and the captured stack tail. The fixture
mutates array arguments from both regions before the first resume and verifies
that the generator body sees the original snapshots while the caller retains
its mutations. This checks the plain-function variadic layout independently
from closure and method wrappers; it is focused snapshot/COW coverage, not a
claim about complete generator lifecycle or GC support.

### Generator-function variadic early-terminator coverage

A second plain-function variadic fixture supplies a single array argument,
leaving the remaining argument registers terminated and no stack-resident
variadic tail. Mutation before the first resume must not alter the value
observed by the generator body. This exercises the function wrapper's
early-terminator path separately from the register/stack boundary case and
does not imply complete lifecycle or GC support.


### Instance generator-method mixed fixed/variadic stack snapshot coverage

An instance generator method now combines three register-resident user
parameters with a fixed array parameter and a variadic array tail on the
captured stack. The receiver occupies the first physical argument register,
so this fixture checks the instance-method layout where both the final fixed
parameter and variadic tail are stack-resident. Mutations before the first
resume must remain visible to the caller but not replace the generator's
captured values. This is focused snapshot/COW regression coverage, not a
claim about complete generator lifecycle or GC support.

### Static generator-method mixed fixed/variadic stack snapshot coverage

A static generator method now combines three register-resident user arguments,
a fixed array parameter in the fifth position, and a variadic array tail in
the sixth position. Both the fixed parameter and variadic tail therefore cross
the four-register user-argument boundary into the captured stack area. Mutating
both caller arrays before the first resume must leave the generator observing
their original values. This is focused static-method argument snapshot/COW
coverage, not a claim about complete generator lifecycle or GC support.

### Aliased suspended-generator reachability coverage

A suspended generator is assigned to a second variable, then the first
variable is unset. The remaining alias must still resume the same suspended
context, yield the original object identity, and reach its return value.
This verifies the supported alias/reachability behavior across an ordinary
reference release. It does **not** verify final-release destruction, stack
reclamation, destructor execution, or complete GC support; those remain
separate lifecycle gaps.
### Generator close-unwind design contract (not yet implemented)

The reserved handler close-continuation field is not sufficient by itself to
close a suspended generator. Close must be a separate control-flow operation
with its own entry point and unwind cursor; it must not be implemented by
calling the ordinary exception dispatcher with a synthetic exception.

The first safe implementation should be scoped to a suspended generator and
must define explicit lifecycle transitions before changing the handler ABI:

| Current state | Close request | Required outcome |
| --- | --- | --- |
| CREATED | close | Mark CLOSED without entering the body; release owned captures through the common finalizer. |
| SUSPENDED | close | Enter close-unwind, run pending finally blocks, then mark CLOSED. |
| RUNNING | re-entrant close | Reject or defer according to the PHP compatibility contract; never recursively switch into the same stack. |
| COMPLETED / FAILED / CLOSED | close | Idempotent no-op; do not execute finally twice. |

The close operation needs a generator-local unwind context containing at least
the saved handler-chain head, current handler cursor, pending close status,
and any pending exception/throw state required by the chosen compatibility
policy. The implementation must save the caller's runtime context, install
the target generator's suspended stack and handler chain, and restore the
caller context on every exit path. A close barrier must prevent an outer
caller handler from being mistaken for a handler belonging to the generator.

For each handler in the generator's chain, close-unwind must inspect the close
continuation independently of the ordinary exception continuation. A missing
close continuation means that handler has no close-time finally action and may
be skipped. Before transferring control to a finally block, unlink or mark the
handler as consumed so that a throw or re-entry from that finally cannot run
the same block twice. After the finally block returns, continue from the
saved unwind cursor rather than restarting at the handler-chain head. The
ordinary exception path must continue to use only the ordinary continuation.

Delegation adds an ordering constraint. When an outer generator is suspended
inside yield-from, its delegated inner generator must be closed first; only
after the inner close has completed may the outer generator continue its own
handler unwind. This must work recursively for multiple delegation levels and
must not confuse a delegated generator's handler chain with the outer
generator's chain. The outer generator must retain enough delegation state to
resume its close cursor even if an inner finally block throws.

Exception behavior during close is a compatibility gate, not an implementation
detail to guess. The runtime must define and test what happens when a finally
block throws while close is already unwinding, including whether the new
exception replaces, chains with, or is reported alongside an earlier pending
exception. The rule must match the intended PHP version and must preserve
caller-context restoration. No exception may jump into a handler belonging to
a different suspended generator.

The common finalizer should be idempotent and separate logical close from
physical reclamation. It may release generator-owned captured arguments and
managed sent values only after proving those slots are still owned by that
generator. It must not individually free the arena-owned resume barrier. Reclaim
of the private stack and capture buffers remains blocked until target-specific
allocation metadata and matching free operations exist. Reaching an object
reference count of zero must not be treated as proof that __destruct() ran.

Required focused tests before enabling close dispatch:

- Closing a never-started generator does not execute its body or finally.
- Closing a suspended generator executes each pending finally exactly once,
  in LIFO order, and does not resume statements after the suspended yield.
- A finally block that throws follows the documented close-exception policy;
  the caller's handler context remains intact.
- Closing nested yield-from chains closes leaf-to-root and executes every
  pending finally once, including a throw in an inner finally.
- Repeated close, close after completion/failure, and attempted re-entrant
  close have deterministic outcomes.
- Ordinary throw() and uncaught generator exceptions still use the ordinary
  exception continuation and never enter close-only dispatch.

Until these tests pass on both PE/Windows and ELF/Linux AOT runs, the close
continuation remains reserved metadata and generator destruction/finally
unwinding must remain documented as unsupported.

### Compiler lowering boundary for generator close (audited)

The current Compiler::compileTryCatch() emits two ordinary control-flow
labels for a try/finally region: finallyNormal for normal completion and
finallyExc for exception propagation. The ordinary handler is installed with
RCX = catchLabel when catches exist, or RCX = finallyExc when there is no
catch; RDX is explicitly zero at both the try-body and catch-body handler
install sites. Thus the handler node's reserved close field is not populated
from the AST's finally block today.

finallyExc is not a valid close continuation. It saves the active exception,
executes the finally body, and then calls ordinary rt_throw with the saved
exception. Routing generator close through this label would turn close into
exception propagation and could escape into a caller handler rather than
resume the generator's close-unwind cursor. finallyNormal is not sufficient
either: it jumps to the lexical end label and has no return edge to a runtime
unwind driver.

The compiler's finallyByDepth table and emitUnwind() provide inline finally
execution for compiler-known exits such as return and explicit control-flow
unwinding. emitUnwind() first calls rt_try_pop, then emits the registered
finally statements inline in descending handler-depth order. This is
compile-time lowering for paths where the compiler is emitting the exit; it
is not a runtime traversal mechanism for a generator whose native stack was
suspended earlier and whose wrapper later loses its last reference.

A future close-capable lowering therefore needs a third, close-specific
continuation for each active try/finally handler. That continuation must enter
the finally body under a close-unwind protocol and return to the runtime's
saved unwind cursor, not to finallyNormal or finallyExc. The handler must be
marked consumed before entering user finally code. The close continuation
must be absent for try/catch regions without finally, and the generator resume
barrier must remain a boundary rather than a user finally frame.

This distinction also applies to try/catch/finally: the catch handler and the
finally cleanup obligation are not interchangeable. Once a catch has been
selected, the catch body's separate handler protects its exceptional exit so
the same finally executes once. Close must bypass catch matching, execute the
pending finally obligation once, and never manufacture a catchable exception
merely to reach the cleanup body.


### Generator close entry and delegation-state boundary (runtime audit)

The current generator object has saved stack/caller-stack pointers, a saved
handler-chain head, a caller handler-chain head, and a reusable resume barrier.
It does not have a dedicated close state, close cursor, or delegated-child
slot. The existing state values distinguish created, suspended, returned, and
failed; none represents a logically closed generator.

The active `yield from` implementation keeps the delegated generator pointer
in a local slot in the suspended native frame of `rt_gen_yield_from`. Its
resume loop reads the inner generator state, forwards send/throw operations,
and resumes the inner generator. This means the delegation relationship is
recoverable only by re-entering that suspended frame (or by introducing an
explicit separately owned delegation field); it is not available to a
wrapper-only finalizer by inspecting the generator object's current fields.

Consequently, a close implementation cannot safely consist of walking
`OFF_HEAD` and invoking close continuations. It must first establish a
close-entry protocol that can re-enter the suspended generator stack without
performing an ordinary resume, then teach the suspended yield-from frame to
propagate that close request to its inner generator before unwinding the outer
generator's handlers. The protocol must preserve the distinction between
normal send, injected throw, and close; reusing the current normal/throw
action values without an explicit third-state contract risks treating close as
a value delivery or an exception.

The resume barrier is also not a user cleanup frame: it is the boundary that
returns control to the resumer. A close entry must stop at that boundary,
restore the caller's handler head and stack exactly once, and report completion
without routing through the ordinary exceptional-exit path. The current
exception barrier marks failure and calls `rt_throw`; that path is therefore
not a valid close completion mechanism.

Implementation order is constrained by these facts:

1. Add explicit generator lifecycle/close state and define idempotent close
   transitions without changing ordinary resume or throw behavior.
2. Add a dedicated close-entry handoff across the saved generator stack and
   resume barrier, with caller-context restoration on all exits.
3. Add close-aware handling to the suspended yield-from frame so delegation
   closes inner-to-outer; only then unwind the outer handler chain.
4. Add compiler-emitted close continuations for active try/finally handlers,
   with a consumed marker and a return edge to the close cursor.
5. Validate single-level close and finally-once behavior before enabling
   nested delegation close; keep physical stack reclamation separate.

Until these pieces exist and pass PE and ELF AOT regressions, generator
destruction must not be described as running finally blocks.

### String search offsets: `strrpos()` and `strripos()`

`strrpos($haystack, $needle, $offset = 0)` now searches from a positive offset
or limits the search end to the corresponding position counted from the end
for a negative offset. A negative offset before the beginning, or a positive
offset beyond the string, returns `false`.
`strripos()` delegates to the same offset handling after ASCII case folding.
Regression coverage checks default, positive, negative, exact-boundary, and
out-of-range offsets. This remains byte-oriented search; it does not add
multibyte-string semantics.

### Empty search needles

`strpos()` now raises `ValueError` for an empty needle, matching the PHP 8+
contract. `stripos()` inherits the same check through `strpos()`; `strrpos()`
and `strripos()` inherit it through their search loop. Regression coverage
checks all four entry points.

### `array_key_exists()` argument validation

`array_key_exists()` now raises `TypeError` when its second argument is not an
array, rather than silently returning `false`. Regression coverage exercises
an object argument and verifies the exception path.

### `array_merge()` argument validation

`array_merge()` now raises `TypeError` if any supplied argument is not an
array instead of silently skipping that argument. Regression coverage checks
a mixed array/scalar call.

### Array search and counting argument validation

`in_array()` and `array_search()` now reject a non-array haystack with
`TypeError`. `array_count_values()` and `array_column()` likewise reject a
non-array first argument. Regression tests cover each invalid-argument path.

### `array_reduce()`, `array_pad()` and `array_slice()` argument validation

These functions now raise `TypeError` when their first argument is not an
array. Regression coverage exercises the invalid first-argument path for all
three functions; valid-input behavior is otherwise unchanged by this patch.

### `array_sum()` and `array_product()` argument validation

Both functions now raise `TypeError` for a non-array first argument instead of
silently returning zero. This change covers argument validation only; numeric
coercion and floating-point accumulation are not expanded by this patch.

### `array_shift()` and `array_unshift()` argument validation

Both functions now raise `TypeError` when their first argument is not an
array, rather than returning a null-like or zero result. Regression tests cover
the invalid first-argument path for each function. Valid array mutation and
return-value behavior are unchanged by this validation change.

### `array_pop()` and `array_push()` argument validation

`array_pop()` and `array_push()` now reject a non-array first argument with
`TypeError`. `array_push()` also rejects calls that omit the value to append
with `ArgumentCountError`. Regression coverage exercises these invalid calls.


### `explode()` limits and empty separators

`explode()` now raises `ValueError` for an empty separator instead of
returning an empty array. Its optional limit is honored: zero is treated as
one, a positive limit caps the number of returned elements while preserving
the unsplit remainder in the final element, and a negative limit removes that
many trailing elements from the unlimited split result. Regression tests cover
positive, zero, and negative limits, including a negative limit that removes
all elements.

### `str_repeat()` negative counts

`str_repeat()` now raises `ValueError` when the repetition count is
negative rather than silently returning an empty string. Zero and positive
counts retain the existing behavior.


### String splitting width validation

`str_split()` and `chunk_split()` now raise `ValueError` when their chunk
length is zero or negative. `wordwrap()` likewise rejects a zero or negative
line width instead of silently substituting a width of one. Regression tests
cover both zero and negative values for all three functions.


### `array_replace()` argument validation

`array_replace()` now rejects a non-array first argument and any non-array
replacement argument with `TypeError`, rather than silently skipping invalid
inputs. Regression tests cover both positions.

### Recursive array operation argument validation

`array_merge_recursive()` now rejects every non-array input with `TypeError` instead of silently skipping invalid arguments. `array_replace_recursive()` validates its base array and every replacement array, rather than substituting an empty base or ignoring invalid replacements. Existing recursive algorithms and raw-bucket replacement behavior are unchanged. Regression coverage checks invalid arguments for both operations.

### Associative array comparison argument validation

`array_diff_assoc()` and `array_intersect_assoc()` now raise `TypeError` when the base value or any comparison argument is not an array. They no longer return an empty result or silently skip invalid comparison inputs. Existing key/value comparison behavior is unchanged. Regression coverage checks invalid base and comparison arguments for both functions.


### Array value and key comparison argument validation

`array_diff()`, `array_intersect()`, `array_diff_key()`, and
`array_intersect_key()` now raise `TypeError` when the base array or any
comparison argument is not an array. Invalid comparison inputs are no longer
silently skipped or converted into an empty result. Their existing value/key
matching and raw-bucket preservation behavior is otherwise unchanged.
Regression coverage checks invalid base and comparison arguments for all four
functions.


### User-comparator array operation argument validation

The user-comparator variants `array_udiff()`, `array_uintersect()`,
`array_diff_ukey()`, `array_intersect_ukey()`, `array_diff_uassoc()`, and
`array_intersect_uassoc()` now reject a non-array base argument or any
non-array comparison argument with `TypeError`. They also require at least
one comparison array and a comparator, raising `ArgumentCountError` when the
comparator argument is missing. Comparator invocation and comparison semantics
remain unchanged. Regression tests cover invalid base arrays, invalid
comparison arrays, and missing comparators for all six functions.


### Array key-case and list argument validation

`array_change_key_case()` now raises `ValueError` unless its case mode is
`CASE_LOWER` (0) or `CASE_UPPER` (1), rather than treating every other
value as lowercase. `array_is_list()` now raises `TypeError` for a
non-array argument instead of returning `false`. Regression tests cover both
invalid case modes and a non-array list-check argument.


### Array padding size validation

`array_pad()` now rejects requested absolute sizes greater than 1,048,576
with `ValueError`, matching the runtime's documented size limit. Regression
coverage checks both positive and negative oversized lengths.


### Array fill count validation

`array_fill()` now rejects counts above 1,048,576 with `ValueError`,
in addition to its existing negative-count validation. A regression test
covers the upper boundary.


### User-comparator associative array differences and intersections

The standard library implements `array_udiff_assoc()` and
`array_uintersect_assoc()`. Both preserve keys from the first array and
require matching keys in comparison arrays; values are compared through the
user-supplied comparator. The difference variant retains entries for which no
comparison array has both the same key and comparator-equal value, while the
intersection variant retains entries matching every comparison array.
Regression tests cover case-insensitive value comparison, required callback
arguments, and non-array comparison arguments.

The related `array_udiff_uassoc()` and `array_uintersect_uassoc()`
variants use separate user callbacks for value and key comparison. They retain
the original keys from the first array and apply both comparators when matching
entries across comparison arrays. Regression tests exercise case-insensitive
matching for both key and value callbacks.


### String padding and substring-count validation

`str_pad()` now raises `ValueError` when the padding string is empty or
when the padding mode is not `STR_PAD_LEFT`, `STR_PAD_RIGHT`, or
`STR_PAD_BOTH`. `substr_count()` now raises `ValueError` for an empty
needle instead of returning zero. Regression tests cover all three invalid
argument cases.


### Base-aware integer conversion

`intval()` now accepts its optional base argument, validates bases from 2
through 36 (or 0 for automatic detection), and parses signed strings using
the selected radix. Automatic mode recognizes decimal, hexadecimal, binary,
and octal prefixes; explicit hexadecimal and binary modes accept their
standard prefixes. Parsing stops at the first character that is not a valid
digit for the selected base. Invalid bases raise `ValueError`. Regression
tests cover explicit and automatic bases, signs, prefixes, invalid digits,
and invalid-base errors.


### Numeric string recognition

`is_numeric()` now recognizes decimal strings with optional signs,
fractional parts, and scientific-notation exponents. It accepts leading and
trailing whitespace around an otherwise valid numeric string, while rejecting
incomplete exponents, repeated decimal points, and trailing non-numeric text.
Regression tests cover accepted decimal/exponent forms and malformed values.


### `str_contains()` empty needles

`str_contains()` now returns `true` when its needle is an empty string, including when the haystack is also empty. This follows the PHP 8 contract and is intentionally distinct from `strpos()`, which raises `ValueError` for an empty needle. Regression coverage checks empty/empty, non-empty/empty, present, and absent needles.


### Empty-needle string predicates and array boundary keys

`str_contains()`, `str_starts_with()`, and `str_ends_with()` all return `true` for an empty needle, including when the haystack is empty. This is distinct from the empty-needle error raised by `strpos()` and its case-insensitive/reverse variants. Regression coverage now exercises all three predicates. `array_key_first()` and `array_key_last()` are also covered for sparse/mixed-key arrays and empty arrays (returning `null`).


### `trim()`, `ltrim()`, and `rtrim()` character ranges

The optional character-list argument now recognizes ascending byte ranges written as `start..end` (for example, `a..z` and `0..9`) in addition to individual literal characters. The range parser is shared by all three trimming functions. Regression coverage checks left, right, and two-sided trimming while preserving characters outside the selected range.


### Two-sided trim character-range handling

`trim()` now applies the same character-list range matcher to both the left and right edges. Previously, the right-edge path treated range syntax such as `0..9` as literal characters, so trailing digits were not removed. Regression coverage checks numeric ranges on both edges and alphabetic ranges on both edges.


### Runtime allocation metadata and realloc boundary (initial implementation)

Reallocatable allocations returned by `rt_alloc` now reserve a 32-byte
Runtime-owned header immediately before the payload. The header records a
magic value, requested payload size, allocation kind, and owner slot. The
payload remains 16-byte aligned and its existing string/array layouts are
unchanged. On ELF, the OS allocator's 16-byte size-class header remains below
the Runtime header; the two metadata layers are deliberately independent.

`rt_realloc` validates the Runtime magic and allocation kind, obtains the
original requested size from metadata, and delegates the actual resize to
`rt_os_realloc`. It rewrites the Runtime header after a successful resize.
String append and both external-array-entry growth paths now use this helper
instead of calling the OS realloc routine directly. The legacy old-size
argument remains in the call ABI but is not trusted.

This is an initial realloc protocol, not a complete release implementation.
`rt_alloc_bump` allocations (objects, array headers, closures, reference
boxes, and handler nodes) remain arena-owned and are intentionally rejected by
`rt_realloc`. Physical release, owner-chunk descriptors, double-release
detection, and generator-stack reclamation remain separate unfinished work.


### Runtime realloc metadata size and nested-call correction

The first metadata implementation accidentally stored the cumulative
`__aot_mem_total` counter in the per-allocation requested-size field. The
allocator now preserves the original request independently and writes that
value to the Runtime header, so `rt_realloc` copies and records the correct
allocation extent. Its nested OS-realloc call also reserves the required
32-byte Win64 shadow area. These corrections address the Linux stage2
self-hosting crash and make the nested-call ABI explicit. Linux ELF CI and
Windows PHP CI both pass for the corrected metadata implementation.


### Array-entry realloc failure fallback

Both external-entry growth paths (`rt_array_set()` and
`rt_array_append_arr()`) now check the result of `rt_realloc()`. If the
platform allocator cannot resize the existing block, the old allocation is
left intact and the runtime retries growth through its existing allocate-and-
copy path. The array header is updated only after a successful resize or copy
allocation, rather than publishing a null entries pointer after realloc
failure. The fallback labels precede the destination-size reload, so both
paths recompute RCX after the failed realloc call before invoking rt_alloc;
the fallback also re-enters the stack-reservation sequence. Deterministic
out-of-memory injection is not yet part of the self-test harness.


### Windows bump-chunk allocation failure

The Windows bump allocator now checks the result of the 256 KiB chunk
allocation before computing or publishing the arena cursor and end pointers.
If HeapAlloc fails, it returns null while leaving the previous arena globals
unchanged. The dedicated-allocation path also shares the balanced slow-path
frame epilogue. This prevents a failed chunk allocation from poisoning later
small allocations with addresses derived from a null base.


### Runtime allocator size overflow and mmap failure handling

The Linux size-class growth loop now rejects a request if doubling the
capacity wraps to zero, and checks the unsigned address addition before using
the current mmap chunk. The slow path recognizes Linux mmap error returns
(the reserved negative-errno pointer range) before writing allocator metadata
or publishing arena bounds. These failures return null with the allocator's
saved registers and temporary stack slot balanced. Runtime header overhead
addition, realloc old/new size overhead, and Windows bump alignment/address
addition also reject unsigned wraparound instead of passing a truncated size
to the platform allocator. This hardening does not add deterministic OOM
injection; the normal CI suite verifies that the emitted runtime still builds
and executes its existing regression suite.


### Array container builders and borrowed raw bucket reads (audited implementation)

The current standard-library builders use two distinct read paths. The
runtime primitive `rt_array_raw_at` returns the tagged value stored in a
bucket without retaining it; it is a borrowed view and is safe only while the
source bucket remains live. The ordinary array insertion helpers then call
`rt_share` before publishing a destination bucket. The helper named
`__aot_array_replace_raw` is intentionally misleading if read as an ownership
transfer: it lowers to `rt_array_bind_ref`, whose implementation first shares
the incoming payload and then replaces/binds the destination bucket. It is
not the `rt_array_set_raw` transfer contract.

| Builder | Source read and destination behavior | Ownership observation |
| --- | --- | --- |
| `array_values()` | Reads each source bucket with `rt_array_raw_at`, then appends through the ordinary sharing path. | Preserves a `TYPE_REF` box pointer; ordinary managed payloads acquire a destination owner. |
| `array_merge()` | Reads raw bucket values; integer keys append normally, string keys use `__aot_array_replace_raw`. | Both destination paths share the borrowed payload; string-key replacement also detaches/replaces rather than assigning through an existing reference bucket. |
| `array_slice()` | Builds key/value snapshots, reads each snapshot bucket raw, then inserts into the result using ordinary assignment/append. | Result buckets acquire their own ordinary payload owner and retain reference-box identity. The intermediate snapshots are additional containers. |
| `array_reverse()` | Uses `array_values()` as a value snapshot, then raw-reads into a new result. | Destination insertion shares values; the intermediate snapshot has no recursive final-release path. |
| `array_filter()` | Reads a value for the predicate, then raw-reads the original bucket for a kept result and assigns it to the output. | Predicate evaluation and result storage are separate paths; retained reference buckets preserve their box identity. |

These builders do not call the ownership-transfer-only `rt_array_set_raw`
with a borrowed value. Their destination insertions pass through sharing
helpers, while raw reads preserve the identity of a reference box that would
otherwise be obscured by a normal value read. This is an important distinction:
raw access itself does not create an owner.

The audit does not establish temporary-container cleanup. In particular,
`array_slice()` and `array_reverse()` construct intermediate arrays, and
`rt_release` does not recursively release entries when an array header loses
its last owner. Their nested payload retain counts therefore cannot be treated
as balanced by temporary-array scope exit today. The allocator also keeps the
array headers and entry buffers for process lifetime. Recursive array
finalization remains gated on a complete builder/temporary ownership matrix,
exception-path coverage, and an explicit cycle policy.

The one-array, null-callback `array_map()` fast path returns the input array
directly; it does not build a bucket-by-bucket copy. Other `array_map()`
paths invoke callbacks and construct result arrays, so their callback
temporaries and exceptional exits require a separate audit rather than being
inferred from the raw-copy builders above.


### Callback array mapping and shift/unshift snapshot lifetimes (audited implementation)

`array_map()` has three materially different paths:

- With one array and a null callback, it returns the original array value directly;
  no bucket-by-bucket result is constructed.
- With one array and a callback, it iterates the original keys and invokes the
  callback with each value, storing each callback result under the same key.
- With multiple arrays, it first creates an `array_values()` snapshot for each
  input, builds a temporary row for each numeric position (padding exhausted
  inputs with null), and either returns the row or invokes the callback with
  its elements. The result is numerically indexed.

The multi-array path therefore creates multiple snapshot containers plus
per-iteration row containers. Callback results are inserted into the output
through normal array assignment. A callback exception exits before the output
is returned, but the current runtime has no scope cleanup records for these
temporary arrays; because array final release does not recurse through bucket
payloads, this path is not a verified temporary-owner cleanup boundary.
The existing `array_map_multi` fixture verifies key preservation for the
single-array callback path, row construction, null padding, and multi-array
callback results. It does not exercise callback-thrown exceptions or
allocation-failure unwinding.

`array_shift()` and `array_unshift()` use a snapshot/rebuild strategy rather
than an atomic bucket transfer:

| Operation | Snapshot and mutation order | Ownership / alias behavior |
| --- | --- | --- |
| `array_shift()` | Captures keys and `array_values()`; reads the first snapshot value normally for the return value; unsets every original bucket; rebuilds remaining entries. | Existing reference buckets are reinserted from raw snapshot reads, preserving box identity. The returned first value is read before the original bucket is removed, so ordinary managed payloads get a separate return owner. |
| `array_unshift()` | Captures keys and values; unsets every original bucket; inserts new arguments; rebuilds prior entries from raw snapshot reads. | New arguments use ordinary assignment and acquire destination ownership. Existing reference boxes keep their identity; ordinary nested values remain COW-separated. |

Regression fixtures already cover surviving and removed reference aliases,
COW-shared arrays, associative keys, nested return-value COW, and the inserted
argument's COW behavior (`reference_array_shift_keeps_shifted_alias`,
`reference_array_shift_removed_alias_survives`,
`reference_array_shift_cow_copy_preserves_alias`,
`reference_array_unshift_keeps_existing_alias`,
`reference_array_unshift_cow_copy_isolated_plain_values`,
`array_shift_returned_nested_value_is_copy_on_write`, and
`array_unshift_array_argument_is_copy_on_write`).

These tests establish selected value and alias semantics, not exception-safe
transactionality or temporary snapshot reclamation. If a future implementation
adds recursive array finalization, it must not release the `$vals` snapshot
before all raw reads have been copied into the rebuilt destination. It must
also define what happens if allocation fails partway through the rebuild;
today there is no deterministic OOM injection or rollback protocol for these
multi-step operations. No recursive release or rollback behavior is implied
by the existing alias regressions.


### Array chunking, combining, uniqueness, and sort snapshots (audited implementation)

The next builder group uses the same borrowed-read versus destination-owner
boundary, but its intermediate-container shapes differ:

| Builder | Source access and destination path | Reference / COW behavior |
| --- | --- | --- |
| `array_chunk()` | Enumerates source keys, reads each value with `rt_array_raw_at`, and assigns it into a chunk. Completed chunks are appended to the outer result. | Raw reads preserve reference-box identity; ordinary insertion shares managed payloads. Both packed and preserved-key forms are covered by alias/COW fixtures. |
| `array_combine()` | Creates `array_values()` snapshots for keys and values, then reads each value snapshot bucket raw and calls `__aot_array_replace_raw` for the result. | The helper lowers to `rt_array_bind_ref`, which shares the incoming payload before storing it. Value reference boxes therefore remain shared. Duplicate result keys replace the prior result bucket; this is replacement, not assignment through a prior reference bucket. |
| `array_unique()` | Reads each candidate normally for comparison and stores it in a `$seen` array; when retained, it separately reads the original bucket raw into the result. | Comparison values and output storage are distinct. The output preserves a retained reference box; ordinary nested values are shared through normal insertion and remain COW-separated. |
| `sort()` / `rsort()` / `asort()` / `arsort()` / key sorts | Build key and `array_values()` snapshots, reorder snapshot values using raw bucket reads for swaps, then unset and rebuild the source array from raw snapshot reads. | Reference-box identity follows moved values; ordinary payloads are shared into the snapshot and rebuilt destination. The rebuild happens after comparison/sorting is complete. |
| `usort()` / `uasort()` | Use the same snapshot-and-rebuild shape, but invoke the user comparator while sorting the snapshots. | A comparator exception occurs before the original array is unset, so the source array has not yet entered the rebuild phase. Temporary snapshots still lack scope cleanup. |
| `array_splice()` | Builds key/value snapshots, replacement snapshots, new key/value staging arrays, and a removed-result array; only then unsets the original buckets and rebuilds the source. | Raw reads preserve aliases in both surviving and removed values, and replacement-array reference values are preserved. This is a staged rebuild, not an allocation-failure-atomic transaction. |

The runtime binding path is significant here. The compiler maps
`__aot_array_replace_raw` to `rt_array_bind_ref`; that entry point sets
bind-reference mode and enters the common array-set implementation. The
implementation calls `rt_share` on the incoming value before searching or
publishing the destination. In ordinary replacement mode, an existing
reference bucket is updated through its box; bind-reference mode deliberately
replaces the bucket pointer instead. The ordinary insertion path also shares
new string keys and stores the already-shared value. Thus these builders do
not hand a borrowed raw value to the transfer-only `rt_array_set_raw`
primitive.

Existing regressions cover `array_chunk()` reference preservation in packed
and preserved-key modes, nested-value COW, `array_combine()` value-reference
preservation and duplicate-key replacement, and `array_unique()` retained
reference preservation. Existing sort and splice fixtures cover moved and
surviving aliases. These are targeted semantic checks; they do not establish
that every intermediate owner is reclaimed.

Several paths create more than one temporary container: `array_combine()`
creates key/value snapshots; `array_unique()` creates `$seen`; sort
operations create key/value snapshots; and `array_splice()` stages several
arrays before rebuilding. The current array final-release path only decrements
the array header reference count; it does not recursively release bucket
payloads or reclaim entry storage. Consequently, normal scope exit and
exception exit do not prove balanced nested payload ownership. User-comparator
sorts preserve the original source until sorting completes, but their
snapshots still lack exception cleanup. The mutation/rebuild phase of
`array_splice()` and the sort family also has no deterministic OOM injection
or rollback protocol, so partial rebuild failure is not established as safe.

This audit does not enable recursive array finalization. That remains gated on
complete temporary-owner cleanup, exception and allocation-failure unwinding,
and an explicit policy for cycles and reference-box lifetime.


### Reference-box removal and object-property owner transitions (audited implementation)

A reference box is not itself a counted managed owner. `TYPE_REF` is
intentionally ignored by `rt_share()` and `rt_release()`; aliases and array
COW copies carry the same box pointer. The box payload is shared when
`rt_box_arg()` creates a new parameter box, while `rt_box_ensure()` moves the
slot's existing payload ownership into a newly allocated box. Re-encountering
an existing box in either helper reuses the pointer instead of allocating a
second box.

Array removal has two separate lifetime effects:

- `rt_array_unset()` releases the removed key and value, then compacts the
  remaining entries. If the removed value is a `TYPE_REF` box, that release
  is a no-op; it does not clear the box payload or invalidate exported aliases.
- Array COW copies the bucket's box pointer unchanged. Removing the bucket
  from one copy therefore does not remove the alias represented by the other
  copy, nor does it reclaim the box.

Existing regressions exercise exported aliases surviving source unset,
bucket unset, COW-copy unset, reinsertion as an independent bucket, nested
reference removal, and object payloads held through reference boxes
(`unset_reference_bucket_keeps_exported_alias_alive`,
`reference_box_unset_bucket_keeps_variable_alias_alive`,
`reference_unset_array_bucket_then_reinsert_is_independent`,
`reference_unset_bucket_cow_copy_retains_alias`,
`object_reference_box_survives_source_unset`,
`object_reference_box_survives_array_copy_and_unset`, and related nested
object/closure/by-reference-call fixtures). These tests establish alias
survival, not box reclamation. A box whose final language-level alias goes
away remains allocated, and its managed payload is not released through a
box finalizer; the bump allocator currently keeps box storage for process
lifetime.
 
The compiler's frame epilogue confirms the same boundary: `Scope::releaseSlots()`
marks boxed storage, and `emitFrameSlotReleases()` skips those slots on both
normal return and exception unwind. This is necessary while a box may have
escaped through another alias, but there is no box reference count or
last-alias notification that could decide when its payload becomes releasable.

The box-creation paths establish distinct initial payload ownership:

- `rt_box_ensure()` installs the variable's existing raw value directly into
  a new box. This transfers the slot's current owner into the box; it does not
  call `rt_share()`.
- `rt_box_arg()` creates a fresh parameter box for a non-boxed incoming value
  and calls `rt_share()` for the payload, because the caller's ordinary
  argument owner remains independent. If the argument is already a
  `TYPE_REF`, the existing box pointer is reused without another retain.

Overwriting a boxed variable is handled separately: `emitReleaseVarOld()`
releases its current payload before publishing a replacement. But that does
not handle the final disappearance of the alias group. `emitResetBoxedVar()`
switches the current variable to a fresh null box so older aliases remain
valid; the detached box still has no finalizer when its remaining aliases
eventually disappear.

By-reference closure capture copies the existing box pointer into the closure
capture area. Array reference insertion similarly stores the pointer, and
`rt_share()`/`rt_release()` intentionally do nothing for `TYPE_REF`. These
operations preserve alias identity under the current process-lifetime storage
policy, but provide no counted edge from which a future box reclaimer could
infer liveness. The same limitation applies to a fresh box created for a
by-reference call lvalue and retained by its temporary/writeback path.

Accordingly, the confirmed issue is retained memory and payload ownership,
not a demonstrated dangling-box/use-after-free: the bump allocator keeps box
storage valid, while the payload's counted owner is never dropped when the
last language-level alias disappears. Existing alias and exception fixtures
validate that escaped boxes remain usable; they do not test final-alias
reclamation or payload refcount balance. A safe fix requires box ownership
across every storage edge (including closure and array edges), plus cleanup
for closure/array final release and cycles; adding a box counter without those
edges would risk reclaiming a still-referenced box.


Ordinary object-property owner replacement follows a different path. For a
known declared instance property, `compilePropertyAssign()` shares the new
RHS when the write creates a separate owner, releases the old slot value, and
then stores the replacement. The dynamic-name path performs the corresponding
release for a resolved declared property; the runtime dynamic-property helper
handles its own storage path. Static-property assignment likewise releases
the previous cell value before sharing and publishing the new value. A
write that transfers an already-owned value skips the extra share/release
pair as directed by the `share` flag. Object cloning copies each class-id /
property slot and calls `rt_share()` for the copied slot, so arrays, strings,
and nested objects gain another ordinary owner while reference-box pointers
remain uncounted.

The current object release path only decrements `OBJECT_REFS_OFFSET`; when
the count reaches zero it does not invoke `__destruct()`, recursively release
property values, or reclaim the object allocation. Consequently, the property
replacement paths balance their immediate slot transition, but dropping the
last object owner does not release the object's property owners. Object graphs
and array/object cycles also have no tracing or cycle-collection policy. The
source-level reference-assignment path for instance and static properties is
explicitly rejected, so these findings do not imply property-reference alias
support.

The safe next lifecycle step is not to add a box counter or recursively
release properties in isolation. Box aliases are copied through variable
slots, array buckets, COW copies, closure captures, and by-reference call
paths, while object properties and array elements can form cycles. A correct
reclaimer needs a unified ownership model for all these edges, a cycle policy,
and reentrancy-safe object destruction before any final-release path is
enabled.

### Dynamic property helper: fallback owner imbalance (audited finding)

The runtime-generated `__aot_prop_set_dyn` helper receives the caller's
ownership mode in R9 and saves it in its local `-32` slot. The declared-property
match path uses that mode when replacing an identical pointer: an ordinary
assignment may have acquired a separate RHS owner and must release the old
property owner, whereas a raw COW write transfers the detached owner and must
not release it. The declared-property replacement path then publishes the
incoming value.

There are four call sites in the compiler. The two raw COW writeback sites pass
R9=0. The ordinary by-name assignment sites pass the `$share` flag, which is
normally 1 when the property write acquires a separate owner. Therefore the
fallback imbalance is reachable from both shared-owner and transferred-owner
call paths; it is not limited to one caller convention.

For a missing declared name, the helper either invokes `__set` or returns
without storing the value (the fixed object layout has no dynamic-property
slot). Neither fallback currently releases the incoming owner. The `__set`
case is not balanced by the callee: method parameter binding calls
`rt_share()` to create the callee's parameter owner, and frame cleanup later
releases that parameter owner. That lifecycle does not consume the helper's
original incoming owner. Thus the helper retains one excess owner after a
normal `__set` return; the no-`__set` path also drops an owned value without
releasing it. This applies to R9=1 shared RHS values and R9=0 transferred
values when those values are managed strings, arrays, or objects.

Exception unwinding adds a separate constraint. If `__set` throws, the
runtime unwinder restores the caller frame and skips the helper's post-call
instructions. A correct fix cannot merely append `rt_release` after the
indirect method call: it must also define cleanup for the exceptional path
(or revise the call/ownership convention so the callee receives a transferred
owner safely). The UNDEF sentinel used for `__unset` is immediate and
`rt_release` is a no-op for it, but that does not solve ordinary assignment
cleanup.

This is an owner-count imbalance, not evidence of use-after-free. Existing
dynamic-property selftests cover magic dispatch and declared-property access
semantics, but do not expose the managed-value reference count, so they do not
prove the imbalance or a fix. A focused regression needs a supported way to
observe the count transition, plus normal-return and throwing-`__set` cases,
before ownership code is changed. No runtime ownership code was changed in
this audit.


### Closure capture ownership and final-release boundary (audited implementation)

Closure values use a distinct TYPE_CLOSURE allocation. rt_closure_new()
allocates the header and capture slots from rt_alloc_bump(), writes the type
tag, and initializes each capture to NULL; the compiler then writes the code
pointer and capture values. The layout has no closure reference-count field.
The generic rt_share(), rt_ensure_owned(), and rt_release() helpers
recognize strings, arrays, and objects, but not TYPE_CLOSURE. Consequently,
copying a closure between ordinary variables, passing or returning it, and
dropping a closure-valued frame slot do not count or release closure-object
owners. The closure allocation itself is arena-retained.

Closure creation does acquire owners for by-value captures: the compiler loads
each capture and calls rt_share() before storing it in the closure payload.
This is significant for managed strings, arrays, and objects; scalar values
pass through unchanged. The implicit $this capture follows this creation
path too. By-reference captures instead box the outer variable and copy the
TYPE_REF pointer into the capture slot; that pointer is not retained by the
generic helpers and has the final-alias limitation documented above.

Invocation has a separate, balanced local-copy path for ordinary by-value
captures. emitClosureBody() copies each stored capture into a frame slot and
shares it (except $this, whose closure-owned capture is used directly).
The normal epilogue and the frame exception handler both run
emitFrameSlotReleases(), so these invocation-local owners are dropped on
either exit. This does not release the closure's persistent capture owner:
there is no closure finalizer to visit the capture slots when the closure
value's last language-level reference disappears. The $this capture likewise
has no corresponding closure-final-release transition.

Closure copies therefore alias the same closure allocation rather than
cloning its capture array, but there is no counted edge for those aliases.
Arrays and object properties can store closure values, yet their generic
rt_share()/rt_release() handling also does not establish or drop a closure
owner. This compounds the container final-release gaps: even if an enclosing
array or object owner count reaches zero, the current release helpers do not
walk its contents to release closure captures. Generator closures add the
separate generator-resource lifetime described in the generator audit; this
closure audit does not establish eventual release of suspended generator
state.

Existing closure tests establish invocation, by-value object identity,
captured-array COW behavior, source reassignment independence, by-reference
alias survival, and exception-safe frame behavior. They do not observe
closure/capture reference counts or prove final capture release after
unset(), overwrite, return, or container removal. The confirmed issue is
retained closure allocations and captured-value owners, not a demonstrated
dangling closure pointer: bump-allocated closure storage remains present.

A safe closure finalizer cannot be added in isolation. It needs a counted
closure owner model across variables, parameters, returns, arrays, object
properties, callback temporaries, and generator wrappers; final-release
handling for capture slots (including reference-box edges); and a cycle policy
for closures that capture containers or objects which refer back to them.
Releasing captures when a single variable is overwritten would be incorrect
because other aliases may still invoke the same closure. No runtime ownership
code was changed in this audit.


### Generator and closure capture cross-lifetime (audited implementation)

A generator closure uses the ordinary closure capture payload plus the generator
wrapper; these are two distinct storage lifetimes. emitClosureBody() emits a
generator wrapper with three user-argument registers because RCX carries the
closure pointer. The wrapper stores all four incoming registers in
OFF_ARG0..OFF_ARG3 and calls rt_share() for each. For a generator closure,
OFF_ARG0 is therefore the closure pointer; the generic helper currently
ignores TYPE_CLOSURE, so this does not establish a counted generator-to-closure
ownership edge. The closure allocation remains valid only because closure
storage is bump-allocated and not reclaimed today.

Before the first resume, the generator object retains the register arguments
and any fixed/variadic stack-argument snapshots. The capture helpers call
rt_share() for copied managed values; rt_gen_release_args() releases those
holds and clears the fields after parameter binding (also at first yield and
terminal cleanup). The generator exception barrier also calls
rt_gen_release_args() when the body escapes exceptionally. These are
temporary argument-snapshot holds, not ownership of the closure's persistent
capture slots and not a finalizer for the generator's suspended frame.

When the generator closure body starts, it reads the closure capture slots into
its own frame. Ordinary by-value captures (other than $this) acquire another
owner for the frame slot. Those frame owners are released by the closure body's
normal epilogue or frame exception handler. While the generator is suspended,
however, those frame slots remain live on its private stack. Dropping the last
user-visible generator reference does not currently re-enter that stack,
execute its pending finally blocks, or release those suspended frame owners.
A completed or failed generator does pass through the body cleanup path; the
unclosed suspended-generator case is the distinct gap.

The generator object is an ordinary object with a counted object owner, but
rt_release() only decrements that count; it does not invoke __destruct().
Thus last-owner release does not currently trigger generator close. The
generator's private stack and copied stack-argument buffer are allocated
separately, while its resume barrier is bump-allocated and intentionally
reused. A future finalizer must release only resources with proven generator
ownership and must never individually free the arena-owned barrier.

This creates a required ownership edge for any future closure finalization:
a live generator whose body has not yet copied its captures must keep its
closure object and capture payload alive. A safe design must either retain that
closure explicitly in the generator object until the body has safely bound its
captures, or define an equivalent transfer protocol. It must then coordinate
that edge with suspended-frame cleanup, by-reference capture-box edges,
delegated generators, and the close-unwind protocol. The current bump-allocation
policy masks premature closure reclamation; it is not proof that this edge is
correctly counted.

Existing generator-closure tests exercise fixed, variadic, and mixed
stack-argument snapshots, including mutation before first resume. They do not
test closure final release, generator final release, or dropping a suspended
generator closure while its frame is live. No runtime ownership code changed
in this audit.


### Unified heap-owner and storage-edge inventory (design baseline)

This section consolidates the audited ownership behavior into one model. It is
an inventory of the implementation at this commit, not a claim that the
runtime already has recursive destruction. A counted owner, a storage edge, a
final-release event, and physical reclamation are four different things:

- A **counted owner** is a language/runtime slot whose retain and release
  operations affect a payload counter.
- A **storage edge** is a pointer/value stored by another live allocation or
  runtime frame. The edge may be counted, borrowed, transferred, or currently
  untracked.
- **Logical final release** is the transition at which no counted owners remain.
  It is safe to run only if every owning edge participates in the same model.
- **Physical reclamation** returns memory to an allocator. The current bump
  arena cannot individually reclaim its fixed-size allocations, even if a
  future logical finalizer can release their children.

#### Current heap-kind matrix

| Kind | Layout / allocation | Generic owner accounting | Outgoing value edges | Current final-release behavior |
| --- | --- | --- | --- | --- |
| String | Header, length, bytes, trailing refs word; rt_alloc | Counted by rt_share / rt_release | No managed children | Counter decrements only; zero does not currently free the allocation |
| Array | 64-byte bump header; separately allocated entry buffer; refs at +40 | Counted by rt_share / rt_release; COW creates a new header and shares copied managed values | Entry key/value words; TYPE_REF entries are aliases to boxes and are not retained by generic helpers | Counter decrements only; entries and their managed values are not recursively released |
| Object | Bump allocation; [type, refs, classId, properties...] | Counted by rt_share / rt_release | Declared property slots; generator subclass uses the same property region for a mixed internal layout | Counter decrements only; no __destruct, property walk, or individual free |
| Closure | Bump allocation; [type, codePtr, captures...] | Not counted: generic share/release ignore TYPE_CLOSURE | By-value capture owners; by-reference capture TYPE_REF pointers | No finalizer; capture owners and closure allocation remain retained |
| Reference Box | Bump allocation; [type=TYPE_REF, value] | Box pointer itself is not counted; generic helpers treat TYPE_REF as a no-op | One payload value owner, plus aliases from variables, array entries, closure captures and call paths | No final-alias event; payload owner cannot be released safely today |
| Generator | Ordinary counted Object with 23 injected properties; owns a separate 256 KiB stack and optional copied stack-argument buffer | Only the outer object count is generic; generator-internal fields have mixed raw/tagged semantics | Tagged argument snapshots, current/key/return/sent values, body closure pointer, suspended frame slots; also raw stack/buffer/barrier/state pointers | Object count decrement does not close it; suspended frame and owned resources are not finalized on last release |

The matrix deliberately separates the outer generator object from its
internal resource graph. OFF_STATE, saved stack pointers, body address,
stack base, copied-argument-buffer pointer/count, handler heads, barrier,
busy/primed flags and auto-key state are runtime metadata, not ordinary tagged
value slots. In contrast, OFF_CUR, OFF_KEY, OFF_RET, OFF_SENT and captured
argument words can represent managed tagged values. OFF_ARG0 may also be the
generator closure pointer. A generic object-property walker would therefore
misinterpret raw metadata as PHP values and would still miss the private
suspended frame. Generator destruction must be type-aware.

#### Storage-edge classes that a future implementation must represent

| Edge class | Examples in this runtime | Required ownership rule |
| --- | --- | --- |
| Frame/local owner | Parameters, locals, temporaries, closure invocation captures | Acquire when a distinct slot owner is created; release on normal return and exception unwind; suspended generator frames remain live until explicit close/finish |
| Container owner | Array entry values; object declared properties | Insertion/replacement must distinguish share from transfer; container finalization must visit exactly the values it owns |
| Closure capture owner | By-value captures, including implicit $this | Closure retains each managed capture once; invocation-local shares are separate; closure finalization releases persistent captures once |
| Reference alias edge | Boxed variables, array reference buckets, closure by-ref captures, by-ref arguments | Box lifetime must count every aliasing edge or use a separately safe arena/root policy; final box release drops its payload owner once |
| Generator resource edge | Closure held before first resume, argument snapshots, suspended frame values, current/key/return/sent | Keep the body closure alive until capture binding/transfer is complete; release snapshots after binding; close/unwind suspended frames before releasing their locals; release tagged generator fields but never raw metadata as values |
| Runtime temporary edge | COW snapshots, builders, sort/splice temporaries, dynamic-property helper arguments | Every exceptional exit and early return must balance the same owner transfer as the normal path |

A storage edge must have one explicit mode: **borrowed** (no owner acquired),
**shared** (new owner acquired), **transferred** (existing owner changes
location), or **untracked** (known gap, not safe to finalize). Treating these
modes as interchangeable is the source of both leaks and premature-release
risks. In particular, an alias to a TYPE_REF box is not a counted edge merely
because the box's payload is a counted string/array/object.

#### Dependency order for a safe final-release design

The following order is a dependency constraint, not an implementation claim
that these finalizers already exist:

1. Define a uniform heap-owner header/state contract and tagged-value
   classification, including saturation/immortal behavior and a reentrancy
   or finalizing state. Preserve existing public value layouts or migrate all
   generated-code offsets atomically.
2. Make every owning storage edge explicit: frame slots, global/static cells,
   array buckets, object properties, closure captures, reference-box aliases,
   generator argument snapshots and generator result/current fields. Audit
   all share/transfer/replacement and exception paths against that inventory.
3. Establish the reference-box lifetime model before releasing box payloads.
   Its aliases cross arrays, COW copies, closures and call boundaries; a box
   counter added without those edges can create a dangling alias.
4. Add container finalization only after child edges are balanced. Array
   teardown must account for separately allocated entry buffers and each
   owned key/value representation; object teardown must account for declared
   properties and must define destructor ordering/reentrancy.
5. Add closure finalization after capture edges and cycles are defined. Release
   each persistent by-value capture once; release by-reference edges through
   the box model. A closure held by a not-yet-started generator must survive
   until its captures have safely transferred to the generator frame.
6. Add generator close/finalization after a resumable unwind protocol exists.
   It must run pending cleanup/finally code on the private stack, release
   suspended frame owners and delegated-generator edges, then release tagged
   generator fields and raw resources (private stack and copied stack-argument
   buffer). The bump-allocated reusable resume barrier is not individually
   freed.
7. Choose and document a cycle policy before enabling recursive finalizers.
   Reference counting alone cannot reclaim object/array/closure cycles or
   cycles routed through reference boxes. Options include explicit cycle
   collection, cycle prevention/restrictions, or a documented arena-lifetime
   policy; each has observable semantic and memory consequences.
8. Only after logical final release is correct should physical reclamation be
   introduced. Bump-arena blocks cannot be passed to HeapFree; separately
   allocated buffers and arena blocks need allocator provenance and matching
   reclamation rules.

#### Design invariants and regression requirements

- No finalizer may interpret an unclassified raw generator field as a tagged
  PHP value.
- No owner may be released merely because one variable slot is overwritten;
  all aliases and container/capture edges must be represented first.
- A transferred owner is released exactly once by its new owner, never by
  both source and destination.
- Normal return, exception unwind, generator completion, generator failure,
  explicit generator close, and dropping a suspended generator must converge
  on balanced cleanup paths.
- Finalization must be reentrancy-safe: user destructors or cleanup code may
  mutate graphs and release additional owners.
- Saturated/immortal counters must never transition back to a reclaimable
  state.
- Tests must observe owner transitions or allocator/finalizer hooks, not only
  value equality and alias survival. Required cross-product fixtures include
  container-of-closure, closure-captures-container, reference-box-in-COW-array,
  object-property cycles, generator-closure dropped before first resume,
  suspended generator dropped with live frame locals, and exceptions during
  close/finalization.
- Until these invariants are implemented and tested, the confirmed findings
  remain ownership gaps/retained allocations; do not describe them as proven
  use-after-free defects.

No runtime ownership code is changed by this inventory.


### Global/static storage and reference-rebinding edge audit

The compiler has two distinct storage classes beyond ordinary frame slots:

- Global variables and top-level globals are writable data-section words.
  A routine's `global $name` binds its scope name to that shared word.
- Static locals and class static properties are also data-section words.
  Static locals are initialized lazily; global constants and class static
  defaults are initialized by `__aot_static_init`.

Their current owner behavior is not the same as frame cleanup:

- `Scope::releaseSlots()` deliberately excludes names backed by global
  aliases. `emitFrameSlotReleases()` therefore does not release those values
  when the routine returns or unwinds.
- Reassignment through a global/static alias does call
  `emitReleaseVarOld()`, then shares the incoming value before storing it.
  Thus replacement can balance the old payload owner, but the persistent
  storage word itself has no shutdown/final-release pass.
- `__aot_static_init` shares evaluated global-constant and static-property
  defaults before publishing them. Global variables are initialized to null.
  Static locals publish a shared value on first initialization and retain it
  in their data word. These words live for the process/module lifetime under
  the current runtime model; no module teardown walks them.
- This is a process-lifetime retention boundary, not evidence that an owner is
  lost on every routine return. A future shutdown phase must classify each
  global/static word, account for aliases/boxes, and run only after user code
  and object destruction ordering are defined.

A separate rebinding gap exists in `compileAssignRef()`. After boxing the
source variable, the compiler writes the source box pointer directly into the
target storage (global-backed targets use the raw global store; local targets
write their frame slot), then marks the target as boxed. That path does not
first release a previous ordinary managed value held by the target. If the
target previously owned a string, array, or object, its old owner is
overwritten without a matching `rt_release`. This is distinct from the
untracked lifetime of the new TYPE_REF alias edge: the former leaks the
target's previous payload owner at rebind time; the latter prevents safely
releasing the shared box when its final alias disappears.

The fix cannot blindly call `emitReleaseVarOld(target)` for every rebind.
If the target is already boxed, its storage word is a box pointer rather than
a tagged PHP value; releasing the box payload would incorrectly mutate the
source alias group. The implementation needs a storage-transition operation
that distinguishes an ordinary value slot, an existing box alias, and a
global/static slot, and applies the appropriate old-edge release before
publishing the new alias.

Required regression cases for this boundary:

- Rebind a local target that previously held a string, array, and object.
- Rebind a global target that previously held each managed value kind.
- Rebind a static-local target and verify the old value owner is balanced.
- Rebind a target already participating in a reference group without
  invalidating the remaining aliases.
- Exercise each case on normal return and exception paths, and distinguish
  owner-balance assertions from value/alias-survival assertions.

No runtime ownership code is changed by this audit.


### Array bucket deletion and object-property copy edge audit

The deletion and shallow-copy paths were checked separately from array insertion
and mutation:

- `rt_array_unset` first calls `rt_array_cow`, so a shared array is detached
  before its bucket is removed. Both the last-entry fast path and the general
  compaction path call `rt_release` for the removed key and value. The
  compaction loop then moves the remaining key/value pairs as raw words; it
  does not add or drop owners for entries that remain in the array.
- This is balanced for ordinary managed keys and values, assuming the COW
  clone has established the detached array's per-entry owners. Integer keys
  are immediates, so their release is a no-op.
- If the removed value is a `TYPE_REF` box, `rt_release` intentionally does
  nothing for that type. Removing the bucket therefore does not notify the
  box that one storage edge disappeared. This preserves surviving aliases,
  but the last-alias/final-payload leak remains the previously documented
  reference-box lifecycle gap; it is not evidence that deletion frees a live
  alias.
- `rt_clone_object` shallow-copies the class id and every declared property
  slot, calling `rt_share` for each copied slot. This gives ordinary managed
  property values a distinct owner in the clone. A `TYPE_REF` property
  remains an uncounted shared box pointer because `rt_share(TYPE_REF)` is a
  no-op, so the clone adds another untracked box edge.
- The object clone path has no matching property walk on final object release:
  `rt_release` decrements the object reference count but does not recursively
  release its property slots. Consequently, the clone-side property shares
  cannot currently be balanced when either object reaches its last owner.
  This is the broader object finalization gap already identified in the heap
  ownership inventory, now tied to the concrete clone implementation.

Regression coverage needed before changing these paths:

- Unset the last and a middle bucket containing strings, arrays, objects, and
  reference boxes; assert both remaining values and owner transitions.
- Unset from a shared array and verify the original COW copy retains its
  bucket owners while the detached copy releases only its removed edge.
- Clone an object with managed and reference-valued properties, then release
  either clone first and verify independent ordinary owners and shared
  reference semantics.
- Add final-release instrumentation before asserting that object-property
  owners or reference boxes are reclaimed; current bump allocation and
  missing finalizers make value-only tests insufficient.

No runtime ownership code is changed by this audit.


### Property concatenation writeback ownership audit

The ordinary property assignment path and the raw COW writeback path have
different ownership handling. `compilePropertyAssign()` is also used by
compound concatenation assignment (`$object->property .= $suffix` and
`Class::$property .= $suffix`): the concat result is already owned by the
write and the caller passes `share=false`.

For a statically resolved declared instance property, the normal
`compilePropertyAssign()` branch releases the previous property value only
inside `if ($share)`. The statically resolved dynamic-name branch has the
same condition. `compileStaticPropertyAssign()` likewise releases the old
static cell only when `$share` is true. Thus the concat transfer path writes
the newly allocated result into the property but drops the old pointer without
a matching `rt_release`. This leaks one old string/array/object owner per
such overwrite. It is an owner-count leak, not evidence of a dangling pointer.

The corresponding raw COW property writeback helper,
`emitPropertyRawStoreFromSlot()`, already uses the correct transfer rule:
compare old and new values, release the old owner only when they differ, then
store the transferred result. The dynamic runtime setter also compares values
and releases the previous slot on replacement even when the incoming value
was transferred. The gap is specifically in the compiler's direct known-slot
and static-cell compound-assignment paths.

Existing selftests cover observable value semantics for object and static
property concat assignment (including preserving an external alias and
self-append), but do not assert reference-count balance. A regression test
that checks only output will therefore pass despite this leak. A targeted
owner-count assertion or runtime ownership diagnostic is needed to verify the
fix, alongside the existing concat cases. No runtime ownership code is
changed by this audit.


### Dynamic property getter helper ownership audit

The runtime-typed property-read fallback `__aot_prop_get_dyn` was audited separately
from the setter helper. Its frame stores the receiver, property-name string,
class id and result in raw stack slots. The receiver and name are borrowed from
the caller's temporary slots; every compiler call site keeps those slots live
until the helper returns. The helper does not create an independent managed
owner for either input.

There are three result paths:

- A declared property without a getter hook is loaded directly from its object
  property slot. This is the same borrowed-value behavior as a statically
  resolved property read; the helper must not release that slot's owner.
- A declared property with a getter hook calls the dispatched getter and
  returns its RAX result unchanged.
- An inaccessible or missing property with `__get` calls the dispatched magic
  method and returns its RAX result unchanged. If no applicable hook or magic
  method exists, the helper returns the immediate `NULL_`.

The hook and magic-method calls do not need a helper-local exception barrier
for owner cleanup: before either call, the helper has only borrowed inputs and
raw metadata in its frame, and has not acquired a managed result owner. On
throw, `rt_throw` restores the active caller handler's saved RSP/RBP and
jumps directly to it, bypassing the helper frame. The caller's frame handler
then releases its own live temporary slots. Adding a local catch/rethrow here
would add complexity without balancing an owner that the helper does not own.

One broader limitation remains outside this helper: ordinary function/method
return lowering evaluates a return expression, unwinds the callee's handlers,
and releases its frame slots before returning RAX; it does not visibly acquire
a distinct return-value owner at that boundary. This affects any method that
returns a managed value borrowed from one of its local/parameter slots, not
only `__get` or property hooks. It must be solved as a general return-value
ownership contract, with a way to distinguish borrowed results from values
already transferred/created by the expression. This audit deliberately does
not add a retain in the getter helper, because doing so would only mask some
callee return cases and would over-retain direct property reads or already
owned results.

Regression coverage is extended for managed-object results, dynamic property
getter hooks, and exceptions from both `__get` and a getter hook. These tests
check value/dispatch/exception behavior; they are not owner-count assertions.
No runtime ownership code changes in this audit.


### Function return-value ownership protocol audit

The return boundary is not currently an ownership-transfer boundary with a
single, enforced contract. \`compileExpr()\` leaves a tagged word in RAX, but
does not record whether that word is borrowed from storage or owns a fresh
managed allocation. The generic routine epilogue then releases every
non-boxed frame slot while preserving RAX. The same lowering is used for
functions and methods; closure bodies have a parallel epilogue with the same
slot-release behavior. Generator functions first pass through a wrapper that
returns a generator object, while the suspended body uses its own routine
frame and must not be conflated with the wrapper's return.

The expression categories currently have materially different lifetimes:

- Immediate scalar values (integers, booleans and null) need no managed owner.
- Static literal strings and many constant/global reads are borrowed from
  process-lifetime storage; they are not fresh per-call allocations.
- Local variables, parameters and \`$this\` load the value held by a frame slot.
  Their RAX result is borrowed from that slot. The epilogue releases the slot's
  owner before the caller resumes.
- Object/static properties, array dimensions and other storage reads are
  borrowed from their storage edge (or returned by a helper whose result
  contract must be checked individually).
- Fresh strings, arrays, objects and closures can arrive in RAX with an owner
  created during expression lowering. If that owner is held only in a compiler
  temporary rather than a registered frame slot, \`emitFrameSlotReleases()\`
  does not consume it.
- A nested function/method/closure call simply places the callee's RAX in the
  caller's RAX. No call-site metadata distinguishes a borrowed result whose
  frame owner was released from a fresh result whose owner remains outstanding.

The caller-side variable store is not a universal solution. The ordinary
\`emitStoreRaxToVar()\` path always calls \`rt_share()\` after releasing the old
target value. That is appropriate when RAX is a still-live borrowed value and
the destination needs its own owner. It over-retains when RAX already carries
a transferred/fresh owner. Other consumers pass RAX onward or operate on it
without first storing it, so the convention cannot be inferred from assignment
alone. The current behavior can therefore produce both under-owned values
across cleanup boundaries and extra owner counts for fresh return values.
Because physical reclamation is not implemented, these problems may appear as
COW/refcount imbalance rather than an immediate invalid memory access.

The concrete pending-return hazard is now handled by frame-owned
scratch slots. Before emitting a routine frame, the compiler measures its
maximum lexical try/finally nesting and reserves that many managed scratch
slots. A return of a borrowed local, array element, or static-property value
stores RAX in one of these slots and acquires an independent owner with
`rt_share()`. Fresh expression results keep their existing owner rather than
being retained a second time. This keeps a returned array distinct from
mutations to the source local performed by finally code. On normal completion,
the pending owner is transferred back
to RAX and the slot is cleared so the epilogue does not release it twice.
When a finally body overrides the return or throws out of the routine, the
still-populated slot is released by ordinary frame cleanup on the return or
exception path. Nested finally returns use separate reserved slots.

Regression coverage now includes borrowed local-array mutation, nested
finally mutation, source-slot reassignment, a finally return that overrides a
pending array return, and a fresh array result that crosses finally without
an extra retain. This is a targeted pending-return lifetime fix; it does
not establish a general borrowed/owned/transferred expression-result ABI.


By-reference function/method/closure returns remain unsupported,
but the compiler now rejects these declarations during validation before
emitting a by-value RAX result. A reference-returning callable needs a distinct
reference-box result contract and caller-side alias binding.

The remaining return-value ownership work is broader than pending returns.
The compiler still needs an explicit expression-result ownership state (at
minimum borrowed, owned, and transferred), propagated through expression
lowering, branch joins, call results, property/array reads, and temporary
slots. The routine return boundary must consume that state exactly once and
expose one documented caller contract. The pending-return owner across
finally is now separately tracked in frame-owned scratch slots, with normal
transfer and frame-cleanup handling for overriding returns and exceptions.

Remaining regression coverage includes:
- Return a fresh array/string/object and compare refcount/COW behavior with a
  borrowed local/property/global result.
- Return a parameter and a local alias, including two locals that own the same
  array, then mutate both the caller's result and the surviving outer alias.
- Exercise ordinary functions, instance/static methods, closures, arrow
  functions, getter hooks, magic __get, and exceptions from finally.
- Exercise a finally that returns or throws while another return is pending,
  including nested try/finally blocks.
- Keep generator wrapper ownership separate from generator-body return
  (Generator::getReturn) ownership, and test both normal completion and
  exceptional completion.

No general expression-result ownership ABI or runtime reclamation protocol is
implemented by this targeted fix.


### Markdown-only CI filtering

The Linux ELF and Windows PHP workflows ignore paths matching
`**/*.md` for both push and pull-request events. A commit containing only
Markdown changes therefore does not start either workflow. A commit that also
changes PHP, tests, workflow files, or other non-Markdown paths still starts
the workflows normally. Manual workflow dispatch, if added later, is not
affected by these path filters.


### Finally pending-return ownership: declared object properties

A return of a directly readable declared instance property is a borrowed
storage read, just like a local variable or static property. When a pending
return crosses an inline `finally`, it must acquire an independent owner
before the finally body can mutate the property's array value. The return
classifier now recognizes direct declared property slots (including the
direct nullsafe-property form) when class and visibility are statically known
and no getter hook intercepts the read.

Magic `__get`, inaccessible-property fallback, and property getter hooks are
intentionally excluded: their return values may already be owned or may be
borrowed, and blindly sharing them can over-retain. They remain part of the
larger expression-result ownership protocol. A regression test returns an
array-valued instance property while finally appends to that property; the
returned value must retain its pre-finally snapshot.


### Finally pending-return ownership: conditional expression branches

Pending-return classification now recurses through ternary expressions, null-coalescing
expressions, and match expressions. A conditional join is treated as borrowed only
when every value-producing branch is independently classified as a borrowed
storage read. This preserves the existing exclusions for calls, magic getters,
getter hooks, and mixed owned/borrowed branches; it does not guess the ownership
of an arbitrary call result.

Regression tests cover ternary and null-coalescing returns of a declared
instance property while an inline finally mutates that property. The returned
array must retain its pre-finally snapshot. Match-arm classification follows
the same all-branches rule; no broader expression-result ownership ABI is
introduced by this change.


Throwing match arms and ternary branches are excluded from the pending-return
ownership join: they cannot produce the returned value. All remaining
value-producing branches must still be classified as borrowed before the
pending-return snapshot receives an extra owner.


### Finally pending-return ownership: statically known ArrayAccess reads

Array-dimension syntax can lower either to an ordinary array storage read or
to a virtual ArrayAccess::offsetGet() call. These paths do not have the same
ownership contract. A blanket borrowed classification is unsafe for an
offsetGet() implementation that constructs and returns a fresh value; a
blanket exclusion misses borrowed values returned from internal storage.

The pending-return classifier now recognizes the narrow provable case: the
receiver has a statically inferred final class implementing ArrayAccess, its
resolved offsetGet() method has a body, and every explicit return expression
in that body is classified as borrowed. This prevents subclasses from
replacing the implementation at runtime and avoids adding a second owner to
fresh return expressions. Interface-typed receivers, non-final classes,
missing/abstract bodies, and mixed or otherwise unknown return expressions
remain conservatively unclassified. This is not a general call-result
ownership analysis.

Regression tests cover a final ArrayAccess implementation returning an
internal array while finally mutates that array, and a final implementation
returning a fresh array. The former must preserve the pre-finally snapshot;
the latter must preserve its fresh result.


### Finally pending-return ownership: magic property reads

Magic property access can invoke `__get()` rather than reading an object slot. Its return value may be a borrowed internal property or a newly constructed value. The pending-return classifier now handles only the narrow provable case: a statically inferred final class, a literal property name that is missing or inaccessible from the current scope, and a resolved instance `__get()` method whose explicit return expressions are all borrowed. Visible declared properties remain on the existing direct-slot/getter-hook path; dynamic property names, non-final or unknown receiver classes, and mixed/unknown `__get()` returns remain conservative. Regression tests cover borrowed and fresh `__get()` results across a `finally` mutation.


### Pending-return classifier null-expression guard

A bare `return;` has no expression node. The pending-return ownership classifier accepts a nullable expression, so every expression-specific predicate it calls must also tolerate `null`. The magic-property predicate now follows that contract and conservatively returns false for a missing expression. A regression selftest compiles and runs a bare return through a `finally` block; no pending managed owner is created for the absent return value.
