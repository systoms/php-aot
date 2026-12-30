<?php

namespace Aot\Compiler;

/**
 * Cooperative single-threaded async runtime classes injected into every
 * compiled program (Task, Future/Promise, Scheduler, EventLoop, Timer,
 * Channel, CancellationToken). The source is parsed and compiled together
 * with the user program; user declarations with the same names win.
 */
final class AsyncRuntime
{
    public static function source(): string
    {
        return <<<'AOT_ASYNC'
<?php
class CancelledException extends RuntimeException {}

class CancellationToken {
    private $cancelled = false;
    private $callbacks = [];
    private $nextCallbackId = 1;
    function cancel() {
        if ($this->cancelled) return;
        $this->cancelled = true;
        $cbs = $this->callbacks;
        $this->callbacks = [];
        foreach ($cbs as $cb) {
            try { $cb(); } catch (Throwable $e) {}
        }
    }
    function isCancelled() { return $this->cancelled; }
    function isCancellationRequested() { return $this->cancelled; }
    function throwIfCancelled() {
        if ($this->cancelled) throw new CancelledException('Operation cancelled');
    }
    function onCancel($cb) {
        if ($this->cancelled) {
            // Match cancel(): callbacks registered after cancellation are
            // still best-effort notifications and must not leak exceptions.
            try { $cb(); } catch (Throwable $e) {}
            return 0;
        }
        $id = $this->nextCallbackId;
        $this->nextCallbackId = $this->nextCallbackId + 1;
        $this->callbacks[$id] = $cb;
        return $id;
    }
    function unregister($id) {
        if ($id <= 0 || !isset($this->callbacks[$id])) return false;
        unset($this->callbacks[$id]);
        return true;
    }
    function register($cb) { return $this->onCancel($cb); }
    static function none() { return new CancellationToken(); }
}

class Future {
    const PENDING = 0;
    const FULFILLED = 1;
    const REJECTED = 2;
    private $state = 0;
    private $result = null;
    private $exception = null;
    private $callbacks = [];
    private $nextCallbackId = 1;
    private $waitId = 0;
    private $onNoSubscribers = null;
    private $resolutionLocked = false;
    private $resolutionTarget = null;
    static function resolved($value) {
        $f = new Future();
        $f->resolve($value);
        return $f;
    }
    static function rejected($exception) {
        $f = new Future();
        $f->reject($exception);
        return $f;
    }
    static function completed($value) { return Future::resolved($value); }
    function isPending() { return $this->state === 0; }
    function isFulfilled() { return $this->state === 1; }
    function isRejected() { return $this->state === 2; }
    function isDone() { return $this->state !== 0; }
    function done() { return $this->isDone(); }
    function getState() { return $this->state; }
    function getResult() { return $this->result; }
    function getWaitId() { return $this->waitId; }
    function setWaitId($id) { $this->waitId = $id; }
    function setState($state) { $this->state = $state; }
    function getException() { return $this->exception; }
    function resolve($value) {
        if ($this->state !== 0 || $this->resolutionLocked) return false;
        if ($value === $this) {
            return $this->settle(2, null, new TypeError('A Future cannot resolve itself'));
        }
        if ($value instanceof Future) {
            $cursor = $value;
            while ($cursor instanceof Future) {
                if ($cursor === $this) {
                    return $this->settle(2, null, new TypeError('Circular Future resolution'));
                }
                if ($cursor->resolutionTarget === null) break;
                $cursor = $cursor->resolutionTarget;
            }
            $this->resolutionLocked = true;
            $this->resolutionTarget = $value;
            $target = $this;
            try {
                $value->subscribe(
                    function ($resolved) use ($target) {
                        $target->resolutionLocked = false;
                        $target->resolutionTarget = null;
                        $target->resolve($resolved);
                    },
                    function ($error) use ($target) {
                        $target->resolutionLocked = false;
                        $target->resolutionTarget = null;
                        $target->settle(2, null, $error);
                    }
                );
            } catch (Throwable $e) {
                // A Future subclass may throw while registering the adoption
                // callback. Do not leave this Future permanently locked and
                // pending when the resolution source cannot be observed.
                if ($this->state === 0 && $this->resolutionLocked &&
                    $this->resolutionTarget === $value) {
                    $this->resolutionLocked = false;
                    $this->resolutionTarget = null;
                    $this->settle(2, null, $e);
                }
            }
            return true;
        }
        return $this->settle(1, $value, null);
    }
    function fulfill($value) { return $this->resolve($value); }
    function reject($exception) {
        if ($this->state !== 0 || $this->resolutionLocked) return false;
        return $this->settle(2, null, $exception);
    }
    function settle($state, $value, $exception) {
        if ($this->state !== 0) return false;
        $this->state = $state;
        $this->resolutionLocked = false;
        $this->resolutionTarget = null;
        $this->onNoSubscribers = null;
        if ($state === 1) $this->result = $value;
        else $this->exception = $exception;
        $cbs = $this->callbacks;
        $this->callbacks = [];
        foreach ($cbs as $entry) {
            $this->invokeCallback($entry[0], $entry[1], $entry[2]);
        }
        return true;
    }
    function invokeCallback($onFulfilled, $onRejected, $next) {
        try {
            if ($this->state === 1) {
                if ($onFulfilled !== null) {
                    $value = $onFulfilled($this->result);
                    $next->resolve($value);
                } else {
                    $next->resolve($this->result);
                }
            } else {
                if ($onRejected !== null) {
                    $value = $onRejected($this->exception);
                    $next->resolve($value);
                } else {
                    $next->reject($this->exception);
                }
            }
        } catch (Throwable $e) {
            $next->reject($e);
        }
    }
    function then($onFulfilled = null, $onRejected = null) {
        $next = new Future();
        if ($this->state === 0) {
            $id = $this->nextCallbackId;
            $this->nextCallbackId = $this->nextCallbackId + 1;
            $this->callbacks[$id] = [$onFulfilled, $onRejected, $next];
            return $next;
        }
        $this->invokeCallback($onFulfilled, $onRejected, $next);
        return $next;
    }
    function subscribe($onFulfilled, $onRejected) {
        if ($this->state !== 0) {
            $this->invokeCallback($onFulfilled, $onRejected, new Future());
            return 0;
        }
        $id = $this->nextCallbackId;
        $this->nextCallbackId = $this->nextCallbackId + 1;
        $this->callbacks[$id] = [$onFulfilled, $onRejected, new Future()];
        return $id;
    }
    function unsubscribe($id) {
        if ($id <= 0 || !isset($this->callbacks[$id])) return false;
        unset($this->callbacks[$id]);
        if (count($this->callbacks) === 0 && $this->state === 0 && $this->onNoSubscribers !== null) {
            $callback = $this->onNoSubscribers;
            $this->onNoSubscribers = null;
            // Subscriber removal is cleanup; a user hook must not interrupt
            // cancellation or other wait-source teardown.
            try { $callback(); } catch (Throwable $e) {}
        }
        return true;
    }
    function getSubscriberCount() { return count($this->callbacks); }
    function hasSubscribers() { return count($this->callbacks) > 0; }
    function setOnNoSubscribers($callback) {
        // A settled Future has no remaining subscribers to lose; do not retain
        // a cleanup closure installed after settlement.
        if ($this->state !== 0) {
            $this->onNoSubscribers = null;
            return;
        }
        $this->onNoSubscribers = $callback;
    }
    function catch($onRejected) { return $this->then(null, $onRejected); }
    function finally($onFinally) {
        $fulfilled = function ($value) use ($onFinally) {
            $cleanup = $onFinally();
            if ($cleanup instanceof Future) {
                return $cleanup->then(function () use ($value) { return $value; });
            }
            return $value;
        };
        $rejected = function ($exception) use ($onFinally) {
            $cleanup = $onFinally();
            if ($cleanup instanceof Future) {
                return $cleanup->then(function () use ($exception) { throw $exception; });
            }
            throw $exception;
        };
        return $this->then($fulfilled, $rejected);
    }
}

class Promise extends Future {}

class Timer {
    const CREATED = 0;
    const SCHEDULED = 1;
    const FIRED = 2;
    const CANCELLED = 3;
    private $deadline;
    private $sequence;
    private $callback;
    private $state = 0;
    function __construct($delayMs = 0, $callback = null, $sequence = 0) {
        if ($delayMs < 0) $delayMs = 0;
        $this->deadline = $delayMs;
        $this->callback = $callback;
        $this->sequence = $sequence;
    }
    function getDeadline() { return $this->deadline; }
    function setDeadline($deadline) { $this->deadline = $deadline; }
    function getSequence() { return $this->sequence; }
    function setSequence($sequence) { $this->sequence = $sequence; }
    function getState() { return $this->state; }
    function markScheduled() { $this->state = 1; }
    function isCancelled() { return $this->state === 3; }
    function isFired() { return $this->state === 2; }
    function isDue($now) { return $this->state === 1 && $now >= $this->deadline; }
    function cancel() {
        if ($this->state === 0 || $this->state === 1) {
            $this->state = 3;
            $this->callback = null;
        }
    }
    function fire() {
        if ($this->state !== 1 && $this->state !== 0) return false;
        $this->state = 2;
        $cb = $this->callback;
        $this->callback = null;
        if ($cb !== null) $cb();
        return true;
    }
}

class Channel {
    private $capacity;
    private $buffer = [];
    private $closed = false;
    private $sendWaiters = [];
    private $receiveWaiters = [];
    private $nextWaiterId = 1;
    function __construct($capacity = 0) {
        $this->capacity = $capacity;
    }
    function capacity() { return $this->capacity; }
    function count() { return count($this->buffer); }
    function length() { return count($this->buffer); }
    function isEmpty() { return count($this->buffer) === 0; }
    function isFull() { return $this->capacity > 0 && count($this->buffer) >= $this->capacity; }
    function isClosed() { return $this->closed; }
    function close() {
        if ($this->closed) return;
        $this->closed = true;
        $sw = $this->sendWaiters;
        $this->sendWaiters = [];
        foreach ($sw as $entry) {
            $entry[0]->reject(new RuntimeException('Channel closed'));
        }
        $rw = $this->receiveWaiters;
        $this->receiveWaiters = [];
        foreach ($rw as $f) {
            $f->resolve(null);
        }
    }
    function send($value) {
        if ($this->closed) return false;
        if (count($this->receiveWaiters) > 0) {
            foreach ($this->receiveWaiters as $id => $f) {
                unset($this->receiveWaiters[$id]);
                // Futures are public objects and may be settled by their caller.
                // A stale waiter must not consume a value intended for a later receiver.
                if (!$f->isPending()) continue;
                if ($f->resolve($value)) return true;
            }
        }
        // A zero-capacity channel is a rendezvous: without a waiting
        // receiver, the sender must remain pending rather than buffering.
        if ($this->capacity <= 0) return false;
        if (count($this->buffer) >= $this->capacity) return false;
        $this->buffer[] = $value;
        return true;
    }
    function trySend($value) { return $this->send($value); }
    function put($value) { return $this->send($value); }
    function receive() {
        if (count($this->buffer) > 0) {
            $value = array_shift($this->buffer);
            if (count($this->sendWaiters) > 0) {
                foreach ($this->sendWaiters as $id => $entry) {
                    unset($this->sendWaiters[$id]);
                    // Settling the acknowledgement Future externally does not
                    // retract a value that has already been accepted by the channel.
                    $this->buffer[] = $entry[1];
                    // Once a sender's value is accepted into the buffer, an
                    // externally adopted acknowledgement Future must not roll it back.
                    // Its settlement is independent from delivery of the queued value.
                    if ($entry[0]->isPending()) $entry[0]->resolve(true);
                    break;
                }
            }
            return $value;
        }
        // A zero-capacity channel rendezvous directly with a blocked sender.
        foreach ($this->sendWaiters as $id => $entry) {
            unset($this->sendWaiters[$id]);
            if (!$entry[0]->isPending()) return $entry[1];
            if ($entry[0]->resolve(true)) return $entry[1];
        }
        return null;
    }
    function tryReceive() { return $this->receive(); }
    function offer($value) { return $this->send($value); }
    function take() { return $this->receive(); }
    function recv() { return $this->receive(); }
    function sendAsync($value) {
        if ($this->closed) return Future::rejected(new RuntimeException('Channel closed'));
        if ($this->send($value)) return Future::resolved(true);
        $f = new Future();
        $id = $this->nextWaiterId;
        $this->nextWaiterId = $this->nextWaiterId + 1;
        $this->sendWaiters[$id] = [$f, $value];
        $channel = $this;
        $f->setOnNoSubscribers(function () use ($channel, $id) {
            unset($channel->sendWaiters[$id]);
        });
        return $f;
    }
    function receiveAsync() {
        if (count($this->buffer) > 0) return Future::resolved($this->receive());
        if ($this->closed) return Future::resolved(null);
        // Match an already waiting sender before registering a receiver waiter.
        foreach ($this->sendWaiters as $id => $entry) {
            unset($this->sendWaiters[$id]);
            if (!$entry[0]->isPending()) return Future::resolved($entry[1]);
            if ($entry[0]->resolve(true)) return Future::resolved($entry[1]);
        }
        $f = new Future();
        $id = $this->nextWaiterId;
        $this->nextWaiterId = $this->nextWaiterId + 1;
        $this->receiveWaiters[$id] = $f;
        $channel = $this;
        $f->setOnNoSubscribers(function () use ($channel, $id) {
            unset($channel->receiveWaiters[$id]);
        });
        return $f;
    }
}

class Task {
    const CREATED = 0;
    const READY = 1;
    const RUNNING = 2;
    const SUSPENDED = 3;
    const COMPLETED = 4;
    const FAILED = 5;
    const CANCELLED = 6;
    private $callable;
    private $future;
    private $token;
    private $state = 0;
    private $generator = null;
    private $started = false;
    private $queued = false;
    private $result = null;
    private $exception = null;
    private $completionCallbacks = [];
    private $scheduler = null;
    private $pendingValue = null;
    private $pendingThrow = false;
    private $waitId = 0;
    private $waitTimer = null;
    private $awaitingFuture = null;
    private $awaitingCallbackId = 0;
    private $cancelRequested = false;
    private $tokenCallbackId = 0;
    function __construct($callable, $token = null) {
        $this->callable = $callable;
        $this->future = new Future();
        if ($token === null) $this->token = new CancellationToken();
        else $this->token = $token;
        $task = $this;
        $this->tokenCallbackId = $this->token->onCancel(function () use ($task) {
            $task->requestCancel();
        });
    }
    function getState() { return $this->state; }
    function start() {
        if ($this->state !== 0) return false;
        if ($this->scheduler === null) $this->scheduler = new Scheduler();
        return $this->scheduler->enqueue($this);
    }
    function getStatus() { return $this->getStateName(); }
    function getStateName() {
        if ($this->state === 0) return 'CREATED';
        if ($this->state === 1) return 'READY';
        if ($this->state === 2) return 'RUNNING';
        if ($this->state === 3) return 'SUSPENDED';
        if ($this->state === 4) return 'COMPLETED';
        if ($this->state === 5) return 'FAILED';
        return 'CANCELLED';
    }
    function getFuture() { return $this->future; }
    function getToken() { return $this->token; }
    function isDone() { return $this->state >= 4; }
    function isCancelled() { return $this->state === 6; }
    function isQueued() { return $this->queued; }
    function markQueued($flag) { $this->queued = $flag; }
    function setScheduler($scheduler) {
        if ($scheduler === null) return false;
        if ($this->scheduler === $scheduler) return true;
        // A CREATED task may be bound once; rebinding it would leave the
        // original scheduler holding a task that can no longer be enqueued.
        if ($this->scheduler !== null) return false;
        if ($this->state !== 0 || $this->queued) return false;
        $this->scheduler = $scheduler;
        return true;
    }
    function getScheduler() { return $this->scheduler; }
    function getResult() { return $this->result; }
    function getWaitId() { return $this->waitId; }
    function setWaitId($id) { $this->waitId = $id; }
    function setWaitTimer($timer) {
        if ($this->waitTimer !== null && $this->waitTimer !== $timer) {
            $previous = $this->waitTimer;
            $this->waitTimer = null;
            try { $previous->cancel(); } catch (Throwable $e) {}
            // Cancellation is user-overridable and may install a newer timer.
            // Do not overwrite that reentrant replacement with this stale one.
            if ($this->waitTimer !== null && $this->waitTimer !== $timer) {
                if ($timer !== null) {
                    try { $timer->cancel(); } catch (Throwable $e) {}
                }
                return;
            }
        }
        $this->waitTimer = $timer;
    }
    function setState($state) { $this->state = $state; }
    function getException() { return $this->exception; }
    function onComplete($callback) {
        if ($this->isDone()) {
            try { $callback($this); } catch (Throwable $e) {}
            return;
        }
        $this->completionCallbacks[] = $callback;
    }
    function requestCancel() {
        if ($this->isDone()) return;
        if ($this->state === 2) {
            $this->cancelRequested = true;
            return;
        }
        $this->cancelNow();
    }
    function cancel() {
        if ($this->isDone()) return false;
        $this->requestCancel();
        return true;
    }
    private function releaseExecutionState() {
        if ($this->tokenCallbackId > 0) {
            $this->token->unregister($this->tokenCallbackId);
            $this->tokenCallbackId = 0;
        }
        $this->callable = null;
        $this->generator = null;
        $this->pendingValue = null;
        $this->pendingThrow = false;
    }
    private function cancelNow() {
        if ($this->isDone()) return;
        $this->state = 6;
        $this->exception = new CancelledException('Task cancelled');
        if ($this->tokenCallbackId > 0) {
            $this->token->unregister($this->tokenCallbackId);
            $this->tokenCallbackId = 0;
        }
        // Use the same exception-isolated wait cleanup as normal completion.
        $this->releaseWaitState();
        if ($this->generator !== null) {
            $generator = $this->generator;
            $this->generator = null;
            try { $generator->close(); } catch (Throwable $e) {}
        }
        $this->releaseExecutionState();
        $this->future->reject($this->exception);
        $this->runCompletionCallbacks();
    }
    private function releaseWaitState() {
        // Invalidate every outstanding notification before invoking cleanup
        // hooks that may re-enter the task.
        $this->waitId = $this->waitId + 1;
        if ($this->waitTimer !== null) {
            $timer = $this->waitTimer;
            $this->waitTimer = null;
            try { $timer->cancel(); } catch (Throwable $e) {}
        }
        if ($this->awaitingFuture !== null) {
            $future = $this->awaitingFuture;
            $callbackId = $this->awaitingCallbackId;
            $this->awaitingFuture = null;
            $this->awaitingCallbackId = 0;
            try { $future->unsubscribe($callbackId); } catch (Throwable $e) {}
        }
    }
    private function complete($result) {
        if ($this->isDone()) return;
        $this->state = 4;
        $this->result = $result;
        $this->releaseWaitState();
        $this->releaseExecutionState();
        $this->future->resolve($result);
        $this->runCompletionCallbacks();
    }
    private function fail($exception) {
        if ($this->isDone()) return;
        $this->state = 5;
        $this->exception = $exception;
        $this->releaseWaitState();
        $this->releaseExecutionState();
        $this->future->reject($exception);
        $this->runCompletionCallbacks();
    }
    private function runCompletionCallbacks() {
        $cbs = $this->completionCallbacks;
        $this->completionCallbacks = [];
        foreach ($cbs as $cb) {
            try { $cb($this); } catch (Throwable $e) {}
        }
    }
    function resumeFromWait($waitId, $value, $isThrow) {
        if ($this->isDone()) return;
        if ($waitId !== $this->waitId) return;
        // A wait source may resume a task only once; ignore duplicate or
        // stale notifications after the task has left SUSPENDED.
        if ($this->state !== self::SUSPENDED) return;
        $timer = $this->waitTimer;
        $this->waitTimer = null;
        $this->pendingValue = $value;
        $this->pendingThrow = $isThrow;
        // Consume this wait before invoking any user-overridable cleanup:
        // Timer::cancel() and Future unsubscribe hooks may re-enter this Task.
        $this->state = self::READY;
        if ($timer !== null) {
            // Cleanup failures must not strand a consumed wait in READY.
            try { $timer->cancel(); } catch (Throwable $e) {}
            if ($this->isDone() || $waitId !== $this->waitId ||
                $this->state !== self::READY) return;
        }
        if ($this->awaitingFuture !== null) {
            $future = $this->awaitingFuture;
            $callbackId = $this->awaitingCallbackId;
            $this->awaitingFuture = null;
            $this->awaitingCallbackId = 0;
            try { $future->unsubscribe($callbackId); } catch (Throwable $e) {}
            if ($this->isDone() || $waitId !== $this->waitId || $this->state !== 1) return;
        }
        if ($this->scheduler !== null) {
            $this->scheduler->enqueue($this);
        }
    }
    function step() {
        if ($this->isDone()) return;
        if ($this->token->isCancelled()) {
            $this->cancelNow();
            return;
        }
        if ($this->cancelRequested) {
            $this->cancelRequested = false;
            $this->cancelNow();
            return;
        }
        $this->state = 2;
        try {
            if (!$this->started) {
                $this->started = true;
                if ($this->callable instanceof Generator) {
                    $this->generator = $this->callable;
                } else {
                    $fn = $this->callable;
                    $result = $fn();
                    if ($result instanceof Generator) {
                        $this->generator = $result;
                    }
                    if ($this->token->isCancelled() || $this->cancelRequested) {
                        $this->cancelRequested = false;
                        $this->cancelNow();
                        return;
                    }
                    if ($result instanceof Generator) {
                        // The generator was retained above so cancellation can close it safely.
                    } elseif ($result instanceof Future) {
                        $this->awaitFuture($result);
                        return;
                    } else {
                        $this->complete($result);
                        return;
                    }
                }
                $this->drive(null, false, true);
                return;
            }
            if ($this->generator === null) {
                $this->complete(null);
                return;
            }
            $this->drive($this->pendingValue, $this->pendingThrow, false);
        } catch (Throwable $e) {
            if ($this->token->isCancelled() || $this->cancelRequested) {
                $this->cancelRequested = false;
                $this->cancelNow();
            } else {
                $this->fail($e);
            }
        }
    }
    private function drive($value, $isThrow, $first) {
        $gen = $this->generator;
        if ($first) {
            $yielded = $gen->current();
        } elseif ($isThrow) {
            $yielded = $gen->throw($value);
        } else {
            $yielded = $gen->send($value);
        }
        if ($this->token->isCancelled() || $this->cancelRequested) {
            $this->cancelRequested = false;
            $this->cancelNow();
            return;
        }
        if (!$gen->valid()) {
            $returnValue = null;
            try { $returnValue = $gen->getReturn(); } catch (Throwable $e) { $returnValue = null; }
            $this->complete($returnValue);
            return;
        }
        $this->handleYield($yielded);
    }
    private function handleYield($yielded) {
        if ($this->token->isCancelled() || $this->cancelRequested) {
            $this->cancelRequested = false;
            $this->cancelNow();
            return;
        }
        if ($yielded instanceof Future) {
            $this->awaitFuture($yielded);
            return;
        }
        if ($yielded instanceof Channel) {
            $this->awaitFuture($yielded->receiveAsync());
            return;
        }
        if ($yielded instanceof CancellationToken) {
            if ($yielded->isCancelled()) throw new CancelledException('Operation cancelled');
            $this->pendingValue = null;
            $this->pendingThrow = false;
            $this->state = 1;
            if ($this->scheduler !== null) $this->scheduler->enqueue($this);
            return;
        }
        if (is_int($yielded) && $yielded > 0) {
            $waitId = $this->waitId + 1;
            $this->waitId = $waitId;
            $this->state = 3;
            $task = $this;
            if ($this->scheduler !== null) {
                $this->waitTimer = $this->scheduler->addTimer($yielded, function () use ($task, $waitId) {
                    $task->resumeFromWait($waitId, null, false);
                });
            } else {
                $this->pendingValue = null;
                $this->pendingThrow = false;
                $this->state = 1;
            }
            return;
        }
        $this->pendingValue = $yielded;
        $this->pendingThrow = false;
        $this->state = 1;
        if ($this->scheduler !== null) $this->scheduler->enqueue($this);
    }
    private function awaitFuture($future) {
        if ($this->waitTimer !== null) {
            $timer = $this->waitTimer;
            $this->waitTimer = null;
            try { $timer->cancel(); } catch (Throwable $e) {}
            if ($this->isDone() || $this->state !== self::RUNNING ||
                $this->cancelRequested || $this->token->isCancelled()) {
                if (!$this->isDone() && ($this->cancelRequested || $this->token->isCancelled())) {
                    $this->cancelRequested = false;
                    $this->cancelNow();
                }
                return;
            }
        }
        $waitId = $this->waitId + 1;
        $this->waitId = $waitId;
        $this->state = 3;
        $task = $this;
        $this->awaitingFuture = $future;
        $callbackId = $future->subscribe(
            function ($value) use ($task, $waitId) {
                $task->resumeFromWait($waitId, $value, false);
            },
            function ($error) use ($task, $waitId) {
                $task->resumeFromWait($waitId, $error, true);
            }
        );
        // subscribe() may invoke the callback immediately for an already
        // settled Future. Do not restore a stale subscription after resuming.
        if (!$this->isDone() && $this->waitId === $waitId &&
            $this->state === 3 && $this->awaitingFuture === $future) {
            $this->awaitingCallbackId = $callbackId;
        } elseif ($callbackId > 0) {
            try { $future->unsubscribe($callbackId); } catch (Throwable $e) {}
        }
    }
}

class Scheduler {
    protected $queue = [];
    protected $timers = [];
    protected $nextTimerSequence = 0;
    protected $clockNow = 0;
    protected $callbackErrors = [];
    protected function reportCallbackError($exception) {
        $this->callbackErrors[] = $exception;
    }
    protected function shouldStopTimerDispatch() { return false; }
    function getCallbackErrors() { return $this->callbackErrors; }
    function drainCallbackErrors() {
        $errors = $this->callbackErrors;
        $this->callbackErrors = [];
        return $errors;
    }
    function enqueue($task) {
        if ($task->isDone()) return false;
        // Suspended tasks must resume through their active wait source so the
        // wait identifier and timer/Future subscriptions remain authoritative.
        if ($task->getState() !== 0 && $task->getState() !== 1) return false;
        $owner = $task->getScheduler();
        if ($owner === null) {
            if (!$task->setScheduler($this)) return false;
        } elseif ($owner !== $this) {
            return false;
        }
        if ($task->isQueued()) return false;
        if ($task->getState() === 0) $task->setState(1);
        $task->markQueued(true);
        $this->queue[] = $task;
        return true;
    }
    function schedule($task) {
        return $this->enqueue($task);
    }
    function submit($callable, $token = null) { return $this->spawn($callable, $token); }
    function spawn($callable, $token = null) {
        $task = new Task($callable, $token);
        $task->setScheduler($this);
        $this->enqueue($task);
        return $task;
    }
    function createTask($callable, $token = null) {
        $task = new Task($callable, $token);
        $task->setScheduler($this);
        return $task;
    }
    protected function compactQueue() {
        $alive = [];
        foreach ($this->queue as $task) {
            if ($task->isDone() || !$task->isQueued()) {
                $task->markQueued(false);
                continue;
            }
            $alive[] = $task;
        }
        $this->queue = $alive;
    }
    function isEmpty() {
        $this->compactQueue();
        return count($this->queue) === 0;
    }
    function queueSize() {
        $this->compactQueue();
        return count($this->queue);
    }
    function pendingCount() {
        $this->compactQueue();
        $count = count($this->queue);
        foreach ($this->timers as $timer) {
            if (!$timer->isCancelled() && !$timer->isFired()) $count = $count + 1;
        }
        return $count;
    }
    function hasTimers() {
        foreach ($this->timers as $timer) {
            if (!$timer->isCancelled() && !$timer->isFired()) return true;
        }
        return false;
    }
    function now() { return $this->clockNow; }
    function addTimer($delayMs, $callback) {
        $timer = new Timer($delayMs, $callback, $this->nextTimerSequence);
        $this->nextTimerSequence = $this->nextTimerSequence + 1;
        $timer->setDeadline($this->clockNow + $timer->getDeadline());
        $timer->markScheduled();
        $this->timers[] = $timer;
        return $timer;
    }
    function scheduleAfter($task, $delayMs) {
        if ($task->isDone() || $task->isQueued()) return false;
        $owner = $task->getScheduler();
        if ($owner === null) {
            if (!$task->setScheduler($this)) return false;
        } elseif ($owner !== $this) {
            return false;
        }
        // Only an unstarted or ready task may be moved into a timer wait.
        // A suspended task may already be waiting on a Future or Channel.
        if ($task->getState() !== 0 && $task->getState() !== 1) return false;
        $waitId = $task->getWaitId() + 1;
        $task->setWaitId($waitId);
        $task->setState(3);
        $taskObj = $task;
        $timer = $this->addTimer($delayMs, function () use ($taskObj, $waitId) {
            $taskObj->resumeFromWait($waitId, null, false);
        });
        $task->setWaitTimer($timer);
        return $timer;
    }
    protected function fireDueTimers($advanceClock = true) {
        $firedAny = false;
        $earliest = null;
        foreach ($this->timers as $timer) {
            if ($timer->isCancelled() || $timer->isFired()) continue;
            if ($earliest === null) $earliest = $timer;
            else {
                $dl = $timer->getDeadline();
                $edl = $earliest->getDeadline();
                if ($dl < $edl || ($dl === $edl && $timer->getSequence() < $earliest->getSequence())) {
                    $earliest = $timer;
                }
            }
        }
        if ($earliest === null) {
            $this->timers = [];
            return false;
        }
        if ($earliest->getDeadline() > $this->clockNow) {
            if (!$advanceClock) {
                $alive = [];
                foreach ($this->timers as $timer) {
                    if (!$timer->isCancelled() && !$timer->isFired()) $alive[] = $timer;
                }
                $this->timers = $alive;
                return false;
            }
            $this->clockNow = $earliest->getDeadline();
        }
        // Fire every timer due at the new clock value in stable sequence order.
        while (true) {
            if ($this->shouldStopTimerDispatch()) break;
            $next = null;
            foreach ($this->timers as $timer) {
                if ($timer->isCancelled() || $timer->isFired()) continue;
                if ($timer->getDeadline() > $this->clockNow) continue;
                if ($next === null) $next = $timer;
                else {
                    $dl = $timer->getDeadline();
                    $ndl = $next->getDeadline();
                    if ($dl < $ndl || ($dl === $ndl && $timer->getSequence() < $next->getSequence())) {
                        $next = $timer;
                    }
                }
            }
            if ($next === null) break;
            try {
                $next->fire();
            } catch (Throwable $e) {
                $this->reportCallbackError($e);
            }
            $firedAny = true;
        }
        // Compact fired/cancelled timers.
        $alive = [];
        foreach ($this->timers as $timer) {
            if (!$timer->isCancelled() && !$timer->isFired()) $alive[] = $timer;
        }
        $this->timers = $alive;
        return $firedAny;
    }
    function tick() {
        $this->compactQueue();
        if (count($this->queue) === 0) {
            if (!$this->fireDueTimers()) return false;
            $this->compactQueue();
        }
        if (count($this->queue) === 0) return $this->hasTimers();
        $task = array_shift($this->queue);
        $task->markQueued(false);
        if (!$task->isDone()) $task->step();
        return true;
    }
    function run() {
        $steps = 0;
        while (count($this->queue) > 0 || $this->hasTimers()) {
            if (!$this->tick()) break;
            $steps = $steps + 1;
            if ($steps > 1000000) throw new RuntimeException('Scheduler exceeded step limit');
        }
        return true;
    }
    function runUntilIdle() { return $this->run(); }
    function runAll() { return $this->run(); }
    function scheduleTask($task) { return $this->schedule($task); }
}

class EventLoop extends Scheduler {
    private $stopped = false;
    private $readables = [];
    private $fdCallbacks = [];
    private $fdPollCursor = 0;
    private $clockOrigin = 0;
    function __construct() {
        $this->clockOrigin = __aot_monotonic_ms();
        $this->clockNow = $this->clockOrigin;
    }
    function now() {
        $this->clockNow = __aot_monotonic_ms();
        return $this->clockNow - $this->clockOrigin;
    }
    function addTimer($delayMs, $callback) {
        $this->clockNow = __aot_monotonic_ms();
        return parent::addTimer($delayMs, $callback);
    }
    function stop() { $this->stopped = true; }
    function reset() { $this->stopped = false; }
    protected function shouldStopTimerDispatch() { return $this->stopped; }
    function registerReadable($id, $callback) { $this->readables[$id] = $callback; }
    function unregisterReadable($id) { unset($this->readables[$id]); }
    function readableCount() { return count($this->readables); }
    function addReadable($id, $callback) { return $this->registerReadable($id, $callback); }
    function notifyReadable($id) {
        if (!isset($this->readables[$id])) return false;
        $cb = $this->readables[$id];
        try { $cb(); } catch (Throwable $e) { $this->reportCallbackError($e); }
        return true;
    }
    function registerFd($fd, $callback) { $this->fdCallbacks[$fd] = $callback; return true; }
    function addFd($fd, $callback) { return $this->registerFd($fd, $callback); }
    function unregisterFd($fd) { unset($this->fdCallbacks[$fd]); return true; }
    function fdCount() { return count($this->fdCallbacks); }
    function watchFile($path, $callback) {
        $fd = __aot_fd_open($path);
        if ($fd === false) return false;
        $this->fdCallbacks[$fd] = $callback;
        return $fd;
    }
    function waitReadable($fd, $timeoutMs = 0) { return __aot_poll_read($fd, $timeoutMs); }
    function pollIoReady() {
        $fired = false;
        $fds = [];
        foreach ($this->fdCallbacks as $fd => $cb) { $fds[] = $fd; }
        foreach ($fds as $fd) {
            if (!isset($this->fdCallbacks[$fd])) continue;
            if (__aot_poll_read($fd, 0)) {
                $cb = $this->fdCallbacks[$fd];
                if ($cb !== null) {
                    try { $cb($fd); } catch (Throwable $e) { $this->reportCallbackError($e); }
                }
                $fired = true;
            }
        }
        return $fired;
    }
    function pollIo($timeoutMs = 0) {
        if ($this->pollIoReady()) return true;
        if ($timeoutMs <= 0 || count($this->fdCallbacks) === 0) return false;
        $deadline = __aot_monotonic_ms() + $timeoutMs;
        while (!$this->stopped && __aot_monotonic_ms() < $deadline) {
            if ($this->pollIoReady()) return true;
            $fds = [];
            foreach ($this->fdCallbacks as $fd => $cb) $fds[] = $fd;
            $count = count($fds);
            if ($count === 0) return false;
            $start = $this->fdPollCursor % $count;
            $n = $count < 64 ? $count : 64;
            $packed = "";
            for ($i = 0; $i < $n; $i++) {
                $packed .= pack("P", $fds[($start + $i) % $count]);
            }
            $this->fdPollCursor = ($start + $n) % $count;
            if (__aot_poll_wait($packed, 1) && $this->pollIoReady()) return true;
            // A one-millisecond slice bounds large descriptor sets and gives
            // worker threads a chance to produce readiness on another batch.
            __aot_thread_sleep_1ms();
            __aot_thread_yield();
        }
        return $this->pollIoReady();
    }
    function runOnce() { return $this->tick(); }
    function createTimer($delayMs, $callback) { return $this->addTimer($delayMs, $callback); }
    function defer($callback) { return $this->spawn($callback); }
    function poll($timeoutMs = 0) {
        $this->clockNow = __aot_monotonic_ms();
        $timers = $this->fireDueTimers(false);
        if ($timers) return true;
        if ($timeoutMs <= 0) return $this->pollIo(0);
        for ($waited = 0; $waited < $timeoutMs; $waited++) {
            $this->clockNow = __aot_monotonic_ms();
            if ($this->fireDueTimers(false)) return true;
            $io = $this->pollIo(count($this->fdCallbacks) > 0 ? 1 : 0);
            if ($io) return true;
            if (count($this->fdCallbacks) === 0) {
                __aot_thread_sleep_1ms();
                __aot_thread_yield();
            }
        }
        $this->clockNow = __aot_monotonic_ms();
        if ($this->fireDueTimers(false)) return true;
        return false;
    }
    function timer($delayMs, $callback) { return $this->addTimer($delayMs, $callback); }
    function delay($delayMs, $callback) { return $this->addTimer($delayMs, $callback); }
    function tick() {
        if (count($this->queue) === 0) {
            // A registered descriptor is a live event-loop source, not an
            // indication that the loop is idle. Keep polling until readiness,
            // a timer callback, or stop() makes progress possible.
            while (count($this->queue) === 0 && !$this->stopped) {
                $this->clockNow = __aot_monotonic_ms();
                $timers = $this->fireDueTimers(false);
                $io = $this->pollIoReady();
                if ($timers || $io) break;
                if (count($this->fdCallbacks) === 0 && !$this->hasTimers()) return false;

                // Bound each wait so timer deadlines and stop requests are
                // observed even when no descriptor becomes readable.
                $waitMs = 50;
                $earliest = null;
                foreach ($this->timers as $timer) {
                    if ($timer->isCancelled() || $timer->isFired()) continue;
                    $deadline = $timer->getDeadline();
                    if ($earliest === null || $deadline < $earliest) $earliest = $deadline;
                }
                if ($earliest !== null) {
                    $remaining = $earliest - $this->clockNow;
                    if ($remaining < 1) $remaining = 1;
                    if ($remaining < $waitMs) $waitMs = $remaining;
                }
                if (count($this->fdCallbacks) > 0) {
                    $io = $this->pollIo($waitMs);
                    if ($io) break;
                    $this->clockNow = __aot_monotonic_ms();
                } else {
                    // Timer-only loops must wait in real time rather than
                    // advancing a virtual clock and firing immediately.
                    for ($waited = 0; $waited < $waitMs; $waited++) {
                        __aot_thread_sleep_1ms();
                        __aot_thread_yield();
                    }
                    $this->clockNow = __aot_monotonic_ms();
                }
                if ($this->fireDueTimers(false)) break;
            }
            if ($this->stopped && count($this->queue) === 0) return false;
        } else {
            $this->clockNow = __aot_monotonic_ms();
            $this->fireDueTimers(false);
            $this->pollIoReady();
        }
        if ($this->stopped) return false;
        if (count($this->queue) === 0) return count($this->timers) > 0 || count($this->fdCallbacks) > 0;
        $task = array_shift($this->queue);
        $task->markQueued(false);
        if ($task->isDone()) return true;
        $task->step();
        return true;
    }
    function run() {
        $steps = 0;
        while (!$this->stopped && (count($this->queue) > 0 || $this->hasTimers() || count($this->fdCallbacks) > 0)) {
            if (!$this->tick()) break;
            $steps = $steps + 1;
            if ($steps > 1000000) throw new RuntimeException('EventLoop exceeded step limit');
        }
        return true;
    }
}

AOT_ASYNC;
    }
}
