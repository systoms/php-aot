<?php

namespace Aot\Compiler;

/**
 * Threading/synchronization API classes injected into compiled programs.
 *
 * Workers are real OS threads scheduled cooperatively under a global runtime
 * token: exactly one thread runs compiled code at a time, and the token is
 * handed off only at blocking points (thread spawn handshake, yield/sleep,
 * contended mutex lock, condition-variable wait, thread join). Shared
 * refcounts, allocator structures and object graphs therefore stay
 * race-free without per-instruction locking. Per-thread exception, GC-frame
 * and late-static-binding state is saved/restored across handoffs by the
 * runtime context.
 */
final class ThreadRuntime
{
    public static function source(): string
    {
        return <<<'AOT_THREAD'
<?php
class Mutex {
    private $locked = false;
    private $depth = 0;
    private $owner = 0;
    function lock() {
        $me = __aot_thread_id();
        if ($this->locked) {
            if ($this->owner === $me) {
                $this->depth = $this->depth + 1;
                return true;
            }
            while ($this->locked) {
                __aot_thread_yield();
            }
        }
        $this->locked = true;
        $this->owner = $me;
        $this->depth = 1;
        return true;
    }
    function unlock() {
        if (!$this->locked) return false;
        if ($this->owner !== __aot_thread_id()) return false;
        $this->depth = $this->depth - 1;
        if ($this->depth <= 0) {
            $this->depth = 0;
            $this->locked = false;
            $this->owner = 0;
        }
        return true;
    }
    function tryLock() {
        $me = __aot_thread_id();
        if ($this->locked) {
            if ($this->owner !== $me) return false;
            $this->depth = $this->depth + 1;
            return true;
        }
        $this->locked = true;
        $this->owner = $me;
        $this->depth = 1;
        return true;
    }
    function isLocked() { return $this->locked; }
    // Release every recursive level while a condition-variable waiter is asleep.
    // Return false when the caller does not own the mutex.
    function _releaseForConditionWait() {
        if (!$this->locked || $this->owner !== __aot_thread_id()) return false;
        $depth = $this->depth;
        $this->depth = 0;
        $this->locked = false;
        $this->owner = 0;
        return $depth;
    }
    // Restore the exact recursive depth after the condition wait completes.
    function _reacquireAfterConditionWait($depth) {
        if ($depth <= 0) return false;
        for ($i = 0; $i < $depth; $i++) $this->lock();
        return true;
    }
    function synchronized($callback) {
        $this->lock();
        try {
            $result = $callback();
        } catch (Throwable $e) {
            $this->unlock();
            throw $e;
        }
        $this->unlock();
        return $result;
    }
}

class ConditionVariable {
    private $sequence = 0;
    private $nextWaiter = 1;
    private $waiters = [];
    function notify() { return $this->notifyOne(); }
    function notifyOne() {
        $this->sequence = $this->sequence + 1;
        foreach ($this->waiters as $id => $waiter) {
            if ($waiter['notified']) continue;
            if (__aot_fd_write($waiter['write'], '1') !== false) {
                $this->waiters[$id]['notified'] = true;
                break;
            }
        }
        return true;
    }
    function notifyAll() {
        $this->sequence = $this->sequence + 1;
        foreach ($this->waiters as $id => $waiter) {
            if ($waiter['notified']) continue;
            if (__aot_fd_write($waiter['write'], '1') !== false) {
                $this->waiters[$id]['notified'] = true;
            }
        }
        return true;
    }
    function getSequence() { return $this->sequence; }
    function wait($mutex, $timeoutMs = null) {
        if ($timeoutMs !== null && $timeoutMs <= 0) return false;
        $pair = __aot_pipe_new();
        if ($pair === false) return false;
        $readFd = __aot_pipe_read_fd($pair);
        $writeFd = __aot_pipe_write_fd($pair);
        if ($readFd === false || $writeFd === false) {
            if ($readFd !== false) __aot_fd_close($readFd);
            if ($writeFd !== false) __aot_fd_close($writeFd);
            return false;
        }

        $id = $this->nextWaiter;
        $this->nextWaiter = $this->nextWaiter + 1;
        $this->waiters[$id] = ['read' => $readFd, 'write' => $writeFd, 'notified' => false];
        // Register before releasing the mutex so a notifier cannot race past
        // waiter registration. A wait is valid only for a mutex owned by us.
        $depth = $mutex->_releaseForConditionWait();
        if ($depth === false) {
            unset($this->waiters[$id]);
            __aot_fd_close($readFd);
            __aot_fd_close($writeFd);
            return false;
        }

        // The absolute monotonic deadline bounds timeout drift. Yield the runtime token
        // after each slice so a notifying worker can run while this waiter is
        // blocked; timeout accuracy is therefore bounded by one poll slice
        // plus cooperative handoff latency rather than yield-count duration.
        $notified = false;
        $deadline = $timeoutMs === null ? null : __aot_monotonic_ms() + $timeoutMs;
        while (!$this->waiters[$id]['notified']
            && ($deadline === null || __aot_monotonic_ms() < $deadline)) {
            if (__aot_poll_read($readFd, 0)) {
                $signal = __aot_fd_read($readFd, 1);
                if ($signal === false || $signal === '') {
                    __aot_thread_sleep_1ms();
                    __aot_thread_yield();
                }
            } else {
                __aot_thread_sleep_1ms();
                __aot_thread_yield();
            }
        }
        $notified = $this->waiters[$id]['notified'];
        unset($this->waiters[$id]);
        __aot_fd_close($readFd);
        __aot_fd_close($writeFd);
        $mutex->_reacquireAfterConditionWait($depth);
        return $notified;
    }
}

class Atomic {
    private $value;
    function __construct($value = 0) { $this->value = $value; }
    function get() { return $this->value; }
    function set($value) { $this->value = $value; return $value; }
    function add($delta = 1) {
        $this->value = $this->value + $delta;
        return $this->value;
    }
    function sub($delta = 1) { return $this->add(0 - $delta); }
    function increment() { return $this->add(1); }
    function decrement() { return $this->sub(1); }
    function inc() { return $this->add(1); }
    function dec() { return $this->sub(1); }
    function exchange($value) {
        $old = $this->value;
        $this->value = $value;
        return $old;
    }
    function swap($value) { return $this->exchange($value); }
    function compareAndSet($expected, $value) {
        if ($this->value !== $expected) return false;
        $this->value = $value;
        return true;
    }
    function compareExchange($expected, $value) { return $this->compareAndSet($expected, $value); }
    function getAndAdd($delta) {
        $old = $this->value;
        $this->value = $this->value + $delta;
        return $old;
    }
}

class ThreadLocal {
    private $values = [];
    function set($value) {
        $this->values[__aot_thread_id()] = $value;
        return $value;
    }
    function get() {
        $key = __aot_thread_id();
        if (array_key_exists($key, $this->values)) return $this->values[$key];
        return null;
    }
    function has() {
        return array_key_exists(__aot_thread_id(), $this->values);
    }
    function remove() {
        unset($this->values[__aot_thread_id()]);
        return true;
    }
}

class Thread {
    const NEW = 0;
    const RUNNING = 1;
    const FINISHED = 2;
    const FAILED = 3;
    private $callable;
    private $state = 0;
    private $started = false;
    private $detached = false;
    private $result = null;
    private $exception = null;
    private $exitStatus = 0;
    private $handle = 0;
    function __construct($callable) {
        $this->callable = $callable;
    }
    function start() {
        if ($this->state !== 0) return false;
        $this->started = true;
        $this->state = 1;
        $callable = $this->callable;
        $worker = function() use ($callable) {
            try {
                $value = $callable();
                $this->result = $value;
                $this->exitStatus = 0;
                $this->state = 2;
            } catch (Throwable $e) {
                $this->exception = $e;
                $this->exitStatus = 1;
                $this->state = 3;
            }
        };
        $handle = __aot_thread_spawn($worker);
        if ($handle === false) {
            $this->started = false;
            $this->state = 0;
            $this->result = null;
            $this->exception = null;
            $this->exitStatus = 0;
            return false;
        }
        $this->handle = $handle;
        return true;
    }
    function join() {
        if ($this->state === 0) $this->start();
        while ($this->state === 1) {
            __aot_thread_yield();
        }
        if ($this->handle !== 0) {
            while (!__aot_thread_release($this->handle)) {
                __aot_thread_yield();
            }
            $this->handle = 0;
        }
        if ($this->state === 3) return null;
        return $this->result;
    }
    function wait() { return $this->join(); }
    function detach() {
        if ($this->detached) return false;
        $this->detached = true;
        if ($this->state !== 1 && $this->handle !== 0) {
            __aot_thread_release($this->handle);
            $this->handle = 0;
        }
        return true;
    }
    function __destruct() {
        if ($this->handle !== 0 && $this->state !== 1) {
            __aot_thread_release($this->handle);
            $this->handle = 0;
        }
    }
    /** Reclaim finished detached/abandoned worker stacks and OS handles. */
    static function reapDetached() {
        return __aot_thread_reap_detached();
    }
    function isStarted() { return $this->started; }
    function isRunning() { return $this->state === 1; }
    function isFinished() { return $this->state === 2 || $this->state === 3; }
    function isAlive() { return $this->state === 1; }
    function isDetached() { return $this->detached; }
    function getState() { return $this->state; }
    function getResult() { return $this->result; }
    function getException() { return $this->exception; }
    function getExitStatus() { return $this->exitStatus; }
    function exitStatus() { return $this->exitStatus; }
    static function sleep($ms) {
        $n = $ms;
        if ($n < 0) $n = 0;
        for ($i = 0; $i < $n; $i++) {
            __aot_thread_sleep_1ms();
            __aot_thread_yield();
        }
        return true;
    }
    static function yieldNow() {
        __aot_thread_yield();
        return true;
    }
}
AOT_THREAD;
    }
}
