<?php
/**
 * Known failure on fix/comprehensive-aot-correctness-2026-12-19.
 *
 * Expected PHP behavior:
 *   1,1:7:1:2
 *
 * This is the minimal, non-delegated close case. The generator is suspended
 * inside a try/finally. Releasing its last wrapper reference must execute the
 * pending finally exactly once before the referenced array is observed.
 *
 * Kept outside selftest.php until the runtime has a close-entry/unwind path.
 * This is a failing regression fixture, not a passing or skipped test.
 */
function suspendedDestroyFinally(&$value) {
    try {
        yield $value[0];
    } finally {
        $value[1] = 7;
    }
}

$value = [1, 2];
$copy = $value;
$alias =& $value;
$g = suspendedDestroyFinally($value);
echo $g->current() . ",";
unset($g);
echo $alias[0] . ":" . $alias[1] . ":" . $copy[0] . ":" . $copy[1];
