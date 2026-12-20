<?php
/**
 * Known failure on fix/comprehensive-aot-correctness-2026-12-19.
 *
 * Expected PHP behavior:
 *   1,1:7:1:2
 *
 * The nested generator is suspended at its first yield. Destroying the outer
 * generator must unwind the delegated generator and execute its finally block.
 * This fixture is intentionally outside selftest.php until runtime close/unwind
 * support exists; it is evidence, not a passing or skipped test.
 */
function deepArrayDestroyFinally(&$value) {
    try {
        yield $value[0];
    } finally {
        $value[1] = 7;
    }
}
function middleArrayDestroyFinally(&$value) {
    yield from deepArrayDestroyFinally($value);
}
function outerArrayDestroyFinally(&$value) {
    return yield from middleArrayDestroyFinally($value);
}

$value = [1, 2];
$copy = $value;
$alias =& $value;
$g = outerArrayDestroyFinally($value);
echo $g->current() . ",";
unset($g);
echo $alias[0] . ":" . $alias[1] . ":" . $copy[0] . ":" . $copy[1];
