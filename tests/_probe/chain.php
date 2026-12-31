<?php
function chainStr(?Throwable $e): string {
    $out = [];
    while ($e !== null) { $out[] = $e->getMessage(); $e = $e->getPrevious(); }
    return implode(' -> ', $out);
}
class D {
    public $name;
    function __construct($n) { $this->name = $n; }
    function __destruct() {
        echo "D($this->name);";
        throw new Exception("dtor-$this->name", 0, new RuntimeException("p-$this->name"));
    }
}
// Case 1: existing chain on pending exception
function f1() {
    try {
        try {
            $x = new D("a");
            throw new Exception("outer", 0, new LogicException("root"));
        } finally {
            unset($x);
        }
    } catch (Exception $e) {
        echo "f1:", chainStr($e), "|";
    }
}
f1();
// Case 2: no pending exception
function f2() {
    try {
        $x = new D("b");
        unset($x);
    } catch (Exception $e) {
        echo "f2:", chainStr($e), "|";
    }
}
f2();
// Case 3: throwing same exception in finally
function f3() {
    $e = new Exception("same");
    try {
        try { throw $e; } finally { throw $e; }
    } catch (Exception $c) {
        echo "f3:", chainStr($c), "|";
    }
}
f3();
echo "\n";
