<?php
function chainStr(?Throwable $e): string {
    $out = [];
    while ($e !== null) { $out[] = $e->getMessage(); $e = $e->getPrevious(); }
    return implode(' -> ', $out);
}
class D {
    public $name;
    function __construct($n) { $this->name = $n; }
    function __destruct() { echo "D($this->name);"; throw new Exception("e-$this->name"); }
}
function f() {
    try {
        $a = [new D("1"), new D("2"), new D("3")];
        unset($a);
    } catch (Exception $e) {
        echo "caught:", chainStr($e), "|";
    }
}
f();
echo "\n";
