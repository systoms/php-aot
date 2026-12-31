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
function refCase() {
    try {
        $a = new D('r1');
        $b = [];
        $b[0] =& $a;
        unset($a, $b);
        echo "after-ref;";
    } catch (Exception $e) { echo "caught-ref:", chainStr($e), "|"; }
}
function closureCase() {
    try {
        $c = null;
        $fn = function () use (&$c) {};
        $c = new D('c1');
        unset($fn, $c);
        echo "after-closure;";
    } catch (Exception $e) { echo "caught-closure:", chainStr($e), "|"; }
}
refCase();
closureCase();
echo "\n";
