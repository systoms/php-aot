<?php
function chainStr(?Throwable $e): string {
    $out = [];
    while ($e !== null) { $out[] = $e->getMessage(); $e = $e->getPrevious(); }
    return implode(' -> ', $out);
}
class Node {
    public $name;
    public $peer;
    function __construct($n) { $this->name = $n; }
    function __destruct() { echo "D($this->name);"; if ($this->name === 'x') throw new Exception('dtor-x'); }
}
function cycle() {
    $a = new Node('x');
    $b = new Node('y');
    $a->peer = $b;
    $b->peer = $a;
}
try {
    throw new Exception('outer');
} catch (Exception $e) {
    echo "caught:", chainStr($e), "|";
}
cycle();
echo "\n";
