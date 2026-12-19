<?php
function inc_add($a, $b) { return $a + $b; }
class IncHolder {
    public $v;
    function __construct($v) { $this->v = $v; }
    function value() { return $this->v; }
}
