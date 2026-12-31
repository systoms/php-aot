<?php
class D {
    public $name;
    function __construct($n) { $this->name = $n; }
    function __destruct() { echo "dtor:{$this->name}\n"; if ($this->name === 'a') throw new Exception('boom-a'); }
}
$a = new D('a');
$b = new D('b');
echo "main\n";
