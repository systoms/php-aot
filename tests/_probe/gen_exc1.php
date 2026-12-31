<?php
class D {
    public $name;
    function __construct($n){$this->name=$n;}
    function __destruct(){ echo "dtor:{$this->name}\n"; throw new Exception("boom-{$this->name}"); }
}
function g() {
    $a = new D('slot');
    try {
        yield 1;
    } finally {
        echo "finally\n";
    }
}
$it = g();
$it->current();
try { unset($it); } catch (Throwable $e) {
    echo "caught:" . get_class($e) . ":" . $e->getMessage() . "|prev:" . ($e->getPrevious() ? $e->getPrevious()->getMessage() : 'none') . "\n";
}
echo "end\n";
