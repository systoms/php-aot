<?php
class D {
    public $name;
    function __construct($n){$this->name=$n;}
    function __destruct(){ echo "dtor:{$this->name}\n"; throw new Exception("boom-{$this->name}"); }
}
function g() {
    $a = new D('slot');
    yield 1;
    throw new Exception('orig');
}
try {
    $it = g();
    $it->current();
    $it->next();
} catch (Throwable $e) {
    echo "caught:" . $e->getMessage() . "|prev:" . ($e->getPrevious() ? $e->getPrevious()->getMessage() : 'none') . "\n";
}
echo "end\n";
