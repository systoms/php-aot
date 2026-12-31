<?php
class D {
    public $name;
    function __construct($n){$this->name=$n;}
    function __destruct(){ echo "dtor:{$this->name}\n"; throw new Exception("boom-{$this->name}"); }
}
function g($arg) {
    echo "body\n";
    yield new D('cur') => new D('key');
}
try {
    $it = g(new D('arg'));
    unset($it);
    echo "created-closed\n";
} catch (Throwable $e) {
    echo "caught:" . $e->getMessage() . "|prev:" . ($e->getPrevious() ? $e->getPrevious()->getMessage() : 'none') . "\n";
}
try {
    $it = g(new D('arg2'));
    $it->current();
    unset($it);
    echo "suspended-closed\n";
} catch (Throwable $e) {
    echo "caught:" . $e->getMessage() . "|prev:" . ($e->getPrevious() ? $e->getPrevious()->getMessage() : 'none') . "\n";
}
echo "end\n";
