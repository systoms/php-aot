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
    $it = g(new D('arg2'));
    $it->current();
    unset($it);
} catch (Throwable $e) {
    for ($p = $e; $p !== null; $p = $p->getPrevious()) echo "chain:" . $p->getMessage() . "\n";
}
echo "end\n";
