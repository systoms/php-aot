<?php
class D {
    public $name;
    function __construct($n){$this->name=$n;}
    function __destruct(){ echo "dtor:{$this->name}\n"; throw new Exception("boom-{$this->name}"); }
}
function g($arg) {
    yield new D('cur') => new D('key');
}
$it = g(new D('arg'));
$it->current();
try { unset($it); } catch (Throwable $e) { echo "caught:", $e->getMessage(), "\n"; }
echo "end\n";
