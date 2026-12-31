<?php
class D {
    public $name;
    function __construct($n){$this->name=$n;}
    function __destruct(){ echo "dtor:{$this->name}\n"; throw new Exception("boom-{$this->name}"); }
}
function g() {
    $a = new D('slot');
    try { yield 1; } finally { echo "finally\n"; }
}
$it = g();
$it->current();
try { $it->close(); echo "closed\n"; } catch (Throwable $e) { echo "caught:", $e->getMessage(), "\n"; }
echo "state:", $it->valid() ? 'valid' : 'invalid', "\n";
