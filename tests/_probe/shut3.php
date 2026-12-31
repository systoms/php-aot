<?php
class D {
    function __destruct() { echo "dtor\n"; throw new Exception('boom'); }
}
$x = new D();
echo "main\n";
