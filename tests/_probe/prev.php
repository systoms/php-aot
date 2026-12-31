<?php
$e = new Exception("x");
var_dump($e->previous);
echo "prev=", $e->previous === null ? "NULL" : "OTHER", "\n";
