<?php
class D {
  function __destruct() { echo "D;"; }
}
function f() {
  try {
    $a = [new D(), new D()];
    unset($a);
    echo "after;";
  } catch (Exception $e) { echo "caught:", $e->getMessage(), "|"; }
}
f();
echo "\n";
