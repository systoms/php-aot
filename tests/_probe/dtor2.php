<?php
class D {
  function __destruct() { echo "D;"; throw new Exception("e"); }
}
function f() {
  try {
    $x = new D();
    unset($x);
    echo "after;";
  } catch (Exception $e) { echo "caught:", $e->getMessage(), "|"; }
}
f();
echo "\n";
