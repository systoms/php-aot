<?php
class D {
  public $name;
  function __construct($n) { $this->name = $n; }
  function __destruct() { echo "D($this->name);"; throw new Exception("e-$this->name"); }
}
function f() {
  try {
    $x = new D("1");
    unset($x);
    echo "after-unset;";
  } catch (Exception $e) { echo "caught:", $e->getMessage(), "|"; }
}
f();
echo "\n";
