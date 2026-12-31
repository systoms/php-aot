<?php
function chainStr(?Throwable $e): string {
  $out = [];
  while ($e !== null) { $out[] = $e->getMessage(); $e = $e->getPrevious(); }
  return implode(' -> ', $out);
}
class D {
  public $name;
  function __construct($n) { $this->name = $n; }
  function __destruct() { echo "D($this->name);"; throw new Exception("e-$this->name"); }
}
class Box {
  public $a;
  public $b;
  function __construct() { $this->a = new D("1"); $this->b = new D("2"); }
}
function f() {
  try {
    $x = new Box();
    unset($x);
    echo "after;";
  } catch (Exception $e) {
    echo "caught:", chainStr($e), "|";
  }
}
f();
echo "\n";
