<?php
class D {
  public $name;
  function __construct($n) { $this->name = $n; }
  function __destruct() { echo "D($this->name);"; throw new Exception("dtor-$this->name"); }
}
function f() {
  try {
    try {
      $x = new D("a");
      throw new Exception("outer");
    } finally {
      echo "fin;";
    }
  } catch (Exception $e) {
    echo "caught:", $e->getMessage(), "|prev:", ($e->getPrevious() ? $e->getPrevious()->getMessage() : "none"), "|";
  }
}
f();
echo "done\n";
