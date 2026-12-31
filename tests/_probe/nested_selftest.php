<?php
function chainStr(?Throwable $e): string {
    $out = [];
    while ($e !== null) { $out[] = $e->getMessage(); $e = $e->getPrevious(); }
    return implode(' -> ', $out);
}
class D {
    public $name;
    function __construct($n) { $this->name = $n; }
    function __destruct() { echo "D($this->name);"; throw new Exception("dtor-$this->name"); }
}
function run() {
    try {
        try {
            try {
                $x = new D('inner');
                throw new Exception('base');
            } finally {
                echo "f1;";
            }
        } finally {
            echo "f2;";
        }
    } catch (Exception $e) {
        echo "caught:", chainStr($e), "|";
    }
}
run();
echo "\n";
