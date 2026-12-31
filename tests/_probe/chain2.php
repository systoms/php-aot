<?php
function chainStr(?Throwable $e): string {
    $out = [];
    while ($e !== null) { $out[] = $e->getMessage(); $e = $e->getPrevious(); }
    return implode(' -> ', $out);
}
function f4() {
    try {
        try { throw new Exception("outer"); }
        finally {
            try { throw new Exception("inner"); } catch (Exception $e) { echo "inner:", chainStr($e), ";"; }
        }
    } catch (Exception $e) { echo "caught:", chainStr($e), "|"; }
}
f4();
function f5() {
    try {
        try { throw new Exception("outer"); }
        finally {
            throw new Exception("from-finally");
        }
    } catch (Exception $e) { echo "f5:", chainStr($e), "|"; }
}
f5();
echo "\n";
