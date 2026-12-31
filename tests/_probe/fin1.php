<?php
function f() {
  try {
    try { throw new Exception("outer"); }
    finally { echo "fin;"; }
  } catch (Exception $e) { echo "caught:", $e->getMessage(), "|"; }
}
f();
echo "\n";
