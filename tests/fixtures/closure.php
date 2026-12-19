<?php
// Arrow function (auto-capture)
$base = 10;
$add = fn($x) => $x + $base;
echo $add(5);

// Regular closure with explicit capture
$factor = 3;
$mul = function($x) use ($factor) {
    return $x * $factor;
};
echo $mul(7);

// Multiple captures
$a = 100;
$b = 20;
$calc = function($x) use ($a, $b) {
    return $a + $b + $x;
};
echo $calc(5);

// Arrow with expression
$n = 4;
$square = fn($x) => $x * $x + $n;
echo $square(6);

// Closure with body statements
$c = 2;
$work = function($x) use ($c) {
    $y = $x + $c;
    return $y * 2;
};
echo $work(5);
