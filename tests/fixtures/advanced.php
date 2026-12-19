<?php
// static method
class Math {
    static function twice($x) { return $x * 2; }
    const VERSION = 8;
}
echo Math::twice(21);
echo Math::VERSION;

// nested closure
$outer = 5;
$make = function($a) use ($outer) {
    $inner = function($b) use ($a, $outer) {
        return $a + $b + $outer;
    };
    return $inner(2);
};
echo $make(3);

// closure stored then called multiple times
$k = 2;
$dbl = fn($v) => $v * $k;
echo $dbl(4);
echo $dbl(6);
