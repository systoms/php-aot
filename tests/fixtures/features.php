<?php
// Arithmetic
echo 10 + 5;
echo 20 - 3;
echo 6 * 7;
echo 100 / 4;
echo 17 % 5;

// Comparison -> boolean (1 / empty)
echo 3 < 5;
echo 3 > 5;
echo 4 == 4;

// Strings and concat
echo "hello";
echo "a" . "b" . "c";
echo strlen("abcdef");

// Variables
$x = 7;
$y = 8;
echo $x + $y;

// If / else
if ($x < $y) {
    echo "LT";
} else {
    echo "GE";
}

// While loop
$i = 0;
while ($i < 3) {
    echo $i;
    $i = $i + 1;
}

// For loop
for ($j = 0; $j < 3; $j = $j + 1) {
    echo "j";
}

// User function
function add($a, $b) {
    return $a + $b;
}
echo add(11, 31);

// Arrays
$arr = [10, 20, 30];
echo count($arr);
echo $arr[0];
echo $arr[2];
$arr[1] = 99;
echo $arr[1];

return 0;
