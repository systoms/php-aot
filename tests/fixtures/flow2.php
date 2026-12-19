<?php
// foreach with value only
$arr = [10, 20, 30];
$sum = 0;
foreach ($arr as $v) { $sum = $sum + $v; }
echo $sum;   // 60
// foreach with key => value
foreach ($arr as $k => $v) { echo $k; echo $v; }  // 0 10 1 20 2 30
// break / continue in foreach
foreach ($arr as $v) {
  if ($v == 20) { continue; }
  if ($v == 30) { break; }
  echo $v;   // 10
}
// string interpolation
$name = "World";
echo "Hello $name!";   // Hello World!
$a = 5; $b = 7;
echo "$a + $b = 12";   // 5 + 7 = 12
// switch
$x = 2;
switch ($x) {
  case 1: echo "one"; break;
  case 2: echo "two"; break;
  default: echo "other"; break;
}
// instanceof with inheritance
class Animal { public $n; }
class Dog extends Animal { public $bark; }
$d = new Dog();
echo ($d instanceof Dog);     // 1
echo ($d instanceof Animal);  // 1 (ancestor)
echo ($d instanceof stdClass);// (empty)
echo (5 instanceof Dog);      // (empty)
