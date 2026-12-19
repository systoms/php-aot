<?php
// bitwise
echo 6 & 3;   // 2
echo 6 | 3;   // 7
echo 6 ^ 3;   // 5
echo ~6;      // -7
// shifts
echo 1 << 4;  // 16
echo 64 >> 3; // 8
// unary
echo -5;      // -5
echo +7;      // 7
// boolean not
echo !0;      // 1
echo !5;      // (empty)
// logic short-circuit
echo (3 && 4); // 1
echo (0 || 9); // 1
echo (0 && 5); // (empty)
// ternary
$x = 6;
echo ($x > 3 ? 100 : 200); // 100
echo ($x < 3 ? 100 : 200); // 200
// coalesce
echo (null ?? 42);  // 42
echo (7 ?? 42);     // 7
// compound assign
$v = 10; $v += 5; echo $v;  // 15
$v -= 3; echo $v;           // 12
$v *= 2; echo $v;           // 24
$s = "a"; $s .= "b"; echo $s; // ab
// incdec
$n = 5; echo $n++; echo $n;  // 5 6
echo ++$n;                    // 7
echo $n--; echo $n;           // 7 6
// isset / empty
$y = null;
echo isset($y);  // (empty)
$y = 3;
echo isset($y);  // 1
echo empty($y);  // (empty)
$e = 0;
echo empty($e);  // 1
