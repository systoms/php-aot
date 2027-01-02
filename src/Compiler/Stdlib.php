<?php

namespace Aot\Compiler;

use PhpParser\Node\Stmt;

/**
 * Built-in function library. The implementations are written in the PHP
 * subset that this compiler accepts and are compiled together with the user
 * program (never interpreted). A user function with the same name overrides
 * the library definition.
 *
 * Only operations that need direct access to the tagged runtime layout are
 * delegated to machine-code primitives (the __aot_* functions, dispatched in
 * Compiler::compileFuncCall): type inspection, byte indexing/slicing, byte
 * search and array membership/pop.
 */
final class Stdlib
{
    /** @var array<string,Stmt\Function_>|null */
    private static $cache = null;
    /** @var array<string,bool>|null lower-case name => true */
    private static $known = null;
    /** @var array<string,int> lower-case name => offset of the (last) definition */
    private static $offsets = [];
    /** @var int[] sorted definition offsets */
    private static $starts = [];
    /** @var array<int,int|null> definition offset => next definition offset */
    private static $ends = [];
    /** @var array<string,Stmt\Function_|null> lazily parsed function nodes */
    private static $nodes = [];
    /** @var \PhpParser\Parser\Php8|null */
    private static $parser = null;

    /**
     * Parse the embedded library definitions once so lookups are O(1) without
     * building AST nodes for functions the program never reaches. Later
     * duplicate definitions win, matching the previous whole-file parse.
     */
    private static function buildIndex(): void
    {
        if (self::$known !== null) return;
        $source = self::SOURCE;
        $known = [];
        preg_match_all('/^function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/m', $source, $m, PREG_OFFSET_CAPTURE);
        foreach ($m[1] as $i => $entry) {
            $name = strtolower($entry[0]);
            $offset = $m[0][$i][1];
            $known[$name] = true;
            self::$offsets[$name] = $offset;
            self::$starts[] = $offset;
        }
        sort(self::$starts);
        $count = count(self::$starts);
        for ($i = 0; $i < $count; $i++) {
            self::$ends[self::$starts[$i]] = ($i + 1 < $count)
                ? self::$starts[$i + 1]
                : null;
        }
        self::$known = $known;
    }

    /** @return array<string,bool> lower-case names of all library functions */
    public static function names(): array
    {
        self::buildIndex();
        return self::$known;
    }

    public static function has(string $name): bool
    {
        self::buildIndex();
        return isset(self::$known[strtolower($name)]);
    }

    /**
     * Parse and return a single library function on demand. The function body
     * is extracted from the embedded source and parsed on its own so cold
     * compilations only pay for the standard-library functions they use.
     *
     * @return Stmt\Function_|null
     */
    public static function getFunction(string $name): ?Stmt\Function_
    {
        $lower = strtolower($name);
        if (array_key_exists($lower, self::$nodes)) return self::$nodes[$lower];
        self::buildIndex();
        if (!isset(self::$offsets[$lower])) return self::$nodes[$lower] = null;
        $start = self::$offsets[$lower];
        $end = self::$ends[$start] ?? null;
        $chunk = $end === null
            ? substr(self::SOURCE, $start)
            : substr(self::SOURCE, $start, $end - $start);
        if (self::$parser === null) {
            self::$parser = new \PhpParser\Parser\Php8(new \PhpParser\Lexer());
        }
        try {
            $stmts = self::$parser->parse('<?php ' . $chunk);
        } catch (\PhpParser\Error $e) {
            throw new \RuntimeException('Invalid embedded standard library function ' . $lower . ': ' . $e->getMessage(), 0, $e);
        }
        $fn = null;
        if (is_array($stmts)) {
            foreach ($stmts as $node) {
                if ($node instanceof Stmt\Function_) { $fn = $node; break; }
            }
        }
        return self::$nodes[$lower] = $fn;
    }

    /** @return array<string,Stmt\Function_> lower-case name => function node */
    public static function functions(): array
    {
        if (self::$cache !== null) return self::$cache;
        $out = [];
        foreach (array_keys(self::names()) as $name) {
            $fn = self::getFunction($name);
            if ($fn !== null) $out[$name] = $fn;
        }
        return self::$cache = $out;
    }

    const SOURCE = <<<'PHP'
<?php
// ---------------------------------------------------------------------------
// Type inspection
// ---------------------------------------------------------------------------
function is_null($v) { return __aot_type_of($v) === 0; }
function is_bool($v) { return __aot_type_of($v) === 1; }
function is_int($v) { return __aot_type_of($v) === 2; }
function is_integer($v) { return __aot_type_of($v) === 2; }
function is_string($v) { return __aot_type_of($v) === 3; }
function is_array($v) { return __aot_type_of($v) === 4; }
function is_object($v) { $t = __aot_type_of($v); return $t === 5 || $t === 6; }
function is_float($v) { return __aot_type_of($v) === 7; }
function is_double($v) { return __aot_type_of($v) === 7; }
function is_callable($v) { return __aot_type_of($v) === 6; }
function is_scalar($v) {
    $t = __aot_type_of($v);
    return $t === 1 || $t === 2 || $t === 3 || $t === 7;
}
function gettype($v) {
    $t = __aot_type_of($v);
    if ($t === 0) return 'NULL';
    if ($t === 1) return 'boolean';
    if ($t === 2) return 'integer';
    if ($t === 3) return 'string';
    if ($t === 4) return 'array';
    if ($t === 5) return 'object';
    if ($t === 6) return 'object';
    if ($t === 7) return 'double';
    return 'unknown type';
}
function _aot_str_inc($s) {
    $n = strlen($s);
    if ($n === 0) return '1';
    if (is_numeric($s)) {
        if (strpos($s, '.') !== false || stripos($s, 'e') !== false) return floatval($s) + 1;
        return intval($s) + 1;
    }
    $out = '';
    $lastCls = 0;
    for ($i = $n - 1; $i >= 0; $i--) {
        $o = ord($s[$i]);
        if ($o >= 97 && $o <= 122) $cls = 1;
        elseif ($o >= 65 && $o <= 90) $cls = 2;
        elseif ($o >= 48 && $o <= 57) $cls = 3;
        else return $s;
        $lastCls = $cls;
        if ($cls === 1 && $o === 122) { $out = 'a' . $out; continue; }
        if ($cls === 2 && $o === 90) { $out = 'A' . $out; continue; }
        if ($cls === 3 && $o === 57) { $out = '0' . $out; continue; }
        return substr($s, 0, $i) . chr($o + 1) . $out;
    }
    return ($lastCls === 2 ? 'A' : 'a') . $out;
}
function _aot_str_dec($s) {
    if ($s === '') return -1;
    if (is_numeric($s)) {
        if (strpos($s, '.') !== false || stripos($s, 'e') !== false) return floatval($s) - 1;
        return intval($s) - 1;
    }
    return $s;
}
function _aot_num_incdec($v, $isInc) {
    if (is_bool($v)) return $v;      // PHP leaves booleans unchanged on ++/--.
    if (is_string($v)) return $isInc ? _aot_str_inc($v) : _aot_str_dec($v);
    return $isInc ? ($v + 1) : ($v - 1);
}
function _aot_post_incdec($old, $new, $isInc) {
    if (is_bool($old) || is_string($old)) return $old;
    return $isInc ? ($new - 1) : ($new + 1);
}
function _aot_bitwise_str_op($left, $right, $op) {
    $n = strlen($left);
    $m = strlen($right);
    if ($m < $n) $n = $m;
    $out = '';
    for ($i = 0; $i < $n; $i++) {
        $a = ord($left[$i]);
        $b = ord($right[$i]);
        if ($op === 0) $c = $a & $b;
        elseif ($op === 1) $c = $a | $b;
        else $c = $a ^ $b;
        $out .= chr($c);
    }
    return $out;
}
function _aot_bitwise_not_str($s) {
    $n = strlen($s);
    $out = '';
    for ($i = 0; $i < $n; $i++) {
        $out .= chr((~ord($s[$i])) & 0xFF);
    }
    return $out;
}
function intdiv($a, $b) {
    if (!is_int($a)) $a = intval($a);
    if (!is_int($b)) $b = intval($b);
    if ($b === 0) return 0;
    $q = intval($a / $b);
    return $q;
}
function pow($base, $exp) {
    if (is_int($exp) || (is_float($exp) && $exp == floor($exp) && $exp >= -1000000000.0 && $exp <= 1000000000.0)) {
        $ei = intval($exp);
        $intMode = is_int($base) && is_int($exp);
        $b = _aot_float_num($base);
        if ($ei === 0) {
            if ($intMode) return 1;
            return 1.0;
        }
        if ($ei < 0) {
            if ($b == 0.0) return INF;
            $b = 1.0 / $b;
            $ei = -$ei;
            $intMode = false;
        }
        if ($intMode) {
            $ri = 1;
            $bi = intval($base);
            while ($ei > 0) {
                if (($ei % 2) === 1) $ri = $ri * $bi;
                $bi = $bi * $bi;
                $ei = intdiv($ei, 2);
            }
            return $ri;
        }
        $r = 1.0;
        while ($ei > 0) {
            if (($ei % 2) === 1) $r = $r * $b;
            $b = $b * $b;
            $ei = intdiv($ei, 2);
        }
        return $r;
    }
    return $base ** $exp;
}
function _aot_float_num($v) {
    if (is_float($v)) return $v;
    if (is_int($v)) return (float)$v;
    if (is_bool($v)) { if ($v) return 1.0; return 0.0; }
    if (is_string($v) && is_numeric($v)) return (float)$v;
    return 0.0;
}
function floor($x) {
    if (is_int($x)) return (float)$x;
    if (!is_float($x)) $x = _aot_float_num($x);
    if ($x != $x) return $x;
    if ($x * 0.0 != $x * 0.0) return $x;
    if ($x >= 4503599627370496.0 || $x <= -4503599627370496.0) return $x;
    $t = (int)$x;
    if ($x < 0.0 && (float)$t != $x) $t = $t - 1;
    return (float)$t;
}
function ceil($x) {
    if (is_int($x)) return (float)$x;
    if (!is_float($x)) $x = _aot_float_num($x);
    if ($x != $x) return $x;
    if ($x * 0.0 != $x * 0.0) return $x;
    if ($x >= 4503599627370496.0 || $x <= -4503599627370496.0) return $x;
    $t = (int)$x;
    if ($x > 0.0 && (float)$t != $x) $t = $t + 1;
    return (float)$t;
}
function round($num, $precision = 0, $mode = 1) {
    if (!is_float($num)) $num = _aot_float_num($num);
    $p = (int)$precision;
    $m = (int)$mode;
    if ($num != $num) return $num;
    if ($num * 0.0 != $num * 0.0) return $num;
    if ($p > 15) $p = 15;
    if ($p < -15) $p = -15;
    if ($m < 1 || $m > 4) $m = 1;
    if ($p === 0) return _aot_round_scaled($num, $m);
    $scale = 1.0;
    $k = 0;
    if ($p > 0) {
        while ($k < $p) { $scale = $scale * 10.0; $k = $k + 1; }
        $scaled = $num * $scale;
        if (abs($scaled) >= 4503599627370496.0) return $num;
        return _aot_round_scaled($scaled, $m) / $scale;
    }
    while ($k < -$p) { $scale = $scale * 10.0; $k = $k + 1; }
    $scaled = $num / $scale;
    return _aot_round_scaled($scaled, $m) * $scale;
}
function _aot_round_scaled($x, $mode) {
    if ($x != $x) return $x;
    if ($x * 0.0 != $x * 0.0) return $x;
    if ($x === 0.0) return $x;
    $neg = $x < 0.0;
    $a = $neg ? -$x : $x;
    if ($a >= 4503599627370496.0) return $x;
    $fl = floor($a);
    $diff = $a - $fl;
    $eps = $a * 1.0e-14;
    $d = $diff - 0.5;
    if ($d < -$eps) {
        // Truncate toward zero; -0.4 -> -0.0 keeps the negative zero.
        $r = $fl;
        return $neg ? -$r : $r;
    }
    if ($d > $eps) {
        $r = $fl + 1.0;
        return $neg ? -$r : $r;
    }
    // Exact / near half: pick the direction from the rounding mode.
    $up = false;
    if ($mode === 2) {
        $up = false;                                  // PHP_ROUND_HALF_DOWN
    } elseif ($mode === 3) {
        $up = (((int)$fl) % 2) !== 0;                 // PHP_ROUND_HALF_EVEN
    } elseif ($mode === 4) {
        $up = (((int)$fl) % 2) === 0;                 // PHP_ROUND_HALF_ODD
    } else {
        $up = true;                                   // PHP_ROUND_HALF_UP (default)
    }
    if ($up) {
        $r = $fl + 1.0;
        return $neg ? -$r : $r;
    }
    // Rounding a tie down to zero yields positive zero in PHP.
    if ($fl === 0.0) return 0.0;
    return $neg ? -$fl : $fl;
}
function sqrt($num) {
    return __aot_sqrt($num);
}
function fmod($x, $y) {
    if (!is_float($x)) $x = _aot_float_num($x);
    if (!is_float($y)) $y = _aot_float_num($y);
    if ($y == 0.0) return sqrt(-1.0);
    if ($x != $x || $y != $y) return sqrt(-1.0);
    if ($x * 0.0 != $x * 0.0 || $y * 0.0 != $y * 0.0) return sqrt(-1.0);
    $q = $x / $y;
    if ($q < 0.0) $t = ceil($q);
    elseif ($q > 0.0) $t = floor($q);
    else return $x;
    $r = $x - $t * $y;
    if ($r == 0.0 && $x < 0.0) return -0.0;
    return $r;
}
function pi() { return 3.141592653589793; }
function deg2rad($num) { return _aot_float_num($num) * 0.017453292519943295; }
function rad2deg($num) { return _aot_float_num($num) * 57.29577951308232; }
function _aot_ldexp($x, $k) {
    if ($x == 0.0) return $x;
    if ($k >= 0) {
        for ($i = 0; $i < $k; $i++) $x = $x * 2.0;
    } else {
        $n = -$k;
        for ($i = 0; $i < $n; $i++) $x = $x * 0.5;
    }
    return $x;
}
function exp($num) {
    $x = _aot_float_num($num);
    if ($x != $x) return $x;
    if ($x > 709.782712893384) return 1.0 / 0.0;
    if ($x < -745.1332191019411) return 0.0;
    $k = (int)floor($x / 0.6931471805599453 + ($x >= 0.0 ? 0.5 : -0.5));
    $r = ($x - $k * 0.6931471803691238) - $k * 1.9082149292705877e-10;
    $sum = 1.0;
    $term = 1.0;
    for ($i = 1; $i <= 30; $i++) {
        $term = $term * $r / $i;
        $sum = $sum + $term;
        if (abs($term) < 1.0e-18) break;
    }
    return _aot_ldexp($sum, $k);
}
function expm1($num) {
    $x = _aot_float_num($num);
    if ($x != $x) return $x;
    return exp($x) - 1.0;
}
function _aot_log($x) {
    if ($x != $x) return $x;
    if ($x < 0.0) return sqrt(-1.0);
    if ($x == 0.0) return -1.0 / 0.0;
    if ($x * 0.0 != $x * 0.0) return $x;
    if ($x == INF) return INF;
    $k = 0;
    $m = $x;
    if ($x < 0.7071067811865476) {
        while ($m < 0.7071067811865476) { $m = $m * 2.0; $k = $k - 1; }
    } elseif ($x > 1.4142135623730951) {
        while ($m > 1.4142135623730951) { $m = $m * 0.5; $k = $k + 1; }
    }
    $t = ($m - 1.0) / ($m + 1.0);
    $t2 = $t * $t;
    $term = $t;
    $sum = 0.0;
    for ($i = 1; $i <= 99; $i = $i + 2) {
        $p = $term / $i;
        $sum = $sum + $p;
        if (abs($p) < 1.0e-18) break;
        $term = $term * $t2;
    }
    return 2.0 * $sum + $k * 0.6931471805599453094;
}
function log($num, $base = null) {
    $x = _aot_float_num($num);
    $r = _aot_log($x);
    if ($base === null) return $r;

    $b = _aot_float_num($base);
    return $r / _aot_log($b);
}
function log10($num) {
    return _aot_log(_aot_float_num($num)) / 2.302585092994046;
}
function log2($num) {
    return _aot_log(_aot_float_num($num)) / 0.6931471805599453;
}
function log1p($num) {
    $x = _aot_float_num($num);
    if ($x != $x) return $x;

    if ($x == -1.0) return -INF;
    if ($x < -1.0) return NAN;
    if (abs($x) < 0.25) {
        $sum = 0.0;
        $term = $x;
        $k = 1;
        while ($k < 80) {
            $p = $term / $k;
            if (($k % 2) === 1) $sum = $sum + $p;
            else $sum = $sum - $p;
            if (abs($p) < 1.0e-18) break;
            $term = $term * $x;
            $k = $k + 1;
        }
        return $sum;
    }
    return _aot_log(1.0 + $x);
}
function _aot_sin_cos($x, $wantCos) {
    $x = _aot_float_num($x);
    if ($x != $x) return $x;
    if ($x * 0.0 != $x * 0.0) return sqrt(-1.0);
    $k = (int)floor($x / 1.5707963267948966 + ($x >= 0.0 ? 0.5 : -0.5));
    $r = ($x - $k * 1.5707963267948966) - $k * 6.123233995736766e-17;
    $r2 = $r * $r;
    $sinr = $r;
    $term = $r;
    for ($n = 1; $n <= 14; $n++) {
        $term = -$term * $r2 / ((2 * $n) * (2 * $n + 1));
        $sinr = $sinr + $term;
        if (abs($term) < 1.0e-18) break;
    }
    $cosr = 1.0;
    $term = 1.0;
    for ($n = 1; $n <= 14; $n++) {
        $term = -$term * $r2 / ((2 * $n - 1) * (2 * $n));
        $cosr = $cosr + $term;
        if (abs($term) < 1.0e-18) break;
    }
    $q = $k % 4;
    if ($q < 0) $q = $q + 4;
    if (!$wantCos) {
        if ($q === 0) return $sinr;
        if ($q === 1) return $cosr;
        if ($q === 2) return -$sinr;
        return -$cosr;
    }
    if ($q === 0) return $cosr;
    if ($q === 1) return -$sinr;
    if ($q === 2) return -$cosr;
    return $sinr;
}
function sin($num) { return _aot_sin_cos($num, false); }
function cos($num) { return _aot_sin_cos($num, true); }
function tan($num) {
    $x = _aot_float_num($num);
    return _aot_sin_cos($x, false) / _aot_sin_cos($x, true);
}
function atan($num) {
    $x = _aot_float_num($num);
    if ($x != $x) return $x;
    if ($x * 0.0 != $x * 0.0) {
        if ($x > 0.0) return 1.5707963267948966;
        return -1.5707963267948966;
    }
    $sign = 1.0;
    if ($x < 0.0) { $sign = -1.0; $x = -$x; }
    $inv = false;
    if ($x > 1.0) { $x = 1.0 / $x; $inv = true; }
    $adj = 0.0;
    if ($x > 0.41421356237309503) {
        $adj = 0.7853981633974483;
        $x = ($x - 1.0) / ($x + 1.0);
    }
    $x2 = $x * $x;
    $power = $x;
    $sum = $x;
    $k = 3;
    $neg = true;
    for ($i = 0; $i < 80; $i++) {
        $power = $power * $x2;
        $p = $power / $k;
        if ($neg) $sum = $sum - $p;
        else $sum = $sum + $p;
        if (abs($p) < 1.0e-18) break;
        $neg = !$neg;
        $k = $k + 2;
    }
    $res = $adj + $sum;
    if ($inv) $res = 1.5707963267948966 - $res;
    return $sign * $res;
}
function atan2($y, $x) {
    $y = _aot_float_num($y);
    $x = _aot_float_num($x);
    if ($y != $y || $x != $x) return sqrt(-1.0);
    if ($y == 0.0) {
        if ($x > 0.0 || ($x == 0.0 && 1.0 / $y > 0.0)) return $y;
        if ($x < 0.0 || ($x == 0.0 && 1.0 / $y < 0.0)) {
            if ($y < 0.0 || ($y == 0.0 && 1.0 / $y < 0.0)) return -3.141592653589793;
            return 3.141592653589793;
        }
        return $y;
    }
    if ($x > 0.0) return atan($y / $x);
    if ($x < 0.0) {
        if ($y >= 0.0) return atan($y / $x) + 3.141592653589793;
        return atan($y / $x) - 3.141592653589793;
    }
    if ($y > 0.0) return 1.5707963267948966;
    return -1.5707963267948966;
}
function asin($num) {
    $x = _aot_float_num($num);
    if ($x != $x) return $x;
    if ($x > 1.0 || $x < -1.0) return sqrt(-1.0);
    if ($x == 1.0) return 1.5707963267948966;
    if ($x == -1.0) return -1.5707963267948966;
    return atan($x / sqrt(1.0 - $x * $x));
}
function acos($num) {
    $x = _aot_float_num($num);
    if ($x != $x) return $x;
    if ($x > 1.0 || $x < -1.0) return sqrt(-1.0);
    if ($x == -1.0) return 3.141592653589793;
    if ($x == 1.0) return 0.0;
    return 1.5707963267948966 - asin($x);
}
function sinh($num) {
    $x = _aot_float_num($num);
    if ($x != $x) return $x;
    if ($x > 710.0) return 1.0 / 0.0;
    if ($x < -710.0) return -1.0 / 0.0;
    $e = exp($x);
    return ($e - 1.0 / $e) * 0.5;
}
function cosh($num) {
    $x = _aot_float_num($num);
    if ($x != $x) return $x;
    if (abs($x) > 710.0) return 1.0 / 0.0;
    $e = exp($x);
    return ($e + 1.0 / $e) * 0.5;
}
function tanh($num) {
    $x = _aot_float_num($num);
    if ($x != $x) return $x;
    if ($x > 20.0) return 1.0;
    if ($x < -20.0) return -1.0;
    $e = exp($x);
    $ei = 1.0 / $e;
    return ($e - $ei) / ($e + $ei);
}
function hypot($x, $y) {
    $a = abs(_aot_float_num($x));
    $b = abs(_aot_float_num($y));
    if ($a != $a || $b != $b) return sqrt(-1.0);
    if ($a < $b) { $t = $a; $a = $b; $b = $t; }
    if ($a == 0.0) return 0.0;
    if ($a * 0.0 != $a * 0.0) return 1.0 / 0.0;
    $r = $b / $a;
    return $a * sqrt(1.0 + $r * $r);
}
function fdiv($num1, $num2) {
    $a = _aot_float_num($num1);
    $b = _aot_float_num($num2);
    return $a / $b;
}
function lcg_value() {
    return (mt_rand(0, 2147483646) + 0.5) / 2147483648.0;
}

function _aot_int_bits($n) {
    $bits = '';
    for ($i = 0; $i < 64; $i = $i + 1) {
        if ($n & 1) $bits = '1' . $bits;
        else $bits = '0' . $bits;
        $n = $n >> 1;
    }
    return $bits;
}
function _aot_bits_to_base($bits, $group, $digits) {
    $n = strlen($bits);
    $rem = $n % $group;
    $out = '';
    $i = 0;
    if ($rem > 0) {
        $v = 0;
        while ($i < $rem) {
            $v = $v * 2 + ($bits[$i] === '1' ? 1 : 0);
            $i = $i + 1;
        }
        $out = $out . $digits[$v];
    }
    while ($i < $n) {
        $v = 0;
        for ($j = 0; $j < $group; $j = $j + 1) {
            $v = $v * 2 + ($bits[$i] === '1' ? 1 : 0);
            $i = $i + 1;
        }
        $out = $out . $digits[$v];
    }
    $len = strlen($out);
    $k = 0;
    while ($k + 1 < $len && $out[$k] === '0') $k = $k + 1;
    if ($k > 0) return substr($out, $k);
    return $out;
}
function decbin($n) {
    if (!is_int($n)) $n = intval($n);
    return _aot_bits_to_base(_aot_int_bits($n), 1, '01');
}
function decoct($n) {
    if (!is_int($n)) $n = intval($n);
    return _aot_bits_to_base(_aot_int_bits($n), 3, '01234567');
}
function dechex($n) {
    if (!is_int($n)) $n = intval($n);
    return _aot_bits_to_base(_aot_int_bits($n), 4, '0123456789abcdef');
}
function _aot_digit_val($ch) {
    $o = ord($ch);
    if ($o >= 48 && $o <= 57) return $o - 48;
    if ($o >= 97 && $o <= 122) return $o - 87;
    if ($o >= 65 && $o <= 90) return $o - 55;
    return -1;
}
function _aot_base_parse($s, $base) {
    if (!is_string($s)) $s = '' . $s;
    $val = 0;
    $n = strlen($s);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $d = _aot_digit_val($s[$i]);
        if ($d < 0 || $d >= $base) continue;
        $val = $val * $base + $d;
    }
    return $val;
}
function bindec($s) { return _aot_base_parse($s, 2); }
function octdec($s) { return _aot_base_parse($s, 8); }
function hexdec($s) { return _aot_base_parse($s, 16); }
function _aot_int_to_base($n, $base) {
    if ($n === 0) return '0';
    $neg = false;
    if ($n < 0) { $neg = true; $n = -$n; }
    $digits = '0123456789abcdefghijklmnopqrstuvwxyz';
    $out = '';
    while ($n > 0) {
        $r = $n % $base;
        $out = $digits[$r] . $out;
        $n = intdiv($n, $base);
    }
    if ($neg) $out = '-' . $out;
    return $out;
}
function base_convert($number, $from_base, $to_base) {
    if ($from_base < 2 || $from_base > 36 || $to_base < 2 || $to_base > 36) return false;
    if (!is_string($number)) $number = '' . $number;
    $val = _aot_base_parse($number, $from_base);
    return _aot_int_to_base($val, $to_base);
}
function boolval($v) {
    if ($v) return true;
    return false;
}
function strval($v) { return '' . $v; }
function floatval($v) {
    if (is_float($v)) return $v;
    if (is_int($v)) return (float)$v;
    if (is_bool($v)) { if ($v) return 1.0; return 0.0; }
    if (is_string($v)) return (float)$v;
    if (is_array($v)) { if (count($v) > 0) return 1.0; return 0.0; }
    if (is_object($v)) return 1.0;
    return 0.0;
}
function doubleval($v) { return floatval($v); }

function is_numeric($v) {
    if (is_int($v)) return true;
    if (is_float($v)) return true;
    if (!is_string($v)) return false;
    $s = trim($v);
    $n = strlen($s);
    if ($n === 0) return false;
    $i = 0;
    if ($s[$i] === '-' || $s[$i] === '+') $i = $i + 1;
    $digits = 0;
    while ($i < $n) {
        $o = ord($s[$i]);
        if ($o < 48 || $o > 57) break;
        $digits = $digits + 1;
        $i = $i + 1;
    }
    if ($i < $n && $s[$i] === '.') {
        $i = $i + 1;
        while ($i < $n) {
            $o = ord($s[$i]);
            if ($o < 48 || $o > 57) break;
            $digits = $digits + 1;
            $i = $i + 1;
        }
    }
    if ($digits === 0) return false;
    if ($i < $n && ($s[$i] === 'e' || $s[$i] === 'E')) {
        $i = $i + 1;
        if ($i < $n && ($s[$i] === '-' || $s[$i] === '+')) $i = $i + 1;
        $expDigits = 0;
        while ($i < $n) {
            $o = ord($s[$i]);
            if ($o < 48 || $o > 57) break;
            $expDigits = $expDigits + 1;
            $i = $i + 1;
        }
        if ($expDigits === 0) return false;
    }
    return $i === $n;
}

function intval($v, $base = 10) {
    if ($base !== 0 && ($base < 2 || $base > 36)) {
        throw new ValueError('intval(): Argument #2 ($base) must be between 2 and 36, or 0');
    }
    if (is_int($v)) return $v;
    if (is_float($v)) return (int)$v;
    if (is_bool($v)) { if ($v) return 1; return 0; }
    if (is_array($v)) { if (count($v) > 0) return 1; return 0; }
    if (is_object($v)) return 1;
    if (!is_string($v)) return 0;
    if ($base === 10) {
        $t = trim($v);
        $hasDot = strpos($t, '.') !== false;
        $hasE = strpos($t, 'e') !== false || strpos($t, 'E') !== false;
        if ($hasDot || $hasE) {
            $okStart = false;
            if (strlen($t) > 0) {
                $c0 = $t[0];
                if (($c0 >= '0' && $c0 <= '9') || $c0 === '.' || $c0 === '-' || $c0 === '+') $okStart = true;
                if (($c0 === '-' || $c0 === '+') && strlen($t) > 1) {
                    $c1 = $t[1];
                    if (!(($c1 >= '0' && $c1 <= '9') || $c1 === '.')) $okStart = false;
                }
            }
            if ($okStart) return (int)(float)$t;
        }
    }
    $s = trim($v);
    $n = strlen($s);
    $i = 0;
    $neg = false;
    if ($i < $n && ($s[$i] === '-' || $s[$i] === '+')) {
        if ($s[$i] === '-') $neg = true;
        $i = $i + 1;
    }
    if ($base === 0) {
        $base = 10;
        if ($i + 1 < $n && $s[$i] === '0') {
            $prefix = $s[$i + 1];
            if ($prefix === 'x' || $prefix === 'X') { $base = 16; $i = $i + 2; }
            elseif ($prefix === 'b' || $prefix === 'B') { $base = 2; $i = $i + 2; }
            elseif ($prefix === 'o' || $prefix === 'O') { $base = 8; $i = $i + 2; }
            else $base = 8;
        }
    } elseif ($base === 16 && $i + 1 < $n && $s[$i] === '0' && ($s[$i + 1] === 'x' || $s[$i + 1] === 'X')) {
        $i = $i + 2;
    } elseif ($base === 2 && $i + 1 < $n && $s[$i] === '0' && ($s[$i + 1] === 'b' || $s[$i + 1] === 'B')) {
        $i = $i + 2;
    }
    $digits = '0123456789abcdefghijklmnopqrstuvwxyz';
    $val = 0;
    $any = false;
    while ($i < $n) {
        $ch = strtolower($s[$i]);
        $digit = strpos($digits, $ch);
        if ($digit === false || $digit >= $base) break;
        $val = $val * $base + $digit;
        $any = true;
        $i = $i + 1;
    }
    if (!$any) return 0;
    if ($neg) return -$val;
    return $val;
}

function abs($n) {
    if ($n < 0) return -$n;
    return $n;
}

function min(...$values) {
    if (count($values) === 0) {
        throw new ValueError('min(): Argument #1 ($value) must contain at least one element');
    }
    if (count($values) === 1) {
        if (!is_array($values[0])) {
            throw new TypeError('min(): Argument #1 ($value) must be of type array, scalar given');
        }
        $values = $values[0];
    }
    $found = false;
    $m = null;
    foreach ($values as $v) {
        if (!$found) { $m = $v; $found = true; }
        elseif ($v < $m) $m = $v;
    }
    if (!$found) throw new ValueError('min(): Argument #1 ($value) must contain at least one element');
    return $m;
}

function max(...$values) {
    if (count($values) === 0) {
        throw new ValueError('max(): Argument #1 ($value) must contain at least one element');
    }
    if (count($values) === 1) {
        if (!is_array($values[0])) {
            throw new TypeError('max(): Argument #1 ($value) must be of type array, scalar given');
        }
        $values = $values[0];
    }
    $found = false;
    $m = null;
    foreach ($values as $v) {
        if (!$found) { $m = $v; $found = true; }
        elseif ($v > $m) $m = $v;
    }
    if (!$found) throw new ValueError('max(): Argument #1 ($value) must contain at least one element');
    return $m;
}

// ---------------------------------------------------------------------------
// Bytes and strings
// ---------------------------------------------------------------------------
function ord($s) {
    if (!is_string($s)) $s = '' . $s;
    return __aot_ord($s);
}

function chr($n) {
    return __aot_chr($n);
}

function substr($s, $start, $len = null) {
    if (!is_string($s)) $s = '' . $s;
    $n = strlen($s);
    if ($start < 0) $start = $n + $start;
    if ($start < 0) $start = 0;
    if ($start > $n) $start = $n;
    $avail = $n - $start;
    if ($len === null) {
        $len = $avail;
    } else {
        if ($len < 0) $len = $avail + $len;
        if ($len < 0) $len = 0;
        if ($len > $avail) $len = $avail;
    }
    return __aot_str_slice($s, $start, $len);
}

function strpos($haystack, $needle, $offset = 0) {
    if (!is_string($haystack)) $haystack = '' . $haystack;
    if (!is_string($needle)) $needle = '' . $needle;
    $n = strlen($haystack);
    if ($offset < 0) {
        $offset = $n + $offset;
        if ($offset < 0) $offset = 0;
    }
    if ($offset > $n) return false;
    // PHP 8+: an empty needle matches at $offset.
    if ($needle === '') return $offset;
    // Search from $offset in place (no substr copy): strrpos/substr_count
    // loops over a long string with growing offsets were O(n^2) otherwise.
    return __aot_str_pos_off($haystack, $needle, $offset);
}

function strrpos($haystack, $needle, $offset = 0) {
    if (!is_string($haystack)) $haystack = '' . $haystack;
    if (!is_string($needle)) $needle = '' . $needle;
    $n = strlen($haystack);
    $end = $n;
    $start = 0;
    if ($offset < 0) {
        $end = $n + $offset;
        if ($end < 0) return false;
    } else {
        $start = $offset;
        if ($start > $n) return false;
    }
    // PHP 8+: an empty needle matches at $end.
    if ($needle === '') return $end;
    $last = false;
    $pos = $start;
    while (true) {
        $p = strpos($haystack, $needle, $pos);
        if ($p === false || $p > $end) break;
        $last = $p;
        $pos = $p + 1;
    }
    return $last;
}

function str_contains($haystack, $needle) {
    if (!is_string($haystack)) $haystack = '' . $haystack;
    if (!is_string($needle)) $needle = '' . $needle;
    // Unlike strpos(), str_contains() treats an empty needle as a match.
    if (strlen($needle) === 0) return true;
    return strpos($haystack, $needle) !== false;
}

function str_starts_with($haystack, $needle) {
    if (!is_string($haystack)) $haystack = '' . $haystack;
    if (!is_string($needle)) $needle = '' . $needle;
    $nl = strlen($needle);
    if ($nl > strlen($haystack)) return false;
    if ($nl === 0) return true;
    return substr($haystack, 0, $nl) === $needle;
}

function str_ends_with($haystack, $needle) {
    if (!is_string($haystack)) $haystack = '' . $haystack;
    if (!is_string($needle)) $needle = '' . $needle;
    $nl = strlen($needle);
    $hl = strlen($haystack);
    if ($nl > $hl) return false;
    if ($nl === 0) return true;
    return substr($haystack, $hl - $nl, $nl) === $needle;
}

function strtolower($s) {
    if (!is_string($s)) $s = '' . $s;
    $out = '';
    $n = strlen($s);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = ord($s[$i]);
        if ($c >= 65 && $c <= 90) $out = $out . chr($c + 32);
        else $out = $out . $s[$i];
    }
    return $out;
}

function strtoupper($s) {
    if (!is_string($s)) $s = '' . $s;
    $out = '';
    $n = strlen($s);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = ord($s[$i]);
        if ($c >= 97 && $c <= 122) $out = $out . chr($c - 32);
        else $out = $out . $s[$i];
    }
    return $out;
}

function _aot_trim_charlist_contains($chars, $char) {
    if (!is_string($chars)) $chars = '' . $chars;
    $needle = ord($char);
    $n = strlen($chars);
    $i = 0;
    while ($i < $n) {
        if ($i + 3 < $n && $chars[$i + 1] === '.' && $chars[$i + 2] === '.') {
            $start = ord($chars[$i]);
            $end = ord($chars[$i + 3]);
            if ($start <= $end && $needle >= $start && $needle <= $end) return true;
            $i = $i + 4;
        } else {
            if ($chars[$i] === $char) return true;
            $i = $i + 1;
        }
    }
    return false;
}

function trim($s, $chars = null) {
    if (!is_string($s)) $s = '' . $s;
    $n = strlen($s);
    if ($n === 0) return '';
    $l = 0;
    while ($l < $n) {
        $o = ord($s[$l]);
        if ($chars === null) {
            if ($o === 32 || $o === 9 || $o === 10 || $o === 13 || $o === 0 || $o === 11) $l = $l + 1;
            else break;
        } else {
            if (_aot_trim_charlist_contains($chars, $s[$l])) $l = $l + 1;
            else break;
        }
    }
    $r = $n;
    while ($r > $l) {
        $o = ord($s[$r - 1]);
        if ($chars === null) {
            if ($o === 32 || $o === 9 || $o === 10 || $o === 13 || $o === 0 || $o === 11) $r = $r - 1;
            else break;
        } else {
            if (_aot_trim_charlist_contains($chars, $s[$r - 1])) $r = $r - 1;
            else break;
        }
    }
    if ($r <= $l) return '';
    return substr($s, $l, $r - $l);
}

function ltrim($s, $chars = null) {
    if (!is_string($s)) $s = '' . $s;
    $n = strlen($s);
    $l = 0;
    while ($l < $n) {
        $ch = $s[$l];
        $o = ord($ch);
        if ($chars === null) {
            if ($o === 32 || $o === 9 || $o === 10 || $o === 13 || $o === 0 || $o === 11) $l = $l + 1;
            else break;
        } else {
            if (_aot_trim_charlist_contains($chars, $ch)) $l = $l + 1;
            else break;
        }
    }
    if ($l === 0) return $s;
    if ($l >= $n) return '';
    return substr($s, $l);
}

function rtrim($s, $chars = null) {
    if (!is_string($s)) $s = '' . $s;
    $n = strlen($s);
    $r = $n;
    while ($r > 0) {
        $ch = $s[$r - 1];
        $o = ord($ch);
        if ($chars === null) {
            if ($o === 32 || $o === 9 || $o === 10 || $o === 13 || $o === 0 || $o === 11) $r = $r - 1;
            else break;
        } else {
            if (_aot_trim_charlist_contains($chars, $ch)) $r = $r - 1;
            else break;
        }
    }
    if ($r === $n) return $s;
    if ($r <= 0) return '';
    return substr($s, 0, $r);
}

function _aot_validate_alphanumeric_ascii($s, $function) {
    $n = strlen($s);
    if ($n === 0) {
        throw new ValueError($function . '(): Argument #1 ($string) must not be empty');
    }
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = ord($s[$i]);
        if (!(($c >= 48 && $c <= 57) || ($c >= 65 && $c <= 90) || ($c >= 97 && $c <= 122))) {
            throw new ValueError($function . '(): Argument #1 ($string) must be alphanumeric ASCII');
        }
    }
}

function str_increment($string) {
    if (!is_string($string)) $string = '' . $string;
    _aot_validate_alphanumeric_ascii($string, 'str_increment');
    $out = $string;
    $i = strlen($out) - 1;
    $carry = true;
    while ($i >= 0) {
        $c = ord($out[$i]);
        if ($c >= 48 && $c <= 57) {
            if ($c < 57) {
                $out = substr($out, 0, $i) . chr($c + 1) . substr($out, $i + 1);
                $carry = false;
                break;
            }
            $out = substr($out, 0, $i) . '0' . substr($out, $i + 1);
        } elseif ($c >= 65 && $c <= 90) {
            if ($c < 90) {
                $out = substr($out, 0, $i) . chr($c + 1) . substr($out, $i + 1);
                $carry = false;
                break;
            }
            $out = substr($out, 0, $i) . 'A' . substr($out, $i + 1);
        } else {
            if ($c < 122) {
                $out = substr($out, 0, $i) . chr($c + 1) . substr($out, $i + 1);
                $carry = false;
                break;
            }
            $out = substr($out, 0, $i) . 'a' . substr($out, $i + 1);
        }
        $i = $i - 1;
    }
    if ($carry) {
        $first = ord($string[0]);
        if ($first >= 48 && $first <= 57) return '1' . $out;
        if ($first >= 65 && $first <= 90) return 'A' . $out;
        return 'a' . $out;
    }
    return $out;
}

function str_decrement($string) {
    if (!is_string($string)) $string = '' . $string;
    _aot_validate_alphanumeric_ascii($string, 'str_decrement');
    $out = $string;
    $i = strlen($out) - 1;
    $carry = true;
    while ($i >= 0) {
        $c = ord($out[$i]);
        if ($c >= 48 && $c <= 57) {
            if ($c > 48) {
                $out = substr($out, 0, $i) . chr($c - 1) . substr($out, $i + 1);
                $carry = false;
                break;
            }
            $out = substr($out, 0, $i) . '9' . substr($out, $i + 1);
        } elseif ($c >= 65 && $c <= 90) {
            if ($c > 65) {
                $out = substr($out, 0, $i) . chr($c - 1) . substr($out, $i + 1);
                $carry = false;
                break;
            }
            $out = substr($out, 0, $i) . 'Z' . substr($out, $i + 1);
        } else {
            if ($c > 97) {
                $out = substr($out, 0, $i) . chr($c - 1) . substr($out, $i + 1);
                $carry = false;
                break;
            }
            $out = substr($out, 0, $i) . 'z' . substr($out, $i + 1);
        }
        $i = $i - 1;
    }
    if ($carry) {
        $first = ord($string[0]);
        if (strlen($string) > 1 && ($first === 65 || $first === 97)) {
            return substr($out, 1);
        }
        throw new ValueError('str_decrement(): Argument #1 ($string) cannot be decremented');
    }
    return $out;
}

function str_repeat($s, $times) {
    if (!is_string($s)) $s = '' . $s;
    if ($times < 0) {
        throw new ValueError('str_repeat(): Argument #2 ($times) must be greater than or equal to 0');
    }
    $out = '';
    for ($i = 0; $i < $times; $i = $i + 1) $out = $out . $s;
    return $out;
}

function _aot_str_replace_one($search, $replace, $subject, &$count = null) {
    if ($search === '') return $subject;
    $out = '';
    $pos = 0;
    $n = strlen($subject);
    $sl = strlen($search);
    while ($pos < $n) {
        $p = strpos($subject, $search, $pos);
        if ($p === false) {
            $out = $out . substr($subject, $pos);
            $pos = $n;
        } else {
            $out = $out . substr($subject, $pos, $p - $pos) . $replace;
            $pos = $p + $sl;
            $count = $count + 1;
        }
    }
    return $out;
}

function _aot_str_replace_counted($search, $replace, $subject, $count) {
    if (is_array($subject)) {
        // PHP's str_replace is not recursive: array elements are stringified
        // ("Array" for nested arrays) before replacement.
        $out = [];
        foreach ($subject as $k => $v) {
            if (is_array($v)) $v = 'Array';
            $r = _aot_str_replace_counted($search, $replace, $v, $count);
            $out[$k] = $r[0];
            $count = $r[1];
        }
        return [$out, $count];
    }
    if (!is_string($subject)) $subject = '' . $subject;
    if (is_array($search)) {
        $reps = is_array($replace) ? array_values($replace) : null;
        $i = 0;
        foreach ($search as $s) {
            if (!is_string($s)) $s = '' . $s;
            if ($reps !== null) {
                $r = '';
                if ($i < count($reps)) $r = $reps[$i];
            } else {
                $r = $replace;
            }
            if (!is_string($r)) $r = '' . $r;
            $subject = _aot_str_replace_one($s, $r, $subject, $count);
            $i = $i + 1;
        }
        return [$subject, $count];
    }
    if (!is_string($search)) $search = '' . $search;
    if (!is_string($replace)) $replace = '' . $replace;
    return [_aot_str_replace_one($search, $replace, $subject, $count), $count];
}

function str_replace($search, $replace, $subject, &$count = null) {
    $r = _aot_str_replace_counted($search, $replace, $subject, 0);
    $count = $r[1];
    return $r[0];
}

function explode($separator, $string, $limit = null) {
    if (!is_string($separator)) $separator = '' . $separator;
    if (!is_string($string)) $string = '' . $string;
    if ($separator === '') {
        throw new ValueError('explode(): Argument #1 ($separator) must not be empty');
    }
    if ($limit === 0) $limit = 1;
    $parts = [];
    $pos = 0;
    $n = strlen($string);
    $separatorLength = strlen($separator);
    while (true) {
        if ($limit !== null && $limit > 0 && count($parts) >= $limit - 1) {
            $parts[] = substr($string, $pos);
            break;
        }
        $p = strpos($string, $separator, $pos);
        if ($p === false) {
            $parts[] = substr($string, $pos);
            break;
        }
        $parts[] = substr($string, $pos, $p - $pos);
        $pos = $p + $separatorLength;
    }
    if ($limit !== null && $limit < 0) {
        $keep = count($parts) + $limit;
        if ($keep <= 0) return [];
        return array_slice($parts, 0, $keep);
    }
    return $parts;
}

function implode($glue = '', $pieces = null) {
    if (is_array($glue)) {
        $pieces = $glue;
        $glue = '';
    }
    if (!is_array($pieces)) return '';
    if (!is_string($glue)) $glue = '' . $glue;
    $out = '';
    $first = true;
    foreach ($pieces as $v) {
        if (!$first) $out = $out . $glue;
        $out = $out . $v;
        $first = false;
    }
    return $out;
}

function join($glue = '', $pieces = null) {
    return implode($glue, $pieces);
}

function str_split($s, $length = 1) {
    if (!is_string($s)) $s = '' . $s;
    if ($length < 1) {
        throw new ValueError('str_split(): Argument #2 ($length) must be greater than 0');
    }
    $out = [];
    $n = strlen($s);
    for ($i = 0; $i < $n; $i = $i + $length) {
        $out[] = substr($s, $i, $length);
    }
    return $out;
}

function dirname($path) {
    if (!is_string($path)) $path = '' . $path;
    $n = strlen($path);
    if ($n === 0) return '';
    $end = $n;
    while ($end > 1) {
        $c = $path[$end - 1];
        if ($c === '/' || $c === '\\') $end = $end - 1;
        else break;
    }
    $i = $end - 1;
    while ($i >= 0) {
        $c = $path[$i];
        if ($c === '/' || $c === '\\') break;
        $i = $i - 1;
    }
    if ($i < 0) return '.';
    if ($i === 0) return $path[0];
    return substr($path, 0, $i);
}

function basename($path, $suffix = '') {
    if (!is_string($path)) $path = '' . $path;
    if (!is_string($suffix)) $suffix = '' . $suffix;
    $n = strlen($path);
    if ($n === 0) return '';
    $end = $n;
    while ($end > 1) {
        $c = $path[$end - 1];
        if ($c === '/' || $c === '\\') $end = $end - 1;
        else break;
    }
    $i = $end - 1;
    while ($i >= 0) {
        $c = $path[$i];
        if ($c === '/' || $c === '\\') break;
        $i = $i - 1;
    }
    $base = $i < 0 ? substr($path, 0, $end) : substr($path, $i + 1, $end - $i - 1);
    $sl = strlen($suffix);
    if ($sl > 0 && strlen($base) > $sl && substr($base, strlen($base) - $sl) === $suffix) {
        $base = substr($base, 0, strlen($base) - $sl);
    }
    return $base;
}

function ucfirst($s) {
    if (!is_string($s)) $s = '' . $s;
    if (strlen($s) === 0) return $s;
    $c = ord($s[0]);
    if ($c >= 97 && $c <= 122) return chr($c - 32) . substr($s, 1);
    return $s;
}

function lcfirst($s) {
    if (!is_string($s)) $s = '' . $s;
    if (strlen($s) === 0) return $s;
    $c = ord($s[0]);
    if ($c >= 65 && $c <= 90) return chr($c + 32) . substr($s, 1);
    return $s;
}

function str_pad($string, $length, $pad_string = " ", $pad_type = 1) {
    if (!is_string($string)) $string = '' . $string;
    if (!is_string($pad_string)) $pad_string = '' . $pad_string;
    if ($pad_string === '') {
        throw new ValueError('str_pad(): Argument #3 ($pad_string) must not be empty');
    }
    if ($pad_type !== 0 && $pad_type !== 1 && $pad_type !== 2) {
        throw new ValueError('str_pad(): Argument #4 ($pad_type) must be STR_PAD_LEFT, STR_PAD_RIGHT, or STR_PAD_BOTH');
    }
    $len = strlen($string);
    if ($length <= $len) return $string;
    $total = $length - $len;
    $pl = strlen($pad_string);
    if ($pad_type === 0) {
        $pad = str_repeat($pad_string, intval($total / $pl) + 1);
        return substr($pad, 0, $total) . $string;
    }
    if ($pad_type === 2) {
        $left = intval($total / 2);
        $right = $total - $left;
        $lp = str_repeat($pad_string, intval($left / $pl) + 1);
        $rp = str_repeat($pad_string, intval($right / $pl) + 1);
        return substr($lp, 0, $left) . $string . substr($rp, 0, $right);
    }
    $pad = str_repeat($pad_string, intval($total / $pl) + 1);
    return $string . substr($pad, 0, $total);
}

function strrev($s) {
    if (!is_string($s)) $s = '' . $s;
    $out = '';
    for ($i = strlen($s) - 1; $i >= 0; $i = $i - 1) {
        $out = $out . $s[$i];
    }
    return $out;
}

function strstr($haystack, $needle, $before_needle = false) {
    if (!is_string($haystack)) $haystack = '' . $haystack;
    if (!is_string($needle)) $needle = '' . $needle;
    if ($needle === '') return $haystack;
    $p = strpos($haystack, $needle);
    if ($p === false) return false;
    if ($before_needle) return substr($haystack, 0, $p);
    return substr($haystack, $p);
}

function strcmp($a, $b) {
    if (!is_string($a)) $a = '' . $a;
    if (!is_string($b)) $b = '' . $b;
    $la = strlen($a);
    $lb = strlen($b);
    $n = $la;
    if ($lb < $n) $n = $lb;
    for ($i = 0; $i < $n; $i = $i + 1) {
        $ca = ord($a[$i]);
        $cb = ord($b[$i]);
        if ($ca < $cb) return -1;
        if ($ca > $cb) return 1;
    }
    if ($la < $lb) return -1;
    if ($la > $lb) return 1;
    return 0;
}

function strcasecmp($a, $b) {
    return strcmp(strtolower($a), strtolower($b));
}

function strncmp($a, $b, $n) {
    if (!is_string($a)) $a = '' . $a;
    if (!is_string($b)) $b = '' . $b;
    if ($n <= 0) return 0;
    $la = strlen($a);
    $lb = strlen($b);
    $m = $n;
    if ($la < $m) $m = $la;
    if ($lb < $m) $m = $lb;
    for ($i = 0; $i < $m; $i = $i + 1) {
        $ca = ord($a[$i]);
        $cb = ord($b[$i]);
        if ($ca < $cb) return -1;
        if ($ca > $cb) return 1;
    }
    if ($m >= $n) return 0;
    if ($la < $lb) return -1;
    if ($la > $lb) return 1;
    return 0;
}

function strncasecmp($a, $b, $n) {
    return strncmp(strtolower($a), strtolower($b), $n);
}

function stripos($haystack, $needle, $offset = 0) {
    if (!is_string($haystack)) $haystack = '' . $haystack;
    if (!is_string($needle)) $needle = '' . $needle;
    return strpos(strtolower($haystack), strtolower($needle), $offset);
}

function strripos($haystack, $needle, $offset = 0) {
    if (!is_string($haystack)) $haystack = '' . $haystack;
    if (!is_string($needle)) $needle = '' . $needle;
    return strrpos(strtolower($haystack), strtolower($needle), $offset);
}

function ucwords($s, $separators = " \t\r\n\f\v") {
    if (!is_string($s)) $s = '' . $s;
    if (!is_string($separators)) $separators = '' . $separators;
    $out = '';
    $upper = true;
    $n = strlen($s);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = $s[$i];
        if (strpos($separators, $c) !== false) {
            $out = $out . $c;
            $upper = true;
        } else {
            $code = ord($c);
            if ($upper && $code >= 97 && $code <= 122) $c = chr($code - 32);
            $out = $out . $c;
            $upper = false;
        }
    }
    return $out;
}

function substr_count($haystack, $needle, $offset = 0, $length = null) {
    if (!is_string($haystack)) $haystack = '' . $haystack;
    if (!is_string($needle)) $needle = '' . $needle;
    $nl = strlen($needle);
    if ($nl === 0) {
        throw new ValueError('substr_count(): Argument #2 ($needle) must not be empty');
    }
    $n = strlen($haystack);
    if ($offset < 0) $offset = $n + $offset;
    if ($offset < 0) $offset = 0;
    if ($length !== null) {
        if ($length < 0) $length = $n - $offset + $length;
        if ($length < 0) $length = 0;
        $haystack = substr($haystack, $offset, $length);
        $offset = 0;
    }
    $count = 0;
    $pos = $offset;
    while ($pos < strlen($haystack)) {
        $p = strpos($haystack, $needle, $pos);
        if ($p === false) break;
        $count = $count + 1;
        $pos = $p + $nl;
    }
    return $count;
}

function _aot_str_ireplace_one($search, $replace, $subject, &$count = null) {
    if ($search === '') return $subject;
    $low = strtolower($subject);
    $needle = strtolower($search);
    $sl = strlen($search);
    $out = '';
    $pos = 0;
    $n = strlen($subject);
    while ($pos <= $n) {
        $p = strpos($low, $needle, $pos);
        if ($p === false) {
            $out = $out . substr($subject, $pos);
            break;
        }
        $out = $out . substr($subject, $pos, $p - $pos) . $replace;
        $pos = $p + $sl;
        $count = $count + 1;
    }
    return $out;
}

function _aot_str_ireplace_counted($search, $replace, $subject, $count) {
    if (is_array($subject)) {
        // PHP's str_ireplace is not recursive: nested array elements become "Array".
        $out = [];
        foreach ($subject as $k => $v) {
            if (is_array($v)) $v = 'Array';
            $r = _aot_str_ireplace_counted($search, $replace, $v, $count);
            $out[$k] = $r[0];
            $count = $r[1];
        }
        return [$out, $count];
    }
    if (!is_string($subject)) $subject = '' . $subject;
    if (is_array($search)) {
        $i = 0;
        $reps = is_array($replace) ? array_values($replace) : null;
        foreach ($search as $s) {
            if (!is_string($s)) $s = '' . $s;
            if ($reps !== null) {
                $r = '';
                if ($i < count($reps)) $r = $reps[$i];
            } else {
                $r = $replace;
            }
            if (!is_string($r)) $r = '' . $r;
            $subject = _aot_str_ireplace_one($s, $r, $subject, $count);
            $i = $i + 1;
        }
        return [$subject, $count];
    }
    if (!is_string($search)) $search = '' . $search;
    if (!is_string($replace)) $replace = '' . $replace;
    return [_aot_str_ireplace_one($search, $replace, $subject, $count), $count];
}

function str_ireplace($search, $replace, $subject, &$count = null) {
    $r = _aot_str_ireplace_counted($search, $replace, $subject, 0);
    $count = $r[1];
    return $r[0];
}

function addslashes($s) {
    if (!is_string($s)) $s = '' . $s;
    $out = '';
    $n = strlen($s);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = $s[$i];
        if ($c === "'" || $c === '"' || $c === '\\') {
            $out = $out . '\\' . $c;
        } elseif (ord($c) === 0) {
            // PHP encodes NUL as the two-byte sequence backslash + '0'.
            $out = $out . '\\0';
        } else {
            $out = $out . $c;
        }
    }
    return $out;
}

function stripslashes($s) {
    if (!is_string($s)) $s = '' . $s;
    $out = '';
    $n = strlen($s);
    $i = 0;
    while ($i < $n) {
        $c = $s[$i];
        if ($c === '\\' && $i + 1 < $n) {
            $out = $out . $s[$i + 1];
            $i = $i + 2;
        } else {
            $out = $out . $c;
            $i = $i + 1;
        }
    }
    return $out;
}

function nl2br($s, $use_xhtml = true) {
    if (!is_string($s)) $s = '' . $s;
    $br = '<br />';
    if (!$use_xhtml) $br = '<br>';
    $out = '';
    $n = strlen($s);
    $i = 0;
    while ($i < $n) {
        $c = $s[$i];
        if ($c === "\r") {
            if ($i + 1 < $n && $s[$i + 1] === "\n") {
                $out = $out . $br . "\r\n";
                $i = $i + 2;
            } else {
                $out = $out . $br . "\r";
                $i = $i + 1;
            }
        } elseif ($c === "\n") {
            if ($i + 1 < $n && $s[$i + 1] === "\r") {
                $out = $out . $br . "\n\r";
                $i = $i + 2;
            } else {
                $out = $out . $br . "\n";
                $i = $i + 1;
            }
        } else {
            $out = $out . $c;
            $i = $i + 1;
        }
    }
    return $out;
}

function htmlspecialchars($s, $flags = 11, $encoding = null, $double_encode = true) {
    if (!is_string($s)) $s = '' . $s;
    $out = '';
    $n = strlen($s);
    $escDouble = ($flags & 2) !== 0;
    $escSingle = ($flags & 1) !== 0;
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = $s[$i];
        if ($c === '&') $out = $out . '&amp;';
        elseif ($c === '<') $out = $out . '&lt;';
        elseif ($c === '>') $out = $out . '&gt;';
        elseif ($c === '"' && $escDouble) $out = $out . '&quot;';
        elseif ($c === "'" && $escSingle) $out = $out . '&#039;';
        else $out = $out . $c;
    }
    return $out;
}

function htmlspecialchars_decode($s, $flags = 11) {
    if (!is_string($s)) $s = '' . $s;
    $s = str_replace('&lt;', '<', $s);
    $s = str_replace('&gt;', '>', $s);
    $s = str_replace('&quot;', '"', $s);
    $s = str_replace('&#039;', "'", $s);
    $s = str_replace('&#39;', "'", $s);
    $s = str_replace('&amp;', '&', $s);
    return $s;
}

function _aot_expand_sci($s) {
    $neg = false;
    if (strlen($s) > 0 && $s[0] === '-') { $neg = true; $s = substr($s, 1); }
    $pos = strpos($s, 'E');
    if ($pos === false) $pos = strpos($s, 'e');
    if ($pos === false) return ($neg ? '-' : '') . $s;
    $mant = substr($s, 0, $pos);
    $exp = intval(substr($s, $pos + 1));
    $dot = strpos($mant, '.');
    $point = strlen($mant);
    if ($dot !== false) {
        $mant = str_replace('.', '', $mant);
        $point = $dot;
    }
    $point = $point + $exp;
    $dl = strlen($mant);
    if ($point <= 0) {
        $out = '0.' . str_repeat('0', -$point) . $mant;
    } elseif ($point >= $dl) {
        $out = $mant . str_repeat('0', $point - $dl);
    } else {
        $out = substr($mant, 0, $point) . '.' . substr($mant, $point);
    }
    return ($neg ? '-' : '') . $out;
}
function _aot_fixed_str($number, $dec, $halfEven = false) {
    if ($dec < 0) $dec = 0;
    $s = '' . $number;
    if ($s === 'NAN' || $s === 'INF' || $s === '-INF') return $s;
    $neg = false;
    if ($number < 0.0) { $neg = true; $number = -$number; }
    elseif ($s === '-0' || $s === '-0.0') $neg = true;
    if ($number * 0.0 != $number * 0.0) return $neg ? '-INF' : 'INF';
    if ($number >= 4503599627370496.0) {
        $t = _aot_expand_sci('' . $number);
        $dot = strpos($t, '.');
        if ($dot === false) {
            if ($dec > 0) { $t = $t . '.'; for ($k = 0; $k < $dec; $k = $k + 1) $t = $t . '0'; }
        } else {
            $fl = strlen($t) - $dot - 1;
            while ($fl < $dec) { $t = $t . '0'; $fl = $fl + 1; }
            if ($fl > $dec) $t = substr($t, 0, $dot + 1 + $dec);
        }
        return ($neg ? '-' : '') . $t;
    }
    if ($dec > 15) $dec = 15;
    $scale = 1;
    for ($k = 0; $k < $dec; $k = $k + 1) $scale = $scale * 10;
    $scaledF = $number * (float)$scale;
    if ($halfEven) {
        $t = floor($scaledF);
        $rem = $scaledF - $t;
        if ($rem > 0.5) $t = $t + 1.0;
        elseif ($rem === 0.5) {
            if (((int)$t % 2) !== 0) $t = $t + 1.0;
        }
        $scaled = (int)$t;
    } else {
        $scaled = (int)($scaledF + 0.5);
    }
    if ($scaled < 0) $scaled = 0;
    $ip = intdiv($scaled, $scale);
    $fp = $scaled - $ip * $scale;
    $out = '' . $ip;
    if ($dec > 0) {
        $fs = '' . $fp;
        while (strlen($fs) < $dec) $fs = '0' . $fs;
        $out = $out . '.' . $fs;
    }
    return ($neg ? '-' : '') . $out;
}
function _aot_sci_str($number, $dec) {
    if ($dec < 0) $dec = 0;
    if ($dec > 15) $dec = 15;
    $s = '' . $number;
    if ($s === 'NAN' || $s === 'INF' || $s === '-INF') return $s;
    $neg = false;
    if ($number < 0.0) { $neg = true; $number = -$number; }
    elseif ($s === '-0' || $s === '-0.0') $neg = true;
    if ($number * 0.0 != $number * 0.0) return $neg ? '-INF' : 'INF';
    $exp = 0;
    if ($number != 0.0) {
        while ($number >= 10.0) { $number = $number / 10.0; $exp = $exp + 1; }
        while ($number < 1.0) { $number = $number * 10.0; $exp = $exp - 1; }
    }
    $scale = 1;
    for ($k = 0; $k < $dec; $k = $k + 1) $scale = $scale * 10;
    $scaled = (int)($number * (float)$scale + 0.5);
    if ($scaled >= $scale * 10) {
        $scaled = intdiv($scaled, 10);
        $exp = $exp + 1;
    }
    $ip = intdiv($scaled, $scale);
    $fp = $scaled - $ip * $scale;
    $out = '' . $ip;
    if ($dec > 0) {
        $fs = '' . $fp;
        while (strlen($fs) < $dec) $fs = '0' . $fs;
        $out = $out . '.' . $fs;
    }
    if ($neg) $out = '-' . $out;
    $es = '+';
    $ev = $exp;
    if ($exp < 0) { $es = '-'; $ev = -$exp; }
    return $out . 'e' . $es . $ev;
}
function _aot_trim_g($s, $sci) {
    $ep = strpos($s, 'e');
    if ($ep === false) $ep = strpos($s, 'E');
    if ($sci) {
        $mant = substr($s, 0, $ep);
        $rest = substr($s, $ep);
        $dot = strpos($mant, '.');
        if ($dot !== false) {
            while (strlen($mant) > $dot + 2 && $mant[strlen($mant) - 1] === '0') {
                $mant = substr($mant, 0, strlen($mant) - 1);
            }
        }
        return $mant . $rest;
    }
    $dot = strpos($s, '.');
    if ($dot !== false) {
        while (strlen($s) > $dot + 1 && $s[strlen($s) - 1] === '0') {
            $s = substr($s, 0, strlen($s) - 1);
        }
        if (strlen($s) === $dot + 1) $s = substr($s, 0, $dot);
    }
    return $s;
}
function _aot_g_str($number, $prec, $upper) {
    if ($prec <= 0) $prec = 1;
    if ($prec > 16) $prec = 16;
    $sci = _aot_sci_str($number, $prec - 1);
    if ($sci === 'NAN' || $sci === 'INF' || $sci === '-INF') return $sci;
    $ep = strpos($sci, 'e');
    $exp = intval(substr($sci, $ep + 1));
    if ($exp < -4 || $exp >= $prec) {
        $r = _aot_trim_g($sci, true);
    } else {
        $fd = $prec - 1 - $exp;
        if ($fd < 0) $fd = 0;
        $r = _aot_trim_g(_aot_fixed_str($number, $fd), false);
    }
    if ($upper) $r = str_replace('e', 'E', $r);
    return $r;
}

function number_format($number, $decimals = 0, $decimal_separator = '.', $thousands_separator = ',') {
    if (!is_int($number) && !is_float($number)) $number = floatval($number);
    $dec = (int)$decimals;
    if ($dec < 0) $dec = 0;
    if ($dec > 15) $dec = 15;
    if (!is_string($decimal_separator)) $decimal_separator = '' . $decimal_separator;
    if (!is_string($thousands_separator)) $thousands_separator = '' . $thousands_separator;
    if (is_int($number)) {
        $s = '' . $number;
        $neg = false;
        if (strlen($s) > 0 && $s[0] === '-') { $neg = true; $s = substr($s, 1); }
        $ip = $s;
        $fp = '';
    } else {
        $s = _aot_fixed_str($number, $dec);
        if ($s === 'NAN' || $s === 'INF' || $s === '-INF') return $s;
        $neg = false;
        if (strlen($s) > 0 && $s[0] === '-') { $neg = true; $s = substr($s, 1); }
        $dotp = strpos($s, '.');
        if ($dotp === false) { $ip = $s; $fp = ''; }
        else { $ip = substr($s, 0, $dotp); $fp = substr($s, $dotp + 1); }
    }
    $out = '';
    $len = strlen($ip);
    for ($i = 0; $i < $len; $i = $i + 1) {
        if ($i > 0 && ($len - $i) % 3 === 0) $out = $out . $thousands_separator;
        $out = $out . $ip[$i];
    }
    if ($dec > 0) {
        while (strlen($fp) < $dec) $fp = $fp . '0';
        if (strlen($fp) > $dec) $fp = substr($fp, 0, $dec);
        $out = $out . $decimal_separator . $fp;
    }
    if ($neg) $out = '-' . $out;
    return $out;
}

function strtr($str, $from, $to = null) {
    if (!is_string($str)) $str = '' . $str;
    if (is_array($from)) {
        $keys = array_keys($from);
        $out = '';
        $n = strlen($str);
        $i = 0;
        while ($i < $n) {
            $best = null;
            $bestLen = 0;
            foreach ($keys as $k) {
                if (is_int($k)) $ks = '' . $k;
                else $ks = $k;
                $kl = strlen($ks);
                if ($kl > $bestLen && substr($str, $i, $kl) === $ks) {
                    $best = $k;
                    $bestLen = $kl;
                }
            }
            if ($best !== null) {
                $out = $out . $from[$best];
                $i = $i + $bestLen;
            } else {
                $out = $out . $str[$i];
                $i = $i + 1;
            }
        }
        return $out;
    }
    if (!is_string($from)) $from = '' . $from;
    if (!is_string($to)) $to = '' . $to;
    $tl = strlen($to);
    $n = strlen($str);
    $out = '';
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = $str[$i];
        $p = strpos($from, $c);
        if ($p !== false && $p < $tl) $out = $out . $to[$p];
        else $out = $out . $c;
    }
    return $out;
}

function chunk_split($string, $length = 76, $separator = "\r\n") {
    if (!is_string($string)) $string = '' . $string;
    if ($length < 1) {
        throw new ValueError('chunk_split(): Argument #2 ($length) must be greater than 0');
    }
    if (!is_string($separator)) $separator = '' . $separator;
    $out = '';
    $n = strlen($string);
    for ($i = 0; $i < $n; $i = $i + $length) {
        $out = $out . substr($string, $i, $length) . $separator;
    }
    return $out;
}

function _aot_substr_replace_one($string, $replace, $offset, $length) {
    if (!is_string($string)) $string = '' . $string;
    if (!is_string($replace)) $replace = '' . $replace;
    $n = strlen($string);
    if ($offset < 0) {
        $offset = $n + $offset;
        if ($offset < 0) $offset = 0;
    }
    if ($offset > $n) $offset = $n;
    if ($length === null) {
        $length = $n - $offset;
    } elseif ($length < 0) {
        $length = $n - $offset + $length;
        if ($length < 0) $length = 0;
    }
    return substr($string, 0, $offset) . $replace . substr($string, $offset + $length);
}

function substr_replace($string, $replace, $offset, $length = null) {
    // Array subjects are processed per element, preserving keys; replace,
    // offset and length arrays are matched by the subject's key (missing
    // replace entries mean '', missing offsets default 0, missing lengths
    // default null, matching PHP).
    if (is_array($string)) {
        // Parallel arrays are paired by iteration order (not by key), matching
        // PHP's internal pointer walk; missing entries default to '', 0, null.
        $repVals = is_array($replace) ? array_values($replace) : null;
        $offVals = is_array($offset) ? array_values($offset) : null;
        $lenVals = is_array($length) ? array_values($length) : null;
        $out = [];
        $i = 0;
        foreach ($string as $k => $v) {
            if ($repVals !== null) {
                $rep = array_key_exists($i, $repVals) ? $repVals[$i] : '';
            } else {
                $rep = $replace;
            }
            if ($offVals !== null) {
                $off = array_key_exists($i, $offVals) ? $offVals[$i] : 0;
            } else {
                $off = $offset;
            }
            if ($lenVals !== null) {
                $len = array_key_exists($i, $lenVals) ? $lenVals[$i] : null;
            } else {
                $len = $length;
            }
            $out[$k] = _aot_substr_replace_one($v, $rep, $off, $len);
            $i = $i + 1;
        }
        return $out;
    }
    if (is_array($replace)) $replace = count($replace) > 0 ? array_values($replace)[0] : '';
    if (is_array($offset)) $offset = count($offset) > 0 ? array_values($offset)[0] : 0;
    if (is_array($length)) $length = count($length) > 0 ? array_values($length)[0] : null;
    return _aot_substr_replace_one($string, $replace, $offset, $length);
}

function strpbrk($string, $characters) {
    if (!is_string($string)) $string = '' . $string;
    if (!is_string($characters)) $characters = '' . $characters;
    if ($characters === '') return false;
    $n = strlen($string);
    for ($i = 0; $i < $n; $i = $i + 1) {
        if (strpos($characters, $string[$i]) !== false) return substr($string, $i);
    }
    return false;
}

function strspn($string, $characters, $offset = 0, $length = null) {
    if (!is_string($string)) $string = '' . $string;
    if (!is_string($characters)) $characters = '' . $characters;
    $n = strlen($string);
    if ($offset < 0) {
        $offset = $n + $offset;
        if ($offset < 0) $offset = 0;
    }
    if ($offset > $n) return 0;
    $end = $n;
    if ($length !== null) {
        if ($length < 0) $length = $n - $offset + $length;
        if ($length < 0) $length = 0;
        $end = $offset + $length;
        if ($end > $n) $end = $n;
    }
    $i = $offset;
    while ($i < $end) {
        if (strpos($characters, $string[$i]) === false) break;
        $i = $i + 1;
    }
    return $i - $offset;
}

function strcspn($string, $characters, $offset = 0, $length = null) {
    if (!is_string($string)) $string = '' . $string;
    if (!is_string($characters)) $characters = '' . $characters;
    $n = strlen($string);
    if ($offset < 0) {
        $offset = $n + $offset;
        if ($offset < 0) $offset = 0;
    }
    if ($offset > $n) return 0;
    $end = $n;
    if ($length !== null) {
        if ($length < 0) $length = $n - $offset + $length;
        if ($length < 0) $length = 0;
        $end = $offset + $length;
        if ($end > $n) $end = $n;
    }
    $i = $offset;
    while ($i < $end) {
        if (strpos($characters, $string[$i]) !== false) break;
        $i = $i + 1;
    }
    return $i - $offset;
}

function str_rot13($string) {
    if (!is_string($string)) $string = '' . $string;
    $out = '';
    $n = strlen($string);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $o = ord($string[$i]);
        if ($o >= 97 && $o <= 122) $o = 97 + (($o - 97 + 13) % 26);
        elseif ($o >= 65 && $o <= 90) $o = 65 + (($o - 65 + 13) % 26);
        $out = $out . chr($o);
    }
    return $out;
}

function quotemeta($string) {
    if (!is_string($string)) $string = '' . $string;
    $out = '';
    $n = strlen($string);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $ch = $string[$i];
        $o = ord($ch);
        if ($o === 46 || $o === 92 || $o === 43 || $o === 42 || $o === 63
            || $o === 91 || $o === 94 || $o === 93 || $o === 40 || $o === 41 || $o === 36) {
            $out = $out . '\\' . $ch;
        } else {
            $out = $out . $ch;
        }
    }
    return $out;
}

function count_chars($string, $mode = 0) {
    if (!is_string($string)) $string = '' . $string;
    $counts = [];
    for ($i = 0; $i < 256; $i = $i + 1) $counts[$i] = 0;
    $n = strlen($string);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $o = ord($string[$i]);
        $counts[$o] = $counts[$o] + 1;
    }
    if ($mode === 1) {
        $out = [];
        for ($i = 0; $i < 256; $i = $i + 1) {
            if ($counts[$i] > 0) $out[$i] = $counts[$i];
        }
        return $out;
    }
    if ($mode === 3) {
        $out = '';
        for ($i = 0; $i < 256; $i = $i + 1) {
            if ($counts[$i] > 0) $out = $out . chr($i);
        }
        return $out;
    }
    if ($mode === 4) {
        $out = '';
        for ($i = 0; $i < 256; $i = $i + 1) {
            if ($counts[$i] === 0) $out = $out . chr($i);
        }
        return $out;
    }
    return $counts;
}

function str_word_count($string, $format = 0, $characters = null) {
    if (!is_string($string)) $string = '' . $string;
    $extra = '';
    if ($characters !== null) {
        $extra = is_string($characters) ? $characters : '' . $characters;
    }
    $n = strlen($string);
    $words = [];
    $positions = [];
    $i = 0;
    while ($i < $n) {
        $c = $string[$i];
        $o = ord($c);
        $isWord = ($o >= 65 && $o <= 90) || ($o >= 97 && $o <= 122) || $o >= 128
            || strpos($extra, $c) !== false;
        if (!$isWord) {
            $i = $i + 1;
            continue;
        }
        $start = $i;
        $i = $i + 1;
        while ($i < $n) {
            $ch = $string[$i];
            $co = ord($ch);
            if (($co >= 65 && $co <= 90) || ($co >= 97 && $co <= 122) || $co >= 128
                || strpos($extra, $ch) !== false) {
                $i = $i + 1;
                continue;
            }
            if ($ch === "'" || $ch === '-') {
                if ($i + 1 < $n) {
                    $nx = $string[$i + 1];
                    $no = ord($nx);
                    if (($no >= 65 && $no <= 90) || ($no >= 97 && $no <= 122) || $no >= 128
                        || strpos($extra, $nx) !== false) {
                        $i = $i + 1;
                        continue;
                    }
                }
            }
            break;
        }
        $words[] = substr($string, $start, $i - $start);
        $positions[] = $start;
    }
    if ($format === 1) return $words;
    if ($format === 2) {
        $out = [];
        $c = count($words);
        for ($j = 0; $j < $c; $j = $j + 1) {
            $out[$positions[$j]] = $words[$j];
        }
        return $out;
    }
    return count($words);
}

function strip_tags($string, $allowed_tags = null) {
    if (!is_string($string)) $string = '' . $string;
    $allowed = [];
    if ($allowed_tags !== null) {
        $a = is_string($allowed_tags) ? $allowed_tags : '' . $allowed_tags;
        $al = strlen($a);
        $i = 0;
        while ($i < $al) {
            $lt = strpos($a, '<', $i);
            if ($lt === false) break;
            $gt = strpos($a, '>', $lt + 1);
            if ($gt === false) break;
            $name = '';
            $k = $lt + 1;
            while ($k < $gt) {
                $c = $a[$k];
                if ($c === '/' || $c === ' ' || $c === "\t" || $c === "\r" || $c === "\n") {
                    $k = $k + 1;
                    continue;
                }
                $o = ord($c);
                if (($o >= 65 && $o <= 90) || ($o >= 97 && $o <= 122) || ($o >= 48 && $o <= 57)) {
                    $name = $name . strtolower($c);
                }
                $k = $k + 1;
            }
            if ($name !== '') $allowed[$name] = true;
            $i = $gt + 1;
        }
    }
    $out = '';
    $n = strlen($string);
    $i = 0;
    while ($i < $n) {
        $lt = strpos($string, '<', $i);
        if ($lt === false) {
            $out = $out . substr($string, $i);
            break;
        }
        $out = $out . substr($string, $i, $lt - $i);
        if (substr($string, $lt, 4) === '<!--') {
            $end = strpos($string, '-->', $lt + 4);
            if ($end === false) break;
            $i = $end + 3;
            continue;
        }
        $gt = strpos($string, '>', $lt + 1);
        if ($gt === false) {
            $out = $out . substr($string, $lt);
            break;
        }
        $tag = substr($string, $lt + 1, $gt - $lt - 1);
        $name = '';
        $k = 0;
        $tl = strlen($tag);
        while ($k < $tl) {
            $c = $tag[$k];
            if ($c === '/' || $c === ' ' || $c === "\t" || $c === "\r" || $c === "\n") {
                $k = $k + 1;
                continue;
            }
            break;
        }
        while ($k < $tl) {
            $c = $tag[$k];
            $o = ord($c);
            if (($o >= 65 && $o <= 90) || ($o >= 97 && $o <= 122) || ($o >= 48 && $o <= 57)) {
                $name = $name . strtolower($c);
                $k = $k + 1;
            } else {
                break;
            }
        }
        if ($name !== '' && isset($allowed[$name])) {
            $out = $out . substr($string, $lt, $gt - $lt + 1);
        }
        $i = $gt + 1;
    }
    return $out;
}

function _aot_wrap_line($line, $width, $break, $cut) {
    $n = strlen($line);
    if ($n <= $width) return $line;
    $out = '';
    $cur = '';
    $i = 0;
    while ($i < $n) {
        while ($i < $n && $line[$i] === ' ') $i = $i + 1;
        if ($i >= $n) break;
        $start = $i;
        while ($i < $n && $line[$i] !== ' ') $i = $i + 1;
        $word = substr($line, $start, $i - $start);
        $wl = strlen($word);
        if ($cur !== '' && strlen($cur) + 1 + $wl <= $width) {
            $cur = $cur . ' ' . $word;
            continue;
        }
        if ($cur !== '') {
            $out = $out . $cur . $break;
            $cur = '';
        }
        if ($wl <= $width || !$cut) {
            $cur = $word;
        } else {
            while ($wl > $width) {
                $out = $out . substr($word, 0, $width) . $break;
                $word = substr($word, $width);
                $wl = strlen($word);
            }
            $cur = $word;
        }
    }
    if ($cur !== '') $out = $out . $cur;
    return $out;
}

function wordwrap($string, $width = 75, $break = "\n", $cut = false) {
    if (!is_string($string)) $string = '' . $string;
    if (!is_string($break)) $break = '' . $break;
    if ($width <= 0) {
        throw new ValueError('wordwrap(): Argument #2 ($width) must be greater than 0');
    }
    $n = strlen($string);
    $parts = [];
    $start = 0;
    for ($i = 0; $i <= $n; $i = $i + 1) {
        if ($i === $n || $string[$i] === "\n") {
            $parts[] = substr($string, $start, $i - $start);
            $start = $i + 1;
        }
    }
    $out = [];
    foreach ($parts as $line) {
        $out[] = _aot_wrap_line($line, $width, $break, $cut);
    }
    return implode("\n", $out);
}

function _aot_nat_digit($c) {
    return $c >= 48 && $c <= 57;
}

function _aot_nat_space($c) {
    return $c === 32 || ($c >= 9 && $c <= 13);
}

// Faithful port of PHP 7.4's strnatcmp_ex (Martin Pool's natural order):
// leading zeros are skipped only at the very start of a string, digit runs
// beginning with '0' are compared left-aligned while ordinary runs prefer
// the longer run and remember a content bias, and whitespace is skipped.
function _aot_natcmp($a, $b, $fold) {
    if (!is_string($a)) $a = '' . $a;
    if (!is_string($b)) $b = '' . $b;
    $na = strlen($a);
    $nb = strlen($b);
    if ($na === 0 || $nb === 0) {
        if ($na === $nb) return 0;
        return $na > $nb ? 1 : -1;
    }
    $ap = 0;
    $bp = 0;
    $leading = true;
    while (true) {
        $ca = $ap < $na ? ord($a[$ap]) : 0;
        $cb = $bp < $nb ? ord($b[$bp]) : 0;
        // Skip leading zeros only while this is the start of the string.
        while ($leading && $ca === 48 && $ap + 1 < $na) {
            $nxt = ord($a[$ap + 1]);
            if ($nxt < 48 || $nxt > 57) break;
            $ap = $ap + 1;
            $ca = $nxt;
        }
        while ($leading && $cb === 48 && $bp + 1 < $nb) {
            $nxt = ord($b[$bp + 1]);
            if ($nxt < 48 || $nxt > 57) break;
            $bp = $bp + 1;
            $cb = $nxt;
        }
        $leading = false;
        while (_aot_nat_space($ca)) {
            $ap = $ap + 1;
            $ca = $ap < $na ? ord($a[$ap]) : 0;
        }
        while (_aot_nat_space($cb)) {
            $bp = $bp + 1;
            $cb = $bp < $nb ? ord($b[$bp]) : 0;
        }
        if ($ca >= 48 && $ca <= 57 && $cb >= 48 && $cb <= 57) {
            $fractional = ($ca === 48 || $cb === 48);
            $result = 0;
            if ($fractional) {
                // Left-aligned digit run: first differing digit decides.
                while (true) {
                    $ad = $ap < $na && _aot_nat_digit(ord($a[$ap]));
                    $bd = $bp < $nb && _aot_nat_digit(ord($b[$bp]));
                    if (!$ad && !$bd) { $result = 0; break; }
                    if (!$ad) { $result = -1; break; }
                    if (!$bd) { $result = 1; break; }
                    $xa = ord($a[$ap]);
                    $xb = ord($b[$bp]);
                    if ($xa < $xb) { $result = -1; break; }
                    if ($xa > $xb) { $result = 1; break; }
                    $ap = $ap + 1;
                    $bp = $bp + 1;
                }
            } else {
                // Right-aligned: longer run wins; equal length compares digits
                // and remembers the first differing digit as the bias.
                $bias = 0;
                while (true) {
                    $ad = $ap < $na && _aot_nat_digit(ord($a[$ap]));
                    $bd = $bp < $nb && _aot_nat_digit(ord($b[$bp]));
                    if (!$ad && !$bd) { $result = $bias; break; }
                    if (!$ad) { $result = -1; break; }
                    if (!$bd) { $result = 1; break; }
                    $xa = ord($a[$ap]);
                    $xb = ord($b[$bp]);
                    if ($xa < $xb) {
                        if ($bias === 0) $bias = -1;
                    } elseif ($xa > $xb) {
                        if ($bias === 0) $bias = 1;
                    }
                    $ap = $ap + 1;
                    $bp = $bp + 1;
                }
            }
            if ($result !== 0) return $result;
            if ($ap >= $na && $bp >= $nb) return 0;
            if ($ap >= $na) return -1;
            if ($bp >= $nb) return 1;
            $ca = ord($a[$ap]);
            $cb = ord($b[$bp]);
        }
        if ($fold) {
            if ($ca >= 97 && $ca <= 122) $ca = $ca - 32;
            if ($cb >= 97 && $cb <= 122) $cb = $cb - 32;
        }
        if ($ca < $cb) return -1;
        if ($ca > $cb) return 1;
        $ap = $ap + 1;
        $bp = $bp + 1;
        if ($ap >= $na && $bp >= $nb) return 0;
        if ($ap >= $na) return -1;
        if ($bp >= $nb) return 1;
    }
}

function strnatcmp($a, $b) {
    return _aot_natcmp($a, $b, false);
}

function strnatcasecmp($a, $b) {
    return _aot_natcmp($a, $b, true);
}

// ---------------------------------------------------------------------------
// sprintf family (integer/string formats; no floating point values exist)
// ---------------------------------------------------------------------------
function _aot_sprintf_base($n, $base, $upper) {
    if ($n === 0) return '0';
    $neg = false;
    if ($n < 0) { $neg = true; $n = -$n; }
    $digits = '0123456789abcdef';
    if ($upper) $digits = '0123456789ABCDEF';
    $out = '';
    while ($n > 0) {
        $d = $n % $base;
        $out = $digits[$d] . $out;
        $n = intval($n / $base);
    }
    if ($neg) $out = '-' . $out;
    return $out;
}

function vsprintf($format, $args) {
    if (!is_string($format)) $format = '' . $format;
    $vals = [];
    if (is_array($args)) $vals = array_values($args);
    $n = strlen($format);
    $out = '';
    $i = 0;
    $argi = 0;
    $seq = 0;
    while ($i < $n) {
        $ch = $format[$i];
        if ($ch !== '%') {
            $out = $out . $ch;
            $i = $i + 1;
            continue;
        }
        $i = $i + 1;
        if ($i >= $n) {
            $out = $out . '%';
            break;
        }
        if ($format[$i] === '%') {
            $out = $out . '%';
            $i = $i + 1;
            continue;
        }
        // Optional positional argument selector: N$
        $j = $i;
        while ($j < $n) {
            $c = $format[$j];
            if ($c >= '0' && $c <= '9') $j = $j + 1;
            else break;
        }
        $positional = false;
        if ($j > $i && $j < $n && $format[$j] === '$') {
            $argi = intval(substr($format, $i, $j - $i)) - 1;
            $positional = true;
            $i = $j + 1;
        }
        $left = false;
        $plus = false;
        $space = false;
        $zero = false;
        $padChar = ' ';
        while ($i < $n) {
            $c = $format[$i];
            if ($c === '-') { $left = true; $i = $i + 1; }
            elseif ($c === '+') { $plus = true; $i = $i + 1; }
            elseif ($c === ' ') { $space = true; $i = $i + 1; }
            elseif ($c === '0') { $zero = true; $padChar = '0'; $i = $i + 1; }
            elseif ($c === "'") {
                if ($i + 1 < $n) { $padChar = $format[$i + 1]; $i = $i + 2; }
                else { $i = $i + 1; }
            }
            else break;
        }
        $width = 0;
        while ($i < $n) {
            $c = $format[$i];
            if ($c >= '0' && $c <= '9') {
                $width = $width * 10 + (ord($c) - 48);
                $i = $i + 1;
            } else break;
        }
        $prec = -1;
        if ($i < $n && $format[$i] === '.') {
            $i = $i + 1;
            $prec = 0;
            while ($i < $n) {
                $c = $format[$i];
                if ($c >= '0' && $c <= '9') {
                    $prec = $prec * 10 + (ord($c) - 48);
                    $i = $i + 1;
                } else break;
            }
        }
        if ($i >= $n) break;
        $spec = $format[$i];
        $i = $i + 1;
        if (!$positional) {
            $argi = $seq;
            $seq = $seq + 1;
        }
        $val = null;
        if (isset($vals[$argi])) $val = $vals[$argi];
        $str = '';
        $numeric = false;
        if ($spec === 's') {
            $str = '' . $val;
            if ($prec >= 0 && strlen($str) > $prec) $str = substr($str, 0, $prec);
        } elseif ($spec === 'd') {
            $numeric = true;
            $nv = intval($val);
            $neg = false;
            if ($nv < 0) { $neg = true; $nv = -$nv; }
            $dg = '' . $nv;
            if ($neg) $str = '-' . $dg;
            elseif ($plus) $str = '+' . $dg;
            elseif ($space) $str = ' ' . $dg;
            else $str = $dg;
        } elseif ($spec === 'u') {
            $numeric = true;
            $nv = intval($val);
            $str = '' . $nv;
        } elseif ($spec === 'x' || $spec === 'X' || $spec === 'o' || $spec === 'b') {
            $numeric = true;
            $base = 16;
            $upper = false;
            if ($spec === 'o') $base = 8;
            elseif ($spec === 'b') $base = 2;
            if ($spec === 'X') $upper = true;
            $dg = _aot_sprintf_base(intval($val), $base, $upper);
            if ($plus && strlen($dg) > 0 && $dg[0] !== '-') $str = '+' . $dg;
            else $str = $dg;
        } elseif ($spec === 'c') {
            $str = chr(intval($val) % 256);
        } elseif ($spec === 'f' || $spec === 'F') {
            $numeric = true;
            $p = $prec;
            if ($p < 0) $p = 6;
            $str = _aot_fixed_str(_aot_float_num($val), $p, true);
            if ($str === 'NAN') $str = 'NaN';
            if (strlen($str) > 0 && $str[0] === '-') {}
            elseif ($plus) $str = '+' . $str;
            elseif ($space) $str = ' ' . $str;
        } elseif ($spec === 'e' || $spec === 'E') {
            $numeric = true;
            $p = $prec;
            if ($p < 0) $p = 6;
            $str = _aot_sci_str(_aot_float_num($val), $p);
            if ($str === 'NAN') $str = 'NaN';
            if ($spec === 'E') $str = str_replace('e', 'E', $str);
            if (strlen($str) > 0 && $str[0] === '-') {}
            elseif ($plus) $str = '+' . $str;
            elseif ($space) $str = ' ' . $str;
        } elseif ($spec === 'g' || $spec === 'G') {
            $numeric = true;
            $p = $prec;
            if ($p < 0) $p = 6;
            $str = _aot_g_str(_aot_float_num($val), $p, $spec === 'G');
            if ($str === 'NAN') $str = 'NaN';
            if (strlen($str) > 0 && $str[0] === '-') {}
            elseif ($plus) $str = '+' . $str;
            elseif ($space) $str = ' ' . $str;
        } else {
            $out = $out . '%' . $spec;
            continue;
        }
        if ($width > 0 && strlen($str) < $width) {
            $need = $width - strlen($str);
            if ($left) {
                $str = $str . str_repeat($padChar, $need);
            } elseif ($zero && $numeric) {
                $sign = '';
                if (strlen($str) > 0) {
                    $c0 = $str[0];
                    if ($c0 === '-' || $c0 === '+' || $c0 === ' ') {
                        $sign = $c0;
                        $str = substr($str, 1);
                    }
                }
                $str = $sign . str_repeat('0', $need) . $str;
            } else {
                $str = str_repeat($padChar, $need) . $str;
            }
        }
        $out = $out . $str;
    }
    return $out;
}

function sprintf($format, ...$args) {
    return vsprintf($format, $args);
}

function vprintf($format, $args) {
    $s = vsprintf($format, $args);
    echo $s;
    return strlen($s);
}

function printf($format, ...$args) {
    return vprintf($format, $args);
}

// ---------------------------------------------------------------------------
// Arrays
// ---------------------------------------------------------------------------
function in_array($needle, $haystack, $strict = false) {
    if (!is_array($haystack)) {
        throw new TypeError('in_array(): Argument #2 ($haystack) must be of type array');
    }
    foreach ($haystack as $v) {
        if ($strict) {
            if ($v === $needle) return true;
        } else {
            if ($v == $needle) return true;
        }
    }
    return false;
}

function array_search($needle, $haystack, $strict = false) {
    if (!is_array($haystack)) {
        throw new TypeError('array_search(): Argument #2 ($haystack) must be of type array');
    }
    foreach ($haystack as $k => $v) {
        if ($strict) {
            if ($v === $needle) return $k;
        } else {
            if ($v == $needle) return $k;
        }
    }
    return false;
}

function array_keys($array, ...$rest) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_keys(): Argument #1 ($array) must be of type array');
    }
    $hasFilter = count($rest) >= 1;
    $filterValue = $hasFilter ? $rest[0] : null;
    $strict = count($rest) >= 2 ? $rest[1] : false;
    foreach ($array as $k => $v) {
        if ($hasFilter) {
            if ($strict) {
                if ($v !== $filterValue) continue;
            } else {
                if ($v != $filterValue) continue;
            }
        }
        $out[] = $k;
    }
    return $out;
}

function array_values($array) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_values(): Argument #1 ($array) must be of type array');
    }
    // Copy raw bucket payloads rather than foreach values: TYPE_REF boxes must
    // remain shared by the resulting bucket, while ordinary values stay plain.
    $n = count($array);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $out[] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function _aot_is_canonical_int_key($s) {
    if (!is_string($s)) return false;
    $n = strlen($s);
    if ($n === 0 || $n > 18) return false;
    $i = 0;
    if ($s[0] === '-') {
        if ($n === 1 || $s[1] === '0') return false;
        $i = 1;
    }
    if ($s[$i] === '0') return $i + 1 === $n;
    if ($s[$i] < '1' || $s[$i] > '9') return false;
    for (; $i < $n; $i++) {
        if ($s[$i] < '0' || $s[$i] > '9') return false;
    }
    return true;
}
function array_key_exists($key, $array) {
    if (!is_array($array)) {
        throw new TypeError('array_key_exists(): Argument #2 ($array) must be of type array');
    }
    if (_aot_is_canonical_int_key($key)) $key = (int)$key;
    return __aot_array_has($array, $key);
}

function array_pop(&$array) {
    if (!is_array($array)) {
        throw new TypeError('array_pop(): Argument #1 ($array) must be of type array');
    }
    if (count($array) === 0) return null;
    $k = __aot_array_last_key($array);
    $v = $array[$k];
    unset($array[$k]);
    // Reuse the popped index for the next append when it was the highest
    // integer key (PHP's array_pop semantics).
    if (is_int($k)) __aot_array_pop_fix($array, $k);
    return $v;
}

function array_push(&$array, ...$values) {
    if (!is_array($array)) {
        throw new TypeError('array_push(): Argument #1 ($array) must be of type array');
    }
    if (count($values) === 0) {
        throw new \ArgumentCountError('array_push() expects at least 2 arguments, 1 given');
    }
    foreach ($values as $value) {
        $array[] = $value;
    }
    return count($array);
}

function array_merge(...$arrays) {
    $out = [];
    foreach ($arrays as $arr) {
        if (!is_array($arr)) {
            throw new TypeError('array_merge(): Argument must be of type array');
        }
        $keys = array_keys($arr);
        $n = count($keys);
        for ($i = 0; $i < $n; $i = $i + 1) {
            $k = $keys[$i];
            $v = __aot_array_raw_at($arr, $i);
            if (is_int($k)) $out[] = $v;
            else {
                // Replace the bucket, rather than assigning through an existing reference box.
                $out = __aot_array_replace_raw($out, $k, $v);
            }
        }
    }
    return $out;
}

function array_slice($array, $offset, $length = null, $preserve_keys = false) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_slice(): Argument #1 ($array) must be of type array');
    }
    $keys = array_keys($array);
    $vals = array_values($array);
    $n = count($vals);
    if ($offset < 0) $offset = $n + $offset;
    if ($offset < 0) $offset = 0;
    if ($offset >= $n) return $out;
    if ($length === null) {
        $length = $n - $offset;
    } else {
        if ($length < 0) $length = $n - $offset + $length;
        if ($length < 0) $length = 0;
    }
    $i = 0;
    while ($i < $length && $offset + $i < $n) {
        $k = $keys[$offset + $i];
        $v = __aot_array_raw_at($vals, $offset + $i);
        if ($preserve_keys || !is_int($k)) $out[$k] = $v;
        else $out[] = $v;
        $i = $i + 1;
    }
    return $out;
}

function array_reverse($array, $preserve_keys = false) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_reverse(): Argument #1 ($array) must be of type array');
    }
    if ($preserve_keys) {
        $keys = array_keys($array);
        $vals = array_values($array);
        for ($i = count($vals) - 1; $i >= 0; $i = $i - 1) {
            $out[$keys[$i]] = __aot_array_raw_at($vals, $i);
        }
        return $out;
    }
    $vals = array_values($array);
    for ($i = count($vals) - 1; $i >= 0; $i = $i - 1) {
        $out[] = __aot_array_raw_at($vals, $i);
    }
    return $out;
}

function array_sum($array) {
    $sum = 0;
    if (!is_array($array)) {
        throw new TypeError('array_sum(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $v) {
        if (is_array($v)) continue;
        $sum = $sum + $v;
    }
    return $sum;
}

function array_map($callback, ...$arrays) {
    $out = [];
    $n = count($arrays);
    if ($n === 0) {
        throw new ArgumentCountError('array_map() expects at least 2 arguments, 1 given');
    }
    if ($n === 1) {
        $arr = $arrays[0];
        if (!is_array($arr)) throw new TypeError('array_map(): Argument #2 ($array) must be of type array');
        if ($callback === null) return $arr;
        foreach ($arr as $k => $v) {
            $out[$k] = $callback($v);
        }
        return $out;
    }
    $max = 0;
    $vals = [];
    foreach ($arrays as $arr) {
        if (!is_array($arr)) throw new TypeError('array_map(): Argument must be of type array');
        $c = count($arr);
        if ($c > $max) $max = $c;
        $vals[] = array_values($arr);
    }
    for ($i = 0; $i < $max; $i = $i + 1) {
        $row = [];
        foreach ($vals as $v) {
            if ($i < count($v)) $row[] = $v[$i];
            else $row[] = null;
        }
        if ($callback === null) $out[] = $row;
        else $out[] = $callback(...$row);
    }
    return $out;
}

function array_walk(&$array, $callback, $arg = null) {
    if (!is_array($array)) {
        throw new TypeError('array_walk(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $key => &$value) {
        $callback($value, $key, $arg);
    }
    return true;
}

function array_walk_recursive(&$array, $callback, $arg = null) {
    if (!is_array($array)) {
        throw new TypeError('array_walk_recursive(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $key => &$value) {
        if (is_array($value)) {
            array_walk_recursive($value, $callback, $arg);
        } else {
            $callback($value, $key, $arg);
        }
    }
    return true;
}

function array_filter($array, $callback = null, $mode = 0) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_filter(): Argument #1 ($array) must be of type array');
    }
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        $keep = false;
        if ($callback === null) $keep = (bool)$v;
        elseif ($mode === 2) $keep = (bool)$callback($k);
        elseif ($mode === 1) $keep = (bool)$callback($v, $k);
        else $keep = (bool)$callback($v);
        if ($keep) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

// PHP 8.4 array search/predicate helpers. Callbacks receive values, matching
// array_find()/array_any()/array_all() rather than array_filter's mode options.
function array_find($array, $callback) {
    if (!is_array($array)) {
        throw new TypeError('array_find(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $key => $value) {
        if ($callback($value, $key)) return $value;
    }
    return null;
}

function array_find_key($array, $callback) {
    if (!is_array($array)) {
        throw new TypeError('array_find_key(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $key => $value) {
        if ($callback($value, $key)) return $key;
    }
    return null;
}

function array_any($array, $callback) {
    if (!is_array($array)) {
        throw new TypeError('array_any(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $key => $value) {
        if ($callback($value, $key)) return true;
    }
    return false;
}

function array_all($array, $callback) {
    if (!is_array($array)) {
        throw new TypeError('array_all(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $key => $value) {
        if (!$callback($value, $key)) return false;
    }
    return true;
}

function array_key_first($array) {
    if (!is_array($array)) {
        throw new TypeError('array_key_first(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $key => $value) return $key;
    return null;
}

function array_key_last($array) {
    if (!is_array($array)) {
        throw new TypeError('array_key_last(): Argument #1 ($array) must be of type array');
    }
    $found = false;
    $last = null;
    foreach ($array as $key => $value) {
        $last = $key;
        $found = true;
    }
    if (!$found) return null;
    return $last;
}

function array_first($array) {
    if (!is_array($array)) {
        throw new TypeError('array_first(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $value) return $value;
    return null;
}

function array_last($array) {
    if (!is_array($array)) {
        throw new TypeError('array_last(): Argument #1 ($array) must be of type array');
    }
    $found = false;
    $last = null;
    foreach ($array as $value) {
        $last = $value;
        $found = true;
    }
    if (!$found) return null;
    return $last;
}

function array_fill($start, $count, $value) {
    if ($count < 0) {
        throw new ValueError('array_fill(): Argument #2 ($count) must be greater than or equal to 0');
    }
    if ($count > 1048576) {
        throw new ValueError('array_fill(): Argument #2 ($count) must not be greater than 1048576');
    }
    $out = [];
    for ($i = 0; $i < $count; $i = $i + 1) {
        $out[$start + $i] = $value;
    }
    return $out;
}

function array_combine($keys, $values) {
    $out = [];
    if (!is_array($keys)) {
        throw new TypeError('array_combine(): Argument #1 ($keys) must be of type array');
    }
    if (!is_array($values)) {
        throw new TypeError('array_combine(): Argument #2 ($values) must be of type array');
    }
    $ks = array_values($keys);
    $vs = array_values($values);
    $n = count($ks);
    if ($n !== count($vs)) {
        throw new ValueError('array_combine(): Argument #1 ($keys) and argument #2 ($values) must have the same number of elements');
    }
    for ($i = 0; $i < $n; $i = $i + 1) {
        $out = __aot_array_replace_raw($out, $ks[$i], __aot_array_raw_at($vs, $i));
    }
    return $out;
}

function array_flip($array) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_flip(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $k => $v) {
        if (is_int($v) || is_string($v)) $out[$v] = $k;
    }
    return $out;
}

function array_unique($array, $flags = 2) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_unique(): Argument #1 ($array) must be of type array');
    }
    $seen = [];
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        $dup = false;
        foreach ($seen as $s) {
            if (_aot_unique_eq($v, $s, $flags)) {
                $dup = true;
                break;
            }
        }
        if (!$dup) {
            $seen[] = $v;
            $out[$k] = __aot_array_raw_at($array, $i);
        }
    }
    return $out;
}

function _aot_unique_eq($a, $b, $flags) {
    $fold = ($flags & 8) !== 0;
    $mode = $flags & 7;
    if ($mode === 1) return intval($a) === intval($b);
    if ($mode === 0) {
        return _aot_loose_eq($a, $b);
    }
    $sa = _aot_str_of($a);
    $sb = _aot_str_of($b);
    if ($fold) {
        $sa = strtolower($sa);
        $sb = strtolower($sb);
    }
    return $sa === $sb;
}

function _aot_loose_eq($a, $b) {
    if (is_bool($a) || is_bool($b)) {
        if (boolval($a) === boolval($b)) return true;
        return false;
    }
    if ($a === null || $b === null) {
        $x = $a === null ? $b : $a;
        if ($x === null) return true;
        if ($x === 0 || $x === '' || $x === false) return true;
        if (is_array($x)) return count($x) === 0;
        return false;
    }
    if (is_int($a) && is_int($b)) return $a === $b;
    if (is_string($a) && is_string($b)) {
        if ($a === $b) return true;
        if (is_numeric($a) && is_numeric($b)
            && strpos($a, '.') === false && strpos($b, '.') === false) {
            return intval($a) === intval($b);
        }
        return false;
    }
    if (is_int($a) && is_string($b)) {
        if (is_numeric($b)) {
            if (strpos($b, '.') !== false) return false;
            return $a === intval($b);
        }
        return $a === 0;
    }
    if (is_string($a) && is_int($b)) {
        if (is_numeric($a)) {
            if (strpos($a, '.') !== false) return false;
            return intval($a) === $b;
        }
        return $b === 0;
    }
    if (is_array($a) && is_array($b)) {
        if (count($a) !== count($b)) return false;
        foreach ($a as $k => $v) {
            if (!array_key_exists($k, $b)) return false;
            if (!_aot_loose_eq($v, $b[$k])) return false;
        }
        return true;
    }
    return $a == $b;
}

function range($start, $end, $step = 1) {
    $s = floatval($step);
    if ($s == 0.0) throw new ValueError('range(): Argument #3 ($step) must not be 0');
    $s = abs($s);
    $out = [];
    // PHP supports single-character ranges by stepping through ordinals.
    if (is_string($start) && is_string($end) && strlen($start) === 1 && strlen($end) === 1) {
        $lo = ord($start);
        $hi = ord($end);
        if ($lo <= $hi) {
            for ($v = $lo; $v <= $hi; $v = $v + $s) $out[] = chr(intval($v));
        } else {
            for ($v = $lo; $v >= $hi; $v = $v - $s) $out[] = chr(intval($v));
        }
        return $out;
    }
    $lo = is_int($start) ? $start : floatval($start);
    $hi = is_int($end) ? $end : floatval($end);
    $asFloat = is_float($start) || is_float($end) || is_float($step);
    if ($lo <= $hi) {
        for ($v = $lo; $v <= $hi; $v = $v + $s) $out[] = $asFloat ? floatval($v) : intval($v);
    } else {
        for ($v = $lo; $v >= $hi; $v = $v - $s) $out[] = $asFloat ? floatval($v) : intval($v);
    }
    return $out;
}

function array_key_first($array) {
    if (!is_array($array)) return null;
    foreach ($array as $k => $v) return $k;
    return null;
}

function array_key_last($array) {
    if (!is_array($array)) return null;
    $last = null;
    foreach ($array as $k => $v) $last = $k;
    return $last;
}

function array_fill_keys($keys, $value) {
    $out = [];
    if (!is_array($keys)) {
        throw new TypeError('array_fill_keys(): Argument #1 ($keys) must be of type array');
    }
    foreach ($keys as $k) {
        // PHP converts illegal key types to string before insertion; a float
        // key becomes its string form ("1.0" -> "1", "-0.0" -> "-0", ...)
        // rather than undergoing array-key normalization directly.
        if (is_float($k)) $k = _aot_str_of($k);
        $out[$k] = $value;
    }
    return $out;
}

function array_product($array) {
    $prod = 1;
    if (!is_array($array)) {
        throw new TypeError('array_product(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $v) {
        if (is_array($v)) continue;
        $prod = $prod * $v;
    }
    return $prod;
}

function _aot_str_of($v) {
    if (is_array($v)) return 'Array';
    return '' . $v;
}

function array_shift(&$array) {
    if (!is_array($array)) {
        throw new TypeError('array_shift(): Argument #1 ($array) must be of type array');
    }
    $keys = array_keys($array);
    $n = count($keys);
    if ($n === 0) return null;
    $vals = array_values($array);
    $first = $vals[0];
    foreach ($keys as $k) unset($array[$k]);
    $next = 0;
    for ($i = 1; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        if (is_int($k)) {
            $array[$next] = __aot_array_raw_at($vals, $i);
            $next = $next + 1;
        } else {
            $array[$k] = __aot_array_raw_at($vals, $i);
        }
    }
    return $first;
}

function array_unshift(&$array, ...$values) {
    if (!is_array($array)) {
        throw new TypeError('array_unshift(): Argument #1 ($array) must be of type array');
    }
    $keys = array_keys($array);
    $vals = array_values($array);
    foreach ($keys as $k) unset($array[$k]);
    $next = 0;
    foreach ($values as $v) {
        $array[$next] = $v;
        $next = $next + 1;
    }
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        if (is_int($k)) {
            $array[$next] = __aot_array_raw_at($vals, $i);
            $next = $next + 1;
        } else {
            $array[$k] = __aot_array_raw_at($vals, $i);
        }
    }
    return count($array);
}

function array_reduce($array, $callback, $initial = null) {
    $acc = $initial;
    if (!is_array($array)) {
        throw new TypeError('array_reduce(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $v) {
        $acc = $callback($acc, $v);
    }
    return $acc;
}

function array_chunk($array, $length, $preserve_keys = false) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_chunk(): Argument #1 ($array) must be of type array');
    }
    if ($length < 1) {
        throw new ValueError('array_chunk(): Argument #2 ($length) must be greater than 0');
    }
    $chunk = [];
    $cnt = 0;
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $raw = __aot_array_raw_at($array, $i);
        if ($preserve_keys) $chunk[$k] = $raw;
        else $chunk[] = $raw;
        $cnt = $cnt + 1;
        if ($cnt >= $length) {
            $out[] = $chunk;
            $chunk = [];
            $cnt = 0;
        }
    }
    if ($cnt > 0) $out[] = $chunk;
    return $out;
}

function array_diff($array, ...$arrays) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_diff(): Argument #1 ($array) must be of type array');
    }
    foreach ($arrays as $index => $other) {
        if (!is_array($other)) {
            throw new TypeError('array_diff(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        $found = false;
        foreach ($arrays as $other) {
            if (!is_array($other)) continue;
            foreach ($other as $ov) {
                if (is_array($v) || is_array($ov)) continue;
                if (_aot_str_of($v) === _aot_str_of($ov)) { $found = true; break; }
            }
            if ($found) break;
        }
        if (!$found) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_intersect($array, ...$arrays) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_intersect(): Argument #1 ($array) must be of type array');
    }
    foreach ($arrays as $index => $other) {
        if (!is_array($other)) {
            throw new TypeError('array_intersect(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        if (is_array($v)) continue;
        $foundAll = true;
        $sv = _aot_str_of($v);
        foreach ($arrays as $other) {
            if (!is_array($other)) { $foundAll = false; break; }
            $found = false;
            foreach ($other as $ov) {
                if (!is_array($ov) && _aot_str_of($ov) === $sv) { $found = true; break; }
            }
            if (!$found) { $foundAll = false; break; }
        }
        if ($foundAll) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_udiff($array, ...$args) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_udiff(): Argument #1 ($array) must be of type array');
    }
    if (count($args) < 2) {
        throw new \ArgumentCountError('array_udiff() expects at least 3 arguments');
    }
    foreach ($args as $index => $other) {
        if ($index === count($args) - 1) continue;
        if (!is_array($other)) {
            throw new TypeError('array_udiff(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $valueCompare = array_pop($args);
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        $found = false;
        foreach ($args as $other) {
            if (!is_array($other)) continue;
            foreach ($other as $ov) {
                if ($valueCompare($v, $ov) === 0) { $found = true; break; }
            }
            if ($found) break;
        }
        if (!$found) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_uintersect($array, ...$args) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_uintersect(): Argument #1 ($array) must be of type array');
    }
    if (count($args) < 2) {
        throw new \ArgumentCountError('array_uintersect() expects at least 3 arguments');
    }
    foreach ($args as $index => $other) {
        if ($index === count($args) - 1) continue;
        if (!is_array($other)) {
            throw new TypeError('array_uintersect(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $valueCompare = array_pop($args);
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        $foundAll = true;
        foreach ($args as $other) {
            if (!is_array($other)) { $foundAll = false; break; }
            $found = false;
            foreach ($other as $ov) {
                if ($valueCompare($v, $ov) === 0) { $found = true; break; }
            }
            if (!$found) { $foundAll = false; break; }
        }
        if ($foundAll) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_diff_ukey($array, ...$args) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_diff_ukey(): Argument #1 ($array) must be of type array');
    }
    if (count($args) < 2) {
        throw new \ArgumentCountError('array_diff_ukey() expects at least 3 arguments');
    }
    foreach ($args as $index => $other) {
        if ($index === count($args) - 1) continue;
        if (!is_array($other)) {
            throw new TypeError('array_diff_ukey(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $keyCompare = array_pop($args);
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $found = false;
        foreach ($args as $other) {
            if (!is_array($other)) continue;
            foreach ($other as $ok => $ov) {
                if ($keyCompare($k, $ok) === 0) { $found = true; break; }
            }
            if ($found) break;
        }
        if (!$found) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_intersect_ukey($array, ...$args) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_intersect_ukey(): Argument #1 ($array) must be of type array');
    }
    if (count($args) < 2) {
        throw new \ArgumentCountError('array_intersect_ukey() expects at least 3 arguments');
    }
    foreach ($args as $index => $other) {
        if ($index === count($args) - 1) continue;
        if (!is_array($other)) {
            throw new TypeError('array_intersect_ukey(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $keyCompare = array_pop($args);
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $foundAll = true;
        foreach ($args as $other) {
            if (!is_array($other)) { $foundAll = false; break; }
            $found = false;
            foreach ($other as $ok => $ov) {
                if ($keyCompare($k, $ok) === 0) { $found = true; break; }
            }
            if (!$found) { $foundAll = false; break; }
        }
        if ($foundAll) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_udiff_uassoc($array, ...$args) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_udiff_uassoc(): Argument #1 ($array) must be of type array');
    }
    if (count($args) < 3) {
        throw new \ArgumentCountError('array_udiff_uassoc() expects at least 4 arguments');
    }
    foreach ($args as $index => $other) {
        if ($index >= count($args) - 2) continue;
        if (!is_array($other)) {
            throw new TypeError('array_udiff_uassoc(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $keyCompare = array_pop($args);
    $valueCompare = array_pop($args);
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        $found = false;
        foreach ($args as $other) {
            foreach ($other as $ok => $ov) {
                if ($keyCompare($k, $ok) === 0 && $valueCompare($v, $ov) === 0) {
                    $found = true;
                    break;
                }
            }
            if ($found) break;
        }
        if (!$found) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_uintersect_uassoc($array, ...$args) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_uintersect_uassoc(): Argument #1 ($array) must be of type array');
    }
    if (count($args) < 3) {
        throw new \ArgumentCountError('array_uintersect_uassoc() expects at least 4 arguments');
    }
    foreach ($args as $index => $other) {
        if ($index >= count($args) - 2) continue;
        if (!is_array($other)) {
            throw new TypeError('array_uintersect_uassoc(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $keyCompare = array_pop($args);
    $valueCompare = array_pop($args);
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        $foundAll = true;
        foreach ($args as $other) {
            $found = false;
            foreach ($other as $ok => $ov) {
                if ($keyCompare($k, $ok) === 0 && $valueCompare($v, $ov) === 0) {
                    $found = true;
                    break;
                }
            }
            if (!$found) {
                $foundAll = false;
                break;
            }
        }
        if ($foundAll) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_udiff_assoc($array, ...$args) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_udiff_assoc(): Argument #1 ($array) must be of type array');
    }
    if (count($args) < 2) {
        throw new \ArgumentCountError('array_udiff_assoc() expects at least 3 arguments');
    }
    foreach ($args as $index => $other) {
        if ($index === count($args) - 1) continue;
        if (!is_array($other)) {
            throw new TypeError('array_udiff_assoc(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $valueCompare = array_pop($args);
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        $found = false;
        foreach ($args as $other) {
            if (array_key_exists($k, $other) && $valueCompare($v, $other[$k]) === 0) {
                $found = true;
                break;
            }
        }
        if (!$found) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_uintersect_assoc($array, ...$args) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_uintersect_assoc(): Argument #1 ($array) must be of type array');
    }
    if (count($args) < 2) {
        throw new \ArgumentCountError('array_uintersect_assoc() expects at least 3 arguments');
    }
    foreach ($args as $index => $other) {
        if ($index === count($args) - 1) continue;
        if (!is_array($other)) {
            throw new TypeError('array_uintersect_assoc(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $valueCompare = array_pop($args);
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        $foundAll = true;
        foreach ($args as $other) {
            if (!array_key_exists($k, $other) || $valueCompare($v, $other[$k]) !== 0) {
                $foundAll = false;
                break;
            }
        }
        if ($foundAll) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_diff_uassoc($array, ...$args) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_diff_uassoc(): Argument #1 ($array) must be of type array');
    }
    if (count($args) < 2) {
        throw new \ArgumentCountError('array_diff_uassoc() expects at least 3 arguments');
    }
    foreach ($args as $index => $other) {
        if ($index === count($args) - 1) continue;
        if (!is_array($other)) {
            throw new TypeError('array_diff_uassoc(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $keyCompare = array_pop($args);
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        $found = false;
        foreach ($args as $other) {
            if (!is_array($other)) continue;
            foreach ($other as $ok => $ov) {
                if ($keyCompare($k, $ok) === 0 && _aot_str_of($v) === _aot_str_of($ov)) { $found = true; break; }
            }
            if ($found) break;
        }
        if (!$found) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_intersect_uassoc($array, ...$args) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_intersect_uassoc(): Argument #1 ($array) must be of type array');
    }
    if (count($args) < 2) {
        throw new \ArgumentCountError('array_intersect_uassoc() expects at least 3 arguments');
    }
    foreach ($args as $index => $other) {
        if ($index === count($args) - 1) continue;
        if (!is_array($other)) {
            throw new TypeError('array_intersect_uassoc(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $keyCompare = array_pop($args);
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        $foundAll = true;
        foreach ($args as $other) {
            if (!is_array($other)) { $foundAll = false; break; }
            $found = false;
            foreach ($other as $ok => $ov) {
                if ($keyCompare($k, $ok) === 0 && _aot_str_of($v) === _aot_str_of($ov)) { $found = true; break; }
            }
            if (!$found) { $foundAll = false; break; }
        }
        if ($foundAll) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_diff_key($array, ...$arrays) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_diff_key(): Argument #1 ($array) must be of type array');
    }
    foreach ($arrays as $index => $other) {
        if (!is_array($other)) {
            throw new TypeError('array_diff_key(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $found = false;
        foreach ($arrays as $other) {
            if (!is_array($other)) continue;
            if (array_key_exists($k, $other)) { $found = true; break; }
        }
        if (!$found) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_intersect_key($array, ...$arrays) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_intersect_key(): Argument #1 ($array) must be of type array');
    }
    foreach ($arrays as $index => $other) {
        if (!is_array($other)) {
            throw new TypeError('array_intersect_key(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $foundAll = true;
        foreach ($arrays as $other) {
            if (!is_array($other) || !array_key_exists($k, $other)) { $foundAll = false; break; }
        }
        if ($foundAll) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_count_values($array) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_count_values(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $v) {
        if (is_int($v) || is_string($v)) {
            if (isset($out[$v])) $out[$v] = $out[$v] + 1;
            else $out[$v] = 1;
        }
    }
    return $out;
}

function array_column($array, $column_key, $index_key = null) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_column(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $row) {
        // PHP accepts both array rows and objects with accessible properties.
        // Keep the original row as the value when $column_key is null, while
        // using its public-property array for column and index lookup.
        $fields = $row;
        if (is_object($row)) $fields = get_object_vars($row);
        if (!is_array($fields)) continue;
        if ($column_key === null) $val = $row;
        elseif (array_key_exists($column_key, $fields)) $val = $fields[$column_key];
        else continue;
        if ($index_key !== null && array_key_exists($index_key, $fields)) {
            $out[$fields[$index_key]] = $val;
        } else {
            $out[] = $val;
        }
    }
    return $out;
}

function array_pad($array, $size, $value) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_pad(): Argument #1 ($array) must be of type array');
    }
    if ($size > 1048576 || $size < -1048576) {
        throw new ValueError('array_pad(): Argument #2 ($length) must not be greater than 1048576');
    }
    $keys = array_keys($array);
    $n = count($keys);
    $target = $size;
    if ($target < 0) $target = -$target;
    if ($target <= $n) return $array;
    $padCount = $target - $n;
    if ($size < 0) {
        for ($i = 0; $i < $padCount; $i = $i + 1) $out[] = $value;
    }
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $raw = __aot_array_raw_at($array, $i);
        if (is_int($k)) $out[] = $raw;
        else $out[$k] = $raw;
    }
    if ($size >= 0) {
        for ($i = 0; $i < $padCount; $i = $i + 1) $out[] = $value;
    }
    return $out;
}

function array_replace($array, ...$replacements) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_replace(): Argument #1 ($array) must be of type array');
    }
    {
        $keys = array_keys($array);
        $n = count($keys);
        for ($i = 0; $i < $n; $i = $i + 1) {
            $out = __aot_array_replace_raw($out, $keys[$i], __aot_array_raw_at($array, $i));
        }
    }
    foreach ($replacements as $index => $rep) {
        if (!is_array($rep)) {
            throw new TypeError('array_replace(): Argument #' . ($index + 2) . ' must be of type array');
        }
        $keys = array_keys($rep);
        $n = count($keys);
        for ($i = 0; $i < $n; $i = $i + 1) {
            $out = __aot_array_replace_raw($out, $keys[$i], __aot_array_raw_at($rep, $i));
        }
    }
    return $out;
}

function _aot_merge_recursive_two($a, $b) {
    $out = [];
    if (is_array($a)) {
        $ak = array_keys($a);
        $an = count($ak);
        for ($i = 0; $i < $an; $i = $i + 1) {
            $out[$ak[$i]] = __aot_array_raw_at($a, $i);
        }
    }
    if (!is_array($b)) return $out;
    $bk = array_keys($b);
    $bn = count($bk);
    for ($i = 0; $i < $bn; $i = $i + 1) {
        $k = $bk[$i];
        $v = $b[$k];
        $raw = __aot_array_raw_at($b, $i);
        if (is_int($k)) {
            $out[] = $raw;
        } elseif (!array_key_exists($k, $out)) {
            $out[$k] = $raw;
        } else {
            $old = $out[$k];
            if (is_array($old) && is_array($v)) {
                // The existing bucket may be a reference box. Recursive merge
                // creates a new array value and must detach the result bucket
                // instead of assigning through the caller's reference.
                $out = __aot_array_replace_raw($out, $k, _aot_merge_recursive_two($old, $v));
            } else {
                $comb = [];
                if (is_array($old)) {
                    $ok = array_keys($old);
                    $on = count($ok);
                    for ($j = 0; $j < $on; $j = $j + 1) $comb[] = __aot_array_raw_at($old, $j);
                } else {
                    $comb[] = __aot_array_raw_at($out, array_search($k, array_keys($out)));
                }
                if (is_array($v)) {
                    $vk = array_keys($v);
                    $vn = count($vk);
                    for ($j = 0; $j < $vn; $j = $j + 1) $comb[] = __aot_array_raw_at($v, $j);
                } else {
                    $comb[] = $raw;
                }
                // A conflicting key may already be a reference bucket. A normal
                // assignment would write the merged array through that box and
                // mutate the external alias; replace the bucket instead so the
                // original box remains reachable from the nested result.
                $out = __aot_array_replace_raw($out, $k, $comb);
            }
        }
    }
    return $out;
}

function array_merge_recursive(...$arrays) {
    $out = [];
    foreach ($arrays as $index => $arr) {
        if (!is_array($arr)) {
            throw new TypeError('array_merge_recursive(): Argument #' . ($index + 1) . ' must be of type array');
        }
        $out = _aot_merge_recursive_two($out, $arr);
    }
    return $out;
}

function _aot_replace_recursive_two($base, $rep) {
    if (!is_array($base)) $base = [];
    if (!is_array($rep)) return $base;
    $keys = array_keys($rep);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $rep[$k];
        if (is_array($v) && array_key_exists($k, $base) && is_array($base[$k])) {
            $base = __aot_array_replace_raw($base, $k, _aot_replace_recursive_two($base[$k], $v));
        } else {
            $base = __aot_array_replace_raw($base, $k, __aot_array_raw_at($rep, $i));
        }
    }
    return $base;
}

function array_replace_recursive($array, ...$replacements) {
    if (!is_array($array)) {
        throw new TypeError('array_replace_recursive(): Argument #1 ($array) must be of type array');
    }
    $out = $array;
    foreach ($replacements as $index => $rep) {
        if (!is_array($rep)) {
            throw new TypeError('array_replace_recursive(): Argument #' . ($index + 2) . ' must be of type array');
        }
        $out = _aot_replace_recursive_two($out, $rep);
    }
    return $out;
}

function array_diff_assoc($array, ...$arrays) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_diff_assoc(): Argument #1 ($array) must be of type array');
    }
    foreach ($arrays as $index => $other) {
        if (!is_array($other)) {
            throw new TypeError('array_diff_assoc(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        $found = false;
        $sv = _aot_str_of($v);
        foreach ($arrays as $other) {
            if (!is_array($other)) continue;
            if (array_key_exists($k, $other) && _aot_str_of($other[$k]) === $sv) { $found = true; break; }
        }
        if (!$found) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_intersect_assoc($array, ...$arrays) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_intersect_assoc(): Argument #1 ($array) must be of type array');
    }
    foreach ($arrays as $index => $other) {
        if (!is_array($other)) {
            throw new TypeError('array_intersect_assoc(): Argument #' . ($index + 2) . ' must be of type array');
        }
    }
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        $v = $array[$k];
        $ok = true;
        $sv = _aot_str_of($v);
        foreach ($arrays as $other) {
            if (!is_array($other) || !array_key_exists($k, $other) || _aot_str_of($other[$k]) !== $sv) { $ok = false; break; }
        }
        if ($ok) $out[$k] = __aot_array_raw_at($array, $i);
    }
    return $out;
}

function array_change_key_case($array, $case = 0) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_change_key_case(): Argument #1 ($array) must be of type array');
    }
    if ($case !== 0 && $case !== 1) {
        throw new ValueError('array_change_key_case(): Argument #2 ($case) must be either CASE_LOWER or CASE_UPPER');
    }
    $keys = array_keys($array);
    $n = count($keys);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $k = $keys[$i];
        if (is_string($k)) {
            if ($case === 1) $nk = strtoupper($k);
            else $nk = strtolower($k);
        } else {
            $nk = $k;
        }
        $out = __aot_array_replace_raw($out, $nk, __aot_array_raw_at($array, $i));
    }
    return $out;
}

function array_is_list($array) {
    if (!is_array($array)) {
        throw new TypeError('array_is_list(): Argument #1 ($array) must be of type array');
    }
    $i = 0;
    foreach ($array as $k => $v) {
        if ($k !== $i) return false;
        $i = $i + 1;
    }
    return true;
}

function _aot_sort_cmp($a, $b, $flags) {
    $fold = ($flags & 8) !== 0;
    $mode = $flags & 7;
    if ($mode === 1) {
        $ia = intval($a);
        $ib = intval($b);
        if ($ia < $ib) return -1;
        if ($ia > $ib) return 1;
        return 0;
    }
    if ($mode === 2 || $mode === 5) {
        $sa = _aot_str_of($a);
        $sb = _aot_str_of($b);
        if ($fold) {
            $sa = strtolower($sa);
            $sb = strtolower($sb);
        }
        return strcmp($sa, $sb);
    }
    if ($mode === 6) {
        return _aot_natcmp($a, $b, $fold);
    }
    if (_aot_loose_eq($a, $b)) return 0;
    if ($a < $b) return -1;
    return 1;
}

function _aot_sort_cmp_keys($a, $b, $flags) {
    $fold = ($flags & 8) !== 0;
    $mode = $flags & 7;
    if ($mode === 1) {
        $ia = intval($a);
        $ib = intval($b);
        if ($ia < $ib) return -1;
        if ($ia > $ib) return 1;
        return 0;
    }
    if ($mode === 6) return _aot_natcmp($a, $b, $fold);
    // SORT_REGULAR (0): PHP compares integer keys numerically and string
    // keys lexicographically. Comparing every key as a string sorted numeric
    // ids like 1,10,2,... and broke ksort() callers such as the compiler's
    // class-id-ordered vtable builder.
    if ($mode === 0) {
        if (is_int($a) && is_int($b)) {
            if ($a < $b) return -1;
            if ($a > $b) return 1;
            return 0;
        }
        if (is_string($a) && is_string($b)) {
            return strcmp($a, $b);
        }
        if (is_numeric($a) && is_numeric($b)) {
            $fa = floatval($a);
            $fb = floatval($b);
            if ($fa < $fb) return -1;
            if ($fa > $fb) return 1;
            return 0;
        }
    }
    $sa = _aot_str_of($a);
    $sb = _aot_str_of($b);
    if ($fold && ($mode === 2 || $mode === 5)) {
        $sa = strtolower($sa);
        $sb = strtolower($sb);
    }
    return strcmp($sa, $sb);
}

function sort(&$array, $flags = 0) {
    if (!is_array($array)) return false;
    $keys = array_keys($array);
    $vals = array_values($array);
    $n = count($vals);
    for ($i = 0; $i < $n; $i = $i + 1) {
        for ($j = 0; $j + 1 < $n - $i; $j = $j + 1) {
            if (_aot_sort_cmp($vals[$j], $vals[$j + 1], $flags) > 0) {
                $t = __aot_array_raw_at($vals, $j);
                $vals[$j] = __aot_array_raw_at($vals, $j + 1);
                $vals[$j + 1] = $t;
            }
        }
    }
    foreach ($keys as $k) unset($array[$k]);
    for ($i = 0; $i < $n; $i = $i + 1) $array[$i] = __aot_array_raw_at($vals, $i);
    return true;
}

function rsort(&$array, $flags = 0) {
    if (!is_array($array)) return false;
    $keys = array_keys($array);
    $vals = array_values($array);
    $n = count($vals);
    for ($i = 0; $i < $n; $i = $i + 1) {
        for ($j = 0; $j + 1 < $n - $i; $j = $j + 1) {
            if (_aot_sort_cmp($vals[$j], $vals[$j + 1], $flags) < 0) {
                $t = __aot_array_raw_at($vals, $j);
                $vals[$j] = __aot_array_raw_at($vals, $j + 1);
                $vals[$j + 1] = $t;
            }
        }
    }
    foreach ($keys as $k) unset($array[$k]);
    for ($i = 0; $i < $n; $i = $i + 1) $array[$i] = __aot_array_raw_at($vals, $i);
    return true;
}

function asort(&$array, $flags = 0) {
    if (!is_array($array)) return false;
    $keys = array_keys($array);
    $vals = array_values($array);
    $n = count($vals);
    for ($i = 0; $i < $n; $i = $i + 1) {
        for ($j = 0; $j + 1 < $n - $i; $j = $j + 1) {
            if (_aot_sort_cmp($vals[$j], $vals[$j + 1], $flags) > 0) {
                $tv = __aot_array_raw_at($vals, $j);
                $vals[$j] = __aot_array_raw_at($vals, $j + 1);
                $vals[$j + 1] = $tv;
                $tk = $keys[$j];
                $keys[$j] = $keys[$j + 1];
                $keys[$j + 1] = $tk;
            }
        }
    }
    $oldKeys = array_keys($array);
    foreach ($oldKeys as $k) unset($array[$k]);
    for ($i = 0; $i < $n; $i = $i + 1) $array[$keys[$i]] = __aot_array_raw_at($vals, $i);
    return true;
}

function arsort(&$array, $flags = 0) {
    if (!is_array($array)) return false;
    $keys = array_keys($array);
    $vals = array_values($array);
    $n = count($vals);
    for ($i = 0; $i < $n; $i = $i + 1) {
        for ($j = 0; $j + 1 < $n - $i; $j = $j + 1) {
            if (_aot_sort_cmp($vals[$j], $vals[$j + 1], $flags) < 0) {
                $tv = __aot_array_raw_at($vals, $j);
                $vals[$j] = __aot_array_raw_at($vals, $j + 1);
                $vals[$j + 1] = $tv;
                $tk = $keys[$j];
                $keys[$j] = $keys[$j + 1];
                $keys[$j + 1] = $tk;
            }
        }
    }
    $oldKeys = array_keys($array);
    foreach ($oldKeys as $k) unset($array[$k]);
    for ($i = 0; $i < $n; $i = $i + 1) $array[$keys[$i]] = __aot_array_raw_at($vals, $i);
    return true;
}

function ksort(&$array, $flags = 0) {
    if (!is_array($array)) return false;
    $keys = array_keys($array);
    $vals = array_values($array);
    $n = count($vals);
    for ($i = 0; $i < $n; $i = $i + 1) {
        for ($j = 0; $j + 1 < $n - $i; $j = $j + 1) {
            if (_aot_sort_cmp_keys($keys[$j], $keys[$j + 1], $flags) > 0) {
                $tk = $keys[$j];
                $keys[$j] = $keys[$j + 1];
                $keys[$j + 1] = $tk;
                $tv = __aot_array_raw_at($vals, $j);
                $vals[$j] = __aot_array_raw_at($vals, $j + 1);
                $vals[$j + 1] = $tv;
            }
        }
    }
    $oldKeys = array_keys($array);
    foreach ($oldKeys as $k) unset($array[$k]);
    for ($i = 0; $i < $n; $i = $i + 1) $array[$keys[$i]] = __aot_array_raw_at($vals, $i);
    return true;
}

function krsort(&$array, $flags = 0) {
    if (!is_array($array)) return false;
    $keys = array_keys($array);
    $vals = array_values($array);
    $n = count($vals);
    for ($i = 0; $i < $n; $i = $i + 1) {
        for ($j = 0; $j + 1 < $n - $i; $j = $j + 1) {
            if (_aot_sort_cmp_keys($keys[$j], $keys[$j + 1], $flags) < 0) {
                $tk = $keys[$j];
                $keys[$j] = $keys[$j + 1];
                $keys[$j + 1] = $tk;
                $tv = __aot_array_raw_at($vals, $j);
                $vals[$j] = __aot_array_raw_at($vals, $j + 1);
                $vals[$j + 1] = $tv;
            }
        }
    }
    $oldKeys = array_keys($array);
    foreach ($oldKeys as $k) unset($array[$k]);
    for ($i = 0; $i < $n; $i = $i + 1) $array[$keys[$i]] = __aot_array_raw_at($vals, $i);
    return true;
}

function usort(&$array, $callback) {
    if (!is_array($array)) return false;
    $keys = array_keys($array);
    $vals = array_values($array);
    $n = count($vals);
    for ($i = 0; $i < $n; $i = $i + 1) {
        for ($j = 0; $j + 1 < $n - $i; $j = $j + 1) {
            if ($callback($vals[$j], $vals[$j + 1]) > 0) {
                $t = __aot_array_raw_at($vals, $j);
                $vals[$j] = __aot_array_raw_at($vals, $j + 1);
                $vals[$j + 1] = $t;
            }
        }
    }
    foreach ($keys as $k) unset($array[$k]);
    for ($i = 0; $i < $n; $i = $i + 1) $array[$i] = __aot_array_raw_at($vals, $i);
    return true;
}

function _aot_print_r_fmt($value, $indent) {
    if (is_array($value)) {
        $out = "Array\n" . str_repeat(' ', $indent) . "(\n";
        foreach ($value as $k => $v) {
            $out = $out . str_repeat(' ', $indent + 4) . '[' . $k . '] => '
                . _aot_print_r_fmt($v, $indent + 8) . "\n";
        }
        $out = $out . str_repeat(' ', $indent) . ")\n";
        return $out;
    }
    if ($value === null) return '';
    if ($value === true) return '1';
    if ($value === false) return '';
    if (is_string($value) || is_int($value)) return '' . $value;
    if (is_object($value)) return 'Object';
    return '' . $value;
}

function print_r($value, $return = false) {
    $out = _aot_print_r_fmt($value, 0);
    if ($return) return $out;
    echo $out;
    return true;
}

// ---------------------------------------------------------------------------
// Additional string helpers
// ---------------------------------------------------------------------------
function substr_compare($haystack, $needle, $offset, $length = null, $case_insensitive = false) {
    if (!is_string($haystack)) $haystack = '' . $haystack;
    if (!is_string($needle)) $needle = '' . $needle;
    $hl = strlen($haystack);
    if ($offset < 0) $offset = $hl + $offset;
    if ($offset < 0 || $offset > $hl) return false;
    if ($length !== null && $length < 0) return false;
    if ($case_insensitive) {
        $haystack = strtolower($haystack);
        $needle = strtolower($needle);
    }
    $avail = $hl - $offset;
    $nl = strlen($needle);
    if ($length === null) {
        $len1 = $avail;
    } else {
        $len1 = $length;
        if ($len1 > $avail) $len1 = $avail;
    }
    $cmpLen = $len1;
    if ($nl < $cmpLen) $cmpLen = $nl;
    for ($i = 0; $i < $cmpLen; $i = $i + 1) {
        $a = ord($haystack[$offset + $i]);
        $b = ord($needle[$i]);
        if ($a < $b) return -1;
        if ($a > $b) return 1;
    }
    if ($length === null) return $len1 - $nl;
    if ($len1 > $nl) return $len1 - $nl;
    return 0;
}

function strrchr($haystack, $needle) {
    if (!is_string($haystack)) $haystack = '' . $haystack;
    if (!is_string($needle)) $needle = '' . $needle;
    if ($needle === '') return false;
    $p = strrpos($haystack, $needle);
    if ($p === false) return false;
    return substr($haystack, $p);
}

function stristr($haystack, $needle, $before_needle = false) {
    if (!is_string($haystack)) $haystack = '' . $haystack;
    if (!is_string($needle)) $needle = '' . $needle;
    if ($needle === '') return $haystack;
    $p = stripos($haystack, $needle);
    if ($p === false) return false;
    if ($before_needle) return substr($haystack, 0, $p);
    return substr($haystack, $p);
}

function strchr($haystack, $needle, $before_needle = false) {
    return strstr($haystack, $needle, $before_needle);
}

// ---------------------------------------------------------------------------
// Additional array helpers: splice, natural sort, user-key sorts
// ---------------------------------------------------------------------------
function array_splice(&$array, $offset, $length = null, $replacement = []) {
    $removed = [];
    if (!is_array($array)) {
        throw new TypeError('array_splice(): Argument #1 ($array) must be of type array');
    }
    $keys = array_keys($array);
    $vals = array_values($array);
    $n = count($vals);
    if ($offset < 0) $offset = $n + $offset;
    if ($offset < 0) $offset = 0;
    if ($offset > $n) $offset = $n;
    if ($length === null) {
        $length = $n - $offset;
    } else {
        if ($length < 0) $length = ($n - $offset) + $length;
        if ($length < 0) $length = 0;
    }
    $end = $offset + $length;
    if ($end > $n) $end = $n;
    // array_values() walks buckets in insertion order and transfers raw
    // bucket payloads, including references, regardless of the original keys.
    // array_splice() discards replacement keys but must retain their values.
    $rep = [];
    if (is_array($replacement)) {
        $rep = array_values($replacement);
    } else {
        $rep[] = $replacement;
    }
    $newKeys = [];
    $newVals = [];
    $nextInt = 0;
    for ($i = 0; $i < $offset; $i = $i + 1) {
        if (is_int($keys[$i])) {
            $newKeys[] = $nextInt;
            $nextInt = $nextInt + 1;
        } else {
            $newKeys[] = $keys[$i];
        }
        $newVals[] = __aot_array_raw_at($vals, $i);
    }
    $repCount = count($rep);
    for ($ri = 0; $ri < $repCount; $ri = $ri + 1) {
        $newKeys[] = $nextInt;
        $nextInt = $nextInt + 1;
        // Read the raw bucket so a reference supplied by the replacement
        // array remains a reference in the spliced result.
        $newVals[] = __aot_array_raw_at($rep, $ri);
    }
    for ($i = $end; $i < $n; $i = $i + 1) {
        if (is_int($keys[$i])) {
            $newKeys[] = $nextInt;
            $nextInt = $nextInt + 1;
        } else {
            $newKeys[] = $keys[$i];
        }
        $newVals[] = __aot_array_raw_at($vals, $i);
    }
    $rnext = 0;
    for ($i = $offset; $i < $end; $i = $i + 1) {
        if (is_int($keys[$i])) {
            $removed[$rnext] = __aot_array_raw_at($vals, $i);
            $rnext = $rnext + 1;
        } else {
            $removed[$keys[$i]] = __aot_array_raw_at($vals, $i);
        }
    }
    foreach ($keys as $k) unset($array[$k]);
    $cnt = count($newKeys);
    for ($i = 0; $i < $cnt; $i = $i + 1) {
        $array[$newKeys[$i]] = __aot_array_raw_at($newVals, $i);
    }
    return $removed;
}

function _aot_nat_sort(&$array, $fold) {
    if (!is_array($array)) return false;
    $keys = array_keys($array);
    $vals = array_values($array);
    $n = count($vals);
    for ($i = 0; $i < $n; $i = $i + 1) {
        for ($j = 0; $j + 1 < $n - $i; $j = $j + 1) {
            if (_aot_natcmp($vals[$j], $vals[$j + 1], $fold) > 0) {
                $tv = __aot_array_raw_at($vals, $j);
                $vals[$j] = __aot_array_raw_at($vals, $j + 1);
                $vals[$j + 1] = $tv;
                $tk = $keys[$j];
                $keys[$j] = $keys[$j + 1];
                $keys[$j + 1] = $tk;
            }
        }
    }
    $oldKeys = array_keys($array);
    foreach ($oldKeys as $k) unset($array[$k]);
    for ($i = 0; $i < $n; $i = $i + 1) $array[$keys[$i]] = __aot_array_raw_at($vals, $i);
    return true;
}

function natsort(&$array) {
    return _aot_nat_sort($array, false);
}

function natcasesort(&$array) {
    return _aot_nat_sort($array, true);
}

function uasort(&$array, $callback) {
    if (!is_array($array)) return false;
    $keys = array_keys($array);
    $vals = array_values($array);
    $n = count($vals);
    for ($i = 0; $i < $n; $i = $i + 1) {
        for ($j = 0; $j + 1 < $n - $i; $j = $j + 1) {
            if ($callback($vals[$j], $vals[$j + 1]) > 0) {
                $tv = __aot_array_raw_at($vals, $j);
                $vals[$j] = __aot_array_raw_at($vals, $j + 1);
                $vals[$j + 1] = $tv;
                $tk = $keys[$j];
                $keys[$j] = $keys[$j + 1];
                $keys[$j + 1] = $tk;
            }
        }
    }
    $oldKeys = array_keys($array);
    foreach ($oldKeys as $k) unset($array[$k]);
    for ($i = 0; $i < $n; $i = $i + 1) $array[$keys[$i]] = __aot_array_raw_at($vals, $i);
    return true;
}

function uksort(&$array, $callback) {
    if (!is_array($array)) return false;
    $keys = array_keys($array);
    $vals = array_values($array);
    $n = count($vals);
    for ($i = 0; $i < $n; $i = $i + 1) {
        for ($j = 0; $j + 1 < $n - $i; $j = $j + 1) {
            if ($callback($keys[$j], $keys[$j + 1]) > 0) {
                $tk = $keys[$j];
                $keys[$j] = $keys[$j + 1];
                $keys[$j + 1] = $tk;
                $tv = __aot_array_raw_at($vals, $j);
                $vals[$j] = __aot_array_raw_at($vals, $j + 1);
                $vals[$j + 1] = $tv;
            }
        }
    }
    $oldKeys = array_keys($array);
    foreach ($oldKeys as $k) unset($array[$k]);
    for ($i = 0; $i < $n; $i = $i + 1) $array[$keys[$i]] = __aot_array_raw_at($vals, $i);
    return true;
}

// ---------------------------------------------------------------------------
// Debugging helpers: var_dump / var_export (scalars and arrays accurately;
// objects are summarised without enumerating properties)
// ---------------------------------------------------------------------------
function _aot_var_dump_fmt($value, $indent) {
    $pad = str_repeat(' ', $indent);
    if (is_array($value)) {
        $out = $pad . 'array(' . count($value) . ") {\n";
        $kp = str_repeat(' ', $indent + 2);
        foreach ($value as $k => $v) {
            if (is_int($k)) $out = $out . $kp . '[' . $k . "]=>\n";
            else $out = $out . $kp . '["' . $k . "\"]=>\n";
            $out = $out . _aot_var_dump_fmt($v, $indent + 2);
        }
        return $out . $pad . "}\n";
    }
    if (is_int($value)) return $pad . 'int(' . $value . ")\n";
    if (is_float($value)) return $pad . 'float(' . $value . ")\n";
    if (is_string($value)) return $pad . 'string(' . strlen($value) . ') "' . $value . "\"\n";
    if ($value === true) return $pad . "bool(true)\n";
    if ($value === false) return $pad . "bool(false)\n";
    if ($value === null) return $pad . "NULL\n";
    if (is_object($value)) {
        $cn = __aot_class_name($value);
        if ($cn === false || $cn === null) $cn = 'Closure';
        return $pad . 'object(' . $cn . ")#1 (0) {\n" . $pad . "}\n";
    }
    return $pad . gettype($value) . '(' . $value . ")\n";
}

function var_dump(...$values) {
    foreach ($values as $v) print _aot_var_dump_fmt($v, 0);
    return null;
}

function _aot_export_str($s) {
    if (!is_string($s)) $s = '' . $s;
    $out = "'";
    $n = strlen($s);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $ch = $s[$i];
        if ($ch === '\\') $out = $out . '\\\\';
        elseif ($ch === "'") $out = $out . "\\'";
        else $out = $out . $ch;
    }
    return $out . "'";
}

function _aot_var_export($value, $indent) {
    if (is_array($value)) {
        $out = "array (\n";
        $pad = str_repeat(' ', $indent + 2);
        foreach ($value as $k => $v) {
            $out = $out . $pad;
            if (is_int($k)) $out = $out . $k . ' => ';
            else $out = $out . _aot_export_str('' . $k) . ' => ';
            if (is_array($v)) {
                $out = $out . "\n" . $pad . _aot_var_export($v, $indent + 2) . ",\n";
            } else {
                $out = $out . _aot_var_export($v, $indent + 2) . ",\n";
            }
        }
        return $out . str_repeat(' ', $indent) . ')';
    }
    if ($value === null) return 'NULL';
    if ($value === true) return 'true';
    if ($value === false) return 'false';
    if (is_int($value)) return '' . $value;
    if (is_float($value)) {
        if ($value != $value) return 'NAN';
        $fs = '' . $value;
        if ($fs === 'INF' || $fs === '-INF') return $fs;
        if ($fs === '-0') return '-0.0';
        if (strpos($fs, '.') === false && strpos($fs, 'E') === false) return $fs . '.0';
        return $fs;
    }
    if (is_string($value)) return _aot_export_str($value);
    if (is_object($value)) {
        $cn = __aot_class_name($value);
        if ($cn === false || $cn === null) $cn = 'Closure';
        return $cn . "::__set_state(array(\n" . str_repeat(' ', $indent + 2) . '))';
    }
    return 'NULL';
}

function var_export($value, $return = false) {
    $out = _aot_var_export($value, 0);
    if ($return) return $out;
    print $out;
    return null;
}

// ---------------------------------------------------------------------------
// Object vars / JSON / encoding / extra string helpers
// ---------------------------------------------------------------------------
function get_object_vars($obj) {
    if (!is_object($obj)) return null;
    if (__aot_type_of($obj) === 6) return [];
    return __aot_object_vars($obj);
}

function _aot_json_hex2($n) {
    $d = '0123456789abcdef';
    return $d[($n >> 4) & 15] . $d[$n & 15];
}

function _aot_json_hex4($n) {
    $d = '0123456789abcdef';
    return $d[($n >> 12) & 15] . $d[($n >> 8) & 15] . $d[($n >> 4) & 15] . $d[$n & 15];
}

function _aot_json_str($s, $flags) {
    if (!is_string($s)) $s = '' . $s;
    $unescSlash = (($flags & 64) === 64);
    $unescUni = (($flags & 256) === 256);
    $out = '"';
    $n = strlen($s);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = $s[$i];
        $o = ord($c);
        if ($c === '"') $out = $out . '\\"';
        elseif ($c === '\\') $out = $out . '\\\\';
        elseif ($o === 8) $out = $out . '\\b';
        elseif ($o === 12) $out = $out . '\\f';
        elseif ($o === 10) $out = $out . '\\n';
        elseif ($o === 13) $out = $out . '\\r';
        elseif ($o === 9) $out = $out . '\\t';
        elseif ($o < 32) $out = $out . '\\u00' . _aot_json_hex2($o);
        elseif ($c === '/' && !$unescSlash) $out = $out . '\\/';
        elseif ($o < 128) $out = $out . $c;
        elseif ($unescUni) $out = $out . $c;
        else {
            $cp = 0;
            $need = 0;
            if ($o >= 240 && $o <= 247) { $cp = $o & 7; $need = 3; }
            elseif ($o >= 224 && $o <= 239) { $cp = $o & 15; $need = 2; }
            elseif ($o >= 192 && $o <= 223) { $cp = $o & 31; $need = 1; }
            else { $out = $out . '\\ufffd'; continue; }
            if ($i + $need >= $n) { $out = $out . '\\ufffd'; continue; }
            $valid = true;
            for ($j = 1; $j <= $need; $j = $j + 1) {
                $o2 = ord($s[$i + $j]);
                if (($o2 & 192) !== 128) { $valid = false; break; }
                $cp = ($cp << 6) | ($o2 & 63);
            }
            if (!$valid) { $out = $out . '\\ufffd'; continue; }
            $i = $i + $need;
            if ($cp >= 65536) {
                $v = $cp - 65536;
                $hi = 55296 + ($v >> 10);
                $lo = 56320 + ($v & 1023);
                $out = $out . '\\u' . _aot_json_hex4($hi) . '\\u' . _aot_json_hex4($lo);
            } else {
                $out = $out . '\\u' . _aot_json_hex4($cp);
            }
        }
    }
    return $out . '"';
}

function _aot_json_indent($depth) {
    return str_repeat('    ', $depth);
}

function _aot_json_enc_obj($arr, $flags, $depth) {
    $pretty = (($flags & 128) === 128);
    $out = '{';
    $first = true;
    foreach ($arr as $k => $v) {
        if (!$first) $out = $out . ',';
        if ($pretty) $out = $out . "\n" . _aot_json_indent($depth + 1);
        $first = false;
        if (is_int($k)) $k = '' . $k;
        $out = $out . _aot_json_str($k, $flags) . ($pretty ? ': ' : ':') . _aot_json_val($v, $flags, $depth + 1);
    }
    if ($pretty && !$first) $out = $out . "\n" . _aot_json_indent($depth);
    return $out . '}';
}

function _aot_json_val($v, $flags, $depth) {
    if ($v === null) return 'null';
    if ($v === true) return 'true';
    if ($v === false) return 'false';
    if (is_int($v)) return '' . $v;
    if (is_float($v)) {
        $fs = '' . $v;
        if (strpos($fs, 'E') !== false) $fs = str_replace('E', 'e', $fs);
        return $fs;
    }
    if (is_string($v)) return _aot_json_str($v, $flags);
    if (is_array($v)) {
        if ((($flags & 16) === 16) || !array_is_list($v)) {
            return _aot_json_enc_obj($v, $flags, $depth);
        }
        $pretty = (($flags & 128) === 128);
        $out = '[';
        $first = true;
        foreach ($v as $item) {
            if (!$first) $out = $out . ',';
            if ($pretty) $out = $out . "\n" . _aot_json_indent($depth + 1);
            $first = false;
            $out = $out . _aot_json_val($item, $flags, $depth + 1);
        }
        if ($pretty && !$first) $out = $out . "\n" . _aot_json_indent($depth);
        return $out . ']';
    }
    if (is_object($v)) {
        if (__aot_type_of($v) === 6) return '{}';
        $vars = __aot_object_vars($v);
        if (!is_array($vars)) $vars = [];
        return _aot_json_enc_obj($vars, $flags, $depth);
    }
    return 'null';
}

function _aot_json_all_finite($v) {
    if (is_float($v)) {
        if ($v != $v) return false;
        if ($v * 0.0 != $v * 0.0) return false;
        return true;
    }
    if (is_array($v)) {
        foreach ($v as $x) {
            if (!_aot_json_all_finite($x)) return false;
        }
        return true;
    }
    if (is_object($v)) {
        if (__aot_type_of($v) === 6) return true;
        $vs = __aot_object_vars($v);
        if (is_array($vs)) {
            foreach ($vs as $x) {
                if (!_aot_json_all_finite($x)) return false;
            }
        }
        return true;
    }
    return true;
}
function json_encode($value, $flags = 0, $depth = 512) {
    if (!_aot_json_all_finite($value)) return false;
    return _aot_json_val($value, $flags, 0);
}

function _aot_json_ws($s, &$i) {
    $n = strlen($s);
    while ($i < $n) {
        $c = $s[$i];
        if ($c === ' ' || $c === "\n" || $c === "\r" || $c === "\t") $i = $i + 1;
        else break;
    }
}

function _aot_hex_digit($c) {
    $o = ord($c);
    if ($o >= 48 && $o <= 57) return $o - 48;
    if ($o >= 65 && $o <= 70) return $o - 55;
    if ($o >= 97 && $o <= 102) return $o - 87;
    return -1;
}

function _aot_utf8_chr($cp) {
    if ($cp < 128) return chr($cp);
    if ($cp < 2048) return chr(192 + ($cp >> 6)) . chr(128 + ($cp & 63));
    if ($cp < 65536) return chr(224 + ($cp >> 12)) . chr(128 + (($cp >> 6) & 63)) . chr(128 + ($cp & 63));
    return chr(240 + ($cp >> 18)) . chr(128 + (($cp >> 12) & 63)) . chr(128 + (($cp >> 6) & 63)) . chr(128 + ($cp & 63));
}

function _aot_json_parse_string($s, &$i, &$ok) {
    $n = strlen($s);
    $i = $i + 1;
    $out = '';
    while ($i < $n) {
        $c = $s[$i];
        if ($c === '"') { $i = $i + 1; return $out; }
        if ($c === '\\') {
            $i = $i + 1;
            if ($i >= $n) { $ok = false; return null; }
            $e = $s[$i];
            $i = $i + 1;
            if ($e === '"') $out = $out . '"';
            elseif ($e === '\\') $out = $out . '\\';
            elseif ($e === '/') $out = $out . '/';
            elseif ($e === 'b') $out = $out . chr(8);
            elseif ($e === 'f') $out = $out . chr(12);
            elseif ($e === 'n') $out = $out . "\n";
            elseif ($e === 'r') $out = $out . "\r";
            elseif ($e === 't') $out = $out . "\t";
            elseif ($e === 'u') {
                if ($i + 4 > $n) { $ok = false; return null; }
                $h = substr($s, $i, 4);
                $cp = 0;
                for ($j = 0; $j < 4; $j = $j + 1) {
                    $d = _aot_hex_digit($h[$j]);
                    if ($d < 0) { $ok = false; return null; }
                    $cp = ($cp << 4) | $d;
                }
                $i = $i + 4;
                if ($cp >= 55296 && $cp <= 56319 && $i + 6 <= $n && $s[$i] === '\\' && $s[$i + 1] === 'u') {
                    $h2 = substr($s, $i + 2, 4);
                    $lo = 0;
                    for ($j = 0; $j < 4; $j = $j + 1) {
                        $d = _aot_hex_digit($h2[$j]);
                        if ($d < 0) { $lo = -1; break; }
                        $lo = ($lo << 4) | $d;
                    }
                    if ($lo >= 56320 && $lo <= 57343) {
                        $cp = 65536 + (($cp - 55296) << 10) + ($lo - 56320);
                        $i = $i + 6;
                    }
                }
                $out = $out . _aot_utf8_chr($cp);
            } else {
                $ok = false;
                return null;
            }
        } elseif (ord($c) < 32) {
            $ok = false;
            return null;
        } else {
            $out = $out . $c;
            $i = $i + 1;
        }
    }
    $ok = false;
    return null;
}

function _aot_json_parse_number($s, &$i, &$ok) {
    $n = strlen($s);
    $start = $i;
    if ($i < $n && $s[$i] === '-') $i = $i + 1;
    $intStart = $i;
    while ($i < $n && $s[$i] >= '0' && $s[$i] <= '9') $i = $i + 1;
    $digits = substr($s, $intStart, $i - $intStart);
    if (strlen($digits) === 0 || (strlen($digits) > 1 && $digits[0] === '0')) { $ok = false; return null; }
    $isFloat = false;
    if ($i < $n && $s[$i] === '.') {
        $isFloat = true;
        $i = $i + 1;
        $fracStart = $i;
        while ($i < $n && $s[$i] >= '0' && $s[$i] <= '9') $i = $i + 1;
        if ($i === $fracStart) { $ok = false; return null; }
    }
    if ($i < $n && ($s[$i] === 'e' || $s[$i] === 'E')) {
        $isFloat = true;
        $i = $i + 1;
        if ($i < $n && ($s[$i] === '+' || $s[$i] === '-')) $i = $i + 1;
        $expStart = $i;
        while ($i < $n && $s[$i] >= '0' && $s[$i] <= '9') $i = $i + 1;
        if ($i === $expStart) { $ok = false; return null; }
    }
    $tok = substr($s, $start, $i - $start);
    if ($isFloat) return (float)$tok;
    if (strlen($tok) > 18) return (float)$tok;
    return intval($tok);
}

function _aot_json_parse($s, &$i, &$ok) {
    _aot_json_ws($s, $i);
    $n = strlen($s);
    if ($i >= $n) { $ok = false; return null; }
    $c = $s[$i];
    if ($c === '{') {
        $i = $i + 1;
        $arr = [];
        _aot_json_ws($s, $i);
        if ($i < $n && $s[$i] === '}') { $i = $i + 1; return $arr; }
        while ($ok) {
            _aot_json_ws($s, $i);
            if ($i >= $n || $s[$i] !== '"') { $ok = false; break; }
            $key = _aot_json_parse_string($s, $i, $ok);
            if (!$ok) break;
            _aot_json_ws($s, $i);
            if ($i >= $n || $s[$i] !== ':') { $ok = false; break; }
            $i = $i + 1;
            $val = _aot_json_parse($s, $i, $ok);
            if (!$ok) break;
            $arr[$key] = $val;
            _aot_json_ws($s, $i);
            if ($i >= $n) { $ok = false; break; }
            $ch = $s[$i];
            if ($ch === ',') { $i = $i + 1; continue; }
            if ($ch === '}') { $i = $i + 1; return $arr; }
            $ok = false;
            break;
        }
        return $arr;
    }
    if ($c === '[') {
        $i = $i + 1;
        $arr = [];
        _aot_json_ws($s, $i);
        if ($i < $n && $s[$i] === ']') { $i = $i + 1; return $arr; }
        while ($ok) {
            $val = _aot_json_parse($s, $i, $ok);
            if (!$ok) break;
            $arr[] = $val;
            _aot_json_ws($s, $i);
            if ($i >= $n) { $ok = false; break; }
            $ch = $s[$i];
            if ($ch === ',') { $i = $i + 1; continue; }
            if ($ch === ']') { $i = $i + 1; return $arr; }
            $ok = false;
            break;
        }
        return $arr;
    }
    if ($c === '"') return _aot_json_parse_string($s, $i, $ok);
    if (substr($s, $i, 4) === 'true') { $i = $i + 4; return true; }
    if (substr($s, $i, 5) === 'false') { $i = $i + 5; return false; }
    if (substr($s, $i, 4) === 'null') { $i = $i + 4; return null; }
    if ($c === '-' || ($c >= '0' && $c <= '9')) return _aot_json_parse_number($s, $i, $ok);
    $ok = false;
    return null;
}

function json_decode($json, $associative = null, $depth = 512, $flags = 0) {
    if (!is_string($json)) return null;
    $i = 0;
    $ok = true;
    $val = _aot_json_parse($json, $i, $ok);
    if (!$ok) return null;
    _aot_json_ws($json, $i);
    if ($i < strlen($json)) return null;
    return $val;
}

function json_validate($json, $depth = 512, $flags = 0) {
    if (!is_string($json)) return false;
    if ($depth < 1) return false;
    $i = 0;
    $ok = true;
    _aot_json_parse($json, $i, $ok);
    if (!$ok) return false;
    _aot_json_ws($json, $i);
    return $i === strlen($json);
}

function base64_encode($s) {
    if (!is_string($s)) $s = '' . $s;
    $tbl = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    $out = '';
    $n = strlen($s);
    $i = 0;
    while ($i + 3 <= $n) {
        $b0 = ord($s[$i]);
        $b1 = ord($s[$i + 1]);
        $b2 = ord($s[$i + 2]);
        $out = $out . $tbl[$b0 >> 2] . $tbl[(($b0 & 3) << 4) | ($b1 >> 4)] . $tbl[(($b1 & 15) << 2) | ($b2 >> 6)] . $tbl[$b2 & 63];
        $i = $i + 3;
    }
    $rem = $n - $i;
    if ($rem === 1) {
        $b0 = ord($s[$i]);
        $out = $out . $tbl[$b0 >> 2] . $tbl[($b0 & 3) << 4] . '==';
    } elseif ($rem === 2) {
        $b0 = ord($s[$i]);
        $b1 = ord($s[$i + 1]);
        $out = $out . $tbl[$b0 >> 2] . $tbl[(($b0 & 3) << 4) | ($b1 >> 4)] . $tbl[($b1 & 15) << 2] . '=';
    }
    return $out;
}

function base64_decode($s, $strict = false) {
    if (!is_string($s)) $s = '' . $s;
    $tbl = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    $out = '';
    $buf = 0;
    $bits = 0;
    $n = strlen($s);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = $s[$i];
        if ($c === ' ' || $c === "\r" || $c === "\n" || $c === "\t") continue;
        if ($c === '=') continue;
        $idx = strpos($tbl, $c);
        if ($idx === false) {
            if ($strict) return false;
            continue;
        }
        $buf = ($buf << 6) | $idx;
        $bits = $bits + 6;
        if ($bits >= 8) {
            $bits = $bits - 8;
            $out = $out . chr(($buf >> $bits) & 255);
        }
    }
    return $out;
}

function _aot_url_hex($o) {
    $h = '0123456789ABCDEF';
    return '%' . $h[$o >> 4] . $h[$o & 15];
}

function _aot_url_unhex($c) {
    $o = ord($c);
    if ($o >= 48 && $o <= 57) return $o - 48;
    if ($o >= 65 && $o <= 70) return $o - 55;
    if ($o >= 97 && $o <= 102) return $o - 87;
    return -1;
}

function _aot_url_enc($s, $raw) {
    if (!is_string($s)) $s = '' . $s;
    $out = '';
    $n = strlen($s);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = $s[$i];
        $o = ord($c);
        $keep = ($o >= 48 && $o <= 57) || ($o >= 65 && $o <= 90) || ($o >= 97 && $o <= 122)
            || $c === '-' || $c === '_' || $c === '.';
        if ($raw && $c === '~') $keep = true;
        if ($keep) $out = $out . $c;
        elseif ($c === ' ') $out = $out . ($raw ? '%20' : '+');
        else $out = $out . _aot_url_hex($o);
    }
    return $out;
}

function _aot_url_dec($s, $plus) {
    if (!is_string($s)) $s = '' . $s;
    $out = '';
    $n = strlen($s);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = $s[$i];
        if ($plus && $c === '+') { $out = $out . ' '; continue; }
        if ($c === '%' && $i + 2 < $n) {
            $h = _aot_url_unhex($s[$i + 1]);
            $l = _aot_url_unhex($s[$i + 2]);
            if ($h >= 0 && $l >= 0) {
                $out = $out . chr(($h << 4) | $l);
                $i = $i + 2;
                continue;
            }
        }
        $out = $out . $c;
    }
    return $out;
}

function urlencode($s) { return _aot_url_enc($s, false); }
function rawurlencode($s) { return _aot_url_enc($s, true); }
function urldecode($s) { return _aot_url_dec($s, true); }
function rawurldecode($s) { return _aot_url_dec($s, false); }

function html_entity_decode($string, $flags = 11, $encoding = 'UTF-8') {
    if (!is_string($string)) $string = '' . $string;
    static $rev = null;
    if ($rev === null) {
        $rev = [];
        foreach (_aot_entity_map() as $cp => $nm) { $rev[$nm] = $cp; }
    }
    $out = '';
    $n = strlen($string);
    $i = 0;
    $double = (($flags & 2) === 2);
    $single = (($flags & 1) === 1);
    $html5 = (($flags & 32) === 32);
    while ($i < $n) {
        $c = $string[$i];
        if ($c !== '&') { $out = $out . $c; $i = $i + 1; continue; }
        if (substr($string, $i, 5) === '&amp;') { $out = $out . '&'; $i = $i + 5; continue; }
        if (substr($string, $i, 4) === '&lt;') { $out = $out . '<'; $i = $i + 4; continue; }
        if (substr($string, $i, 4) === '&gt;') { $out = $out . '>'; $i = $i + 4; continue; }
        if (substr($string, $i, 6) === '&nbsp;') { $out = $out . chr(194) . chr(160); $i = $i + 6; continue; }
        if ($double && substr($string, $i, 6) === '&quot;') { $out = $out . '"'; $i = $i + 6; continue; }
        if ($single && $html5 && substr($string, $i, 6) === '&apos;') { $out = $out . "'"; $i = $i + 6; continue; }
        if ($i + 1 < $n && $string[$i + 1] !== '#') {
            $j = $i + 1;
            $lim = $i + 17;
            if ($lim > $n) $lim = $n;
            while ($j < $lim && $string[$j] !== ';') {
                $ch = $string[$j];
                if (!(($ch >= 'a' && $ch <= 'z') || ($ch >= 'A' && $ch <= 'Z') || ($ch >= '0' && $ch <= '9'))) break;
                $j = $j + 1;
            }
            if ($j > $i + 1 && $j < $n && $string[$j] === ';') {
                $ename = substr($string, $i + 1, $j - $i - 1);
                if (array_key_exists($ename, $rev)) {
                    $ecp = $rev[$ename];
                    if (!($ecp === 34 && !$double)) {
                        $out = $out . _aot_utf8_chr($ecp);
                        $i = $j + 1;
                        continue;
                    }
                }
            }
        }
        if ($i + 2 < $n && $string[$i + 1] === '#') {
            $j = $i + 2;
            $hex = false;
            if ($j < $n && ($string[$j] === 'x' || $string[$j] === 'X')) { $hex = true; $j = $j + 1; }
            $cp = 0;
            $digits = 0;
            while ($j < $n && $string[$j] !== ';' && $digits < 8) {
                $d = $hex ? _aot_url_unhex($string[$j]) : (($string[$j] >= '0' && $string[$j] <= '9') ? ord($string[$j]) - 48 : -1);
                if ($d < 0) break;
                $cp = $cp * ($hex ? 16 : 10) + $d;
                $j = $j + 1;
                $digits = $digits + 1;
            }
            if ($j < $n && $string[$j] === ';' && $digits > 0) {
                $isQuote = ($cp === 34 || $cp === 39);
                if (!$isQuote || ($cp === 34 && $double) || ($cp === 39 && $single)) {
                    $out = $out . _aot_utf8_chr($cp);
                    $i = $j + 1;
                    continue;
                }
            }
        }
        $out = $out . '&';
        $i = $i + 1;
    }
    return $out;
}

function str_getcsv($string, $separator = ',', $enclosure = '"', $escape = '\\') {
    if (!is_string($string)) $string = '' . $string;
    if ($string === '') return [null];
    $out = [];
    $n = strlen($string);
    $i = 0;
    $field = '';
    $inQ = false;
    $hasField = false;
    while ($i < $n) {
        $c = $string[$i];
        if ($inQ) {
            if ($c === $escape && $i + 1 < $n) {
                $field = $field . $string[$i + 1];
                $i = $i + 2;
                continue;
            }
            if ($c === $enclosure) {
                if ($i + 1 < $n && $string[$i + 1] === $enclosure) {
                    $field = $field . $enclosure;
                    $i = $i + 2;
                    continue;
                }
                $inQ = false;
                $i = $i + 1;
                continue;
            }
            $field = $field . $c;
            $i = $i + 1;
            continue;
        }
        if ($c === $enclosure && $field === '') {
            $inQ = true;
            $hasField = true;
            $i = $i + 1;
            continue;
        }
        if ($c === $separator) {
            $out[] = $field;
            $field = '';
            $hasField = true;
            $i = $i + 1;
            continue;
        }
        $field = $field . $c;
        $hasField = true;
        $i = $i + 1;
    }
    if ($hasField || $field !== '') $out[] = $field;
    return $out;
}

function levenshtein($s1, $s2, $cost_ins = 1, $cost_rep = 1, $cost_del = 1) {
    if (!is_string($s1)) $s1 = '' . $s1;
    if (!is_string($s2)) $s2 = '' . $s2;
    $n = strlen($s1);
    $m = strlen($s2);
    if ($n === 0) return $m * $cost_ins;
    if ($m === 0) return $n * $cost_del;
    $prev = [];
    for ($j = 0; $j <= $m; $j = $j + 1) $prev[$j] = $j * $cost_ins;
    for ($i = 1; $i <= $n; $i = $i + 1) {
        $cur = [];
        $cur[0] = $i * $cost_del;
        for ($j = 1; $j <= $m; $j = $j + 1) {
            $del = $prev[$j] + $cost_del;
            $ins = $cur[$j - 1] + $cost_ins;
            $rep = $prev[$j - 1] + ($s1[$i - 1] === $s2[$j - 1] ? 0 : $cost_rep);
            $min = $del;
            if ($ins < $min) $min = $ins;
            if ($rep < $min) $min = $rep;
            $cur[$j] = $min;
        }
        $prev = $cur;
    }
    return $prev[$m];
}

function preg_quote($str, $delimiter = null) {
    if (!is_string($str)) $str = '' . $str;
    $special = '.\\+*?[^]$(){}=!<>|:-#';
    $out = '';
    $n = strlen($str);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = $str[$i];
        if (strpos($special, $c) !== false || ($delimiter !== null && $delimiter !== '' && $c === $delimiter)) {
            $out = $out . '\\' . $c;
        } else {
            $out = $out . $c;
        }
    }
    return $out;
}

function crc32($data) {
    if (!is_string($data)) $data = '' . $data;
    $crc = 0xFFFFFFFF;
    $n = strlen($data);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $crc = $crc ^ ord($data[$i]);
        for ($k = 0; $k < 8; $k = $k + 1) {
            if (($crc & 1) !== 0) {
                $crc = (($crc >> 1) ^ 0xEDB88320) & 0xFFFFFFFF;
            } else {
                $crc = ($crc >> 1) & 0xFFFFFFFF;
            }
        }
    }
    return ($crc ^ 0xFFFFFFFF) & 0xFFFFFFFF;
}

function _aot_serialize($v) {
    if ($v === null) return 'N;';
    if ($v === true) return 'b:1;';
    if ($v === false) return 'b:0;';
    if (is_int($v)) return 'i:' . $v . ';';
    if (is_float($v)) return 'd:' . $v . ';';
    if (is_string($v)) return 's:' . strlen($v) . ':"' . $v . '";';
    if (is_array($v)) {
        $out = 'a:' . count($v) . ':{';
        foreach ($v as $k => $val) {
            $out = $out . _aot_serialize($k) . _aot_serialize($val);
        }
        return $out . '}';
    }
    if (is_object($v)) {
        $vars = get_object_vars($v);
        $cls = get_class($v);
        $out = 'O:' . strlen($cls) . ':"' . $cls . '":' . count($vars) . ':{';
        foreach ($vars as $k => $val) {
            $out = $out . _aot_serialize($k) . _aot_serialize($val);
        }
        return $out . '}';
    }
    return 'N;';
}

function serialize($v) { return _aot_serialize($v); }

function _aot_unserialize($s, &$pos, &$ok = null) {
    $n = strlen($s);
    if ($pos >= $n) { $ok = false; return null; }
    $c = $s[$pos];
    if ($c === 'N') {
        if ($pos + 2 > $n || $s[$pos + 1] !== ';') { $ok = false; $pos = $n; return null; }
        $pos = $pos + 2;
        return null;
    }
    if ($c === 'b') {
        if ($pos + 4 > $n || $s[$pos + 1] !== ':' || $s[$pos + 3] !== ';'
            || ($s[$pos + 2] !== '0' && $s[$pos + 2] !== '1')) {
            $ok = false; $pos = $n; return null;
        }
        $v = ($s[$pos + 2] === '1');
        $pos = $pos + 4;
        return $v;
    }
    if ($c === 'i' || $c === 'd') {
        if ($pos + 2 > $n || $s[$pos + 1] !== ':') { $ok = false; $pos = $n; return null; }
        $end = strpos($s, ';', $pos + 2);
        if ($end === false) { $ok = false; $pos = $n; return null; }
        $txt = substr($s, $pos + 2, $end - ($pos + 2));
        if ($c === 'i') {
            $digits = $txt;
            if (strlen($digits) > 0 && ($digits[0] === '-' || $digits[0] === '+')) {
                $digits = substr($digits, 1);
            }
            if ($digits === '' || !ctype_digit($digits)) { $ok = false; $pos = $n; return null; }
            $pos = $end + 1;
            return intval($txt);
        }
        if ($txt === 'INF') { $pos = $end + 1; return INF; }
        if ($txt === '-INF') { $pos = $end + 1; return -INF; }
        if ($txt === 'NAN') { $pos = $end + 1; return NAN; }
        if (!is_numeric($txt)) { $ok = false; $pos = $n; return null; }
        $pos = $end + 1;
        return (float)$txt;
    }
    if ($c === 's') {
        if ($pos + 2 > $n || $s[$pos + 1] !== ':') { $ok = false; $pos = $n; return null; }
        $colon = strpos($s, ':', $pos + 2);
        if ($colon === false) { $ok = false; $pos = $n; return null; }
        $lenTxt = substr($s, $pos + 2, $colon - ($pos + 2));
        if (!ctype_digit($lenTxt)) { $ok = false; $pos = $n; return null; }
        $len = intval($lenTxt);
        $start = $colon + 2;
        if ($start + $len + 2 > $n || $s[$colon + 1] !== '"'
            || $s[$start + $len] !== '"' || $s[$start + $len + 1] !== ';') {
            $ok = false; $pos = $n; return null;
        }
        $v = substr($s, $start, $len);
        $pos = $start + $len + 2;
        return $v;
    }
    if ($c === 'a' || $c === 'O') {
        if ($pos + 2 > $n || $s[$pos + 1] !== ':') { $ok = false; $pos = $n; return null; }
        if ($c === 'a') {
            $colon = strpos($s, ':', $pos + 2);
            if ($colon === false) { $ok = false; $pos = $n; return null; }
            $countTxt = substr($s, $pos + 2, $colon - ($pos + 2));
            if (!ctype_digit($countTxt) || $colon + 1 >= $n || $s[$colon + 1] !== '{') {
                $ok = false; $pos = $n; return null;
            }
            $count = intval($countTxt);
            $pos = $colon + 2;
            $arr = [];
            for ($i = 0; $i < $count; $i = $i + 1) {
                $k = _aot_unserialize($s, $pos, $ok);
                if (!$ok) return null;
                $val = _aot_unserialize($s, $pos, $ok);
                if (!$ok) return null;
                $arr[$k] = $val;
            }
            if ($pos >= $n || $s[$pos] !== '}') { $ok = false; $pos = $n; return null; }
            $pos = $pos + 1;
            return $arr;
        }
        $colon1 = strpos($s, ':', $pos + 2);
        $q1 = strpos($s, '"', $pos + 2);
        if ($colon1 === false || $q1 === false || $q1 !== $colon1 + 1) {
            $ok = false; $pos = $n; return null;
        }
        $lenTxt = substr($s, $pos + 2, $colon1 - ($pos + 2));
        if (!ctype_digit($lenTxt)) { $ok = false; $pos = $n; return null; }
        $clen = intval($lenTxt);
        $q2 = $q1 + 1 + $clen;
        if ($q2 + 2 > $n || $s[$q2] !== '"' || $s[$q2 + 1] !== ':') {
            $ok = false; $pos = $n; return null;
        }
        $cls = substr($s, $q1 + 1, $clen);
        $colon2 = strpos($s, ':', $q2 + 2);
        if ($colon2 === false || $colon2 + 1 >= $n || $s[$colon2 + 1] !== '{') {
            $ok = false; $pos = $n; return null;
        }
        $countTxt = substr($s, $q2 + 2, $colon2 - ($q2 + 2));
        if (!ctype_digit($countTxt)) { $ok = false; $pos = $n; return null; }
        $count = intval($countTxt);
        $pos = $colon2 + 2;
        // Build without running the constructor, then assign serialized props.
        $obj = __aot_new_object_by_name($cls, [], 1);
        if ($obj === null) { $ok = false; $pos = $n; return null; }
        for ($i = 0; $i < $count; $i = $i + 1) {
            $k = _aot_unserialize($s, $pos, $ok);
            if (!$ok) return null;
            $val = _aot_unserialize($s, $pos, $ok);
            if (!$ok) return null;
            if (!is_string($k) && !is_int($k)) { $k = '' . $k; }
            $obj->$k = $val;
        }
        if ($pos >= $n || $s[$pos] !== '}') { $ok = false; $pos = $n; return null; }
        $pos = $pos + 1;
        if (method_exists($obj, '__wakeup')) $obj->__wakeup();
        return $obj;
    }
    $ok = false;
    $pos = $n;
    return null;
}

function unserialize($s) {
    if (!is_string($s) || $s === '') return false;
    $ok = true;
    $pos = 0;
    $v = _aot_unserialize($s, $pos, $ok);
    if (!$ok) return false;
    return $v;
}

// ---------------------------------------------------------------------------
// ctype: byte-class predicates (C locale, byte-oriented)
// ---------------------------------------------------------------------------
function _aot_ctype_byte($c, $kind) {
    if ($kind === 1) { return $c >= 48 && $c <= 57; }               // digit 0-9
    if ($kind === 2) { return ($c >= 65 && $c <= 90) || ($c >= 97 && $c <= 122); } // alpha
    if ($kind === 3) { return ($c >= 48 && $c <= 57) || ($c >= 65 && $c <= 90) || ($c >= 97 && $c <= 122); } // alnum
    if ($kind === 4) { return ($c >= 9 && $c <= 13) || $c === 32; } // space \t\n\v\f\r + space
    if ($kind === 5) { return ($c >= 48 && $c <= 57) || ($c >= 65 && $c <= 70) || ($c >= 97 && $c <= 102); } // xdigit
    if ($kind === 6) { return $c >= 97 && $c <= 122; }              // lower
    if ($kind === 7) { return $c >= 65 && $c <= 90; }               // upper
    if ($kind === 8) {                                              // punct: printable except alnum/space
        if ($c < 33 || $c > 126) return false;
        return !(($c >= 48 && $c <= 57) || ($c >= 65 && $c <= 90) || ($c >= 97 && $c <= 122));
    }
    if ($kind === 9) { return $c <= 31 || $c === 127; }             // cntrl
    if ($kind === 10) { return $c >= 33 && $c <= 126; }             // graph: printable except space
    if ($kind === 11) { return $c >= 32 && $c <= 126; }             // print
    if ($kind === 12) { return $c === 32 || $c === 9; }             // blank: space/tab
    return false;
}

function _aot_ctype($s, $kind) {
    if (is_int($s)) {
        if ($s >= 0 && $s <= 255) $s = chr($s);
        else $s = '' . $s;
    }
    if (!is_string($s)) return false;
    $n = strlen($s);
    if ($n === 0) return false;
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = ord($s[$i]);
        if (!_aot_ctype_byte($c, $kind)) return false;
    }
    return true;
}

function ctype_digit($s) { return _aot_ctype($s, 1); }
function ctype_alpha($s) { return _aot_ctype($s, 2); }
function ctype_alnum($s) { return _aot_ctype($s, 3); }
function ctype_space($s) { return _aot_ctype($s, 4); }
function ctype_xdigit($s) { return _aot_ctype($s, 5); }
function ctype_lower($s) { return _aot_ctype($s, 6); }
function ctype_upper($s) { return _aot_ctype($s, 7); }
function ctype_punct($s) { return _aot_ctype($s, 8); }
function ctype_cntrl($s) { return _aot_ctype($s, 9); }
function ctype_graph($s) { return _aot_ctype($s, 10); }
function ctype_print($s) { return _aot_ctype($s, 11); }
function ctype_blank($s) { return _aot_ctype($s, 12); }

// ---------------------------------------------------------------------------
// Binary/hex encoding and C-style escaping
// ---------------------------------------------------------------------------
function _aot_hex_lower($d) {
    if ($d < 10) return chr(48 + $d);
    return chr(87 + $d);
}

function bin2hex($s) {
    if (!is_string($s)) $s = '' . $s;
    $out = '';
    $n = strlen($s);
    $digits = '0123456789abcdef';
    for ($i = 0; $i < $n; $i = $i + 1) {
        $o = ord($s[$i]);
        $out = $out . $digits[$o >> 4] . $digits[$o & 15];
    }
    return $out;
}

function hex2bin($s) {
    if (!is_string($s)) $s = '' . $s;
    $n = strlen($s);
    if ($n % 2 !== 0) return false;
    $out = '';
    for ($i = 0; $i < $n; $i = $i + 2) {
        $hi = _aot_hex_digit($s[$i]);
        $lo = _aot_hex_digit($s[$i + 1]);
        if ($hi < 0 || $lo < 0) return false;
        $out = $out . chr($hi * 16 + $lo);
    }
    return $out;
}

function _aot_oct3($o) {
    return chr(48 + (($o >> 6) & 7)) . chr(48 + (($o >> 3) & 7)) . chr(48 + ($o & 7));
}

function addcslashes($s, $charlist) {
    if (!is_string($s)) $s = '' . $s;
    if (!is_string($charlist)) $charlist = '' . $charlist;
    $set = [];
    $m = strlen($charlist);
    $j = 0;
    while ($j < $m) {
        if ($j + 3 < $m && $charlist[$j + 1] === '.' && $charlist[$j + 2] === '.') {
            $from = ord($charlist[$j]);
            $to = ord($charlist[$j + 3]);
            if ($from < $to) {
                for ($k = $from; $k <= $to; $k = $k + 1) $set[$k] = 1;
                $j = $j + 4;
                continue;
            }
        }
        $set[ord($charlist[$j])] = 1;
        $j = $j + 1;
    }
    $out = '';
    $n = strlen($s);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $o = ord($s[$i]);
        if ($set[$o] !== 1) { $out = $out . $s[$i]; continue; }
        if ($o === 7) $out = $out . '\\a';
        elseif ($o === 8) $out = $out . '\\b';
        elseif ($o === 9) $out = $out . '\\t';
        elseif ($o === 10) $out = $out . '\\n';
        elseif ($o === 11) $out = $out . '\\v';
        elseif ($o === 12) $out = $out . '\\f';
        elseif ($o === 13) $out = $out . '\\r';
        elseif ($o < 32 || $o > 126) $out = $out . '\\' . _aot_oct3($o);
        else $out = $out . '\\' . $s[$i];
    }
    return $out;
}

function stripcslashes($s) {
    if (!is_string($s)) $s = '' . $s;
    $out = '';
    $n = strlen($s);
    $i = 0;
    while ($i < $n) {
        $c = $s[$i];
        if ($c !== '\\') { $out = $out . $c; $i = $i + 1; continue; }
        if ($i + 1 >= $n) { $out = $out . '\\'; $i = $i + 1; continue; }
        $d = $s[$i + 1];
        if ($d === 'n') { $out = $out . chr(10); $i = $i + 2; }
        elseif ($d === 'r') { $out = $out . chr(13); $i = $i + 2; }
        elseif ($d === 't') { $out = $out . chr(9); $i = $i + 2; }
        elseif ($d === 'v') { $out = $out . chr(11); $i = $i + 2; }
        elseif ($d === 'f') { $out = $out . chr(12); $i = $i + 2; }
        elseif ($d === 'a') { $out = $out . chr(7); $i = $i + 2; }
        elseif ($d === 'b') { $out = $out . chr(8); $i = $i + 2; }
        elseif ($d === '\\' || $d === '$' || $d === '"' || $d === "'") { $out = $out . $d; $i = $i + 2; }
        elseif ($d === 'x') {
            $p = $i + 2; $val = 0; $cnt = 0;
            while ($p < $n && $cnt < 2) {
                $h = _aot_hex_digit($s[$p]);
                if ($h < 0) break;
                $val = $val * 16 + $h;
                $p = $p + 1; $cnt = $cnt + 1;
            }
            if ($cnt === 0) { $out = $out . 'x'; $i = $i + 2; }
            else { $out = $out . chr($val); $i = $p; }
        }
        else {
            $od = ord($d);
            if ($od >= 48 && $od <= 55) {
                $p = $i + 1; $val = 0; $cnt = 0;
                while ($p < $n && $cnt < 3) {
                    $pd = ord($s[$p]);
                    if ($pd < 48 || $pd > 55) break;
                    $val = $val * 8 + ($pd - 48);
                    $p = $p + 1; $cnt = $cnt + 1;
                }
                $out = $out . chr($val); $i = $p;
            } else {
                $out = $out . $d; $i = $i + 2;
            }
        }
    }
    return $out;
}

function _aot_soundex_code($c) {
    if ($c === 'b' || $c === 'f' || $c === 'p' || $c === 'v') return '1';
    if ($c === 'c' || $c === 'g' || $c === 'j' || $c === 'k' || $c === 'q' || $c === 's' || $c === 'x' || $c === 'z') return '2';
    if ($c === 'd' || $c === 't') return '3';
    if ($c === 'l') return '4';
    if ($c === 'm' || $c === 'n') return '5';
    if ($c === 'r') return '6';
    return '0';
}

function soundex($s) {
    if (!is_string($s)) $s = '' . $s;
    $n = strlen($s);
    if ($n === 0) return false;
    $start = $n;
    for ($i = 0; $i < $n; $i = $i + 1) {
        if ($start === $n) {
            $o = ord($s[$i]);
            if (($o >= 65 && $o <= 90) || ($o >= 97 && $o <= 122)) $start = $i;
        }
    }
    if ($start === $n) return '0000';
    $first = $s[$start];
    $fo = ord($first);
    if ($fo >= 97 && $fo <= 122) $first = chr($fo - 32);
    $out = $first;
    $lastcode = _aot_soundex_code(strtolower($first));
    $count = 1;
    $i = $start + 1;
    while ($i < $n && $count < 4) {
        $o = ord($s[$i]);
        if (($o >= 65 && $o <= 90) || ($o >= 97 && $o <= 122)) {
            $cur = _aot_soundex_code(strtolower($s[$i]));
            if ($cur !== '0') {
                if ($cur !== $lastcode) {
                    $out = $out . $cur;
                    $count = $count + 1;
                }
                $lastcode = $cur;
            } else {
                $lastcode = '0';
            }
        }
        $i = $i + 1;
    }
    while ($count < 4) {
        $out = $out . '0';
        $count = $count + 1;
    }
    return $out;
}

function checkdate($month, $day, $year) {
    if ($year < 1 || $year > 32767) return false;
    if ($month < 1 || $month > 12) return false;
    if ($day < 1) return false;
    $mdays = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    $dim = $mdays[$month - 1];
    if ($month === 2 && ($year % 4 === 0 && ($year % 100 !== 0 || $year % 400 === 0))) {
        $dim = 29;
    }
    if ($day > $dim) return false;
    return true;
}

function file_get_contents($path) {
    if (!is_string($path)) $path = '' . $path;
    return __aot_file_read($path);
}

function file_put_contents($path, $data, $flags = 0) {
    if (!is_string($path)) $path = '' . $path;
    if (!is_string($data)) $data = '' . $data;
    if (($flags & 8) !== 0 && file_exists($path)) {
        $old = __aot_file_read($path);
        if ($old !== false) $data = $old . $data;
    }
    return __aot_file_write($path, $data);
}
function file($filename, $flags = 0) {
    $c = file_get_contents($filename);
    if ($c === false) return false;
    $out = [];
    $len = strlen($c);
    $start = 0;
    $strip = ($flags & 2) !== 0;
    $skipEmpty = ($flags & 4) !== 0;
    for ($i = 0; $i < $len; $i++) {
        if ($c[$i] === "\n") {
            $line = substr($c, $start, $i - $start + 1);
            $start = $i + 1;
            if ($strip) {
                $line = substr($line, 0, strlen($line) - 1);
                if ($line !== '' && $line[strlen($line) - 1] === "\r") {
                    $line = substr($line, 0, strlen($line) - 1);
                }
            }
            if ($skipEmpty) {
                $t = $line;
                if (!$strip && $t !== '' && $t[strlen($t) - 1] === "\n") {
                    $t = substr($t, 0, strlen($t) - 1);
                    if ($t !== '' && $t[strlen($t) - 1] === "\r") {
                        $t = substr($t, 0, strlen($t) - 1);
                    }
                }
                if ($t === '') continue;
            }
            $out[] = $line;
        }
    }
    if ($start < $len) {
        $line = substr($c, $start);
        if ($strip && $line !== '' && $line[strlen($line) - 1] === "\r") {
            $line = substr($line, 0, strlen($line) - 1);
        }
        if (!($skipEmpty && $line === '')) $out[] = $line;
    }
    return $out;
}

function file_exists($path) {
    if (!is_string($path)) $path = '' . $path;
    return __aot_file_exists($path);
}

function is_file($path) {
    if (!is_string($path)) $path = '' . $path;
    return __aot_file_exists($path);
}

function filesize($path) {
    if (!is_string($path)) $path = '' . $path;
    return __aot_file_size($path);
}

// PHP's internal array pointer. These are real native helpers now: the
// previous stateless emulation always returned the same element and made
// php-parser's CommentAnnotatingVisitor loop forever on multi-comment files.
function end($a) { return __aot_array_end($a); }
function reset($a) { return __aot_array_reset($a); }
function current($a) { return __aot_array_cur($a); }
function next($a) { return __aot_array_next($a); }
function prev($a) { return __aot_array_prev($a); }
function key($a) { return __aot_array_key($a); }

function getcwd() { return __aot_cwd(); }
function realpath($path) {
    if (!is_string($path)) $path = '' . $path;
    return __aot_realpath($path);
}

function argv() {
    $s = __aot_cmdline();
    $out = [];
    $n = strlen($s);
    $i = 0;
    $field = '';
    $inQ = false;
    $has = false;
    while ($i < $n) {
        $c = $s[$i];
        if ($inQ) {
            if ($c === '"') { $inQ = false; $i = $i + 1; continue; }
            $field = $field . $c; $has = true; $i = $i + 1; continue;
        }
        if ($c === '"' && $field === '') { $inQ = true; $has = true; $i = $i + 1; continue; }
        if ($c === ' ' || $c === "\t") {
            if ($has) { $out[] = $field; $field = ''; $has = false; }
            $i = $i + 1; continue;
        }
        $field = $field . $c; $has = true; $i = $i + 1;
    }
    if ($has) $out[] = $field;
    return $out;
}

// ---------------------------------------------------------------------------
// Compatibility / assertion helpers used by library code (e.g. php-parser).
// These are intentionally minimal: assertions succeed, aliases/no-ops return
// neutral values, and there is no floating-point type so numeric predicates
// answer from the integer domain.
// ---------------------------------------------------------------------------
function assert($v) { return true; }
function class_alias($orig, $alias, $autoload = true) { return true; }
function ini_set($key, $value) { return false; }
function ini_get($key) { return ''; }
function set_error_handler($cb, $errtypes = null) { return null; }
function restore_error_handler() { return true; }
function json_last_error() { return 0; }
function json_last_error_msg() { return 'No error'; }
function is_finite($v) {
    if (!is_float($v)) return true;
    if ($v != $v) return false;
    if ($v * 0.0 != $v * 0.0) return false;
    return true;
}
function is_nan($v) {
    if (!is_float($v)) return false;
    return $v != $v;
}
function is_infinite($v) {
    if (!is_float($v)) return false;
    if ($v != $v) return false;
    return $v * 0.0 != $v * 0.0;
}
function token_name($t) { return ''; }
function defineCompatibilityTokens() { return true; }
// ---------------------------------------------------------------------------
// Time / date. Timestamps use the current timezone offset stored in the
// runtime data section (default UTC). Zone data is a fixed-offset table, no
// DST rules; fixed offsets like "+08:00" and "GMT-5" are parsed on the fly.
// ---------------------------------------------------------------------------
function _aot_floordiv($a, $b) {
    $q = intdiv($a, $b);
    $r = $a - $q * $b;
    if ($r < 0) $q = $q - 1;
    return $q;
}
function _aot_is_leap($y) {
    return ($y % 4 === 0 && $y % 100 !== 0) || ($y % 400 === 0);
}
function _aot_days_in_month($y, $m) {
    if ($m === 2) return _aot_is_leap($y) ? 29 : 28;
    if ($m === 4 || $m === 6 || $m === 9 || $m === 11) return 30;
    return 31;
}
function _aot_days_from_civil($y, $m, $d) {
    if ($m <= 2) $y = $y - 1;
    $era = _aot_floordiv($y, 400);
    $yoe = $y - $era * 400;
    $mp = $m > 2 ? $m - 3 : $m + 9;
    $doy = _aot_floordiv(153 * $mp + 2, 5) + $d - 1;
    $doe = $yoe * 365 + _aot_floordiv($yoe, 4) - _aot_floordiv($yoe, 100) + $doy;
    return $era * 146097 + $doe - 719468;
}
function _aot_civil_from_days($days) {
    $z = $days + 719468;
    $era = _aot_floordiv($z, 146097);
    $doe = $z - $era * 146097;
    $yoe = _aot_floordiv($doe - _aot_floordiv($doe, 1460)
        + _aot_floordiv($doe, 36524) - _aot_floordiv($doe, 146096), 365);
    $y = $yoe + $era * 400;
    $doy = $doe - (365 * $yoe + _aot_floordiv($yoe, 4) - _aot_floordiv($yoe, 100));
    $mp = _aot_floordiv(5 * $doy + 2, 153);
    $d = $doy - _aot_floordiv(153 * $mp + 2, 5) + 1;
    $m = $mp + 3;
    if ($m > 12) { $m = $m - 12; $y = $y + 1; }
    return [$y, $m, $d];
}
function _aot_date_parts($ts, $offset) {
    $local = $ts + $offset;
    $days = _aot_floordiv($local, 86400);
    $sod = $local - $days * 86400;
    $c = _aot_civil_from_days($days);
    $y = $c[0]; $m = $c[1]; $d = $c[2];
    $wd = $days + 4;
    $wday = $wd - _aot_floordiv($wd, 7) * 7;
    $yday = $days - _aot_days_from_civil($y, 1, 1);
    $hour = intdiv($sod, 3600);
    $rem = $sod - $hour * 3600;
    $min = intdiv($rem, 60);
    $sec = $rem - $min * 60;
    return [
        'year' => $y, 'mon' => $m, 'mday' => $d, 'wday' => $wday,
        'yday' => $yday, 'hour' => $hour, 'min' => $min, 'sec' => $sec,
        'days' => $days, 'dim' => _aot_days_in_month($y, $m),
    ];
}
function _aot_iso_week($days, $wday) {
    $n = $wday === 0 ? 7 : $wday;
    $thu = $days + (4 - $n);
    $c = _aot_civil_from_days($thu);
    $ty = $c[0];
    $wk = intdiv($thu - _aot_days_from_civil($ty, 1, 1), 7) + 1;
    return [$wk, $ty];
}
function _aot_pad2($v) { return $v < 10 ? '0' . $v : '' . $v; }
function _aot_pad4($v) {
    if ($v < 0) return '-' . substr('000' . (-$v), -4);
    return substr('0000' . $v, -4);
}
function _aot_ordinal($d) {
    $m = $d % 100;
    if ($m >= 11 && $m <= 13) return 'th';
    $r = $d % 10;
    if ($r === 1) return 'st';
    if ($r === 2) return 'nd';
    if ($r === 3) return 'rd';
    return 'th';
}
function _aot_tz_parse($tz) {
    if (!is_string($tz)) return null;
    static $map = null;
    if ($map === null) {
        $map = [
            'UTC' => 0, 'GMT' => 0, 'Etc/UTC' => 0, 'Etc/GMT' => 0,
            'Asia/Shanghai' => 28800, 'Asia/Chongqing' => 28800,
            'Asia/Harbin' => 28800, 'Asia/Hong_Kong' => 28800,
            'Asia/Taipei' => 28800, 'Asia/Macau' => 28800,
            'Asia/Tokyo' => 32400, 'Asia/Seoul' => 32400,
            'Asia/Singapore' => 28800, 'Asia/Bangkok' => 25200,
            'Asia/Dubai' => 14400, 'Asia/Kolkata' => 19800,
            'Europe/London' => 0, 'Europe/Dublin' => 0, 'Europe/Lisbon' => 0,
            'Europe/Paris' => 3600, 'Europe/Berlin' => 3600,
            'Europe/Madrid' => 3600, 'Europe/Rome' => 3600,
            'Europe/Moscow' => 10800, 'Europe/Istanbul' => 10800,
            'America/New_York' => -18000, 'America/Toronto' => -18000,
            'America/Chicago' => -21600, 'America/Denver' => -25200,
            'America/Los_Angeles' => -28800, 'America/Vancouver' => -28800,
            'America/Sao_Paulo' => -10800, 'America/Mexico_City' => -21600,
            'Australia/Sydney' => 36000, 'Australia/Melbourne' => 36000,
            'Australia/Perth' => 28800, 'Pacific/Auckland' => 43200,
        ];
    }
    if (isset($map[$tz])) return $map[$tz];
    $s = strtoupper($tz);
    if (isset($map[$s])) return $map[$s];
    $rest = $s;
    if (strlen($rest) > 3 && (substr($rest, 0, 3) === 'UTC' || substr($rest, 0, 3) === 'GMT')) {
        $rest = substr($rest, 3);
    }
    if ($rest === '') return 0;
    $sign = 1;
    $c = $rest[0];
    if ($c === '+') {
        $rest = substr($rest, 1);
    } elseif ($c === '-') {
        $sign = -1;
        $rest = substr($rest, 1);
    } else {
        return null;
    }
    $h = 0; $m = 0;
    $colon = strpos($rest, ':');
    if ($colon !== false) {
        $hs = substr($rest, 0, $colon);
        $ms = substr($rest, $colon + 1);
        if ($hs === '' || $ms === '' || !ctype_digit($hs) || !ctype_digit($ms)) return null;
        $h = intval($hs);
        $m = intval($ms);
    } elseif (strlen($rest) === 4 && ctype_digit($rest)) {
        $h = intval(substr($rest, 0, 2));
        $m = intval(substr($rest, 2, 2));
    } elseif (ctype_digit($rest)) {
        $h = intval($rest);
    } else {
        return null;
    }
    if ($h > 14 || $m > 59) return null;
    return $sign * ($h * 3600 + $m * 60);
}
function _aot_tz_known($tz) {
    if (!is_string($tz)) return null;
    static $low = null;
    if ($low === null) {
        $low = [];
        $map = [
            'UTC' => 0, 'GMT' => 0, 'Etc/UTC' => 0, 'Etc/GMT' => 0,
            'Asia/Shanghai' => 28800, 'Asia/Chongqing' => 28800,
            'Asia/Harbin' => 28800, 'Asia/Hong_Kong' => 28800,
            'Asia/Taipei' => 28800, 'Asia/Macau' => 28800,
            'Asia/Tokyo' => 32400, 'Asia/Seoul' => 32400,
            'Asia/Singapore' => 28800, 'Asia/Bangkok' => 25200,
            'Asia/Dubai' => 14400, 'Asia/Kolkata' => 19800,
            'Europe/London' => 0, 'Europe/Dublin' => 0, 'Europe/Lisbon' => 0,
            'Europe/Paris' => 3600, 'Europe/Berlin' => 3600,
            'Europe/Madrid' => 3600, 'Europe/Rome' => 3600,
            'Europe/Moscow' => 10800, 'Europe/Istanbul' => 10800,
            'America/New_York' => -18000, 'America/Toronto' => -18000,
            'America/Chicago' => -21600, 'America/Denver' => -25200,
            'America/Los_Angeles' => -28800, 'America/Vancouver' => -28800,
            'America/Sao_Paulo' => -10800, 'America/Mexico_City' => -21600,
            'Australia/Sydney' => 36000, 'Australia/Melbourne' => 36000,
            'Australia/Perth' => 28800, 'Pacific/Auckland' => 43200,
        ];
        foreach ($map as $k => $v) $low[strtolower($k)] = $v;
    }
    $key = strtolower($tz);
    if (isset($low[$key])) return $low[$key];
    return null;
}
function date_default_timezone_set($tz) {
    $off = _aot_tz_known($tz);
    if ($off === null) return false;
    __aot_tz_set($off, $tz);
    return true;
}
function date_default_timezone_get() {
    return __aot_tz_name();
}
function time() {
    return __aot_time();
}
function microtime($asFloat = false) {
    $ms = __aot_time_ms();
    $sec = _aot_floordiv($ms, 1000);
    $usec = ($ms - $sec * 1000) * 1000;
    if ($asFloat) return $sec * 1.0 + $usec / 1000000.0;
    return '0.' . _aot_pad6($usec) . '00 ' . $sec;
}
function _aot_pad6($v) {
    return substr('000000' . $v, -6);
}
function _aot_format_date($format, $ts, $offset, $tzname, $isGm = false) {
    static $dnames = null;
    static $mnames = null;
    if ($dnames === null) {
        $dnames = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
        $mnames = ['January', 'February', 'March', 'April', 'May', 'June',
            'July', 'August', 'September', 'October', 'November', 'December'];
    }
    $p = _aot_date_parts($ts, $offset);
    $out = '';
    $n = strlen($format);
    for ($i = 0; $i < $n; $i++) {
        $c = $format[$i];
        if ($c === '\\') {
            $i = $i + 1;
            if ($i < $n) $out = $out . $format[$i];
            continue;
        }
        if ($c === 'd') $out = $out . _aot_pad2($p['mday']);
        elseif ($c === 'D') $out = $out . substr($dnames[$p['wday']], 0, 3);
        elseif ($c === 'j') $out = $out . $p['mday'];
        elseif ($c === 'l') $out = $out . $dnames[$p['wday']];
        elseif ($c === 'N') $out = $out . ($p['wday'] === 0 ? 7 : $p['wday']);
        elseif ($c === 'S') $out = $out . _aot_ordinal($p['mday']);
        elseif ($c === 'w') $out = $out . $p['wday'];
        elseif ($c === 'z') $out = $out . $p['yday'];
        elseif ($c === 'W' || $c === 'o') {
            $iw = _aot_iso_week($p['days'], $p['wday']);
            if ($c === 'W') $out = $out . _aot_pad2($iw[0]);
            else $out = $out . _aot_pad4($iw[1]);
        }
        elseif ($c === 'm') $out = $out . _aot_pad2($p['mon']);
        elseif ($c === 'M') $out = $out . substr($mnames[$p['mon'] - 1], 0, 3);
        elseif ($c === 'F') $out = $out . $mnames[$p['mon'] - 1];
        elseif ($c === 'n') $out = $out . $p['mon'];
        elseif ($c === 't') $out = $out . $p['dim'];
        elseif ($c === 'L') $out = $out . (_aot_is_leap($p['year']) ? '1' : '0');
        elseif ($c === 'Y') $out = $out . _aot_pad4($p['year']);
        elseif ($c === 'y') $out = $out . _aot_pad2((($p['year'] % 100) + 100) % 100);
        elseif ($c === 'a') $out = $out . ($p['hour'] < 12 ? 'am' : 'pm');
        elseif ($c === 'A') $out = $out . ($p['hour'] < 12 ? 'AM' : 'PM');
        elseif ($c === 'g') $out = $out . (($p['hour'] % 12) === 0 ? 12 : ($p['hour'] % 12));
        elseif ($c === 'G') $out = $out . $p['hour'];
        elseif ($c === 'h') $out = $out . _aot_pad2(($p['hour'] % 12) === 0 ? 12 : ($p['hour'] % 12));
        elseif ($c === 'H') $out = $out . _aot_pad2($p['hour']);
        elseif ($c === 'i') $out = $out . _aot_pad2($p['min']);
        elseif ($c === 's') $out = $out . _aot_pad2($p['sec']);
        elseif ($c === 'u') $out = $out . '000000';
        elseif ($c === 'v') $out = $out . '000';
        elseif ($c === 'e') $out = $out . $tzname;
        elseif ($c === 'T') $out = $out . ($isGm ? 'GMT' : $tzname);
        elseif ($c === 'O' || $c === 'P' || $c === 'Z') {
            $o = $offset;
            $sg = '+';
            if ($o < 0) { $sg = '-'; $o = -$o; }
            $oh = intdiv($o, 3600);
            $om = intdiv($o - $oh * 3600, 60);
            if ($c === 'Z') $out = $out . $offset;
            elseif ($c === 'O') $out = $out . $sg . _aot_pad2($oh) . _aot_pad2($om);
            else $out = $out . $sg . _aot_pad2($oh) . ':' . _aot_pad2($om);
        }
        elseif ($c === 'U') $out = $out . $ts;
        elseif ($c === 'I') $out = $out . '0';
        elseif ($c === 'B') {
            // Swatch Internet Time (Biel Mean Time = UTC+1), 1000 beats/day.
            $beats = intdiv((((($ts + 3600) % 86400) + 86400) % 86400) * 1000, 86400);
            $out = $out . substr(_aot_pad4($beats), 1);
        }
        elseif ($c === 'c') {
            $out = $out . _aot_format_date('Y-m-d\TH:i:sP', $ts, $offset, $tzname);
        }
        elseif ($c === 'r') {
            $out = $out . _aot_format_date('D, d M Y H:i:s O', $ts, $offset, $tzname);
        }
        else $out = $out . $c;
    }
    return $out;
}
function date($format, $timestamp = null) {
    if ($timestamp === null) $timestamp = __aot_time();
    return _aot_format_date($format, intval($timestamp), __aot_tz_offset(), __aot_tz_name());
}
function gmdate($format, $timestamp = null) {
    if ($timestamp === null) $timestamp = __aot_time();
    return _aot_format_date($format, intval($timestamp), 0, 'UTC', true);
}
function mktime($hour = null, $minute = null, $second = null, $month = null, $day = null, $year = null) {
    $off = __aot_tz_offset();
    $now = _aot_date_parts(__aot_time(), $off);
    if ($hour === null) $hour = $now['hour'];
    if ($minute === null) $minute = $now['min'];
    if ($second === null) $second = $now['sec'];
    if ($month === null) $month = $now['mon'];
    if ($day === null) $day = $now['mday'];
    if ($year === null) $year = $now['year'];
    $hour = intval($hour); $minute = intval($minute); $second = intval($second);
    $month = intval($month); $day = intval($day); $year = intval($year);
    $months = $year * 12 + ($month - 1);
    $yy = _aot_floordiv($months, 12);
    $mm = $months - $yy * 12 + 1;
    $days = _aot_days_from_civil($yy, $mm, 1) + ($day - 1);
    return $days * 86400 + $hour * 3600 + $minute * 60 + $second - $off;
}
function gmmktime($hour = null, $minute = null, $second = null, $month = null, $day = null, $year = null) {
    $now = _aot_date_parts(__aot_time(), 0);
    if ($hour === null) $hour = $now['hour'];
    if ($minute === null) $minute = $now['min'];
    if ($second === null) $second = $now['sec'];
    if ($month === null) $month = $now['mon'];
    if ($day === null) $day = $now['mday'];
    if ($year === null) $year = $now['year'];
    $hour = intval($hour); $minute = intval($minute); $second = intval($second);
    $month = intval($month); $day = intval($day); $year = intval($year);
    $months = $year * 12 + ($month - 1);
    $yy = _aot_floordiv($months, 12);
    $mm = $months - $yy * 12 + 1;
    $days = _aot_days_from_civil($yy, $mm, 1) + ($day - 1);
    return $days * 86400 + $hour * 3600 + $minute * 60 + $second;
}
function _aot_month_num($name) {
    static $map = null;
    if ($map === null) {
        $map = ['jan' => 1, 'feb' => 2, 'mar' => 3, 'apr' => 4, 'may' => 5, 'jun' => 6,
            'jul' => 7, 'aug' => 8, 'sep' => 9, 'oct' => 10, 'nov' => 11, 'dec' => 12,
            'january' => 1, 'february' => 2, 'march' => 3, 'april' => 4, 'june' => 6,
            'july' => 7, 'august' => 8, 'september' => 9, 'october' => 10,
            'november' => 11, 'december' => 12];
    }
    $k = strtolower($name);
    if (isset($map[$k])) return $map[$k];
    return 0;
}
function _aot_parse_time_part($t) {
    $t = strtolower(trim($t));
    $ampm = 0;
    if (strlen($t) > 2) {
        $tail = substr($t, -2);
        if ($tail === 'am') { $ampm = 1; $t = trim(substr($t, 0, strlen($t) - 2)); }
        elseif ($tail === 'pm') { $ampm = 2; $t = trim(substr($t, 0, strlen($t) - 2)); }
    }
    $ps = explode(':', $t);
    if (count($ps) < 1 || count($ps) > 3) return null;
    foreach ($ps as $x) {
        if ($x === '' || !ctype_digit($x)) return null;
    }
    $h = intval($ps[0]);
    $m = count($ps) > 1 ? intval($ps[1]) : 0;
    $s = count($ps) > 2 ? intval($ps[2]) : 0;
    if ($ampm !== 0) {
        if ($h < 1 || $h > 12) return null;
        if ($ampm === 1) { if ($h === 12) $h = 0; }
        else { if ($h !== 12) $h = $h + 12; }
    }
    if ($h > 23 || $m > 59 || $s > 59) return null;
    return [$h, $m, $s];
}
function _aot_parse_tz_token($tok) {
    $u = strtoupper($tok);
    if ($u === 'UTC' || $u === 'GMT' || $u === 'Z') return 0;
    if (strncmp($u, 'UTC', 3) === 0 || strncmp($u, 'GMT', 3) === 0) {
        $tok = substr($tok, 3);
        $u = strtoupper($tok);
        if ($u === '') return 0;
    }
    if (strlen($tok) < 2 || ($tok[0] !== '+' && $tok[0] !== '-')) return null;
    $neg = $tok[0] === '-';
    $rest = substr($tok, 1);
    $hh = 0;
    $mm = 0;
    $colon = strpos($rest, ':');
    if ($colon !== false) {
        $hs = substr($rest, 0, $colon);
        $ms = substr($rest, $colon + 1);
        if ($hs === '' || strlen($hs) > 2 || strlen($ms) !== 2) return null;
        if (!ctype_digit($hs) || !ctype_digit($ms)) return null;
        $hh = intval($hs);
        $mm = intval($ms);
    } else {
        if (!ctype_digit($rest)) return null;
        $len = strlen($rest);
        if ($len === 2) {
            $hh = intval($rest);
        } elseif ($len === 4) {
            $hh = intval(substr($rest, 0, 2));
            $mm = intval(substr($rest, 2, 2));
        } else {
            return null;
        }
    }
    if ($hh > 23 || $mm > 59) return null;
    $sec = $hh * 3600 + $mm * 60;
    return $neg ? -$sec : $sec;
}

function strtotime($time, $base = null) {
    if ($base === null) $base = __aot_time();
    $base = intval($base);
    $off = __aot_tz_offset();
    $s = trim($time);
    if ($s === '') return false;
    $low = strtolower($s);
    $bp = _aot_date_parts($base, $off);
    $midnight = $base - ($bp['hour'] * 3600 + $bp['min'] * 60 + $bp['sec']);
    if ($low === 'now') return $base;
    if ($low === 'today') return $midnight;
    if ($low === 'midnight') return $midnight;
    if ($low === 'noon') return $midnight + 43200;
    if ($low === 'tomorrow') return $midnight + 86400;
    if ($low === 'yesterday') return $midnight - 86400;
    if ($s[0] === '@') {
        $rest = substr($s, 1);
        if ($rest === '') return false;
        $neg = false;
        if ($rest[0] === '-') { $neg = true; $rest = substr($rest, 1); }
        if ($rest === '' || !ctype_digit($rest)) return false;
        return $neg ? -intval($rest) : intval($rest);
    }
    // Relative expressions: "+1 day", "-2 weeks", "+3 months", "-1 year", ...
    if ($s[0] === '+' || $s[0] === '-') {
        $sign = $s[0] === '-' ? -1 : 1;
        $parts = explode(' ', trim(substr($s, 1)));
        if (count($parts) === 2 && ctype_digit($parts[0])) {
            $num = intval($parts[0]);
            $unit = strtolower($parts[1]);
            if ($unit === 'day' || $unit === 'days') return $base + $sign * $num * 86400;
            if ($unit === 'week' || $unit === 'weeks') return $base + $sign * $num * 604800;
            if ($unit === 'hour' || $unit === 'hours') return $base + $sign * $num * 3600;
            if ($unit === 'minute' || $unit === 'minutes' || $unit === 'min' || $unit === 'mins') return $base + $sign * $num * 60;
            if ($unit === 'second' || $unit === 'seconds' || $unit === 'sec' || $unit === 'secs') return $base + $sign * $num;
            if ($unit === 'month' || $unit === 'months') {
                $tot = $bp['year'] * 12 + ($bp['mon'] - 1) + $sign * $num;
                $yy = _aot_floordiv($tot, 12);
                $mm = $tot - $yy * 12 + 1;
                $dd = $bp['mday'];
                $dim = _aot_days_in_month($yy, $mm);
                if ($dd > $dim) $dd = $dim;
                return _aot_days_from_civil($yy, $mm, $dd) * 86400
                    + $bp['hour'] * 3600 + $bp['min'] * 60 + $bp['sec'] - $off;
            }
            if ($unit === 'year' || $unit === 'years') {
                $yy = $bp['year'] + $sign * $num;
                $dd = $bp['mday'];
                $dim = _aot_days_in_month($yy, $bp['mon']);
                if ($dd > $dim) $dd = $dim;
                return _aot_days_from_civil($yy, $bp['mon'], $dd) * 86400
                    + $bp['hour'] * 3600 + $bp['min'] * 60 + $bp['sec'] - $off;
            }
        }
        return false;
    }
    // Normalize the ISO-8601 date/time separator 'T' only between digits so
    // timezone tokens such as UTC/GMT keep their letters intact.
    $main = '';
    $sl = strlen($s);
    for ($ti = 0; $ti < $sl; $ti = $ti + 1) {
        $tc = $s[$ti];
        if (($tc === 'T' || $tc === 't') && $ti > 0 && $ti + 1 < $sl) {
            $prev = $s[$ti - 1];
            $next = $s[$ti + 1];
            if ($prev >= '0' && $prev <= '9' && $next >= '0' && $next <= '9') $tc = ' ';
        }
        $main = $main . $tc;
    }
    $rawSegs = explode(' ', $main);
    $segs = [];
    foreach ($rawSegs as $sg) {
        if ($sg !== '') $segs[] = $sg;
    }
    $tzOff = $off;
    if (count($segs) >= 2) {
        $tzParsed = _aot_parse_tz_token($segs[count($segs) - 1]);
        if ($tzParsed !== null) {
            $tzOff = $tzParsed;
            array_pop($segs);
        }
    }
    $dateStr = '';
    $timeStr = '';
    if (count($segs) === 1) {
        if (strpos($segs[0], ':') !== false) $timeStr = $segs[0];
        else $dateStr = $segs[0];
    } elseif (count($segs) === 2) {
        if (strpos($segs[0], ':') !== false) {
            $timeStr = $segs[0]; $dateStr = $segs[1];
        } else {
            $dateStr = $segs[0]; $timeStr = $segs[1];
        }
    } else {
        return false;
    }
    $year = $bp['year']; $month = $bp['mon']; $day = $bp['mday'];
    if ($dateStr !== '') {
        if (strlen($dateStr) === 8 && ctype_digit($dateStr)) {
            $year = intval(substr($dateStr, 0, 4));
            $month = intval(substr($dateStr, 4, 2));
            $day = intval(substr($dateStr, 6, 2));
        } else {
            $sep = '-';
            if (strpos($dateStr, '/') !== false) $sep = '/';
            $ds = explode($sep, $dateStr);
            if (count($ds) !== 3) return false;
            $a = $ds[0]; $b = $ds[1]; $c = $ds[2];
            if (strlen($a) === 4 || intval($a) > 31) {
                $year = intval($a);
                $month = _aot_month_num($b);
                if ($month === 0) $month = intval($b);
                $day = intval($c);
            } elseif (!ctype_digit($b)) {
                $day = intval($a);
                $month = _aot_month_num($b);
                $year = intval($c);
                if ($month === 0) return false;
            } else {
                $month = _aot_month_num($a);
                if ($month === 0) $month = intval($a);
                $day = intval($b);
                $year = intval($c);
            }
            if ($month < 1 || $month > 12 || $day < 1 || $day > 31) return false;
        }
    }
    $h = 0; $mi = 0; $se = 0;
    if ($timeStr !== '') {
        // Split an ISO-8601 timezone suffix attached to the time
        // (HH:MM:SSZ, HH:MM:SS+02:00, HH:MM:SS-0500).
        $tlen = strlen($timeStr);
        $tlast = $timeStr[$tlen - 1];
        if ($tlast === 'Z' || $tlast === 'z') {
            $tzOff = 0;
            $timeStr = substr($timeStr, 0, $tlen - 1);
        } else {
            $tail = substr($timeStr, 1);
            $tp = strpos($tail, '+');
            $tm = strpos($tail, '-');
            $splitAt = -1;
            if ($tp !== false) $splitAt = $tp + 1;
            if ($tm !== false) {
                $mpos = $tm + 1;
                if ($splitAt < 0 || $mpos > $splitAt) $splitAt = $mpos;
            }
            if ($splitAt > 0 && $splitAt < $tlen) {
                $cand = substr($timeStr, $splitAt);
                $parsedTz = _aot_parse_tz_token($cand);
                if ($parsedTz !== null) {
                    $tzOff = $parsedTz;
                    $timeStr = substr($timeStr, 0, $splitAt);
                }
            }
        }
        $tp = _aot_parse_time_part($timeStr);
        if ($tp === null) return false;
        $h = $tp[0]; $mi = $tp[1]; $se = $tp[2];
    }
    return _aot_days_from_civil($year, $month, $day) * 86400 + $h * 3600 + $mi * 60 + $se - $tzOff;
}

// ---------------------------------------------------------------------------
// PRNG: MT19937 matching PHP 7.4 mt_srand/mt_rand output sequences.
// ---------------------------------------------------------------------------
function _aot_mt_op($op, $arg = 0) {
    static $mt = null;
    static $idx = 624;
    if ($op === 0) {
        $s = $arg & 0xFFFFFFFF;
        $mt = [];
        $mt[0] = $s;
        for ($i = 1; $i < 624; $i++) {
            $prev = $mt[$i - 1];
            // Split the 32x32 multiply into 16-bit halves so no intermediate
        // exceeds the tagged-int range (PHP promotes int overflow to float).
        $a = 1812433253;
        $b = ($prev ^ ($prev >> 30)) & 0xFFFFFFFF;
        $prod = (((($a >> 16) * ($b >> 16)) & 0xFFFF) << 32)
            + (((($a >> 16) * ($b & 0xFFFF) + ($a & 0xFFFF) * ($b >> 16)) & 0xFFFF) << 16)
            + ($a & 0xFFFF) * ($b & 0xFFFF);
        $mt[$i] = ($prod + $i) & 0xFFFFFFFF;
        }
        $idx = 624;
        return 0;
    }
    if ($mt === null) {
        $s = (__aot_time() + 0x5A17) & 0xFFFFFFFF;
        $mt = [];
        $mt[0] = $s;
        for ($i = 1; $i < 624; $i++) {
            $prev = $mt[$i - 1];
            // Split the 32x32 multiply into 16-bit halves so no intermediate
        // exceeds the tagged-int range (PHP promotes int overflow to float).
        $a = 1812433253;
        $b = ($prev ^ ($prev >> 30)) & 0xFFFFFFFF;
        $prod = (((($a >> 16) * ($b >> 16)) & 0xFFFF) << 32)
            + (((($a >> 16) * ($b & 0xFFFF) + ($a & 0xFFFF) * ($b >> 16)) & 0xFFFF) << 16)
            + ($a & 0xFFFF) * ($b & 0xFFFF);
        $mt[$i] = ($prod + $i) & 0xFFFFFFFF;
        }
        $idx = 624;
    }
    if ($idx >= 624) {
        for ($i = 0; $i < 624; $i++) {
            $j = $i + 1;
            if ($j >= 624) $j = 0;
            $k = $i + 397;
            if ($k >= 624) $k = $k - 624;
            $y = ($mt[$i] & 0x80000000) | ($mt[$j] & 0x7FFFFFFF);
            $v = $mt[$k] ^ ($y >> 1);
            if (($y & 1) === 1) $v = $v ^ 0x9908B0DF;
            $mt[$i] = $v & 0xFFFFFFFF;
        }
        $idx = 0;
    }
    $y = $mt[$idx];
    $idx = $idx + 1;
    $y = $y ^ ($y >> 11);
    $y = $y ^ (($y << 7) & 0x9D2C5680);
    $y = $y ^ (($y << 15) & 0xEFC60000);
    $y = $y ^ ($y >> 18);
    return $y & 0xFFFFFFFF;
}
function mt_srand($seed = null, $mode = 0) {
    if ($seed === null) $seed = __aot_time();
    _aot_mt_op(0, intval($seed));
}
function srand($seed = null, $mode = 0) { mt_srand($seed, $mode); }
function mt_getrandmax() { return 2147483647; }
function getrandmax() { return 2147483647; }
function mt_rand($min = null, $max = null) {
    if ($min === null && $max === null) return _aot_mt_op(1) >> 1;
    if ($max === null) { $max = $min; $min = 0; }
    $min = intval($min); $max = intval($max);
    if ($max < $min) return false;
    $span = $max - $min + 1;
    if ($span <= 0) return $min + (_aot_mt_op(1) >> 1);
    return $min + intval(_aot_mt_op(1) % $span);
}
function rand($min = null, $max = null) { return mt_rand($min, $max); }
function random_int($min, $max) {
    $min = intval($min); $max = intval($max);
    if ($max < $min) return false;
    $span = $max - $min + 1;
    if ($span <= 0) return $min + (_aot_mt_op(1) >> 1);
    return $min + intval(_aot_mt_op(1) % $span);
}
function random_bytes($length) {
    $length = intval($length);
    if ($length < 1) return '';
    $out = '';
    for ($i = 0; $i < $length; $i += 4) {
        $word = __aot_random_u32();
        if (!is_int($word)) throw new Exception('Cryptographic random source failed');
        for ($j = 0; $j < 4 && $i + $j < $length; $j++) {
            $out .= chr(($word >> ($j * 8)) & 0xFF);
        }
    }
    return $out;
}
function uniqid($prefix = '', $more_entropy = false) {
    $ms = __aot_time_ms();
    $s = $prefix . sprintf('%08x%05x', intdiv($ms, 1000) & 0xFFFFFFFF, $ms & 0xFFFFF);
    if ($more_entropy) {
        $s = $s . '.' . _aot_pad8(($ms * 1000 + mt_rand(0, 999)) % 100000000);
    }
    return $s;
}
function _aot_pad8($v) {
    return substr('00000000' . $v, -8);
}
function str_shuffle($str) {
    $s = '' . $str;
    $n = strlen($s);
    if ($n < 2) return $s;
    $a = [];
    for ($i = 0; $i < $n; $i++) $a[] = $s[$i];
    for ($i = $n - 1; $i > 0; $i--) {
        $j = mt_rand(0, $i);
        if ($j !== $i) {
            $t = $a[$i];
            $a[$i] = $a[$j];
            $a[$j] = $t;
        }
    }
    $out = '';
    for ($i = 0; $i < $n; $i++) $out = $out . $a[$i];
    return $out;
}
function shuffle(&$array) {
    if (!is_array($array)) return false;
    $vals = [];
    foreach ($array as $v) $vals[] = $v;
    $n = count($vals);
    for ($i = $n - 1; $i > 0; $i--) {
        $j = mt_rand(0, $i);
        if ($j !== $i) {
            $tmp = $vals[$i];
            $vals[$i] = $vals[$j];
            $vals[$j] = $tmp;
        }
    }
    $array = $vals;
    return true;
}
function array_rand($array, $num = 1) {
    if (!is_array($array)) return null;
    $keys = [];
    foreach ($array as $k => $v) $keys[] = $k;
    $n = count($keys);
    if ($n === 0) return null;
    $num = intval($num);
    if ($num === 1) return $keys[mt_rand(0, $n - 1)];
    if ($num < 1 || $num > $n) return null;
    for ($i = $n - 1; $i > 0; $i--) {
        $j = mt_rand(0, $i);
        if ($j !== $i) {
            $tmp = $keys[$i];
            $keys[$i] = $keys[$j];
            $keys[$j] = $tmp;
        }
    }
    $out = [];
    for ($i = 0; $i < $num; $i++) $out[] = $keys[$i];
    return $out;
}

// Specialized byte helpers for the two regex patterns used by the compiler
// source itself. A small PCRE engine is out of scope; these cover the exact
// patterns so the compiler can compile its own source without skipping.
function __aot_sanitize_ident($s) {
    if (!is_string($s)) $s = '' . $s;
    $n = strlen($s);
    $out = '';
    for ($i = 0; $i < $n; $i++) {
        $c = $s[$i];
        $o = ord($c);
        if (($o >= 65 && $o <= 90) || ($o >= 97 && $o <= 122)
            || ($o >= 48 && $o <= 57) || $o === 95) {
            $out = $out . $c;
        } else {
            $out = $out . '_';
        }
    }
    return $out;
}
function __aot_is_abs_path($s) {
    if (!is_string($s)) $s = '' . $s;
    $n = strlen($s);
    if ($n < 1) return 0;
    $c = $s[0];
    if ($c === '/' || $c === '\\') return 1;
    if ($n >= 3) {
        $c1 = ord($s[1]);
        $c2 = $s[2];
        $o0 = ord($c);
        if ((($o0 >= 65 && $o0 <= 90) || ($o0 >= 97 && $o0 <= 122))
            && $c1 === 58 && ($c2 === '/' || $c2 === '\\')) return 1;
    }
    return 0;
}

// Pack a little-endian byte string. Supports the codes used by the compiler
// itself (q/Q/P=64-bit, v=16-bit, V/l/L=32-bit, C/c=8-bit, a/A/Z=raw string)
// with an optional repeat count. Big-endian codes fall back to little-endian.
function _aot_pack_le($v, $bytes) {
    $s = '';
    for ($i = 0; $i < $bytes; $i++) {
        $s = $s . chr($v & 0xFF);
        $v = $v >> 8;
    }
    return $s;
}
function _aot_pack_be($v, $bytes) {
    $s = '';
    for ($i = $bytes - 1; $i >= 0; $i--) {
        $s = $s . chr(($v >> ($i * 8)) & 0xFF);
    }
    return $s;
}
function _aot_pack_double_le($v) {
    if (is_nan($v)) return "\x00\x00\x00\x00\x00\x00\xf8\x7f";
    $sign = 0;
    if ($v < 0.0 || ($v == 0.0 && 1.0 / $v < 0.0)) $sign = 1;
    if (is_infinite($v)) {
        return "\x00\x00\x00\x00\x00\x00\xf0" . ($sign ? "\xff" : "\x7f");
    }
    if ($v == 0.0) {
        return "\x00\x00\x00\x00\x00\x00\x00" . ($sign ? "\x80" : "\x00");
    }
    $x = $sign ? -$v : $v;
    if ($x < PHP_FLOAT_MIN) {
        // Subnormal: value = mantissa * 2^-1074; doubling by 2 is exact.
        $i = 0;
        while ($i < 1074) { $x = $x * 2.0; $i = $i + 1; }
        $mi = intval(floor($x));
        $expField = 0;
    } else {
        $e = 0;
        while ($x >= 2.0) { $x = $x / 2.0; $e = $e + 1; }
        while ($x < 1.0) { $x = $x * 2.0; $e = $e - 1; }
        $expField = $e + 1023;
        $frac = $x - 1.0;
        $mant = 0.0;
        $i = 0;
        while ($i < 52) {
            $mant = $mant * 2.0;
            $frac = $frac * 2.0;
            if ($frac >= 1.0) { $mant = $mant + 1.0; $frac = $frac - 1.0; }
            $i = $i + 1;
        }
        $mi = intval($mant);
    }
    $mhi = intval(floor($mi / 4294967296));
    $mlo = $mi - $mhi * 4294967296;
    $hi = $sign * 2147483648 + $expField * 1048576 + $mhi;
    return _aot_pack_le($mlo, 4) . _aot_pack_le($hi, 4);
}
function _aot_pack_float_le($v) {
    if (is_nan($v)) return "\x00\x00\xc0\x7f";
    $sign = 0;
    if ($v < 0.0 || ($v == 0.0 && 1.0 / $v < 0.0)) $sign = 1;
    if (is_infinite($v)) return "\x00\x00\x80" . ($sign ? "\xff" : "\x7f");
    if ($v == 0.0) return "\x00\x00\x00" . ($sign ? "\x80" : "\x00");
    $x = $sign ? -$v : $v;
    $e = 0;
    while ($x >= 2.0) { $x = $x / 2.0; $e = $e + 1; }
    while ($x < 1.0) { $x = $x * 2.0; $e = $e - 1; }
    $expField = $e + 127;
    if ($expField >= 255) return "\x00\x00\x80" . ($sign ? "\xff" : "\x7f");
    $mant = 0;
    if ($expField > 0) {
        $scaled = ($x - 1.0) * 8388608.0;
        $n = intval(floor($scaled));
        $frac = $scaled - $n;
        if ($frac > 0.5 || ($frac == 0.5 && ($n & 1) === 1)) $n = $n + 1;
        if ($n >= 8388608) { $n = 0; $expField = $expField + 1; }
        if ($expField >= 255) return "\x00\x00\x80" . ($sign ? "\xff" : "\x7f");
        $mant = $n;
    } else {
        $expField = 0;
        $k = $e + 149;
        $scaled = $x;
        if ($k >= 0) {
            for ($i = 0; $i < $k; $i++) $scaled = $scaled * 2.0;
        } else {
            for ($i = 0; $i < -$k; $i++) $scaled = $scaled / 2.0;
        }
        $n = intval(floor($scaled));
        $frac = $scaled - $n;
        if ($frac > 0.5 || ($frac == 0.5 && ($n & 1) === 1)) $n = $n + 1;
        if ($n >= 8388608) { $n = 0; $expField = 1; }
        $mant = $n;
    }
    $bits = $sign * 2147483648 + $expField * 8388608 + $mant;
    return _aot_pack_le($bits, 4);
}
function _aot_pack_hex_nibble($ch) {
    $c = ord($ch);
    if ($c >= 48 && $c <= 57) return $c - 48;
    if ($c >= 65 && $c <= 70) return $c - 55;
    if ($c >= 97 && $c <= 102) return $c - 87;
    return 0;
}
function pack($format, ...$args) {
    $out = '';
    $n = strlen($format);
    $i = 0;
    $ai = 0;
    $argc = count($args);
    while ($i < $n) {
        $code = $format[$i];
        $i = $i + 1;
        $count = 0;
        while ($i < $n) {
            $c = ord($format[$i]);
            if ($c < 48 || $c > 57) break;
            $count = $count * 10 + ($c - 48);
            $i = $i + 1;
        }
        $star = false;
        if ($i < $n && $format[$i] === '*') {
            $star = true;
            $i = $i + 1;
        }
        if ($code === 'x' || $code === 'X' || $code === '@') {
            $rep = $star ? 0 : ($count === 0 ? 1 : $count);
            if ($code === 'x') {
                $j = 0;
                while ($j < $rep) { $out = $out . "\0"; $j = $j + 1; }
            } elseif ($code === 'X') {
                $cur = strlen($out);
                if ($rep >= $cur) $out = '';
                else $out = substr($out, 0, $cur - $rep);
            } else {
                while (strlen($out) < $rep) $out = $out . "\0";
            }
            continue;
        }
        if ($code === 'a' || $code === 'A' || $code === 'Z') {
            if ($ai >= $argc) {
                throw new ValueError('pack(): too few arguments');
            }
            $v = $args[$ai];
            $ai = $ai + 1;
            if (!is_string($v)) $v = '' . $v;
            if ($code === 'Z') {
                $z = strpos($v, "\0");
                if ($z !== false) $v = substr($v, 0, $z);
            }
            if ($star) {
                $out = $out . $v;
            } else {
                $target = $count === 0 ? 1 : $count;
                $v = substr($v, 0, $target);
                $pad = ($code === 'A') ? ' ' : "\0";
                while (strlen($v) < $target) $v = $v . $pad;
                $out = $out . $v;
            }
            continue;
        }
        if ($code === 'H' || $code === 'h') {
            if ($ai >= $argc) {
                throw new ValueError('pack(): too few arguments');
            }
            $v = $args[$ai];
            $ai = $ai + 1;
            if (!is_string($v)) $v = '' . $v;
            $nibbles = $star ? strlen($v) : ($count === 0 ? 1 : $count);
            $chars = strlen($v);
            $j = 0;
            while ($j < $nibbles) {
                $hi = 0;
                if ($j < $chars) $hi = _aot_pack_hex_nibble($v[$j]);
                $lo = 0;
                if ($j + 1 < $nibbles && $j + 1 < $chars) {
                    $lo = _aot_pack_hex_nibble($v[$j + 1]);
                }
                if ($code === 'H') $out = $out . chr(($hi << 4) | $lo);
                else $out = $out . chr(($lo << 4) | $hi);
                $j = $j + 2;
            }
            continue;
        }
        $bytes = 0;
        $be = false;
        $doubleMode = 0;
        if ($code === 'q' || $code === 'Q' || $code === 'P' || $code === 'p'
            || $code === 'J') {
            $bytes = 8;
            $be = ($code === 'J');
        } elseif ($code === 'v' || $code === 's' || $code === 'S' || $code === 'n') {
            $bytes = 2;
            $be = ($code === 'n');
        } elseif ($code === 'V' || $code === 'l' || $code === 'L' || $code === 'N') {
            $bytes = 4;
            $be = ($code === 'N');
        } elseif ($code === 'C' || $code === 'c') {
            $bytes = 1;
        } elseif ($code === 'e' || $code === 'E' || $code === 'd') {
            $bytes = 8;
            $doubleMode = 8;
            $be = ($code === 'E');
        } elseif ($code === 'g' || $code === 'G' || $code === 'f') {
            $bytes = 4;
            $doubleMode = 4;
            $be = ($code === 'G');
        } else {
            throw new ValueError('pack(): unknown format code ' . $code);
        }
        if ($star) $count = $argc - $ai;
        elseif ($count === 0) $count = 1;
        $j = 0;
        while ($j < $count) {
            if ($ai >= $argc) {
                throw new ValueError('pack(): too few arguments');
            }
            $v = $args[$ai];
            $ai = $ai + 1;
            if ($doubleMode === 8) {
                $bits = _aot_pack_double_le($v);
                if ($be) $bits = strrev($bits);
                $out = $out . $bits;
            } elseif ($doubleMode === 4) {
                $bits = _aot_pack_float_le($v);
                if ($be) $bits = strrev($bits);
                $out = $out . $bits;
            } elseif ($be) {
                $out = $out . _aot_pack_be(intval($v), $bytes);
            } else {
                $out = $out . _aot_pack_le(intval($v), $bytes);
            }
            $j = $j + 1;
        }
    }
    return $out;
}


// ---------------------------------------------------------------------------
// Hashing: md5, sha1, sha256, hash(), hash_hmac() implemented with 32-bit
// word arithmetic on byte strings (no native crypto dependency).
// ---------------------------------------------------------------------------
function _aot_u32le($s, $o) {
    return ord($s[$o]) | (ord($s[$o + 1]) << 8)
        | (ord($s[$o + 2]) << 16) | (ord($s[$o + 3]) << 24);
}
function _aot_u32be($s, $o) {
    return (ord($s[$o]) << 24) | (ord($s[$o + 1]) << 16)
        | (ord($s[$o + 2]) << 8) | ord($s[$o + 3]);
}
function _aot_rotl32($x, $n) {
    $x = $x & 0xFFFFFFFF;
    return (($x << $n) | ($x >> (32 - $n))) & 0xFFFFFFFF;
}
function _aot_rotr32($x, $n) {
    $x = $x & 0xFFFFFFFF;
    return (($x >> $n) | (($x << (32 - $n)) & 0xFFFFFFFF)) & 0xFFFFFFFF;
}
function _aot_bytes_to_hex($b) {
    static $hx = null;
    if ($hx === null) $hx = '0123456789abcdef';
    $out = '';
    $n = strlen($b);
    for ($i = 0; $i < $n; $i++) {
        $o = ord($b[$i]);
        $out = $out . $hx[$o >> 4] . $hx[$o & 15];
    }
    return $out;
}
function _aot_be32($w) {
    return chr(($w >> 24) & 0xFF) . chr(($w >> 16) & 0xFF)
        . chr(($w >> 8) & 0xFF) . chr($w & 0xFF);
}
function _aot_crc32_php($data) {
    $crc = 0xFFFFFFFF;
    $n = strlen($data);
    for ($i = 0; $i < $n; $i++) {
        $crc = ($crc ^ (ord($data[$i]) << 24)) & 0xFFFFFFFF;
        for ($b = 0; $b < 8; $b++) {
            if (($crc & 0x80000000) !== 0) {
                $crc = (($crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF;
            } else {
                $crc = ($crc << 1) & 0xFFFFFFFF;
            }
        }
    }
    $crc = ($crc ^ 0xFFFFFFFF) & 0xFFFFFFFF;
    return chr($crc & 0xFF) . chr(($crc >> 8) & 0xFF)
        . chr(($crc >> 16) & 0xFF) . chr(($crc >> 24) & 0xFF);
}
function _aot_md5_raw($msg) {
    static $K = null;
    static $S = null;
    if ($K === null) {
        $K = [
            0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE, 0xF57C0FAF, 0x4787C62A,
            0xA8304613, 0xFD469501, 0x698098D8, 0x8B44F7AF, 0xFFFF5BB1, 0x895CD7BE,
            0x6B901122, 0xFD987193, 0xA679438E, 0x49B40821, 0xF61E2562, 0xC040B340,
            0x265E5A51, 0xE9B6C7AA, 0xD62F105D, 0x02441453, 0xD8A1E681, 0xE7D3FBC8,
            0x21E1CDE6, 0xC33707D6, 0xF4D50D87, 0x455A14ED, 0xA9E3E905, 0xFCEFA3F8,
            0x676F02D9, 0x8D2A4C8A, 0xFFFA3942, 0x8771F681, 0x6D9D6122, 0xFDE5380C,
            0xA4BEEA44, 0x4BDECFA9, 0xF6BB4B60, 0xBEBFBC70, 0x289B7EC6, 0xEAA127FA,
            0xD4EF3085, 0x04881D05, 0xD9D4D039, 0xE6DB99E5, 0x1FA27CF8, 0xC4AC5665,
            0xF4292244, 0x432AFF97, 0xAB9423A7, 0xFC93A039, 0x655B59C3, 0x8F0CCC92,
            0xFFEFF47D, 0x85845DD1, 0x6FA87E4F, 0xFE2CE6E0, 0xA3014314, 0x4E0811A1,
            0xF7537E82, 0xBD3AF235, 0x2AD7D2BB, 0xEB86D391,
        ];
        $S = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
            5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
            4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
    }
    $len = strlen($msg);
    $msg = $msg . chr(0x80);
    $rem = strlen($msg) % 64;
    $pad = $rem <= 56 ? 56 - $rem : 120 - $rem;
    $msg = $msg . str_repeat("\0", $pad) . _aot_pack_le($len * 8, 8);
    $a0 = 0x67452301; $b0 = 0xEFCDAB89; $c0 = 0x98BADCFE; $d0 = 0x10325476;
    $total = strlen($msg);
    for ($off = 0; $off < $total; $off = $off + 64) {
        $M = [];
        for ($j = 0; $j < 16; $j++) $M[$j] = _aot_u32le($msg, $off + $j * 4);
        $a = $a0; $b = $b0; $c = $c0; $d = $d0;
        for ($i = 0; $i < 64; $i++) {
            if ($i < 16) {
                $f = ($b & $c) | ((~$b) & $d);
                $g = $i;
            } elseif ($i < 32) {
                $f = ($d & $b) | ((~$d) & $c);
                $g = (5 * $i + 1) % 16;
            } elseif ($i < 48) {
                $f = $b ^ $c ^ $d;
                $g = (3 * $i + 5) % 16;
            } else {
                $f = ($c ^ ($b | (~$d))) & 0xFFFFFFFF;
                $g = (7 * $i) % 16;
            }
            $f = ($f + $a + $K[$i] + $M[$g]) & 0xFFFFFFFF;
            $tmp = $d;
            $d = $c;
            $c = $b;
            $b = ($b + _aot_rotl32($f, $S[$i])) & 0xFFFFFFFF;
            $a = $tmp;
        }
        $a0 = ($a0 + $a) & 0xFFFFFFFF;
        $b0 = ($b0 + $b) & 0xFFFFFFFF;
        $c0 = ($c0 + $c) & 0xFFFFFFFF;
        $d0 = ($d0 + $d) & 0xFFFFFFFF;
    }
    $out = '';
    foreach ([$a0, $b0, $c0, $d0] as $w) {
        $out = $out . chr($w & 0xFF) . chr(($w >> 8) & 0xFF)
            . chr(($w >> 16) & 0xFF) . chr(($w >> 24) & 0xFF);
    }
    return $out;
}
function _aot_sha1_raw($msg) {
    $len = strlen($msg);
    $bitLen = $len * 8;
    $msg = $msg . chr(0x80);
    $rem = strlen($msg) % 64;
    $pad = $rem <= 56 ? 56 - $rem : 120 - $rem;
    $msg = $msg . str_repeat("\0", $pad);
    $hi = intdiv($bitLen, 4294967296);
    $lo = $bitLen % 4294967296;
    $msg = $msg . _aot_be32($hi) . _aot_be32($lo);
    $h0 = 0x67452301; $h1 = 0xEFCDAB89; $h2 = 0x98BADCFE;
    $h3 = 0x10325476; $h4 = 0xC3D2E1F0;
    $total = strlen($msg);
    for ($off = 0; $off < $total; $off = $off + 64) {
        $w = [];
        for ($i = 0; $i < 16; $i++) $w[$i] = _aot_u32be($msg, $off + $i * 4);
        for ($i = 16; $i < 80; $i++) {
            $x = ($w[$i - 3] ^ $w[$i - 8] ^ $w[$i - 14] ^ $w[$i - 16]) & 0xFFFFFFFF;
            $w[$i] = _aot_rotl32($x, 1);
        }
        $a = $h0; $b = $h1; $c = $h2; $d = $h3; $e = $h4;
        for ($i = 0; $i < 80; $i++) {
            if ($i < 20) {
                $f = ($b & $c) | ((~$b) & $d);
                $k = 0x5A827999;
            } elseif ($i < 40) {
                $f = $b ^ $c ^ $d;
                $k = 0x6ED9EBA1;
            } elseif ($i < 60) {
                $f = ($b & $c) | ($b & $d) | ($c & $d);
                $k = 0x8F1BBCDC;
            } else {
                $f = $b ^ $c ^ $d;
                $k = 0xCA62C1D6;
            }
            $temp = (_aot_rotl32($a, 5) + ($f & 0xFFFFFFFF) + $e + $k + $w[$i]) & 0xFFFFFFFF;
            $e = $d;
            $d = $c;
            $c = _aot_rotl32($b, 30);
            $b = $a;
            $a = $temp;
        }
        $h0 = ($h0 + $a) & 0xFFFFFFFF;
        $h1 = ($h1 + $b) & 0xFFFFFFFF;
        $h2 = ($h2 + $c) & 0xFFFFFFFF;
        $h3 = ($h3 + $d) & 0xFFFFFFFF;
        $h4 = ($h4 + $e) & 0xFFFFFFFF;
    }
    return _aot_be32($h0) . _aot_be32($h1) . _aot_be32($h2)
        . _aot_be32($h3) . _aot_be32($h4);
}
function _aot_sha256_raw($msg) {
    static $K = null;
    if ($K === null) {
        $K = [
            0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
            0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
            0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
            0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
            0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
            0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
            0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
            0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
            0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
            0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
            0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
        ];
    }
    $len = strlen($msg);
    $bitLen = $len * 8;
    $msg = $msg . chr(0x80);
    $rem = strlen($msg) % 64;
    $pad = $rem <= 56 ? 56 - $rem : 120 - $rem;
    $msg = $msg . str_repeat("\0", $pad);
    $hi = intdiv($bitLen, 4294967296);
    $lo = $bitLen % 4294967296;
    $msg = $msg . _aot_be32($hi) . _aot_be32($lo);
    $H = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];
    $total = strlen($msg);
    for ($off = 0; $off < $total; $off = $off + 64) {
        $w = [];
        for ($i = 0; $i < 16; $i++) $w[$i] = _aot_u32be($msg, $off + $i * 4);
        for ($i = 16; $i < 64; $i++) {
            $x = $w[$i - 15];
            $s0 = _aot_rotr32($x, 7) ^ _aot_rotr32($x, 18) ^ ($x >> 3);
            $x = $w[$i - 2];
            $s1 = _aot_rotr32($x, 17) ^ _aot_rotr32($x, 19) ^ ($x >> 10);
            $w[$i] = ($w[$i - 16] + $s0 + $w[$i - 7] + $s1) & 0xFFFFFFFF;
        }
        $a = $H[0]; $b = $H[1]; $c = $H[2]; $d = $H[3];
        $e = $H[4]; $f = $H[5]; $g = $H[6]; $h = $H[7];
        for ($i = 0; $i < 64; $i++) {
            $S1 = _aot_rotr32($e, 6) ^ _aot_rotr32($e, 11) ^ _aot_rotr32($e, 25);
            $ch = ($e & $f) ^ ((~$e) & $g);
            $ch = $ch & 0xFFFFFFFF;
            $t1 = ($h + $S1 + $ch + $K[$i] + $w[$i]) & 0xFFFFFFFF;
            $S0 = _aot_rotr32($a, 2) ^ _aot_rotr32($a, 13) ^ _aot_rotr32($a, 22);
            $maj = (($a & $b) ^ ($a & $c) ^ ($b & $c)) & 0xFFFFFFFF;
            $t2 = ($S0 + $maj) & 0xFFFFFFFF;
            $h = $g; $g = $f; $f = $e;
            $e = ($d + $t1) & 0xFFFFFFFF;
            $d = $c; $c = $b; $b = $a;
            $a = ($t1 + $t2) & 0xFFFFFFFF;
        }
        $H[0] = ($H[0] + $a) & 0xFFFFFFFF;
        $H[1] = ($H[1] + $b) & 0xFFFFFFFF;
        $H[2] = ($H[2] + $c) & 0xFFFFFFFF;
        $H[3] = ($H[3] + $d) & 0xFFFFFFFF;
        $H[4] = ($H[4] + $e) & 0xFFFFFFFF;
        $H[5] = ($H[5] + $f) & 0xFFFFFFFF;
        $H[6] = ($H[6] + $g) & 0xFFFFFFFF;
        $H[7] = ($H[7] + $h) & 0xFFFFFFFF;
    }
    $out = '';
    for ($i = 0; $i < 8; $i++) $out = $out . _aot_be32($H[$i]);
    return $out;
}
// 64-bit words are represented as [hi32, lo32] pairs of unsigned 32-bit
// integers so that SHA-512 arithmetic never relies on signed int64 overflow
// (which would promote to float in PHP).
function _aot_u64_be($bytes, $off) {
    $hi = (ord($bytes[$off]) << 24) | (ord($bytes[$off + 1]) << 16) |
        (ord($bytes[$off + 2]) << 8) | ord($bytes[$off + 3]);
    $lo = (ord($bytes[$off + 4]) << 24) | (ord($bytes[$off + 5]) << 16) |
        (ord($bytes[$off + 6]) << 8) | ord($bytes[$off + 7]);
    return [$hi, $lo];
}
function _aot_u64_bytes($w) {
    return _aot_be32($w[0]) . _aot_be32($w[1]);
}
function _aot_u64_add4($a, $b, $c, $d) {
    $lo = $a[1] + $b[1] + $c[1] + $d[1];
    $hi = $a[0] + $b[0] + $c[0] + $d[0] + intdiv($lo, 4294967296);
    return [$hi % 4294967296, $lo % 4294967296];
}
function _aot_u64_xor($a, $b) {
    return [$a[0] ^ $b[0], $a[1] ^ $b[1]];
}
function _aot_u64_and($a, $b) {
    return [$a[0] & $b[0], $a[1] & $b[1]];
}
function _aot_u64_not($a) {
    return [$a[0] ^ 0xFFFFFFFF, $a[1] ^ 0xFFFFFFFF];
}
function _aot_u64_shr($a, $n) {
    if ($n === 0) return $a;
    if ($n === 32) return [0, $a[0]];
    if ($n > 32) return _aot_u64_shr([0, $a[0]], $n - 32);
    $mask = (1 << $n) - 1;
    return [$a[0] >> $n, ($a[1] >> $n) | (($a[0] & $mask) << (32 - $n))];
}
function _aot_u64_rotr_small($a, $n) {
    $mask = (1 << $n) - 1;
    return [(($a[0] >> $n) | (($a[1] & $mask) << (32 - $n))) & 0xFFFFFFFF,
        (($a[1] >> $n) | (($a[0] & $mask) << (32 - $n))) & 0xFFFFFFFF];
}
function _aot_u64_rotl_small($a, $n) {
    $r = 32 - $n;
    $mask = (1 << $n) - 1;
    return [(($a[0] << $n) | (($a[1] >> $r) & $mask)) & 0xFFFFFFFF,
        (($a[1] << $n) | (($a[0] >> $r) & $mask)) & 0xFFFFFFFF];
}
function _aot_u64_rotr($a, $n) {
    if ($n === 0) return $a;
    if ($n === 32) return [$a[1], $a[0]];
    if ($n < 32) return _aot_u64_rotr_small($a, $n);
    return _aot_u64_rotl_small($a, 64 - $n);
}
function _aot_sha512_raw($msg, $is384 = false) {
    static $K = null;
    if ($K === null) {
        $K = [
            [0x428A2F98, 0xD728AE22], [0x71374491, 0x23EF65CD], [0xB5C0FBCF, 0xEC4D3B2F], [0xE9B5DBA5, 0x8189DBBC],
            [0x3956C25B, 0xF348B538], [0x59F111F1, 0xB605D019], [0x923F82A4, 0xAF194F9B], [0xAB1C5ED5, 0xDA6D8118],
            [0xD807AA98, 0xA3030242], [0x12835B01, 0x45706FBE], [0x243185BE, 0x4EE4B28C], [0x550C7DC3, 0xD5FFB4E2],
            [0x72BE5D74, 0xF27B896F], [0x80DEB1FE, 0x3B1696B1], [0x9BDC06A7, 0x25C71235], [0xC19BF174, 0xCF692694],
            [0xE49B69C1, 0x9EF14AD2], [0xEFBE4786, 0x384F25E3], [0x0FC19DC6, 0x8B8CD5B5], [0x240CA1CC, 0x77AC9C65],
            [0x2DE92C6F, 0x592B0275], [0x4A7484AA, 0x6EA6E483], [0x5CB0A9DC, 0xBD41FBD4], [0x76F988DA, 0x831153B5],
            [0x983E5152, 0xEE66DFAB], [0xA831C66D, 0x2DB43210], [0xB00327C8, 0x98FB213F], [0xBF597FC7, 0xBEEF0EE4],
            [0xC6E00BF3, 0x3DA88FC2], [0xD5A79147, 0x930AA725], [0x06CA6351, 0xE003826F], [0x14292967, 0x0A0E6E70],
            [0x27B70A85, 0x46D22FFC], [0x2E1B2138, 0x5C26C926], [0x4D2C6DFC, 0x5AC42AED], [0x53380D13, 0x9D95B3DF],
            [0x650A7354, 0x8BAF63DE], [0x766A0ABB, 0x3C77B2A8], [0x81C2C92E, 0x47EDAEE6], [0x92722C85, 0x1482353B],
            [0xA2BFE8A1, 0x4CF10364], [0xA81A664B, 0xBC423001], [0xC24B8B70, 0xD0F89791], [0xC76C51A3, 0x0654BE30],
            [0xD192E819, 0xD6EF5218], [0xD6990624, 0x5565A910], [0xF40E3585, 0x5771202A], [0x106AA070, 0x32BBD1B8],
            [0x19A4C116, 0xB8D2D0C8], [0x1E376C08, 0x5141AB53], [0x2748774C, 0xDF8EEB99], [0x34B0BCB5, 0xE19B48A8],
            [0x391C0CB3, 0xC5C95A63], [0x4ED8AA4A, 0xE3418ACB], [0x5B9CCA4F, 0x7763E373], [0x682E6FF3, 0xD6B2B8A3],
            [0x748F82EE, 0x5DEFB2FC], [0x78A5636F, 0x43172F60], [0x84C87814, 0xA1F0AB72], [0x8CC70208, 0x1A6439EC],
            [0x90BEFFFA, 0x23631E28], [0xA4506CEB, 0xDE82BDE9], [0xBEF9A3F7, 0xB2C67915], [0xC67178F2, 0xE372532B],
            [0xCA273ECE, 0xEA26619C], [0xD186B8C7, 0x21C0C207], [0xEADA7DD6, 0xCDE0EB1E], [0xF57D4F7F, 0xEE6ED178],
            [0x06F067AA, 0x72176FBA], [0x0A637DC5, 0xA2C898A6], [0x113F9804, 0xBEF90DAE], [0x1B710B35, 0x131C471B],
            [0x28DB77F5, 0x23047D84], [0x32CAAB7B, 0x40C72493], [0x3C9EBE0A, 0x15C9BEBC], [0x431D67C4, 0x9C100D4C],
            [0x4CC5D4BE, 0xCB3E42B6], [0x597F299C, 0xFC657E2A], [0x5FCB6FAB, 0x3AD6FAEC], [0x6C44198C, 0x4A475817],
        ];
    }
    $len = strlen($msg);
    $bitLen = $len * 8;
    $msg = $msg . chr(0x80);
    $rem = strlen($msg) % 128;
    $pad = $rem <= 112 ? 112 - $rem : 240 - $rem;
    $msg = $msg . str_repeat("\0", $pad);
    $msg = $msg . _aot_be32(0) . _aot_be32(0) .
        _aot_be32(intdiv($bitLen, 4294967296)) . _aot_be32($bitLen % 4294967296);
    if ($is384) {
        $H = [
            [0xCBBB9D5D, 0xC1059ED8], [0x629A292A, 0x367CD507],
            [0x9159015A, 0x3070DD17], [0x152FECD8, 0xF70E5939],
            [0x67332667, 0xFFC00B31], [0x8EB44A87, 0x68581511],
            [0xDB0C2E0D, 0x64F98FA7], [0x47B5481D, 0xBEFA4FA4],
        ];
    } else {
        $H = [
            [0x6A09E667, 0xF3BCC908], [0xBB67AE85, 0x84CAA73B],
            [0x3C6EF372, 0xFE94F82B], [0xA54FF53A, 0x5F1D36F1],
            [0x510E527F, 0xADE682D1], [0x9B05688C, 0x2B3E6C1F],
            [0x1F83D9AB, 0xFB41BD6B], [0x5BE0CD19, 0x137E2179],
        ];
    }
    $total = strlen($msg);
    for ($off = 0; $off < $total; $off = $off + 128) {
        $w = [];
        for ($i = 0; $i < 16; $i++) $w[$i] = _aot_u64_be($msg, $off + $i * 8);
        for ($i = 16; $i < 80; $i++) {
            $s0 = _aot_u64_xor(_aot_u64_xor(_aot_u64_rotr($w[$i - 15], 1),
                _aot_u64_rotr($w[$i - 15], 8)), _aot_u64_shr($w[$i - 15], 7));
            $s1 = _aot_u64_xor(_aot_u64_xor(_aot_u64_rotr($w[$i - 2], 19),
                _aot_u64_rotr($w[$i - 2], 61)), _aot_u64_shr($w[$i - 2], 6));
            $w[$i] = _aot_u64_add4($w[$i - 16], $s0, $w[$i - 7], $s1);
        }
        $a = $H[0]; $b = $H[1]; $c = $H[2]; $d = $H[3];
        $e = $H[4]; $f = $H[5]; $g = $H[6]; $h = $H[7];
        for ($i = 0; $i < 80; $i++) {
            $S1 = _aot_u64_xor(_aot_u64_xor(_aot_u64_rotr($e, 14),
                _aot_u64_rotr($e, 18)), _aot_u64_rotr($e, 41));
            $ch = _aot_u64_xor(_aot_u64_and($e, $f), _aot_u64_and(_aot_u64_not($e), $g));
            $t1 = _aot_u64_add4($h, $S1, $ch, $K[$i]);
            $t1 = _aot_u64_add4($t1, $w[$i], [0, 0], [0, 0]);
            $S0 = _aot_u64_xor(_aot_u64_xor(_aot_u64_rotr($a, 28),
                _aot_u64_rotr($a, 34)), _aot_u64_rotr($a, 39));
            $maj = _aot_u64_xor(_aot_u64_xor(_aot_u64_and($a, $b),
                _aot_u64_and($a, $c)), _aot_u64_and($b, $c));
            $t2 = _aot_u64_add4($S0, $maj, [0, 0], [0, 0]);
            $h = $g; $g = $f; $f = $e;
            $e = _aot_u64_add4($d, $t1, [0, 0], [0, 0]);
            $d = $c; $c = $b; $b = $a;
            $a = _aot_u64_add4($t1, $t2, [0, 0], [0, 0]);
        }
        $H[0] = _aot_u64_add4($H[0], $a, [0, 0], [0, 0]);
        $H[1] = _aot_u64_add4($H[1], $b, [0, 0], [0, 0]);
        $H[2] = _aot_u64_add4($H[2], $c, [0, 0], [0, 0]);
        $H[3] = _aot_u64_add4($H[3], $d, [0, 0], [0, 0]);
        $H[4] = _aot_u64_add4($H[4], $e, [0, 0], [0, 0]);
        $H[5] = _aot_u64_add4($H[5], $f, [0, 0], [0, 0]);
        $H[6] = _aot_u64_add4($H[6], $g, [0, 0], [0, 0]);
        $H[7] = _aot_u64_add4($H[7], $h, [0, 0], [0, 0]);
    }
    $out = '';
    $words = $is384 ? 6 : 8;
    for ($i = 0; $i < $words; $i++) $out = $out . _aot_u64_bytes($H[$i]);
    return $out;
}
function _aot_hash_raw($algo, $data) {
    $algo = strtolower('' . $algo);
    if ($algo === 'md5') return _aot_md5_raw($data);
    if ($algo === 'sha1') return _aot_sha1_raw($data);
    if ($algo === 'sha256') return _aot_sha256_raw($data);
    if ($algo === 'sha512') return _aot_sha512_raw($data);
    if ($algo === 'sha384') return _aot_sha512_raw($data, true);
    if ($algo === 'crc32') {
        return _aot_crc32_php($data);
    }
    return null;
}
function _aot_hash_block_size($algo) {
    if ($algo === 'sha384' || $algo === 'sha512') return 128;
    return 64;
}
function md5($string, $raw_output = false) {
    $r = _aot_md5_raw('' . $string);
    return $raw_output ? $r : _aot_bytes_to_hex($r);
}
function sha1($string, $raw_output = false) {
    $r = _aot_sha1_raw('' . $string);
    return $raw_output ? $r : _aot_bytes_to_hex($r);
}
function hash($algo, $data, $raw_output = false) {
    $r = _aot_hash_raw($algo, '' . $data);
    if ($r === null) return false;
    return $raw_output ? $r : _aot_bytes_to_hex($r);
}
function hash_hmac($algo, $data, $key, $raw_output = false) {
    $algo = strtolower('' . $algo);
    $block = _aot_hash_block_size($algo);
    $key = '' . $key;
    if (strlen($key) > $block) {
        $key = _aot_hash_raw($algo, $key);
        if ($key === null) return false;
    }
    $key = $key . str_repeat("\0", $block - strlen($key));
    $ipad = '';
    $opad = '';
    for ($i = 0; $i < $block; $i++) {
        $k = ord($key[$i]);
        $ipad = $ipad . chr($k ^ 0x36);
        $opad = $opad . chr($k ^ 0x5C);
    }
    $inner = _aot_hash_raw($algo, $ipad . $data);
    if ($inner === null) return false;
    $outer = _aot_hash_raw($algo, $opad . $inner);
    if ($outer === null) return false;
    return $raw_output ? $outer : _aot_bytes_to_hex($outer);
}
function hash_equals($known, $user) {
    $a = '' . $known; $b = '' . $user;
    if (strlen($a) !== strlen($b)) return false;
    $diff = 0;
    $n = strlen($a);
    for ($i = 0; $i < $n; $i++) {
        $diff = $diff | (ord($a[$i]) ^ ord($b[$i]));
    }
    return $diff === 0;
}
function md5_file($filename, $raw_output = false) {
    $c = file_get_contents($filename);
    if ($c === false) return false;
    return md5($c, $raw_output);
}
function sha1_file($filename, $raw_output = false) {
    $c = file_get_contents($filename);
    if ($c === false) return false;
    return sha1($c, $raw_output);
}
function hash_file($algo, $filename, $raw_output = false) {
    $c = file_get_contents($filename);
    if ($c === false) return false;
    return hash($algo, $c, $raw_output);
}

// ---------------------------------------------------------------------------
// Regular expressions: a compact backtracking engine written in the AOT PHP
// subset, covering the common PCRE subset (literals, ., classes, anchors,
// groups, alternation, greedy/lazy quantifiers, backreferences, i/m/s/x/U).
// ---------------------------------------------------------------------------
function _re_ci_char($c) {
    $o = ord($c);
    if ($o >= 65 && $o <= 90) return chr($o + 32);
    return $c;
}
function _re_chars_eq($a, $b, $ci) {
    if ($a === $b) return true;
    if ($ci) return _re_ci_char($a) === _re_ci_char($b);
    return false;
}
function _re_is_word($o) {
    return ($o >= 48 && $o <= 57) || ($o >= 65 && $o <= 90)
        || ($o >= 97 && $o <= 122) || $o === 95;
}
function _re_set_init() {
    $a = [];
    for ($i = 0; $i < 256; $i++) $a[$i] = 0;
    return $a;
}
function _re_set_range(&$set, $a, $b) {
    if ($a > $b) { $t = $a; $a = $b; $b = $t; }
    for ($i = $a; $i <= $b; $i++) $set[$i] = 1;
}
function _re_set_add(&$set, $o) { $set[$o] = 1; }
function _re_add_shorthand(&$set, $c) {
    $base = _re_set_init();
    $k = $c;
    $upper = false;
    if ($c === 'D') { $k = 'd'; $upper = true; }
    elseif ($c === 'W') { $k = 'w'; $upper = true; }
    elseif ($c === 'S') { $k = 's'; $upper = true; }
    if ($k === 'd') {
        _re_set_range($base, 48, 57);
    } elseif ($k === 'w') {
        _re_set_range($base, 48, 57);
        _re_set_range($base, 65, 90);
        _re_set_range($base, 97, 122);
        _re_set_add($base, 95);
    } else {
        _re_set_add($base, 9); _re_set_add($base, 10); _re_set_add($base, 11);
        _re_set_add($base, 12); _re_set_add($base, 13); _re_set_add($base, 32);
    }
    for ($i = 0; $i < 256; $i++) {
        if (($base[$i] === 1) !== $upper) $set[$i] = 1;
    }
}
function _re_hexval($c) {
    $o = ord($c);
    if ($o >= 48 && $o <= 57) return $o - 48;
    if ($o >= 65 && $o <= 70) return $o - 55;
    if ($o >= 97 && $o <= 102) return $o - 87;
    return -1;
}
function _re_escape_char($s, &$i) {
    $n = strlen($s);
    $c = $s[$i];
    $i = $i + 1;
    if ($c === 'n') return "\n";
    if ($c === 'r') return "\r";
    if ($c === 't') return "\t";
    if ($c === 'f') return "\f";
    if ($c === 'v') return "\x0B";
    if ($c === 'e') return "\x1B";
    if ($c === 'x') {
        $v = 0; $cnt = 0;
        while ($i < $n && $cnt < 2) {
            $h = _re_hexval($s[$i]);
            if ($h < 0) break;
            $v = $v * 16 + $h;
            $i = $i + 1; $cnt = $cnt + 1;
        }
        if ($cnt === 0) return 'x';
        return chr($v);
    }
    if (ctype_digit($c)) {
        $v = ord($c) - 48;
        $cnt = 1;
        while ($i < $n && $cnt < 3 && ctype_digit($s[$i])) {
            $v = $v * 8 + (ord($s[$i]) - 48);
            $i = $i + 1; $cnt = $cnt + 1;
        }
        return chr($v & 0xFF);
    }
    return $c;
}
function _re_parse_class($s, &$i, $flags) {
    $n = strlen($s);
    $i = $i + 1;
    $neg = false;
    if ($i < $n && $s[$i] === '^') { $neg = true; $i = $i + 1; }
    $set = _re_set_init();
    $first = true;
    while ($i < $n) {
        $c = $s[$i];
        if ($c === ']' && !$first) {
            $i = $i + 1;
            return ['t' => 'cls', 'set' => $set, 'neg' => $neg];
        }
        $first = false;
        $single = '';
        $shorthand = false;
        if ($c === '\\') {
            $i = $i + 1;
            if ($i >= $n) return null;
            $e = $s[$i];
            if ($e === 'd' || $e === 'D' || $e === 'w' || $e === 'W'
                || $e === 's' || $e === 'S') {
                _re_add_shorthand($set, $e);
                $i = $i + 1;
                $shorthand = true;
            } else {
                $single = _re_escape_char($s, $i);
            }
        } else {
            $single = $c;
            $i = $i + 1;
        }
        if ($shorthand) continue;
        if ($i + 1 < $n && $s[$i] === '-' && $s[$i + 1] !== ']') {
            $i = $i + 1;
            $c2 = $s[$i];
            if ($c2 === '\\') {
                $i = $i + 1;
                if ($i >= $n) return null;
                $single2 = _re_escape_char($s, $i);
            } else {
                $single2 = $c2;
                $i = $i + 1;
            }
            _re_set_range($set, ord($single), ord($single2));
        } else {
            _re_set_add($set, ord($single));
        }
    }
    return null;
}
function _re_parse_escape($s, &$i, $flags, &$gcount) {
    $n = strlen($s);
    if ($i >= $n) return null;
    $c = $s[$i];
    $i = $i + 1;
    if ($c === 'd' || $c === 'D' || $c === 'w' || $c === 'W'
        || $c === 's' || $c === 'S') {
        $set = _re_set_init();
        _re_add_shorthand($set, $c);
        return ['t' => 'cls', 'set' => $set, 'neg' => false];
    }
    if ($c === 'b') return ['t' => 'wb'];
    if ($c === 'B') return ['t' => 'nwb'];
    if ($c === 'A') return ['t' => 'bos'];
    if ($c === 'z') return ['t' => 'eos'];
    if ($c === 'Z') return ['t' => 'eos2'];
    if ($c >= '1' && $c <= '9') {
        $start = $i - 1;
        $id = ord($c) - 48;
        while ($i < $n && $id * 10 + 9 <= $gcount && ctype_digit($s[$i])) {
            $id = $id * 10 + (ord($s[$i]) - 48);
            $i = $i + 1;
        }
        if ($id <= $gcount) return ['t' => 'bref', 'id' => $id];
        $i = $start;
        $ch = _re_escape_char($s, $i);
        return ['t' => 'lit', 'c' => $ch];
    }
    $i = $i - 1;
    $ch = _re_escape_char($s, $i);
    return ['t' => 'lit', 'c' => $ch];
}
function _re_parse_atom($s, &$i, $flags, &$gcount) {
    $n = strlen($s);
    if ($i >= $n) return null;
    $c = $s[$i];
    if ($c === '(') {
        $i = $i + 1;
        $id = 0;
        if ($i < $n && $s[$i] === '?') {
            $i = $i + 1;
            if ($i >= $n) return null;
            $q = $s[$i];
            if ($q === ':') {
                $i = $i + 1;
            } elseif ($q === '#') {
                while ($i < $n && $s[$i] !== ')') $i = $i + 1;
                if ($i >= $n) return null;
                $i = $i + 1;
                return ['t' => 'empty'];
            } elseif ($q === '<') {
                if ($i + 1 < $n && ($s[$i + 1] === '=' || $s[$i + 1] === '!')) return null;
                $i = $i + 1;
                while ($i < $n && $s[$i] !== '>') $i = $i + 1;
                if ($i >= $n) return null;
                $i = $i + 1;
                $gcount = $gcount + 1;
                $id = $gcount;
            } elseif ($q === 'P') {
                $i = $i + 1;
                if ($i >= $n || $s[$i] !== '<') return null;
                while ($i < $n && $s[$i] !== '>') $i = $i + 1;
                if ($i >= $n) return null;
                $i = $i + 1;
                $gcount = $gcount + 1;
                $id = $gcount;
            } elseif ($q === 'i' || $q === 'm' || $q === 's' || $q === 'x' || $q === '-') {
                $local = $flags;
                $on = true;
                while ($i < $n) {
                    $ch = $s[$i];
                    if ($ch === '-') { $on = false; $i = $i + 1; continue; }
                    if ($ch === ':' || $ch === ')') break;
                    if ($ch === 'i' || $ch === 'm' || $ch === 's' || $ch === 'x') {
                        $local[$ch] = $on;
                    }
                    $i = $i + 1;
                }
                if ($i >= $n) return null;
                if ($s[$i] === ')') {
                    $i = $i + 1;
                    return ['t' => 'empty'];
                }
                $i = $i + 1;
                $alts = _re_parse_alts($s, $i, $local, $gcount, ')');
                if (!is_array($alts)) return null;
                if ($i >= $n || $s[$i] !== ')') return null;
                $i = $i + 1;
                return ['t' => 'grp', 'id' => 0, 'alts' => $alts];
            } else {
                return null;
            }
        } else {
            $gcount = $gcount + 1;
            $id = $gcount;
        }
        $alts = _re_parse_alts($s, $i, $flags, $gcount, ')');
        if (!is_array($alts)) return null;
        if ($i >= $n || $s[$i] !== ')') return null;
        $i = $i + 1;
        return ['t' => 'grp', 'id' => $id, 'alts' => $alts];
    }
    if ($c === '[') return _re_parse_class($s, $i, $flags);
    if ($c === '.') { $i = $i + 1; return ['t' => 'any']; }
    if ($c === '^') { $i = $i + 1; return ['t' => 'bol']; }
    if ($c === '$') { $i = $i + 1; return ['t' => 'eol']; }
    if ($c === '\\') {
        $i = $i + 1;
        return _re_parse_escape($s, $i, $flags, $gcount);
    }
    if ($c === ')' || $c === '|' || $c === '*' || $c === '+' || $c === '?') return null;
    $i = $i + 1;
    return ['t' => 'lit', 'c' => $c];
}
function _re_skip_x($s, &$i) {
    $n = strlen($s);
    while ($i < $n) {
        $c = $s[$i];
        if ($c === ' ' || $c === "\t" || $c === "\n" || $c === "\r"
            || $c === "\f" || $c === "\x0B") {
            $i = $i + 1;
            continue;
        }
        if ($c === '#') {
            while ($i < $n && $s[$i] !== "\n") $i = $i + 1;
            continue;
        }
        break;
    }
}
function _re_parse_alts($s, &$i, $flags, &$gcount, $stop) {
    $n = strlen($s);
    $alts = [];
    $seq = [];
    while (true) {
        if ($flags['x']) _re_skip_x($s, $i);
        if ($i >= $n) { $alts[] = $seq; break; }
        $c = $s[$i];
        if ($c === '|') {
            $alts[] = $seq;
            $seq = [];
            $i = $i + 1;
            continue;
        }
        if ($stop !== '' && $c === $stop) { $alts[] = $seq; break; }
        $atom = _re_parse_atom($s, $i, $flags, $gcount);
        if (!is_array($atom)) return null;
        if ($flags['x']) _re_skip_x($s, $i);
        if ($i < $n) {
            $qc = $s[$i];
            $min = 1; $max = 1; $isq = false;
            if ($qc === '*') { $min = 0; $max = -1; $isq = true; $i = $i + 1; }
            elseif ($qc === '+') { $min = 1; $max = -1; $isq = true; $i = $i + 1; }
            elseif ($qc === '?') { $min = 0; $max = 1; $isq = true; $i = $i + 1; }
            elseif ($qc === '{') {
                $j = $i + 1;
                $d1 = '';
                while ($j < $n && ctype_digit($s[$j])) { $d1 = $d1 . $s[$j]; $j = $j + 1; }
                if ($d1 !== '') {
                    if ($j < $n && $s[$j] === '}') {
                        $min = intval($d1); $max = $min; $isq = true; $i = $j + 1;
                    } elseif ($j < $n && $s[$j] === ',') {
                        $j2 = $j + 1;
                        $d2 = '';
                        while ($j2 < $n && ctype_digit($s[$j2])) { $d2 = $d2 . $s[$j2]; $j2 = $j2 + 1; }
                        if ($j2 < $n && $s[$j2] === '}') {
                            $min = intval($d1);
                            $max = $d2 === '' ? -1 : intval($d2);
                            $isq = true;
                            $i = $j2 + 1;
                        }
                    }
                }
            }
            if ($isq) {
                $greedy = true;
                if ($i < $n && $s[$i] === '?') { $greedy = false; $i = $i + 1; }
                elseif ($i < $n && $s[$i] === '+') { $i = $i + 1; }
                if ($flags['U']) $greedy = !$greedy;
                $atom = ['t' => 'q', 'min' => $min, 'max' => $max,
                    'greedy' => $greedy, 'atom' => $atom];
            }
        }
        $seq[] = $atom;
    }
    return $alts;
}
function _re_parse_pattern($body, $mods) {
    $flags = ['i' => false, 'm' => false, 's' => false, 'x' => false, 'U' => false];
    $mn = strlen($mods);
    for ($k = 0; $k < $mn; $k++) {
        $m = $mods[$k];
        if ($m === 'i' || $m === 'm' || $m === 's' || $m === 'x' || $m === 'U') {
            $flags[$m] = true;
        } elseif ($m === 'u' || $m === 'A' || $m === 'D' || $m === 'S'
            || $m === 'X' || $m === 'J') {
            // accepted; byte semantics
        } else {
            return null;
        }
    }
    $i = 0;
    $gcount = 0;
    $alts = _re_parse_alts($body, $i, $flags, $gcount, '');
    if (!is_array($alts)) return null;
    if ($i < strlen($body)) return null;
    return ['alts' => $alts, 'groups' => $gcount, 'flags' => $flags];
}

function _re_simple_ok($st, $atom, $pos) {
    if ($pos >= $st['len']) return false;
    $subj = $st['subj'];
    $c = $subj[$pos];
    $t = $atom['t'];
    if ($t === 'lit') return _re_chars_eq($c, $atom['c'], $st['flags']['i']);
    if ($t === 'any') return $st['flags']['s'] || $c !== "\n";
    if ($t === 'cls') {
        $o = ord($c);
        $in = $atom['set'][$o] === 1;
        if (!$in && $st['flags']['i']) {
            if ($o >= 65 && $o <= 90) $in = $atom['set'][$o + 32] === 1;
            elseif ($o >= 97 && $o <= 122) $in = $atom['set'][$o - 32] === 1;
        }
        if ($atom['neg']) return !$in;
        return $in;
    }
    return false;
}
function _re_quant_rec($st, $q, $pos, $caps, $count, $k) {
    $min = $q['min'];
    $max = $q['max'];
    if ($q['greedy']) {
        if ($max < 0 || $count < $max) {
            $p0 = $pos;
            $c0 = $count;
            $atomK = function($p, $c) use ($st, $q, $p0, $c0, $k) {
                if ($p === $p0) {
                    if ($c0 + 1 >= $q['min']) return $k($p, $c);
                    return null;
                }
                return _re_quant_rec($st, $q, $p, $c, $c0 + 1, $k);
            };
            $r = _re_match_node($st, $q['atom'], $pos, $caps, $atomK);
            if ($r !== null) return $r;
        }
        if ($count >= $min) return $k($pos, $caps);
        return null;
    }
    if ($count >= $min) {
        $r = $k($pos, $caps);
        if ($r !== null) return $r;
    }
    if ($max < 0 || $count < $max) {
        $p0 = $pos;
        $c0 = $count;
        $atomK = function($p, $c) use ($st, $q, $p0, $c0, $k) {
            if ($p === $p0) {
                if ($c0 + 1 >= $q['min']) return $k($p, $c);
                return null;
            }
            return _re_quant_rec($st, $q, $p, $c, $c0 + 1, $k);
        };
        return _re_match_node($st, $q['atom'], $pos, $caps, $atomK);
    }
    return null;
}
function _re_match_node($st, $node, $pos, $caps, $k) {
    $t = $node['t'];
    if ($t === 'lit' || $t === 'any' || $t === 'cls') {
        if ($t === 'lit') {
            if ($pos < $st['len']
                && _re_chars_eq($st['subj'][$pos], $node['c'], $st['flags']['i'])) {
                return $k($pos + 1, $caps);
            }
            return null;
        }
        if (_re_simple_ok($st, $node, $pos)) return $k($pos + 1, $caps);
        return null;
    }
    if ($t === 'empty') return $k($pos, $caps);
    $len = $st['len'];
    $subj = $st['subj'];
    if ($t === 'bol') {
        $ok = $pos === 0;
        if (!$ok && $st['flags']['m']) $ok = $subj[$pos - 1] === "\n";
        if ($ok) return $k($pos, $caps);
        return null;
    }
    if ($t === 'eol') {
        $ok = $pos === $len;
        if (!$ok && $st['flags']['m']) $ok = $subj[$pos] === "\n";
        if ($ok) return $k($pos, $caps);
        return null;
    }
    if ($t === 'bos') {
        if ($pos === 0) return $k($pos, $caps);
        return null;
    }
    if ($t === 'eos') {
        if ($pos === $len) return $k($pos, $caps);
        return null;
    }
    if ($t === 'eos2') {
        $ok = $pos === $len || ($pos === $len - 1 && $subj[$pos] === "\n");
        if ($ok) return $k($pos, $caps);
        return null;
    }
    if ($t === 'wb' || $t === 'nwb') {
        $pw = $pos > 0 && _re_is_word(ord($subj[$pos - 1]));
        $nw = $pos < $len && _re_is_word(ord($subj[$pos]));
        $isB = $pw !== $nw;
        if (($t === 'wb') === $isB) return $k($pos, $caps);
        return null;
    }
    if ($t === 'bref') {
        $pair = $caps[$node['id']];
        if ($pair === null) return null;
        $slen = $pair[1] - $pair[0];
        if ($pos + $slen > $len) return null;
        for ($j = 0; $j < $slen; $j++) {
            if (!_re_chars_eq($subj[$pos + $j], $subj[$pair[0] + $j], $st['flags']['i'])) {
                return null;
            }
        }
        return $k($pos + $slen, $caps);
    }
    if ($t === 'grp') {
        $id = $node['id'];
        if ($id > 0) {
            $start = $pos;
            $inner = function($p, $c) use ($id, $start, $k) {
                $c[$id] = [$start, $p];
                return $k($p, $c);
            };
            return _re_match_alts($st, $node['alts'], 0, $pos, $caps, $inner);
        }
        return _re_match_alts($st, $node['alts'], 0, $pos, $caps, $k);
    }
    if ($t === 'q') {
        $q = $node;
        $atom = $q['atom'];
        $at = $atom['t'];
        if ($at === 'lit' || $at === 'any' || $at === 'cls') {
            $min = $q['min'];
            $max = $q['max'];
            $p = $pos;
            $cnt = 0;
            $plist = [];
            $plist[0] = $p;
            while (($max < 0 || $cnt < $max) && _re_simple_ok($st, $atom, $p)) {
                $p = $p + 1;
                $cnt = $cnt + 1;
                $plist[$cnt] = $p;
            }
            if ($q['greedy']) {
                while ($cnt >= $min) {
                    $r = $k($plist[$cnt], $caps);
                    if ($r !== null) return $r;
                    $cnt = $cnt - 1;
                }
                return null;
            }
            if ($min > $cnt) return null;
            $t2 = $min;
            while ($t2 <= $cnt) {
                $r = $k($plist[$t2], $caps);
                if ($r !== null) return $r;
                $t2 = $t2 + 1;
            }
            return null;
        }
        return _re_quant_rec($st, $q, $pos, $caps, 0, $k);
    }
    return null;
}
function _re_match_seq($st, $seq, $ni, $pos, $caps, $k) {
    if ($ni >= count($seq)) return $k($pos, $caps);
    $node = $seq[$ni];
    $cont = function($p, $c) use ($st, $seq, $ni, $k) {
        return _re_match_seq($st, $seq, $ni + 1, $p, $c, $k);
    };
    return _re_match_node($st, $node, $pos, $caps, $cont);
}
function _re_match_alts($st, $alts, $ai, $pos, $caps, $k) {
    $ac = count($alts);
    while ($ai < $ac) {
        $r = _re_match_seq($st, $alts[$ai], 0, $pos, $caps, $k);
        if ($r !== null) return $r;
        $ai = $ai + 1;
    }
    return null;
}
function _re_search($re, $subj, $start) {
    $len = strlen($subj);
    $st = ['subj' => $subj, 'len' => $len, 'flags' => $re['flags']];
    $groups = $re['groups'];
    $k = function($end, $c) { return [$end, $c]; };
    for ($p = $start; $p <= $len; $p++) {
        $caps = [];
        for ($g = 0; $g <= $groups; $g++) $caps[$g] = null;
        $r = _re_match_alts($st, $re['alts'], 0, $p, $caps, $k);
        if ($r !== null) {
            $c = $r[1];
            $c[0] = [$p, $r[0]];
            return ['start' => $p, 'end' => $r[0], 'caps' => $c];
        }
    }
    return null;
}
function _re_compile($pattern) {
    static $cache = null;
    if ($cache === null) $cache = [];
    $key = '' . $pattern;
    if (isset($cache[$key])) {
        $v = $cache[$key];
        return $v === false ? null : $v;
    }
    $n = strlen($key);
    $res = null;
    if ($n >= 2) {
        $d = $key[0];
        $dc = ord($d);
        $bad = ctype_alnum($d) || $d === '\\' || $dc <= 32;
        if (!$bad) {
            $end = strrpos($key, $d);
            if ($end !== false && $end > 0) {
                $body = substr($key, 1, $end - 1);
                $mods = substr($key, $end + 1);
                $res = _re_parse_pattern($body, $mods);
            }
        }
    }
    $cache[$key] = $res === null ? false : $res;
    return $res;
}
function _re_match_array($re, $subj, $m, $flags) {
    $out = [];
    $oc = ($flags & 256) !== 0;
    $un = ($flags & 512) !== 0;
    $groups = $re['groups'];
    for ($g = 0; $g <= $groups; $g++) {
        $pair = $m['caps'][$g];
        if ($pair === null) {
            $val = $un ? null : '';
            $off = -1;
        } else {
            $val = substr($subj, $pair[0], $pair[1] - $pair[0]);
            $off = $pair[0];
        }
        $out[$g] = $oc ? [$val, $off] : $val;
    }
    return $out;
}

function _re_expand_repl($repl, $subj, $m, $groups) {
    $out = '';
    $n = strlen($repl);
    for ($i = 0; $i < $n; $i++) {
        $c = $repl[$i];
        if ($c === '\\') {
            if ($i + 1 < $n && $repl[$i + 1] === '\\') {
                $out = $out . '\\';
                $i = $i + 1;
                continue;
            }
            if ($i + 1 < $n && ctype_digit($repl[$i + 1])) {
                $g = ord($repl[$i + 1]) - 48;
                $i = $i + 1;
                if ($g <= $groups) {
                    $pair = $m['caps'][$g];
                    if ($pair !== null) {
                        $out = $out . substr($subj, $pair[0], $pair[1] - $pair[0]);
                    }
                }
                continue;
            }
            $out = $out . '\\';
            continue;
        }
        if ($c === '$') {
            if ($i + 1 < $n && $repl[$i + 1] === '{') {
                $j = $i + 2;
                $d = '';
                while ($j < $n && ctype_digit($repl[$j])) {
                    $d = $d . $repl[$j];
                    $j = $j + 1;
                }
                if ($j < $n && $repl[$j] === '}') {
                    $g = intval($d);
                    if ($g <= $groups) {
                        $pair = $m['caps'][$g];
                        if ($pair !== null) {
                            $out = $out . substr($subj, $pair[0], $pair[1] - $pair[0]);
                        }
                    }
                    $i = $j;
                    continue;
                }
            }
            if ($i + 1 < $n && ctype_digit($repl[$i + 1])) {
                $g = ord($repl[$i + 1]) - 48;
                $used = 1;
                if ($i + 2 < $n && ctype_digit($repl[$i + 2])) {
                    $g2 = $g * 10 + (ord($repl[$i + 2]) - 48);
                    if ($g2 <= $groups) { $g = $g2; $used = 2; }
                }
                if ($g <= $groups) {
                    $pair = $m['caps'][$g];
                    if ($pair !== null) {
                        $out = $out . substr($subj, $pair[0], $pair[1] - $pair[0]);
                    }
                }
                $i = $i + $used;
                continue;
            }
            $out = $out . '$';
            continue;
        }
        $out = $out . $c;
    }
    return $out;
}
function _re_replace_one($re, $repl, $subj, $limit, &$count) {
    if ($limit === 0) return $subj;
    $len = strlen($subj);
    $maxRep = intval($limit);
    $pos = 0;
    $done = 0;
    $out = '';
    while ($pos <= $len) {
        if ($maxRep > 0 && $done >= $maxRep) break;
        $m = _re_search($re, $subj, $pos);
        if ($m === null) break;
        $out = $out . substr($subj, $pos, $m['start'] - $pos);
        $out = $out . _re_expand_repl($repl, $subj, $m, $re['groups']);
        $done = $done + 1;
        if ($m['end'] === $m['start']) {
            if ($m['end'] >= $len) { $pos = $len; break; }
            $out = $out . $subj[$m['end']];
            $pos = $m['end'] + 1;
        } else {
            $pos = $m['end'];
        }
    }
    if ($pos < $len) $out = $out . substr($subj, $pos);
    $count = $count + $done;
    return $out;
}
function _re_replace_cb_one($re, $cb, $subj, $limit, $flags, &$count) {
    if ($limit === 0) return $subj;
    $len = strlen($subj);
    $maxRep = intval($limit);
    $pos = 0;
    $done = 0;
    $out = '';
    while ($pos <= $len) {
        if ($maxRep > 0 && $done >= $maxRep) break;
        $m = _re_search($re, $subj, $pos);
        if ($m === null) break;
        $out = $out . substr($subj, $pos, $m['start'] - $pos);
        $arr = _re_match_array($re, $subj, $m, $flags);
        $rep = $cb($arr);
        $out = $out . ('' . $rep);
        $done = $done + 1;
        if ($m['end'] === $m['start']) {
            if ($m['end'] >= $len) { $pos = $len; break; }
            $out = $out . $subj[$m['end']];
            $pos = $m['end'] + 1;
        } else {
            $pos = $m['end'];
        }
    }
    if ($pos < $len) $out = $out . substr($subj, $pos);
    $count = $count + $done;
    return $out;
}
function preg_match($pattern, $subject, &$matches = null, $flags = 0, $offset = 0) {
    $re = _re_compile($pattern);
    if ($re === null) return false;
    $subj = '' . $subject;
    $len = strlen($subj);
    $off = intval($offset);
    if ($off < 0) {
        $off = $len + $off;
        if ($off < 0) $off = 0;
    }
    if ($off > $len) { $matches = []; return 0; }
    $m = _re_search($re, $subj, $off);
    if ($m === null) { $matches = []; return 0; }
    $matches = _re_match_array($re, $subj, $m, $flags);
    return 1;
}
function preg_match_all($pattern, $subject, &$matches = null, $flags = 0, $offset = 0) {
    $re = _re_compile($pattern);
    if ($re === null) return false;
    $subj = '' . $subject;
    $len = strlen($subj);
    $off = intval($offset);
    if ($off < 0) {
        $off = $len + $off;
        if ($off < 0) $off = 0;
    }
    if ($off > $len) { $matches = []; return 0; }
    $all = [];
    $pos = $off;
    while ($pos <= $len) {
        $m = _re_search($re, $subj, $pos);
        if ($m === null) break;
        $all[] = _re_match_array($re, $subj, $m, $flags);
        if ($m['end'] === $m['start']) {
            if ($m['end'] >= $len) break;
            $pos = $m['end'] + 1;
        } else {
            $pos = $m['end'];
        }
    }
    $cnt = count($all);
    if ($cnt === 0) { $matches = []; return 0; }
    $setOrder = ($flags & 2) !== 0;
    $out = [];
    if ($setOrder) {
        for ($i = 0; $i < $cnt; $i++) $out[$i] = $all[$i];
    } else {
        $groups = $re['groups'];
        for ($g = 0; $g <= $groups; $g++) {
            $col = [];
            for ($i = 0; $i < $cnt; $i++) $col[$i] = $all[$i][$g];
            $out[$g] = $col;
        }
    }
    $matches = $out;
    return $cnt;
}
function preg_replace($pattern, $replacement, $subject, $limit = -1, &$count = null) {
    $pats = is_array($pattern) ? $pattern : [$pattern];
    $reps = is_array($replacement) ? $replacement : null;
    $subjArr = is_array($subject);
    $subs = $subjArr ? $subject : [$subject];
    $total = 0;
    $out = [];
    foreach ($subs as $key => $sub) {
        $s = '' . $sub;
        $cntP = count($pats);
        for ($pi = 0; $pi < $cntP; $pi++) {
            $re = _re_compile($pats[$pi]);
            if ($re === null) { $count = $total; return false; }
            if ($reps === null) $rp = '' . $replacement;
            elseif (isset($reps[$pi])) $rp = '' . $reps[$pi];
            else $rp = '';
            $c = 0;
            $s = _re_replace_one($re, $rp, $s, $limit, $c);
            $total = $total + $c;
        }
        $out[$key] = $s;
    }
    $count = $total;
    if ($subjArr) return $out;
    return $out[0];
}
function preg_replace_callback($pattern, $callback, $subject, $limit = -1, &$count = null, $flags = 0) {
    $pats = is_array($pattern) ? $pattern : [$pattern];
    $subjArr = is_array($subject);
    $subs = $subjArr ? $subject : [$subject];
    $cb = $callback;
    $total = 0;
    $out = [];
    foreach ($subs as $key => $sub) {
        $s = '' . $sub;
        $cntP = count($pats);
        for ($pi = 0; $pi < $cntP; $pi++) {
            $re = _re_compile($pats[$pi]);
            if ($re === null) { $count = $total; return false; }
            $c = 0;
            $s = _re_replace_cb_one($re, $cb, $s, $limit, $flags, $c);
            $total = $total + $c;
        }
        $out[$key] = $s;
    }
    $count = $total;
    if ($subjArr) return $out;
    return $out[0];
}
function preg_split($pattern, $subject, $limit = -1, $flags = 0) {
    $re = _re_compile($pattern);
    if ($re === null) return false;
    $subj = '' . $subject;
    $len = strlen($subj);
    $lim = intval($limit);
    $pieces = [];
    $last = 0;
    $pos = 0;
    while ($pos <= $len) {
        if ($lim > 0 && count($pieces) >= $lim - 1) break;
        $m = _re_search($re, $subj, $pos);
        if ($m === null) break;
        if ($m['start'] === $m['end']) {
            if ($m['start'] >= $len) break;
            $pos = $m['start'] + 1;
            continue;
        }
        $piece = substr($subj, $last, $m['start'] - $last);
        if (($flags & 1) === 0 || $piece !== '') {
            $pieces[] = ($flags & 4) ? [$piece, $last] : $piece;
        }
        if (($flags & 2) !== 0) {
            for ($g = 1; $g <= $re['groups']; $g++) {
                $pair = $m['caps'][$g];
                if ($pair !== null) {
                    $cap = substr($subj, $pair[0], $pair[1] - $pair[0]);
                    if (($flags & 1) === 0 || $cap !== '') {
                        $pieces[] = ($flags & 4) ? [$cap, $pair[0]] : $cap;
                    }
                }
            }
        }
        $last = $m['end'];
        $pos = $m['end'];
    }
    $piece = substr($subj, $last);
    if (($flags & 1) === 0 || $piece !== '') {
        $pieces[] = ($flags & 4) ? [$piece, $last] : $piece;
    }
    return $pieces;
}
function preg_grep($pattern, $array, $flags = 0) {
    $re = _re_compile($pattern);
    if ($re === null) return false;
    $out = [];
    $invert = ($flags & 1) !== 0;
    foreach ($array as $k => $v) {
        $subj = '' . $v;
        $m = _re_search($re, $subj, 0);
        $hit = $m !== null;
        if ($hit !== $invert) $out[$k] = $v;
    }
    return $out;
}

// ---------------------------------------------------------------------------
// Native PHP tokenizer (PHP 8 token format). Used so php-parser lexer can run
// natively in stage1: it calls \token_get_all, which resolves here.
// ---------------------------------------------------------------------------
// Tokenizer written in the AOT PHP subset. Produces PHP 8-style token arrays:
//   - multi-char token: [id, text, line]
//   - single-char token: "(" , ";", ...
// Names are merged into T_NAME_* and comments exclude trailing newline.

function _tk_is_alpha($o) {
    return ($o >= 65 && $o <= 90) || ($o >= 97 && $o <= 122) || $o === 95 || $o >= 128;
}
function _tk_is_alnum($o) {
    return _tk_is_alpha($o) || ($o >= 48 && $o <= 57);
}
function _tk_is_digit($o) {
    return $o >= 48 && $o <= 57;
}
function _tk_is_space($o) {
    return $o === 32 || $o === 9 || $o === 10 || $o === 13 || $o === 11 || $o === 12;
}

// Keyword lookup -> token id, or 0 if not a keyword.
function _tk_keyword($w) {
    static $kw = null;
    if ($kw === null) {
    $kw = [
        'abstract'=>354, 'and'=>265, 'array'=>371, 'as'=>334, 'break'=>339,
        'callable'=>372, 'case'=>337, 'catch'=>347, 'class'=>364, 'clone'=>305,
        'const'=>344, 'continue'=>340, 'declare'=>332, 'default'=>338, 'do'=>325,
        'echo'=>324, 'else'=>308, 'elseif'=>307, 'empty'=>362, 'enddeclare'=>333,
        'endfor'=>329, 'endforeach'=>331, 'endif'=>323, 'endswitch'=>336, 'endwhile'=>327,
        'extends'=>367, 'final'=>355, 'finally'=>348, 'fn'=>343, 'for'=>328,
        'foreach'=>330, 'function'=>342, 'global'=>352, 'goto'=>341, 'if'=>322,
        'implements'=>368, 'include'=>259, 'include_once'=>260, 'instanceof'=>295,
        'insteadof'=>351, 'interface'=>366, 'isset'=>361, 'list'=>370, 'match'=>-4,
        'namespace'=>391, 'new'=>304, 'or'=>263, 'print'=>266, 'private'=>356,
        'protected'=>357, 'public'=>358, 'require'=>261, 'require_once'=>262,
        'return'=>345, 'static'=>353, 'switch'=>335, 'throw'=>349, 'trait'=>365,
        'try'=>346, 'unset'=>360, 'use'=>350, 'var'=>359, 'while'=>326,
        'xor'=>264, 'yield'=>267, 'yield'=>267,
        '__halt_compiler'=>363, 'exit'=>321, 'die'=>321, 'eval'=>318,
        'array'=>371, 'unset'=>360,
        '__line__'=>373, '__file__'=>374, '__dir__'=>375,
        '__function__'=>379, '__class__'=>376, '__method__'=>378, '__trait__'=>377,
        '__namespace__'=>392, 'enum'=>-7, 'readonly'=>-10
    ];
    }
    $key = strtolower($w);
    if (isset($kw[$key])) return $kw[$key];
    return 0;
}

// Multi-char operator / punctuation token id at offset $i, or 0.
// Sets nothing; caller compares lengths explicitly.
function _tk_op3($c1, $c2, $c3) {
    if ($c1 === 60 && $c2 === 61 && $c3 === 62) return 290; // <=>
    if ($c1 === 46 && $c2 === 46 && $c3 === 46) return 394; // ...
    return 0;
}
function _tk_op2($c1, $c2) {
    if ($c1 === 45 && $c2 === 62) return 369; // ->
    if ($c1 === 58 && $c2 === 58) return 390; // ::
    if ($c1 === 61 && $c2 === 62) return 268; // =>
    if ($c1 === 38 && $c2 === 38) return 285; // &&
    if ($c1 === 124 && $c2 === 124) return 284; // ||
    if ($c1 === 63 && $c2 === 63) return 283; // ??
    if ($c1 === 61 && $c2 === 61) return 286; // ==
    if ($c1 === 33 && $c2 === 61) return 287; // !=
    if ($c1 === 61 && $c2 === 61) return 286;
    if ($c1 === 60 && $c2 === 61) return 291; // <=
    if ($c1 === 62 && $c2 === 61) return 292; // >=
    if ($c1 === 61 && $c2 === 61) return 286;
    if ($c1 === 61 && $c2 === 61) return 286;
    if ($c1 === 43 && $c2 === 61) return 270; // +=
    if ($c1 === 45 && $c2 === 61) return 271; // -=
    if ($c1 === 46 && $c2 === 61) return 274; // .=
    if ($c1 === 42 && $c2 === 61) return 272; // *=
    if ($c1 === 47 && $c2 === 61) return 273; // /=
    if ($c1 === 37 && $c2 === 61) return 275; // %=
    if ($c1 === 38 && $c2 === 61) return 276; // &=
    if ($c1 === 124 && $c2 === 61) return 277; // |=
    if ($c1 === 94 && $c2 === 61) return 278; // ^=
    if ($c1 === 60 && $c2 === 60) return 293; // <<
    if ($c1 === 62 && $c2 === 62) return 294; // >>
    if ($c1 === 43 && $c2 === 43) return 319; // ++
    if ($c1 === 45 && $c2 === 45) return 320; // --
    if ($c1 === 42 && $c2 === 42) return 303; // **
    if ($c1 === 63 && $c2 === 62) return -5;  // ?->
    if ($c1 === 61 && $c2 === 61) return 286; // ==
    if ($c1 === 61 && $c2 === 62) return 268; // =>
    return 0;
}
function _tk_op3eq($c1, $c2, $c3) {
    if ($c1 === 61 && $c2 === 61 && $c3 === 61) return 288; // ===
    if ($c1 === 33 && $c2 === 61 && $c3 === 61) return 289; // !==
    if ($c1 === 63 && $c2 === 63 && $c3 === 61) return 282; // ??=
    if ($c1 === 42 && $c2 === 42 && $c3 === 61) return 281; // **=
    if ($c1 === 60 && $c2 === 60 && $c3 === 61) return 279; // <<=
    if ($c1 === 62 && $c2 === 62 && $c3 === 61) return 280; // >>=
    return 0;
}

function token_get_all($code, $flags = 0) {
    $tokens = [];
    $n = strlen($code);
    $i = 0;
    $line = 1;
    $inPhp = false;

    while ($i < $n) {
        $c1 = __aot_byte($code, $i);

        // ---- not in PHP mode: inline HTML until open tag ----
        if (!$inPhp) {
            $openLen = 0;
            $openId = 0;
            if ($c1 === 60 && $i + 1 < $n && __aot_byte($code, $i + 1) === 63) {
                if ($i + 4 < $n && substr($code, $i, 5) === '<?php'
                    && (__aot_byte($code, $i + 5) === 32 || __aot_byte($code, $i + 5) === 9 || __aot_byte($code, $i + 5) === 10 || __aot_byte($code, $i + 5) === 13)) {
                    $openLen = 5; $openId = 382;
                } elseif ($i + 1 < $n && substr($code, $i, 2) === '<?=') {
                    $openLen = 2; $openId = 383;
                } elseif (substr($code, $i, 2) === '<?') {
                    $openLen = 2; $openId = 382;
                }
            }
            if ($openId === 0) {
                // gather inline HTML until next '<?'
                $start = $i;
                while ($i < $n && !(__aot_byte($code, $i) === 60 && $i + 1 < $n && __aot_byte($code, $i + 1) === 63)) {
                    if (__aot_byte($code, $i) === 10) $line = $line + 1;
                    $i = $i + 1;
                }
                if ($i > $start) $tokens[] = [313, substr($code, $start, $i - $start), $line];
                continue;
            }
            // PHP includes the immediately-following newline (or \r\n) in the
            // open-tag token text; advance line count accordingly. The token's
            // reported line is the line where the tag starts.
            $openStartLine = $line;
            $openText = substr($code, $i, $openLen);
            if ($openId === 382 && $openLen === 5 && $i + 5 < $n) {
                $nw = __aot_byte($code, $i + 5);
                if ($nw === 13 && $i + 6 < $n && __aot_byte($code, $i + 6) === 10) {
                    $openText = $openText . "\r\n"; $openLen = $openLen + 2; $line = $line + 1;
                } elseif ($nw === 10 || $nw === 13) {
                    $openText = $openText . $code[$i + 5]; $openLen = $openLen + 1; $line = $line + 1;
                } elseif ($nw === 32 || $nw === 9) {
                    $openText = $openText . $code[$i + 5]; $openLen = $openLen + 1;
                }
            }
            $tokens[] = [$openId, $openText, $openStartLine];
            $i = $i + $openLen;
            $inPhp = true;
            continue;
        }

        // ---- close tag ----
        if ($c1 === 63 && $i + 1 < $n && __aot_byte($code, $i + 1) === 62) {
            $tokens[] = [384, '?>', $line];
            $i = $i + 2;
            $inPhp = false;
            continue;
        }

        // ---- whitespace ----
        if (_tk_is_space($c1)) {
            $start = $i;
            $ln = $line;
            while ($i < $n && _tk_is_space(__aot_byte($code, $i))) {
                if (__aot_byte($code, $i) === 10) $line = $line + 1;
                $i = $i + 1;
            }
            $tokens[] = [385, substr($code, $start, $i - $start), $ln];
            continue;
        }

        // ---- comments ----
        if ($c1 === 35) { // # comment
            $start = $i;
            while ($i < $n && __aot_byte($code, $i) !== 10 && __aot_byte($code, $i) !== 13) $i = $i + 1;
            $tokens[] = [380, substr($code, $start, $i - $start), $line];
            continue;
        }
        if ($c1 === 47 && $i + 1 < $n) {
            $c2 = __aot_byte($code, $i + 1);
            if ($c2 === 47) { // //
                $start = $i;
                while ($i < $n && __aot_byte($code, $i) !== 10 && __aot_byte($code, $i) !== 13) $i = $i + 1;
                $tokens[] = [380, substr($code, $start, $i - $start), $line];
                continue;
            }
            if ($c2 === 42) { // /*
                $start = $i;
                $startLine = $line;
                $isDoc = ($i + 2 < $n && __aot_byte($code, $i + 2) === 42 && !($i + 3 < $n && __aot_byte($code, $i + 3) === 42));
                $i = $i + 2;
                while ($i < $n) {
                    if (__aot_byte($code, $i) === 42 && $i + 1 < $n && __aot_byte($code, $i + 1) === 47) {
                        $i = $i + 2;
                        break;
                    }
                    if (__aot_byte($code, $i) === 10) $line = $line + 1;
                    $i = $i + 1;
                }
                $id = $isDoc ? 381 : 380;
                $tokens[] = [$id, substr($code, $start, $i - $start), $startLine];
                continue;
            }
        }

        // ---- heredoc / nowdoc ----
        if ($c1 === 60 && $i + 2 < $n && substr($code, $i, 3) === '<<<') {
            $start = $i;
            $j = $i + 3;
            while ($j < $n && _tk_is_space(__aot_byte($code, $j))) $j = $j + 1;
            $labelStart = $j;
            $quote = 0;
            if ($j < $n && (__aot_byte($code, $j) === 39 || __aot_byte($code, $j) === 34)) { $quote = __aot_byte($code, $j); $j = $j + 1; }
            while ($j < $n && _tk_is_alnum(__aot_byte($code, $j))) $j = $j + 1;
            // $labelStart points at the opening quote (nowdoc) or the first
            // label char (heredoc); $j stops after the label / at the closing
            // quote. Skip both quotes for nowdoc so the label is bare (PHP).
            if ($quote) {
                $label = substr($code, $labelStart + 1, $j - ($labelStart + 1));
            } else {
                $label = substr($code, $labelStart, $j - $labelStart);
            }
            while ($j < $n && __aot_byte($code, $j) !== 10) $j = $j + 1;
            if ($j < $n) { $j = $j + 1; $line = $line + 1; }
            $tokens[] = [T_START_HEREDOC, substr($code, $start, $j - $start), $line];
            // body until line that is the label
            $bodyStart = $j;
            $endLineStart = -1;
            $endLead = 0;
            while ($i < $n) {
                $ls = $i;
                while ($i < $n && __aot_byte($code, $i) !== 10) $i = $i + 1;
                $lnText = substr($code, $ls, $i - $ls);
                $trim = trim($lnText);
                // End label is the label alone, or the label followed by ';'
                // (e.g. "PHP;" closing a nowdoc assigned to a const). Match the
                // full label, not just its first character.
                if ($trim === $label || substr($trim, 0, strlen($label) + 1) === $label . ';') {
                    $endLineStart = $ls;
                    $endLead = strlen($lnText) - strlen(ltrim($lnText));
                    break;
                }
                if ($i < $n) { $i = $i + 1; $line = $line + 1; }
            }
            if ($endLineStart < 0) {
                // Unterminated heredoc: keep body as-is and stop.
                if ($i > $bodyStart) $tokens[] = [T_ENCAPSED_AND_WHITESPACE, substr($code, $bodyStart, $i - $bodyStart), $line];
                continue;
            }
            if ($endLineStart > $bodyStart) $tokens[] = [T_ENCAPSED_AND_WHITESPACE, substr($code, $bodyStart, $endLineStart - $bodyStart), $line];
            // T_END_HEREDOC text is the bare label (no ';'); rewind to just after
            // the label so the trailing ';' and newline are tokenized normally.
            $tokens[] = [T_END_HEREDOC, $label, $line];
            $i = $endLineStart + $endLead + strlen($label);
            continue;
        }

        // ---- strings ----
        if ($c1 === 39 || $c1 === 34) {
            $quote = $c1;
            $start = $i;
            $ln = $line;
            $i = $i + 1;
            $interp = false;
            $segStart = $i;
            while ($i < $n) {
                $o = __aot_byte($code, $i);
                if ($o === 92) { // backslash escape
                    if ($i + 1 < $n && __aot_byte($code, $i + 1) === 10) $line = $line + 1;
                    $i = $i + 2;
                    continue;
                }
                if ($o === $quote) break;
                // Only a `$` that introduces a real variable ($name) or a `{$`
                // complex expression starts interpolation. A bare `$` (e.g.
                // "'$'", "cost: $5") is literal text and must keep the whole
                // string a single T_CONSTANT_ENCAPSED_STRING, matching PHP.
                $isVarStart = ($o === 36 && $i + 1 < $n && _tk_is_alpha(__aot_byte($code, $i + 1)));
                $isComplex = ($o === 123 && $i + 1 < $n && __aot_byte($code, $i + 1) === 36);
                if ($quote === 34 && ($isVarStart || $isComplex)) { $interp = true; break; }
                if ($o === 10) $line = $line + 1;
                $i = $i + 1;
            }
            if (!$interp) {
                if ($i < $n) $i = $i + 1; // closing quote
                $tokens[] = [315, substr($code, $start, $i - $start), $ln];
                continue;
            }
            // interpolated string: emit opening quote as char, then segments
            $tokens[] = '"';
            $i = $start + 1;
            $afterVar = false;
            while ($i < $n) {
                $o = __aot_byte($code, $i);
                if ($o === 34) { $tokens[] = '"'; $i = $i + 1; break; }
                if ($afterVar) {
                    $afterVar = false;
                    // Simple interpolation supports $var->prop (one hop).
                    if ($o === 45 && $i + 2 < $n
                        && __aot_byte($code, $i + 1) === 62
                        && _tk_is_alpha(__aot_byte($code, $i + 2))) {
                        $tokens[] = [369, '->', $line];
                        $i = $i + 2;
                        $ns = $i;
                        while ($i < $n && _tk_is_alnum(__aot_byte($code, $i))) $i = $i + 1;
                        $tokens[] = [311, substr($code, $ns, $i - $ns), $line];
                        continue;
                    }
                    // $var[offset]: the tokenizer enters offset state until ].
                    if ($o === 91) {
                        $tokens[] = '[';
                        $i = $i + 1;
                        while ($i < $n) {
                            $oo = __aot_byte($code, $i);
                            if ($oo === 93) { $tokens[] = ']'; $i = $i + 1; break; }
                            if ($oo === 36 && $i + 1 < $n && _tk_is_alpha(__aot_byte($code, $i + 1))) {
                                $vs = $i; $i = $i + 1;
                                while ($i < $n && _tk_is_alnum(__aot_byte($code, $i))) $i = $i + 1;
                                $tokens[] = [312, substr($code, $vs, $i - $vs), $line];
                                continue;
                            }
                            if (_tk_is_digit($oo)) {
                                $ns = $i;
                                while ($i < $n && _tk_is_digit(__aot_byte($code, $i))) $i = $i + 1;
                                $tokens[] = [317, substr($code, $ns, $i - $ns), $line];
                                continue;
                            }
                            if (_tk_is_alpha($oo)) {
                                $ns = $i;
                                while ($i < $n && _tk_is_alnum(__aot_byte($code, $i))) $i = $i + 1;
                                $tokens[] = [311, substr($code, $ns, $i - $ns), $line];
                                continue;
                            }
                            if ($oo === 10) $line = $line + 1;
                            $tokens[] = $code[$i];
                            $i = $i + 1;
                        }
                        continue;
                    }
                    // Not a postfix form: fall through and scan $o normally.
                }
                if ($o === 36 && $i + 1 < $n && _tk_is_alpha(__aot_byte($code, $i + 1))) {
                    $vs = $i; $i = $i + 1;
                    while ($i < $n && _tk_is_alnum(__aot_byte($code, $i))) $i = $i + 1;
                    $tokens[] = [312, substr($code, $vs, $i - $vs), $line];
                    $afterVar = true;
                    continue;
                }
                if ($o === 123 && $i + 1 < $n && __aot_byte($code, $i + 1) === 36) {
                    // Complex interpolation "{$expr}": tokenize the enclosed
                    // expression as ordinary PHP so property/method/array
                    // accesses (e.g. {$obj->getType()}) produce real tokens
                    // instead of a single T_ENCAPSED_AND_WHITESPACE blob.
                    $depth = 1;
                    $j = $i + 2;
                    while ($j < $n && $depth > 0) {
                        $cj = __aot_byte($code, $j);
                        if ($cj === 123) $depth = $depth + 1;
                        elseif ($cj === 125) $depth = $depth - 1;
                        if ($depth > 0) $j = $j + 1;
                    }
                    if ($depth === 0) {
                        $tokens[] = [389, '{', $line];
                        $exprSrc = '<?php ' . substr($code, $i + 1, $j - $i - 1);
                        $exprTokens = token_get_all($exprSrc);
                        $skipOpen = true;
                        foreach ($exprTokens as $et) {
                            if ($skipOpen) {
                                if (is_array($et) && $et[0] === 382) { $skipOpen = false; continue; }
                                $skipOpen = false;
                            }
                            if (is_string($et)) $tokens[] = $et;
                            elseif ($et[0] === 385) continue; // drop whitespace
                            else $tokens[] = [$et[0], $et[1], $line];
                        }
                        $tokens[] = '}';
                        $i = $j + 1;
                        continue;
                    }
                    // Unbalanced: fall back to a literal brace.
                    $tokens[] = [389, '{', $line]; $i = $i + 1; continue;
                }
                // Text run: everything up to the closing quote, a real variable
                // or "{$" is one T_ENCAPSED_AND_WHITESPACE token (including
                // '[' ']' digits braces and bare '$', matching PHP).
                $txtLine = $line;
                $ss = $i;
                while ($i < $n) {
                    $o2 = __aot_byte($code, $i);
                    if ($o2 === 34) break;
                    if ($o2 === 92 && $i + 1 < $n) { $i = $i + 2; continue; }
                    if ($o2 === 36 && $i + 1 < $n && _tk_is_alpha(__aot_byte($code, $i + 1))) break;
                    if ($o2 === 123 && $i + 1 < $n && __aot_byte($code, $i + 1) === 36) break;
                    if ($o2 === 10) $line = $line + 1;
                    $i = $i + 1;
                }
                if ($i > $ss) {
                    $tokens[] = [314, substr($code, $ss, $i - $ss), $txtLine];
                } else {
                    // Safety: always make progress on an unexpected byte.
                    $tokens[] = [314, $code[$i], $txtLine];
                    $i = $i + 1;
                }
            }
            continue;
        }

        // ---- variable ----
        if ($c1 === 36 && $i + 1 < $n && _tk_is_alpha(__aot_byte($code, $i + 1))) {
            $start = $i;
            $i = $i + 1;
            while ($i < $n && _tk_is_alnum(__aot_byte($code, $i))) $i = $i + 1;
            $tokens[] = [312, substr($code, $start, $i - $start), $line];
            continue;
        }

        // ---- number ----
        if (_tk_is_digit($c1) || ($c1 === 46 && $i + 1 < $n && _tk_is_digit(__aot_byte($code, $i + 1)))) {
            $start = $i;
            $isFloat = false;
            if ($c1 === 48 && $i + 1 < $n && (__aot_byte($code, $i + 1) === 120 || __aot_byte($code, $i + 1) === 88)) {
                $i = $i + 2;
                while ($i < $n && (($o2 = __aot_byte($code, $i)) >= 48 && $o2 <= 57) || ($o2 >= 97 && $o2 <= 102) || ($o2 >= 65 && $o2 <= 70)) $i = $i + 1;
            } else {
                while ($i < $n) {
                    $o2 = __aot_byte($code, $i);
                    if (_tk_is_digit($o2)) { $i = $i + 1; continue; }
                    if ($o2 === 46) { $isFloat = true; $i = $i + 1; continue; }
                    if ($o2 === 101 || $o2 === 69) {
                        $isFloat = true; $i = $i + 1;
                        if ($i < $n && (__aot_byte($code, $i) === 43 || __aot_byte($code, $i) === 45)) $i = $i + 1;
                        continue;
                    }
                    break;
                }
            }
            $id = $isFloat ? 310 : 309;
            $tokens[] = [$id, substr($code, $start, $i - $start), $line];
            continue;
        }

        // ---- type cast: (int), (bool), (string), (array), ... ----
        // PHP tokenizes these as a single T_*_CAST token. Without this,
        // php-parser sees `(` + T_STRING + `)` and its state machine breaks on
        // expressions like `(bool)\preg_match(...)`.
        if ($c1 === 40) { // '('
            $castEnd = $i + 1;
            while ($castEnd < $n && _tk_is_alpha(__aot_byte($code, $castEnd))) $castEnd = $castEnd + 1;
            if ($castEnd > $i + 1 && $castEnd < $n && __aot_byte($code, $castEnd) === 41) { // ')'
                $castName = strtolower(substr($code, $i + 1, $castEnd - $i - 1));
                $castId = 0;
                if ($castName === 'int' || $castName === 'integer') $castId = 296;
                elseif ($castName === 'bool' || $castName === 'boolean') $castId = 301;
                elseif ($castName === 'float' || $castName === 'double' || $castName === 'real') $castId = 297;
                elseif ($castName === 'string' || $castName === 'binary') $castId = 298;
                elseif ($castName === 'array') $castId = 299;
                elseif ($castName === 'object') $castId = 300;
                elseif ($castName === 'unset') $castId = 302;
                elseif ($castName === 'void') $castId = -16;
                if ($castId !== 0) {
                    $tokens[] = [$castId, substr($code, $i, $castEnd - $i + 1), $line];
                    $i = $castEnd + 1;
                    continue;
                }
            }
        }

        // ---- identifier / keyword / namespace name ----
        if (_tk_is_alpha($c1)) {
            $start = $i;
            while ($i < $n && _tk_is_alnum(__aot_byte($code, $i))) $i = $i + 1;
            $word = substr($code, $start, $i - $start);
            $kid = _tk_keyword($word);
            // After -> or ?-> a reserved word is a property/method name and
            // PHP tokenizes it as T_STRING (e.g. $this->new). Match that so
            // php-parser can parse vendor classes with such properties.
            $afterArrow = false;
            for ($k = count($tokens) - 1; $k >= 0; $k--) {
                $pid = $tokens[$k][0];
                if ($pid === 385 || $pid === 380 || $pid === 381) continue;
                if ($pid === 369 || $pid === -5) $afterArrow = true;
                break;
            }
            if ($afterArrow) $kid = 311;
            // namespace-name merging: only plain T_STRING participates
            if ($kid === 311 || $kid === 0 || $kid === 391) {
                // look ahead for \ sequences
                $hasMore = false;
                $j = $i;
                $lead = ($kid === 0 || $kid === 311) ? 311 : 391;
                while ($j < $n && __aot_byte($code, $j) === 92) {
                    $k2 = $j + 1;
                    if ($k2 < $n && _tk_is_alpha(__aot_byte($code, $k2))) {
                        $j = $k2;
                        while ($j < $n && _tk_is_alnum(__aot_byte($code, $j))) $j = $j + 1;
                        $hasMore = true;
                    } else {
                        // Trailing separator (e.g. group use "N1\{"): keep the
                        // already-merged name and leave "\" as its own token.
                        break;
                    }
                }
                if ($hasMore) {
                    $tokens[] = [$lead === 391 ? -3 : -1, substr($code, $start, $j - $start), $line];
                    $i = $j;
                    continue;
                }
            }
            if ($kid === 0) $kid = 311;
            $tokens[] = [$kid, $word, $line];
            continue;
        }

        // ---- backslash: leading \ for fully-qualified name, else separator ----
        if ($c1 === 92) {
            if ($i + 1 < $n && _tk_is_alpha(__aot_byte($code, $i + 1))) {
                $start = $i;
                $j = $i + 1;
                while ($j < $n && _tk_is_alnum(__aot_byte($code, $j))) $j = $j + 1;
                while ($j < $n && __aot_byte($code, $j) === 92 && $j + 1 < $n && _tk_is_alpha(__aot_byte($code, $j + 1))) {
                    $j = $j + 1;
                    while ($j < $n && _tk_is_alnum(__aot_byte($code, $j))) $j = $j + 1;
                }
                $tokens[] = [-2, substr($code, $start, $j - $start), $line];
                $i = $j;
                continue;
            }
            $tokens[] = [393, '\\', $line];
            $i = $i + 1;
            continue;
        }

        // ---- multi-char operators ----
        if ($i + 2 < $n) {
            $e3 = _tk_op3eq(__aot_byte($code, $i), __aot_byte($code, $i + 1), __aot_byte($code, $i + 2));
            if ($e3 !== 0) { $tokens[] = [$e3, substr($code, $i, 3), $line]; $i = $i + 3; continue; }
            $o3 = _tk_op3(__aot_byte($code, $i), __aot_byte($code, $i + 1), __aot_byte($code, $i + 2));
            if ($o3 !== 0) { $tokens[] = [$o3, substr($code, $i, 3), $line]; $i = $i + 3; continue; }
        }
        if ($i + 1 < $n) {
            $o2 = _tk_op2(__aot_byte($code, $i), __aot_byte($code, $i + 1));
            if ($o2 !== 0) { $tokens[] = [$o2, substr($code, $i, 2), $line]; $i = $i + 2; continue; }
        }

        // ---- single-char token ----
        $tokens[] = $code[$i];
        $i = $i + 1;
    }
    return $tokens;
}

// ---------------------------------------------------------------------------
// URL / query-string helpers.
// ---------------------------------------------------------------------------
function _aot_qs_encode($s, $type) {
    if ($type === 2) return rawurlencode($s);
    return urlencode($s);
}
function _aot_http_build_pairs($data, $prefix, $depth, $numPrefix, $type, &$parts) {
    if (is_object($data)) $data = get_object_vars($data);
    if (!is_array($data)) return;
    foreach ($data as $k => $v) {
        if ($v === null) continue;
        if (is_int($k)) {
            if ($depth === 0) $key = ('' . $numPrefix) . $k;
            else $key = $prefix . '[' . $k . ']';
        } else {
            if ($prefix === '') $key = '' . $k;
            else $key = $prefix . '[' . $k . ']';
        }
        if (is_array($v) || is_object($v)) {
            _aot_http_build_pairs($v, $key, $depth + 1, '', $type, $parts);
        } else {
            if (is_bool($v)) $vs = $v ? '1' : '0';
            else $vs = '' . $v;
            $parts[] = _aot_qs_encode($key, $type) . '=' . _aot_qs_encode($vs, $type);
        }
    }
}
function http_build_query($data, $numeric_prefix = '', $arg_separator = null, $encoding_type = 1) {
    if ($arg_separator === null) $arg_separator = '&';
    $parts = [];
    _aot_http_build_pairs($data, '', 0, '' . $numeric_prefix, intval($encoding_type), $parts);
    return implode('' . $arg_separator, $parts);
}

function _aot_qs_put($arr, $segs, $si, $value) {
    if (!is_array($arr)) $arr = [];
    $idx = $segs[$si];
    if ($si === count($segs) - 1) {
        if ($idx === '') $arr[] = $value;
        else $arr[$idx] = $value;
        return $arr;
    }
    if ($idx === '') {
        $child = [];
        $child = _aot_qs_put($child, $segs, $si + 1, $value);
        $arr[] = $child;
    } else {
        $child = isset($arr[$idx]) && is_array($arr[$idx]) ? $arr[$idx] : [];
        $arr[$idx] = _aot_qs_put($child, $segs, $si + 1, $value);
    }
    return $arr;
}
function _aot_qs_set(&$arr, $name, $value) {
    $n = strlen($name);
    $i = 0;
    while ($i < $n && $name[$i] !== '[') $i++;
    $base = substr($name, 0, $i);
    if ($base === '') return;
    $base = str_replace('.', '_', $base);
    $base = str_replace(' ', '_', $base);
    $segs = [];
    while ($i < $n) {
        if ($name[$i] !== '[') {
            $base = $base . substr($name, $i);
            break;
        }
        $j = strpos($name, ']', $i + 1);
        if ($j === false) break;
        $segs[] = substr($name, $i + 1, $j - $i - 1);
        $i = $j + 1;
    }
    if (count($segs) === 0) {
        $arr[$base] = $value;
        return;
    }
    $child = isset($arr[$base]) && is_array($arr[$base]) ? $arr[$base] : [];
    $arr[$base] = _aot_qs_put($child, $segs, 0, $value);
}
function parse_str($str, &$result) {
    $result = [];
    $s = '' . $str;
    $pairs = explode('&', $s);
    foreach ($pairs as $pair) {
        if ($pair === '') continue;
        $eq = strpos($pair, '=');
        if ($eq === false) {
            $k = $pair;
            $v = '';
        } else {
            $k = substr($pair, 0, $eq);
            $v = substr($pair, $eq + 1);
        }
        $k = urldecode($k);
        $v = urldecode($v);
        if ($k === '') continue;
        _aot_qs_set($result, $k, $v);
    }
}

function parse_url($url, $component = -1) {
    $s = '' . $url;
    $len = strlen($s);
    $res = [];
    $i = 0;
    $p = strpos($s, ':');
    if ($p !== false && $p > 0) {
        $ok = ctype_alpha($s[0]);
        for ($k = 1; $ok && $k < $p; $k++) {
            $c = $s[$k];
            if (!ctype_alnum($c) && $c !== '+' && $c !== '-' && $c !== '.') $ok = false;
        }
        if ($ok) {
            $res['scheme'] = substr($s, 0, $p);
            $i = $p + 1;
        }
    }
    if ($i + 1 < $len && $s[$i] === '/' && $s[$i + 1] === '/') {
        $i = $i + 2;
        $start = $i;
        while ($i < $len && $s[$i] !== '/' && $s[$i] !== '?' && $s[$i] !== '#') $i++;
        $auth = substr($s, $start, $i - $start);
        $at = strrpos($auth, '@');
        $hostPart = $auth;
        if ($at !== false) {
            $userinfo = substr($auth, 0, $at);
            $hostPart = substr($auth, $at + 1);
            $colon = strpos($userinfo, ':');
            if ($colon === false) {
                $res['user'] = $userinfo;
            } else {
                $res['user'] = substr($userinfo, 0, $colon);
                $res['pass'] = substr($userinfo, $colon + 1);
            }
        }
        if ($hostPart !== '' && $hostPart[0] === '[') {
            $rb = strpos($hostPart, ']');
            if ($rb === false) return false;
            $res['host'] = '[' . substr($hostPart, 1, $rb - 1) . ']';
            $rest = substr($hostPart, $rb + 1);
            if ($rest !== '' && $rest[0] === ':') $res['port'] = intval(substr($rest, 1));
        } else {
            $c1 = strpos($hostPart, ':');
            $c2 = strrpos($hostPart, ':');
            if ($c1 !== false && $c1 === $c2) {
                $res['host'] = substr($hostPart, 0, $c1);
                $ps = substr($hostPart, $c1 + 1);
                if ($ps !== '') $res['port'] = intval($ps);
            } else {
                $res['host'] = $hostPart;
            }
        }
    }
    $start = $i;
    while ($i < $len && $s[$i] !== '?' && $s[$i] !== '#') $i++;
    $path = substr($s, $start, $i - $start);
    if ($path !== '') $res['path'] = $path;
    if ($i < $len && $s[$i] === '?') {
        $i = $i + 1;
        $start = $i;
        while ($i < $len && $s[$i] !== '#') $i++;
        $res['query'] = substr($s, $start, $i - $start);
    }
    if ($i < $len && $s[$i] === '#') {
        $res['fragment'] = substr($s, $i + 1);
    }
    $ordered = [];
    foreach (['scheme', 'host', 'port', 'user', 'pass', 'path', 'query', 'fragment'] as $okey) {
        if (isset($res[$okey])) $ordered[$okey] = $res[$okey];
    }
    $res = $ordered;
    if ($component === -1) {
        if (count($res) === 0) return false;
        return $res;
    }
    $keys = ['scheme', 'host', 'port', 'user', 'pass', 'path', 'query', 'fragment'];
    $ci = intval($component);
    if ($ci < 0 || $ci > 7) return false;
    $key = $keys[$ci];
    if (isset($res[$key])) return $res[$key];
    return null;
}

function strcoll($a, $b) { return strcmp('' . $a, '' . $b); }
function is_iterable($v) {
    if (is_array($v)) return true;
    if ($v instanceof Traversable) return true;
    return false;
}
function is_countable($v) {
    if (is_array($v)) return true;
    if ($v instanceof Countable) return true;
    return false;
}
function get_debug_type($v) {
    $t = __aot_type_of($v);
    if ($t === 0) return 'null';
    if ($t === 1) return 'bool';
    if ($t === 2) return 'int';
    if ($t === 7) return 'float';
    if ($t === 3) return 'string';
    if ($t === 4) return 'array';
    if ($t === 6) return 'Closure';
    if ($t === 5) {
        $c = get_class($v);
        return $c === '' ? 'object' : $c;
    }
    return 'unknown';
}

function settype(&$var, $type) {
    $t = strtolower('' . $type);
    if ($t === 'int' || $t === 'integer') $var = (int)$var;
    elseif ($t === 'float' || $t === 'double') $var = (float)$var;
    elseif ($t === 'string') $var = '' . $var;
    elseif ($t === 'bool' || $t === 'boolean') $var = (bool)$var;
    elseif ($t === 'array') $var = (array)$var;
    elseif ($t === 'null') $var = null;
    else return false;
    return true;
}
function preg_last_error() { return 0; }
function preg_last_error_msg() { return 'No error'; }

function _aot_parse_ipv4($s) {
    $parts = explode('.', $s);
    if (count($parts) !== 4) return false;
    $n = 0;
    foreach ($parts as $p) {
        if ($p === '' || !ctype_digit($p)) return false;
        $v = intval($p);
        if ($v > 255) return false;
        $n = $n * 256 + $v;
    }
    return $n;
}
function ip2long($ip) {
    $s = '' . $ip;
    if (strpos($s, ':') !== false) return false;
    $n = _aot_parse_ipv4($s);
    if ($n === false) return false;
    return $n;
}
function long2ip($ip) {
    $n = intval($ip);
    if ($n < 0) $n = $n + 4294967296;
    $a = intdiv($n, 16777216) % 256;
    $b = intdiv($n, 65536) % 256;
    $c = intdiv($n, 256) % 256;
    $d = $n % 256;
    return $a . '.' . $b . '.' . $c . '.' . $d;
}
function _aot_v6_groups($s, &$g) {
    $g = [];
    $parts = explode(':', $s);
    $n = count($parts);
    for ($i = 0; $i < $n; $i++) {
        $p = $parts[$i];
        if ($p === '') return false;
        if ($i === $n - 1 && strpos($p, '.') !== false) {
            $v4 = _aot_parse_ipv4($p);
            if ($v4 === false) return false;
            $g[] = ($v4 >> 16) & 65535;
            $g[] = $v4 & 65535;
        } else {
            $pl = strlen($p);
            if ($pl < 1 || $pl > 4) return false;
            $v = 0;
            for ($j = 0; $j < $pl; $j++) {
                $h = _re_hexval($p[$j]);
                if ($h < 0) return false;
                $v = $v * 16 + $h;
            }
            $g[] = $v;
        }
    }
    return true;
}
function inet_pton($ip) {
    $s = '' . $ip;
    if (strpos($s, ':') === false) {
        $n = _aot_parse_ipv4($s);
        if ($n === false) return false;
        return chr(($n >> 24) & 255) . chr(($n >> 16) & 255)
            . chr(($n >> 8) & 255) . chr($n & 255);
    }
    $dc = strpos($s, '::');
    $g = [];
    if ($dc === false) {
        if (!_aot_v6_groups($s, $g)) return false;
        if (count($g) !== 8) return false;
    } else {
        if (strpos($s, '::', $dc + 2) !== false) return false;
        $left = substr($s, 0, $dc);
        $right = substr($s, $dc + 2);
        $gl = [];
        $gr = [];
        if ($left !== '' && !_aot_v6_groups($left, $gl)) return false;
        if ($right !== '' && !_aot_v6_groups($right, $gr)) return false;
        $missing = 8 - count($gl) - count($gr);
        if ($missing < 1) return false;
        for ($i = 0; $i < $missing; $i++) $gl[] = 0;
        $g = array_merge($gl, $gr);
    }
    $out = '';
    for ($i = 0; $i < 8; $i++) {
        $out = $out . chr(($g[$i] >> 8) & 255) . chr($g[$i] & 255);
    }
    return $out;
}
function inet_ntop($addr) {
    $a = '' . $addr;
    $n = strlen($a);
    if ($n === 4) {
        return ord($a[0]) . '.' . ord($a[1]) . '.' . ord($a[2]) . '.' . ord($a[3]);
    }
    if ($n !== 16) return false;
    $g = [];
    for ($i = 0; $i < 8; $i++) {
        $g[$i] = (ord($a[$i * 2]) << 8) | ord($a[$i * 2 + 1]);
    }
    if ($g[0] === 0 && $g[1] === 0 && $g[2] === 0 && $g[3] === 0
        && $g[4] === 0 && $g[5] === 65535) {
        return '::ffff:' . ord($a[12]) . '.' . ord($a[13]) . '.'
            . ord($a[14]) . '.' . ord($a[15]);
    }
    $bestS = -1;
    $bestL = 0;
    $i = 0;
    while ($i < 8) {
        if ($g[$i] !== 0) { $i = $i + 1; continue; }
        $j = $i;
        while ($j < 8 && $g[$j] === 0) $j++;
        if ($j - $i > $bestL) { $bestL = $j - $i; $bestS = $i; }
        $i = $j;
    }
    if ($bestL < 2) { $bestS = -1; $bestL = 0; }
    $out = '';
    $i = 0;
    while ($i < 8) {
        if ($i === $bestS) {
            $out = $out . '::';
            $i = $i + $bestL;
            continue;
        }
        if ($out !== '' && $out[strlen($out) - 1] !== ':') $out = $out . ':';
        $out = $out . sprintf('%x', $g[$i]);
        $i = $i + 1;
    }
    return $out;
}


function unlink($filename) {
    $p = '' . $filename;
    return (bool)__aot_unlink($p);
}
function rename($from, $to) {
    $a = '' . $from;
    $b = '' . $to;
    return (bool)__aot_rename($a, $b);
}
function mkdir($directory, $permissions = 511, $recursive = false) {
    $p = '' . $directory;
    if ($p === '') return false;
    if (!$recursive) return (bool)__aot_mkdir($p);
    $p = str_replace('\\', '/', $p);
    $prefix = '';
    if (strlen($p) >= 2 && $p[1] === ':') {
        $prefix = substr($p, 0, 2);
        $p = substr($p, 2);
    }
    if ($p !== '' && $p[0] === '/') {
        $prefix = $prefix . '/';
        while ($p !== '' && $p[0] === '/') $p = substr($p, 1);
    }
    $parts = explode('/', $p);
    $cur = $prefix;
    foreach ($parts as $seg) {
        if ($seg === '') continue;
        if ($cur !== '' && $cur[strlen($cur) - 1] !== '/') $cur = $cur . '/';
        $cur = $cur . $seg;
        if (is_dir($cur)) continue;
        if (!__aot_mkdir($cur)) return false;
    }
    return true;
}
function rmdir($directory, $context = null) {
    $p = '' . $directory;
    return (bool)__aot_rmdir($p);
}
function is_dir($filename) {
    $p = '' . $filename;
    return (bool)__aot_is_dir($p);
}

function copy($from, $to) {
    $c = file_get_contents($from);
    if ($c === false) return false;
    $r = file_put_contents($to, $c);
    return $r !== false;
}
function touch($filename, $mtime = null, $atime = null) {
    $p = '' . $filename;
    if (!file_exists($p)) {
        if (__aot_file_write($p, '') === false) return false;
    }
    $mt = ($mtime === null) ? time() : intval($mtime);
    $at = ($atime === null) ? $mt : intval($atime);
    return (bool)__aot_fs_touch($p, $mt, $at);
}
function is_readable($filename) {
    return (bool)__aot_fs_access('' . $filename, 4);
}
function is_writable($filename) {
    return (bool)__aot_fs_access('' . $filename, 2);
}
function is_writeable($filename) {
    return is_writable($filename);
}
function pathinfo($path, $options = 15) {
    $p = '' . $path;
    $base = basename($p);
    $dir = dirname($p);
    $opts = intval($options);
    $res = [];
    if ($opts & 1) $res['dirname'] = $dir;
    if ($opts & 2) $res['basename'] = $base;
    $dot = strrpos($base, '.');
    if ($dot !== false) {
        if ($opts & 4) $res['extension'] = substr($base, $dot + 1);
        if ($opts & 8) $res['filename'] = substr($base, 0, $dot);
    } else {
        if ($opts & 8) $res['filename'] = $base;
    }
    if ($opts === 1 || $opts === 2 || $opts === 4 || $opts === 8) {
        $first = array_key_first($res);
        return $first === null ? (($opts & 4) ? '' : '') : $res[$first];
    }
    return $res;
}
function readfile($filename, $use_include_path = false, $context = null) {
    $c = file_get_contents($filename);
    if ($c === false) return false;
    echo $c;
    return strlen($c);
}


function fnmatch($pattern, $filename, $flags = 0) {
    $p = '' . $pattern;
    $name = '' . $filename;
    $n = strlen($p);
    $re = '';
    $noEsc = (intval($flags) & 2) !== 0;
    $path = (intval($flags) & 1) !== 0;
    $i = 0;
    while ($i < $n) {
        $c = $p[$i];
        if ($c === '*') {
            $re = $re . ($path ? '[^/]*' : '.*');
            $i = $i + 1;
        } elseif ($c === '?') {
            $re = $re . ($path ? '[^/]' : '.');
            $i = $i + 1;
        } elseif ($c === '[') {
            $j = $i + 1;
            $cls = '[';
            $closed = false;
            if ($j < $n && ($p[$j] === '!' || $p[$j] === '^')) {
                $cls = $cls . '^';
                $j = $j + 1;
            }
            $first = true;
            while ($j < $n) {
                if ($p[$j] === ']' && !$first) {
                    $cls = $cls . ']';
                    $j = $j + 1;
                    $closed = true;
                    break;
                }
                $ch = $p[$j];
                if ($ch === '\\' && !$noEsc && $j + 1 < $n) {
                    $j = $j + 1;
                    $ch = $p[$j];
                }
                if ($ch === '\\' || $ch === '^' || $ch === '[') $cls = $cls . '\\' . $ch;
                else $cls = $cls . $ch;
                $first = false;
                $j = $j + 1;
            }
            if (!$closed) {
                $re = $re . '\\[';
                $i = $i + 1;
            } else {
                $re = $re . $cls;
                $i = $j;
            }
        } elseif ($c === '\\' && !$noEsc) {
            if ($i + 1 < $n) {
                $re = $re . preg_quote($p[$i + 1], '/');
                $i = $i + 2;
            } else {
                $re = $re . '\\\\';
                $i = $i + 1;
            }
        } else {
            $re = $re . preg_quote($c, '/');
            $i = $i + 1;
        }
    }
    $mod = ((intval($flags) & 16) !== 0) ? 'i' : '';
    return preg_match('/^' . $re . '$/' . $mod, $name) === 1;
}

function _aot_filter_fail($options) {
    if (is_array($options)) {
        $fl = isset($options['flags']) ? intval($options['flags']) : 0;
        if (($fl & 134217728) !== 0) return null;
    } elseif (is_int($options) && ($options & 134217728) !== 0) {
        return null;
    }
    return false;
}
function _aot_filter_flags($options) {
    if (is_array($options)) return isset($options['flags']) ? intval($options['flags']) : 0;
    return intval($options);
}
function _aot_filter_range($options) {
    $r = null;
    if (is_array($options)) {
        if (isset($options['options']) && is_array($options['options'])) $r = $options['options'];
        elseif (isset($options['min_range']) || isset($options['max_range'])) $r = $options;
    }
    return $r;
}
function _aot_validate_int_range($n, $options) {
    $r = _aot_filter_range($options);
    if ($r !== null) {
        if (isset($r['min_range']) && $n < intval($r['min_range'])) return false;
        if (isset($r['max_range']) && $n > intval($r['max_range'])) return false;
    }
    return true;
}
function _aot_parse_hex_u($s, $start) {
    $n = 0;
    $len = strlen($s);
    if ($len <= $start) return false;
    for ($i = $start; $i < $len; $i++) {
        $h = _re_hexval($s[$i]);
        if ($h < 0) return false;
        $n = $n * 16 + $h;
        if ($n > 4611686018427387903) return false;
    }
    return $n;
}
function _aot_parse_oct_u($s) {
    $len = strlen($s);
    if ($len < 1) return false;
    $n = 0;
    for ($i = 0; $i < $len; $i++) {
        $c = $s[$i];
        if ($c < '0' || $c > '7') return false;
        $d = ord($c) - 48;
        if ($n > 115292150460684697) return false;
        $n = $n * 8 + $d;
    }
    return $n;
}

function _aot_filter_int($v, $options) {
    $flags = _aot_filter_flags($options);
    if (is_int($v)) {
        if (!_aot_validate_int_range($v, $options)) return _aot_filter_fail($options);
        return $v;
    }
    if (is_bool($v) || is_float($v) || is_array($v) || is_object($v) || $v === null) {
        return _aot_filter_fail($options);
    }
    $s = trim('' . $v);
    if ($s === '') return _aot_filter_fail($options);
    $neg = false;
    $body = $s;
    $c0 = $body[0];
    if ($c0 === '+' || $c0 === '-') {
        $neg = ($c0 === '-');
        $body = substr($body, 1);
    }
    if ($body === '') return _aot_filter_fail($options);
    $n = 0;
    if (($flags & 1) !== 0 && strlen($body) > 1 && $body[0] === '0') {
        $n = _aot_parse_oct_u($body);
        if ($n === false) return _aot_filter_fail($options);
    } elseif (($flags & 2) !== 0 && strlen($body) > 2
        && $body[0] === '0' && ($body[1] === 'x' || $body[1] === 'X')) {
        $n = _aot_parse_hex_u($body, 2);
        if ($n === false) return _aot_filter_fail($options);
    } else {
        if (!ctype_digit($body)) return _aot_filter_fail($options);
        if (strlen($body) > 1 && $body[0] === '0') return _aot_filter_fail($options);
        $max = $neg ? '9223372036854775808' : '9223372036854775807';
        if (strlen($body) > 19) return _aot_filter_fail($options);
        if (strlen($body) === 19 && strcmp($body, $max) > 0) return _aot_filter_fail($options);
        $n = intval($body);
    }
    if ($neg) $n = -$n;
    if (!_aot_validate_int_range($n, $options)) return _aot_filter_fail($options);
    return $n;
}

function _aot_filter_float($v, $options) {
    if (is_float($v) || is_int($v)) {
        $r = _aot_filter_range($options);
        if ($r !== null) {
            if (isset($r['min_range']) && $v < (float)$r['min_range']) return _aot_filter_fail($options);
            if (isset($r['max_range']) && $v > (float)$r['max_range']) return _aot_filter_fail($options);
        }
        return (float)$v;
    }
    if (!is_string($v)) return _aot_filter_fail($options);
    $flags = _aot_filter_flags($options);
    $s = trim($v);
    if ($s === '') return _aot_filter_fail($options);
    $body = $s;
    if (($flags & 8192) !== 0) $body = str_replace(',', '', $body);
    elseif (strpos($body, ',') !== false) return _aot_filter_fail($options);
    $neg = false;
    if ($body !== '' && ($body[0] === '+' || $body[0] === '-')) {
        $neg = ($body[0] === '-');
        $body = substr($body, 1);
    }
    if ($body === '') return _aot_filter_fail($options);
    if (!is_numeric($body)) return _aot_filter_fail($options);
    $f = ($neg ? -1.0 : 1.0) * (float)$body;
    $r = _aot_filter_range($options);
    if ($r !== null) {
        if (isset($r['min_range']) && $f < (float)$r['min_range']) return _aot_filter_fail($options);
        if (isset($r['max_range']) && $f > (float)$r['max_range']) return _aot_filter_fail($options);
    }
    return $f;
}
function _aot_filter_bool($v, $options) {
    $nullOnFail = false;
    if (is_array($options)) $nullOnFail = (isset($options['flags']) && ((intval($options['flags']) & 134217728) !== 0));
    elseif (is_int($options)) $nullOnFail = (($options & 134217728) !== 0);
    if (is_bool($v)) return $v;
    $s = strtolower(trim('' . $v));
    if ($s === '1' || $s === 'true' || $s === 'on' || $s === 'yes') return true;
    if ($s === '0' || $s === 'false' || $s === 'off' || $s === 'no' || $s === '') return false;
    return $nullOnFail ? null : false;
}

function _aot_filter_email($v) {
    $s = '' . $v;
    $q = chr(39);
    $re = '/^[A-Za-z0-9.!#$%&' . $q . '*+\/=?^_`{|}~-]+@'
        . '[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?'
        . '(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$/';
    return preg_match($re, $s) === 1;
}

function _aot_filter_ip($v, $flags) {
    $s = '' . $v;
    $bin = inet_pton($s);
    if ($bin === false) return false;
    $len = strlen($bin);
    $onlyV4 = (($flags & 1048576) !== 0) && (($flags & 2097152) === 0);
    $onlyV6 = (($flags & 2097152) !== 0) && (($flags & 1048576) === 0);
    if ($len === 4 && $onlyV6) return false;
    if ($len === 16 && $onlyV4) return false;
    if (($flags & 8388608) !== 0) {
        if ($len === 4) {
            $a = ord($bin[0]);
            $b = ord($bin[1]);
            if ($a === 10) return false;
            if ($a === 172 && $b >= 16 && $b <= 31) return false;
            if ($a === 192 && $b === 168) return false;
        } elseif ($len === 16) {
            $b0 = ord($bin[0]);
            if (($b0 & 0xFE) === 0xFC) return false;
            if ($b0 === 0xFE && (ord($bin[1]) & 0xC0) === 0x80) return false;
        }
    }
    return true;
}

function _aot_filter_url($v, $flags) {
    $s = '' . $v;
    if ($s === '') return false;
    $len = strlen($s);
    for ($i = 0; $i < $len; $i++) {
        $o = ord($s[$i]);
        if ($o <= 32 || $o === 127) return false;
    }
    $u = parse_url($s);
    if (!is_array($u)) return false;
    if (!isset($u['scheme']) || !isset($u['host'])) return false;
    if (!ctype_alpha($u['scheme'][0])) return false;
    $h = $u['host'];
    if ($h === '') return false;
    if ($h[0] !== '[') {
        $hn = strlen($h);
        for ($i = 0; $i < $hn; $i++) {
            $c = $h[$i];
            if (!ctype_alnum($c) && $c !== '.' && $c !== '-' && $c !== '_') return false;
        }
    }
    if (($flags & 262144) !== 0 && (!isset($u['path']) || $u['path'] === '' || $u['path'] === '/')) return false;
    if (($flags & 524288) !== 0 && !isset($u['query'])) return false;
    return true;
}
function _aot_filter_mac($v) {
    return preg_match("/^[A-Fa-f0-9]{2}([-:][A-Fa-f0-9]{2}){5}$/", '' . $v) === 1;
}

function _aot_filter_domain($v) {
    $s = '' . $v;
    $n = strlen($s);
    if ($n === 0 || $n > 253) return false;
    $labels = explode('.', $s);
    if (count($labels) < 2) return false;
    foreach ($labels as $label) {
        $l = '' . $label;
        $ln = strlen($l);
        if ($ln === 0 || $ln > 63) return false;
        for ($i = 0; $i < $ln; $i++) {
            $c = $l[$i];
            if (!ctype_alnum($c) && $c !== '-') return false;
        }
    }
    return true;
}
function _aot_sanitize_email($s) {
    $src = '' . $s;
    $allow = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-=?^_`{|}~@.[]";
    $out = '';
    $n = strlen($src);
    for ($i = 0; $i < $n; $i++) {
        $c = $src[$i];
        if (strpos($allow, $c) !== false) $out = $out . $c;
    }
    return $out;
}

function _aot_sanitize_url($s) {
    $src = '' . $s;
    $allow = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789\$-_.+!*'(),{}|\\^~[]`<>#%\";/?:@&=";
    $out = '';
    $n = strlen($src);
    for ($i = 0; $i < $n; $i++) {
        $c = $src[$i];
        if (strpos($allow, $c) !== false) $out = $out . $c;
    }
    return $out;
}
function _aot_sanitize_special($s) {
    $src = '' . $s;
    $out = '';
    $n = strlen($src);
    for ($i = 0; $i < $n; $i++) {
        $c = $src[$i];
        $o = ord($c);
        if ($c === '<') $out = $out . '&#60;';
        elseif ($c === '>') $out = $out . '&#62;';
        elseif ($c === '"') $out = $out . '&#34;';
        elseif ($c === "'") $out = $out . '&#39;';
        elseif ($c === '&') $out = $out . '&#38;';
        elseif ($o < 32 || $o > 126) $out = $out . '&#' . $o . ';';
        else $out = $out . $c;
    }
    return $out;
}

function _aot_sanitize_num_int($s) {
    $src = '' . $s;
    $out = '';
    $n = strlen($src);
    for ($i = 0; $i < $n; $i++) {
        $c = $src[$i];
        if (ctype_digit($c) || $c === '+' || $c === '-') $out = $out . $c;
    }
    return $out;
}
function _aot_sanitize_num_float($s, $flags) {
    $src = '' . $s;
    $out = '';
    $n = strlen($src);
    for ($i = 0; $i < $n; $i++) {
        $c = $src[$i];
        if (ctype_digit($c) || $c === '+' || $c === '-') $out = $out . $c;
        elseif ($c === '.' && ($flags & 4096) !== 0) $out = $out . $c;
        elseif ($c === ',' && ($flags & 8192) !== 0) $out = $out . $c;
        elseif (($c === 'e' || $c === 'E') && ($flags & 16384) !== 0) $out = $out . $c;
    }
    return $out;
}
function _aot_sanitize_unsafe($s, $flags) {
    $src = '' . $s;
    $out = '';
    $n = strlen($src);
    for ($i = 0; $i < $n; $i++) {
        $c = $src[$i];
        $o = ord($c);
        if (($flags & 4) !== 0 && $o < 32) continue;
        if (($flags & 8) !== 0 && $o > 126) continue;
        if (($flags & 16) !== 0 && $o < 32) $out = $out . '&#' . $o . ';';
        elseif (($flags & 32) !== 0 && $o > 126) $out = $out . '&#' . $o . ';';
        else $out = $out . $c;
    }
    return $out;
}

function _aot_filter_scalar($v, $fid, $options) {
    $flags = _aot_filter_flags($options);
    if ($fid === 257) return _aot_filter_int($v, $options);
    if ($fid === 258) return _aot_filter_bool($v, $options);
    if ($fid === 259) return _aot_filter_float($v, $options);
    if ($fid === 272) {
        $r = _aot_filter_range($options);
        $rx = null;
        if (is_array($options) && isset($options['options']) && is_array($options['options'])
            && isset($options['options']['regexp'])) $rx = $options['options']['regexp'];
        if ($rx === null) return _aot_filter_fail($options);
        $s = '' . $v;
        if (preg_match($rx, $s) === 1) return $s;
        return _aot_filter_fail($options);
    }
    if ($fid === 273) {
        if (_aot_filter_url($v, $flags)) return '' . $v;
        return _aot_filter_fail($options);
    }
    if ($fid === 274) {
        if (_aot_filter_email($v)) return '' . $v;
        return _aot_filter_fail($options);
    }
    if ($fid === 275) {
        if (_aot_filter_ip($v, $flags)) return '' . $v;
        return _aot_filter_fail($options);
    }
    if ($fid === 276) {
        if (_aot_filter_mac($v)) return '' . $v;
        return _aot_filter_fail($options);
    }
    if ($fid === 277) {
        if (_aot_filter_domain($v)) return '' . $v;
        return _aot_filter_fail($options);
    }
    if ($fid === 513) {
        $s = strip_tags('' . $v);
        return _aot_sanitize_special($s);
    }
    if ($fid === 514) return rawurlencode('' . $v);
    if ($fid === 515) return _aot_sanitize_special($v);
    if ($fid === 517) return _aot_sanitize_email($v);
    if ($fid === 518) return _aot_sanitize_url($v);
    if ($fid === 519) return _aot_sanitize_num_int($v);
    if ($fid === 520) return _aot_sanitize_num_float($v, $flags);
    if ($fid === 522) return htmlspecialchars('' . $v, 3);
    if ($fid === 516) return _aot_sanitize_unsafe($v, $flags);
    return $v;
}

function filter_var($value, $filter = 516, $options = 0) {
    if ($filter === null) $filter = 516;
    $fid = intval($filter);
    if (is_array($value)) return false;
    return _aot_filter_scalar($value, $fid, $options);
}
function filter_var_array($data, $options = null) {
    $out = [];
    if (!is_array($data)) return false;
    foreach ($data as $k => $v) {
        $out[$k] = $v;
    }
    return $out;
}


function _aot_unpack_int($s, $off, $bytes, $signed, $be) {
    $len = strlen($s);
    if ($off + $bytes > $len) return null;
    // 64-bit values cannot be accumulated in one tagged integer without
    // losing low bits to float promotion; split into two 32-bit halves.
    if ($bytes === 8) {
        $hi = 0;
        $lo = 0;
        if ($be) {
            for ($i = 0; $i < 4; $i++) $hi = $hi * 256 + ord($s[$off + $i]);
            for ($i = 4; $i < 8; $i++) $lo = $lo * 256 + ord($s[$off + $i]);
        } else {
            for ($i = 7; $i >= 4; $i--) $hi = $hi * 256 + ord($s[$off + $i]);
            for ($i = 3; $i >= 0; $i--) $lo = $lo * 256 + ord($s[$off + $i]);
        }
        $base = 4294967296;
        $h = $hi;
        if ($signed && $hi >= 2147483648) $h = $hi - $base;
        if ($h >= 1073741824 || $h <= -1073741824) {
            return (float)$h * 4294967296.0 + (float)$lo;
        }
        return $h * $base + $lo;
    }
    $v = 0;
    if ($be) {
        for ($i = 0; $i < $bytes; $i++) $v = $v * 256 + ord($s[$off + $i]);
    } else {
        for ($i = $bytes - 1; $i >= 0; $i--) $v = $v * 256 + ord($s[$off + $i]);
    }
    if ($signed) {
        $limit = 1;
        for ($i = 0; $i < $bytes * 8 - 1; $i++) $limit = $limit * 2;
        if ($v >= $limit) $v = $v - $limit * 2;
    }
    return $v;
}
function _aot_unpack_float32($s, $off, $be) {
    if ($off + 4 > strlen($s)) return null;
    $bits = _aot_unpack_int($s, $off, 4, false, $be);
    $sign = ($bits >= 2147483648) ? -1.0 : 1.0;
    $exponent = ($bits >> 23) & 255;
    $mantissa = $bits & 8388607;
    if ($exponent === 255) return $mantissa === 0 ? $sign * INF : NAN;
    if ($exponent === 0) {
        if ($mantissa === 0) return 0.0 * $sign;
        return $sign * ($mantissa / 8388608.0) * pow(2.0, -126.0);
    }
    return $sign * (1.0 + $mantissa / 8388608.0) * pow(2.0, $exponent - 127);
}
function _aot_unpack_float64($s, $off, $be) {
    if ($off + 8 > strlen($s)) return null;
    if ($be) {
        $high = _aot_unpack_int($s, $off, 4, false, true);
        $low = _aot_unpack_int($s, $off + 4, 4, false, true);
    } else {
        $low = _aot_unpack_int($s, $off, 4, false, false);
        $high = _aot_unpack_int($s, $off + 4, 4, false, false);
    }
    $sign = ($high >= 2147483648) ? -1.0 : 1.0;
    $exponent = ($high >> 20) & 2047;
    $mantissa = ($high & 1048575) * 4294967296.0 + $low;
    if ($exponent === 2047) return $mantissa === 0.0 ? $sign * INF : NAN;
    if ($exponent === 0) {
        if ($mantissa === 0.0) return 0.0 * $sign;
        return $sign * ($mantissa / 4503599627370496.0) * pow(2.0, -1022.0);
    }
    return $sign * (1.0 + $mantissa / 4503599627370496.0) * pow(2.0, $exponent - 1023);
}
function _aot_unpack_hex($s, $off, $chars, $highFirst) {
    $len = strlen($s);
    $need = intdiv($chars + 1, 2);
    if ($off + $need > $len) return null;
    static $hx = null;
    if ($hx === null) $hx = '0123456789abcdef';
    $out = '';
    for ($i = 0; $i < $need; $i++) {
        $o = ord($s[$off + $i]);
        if ($highFirst) $out = $out . $hx[$o >> 4] . $hx[$o & 15];
        else $out = $out . $hx[$o & 15] . $hx[$o >> 4];
    }
    if (strlen($out) > $chars) $out = substr($out, 0, $chars);
    return $out;
}

function unpack($format, $string, $offset = 0) {
    $f = '' . $format;
    $s = '' . $string;
    $len = strlen($s);
    $pos = intval($offset);
    if ($pos < 0) $pos = 0;
    if ($pos > $len) return false;
    $n = strlen($f);
    $i = 0;
    $idx = 1;
    $res = [];
    while ($i < $n) {
        while ($i < $n && ($f[$i] === '/' || $f[$i] === ' ')) $i++;
        if ($i >= $n) break;
        $code = $f[$i];
        $i = $i + 1;
        $star = false;
        $rep = '';
        if ($i < $n && $f[$i] === '*') { $star = true; $i = $i + 1; }
        else {
            while ($i < $n && ctype_digit($f[$i])) { $rep = $rep . $f[$i]; $i = $i + 1; }
        }
        $name = '';
        while ($i < $n && $f[$i] !== '/' && $f[$i] !== ' ' && !ctype_digit($f[$i]) && $f[$i] !== '*') {
            $name = $name . $f[$i];
            $i = $i + 1;
        }
        $count = $rep === '' ? 1 : intval($rep);
        if ($star) $count = -1;
        $idx = 1;
        $unit = 1;
        $kind = $code;
        if ($code === 'a' || $code === 'A' || $code === 'Z') $unit = 1;
        elseif ($code === 'c' || $code === 'C' || $code === 'h' || $code === 'H') $unit = 1;
        elseif ($code === 's' || $code === 'S' || $code === 'v' || $code === 'n') $unit = 2;
        elseif ($code === 'l' || $code === 'L' || $code === 'V' || $code === 'N') $unit = 4;
        elseif ($code === 'q' || $code === 'Q' || $code === 'P' || $code === 'J' || $code === 'e' || $code === 'E' || $code === 'd') $unit = 8;
        elseif ($code === 'g' || $code === 'G' || $code === 'f') $unit = 4;
        else return false;
        if ($code === 'h' || $code === 'H') {
            $chars = $star ? ($len - $pos) * 2 : $count;
            $v = _aot_unpack_hex($s, $pos, $chars, $code === 'H');
            if ($v === null) return false;
            $key = $name === '' ? $idx : $name;
            $res[$key] = $v;
            $idx = $idx + 1;
            $pos = $pos + intdiv($chars + 1, 2);
            continue;
        }
        if ($code === 'a' || $code === 'A' || $code === 'Z') {
            if ($star) $count = $len - $pos;
            if ($pos + $count > $len) return false;
            $v = substr($s, $pos, $count);
            // 'Z' is NUL-terminated: value stops at the first NUL, but the
            // whole field width is consumed.
            if ($code === 'Z') {
                $z = strpos($v, "\0");
                if ($z !== false) $v = substr($v, 0, $z);
            } elseif ($code === 'A') $v = rtrim($v, " \0");
            $pos = $pos + $count;
            $key = $name === '' ? $idx : $name;
            $res[$key] = $v;
            $idx = $idx + 1;
            continue;
        }
        if ($star) $count = intdiv($len - $pos, $unit);
        for ($c = 0; $c < $count; $c++) {
            $signed = ($code === 'c' || $code === 's' || $code === 'l' || $code === 'q');
            $be = ($code === 'n' || $code === 'N' || $code === 'J');
            if ($code === 'g' || $code === 'G' || $code === 'f') {
                $v = _aot_unpack_float32($s, $pos, $code === 'G');
            } elseif ($code === 'e' || $code === 'E' || $code === 'd') {
                $v = _aot_unpack_float64($s, $pos, $code === 'E');
            } else {
                $v = _aot_unpack_int($s, $pos, $unit, $signed, $be);
            }
            if ($v === null) return false;
            $pos = $pos + $unit;
            if ($name === '') $key = $idx;
            elseif ($count === 1) $key = $name;
            else $key = $name . ($c + 1);
            $res[$key] = $v;
            $idx = $idx + 1;
        }
    }
    return $res;
}


function _aot_fs_op($op, $a = null) {
    static $files = null;
    static $next = 1;
    if ($files === null) { $files = []; $next = 1; }
    if ($op === 0) {
        $id = $next;
        $next = $next + 1;
        $files[$id] = $a;
        return $id;
    }
    if ($op === 1) {
        if (!isset($files[$a])) return false;
        return $files[$a];
    }
    if ($op === 2) {
        if (!isset($files[$a[0]])) return false;
        $files[$a[0]] = $a[1];
        return true;
    }
    if ($op === 3) {
        return array_keys($files);
    }
    if ($op === 4) {
        $files[$a[0]] = $a[1];
        return true;
    }
    return false;
}
function _aot_fh_get($h) {
    return _aot_fs_op(1, intval($h));
}
function _aot_fh_set($h, $st) {
    return _aot_fs_op(2, [intval($h), $st]);
}
function _aot_fh_valid($st) {
    return is_array($st) && empty($st['closed']);
}
function _aot_fs_mode($mode) {
    $m = '' . $mode;
    if ($m === '') return null;
    $c = $m[0];
    $plus = strpos($m, '+') !== false;
    $r = false; $w = false; $create = false; $trunc = false; $append = false; $excl = false;
    if ($c === 'r') { $r = true; $w = $plus; }
    elseif ($c === 'w') { $r = $plus; $w = true; $create = true; $trunc = true; }
    elseif ($c === 'a') { $r = $plus; $w = true; $create = true; $append = true; }
    elseif ($c === 'x') { $r = $plus; $w = true; $create = true; $excl = true; }
    elseif ($c === 'c') { $r = $plus; $w = true; $create = true; }
    else return null;
    return [$r, $w, $create, $trunc, $append, $excl];
}

function fopen($filename, $mode, $use_include_path = false, $context = null) {
    $p = '' . $filename;
    $mi = _aot_fs_mode($mode);
    if ($mi === null) return false;
    $read = $mi[0];
    $write = $mi[1];
    $create = $mi[2];
    $trunc = $mi[3];
    $append = $mi[4];
    $excl = $mi[5];
    $exists = file_exists($p);
    if ($excl && $exists) return false;
    if (!$exists && !$create) return false;
    if ($trunc) {
        $w = __aot_file_write($p, '');
        if ($w === false) return false;
        $data = '';
    } elseif ($exists) {
        $d = __aot_file_read($p);
        if ($d === false) {
            if ($read) return false;
            $d = '';
        }
        $data = $d;
    } else {
        $w = __aot_file_write($p, '');
        if ($w === false) return false;
        $data = '';
    }
    $pos = $append ? strlen($data) : 0;
    $st = ['path' => $p, 'data' => $data, 'pos' => $pos,
        'read' => $read, 'write' => $write, 'append' => $append, 'closed' => false,
        'mode' => '' . $mode];
    $id = _aot_fs_op(0, $st);
    return $id;
}

function fread($handle, $length) {
    $st = _aot_fh_get($handle);
    if (!_aot_fh_valid($st) || !$st['read']) return false;
    $n = intval($length);
    if ($n <= 0) return false;
    if (!empty($st['sock'])) {
        if (isset($st['tls'])) _aot_tls_fill_rbuf($handle, $st);
        $buf = $st['rbuf'];
        if (strlen($buf) > 0) {
            $take = strlen($buf);
            if ($take > $n) $take = $n;
            $out = substr($buf, 0, $take);
            $st['rbuf'] = substr($buf, $take);
            _aot_fh_set($handle, $st);
            return $out;
        }
        if (!empty($st['eof'])) return '';
        if (isset($st['tls'])) return '';
        $r = __aot_sock_recv($st['fd'], $n);
        if (!is_string($r) || $r === '') {
            $st['eof'] = true;
            _aot_fh_set($handle, $st);
            return '';
        }
        return $r;
    }
    $data = $st['data'];
    $pos = $st['pos'];
    $rem = strlen($data) - $pos;
    if ($rem <= 0) return '';
    if ($n > $rem) $n = $rem;
    $out = substr($data, $pos, $n);
    $st['pos'] = $pos + $n;
    _aot_fh_set($handle, $st);
    return $out;
}
function fwrite($handle, $data, $length = null) {
    $st = _aot_fh_get($handle);
    if (!_aot_fh_valid($st) || !$st['write']) return false;
    $s = '' . $data;
    if ($length !== null) {
        $n = intval($length);
        if ($n < 0) return false;
        $s = substr($s, 0, $n);
    }
    if (!empty($st['sock'])) {
        if (isset($st['tls'])) return _aot_tls_stream_write($handle, $s);
        $total = 0;
        $off = 0;
        $lenS = strlen($s);
        while ($off < $lenS) {
            $sent = __aot_sock_send($st['fd'], substr($s, $off));
            if ($sent === false || $sent <= 0) return $total > 0 ? $total : false;
            $off = $off + $sent;
            $total = $total + $sent;
        }
        return $total;
    }
    $cur = $st['data'];
    if ($st['append']) {
        $cur = $cur . $s;
        $pos = strlen($cur);
    } else {
        $pos = $st['pos'];
        $len = strlen($cur);
        if ($pos > $len) $cur = $cur . str_repeat("\0", $pos - $len);
        $before = substr($cur, 0, $pos);
        $after = substr($cur, $pos + strlen($s));
        $cur = $before . $s . $after;
        $pos = $pos + strlen($s);
    }
    if (empty($st['mem'])) {
        if (__aot_file_write($st['path'], $cur) === false) return false;
    }
    $st['data'] = $cur;
    $st['pos'] = $pos;
    _aot_fh_set($handle, $st);
    return strlen($s);
}
function fputs($handle, $data, $length = null) {
    return fwrite($handle, $data, $length);
}
function fclose($handle) {
    $st = _aot_fh_get($handle);
    if (!is_array($st) || !empty($st['closed'])) return false;
    if (!empty($st['sock'])) {
        _aot_tls_close_notify($st);
        __aot_sock_close($st['fd']);
        $st['closed'] = true;
        _aot_fh_set($handle, $st);
        return true;
    }
    if ($st['write'] && empty($st['mem'])) __aot_file_write($st['path'], $st['data']);
    if (!empty($st['delete_on_close'])) unlink($st['path']);
    $st['closed'] = true;
    _aot_fh_set($handle, $st);
    return true;
}

function fgets($handle, $length = null) {
    $st = _aot_fh_get($handle);
    if (!_aot_fh_valid($st) || !$st['read']) return false;
    if (!empty($st['sock'])) {
        $max = -1;
        if ($length !== null) {
            $max = intval($length);
            if ($max <= 0) return false;
        }
        while (true) {
            if (isset($st['tls'])) _aot_tls_fill_rbuf($handle, $st);
            $buf = $st['rbuf'];
            $nl = strpos($buf, "\n");
            if ($nl !== false) {
                $take = $nl + 1;
                if ($max > 0 && $take > $max - 1) $take = $max - 1;
                if ($take <= 0) return false;
                $out = substr($buf, 0, $take);
                $st['rbuf'] = substr($buf, $take);
                _aot_fh_set($handle, $st);
                return $out;
            }
            if ($max > 0 && strlen($buf) >= $max - 1) {
                $take = $max - 1;
                if ($take <= 0) return false;
                $out = substr($buf, 0, $take);
                $st['rbuf'] = substr($buf, $take);
                _aot_fh_set($handle, $st);
                return $out;
            }
            if (!empty($st['eof'])) {
                if ($buf === '') return false;
                $take = strlen($buf);
                if ($max > 0 && $take > $max - 1) $take = $max - 1;
                if ($take <= 0) return false;
                $out = substr($buf, 0, $take);
                $st['rbuf'] = substr($buf, $take);
                _aot_fh_set($handle, $st);
                return $out;
            }
            if (isset($st['tls'])) continue;
            $r = __aot_sock_recv($st['fd'], 8192);
            if (!is_string($r) || $r === '') {
                $st['eof'] = true;
                _aot_fh_set($handle, $st);
                continue;
            }
            $st['rbuf'] = $st['rbuf'] . $r;
            _aot_fh_set($handle, $st);
        }
    }
    $data = $st['data'];
    $pos = $st['pos'];
    $len = strlen($data);
    if ($pos >= $len) return false;
    $nl = strpos($data, "\n", $pos);
    if ($nl === false) $end = $len;
    else $end = $nl + 1;
    $n = $end - $pos;
    if ($length !== null) {
        $max = intval($length) - 1;
        if ($max < 0) return false;
        if ($max === 0) return false;
        if ($n > $max) $n = $max;
    }
    if ($n <= 0) return false;
    $out = substr($data, $pos, $n);
    $st['pos'] = $pos + $n;
    _aot_fh_set($handle, $st);
    return $out;
}
function fgetc($handle) {
    $st = _aot_fh_get($handle);
    if (!_aot_fh_valid($st) || !$st['read']) return false;
    if (!empty($st['sock'])) {
        while (true) {
            if (isset($st['tls'])) _aot_tls_fill_rbuf($handle, $st);
            $buf = $st['rbuf'];
            if ($buf !== '') {
                $c = $buf[0];
                $st['rbuf'] = substr($buf, 1);
                _aot_fh_set($handle, $st);
                return $c;
            }
            if (!empty($st['eof'])) return false;
            if (isset($st['tls'])) continue;
            $r = __aot_sock_recv($st['fd'], 1);
            if (!is_string($r) || $r === '') {
                $st['eof'] = true;
                _aot_fh_set($handle, $st);
                return false;
            }
            $st['rbuf'] = $r;
            _aot_fh_set($handle, $st);
        }
    }
    $pos = $st['pos'];
    if ($pos >= strlen($st['data'])) return false;
    $c = $st['data'][$pos];
    $st['pos'] = $pos + 1;
    _aot_fh_set($handle, $st);
    return $c;
}
function feof($handle) {
    $st = _aot_fh_get($handle);
    if (!_aot_fh_valid($st)) return true;
    if (!empty($st['sock'])) {
        if (isset($st['tls']['app_buf']) && strlen($st['tls']['app_buf']) > 0) return false;
        return !empty($st['eof']) && $st['rbuf'] === '';
    }
    return $st['pos'] >= strlen($st['data']);
}

function fseek($handle, $offset, $whence = 0) {
    $st = _aot_fh_get($handle);
    if (!_aot_fh_valid($st)) return -1;
    if (!empty($st['sock'])) return -1;
    $base = 0;
    if ($whence === 1) $base = $st['pos'];
    elseif ($whence === 2) $base = strlen($st['data']);
    elseif ($whence !== 0) return -1;
    $p = $base + intval($offset);
    if ($p < 0) return -1;
    $st['pos'] = $p;
    _aot_fh_set($handle, $st);
    return 0;
}
function ftell($handle) {
    $st = _aot_fh_get($handle);
    if (!_aot_fh_valid($st)) return false;
    if (!empty($st['sock'])) return 0;
    return $st['pos'];
}
function rewind($handle) {
    $st = _aot_fh_get($handle);
    if (!_aot_fh_valid($st)) return false;
    if (!empty($st['sock'])) return false;
    $st['pos'] = 0;
    _aot_fh_set($handle, $st);
    return true;
}
function fflush($handle) {
    $st = _aot_fh_get($handle);
    if (!_aot_fh_valid($st)) return false;
    if (!empty($st['sock'])) return true;
    if ($st['write']) return __aot_file_write($st['path'], $st['data']) !== false;
    return true;
}
function fpassthru($handle) {
    $st = _aot_fh_get($handle);
    if (!_aot_fh_valid($st) || !$st['read']) return false;
    if (!empty($st['sock'])) {
        $total = 0;
        while (true) {
            $chunk = fread($handle, 8192);
            if ($chunk === false || $chunk === '') break;
            echo $chunk;
            $total = $total + strlen($chunk);
        }
        return $total;
    }
    $pos = $st['pos'];
    $out = substr($st['data'], $pos);
    echo $out;
    $st['pos'] = strlen($st['data']);
    _aot_fh_set($handle, $st);
    return strlen($out);
}
function flock($handle, $operation, &$would_block = null) {
    $st = _aot_fh_get($handle);
    if (!is_array($st) || !empty($st['closed'])) return false;
    $would_block = 0;
    return true;
}
function fstat($handle) {
    $st = _aot_fh_get($handle);
    if (!_aot_fh_valid($st)) return false;
    $size = strlen($st['data']);
    $vals = [0, 0, 0, 0, 0, 0, 0, $size, 0, 0, 0, -1, -1];
    $names = ['dev', 'ino', 'mode', 'nlink', 'uid', 'gid', 'rdev', 'size', 'atime', 'mtime', 'ctime', 'blksize', 'blocks'];
    $out = $vals;
    for ($i = 0; $i < 13; $i++) $out[$names[$i]] = $vals[$i];
    return $out;
}

function fgetcsv($handle, $length = null, $separator = ',', $enclosure = '"', $escape = '\\') {
    $line = fgets($handle, $length);
    if ($line === false) return false;
    $line = rtrim($line, "\r\n");
    if ($line === '') return [null];
    return str_getcsv($line, $separator, $enclosure, $escape);
}
function fputcsv($handle, $fields, $separator = ',', $enclosure = '"', $escape = '\\') {
    if (!is_array($fields)) return false;
    $sep = '' . $separator;
    $enc = '' . $enclosure;
    if ($sep === '') $sep = ',';
    if ($enc === '') $enc = '"';
    $line = '';
    $first = true;
    foreach ($fields as $f) {
        if (!$first) $line = $line . $sep;
        $first = false;
        if ($f === null) $v = '';
        elseif (is_bool($f)) $v = $f ? '1' : '';
        else $v = '' . $f;
        $need = false;
        $vl = strlen($v);
        for ($i = 0; $i < $vl; $i++) {
            $c = $v[$i];
            if ($c === $sep || $c === $enc || $c === "\n" || $c === "\r"
                || $c === "\t" || $c === ' ') {
                $need = true;
                break;
            }
        }
        if ($need) {
            $v = $enc . str_replace($enc, $enc . $enc, $v) . $enc;
        }
        $line = $line . $v;
    }
    $line = $line . "\n";
    return fwrite($handle, $line);
}


function _aot_env_op($op, $name, $value = null) {
    static $env = null;
    if ($env === null) $env = [];
    if ($op === 0) {
        if (array_key_exists($name, $env)) return $env[$name];
        return null;
    }
    if ($value === null) $env[$name] = [false, null];
    else $env[$name] = [true, '' . $value];
    return true;
}
function getenv($name = null) {
    if ($name === null) return [];
    $n = '' . $name;
    $ov = _aot_env_op(0, $n);
    if (is_array($ov)) return $ov[0] ? $ov[1] : false;
    return __aot_getenv($n);
}
function putenv($setting) {
    $s = '' . $setting;
    $eq = strpos($s, '=');
    if ($eq === false) {
        if ($s === '') return false;
        _aot_env_op(1, $s, null);
        return true;
    }
    _aot_env_op(1, substr($s, 0, $eq), substr($s, $eq + 1));
    return true;
}
function getmypid() { return __aot_getpid(); }
function sys_get_temp_dir() { return __aot_temp_dir(); }
function chdir($directory) { return (bool)__aot_chdir('' . $directory); }
function sleep($seconds) {
    $s = intval($seconds);
    if ($s > 0) __aot_sleep_ms($s * 1000);
    return 0;
}
function usleep($microseconds) {
    $us = intval($microseconds);
    if ($us > 0) __aot_sleep_ms(intdiv($us + 999, 1000));
    return null;
}
function time_nanosleep($seconds, $nanoseconds) {
    $ms = intval($seconds) * 1000 + intdiv(intval($nanoseconds), 1000000);
    if ($ms > 0) __aot_sleep_ms($ms);
    return true;
}
function memory_get_usage($real_usage = false) { return __aot_mem(); }
function memory_get_peak_usage($real_usage = false) { return __aot_mem(); }

function php_sapi_name() { return 'cli'; }
function php_uname($mode = 'a') {
    $m = $mode === null ? 'a' : '' . $mode;
    if (DIRECTORY_SEPARATOR === '\\') {
        if ($m === 's') return 'Windows NT';
        if ($m === 'm') return 'x86_64';
        if ($m === 'v') return '10.0';
        if ($m === 'n') return 'localhost';
        return 'Windows NT localhost 10.0 x86_64';
    }
    if ($m === 's') return 'Linux';
    if ($m === 'm') return 'x86_64';
    if ($m === 'v') return '';
    if ($m === 'n') return 'localhost';
    return 'Linux localhost 5.0 x86_64';
}
function phpversion($extension = null) {
    if ($extension === null) return '7.4.3';
    $e = strtolower('' . $extension);
    if (in_array($e, ['json', 'standard', 'core', 'date', 'pcre', 'hash', 'filter', 'ctype', 'tokenizer', 'pdo', 'spl', 'reflection'], true)) return '7.4.3';
    return false;
}
function header($header, $replace = true, $response_code = 0) { return null; }
function header_remove($name = null) { return null; }
function headers_sent(&$file = null, &$line = null) {
    $file = '';
    $line = 0;
    return false;
}
function http_response_code($response_code = null) {
    if ($response_code === null) return false;
    return true;
}
function error_reporting($level = null) { return 32767; }
function error_get_last() { return null; }
function error_log($message, $message_type = 0, $destination = null, $additional_headers = null) { return true; }
function trigger_error($message, $error_level = 512) {
    $msg = '' . $message;
    if (intval($error_level) === 256) throw new Error($msg);
    return true;
}
function user_error($message, $error_level = 512) { return trigger_error($message, $error_level); }
function set_exception_handler($callback) { return null; }
function restore_exception_handler() { return true; }
function register_shutdown_function($callback, ...$args) { return true; }
function spl_autoload_register($callback = null, $throw = true, $prepend = false) { return true; }
function spl_autoload_unregister($callback) { return true; }
function spl_autoload_call($class) { return null; }
function spl_autoload_functions() { return []; }
function gc_enable() { return null; }
function gc_disable() { return null; }
function gc_enabled() { return true; }


function _aot_dir_names($path) {
    $raw = __aot_dir_list('' . $path);
    if ($raw === false) return false;
    if ($raw === '') return [];
    $parts = explode("\n", $raw);
    $out = [];
    foreach ($parts as $p) {
        if ($p !== '') $out[] = $p;
    }
    return $out;
}
function scandir($directory, $sorting_order = 0, $context = null) {
    $names = _aot_dir_names($directory);
    if ($names === false) return false;
    $out = ['.', '..'];
    foreach ($names as $n) $out[] = $n;
    $order = intval($sorting_order);
    if ($order === 0) sort($out, SORT_STRING);
    elseif ($order === 1) rsort($out, SORT_STRING);
    return $out;
}

function glob($pattern, $flags = 0) {
    $pat = '' . $pattern;
    if ($pat === '') return [];
    $p1 = strrpos($pat, '/');
    $p2 = strrpos($pat, '\\');
    $pos = false;
    if ($p1 !== false) $pos = $p1;
    if ($p2 !== false && ($pos === false || $p2 > $pos)) $pos = $p2;
    if ($pos === false) {
        $dir = '.';
        $base = $pat;
        $prefix = '';
    } else {
        $dirPart = substr($pat, 0, $pos);
        $base = substr($pat, $pos + 1);
        $sep = substr($pat, $pos, 1);
        if ($dirPart === '') {
            $dir = $sep;
            $prefix = $sep;
        } else {
            $dir = $dirPart;
            $prefix = $dirPart . $sep;
        }
    }
    $names = scandir($dir);
    if ($names === false) return (($flags & 16) !== 0) ? [$pat] : [];
    $fnFlags = (DIRECTORY_SEPARATOR === '\\') ? 16 : 0;
    if (($flags & 4096) !== 0) $fnFlags = $fnFlags | 2;
    $out = [];
    $matchDot = ($base !== '' && $base[0] === '.');
    foreach ($names as $name) {
        if (($name === '.' || $name === '..') && !$matchDot) continue;
        if (!$matchDot && $name !== '' && $name[0] === '.') continue;
        if (!fnmatch($base, $name, $fnFlags)) continue;
        $item = $prefix . $name;
        if (($flags & 1073741824) !== 0 && !is_dir($item)) continue;
        if (($flags & 8) !== 0 && is_dir($item)) $item = $item . DIRECTORY_SEPARATOR;
        $out[] = $item;
    }
    if (count($out) === 0) {
        if (($flags & 16) !== 0) return [$pat];
        return [];
    }
    if (($flags & 32) === 0) sort($out, SORT_STRING);
    return $out;
}

function tempnam($directory, $prefix) {
    $dir = '' . $directory;
    if ($dir === '' || !is_dir($dir)) $dir = sys_get_temp_dir();
    if ($dir === '' || !is_dir($dir)) return false;
    $pre = '' . $prefix;
    for ($i = 0; $i < 100; $i++) {
        $rand = substr(md5(uniqid('', true) . mt_rand(0, 999999)), 0, 8);
        $path = $dir . DIRECTORY_SEPARATOR . $pre . $rand;
        if (file_exists($path)) continue;
        $h = fopen($path, 'x');
        if ($h !== false) {
            fclose($h);
            return $path;
        }
    }
    return false;
}
function tmpfile() {
    $path = tempnam('', 'php');
    if ($path === false) return false;
    $h = fopen($path, 'r+');
    if ($h === false) return false;
    $st = _aot_fh_get($h);
    if (is_array($st)) {
        $st['delete_on_close'] = true;
        _aot_fh_set($h, $st);
    }
    return $h;
}


function _aot_entity_map() {
    static $map = null;
    if ($map === null) {
        $map = [
            34 => 'quot', 38 => 'amp', 60 => 'lt', 62 => 'gt', 160 => 'nbsp', 161 => 'iexcl', 162 => 'cent', 163 => 'pound',
            164 => 'curren', 165 => 'yen', 166 => 'brvbar', 167 => 'sect', 168 => 'uml', 169 => 'copy', 170 => 'ordf', 171 => 'laquo',
            172 => 'not', 173 => 'shy', 174 => 'reg', 175 => 'macr', 176 => 'deg', 177 => 'plusmn', 178 => 'sup2', 179 => 'sup3',
            180 => 'acute', 181 => 'micro', 182 => 'para', 183 => 'middot', 184 => 'cedil', 185 => 'sup1', 186 => 'ordm', 187 => 'raquo',
            188 => 'frac14', 189 => 'frac12', 190 => 'frac34', 191 => 'iquest', 192 => 'Agrave', 193 => 'Aacute', 194 => 'Acirc', 195 => 'Atilde',
            196 => 'Auml', 197 => 'Aring', 198 => 'AElig', 199 => 'Ccedil', 200 => 'Egrave', 201 => 'Eacute', 202 => 'Ecirc', 203 => 'Euml',
            204 => 'Igrave', 205 => 'Iacute', 206 => 'Icirc', 207 => 'Iuml', 208 => 'ETH', 209 => 'Ntilde', 210 => 'Ograve', 211 => 'Oacute',
            212 => 'Ocirc', 213 => 'Otilde', 214 => 'Ouml', 215 => 'times', 216 => 'Oslash', 217 => 'Ugrave', 218 => 'Uacute', 219 => 'Ucirc',
            220 => 'Uuml', 221 => 'Yacute', 222 => 'THORN', 223 => 'szlig', 224 => 'agrave', 225 => 'aacute', 226 => 'acirc', 227 => 'atilde',
            228 => 'auml', 229 => 'aring', 230 => 'aelig', 231 => 'ccedil', 232 => 'egrave', 233 => 'eacute', 234 => 'ecirc', 235 => 'euml',
            236 => 'igrave', 237 => 'iacute', 238 => 'icirc', 239 => 'iuml', 240 => 'eth', 241 => 'ntilde', 242 => 'ograve', 243 => 'oacute',
            244 => 'ocirc', 245 => 'otilde', 246 => 'ouml', 247 => 'divide', 248 => 'oslash', 249 => 'ugrave', 250 => 'uacute', 251 => 'ucirc',
            252 => 'uuml', 253 => 'yacute', 254 => 'thorn', 255 => 'yuml', 338 => 'OElig', 339 => 'oelig', 352 => 'Scaron', 353 => 'scaron',
            376 => 'Yuml', 402 => 'fnof', 710 => 'circ', 732 => 'tilde', 913 => 'Alpha', 914 => 'Beta', 915 => 'Gamma', 916 => 'Delta',
            917 => 'Epsilon', 918 => 'Zeta', 919 => 'Eta', 920 => 'Theta', 921 => 'Iota', 922 => 'Kappa', 923 => 'Lambda', 924 => 'Mu',
            925 => 'Nu', 926 => 'Xi', 927 => 'Omicron', 928 => 'Pi', 929 => 'Rho', 931 => 'Sigma', 932 => 'Tau', 933 => 'Upsilon',
            934 => 'Phi', 935 => 'Chi', 936 => 'Psi', 937 => 'Omega', 945 => 'alpha', 946 => 'beta', 947 => 'gamma', 948 => 'delta',
            949 => 'epsilon', 950 => 'zeta', 951 => 'eta', 952 => 'theta', 953 => 'iota', 954 => 'kappa', 955 => 'lambda', 956 => 'mu',
            957 => 'nu', 958 => 'xi', 959 => 'omicron', 960 => 'pi', 961 => 'rho', 962 => 'sigmaf', 963 => 'sigma', 964 => 'tau',
            965 => 'upsilon', 966 => 'phi', 967 => 'chi', 968 => 'psi', 969 => 'omega', 977 => 'thetasym', 978 => 'upsih', 982 => 'piv',
            8194 => 'ensp', 8195 => 'emsp', 8201 => 'thinsp', 8204 => 'zwnj', 8205 => 'zwj', 8206 => 'lrm', 8207 => 'rlm', 8211 => 'ndash',
            8212 => 'mdash', 8216 => 'lsquo', 8217 => 'rsquo', 8218 => 'sbquo', 8220 => 'ldquo', 8221 => 'rdquo', 8222 => 'bdquo', 8224 => 'dagger',
            8225 => 'Dagger', 8226 => 'bull', 8230 => 'hellip', 8240 => 'permil', 8242 => 'prime', 8243 => 'Prime', 8249 => 'lsaquo', 8250 => 'rsaquo',
            8254 => 'oline', 8260 => 'frasl', 8364 => 'euro', 8465 => 'image', 8472 => 'weierp', 8476 => 'real', 8482 => 'trade', 8501 => 'alefsym',
            8592 => 'larr', 8593 => 'uarr', 8594 => 'rarr', 8595 => 'darr', 8596 => 'harr', 8629 => 'crarr', 8656 => 'lArr', 8657 => 'uArr',
            8658 => 'rArr', 8659 => 'dArr', 8660 => 'hArr', 8704 => 'forall', 8706 => 'part', 8707 => 'exist', 8709 => 'empty', 8711 => 'nabla',
            8712 => 'isin', 8713 => 'notin', 8715 => 'ni', 8719 => 'prod', 8721 => 'sum', 8722 => 'minus', 8727 => 'lowast', 8730 => 'radic',
            8733 => 'prop', 8734 => 'infin', 8736 => 'ang', 8743 => 'and', 8744 => 'or', 8745 => 'cap', 8746 => 'cup', 8747 => 'int',
            8756 => 'there4', 8764 => 'sim', 8773 => 'cong', 8776 => 'asymp', 8800 => 'ne', 8801 => 'equiv', 8804 => 'le', 8805 => 'ge',
            8834 => 'sub', 8835 => 'sup', 8836 => 'nsub', 8838 => 'sube', 8839 => 'supe', 8853 => 'oplus', 8855 => 'otimes', 8869 => 'perp',
            8901 => 'sdot', 8968 => 'lceil', 8969 => 'rceil', 8970 => 'lfloor', 8971 => 'rfloor', 9001 => 'lang', 9002 => 'rang', 9674 => 'loz',
            9824 => 'spades', 9827 => 'clubs', 9829 => 'hearts', 9830 => 'diams',
        ];
    }
    return $map;
}

function htmlentities($string, $flags = 2, $encoding = null, $double_encode = true) {
    $s = '' . $string;
    $n = strlen($s);
    $out = '';
    $fl = intval($flags);
    $enc = $encoding === null ? 'UTF-8' : strtolower('' . $encoding);
    $latin = ($enc === 'iso-8859-1' || $enc === 'latin1');
    $html5 = ($fl & 48) === 48 || ($fl & 48) === 32;
    $allQuotes = ($fl & 3) === 3;
    $dqQuotes = ($fl & 2) !== 0;
    $substitute = ($fl & 8) !== 0;
    $ignore = ($fl & 4) !== 0;
    $map = _aot_entity_map();
    for ($i = 0; $i < $n; $i++) {
        $c = $s[$i];
        $o = ord($c);
        if ($o < 128) {
            if ($c === '&') {
                if (!$double_encode) {
                    $j = $i + 1;
                    $valid = false;
                    if ($j < $n && $s[$j] === '#') {
                        $j = $j + 1;
                        if ($j < $n && ($s[$j] === 'x' || $s[$j] === 'X')) {
                            $j = $j + 1;
                            $st = $j;
                            while ($j < $n && _re_hexval($s[$j]) >= 0) $j = $j + 1;
                            if ($j > $st) $valid = true;
                        } else {
                            $st = $j;
                            while ($j < $n && ctype_digit($s[$j])) $j = $j + 1;
                            if ($j > $st) $valid = true;
                        }
                    } else {
                        $st = $j;
                        while ($j < $n && (ctype_alnum($s[$j]) || $s[$j] === '_') && $j - $st < 32) $j = $j + 1;
                        if ($j > $st) $valid = true;
                    }
                    if ($valid && $j < $n && $s[$j] === ';') {
                        $out = $out . substr($s, $i, $j - $i + 1);
                        $i = $j;
                        continue;
                    }
                }
                $out = $out . '&amp;';
            } elseif ($c === '<') {
                $out = $out . '&lt;';
            } elseif ($c === '>') {
                $out = $out . '&gt;';
            } elseif ($c === '"' && $dqQuotes) {
                $out = $out . '&quot;';
            } elseif ($c === "'" && $allQuotes) {
                if ($html5) $out = $out . '&apos;';
                else $out = $out . '&#039;';
            } else {
                $out = $out . $c;
            }
            continue;
        }
        if ($latin) {
            if (isset($map[$o])) $out = $out . '&' . $map[$o] . ';';
            else $out = $out . $c;
            continue;
        }
        $seqLen = 0;
        $cp = -1;
        if (($o & 0xE0) === 0xC0 && $i + 1 < $n) {
            $b1 = ord($s[$i + 1]);
            if (($b1 & 0xC0) === 0x80) {
                $cp = (($o & 0x1F) << 6) | ($b1 & 0x3F);
                $seqLen = 2;
                if ($cp < 0x80) $cp = -1;
            }
        } elseif (($o & 0xF0) === 0xE0 && $i + 2 < $n) {
            $b1 = ord($s[$i + 1]);
            $b2 = ord($s[$i + 2]);
            if (($b1 & 0xC0) === 0x80 && ($b2 & 0xC0) === 0x80) {
                $cp = (($o & 0x0F) << 12) | (($b1 & 0x3F) << 6) | ($b2 & 0x3F);
                $seqLen = 3;
                if ($cp < 0x800) $cp = -1;
            }
        } elseif (($o & 0xF8) === 0xF0 && $i + 3 < $n) {
            $b1 = ord($s[$i + 1]);
            $b2 = ord($s[$i + 2]);
            $b3 = ord($s[$i + 3]);
            if (($b1 & 0xC0) === 0x80 && ($b2 & 0xC0) === 0x80 && ($b3 & 0xC0) === 0x80) {
                $cp = (($o & 0x07) << 18) | (($b1 & 0x3F) << 12) | (($b2 & 0x3F) << 6) | ($b3 & 0x3F);
                $seqLen = 4;
                if ($cp < 0x10000 || $cp > 0x10FFFF) $cp = -1;
            }
        }
        if ($cp < 0) {
            if ($substitute) $out = $out . '&#65533;';
            elseif (!$ignore) $out = $out . $c;
            continue;
        }
        if (isset($map[$cp])) {
            $out = $out . '&' . $map[$cp] . ';';
        } else {
            $out = $out . substr($s, $i, $seqLen);
        }
        $i = $i + $seqLen - 1;
    }
    return $out;
}

function quoted_printable_encode($string) {
    $s = '' . $string;
    $n = strlen($s);
    $out = '';
    $line = 0;
    $hx = '0123456789ABCDEF';
    for ($i = 0; $i < $n; $i++) {
        $c = $s[$i];
        $o = ord($c);
        if ($o === 9 || ($o >= 32 && $o <= 126 && $o !== 61)) {
            $piece = $c;
        } else {
            $piece = '=' . $hx[$o >> 4] . $hx[$o & 15];
        }
        $pl = strlen($piece);
        if ($line + $pl > 75) {
            $out = $out . "=\r\n";
            $line = 0;
        }
        $out = $out . $piece;
        $line = $line + $pl;
    }
    return $out;
}
function _aot_similar_str($s1, $s2, &$pos1, &$pos2) {
    $l1 = strlen($s1);
    $l2 = strlen($s2);
    $max = 0;
    $p1 = 0;
    $p2 = 0;
    for ($i = 0; $i < $l1; $i++) {
        for ($j = 0; $j < $l2; $j++) {
            $k = 0;
            while ($i + $k < $l1 && $j + $k < $l2 && $s1[$i + $k] === $s2[$j + $k]) $k++;
            if ($k > $max) {
                $max = $k;
                $p1 = $i;
                $p2 = $j;
            }
        }
    }
    $pos1 = $p1;
    $pos2 = $p2;
    if ($max === 0) return 0;
    $sum = $max;
    if ($p1 > 0 && $p2 > 0) {
        $q1 = 0;
        $q2 = 0;
        $sum = $sum + _aot_similar_str(substr($s1, 0, $p1), substr($s2, 0, $p2), $q1, $q2);
    }
    if ($p1 + $max < $l1 && $p2 + $max < $l2) {
        $q1 = 0;
        $q2 = 0;
        $sum = $sum + _aot_similar_str(substr($s1, $p1 + $max), substr($s2, $p2 + $max), $q1, $q2);
    }
    return $sum;
}
function similar_text($first, $second, &$percent = null) {
    $s1 = '' . $first;
    $s2 = '' . $second;
    $p1 = 0;
    $p2 = 0;
    $sim = _aot_similar_str($s1, $s2, $p1, $p2);
    $tot = strlen($s1) + strlen($s2);
    $percent = $tot > 0 ? ($sim * 200.0 / $tot) : 0.0;
    return $sim;
}

function _aot_vc_tokens($version) {
    $s = strtolower('' . $version);
    $n = strlen($s);
    $i = 0;
    $tokens = [];
    while ($i < $n) {
        $c = $s[$i];
        if ($c === '.' || $c === '-' || $c === '_' || $c === '+') {
            $i = $i + 1;
            continue;
        }
        if (ctype_digit($c)) {
            $j = $i;
            while ($j < $n && ctype_digit($s[$j])) $j = $j + 1;
            $d = ltrim(substr($s, $i, $j - $i), '0');
            if ($d === '') $d = '0';
            $tokens[] = [0, $d];
            $i = $j;
            continue;
        }
        if (ctype_alpha($c)) {
            $j = $i;
            while ($j < $n && ctype_alpha($s[$j])) $j = $j + 1;
            $w = substr($s, $i, $j - $i);
            $rank = 0;
            if (strncmp($w, 'dev', 3) === 0) $rank = 1;
            elseif ($w[0] === 'a') $rank = 2;
            elseif ($w[0] === 'b') $rank = 3;
            elseif (strncmp($w, 'rc', 2) === 0) $rank = 4;
            elseif ($w[0] === 'p') $rank = 6;
            $tokens[] = [1, $rank];
            $i = $j;
            continue;
        }
        $i = $i + 1;
    }
    return $tokens;
}
function _aot_vc_cmp($a, $b) {
    if ($a[0] === 0 && $b[0] === 0) {
        $x = $a[1];
        $y = $b[1];
        if (strlen($x) !== strlen($y)) return strlen($x) < strlen($y) ? -1 : 1;
        if ($x === $y) return 0;
        return strcmp($x, $y) < 0 ? -1 : 1;
    }
    if ($a[0] === 1 && $b[0] === 1) {
        if ($a[1] === $b[1]) return 0;
        return $a[1] < $b[1] ? -1 : 1;
    }
    return $a[0] === 0 ? 1 : -1;
}
function version_compare($version1, $version2, $operator = null) {
    $t1 = _aot_vc_tokens($version1);
    $t2 = _aot_vc_tokens($version2);
    $n1 = count($t1);
    $n2 = count($t2);
    $mx = $n1 > $n2 ? $n1 : $n2;
    $res = 0;
    for ($i = 0; $i < $mx; $i++) {
        $a = $i < $n1 ? $t1[$i] : [1, 5];
        $b = $i < $n2 ? $t2[$i] : [1, 5];
        $c = _aot_vc_cmp($a, $b);
        if ($c !== 0) {
            $res = $c;
            break;
        }
    }
    if ($operator === null) return $res;
    $op = strtolower(trim('' . $operator));
    if ($op === '<' || $op === 'lt') return $res < 0;
    if ($op === '<=' || $op === 'le') return $res <= 0;
    if ($op === '>' || $op === 'gt') return $res > 0;
    if ($op === '>=' || $op === 'ge') return $res >= 0;
    if ($op === '==' || $op === '=' || $op === 'eq') return $res === 0;
    if ($op === '!=' || $op === '<>' || $op === 'ne') return $res !== 0;
    return null;
}
function idn_to_ascii($domain, $flags = 0, $variant = 0, &$idna_info = null) {
    $s = '' . $domain;
    $n = strlen($s);
    if ($n === 0) return false;
    for ($i = 0; $i < $n; $i++) {
        $c = $s[$i];
        if (!ctype_alnum($c) && $c !== '-' && $c !== '.') return false;
    }
    return $s;
}


function _aot_meta_add(&$out, $s, $max) {
    if ($max > 0) {
        $rem = $max - strlen($out);
        if ($rem <= 0) return;
        if (strlen($s) > $rem) $s = substr($s, 0, $rem);
    }
    $out = $out . $s;
}
function metaphone($string, $max_phonemes = 0) {
    $src = strtoupper('' . $string);
    $w = '';
    $n = strlen($src);
    for ($i = 0; $i < $n; $i++) {
        if (ctype_alpha($src[$i])) $w = $w . $src[$i];
    }
    $len = strlen($w);
    if ($len === 0) return '';
    $max = intval($max_phonemes);
    if ($max < 0) $max = 0;
    $out = '';
    $i = 0;
    while ($i < $len) {
        if ($max > 0 && strlen($out) >= $max) break;
        $c = $w[$i];
        $prev = $i > 0 ? $w[$i - 1] : '';
        $next = $i + 1 < $len ? $w[$i + 1] : '';
        $nn = $i + 2 < $len ? $w[$i + 2] : '';
        if ($i === 0) {
            if (($c === 'G' || $c === 'K' || $c === 'P') && $next === 'N') { $i++; continue; }
            if ($c === 'W' && $next === 'R') { $i++; continue; }
            if ($c === 'A' && $next === 'E') { $i++; continue; }
        }
        if ($i > 0 && $c === $prev && $c !== 'C') { $i++; continue; }
        if ($c === 'A' || $c === 'E' || $c === 'I' || $c === 'O' || $c === 'U') {
            if ($i === 0) _aot_meta_add($out, $c, $max);
            $i++;
            continue;
        }
        if ($c === 'Y') {
            if ($i === 0) _aot_meta_add($out, 'Y', $max);
            $i++;
            continue;
        }
        if ($c === 'B') {
            if (!($prev === 'M' && $i === $len - 1)) _aot_meta_add($out, 'B', $max);
            $i++;
            continue;
        }
        if ($c === 'C') {
            if ($next === 'H') {
                _aot_meta_add($out, 'X', $max);
                $i = $i + 2;
                continue;
            }
            if ($next === 'I' && ($nn === 'A' || $nn === 'O')) {
                _aot_meta_add($out, 'X', $max);
                $i++;
                continue;
            }
            if ($prev === 'S' && ($next === 'E' || $next === 'I' || $next === 'Y')) {
                $i++;
                continue;
            }
            if ($next === 'E' || $next === 'I' || $next === 'Y') _aot_meta_add($out, 'S', $max);
            else _aot_meta_add($out, 'K', $max);
            $i++;
            continue;
        }
        if ($c === 'D') {
            if ($next === 'G' && ($nn === 'E' || $nn === 'I' || $nn === 'Y')) {
                _aot_meta_add($out, 'J', $max);
                $i = $i + 2;
                continue;
            }
            _aot_meta_add($out, 'T', $max);
            $i++;
            continue;
        }
        if ($c === 'G') {
            if ($next === 'H') {
                _aot_meta_add($out, 'F', $max);
                $i = $i + 2;
                continue;
            }
            if ($next === 'E' || $next === 'I' || $next === 'Y') _aot_meta_add($out, 'J', $max);
            else _aot_meta_add($out, 'K', $max);
            $i++;
            continue;
        }
        if ($c === 'H') {
            if ($prev === 'C' || $prev === 'S' || $prev === 'P' || $prev === 'T' || $prev === 'G' || $prev === 'W') {
                $i++;
                continue;
            }
            _aot_meta_add($out, 'H', $max);
            $i++;
            continue;
        }
        if ($c === 'K') {
            if ($prev !== 'C') _aot_meta_add($out, 'K', $max);
            $i++;
            continue;
        }
        if ($c === 'P') {
            if ($next === 'H') {
                _aot_meta_add($out, 'F', $max);
                $i = $i + 2;
                continue;
            }
            _aot_meta_add($out, 'P', $max);
            $i++;
            continue;
        }
        if ($c === 'Q') {
            _aot_meta_add($out, 'K', $max);
            $i++;
            continue;
        }
        if ($c === 'S') {
            if ($next === 'H') {
                _aot_meta_add($out, 'X', $max);
                $i = $i + 2;
                continue;
            }
            if ($next === 'I' && ($nn === 'A' || $nn === 'O')) {
                _aot_meta_add($out, 'X', $max);
                $i++;
                continue;
            }
            _aot_meta_add($out, 'S', $max);
            $i++;
            continue;
        }
        if ($c === 'T') {
            if ($next === 'H') {
                _aot_meta_add($out, '0', $max);
                $i = $i + 2;
                continue;
            }
            if ($next === 'C' && $nn === 'H') {
                $i++;
                continue;
            }
            if ($next === 'I' && ($nn === 'A' || $nn === 'O')) {
                _aot_meta_add($out, 'X', $max);
                $i++;
                continue;
            }
            _aot_meta_add($out, 'T', $max);
            $i++;
            continue;
        }
        if ($c === 'V') {
            _aot_meta_add($out, 'F', $max);
            $i++;
            continue;
        }
        if ($c === 'W') {
            if ($i === 0 && $next === 'H') {
                _aot_meta_add($out, 'W', $max);
                $i = $i + 2;
                continue;
            }
            if ($next === 'A' || $next === 'E' || $next === 'I' || $next === 'O' || $next === 'U') {
                _aot_meta_add($out, 'W', $max);
            }
            $i++;
            continue;
        }
        if ($c === 'X') {
            if ($i === 0) _aot_meta_add($out, 'S', $max);
            else _aot_meta_add($out, 'KS', $max);
            $i++;
            continue;
        }
        if ($c === 'Z') {
            _aot_meta_add($out, 'S', $max);
            $i++;
            continue;
        }
        _aot_meta_add($out, $c, $max);
        $i++;
    }
    return $out;
}

function _aot_sscanf_num($s, $si, $spec, $width) {
    $ls = strlen($s);
    $end = $ls;
    if ($width > 0 && $si + $width < $end) $end = $si + $width;
    $neg = false;
    $p = $si;
    if ($p < $end && ($s[$p] === '+' || $s[$p] === '-')) {
        $neg = ($s[$p] === '-');
        $p++;
    }
    if ($spec === 'f' || $spec === 'e' || $spec === 'E' || $spec === 'g' || $spec === 'G') {
        $st = $p;
        $has = false;
        while ($p < $end && ctype_digit($s[$p])) { $p++; $has = true; }
        if ($p < $end && $s[$p] === '.') {
            $p++;
            while ($p < $end && ctype_digit($s[$p])) { $p++; $has = true; }
        }
        if (!$has) return null;
        if ($p < $end && ($s[$p] === 'e' || $s[$p] === 'E')) {
            $save = $p;
            $p++;
            if ($p < $end && ($s[$p] === '+' || $s[$p] === '-')) $p++;
            $ed = $p;
            while ($p < $end && ctype_digit($s[$p])) $p++;
            if ($p === $ed) $p = $save;
        }
        $tok = ($neg ? '-' : '') . substr($s, $st, $p - $st);
        return [$p, (float)$tok];
    }
    $base = 10;
    if ($spec === 'x' || $spec === 'X') $base = 16;
    elseif ($spec === 'o') $base = 8;
    elseif ($spec === 'i') {
        if ($p + 1 < $end && $s[$p] === '0' && ($s[$p + 1] === 'x' || $s[$p + 1] === 'X')) $base = 16;
        elseif ($p < $end && $s[$p] === '0') $base = 8;
    }
    if ($base === 16 && $p + 1 < $end && $s[$p] === '0' && ($s[$p + 1] === 'x' || $s[$p + 1] === 'X')) $p = $p + 2;
    $st = $p;
    while ($p < $end) {
        $h = _re_hexval($s[$p]);
        if ($base === 10) {
            if (!ctype_digit($s[$p])) break;
        } elseif ($base === 16) {
            if ($h < 0) break;
        } else {
            if ($s[$p] < '0' || $s[$p] > '7') break;
        }
        $p++;
    }
    if ($p === $st) return null;
    $digits = substr($s, $st, $p - $st);
    $val = intval($digits, $base);
    if ($neg) $val = -$val;
    return [$p, $val];
}

function sscanf($string, $format, &...$vars) {
    $s = '' . $string;
    $f = '' . $format;
    $ls = strlen($s);
    $lf = strlen($f);
    $si = 0;
    $fi = 0;
    $vals = [];
    while ($fi < $lf) {
        $fc = $f[$fi];
        if ($fc === '%') {
            $fi++;
            if ($fi >= $lf) break;
            if ($f[$fi] === '%') {
                if ($si < $ls && $s[$si] === '%') {
                    $si++;
                    $fi++;
                    continue;
                }
                break;
            }
            $suppress = false;
            if ($f[$fi] === '*') {
                $suppress = true;
                $fi++;
            }
            $width = 0;
            while ($fi < $lf && ctype_digit($f[$fi])) {
                $width = $width * 10 + (ord($f[$fi]) - 48);
                $fi++;
            }
            while ($fi < $lf && ($f[$fi] === 'l' || $f[$fi] === 'h' || $f[$fi] === 'L')) $fi++;
            if ($fi >= $lf) break;
            $spec = $f[$fi];
            $fi++;
            if ($spec !== 'c') {
                while ($si < $ls && ctype_space($s[$si])) $si++;
            }
            if ($si >= $ls) break;
            if ($spec === 's') {
                $st = $si;
                $cnt = 0;
                while ($si < $ls && !ctype_space($s[$si]) && ($width === 0 || $cnt < $width)) {
                    $si++;
                    $cnt++;
                }
                if ($cnt === 0) break;
                $val = substr($s, $st, $cnt);
            } elseif ($spec === 'c') {
                $cnt = $width > 0 ? $width : 1;
                if ($si + $cnt > $ls) break;
                $val = substr($s, $si, $cnt);
                $si = $si + $cnt;
            } elseif (in_array($spec, ['d', 'i', 'u', 'x', 'X', 'o', 'f', 'e', 'E', 'g', 'G'], true)) {
                $r = _aot_sscanf_num($s, $si, $spec, $width);
                if ($r === null) break;
                $si = $r[0];
                $val = $r[1];
            } else {
                break;
            }
            if (!$suppress) $vals[] = $val;
            continue;
        }
        if (ctype_space($fc)) {
            while ($si < $ls && ctype_space($s[$si])) $si++;
            $fi++;
            continue;
        }
        if ($si >= $ls || $s[$si] !== $fc) break;
        $si++;
        $fi++;
    }
    if (count($vars) === 0) return $vals;
    $vn = count($vars);
    $mn = count($vals);
    if ($mn > $vn) $mn = $vn;
    for ($i = 0; $i < $mn; $i++) $vars[$i] = $vals[$i];
    return count($vals);
}


function spl_object_id($object) {
    if (!is_object($object)) return 0;
    $a = __aot_obj_addr($object);
    return intdiv(intval($a), 16);
}
function spl_object_hash($object) {
    if (!is_object($object)) return '';
    $a = intval(__aot_obj_addr($object));
    return str_pad(dechex($a), 32, '0', STR_PAD_LEFT);
}
function date_create($datetime = 'now', $timezone = null) {
    $s = '' . $datetime;
    if (strtotime($s) === false) return false;
    return new DateTime($s, $timezone);
}
function date_create_immutable($datetime = 'now', $timezone = null) {
    $s = '' . $datetime;
    if (strtotime($s) === false) return false;
    return new DateTimeImmutable($s, $timezone);
}
function date_format($object, $format) {
    if ($object instanceof DateTime) return $object->format($format);
    if ($object instanceof DateTimeImmutable) return $object->format($format);
    return false;
}

function _aot_am_cmp($a, $b, $flag) {
    $mode = intval($flag) & 15;
    $case = (intval($flag) & 8) !== 0;
    if ($mode === 1) {
        $x = is_int($a) || is_float($a) ? (float)$a : (float)('' . $a);
        $y = is_int($b) || is_float($b) ? (float)$b : (float)('' . $b);
        if ($x < $y) return -1;
        if ($x > $y) return 1;
        return 0;
    }
    if ($mode === 2) {
        $c = $case ? strcasecmp('' . $a, '' . $b) : strcmp('' . $a, '' . $b);
        if ($c < 0) return -1;
        if ($c > 0) return 1;
        return 0;
    }
    if ($mode === 6) {
        $c = $case ? strnatcasecmp('' . $a, '' . $b) : strnatcmp('' . $a, '' . $b);
        if ($c < 0) return -1;
        if ($c > 0) return 1;
        return 0;
    }
    if ($a == $b) return 0;
    return $a < $b ? -1 : 1;
}
function _aot_am_compare_rows($cols, $orders, $flags, $ia, $ib) {
    $nc = count($cols);
    for ($c = 0; $c < $nc; $c++) {
        $cmp = _aot_am_cmp($cols[$c][$ia], $cols[$c][$ib], $flags[$c]);
        if ($orders[$c] === 3) $cmp = -$cmp;
        if ($cmp !== 0) return $cmp;
    }
    return 0;
}
function array_multisort(&...$args) {
    $cols = [];
    $orders = [];
    $flags = [];
    $slots = [];
    $cur = -1;
    foreach ($args as $slot => $val) {
        if (is_array($val)) {
            $cols[] = array_values($val);
            $slots[] = $slot;
            $orders[] = 4;
            $flags[] = 0;
            $cur = count($cols) - 1;
        } elseif ($cur >= 0) {
            $code = intval($val);
            if ($code === 3 || $code === 4) $orders[$cur] = $code;
            else $flags[$cur] = $code;
        }
    }
    $nc = count($cols);
    if ($nc === 0) return true;
    $n = count($cols[0]);
    for ($c = 0; $c < $nc; $c++) {
        while (count($cols[$c]) < $n) $cols[$c][] = null;
    }
    $ord = [];
    for ($i = 0; $i < $n; $i++) $ord[$i] = $i;
    for ($i = 1; $i < $n; $i++) {
        $key = $ord[$i];
        $j = $i - 1;
        while ($j >= 0 && _aot_am_compare_rows($cols, $orders, $flags, $ord[$j], $key) > 0) {
            $ord[$j + 1] = $ord[$j];
            $j = $j - 1;
        }
        $ord[$j + 1] = $key;
    }
    foreach ($slots as $c => $slot) {
        $orig = $args[$slot];
        $keys = array_keys($orig);
        $sorted = [];
        foreach ($ord as $pos) {
            if (!isset($keys[$pos]) && !array_key_exists($pos, $keys)) continue;
            $k = $keys[$pos];
            $v = $orig[$k];
            if (is_int($k)) $sorted[] = $v;
            else $sorted[$k] = $v;
        }
        $args[$slot] = $sorted;
    }
    return true;
}



// ---------------------------------------------------------------------------
// Incremental hashing, PBKDF2/HKDF and quoted-printable decoding.
// ---------------------------------------------------------------------------
function _aot_hash_op($op, $a = null, $b = null) {
    static $ctxs = null;
    static $next = 1;
    if ($ctxs === null) { $ctxs = []; $next = 1; }
    if ($op === 0) {
        $id = $next;
        $next = $next + 1;
        $ctxs[$id] = $a;
        return $id;
    }
    if ($op === 1) {
        if (!isset($ctxs[$a])) return false;
        return $ctxs[$a];
    }
    if ($op === 2) {
        if (!isset($ctxs[$a])) return false;
        $ctxs[$a] = $b;
        return true;
    }
    if ($op === 3) {
        if (!isset($ctxs[$a])) return false;
        $id = $next;
        $next = $next + 1;
        $ctxs[$id] = $ctxs[$a];
        return $id;
    }
    return false;
}
function hash_init($algo, $options = 0, $key = '') {
    $a = strtolower('' . $algo);
    if (_aot_hash_raw($a, '') === null) return false;
    $st = ['algo' => $a, 'data' => '', 'hmac' => false, 'key' => ''];
    if (intval($options) === 1) {
        $st['hmac'] = true;
        $st['key'] = '' . $key;
    }
    return _aot_hash_op(0, $st);
}
function hash_update($context, $data) {
    $st = _aot_hash_op(1, intval($context));
    if (!is_array($st) || !empty($st['done'])) return null;
    $st['data'] = $st['data'] . ('' . $data);
    _aot_hash_op(2, intval($context), $st);
    return true;
}
function hash_final($context, $raw_output = false) {
    $id = intval($context);
    $st = _aot_hash_op(1, $id);
    if (!is_array($st) || !empty($st['done'])) return null;
    if ($st['hmac']) $res = hash_hmac($st['algo'], $st['data'], $st['key'], $raw_output);
    else $res = hash($st['algo'], $st['data'], $raw_output);
    $st['done'] = true;
    $st['data'] = '';
    _aot_hash_op(2, $id, $st);
    return $res;
}
function hash_copy($context) {
    $st = _aot_hash_op(1, intval($context));
    if (!is_array($st) || !empty($st['done'])) return null;
    return _aot_hash_op(3, intval($context));
}
function hash_algos() {
    return ['md5', 'sha1', 'sha256', 'sha384', 'sha512', 'crc32'];
}
function _aot_xor_bytes($a, $b) {
    $n = strlen($a);
    $m = strlen($b);
    if ($m < $n) $n = $m;
    $out = '';
    for ($i = 0; $i < $n; $i++) $out = $out . chr(ord($a[$i]) ^ ord($b[$i]));
    return $out;
}
function hash_pbkdf2($algo, $password, $salt, $iterations, $length = 0, $binary = false) {
    $alg = strtolower('' . $algo);
    $probe = _aot_hash_raw($alg, '');
    if ($probe === null) return false;
    $iter = intval($iterations);
    if ($iter <= 0) return false;
    $hlen = strlen($probe);
    $len = intval($length);
    if ($len < 0) return false;
    if ($len > 4294967295) return false;
    $gen = $len === 0 ? $hlen : $len;
    $blocks = intdiv($gen + $hlen - 1, $hlen);
    $pw = '' . $password;
    $saltS = '' . $salt;
    $dk = '';
    for ($i = 1; $i <= $blocks; $i++) {
        $be = chr(($i >> 24) & 255) . chr(($i >> 16) & 255) . chr(($i >> 8) & 255) . chr($i & 255);
        $u = hash_hmac($alg, $saltS . $be, $pw, true);
        $t = $u;
        for ($j = 2; $j <= $iter; $j++) {
            $u = hash_hmac($alg, $u, $pw, true);
            $t = _aot_xor_bytes($t, $u);
        }
        $dk = $dk . $t;
    }
    $dk = substr($dk, 0, $gen);
    if ($binary) return $dk;
    $hex = _aot_bytes_to_hex($dk);
    if ($len === 0) return $hex;
    return substr($hex, 0, $len);
}
function hash_hkdf($algo, $ikm, $length = 0, $info = '', $salt = '') {
    $alg = strtolower('' . $algo);
    $probe = _aot_hash_raw($alg, '');
    if ($probe === null) return false;
    $hlen = strlen($probe);
    $len = intval($length);
    if ($len > 255 * $hlen) return false;
    if ($len <= 0) $len = $hlen;
    $saltS = '' . $salt;
    if ($saltS === '') $saltS = str_repeat("\0", $hlen);
    $prk = hash_hmac($alg, '' . $ikm, $saltS, true);
    $blocks = intdiv($len + $hlen - 1, $hlen);
    $okm = '';
    $t = '';
    $inf = '' . $info;
    for ($i = 1; $i <= $blocks; $i++) {
        $t = hash_hmac($alg, $t . $inf . chr($i), $prk, true);
        $okm = $okm . $t;
    }
    return substr($okm, 0, $len);
}
function quoted_printable_decode($string) {
    $s = '' . $string;
    $n = strlen($s);
    $out = '';
    $i = 0;
    while ($i < $n) {
        $c = $s[$i];
        if ($c !== '=') {
            $out = $out . $c;
            $i = $i + 1;
            continue;
        }
        if ($i + 1 < $n && $s[$i + 1] === "\n") {
            $i = $i + 2;
            continue;
        }
        if ($i + 2 < $n && $s[$i + 1] === "\r" && $s[$i + 2] === "\n") {
            $i = $i + 3;
            continue;
        }
        if ($i + 2 < $n) {
            $h = _re_hexval($s[$i + 1]);
            $l = _re_hexval($s[$i + 2]);
            if ($h >= 0 && $l >= 0) {
                $out = $out . chr($h * 16 + $l);
                $i = $i + 3;
                continue;
            }
        }
        $out = $out . '=';
        $i = $i + 1;
    }
    return $out;
}
function preg_replace_callback_array($pattern_callback_array, $subject, $limit = -1, &$count = null, $flags = 0) {
    if (!is_array($pattern_callback_array)) return null;
    $subjArr = is_array($subject);
    $subs = $subjArr ? $subject : [$subject];
    $total = 0;
    $out = [];
    foreach ($subs as $key => $sub) {
        $s = '' . $sub;
        foreach ($pattern_callback_array as $pat => $cb) {
            $re = _re_compile($pat);
            if ($re === null) { $count = $total; return false; }
            $c = 0;
            $s = _re_replace_cb_one($re, $cb, $s, $limit, $flags, $c);
            $total = $total + $c;
        }
        $out[$key] = $s;
    }
    $count = $total;
    if ($subjArr) return $out;
    return $out[0];
}
function preg_filter($pattern, $replacement, $subject, $limit = -1, &$count = null) {
    $subjArr = is_array($subject);
    $subs = $subjArr ? $subject : [$subject];
    $pats = is_array($pattern) ? $pattern : [$pattern];
    $reps = is_array($replacement) ? $replacement : null;
    $total = 0;
    $out = [];
    foreach ($subs as $key => $sub) {
        $s = '' . $sub;
        $orig = $s;
        $cntP = count($pats);
        $hit = false;
        for ($pi = 0; $pi < $cntP; $pi++) {
            $re = _re_compile($pats[$pi]);
            if ($re === null) { $count = $total; return false; }
            if ($reps === null) $rp = '' . $replacement;
            elseif (isset($reps[$pi])) $rp = '' . $reps[$pi];
            else $rp = '';
            $c = 0;
            $s = _re_replace_one($re, $rp, $s, $limit, $c);
            if ($c > 0) $hit = true;
            $total = $total + $c;
        }
        if ($hit) $out[$key] = $s;
    }
    $count = $total;
    if ($subjArr) return $out;
    if (count($out) === 0) return null;
    return $out[0];
}


// ---------------------------------------------------------------------------
// UTF-8 / multibyte string helpers (UTF-8, ISO-8859-1 and ASCII subset).
// ---------------------------------------------------------------------------
function _aot_mb_internal($set = null) {
    static $enc = 'UTF-8';
    if ($set !== null) {
        $n = _aot_enc_name($set);
        if ($n === 'UTF-8' || $n === 'ISO-8859-1' || $n === 'ASCII') {
            $enc = $n;
            return true;
        }
        return false;
    }
    return $enc;
}
function _aot_enc_name($encoding) {
    if ($encoding === null) return _aot_mb_internal();
    $e = strtoupper(trim('' . $encoding));
    $e = str_replace('_', '-', $e);
    if ($e === 'UTF8' || $e === 'UTF-8') return 'UTF-8';
    if ($e === 'ISO8859-1' || $e === 'ISO-8859-1' || $e === 'LATIN1' || $e === 'ISO-LATIN-1') return 'ISO-8859-1';
    if ($e === 'ASCII' || $e === 'US-ASCII' || $e === 'ANSI_X3.4-1968') return 'ASCII';
    if ($e === 'UTF16' || $e === 'UTF-16') return 'UTF-16';
    if ($e === 'UTF16BE' || $e === 'UTF-16BE' || $e === 'UCS-2BE' || $e === 'UNICODEBIG') return 'UTF-16BE';
    if ($e === 'UTF16LE' || $e === 'UTF-16LE' || $e === 'UCS-2LE' || $e === 'UNICODELITTLE') return 'UTF-16LE';
    if ($e === '') return _aot_mb_internal();
    return $e;
}
function mb_internal_encoding($encoding = null) {
    if ($encoding === null) return _aot_mb_internal();
    return _aot_mb_internal($encoding);
}
function _aot_utf8_cp($s, $i) {
    $n = strlen($s);
    $b0 = ord($s[$i]);
    if ($b0 < 0x80) return [$b0, 1];
    if ($b0 >= 0xC2 && $b0 <= 0xDF && $i + 1 < $n) {
        $b1 = ord($s[$i + 1]);
        if (($b1 & 0xC0) === 0x80) return [(($b0 & 0x1F) << 6) | ($b1 & 0x3F), 2];
    } elseif ($b0 >= 0xE0 && $b0 <= 0xEF && $i + 2 < $n) {
        $b1 = ord($s[$i + 1]);
        $b2 = ord($s[$i + 2]);
        if (($b1 & 0xC0) === 0x80 && ($b2 & 0xC0) === 0x80) {
            $cp = (($b0 & 0x0F) << 12) | (($b1 & 0x3F) << 6) | ($b2 & 0x3F);
            if ($cp >= 0x800 && !($cp >= 0xD800 && $cp <= 0xDFFF)) return [$cp, 3];
        }
    } elseif ($b0 >= 0xF0 && $b0 <= 0xF4 && $i + 3 < $n) {
        $b1 = ord($s[$i + 1]);
        $b2 = ord($s[$i + 2]);
        $b3 = ord($s[$i + 3]);
        if (($b1 & 0xC0) === 0x80 && ($b2 & 0xC0) === 0x80 && ($b3 & 0xC0) === 0x80) {
            $cp = (($b0 & 0x07) << 18) | (($b1 & 0x3F) << 12) | (($b2 & 0x3F) << 6) | ($b3 & 0x3F);
            if ($cp >= 0x10000 && $cp <= 0x10FFFF) return [$cp, 4];
        }
    }
    return [$b0, 1];
}
function _aot_utf8_cp_strict($s, $i) {
    $n = strlen($s);
    $b0 = ord($s[$i]);
    if ($b0 < 0x80) return [$b0, 1];
    if ($b0 >= 0xC2 && $b0 <= 0xDF) {
        if ($i + 1 >= $n) return null;
        $b1 = ord($s[$i + 1]);
        if (($b1 & 0xC0) !== 0x80) return null;
        return [(($b0 & 0x1F) << 6) | ($b1 & 0x3F), 2];
    }
    if ($b0 >= 0xE0 && $b0 <= 0xEF) {
        if ($i + 2 >= $n) return null;
        $b1 = ord($s[$i + 1]);
        $b2 = ord($s[$i + 2]);
        if (($b1 & 0xC0) !== 0x80 || ($b2 & 0xC0) !== 0x80) return null;
        $cp = (($b0 & 0x0F) << 12) | (($b1 & 0x3F) << 6) | ($b2 & 0x3F);
        if ($cp < 0x800 || ($cp >= 0xD800 && $cp <= 0xDFFF)) return null;
        return [$cp, 3];
    }
    if ($b0 >= 0xF0 && $b0 <= 0xF4) {
        if ($i + 3 >= $n) return null;
        $b1 = ord($s[$i + 1]);
        $b2 = ord($s[$i + 2]);
        $b3 = ord($s[$i + 3]);
        if (($b1 & 0xC0) !== 0x80 || ($b2 & 0xC0) !== 0x80 || ($b3 & 0xC0) !== 0x80) return null;
        $cp = (($b0 & 0x07) << 18) | (($b1 & 0x3F) << 12) | (($b2 & 0x3F) << 6) | ($b3 & 0x3F);
        if ($cp < 0x10000 || $cp > 0x10FFFF) return null;
        return [$cp, 4];
    }
    return null;
}
function _aot_utf8_valid($s) {
    $n = strlen($s);
    $i = 0;
    while ($i < $n) {
        $r = _aot_utf8_cp_strict($s, $i);
        if ($r === null) return false;
        $i = $i + $r[1];
    }
    return true;
}
function _aot_utf8_encode_cp($cp) {
    if ($cp < 0x80) return chr($cp);
    if ($cp < 0x800) return chr(0xC0 | ($cp >> 6)) . chr(0x80 | ($cp & 0x3F));
    if ($cp < 0x10000) {
        return chr(0xE0 | ($cp >> 12)) . chr(0x80 | (($cp >> 6) & 0x3F)) . chr(0x80 | ($cp & 0x3F));
    }
    return chr(0xF0 | ($cp >> 18)) . chr(0x80 | (($cp >> 12) & 0x3F))
        . chr(0x80 | (($cp >> 6) & 0x3F)) . chr(0x80 | ($cp & 0x3F));
}
function _aot_lower_cp($cp) {
    if ($cp >= 65 && $cp <= 90) return $cp + 32;
    if ($cp >= 0xC0 && $cp <= 0xD6) return $cp + 32;
    if ($cp >= 0xD8 && $cp <= 0xDE) return $cp + 32;
    if ($cp === 0x178) return 0xFF;
    if ($cp === 0x152) return 0x153;
    if ($cp === 0x212A) return 0x6B;
    if ($cp >= 0x391 && $cp <= 0x3A9) {
        if ($cp === 0x3A2) return $cp;
        return $cp + 32;
    }
    if ($cp === 0x386) return 0x3AC;
    if ($cp >= 0x388 && $cp <= 0x38A) return $cp + 37;
    if ($cp === 0x38C) return 0x3CC;
    if ($cp >= 0x38E && $cp <= 0x38F) return $cp + 63;
    if ($cp >= 0x410 && $cp <= 0x42F) return $cp + 32;
    if ($cp >= 0x400 && $cp <= 0x40F) return $cp + 80;
    if ($cp >= 0x100 && $cp <= 0x137) return ($cp % 2 === 0) ? $cp + 1 : $cp;
    if ($cp >= 0x139 && $cp <= 0x148) return ($cp % 2 === 1) ? $cp + 1 : $cp;
    if ($cp >= 0x14A && $cp <= 0x177) return ($cp % 2 === 0) ? $cp + 1 : $cp;
    if ($cp >= 0x179 && $cp <= 0x17E) return ($cp % 2 === 1) ? $cp + 1 : $cp;
    return $cp;
}
function _aot_upper_cp($cp) {
    if ($cp >= 97 && $cp <= 122) return $cp - 32;
    if ($cp >= 0xE0 && $cp <= 0xF6) return $cp - 32;
    if ($cp >= 0xF8 && $cp <= 0xFE) return $cp - 32;
    if ($cp === 0xFF) return 0x178;
    if ($cp === 0xDF) return [83, 83];
    if ($cp === 0x153) return 0x152;
    if ($cp === 0x17F) return 83;
    if ($cp >= 0x3B1 && $cp <= 0x3C9) {
        if ($cp === 0x3C2) return 0x3A3;
        return $cp - 32;
    }
    if ($cp === 0x3AC) return 0x386;
    if ($cp >= 0x3AD && $cp <= 0x3AF) return $cp - 37;
    if ($cp === 0x3CC) return 0x38C;
    if ($cp >= 0x3CD && $cp <= 0x3CE) return $cp - 63;
    if ($cp >= 0x430 && $cp <= 0x44F) return $cp - 32;
    if ($cp >= 0x450 && $cp <= 0x45F) return $cp - 80;
    if ($cp >= 0x100 && $cp <= 0x137) return ($cp % 2 === 1) ? $cp - 1 : $cp;
    if ($cp >= 0x139 && $cp <= 0x148) return ($cp % 2 === 0) ? $cp - 1 : $cp;
    if ($cp >= 0x14A && $cp <= 0x177) return ($cp % 2 === 1) ? $cp - 1 : $cp;
    if ($cp >= 0x179 && $cp <= 0x17E) return ($cp % 2 === 0) ? $cp - 1 : $cp;
    return $cp;
}
function _aot_utf8_offsets($s) {
    $off = [0];
    $n = strlen($s);
    $i = 0;
    while ($i < $n) {
        $r = _aot_utf8_cp($s, $i);
        $i = $i + $r[1];
        $off[] = $i;
    }
    return $off;
}
function _aot_mb_offsets($s, $enc) {
    if ($enc === 'UTF-8') return _aot_utf8_offsets($s);
    $n = strlen($s);
    $off = [];
    for ($i = 0; $i <= $n; $i++) $off[] = $i;
    return $off;
}
function _aot_byte_to_char($off, $bpos) {
    $n = count($off) - 1;
    for ($i = 0; $i < $n; $i++) {
        if ($off[$i] === $bpos) return $i;
    }
    return false;
}
function mb_strlen($string, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $s = '' . $string;
    if ($enc === 'UTF-8') return count(_aot_utf8_offsets($s)) - 1;
    return strlen($s);
}
function mb_substr($string, $start, $length = null, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $s = '' . $string;
    $off = _aot_mb_offsets($s, $enc);
    $total = count($off) - 1;
    $st = intval($start);
    if ($st < 0) {
        $st = $total + $st;
        if ($st < 0) $st = 0;
    }
    if ($st > $total) return '';
    if ($length === null) {
        $cnt = $total - $st;
    } else {
        $ln = intval($length);
        if ($ln < 0) {
            $cnt = $total - $st + $ln;
            if ($cnt < 0) $cnt = 0;
        } else {
            $cnt = $ln;
        }
    }
    if ($st + $cnt > $total) $cnt = $total - $st;
    if ($cnt <= 0) return '';
    $b0 = $off[$st];
    $b1 = $off[$st + $cnt];
    return substr($s, $b0, $b1 - $b0);
}
function mb_strpos($haystack, $needle, $offset = 0, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $h = '' . $haystack;
    $nd = '' . $needle;
    if ($nd === '') return false;
    $off = _aot_mb_offsets($h, $enc);
    $total = count($off) - 1;
    $st = intval($offset);
    if ($st < 0) {
        $st = $total + $st;
        if ($st < 0) $st = 0;
    }
    if ($st > $total) return false;
    $from = $off[$st];
    $hl = strlen($h);
    while ($from <= $hl) {
        $bp = strpos($h, $nd, $from);
        if ($bp === false) return false;
        $ci = _aot_byte_to_char($off, $bp);
        if ($ci !== false) return $ci;
        $from = $bp + 1;
    }
    return false;
}
function mb_strrpos($haystack, $needle, $offset = 0, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $h = '' . $haystack;
    $nd = '' . $needle;
    if ($nd === '') return false;
    $off = _aot_mb_offsets($h, $enc);
    $total = count($off) - 1;
    $od = intval($offset);
    if ($od >= 0) {
        if ($od > $total) return false;
        $sb = $off[$od];
        $sub = $sb === 0 ? $h : substr($h, $sb);
        $bp = strrpos($sub, $nd);
        if ($bp === false) return false;
        return _aot_byte_to_char($off, $sb + $bp);
    }
    $lim = $total + $od;
    if ($lim < 0) return false;
    $eb = $off[$lim];
    $sub = substr($h, 0, $eb);
    $bp = strrpos($sub, $nd);
    if ($bp === false) return false;
    return _aot_byte_to_char($off, $bp);
}
function mb_stripos($haystack, $needle, $offset = 0, $encoding = null) {
    return mb_strpos(mb_strtolower('' . $haystack, $encoding), mb_strtolower('' . $needle, $encoding), $offset, $encoding);
}
function mb_strripos($haystack, $needle, $offset = 0, $encoding = null) {
    return mb_strrpos(mb_strtolower('' . $haystack, $encoding), mb_strtolower('' . $needle, $encoding), $offset, $encoding);
}
function _aot_mb_cased_cp($cp) {
    if ($cp === 0xD7 || $cp === 0xF7) return false;
    if ($cp >= 65 && $cp <= 90) return true;
    if ($cp >= 97 && $cp <= 122) return true;
    if ($cp >= 0xC0 && $cp <= 0x2FF) return true;
    if ($cp >= 0x370 && $cp <= 0x52F) return true;
    if ($cp >= 0x1E00 && $cp <= 0x1EFF) return true;
    return false;
}
function _aot_mb_case_ignorable_cp($cp) {
    if ($cp >= 0x300 && $cp <= 0x36F) return true;
    if ($cp === 0x27 || $cp === 0x2019 || $cp === 0x2BC || $cp === 0x1FBD) return true;
    return false;
}
function _aot_mb_prev_cased($cps, $k) {
    $i = $k - 1;
    while ($i >= 0) {
        if (_aot_mb_cased_cp($cps[$i])) return true;
        if (!_aot_mb_case_ignorable_cp($cps[$i])) return false;
        $i = $i - 1;
    }
    return false;
}
function _aot_mb_next_cased($cps, $k) {
    $n = count($cps);
    $i = $k + 1;
    while ($i < $n) {
        if (_aot_mb_cased_cp($cps[$i])) return true;
        if (!_aot_mb_case_ignorable_cp($cps[$i])) return false;
        $i = $i + 1;
    }
    return false;
}
function mb_strtolower($string, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $s = '' . $string;
    if ($enc === 'UTF-8') {
        $out = '';
        $n = strlen($s);
        $cps = [];
        $i = 0;
        while ($i < $n) {
            $r = _aot_utf8_cp($s, $i);
            $cps[] = $r[0];
            $i = $i + $r[1];
        }
        $m = count($cps);
        for ($k = 0; $k < $m; $k++) {
            $cp = $cps[$k];
            // Unicode final sigma: uppercase sigma at the end of a cased run.
            if ($cp === 0x3A3 && _aot_mb_prev_cased($cps, $k) && !_aot_mb_next_cased($cps, $k)) {
                $cp = 0x3C2;
            } else {
                $cp = _aot_lower_cp($cp);
            }
            $out = $out . _aot_utf8_encode_cp($cp);
        }
        return $out;
    }
    if ($enc === 'ISO-8859-1' || $enc === 'ASCII') {
        $out = '';
        $n = strlen($s);
        for ($i = 0; $i < $n; $i++) $out = $out . chr(_aot_lower_cp(ord($s[$i])));
        return $out;
    }
    return false;
}
function mb_strtoupper($string, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $s = '' . $string;
    if ($enc === 'UTF-8') {
        $out = '';
        $n = strlen($s);
        $i = 0;
        while ($i < $n) {
            $r = _aot_utf8_cp($s, $i);
            $u = _aot_upper_cp($r[0]);
            if (is_array($u)) {
                foreach ($u as $c) $out = $out . _aot_utf8_encode_cp($c);
            } else {
                $out = $out . _aot_utf8_encode_cp($u);
            }
            $i = $i + $r[1];
        }
        return $out;
    }
    if ($enc === 'ISO-8859-1' || $enc === 'ASCII') {
        $out = '';
        $n = strlen($s);
        for ($i = 0; $i < $n; $i++) {
            $u = _aot_upper_cp(ord($s[$i]));
            if (is_array($u)) {
                foreach ($u as $c) $out = $out . chr($c);
            } elseif ($u <= 255) {
                $out = $out . chr($u);
            } else {
                $out = $out . '?';
            }
        }
        return $out;
    }
    return false;
}
function mb_convert_case($string, $mode, $encoding = null) {
    $m = intval($mode);
    if ($m === 0) return mb_strtoupper($string, $encoding);
    if ($m === 1 || $m === 3) return mb_strtolower($string, $encoding);
    if ($m !== 2) return mb_strtolower($string, $encoding);
    $enc = _aot_enc_name($encoding);
    $s = '' . $string;
    if ($enc !== 'UTF-8') {
        $lo = mb_strtolower($s, $encoding);
        return $lo;
    }
    $out = '';
    $n = strlen($s);
    $i = 0;
    $start = true;
    while ($i < $n) {
        $r = _aot_utf8_cp($s, $i);
        $cp = $r[0];
        $isLetter = ($cp >= 65 && $cp <= 90) || ($cp >= 97 && $cp <= 122) || $cp >= 0xAA;
        if ($start) {
            $u = _aot_upper_cp($cp);
            if (is_array($u)) {
                foreach ($u as $c) $out = $out . _aot_utf8_encode_cp($c);
            } else {
                $out = $out . _aot_utf8_encode_cp($u);
            }
        } else {
            $out = $out . _aot_utf8_encode_cp(_aot_lower_cp($cp));
        }
        $start = !$isLetter;
        $i = $i + $r[1];
    }
    return $out;
}
function mb_str_split($string, $length = 1, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $s = '' . $string;
    $len = intval($length);
    if ($len < 1) return false;
    $off = _aot_mb_offsets($s, $enc);
    $total = count($off) - 1;
    if ($total === 0) return [];
    $out = [];
    for ($i = 0; $i < $total; $i = $i + $len) {
        $j = $i + $len;
        if ($j > $total) $j = $total;
        $b0 = $off[$i];
        $b1 = $off[$j];
        $out[] = substr($s, $b0, $b1 - $b0);
    }
    return $out;
}
function mb_substr_count($haystack, $needle, $encoding = null) {
    $h = '' . $haystack;
    $nd = '' . $needle;
    if ($nd === '') return false;
    $c = 0;
    $pos = 0;
    $step = strlen($nd);
    $hl = strlen($h);
    while ($pos <= $hl) {
        $p = strpos($h, $nd, $pos);
        if ($p === false) break;
        $c = $c + 1;
        $pos = $p + $step;
    }
    return $c;
}
function mb_check_encoding($value, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    if (is_array($value)) {
        foreach ($value as $v) {
            if (!mb_check_encoding($v, $encoding)) return false;
        }
        return true;
    }
    $s = '' . $value;
    if ($enc === 'UTF-8') return _aot_utf8_valid($s);
    if ($enc === 'ASCII') {
        $n = strlen($s);
        for ($i = 0; $i < $n; $i++) {
            if (ord($s[$i]) >= 128) return false;
        }
        return true;
    }
    if ($enc === 'ISO-8859-1') return true;
    return false;
}
function mb_detect_encoding($string, $encodings = null, $strict = false) {
    $s = '' . $string;
    $cands = [];
    if ($encodings === null) {
        $cands = ['ASCII', 'UTF-8'];
    } elseif (is_array($encodings)) {
        foreach ($encodings as $e) $cands[] = '' . $e;
    } else {
        $parts = explode(',', '' . $encodings);
        foreach ($parts as $p) $cands[] = trim($p);
    }
    foreach ($cands as $c) {
        $n = _aot_enc_name($c);
        if ($n === 'ASCII') {
            $ok = true;
            $ln = strlen($s);
            for ($i = 0; $i < $ln; $i++) {
                if (ord($s[$i]) >= 128) { $ok = false; break; }
            }
            if ($ok) return 'ASCII';
        } elseif ($n === 'UTF-8') {
            if (_aot_utf8_valid($s)) return 'UTF-8';
        } elseif ($n === 'ISO-8859-1') {
            return 'ISO-8859-1';
        }
    }
    return false;
}
function _aot_utf16_encode($s, $le) {
    $out = '';
    $n = strlen($s);
    $i = 0;
    while ($i < $n) {
        $r = _aot_utf8_cp_strict($s, $i);
        if ($r === null) {
            $cp = 63;
            $step = 1;
        } else {
            $cp = $r[0];
            $step = $r[1];
        }
        $i = $i + $step;
        if ($cp >= 0x10000) {
            $v = $cp - 0x10000;
            $units = [0xD800 + ($v >> 10), 0xDC00 + ($v & 0x3FF)];
        } else {
            $units = [$cp];
        }
        foreach ($units as $u) {
            if ($le) $out = $out . _aot_pack_le($u, 2);
            else $out = $out . _aot_pack_be($u, 2);
        }
    }
    return $out;
}
function _aot_utf16_decode($s, $le, $autoBom) {
    $n = strlen($s);
    $i = 0;
    if ($autoBom) {
        if ($n >= 2 && ord($s[0]) === 0xFE && ord($s[1]) === 0xFF) { $le = false; $i = 2; }
        elseif ($n >= 2 && ord($s[0]) === 0xFF && ord($s[1]) === 0xFE) { $le = true; $i = 2; }
        else { $le = false; }
    }
    $out = '';
    while ($i + 1 < $n) {
        if ($le) $u = ord($s[$i]) | (ord($s[$i + 1]) << 8);
        else $u = (ord($s[$i]) << 8) | ord($s[$i + 1]);
        $i = $i + 2;
        if ($u >= 0xD800 && $u <= 0xDBFF) {
            $cp = 0;
            $ok = false;
            if ($i + 1 < $n) {
                if ($le) $u2 = ord($s[$i]) | (ord($s[$i + 1]) << 8);
                else $u2 = (ord($s[$i]) << 8) | ord($s[$i + 1]);
                if ($u2 >= 0xDC00 && $u2 <= 0xDFFF) {
                    $cp = 0x10000 + (($u - 0xD800) << 10) + ($u2 - 0xDC00);
                    $i = $i + 2;
                    $ok = true;
                }
            }
            if ($ok) $out = $out . _aot_utf8_encode_cp($cp);
            else $out = $out . '?';
        } elseif ($u >= 0xDC00 && $u <= 0xDFFF) {
            $out = $out . '?';
        } else {
            $out = $out . _aot_utf8_encode_cp($u);
        }
    }
    if ($i < $n) $out = $out . '?';
    return $out;
}
function mb_convert_encoding($string, $to_encoding, $from_encoding = null) {
    $from = _aot_enc_name($from_encoding);
    $to = _aot_enc_name($to_encoding);
    $s = '' . $string;
    if ($from === $to) return $s;
    if ($from === 'UTF-16BE' || $from === 'UTF-16LE' || $from === 'UTF-16') {
        $decoded = _aot_utf16_decode($s, $from === 'UTF-16LE', $from === 'UTF-16');
        if ($to === 'UTF-8') return $decoded;
        return mb_convert_encoding($decoded, $to, 'UTF-8');
    }
    if ($to === 'UTF-16BE' || $to === 'UTF-16LE' || $to === 'UTF-16') {
        $mid = $s;
        if ($from !== 'UTF-8') {
            $mid = mb_convert_encoding($s, 'UTF-8', $from);
            if ($mid === false) return false;
        }
        return _aot_utf16_encode($mid, $to === 'UTF-16LE');
    }
    if ($to === 'UTF-8') {
        if ($from === 'ISO-8859-1') {
            $out = '';
            $n = strlen($s);
            for ($i = 0; $i < $n; $i++) $out = $out . _aot_utf8_encode_cp(ord($s[$i]));
            return $out;
        }
        if ($from === 'ASCII') return $s;
        return false;
    }
    if ($from === 'UTF-8') {
        if ($to === 'ISO-8859-1' || $to === 'ASCII') {
            $out = '';
            $n = strlen($s);
            $i = 0;
            while ($i < $n) {
                $r = _aot_utf8_cp_strict($s, $i);
                if ($r === null) {
                    $out = $out . '?';
                    $i = $i + 1;
                    continue;
                }
                $cp = $r[0];
                if ($to === 'ASCII') {
                    $out = $out . ($cp < 128 ? chr($cp) : '?');
                } else {
                    $out = $out . ($cp <= 255 ? chr($cp) : '?');
                }
                $i = $i + $r[1];
            }
            return $out;
        }
        return false;
    }
    $mid = mb_convert_encoding($s, 'UTF-8', $from);
    if ($mid === false) return false;
    return mb_convert_encoding($mid, $to, 'UTF-8');
}
function iconv($in_charset, $out_charset, $string) {
    $to = '' . $out_charset;
    $pos = strpos($to, '//');
    if ($pos !== false) $to = substr($to, 0, $pos);
    return mb_convert_encoding('' . $string, $to, '' . $in_charset);
}


// ---------------------------------------------------------------------------
// INI parser, date component helpers, strftime and small compatibility shims.
// ---------------------------------------------------------------------------
function _aot_ini_digits_ok($d) {
    $n = strlen($d);
    if ($n === 0) return false;
    for ($i = 0; $i < $n; $i++) {
        $o = ord($d[$i]);
        if ($o < 48 || $o > 57) return false;
    }
    return true;
}
function _aot_ini_int_value($v) {
    $neg = false;
    $d = $v;
    if (strlen($d) > 0 && $d[0] === '-') { $neg = true; $d = substr($d, 1); }
    if (!_aot_ini_digits_ok($d)) return null;
    $t = $d;
    while (strlen($t) > 1 && $t[0] === '0') $t = substr($t, 1);
    $lim = $neg ? '4611686018427387904' : '4611686018427387903';
    $tl = strlen($t);
    if ($tl > 19) return null;
    if ($tl === 19 && strcmp($t, $lim) > 0) return null;
    return intval($v);
}
function _aot_ini_float_ok($v) {
    $n = strlen($v);
    if ($n === 0) return false;
    $dots = 0;
    $digits = 0;
    for ($i = 0; $i < $n; $i++) {
        $c = $v[$i];
        if ($c === '.') {
            $dots = $dots + 1;
            if ($dots > 1) return false;
        } elseif ($c >= '0' && $c <= '9') {
            $digits = $digits + 1;
        } else {
            return false;
        }
    }
    return $dots === 1 && $digits > 0;
}
function _aot_ini_const($name, $mode) {
    if ($mode === 3) {
        $low = strtolower($name);
        if ($low === 'true' || $low === 'on' || $low === 'yes') return true;
        if ($low === 'false' || $low === 'off' || $low === 'no' || $low === 'none') return false;
        if ($low === 'null') return null;
        $iv = _aot_ini_int_value($name);
        if ($iv !== null) return $iv;
        if (_aot_ini_float_ok($name)) return (float)$name;
        return $name;
    }
    if ($mode === 1) {
        $low = strtolower($name);
        if ($low === 'true' || $low === 'on' || $low === 'yes') return '1';
        if ($low === 'false' || $low === 'off' || $low === 'no' || $low === 'none' || $low === 'null') return '';
    }
    return $name;
}
function _aot_ini_value($raw, $mode) {
    $v = trim($raw);
    $n = strlen($v);
    if ($n === 0) return '';
    $c0 = $v[0];
    if ($c0 === '"' || $c0 === "'") {
        $end = -1;
        $i = 1;
        while ($i < $n) {
            if ($c0 === '"' && $v[$i] === '\\' && $i + 1 < $n) {
                $i = $i + 2;
                continue;
            }
            if ($v[$i] === $c0) { $end = $i; break; }
            $i = $i + 1;
        }
        if ($end < 0) $end = $n;
        $inner = substr($v, 1, $end - 1);
        if ($c0 === '"') {
            $out = '';
            $il = strlen($inner);
            $j = 0;
            while ($j < $il) {
                if ($inner[$j] === '\\' && $j + 1 < $il && $inner[$j + 1] === '"') {
                    $out = $out . '"';
                    $j = $j + 2;
                } else {
                    $out = $out . $inner[$j];
                    $j = $j + 1;
                }
            }
            return $out;
        }
        return $inner;
    }
    $semi = strpos($v, ';');
    if ($semi !== false) $v = trim(substr($v, 0, $semi));
    if ($v === '') return '';
    return _aot_ini_const($v, $mode);
}
function _aot_ini_parse($text, $process_sections, $mode) {
    $t = str_replace("\r\n", "\n", '' . $text);
    $t = str_replace("\r", "\n", $t);
    $lines = explode("\n", $t);
    $result = [];
    $secName = null;
    foreach ($lines as $line) {
        $l = trim($line);
        if ($l === '') continue;
        $c0 = $l[0];
        if ($c0 === ';' || $c0 === '#') continue;
        if ($c0 === '[') {
            $rb = strpos($l, ']');
            if ($rb === false) continue;
            $name = trim(substr($l, 1, $rb - 1));
            if ($process_sections) {
                $secName = $name;
                $result[$secName] = [];
            }
            continue;
        }
        $eq = strpos($l, '=');
        if ($eq === false) continue;
        $keypart = trim(substr($l, 0, $eq));
        $valpart = substr($l, $eq + 1);
        if ($keypart === '') continue;
        $base = $keypart;
        $idx = null;
        $append = false;
        $lb = strpos($keypart, '[');
        if ($lb !== false) {
            $rb = strpos($keypart, ']', $lb);
            if ($rb === false) continue;
            $base = trim(substr($keypart, 0, $lb));
            $ins = trim(substr($keypart, $lb + 1, $rb - $lb - 1));
            if ($ins === '') $append = true;
            else $idx = $ins;
        }
        if ($base === '') continue;
        $val = _aot_ini_value($valpart, $mode);
        if ($process_sections && $secName !== null) {
            $cur = $result[$secName];
            if ($append) $cur[$base][] = $val;
            elseif ($idx !== null) $cur[$base][$idx] = $val;
            else $cur[$base] = $val;
            $result[$secName] = $cur;
        } else {
            if ($append) $result[$base][] = $val;
            elseif ($idx !== null) $result[$base][$idx] = $val;
            else $result[$base] = $val;
        }
    }
    return $result;
}
function parse_ini_string($ini, $process_sections = false, $scanner_mode = INI_SCANNER_NORMAL) {
    $r = _aot_ini_parse('' . $ini, $process_sections, intval($scanner_mode));
    if (!$process_sections && count($r) > 0) {
        // root keys only; _aot_ini_parse already returns them at top level
    }
    return $r;
}
function parse_ini_file($filename, $process_sections = false, $scanner_mode = INI_SCANNER_NORMAL) {
    $c = file_get_contents($filename);
    if ($c === false) return false;
    return _aot_ini_parse($c, $process_sections, intval($scanner_mode));
}
function getdate($timestamp = null) {
    $ts = $timestamp === null ? __aot_time() : intval($timestamp);
    $p = _aot_date_parts($ts, __aot_tz_offset());
    $dn = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
    $mn = ['January', 'February', 'March', 'April', 'May', 'June',
        'July', 'August', 'September', 'October', 'November', 'December'];
    return [
        'seconds' => $p['sec'], 'minutes' => $p['min'], 'hours' => $p['hour'],
        'mday' => $p['mday'], 'wday' => $p['wday'], 'mon' => $p['mon'],
        'year' => $p['year'], 'yday' => $p['yday'],
        'weekday' => $dn[$p['wday']], 'month' => $mn[$p['mon'] - 1],
        0 => $ts,
    ];
}
function localtime($timestamp = null, $is_associative = false) {
    $ts = $timestamp === null ? __aot_time() : intval($timestamp);
    $p = _aot_date_parts($ts, __aot_tz_offset());
    $vals = [$p['sec'], $p['min'], $p['hour'], $p['mday'], $p['mon'] - 1,
        $p['year'] - 1900, $p['wday'], $p['yday'], 0];
    if (!$is_associative) return $vals;
    return [
        'tm_sec' => $vals[0], 'tm_min' => $vals[1], 'tm_hour' => $vals[2],
        'tm_mday' => $vals[3], 'tm_mon' => $vals[4], 'tm_year' => $vals[5],
        'tm_wday' => $vals[6], 'tm_yday' => $vals[7], 'tm_isdst' => $vals[8],
    ];
}
function _aot_pad3($v) {
    if ($v < 10) return '00' . $v;
    if ($v < 100) return '0' . $v;
    return '' . $v;
}
function _aot_strftime_format($format, $ts, $offset, $tzname) {
    $dn = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
    $mn = ['January', 'February', 'March', 'April', 'May', 'June',
        'July', 'August', 'September', 'October', 'November', 'December'];
    $p = _aot_date_parts($ts, $offset);
    $iw = _aot_iso_week($p['days'], $p['wday']);
    $wday = $p['wday'];
    $yday1 = $p['yday'] + 1;
    $out = '';
    $n = strlen($format);
    for ($i = 0; $i < $n; $i++) {
        $c = $format[$i];
        if ($c !== '%') {
            $out = $out . $c;
            continue;
        }
        $i = $i + 1;
        if ($i >= $n) { $out = $out . '%'; break; }
        $s = $format[$i];
        $h12 = ($p['hour'] % 12) === 0 ? 12 : ($p['hour'] % 12);
        if ($s === 'Y') $out = $out . _aot_pad4($p['year']);
        elseif ($s === 'y') $out = $out . _aot_pad2((($p['year'] % 100) + 100) % 100);
        elseif ($s === 'C') $out = $out . _aot_pad2(intdiv($p['year'], 100));
        elseif ($s === 'm') $out = $out . _aot_pad2($p['mon']);
        elseif ($s === 'd') $out = $out . _aot_pad2($p['mday']);
        elseif ($s === 'e') $out = $out . ($p['mday'] < 10 ? ' ' . $p['mday'] : '' . $p['mday']);
        elseif ($s === 'H') $out = $out . _aot_pad2($p['hour']);
        elseif ($s === 'k') $out = $out . ($p['hour'] < 10 ? ' ' . $p['hour'] : '' . $p['hour']);
        elseif ($s === 'I') $out = $out . _aot_pad2($h12);
        elseif ($s === 'l') $out = $out . ($h12 < 10 ? ' ' . $h12 : '' . $h12);
        elseif ($s === 'M') $out = $out . _aot_pad2($p['min']);
        elseif ($s === 'S') $out = $out . _aot_pad2($p['sec']);
        elseif ($s === 'j') $out = $out . _aot_pad3($yday1);
        elseif ($s === 'a') $out = $out . substr($dn[$wday], 0, 3);
        elseif ($s === 'A') $out = $out . $dn[$wday];
        elseif ($s === 'b' || $s === 'h') $out = $out . substr($mn[$p['mon'] - 1], 0, 3);
        elseif ($s === 'B') $out = $out . $mn[$p['mon'] - 1];
        elseif ($s === 'p') $out = $out . ($p['hour'] < 12 ? 'AM' : 'PM');
        elseif ($s === 'P') $out = $out . ($p['hour'] < 12 ? 'am' : 'pm');
        elseif ($s === 'w') $out = $out . $wday;
        elseif ($s === 'u') $out = $out . ($wday === 0 ? 7 : $wday);
        elseif ($s === 'U') $out = $out . _aot_pad2(intdiv($p['yday'] + 7 - $wday, 7));
        elseif ($s === 'W') {
            $wm = ($wday + 6) % 7;
            $out = $out . _aot_pad2(intdiv($p['yday'] + 7 - $wm, 7));
        }
        elseif ($s === 'V') $out = $out . _aot_pad2($iw[0]);
        elseif ($s === 'G') $out = $out . _aot_pad4($iw[1]);
        elseif ($s === 'g') $out = $out . _aot_pad2((($iw[1] % 100) + 100) % 100);
        elseif ($s === 'D' || $s === 'x') {
            $out = $out . _aot_pad2($p['mon']) . '/' . _aot_pad2($p['mday']) . '/' . _aot_pad2((($p['year'] % 100) + 100) % 100);
        } elseif ($s === 'F') {
            $out = $out . _aot_pad4($p['year']) . '-' . _aot_pad2($p['mon']) . '-' . _aot_pad2($p['mday']);
        } elseif ($s === 'R') $out = $out . _aot_pad2($p['hour']) . ':' . _aot_pad2($p['min']);
        elseif ($s === 'T' || $s === 'X') {
            $out = $out . _aot_pad2($p['hour']) . ':' . _aot_pad2($p['min']) . ':' . _aot_pad2($p['sec']);
        } elseif ($s === 'r') {
            $out = $out . _aot_pad2($h12) . ':' . _aot_pad2($p['min']) . ':' . _aot_pad2($p['sec']) . ' ' . ($p['hour'] < 12 ? 'AM' : 'PM');
        } elseif ($s === 'c') {
            $out = $out . substr($dn[$wday], 0, 3) . ' ' . substr($mn[$p['mon'] - 1], 0, 3) . ' '
                . ($p['mday'] < 10 ? ' ' . $p['mday'] : '' . $p['mday']) . ' '
                . _aot_pad2($p['hour']) . ':' . _aot_pad2($p['min']) . ':' . _aot_pad2($p['sec'])
                . ' ' . _aot_pad4($p['year']);
        } elseif ($s === 's') {
            $out = $out . $ts;
        } elseif ($s === 'n') {
            $out = $out . "\n";
        } elseif ($s === 't') {
            $out = $out . "\t";
        } elseif ($s === 'z' || $s === 'Z') {
            if (($s === 'Z' && strlen($tzname) > 0)) {
                $out = $out . $tzname;
            } else {
                $o = $offset;
                $sg = '+';
                if ($o < 0) { $sg = '-'; $o = -$o; }
                $oh = intdiv($o, 3600);
                $om = intdiv($o - $oh * 3600, 60);
                $out = $out . $sg . _aot_pad2($oh) . _aot_pad2($om);
            }
        } elseif ($s === '%') {
            $out = $out . '%';
        } else {
            $out = $out . '%' . $s;
        }
    }
    return $out;
}
function strftime($format, $timestamp = null) {
    $ts = $timestamp === null ? __aot_time() : intval($timestamp);
    return _aot_strftime_format('' . $format, $ts, __aot_tz_offset(), __aot_tz_name());
}
function gmstrftime($format, $timestamp = null) {
    $ts = $timestamp === null ? __aot_time() : intval($timestamp);
    return _aot_strftime_format('' . $format, $ts, 0, 'UTC');
}
function hrtime($as_number = false) {
    $ms = __aot_time_ms();
    $sec = intdiv($ms, 1000);
    $ns = ($ms - $sec * 1000) * 1000000;
    if ($as_number) return $sec * 1000000000 + $ns;
    return [$sec, $ns];
}
function error_clear_last() { return null; }
function gc_status() {
    return ['runs' => 0, 'collected' => 0, 'threshold' => 10001, 'roots' => 0];
}
function extension_loaded($extension) {
    $e = strtolower('' . $extension);
    $known = ['standard', 'core', 'date', 'filter', 'hash', 'json', 'mbstring',
        'pcre', 'spl', 'ctype', 'iconv', 'tokenizer', 'reflection'];
    foreach ($known as $k) {
        if ($k === $e) return true;
    }
    return false;
}
function get_loaded_extensions($zend_extensions = false) {
    if ($zend_extensions) return [];
    return ['Core', 'date', 'filter', 'hash', 'json', 'mbstring', 'pcre', 'standard', 'tokenizer'];
}
function ini_get_all($extension = null, $details = true) { return []; }
function ini_restore($option) { return true; }
function get_include_path() { return '.'; }
function set_include_path($new_path) { return '.'; }
function realpath_cache_size() { return 0; }
function realpath_cache_get() { return []; }
function zend_version() { return '4.3.15'; }
function getmyuid() { return 0; }
function getmygid() { return 0; }
function getmyinode() { return 0; }
function getlastmod() { return false; }
function getrusage($who = 0) {
    return ['ru_oublock' => 0, 'ru_inblock' => 0, 'ru_msgsnd' => 0, 'ru_msgrcv' => 0,
        'ru_maxrss' => 0, 'ru_ixrss' => 0, 'ru_idrss' => 0, 'ru_isrss' => 0,
        'ru_minflt' => 0, 'ru_majflt' => 0, 'ru_nswap' => 0, 'ru_inblock' => 0];
}
function sys_getloadavg() { return [0.0, 0.0, 0.0]; }
function php_ini_loaded_file() { return false; }
function php_ini_scanned_files() { return false; }
function get_defined_functions($exclude_disabled = true) { return ['internal' => [], 'user' => []]; }
function get_defined_constants($categorize = false) { return []; }
function get_declared_classes() { return []; }
function get_declared_interfaces() { return []; }
function get_declared_traits() { return []; }
function get_included_files() { return []; }
function get_required_files() { return []; }



// ---------------------------------------------------------------------------
// Small compatibility helpers: fscanf, stream context and HTTP/CLI stubs.
// ---------------------------------------------------------------------------
function fscanf($handle, $format, &...$vars) {
    $line = fgets($handle);
    if ($line === false) return false;
    if (count($vars) === 0) return sscanf($line, $format);
    return sscanf($line, $format, ...$vars);
}
function stream_context_create($options = [], $params = []) {
    return ['options' => is_array($options) ? $options : [], 'params' => is_array($params) ? $params : []];
}
function stream_context_set_option($context, $wrapper_or_options, $option_name = null, $value = null) {
    return true;
}
function stream_context_get_options($context) {
    return is_array($context) && isset($context['options']) ? $context['options'] : [];
}
function stream_context_set_params($context, $params) {
    return true;
}
function stream_context_get_params($context) {
    return is_array($context) && isset($context['params']) ? $context['params'] : [];
}
function headers_list() { return []; }
function header_register_callback($callback) { return true; }
function setcookie($name, $value = '', $expires_or_options = 0, $path = '', $domain = '', $secure = false, $httponly = false) { return true; }
function setrawcookie($name, $value = '', $expires_or_options = 0, $path = '', $domain = '', $secure = false, $httponly = false) { return true; }
function getallheaders() { return []; }
function apache_request_headers() { return []; }
function flush() { return true; }
function set_time_limit($seconds) { return true; }
function ignore_user_abort($enable = null) { return 0; }
function connection_status() { return 0; }
function fastcgi_finish_request() { return false; }
function is_uploaded_file($filename) { return false; }
function move_uploaded_file($from, $to) { return false; }
function mail($to, $subject, $message, $additional_headers = '', $additional_params = '') { return false; }
function dl($extension) { return false; }
function phpinfo($flags = 0) { echo "PHP Version => 7.4.3\n"; return true; }
function phpcredits($flags = 0) { return true; }
function php_logo_guid() { return ''; }
function time_sleep_until($timestamp) {
    $diff = $timestamp - microtime(true);
    if ($diff > 0) usleep(intval($diff * 1000000.0) + 1);
    return true;
}



// ---------------------------------------------------------------------------
// Output buffering (backed by the runtime chunk list hooked into rt_os_put).
// ---------------------------------------------------------------------------
function ob_start($callback = null, $chunk_size = 0, $flags = 1) {
    __aot_ob_start();
    return true;
}
function ob_get_level() {
    return __aot_ob_level();
}
function ob_get_length() {
    if (__aot_ob_level() <= 0) return false;
    return __aot_ob_len();
}
function ob_get_contents() {
    if (__aot_ob_level() <= 0) return false;
    return __aot_ob_peek();
}
function ob_get_clean() {
    if (__aot_ob_level() <= 0) return false;
    return __aot_ob_take();
}
function ob_end_clean() {
    if (__aot_ob_level() <= 0) return false;
    __aot_ob_discard();
    return true;
}
function ob_get_flush() {
    if (__aot_ob_level() <= 0) return false;
    return __aot_ob_take_emit();
}
function ob_end_flush() {
    if (__aot_ob_level() <= 0) return false;
    __aot_ob_take_emit();
    return true;
}
function ob_flush() {
    if (__aot_ob_level() <= 0) return false;
    __aot_ob_flush();
    return true;
}
function ob_clean() {
    if (__aot_ob_level() <= 0) return false;
    __aot_ob_clear();
    return true;
}
function ob_get_status($full_status = false) {
    $lvl = __aot_ob_level();
    if ($lvl <= 0) return [];
    $len = __aot_ob_len();
    $st = ['name' => 'default output handler', 'type' => 0, 'flags' => 112,
        'level' => $lvl, 'chunk_size' => 0, 'buffer_size' => 65536,
        'buffer_used' => $len];
    if ($full_status) return [$lvl - 1 => $st];
    return $st;
}
function ob_implicit_flush($enable = true) { return null; }



// ---------------------------------------------------------------------------
// File metadata / permissions (native helpers emitted by FsMetaRuntime).
// ---------------------------------------------------------------------------
function filemtime($filename) {
    return __aot_fs_mtime('' . $filename);
}
function fileperms($filename) {
    return __aot_fs_perms('' . $filename);
}
function fileowner($filename) {
    return __aot_fs_owner('' . $filename);
}
function filegroup($filename) {
    return __aot_fs_group('' . $filename);
}
function filetype($filename) {
    return __aot_fs_type('' . $filename);
}
function is_link($filename) {
    return (bool)__aot_fs_is_link('' . $filename);
}
function chmod($filename, $permissions) {
    return (bool)__aot_fs_chmod('' . $filename, intval($permissions));
}
function umask($mask = null) {
    if ($mask === null) return __aot_fs_umask(-1);
    return __aot_fs_umask(intval($mask));
}
function symlink($target, $link) {
    return (bool)__aot_fs_symlink('' . $target, '' . $link);
}
function link($target, $link) {
    return (bool)__aot_fs_link('' . $target, '' . $link);
}
function readlink($path) {
    return __aot_fs_readlink('' . $path);
}
function disk_free_space($directory) {
    return __aot_fs_disk_free('' . $directory);
}



// ---------------------------------------------------------------------------
// iconv_* wrappers, locale helpers, extension introspection, process shims
// and password hashing (PBKDF2-SHA256 format, not bcrypt-compatible).
// ---------------------------------------------------------------------------
function iconv_strlen($string, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $s = '' . $string;
    if ($enc !== 'UTF-8' && $enc !== 'ISO-8859-1' && $enc !== 'ASCII') return false;
    if ($enc === 'UTF-8' && !_aot_utf8_valid($s)) return false;
    return mb_strlen($s, $enc);
}
function iconv_substr($string, $offset, $length = null, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $s = '' . $string;
    if ($enc !== 'UTF-8' && $enc !== 'ISO-8859-1' && $enc !== 'ASCII') return false;
    if ($enc === 'UTF-8' && !_aot_utf8_valid($s)) return false;
    return mb_substr($s, $offset, $length, $enc);
}
function iconv_strpos($haystack, $needle, $offset = 0, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    if ($enc !== 'UTF-8' && $enc !== 'ISO-8859-1' && $enc !== 'ASCII') return false;
    return mb_strpos('' . $haystack, '' . $needle, $offset, $enc);
}
function iconv_strrpos($haystack, $needle, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    if ($enc !== 'UTF-8' && $enc !== 'ISO-8859-1' && $enc !== 'ASCII') return false;
    return mb_strrpos('' . $haystack, '' . $needle, 0, $enc);
}

function setlocale($category, ...$locales) {
    static $cur = 'C';
    if (count($locales) === 0) return $cur;
    foreach ($locales as $loc) {
        if (is_array($loc)) {
            foreach ($loc as $l2) {
                $r = setlocale($category, $l2);
                if ($r !== false) return $r;
            }
            continue;
        }
        $l = '' . $loc;
        if ($l === '' || $l === '0') return $cur;
        $low = strtolower($l);
        if ($low === 'c' || $low === 'posix') {
            $cur = 'C';
            return 'C';
        }
    }
    return false;
}
function localeconv() {
    return [
        'decimal_point' => '.', 'thousands_sep' => '', 'int_curr_symbol' => '',
        'currency_symbol' => '', 'mon_decimal_point' => '', 'mon_thousands_sep' => '',
        'positive_sign' => '', 'negative_sign' => '', 'int_frac_digits' => 127,
        'frac_digits' => 127, 'p_cs_precedes' => 127, 'p_sep_by_space' => 127,
        'n_cs_precedes' => 127, 'n_sep_by_space' => 127, 'p_sign_posn' => 127,
        'n_sign_posn' => 127, 'grouping' => [], 'mon_grouping' => [],
    ];
}
function nl_langinfo($item) {
    if (intval($item) === 14) return 'UTF-8';
    return '';
}
function money_format($format, $number) {
    $fmt = '' . $format;
    $num = (float)$number;
    $out = '';
    $n = strlen($fmt);
    $i = 0;
    while ($i < $n) {
        $c = $fmt[$i];
        if ($c !== '%') {
            $out = $out . $c;
            $i = $i + 1;
            continue;
        }
        $i = $i + 1;
        if ($i >= $n) { $out = $out . '%'; break; }
        while ($i < $n) {
            $f = $fmt[$i];
            $isFlag = ($f >= '0' && $f <= '9') || $f === '.' || $f === '#'
                || $f === '+' || $f === '-' || $f === '=' || $f === '^'
                || $f === '!' || $f === '(' || $f === ')';
            if (!$isFlag) break;
            $i = $i + 1;
        }
        if ($i >= $n) break;
        $sp = $fmt[$i];
        $i = $i + 1;
        if ($sp === '%') $out = $out . '%';
        elseif ($sp === 'i' || $sp === 'n') $out = $out . number_format($num, 2, '.', '');
        else $out = $out . '%' . $sp;
    }
    return $out;
}

function get_extension_funcs($module) {
    $m = strtolower('' . $module);
    if ($m === 'standard' || $m === 'core') {
        return ['strlen', 'count', 'echo', 'print', 'var_dump', 'var_export', 'print_r',
            'gettype', 'is_int', 'is_float', 'is_string', 'is_array', 'is_bool', 'is_null',
            'is_object', 'is_numeric', 'is_scalar', 'is_callable', 'intval', 'floatval',
            'strval', 'boolval', 'get_debug_type', 'serialize', 'unserialize'];
    }
    if ($m === 'json') {
        return ['json_encode', 'json_decode', 'json_last_error', 'json_last_error_msg'];
    }
    if ($m === 'pcre') {
        return ['preg_match', 'preg_match_all', 'preg_replace', 'preg_replace_callback',
            'preg_replace_callback_array', 'preg_filter', 'preg_split', 'preg_grep',
            'preg_quote', 'preg_last_error', 'preg_last_error_msg'];
    }
    if ($m === 'hash') {
        return ['md5', 'sha1', 'hash', 'hash_hmac', 'hash_equals', 'hash_file',
            'hash_init', 'hash_update', 'hash_final', 'hash_copy', 'hash_algos',
            'hash_pbkdf2', 'hash_hkdf', 'md5_file', 'sha1_file', 'crc32'];
    }
    if ($m === 'mbstring') {
        return ['mb_strlen', 'mb_substr', 'mb_strpos', 'mb_strrpos', 'mb_stripos',
            'mb_strripos', 'mb_strtolower', 'mb_strtoupper', 'mb_convert_case',
            'mb_str_split', 'mb_substr_count', 'mb_check_encoding',
            'mb_detect_encoding', 'mb_convert_encoding', 'mb_internal_encoding'];
    }
    if ($m === 'filter') {
        return ['filter_var', 'filter_var_array'];
    }
    if ($m === 'iconv') {
        return ['iconv', 'iconv_strlen', 'iconv_substr', 'iconv_strpos', 'iconv_strrpos'];
    }
    return false;
}

function debug_backtrace($options = 0, $limit = 0) { return []; }
function debug_print_backtrace($options = 0, $limit = 0) { return null; }

function posix_getpid() { return getmypid(); }
function posix_getppid() { return 0; }
function posix_geteuid() { return 0; }
function posix_getuid() { return 0; }
function posix_getegid() { return 0; }
function posix_getgid() { return 0; }
function posix_kill($pid, $signal) { return false; }
function posix_isatty($fd) { return false; }
function pcntl_fork() { return -1; }
function pcntl_wait(&$status, $options = 0) { $status = 0; return -1; }
function pcntl_waitpid($pid, &$status, $options = 0) { $status = 0; return -1; }
function pcntl_signal($signo, $handler, $restart_syscalls = true) { return false; }
function pcntl_alarm($seconds) { return 0; }
function pcntl_async_signals($enable = null) { return false; }

function _aot_pw_parse($hash) {
    $parts = explode('$', '' . $hash);
    if (count($parts) !== 6 || $parts[1] !== 'aotpbkdf2' || $parts[2] !== 'sha256') return false;
    $iter = intval($parts[3]);
    $salt = $parts[4];
    $dk = $parts[5];
    if ($iter < 1 || $salt === '' || $dk === '') return false;
    return ['iter' => $iter, 'salt' => $salt, 'hash' => $dk];
}
function password_hash($password, $algo, $options = []) {
    $pw = '' . $password;
    $alg = is_int($algo) ? '' . $algo : strtolower('' . $algo);
    $isBcrypt = ($alg === '2y' || $alg === '2a' || $alg === '2b' || $alg === 'bcrypt'
        || $alg === '1' || $alg === '');
    if (!$isBcrypt) return false;
    $cost = 10;
    if (is_array($options) && isset($options['cost'])) {
        $c = intval($options['cost']);
        if ($c < 4 || $c > 31) return false;
        $cost = $c;
    }
    $salt = '';
    if (is_array($options) && isset($options['salt']) && is_string($options['salt'])) {
        $salt = bin2hex(substr('' . $options['salt'], 0, 16));
    }
    if ($salt === '') $salt = bin2hex(random_bytes(16));
    $iter = $cost * 1000;
    $dk = hash_pbkdf2('sha256', $pw, $salt, $iter, 32, false);
    return '$aotpbkdf2$sha256$' . $iter . '$' . $salt . '$' . $dk;
}
function password_verify($password, $hash) {
    $p = _aot_pw_parse($hash);
    if ($p === false) return false;
    $calc = hash_pbkdf2('sha256', '' . $password, $p['salt'], $p['iter'], strlen($p['hash']), false);
    return hash_equals($p['hash'], $calc);
}
function password_get_info($hash) {
    $p = _aot_pw_parse($hash);
    if ($p === false) return ['algo' => 0, 'algoName' => 'unknown', 'options' => []];
    return ['algo' => 'aotpbkdf2', 'algoName' => 'aot-pbkdf2-sha256',
        'options' => ['cost' => intdiv($p['iter'] + 999, 1000)]];
}
function password_needs_rehash($hash, $algo, $options = []) {
    $p = _aot_pw_parse($hash);
    if ($p === false) return true;
    $alg = is_int($algo) ? '' . $algo : strtolower('' . $algo);
    $isBcrypt = ($alg === '2y' || $alg === '2a' || $alg === '2b' || $alg === 'bcrypt'
        || $alg === '1' || $alg === '');
    if (!$isBcrypt) return true;
    $cost = 10;
    if (is_array($options) && isset($options['cost'])) $cost = intval($options['cost']);
    return $p['iter'] !== $cost * 1000;
}
function password_algos() {
    return ['2y', 'argon2i', 'argon2id'];
}



// ---------------------------------------------------------------------------
// Socket-backed stream handles for fsockopen / stream_socket_client.
// ---------------------------------------------------------------------------
function fsockopen($hostname, $port = -1, &$error_code = null, &$error_message = null, $timeout = null) {
    $host = '' . $hostname;
    $useTls = false;
    if (strncmp($host, 'ssl://', 6) === 0 || strncmp($host, 'tls://', 6) === 0) {
        $useTls = true;
        $host = substr($host, 6);
    } elseif (strncmp($host, 'tcp://', 6) === 0) {
        $host = substr($host, 6);
    }
    $portn = intval($port);
    if ($host === '') {
        $error_code = 0;
        $error_message = 'Invalid host';
        return false;
    }
    if ($portn <= 0 || $portn > 65535) {
        $error_code = 0;
        $error_message = 'Invalid port';
        return false;
    }
    $resolved = _aot_sock_resolve_addr($host, $portn);
    if ($resolved === false) {
        $error_code = -2;
        $error_message = 'Host not found';
        return false;
    }
    $fd = __aot_sock_open($resolved['family'], 1, 0);
    if ($fd === false) {
        $error_code = __aot_sock_last_error();
        $error_message = 'socket open failed';
        return false;
    }
    $ok = __aot_sock_connect($fd, $resolved['addr']);
    if ($ok !== true) {
        $error_code = __aot_sock_last_error();
        $error_message = 'connect failed';
        __aot_sock_close($fd);
        return false;
    }
    $st = ['path' => '', 'data' => '', 'pos' => 0, 'read' => true, 'write' => true,
        'append' => false, 'closed' => false, 'sock' => true, 'fd' => $fd,
        'rbuf' => '', 'eof' => false, 'mode' => 'r+', 'timeout_ms' => $timeout === null ? 30000 : intval($timeout) * 1000,
        'uri' => ($useTls ? 'ssl://' : 'tcp://') . $host . ':' . $portn];
    $handle = _aot_fs_op(0, $st);
    if ($useTls && !_aot_tls13_enable_on_handle($handle, 'client', null, $host)) {
        $errSt = _aot_fh_get($handle);
        $error_code = 0;
        $error_message = isset($errSt['tls_error']) ? '' . $errSt['tls_error'] : 'TLS handshake failed';
        fclose($handle);
        return false;
    }
    return $handle;
}
function pfsockopen($hostname, $port = -1, &$error_code = null, &$error_message = null, $timeout = null) {
    return fsockopen($hostname, $port, $error_code, $error_message, $timeout);
}
function stream_socket_client($address, &$error_code = null, &$error_message = null, $timeout = null, $flags = 0, $context = null) {
    $a = '' . $address;
    $p = strpos($a, '://');
    if ($p !== false) {
        $scheme = strtolower(substr($a, 0, $p));
        $a = substr($a, $p + 3);
        if ($scheme === 'unix') {
            if ($a === '' || strpos($a, "\0") !== false || strlen($a) > 107) {
                $error_code = 0;
                $error_message = 'Invalid Unix socket path';
                return false;
            }
            $fd = __aot_sock_open(1, 1, 0);
            if ($fd === false) {
                $error_code = __aot_sock_last_error();
                $error_message = 'socket open failed';
                return false;
            }
            if (__aot_sock_connect($fd, "\x01\x00" . $a . "\0") !== true) {
                $error_code = __aot_sock_last_error();
                $error_message = 'connect failed';
                __aot_sock_close($fd);
                return false;
            }
            $error_code = 0;
            $error_message = '';
            return _aot_fs_op(0, [
                'path' => '', 'data' => '', 'pos' => 0, 'read' => true, 'write' => true,
                'append' => false, 'closed' => false, 'sock' => true, 'fd' => $fd,
                'rbuf' => '', 'eof' => false, 'mode' => 'r+', 'uri' => 'unix://' . $a,
            ]);
        }
        if ($scheme === 'ssl' || $scheme === 'tls') {
            $colon = strrpos($a, ':');
            if ($colon === false) {
                $error_code = 0; $error_message = 'Missing port';
                return false;
            }
            $host = substr($a, 0, $colon);
            $port = intval(substr($a, $colon + 1));
            if ($host === '' || $port <= 0) {
                $error_code = 0; $error_message = 'Invalid address';
                return false;
            }
            $handle = fsockopen('tcp://' . $host, $port, $error_code, $error_message, $timeout);
            if ($handle === false) return false;
            if (!_aot_tls13_enable_on_handle($handle, 'client', $context, $host)) {
                $errSt = _aot_fh_get($handle);
                $error_code = 0;
                $error_message = isset($errSt['tls_error']) ? '' . $errSt['tls_error'] : 'TLS handshake failed';
                fclose($handle);
                return false;
            }
            $sslSt = _aot_fh_get($handle);
            if (isset($sslSt['uri'])) $sslSt['uri'] = 'ssl://' . $host . ':' . $port;
            _aot_fh_set($handle, $sslSt);
            return $handle;
        }
        if ($scheme !== 'tcp' && $scheme !== 'udp') {
            $error_code = 0;
            $error_message = 'Unsupported transport';
            return false;
        }
    }
    $slash = strpos($a, '/');
    if ($slash !== false) $a = substr($a, 0, $slash);
    $colon = strrpos($a, ':');
    if ($colon === false) {
        $host = $a;
        $port = -1;
    } else {
        $host = substr($a, 0, $colon);
        $port = intval(substr($a, $colon + 1));
    }
    $handle = fsockopen($host, $port, $error_code, $error_message, $timeout);
    if ($handle !== false && $context !== null) {
        $streamState = _aot_fh_get($handle);
        if (is_array($streamState)) {
            $streamState['context'] = $context;
            _aot_fh_set($handle, $streamState);
        }
    }
    return $handle;
}



// ---------------------------------------------------------------------------
// chown, whitespace stripping, syntax highlighting and UUID v4 helpers.
// ---------------------------------------------------------------------------
function chown($filename, $user) {
    return (bool)__aot_fs_chown('' . $filename, intval($user));
}

function php_strip_whitespace($filename) {
    $src = file_get_contents($filename);
    if ($src === false) return '';
    $tokens = token_get_all($src);
    $out = '';
    foreach ($tokens as $tok) {
        if (is_array($tok)) {
            $id = $tok[0];
            $text = $tok[1];
        } else {
            $id = -1;
            $text = $tok;
        }
        if ($id === T_COMMENT || $id === T_DOC_COMMENT) continue;
        if ($id === T_WHITESPACE) {
            if ($out !== '' && substr($out, -1) !== ' ') $out = $out . ' ';
            continue;
        }
        $out = $out . $text;
    }
    return $out;
}

function _aot_hl_color_index($id) {
    if ($id === T_COMMENT || $id === T_DOC_COMMENT) return 4;
    if ($id === T_CONSTANT_ENCAPSED_STRING || $id === T_ENCAPSED_AND_WHITESPACE
        || $id === T_START_HEREDOC || $id === T_END_HEREDOC) return 3;
    if ($id === T_VARIABLE || $id === T_LNUMBER || $id === T_DNUMBER
        || $id === T_STRING || $id === T_OPEN_TAG || $id === T_OPEN_TAG_WITH_ECHO
        || $id === T_CLOSE_TAG || $id === T_DIR || $id === T_FILE || $id === T_LINE
        || $id === T_CLASS_C || $id === T_FUNC_C || $id === T_METHOD_C
        || $id === T_NS_C) return 1;
    if ($id === T_INLINE_HTML) return 0;
    if ($id < 0) return ($id === -1) ? 2 : 0;
    return 2;
}
function _aot_hl_escape($text) {
    $out = '';
    $n = strlen($text);
    for ($i = 0; $i < $n; $i++) {
        $c = $text[$i];
        if ($c === '&') $out = $out . '&amp;';
        elseif ($c === '<') $out = $out . '&lt;';
        elseif ($c === '>') $out = $out . '&gt;';
        elseif ($c === ' ') $out = $out . '&nbsp;';
        elseif ($c === "\t") $out = $out . '&nbsp;&nbsp;&nbsp;&nbsp;';
        elseif ($c === "\n") $out = $out . '<br />';
        elseif ($c === "\r") { }
        else $out = $out . $c;
    }
    return $out;
}
function highlight_string($string, $return = false) {
    $src = '' . $string;
    $tokens = token_get_all($src);
    $colors = ['#000000', '#0000BB', '#007700', '#DD0000', '#FF8000'];
    $body = '';
    $last = 0;
    $tailHtml = false;
    foreach ($tokens as $tok) {
        if (is_array($tok)) {
            $id = $tok[0];
            $text = $tok[1];
        } else {
            $id = -1;
            $text = $tok;
        }
        $tailHtml = ($id === T_INLINE_HTML);
        if ($id === T_WHITESPACE) {
            $cls = $last;
        } else {
            $cls = _aot_hl_color_index($id);
        }
        if ($cls !== $last) {
            if ($last !== 0) $body = $body . '</span>';
            if ($cls !== 0) $body = $body . '<span style="color: ' . $colors[$cls] . '">';
            $last = $cls;
        }
        $body = $body . _aot_hl_escape($text);
    }
    if ($last !== 0) $body = $body . '</span>';
    if ($tailHtml) $html = '<code><span style="color: #000000">' . "\n" . $body . '</span>' . "\n</code>";
    else $html = '<code><span style="color: #000000">' . "\n" . $body . "\n</span>\n</code>";
    if ($return) return $html;
    echo $html;
    return true;
}
function highlight_file($filename, $return = false) {
    $src = file_get_contents($filename);
    if ($src === false) return false;
    return highlight_string($src, $return);
}

function uuid_create($uuid_type = 0) {
    $b = random_bytes(16);
    if (!is_string($b) || strlen($b) !== 16) return false;
    $b = substr($b, 0, 6) . chr((ord($b[6]) & 0x0F) | 0x40) . substr($b, 7, 1)
        . chr((ord($b[8]) & 0x3F) | 0x80) . substr($b, 9);
    $hex = bin2hex($b);
    return substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-' . substr($hex, 12, 4)
        . '-' . substr($hex, 16, 4) . '-' . substr($hex, 20, 12);
}
function uuid_is_valid($uuid) {
    $u = '' . $uuid;
    if (strlen($u) !== 36) return false;
    if ($u[8] !== '-' || $u[13] !== '-' || $u[18] !== '-' || $u[23] !== '-') return false;
    for ($i = 0; $i < 36; $i++) {
        if ($i === 8 || $i === 13 || $i === 18 || $i === 23) continue;
        $c = $u[$i];
        $o = ord($c);
        $ok = ($o >= 48 && $o <= 57) || ($o >= 65 && $o <= 70) || ($o >= 97 && $o <= 102);
        if (!$ok) return false;
    }
    return true;
}
function uuid_compare($a, $b) {
    $r = strcmp(strtolower('' . $a), strtolower('' . $b));
    if ($r < 0) return -1;
    if ($r > 0) return 1;
    return 0;
}



// ---------------------------------------------------------------------------
// AES-128/192/256 CBC/ECB/CTR implementation for openssl_encrypt/decrypt.
// ---------------------------------------------------------------------------
function _aot_x25519_fe_reduce($value) {
    for ($pass = 0; $pass < 32; $pass++) {
        for ($i = 0; $i < 15; $i++) {
            $carry = intdiv($value[$i], 65536);
            $value[$i] -= $carry * 65536;
            $value[$i + 1] += $carry;
        }
        $carry = intdiv($value[15], 32768);
        $value[15] -= $carry * 32768;
        $value[0] += $carry * 19;
        if ($carry === 0) break;
    }
    $geP = $value[15] > 32767;
    if ($value[15] === 32767) {
        for ($i = 14; $i >= 0; $i--) {
            $pLimb = $i === 0 ? 65517 : 65535;
            if ($value[$i] > $pLimb) { $geP = true; break; }
            if ($value[$i] < $pLimb) break;
            if ($i === 0) $geP = true;
        }
    }
    if ($geP) {
        $borrow = 0;
        for ($i = 0; $i < 16; $i++) {
            $pLimb = $i === 15 ? 32767 : ($i === 0 ? 65517 : 65535);
            $limb = $value[$i] - $pLimb - $borrow;
            if ($limb < 0) { $limb += 65536; $borrow = 1; }
            else $borrow = 0;
            $value[$i] = $limb;
        }
    }
    return $value;
}
function _aot_x25519_fe_add($left, $right) {
    $out = [];
    for ($i = 0; $i < 16; $i++) $out[$i] = $left[$i] + $right[$i];
    return _aot_x25519_fe_reduce($out);
}
function _aot_x25519_fe_sub($left, $right) {
    $out = [];
    $borrow = 0;
    for ($i = 0; $i < 16; $i++) {
        $pLimb = $i === 15 ? 32767 : ($i === 0 ? 65517 : 65535);
        $limb = $left[$i] + $pLimb - $right[$i] - $borrow;
        if ($limb < 0) { $limb += 65536; $borrow = 1; }
        else $borrow = 0;
        $out[$i] = $limb;
    }
    return _aot_x25519_fe_reduce($out);
}
function _aot_x25519_fe_mul($left, $right) {
    $product = array_fill(0, 31, 0);
    for ($i = 0; $i < 16; $i++) {
        for ($j = 0; $j < 16; $j++) $product[$i + $j] += $left[$i] * $right[$j];
    }
    for ($i = 30; $i >= 16; $i--) $product[$i - 16] += $product[$i] * 38;
    return _aot_x25519_fe_reduce(array_slice($product, 0, 16));
}
function _aot_x25519_fe_decode($bytes) {
    $bytes = substr($bytes . str_repeat("\0", 32), 0, 32);
    $bytes[31] = chr(ord($bytes[31]) & 127);
    $out = [];
    for ($i = 0; $i < 16; $i++) {
        $out[$i] = ord($bytes[$i * 2]) | (ord($bytes[$i * 2 + 1]) << 8);
    }
    $out[15] = $out[15] & 32767;
    return _aot_x25519_fe_reduce($out);
}
function _aot_x25519_fe_encode($value) {
    $value = _aot_x25519_fe_reduce($value);
    $out = '';
    for ($i = 0; $i < 16; $i++) {
        $out .= chr($value[$i] & 255) . chr(($value[$i] >> 8) & 255);
    }
    return $out;
}
function _aot_x25519_fe_cswap(&$left, &$right, $swap) {
    $mask = 0 - intval($swap);
    for ($i = 0; $i < 16; $i++) {
        $difference = ($left[$i] ^ $right[$i]) & $mask;
        $left[$i] = $left[$i] ^ $difference;
        $right[$i] = $right[$i] ^ $difference;
    }
}
function _aot_x25519_fe_inverse($value) {
    $result = array_fill(0, 16, 0);
    $result[0] = 1;
    for ($bit = 254; $bit >= 0; $bit--) {
        $result = _aot_x25519_fe_mul($result, $result);
        $set = $bit >= 8 || $bit === 0 || $bit === 1 || $bit === 3 ||
            $bit === 5 || $bit === 6 || $bit === 7;
        if ($set) $result = _aot_x25519_fe_mul($result, $value);
    }
    return $result;
}
function _aot_x25519($scalar, $uCoordinate) {
    if (!is_string($scalar) || strlen($scalar) !== 32 ||
        !is_string($uCoordinate) || strlen($uCoordinate) !== 32) return false;
    $scalar[0] = chr(ord($scalar[0]) & 248);
    $scalar[31] = chr((ord($scalar[31]) & 127) | 64);
    $x1 = _aot_x25519_fe_decode($uCoordinate);
    $x2 = array_fill(0, 16, 0);
    $x2[0] = 1;
    $z2 = array_fill(0, 16, 0);
    $x3 = $x1;
    $z3 = array_fill(0, 16, 0);
    $z3[0] = 1;
    $swap = 0;
    for ($bit = 254; $bit >= 0; $bit--) {
        $current = (ord($scalar[intdiv($bit, 8)]) >> ($bit % 8)) & 1;
        $swap = $swap ^ $current;
        _aot_x25519_fe_cswap($x2, $x3, $swap);
        _aot_x25519_fe_cswap($z2, $z3, $swap);
        $swap = $current;
        $a = _aot_x25519_fe_add($x2, $z2);
        $aa = _aot_x25519_fe_mul($a, $a);
        $b = _aot_x25519_fe_sub($x2, $z2);
        $bb = _aot_x25519_fe_mul($b, $b);
        $e = _aot_x25519_fe_sub($aa, $bb);
        $c = _aot_x25519_fe_add($x3, $z3);
        $d = _aot_x25519_fe_sub($x3, $z3);
        $da = _aot_x25519_fe_mul($d, $a);
        $cb = _aot_x25519_fe_mul($c, $b);
        $sum = _aot_x25519_fe_add($da, $cb);
        $difference = _aot_x25519_fe_sub($da, $cb);
        $x3 = _aot_x25519_fe_mul($sum, $sum);
        $difference = _aot_x25519_fe_mul($difference, $difference);
        $z3 = _aot_x25519_fe_mul($x1, $difference);
        $x2 = _aot_x25519_fe_mul($aa, $bb);
        $scaled = _aot_x25519_fe_mul($e, [121665, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        $z2 = _aot_x25519_fe_mul($e, _aot_x25519_fe_add($aa, $scaled));
    }
    _aot_x25519_fe_cswap($x2, $x3, $swap);
    _aot_x25519_fe_cswap($z2, $z3, $swap);
    $result = _aot_x25519_fe_encode(_aot_x25519_fe_mul($x2, _aot_x25519_fe_inverse($z2)));
    if ($result === str_repeat("\0", 32)) return false;
    return $result;
}
function _aot_rsa_digestinfo_name($hashAlgo) {
    if ($hashAlgo === 'sha1') return 1;
    if ($hashAlgo === 'sha256') return 7;
    if ($hashAlgo === 'sha384') return 8;
    if ($hashAlgo === 'sha512') return 9;
    return -1;
}
function _aot_rsa_pkcs1_sign($data, &$signature, $privateKey, $hashAlgo = 'sha256') {
    $di = _aot_rsa_digestinfo(_aot_rsa_digestinfo_name($hashAlgo));
    if (is_int($privateKey)) $privateKey = _aot_rsa_get_key($privateKey, 'private');
    if ($di === null || !is_array($privateKey) || !isset($privateKey['n'])) return false;
    $kbytes = strlen($privateKey['n']);
    $digest = hash($hashAlgo, $data, true);
    if (!is_string($digest)) return false;
    $em = _aot_rsa_pad_type1($di[1] . $digest, $kbytes);
    if ($em === null) return false;
    $expBytes = "\x00" . $privateKey['d'];
    $signature = _aot_rsa_powmod($em, $expBytes, $privateKey['n'], $kbytes);
    return is_string($signature) && strlen($signature) === $kbytes;
}
function _aot_rsa_pkcs1_verify($data, $signature, $publicKey, $hashAlgo = 'sha256') {
    $di = _aot_rsa_digestinfo(_aot_rsa_digestinfo_name($hashAlgo));
    if (is_int($publicKey)) $publicKey = _aot_rsa_get_key($publicKey, 'public');
    if ($di === null || !is_array($publicKey) || !isset($publicKey['n']) || !isset($publicKey['e'])) return false;
    $kbytes = strlen($publicKey['n']);
    if (!is_string($signature) || strlen($signature) !== $kbytes) return false;
    if (_aot_rsa_bytes_cmp($signature, $publicKey['n']) >= 0) return false;
    $digest = hash($hashAlgo, $data, true);
    if (!is_string($digest)) return false;
    $expected = _aot_rsa_pad_type1($di[1] . $digest, $kbytes);
    if ($expected === null) return false;
    return _aot_rsa_powmod($signature, $publicKey['e'], $publicKey['n'], $kbytes) === $expected;
}
function _aot_tls12_p_hash($secret, $seed, $len) {
    if (!is_string($secret) || !is_string($seed)) return false;
    $a = $seed;
    $out = '';
    while (strlen($out) < $len) {
        $a = hash_hmac('sha256', $a, $secret, true);
        if (!is_string($a)) return false;
        $out = $out . hash_hmac('sha256', $a . $seed, $secret, true);
    }
    return substr($out, 0, $len);
}
function _aot_tls12_prf($secret, $label, $seed, $len) {
    return _aot_tls12_p_hash($secret, $label . $seed, $len);
}
function _aot_tls12_seal($key, $iv, $seq, $type, $plaintext) {
    if (!is_string($key) || strlen($key) !== 16 || !is_string($iv) || strlen($iv) !== 4) return false;
    $exp = _aot_aes_expand($key);
    $rk = $exp[0];
    $nr = $exp[1];
    $seqBytes = _aot_tls13_sequence_bytes($seq);
    if ($seqBytes === false) return false;
    $gcmIv = $iv . $seqBytes;
    $aad = $seqBytes . chr($type) . "\x03\x03" . _aot_tls13_u16(strlen($plaintext));
    $ct = _aot_aes_gcm_crypt($plaintext, $rk, $nr, $gcmIv);
    $tag = substr(_aot_aes_gcm_tag($rk, $nr, $gcmIv, $aad, $ct), 0, 16);
    return chr($type) . "\x03\x03" . _aot_tls13_u16(8 + strlen($ct) + 16) . $seqBytes . $ct . $tag;
}
function _aot_tls12_open($key, $iv, $seq, $record) {
    if (!is_string($key) || strlen($key) !== 16 || !is_string($iv) || strlen($iv) !== 4) return false;
    if (!is_string($record) || strlen($record) < 5 + 8 + 16) return false;
    $type = ord($record[0]);
    $len = _aot_tls13_read_u16($record, 3);
    if ($len === false || 5 + $len !== strlen($record) || $len < 24) return false;
    $explicit = substr($record, 5, 8);
    $ct = substr($record, 13, $len - 24);
    $tag = substr($record, strlen($record) - 16);
    $exp = _aot_aes_expand($key);
    $rk = $exp[0];
    $nr = $exp[1];
    $gcmIv = $iv . $explicit;
    $aad = _aot_tls13_sequence_bytes($seq) . chr($type) . "\x03\x03" . _aot_tls13_u16(strlen($ct));
    $expected = substr(_aot_aes_gcm_tag($rk, $nr, $gcmIv, $aad, $ct), 0, 16);
    if (!hash_equals($expected, $tag)) return false;
    return ['type' => $type, 'data' => _aot_aes_gcm_crypt($ct, $rk, $nr, $gcmIv)];
}
function _aot_tls13_sequence_bytes($sequence) {
    if (!is_int($sequence) || $sequence < 0) return false;
    $high = intdiv($sequence, 4294967296);
    $low = $sequence % 4294967296;
    return chr(intdiv($high, 16777216) & 255) .
        chr(intdiv($high, 65536) & 255) . chr(intdiv($high, 256) & 255) . chr($high & 255) .
        chr(intdiv($low, 16777216) & 255) .
        chr(intdiv($low, 65536) & 255) . chr(intdiv($low, 256) & 255) . chr($low & 255);
}
function _aot_tls13_nonce($iv, $sequence) {
    if (!is_string($iv) || strlen($iv) !== 12) return false;
    $seqBytes = _aot_tls13_sequence_bytes($sequence);
    if ($seqBytes === false) return false;
    $padded = str_repeat("\0", 4) . $seqBytes;
    $nonce = '';
    for ($i = 0; $i < 12; $i++) $nonce .= chr(ord($iv[$i]) ^ ord($padded[$i]));
    return $nonce;
}
function _aot_tls13_hkdf_expand_label($secret, $label, $context, $length) {
    if (!is_string($secret) || strlen($secret) !== 32 ||
        !is_string($label) || !is_string($context) ||
        !is_int($length) || $length < 0 || $length > 255 * 32) return false;
    $fullLabel = 'tls13 ' . $label;
    if (strlen($fullLabel) > 255 || strlen($context) > 255 || $length > 65535) return false;
    $info = chr(intdiv($length, 256)) . chr($length % 256) .
        chr(strlen($fullLabel)) . $fullLabel . chr(strlen($context)) . $context;
    $blocks = intdiv($length + 31, 32);
    $output = '';
    $previous = '';
    for ($i = 1; $i <= $blocks; $i++) {
        $previous = hash_hmac('sha256', $previous . $info . chr($i), $secret, true);
        if (!is_string($previous) || strlen($previous) !== 32) return false;
        $output .= $previous;
    }
    return substr($output, 0, $length);
}
function _aot_tls13_hkdf_extract($salt, $inputKeyMaterial) {
    if (!is_string($salt) || !is_string($inputKeyMaterial)) return false;
    if ($salt === '') $salt = str_repeat("\0", 32);
    $secret = hash_hmac('sha256', $inputKeyMaterial, $salt, true);
    return is_string($secret) && strlen($secret) === 32 ? $secret : false;
}
function _aot_tls13_derive_secret($secret, $label, $transcriptHash) {
    if (!is_string($secret) || strlen($secret) !== 32 ||
        !is_string($transcriptHash) || strlen($transcriptHash) !== 32) return false;
    return _aot_tls13_hkdf_expand_label($secret, $label, $transcriptHash, 32);
}
function _aot_tls13_traffic_keys($trafficSecret) {
    if (!is_string($trafficSecret) || strlen($trafficSecret) !== 32) return false;
    $key = _aot_tls13_hkdf_expand_label($trafficSecret, 'key', '', 16);
    $iv = _aot_tls13_hkdf_expand_label($trafficSecret, 'iv', '', 12);
    if (!is_string($key) || !is_string($iv)) return false;
    return ['key' => $key, 'iv' => $iv];
}
function _aot_tls13_u16($value) {
    if (!is_int($value) || $value < 0 || $value > 65535) return false;
    return chr(intdiv($value, 256)) . chr($value % 256);
}
function _aot_tls13_u24($value) {
    if (!is_int($value) || $value < 0 || $value > 16777215) return false;
    return chr(intdiv($value, 65536)) .
        chr(intdiv($value, 256) % 256) . chr($value % 256);
}
function _aot_tls13_extension($type, $data) {
    if (!is_string($data) || strlen($data) > 65535) return false;
    $typeBytes = _aot_tls13_u16($type);
    $lengthBytes = _aot_tls13_u16(strlen($data));
    if ($typeBytes === false || $lengthBytes === false) return false;
    return $typeBytes . $lengthBytes . $data;
}
function _aot_tls13_frame_handshake($type, $body) {
    if (!is_int($type) || $type < 0 || $type > 255 ||
        !is_string($body) || strlen($body) > 16777215) return false;
    $lengthBytes = _aot_tls13_u24(strlen($body));
    if ($lengthBytes === false) return false;
    return chr($type) . $lengthBytes . $body;
}
function _aot_tls13_normalize_host($host) {
    if (!is_string($host)) return '';
    if (strlen($host) >= 2 && $host[0] === '[' && substr($host, -1) === ']') {
        return substr($host, 1, strlen($host) - 2);
    }
    return $host;
}
function _aot_tls13_valid_server_name($serverName) {
    if (!is_string($serverName) || $serverName === '' || strlen($serverName) > 253) return false;
    $labels = explode('.', $serverName);
    foreach ($labels as $label) {
        $length = strlen($label);
        if ($length < 1 || $length > 63 || $label[0] === '-' || $label[$length - 1] === '-') return false;
        for ($i = 0; $i < $length; $i++) {
            $byte = ord($label[$i]);
            $alpha = ($byte >= 65 && $byte <= 90) || ($byte >= 97 && $byte <= 122);
            $digit = $byte >= 48 && $byte <= 57;
            if (!$alpha && !$digit && $byte !== 45) return false;
        }
    }
    return true;
}
function _aot_tls13_build_client_hello($serverName, $clientRandom, $sessionId, $privateKey) {
    if (!is_string($clientRandom) || strlen($clientRandom) !== 32 ||
        !is_string($sessionId) || strlen($sessionId) > 32 ||
        !is_string($privateKey) || strlen($privateKey) !== 32) return false;
    if ($serverName !== '' && !_aot_tls13_valid_server_name($serverName)) return false;
    $basePoint = "\x09" . str_repeat("\0", 31);
    $publicKey = _aot_x25519($privateKey, $basePoint);
    if (!is_string($publicKey) || strlen($publicKey) !== 32) return false;
    $extensions = '';
    if ($serverName !== '') {
        $nameLength = strlen($serverName);
        $serverNameData = _aot_tls13_u16($nameLength + 3) .
            "\0" . _aot_tls13_u16($nameLength) . $serverName;
        $extensions .= _aot_tls13_extension(0, $serverNameData);
    }
    $extensions .= _aot_tls13_extension(10, "\0\x02\x00\x1d");
    $extensions .= _aot_tls13_extension(13, "\x00\x06\x08\x04\x04\x03\x05\x03");
    $extensions .= _aot_tls13_extension(43, "\x02\x03\x04");
    $keyShareData = "\0\x24\x00\x1d\x00\x20" . $publicKey;
    $extensions .= _aot_tls13_extension(51, $keyShareData);
    $extensionsLength = _aot_tls13_u16(strlen($extensions));
    if ($extensionsLength === false) return false;
    $body = "\x03\x03" . $clientRandom . chr(strlen($sessionId)) . $sessionId .
        "\0\x02\x13\x01\x01\0" . $extensionsLength . $extensions;
    $message = _aot_tls13_frame_handshake(1, $body);
    if ($message === false) return false;
    return [
        'message' => $message,
        'random' => $clientRandom,
        'session_id' => $sessionId,
        'private_key' => $privateKey,
        'public_key' => $publicKey,
    ];
}
function _aot_tls13_read_u16($bytes, $offset) {
    if (!is_string($bytes) || !is_int($offset) || $offset < 0 ||
        $offset + 2 > strlen($bytes)) return false;
    return (ord($bytes[$offset]) << 8) | ord($bytes[$offset + 1]);
}
function _aot_tls13_parse_server_hello($message, $expectedSessionId) {
    if (!is_string($message) || !is_string($expectedSessionId) ||
        strlen($expectedSessionId) > 32 || strlen($message) < 4 + 40 ||
        ord($message[0]) !== 2) return false;
    $bodyLength = (ord($message[1]) << 16) | (ord($message[2]) << 8) | ord($message[3]);
    if ($bodyLength !== strlen($message) - 4 || substr($message, 4, 2) !== "\x03\x03") return false;
    $serverRandom = substr($message, 6, 32);
    $helloRetryRequestRandom = hex2bin('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c');
    if ($serverRandom === $helloRetryRequestRandom) return false;
    $offset = 38;
    $sessionLength = ord($message[$offset]);
    $offset++;
    if ($sessionLength > 32 || $offset + $sessionLength + 5 > strlen($message)) return false;
    $sessionId = substr($message, $offset, $sessionLength);
    $offset += $sessionLength;
    if ($sessionId !== $expectedSessionId) return false;
    $cipherSuite = _aot_tls13_read_u16($message, $offset);
    if ($cipherSuite !== 0x1301) return false;
    $offset += 2;
    if (ord($message[$offset]) !== 0) return false;
    $offset++;
    $extensionsLength = _aot_tls13_read_u16($message, $offset);
    $offset += 2;
    if ($extensionsLength === false || $offset + $extensionsLength !== strlen($message)) return false;
    $extensionsEnd = $offset + $extensionsLength;
    $seen = [];
    $versionSeen = false;
    $keyShare = false;
    $pskSelected = false;
    $earlySeen = false;
    while ($offset < $extensionsEnd) {
        if ($offset + 4 > $extensionsEnd) return false;
        $extensionType = _aot_tls13_read_u16($message, $offset);
        $extensionLength = _aot_tls13_read_u16($message, $offset + 2);
        $offset += 4;
        if ($extensionLength === false || $offset + $extensionLength > $extensionsEnd ||
            array_key_exists($extensionType, $seen)) return false;
        $seen[$extensionType] = true;
        $extensionData = substr($message, $offset, $extensionLength);
        if ($extensionType === 43) {
            if ($extensionData !== "\x03\x04") return false;
            $versionSeen = true;
        } elseif ($extensionType === 51) {
            if ($extensionLength !== 36 ||
                _aot_tls13_read_u16($extensionData, 0) !== 29 ||
                _aot_tls13_read_u16($extensionData, 2) !== 32) return false;
            $keyShare = substr($extensionData, 4, 32);
        } elseif ($extensionType === 41) {
            if ($extensionData !== "\x00\x00") return false;
            $pskSelected = true;
        } elseif ($extensionType === 42) {
            if ($extensionLength !== 0) return false;
            $earlySeen = true;
        } else {
            return false;
        }
        $offset += $extensionLength;
    }
    if (!$versionSeen || $keyShare === false || ($earlySeen && !$pskSelected)) return false;
    return [
        'random' => $serverRandom,
        'session_id' => $sessionId,
        'cipher_suite' => $cipherSuite,
        'key_share' => $keyShare,
        'psk_selected' => $pskSelected,
    ];
}
function _aot_tls13_server_handshake_keys($clientHello, $serverHelloMessage) {
    if (!is_array($clientHello) ||
        !isset($clientHello['message'], $clientHello['session_id'], $clientHello['private_key']) ||
        !is_string($clientHello['message']) ||
        !is_string($clientHello['session_id']) ||
        !is_string($clientHello['private_key']) || strlen($clientHello['private_key']) !== 32) return false;
    $serverHello = _aot_tls13_parse_server_hello($serverHelloMessage, $clientHello['session_id']);
    if ($serverHello === false) return false;
    $sharedSecret = _aot_x25519($clientHello['private_key'], $serverHello['key_share']);
    if (!is_string($sharedSecret) || strlen($sharedSecret) !== 32 ||
        hash_equals($sharedSecret, str_repeat("\0", 32))) return false;
    $emptyHash = hash('sha256', '', true);
    $transcriptHash = hash('sha256', $clientHello['message'] . $serverHelloMessage, true);
    if (!is_string($emptyHash) || strlen($emptyHash) !== 32 ||
        !is_string($transcriptHash) || strlen($transcriptHash) !== 32) return false;
    $earlySecret = _aot_tls13_hkdf_extract(str_repeat("\0", 32), str_repeat("\0", 32));
    if ($earlySecret === false) return false;
    $derivedSecret = _aot_tls13_derive_secret($earlySecret, 'derived', $emptyHash);
    if ($derivedSecret === false) return false;
    $handshakeSecret = _aot_tls13_hkdf_extract($derivedSecret, $sharedSecret);
    if ($handshakeSecret === false) return false;
    $clientTrafficSecret = _aot_tls13_derive_secret($handshakeSecret, 'c hs traffic', $transcriptHash);
    $serverTrafficSecret = _aot_tls13_derive_secret($handshakeSecret, 's hs traffic', $transcriptHash);
    if ($clientTrafficSecret === false || $serverTrafficSecret === false) return false;
    $clientKeys = _aot_tls13_traffic_keys($clientTrafficSecret);
    $serverKeys = _aot_tls13_traffic_keys($serverTrafficSecret);
    if ($clientKeys === false || $serverKeys === false) return false;
    return [
        'server_hello' => $serverHello,
        'shared_secret' => $sharedSecret,
        'transcript_hash' => $transcriptHash,
        'handshake_secret' => $handshakeSecret,
        'client_traffic_secret' => $clientTrafficSecret,
        'server_traffic_secret' => $serverTrafficSecret,
        'client_keys' => $clientKeys,
        'server_keys' => $serverKeys,
    ];
}
function _aot_tls13_finished_verify_data($trafficSecret, $transcriptHash) {
    if (!is_string($trafficSecret) || strlen($trafficSecret) !== 32 ||
        !is_string($transcriptHash) || strlen($transcriptHash) !== 32) return false;
    $finishedKey = _aot_tls13_hkdf_expand_label($trafficSecret, 'finished', '', 32);
    if ($finishedKey === false) return false;
    $verifyData = hash_hmac('sha256', $transcriptHash, $finishedKey, true);
    return is_string($verifyData) && strlen($verifyData) === 32 ? $verifyData : false;
}
function _aot_tls13_verify_finished($trafficSecret, $transcriptHash, $verifyData) {
    if (!is_string($verifyData) || strlen($verifyData) !== 32) return false;
    $expected = _aot_tls13_finished_verify_data($trafficSecret, $transcriptHash);
    return is_string($expected) && hash_equals($expected, $verifyData);
}
function _aot_tls13_application_keys($handshakeSecret, $transcriptHash) {
    if (!is_string($handshakeSecret) || strlen($handshakeSecret) !== 32 ||
        !is_string($transcriptHash) || strlen($transcriptHash) !== 32) return false;
    $emptyHash = hash('sha256', '', true);
    if (!is_string($emptyHash) || strlen($emptyHash) !== 32) return false;
    $derivedSecret = _aot_tls13_derive_secret($handshakeSecret, 'derived', $emptyHash);
    if ($derivedSecret === false) return false;
    $masterSecret = _aot_tls13_hkdf_extract($derivedSecret, str_repeat("\0", 32));
    if ($masterSecret === false) return false;
    $clientTrafficSecret = _aot_tls13_derive_secret($masterSecret, 'c ap traffic', $transcriptHash);
    $serverTrafficSecret = _aot_tls13_derive_secret($masterSecret, 's ap traffic', $transcriptHash);
    if ($clientTrafficSecret === false || $serverTrafficSecret === false) return false;
    $clientKeys = _aot_tls13_traffic_keys($clientTrafficSecret);
    $serverKeys = _aot_tls13_traffic_keys($serverTrafficSecret);
    if ($clientKeys === false || $serverKeys === false) return false;
    return [
        'master_secret' => $masterSecret,
        'client_traffic_secret' => $clientTrafficSecret,
        'server_traffic_secret' => $serverTrafficSecret,
        'client_keys' => $clientKeys,
        'server_keys' => $serverKeys,
    ];
}
function _aot_tls13_record_buffer_feed($buffer, $chunk) {
    if (!is_string($buffer) || !is_string($chunk) || strlen($buffer) > 131072) return false;
    $pending = $buffer . $chunk;
    $total = strlen($pending);
    $offset = 0;
    $records = [];
    while ($total - $offset >= 5) {
        $type = ord($pending[$offset]);
        $major = ord($pending[$offset + 1]);
        $minor = ord($pending[$offset + 2]);
        $length = (ord($pending[$offset + 3]) << 8) | ord($pending[$offset + 4]);
        if ($type < 20 || $type > 23 || $major !== 3 ||
            $minor < 1 || $minor > 3 ||
            $length > ($type === 23 ? 16640 : 16384)) return false;
        $recordLength = 5 + $length;
        if ($total - $offset < $recordLength) break;
        $records[] = substr($pending, $offset, $recordLength);
        $offset += $recordLength;
    }
    $remaining = substr($pending, $offset);
    if (strlen($remaining) > 16644) return false;
    return ['records' => $records, 'buffer' => $remaining];
}
function _aot_tls13_handshake_buffer_feed($buffer, $chunk) {
    // A handshake message has a one-byte type and a three-byte body length.
    // The 24-bit length is the protocol maximum; messages may span records.
    if (!is_string($buffer) || !is_string($chunk) || strlen($buffer) > 16777219) return false;
    $pending = $buffer . $chunk;
    $total = strlen($pending);
    $offset = 0;
    $messages = [];
    while ($total - $offset >= 4) {
        $length = (ord($pending[$offset + 1]) << 16) |
            (ord($pending[$offset + 2]) << 8) | ord($pending[$offset + 3]);
        $messageLength = 4 + $length;
        if ($total - $offset < $messageLength) break;
        $messages[] = substr($pending, $offset, $messageLength);
        $offset += $messageLength;
    }
    $remaining = substr($pending, $offset);
    if (strlen($remaining) > 16777219) return false;
    return ['messages' => $messages, 'buffer' => $remaining];
}
function _aot_tls13_record_seal($key, $iv, $sequence, $contentType, $content, $padding = 0) {
    if (!is_string($key) || strlen($key) !== 16 ||
        !is_int($contentType) || $contentType < 20 || $contentType > 23 ||
        !is_string($content) || strlen($content) > 16384 ||
        !is_int($padding) || $padding < 0 || $padding > 16623) return false;
    $nonce = _aot_tls13_nonce($iv, $sequence);
    if ($nonce === false) return false;
    $inner = $content . chr($contentType) . str_repeat("\0", $padding);
    $encryptedLength = strlen($inner) + 16;
    if ($encryptedLength > 16640) return false;
    $header = "\x17\x03\x03" . chr(intdiv($encryptedLength, 256)) . chr($encryptedLength % 256);
    $expanded = _aot_aes_expand($key);
    $ciphertext = _aot_aes_gcm_crypt($inner, $expanded[0], $expanded[1], $nonce);
    $tag = _aot_aes_gcm_tag($expanded[0], $expanded[1], $nonce, $header, $ciphertext);
    return $header . $ciphertext . $tag;
}
function _aot_tls13_record_open($key, $iv, $sequence, $record) {
    if (!is_string($key) || strlen($key) !== 16 ||
        !is_string($record) || strlen($record) < 22 || strlen($record) > 16645 ||
        ord($record[0]) !== 23 || ord($record[1]) !== 3 || ord($record[2]) !== 3) return false;
    $encryptedLength = (ord($record[3]) << 8) | ord($record[4]);
    if ($encryptedLength < 17 || $encryptedLength > 16640 ||
        strlen($record) !== $encryptedLength + 5) return false;
    $nonce = _aot_tls13_nonce($iv, $sequence);
    if ($nonce === false) return false;
    $header = substr($record, 0, 5);
    $ciphertextLength = $encryptedLength - 16;
    $ciphertext = substr($record, 5, $ciphertextLength);
    $tag = substr($record, 5 + $ciphertextLength, 16);
    $expanded = _aot_aes_expand($key);
    $expectedTag = _aot_aes_gcm_tag($expanded[0], $expanded[1], $nonce, $header, $ciphertext);
    if (!hash_equals($expectedTag, $tag)) return false;
    $inner = _aot_aes_gcm_crypt($ciphertext, $expanded[0], $expanded[1], $nonce);
    if ($inner === '') return false;
    $last = strlen($inner) - 1;
    while ($last >= 0 && ord($inner[$last]) === 0) $last--;
    if ($last < 0) return false;
    $contentType = ord($inner[$last]);
    $padding = strlen($inner) - $last - 1;
    if ($contentType < 20 || $contentType > 23 || $last > 16384) return false;
    return ['type' => $contentType, 'data' => substr($inner, 0, $last)];
}

// ---------------------------------------------------------------------------
// TLS 1.3 protocol state machine (RFC 8446), built on the primitives above.
// A connection state is a plain array so that every stage can also be tested
// without a live socket.  Application I/O goes through _aot_tls13_read /
// _aot_tls13_write; see stream_socket_enable_crypto() for the integration.
// ---------------------------------------------------------------------------
function _aot_tls13_state_init($fd, $role, $opts = []) {
    if (!is_int($fd) || ($role !== 'client' && $role !== 'server')) return false;
    if (!is_array($opts)) $opts = [];
    $timeout = isset($opts['timeout_ms']) ? intval($opts['timeout_ms']) : 30000;
    if ($timeout < 100) $timeout = 30000;
    return [
        'fd' => $fd, 'role' => $role, 'state' => 'handshake', 'error' => '',
        'version' => isset($opts['version']) ? '' . $opts['version'] : '1.3',
        'tls12_read' => null, 'tls12_write' => null, 'ccs_received' => false,
        'master_secret' => '', 'pre_master_secret' => '', 'cipher_suite' => 0,
        'tls12_resumed' => false, 'tls12_session_key' => '',
        'timeout_ms' => $timeout, 'hostname' => isset($opts['hostname']) ? _aot_tls13_normalize_host('' . $opts['hostname']) : '',
        'verify_peer' => isset($opts['verify_peer']) ? (bool) $opts['verify_peer'] : true,
        'verify_peer_name' => isset($opts['verify_peer_name']) ? (bool) $opts['verify_peer_name'] : true,
        'anchors' => isset($opts['anchors']) && is_array($opts['anchors']) ? $opts['anchors'] : [],
        'local_cert' => isset($opts['local_cert']) ? '' . $opts['local_cert'] : '',
        'local_pk' => isset($opts['local_pk']) ? '' . $opts['local_pk'] : '',
        'now' => isset($opts['now']) ? intval($opts['now']) : time(),
        'transcript' => '', 'record_buf' => '', 'handshake_buf' => '',
        'app_buf' => '', 'read_keys' => null, 'write_keys' => null,
        'read_ap_secret' => '', 'write_ap_secret' => '',
        'handshake_secret' => '', 'c_hs_secret' => '', 's_hs_secret' => '',
        'c_ap_secret' => '', 's_ap_secret' => '', 'resumption_master_secret' => '',
        'psk' => '', 'psk_nonce' => '', 'psk_selected' => false,
        'early_data' => isset($opts['early_data']) ? '' . $opts['early_data'] : '',
        'max_early_data_size' => isset($opts['max_early_data_size']) ? intval($opts['max_early_data_size']) : 0,
        'early_read_keys' => null, 'early_data_recv' => '', 'early_data_accepted' => false,
        'session_key' => isset($opts['session_key']) ? '' . $opts['session_key'] : '',
        'debug' => isset($opts['debug']) ? (bool) $opts['debug'] : false,
        'verify_revocation' => isset($opts['verify_revocation']) ? (bool) $opts['verify_revocation'] : false,
        'ocsp_stapling' => isset($opts['ocsp_stapling']) ? (bool) $opts['ocsp_stapling'] : false,
        'ocsp_response' => isset($opts['ocsp_response']) ? '' . $opts['ocsp_response'] : '',
        'stapled_ocsp' => '',
        'alpn' => '', 'alpn_offer' => isset($opts['alpn_offer']) ? '' . $opts['alpn_offer'] : '',
        'client_hello' => null, 'client_random' => '', 'server_random' => '',
        'session_id' => '', 'client_key' => '', 'server_key' => '',
        'client_share' => '', 'server_share' => '', 'cookie' => '',
        'peer_cert' => '', 'peer_leaf_pub' => '',
        'verify_client' => isset($opts['verify_client']) ? (bool) $opts['verify_client'] : false,
        'client_cert_requested' => false, 'client_cert_presented' => false,
        'client_leaf_pub' => '', 'client_leaf_cert' => '',
        'sent_client_finished' => false, 'got_server_finished' => false,
        'got_client_finished' => false, 'closed' => false,
    ];
}
function _aot_tls13_transcript_hash($st) {
    return hash('sha256', isset($st['transcript']) ? $st['transcript'] : '', true);
}
function _aot_tls13_send_raw($fd, $data, $timeout) {
    $total = strlen($data);
    $sent = 0;
    while ($sent < $total) {
        $n = __aot_sock_send($fd, substr($data, $sent));
        if ($n === false || $n <= 0) return false;
        $sent = $sent + $n;
    }
    return true;
}
function _aot_tls13_send_record($st, $type, $data, $encrypted, &$err) {
    $fd = $st['fd'];
    if (isset($st['version']) && $st['version'] === '1.2') {
        if ($encrypted) {
            $keys = isset($st['tls12_write']) ? $st['tls12_write'] : null;
            if (!is_array($keys)) { $err = 'tls: no write keys'; return false; }
            $record = _aot_tls12_seal($keys['key'], $keys['iv'], $keys['seq'], $type, $data);
            if ($record === false) { $err = 'tls: seal failed'; return false; }
            $keys['seq'] = $keys['seq'] + 1;
            $st['tls12_write'] = $keys;
        } else {
            if (strlen($data) > 16384) { $err = 'tls: plaintext record too large'; return false; }
            $record = chr($type) . "\x03\x03" . _aot_tls13_u16(strlen($data)) . $data;
        }
        if (!_aot_tls13_send_raw($fd, $record, $st['timeout_ms'])) { $err = 'tls: send failed'; return false; }
        return $st;
    }
    if ($encrypted) {
        $keys = $st['write_keys'];
        if (!is_array($keys)) { $err = 'tls: no write keys'; return false; }
        $record = _aot_tls13_record_seal($keys['key'], $keys['iv'], $keys['seq'], $type, $data, 0);
        if ($record === false) { $err = 'tls: seal failed'; return false; }
        $keys['seq'] = $keys['seq'] + 1;
        $st['write_keys'] = $keys;
    } else {
        $len = _aot_tls13_u16(strlen($data));
        if ($len === false || strlen($data) > 16384) { $err = 'tls: plaintext record too large'; return false; }
        $record = chr($type) . "\x03\x01" . $len . $data;
    }
    if (!_aot_tls13_send_raw($fd, $record, $st['timeout_ms'])) { $err = 'tls: send failed'; return false; }
    return $st;
}
function _aot_tls12_recv_record($st, &$err) {
    for ($attempt = 0; $attempt < 64; $attempt++) {
        $feed = _aot_tls13_record_buffer_feed($st['record_buf'], '');
        if ($feed === false) { $err = 'tls: malformed record framing'; return false; }
        $st['record_buf'] = $feed['buffer'];
        if (count($feed['records']) > 0) {
            $record = $feed['records'][0];
            $rest = '';
            for ($i = 1; $i < count($feed['records']); $i++) $rest = $rest . $feed['records'][$i];
            $st['record_buf'] = $rest . $st['record_buf'];
            $type = ord($record[0]);
            if ($type === 20) {
                if (strlen(substr($record, 5)) < 1 || ord($record[5]) !== 1) {
                    $err = 'tls: invalid ChangeCipherSpec'; return false;
                }
                $st['ccs_received'] = true;
                if ($st['pre_master_secret'] !== '' && $st['master_secret'] === '') {
                    if (!_aot_tls12_derive_keys($st, $st['pre_master_secret'])) {
                        $err = 'tls: key derivation failed'; return false;
                    }
                }
                continue;
            }
            if ($type === 21) {
                $data = substr($record, 5);
                if (strlen($data) < 2) { $err = 'tls: truncated alert'; return false; }
                $desc = ord($data[1]);
                $st['closed'] = true;
                $err = $desc === 0 ? 'tls: close_notify' : 'tls: fatal alert ' . $desc;
                return ['state' => $st, 'type' => 0, 'data' => ''];
            }
            if ($type === 23 || ($type === 22 && $st['ccs_received'])) {
                $keys = isset($st['tls12_read']) ? $st['tls12_read'] : null;
                if (!is_array($keys)) { $err = 'tls: unexpected encrypted record'; return false; }
                $opened = _aot_tls12_open($keys['key'], $keys['iv'], $keys['seq'], $record);
                if ($opened === false) { $err = 'tls: record authentication failed'; return false; }
                $keys['seq'] = $keys['seq'] + 1;
                $st['tls12_read'] = $keys;
                if ($opened['type'] === 21) {
                    $data = $opened['data'];
                    if (strlen($data) < 2) { $err = 'tls: truncated alert'; return false; }
                    $desc = ord($data[1]);
                    $st['closed'] = true;
                    $err = $desc === 0 ? 'tls: close_notify' : 'tls: fatal alert ' . $desc;
                    return ['state' => $st, 'type' => 0, 'data' => ''];
                }
                return ['state' => $st, 'type' => $opened['type'], 'data' => $opened['data']];
            }
            if ($type === 22 && !$st['ccs_received']) return ['state' => $st, 'type' => 22, 'data' => substr($record, 5)];
            $err = 'tls: unexpected record type ' . $type;
            return false;
        }
        $ready = __aot_sock_poll($st['fd'], $st['timeout_ms']);
        if ($ready !== 1) { $err = 'tls: read timed out or poll failed'; return false; }
        $chunk = __aot_sock_recv($st['fd'], 16384);
        if ($chunk === false || $chunk === '') { $err = 'tls: peer closed connection'; return false; }
        $st['record_buf'] = $st['record_buf'] . $chunk;
    }
    $err = 'tls: too many control records';
    return false;
}
function _aot_tls13_recv_record($st, &$err) {
    if (isset($st['version']) && $st['version'] === '1.2') return _aot_tls12_recv_record($st, $err);
    $fd = $st['fd'];
    $timeout = $st['timeout_ms'];
    for ($attempt = 0; $attempt < 64; $attempt++) {
        $feed = _aot_tls13_record_buffer_feed($st['record_buf'], '');
        if ($feed === false) { $err = 'tls: malformed record framing'; return false; }
        $st['record_buf'] = $feed['buffer'];
        if (count($feed['records']) > 0) {
            $record = $feed['records'][0];
            $rest = '';
            for ($i = 1; $i < count($feed['records']); $i++) $rest = $rest . $feed['records'][$i];
            $st['record_buf'] = $rest . $st['record_buf'];
            $type = ord($record[0]);
            if ($type === 20) continue; // ChangeCipherSpec is a no-op in TLS 1.3
            if ($type === 23) {
                $keys = $st['read_keys'];
                if (!is_array($keys)) { $err = 'tls: unexpected encrypted record'; return false; }
                $opened = _aot_tls13_record_open($keys['key'], $keys['iv'], $keys['seq'], $record);
                $usedEarly = false;
                if ($opened === false && is_array($st['early_read_keys'])) {
                    $ek = $st['early_read_keys'];
                    $maybe = _aot_tls13_record_open($ek['key'], $ek['iv'], $ek['seq'], $record);
                    if ($maybe !== false) {
                        $opened = $maybe;
                        $ek['seq'] = $ek['seq'] + 1;
                        $st['early_read_keys'] = $ek;
                        $usedEarly = true;
                    }
                }
                if ($opened === false) { $err = 'tls: record authentication failed'; return false; }
                if ($usedEarly) {
                    if ($opened['type'] === 23) {
                        $st['early_data_recv'] = $st['early_data_recv'] . $opened['data'];
                        continue;
                    }
                    if ($opened['type'] === 21) {
                        $st['closed'] = true;
                        $err = 'tls: fatal alert ' . ord(substr($opened['data'], 1, 1));
                        return ['state' => $st, 'type' => 0, 'data' => ''];
                    }
                    $err = 'tls: unexpected early data record';
                    return false;
                }
                $st['early_read_keys'] = null;
                $keys['seq'] = $keys['seq'] + 1;
                $st['read_keys'] = $keys;
                $type = $opened['type'];
                $data = $opened['data'];
                if ($type === 21) {
                    if (strlen($data) < 2) { $err = 'tls: truncated alert'; return false; }
                    $desc = ord($data[1]);
                    if (ord($data[0]) === 2 || $desc === 0) {
                        $st['closed'] = true;
                        $err = $desc === 0 ? 'tls: close_notify' : 'tls: fatal alert ' . $desc;
                        return ['state' => $st, 'type' => 0, 'data' => ''];
                    }
                    continue;
                }
                return ['state' => $st, 'type' => $type, 'data' => $data];
            }
            if ($type === 21) {
                $data = substr($record, 5);
                if (strlen($data) < 2) { $err = 'tls: truncated alert'; return false; }
                $desc = ord($data[1]);
                $st['closed'] = true;
                $err = $desc === 0 ? 'tls: close_notify' : 'tls: fatal alert ' . $desc;
                return ['state' => $st, 'type' => 0, 'data' => ''];
            }
            if ($type === 22) {
                return ['state' => $st, 'type' => 22, 'data' => substr($record, 5)];
            }
            $err = 'tls: unexpected record type ' . $type;
            return false;
        }
        $ready = __aot_sock_poll($fd, $timeout);
        if ($ready !== 1) { $err = 'tls: read timed out or poll failed'; return false; }
        $chunk = __aot_sock_recv($fd, 16384);
        if ($chunk === false || $chunk === '') { $err = 'tls: peer closed connection'; return false; }
        $st['record_buf'] = $st['record_buf'] . $chunk;
    }
    $err = 'tls: too many control records';
    return false;
}
function _aot_tls13_next_handshake($st, &$err) {
    for ($attempt = 0; $attempt < 64; $attempt++) {
        $feed = _aot_tls13_handshake_buffer_feed($st['handshake_buf'], '');
        if ($feed === false) { $err = 'tls: malformed handshake framing'; return false; }
        $st['handshake_buf'] = $feed['buffer'];
        if (count($feed['messages']) > 0) {
            $msg = $feed['messages'][0];
            $rest = '';
            for ($i = 1; $i < count($feed['messages']); $i++) $rest = $rest . $feed['messages'][$i];
            $st['handshake_buf'] = $rest . $st['handshake_buf'];
            return ['state' => $st, 'message' => $msg, 'type' => ord($msg[0])];
        }
        $rec = _aot_tls13_recv_record($st, $err);
        if ($rec === false) return false;
        if (!is_array($rec) || $rec['type'] === 0) return null; // alert / close_notify
        $st = $rec['state'];
        if ($rec['type'] === 22) {
            $st['handshake_buf'] = $st['handshake_buf'] . $rec['data'];
        } elseif ($rec['type'] === 23) {
            $st['app_buf'] = $st['app_buf'] . $rec['data'];
        }
    }
    $err = 'tls: handshake message loop limit';
    return false;
}

function _aot_tls13_read_u24($bytes, $offset) {
    if (!is_string($bytes) || !is_int($offset) || $offset < 0 || $offset + 3 > strlen($bytes)) return false;
    return (ord($bytes[$offset]) << 16) | (ord($bytes[$offset + 1]) << 8) | ord($bytes[$offset + 2]);
}
function _aot_tls13_parse_extensions_list($data) {
    $out = [];
    $len = strlen($data);
    $pos = 0;
    while ($pos < $len) {
        if ($pos + 4 > $len) return false;
        $type = _aot_tls13_read_u16($data, $pos);
        $elen = _aot_tls13_read_u16($data, $pos + 2);
        if ($type === false || $elen === false || $pos + 4 + $elen > $len) return false;
        $out[$type] = substr($data, $pos + 4, $elen);
        $pos = $pos + 4 + $elen;
    }
    return $out;
}
function _aot_tls13_parse_client_hello($msg) {
    if (!is_string($msg) || strlen($msg) < 4 || ord($msg[0]) !== 1) return false;
    $bodyLen = _aot_tls13_read_u24($msg, 1);
    if ($bodyLen === false || $bodyLen !== strlen($msg) - 4 || substr($msg, 4, 2) !== "\x03\x03") return false;
    $body = substr($msg, 4);
    $random = substr($body, 2, 32);
    $pos = 34;
    $sidLen = ord($body[$pos]);
    $pos++;
    if ($sidLen > 32 || $pos + $sidLen + 3 > strlen($body)) return false;
    $sessionId = substr($body, $pos, $sidLen);
    $pos += $sidLen;
    $suitesLen = _aot_tls13_read_u16($body, $pos);
    if ($suitesLen === false || $suitesLen < 2 || $suitesLen % 2 !== 0 ||
        $pos + 2 + $suitesLen + 1 > strlen($body)) return false;
    $pos += 2;
    $suites = [];
    for ($i = 0; $i < $suitesLen; $i += 2) $suites[] = _aot_tls13_read_u16($body, $pos + $i);
    $pos += $suitesLen;
    $compLen = ord($body[$pos]);
    $pos++;
    if ($compLen < 1 || $pos + $compLen + 2 > strlen($body)) return false;
    $pos += $compLen;
    $extLen = _aot_tls13_read_u16($body, $pos);
    if ($extLen === false || $pos + 2 + $extLen !== strlen($body)) return false;
    $exts = _aot_tls13_parse_extensions_list(substr($body, $pos + 2));
    if ($exts === false) return false;
    if (!isset($exts[43]) || $exts[43] !== "\x02\x03\x04") return false;
    if (!isset($exts[51])) return false;
    $shareData = $exts[51];
    $listLen = _aot_tls13_read_u16($shareData, 0);
    if ($listLen === false || 2 + $listLen !== strlen($shareData)) return false;
    $keyShare = false;
    $p = 2;
    while ($p < 2 + $listLen) {
        if ($p + 4 > 2 + $listLen) return false;
        $group = _aot_tls13_read_u16($shareData, $p);
        $klen = _aot_tls13_read_u16($shareData, $p + 2);
        if ($group === false || $klen === false || $p + 4 + $klen > 2 + $listLen) return false;
        if ($group === 29 && $klen === 32) $keyShare = substr($shareData, $p + 4, 32);
        $p += 4 + $klen;
    }
    if ($keyShare === false || !in_array(0x1301, $suites, true)) return false;
    $serverName = '';
    if (isset($exts[0])) {
        $sn = _aot_tls13_parse_extensions_list("\x00\x00" . $exts[0]);
        if (is_array($sn) && isset($sn[0]) && strlen($sn[0]) >= 3) $serverName = substr($sn[0], 3);
    }
    $cookie = '';
    if (isset($exts[33])) {
        $clen = _aot_tls13_read_u16($exts[33], 0);
        if ($clen !== false && 2 + $clen === strlen($exts[33])) $cookie = substr($exts[33], 2);
    }
    $pskTicket = '';
    $pskBinder = '';
    if (isset($exts[41])) {
        $pskData = $exts[41];
        $idLen = _aot_tls13_read_u16($pskData, 0);
        if ($idLen !== false && 2 + $idLen + 2 <= strlen($pskData)) {
            $tLen = _aot_tls13_read_u16($pskData, 2);
            if ($tLen !== false && $tLen > 0 && 2 + $tLen + 4 <= $idLen) {
                $pskTicket = substr($pskData, 4, $tLen);
            }
            $bLen = _aot_tls13_read_u16($pskData, 2 + $idLen);
            if ($bLen !== false && $bLen >= 33 && 2 + $idLen + 2 + $bLen === strlen($pskData)) {
                $bl = ord($pskData[2 + $idLen + 2]);
                if ($bl === 32 && 1 + $bl === $bLen) {
                    $pskBinder = substr($pskData, 2 + $idLen + 3, 32);
                }
            }
        }
    }
    return ['random' => $random, 'session_id' => $sessionId, 'cipher_suites' => $suites,
        'extensions' => $exts, 'key_share' => $keyShare, 'server_name' => $serverName,
        'cookie' => $cookie, 'psk_ticket' => $pskTicket, 'psk_binder' => $pskBinder,
        'early_data' => isset($exts[42])];
}
function _aot_tls13_u16_list($bytes) {
    $out = [];
    $n = strlen($bytes);
    for ($i = 0; $i + 2 <= $n; $i += 2) $out[] = (ord($bytes[$i]) << 8) | ord($bytes[$i + 1]);
    return $out;
}
function _aot_tls13_build_server_hello($serverRandom, $sessionId, $serverShare, $pskSelected = false, $earlyAccepted = false) {
    if (!is_string($serverRandom) || strlen($serverRandom) !== 32 ||
        !is_string($sessionId) || strlen($sessionId) > 32 ||
        !is_string($serverShare) || strlen($serverShare) !== 32) return false;
    $exts = _aot_tls13_extension(43, "\x03\x04") .
        _aot_tls13_extension(51, "\x00\x1d\x00\x20" . $serverShare);
    if ($pskSelected) $exts .= _aot_tls13_extension(41, "\x00\x00");
    if ($earlyAccepted) $exts .= _aot_tls13_extension(42, '');
    $body = "\x03\x03" . $serverRandom . chr(strlen($sessionId)) . $sessionId .
        "\x13\x01\x00" . _aot_tls13_u16(strlen($exts)) . $exts;
    return _aot_tls13_frame_handshake(2, $body);
}
function _aot_tls13_install_handshake_keys(&$st, $sharedSecret, $clientHelloMsg, $serverHelloMsg, $transcriptOverride = null, $psk = '') {
    $emptyHash = hash('sha256', '', true);
    $transcriptHash = $transcriptOverride !== null ? $transcriptOverride : hash('sha256', $clientHelloMsg . $serverHelloMsg, true);
    $earlyInput = $psk !== '' ? $psk : str_repeat("\0", 32);
    $early = _aot_tls13_hkdf_extract(str_repeat("\0", 32), $earlyInput);
    $derived = _aot_tls13_derive_secret($early, 'derived', $emptyHash);
    $handshakeSecret = _aot_tls13_hkdf_extract($derived, $sharedSecret);
    if ($early === false || $derived === false || $handshakeSecret === false) return false;
    $cSecret = _aot_tls13_derive_secret($handshakeSecret, 'c hs traffic', $transcriptHash);
    $sSecret = _aot_tls13_derive_secret($handshakeSecret, 's hs traffic', $transcriptHash);
    $ck = _aot_tls13_traffic_keys($cSecret);
    $sk = _aot_tls13_traffic_keys($sSecret);
    if ($cSecret === false || $sSecret === false || $ck === false || $sk === false) return false;
    $ck['seq'] = 0; $sk['seq'] = 0;
    $st['handshake_secret'] = $handshakeSecret;
    $st['c_hs_secret'] = $cSecret;
    $st['s_hs_secret'] = $sSecret;
    if ($st['role'] === 'client') {
        $st['write_keys'] = $ck;
        $st['read_keys'] = $sk;
    } else {
        $st['read_keys'] = $ck;
        $st['write_keys'] = $sk;
    }
    return true;
}
function _aot_tls13_application_keys_split($handshakeSecret, $serverFinishedHash, $clientFinishedHash) {
    if (!is_string($handshakeSecret) || strlen($handshakeSecret) !== 32 ||
        !is_string($serverFinishedHash) || strlen($serverFinishedHash) !== 32 ||
        !is_string($clientFinishedHash) || strlen($clientFinishedHash) !== 32) return false;
    $emptyHash = hash('sha256', '', true);
    $derived = _aot_tls13_derive_secret($handshakeSecret, 'derived', $emptyHash);
    if ($derived === false) return false;
    $master = _aot_tls13_hkdf_extract($derived, str_repeat("\0", 32));
    if ($master === false) return false;
    // RFC 8446 Section 7.1: both application traffic secrets use the
    // transcript through the server's Finished message.
    $cSecret = _aot_tls13_derive_secret($master, 'c ap traffic', $serverFinishedHash);
    $sSecret = _aot_tls13_derive_secret($master, 's ap traffic', $serverFinishedHash);
    $ck = _aot_tls13_traffic_keys($cSecret);
    $sk = _aot_tls13_traffic_keys($sSecret);
    if ($cSecret === false || $sSecret === false || $ck === false || $sk === false) return false;
    return ['master_secret' => $master, 'client_traffic_secret' => $cSecret,
        'server_traffic_secret' => $sSecret, 'client_keys' => $ck, 'server_keys' => $sk];
}
function _aot_tls13_install_application_keys(&$st, $serverFinishedHash, $clientFinishedHash = null) {
    if ($clientFinishedHash === null) $clientFinishedHash = $serverFinishedHash;
    $app = _aot_tls13_application_keys_split($st['handshake_secret'], $serverFinishedHash, $clientFinishedHash);
    if ($app === false) return false;
    $ck = $app['client_keys'];
    $sk = $app['server_keys'];
    $ck['seq'] = 0; $sk['seq'] = 0;
    $st['resumption_master_secret'] = _aot_tls13_resumption_secret($app['master_secret'], $clientFinishedHash);
    $st['c_ap_secret'] = $app['client_traffic_secret'];
    $st['s_ap_secret'] = $app['server_traffic_secret'];
    if ($st['role'] === 'client') {
        $st['write_keys'] = $ck;
        $st['write_ap_secret'] = $app['client_traffic_secret'];
        $st['read_keys'] = $sk;
        $st['read_ap_secret'] = $app['server_traffic_secret'];
    } else {
        $st['read_keys'] = $ck;
        $st['read_ap_secret'] = $app['client_traffic_secret'];
        $st['write_keys'] = $sk;
        $st['write_ap_secret'] = $app['server_traffic_secret'];
    }
    return true;
}
function _aot_tls13_parse_certificate($msg) {
    if (!is_string($msg) || strlen($msg) < 4 || ord($msg[0]) !== 11) return false;
    $bodyLen = _aot_tls13_read_u24($msg, 1);
    if ($bodyLen === false || $bodyLen !== strlen($msg) - 4) return false;
    $body = substr($msg, 4);
    $ctxLen = ord($body[0]);
    $pos = 1 + $ctxLen;
    if ($pos + 3 > strlen($body)) return false;
    $listLen = _aot_tls13_read_u24($body, $pos);
    if ($listLen === false || $pos + 3 + $listLen !== strlen($body)) return false;
    $end = $pos + 3 + $listLen;
    $pos += 3;
    $ders = [];
    while ($pos < $end) {
        if ($pos + 3 > $end) return false;
        $certLen = _aot_tls13_read_u24($body, $pos);
        if ($certLen === false || $certLen < 1 || $pos + 3 + $certLen + 2 > $end) return false;
        $ders[] = substr($body, $pos + 3, $certLen);
        $pos += 3 + $certLen;
        $extLen = _aot_tls13_read_u16($body, $pos);
        if ($extLen === false || $pos + 2 + $extLen > $end) return false;
        $pos += 2 + $extLen;
    }
    return count($ders) > 0 ? $ders : false;
}
function _aot_tls13_build_certificate_message($ders, $ocsp = '') {
    if (!is_array($ders) || count($ders) < 1) return false;
    $list = '';
    $first = true;
    foreach ($ders as $der) {
        if (!is_string($der) || strlen($der) < 1 || strlen($der) > 16777215) return false;
        $exts = '';
        if ($first && is_string($ocsp) && $ocsp !== '') {
            $exts = _aot_tls13_extension(5, _aot_tls13_u24(strlen($ocsp)) . $ocsp);
        }
        $first = false;
        $list = $list . _aot_tls13_u24(strlen($der)) . $der . _aot_tls13_u16(strlen($exts)) . $exts;
    }
    return _aot_tls13_frame_handshake(11, "\x00" . _aot_tls13_u24(strlen($list)) . $list);
}
function _aot_tls13_parse_certificate_ocsp($msg) {
    if (!is_string($msg) || strlen($msg) < 4 || ord($msg[0]) !== 11) return '';
    $bodyLen = _aot_tls13_read_u24($msg, 1);
    if ($bodyLen === false || $bodyLen !== strlen($msg) - 4) return '';
    $body = substr($msg, 4);
    $ctxLen = ord($body[0]);
    $pos = 1 + $ctxLen;
    if ($pos + 3 > strlen($body)) return '';
    $listLen = _aot_tls13_read_u24($body, $pos);
    if ($listLen === false || $pos + 3 + $listLen !== strlen($body)) return '';
    $end = $pos + 3 + $listLen;
    $pos += 3;
    if ($pos + 3 > $end) return '';
    $certLen = _aot_tls13_read_u24($body, $pos);
    if ($certLen === false || $pos + 3 + $certLen + 2 > $end) return '';
    $pos += 3 + $certLen;
    $extLen = _aot_tls13_read_u16($body, $pos);
    if ($extLen === false || $pos + 2 + $extLen > $end) return '';
    $exts = _aot_tls13_parse_extensions_list(substr($body, $pos + 2, $extLen));
    if (!is_array($exts) || !isset($exts[5])) return '';
    $respLen = _aot_tls13_read_u24($exts[5], 0);
    if ($respLen === false || 3 + $respLen !== strlen($exts[5])) return '';
    return substr($exts[5], 3);
}
function _aot_tls13_parse_certificate_verify($msg) {
    if (!is_string($msg) || strlen($msg) < 4 || ord($msg[0]) !== 15) return false;
    $bodyLen = _aot_tls13_read_u24($msg, 1);
    if ($bodyLen === false || $bodyLen !== strlen($msg) - 4 || $bodyLen < 4) return false;
    $scheme = _aot_tls13_read_u16($msg, 4);
    $sigLen = _aot_tls13_read_u16($msg, 6);
    if ($scheme === false || $sigLen === false || $sigLen < 1 || 8 + $sigLen !== strlen($msg)) return false;
    return ['scheme' => $scheme, 'signature' => substr($msg, 8)];
}
function _aot_tls13_certificate_verify_content($transcriptHash, $isServer) {
    $label = $isServer ? 'TLS 1.3, server CertificateVerify' : 'TLS 1.3, client CertificateVerify';
    return str_repeat("\x20", 64) . $label . "\x00" . $transcriptHash;
}
function _aot_tls13_build_certificate_verify($scheme, $signature) {
    return _aot_tls13_frame_handshake(15, _aot_tls13_u16($scheme) . _aot_tls13_u16(strlen($signature)) . $signature);
}
function _aot_tls13_build_certificate_request() {
    $ext = _aot_tls13_extension(13, "\x00\x06\x08\x04\x04\x03\x05\x03");
    return _aot_tls13_frame_handshake(13, "\x00" . _aot_tls13_u16(strlen($ext)) . $ext);
}
function _aot_tls13_verify_certificate_verify($cv, $content, $certPem) {
    if ($cv === false) return false;
    if ($cv['scheme'] === 0x0804) {
        $pub = openssl_pkey_get_public($certPem);
        return $pub !== false && _aot_rsa_pss_verify($content, $cv['signature'], $pub, 32) === 1;
    }
    if ($cv['scheme'] === 0x0403 || $cv['scheme'] === 0x0503) {
        $rec = _aot_x509_get($certPem);
        if ($rec === null || $rec['info']['key_type'] !== 'ec') return false;
        $info = $rec['info'];
        $wantCurve = $cv['scheme'] === 0x0403 ? '1.2.840.10045.3.1.7' : '1.3.132.0.34';
        $wantHash = $cv['scheme'] === 0x0403 ? 'sha256' : 'sha384';
        if ($info['ec_curve'] !== $wantCurve) return false;
        return _aot_ecdsa_verify($content, $cv['signature'], $info['ec_point'], $info['ec_curve'], $wantHash);
    }
    return false;
}
function _aot_tls13_build_finished($trafficSecret, $transcriptHash) {
    $data = _aot_tls13_finished_verify_data($trafficSecret, $transcriptHash);
    if ($data === false) return false;
    return _aot_tls13_frame_handshake(20, $data);
}
function _aot_tls13_der_cert_to_pem($der) {
    return "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END CERTIFICATE-----\n";
}
function _aot_tls13_cert_chain_ders($pem) {
    $ders = [];
    $rest = '' . $pem;
    for ($i = 0; $i < 32; $i++) {
        $p = _aot_pem_decode($rest);
        if ($p === null || ($p[0] !== 'CERTIFICATE' && $p[0] !== 'X509 CERTIFICATE')) break;
        $ders[] = $p[1];
        $end = strpos($rest, '-----END ' . $p[0] . '-----');
        if ($end === false) break;
        $rest = substr($rest, $end + strlen('-----END ' . $p[0] . '-----'));
    }
    return count($ders) > 0 ? $ders : false;
}
function _aot_tls13_alpn_extension($offer) {
    if (!is_string($offer) || $offer === '') return '';
    $list = '';
    foreach (explode(',', $offer) as $p) {
        $p = trim($p);
        if ($p === '' || strlen($p) > 255) continue;
        $list .= chr(strlen($p)) . $p;
    }
    if ($list === '') return '';
    return _aot_tls13_extension(16, _aot_tls13_u16(strlen($list)) . $list);
}
function _aot_tls13_parse_alpn($data) {
    if (!is_string($data) || strlen($data) < 3) return '';
    $listLen = _aot_tls13_read_u16($data, 0);
    if ($listLen === false || 2 + $listLen !== strlen($data)) return '';
    $pos = 2;
    $end = 2 + $listLen;
    $selected = '';
    while ($pos < $end) {
        $l = ord($data[$pos]);
        $pos++;
        if ($l === 0 || $pos + $l > $end) return '';
        $name = substr($data, $pos, $l);
        $pos += $l;
        if ($selected !== '') return ''; // RFC 7301: exactly one protocol
        $selected = $name;
    }
    return $selected;
}
function _aot_tls13_build_client_hello_ex($serverName, $clientRandom, $privateKey, $cookie, $pskInfo = null, $earlyData = '', $ocspStapling = false, $alpnOffer = '') {
    if (!is_string($clientRandom) || strlen($clientRandom) !== 32 ||
        !is_string($privateKey) || strlen($privateKey) !== 32) return false;
    $isIpLiteral = ($serverName !== '' && filter_var($serverName, FILTER_VALIDATE_IP) !== false);
    if ($serverName !== '' && !$isIpLiteral && !_aot_tls13_valid_server_name($serverName)) return false;
    $publicKey = _aot_x25519($privateKey, "\x09" . str_repeat("\0", 31));
    if (!is_string($publicKey) || strlen($publicKey) !== 32) return false;
    $extensions = '';
    if ($serverName !== '' && !$isIpLiteral) {
        $nl = strlen($serverName);
        $extensions .= _aot_tls13_extension(0, _aot_tls13_u16($nl + 3) . "\0" . _aot_tls13_u16($nl) . $serverName);
    }
    $extensions .= _aot_tls13_extension(10, "\0\x02\x00\x1d");
    $extensions .= _aot_tls13_extension(13, "\x00\x06\x08\x04\x04\x03\x05\x03");
    $extensions .= _aot_tls13_extension(43, "\x02\x03\x04");
    $extensions .= _aot_tls13_extension(51, "\0\x24\0\x1d\0\x20" . $publicKey);
    if (is_string($cookie) && $cookie !== '') {
        $extensions .= _aot_tls13_extension(33, _aot_tls13_u16(strlen($cookie)) . $cookie);
    }
    if ($ocspStapling) $extensions .= _aot_tls13_extension(5, "\x01\x00\x00\x00\x00");
    if (is_string($alpnOffer) && $alpnOffer !== '') $extensions .= _aot_tls13_alpn_extension($alpnOffer);
    if (is_array($pskInfo) && isset($pskInfo['ticket'])) {
        $extensions .= _aot_tls13_extension(45, "\x01\x01");
        if (is_string($earlyData) && $earlyData !== '') $extensions .= _aot_tls13_extension(42, '');
        $ticket = $pskInfo['ticket'];
        $ageAdd = isset($pskInfo['age_add']) ? intval($pskInfo['age_add']) : 0;
        $ageMs = isset($pskInfo['issued']) ? (time() - intval($pskInfo['issued'])) * 1000 : 0;
        if ($ageMs < 0) $ageMs = 0;
        $obf = ($ageAdd + $ageMs) & 0xFFFFFFFF;
        $idData = _aot_tls13_u16(strlen($ticket)) . $ticket .
            chr(($obf >> 24) & 0xFF) . chr(($obf >> 16) & 0xFF) . chr(($obf >> 8) & 0xFF) . chr($obf & 0xFF);
        $pskData = _aot_tls13_u16(strlen($idData)) . $idData .
            _aot_tls13_u16(33) . chr(32) . str_repeat("\0", 32);
        $extensions .= _aot_tls13_extension(41, $pskData);
    }
    $body = "\x03\x03" . $clientRandom . "\0" . "\0\x02\x13\x01\x01\0" .
        _aot_tls13_u16(strlen($extensions)) . $extensions;
    $message = _aot_tls13_frame_handshake(1, $body);
    $psk = is_array($pskInfo) && isset($pskInfo['psk']) ? $pskInfo['psk'] : '';
    if ($psk !== '') {
        $binderKey = _aot_tls13_binder_key($psk);
        if ($binderKey === false) return false;
        // RFC 8446 4.2.11.2: transcript hash covers the partial ClientHello up to (not including) the binders list.
        $truncated = substr($message, 0, strlen($message) - 35);
        $binder = hash_hmac('sha256', hash('sha256', $truncated, true), $binderKey, true);
        if (!is_string($binder) || strlen($binder) !== 32) return false;
        $message = substr($message, 0, strlen($message) - 32) . $binder;
    }
    return ['message' => $message, 'private_key' => $privateKey, 'public_key' => $publicKey];
}
function _aot_tls13_parse_hello_retry($msg) {
    if (!is_string($msg) || strlen($msg) < 4 || ord($msg[0]) !== 2) return false;
    $len = _aot_tls13_read_u24($msg, 1);
    if ($len === false || $len !== strlen($msg) - 4 || substr($msg, 4, 2) !== "\x03\x03") return false;
    $body = substr($msg, 4);
    $sidLen = ord($body[34]);
    $pos = 35 + $sidLen;
    if ($pos + 3 > strlen($body) || _aot_tls13_read_u16($body, $pos) !== 0x1301) return false;
    $pos += 3;
    $extLen = _aot_tls13_read_u16($body, $pos);
    if ($extLen === false || $pos + 2 + $extLen !== strlen($body)) return false;
    $exts = _aot_tls13_parse_extensions_list(substr($body, $pos + 2));
    if ($exts === false || !isset($exts[43]) || $exts[43] !== "\x03\x04" || !isset($exts[51])) return false;
    if (_aot_tls13_read_u16($exts[51], 0) !== 29) return false;
    $cookie = '';
    if (isset($exts[33])) {
        $clen = _aot_tls13_read_u16($exts[33], 0);
        if ($clen !== false && 2 + $clen === strlen($exts[33])) $cookie = substr($exts[33], 2);
    }
    return ['cookie' => $cookie];
}
function _aot_tls13_client_auth_flight(&$st, &$err) {
    if (!$st['client_cert_requested']) return true;
    $certPem = $st['local_cert'];
    if ($certPem === '') {
        $empty = _aot_tls13_frame_handshake(11, "\x00\x00\x00\x00");
        $st = _aot_tls13_send_record($st, 22, $empty, true, $err);
        if ($st === false) return false;
        $st['transcript'] = $st['transcript'] . $empty;
        return true;
    }
    if (strpos($certPem, '-----BEGIN ') === false) {
        $loaded = @file_get_contents($certPem);
        if ($loaded === false) { $err = 'tls: cannot read local_cert'; return false; }
        $certPem = $loaded;
    }
    $ders = _aot_tls13_cert_chain_ders($certPem);
    if ($ders === false) { $err = 'tls: invalid local_cert'; return false; }
    $certMsg = _aot_tls13_build_certificate_message($ders);
    if ($certMsg === false) { $err = 'tls: cannot build client Certificate'; return false; }
    $st = _aot_tls13_send_record($st, 22, $certMsg, true, $err);
    if ($st === false) return false;
    $st['transcript'] = $st['transcript'] . $certMsg;
    $keyPem = $st['local_pk'];
    if ($keyPem === '' || strpos($keyPem, '-----BEGIN ') === false) {
        if ($keyPem === '') { $err = 'tls: missing local_pk'; return false; }
        $loaded = @file_get_contents($keyPem);
        if ($loaded === false) { $err = 'tls: cannot read local_pk'; return false; }
        $keyPem = $loaded;
    }
    $priv = openssl_pkey_get_private($keyPem);
    if ($priv === false) { $err = 'tls: invalid local_pk'; return false; }
    $content = _aot_tls13_certificate_verify_content(_aot_tls13_transcript_hash($st), false);
    $sig = '';
    $scheme = 0x0804;
    $details = openssl_pkey_get_details($priv);
    if (is_array($details) && $details['type'] === 2) {
        $curveOid = $details['ec']['curve_name'] === 'secp384r1' ? '1.3.132.0.34' : '1.2.840.10045.3.1.7';
        $scheme = $details['ec']['curve_name'] === 'secp384r1' ? 0x0503 : 0x0403;
        $sig = _aot_ecdsa_sign($content, $details['ec']['d'], $curveOid);
        if ($sig === false) { $err = 'tls: cannot sign client CertificateVerify'; return false; }
    } elseif (!_aot_rsa_pss_sign($content, $sig, $priv, 32)) {
        $err = 'tls: cannot sign client CertificateVerify'; return false;
    }
    $cvMsg = _aot_tls13_build_certificate_verify($scheme, $sig);
    $st = _aot_tls13_send_record($st, 22, $cvMsg, true, $err);
    if ($st === false) return false;
    $st['transcript'] = $st['transcript'] . $cvMsg;
    return true;
}
function _aot_tls13_client_handshake(&$st) {
    $err = '';
    $sessionKey = $st['session_key'] !== '' ? $st['session_key'] : $st['hostname'];
    $session = $sessionKey !== '' ? _aot_tls13_session_cache('get', $sessionKey) : false;
    if (is_array($session) && isset($session['expires']) && time() > $session['expires']) $session = false;
    $pskInfo = is_array($session) && isset($session['ticket']) && isset($session['psk']) ? $session : null;
    $ch = _aot_tls13_build_client_hello_ex($st['hostname'], random_bytes(32), random_bytes(32), '', $pskInfo, $st['early_data'], $st['ocsp_stapling'] || $st['verify_revocation'], $st['alpn_offer']);
    if ($ch === false) { $st['error'] = 'tls: cannot build ClientHello'; return false; }
    $st['client_key'] = $ch['private_key'];
    $st['client_hello'] = $ch;
    $st['transcript'] = $ch['message'];
    $st = _aot_tls13_send_record($st, 22, $ch['message'], false, $err);
    if ($st === false) { $st = []; return false; }
    if ($pskInfo !== null && $st['early_data'] !== '') {
        $earlySecret = _aot_tls13_early_secret($pskInfo['psk']);
        $cEarly = _aot_tls13_derive_secret($earlySecret, 'c e traffic', hash('sha256', $ch['message'], true));
        $ek = _aot_tls13_traffic_keys($cEarly);
        if ($earlySecret === false || $cEarly === false || $ek === false) {
            $st['error'] = 'tls: early data key schedule failed'; return false;
        }
        $ek['seq'] = 0;
        $st['write_keys'] = $ek;
        if (!_aot_tls13_send_app($st, $st['early_data'], $err)) {
            $st['error'] = $err; return false;
        }
    }
    $gotRetry = false;
    for ($step = 0; $step < 2; $step++) {
        $rec = _aot_tls13_next_handshake($st, $err);
        if ($rec === false) { $st['error'] = $err; return false; }
        if ($rec === null) { $st['error'] = $err; return false; }
        $st = $rec['state'];
        if ($rec['type'] !== 2) { $st['error'] = 'tls: expected ServerHello'; return false; }
        $shMsg = $rec['message'];
        if (substr($shMsg, 6, 32) === hex2bin('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')) {
            if ($gotRetry) { $st['error'] = 'tls: duplicate HelloRetryRequest'; return false; }
            $retry = _aot_tls13_parse_hello_retry($shMsg);
            if ($retry === false) { $st['error'] = 'tls: invalid HelloRetryRequest'; return false; }
            $st['transcript'] = $st['transcript'] . $shMsg;
            $synthetic = chr(254) . _aot_tls13_u24(32) . hash('sha256', $st['transcript'], true);
            $pskInfo = null;
            $ch2 = _aot_tls13_build_client_hello_ex($st['hostname'], random_bytes(32), random_bytes(32), $retry['cookie'], null, '', $st['ocsp_stapling'] || $st['verify_revocation'], $st['alpn_offer']);
            if ($ch2 === false) { $st['error'] = 'tls: cannot build retry ClientHello'; return false; }
            $st['client_key'] = $ch2['private_key'];
            $st['client_hello'] = $ch2;
            $st['transcript'] = $synthetic . $ch2['message'];
            $st = _aot_tls13_send_record($st, 22, $ch2['message'], false, $err);
            if ($st === false) { $st = []; return false; }
            $gotRetry = true;
            continue;
        }
        $sh = _aot_tls13_parse_server_hello($shMsg, '');
        if ($sh === false) { $st['error'] = 'tls: invalid ServerHello'; return false; }
        $shared = _aot_x25519($st['client_key'], $sh['key_share']);
        if (!is_string($shared) || strlen($shared) !== 32 || hash_equals($shared, str_repeat("\0", 32))) {
            $st['error'] = 'tls: bad key exchange'; return false;
        }
        $st['server_random'] = $sh['random'];
        $st['server_share'] = $sh['key_share'];
        $st['psk'] = $pskInfo !== null && $sh['psk_selected'] ? $pskInfo['psk'] : '';
        $st['psk_selected'] = $sh['psk_selected'];
        $th = hash('sha256', $st['transcript'] . $shMsg, true);
        if (!_aot_tls13_install_handshake_keys($st, $shared, '', '', $th, $st['psk'])) {
            $st['error'] = 'tls: key schedule failed'; return false;
        }
        $st['transcript'] = $st['transcript'] . $shMsg;
        break;
    }
    $seen = [];
    for ($step = 0; $step < 32; $step++) {
        $rec = _aot_tls13_next_handshake($st, $err);
        if ($rec === false) { $st['error'] = $err; return false; }
        if ($rec === null) { $st['error'] = $err; return false; }
        $st = $rec['state'];
        $type = $rec['type'];
        $msg = $rec['message'];
        if ($type === 8) {
            if (isset($seen[8])) { $st['error'] = 'tls: duplicate EncryptedExtensions'; return false; }
            $seen[8] = true;
            if (strlen($msg) >= 6) {
                $eeLen = _aot_tls13_read_u16($msg, 4);
                if ($eeLen === false || 6 + $eeLen !== strlen($msg)) { $st['error'] = 'tls: invalid EncryptedExtensions'; return false; }
                $eeExts = _aot_tls13_parse_extensions_list(substr($msg, 6));
                if ($eeExts === false) { $st['error'] = 'tls: invalid EncryptedExtensions'; return false; }
                if (isset($eeExts[16])) {
                    $alpn = _aot_tls13_parse_alpn($eeExts[16]);
                    if ($alpn === '') { $st['error'] = 'tls: invalid ALPN selection'; return false; }
                    $st['alpn'] = $alpn;
                }
            }
            $st['transcript'] = $st['transcript'] . $msg;
        } elseif ($type === 11) {
            if (isset($seen[11])) { $st['error'] = 'tls: duplicate Certificate'; return false; }
            $seen[11] = true;
            $ders = _aot_tls13_parse_certificate($msg);
            if ($ders === false) { $st['error'] = 'tls: invalid Certificate'; return false; }
            $st['stapled_ocsp'] = _aot_tls13_parse_certificate_ocsp($msg);
            $pems = [];
            foreach ($ders as $der) $pems[] = _aot_tls13_der_cert_to_pem($der);
            if ($st['verify_peer']) {
                if (count($st['anchors']) < 1) { $st['error'] = 'tls: no trust anchors'; return false; }
                if (!_aot_tls13_verify_certificate_chain($pems, $st['anchors'], $st['hostname'], $st['now'],
                    $st['verify_peer_name'], 'serverAuth', $st['verify_revocation'], $st['stapled_ocsp'])) {
                    $st['error'] = 'tls: certificate verification failed'; return false;
                }
            }
            $leaf = _aot_x509_get($pems[0]);
            if ($leaf === null) { $st['error'] = 'tls: invalid leaf certificate'; return false; }
            $st['peer_cert'] = $pems[0];
            $st['peer_leaf_pub'] = $leaf['pem'];
            $st['transcript'] = $st['transcript'] . $msg;
        } elseif ($type === 13) {
            if (isset($seen[13])) { $st['error'] = 'tls: duplicate CertificateRequest'; return false; }
            $seen[13] = true;
            $st['client_cert_requested'] = true;
            $st['transcript'] = $st['transcript'] . $msg;
        } elseif ($type === 15) {
            if (isset($seen[15])) { $st['error'] = 'tls: duplicate CertificateVerify'; return false; }
            if ($st['verify_peer'] || $st['peer_leaf_pub'] !== '') {
                if ($st['peer_leaf_pub'] === '') { $st['error'] = 'tls: CertificateVerify without Certificate'; return false; }
                $cv = _aot_tls13_parse_certificate_verify($msg);
                $content = _aot_tls13_certificate_verify_content(_aot_tls13_transcript_hash($st), true);
                if (!_aot_tls13_verify_certificate_verify($cv, $content, $st['peer_cert'])) {
                    $st['error'] = 'tls: CertificateVerify signature invalid'; return false;
                }
            }
            $seen[15] = true;
            $st['transcript'] = $st['transcript'] . $msg;
        } elseif ($type === 20) {
            if (strlen($msg) !== 36) { $st['error'] = 'tls: invalid Finished length'; return false; }
            $th = _aot_tls13_transcript_hash($st);
            if (!_aot_tls13_verify_finished($st['s_hs_secret'], $th, substr($msg, 4))) {
                $st['error'] = 'tls: server Finished verification failed'; return false;
            }
            $st['transcript'] = $st['transcript'] . $msg;
            $serverFinishedHash = _aot_tls13_transcript_hash($st);
            if (!_aot_tls13_client_auth_flight($st, $err)) { $st['error'] = $err; return false; }
            $clientFin = _aot_tls13_build_finished($st['c_hs_secret'], _aot_tls13_transcript_hash($st));
            if ($clientFin === false) { $st['error'] = 'tls: cannot build Finished'; return false; }
            $st = _aot_tls13_send_record($st, 22, $clientFin, true, $err);
            if ($st === false) { $st = []; return false; }
            $st['transcript'] = $st['transcript'] . $clientFin;
            if (!_aot_tls13_install_application_keys($st, $serverFinishedHash, _aot_tls13_transcript_hash($st))) {
                $st['error'] = 'tls: application key schedule failed'; return false;
            }
            $st['sent_client_finished'] = true;
            $st['got_server_finished'] = true;
            $st['state'] = 'connected';
            return true;
        } else {
            $st['error'] = 'tls: unexpected handshake message ' . $type;
            return false;
        }
    }
    $st['error'] = 'tls: handshake message limit';
    return false;
}
function _aot_tls13_server_handshake(&$st) {
    $err = '';
    $rec = _aot_tls13_next_handshake($st, $err);
    if ($rec === false || $rec === null || $rec['type'] !== 1) { $st['error'] = 'tls: expected ClientHello'; return false; }
    $st = $rec['state'];
    $chMsg = $rec['message'];
    $ch = _aot_tls13_parse_client_hello($chMsg);
    if ($ch === false) { $st['error'] = 'tls: invalid ClientHello'; return false; }
    $st['client_random'] = $ch['random'];
    $st['session_id'] = $ch['session_id'];
    $st['client_share'] = $ch['key_share'];
    if ($st['hostname'] === '' && $ch['server_name'] !== '') $st['hostname'] = $ch['server_name'];
    $psk = '';
    if ($ch['psk_ticket'] !== '') {
        $entry = _aot_tls13_ticket_store('get', $ch['psk_ticket']);
        if (!is_array($entry) || !isset($entry['psk']) || $ch['psk_binder'] === '' ||
            (isset($entry['issued'], $entry['lifetime']) &&
                time() > $entry['issued'] + $entry['lifetime'])) {
            $st['error'] = 'tls: unknown PSK ticket'; return false;
        }
        $binderKey = _aot_tls13_binder_key($entry['psk']);
        if ($binderKey === false || strlen($chMsg) <= 35) { $st['error'] = 'tls: invalid PSK binder'; return false; }
        $partial = substr($chMsg, 0, strlen($chMsg) - 35);
        $expected = hash_hmac('sha256', hash('sha256', $partial, true), $binderKey, true);
        if ($binderKey === false || !is_string($expected) || !hash_equals($expected, $ch['psk_binder'])) {
            $st['error'] = 'tls: PSK binder mismatch'; return false;
        }
        $psk = $entry['psk'];
    }
    $st['psk'] = $psk;
    $st['psk_selected'] = $psk !== '';
    $earlyAccepted = $ch['early_data'] && $st['max_early_data_size'] > 0 && $psk !== '';
    $st['early_data_accepted'] = $earlyAccepted;
    $serverKey = random_bytes(32);
    $serverShare = _aot_x25519($serverKey, "\x09" . str_repeat("\0", 31));
    if (!is_string($serverShare) || strlen($serverShare) !== 32) { $st['error'] = 'tls: key generation failed'; return false; }
    $st['server_key'] = $serverKey;
    $st['server_share'] = $serverShare;
    $shMsg = _aot_tls13_build_server_hello(random_bytes(32), $ch['session_id'], $serverShare,
        $st['psk_selected'], $earlyAccepted);
    if ($shMsg === false) { $st['error'] = 'tls: cannot build ServerHello'; return false; }
    $st['transcript'] = $chMsg . $shMsg;
    $st = _aot_tls13_send_record($st, 22, $shMsg, false, $err);
    if ($st === false) { $st = []; return false; }
    $shared = _aot_x25519($serverKey, $ch['key_share']);
    if (!is_string($shared) || strlen($shared) !== 32 || hash_equals($shared, str_repeat("\0", 32))) {
        $st['error'] = 'tls: bad key exchange'; return false;
    }
    if (!_aot_tls13_install_handshake_keys($st, $shared, $chMsg, $shMsg, null, $psk)) {
        $st['error'] = 'tls: key schedule failed'; return false;
    }
    if ($earlyAccepted) {
        $earlySecret = _aot_tls13_early_secret($psk);
        $cEarly = _aot_tls13_derive_secret($earlySecret, 'c e traffic', hash('sha256', $chMsg, true));
        $ek = _aot_tls13_traffic_keys($cEarly);
        if ($earlySecret === false || $cEarly === false || $ek === false) {
            $st['error'] = 'tls: early data key schedule failed'; return false;
        }
        $ek['seq'] = 0;
        $st['early_read_keys'] = $ek;
    }
    $eeExts = $earlyAccepted ? _aot_tls13_extension(42, '') : '';
    if (isset($ch['extensions'][5])) $eeExts .= _aot_tls13_extension(5, "\x01\x00\x00\x00\x00");
    $ee = _aot_tls13_frame_handshake(8, _aot_tls13_u16(strlen($eeExts)) . $eeExts);
    $st = _aot_tls13_send_record($st, 22, $ee, true, $err);
    if ($st === false) { $st = []; return false; }
    $st['transcript'] = $st['transcript'] . $ee;
    if ($st['verify_client'] && !$st['psk_selected']) {
        $cr = _aot_tls13_build_certificate_request();
        $st = _aot_tls13_send_record($st, 22, $cr, true, $err);
        if ($st === false) { $st = []; return false; }
        $st['transcript'] = $st['transcript'] . $cr;
    }
    if (!$st['psk_selected']) {
    $certPem = $st['local_cert'];
    if ($certPem !== '' && strpos($certPem, '-----BEGIN ') === false) {
        $loaded = file_get_contents($certPem);
        if ($loaded === false) { $st['error'] = 'tls: cannot read local_cert'; return false; }
        $certPem = $loaded;
    }
    $ders = _aot_tls13_cert_chain_ders($certPem);
    if ($ders === false) { $st['error'] = 'tls: invalid local_cert'; return false; }
    $ocspResp = $st['ocsp_response'];
    if ($ocspResp !== '' && strpos($ocspResp, '-----BEGIN ') === false) {
        $loaded = @file_get_contents($ocspResp);
        if (is_string($loaded) && $loaded !== '') $ocspResp = $loaded;
    }
    $certMsg = _aot_tls13_build_certificate_message($ders, $ocspResp);
    if ($certMsg === false) { $st['error'] = 'tls: cannot build Certificate'; return false; }
    $st = _aot_tls13_send_record($st, 22, $certMsg, true, $err);
    if ($st === false) { $st = []; return false; }
    $st['transcript'] = $st['transcript'] . $certMsg;
    $keyPem = $st['local_pk'];
    if ($keyPem !== '' && strpos($keyPem, '-----BEGIN ') === false) {
        $loaded = file_get_contents($keyPem);
        if ($loaded === false) { $st['error'] = 'tls: cannot read local_pk'; return false; }
        $keyPem = $loaded;
    }
    $priv = openssl_pkey_get_private($keyPem);
    if ($priv === false) { $st['error'] = 'tls: invalid local_pk'; return false; }
    $cvContent = _aot_tls13_certificate_verify_content(_aot_tls13_transcript_hash($st), true);
    $sig = '';
    $scheme = 0x0804;
    $details = openssl_pkey_get_details($priv);
    if (is_array($details) && $details['type'] === 2) {
        $curveOid = isset($details['ec']['curve_name']) && $details['ec']['curve_name'] === 'secp384r1'
            ? '1.3.132.0.34' : '1.2.840.10045.3.1.7';
        $scheme = $details['ec']['curve_name'] === 'secp384r1' ? 0x0503 : 0x0403;
        $sig = _aot_ecdsa_sign($cvContent, $details['ec']['d'], $curveOid);
        if ($sig === false) { $st['error'] = 'tls: cannot sign CertificateVerify'; return false; }
    } elseif (!_aot_rsa_pss_sign($cvContent, $sig, $priv, 32)) {
        $st['error'] = 'tls: cannot sign CertificateVerify'; return false;
    }
    if (isset($ch['extensions'][13])) {
        $offered = _aot_tls13_u16_list($ch['extensions'][13]);
        if (!in_array($scheme, $offered, true)) { $st['error'] = 'tls: peer does not offer our signature algorithm'; return false; }
    }
    $cvMsg = _aot_tls13_build_certificate_verify($scheme, $sig);
    $st = _aot_tls13_send_record($st, 22, $cvMsg, true, $err);
    if ($st === false) { $st = []; return false; }
    $st['transcript'] = $st['transcript'] . $cvMsg;
    }
    $finMsg = _aot_tls13_build_finished($st['s_hs_secret'], _aot_tls13_transcript_hash($st));
    if ($finMsg === false) { $st['error'] = 'tls: cannot build server Finished'; return false; }
    $st = _aot_tls13_send_record($st, 22, $finMsg, true, $err);
    if ($st === false) { $st = []; return false; }
    $st['transcript'] = $st['transcript'] . $finMsg;
    $serverFinishedHash = _aot_tls13_transcript_hash($st);
    for ($step = 0; $step < 16; $step++) {
        $rec = _aot_tls13_next_handshake($st, $err);
        if ($rec === false || $rec === null) { $st['error'] = $err; return false; }
        $st = $rec['state'];
        $type = $rec['type'];
        $msg = $rec['message'];
        if ($type === 11) {
            $ders = _aot_tls13_parse_certificate($msg);
            if ($ders === false && $msg !== _aot_tls13_frame_handshake(11, "\x00\x00\x00\x00")) {
                $st['error'] = 'tls: invalid client Certificate'; return false;
            }
            if (is_array($ders) && count($ders) > 0) {
                $pems = [];
                foreach ($ders as $der) $pems[] = _aot_tls13_der_cert_to_pem($der);
                if ($st['verify_client']) {
                    if (count($st['anchors']) < 1) { $st['error'] = 'tls: no client trust anchors'; return false; }
                    if (!_aot_tls13_verify_certificate_chain($pems, $st['anchors'], '', $st['now'], false, 'clientAuth')) {
                        $st['error'] = 'tls: client certificate verification failed'; return false;
                    }
                }
                $leaf = _aot_x509_get($pems[0]);
                if ($leaf === null) { $st['error'] = 'tls: invalid client leaf certificate'; return false; }
                $st['client_cert_presented'] = true;
                $st['client_leaf_cert'] = $pems[0];
                $st['client_leaf_pub'] = $leaf['pem'];
            } else {
                if ($st['verify_client']) { $st['error'] = 'tls: client certificate required'; return false; }
                $st['client_cert_presented'] = false;
            }
            $st['transcript'] = $st['transcript'] . $msg;
        } elseif ($type === 15) {
            if (!$st['client_cert_presented']) { $st['error'] = 'tls: client CertificateVerify without Certificate'; return false; }
            $cv = _aot_tls13_parse_certificate_verify($msg);
            $content = _aot_tls13_certificate_verify_content(_aot_tls13_transcript_hash($st), false);
            if (!_aot_tls13_verify_certificate_verify($cv, $content, $st['client_leaf_cert'])) {
                $st['error'] = 'tls: client CertificateVerify signature invalid'; return false;
            }
            $st['transcript'] = $st['transcript'] . $msg;
        } elseif ($type === 20) {
            if (strlen($msg) !== 36) { $st['error'] = 'tls: invalid client Finished'; return false; }
            if (!_aot_tls13_verify_finished($st['c_hs_secret'], _aot_tls13_transcript_hash($st), substr($msg, 4))) {
                $st['error'] = 'tls: client Finished verification failed'; return false;
            }
            $st['transcript'] = $st['transcript'] . $msg;
            if (!_aot_tls13_install_application_keys($st, $serverFinishedHash, _aot_tls13_transcript_hash($st))) {
                $st['error'] = 'tls: application key schedule failed'; return false;
            }
            $st['got_client_finished'] = true;
            $st['state'] = 'connected';
            if (!_aot_tls13_issue_new_session_ticket($st, $err)) {
                $st['error'] = $err; return false;
            }
            return true;
        } else {
            $st['error'] = 'tls: unexpected client handshake message ' . $type;
            return false;
        }
    }
    $st['error'] = 'tls: client handshake timeout';
    return false;
}
// ---------------------------------------------------------------------------
// TLS 1.2 (RFC 5246 + RFC 5288 AES-128-GCM + RFC 8422 ECDHE X25519)
// ---------------------------------------------------------------------------
function _aot_tls12_session_store($op, $key, $value = null) {
    static $sessions = null;
    if ($sessions === null) $sessions = [];
    if ($op === 'get') {
        if (!isset($sessions[$key])) return false;
        if (isset($sessions[$key]['expires']) && time() > $sessions[$key]['expires']) {
            unset($sessions[$key]);
            return false;
        }
        return $sessions[$key];
    }
    if ($op === 'put') {
        if (count($sessions) >= 1024) $sessions = [];
        $sessions[$key] = $value;
        return true;
    }
    return false;
}
function _aot_tls12_client_hello($hostname, $clientRandom, $ocsp, $sessionId = '', $alpnOffer = '') {
    $exts = '';
    if ($hostname !== '' && _aot_tls13_valid_server_name($hostname)) {
        $nl = strlen($hostname);
        $exts .= _aot_tls13_extension(0, _aot_tls13_u16($nl + 3) . "\0" . _aot_tls13_u16($nl) . $hostname);
    }
    $exts .= _aot_tls13_extension(10, "\x00\x02\x00\x1d"); // supported_groups: X25519
    $exts .= _aot_tls13_extension(11, "\x01\x00"); // ec_point_formats: uncompressed
    $exts .= _aot_tls13_extension(13, "\x00\x08\x04\x03\x05\x03\x04\x01\x08\x04");
    if ($ocsp) $exts .= _aot_tls13_extension(5, "\x01\x00\x00\x00\x00");
    if (is_string($alpnOffer) && $alpnOffer !== '') $exts .= _aot_tls13_alpn_extension($alpnOffer);
    $exts .= _aot_tls13_extension(0xFF01, "\x00"); // renegotiation_info
    $suites = "\xc0\x2f\xc0\x2b";
    $body = "\x03\x03" . $clientRandom . chr(strlen($sessionId)) . $sessionId .
        _aot_tls13_u16(strlen($suites)) . $suites .
        "\x01\0" . _aot_tls13_u16(strlen($exts)) . $exts;
    return _aot_tls13_frame_handshake(1, $body);
}
function _aot_tls12_parse_server_hello($msg) {
    if (!is_string($msg) || strlen($msg) < 4 || ord($msg[0]) !== 2) return false;
    $len = _aot_tls13_read_u24($msg, 1);
    if ($len === false || $len !== strlen($msg) - 4 || $len < 35) return false;
    $body = substr($msg, 4);
    if (substr($body, 0, 2) !== "\x03\x03") return false;
    $random = substr($body, 2, 32);
    $sidLen = ord($body[34]);
    if ($sidLen > 32 || 35 + $sidLen + 3 > strlen($body)) return false;
    $sessionId = substr($body, 35, $sidLen);
    $suite = _aot_tls13_read_u16($body, 35 + $sidLen);
    if ($suite !== 0xC02F && $suite !== 0xC02B) return false;
    $alpn = '';
    $extPos = 35 + $sidLen + 3;
    if ($extPos + 2 <= strlen($body)) {
        $extLen = _aot_tls13_read_u16($body, $extPos);
        if ($extLen !== false && $extPos + 2 + $extLen === strlen($body)) {
            $exts = _aot_tls13_parse_extensions_list(substr($body, $extPos + 2));
            if ($exts === false) return false;
            if (isset($exts[16])) $alpn = _aot_tls13_parse_alpn($exts[16]);
        }
    }
    return ['random' => $random, 'session_id' => $sessionId, 'cipher_suite' => $suite, 'alpn' => $alpn];
}
function _aot_tls12_parse_certificate($msg) {
    if (!is_string($msg) || strlen($msg) < 4 || ord($msg[0]) !== 11) return false;
    $len = _aot_tls13_read_u24($msg, 1);
    if ($len === false || $len !== strlen($msg) - 4 || $len < 3) return false;
    $body = substr($msg, 4);
    $listLen = _aot_tls13_read_u24($body, 0);
    if ($listLen === false || 3 + $listLen !== strlen($body)) return false;
    $ders = [];
    $pos = 3;
    $end = strlen($body);
    while ($pos < $end) {
        if ($pos + 3 > $end) return false;
        $clen = _aot_tls13_read_u24($body, $pos);
        if ($clen === false || $clen < 1 || $pos + 3 + $clen > $end) return false;
        $ders[] = substr($body, $pos + 3, $clen);
        $pos += 3 + $clen;
    }
    return count($ders) > 0 ? $ders : false;
}
function _aot_tls12_build_certificate($ders) {
    $list = '';
    foreach ($ders as $der) $list = $list . _aot_tls13_u24(strlen($der)) . $der;
    return _aot_tls13_frame_handshake(11, _aot_tls13_u24(strlen($list)) . $list);
}
function _aot_tls12_parse_ske($msg) {
    if (!is_string($msg) || strlen($msg) < 4 || ord($msg[0]) !== 12) return false;
    $len = _aot_tls13_read_u24($msg, 1);
    if ($len === false || $len !== strlen($msg) - 4 || $len < 39) return false;
    $body = substr($msg, 4);
    if (ord($body[0]) !== 3 || _aot_tls13_read_u16($body, 1) !== 29 || ord($body[3]) !== 32) return false;
    $params = substr($body, 0, 36);
    $pub = substr($body, 4, 32);
    $hash = ord($body[36]);
    $sig = ord($body[37]);
    $slen = _aot_tls13_read_u16($body, 38);
    if ($slen === false || $slen < 1 || 40 + $slen !== strlen($body)) return false;
    return ['params' => $params, 'pub' => $pub, 'hash' => $hash, 'sig' => $sig,
        'signature' => substr($body, 40)];
}
function _aot_tls12_build_ske($params, $scheme, $signature) {
    return _aot_tls13_frame_handshake(12, $params . $scheme . _aot_tls13_u16(strlen($signature)) . $signature);
}
function _aot_tls12_verify_signature($data, $signature, $hashId, $sigId, $certPem) {
    $pub = openssl_pkey_get_public($certPem);
    if ($pub === false) return false;
    $key = _aot_pkey_get($pub, 'public');
    if ($key === null) return false;
    $hashAlgo = $hashId === 5 ? 'sha384' : 'sha256';
    if ($hashId !== 4 && $hashId !== 5) return false;
    if ($sigId === 1 && $key['key_type'] === 'rsa') {
        return _aot_rsa_pkcs1_verify($data, $signature, $key, $hashAlgo);
    }
    if ($sigId === 3 && $key['key_type'] === 'ec') {
        return _aot_ecdsa_verify($data, $signature, $key['point'], $key['curve'], $hashAlgo);
    }
    return false;
}
function _aot_tls12_sign($data, $privateKey) {
    $details = openssl_pkey_get_details($privateKey);
    if (is_array($details) && $details['type'] === 2) {
        $curveOid = $details['ec']['curve_name'] === 'secp384r1' ? '1.3.132.0.34' : '1.2.840.10045.3.1.7';
        $sig = _aot_ecdsa_sign($data, $details['ec']['d'], $curveOid);
        return $sig === false ? false : ["\x04\x03", $sig];
    }
    $sig = '';
    if (!_aot_rsa_pkcs1_sign($data, $sig, $privateKey, 'sha256')) return false;
    return ["\x04\x01", $sig];
}
function _aot_tls12_derive_keys(&$st, $pms, $isMaster = false) {
    $master = $isMaster ? $pms :
        _aot_tls12_prf($pms, 'master secret', $st['client_random'] . $st['server_random'], 48);
    $block = _aot_tls12_prf($master, 'key expansion', $st['server_random'] . $st['client_random'], 40);
    if (!is_string($master) || !is_string($block)) return false;
    $st['master_secret'] = $master;
    $ck = ['key' => substr($block, 0, 16), 'iv' => substr($block, 32, 4), 'seq' => 0];
    $sk = ['key' => substr($block, 16, 16), 'iv' => substr($block, 36, 4), 'seq' => 0];
    if ($st['role'] === 'client') {
        $st['tls12_write'] = $ck;
        $st['tls12_read'] = $sk;
    } else {
        $st['tls12_read'] = $ck;
        $st['tls12_write'] = $sk;
    }
    return true;
}
function _aot_tls12_finished($master, $label, $transcriptHash) {
    return _aot_tls12_prf($master, $label, $transcriptHash, 12);
}
function _aot_tls12_load_local_chain($path) {
    if (!is_string($path) || $path === '') return false;
    $pem = strpos($path, '-----BEGIN ') === false ? @file_get_contents($path) : $path;
    if (!is_string($pem) || $pem === '') return false;
    return _aot_tls13_cert_chain_ders($pem);
}
function _aot_tls12_load_local_key($path) {
    if (!is_string($path) || $path === '') return false;
    $pem = strpos($path, '-----BEGIN ') === false ? @file_get_contents($path) : $path;
    if (!is_string($pem) || $pem === '') return false;
    return openssl_pkey_get_private($pem);
}
function _aot_tls12_client_handshake(&$st) {
    $err = '';
    $st['client_random'] = random_bytes(32);
    $clientKey = random_bytes(32);
    $st['client_key'] = $clientKey;
    $sessionKey = $st['session_key'] !== '' ? $st['session_key'] : $st['hostname'];
    $st['tls12_session_key'] = $sessionKey;
    $session = $sessionKey !== '' ? _aot_tls12_session_store('get', $sessionKey) : false;
    $sessionId = is_array($session) && isset($session['id']) ? $session['id'] : '';
    $chMsg = _aot_tls12_client_hello($st['hostname'], $st['client_random'],
        $st['ocsp_stapling'] || $st['verify_revocation'], $sessionId, $st['alpn_offer']);
    $st['transcript'] = $chMsg;
    $st = _aot_tls13_send_record($st, 22, $chMsg, false, $err);
    if ($st === false) { $st = []; return false; }
    $seen = [];
    $serverPub = '';
    $stapled = '';
    $peerPems = null;
    for ($step = 0; $step < 24; $step++) {
        $rec = _aot_tls13_next_handshake($st, $err);
        if ($rec === false || $rec === null) { $st['error'] = $err === '' ? 'tls: peer closed' : $err; return false; }
        $st = $rec['state'];
        $type = $rec['type'];
        $msg = $rec['message'];
        if ($type === 2) {
            if (isset($seen[2])) { $st['error'] = 'tls: duplicate ServerHello'; return false; }
            $sh = _aot_tls12_parse_server_hello($msg);
            if ($sh === false) { $st['error'] = 'tls: invalid TLS 1.2 ServerHello'; return false; }
            $seen[2] = true;
            $st['server_random'] = $sh['random'];
            $st['session_id'] = $sh['session_id'];
            $st['cipher_suite'] = $sh['cipher_suite'];
            if (isset($sh['alpn']) && is_string($sh['alpn']) && $sh['alpn'] !== '') $st['alpn'] = $sh['alpn'];
            $st['transcript'] = $st['transcript'] . $msg;
            if ($session !== false && $sessionId !== '' && $sh['session_id'] === $sessionId &&
                isset($session['master']) && strlen($session['master']) === 48) {
                $st['tls12_resumed'] = true;
                $st['master_secret'] = $session['master'];
                if (!_aot_tls12_derive_keys($st, $session['master'], true)) {
                    $st['error'] = 'tls: resumed key derivation failed'; return false;
                }
                // RFC 5246 7.4.1.3: server sends CCS + Finished first on resume.
                $rec2 = _aot_tls13_recv_record($st, $err);
                if ($rec2 === false || !is_array($rec2)) { $st['error'] = $err; return false; }
                $st = $rec2['state'];
                if (!$st['ccs_received'] || $rec2['type'] !== 22 ||
                    !_aot_tls12_parse_finished($rec2['data'], $st['master_secret'], 'server finished', $st['transcript'])) {
                    $st['error'] = 'tls: resumed server Finished verification failed'; return false;
                }
                $st['transcript'] = $st['transcript'] . $rec2['data'];
                $cVerify = _aot_tls12_finished($st['master_secret'], 'client finished',
                    hash('sha256', $st['transcript'], true));
                $finMsg = _aot_tls13_frame_handshake(20, $cVerify);
                $st = _aot_tls13_send_record($st, 20, "\x01", false, $err);
                if ($st === false) { $st = []; return false; }
                $st = _aot_tls13_send_record($st, 22, $finMsg, true, $err);
                if ($st === false) { $st = []; return false; }
                $st['transcript'] = $st['transcript'] . $finMsg;
                $st['state'] = 'connected';
                return true;
            }
        } elseif ($type === 11) {
            $ders = _aot_tls12_parse_certificate($msg);
            if ($ders === false) { $st['error'] = 'tls: invalid Certificate'; return false; }
            $pems = [];
            foreach ($ders as $der) $pems[] = _aot_tls13_der_cert_to_pem($der);
            $peerPems = $pems;
            $leaf = _aot_x509_get($pems[0]);
            if ($leaf === null) { $st['error'] = 'tls: invalid leaf certificate'; return false; }
            $st['peer_cert'] = $pems[0];
            $st['peer_leaf_pub'] = $leaf['pem'];
            $st['transcript'] = $st['transcript'] . $msg;
        } elseif ($type === 22) {
            if (strlen($msg) < 8 || ord($msg[0]) !== 22 || ord($msg[4]) !== 1) {
                $st['error'] = 'tls: invalid CertificateStatus'; return false;
            }
            $respLen = _aot_tls13_read_u24($msg, 5);
            if ($respLen === false || 8 + $respLen !== strlen($msg)) {
                $st['error'] = 'tls: invalid CertificateStatus'; return false;
            }
            $stapled = substr($msg, 8, $respLen);
            $st['stapled_ocsp'] = $stapled;
            $st['transcript'] = $st['transcript'] . $msg;
        } elseif ($type === 12) {
            $ske = _aot_tls12_parse_ske($msg);
            if ($ske === false) { $st['error'] = 'tls: invalid ServerKeyExchange'; return false; }
            $signed = $st['client_random'] . $st['server_random'] . $ske['params'];
            if ($st['verify_peer'] && !_aot_tls12_verify_signature($signed, $ske['signature'],
                $ske['hash'], $ske['sig'], $st['peer_cert'])) {
                $st['error'] = 'tls: ServerKeyExchange signature invalid'; return false;
            }
            $serverPub = $ske['pub'];
            $st['transcript'] = $st['transcript'] . $msg;
        } elseif ($type === 13) {
            $st['client_cert_requested'] = true;
            $st['transcript'] = $st['transcript'] . $msg;
        } elseif ($type === 14) {
            $st['transcript'] = $st['transcript'] . $msg;
            if ($st['verify_peer'] && is_array($peerPems)) {
                if (count($st['anchors']) < 1) { $st['error'] = 'tls: no trust anchors'; return false; }
                if (!_aot_tls13_verify_certificate_chain($peerPems, $st['anchors'], $st['hostname'], $st['now'],
                    $st['verify_peer_name'], 'serverAuth', $st['verify_revocation'], $stapled)) {
                    $st['error'] = 'tls: certificate verification failed'; return false;
                }
            }
            break;
        } else {
            $st['error'] = 'tls: unexpected TLS 1.2 handshake message ' . $type;
            return false;
        }
    }
    if ($serverPub === '') { $st['error'] = 'tls: missing ServerKeyExchange'; return false; }
    $pms = _aot_x25519($clientKey, $serverPub);
    if (!is_string($pms) || strlen($pms) !== 32 || hash_equals($pms, str_repeat("\0", 32))) {
        $st['error'] = 'tls: bad key exchange'; return false;
    }
    $clientPub = _aot_x25519($clientKey, "\x09" . str_repeat("\0", 31));
    if (!is_string($clientPub) || strlen($clientPub) !== 32) { $st['error'] = 'tls: key generation failed'; return false; }
    if ($st['client_cert_requested']) {
        $ders = _aot_tls12_load_local_chain($st['local_cert']);
        if ($ders === false) $ders = [];
        $certMsg = count($ders) > 0 ? _aot_tls12_build_certificate($ders) :
            _aot_tls13_frame_handshake(11, "\0\0\0");
        $st = _aot_tls13_send_record($st, 22, $certMsg, false, $err);
        if ($st === false) { $st = []; return false; }
        $st['transcript'] = $st['transcript'] . $certMsg;
        if (count($ders) > 0) $st['client_cert_presented'] = true;
    }
    $cke = _aot_tls13_frame_handshake(16, chr(32) . $clientPub);
    $st = _aot_tls13_send_record($st, 22, $cke, false, $err);
    if ($st === false) { $st = []; return false; }
    $st['transcript'] = $st['transcript'] . $cke;
    if ($st['client_cert_presented']) {
        $priv = _aot_tls12_load_local_key($st['local_pk']);
        if ($priv === false) { $st['error'] = 'tls: invalid local_pk'; return false; }
        $signed = _aot_tls12_sign($st['transcript'], $priv);
        if ($signed === false) { $st['error'] = 'tls: cannot sign CertificateVerify'; return false; }
        $cvMsg = _aot_tls13_frame_handshake(15, $signed[0] . _aot_tls13_u16(strlen($signed[1])) . $signed[1]);
        $st = _aot_tls13_send_record($st, 22, $cvMsg, false, $err);
        if ($st === false) { $st = []; return false; }
        $st['transcript'] = $st['transcript'] . $cvMsg;
    }
    $st['pre_master_secret'] = $pms;
    if (!_aot_tls12_derive_keys($st, $pms)) { $st['error'] = 'tls: key derivation failed'; return false; }
    $st = _aot_tls13_send_record($st, 20, "\x01", false, $err);
    if ($st === false) { $st = []; return false; }
    $cVerify = _aot_tls12_finished($st['master_secret'], 'client finished',
        hash('sha256', $st['transcript'], true));
    $finMsg = _aot_tls13_frame_handshake(20, $cVerify);
    $st = _aot_tls13_send_record($st, 22, $finMsg, true, $err);
    if ($st === false) { $st = []; return false; }
    $st['transcript'] = $st['transcript'] . $finMsg;
    $rec = _aot_tls13_recv_record($st, $err);
    if ($rec === false || !is_array($rec)) { $st['error'] = $err === '' ? 'tls: expected server ChangeCipherSpec' : $err; return false; }
    $st = $rec['state'];
    if ($rec['type'] !== 22 || !$st['ccs_received']) {
        $st['error'] = 'tls: expected server ChangeCipherSpec'; return false;
    }
    $sFin = _aot_tls12_parse_finished($rec['data'], $st['master_secret'], 'server finished', $st['transcript']);
    if (!$sFin) { $st['error'] = 'tls: server Finished verification failed'; return false; }
    $st['transcript'] = $st['transcript'] . $rec['data'];
    if ($st['session_id'] !== '' && $st['tls12_session_key'] !== '') {
        _aot_tls12_session_store('put', $st['tls12_session_key'], [
            'id' => $st['session_id'], 'master' => $st['master_secret'],
            'expires' => time() + 3600]);
    }
    $st['state'] = 'connected';
    return true;
}
function _aot_tls12_parse_finished($msg, $master, $label, $transcript) {
    if (!is_string($msg) || strlen($msg) < 4 || ord($msg[0]) !== 20) return false;
    $len = _aot_tls13_read_u24($msg, 1);
    if ($len === false || $len !== strlen($msg) - 4 || $len !== 12) return false;
    $expected = _aot_tls12_finished($master, $label, hash('sha256', $transcript, true));
    return hash_equals($expected, substr($msg, 4));
}
function _aot_tls12_server_handshake(&$st) {
    $err = '';
    $rec = _aot_tls13_next_handshake($st, $err);
    if ($rec === false || $rec === null || $rec['type'] !== 1) { $st['error'] = 'tls: expected ClientHello'; return false; }
    $st = $rec['state'];
    $chMsg = $rec['message'];
    $ch = _aot_tls13_parse_client_hello12($chMsg);
    if ($ch === false) { $st['error'] = 'tls: invalid TLS 1.2 ClientHello'; return false; }
    $st['client_random'] = $ch['random'];
    $st['transcript'] = $chMsg;
    if ($st['hostname'] === '' && $ch['server_name'] !== '') $st['hostname'] = $ch['server_name'];
    $resumeSession = $ch['session_id'] !== ''
        ? _aot_tls12_session_store('get', $ch['session_id']) : false;
    $st['tls12_resumed'] = is_array($resumeSession) && isset($resumeSession['master']) &&
        strlen($resumeSession['master']) === 48;
    $st['session_id'] = $st['tls12_resumed'] ? $ch['session_id'] : random_bytes(32);
    $serverKey = random_bytes(32);
    $serverPub = _aot_x25519($serverKey, "\x09" . str_repeat("\0", 31));
    if (!is_string($serverPub) || strlen($serverPub) !== 32) { $st['error'] = 'tls: key generation failed'; return false; }
    $st['server_key'] = $serverKey;
    $st['server_random'] = random_bytes(32);
    $keyInfo = _aot_tls12_load_local_key($st['local_pk']);
    if ($keyInfo === false) { $st['error'] = 'tls: invalid local_pk'; return false; }
    $keyDetails = openssl_pkey_get_details($keyInfo);
    $preferEc = is_array($keyDetails) && $keyDetails['type'] === 2;
    $suite = 0;
    if ($preferEc && in_array(0xC02B, $ch['cipher_suites'], true)) $suite = 0xC02B;
    elseif (!$preferEc && in_array(0xC02F, $ch['cipher_suites'], true)) $suite = 0xC02F;
    if ($suite === 0) { $st['error'] = 'tls: no shared cipher suite'; return false; }
    $st['cipher_suite'] = $suite;
    $riData = "\x00";
    if (isset($ch['extensions'][0xFF01]) && strlen($ch['extensions'][0xFF01]) > 0) {
        $riData = $ch['extensions'][0xFF01];
    }
    $shExts = _aot_tls13_extension(0xFF01, $riData);
    $shMsg = _aot_tls13_frame_handshake(2, "\x03\x03" . $st['server_random'] .
        chr(strlen($st['session_id'])) . $st['session_id'] . _aot_tls13_u16($suite) . "\x00" .
        _aot_tls13_u16(strlen($shExts)) . $shExts);
    $st['transcript'] = $st['transcript'] . $shMsg;
    $st = _aot_tls13_send_record($st, 22, $shMsg, false, $err);
    if ($st === false) { $st = []; return false; }
    if ($st['tls12_resumed']) {
        $st['master_secret'] = $resumeSession['master'];
        if (!_aot_tls12_derive_keys($st, $resumeSession['master'], true)) {
            $st['error'] = 'tls: resumed key derivation failed'; return false;
        }
        // RFC 5246 7.4.1.3: server sends CCS + Finished first on resume.
        $sVerify = _aot_tls12_finished($st['master_secret'], 'server finished',
            hash('sha256', $st['transcript'], true));
        $fin = _aot_tls13_frame_handshake(20, $sVerify);
        $st = _aot_tls13_send_record($st, 20, "\x01", false, $err);
        if ($st === false) { $st = []; return false; }
        $st = _aot_tls13_send_record($st, 22, $fin, true, $err);
        if ($st === false) { $st = []; return false; }
        $st['transcript'] = $st['transcript'] . $fin;
        $rec = _aot_tls13_next_handshake($st, $err);
        if ($rec === false || !is_array($rec)) { $st['error'] = $err; return false; }
        $st = $rec['state'];
        if (!$st['ccs_received'] || $rec['type'] !== 20 ||
            !_aot_tls12_parse_finished($rec['message'], $st['master_secret'], 'client finished', $st['transcript'])) {
            $st['error'] = 'tls: resumed client Finished verification failed'; return false;
        }
        $st['transcript'] = $st['transcript'] . $rec['message'];
        $st['state'] = 'connected';
        return true;
    }
    $ders = _aot_tls12_load_local_chain($st['local_cert']);
    if ($ders === false) { $st['error'] = 'tls: invalid local_cert'; return false; }
    $certMsg = _aot_tls12_build_certificate($ders);
    $st = _aot_tls13_send_record($st, 22, $certMsg, false, $err);
    if ($st === false) { $st = []; return false; }
    $st['transcript'] = $st['transcript'] . $certMsg;
    if (isset($ch['extensions'][5]) && $st['ocsp_response'] !== '') {
        $ocsp = $st['ocsp_response'];
        if (strpos($ocsp, '-----BEGIN ') === false) {
            $loaded = @file_get_contents($ocsp);
            if (is_string($loaded) && $loaded !== '') $ocsp = $loaded;
        }
        if (strpos($ocsp, '-----BEGIN ') === false) {
            $p = _aot_pem_decode($ocsp);
            if ($p !== null && $p[0] === 'OCSP RESPONSE') $ocsp = $p[1];
        }
        $statusMsg = _aot_tls13_frame_handshake(22, "\x01" . _aot_tls13_u24(strlen($ocsp)) . $ocsp);
        $st = _aot_tls13_send_record($st, 22, $statusMsg, false, $err);
        if ($st === false) { $st = []; return false; }
        $st['transcript'] = $st['transcript'] . $statusMsg;
    }
    $priv = _aot_tls12_load_local_key($st['local_pk']);
    if ($priv === false) { $st['error'] = 'tls: invalid local_pk'; return false; }
    $params = "\x03\x00\x1d\x20" . $serverPub;
    $signed = $st['client_random'] . $st['server_random'] . $params;
    $sigInfo = _aot_tls12_sign($signed, $priv);
    if ($sigInfo === false) { $st['error'] = 'tls: cannot sign ServerKeyExchange'; return false; }
    $ske = _aot_tls12_build_ske($params, $sigInfo[0], $sigInfo[1]);
    $st = _aot_tls13_send_record($st, 22, $ske, false, $err);
    if ($st === false) { $st = []; return false; }
    $st['transcript'] = $st['transcript'] . $ske;
    if ($st['verify_client']) {
        $cr = _aot_tls13_frame_handshake(13, "\x02\x01\x03" . "\x00\x08\x04\x03\x05\x03\x04\x01\x08\x04" . "\x00\x00");
        $st = _aot_tls13_send_record($st, 22, $cr, false, $err);
        if ($st === false) { $st = []; return false; }
        $st['transcript'] = $st['transcript'] . $cr;
    }
    $shd = _aot_tls13_frame_handshake(14, '');
    $st = _aot_tls13_send_record($st, 22, $shd, false, $err);
    if ($st === false) { $st = []; return false; }
    $st['transcript'] = $st['transcript'] . $shd;
    $pms = '';
    for ($step = 0; $step < 16; $step++) {
        $rec = _aot_tls13_next_handshake($st, $err);
        if ($rec === false || $rec === null) { $st['error'] = $err === '' ? 'tls: peer closed' : $err; return false; }
        $st = $rec['state'];
        if ($st['ccs_received'] && $rec['type'] === 20) {
            if (!_aot_tls12_parse_finished($rec['message'], $st['master_secret'], 'client finished', $st['transcript'])) {
                $st['error'] = 'tls: client Finished verification failed'; return false;
            }
            $st['transcript'] = $st['transcript'] . $rec['message'];
            $sVerify = _aot_tls12_finished($st['master_secret'], 'server finished',
                hash('sha256', $st['transcript'], true));
            $fin = _aot_tls13_frame_handshake(20, $sVerify);
            $st = _aot_tls13_send_record($st, 20, "\x01", false, $err);
            if ($st === false) { $st = []; return false; }
            $st = _aot_tls13_send_record($st, 22, $fin, true, $err);
            if ($st === false) { $st = []; return false; }
            $st['transcript'] = $st['transcript'] . $fin;
            _aot_tls12_session_store('put', $st['session_id'], [
                'master' => $st['master_secret'], 'hostname' => $st['hostname'],
                'suite' => $st['cipher_suite'], 'expires' => time() + 3600]);
            $st['state'] = 'connected';
            return true;
        }
        $type = $rec['type'];
        $msg = $rec['message'];
        if ($type === 16) {
            if (strlen($msg) < 5 || ord($msg[0]) !== 16 || _aot_tls13_read_u24($msg, 1) !== 33 ||
                ord($msg[4]) !== 32) {
                $st['error'] = 'tls: invalid ClientKeyExchange'; return false;
            }
            $pms = _aot_x25519($serverKey, substr($msg, 5, 32));
            if (!is_string($pms) || strlen($pms) !== 32 || hash_equals($pms, str_repeat("\0", 32))) {
                $st['error'] = 'tls: bad key exchange'; return false;
            }
            $st['pre_master_secret'] = $pms;
            $st['transcript'] = $st['transcript'] . $msg;
        } elseif ($type === 11) {
            $ders = _aot_tls12_parse_certificate($msg);
            if ($ders === false) { $st['error'] = 'tls: invalid client Certificate'; return false; }
            if (count($ders) === 0 && $st['verify_client']) { $st['error'] = 'tls: client certificate required'; return false; }
            if (count($ders) > 0) {
                $pems = [];
                foreach ($ders as $der) $pems[] = _aot_tls13_der_cert_to_pem($der);
                if ($st['verify_client']) {
                    if (count($st['anchors']) < 1) { $st['error'] = 'tls: no client trust anchors'; return false; }
                    if (!_aot_tls13_verify_certificate_chain($pems, $st['anchors'], '', $st['now'], false, 'clientAuth')) {
                        $st['error'] = 'tls: client certificate verification failed'; return false;
                    }
                }
                $leaf = _aot_x509_get($pems[0]);
                if ($leaf === null) { $st['error'] = 'tls: invalid client leaf'; return false; }
                $st['client_cert_presented'] = true;
                $st['client_leaf_cert'] = $pems[0];
            }
            $st['transcript'] = $st['transcript'] . $msg;
        } elseif ($type === 15) {
            if (!$st['client_cert_presented']) { $st['error'] = 'tls: client CertificateVerify without Certificate'; return false; }
            if (strlen($msg) < 8 || ord($msg[0]) !== 15) { $st['error'] = 'tls: invalid CertificateVerify'; return false; }
            $hash = ord($msg[4]);
            $sig = ord($msg[5]);
            $slen = _aot_tls13_read_u16($msg, 6);
            if ($slen === false || 8 + $slen !== strlen($msg) ||
                !_aot_tls12_verify_signature($st['transcript'], substr($msg, 8), $hash, $sig, $st['client_leaf_cert'])) {
                $st['error'] = 'tls: client CertificateVerify invalid'; return false;
            }
            $st['transcript'] = $st['transcript'] . $msg;
        } else {
            $st['error'] = 'tls: unexpected client message ' . $type;
            return false;
        }
    }
    $st['error'] = 'tls: client handshake timeout';
    return false;
}
function _aot_tls13_parse_client_hello12($msg) {
    if (!is_string($msg) || strlen($msg) < 4 || ord($msg[0]) !== 1) return false;
    $len = _aot_tls13_read_u24($msg, 1);
    if ($len === false || $len !== strlen($msg) - 4 || substr($msg, 4, 2) !== "\x03\x03") return false;
    $body = substr($msg, 4);
    $random = substr($body, 2, 32);
    $pos = 34;
    $sidLen = ord($body[$pos]);
    $pos++;
    if ($sidLen > 32 || $pos + $sidLen + 4 > strlen($body)) return false;
    $sessionId = substr($body, $pos, $sidLen);
    $pos += $sidLen;
    $suitesLen = _aot_tls13_read_u16($body, $pos);
    if ($suitesLen === false || $suitesLen < 2 || $suitesLen % 2 !== 0 || $pos + 2 + $suitesLen + 2 > strlen($body)) return false;
    $pos += 2;
    $suites = [];
    for ($i = 0; $i < $suitesLen; $i += 2) $suites[] = _aot_tls13_read_u16($body, $pos + $i);
    $pos += $suitesLen;
    $compLen = ord($body[$pos]);
    $pos += 1 + $compLen;
    if ($pos + 2 > strlen($body)) return false;
    $extLen = _aot_tls13_read_u16($body, $pos);
    if ($extLen === false || $pos + 2 + $extLen !== strlen($body)) return false;
    $exts = _aot_tls13_parse_extensions_list(substr($body, $pos + 2));
    if ($exts === false) return false;
    if (isset($exts[10]) && strpos($exts[10], "\x00\x1d") === false) return false;
    $serverName = '';
    if (isset($exts[0])) {
        $sn = _aot_tls13_parse_extensions_list("\x00\x00" . $exts[0]);
        if (is_array($sn) && isset($sn[0]) && strlen($sn[0]) >= 3) $serverName = substr($sn[0], 3);
    }
    return ['random' => $random, 'session_id' => $sessionId, 'cipher_suites' => $suites,
        'server_name' => $serverName, 'extensions' => $exts];
}
function _aot_tls13_key_update(&$st, $request) {
    $secret = $st['write_ap_secret'];
    if ($secret === '') return false;
    $next = _aot_tls13_hkdf_expand_label($secret, 'traffic upd', '', 32);
    if ($next === false) return false;
    $keys = _aot_tls13_traffic_keys($next);
    if ($keys === false) return false;
    $keys['seq'] = 0;
    $st['write_keys'] = $keys;
    $st['write_ap_secret'] = $next;
    $err = '';
    $st = _aot_tls13_send_record($st, 24, chr($request ? 0 : 1), true, $err);
    if ($st === false) return false;
    return true;
}
function _aot_tls13_send_app(&$st, $data, &$err) {
    $data = '' . $data;
    $total = strlen($data);
    $off = 0;
    while ($off < $total) {
        $chunk = substr($data, $off, 16384);
        $off += strlen($chunk);
        $st = _aot_tls13_send_record($st, 23, $chunk, true, $err);
        if ($st === false) return false;
    }
    return true;
}
function _aot_tls13_recv_app(&$st, $maxLen, &$err) {
    if (strlen($st['app_buf']) > 0) {
        $out = substr($st['app_buf'], 0, $maxLen);
        $st['app_buf'] = substr($st['app_buf'], strlen($out));
        return ['state' => $st, 'data' => $out];
    }
    for ($attempt = 0; $attempt < 64; $attempt++) {
        $rec = _aot_tls13_recv_record($st, $err);
        if ($rec === false) return false;
        if (!is_array($rec) || $rec['type'] === 0) return ['state' => $st, 'data' => ''];
        $st = $rec['state'];
        if ($rec['type'] === 23) {
            $out = substr($rec['data'], 0, $maxLen);
            $st['app_buf'] = substr($rec['data'], strlen($out));
            return ['state' => $st, 'data' => $out];
        }
        if ($rec['type'] === 22) {
            $st['handshake_buf'] = $st['handshake_buf'] . $rec['data'];
            $hs = _aot_tls13_handshake_buffer_feed($st['handshake_buf'], '');
            if ($hs === false) { $err = 'tls: bad post-handshake framing'; return false; }
            $st['handshake_buf'] = $hs['buffer'];
            foreach ($hs['messages'] as $msg) {
                $type = ord($msg[0]);
                if ($type === 4) { _aot_tls13_handle_new_session_ticket($st, $msg); continue; }
                if ($type === 24) {
                    if (strlen($msg) !== 5) { $err = 'tls: bad KeyUpdate'; return false; }
                    $req = ord($msg[4]);
                    $secret = $st['read_ap_secret'];
                    if ($secret === '') { $err = 'tls: no application read secret'; return false; }
                    $next = _aot_tls13_hkdf_expand_label($secret, 'traffic upd', '', 32);
                    if ($next === false) { $err = 'tls: KeyUpdate derivation failed'; return false; }
                    $keys = _aot_tls13_traffic_keys($next);
                    if ($keys === false) { $err = 'tls: KeyUpdate keys failed'; return false; }
                    $keys['seq'] = 0;
                    $st['read_keys'] = $keys;
                    $st['read_ap_secret'] = $next;
                    if ($req === 0) {
                        if (!_aot_tls13_key_update($st, false)) { $err = 'tls: KeyUpdate reply failed'; return false; }
                    }
                    continue;
                }
                $err = 'tls: unexpected post-handshake message ' . $type;
                return false;
            }
            continue;
        }
        $err = 'tls: unexpected post-handshake record ' . $rec['type'];
        return false;
    }
    $err = 'tls: too many post-handshake control records';
    return false;
}
function _aot_tls13_session_cache($op, $key, $value = null) {
    static $sessions = null;
    if ($sessions === null) $sessions = [];
    if ($op === 'get') return isset($sessions[$key]) ? $sessions[$key] : false;
    if ($op === 'put') { $sessions[$key] = $value; return true; }
    if ($op === 'clear') { $sessions = []; return true; }
    return false;
}
function _aot_tls13_ticket_store($op, $ticket, $value = null) {
    static $tickets = null;
    if ($tickets === null) $tickets = [];
    if ($op === 'get') return isset($tickets[$ticket]) ? $tickets[$ticket] : false;
    if ($op === 'put') {
        if (count($tickets) >= 1024) $tickets = [];
        $tickets[$ticket] = $value;
        return true;
    }
    if ($op === 'clear') { $tickets = []; return true; }
    return false;
}
function _aot_tls13_early_secret($psk) {
    if (!is_string($psk) || strlen($psk) !== 32) return false;
    return _aot_tls13_hkdf_extract(str_repeat("\0", 32), $psk);
}
function _aot_tls13_binder_key($psk) {
    $early = _aot_tls13_early_secret($psk);
    if ($early === false) return false;
    $binder = _aot_tls13_derive_secret($early, 'res binder', hash('sha256', '', true));
    if ($binder === false) return false;
    return _aot_tls13_hkdf_expand_label($binder, 'finished', '', 32);
}
function _aot_tls13_resumption_secret($masterSecret, $transcriptHash) {
    if (!is_string($masterSecret) || strlen($masterSecret) !== 32) return false;
    return _aot_tls13_derive_secret($masterSecret, 'res master', $transcriptHash);
}
function _aot_tls13_handle_new_session_ticket(&$st, $msg) {
    if (!is_string($msg) || strlen($msg) < 4 || ord($msg[0]) !== 4) return false;
    $bodyLen = _aot_tls13_read_u24($msg, 1);
    if ($bodyLen === false || $bodyLen !== strlen($msg) - 4 || $bodyLen < 10) return false;
    $body = substr($msg, 4);
    $lifetime = ord($body[0]) | (ord($body[1]) << 8) | (ord($body[2]) << 16) | (ord($body[3]) << 24);
    $ageAdd = (ord($body[4]) << 24) | (ord($body[5]) << 16) | (ord($body[6]) << 8) | ord($body[7]);
    $pos = 8; // ticket_lifetime + ticket_age_add
    $nonceLen = ord($body[$pos]);
    $pos++;
    if ($pos + $nonceLen + 3 > strlen($body)) return false;
    $nonce = substr($body, $pos, $nonceLen);
    $pos += $nonceLen;
    $ticketLen = _aot_tls13_read_u16($body, $pos);
    if ($ticketLen === false || $ticketLen < 1 || $pos + 2 + $ticketLen + 2 > strlen($body)) return false;
    $ticket = substr($body, $pos + 2, $ticketLen);
    $pos += 2 + $ticketLen;
    $extLen = _aot_tls13_read_u16($body, $pos);
    if ($extLen === false || $pos + 2 + $extLen !== strlen($body)) return false;
    $exts = _aot_tls13_parse_extensions_list(substr($body, $pos + 2));
    if ($exts === false) return false;
    $resumption = $st['resumption_master_secret'];
    if ($resumption === '' || strlen($resumption) !== 32) return false;
    $psk = _aot_tls13_hkdf_expand_label($resumption, 'resumption', $nonce, 32);
    if (!is_string($psk) || strlen($psk) !== 32) return false;
    $key = $st['session_key'] !== '' ? $st['session_key'] : $st['hostname'];
    if ($lifetime === 0) return true; // session tickets disabled by server
    _aot_tls13_session_cache('put', $key, ['ticket' => $ticket, 'psk' => $psk,
        'nonce' => $nonce, 'age_add' => $ageAdd, 'issued' => time(), 'early' => isset($exts[42]),
        'expires' => time() + ($lifetime > 86400 ? 86400 : $lifetime)]);
    return true;
}
function _aot_tls13_issue_new_session_ticket(&$st, &$err) {
    $resumption = $st['resumption_master_secret'];
    if ($resumption === '' || strlen($resumption) !== 32) return true;
    $nonce = random_bytes(16);
    $ticket = random_bytes(32);
    $psk = _aot_tls13_hkdf_expand_label($resumption, 'resumption', $nonce, 32);
    if (!is_string($psk) || strlen($psk) !== 32) return false;
    _aot_tls13_ticket_store('put', $ticket, ['psk' => $psk, 'nonce' => $nonce,
        'issued' => time(), 'lifetime' => 3600]);
    $exts = '';
    if ($st['max_early_data_size'] > 0) {
        $exts = _aot_tls13_extension(42, _aot_tls13_u16(0) . _aot_tls13_u16($st['max_early_data_size']));
    }
    $body = _aot_tls13_u16(0) . _aot_tls13_u16(3600) . random_bytes(4) .
        chr(strlen($nonce)) . $nonce .
        _aot_tls13_u16(strlen($ticket)) . $ticket . _aot_tls13_u16(strlen($exts)) . $exts;
    $msg = _aot_tls13_frame_handshake(4, $body);
    $st = _aot_tls13_send_record($st, 22, $msg, true, $err);
    return $st !== false;
}
function _aot_tls13_der_bundle_ders($data) {
    if (!is_string($data) || $data === '') return false;
    $out = [];
    $pos = 0;
    $len = strlen($data);
    for ($i = 0; $i < 256 && $pos < $len; $i++) {
        $r = _aot_der_read($data, $pos);
        if ($r === null || $r[0] !== 0x30 || $r[2] <= $pos || $r[2] > $len) break;
        $out[] = substr($data, $pos, $r[2] - $pos);
        $pos = $r[2];
    }
    return count($out) > 0 && $pos === $len ? $out : false;
}
function _aot_tls13_parse_ca_bundle($data) {
    if (!is_string($data) || $data === '') return [];
    $ders = _aot_tls13_der_bundle_ders($data);
    if ($ders === false) $ders = _aot_tls13_cert_chain_ders($data);
    if ($ders === false) return [];
    $out = [];
    foreach ($ders as $der) $out[] = _aot_tls13_der_cert_to_pem($der);
    return $out;
}
function _aot_tls13_load_ca_bundle($path) {
    if (!is_string($path) || $path === '') return [];
    $data = @file_get_contents($path);
    if (!is_string($data) || $data === '') return [];
    return _aot_tls13_parse_ca_bundle($data);
}
function _aot_tls13_default_anchors() {
    static $cache = null;
    if ($cache !== null) return $cache;
    $paths = ['/etc/ssl/certs/ca-certificates.crt', '/etc/pki/tls/certs/ca-bundle.crt', '/etc/ssl/ca-bundle.pem'];
    foreach ($paths as $p) {
        $a = _aot_tls13_load_ca_bundle($p);
        if (count($a) > 0) { $cache = $a; return $a; }
    }
    $win = __aot_win_root_certs();
    if (is_string($win) && $win !== '') {
        $a = _aot_tls13_parse_ca_bundle($win);
        if (count($a) > 0) { $cache = $a; return $a; }
    }
    return [];
}
function _aot_tls13_opts_from_context($context, $role = 'client', $cryptoMethod = null) {
    $ssl = [];
    if (is_array($context)) {
        if (isset($context['ssl']) && is_array($context['ssl'])) $ssl = $context['ssl'];
        elseif (isset($context['options']) && is_array($context['options']) &&
            isset($context['options']['ssl']) && is_array($context['options']['ssl'])) {
            $ssl = $context['options']['ssl'];
        }
    }
    $opts = [
        'verify_peer' => isset($ssl['verify_peer']) ? (bool) $ssl['verify_peer'] : true,
        'verify_peer_name' => isset($ssl['verify_peer_name']) ? (bool) $ssl['verify_peer_name'] : true,
        'hostname' => isset($ssl['peer_name']) ? '' . $ssl['peer_name'] : '',
        'local_cert' => isset($ssl['local_cert']) ? '' . $ssl['local_cert'] : '',
        'local_pk' => isset($ssl['local_pk']) ? '' . $ssl['local_pk'] : '',
        'verify_client' => isset($ssl['verify_client']) ? (bool) $ssl['verify_client'] :
            ($role === 'server' && isset($ssl['verify_peer']) && (bool) $ssl['verify_peer']),
        'early_data' => isset($ssl['early_data']) ? '' . $ssl['early_data'] : '',
        'max_early_data_size' => isset($ssl['max_early_data_size']) ? intval($ssl['max_early_data_size']) : 0,
        'session_key' => isset($ssl['session_key']) ? '' . $ssl['session_key'] : '',
        'verify_revocation' => isset($ssl['verify_revocation']) ? (bool) $ssl['verify_revocation'] : false,
        'ocsp_stapling' => isset($ssl['ocsp_stapling']) ? (bool) $ssl['ocsp_stapling'] : false,
        'ocsp_response' => isset($ssl['ocsp_response']) ? '' . $ssl['ocsp_response'] : '',
        'alpn_offer' => isset($ssl['alpn']) && is_array($ssl['alpn']) ? implode(',', $ssl['alpn']) :
            (isset($ssl['alpn']) && is_string($ssl['alpn']) ? $ssl['alpn'] : ''),
        'debug' => isset($ssl['debug']) ? (bool) $ssl['debug'] : false,
    ];
    $anchors = [];
    $caPath = isset($ssl['cafile']) && is_string($ssl['cafile']) && $ssl['cafile'] !== ''
        ? $ssl['cafile'] : '';
    if ($role === 'server' && isset($ssl['client_cafile']) && is_string($ssl['client_cafile']) &&
        $ssl['client_cafile'] !== '') $caPath = $ssl['client_cafile'];
    if ($caPath !== '') {
        $anchors = _aot_tls13_load_ca_bundle($caPath);
    }
    if (count($anchors) === 0 && $opts['verify_peer']) $anchors = _aot_tls13_default_anchors();
    $opts['anchors'] = $anchors;
    $version = '1.3';
    if (is_int($cryptoMethod) && ($cryptoMethod === 8 || $cryptoMethod === 9 ||
        $cryptoMethod === 16 || $cryptoMethod === 17 || $cryptoMethod === 32 || $cryptoMethod === 33)) {
        $version = '1.2';
    }
    if (isset($ssl['max_version']) && ('' . $ssl['max_version'] === '1.2' ||
        intval($ssl['max_version']) === 12 || intval($ssl['max_version']) === 0x0303)) $version = '1.2';
    if (isset($ssl['version']) && ('' . $ssl['version'] === '1.2' ||
        intval($ssl['version']) === 12 || intval($ssl['version']) === 0x0303)) $version = '1.2';
    if (isset($ssl['min_version']) && ('' . $ssl['min_version'] === '1.3' ||
        intval($ssl['min_version']) === 13)) $version = '1.3';
    $opts['version'] = $version;
    return $opts;
}
function _aot_tls13_enable_on_handle($handle, $role, $context, $host = '', $cryptoMethod = null) {
    $st = _aot_fh_get($handle);
    if (!is_array($st) || empty($st['sock']) || !isset($st['fd'])) return false;
    if (isset($st['tls']) && is_array($st['tls']) && isset($st['tls']['state']) &&
        $st['tls']['state'] === 'connected') return true;
    $opts = _aot_tls13_opts_from_context($context, $role, $cryptoMethod);
    if ($host !== '' && $opts['hostname'] === '') $opts['hostname'] = $host;
    if (isset($st['timeout_ms'])) $opts['timeout_ms'] = intval($st['timeout_ms']);
    $tls = _aot_tls13_state_init($st['fd'], $role, $opts);
    if ($tls === false) return false;
    if ($opts['version'] === '1.2') {
        $ok = $role === 'client' ? _aot_tls12_client_handshake($tls) : _aot_tls12_server_handshake($tls);
    } else {
        $ok = $role === 'client' ? _aot_tls13_client_handshake($tls) : _aot_tls13_server_handshake($tls);
    }
    if (!$ok) {
        $st['tls_error'] = $tls['error'];
        _aot_fh_set($handle, $st);
        return false;
    }
    $st['tls'] = $tls;
    _aot_fh_set($handle, $st);
    return true;
}
function _aot_tls_fill_rbuf($handle, &$st) {
    if (empty($st['sock']) || !isset($st['tls']) || !is_array($st['tls'])) return true;
    $tls = $st['tls'];
    if (!isset($tls['state']) || $tls['state'] !== 'connected') {
        $st['eof'] = true;
        _aot_fh_set($handle, $st);
        return false;
    }
    if (isset($st['rbuf']) && strlen($st['rbuf']) > 0) return true;
    if (isset($tls['app_buf']) && strlen($tls['app_buf']) > 0) {
        $st['rbuf'] = $st['rbuf'] . $tls['app_buf'];
        $tls['app_buf'] = '';
        $st['tls'] = $tls;
        _aot_fh_set($handle, $st);
        return true;
    }
    $err = '';
    $r = _aot_tls13_recv_app($tls, 16384, $err);
    if ($r === false) {
        $st['eof'] = true;
        $st['tls_error'] = $err;
        $st['tls'] = $tls;
        _aot_fh_set($handle, $st);
        return false;
    }
    $tls = $r['state'];
    $st['tls'] = $tls;
    if ($r['data'] === '') {
        $st['eof'] = true;
        _aot_fh_set($handle, $st);
        return true;
    }
    $st['rbuf'] = $st['rbuf'] . $r['data'];
    _aot_fh_set($handle, $st);
    return true;
}
function _aot_tls_stream_write($handle, $data) {
    $st = _aot_fh_get($handle);
    if (!is_array($st) || empty($st['sock']) || !isset($st['tls']) || !is_array($st['tls'])) return false;
    $tls = $st['tls'];
    $err = '';
    if (!_aot_tls13_send_app($tls, $data, $err)) {
        $st['tls_error'] = $err;
        $st['tls'] = $tls;
        _aot_fh_set($handle, $st);
        return false;
    }
    $st['tls'] = $tls;
    _aot_fh_set($handle, $st);
    return strlen($data);
}
function _aot_tls_close_notify($st) {
    if (!is_array($st) || !isset($st['tls']) || !is_array($st['tls'])) return;
    $tls = $st['tls'];
    if (!isset($tls['state']) || $tls['state'] !== 'connected') return;
    $err = '';
    if (isset($tls['version']) && $tls['version'] === '1.2') {
        if (!isset($tls['tls12_write'])) return;
        $keys = $tls['tls12_write'];
        $record = _aot_tls12_seal($keys['key'], $keys['iv'], $keys['seq'], 21, "\x01\x00");
        if ($record !== false) _aot_tls13_send_raw($tls['fd'], $record, $tls['timeout_ms']);
        return;
    }
    if (!isset($tls['write_keys'])) return;
    _aot_tls13_send_record($tls, 21, "\x01\x00", true, $err);
}

function _aot_aes_sbox() {
    static $s = null;
    if ($s === null) {
        $s = hex2bin('637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b27509832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cfd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdbe0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9ee1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16');
    }
    return $s;
}
function _aot_aes_isbox() {
    static $s = null;
    if ($s === null) {
        $s = hex2bin('52096ad53036a538bf40a39e81f3d7fb7ce339829b2fff87348e4344c4dee9cb547b9432a6c2233dee4c950b42fac34e082ea16628d924b2765ba2496d8bd12572f8f66486689816d4a45ccc5d65b6926c704850fdedb9da5e154657a78d9d8490d8ab008cbcd30af7e45805b8b34506d02c1e8fca3f0f02c1afbd0301138a6b3a9111414f67dcea97f2cfcef0b4e67396ac7422e7ad3585e2f937e81c75df6e47f11a711d29c5896fb7620eaa18be1bfc563e4bc6d279209adbc0fe78cd5af41fdda8338807c731b11210592780ec5f60517fa919b54a0d2de57a9f93c99cefa0e03b4dae2af5b0c8ebbb3c83539961172b047eba77d626e169146355210c7d');
    }
    return $s;
}
function _aot_aes_gf($a, $b) {
    $p = 0;
    $x = $a;
    $y = $b;
    for ($i = 0; $i < 8; $i++) {
        if (($y & 1) !== 0) $p = $p ^ $x;
        $hi = $x & 0x80;
        $x = ($x << 1) & 0xFF;
        if ($hi !== 0) $x = $x ^ 0x1B;
        $y = $y >> 1;
    }
    return $p;
}
function _aot_aes_expand($key) {
    $nk = intdiv(strlen($key), 4);
    $nr = $nk + 6;
    $total = 4 * ($nr + 1);
    $w = [];
    for ($i = 0; $i < $nk; $i++) {
        $w[$i] = [ord($key[$i * 4]), ord($key[$i * 4 + 1]), ord($key[$i * 4 + 2]), ord($key[$i * 4 + 3])];
    }
    $sb = _aot_aes_sbox();
    $rcon = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];
    for ($i = $nk; $i < $total; $i++) {
        $t = $w[$i - 1];
        if ($i % $nk === 0) {
            $tmp = $t[0];
            $t[0] = $t[1];
            $t[1] = $t[2];
            $t[2] = $t[3];
            $t[3] = $tmp;
            for ($j = 0; $j < 4; $j++) $t[$j] = ord($sb[$t[$j]]);
            $t[0] = $t[0] ^ $rcon[intdiv($i, $nk) - 1];
        } elseif ($nk > 6 && $i % $nk === 4) {
            for ($j = 0; $j < 4; $j++) $t[$j] = ord($sb[$t[$j]]);
        }
        $p = $w[$i - $nk];
        $w[$i] = [$p[0] ^ $t[0], $p[1] ^ $t[1], $p[2] ^ $t[2], $p[3] ^ $t[3]];
    }
    $flat = '';
    for ($i = 0; $i < $total; $i++) {
        $flat = $flat . chr($w[$i][0]) . chr($w[$i][1]) . chr($w[$i][2]) . chr($w[$i][3]);
    }
    return [$flat, $nr];
}
function _aot_aes_enc_block($block, $rk, $nr) {
    $sb = _aot_aes_sbox();
    $s = [];
    for ($i = 0; $i < 16; $i++) $s[$i] = ord($block[$i]) ^ ord($rk[$i]);
    for ($r = 1; $r <= $nr; $r++) {
        $t = [];
        for ($i = 0; $i < 16; $i++) $t[$i] = ord($sb[$s[$i]]);
        $u = [];
        for ($row = 0; $row < 4; $row++) {
            for ($c = 0; $c < 4; $c++) {
                $u[$row + 4 * $c] = $t[$row + 4 * (($c + $row) % 4)];
            }
        }
        if ($r < $nr) {
            $v = [];
            for ($c = 0; $c < 4; $c++) {
                $a0 = $u[4 * $c];
                $a1 = $u[4 * $c + 1];
                $a2 = $u[4 * $c + 2];
                $a3 = $u[4 * $c + 3];
                $v[4 * $c] = _aot_aes_gf($a0, 2) ^ _aot_aes_gf($a1, 3) ^ $a2 ^ $a3;
                $v[4 * $c + 1] = $a0 ^ _aot_aes_gf($a1, 2) ^ _aot_aes_gf($a2, 3) ^ $a3;
                $v[4 * $c + 2] = $a0 ^ $a1 ^ _aot_aes_gf($a2, 2) ^ _aot_aes_gf($a3, 3);
                $v[4 * $c + 3] = _aot_aes_gf($a0, 3) ^ $a1 ^ $a2 ^ _aot_aes_gf($a3, 2);
            }
            $u = $v;
        }
        $off = $r * 16;
        for ($i = 0; $i < 16; $i++) $s[$i] = $u[$i] ^ ord($rk[$off + $i]);
    }
    $out = '';
    for ($i = 0; $i < 16; $i++) $out = $out . chr($s[$i]);
    return $out;
}
function _aot_aes_dec_block($block, $rk, $nr) {
    $isb = _aot_aes_isbox();
    $s = [];
    $off = $nr * 16;
    for ($i = 0; $i < 16; $i++) $s[$i] = ord($block[$i]) ^ ord($rk[$off + $i]);
    for ($r = $nr - 1; $r >= 0; $r--) {
        $t = [];
        for ($row = 0; $row < 4; $row++) {
            for ($c = 0; $c < 4; $c++) {
                $t[$row + 4 * $c] = $s[$row + 4 * (($c - $row + 4) % 4)];
            }
        }
        $u = [];
        for ($i = 0; $i < 16; $i++) $u[$i] = ord($isb[$t[$i]]);
        $off = $r * 16;
        for ($i = 0; $i < 16; $i++) $u[$i] = $u[$i] ^ ord($rk[$off + $i]);
        if ($r > 0) {
            $v = [];
            for ($c = 0; $c < 4; $c++) {
                $a0 = $u[4 * $c];
                $a1 = $u[4 * $c + 1];
                $a2 = $u[4 * $c + 2];
                $a3 = $u[4 * $c + 3];
                $v[4 * $c] = _aot_aes_gf($a0, 14) ^ _aot_aes_gf($a1, 11) ^ _aot_aes_gf($a2, 13) ^ _aot_aes_gf($a3, 9);
                $v[4 * $c + 1] = _aot_aes_gf($a0, 9) ^ _aot_aes_gf($a1, 14) ^ _aot_aes_gf($a2, 11) ^ _aot_aes_gf($a3, 13);
                $v[4 * $c + 2] = _aot_aes_gf($a0, 13) ^ _aot_aes_gf($a1, 9) ^ _aot_aes_gf($a2, 14) ^ _aot_aes_gf($a3, 11);
                $v[4 * $c + 3] = _aot_aes_gf($a0, 11) ^ _aot_aes_gf($a1, 13) ^ _aot_aes_gf($a2, 9) ^ _aot_aes_gf($a3, 14);
            }
            $u = $v;
        }
        $s = $u;
    }
    $out = '';
    for ($i = 0; $i < 16; $i++) $out = $out . chr($s[$i]);
    return $out;
}
function _aot_ossl_cipher($method) {
    static $map = null;
    if ($map === null) {
        $map = [
            'aes-128-cbc' => [16, 16, 'cbc'], 'aes-192-cbc' => [24, 16, 'cbc'], 'aes-256-cbc' => [32, 16, 'cbc'],
            'aes-128-ecb' => [16, 0, 'ecb'], 'aes-192-ecb' => [24, 0, 'ecb'], 'aes-256-ecb' => [32, 0, 'ecb'],
            'aes-128-ctr' => [16, 16, 'ctr'], 'aes-192-ctr' => [24, 16, 'ctr'], 'aes-256-ctr' => [32, 16, 'ctr'],
            'aes-128-gcm' => [16, 12, 'gcm'], 'aes-192-gcm' => [24, 12, 'gcm'], 'aes-256-gcm' => [32, 12, 'gcm'],
        ];
    }
    $m = strtolower('' . $method);
    return isset($map[$m]) ? $map[$m] : null;
}
function openssl_get_cipher_methods($aliases = false) {
    return ['aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc',
        'aes-128-ecb', 'aes-192-ecb', 'aes-256-ecb',
        'aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr',
        'aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm'];
}
function openssl_cipher_iv_length($cipher) {
    $c = _aot_ossl_cipher($cipher);
    if ($c === null) return false;
    return $c[1];
}
function _aot_aes_key_iv($passphrase, $iv, $keyLen, $ivLen, $opt, $mode = '') {
    $key = '' . $passphrase;
    if (strlen($key) > $keyLen) {
        if (($opt & 4) !== 0) return false;
        $key = substr($key, 0, $keyLen);
    } elseif (strlen($key) < $keyLen) {
        $key = $key . str_repeat("\0", $keyLen - strlen($key));
    }
    $ivs = '' . $iv;
    if ($ivLen > 0 && $mode !== 'gcm') {
        if (strlen($ivs) < $ivLen) $ivs = $ivs . str_repeat("\0", $ivLen - strlen($ivs));
        elseif (strlen($ivs) > $ivLen) $ivs = substr($ivs, 0, $ivLen);
    } else {
        if ($ivLen === 0) $ivs = '';
    }
    return [$key, $ivs];
}
function _aot_gcm_xor_block($left, $right) {
    $out = '';
    for ($i = 0; $i < 16; $i++) $out .= chr(ord($left[$i]) ^ ord($right[$i]));
    return $out;
}
function _aot_gcm_mul($x, $y) {
    $z = str_repeat("\0", 16);
    $v = $y;
    for ($i = 0; $i < 128; $i++) {
        $byte = ord($x[intdiv($i, 8)]);
        if (($byte & (1 << (7 - ($i % 8)))) !== 0) $z = _aot_gcm_xor_block($z, $v);
        $lsb = ord($v[15]) & 1;
        $shifted = '';
        $carry = 0;
        for ($j = 0; $j < 16; $j++) {
            $current = ord($v[$j]);
            $next = ($current >> 1) | ($carry << 7);
            // Fold the reduction polynomial into the first output byte while
            // constructing the block. Avoid mutating a string offset here:
            // GHASH executes this path for every bit, and the generic
            // copy-on-write string-offset runtime helper is unnecessary.
            if ($j === 0 && $lsb !== 0) $next = $next ^ 0xE1;
            $shifted .= chr($next);
            $carry = $current & 1;
        }
        $v = $shifted;
    }
    return $z;
}
function _aot_gcm_len64($length) {
    $length = intval($length);
    return _aot_be32(intdiv($length, 536870912)) . _aot_be32(($length % 536870912) * 8);
}
function _aot_gcm_hash_blocks($state, $hashKey, $data) {
    $length = strlen($data);
    for ($offset = 0; $offset < $length; $offset += 16) {
        $block = substr($data, $offset, 16);
        if (strlen($block) < 16) $block .= str_repeat("\0", 16 - strlen($block));
        $state = _aot_gcm_mul(_aot_gcm_xor_block($state, $block), $hashKey);
    }
    return $state;
}
function _aot_aes_gcm_tag($rk, $nr, $iv, $aad, $ciphertext) {
    $hashKey = _aot_aes_enc_block(str_repeat("\0", 16), $rk, $nr);
    if (strlen($iv) === 12) {
        $j0 = $iv . "\0\0\0\1";
    } else {
        $ivPadded = $iv . str_repeat("\0", (16 - strlen($iv) % 16) % 16);
        $j0 = _aot_gcm_hash_blocks(str_repeat("\0", 16), $hashKey,
            $ivPadded . str_repeat("\0", 8) . _aot_gcm_len64(strlen($iv)));
    }
    $state = _aot_gcm_hash_blocks(str_repeat("\0", 16), $hashKey, $aad);
    $state = _aot_gcm_hash_blocks($state, $hashKey, $ciphertext);
    $state = _aot_gcm_mul(
        _aot_gcm_xor_block($state, _aot_gcm_len64(strlen($aad)) . _aot_gcm_len64(strlen($ciphertext))),
        $hashKey
    );
    return _aot_gcm_xor_block(_aot_aes_enc_block($j0, $rk, $nr), $state);
}
function _aot_aes_gcm_crypt($input, $rk, $nr, $iv) {
    $standardIv = strlen($iv) === 12;
    $counter = '';
    if (!$standardIv) {
        $hashKey = _aot_aes_enc_block(str_repeat("\0", 16), $rk, $nr);
        $ivPadded = $iv . str_repeat("\0", (16 - strlen($iv) % 16) % 16);
        $counter = _aot_gcm_hash_blocks(str_repeat("\0", 16), $hashKey,
            $ivPadded . str_repeat("\0", 8) . _aot_gcm_len64(strlen($iv)));
    }
    $out = '';
    for ($offset = 0; $offset < strlen($input); $offset += 16) {
        if ($standardIv) {
            $blockNumber = intdiv($offset, 16) + 2;
            $counter = $iv . chr(intdiv($blockNumber, 16777216) & 255) .
                chr(intdiv($blockNumber, 65536) & 255) .
                chr(intdiv($blockNumber, 256) & 255) . chr($blockNumber & 255);
        } else {
            for ($i = 15; $i >= 12; $i--) {
                $value = ord($counter[$i]) + 1;
                $counter[$i] = chr($value & 255);
                if ($value <= 255) break;
            }
        }
        $keyStream = _aot_aes_enc_block($counter, $rk, $nr);
        $block = substr($input, $offset, 16);
        for ($i = 0; $i < strlen($block); $i++) {
            $out .= chr(ord($block[$i]) ^ ord($keyStream[$i]));
        }
    }
    return $out;
}
function openssl_encrypt($data, $cipher_algo, $passphrase, $options = 0, $iv = '', &$tag = null, $aad = '', $tag_length = 16) {
    $info = _aot_ossl_cipher($cipher_algo);
    if ($info === null) return false;
    $opt = intval($options);
    $kv = _aot_aes_key_iv($passphrase, $iv, $info[0], $info[1], $opt, $info[2]);
    if ($kv === false) return false;
    $key = $kv[0];
    $ivs = $kv[1];
    $exp = _aot_aes_expand($key);
    $rk = $exp[0];
    $nr = $exp[1];
    $d = '' . $data;
    $raw = ($opt & 1) !== 0;
    $zeroPad = ($opt & 2) !== 0;
    if ($info[2] === 'gcm') {
        $tagLength = intval($tag_length);
        if ($tagLength < 4 || $tagLength > 16 || $ivs === '') return false;
        $out = _aot_aes_gcm_crypt($d, $rk, $nr, $ivs);
        $tag = substr(_aot_aes_gcm_tag($rk, $nr, $ivs, '' . $aad, $out), 0, $tagLength);
        return $raw ? $out : base64_encode($out);
    }
    if ($info[2] === 'ctr') {
        $out = '';
        $len = strlen($d);
        $ctr = [];
        for ($i = 0; $i < 16; $i++) $ctr[$i] = ord($ivs[$i]);
        for ($pos = 0; $pos < $len; $pos = $pos + 16) {
            $cb = '';
            for ($i = 0; $i < 16; $i++) $cb = $cb . chr($ctr[$i]);
            $ks = _aot_aes_enc_block($cb, $rk, $nr);
            $n = $len - $pos;
            if ($n > 16) $n = 16;
            for ($j = 0; $j < $n; $j++) $out = $out . chr(ord($d[$pos + $j]) ^ ord($ks[$j]));
            for ($i = 15; $i >= 0; $i--) {
                $v = $ctr[$i] + 1;
                if ($v > 255) { $ctr[$i] = 0; continue; }
                $ctr[$i] = $v;
                break;
            }
        }
    } else {
        if ($zeroPad) {
            if (strlen($d) % 16 !== 0) return false;
            $padded = $d;
        } else {
            $pad = 16 - (strlen($d) % 16);
            $padded = $d . str_repeat(chr($pad), $pad);
        }
        $out = '';
        if ($info[2] === 'ecb') {
            for ($pos = 0; $pos < strlen($padded); $pos = $pos + 16) {
                $out = $out . _aot_aes_enc_block(substr($padded, $pos, 16), $rk, $nr);
            }
        } else {
            $prev = $ivs;
            for ($pos = 0; $pos < strlen($padded); $pos = $pos + 16) {
                $blk = substr($padded, $pos, 16);
                $x = '';
                for ($j = 0; $j < 16; $j++) $x = $x . chr(ord($blk[$j]) ^ ord($prev[$j]));
                $e = _aot_aes_enc_block($x, $rk, $nr);
                $out = $out . $e;
                $prev = $e;
            }
        }
    }
    $tag = null;
    if ($raw) return $out;
    return base64_encode($out);
}
function openssl_decrypt($data, $cipher_algo, $passphrase, $options = 0, $iv = '', $tag = null, $aad = '') {
    $info = _aot_ossl_cipher($cipher_algo);
    if ($info === null) return false;
    $opt = intval($options);
    $kv = _aot_aes_key_iv($passphrase, $iv, $info[0], $info[1], $opt, $info[2]);
    if ($kv === false) return false;
    $key = $kv[0];
    $ivs = $kv[1];
    $raw = ($opt & 1) !== 0;
    $zeroPad = ($opt & 2) !== 0;
    $in = '' . $data;
    if (!$raw) {
        $dec = base64_decode($in);
        if ($dec === false) return false;
        $in = $dec;
    }
    $exp = _aot_aes_expand($key);
    $rk = $exp[0];
    $nr = $exp[1];
    if ($info[2] === 'gcm') {
        if ($ivs === '' || !is_string($tag) || strlen($tag) < 4 || strlen($tag) > 16) return false;
        $plain = _aot_aes_gcm_crypt($in, $rk, $nr, $ivs);
        $expectedTag = substr(_aot_aes_gcm_tag($rk, $nr, $ivs, '' . $aad, $in), 0, strlen($tag));
        return hash_equals($expectedTag, $tag) ? $plain : false;
    }
    if ($info[2] === 'ctr') {
        $out = '';
        $len = strlen($in);
        $ctr = [];
        for ($i = 0; $i < 16; $i++) $ctr[$i] = ord($ivs[$i]);
        for ($pos = 0; $pos < $len; $pos = $pos + 16) {
            $cb = '';
            for ($i = 0; $i < 16; $i++) $cb = $cb . chr($ctr[$i]);
            $ks = _aot_aes_enc_block($cb, $rk, $nr);
            $n = $len - $pos;
            if ($n > 16) $n = 16;
            for ($j = 0; $j < $n; $j++) $out = $out . chr(ord($in[$pos + $j]) ^ ord($ks[$j]));
            for ($i = 15; $i >= 0; $i--) {
                $v = $ctr[$i] + 1;
                if ($v > 255) { $ctr[$i] = 0; continue; }
                $ctr[$i] = $v;
                break;
            }
        }
        return $out;
    }
    $len = strlen($in);
    if ($len === 0 || $len % 16 !== 0) return false;
    $plain = '';
    if ($info[2] === 'ecb') {
        for ($pos = 0; $pos < $len; $pos = $pos + 16) {
            $plain = $plain . _aot_aes_dec_block(substr($in, $pos, 16), $rk, $nr);
        }
    } else {
        $prev = $ivs;
        for ($pos = 0; $pos < $len; $pos = $pos + 16) {
            $blk = substr($in, $pos, 16);
            $dec = _aot_aes_dec_block($blk, $rk, $nr);
            $x = '';
            for ($j = 0; $j < 16; $j++) $x = $x . chr(ord($dec[$j]) ^ ord($prev[$j]));
            $plain = $plain . $x;
            $prev = $blk;
        }
    }
    if ($zeroPad) return $plain;
    $n = strlen($plain);
    $pad = ord($plain[$n - 1]);
    if ($pad < 1 || $pad > 16 || $pad > $n) return false;
    for ($i = $n - $pad; $i < $n; $i++) {
        if (ord($plain[$i]) !== $pad) return false;
    }
    return substr($plain, 0, $n - $pad);
}
function openssl_random_pseudo_bytes($length, &$crypto_strong = null) {
    $crypto_strong = true;
    return random_bytes(intval($length));
}
function openssl_error_string() { return false; }



function convert_uuencode($string) {
    $s = '' . $string;
    $n = strlen($s);
    if ($n === 0) return false;
    $out = '';
    $pos = 0;
    while ($pos < $n) {
        $len = $n - $pos;
        if ($len > 45) $len = 45;
        $out = $out . chr($len + 32);
        $i = 0;
        while ($i < $len) {
            $b1 = ord($s[$pos + $i]);
            $b2 = ($i + 1 < $len) ? ord($s[$pos + $i + 1]) : 0;
            $b3 = ($i + 2 < $len) ? ord($s[$pos + $i + 2]) : 0;
            $c1 = ($b1 >> 2) & 63;
            $c2 = ((($b1 & 3) << 4) | ($b2 >> 4)) & 63;
            $c3 = ((($b2 & 15) << 2) | ($b3 >> 6)) & 63;
            $c4 = $b3 & 63;
            $out = $out . ($c1 === 0 ? '`' : chr($c1 + 32));
            $out = $out . ($c2 === 0 ? '`' : chr($c2 + 32));
            $out = $out . ($c3 === 0 ? '`' : chr($c3 + 32));
            $out = $out . ($c4 === 0 ? '`' : chr($c4 + 32));
            $i = $i + 3;
        }
        $out = $out . "\n";
        $pos = $pos + $len;
    }
    return $out . "`\n";
}
function convert_uudecode($string) {
    $s = '' . $string;
    $n = strlen($s);
    if ($n === 0) return false;
    $out = '';
    $p = 0;
    while ($p < $n) {
        while ($p < $n && ($s[$p] === "\n" || $s[$p] === "\r")) $p++;
        if ($p >= $n) break;
        $lc = ord($s[$p]);
        $p++;
        if ($lc === 96) break;
        $len = $lc - 32;
        if ($len <= 0) break;
        if ($len > 45) break;
        $got = '';
        while (strlen($got) < $len && $p < $n) {
            $v = [0, 0, 0, 0];
            $k = 0;
            while ($k < 4 && $p < $n) {
                $ch = $s[$p];
                $p++;
                if ($ch === "\n" || $ch === "\r") break;
                $o = ord($ch);
                if ($o === 96 || $o === 32) $v[$k] = 0;
                else $v[$k] = ($o - 32) & 63;
                $k = $k + 1;
            }
            if ($k < 2) break;
            $b1 = (($v[0] << 2) | ($v[1] >> 4)) & 255;
            $b2 = ((($v[1] & 15) << 4) | ($v[2] >> 2)) & 255;
            $b3 = ((($v[2] & 3) << 6) | $v[3]) & 255;
            $got = $got . chr($b1) . chr($b2) . chr($b3);
        }
        $out = $out . substr($got, 0, $len);
        while ($p < $n && $s[$p] !== "\n") $p++;
    }
    return $out;
}
function ftruncate($handle, $size) {
    $st = _aot_fh_get($handle);
    if (!_aot_fh_valid($st) || !$st['write'] || !empty($st['sock'])) return false;
    $n = intval($size);
    if ($n < 0) return false;
    $cur = $st['data'];
    $len = strlen($cur);
    if ($n < $len) $cur = substr($cur, 0, $n);
    elseif ($n > $len) $cur = $cur . str_repeat("\0", $n - $len);
    if (__aot_file_write($st['path'], $cur) === false) return false;
    $st['data'] = $cur;
    _aot_fh_set($handle, $st);
    return true;
}
function clearstatcache($clear_realpath_cache = false, $filename = '') {
    return null;
}
function escapeshellarg($arg) {
    $s = '' . $arg;
    if (DIRECTORY_SEPARATOR === '\\') {
        // Windows: replace %, ! and " with spaces, then wrap in double quotes.
        $s = str_replace('%', ' ', $s);
        $s = str_replace('!', ' ', $s);
        $s = str_replace('"', ' ', $s);
        return '"' . $s . '"';
    }
    return "'" . str_replace("'", "'\\''", $s) . "'";
}
function escapeshellcmd($command) {
    $s = '' . $command;
    if (DIRECTORY_SEPARATOR === '\\') {
        $specials = "\n!\"#$%&'()*;<>?[\\]^`{|}~";
        $escape = '^';
    } else {
        $specials = "\n\"#$&'()*;<>?[\\]^`{|}~";
        $escape = '\\';
    }
    $out = '';
    $n = strlen($s);
    for ($i = 0; $i < $n; $i++) {
        $c = $s[$i];
        if (strpos($specials, $c) !== false) {
            $out = $out . $escape . $c;
        } else {
            $out = $out . $c;
        }
    }
    return $out;
}
function filter_list() {
    return ['int', 'boolean', 'float', 'validate_regexp', 'validate_domain', 'validate_url',
        'validate_email', 'validate_ip', 'validate_mac', 'string', 'stripped', 'encoded',
        'special_chars', 'full_special_chars', 'unsafe_raw', 'email', 'url', 'number_int',
        'number_float', 'magic_quotes', 'add_slashes', 'callback'];
}
function filter_id($filtername) {
    $n = '' . $filtername;
    $map = ['int' => 257, 'boolean' => 258, 'float' => 259, 'validate_regexp' => 272,
        'validate_domain' => 277, 'validate_url' => 273, 'validate_email' => 274,
        'validate_ip' => 275, 'validate_mac' => 276, 'string' => 513, 'stripped' => 513,
        'encoded' => 514, 'special_chars' => 515, 'full_special_chars' => 522,
        'unsafe_raw' => 516, 'email' => 517, 'url' => 518, 'number_int' => 519,
        'number_float' => 520, 'magic_quotes' => 521, 'add_slashes' => 523, 'callback' => 1024];
    if (isset($map[$n])) return $map[$n];
    return false;
}
function posix_getcwd() {
    $c = getcwd();
    return $c === false ? false : $c;
}
function posix_uname() {
    return ['sysname' => php_uname('s'), 'nodename' => php_uname('n'),
        'release' => php_uname('r'), 'version' => php_uname('v'), 'machine' => php_uname('m')];
}


function fileatime($filename) {
    return __aot_fs_atime('' . $filename);
}
function filectime($filename) {
    return __aot_fs_ctime('' . $filename);
}
function disk_total_space($directory) {
    return __aot_fs_disk_total('' . $directory);
}
function opendir($directory, $context = null) {
    $names = _aot_dir_names($directory);
    if ($names === false) return false;
    $list = ['.', '..'];
    foreach ($names as $n) $list[] = $n;
    return _aot_fs_op(0, ['dir' => true, 'list' => $list, 'idx' => 0]);
}
function readdir($handle = null) {
    if ($handle === null) return false;
    $st = _aot_fs_op(1, intval($handle));
    if (!is_array($st) || empty($st['dir'])) return false;
    $i = $st['idx'];
    if ($i >= count($st['list'])) return false;
    $st['idx'] = $i + 1;
    _aot_fs_op(2, [intval($handle), $st]);
    return $st['list'][$i];
}
function rewinddir($handle = null) {
    if ($handle === null) return null;
    $st = _aot_fs_op(1, intval($handle));
    if (!is_array($st) || empty($st['dir'])) return null;
    $st['idx'] = 0;
    _aot_fs_op(2, [intval($handle), $st]);
    return null;
}
function closedir($handle = null) {
    if ($handle === null) return null;
    $st = _aot_fs_op(1, intval($handle));
    if (is_array($st) && !empty($st['dir'])) {
        $st['dir'] = false;
        _aot_fs_op(2, [intval($handle), $st]);
    }
    return null;
}


function iterator_to_array($iterator, $preserve_keys = true) {
    if (is_array($iterator)) {
        return $preserve_keys ? $iterator : array_values($iterator);
    }
    $out = [];
    foreach ($iterator as $k => $v) {
        if ($preserve_keys) $out[$k] = $v;
        else $out[] = $v;
    }
    return $out;
}
function iterator_count($iterator) {
    if (is_array($iterator)) return count($iterator);
    $n = 0;
    foreach ($iterator as $v) $n++;
    return $n;
}
function iterator_apply($iterator, $function, $args = null) {
    $callArgs = is_array($args) ? array_values($args) : [];
    $n = 0;
    foreach ($iterator as $v) {
        $n++;
        $r = call_user_func_array($function, $callArgs);
        if ($r === false) break;
    }
    return $n;
}


// ---------------------------------------------------------------------------
// File stat family, executable bit, UTF-8/Latin-1 helpers, formatted file
// output, stream helpers, CLI getopt, idate/gettimeofday and filter_input
// shims (CLI binaries have no request input, so those return null/false).
// ---------------------------------------------------------------------------
function _aot_stat_build($filename) {
    $p = '' . $filename;
    if (!file_exists($p) && !__aot_fs_is_link($p)) return false;
    $mode = fileperms($p); if ($mode === false) $mode = 0;
    $size = filesize($p); if ($size === false) $size = 0;
    $atime = fileatime($p); if ($atime === false) $atime = 0;
    $mtime = filemtime($p); if ($mtime === false) $mtime = 0;
    $ctime = filectime($p); if ($ctime === false) $ctime = 0;
    $uid = fileowner($p); if ($uid === false) $uid = 0;
    $gid = filegroup($p); if ($gid === false) $gid = 0;
    $dev = 0; $ino = 0; $nlink = 1; $rdev = 0; $blksize = -1; $blocks = -1;
    return [
        0 => $dev, 1 => $ino, 2 => $mode, 3 => $nlink, 4 => $uid, 5 => $gid,
        6 => $rdev, 7 => $size, 8 => $atime, 9 => $mtime, 10 => $ctime,
        11 => $blksize, 12 => $blocks,
        'dev' => $dev, 'ino' => $ino, 'mode' => $mode, 'nlink' => $nlink,
        'uid' => $uid, 'gid' => $gid, 'rdev' => $rdev, 'size' => $size,
        'atime' => $atime, 'mtime' => $mtime, 'ctime' => $ctime,
        'blksize' => $blksize, 'blocks' => $blocks,
    ];
}
function stat($filename) {
    return _aot_stat_build($filename);
}
function lstat($filename) {
    return _aot_stat_build($filename);
}
function linkinfo($path) {
    $p = '' . $path;
    if (!file_exists($p) && !__aot_fs_is_link($p)) return -1;
    return 0;
}
function is_executable($filename) {
    $p = '' . $filename;
    if (!file_exists($p)) return false;
    if (DIRECTORY_SEPARATOR === '\\') {
        $ext = strtolower(pathinfo($p, PATHINFO_EXTENSION));
        return in_array($ext, ['exe', 'com', 'bat', 'cmd', 'pif', 'scr'], true);
    }
    return (bool)__aot_fs_access($p, 1);
}

function utf8_encode($string) {
    $s = '' . $string;
    $out = '';
    $n = strlen($s);
    for ($i = 0; $i < $n; $i++) {
        $c = ord($s[$i]);
        if ($c < 0x80) {
            $out = $out . chr($c);
        } else {
            $out = $out . chr(0xC0 | ($c >> 6)) . chr(0x80 | ($c & 0x3F));
        }
    }
    return $out;
}
function utf8_decode($string) {
    $s = '' . $string;
    $out = '';
    $n = strlen($s);
    $i = 0;
    while ($i < $n) {
        $c = ord($s[$i]);
        if ($c < 0x80) { $out = $out . chr($c); $i = $i + 1; continue; }
        if (($c & 0xE0) === 0xC0 && $i + 1 < $n) {
            $c2 = ord($s[$i + 1]);
            if (($c2 & 0xC0) === 0x80) {
                $cp = (($c & 0x1F) << 6) | ($c2 & 0x3F);
                if ($cp < 0x80) $out = $out . '?';
                else $out = $out . chr($cp);
                $i = $i + 2;
                continue;
            }
        } elseif (($c & 0xF0) === 0xE0 && $i + 2 < $n) {
            $c2 = ord($s[$i + 1]); $c3 = ord($s[$i + 2]);
            if (($c2 & 0xC0) === 0x80 && ($c3 & 0xC0) === 0x80) {
                $out = $out . '?'; $i = $i + 3; continue;
            }
        } elseif (($c & 0xF8) === 0xF0 && $i + 3 < $n) {
            $c2 = ord($s[$i + 1]); $c3 = ord($s[$i + 2]); $c4 = ord($s[$i + 3]);
            if (($c2 & 0xC0) === 0x80 && ($c3 & 0xC0) === 0x80 && ($c4 & 0xC0) === 0x80) {
                $out = $out . '?'; $i = $i + 4; continue;
            }
        }
        $out = $out . '?';
        $i = $i + 1;
    }
    return $out;
}

function fprintf($handle, $format, ...$values) {
    $s = vsprintf($format, $values);
    if ($s === false) return false;
    return fwrite($handle, $s);
}
function vfprintf($handle, $format, $values) {
    $s = vsprintf($format, is_array($values) ? $values : []);
    if ($s === false) return false;
    return fwrite($handle, $s);
}

function stream_get_contents($handle, $maxlength = -1, $offset = -1) {
    $st = _aot_fh_get($handle);
    if (!_aot_fh_valid($st)) return false;
    $limit = intval($maxlength);
    if (!empty($st['sock'])) {
        if ($limit === 0) return '';
        $out = '';
        while (true) {
            $want = 8192;
            if ($limit > 0) {
                $rem = $limit - strlen($out);
                if ($rem <= 0) break;
                if ($rem < $want) $want = $rem;
            }
            $chunk = fread($handle, $want);
            if ($chunk === false) return $out === '' ? false : $out;
            if ($chunk === '') break;
            $out = $out . $chunk;
            if ($limit > 0 && strlen($out) >= $limit) break;
        }
        return $out;
    }
    if ($offset !== null && intval($offset) >= 0) {
        $st['pos'] = intval($offset);
    }
    $data = $st['data'];
    $len = strlen($data);
    $pos = $st['pos'];
    if ($pos < 0) $pos = 0;
    if ($pos > $len) $pos = $len;
    $take = $len - $pos;
    if ($limit >= 0 && $limit < $take) $take = $limit;
    if ($take < 0) $take = 0;
    $out = substr($data, $pos, $take);
    $st['pos'] = $pos + $take;
    _aot_fh_set($handle, $st);
    return $out;
}
function stream_get_line($handle, $length, $ending = "\n") {
    $limit = intval($length);
    if ($limit <= 0) return '';
    $end = '' . $ending;
    $endLen = strlen($end);
    $buf = '';
    $got = false;
    for ($i = 0; $i < $limit; $i++) {
        $c = fgetc($handle);
        if ($c === false) break;
        $buf = $buf . $c;
        $got = true;
        if ($endLen > 0 && strlen($buf) >= $endLen) {
            if (substr($buf, strlen($buf) - $endLen) === $end) {
                return substr($buf, 0, strlen($buf) - $endLen);
            }
        }
    }
    if (!$got) return false;
    return $buf;
}
function stream_copy_to_stream($from, $to, $maxlength = null, $offset = null) {
    if ($offset !== null) {
        if (fseek($from, intval($offset)) !== 0) return false;
    }
    $limit = $maxlength === null ? -1 : intval($maxlength);
    if ($limit === 0) return 0;
    $total = 0;
    while (true) {
        $want = 8192;
        if ($limit > 0) {
            $rem = $limit - $total;
            if ($rem <= 0) break;
            if ($rem < $want) $want = $rem;
        }
        $buf = fread($from, $want);
        if ($buf === false) return false;
        if ($buf === '') break;
        $w = fwrite($to, $buf);
        if ($w === false) return false;
        $total = $total + $w;
        if ($w < strlen($buf)) break;
        if ($limit > 0 && $total >= $limit) break;
    }
    return $total;
}

function _aot_getopt_store($res, $key, $val) {
    if (!array_key_exists($key, $res)) {
        $res[$key] = $val;
        return $res;
    }
    if (is_array($res[$key])) {
        $res[$key][] = $val;
        return $res;
    }
    $res[$key] = [$res[$key], $val];
    return $res;
}
function getopt($options, $longopts = null, &$rest_index = null) {
    $short = '' . $options;
    $longs = is_array($longopts) ? $longopts : [];
    $shortMap = [];
    $sn = strlen($short);
    $k = 0;
    while ($k < $sn) {
        $ch = $short[$k];
        if ($ch === ':') { $k = $k + 1; continue; }
        $mode = 0;
        if ($k + 1 < $sn && $short[$k + 1] === ':') {
            if ($k + 2 < $sn && $short[$k + 2] === ':') { $mode = 2; $k = $k + 2; }
            else { $mode = 1; $k = $k + 1; }
        }
        $shortMap[$ch] = $mode;
        $k = $k + 1;
    }
    $longMap = [];
    foreach ($longs as $lo) {
        $name = '' . $lo;
        $mode = 0;
        $len = strlen($name);
        if ($len >= 2 && substr($name, -2) === '::') {
            $mode = 2;
            $name = substr($name, 0, $len - 2);
        } elseif ($len >= 1 && $name[$len - 1] === ':') {
            $mode = 1;
            $name = substr($name, 0, $len - 1);
        }
        if ($name !== '') $longMap[$name] = $mode;
    }
    $args = argv();
    $n = count($args);
    $res = [];
    $i = 1;
    while ($i < $n) {
        $a = '' . $args[$i];
        if ($a === '--') { $i = $i + 1; break; }
        if ($a === '' || $a[0] !== '-' || $a === '-') break;
        $alen = strlen($a);
        if ($alen > 1 && $a[1] === '-') {
            $body = substr($a, 2);
            $val = null;
            $hasVal = false;
            $eq = strpos($body, '=');
            if ($eq !== false) {
                $val = substr($body, $eq + 1);
                $hasVal = true;
                $body = substr($body, 0, $eq);
            }
            if (!array_key_exists($body, $longMap)) {
                $i = $i + 1;
                continue;
            }
            $mode = $longMap[$body];
            if ($mode === 0) {
                $res = _aot_getopt_store($res, $body, false);
                $i = $i + 1;
            } elseif ($mode === 1) {
                if (!$hasVal) {
                    if ($i + 1 < $n) {
                        $val = '' . $args[$i + 1];
                        $i = $i + 2;
                    } else {
                        $val = '';
                        $i = $i + 1;
                    }
                } else {
                    $i = $i + 1;
                }
                $res = _aot_getopt_store($res, $body, $val);
            } else {
                if ($hasVal) $res = _aot_getopt_store($res, $body, $val);
                else $res = _aot_getopt_store($res, $body, false);
                $i = $i + 1;
            }
            continue;
        }
        $cluster = substr($a, 1);
        $clen = strlen($cluster);
        $pos = 0;
        $i = $i + 1;
        while ($pos < $clen) {
            $ch = $cluster[$pos];
            if (!array_key_exists($ch, $shortMap)) { $pos = $pos + 1; continue; }
            $mode = $shortMap[$ch];
            if ($mode === 0) {
                $res = _aot_getopt_store($res, $ch, false);
                $pos = $pos + 1;
                continue;
            }
            if ($mode === 2) {
                $attached = substr($cluster, $pos + 1);
                if ($attached !== '') $res = _aot_getopt_store($res, $ch, $attached);
                else $res = _aot_getopt_store($res, $ch, false);
                $pos = $clen;
                break;
            }
            $attached = substr($cluster, $pos + 1);
            if ($attached !== '') {
                $res = _aot_getopt_store($res, $ch, $attached);
                $pos = $clen;
                break;
            }
            if ($i < $n) {
                $res = _aot_getopt_store($res, $ch, '' . $args[$i]);
                $i = $i + 1;
            } else {
                $res = _aot_getopt_store($res, $ch, '');
            }
            $pos = $clen;
            break;
        }
    }
    $rest_index = $i;
    return $res;
}

function idate($format, $timestamp = null) {
    $ts = $timestamp === null ? __aot_time() : intval($timestamp);
    $off = __aot_tz_offset();
    $p = _aot_date_parts($ts, $off);
    $fmt = '' . $format;
    if ($fmt === '') return false;
    $c = $fmt[0];
    if ($c === 'B') {
        $secs = $ts + 3600;
        $mod = $secs % 86400;
        if ($mod < 0) $mod = $mod + 86400;
        return intdiv($mod * 1000, 86400);
    }
    if ($c === 'd') return $p['mday'];
    if ($c === 'h') return ($p['hour'] % 12) === 0 ? 12 : ($p['hour'] % 12);
    if ($c === 'H') return $p['hour'];
    if ($c === 'i') return $p['min'];
    if ($c === 'I') return 0;
    if ($c === 'L') return _aot_is_leap($p['year']) ? 1 : 0;
    if ($c === 'm') return $p['mon'];
    if ($c === 's') return $p['sec'];
    if ($c === 't') return $p['dim'];
    if ($c === 'U') return $ts;
    if ($c === 'w') return $p['wday'];
    if ($c === 'W') {
        $iw = _aot_iso_week($p['days'], $p['wday']);
        return $iw[0];
    }
    if ($c === 'y') return (($p['year'] % 100) + 100) % 100;
    if ($c === 'Y') return $p['year'];
    if ($c === 'z') return $p['yday'];
    if ($c === 'Z') return $off;
    return false;
}
function gettimeofday($return_float = false) {
    $ms = __aot_time_ms();
    $sec = _aot_floordiv($ms, 1000);
    $usec = ($ms - $sec * 1000) * 1000;
    if ($return_float) return $sec * 1.0 + $usec / 1000000.0;
    return ['sec' => $sec, 'usec' => $usec, 'minuteswest' => 0, 'dsttime' => 0];
}

function hash_hmac_file($algo, $filename, $key, $raw_output = false) {
    $c = file_get_contents($filename);
    if ($c === false) return false;
    return hash_hmac($algo, $c, $key, $raw_output);
}
function hash_update_file($context, $filename, $stream_context = null) {
    $c = file_get_contents($filename);
    if ($c === false) return false;
    return hash_update($context, $c);
}
function hash_update_stream($context, $handle, $length = -1) {
    $data = stream_get_contents($handle, $length);
    if ($data === false) return false;
    $r = hash_update($context, $data);
    if ($r === null || $r === false) return $r;
    return strlen($data);
}

function filter_input($type, $var_name, $filter = 516, $options = 0) { return null; }
function filter_input_array($type, $options = 0, $add_empty = true) { return null; }
function filter_has_var($type, $var_name) { return false; }

// Common aliases.
function chop($s, $chars = null) { return rtrim($s, $chars); }
function sizeof($v, $mode = 0) { return count($v, $mode); }
function key_exists($key, $array) { return array_key_exists($key, $array); }
function is_long($v) { return is_int($v); }
function is_real($v) { return is_float($v); }
function pos($a) { return current($a); }
function diskfreespace($directory) { return disk_free_space($directory); }
function ini_alter($key, $value) { return ini_set($key, $value); }
function show_source($filename, $return = false) { return highlight_file($filename, $return); }

// ---------------------------------------------------------------------------
// BCMath-style arbitrary precision decimal arithmetic. Values are decimal
// strings; operations truncate toward zero at the requested scale exactly
// like ext/bcmath. (dev/ino in stat above are fixed placeholders.)
// ---------------------------------------------------------------------------
function _aot_bc_scale_op($op, $v = null) {
    static $scale = 0;
    if ($op === 0) return $scale;
    if ($op === 1) {
        $prev = $scale;
        $n = intval($v);
        if ($n < 0) $n = 0;
        $scale = $n;
        return $prev;
    }
    return 0;
}
function bcscale($scale = null) {
    if ($scale === null) return _aot_bc_scale_op(0);
    return _aot_bc_scale_op(1, $scale);
}
function _aot_bc_target($scale) {
    if ($scale === null) return _aot_bc_scale_op(0);
    $q = intval($scale);
    if ($q < 0) $q = 0;
    return $q;
}
function _aot_bc_trim($d) {
    $d = ltrim('' . $d, '0');
    return $d === '' ? '0' : $d;
}
function _aot_bc_mul10($d, $n) {
    if ($n <= 0) return _aot_bc_trim($d);
    $d = _aot_bc_trim($d);
    if ($d === '0') return '0';
    return $d . str_repeat('0', $n);
}
function _aot_bc_zero($scale) {
    if ($scale <= 0) return '0';
    return '0.' . str_repeat('0', $scale);
}
function _aot_bc_format($neg, $digits, $scale) {
    $digits = _aot_bc_trim($digits);
    if ($digits === '0') return _aot_bc_zero($scale);
    if ($scale > 0) {
        $len = strlen($digits);
        if ($len <= $scale) $digits = str_repeat('0', $scale - $len + 1) . $digits;
        $ip = substr($digits, 0, strlen($digits) - $scale);
        $fp = substr($digits, -$scale);
        $digits = $ip . '.' . $fp;
    }
    return ($neg ? '-' : '') . $digits;
}
function _aot_bc_parse($s) {
    $s = trim('' . $s);
    $neg = false;
    if ($s !== '') {
        if ($s[0] === '-') { $neg = true; $s = substr($s, 1); }
        elseif ($s[0] === '+') { $s = substr($s, 1); }
    }
    $dot = strpos($s, '.');
    if ($dot === false) { $ip = $s; $fp = ''; }
    else { $ip = substr($s, 0, $dot); $fp = substr($s, $dot + 1); }
    if ($ip === '') $ip = '0';
    if (!ctype_digit($ip) || ($fp !== '' && !ctype_digit($fp))) {
        return [false, '0', 0];
    }
    $digits = ltrim($ip . $fp, '0');
    if ($digits === '') { $digits = '0'; $neg = false; }
    return [$neg, $digits, strlen($fp)];
}
function _aot_bc_cmp_abs($a, $b) {
    $a = _aot_bc_trim($a);
    $b = _aot_bc_trim($b);
    $la = strlen($a);
    $lb = strlen($b);
    if ($la !== $lb) return $la < $lb ? -1 : 1;
    if ($a === $b) return 0;
    return $a < $b ? -1 : 1;
}
function _aot_bc_add_abs($a, $b) {
    $a = _aot_bc_trim($a);
    $b = _aot_bc_trim($b);
    $i = strlen($a) - 1;
    $j = strlen($b) - 1;
    $carry = 0;
    $out = '';
    while ($i >= 0 || $j >= 0 || $carry > 0) {
        $da = $i >= 0 ? ord($a[$i]) - 48 : 0;
        $db = $j >= 0 ? ord($b[$j]) - 48 : 0;
        $sum = $da + $db + $carry;
        $carry = intdiv($sum, 10);
        $out = chr(48 + ($sum % 10)) . $out;
        $i = $i - 1;
        $j = $j - 1;
    }
    return _aot_bc_trim($out);
}
function _aot_bc_sub_abs($a, $b) {
    $a = _aot_bc_trim($a);
    $b = _aot_bc_trim($b);
    $i = strlen($a) - 1;
    $j = strlen($b) - 1;
    $borrow = 0;
    $out = '';
    while ($i >= 0) {
        $da = ord($a[$i]) - 48;
        $db = $j >= 0 ? ord($b[$j]) - 48 : 0;
        $v = $da - $db - $borrow;
        if ($v < 0) { $v = $v + 10; $borrow = 1; }
        else { $borrow = 0; }
        $out = chr(48 + $v) . $out;
        $i = $i - 1;
        $j = $j - 1;
    }
    return _aot_bc_trim($out);
}
function _aot_bc_mul_small($a, $m) {
    $a = _aot_bc_trim($a);
    if ($m === 0 || $a === '0') return '0';
    $carry = 0;
    $out = '';
    for ($i = strlen($a) - 1; $i >= 0; $i--) {
        $v = (ord($a[$i]) - 48) * $m + $carry;
        $out = chr(48 + ($v % 10)) . $out;
        $carry = intdiv($v, 10);
    }
    while ($carry > 0) {
        $out = chr(48 + ($carry % 10)) . $out;
        $carry = intdiv($carry, 10);
    }
    return _aot_bc_trim($out);
}
function _aot_bc_mul_abs($a, $b) {
    $a = _aot_bc_trim($a);
    $b = _aot_bc_trim($b);
    if ($a === '0' || $b === '0') return '0';
    $na = strlen($a);
    $nb = strlen($b);
    $res = [];
    for ($k = 0; $k < $na + $nb; $k++) $res[$k] = 0;
    for ($i = $na - 1; $i >= 0; $i--) {
        $da = ord($a[$i]) - 48;
        for ($j = $nb - 1; $j >= 0; $j--) {
            $idx = ($na - 1 - $i) + ($nb - 1 - $j);
            $res[$idx] = $res[$idx] + $da * (ord($b[$j]) - 48);
        }
    }
    $carry = 0;
    $out = '';
    for ($k = 0; $k < $na + $nb; $k++) {
        $v = $res[$k] + $carry;
        $out = chr(48 + ($v % 10)) . $out;
        $carry = intdiv($v, 10);
    }
    while ($carry > 0) {
        $out = chr(48 + ($carry % 10)) . $out;
        $carry = intdiv($carry, 10);
    }
    return _aot_bc_trim($out);
}
function _aot_bc_divmod_abs($num, $den) {
    $num = _aot_bc_trim($num);
    $den = _aot_bc_trim($den);
    if ($den === '0') return null;
    $q = '';
    $rem = '0';
    $n = strlen($num);
    for ($i = 0; $i < $n; $i++) {
        if ($rem === '0') $rem = $num[$i];
        else $rem = _aot_bc_trim($rem . $num[$i]);
        $d = 0;
        for ($k = 9; $k >= 1; $k--) {
            $prod = _aot_bc_mul_small($den, $k);
            if (_aot_bc_cmp_abs($prod, $rem) <= 0) { $d = $k; break; }
        }
        if ($d > 0) $rem = _aot_bc_sub_abs($rem, _aot_bc_mul_small($den, $d));
        $q = $q . chr(48 + $d);
    }
    return [_aot_bc_trim($q), _aot_bc_trim($rem)];
}
function _aot_bc_rescale($neg, $digits, $from, $to) {
    $digits = _aot_bc_trim($digits);
    if ($digits === '0') return _aot_bc_zero($to);
    if ($to > $from) {
        $digits = $digits . str_repeat('0', $to - $from);
    } elseif ($to < $from) {
        $cut = $from - $to;
        $len = strlen($digits);
        if ($len <= $cut) { $digits = '0'; $neg = false; }
        else {
            $digits = ltrim(substr($digits, 0, $len - $cut), '0');
            if ($digits === '') { $digits = '0'; $neg = false; }
        }
    }
    if ($digits === '0') $neg = false;
    return _aot_bc_format($neg, $digits, $to);
}
function _aot_bc_trunc_int($digits, $scale) {
    $digits = _aot_bc_trim($digits);
    if ($scale <= 0) return $digits;
    $len = strlen($digits);
    if ($len <= $scale) return '0';
    return _aot_bc_trim(substr($digits, 0, $len - $scale));
}
function _aot_bc_addsub($a, $b, $scale, $sub) {
    $q = _aot_bc_target($scale);
    $pa = _aot_bc_parse($a);
    $pb = _aot_bc_parse($b);
    $na = $pa[0]; $da = $pa[1]; $sa = $pa[2];
    $nb = $pb[0]; $db = $pb[1]; $sb = $pb[2];
    if ($sub && $db !== '0') $nb = !$nb;
    $s = $sa > $sb ? $sa : $sb;
    if ($sa < $s) $da = _aot_bc_mul10($da, $s - $sa);
    if ($sb < $s) $db = _aot_bc_mul10($db, $s - $sb);
    if ($da === '0') $na = false;
    if ($db === '0') $nb = false;
    if ($na === $nb) {
        $d = _aot_bc_add_abs($da, $db);
        $n = $na;
    } else {
        $c = _aot_bc_cmp_abs($da, $db);
        if ($c === 0) { $d = '0'; $n = false; }
        elseif ($c > 0) { $d = _aot_bc_sub_abs($da, $db); $n = $na; }
        else { $d = _aot_bc_sub_abs($db, $da); $n = $nb; }
    }
    return _aot_bc_rescale($n, $d, $s, $q);
}
function bcadd($a, $b, $scale = null) { return _aot_bc_addsub($a, $b, $scale, false); }
function bcsub($a, $b, $scale = null) { return _aot_bc_addsub($a, $b, $scale, true); }
function bcmul($a, $b, $scale = null) {
    $q = _aot_bc_target($scale);
    $pa = _aot_bc_parse($a);
    $pb = _aot_bc_parse($b);
    $d = _aot_bc_mul_abs($pa[1], $pb[1]);
    $s = $pa[2] + $pb[2];
    $n = $pa[0] !== $pb[0];
    return _aot_bc_rescale($n, $d, $s, $q);
}
function bcdiv($a, $b, $scale = null) {
    $q = _aot_bc_target($scale);
    $pa = _aot_bc_parse($a);
    $pb = _aot_bc_parse($b);
    if ($pb[1] === '0') return null;
    $e = $pb[2] - $pa[2] + $q;
    if ($e >= 0) {
        $num = _aot_bc_mul10($pa[1], $e);
        $den = $pb[1];
    } else {
        $num = $pa[1];
        $den = _aot_bc_mul10($pb[1], -$e);
    }
    $qr = _aot_bc_divmod_abs($num, $den);
    if ($qr === null) return null;
    $neg = $pa[0] !== $pb[0];
    return _aot_bc_rescale($neg, $qr[0], $q, $q);
}
function bcmod($a, $b, $scale = null) {
    $q = _aot_bc_target($scale);
    $pa = _aot_bc_parse($a);
    $pb = _aot_bc_parse($b);
    if ($pb[1] === '0') return null;
    $s = $pa[2] > $pb[2] ? $pa[2] : $pb[2];
    $da = $pa[1];
    $db = $pb[1];
    if ($pa[2] < $s) $da = _aot_bc_mul10($da, $s - $pa[2]);
    if ($pb[2] < $s) $db = _aot_bc_mul10($db, $s - $pb[2]);
    $qr = _aot_bc_divmod_abs($da, $db);
    if ($qr === null) return null;
    return _aot_bc_rescale($pa[0], $qr[1], $s, $q);
}
function bccomp($a, $b, $scale = null) {
    $q = _aot_bc_target($scale);
    $pa = _aot_bc_parse($a);
    $pb = _aot_bc_parse($b);
    $na = $pa[0]; $da = $pa[1]; $sa = $pa[2];
    $nb = $pb[0]; $db = $pb[1]; $sb = $pb[2];
    if ($sa > $q) {
        $cut = $sa - $q; $len = strlen($da);
        $da = $len <= $cut ? '0' : _aot_bc_trim(substr($da, 0, $len - $cut));
    } elseif ($sa < $q) { $da = _aot_bc_mul10($da, $q - $sa); }
    if ($sb > $q) {
        $cut = $sb - $q; $len = strlen($db);
        $db = $len <= $cut ? '0' : _aot_bc_trim(substr($db, 0, $len - $cut));
    } elseif ($sb < $q) { $db = _aot_bc_mul10($db, $q - $sb); }
    if ($da === '0') $na = false;
    if ($db === '0') $nb = false;
    if ($na !== $nb) return $na ? -1 : 1;
    $c = _aot_bc_cmp_abs($da, $db);
    return $na ? -$c : $c;
}
function _aot_bc_pow_pos($neg, $digits, $scale, $e) {
    $rneg = false;
    $rd = '1';
    $rs = 0;
    $bneg = $neg;
    $bd = _aot_bc_trim($digits);
    $bs = $scale;
    while ($e > 0) {
        if (($e % 2) === 1) {
            $rd = _aot_bc_mul_abs($rd, $bd);
            $rs = $rs + $bs;
            if ($bneg) $rneg = !$rneg;
        }
        $e = intdiv($e, 2);
        if ($e > 0) {
            $bd = _aot_bc_mul_abs($bd, $bd);
            $bs = $bs + $bs;
            $bneg = false;
        }
    }
    if ($rd === '0') $rneg = false;
    return [$rneg, $rd, $rs];
}
function bcpow($base, $exp, $scale = null) {
    $q = _aot_bc_target($scale);
    $pb = _aot_bc_parse($base);
    $nb = $pb[0]; $db = $pb[1]; $sb = $pb[2];
    $es = trim('' . $exp);
    $eneg = false;
    if ($es !== '') {
        if ($es[0] === '-') { $eneg = true; $es = substr($es, 1); }
        elseif ($es[0] === '+') { $es = substr($es, 1); }
    }
    if ($es === '' || !ctype_digit($es)) { $es = '0'; $eneg = false; }
    if (strlen($es) > 9) $es = '999999999';
    $e = intval($es);
    if ($e === 0) return _aot_bc_format(false, '1', $q);
    if ($eneg) {
        $p = _aot_bc_pow_pos($nb, $db, $sb, $e);
        if ($p[1] === '0') return null;
        $num = _aot_bc_mul10('1', $p[2] + $q);
        $qr = _aot_bc_divmod_abs($num, $p[1]);
        if ($qr === null) return null;
        return _aot_bc_rescale($p[0], $qr[0], $q, $q);
    }
    $p = _aot_bc_pow_pos($nb, $db, $sb, $e);
    return _aot_bc_rescale($p[0], $p[1], $p[2], $q);
}
function _aot_bc_isqrt($n) {
    $n = _aot_bc_trim($n);
    if ($n === '0') return '0';
    if ((strlen($n) % 2) === 1) $n = '0' . $n;
    $root = '0';
    $rem = '0';
    $len = strlen($n);
    for ($i = 0; $i < $len; $i += 2) {
        $pair = substr($n, $i, 2);
        $rem = _aot_bc_trim($rem . $pair);
        $twenty = _aot_bc_mul_small($root, 20);
        $chosen = 0;
        $chosenProd = '0';
        for ($digit = 9; $digit >= 1; $digit--) {
            $cand = _aot_bc_add_abs($twenty, '' . $digit);
            $prod = _aot_bc_mul_small($cand, $digit);
            if (_aot_bc_cmp_abs($prod, $rem) <= 0) { $chosen = $digit; $chosenProd = $prod; break; }
        }
        if ($chosen > 0) $rem = _aot_bc_sub_abs($rem, $chosenProd);
        $root = _aot_bc_trim($root . chr(48 + $chosen));
    }
    return $root;
}
function bcsqrt($num, $scale = null) {
    $q = _aot_bc_target($scale);
    $p = _aot_bc_parse($num);
    if ($p[0] && $p[1] !== '0') return null;
    $sn = $p[2];
    $d = $p[1];
    $tw = 2 * $q;
    if ($tw >= $sn) {
        $m = _aot_bc_mul10($d, $tw - $sn);
    } else {
        $cut = $sn - $tw;
        $len = strlen($d);
        $m = $len <= $cut ? '0' : _aot_bc_trim(substr($d, 0, $len - $cut));
    }
    $root = _aot_bc_isqrt($m);
    return _aot_bc_format(false, $root, $q);
}
function _aot_bc_powmod_abs($base, $exp, $mod) {
    $mod = _aot_bc_trim($mod);
    $res = '1';
    $b = _aot_bc_divmod_abs(_aot_bc_trim($base), $mod);
    $bv = $b === null ? '0' : $b[1];
    $e = $exp;
    while ($e > 0) {
        if (($e % 2) === 1) {
            $t = _aot_bc_divmod_abs(_aot_bc_mul_abs($res, $bv), $mod);
            $res = $t === null ? '0' : $t[1];
        }
        $e = intdiv($e, 2);
        if ($e > 0) {
            $t = _aot_bc_divmod_abs(_aot_bc_mul_abs($bv, $bv), $mod);
            $bv = $t === null ? '0' : $t[1];
        }
    }
    if ($exp === 0 && _aot_bc_cmp_abs($res, $mod) >= 0) {
        $t = _aot_bc_divmod_abs($res, $mod);
        $res = $t === null ? '0' : $t[1];
    }
    return $res;
}
function bcpowmod($base, $exp, $mod, $scale = null) {
    $q = _aot_bc_target($scale);
    $pb = _aot_bc_parse($base);
    $pe = _aot_bc_parse($exp);
    $pm = _aot_bc_parse($mod);
    if ($pe[0] && $pe[1] !== '0') return false;
    $bneg = $pb[0];
    $bd = _aot_bc_trunc_int($pb[1], $pb[2]);
    $md = _aot_bc_trunc_int($pm[1], $pm[2]);
    $ed = _aot_bc_trunc_int($pe[1], $pe[2]);
    if ($md === '0') return false;
    if ($pb[1] === '0') $bneg = false;
    if (strlen($ed) > 9) $ed = '999999999';
    $e = intval($ed);
    $res = _aot_bc_powmod_abs($bd, $e, $md);
    $neg = $bneg && (($e % 2) === 1) && $res !== '0';
    return _aot_bc_rescale($neg, $res, 0, $q);
}


// ---------------------------------------------------------------------------
// Additional mbstring helpers (UTF-8/ISO-8859-1/ASCII subset).
// ---------------------------------------------------------------------------
function mb_ord($string, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $s = '' . $string;
    if ($s === '') return false;
    if ($enc === 'UTF-8') {
        $r = _aot_utf8_cp_strict($s, 0);
        if ($r === null) return false;
        return $r[0];
    }
    $c = ord($s[0]);
    if ($enc === 'ASCII' && $c > 0x7F) return false;
    return $c;
}
function mb_chr($codepoint, $encoding = null) {
    $cp = intval($codepoint);
    if ($cp < 0 || $cp > 0x10FFFF) return false;
    if ($cp >= 0xD800 && $cp <= 0xDFFF) return false;
    $enc = _aot_enc_name($encoding);
    if ($enc === 'UTF-8') return _aot_utf8_encode_cp($cp);
    if ($enc === 'ISO-8859-1') return $cp <= 0xFF ? chr($cp) : false;
    if ($enc === 'ASCII') return $cp <= 0x7F ? chr($cp) : false;
    return false;
}
function _aot_mb_cp_width($cp) {
    if (($cp >= 0x1100 && $cp <= 0x115F)
        || ($cp >= 0x2E80 && $cp <= 0x303E)
        || ($cp >= 0x3041 && $cp <= 0x33FF)
        || ($cp >= 0x3400 && $cp <= 0x4DBF)
        || ($cp >= 0x4E00 && $cp <= 0x9FFF)
        || ($cp >= 0xA000 && $cp <= 0xA4CF)
        || ($cp >= 0xAC00 && $cp <= 0xD7A3)
        || ($cp >= 0xF900 && $cp <= 0xFAFF)
        || ($cp >= 0xFE30 && $cp <= 0xFE6F)
        || ($cp >= 0xFF00 && $cp <= 0xFF60)
        || ($cp >= 0xFFE0 && $cp <= 0xFFE6)
        || ($cp >= 0x20000 && $cp <= 0x3FFFD)) return 2;
    return 1;
}
function mb_strwidth($string, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $s = '' . $string;
    if ($enc !== 'UTF-8') return strlen($s);
    $n = strlen($s);
    $i = 0;
    $w = 0;
    while ($i < $n) {
        $r = _aot_utf8_cp($s, $i);
        $w = $w + _aot_mb_cp_width($r[0]);
        $i = $i + $r[1];
    }
    return $w;
}
function mb_strimwidth($string, $start, $width, $trim_marker = '', $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $s = '' . $string;
    $st = intval($start);
    $w = intval($width);
    $off = _aot_mb_offsets($s, $enc);
    $total = count($off) - 1;
    if ($st < 0) {
        $st = $total + $st;
        if ($st < 0) $st = 0;
    }
    if ($st > $total) $st = $total;
    $sub = $st === 0 ? $s : substr($s, $off[$st]);
    if (mb_strwidth($sub, $enc) <= $w) return $sub;
    $marker = '' . $trim_marker;
    $mw = $marker === '' ? 0 : mb_strwidth($marker, $enc);
    $target = $w - $mw;
    if ($target < 0) $target = 0;
    $out = '';
    if ($enc === 'UTF-8') {
        $n = strlen($sub);
        $i = 0;
        $used = 0;
        while ($i < $n) {
            $r = _aot_utf8_cp($sub, $i);
            $cw = _aot_mb_cp_width($r[0]);
            if ($used + $cw > $target) break;
            $out = $out . substr($sub, $i, $r[1]);
            $used = $used + $cw;
            $i = $i + $r[1];
        }
    } else {
        $out = substr($sub, 0, $target);
    }
    return $out . $marker;
}
function mb_strcut($string, $start, $length = null, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $s = '' . $string;
    $len = strlen($s);
    if ($len === 0) return '';
    $off = _aot_mb_offsets($s, $enc);
    $st = intval($start);
    if ($st < 0) {
        $st = $len + $st;
        if ($st < 0) $st = 0;
    }
    if ($st >= $len) return '';
    $stAdj = 0;
    foreach ($off as $b) {
        if ($b <= $st) $stAdj = $b;
        else break;
    }
    if ($length === null) {
        $en = $len;
    } else {
        $ln = intval($length);
        if ($ln < 0) $en = $len + $ln;
        else $en = $stAdj + $ln;
    }
    if ($en > $len) $en = $len;
    if ($en <= $stAdj) return '';
    $enAdj = $stAdj;
    foreach ($off as $b) {
        if ($b <= $en) $enAdj = $b;
        else break;
    }
    if ($enAdj <= $stAdj) return '';
    return substr($s, $stAdj, $enAdj - $stAdj);
}
function _aot_mb_strstr_impl($haystack, $needle, $before, $encoding, $ci, $last) {
    $enc = _aot_enc_name($encoding);
    $h = '' . $haystack;
    $nd = '' . $needle;
    if ($nd === '') return false;
    if ($ci) {
        $lh = mb_strtolower($h, $enc);
        $ln = mb_strtolower($nd, $enc);
        $pos = $last ? mb_strrpos($lh, $ln, 0, $enc) : mb_strpos($lh, $ln, 0, $enc);
    } else {
        $pos = $last ? mb_strrpos($h, $nd, 0, $enc) : mb_strpos($h, $nd, 0, $enc);
    }
    if ($pos === false) return false;
    $off = _aot_mb_offsets($h, $enc);
    if (!isset($off[$pos])) return false;
    $bp = $off[$pos];
    if ($before) return substr($h, 0, $bp);
    return substr($h, $bp);
}
function mb_strstr($haystack, $needle, $before_needle = false, $encoding = null) {
    return _aot_mb_strstr_impl($haystack, $needle, $before_needle, $encoding, false, false);
}
function mb_stristr($haystack, $needle, $before_needle = false, $encoding = null) {
    return _aot_mb_strstr_impl($haystack, $needle, $before_needle, $encoding, true, false);
}
function mb_strrchr($haystack, $needle, $before_needle = false, $encoding = null) {
    return _aot_mb_strstr_impl($haystack, $needle, $before_needle, $encoding, false, true);
}
function mb_strrichr($haystack, $needle, $before_needle = false, $encoding = null) {
    return _aot_mb_strstr_impl($haystack, $needle, $before_needle, $encoding, true, true);
}
function mb_list_encodings() {
    return ['ASCII', 'ISO-8859-1', 'UTF-8'];
}
function mb_encoding_aliases($encoding) {
    $e = strtoupper(trim('' . $encoding));
    if ($e === 'UTF-8' || $e === 'UTF8') return ['utf8'];
    if ($e === 'ASCII' || $e === 'US-ASCII') {
        return ['ANSI_X3.4-1968', 'iso-ir-6', 'ANSI_X3.4-1986', 'ISO_646.irv:1991',
            'US-ASCII', 'ISO646-US', 'us', 'IBM367', 'IBM-367', 'cp367', 'csASCII'];
    }
    if ($e === 'ISO-8859-1' || $e === 'ISO8859-1' || $e === 'LATIN1') {
        return ['ISO8859-1', 'ISO8859_1', 'iso-ir-100', 'latin1', 'l1',
            'IBM819', 'CP819', 'csISOLatin1'];
    }
    return false;
}
function mb_scrub($string, $encoding = null) {
    $enc = _aot_enc_name($encoding);
    $s = '' . $string;
    $subst = mb_substitute_character();
    if (is_int($subst)) {
        $subst = ($subst === 63) ? '?' : _aot_utf8_encode_cp($subst);
    } elseif ($subst === 'none') {
        $subst = '';
    } elseif ($subst === 'long') {
        $subst = "\xEF\xBF\xBD";
    } elseif ($subst === 'entity') {
        $subst = '&#xFFFD;';
    } else {
        $subst = '' . $subst;
    }
    if ($enc === 'UTF-8') {
        $out = '';
        $n = strlen($s);
        $i = 0;
        while ($i < $n) {
            $r = _aot_utf8_cp_strict($s, $i);
            if ($r === null) {
                $out = $out . $subst;
                $i = $i + 1;
            } else {
                $out = $out . substr($s, $i, $r[1]);
                $i = $i + $r[1];
            }
        }
        return $out;
    }
    if ($enc === 'ASCII') {
        $out = '';
        $n = strlen($s);
        for ($i = 0; $i < $n; $i++) {
            if (ord($s[$i]) > 0x7F) $out = $out . $subst;
            else $out = $out . $s[$i];
        }
        return $out;
    }
    return $s;
}
function mb_http_output($encoding = null) {
    static $cur = 'UTF-8';
    if ($encoding === null) return $cur;
    $n = _aot_enc_name($encoding);
    if ($n !== 'UTF-8' && $n !== 'ISO-8859-1' && $n !== 'ASCII') return false;
    $cur = $n;
    return true;
}
function mb_detect_order($order = null) {
    static $cur = null;
    if ($cur === null) $cur = ['ASCII', 'UTF-8'];
    if ($order === null) return $cur;
    $list = [];
    if (is_array($order)) $list = $order;
    elseif (is_string($order)) $list = explode(',', $order);
    else return false;
    $out = [];
    foreach ($list as $e) {
        $n = _aot_enc_name('' . $e);
        if ($n !== 'UTF-8' && $n !== 'ISO-8859-1' && $n !== 'ASCII') return false;
        $out[] = $n;
    }
    if (count($out) === 0) return false;
    $cur = $out;
    return true;
}
function mb_substitute_character($substitute = null) {
    static $cur = 63;
    if ($substitute === null) return $cur;
    if (is_int($substitute)) {
        if ($substitute < 0 || $substitute > 0x10FFFF) return false;
        $cur = $substitute;
        return true;
    }
    if (is_string($substitute)) {
        if ($substitute === 'none' || $substitute === 'long' || $substitute === 'entity') {
            $cur = $substitute;
            return true;
        }
        return false;
    }
    return false;
}
function mb_language($language = null) {
    static $cur = 'neutral';
    if ($language === null) return $cur;
    if (!is_string($language) || $language === '') return false;
    $cur = $language;
    return true;
}

// ---------------------------------------------------------------------------
// Resource predicates, stream metadata and stream server sockets.
// ---------------------------------------------------------------------------
function is_resource($value) {
    if (!is_int($value)) return false;
    $st = _aot_fs_op(1, $value);
    if (!is_array($st)) return false;
    if (!empty($st['closed'])) return false;
    if (array_key_exists('dir', $st) && empty($st['dir'])) return false;
    return true;
}
function get_resource_type($resource) {
    if (!is_resource($resource)) return null;
    return 'stream';
}
function stream_set_blocking($stream, $enable) {
    $st = _aot_fh_get($stream);
    if (!is_array($st) || !empty($st['closed'])) return false;
    $st['blocked'] = (bool)$enable;
    _aot_fh_set($stream, $st);
    return true;
}
function stream_set_timeout($stream, $seconds, $microseconds = 0) {
    return is_resource($stream);
}
function stream_set_read_buffer($stream, $buffer_size) {
    return _aot_select_handle_fd($stream) === false ? false : 0;
}
function stream_set_write_buffer($stream, $buffer_size) {
    return _aot_select_handle_fd($stream) === false ? false : -1;
}
function stream_isatty($stream) {
    return false;
}
function stream_get_meta_data($stream) {
    $st = _aot_fh_get($stream);
    if (!is_array($st)) return false;
    if (!empty($st['sock'])) {
        $rb = isset($st['rbuf']) ? $st['rbuf'] : '';
        return [
            'timed_out' => false,
            'blocked' => isset($st['blocked']) ? (bool)$st['blocked'] : true,
            'eof' => !empty($st['eof']),
            'wrapper_type' => 'tcp',
            'stream_type' => 'tcp_socket/ssl',
            'mode' => isset($st['mode']) ? $st['mode'] : 'r+',
            'unread_bytes' => strlen($rb),
            'seekable' => false,
            'uri' => isset($st['uri']) ? $st['uri'] : '',
        ];
    }
    if (array_key_exists('dir', $st)) {
        return [
            'timed_out' => false, 'blocked' => true, 'eof' => false,
            'wrapper_type' => 'plainfile', 'stream_type' => 'STDIO',
            'mode' => 'r', 'unread_bytes' => 0, 'seekable' => false,
            'uri' => isset($st['path']) ? $st['path'] : '',
        ];
    }
    $data = isset($st['data']) ? $st['data'] : '';
    $pos = isset($st['pos']) ? $st['pos'] : 0;
    $len = strlen($data);
    $eof = $pos >= $len;
    $unread = $len - $pos;
    if ($unread < 0) $unread = 0;
    return [
        'timed_out' => false,
        'blocked' => true,
        'eof' => $eof,
        'wrapper_type' => 'plainfile',
        'stream_type' => 'STDIO',
        'mode' => isset($st['mode']) ? $st['mode'] : 'r',
        'unread_bytes' => $unread,
        'seekable' => true,
        'uri' => isset($st['path']) ? $st['path'] : '',
    ];
}
function stream_get_wrappers() {
    return ['file'];
}
function stream_get_transports() {
    return ['tcp'];
}
function stream_get_filters() {
    return [];
}
function stream_resolve_include_path($filename) {
    $f = '' . $filename;
    if (file_exists($f)) return realpath($f);
    $ip = get_include_path();
    if ($ip === false || $ip === '') return false;
    $dirs = explode(PATH_SEPARATOR, $ip);
    foreach ($dirs as $d) {
        if ($d === '') continue;
        $p = rtrim($d, '/\\') . DIRECTORY_SEPARATOR . $f;
        if (file_exists($p)) return realpath($p);
    }
    return false;
}
function stream_context_get_default($options = null) {
    static $ctx = null;
    if ($ctx === null) $ctx = ['options' => [], 'params' => []];
    if (is_array($options)) $ctx = ['options' => $options, 'params' => []];
    return $ctx;
}
function stream_context_set_default($options) {
    return stream_context_get_default($options);
}
function stream_socket_server($address, &$errno = null, &$errstr = null, $flags = 12, $context = null) {
    $a = '' . $address;
    $scheme = 'tcp';
    $p = strpos($a, '://');
    if ($p !== false) {
        $scheme = strtolower(substr($a, 0, $p));
        $a = substr($a, $p + 3);
    }
    if ($scheme !== 'tcp' && $scheme !== 'ssl' && $scheme !== 'tls') {
        $errno = 0;
        $errstr = 'Unsupported transport';
        return false;
    }
    $secure = ($scheme === 'ssl' || $scheme === 'tls');
    $slash = strpos($a, '/');
    if ($slash !== false) $a = substr($a, 0, $slash);
    $colon = strrpos($a, ':');
    if ($colon === false) {
        $host = $a;
        $port = 0;
    } else {
        $host = substr($a, 0, $colon);
        $port = intval(substr($a, $colon + 1));
    }
    $hostTrim = _aot_sock_strip_brackets($host);
    if ($host === '' || $host === '0.0.0.0' || $host === '*') {
        $resolved = ['family' => 2, 'addr' => _aot_sock_addr("\x00\x00\x00\x00", $port)];
    } elseif ($hostTrim === '::') {
        $resolved = ['family' => _aot_sock_af_inet6(),
            'addr' => _aot_sock_addr6(str_repeat("\x00", 16), $port)];
    } else {
        $resolved = _aot_sock_resolve_addr($hostTrim, $port);
        if ($resolved === false) {
            $errno = 0;
            $errstr = 'Host not found';
            return false;
        }
    }
    $fd = __aot_sock_open($resolved['family'], 1, 0);
    if ($fd === false) {
        $errno = __aot_sock_last_error();
        $errstr = 'socket open failed';
        return false;
    }
    __aot_sock_setopt($fd, SOL_SOCKET, SO_REUSEADDR, 1);
    if (__aot_sock_bind($fd, $resolved['addr']) !== true) {
        $errno = __aot_sock_last_error();
        $errstr = 'bind failed';
        __aot_sock_close($fd);
        return false;
    }
    if (__aot_sock_listen($fd, 128) !== true) {
        $errno = __aot_sock_last_error();
        $errstr = 'listen failed';
        __aot_sock_close($fd);
        return false;
    }
    $st = ['path' => '', 'data' => '', 'pos' => 0, 'read' => false, 'write' => false,
        'append' => false, 'closed' => false, 'sock' => true, 'fd' => $fd,
        'rbuf' => '', 'eof' => false, 'listening' => true, 'mode' => 'r',
        'server_side' => $secure, 'server_ctx' => $context,
        'uri' => ($secure ? 'tls://' : 'tcp://') . $host . ':' . $port];
    return _aot_fs_op(0, $st);
}
function stream_socket_accept($server, $timeout = null, &$peer_name = null) {
    $st = _aot_fh_get($server);
    if (!is_array($st) || empty($st['listening']) || empty($st['sock'])) return false;
    $fd = __aot_sock_accept($st['fd']);
    if ($fd === false) return false;
    $peer_name = '';
    $secure = !empty($st['server_side']);
    $ns = ['path' => '', 'data' => '', 'pos' => 0, 'read' => true, 'write' => true,
        'append' => false, 'closed' => false, 'sock' => true, 'fd' => $fd,
        'rbuf' => '', 'eof' => false, 'mode' => 'r+',
        'server_side' => true, 'server_ctx' => isset($st['server_ctx']) ? $st['server_ctx'] : null,
        'uri' => $secure ? 'tls://' : 'tcp://'];
    return _aot_fs_op(0, $ns);
}
function stream_socket_shutdown($stream, $how = 2) {
    $st = _aot_fh_get($stream);
    if (!is_array($st) || empty($st['sock'])) return false;
    return (bool)__aot_sock_shutdown($st['fd'], intval($how));
}
function stream_socket_recvfrom($socket, $length, $flags = 0, &$address = null) {
    $st = _aot_fh_get($socket);
    if (!is_array($st) || empty($st['sock'])) return false;
    return fread($socket, $length);
}
function stream_socket_sendto($socket, $data, $flags = 0, $address = '') {
    $st = _aot_fh_get($socket);
    if (!is_array($st) || empty($st['sock'])) return false;
    return fwrite($socket, $data);
}
function stream_socket_get_name($socket, $remote) {
    $st = _aot_fh_get($socket);
    if (!is_array($st) || empty($st['sock'])) return false;
    $uri = isset($st['uri']) ? ('' . $st['uri']) : '';
    $p = strpos($uri, '://');
    if ($p !== false) $uri = substr($uri, $p + 3);
    $uri = trim($uri);
    if ($uri === '' || $uri === 'tcp:') return false;
    return $uri;
}
function stream_socket_enable_crypto($socket, $enable, $crypto_method = null) {
    $st = _aot_fh_get($socket);
    if (!is_array($st) || empty($st['sock'])) return false;
    if ($enable === false || $enable === 0) return true;
    $role = !empty($st['server_side']) ? 'server' : 'client';
    $host = '';
    if ($role === 'client' && isset($st['uri'])) {
        $u = '' . $st['uri'];
        $p = strpos($u, '://');
        if ($p !== false) $u = substr($u, $p + 3);
        $colon = strrpos($u, ':');
        if ($colon !== false) $u = substr($u, 0, $colon);
        $host = $u;
    }
    $ctx = isset($st['server_ctx']) ? $st['server_ctx'] : (isset($st['context']) ? $st['context'] : null);
    return _aot_tls13_enable_on_handle($socket, $role, $ctx, $host, $crypto_method);
}

// Best-effort hostname resolution (IPv4 only; no reverse DNS PTR lookup).
function _aot_ipv4_dotted($raw) {
    return ord($raw[0]) . '.' . ord($raw[1]) . '.' . ord($raw[2]) . '.' . ord($raw[3]);
}
function gethostbyname($hostname) {
    $h = '' . $hostname;
    $ip = _aot_sock_ipv4($h);
    if ($ip === false) return $h;
    return _aot_ipv4_dotted($ip);
}
function gethostbynamel($hostname) {
    $h = '' . $hostname;
    $ip = _aot_sock_ipv4($h);
    if ($ip === false) return false;
    return [_aot_ipv4_dotted($ip)];
}


// ---------------------------------------------------------------------------
// DateInterval / DateTimeZone / DateTime helper routines and procedural API.
// ---------------------------------------------------------------------------
function _aot_interval_parse_iso($duration) {
    $s = trim('' . $duration);
    if ($s === '' || $s[0] !== 'P') return null;
    $len = strlen($s);
    $i = 1;
    $stage = 'date';
    $y = 0; $m = 0; $d = 0; $h = 0; $mi = 0; $se = 0;
    $any = false;
    while ($i < $len) {
        if ($s[$i] === 'T') {
            if ($stage === 'time') return null;
            $stage = 'time';
            $i++;
            if ($i >= $len) return null;
            continue;
        }
        $st = $i;
        while ($i < $len && ctype_digit($s[$i])) $i++;
        if ($i === $st || $i >= $len) return null;
        $num = intval(substr($s, $st, $i - $st));
        $u = $s[$i];
        $i++;
        if ($stage === 'date') {
            if ($u === 'Y') $y = $y + $num;
            elseif ($u === 'M') $m = $m + $num;
            elseif ($u === 'W') $d = $d + $num * 7;
            elseif ($u === 'D') $d = $d + $num;
            else return null;
        } else {
            if ($u === 'H') $h = $h + $num;
            elseif ($u === 'M') $mi = $mi + $num;
            elseif ($u === 'S') $se = $se + $num;
            else return null;
        }
        $any = true;
    }
    if (!$any) return null;
    return [$y, $m, $d, $h, $mi, $se];
}
function _aot_interval_format($iv, $format) {
    $f = '' . $format;
    $out = '';
    $n = strlen($f);
    $i = 0;
    while ($i < $n) {
        $c = $f[$i];
        if ($c !== '%') { $out = $out . $c; $i++; continue; }
        $i++;
        if ($i >= $n) { $out = $out . '%'; break; }
        $t = $f[$i];
        $i++;
        if ($t === 'Y') $out = $out . _aot_pad2($iv->y);
        elseif ($t === 'y') $out = $out . $iv->y;
        elseif ($t === 'M') $out = $out . _aot_pad2($iv->m);
        elseif ($t === 'm') $out = $out . $iv->m;
        elseif ($t === 'D') $out = $out . _aot_pad2($iv->d);
        elseif ($t === 'd') $out = $out . $iv->d;
        elseif ($t === 'H') $out = $out . _aot_pad2($iv->h);
        elseif ($t === 'h') $out = $out . $iv->h;
        elseif ($t === 'I') $out = $out . _aot_pad2($iv->i);
        elseif ($t === 'i') $out = $out . $iv->i;
        elseif ($t === 'S') $out = $out . _aot_pad2($iv->s);
        elseif ($t === 's') $out = $out . $iv->s;
        elseif ($t === 'F') $out = $out . '000000';
        elseif ($t === 'f') $out = $out . '0';
        elseif ($t === 'a') {
            if ($iv->days === false) $out = $out . '(unknown)';
            else $out = $out . $iv->days;
        }
        elseif ($t === 'R') $out = $out . ($iv->invert ? '-' : '+');
        elseif ($t === 'r') { if ($iv->invert) $out = $out . '-'; }
        elseif ($t === '%') $out = $out . '%';
        else $out = $out . $t;
    }
    return $out;
}
function _aot_interval_from_string($time) {
    $s = strtolower(trim('' . $time));
    if ($s === '') return false;
    $iv = new DateInterval('PT0S');
    $i = 0;
    $n = strlen($s);
    $found = false;
    $sign = 1;
    while ($i < $n) {
        $c = $s[$i];
        if ($c === ' ' || $c === "\t" || $c === ',') { $i++; continue; }
        if ($c === '+') { $sign = 1; $i++; continue; }
        if ($c === '-') { $sign = -1; $i++; continue; }
        if (!ctype_digit($c)) return false;
        $st = $i;
        while ($i < $n && ctype_digit($s[$i])) $i++;
        $num = intval(substr($s, $st, $i - $st));
        while ($i < $n && $s[$i] === ' ') $i++;
        $ws = $i;
        while ($i < $n && ctype_alpha($s[$i])) $i++;
        if ($i === $ws) return false;
        $unit = substr($s, $ws, $i - $ws);
        $v = $sign * $num;
        if ($unit === 'year' || $unit === 'years') $iv->y = $iv->y + $v;
        elseif ($unit === 'month' || $unit === 'months') $iv->m = $iv->m + $v;
        elseif ($unit === 'week' || $unit === 'weeks') $iv->d = $iv->d + $v * 7;
        elseif ($unit === 'day' || $unit === 'days') $iv->d = $iv->d + $v;
        elseif ($unit === 'hour' || $unit === 'hours') $iv->h = $iv->h + $v;
        elseif ($unit === 'minute' || $unit === 'minutes' || $unit === 'min' || $unit === 'mins') $iv->i = $iv->i + $v;
        elseif ($unit === 'second' || $unit === 'seconds' || $unit === 'sec' || $unit === 'secs') $iv->s = $iv->s + $v;
        else return false;
        $found = true;
        $sign = 1;
    }
    if (!$found) return false;
    return $iv;
}
function _aot_datetime_shift($ts, $off, $y, $m, $d, $h, $i, $s, $sign) {
    $p = _aot_date_parts($ts, $off);
    $months = ($p['year'] + $sign * $y) * 12 + ($p['mon'] - 1) + $sign * $m;
    $yy = _aot_floordiv($months, 12);
    $mm = $months - $yy * 12 + 1;
    $days = _aot_days_from_civil($yy, $mm, $p['mday']) + $sign * $d;
    $local = $days * 86400 + ($p['hour'] + $sign * $h) * 3600
        + ($p['min'] + $sign * $i) * 60 + ($p['sec'] + $sign * $s);
    return $local - $off;
}
function _aot_datetime_set_date($ts, $off, $year, $month, $day) {
    $p = _aot_date_parts($ts, $off);
    $days = _aot_days_from_civil($year, $month, $day);
    $local = $days * 86400 + $p['hour'] * 3600 + $p['min'] * 60 + $p['sec'];
    return $local - $off;
}
function _aot_datetime_set_time($ts, $off, $hour, $minute, $second) {
    $p = _aot_date_parts($ts, $off);
    $local = $p['days'] * 86400 + $hour * 3600 + $minute * 60 + $second;
    return $local - $off;
}
function _aot_datetime_set_isodate($ts, $off, $year, $week, $dayOfWeek) {
    $p = _aot_date_parts($ts, $off);
    $jan4 = _aot_days_from_civil($year, 1, 4);
    $w = $jan4 + 4;
    $wday = $w - _aot_floordiv($w, 7) * 7;
    $n = $wday === 0 ? 7 : $wday;
    $monday = $jan4 - ($n - 1);
    $target = $monday + ($week - 1) * 7 + ($dayOfWeek - 1);
    $local = $target * 86400 + $p['hour'] * 3600 + $p['min'] * 60 + $p['sec'];
    return $local - $off;
}
function _aot_datetime_diff_obj($ts1, $off, $target, $absolute) {
    if (!is_object($target)) return false;
    $ts2 = $target->getTimestamp();
    $dir = 1;
    if ($ts2 < $ts1) $dir = -1;
    $p1 = _aot_date_parts($ts1, $off);
    $p2 = _aot_date_parts($ts2, $off);
    $years = $dir > 0 ? ($p2['year'] - $p1['year']) : ($p1['year'] - $p2['year']);
    if ($years < 0) $years = 0;
    $cy = 0;
    while ($years > 0) {
        $cand = _aot_datetime_shift($ts1, $off, $dir * $years, 0, 0, 0, 0, 0, 1);
        if (($dir > 0 && $cand <= $ts2) || ($dir < 0 && $cand >= $ts2)) { $cy = $years; break; }
        $years--;
    }
    $curr = _aot_datetime_shift($ts1, $off, $dir * $cy, 0, 0, 0, 0, 0, 1);
    $cm = 0;
    for ($m = 11; $m >= 0; $m--) {
        $cand = _aot_datetime_shift($curr, $off, 0, $dir * $m, 0, 0, 0, 0, 1);
        if (($dir > 0 && $cand <= $ts2) || ($dir < 0 && $cand >= $ts2)) { $cm = $m; break; }
    }
    $curr = _aot_datetime_shift($curr, $off, 0, $dir * $cm, 0, 0, 0, 0, 1);
    $rem = $dir > 0 ? ($ts2 - $curr) : ($curr - $ts2);
    if ($rem < 0) $rem = 0;
    $days = intdiv($rem, 86400);
    $rem = $rem - $days * 86400;
    $hh = intdiv($rem, 3600);
    $rem = $rem - $hh * 3600;
    $mi = intdiv($rem, 60);
    $ss = $rem - $mi * 60;
    $absdiff = $ts2 - $ts1;
    if ($absdiff < 0) $absdiff = -$absdiff;
    $totalDays = intdiv($absdiff, 86400);
    $iv = new DateInterval('PT0S');
    $iv->y = $cy;
    $iv->m = $cm;
    $iv->d = $days;
    $iv->h = $hh;
    $iv->i = $mi;
    $iv->s = $ss;
    $iv->days = $totalDays;
    $iv->invert = ($dir < 0 && !$absolute) ? 1 : 0;
    return $iv;
}
function _aot_dt_last_errors_state($op, $value = null) {
    static $state = null;
    if ($op === 0) return $state === null ? false : $state;
    $state = $value;
    return $state;
}
function _aot_dt_parse_core($format, $datetime, $off) {
    $fmt = '' . $format;
    $str = '' . $datetime;
    $fl = strlen($fmt);
    $sl = strlen($str);
    $fi = 0;
    $si = 0;
    $errors = [];
    $extraErr = 0;
    $now = _aot_date_parts(__aot_time(), $off);
    $y = $now['year']; $mo = $now['mon']; $d = $now['mday'];
    $h = $now['hour']; $mi = $now['min']; $se = $now['sec'];
    $frac = 0.0;
    $specY = false; $specMo = false; $specD = false;
    $specH = false; $specMi = false; $specSe = false; $specFr = false;
    $hour12 = null;
    $ampm = null;
    $unix = null;
    $ok = true;
    while ($fi < $fl) {
        $c = $fmt[$fi];
        if ($c === '!') {
            $y = 1970; $mo = 1; $d = 1; $h = 0; $mi = 0; $se = 0; $frac = 0.0;
            $specY = true; $specMo = true; $specD = true;
            $specH = true; $specMi = true; $specSe = true; $specFr = true;
            $fi++;
            continue;
        }
        if ($c === '|') { $fi++; continue; }
        if ($c === '\\') {
            $fi++;
            if ($fi < $fl) {
                if ($si >= $sl) { $errors[$sl] = 'Data missing'; $ok = false; break; }
                if ($str[$si] !== $fmt[$fi]) { $errors[$si] = 'Unexpected data found.'; $ok = false; break; }
                $si++;
                $fi++;
            }
            continue;
        }
        if ($c === 'Y' || $c === 'y' || $c === 'm' || $c === 'n' || $c === 'd'
            || $c === 'j' || $c === 'H' || $c === 'G' || $c === 'h' || $c === 'g'
            || $c === 'i' || $c === 's' || $c === 'u' || $c === 'U') {
            $min = 1;
            $max = 2;
            if ($c === 'Y') { $min = 4; $max = 4; }
            elseif ($c === 'y') { $min = 2; $max = 2; }
            elseif ($c === 'u') { $min = 1; $max = 6; }
            elseif ($c === 'U') { $min = 1; $max = 20; }
            $st = $si;
            if ($c === 'U' && $si < $sl && ($str[$si] === '-' || $str[$si] === '+')) $si++;
            while ($si < $sl && $si - $st < $max && ctype_digit($str[$si])) $si++;
            $cnt = $si - $st;
            if ($c === 'Y' && $cnt < 4) {
                $errors[$st] = 'A four digit year could not be found';
                $extraErr = 1;
                $errors[$sl] = 'Data missing';
                $ok = false;
                break;
            }
            if ($c === 'U') {
                if ($cnt < 1) {
                    if ($st >= $sl) $errors[$sl] = 'Data missing';
                    else $errors[$st] = 'Unexpected data found.';
                    $ok = false;
                    break;
                }
                $unix = intval(substr($str, $st, $cnt));
                $fi++;
                continue;
            }
            if ($cnt < $min) {
                if ($st >= $sl) $errors[$sl] = 'Data missing';
                else $errors[$st] = 'Unexpected data found.';
                $ok = false;
                break;
            }
            $val = intval(substr($str, $st, $cnt));
            if ($c === 'Y') { $y = $val; $specY = true; }
            elseif ($c === 'y') { $y = $val < 70 ? 2000 + $val : 1900 + $val; $specY = true; }
            elseif ($c === 'm' || $c === 'n') { $mo = $val; $specMo = true; }
            elseif ($c === 'd' || $c === 'j') { $d = $val; $specD = true; }
            elseif ($c === 'H' || $c === 'G') { $h = $val; $hour12 = null; $specH = true; }
            elseif ($c === 'h' || $c === 'g') { $hour12 = $val; $specH = true; }
            elseif ($c === 'i') { $mi = $val; $specMi = true; }
            elseif ($c === 's') { $se = $val; $specSe = true; }
            elseif ($c === 'u') { $frac = floatval('0.' . substr($str, $st, $cnt)); $specFr = true; }
            $fi++;
            continue;
        }
        if ($c === 'A' || $c === 'a') {
            if ($si + 2 > $sl) { $errors[$sl] = 'Data missing'; $ok = false; break; }
            $ap = strtolower(substr($str, $si, 2));
            if ($ap === 'am') $ampm = 0;
            elseif ($ap === 'pm') $ampm = 1;
            else { $errors[$si] = 'Unexpected data found.'; $ok = false; break; }
            $si += 2;
            $fi++;
            continue;
        }
        if ($c === 'D' || $c === 'l' || $c === 'M' || $c === 'F' || $c === 'T'
            || $c === 'P' || $c === 'O' || $c === 'e') {
            $errors[$si] = 'Unexpected data found.';
            $ok = false;
            break;
        }
        if ($si >= $sl) { $errors[$sl] = 'Data missing'; $ok = false; break; }
        if ($str[$si] !== $c) { $errors[$si] = 'Unexpected data found.'; $ok = false; break; }
        $si++;
        $fi++;
    }
    if ($ok && $si !== $sl) {
        $errors[$si] = 'Trailing data';
        $ok = false;
    }
    $hadTime = $specH || $specMi || $specSe;
    if ($hour12 !== null) {
        $h = $hour12;
        if ($ampm === 1) { if ($h < 12) $h = $h + 12; }
        elseif ($ampm === 0) { if ($h === 12) $h = 0; }
    } elseif ($ampm !== null) {
        if ($ampm === 1) { if ($h < 12) $h = $h + 12; }
        else { if ($h === 12) $h = 0; }
    }
    if ($hadTime) {
        if (!$specSe) $se = 0;
        if (!$specFr) $frac = 0.0;
    }
    $ts = false;
    if ($ok) {
        if ($unix !== null) {
            $ts = $unix;
        } elseif ($mo >= 1 && $mo <= 12 && $d >= 1 && $d <= 31) {
            $ts = _aot_days_from_civil($y, $mo, $d) * 86400 + $h * 3600 + $mi * 60 + $se - $off;
        } else {
            $ok = false;
        }
    }
    return [
        'ok' => $ok, 'ts' => $ts,
        'year' => $y, 'month' => $mo, 'day' => $d,
        'hour' => $h, 'minute' => $mi, 'second' => $se, 'fraction' => $frac,
        'had_time' => $hadTime,
        'spec_y' => $specY, 'spec_mo' => $specMo, 'spec_d' => $specD,
        'spec_h' => $specH, 'spec_mi' => $specMi, 'spec_se' => $specSe, 'spec_fr' => $specFr,
        'errors' => $errors, 'extra_err' => $extraErr,
    ];
}
function _aot_datetime_parse_format($format, $datetime, $off) {
    $r = _aot_dt_parse_core($format, $datetime, $off);
    if (!$r['ok']) {
        _aot_dt_last_errors_state(1, [
            'warning_count' => 0, 'warnings' => [],
            'error_count' => count($r['errors']) + $r['extra_err'],
            'errors' => $r['errors'],
        ]);
        return false;
    }
    _aot_dt_last_errors_state(1, [
        'warning_count' => 0, 'warnings' => [], 'error_count' => 0, 'errors' => [],
    ]);
    return $r['ts'];
}
function date_get_last_errors() {
    return _aot_dt_last_errors_state(0);
}
function _aot_dt_parse_array($r) {
    return [
        'year' => $r['spec_y'] ? $r['year'] : false,
        'month' => $r['spec_mo'] ? $r['month'] : false,
        'day' => $r['spec_d'] ? $r['day'] : false,
        'hour' => $r['spec_h'] ? $r['hour'] : false,
        'minute' => $r['spec_mi'] ? $r['minute'] : false,
        'second' => $r['had_time'] ? $r['second'] : false,
        'fraction' => $r['had_time'] ? $r['fraction'] : false,
        'warning_count' => 0,
        'warnings' => [],
        'error_count' => count($r['errors']) + $r['extra_err'],
        'errors' => $r['errors'],
        'is_localtime' => false,
    ];
}
function date_parse_from_format($format, $datetime) {
    return _aot_dt_parse_array(_aot_dt_parse_core($format, $datetime, 0));
}
function _aot_dp_make($y, $mo, $d, $h, $mi, $se, $fr, $errors, $extraErr, $isLocal, $zone = null) {
    $res = [
        'year' => $y, 'month' => $mo, 'day' => $d,
        'hour' => $h, 'minute' => $mi, 'second' => $se, 'fraction' => $fr,
        'warning_count' => 0, 'warnings' => [],
        'error_count' => count($errors) + $extraErr, 'errors' => $errors,
        'is_localtime' => $isLocal,
    ];
    if ($zone !== null) {
        foreach ($zone as $k => $v) $res[$k] = $v;
    }
    return $res;
}
function date_parse($date) {
    $s = '' . $date;
    $n = strlen($s);
    if ($n === 0) {
        return _aot_dp_make(false, false, false, false, false, false, false, [0 => 'Empty string'], 0, false);
    }
    $y = false; $mo = false; $d = false;
    $h = false; $mi = false; $se = false; $fr = false;
    $pos = 0;
    $hasDate = false;
    if ($n >= 8 && ctype_digit(substr($s, 0, 4))) {
        $sep = $s[4];
        if ($sep === '-' || $sep === '/' || $sep === '.') {
            $p = 5;
            $st = $p;
            while ($p < $n && $p - $st < 2 && ctype_digit($s[$p])) $p++;
            if ($p > $st && $p < $n && $s[$p] === $sep) {
                $mon = intval(substr($s, $st, $p - $st));
                $p++;
                $st2 = $p;
                while ($p < $n && $p - $st2 < 2 && ctype_digit($s[$p])) $p++;
                if ($p > $st2) {
                    $y = intval(substr($s, 0, 4));
                    $mo = $mon;
                    $d = intval(substr($s, $st2, $p - $st2));
                    $pos = $p;
                    $hasDate = true;
                }
            }
        }
    }
    $hasTime = false;
    $timeStart = -1;
    if ($hasDate) {
        if ($pos < $n && ($s[$pos] === ' ' || $s[$pos] === 'T' || $s[$pos] === 't')) {
            $timeStart = $pos + 1;
        }
    } else {
        $timeStart = 0;
    }
    if ($timeStart >= 0 && $timeStart < $n && ctype_digit($s[$timeStart])) {
        $p = $timeStart;
        $st = $p;
        while ($p < $n && $p - $st < 2 && ctype_digit($s[$p])) $p++;
        if ($p < $n && $s[$p] === ':') {
            $hh = intval(substr($s, $st, $p - $st));
            $p++;
            $st2 = $p;
            while ($p < $n && $p - $st2 < 2 && ctype_digit($s[$p])) $p++;
            if ($p - $st2 === 2) {
                $mm = intval(substr($s, $st2, 2));
                $ss = 0;
                $ff = 0.0;
                $goodTime = true;
                if ($p < $n && $s[$p] === ':') {
                    $p++;
                    $st3 = $p;
                    while ($p < $n && $p - $st3 < 2 && ctype_digit($s[$p])) $p++;
                    if ($p - $st3 === 2) $ss = intval(substr($s, $st3, 2));
                    else $goodTime = false;
                }
                if ($goodTime && $p < $n && $s[$p] === '.') {
                    $p++;
                    $st4 = $p;
                    while ($p < $n && ctype_digit($s[$p])) $p++;
                    if ($p > $st4) $ff = floatval('0.' . substr($s, $st4, $p - $st4));
                    else $goodTime = false;
                }
                if ($goodTime) {
                    $h = $hh; $mi = $mm; $se = $ss; $fr = $ff;
                    $hasTime = true;
                    $pos = $p;
                }
            }
        }
    }
    if (!$hasDate && !$hasTime) {
        return _aot_dp_make(false, false, false, false, false, false, false,
            [0 => 'The timezone could not be found in the database'], 0, true, ['zone_type' => 0]);
    }
    if (!$hasTime) { $h = false; $mi = false; $se = false; $fr = false; }
    $zone = null;
    $isLocal = false;
    if ($hasTime) {
        $p = $pos;
        while ($p < $n && $s[$p] === ' ') $p++;
        if ($p < $n) {
            $c = $s[$p];
            if ($c === 'Z' || $c === 'z') {
                $p++;
                $zone = ['zone_type' => 2, 'zone' => 0, 'is_dst' => false, 'tz_abbr' => 'Z'];
                $isLocal = true;
            } elseif ($c === '+' || $c === '-') {
                $sign = $c === '-' ? -1 : 1;
                $p++;
                $st = $p;
                while ($p < $n && $p - $st < 2 && ctype_digit($s[$p])) $p++;
                if ($p - $st === 2) {
                    $zh = intval(substr($s, $st, 2));
                    $zm = 0;
                    $good = false;
                    if ($p < $n && $s[$p] === ':') {
                        $p++;
                        $st2 = $p;
                        while ($p < $n && $p - $st2 < 2 && ctype_digit($s[$p])) $p++;
                        if ($p - $st2 === 2) { $zm = intval(substr($s, $st2, 2)); $good = true; }
                    } else {
                        $st2 = $p;
                        while ($p < $n && $p - $st2 < 2 && ctype_digit($s[$p])) $p++;
                        if ($p - $st2 === 2) { $zm = intval(substr($s, $st2, 2)); $good = true; }
                        elseif ($p === $st2) { $good = true; }
                    }
                    if ($good) {
                        $zone = ['zone_type' => 1, 'zone' => $sign * ($zh * 3600 + $zm * 60), 'is_dst' => false];
                        $isLocal = true;
                    } else {
                        $p = $pos;
                    }
                } else {
                    $p = $pos;
                }
            } elseif ($n - $p >= 3 && (substr($s, $p, 3) === 'UTC' || substr($s, $p, 3) === 'GMT')) {
                $ab = substr($s, $p, 3);
                $p += 3;
                $zone = ['zone_type' => 3, 'tz_abbr' => $ab, 'tz_id' => $ab];
                $isLocal = true;
            }
        }
        if ($p !== $n) {
            return _aot_dp_make(false, false, false, false, false, false, false,
                [0 => 'The timezone could not be found in the database'], 0, true, ['zone_type' => 0]);
        }
    } else {
        if ($pos !== $n) {
            return _aot_dp_make(false, false, false, false, false, false, false,
                [0 => 'The timezone could not be found in the database'], 0, true, ['zone_type' => 0]);
        }
    }
    return _aot_dp_make($y, $mo, $d, $h, $mi, $se, $fr, [], 0, $isLocal, $zone);
}
function _aot_tz_names() {
    return ['UTC', 'GMT', 'Etc/UTC', 'Etc/GMT', 'Asia/Shanghai', 'Asia/Chongqing',
        'Asia/Harbin', 'Asia/Hong_Kong', 'Asia/Taipei', 'Asia/Macau', 'Asia/Tokyo',
        'Asia/Seoul', 'Asia/Singapore', 'Asia/Bangkok', 'Asia/Dubai', 'Asia/Kolkata',
        'Europe/London', 'Europe/Dublin', 'Europe/Lisbon', 'Europe/Paris',
        'Europe/Berlin', 'Europe/Madrid', 'Europe/Rome', 'Europe/Moscow',
        'Europe/Istanbul', 'America/New_York', 'America/Toronto', 'America/Chicago',
        'America/Denver', 'America/Los_Angeles', 'America/Vancouver',
        'America/Sao_Paulo', 'America/Mexico_City', 'Australia/Sydney',
        'Australia/Melbourne', 'Australia/Perth', 'Pacific/Auckland'];
}
function date_create_from_format($format, $datetime, $timezone = null) {
    return DateTime::createFromFormat($format, $datetime, $timezone);
}
function date_add($object, $interval) {
    if (!is_object($object)) return false;
    return $object->add($interval);
}
function date_sub($object, $interval) {
    if (!is_object($object)) return false;
    return $object->sub($interval);
}
function date_diff($object, $object2, $absolute = false) {
    if (!is_object($object) || !is_object($object2)) return false;
    return $object->diff($object2, $absolute);
}
function date_interval_create_from_date_string($time) {
    return _aot_interval_from_string($time);
}
function date_interval_format($object, $format) {
    if (!is_object($object)) return false;
    return $object->format($format);
}
function date_timestamp_get($object) {
    if (!is_object($object)) return false;
    return $object->getTimestamp();
}
function date_timestamp_set($object, $timestamp) {
    if (!is_object($object)) return false;
    return $object->setTimestamp($timestamp);
}
function date_date_set($object, $year, $month, $day) {
    if (!is_object($object)) return false;
    return $object->setDate($year, $month, $day);
}
function date_time_set($object, $hour, $minute, $second = 0, $microsecond = 0) {
    if (!is_object($object)) return false;
    return $object->setTime($hour, $minute, $second, $microsecond);
}
function date_modify($object, $modifier) {
    if (!is_object($object)) return false;
    return $object->modify($modifier);
}
function date_offset_get($object) {
    if (!is_object($object)) return false;
    return $object->getOffset();
}
function date_timezone_get($object) {
    if (!is_object($object)) return false;
    return $object->getTimezone();
}
function date_timezone_set($object, $timezone) {
    if (!is_object($object)) return false;
    return $object->setTimezone($timezone);
}
function timezone_open($timezone) {
    $tz = '' . $timezone;
    if (_aot_tz_parse($tz) === null) return false;
    return new DateTimeZone($tz);
}
function timezone_name_get($object) {
    if (!is_object($object)) return false;
    return $object->getName();
}
function timezone_offset_get($object, $datetime) {
    if (!is_object($object)) return false;
    return $object->getOffset($datetime);
}
function timezone_identifiers_list() {
    return _aot_tz_names();
}


// ---------------------------------------------------------------------------
// Legacy tokenizer/pointer helpers, OpenSSL digest helpers, iconv MIME
// codecs and remaining mbstring runtime-info helpers.
// ---------------------------------------------------------------------------
function strtok($string, $delimiter = null) {
    static $buf = null;
    static $pos = 0;
    static $delims = '';
    if ($delimiter === null) {
        $delims = '' . $string;
    } else {
        $buf = '' . $string;
        $pos = 0;
        $delims = '' . $delimiter;
    }
    if ($buf === null) return false;
    $n = strlen($buf);
    while ($pos < $n && $delims !== '' && strpos($delims, $buf[$pos]) !== false) {
        $pos = $pos + 1;
    }
    if ($pos >= $n) return false;
    $start = $pos;
    if ($delims === '') {
        $pos = $n;
        return substr($buf, $start);
    }
    while ($pos < $n && strpos($delims, $buf[$pos]) === false) {
        $pos = $pos + 1;
    }
    return substr($buf, $start, $pos - $start);
}

function each(&$array) {
    if (!is_array($array)) return false;
    $key = key($array);
    if ($key === null) return false;
    $val = current($array);
    next($array);
    return [1 => $val, 'value' => $val, 0 => $key, 'key' => $key];
}

function hash_hmac_algos() {
    return ['md5', 'sha1', 'sha256'];
}
function openssl_digest($data, $method, $raw_output = false) {
    $r = _aot_hash_raw('' . $method, '' . $data);
    if ($r === null) return false;
    return $raw_output ? $r : _aot_bytes_to_hex($r);
}
function openssl_pbkdf2($password, $salt, $length, $iterations, $digest_alg = 'sha1') {
    $len = intval($length);
    if ($len <= 0) return false;
    $r = hash_pbkdf2('' . $digest_alg, '' . $password, '' . $salt, intval($iterations), $len, true);
    return $r;
}
function openssl_get_md_methods($aliases = false) {
    $base = ['md5', 'sha1', 'sha256'];
    if ($aliases) {
        return ['md5', 'md5', 'MD5', 'sha1', 'SHA1', 'sha256', 'SHA256', 'sha-256', 'SHA-256'];
    }
    return $base;
}

function _aot_iconv_enc_op($op, $which = null, $value = null) {
    static $internal = 'UTF-8';
    static $input = 'UTF-8';
    static $output = 'UTF-8';
    if ($op === 0) {
        if ($which === null || $which === 'all') {
            return ['input_encoding' => $input, 'output_encoding' => $output, 'internal_encoding' => $internal];
        }
        if ($which === 'internal_encoding') return $internal;
        if ($which === 'input_encoding') return $input;
        if ($which === 'output_encoding') return $output;
        return false;
    }
    $n = _aot_enc_name('' . $value);
    if ($n !== 'UTF-8' && $n !== 'ISO-8859-1' && $n !== 'ASCII') return false;
    if ($which === 'internal_encoding' || $which === 'input_encoding' || $which === 'output_encoding') {
        if ($which === 'internal_encoding') $internal = $n;
        elseif ($which === 'input_encoding') $input = $n;
        else $output = $n;
        return true;
    }
    if ($which === 'all') {
        $internal = $n; $input = $n; $output = $n;
        return true;
    }
    return false;
}
function iconv_get_encoding($type = 'all') {
    return _aot_iconv_enc_op(0, $type);
}
function iconv_set_encoding($type, $charset) {
    return _aot_iconv_enc_op(1, '' . $type, '' . $charset);
}

function _aot_q_decode($text) {
    $out = '';
    $n = strlen($text);
    $i = 0;
    while ($i < $n) {
        $c = $text[$i];
        if ($c === '_') {
            $out = $out . ' ';
            $i = $i + 1;
            continue;
        }
        if ($c === '=' && $i + 2 < $n) {
            $h1 = $text[$i + 1];
            $h2 = $text[$i + 2];
            $hex = '0123456789abcdefABCDEF';
            if (strpos($hex, $h1) !== false && strpos($hex, $h2) !== false) {
                $out = $out . chr(hexdec($h1 . $h2));
                $i = $i + 3;
                continue;
            }
        }
        $out = $out . $c;
        $i = $i + 1;
    }
    return $out;
}
function _aot_iconv_convert_text($raw, $charset, $target) {
    $from = _aot_enc_name($charset);
    $to = _aot_enc_name($target);
    if ($from === $to) return $raw;
    if ($from !== 'UTF-8' && $from !== 'ISO-8859-1' && $from !== 'ASCII') return $raw;
    if ($to !== 'UTF-8' && $to !== 'ISO-8859-1' && $to !== 'ASCII') $to = 'UTF-8';
    return mb_convert_encoding($raw, $to, $from);
}
function _aot_iconv_mime_decode_line($line, $target) {
    $s = '' . $line;
    $out = '';
    $n = strlen($s);
    $i = 0;
    while ($i < $n) {
        $p = strpos($s, '=?', $i);
        if ($p === false) {
            $out = $out . substr($s, $i);
            break;
        }
        $out = $out . substr($s, $i, $p - $i);
        $q = strpos($s, '?=', $p + 2);
        if ($q === false) {
            $out = $out . substr($s, $p);
            break;
        }
        $word = substr($s, $p, $q + 2 - $p);
        $body = substr($word, 2, strlen($word) - 4);
        $q1 = strpos($body, '?');
        if ($q1 === false) {
            $out = $out . $word;
            $i = $q + 2;
            continue;
        }
        $cs = substr($body, 0, $q1);
        $rest = substr($body, $q1 + 1);
        $q2 = strpos($rest, '?');
        if ($q2 === false) {
            $out = $out . $word;
            $i = $q + 2;
            continue;
        }
        $enc = strtoupper(substr($rest, 0, $q2));
        $text = substr($rest, $q2 + 1);
        if ($enc === 'B') $raw = base64_decode($text);
        elseif ($enc === 'Q') $raw = _aot_q_decode($text);
        else {
            $out = $out . $word;
            $i = $q + 2;
            continue;
        }
        if ($raw === false) {
            $out = $out . $word;
            $i = $q + 2;
            continue;
        }
        $out = $out . _aot_iconv_convert_text($raw, $cs, $target);
        $i = $q + 2;
        $j = $i;
        while ($j < $n && ($s[$j] === ' ' || $s[$j] === "\t")) $j++;
        if ($j > $i && $j + 1 < $n && $s[$j] === '=' && $s[$j + 1] === '?') $i = $j;
    }
    return $out;
}
function iconv_mime_decode($string, $mode = 0, $encoding = null) {
    $s = '' . $string;
    $p = strpos($s, "\n");
    if ($p !== false) $s = substr($s, 0, $p);
    if (strlen($s) > 0 && substr($s, -1) === "\r") $s = substr($s, 0, -1);
    $target = $encoding === null ? _aot_iconv_enc_op(0, 'internal_encoding') : '' . $encoding;
    return _aot_iconv_mime_decode_line($s, $target);
}
function iconv_mime_decode_headers($headers, $mode = 0, $encoding = null) {
    $s = str_replace("\r\n", "\n", '' . $headers);
    $s = str_replace("\r", "\n", $s);
    $lines = explode("\n", $s);
    $target = $encoding === null ? _aot_iconv_enc_op(0, 'internal_encoding') : '' . $encoding;
    $res = [];
    $lastKey = null;
    foreach ($lines as $line) {
        if ($line === '') break;
        $c0 = $line[0];
        if (($c0 === ' ' || $c0 === "\t") && $lastKey !== null) {
            $add = trim($line);
            if (is_array($res[$lastKey])) {
                $idx = count($res[$lastKey]) - 1;
                $res[$lastKey][$idx] = $res[$lastKey][$idx] . ' ' . _aot_iconv_mime_decode_line($add, $target);
            } else {
                $res[$lastKey] = $res[$lastKey] . ' ' . _aot_iconv_mime_decode_line($add, $target);
            }
            continue;
        }
        $pos = strpos($line, ':');
        if ($pos === false) continue;
        $name = substr($line, 0, $pos);
        $val = ltrim(substr($line, $pos + 1));
        $val = _aot_iconv_mime_decode_line($val, $target);
        if (array_key_exists($name, $res)) {
            if (is_array($res[$name])) $res[$name][] = $val;
            else $res[$name] = [$res[$name], $val];
        } else {
            $res[$name] = $val;
        }
        $lastKey = $name;
    }
    return $res;
}
function _aot_q_encode($raw) {
    $out = '';
    $n = strlen($raw);
    for ($i = 0; $i < $n; $i++) {
        $c = $raw[$i];
        $o = ord($c);
        if (($o >= 48 && $o <= 57) || ($o >= 65 && $o <= 90) || ($o >= 97 && $o <= 122)
            || $c === '!' || $c === '*' || $c === '+' || $c === '-' || $c === '/') {
            $out = $out . $c;
        } else {
            $out = $out . '=' . strtoupper(_aot_bytes_to_hex($c));
        }
    }
    return $out;
}
function iconv_mime_encode($field_name, $field_value, $options = []) {
    $name = '' . $field_name;
    $val = '' . $field_value;
    $scheme = 'B';
    if (is_array($options) && isset($options['scheme'])) {
        $sc = strtoupper('' . $options['scheme']);
        if ($sc === 'Q') $scheme = 'Q';
    }
    $in = 'UTF-8';
    if (is_array($options) && isset($options['input-charset'])) $in = '' . $options['input-charset'];
    $out = 'UTF-8';
    if (is_array($options) && isset($options['output-charset'])) $out = '' . $options['output-charset'];
    $lineLen = 76;
    if (is_array($options) && isset($options['line-length'])) $lineLen = intval($options['line-length']);
    $lineBreak = PHP_EOL;
    if (is_array($options) && isset($options['line-break-chars'])) $lineBreak = '' . $options['line-break-chars'];
    $conv = mb_convert_encoding($val, $out, $in);
    $prefix = $name . ': ';
    $overhead = 7 + strlen($out);
    if ($lineLen <= 0) {
        if ($scheme === 'Q') $body = _aot_q_encode($conv);
        else $body = base64_encode($conv);
        return $prefix . '=?' . $out . '?' . $scheme . '?' . $body . '?=';
    }
    $lines = [];
    $total = strlen($conv);
    $offset = 0;
    while ($offset < $total) {
        $avail = count($lines) === 0
            ? $lineLen - strlen($prefix) - $overhead
            : $lineLen - 1 - $overhead;
        if ($avail < 4) $avail = 4;
        if ($scheme === 'Q') {
            $chunk = '';
            while ($offset < $total) {
                $c = $conv[$offset];
                $o = ord($c);
                $enc = $c;
                $isPlain = (($o >= 48 && $o <= 57) || ($o >= 65 && $o <= 90) || ($o >= 97 && $o <= 122)
                    || $c === '!' || $c === '*' || $c === '+' || $c === '-' || $c === '/');
                if (!$isPlain) $enc = '=' . strtoupper(_aot_bytes_to_hex($c));
                if (strlen($chunk) + strlen($enc) > $avail && $chunk !== '') break;
                $chunk = $chunk . $enc;
                $offset = $offset + 1;
            }
            if ($chunk === '' && $offset < $total) { $chunk = _aot_q_encode($conv[$offset]); $offset++; }
            $word = '=?' . $out . '?Q?' . $chunk . '?=';
        } else {
            $cap = intdiv($avail, 4) * 3;
            if ($cap < 1) $cap = 1;
            $chunk = substr($conv, $offset, $cap);
            $offset = $offset + strlen($chunk);
            $word = '=?' . $out . '?B?' . base64_encode($chunk) . '?=';
        }
        $lines[] = (count($lines) === 0 ? $prefix : ' ') . $word;
    }
    if (count($lines) === 0) {
        return $prefix . '=?' . $out . '?B??=';
    }
    return implode($lineBreak, $lines);
}

function mb_parse_str($string, &$result = null) {
    $arr = [];
    parse_str('' . $string, $arr);
    $result = $arr;
    return true;
}
function mb_http_input($type = null) {
    if ($type === null) return 'UTF-8';
    return false;
}
function mb_preferred_mime_name($encoding) {
    $e = strtoupper(trim('' . $encoding));
    if ($e === 'UTF-8' || $e === 'UTF8') return 'UTF-8';
    if ($e === 'ISO-8859-1' || $e === 'ISO8859-1' || $e === 'LATIN1') return 'ISO-8859-1';
    if ($e === 'ASCII' || $e === 'US-ASCII') return 'US-ASCII';
    return false;
}
function mb_output_handler($string, $status) {
    return '' . $string;
}
function mb_get_info($type = 'all') {
    $info = [
        'internal_encoding' => mb_internal_encoding(),
        'http_input' => 'UTF-8',
        'http_output' => mb_http_output(),
        'http_output_conv_mimetypes' => '^(text/|application/xhtml\\+xml)',
        'func_overload' => 0,
        'func_overload_list' => 'no overload',
        'mail_charset' => 'UTF-8',
        'mail_header_encoding' => 'BASE64',
        'mail_body_encoding' => 'BASE64',
        'illegal_chars' => 0,
        'encoding_translation' => 'Off',
        'language' => mb_language(),
        'detect_order' => mb_detect_order(),
        'substitute_character' => mb_substitute_character(),
        'strict_detection' => 'Off',
    ];
    if ($type === null || $type === 'all') return $info;
    $k = '' . $type;
    if (array_key_exists($k, $info)) return $info[$k];
    return false;
}


// ---------------------------------------------------------------------------
// Easter computation and Calendar / Julian Day conversion functions.
// (Proleptic Gregorian and Julian calendars; Jewish/French calendars are not
// implemented and return false/empty.)
// ---------------------------------------------------------------------------
function _aot_easter_gregorian($year) {
    $y = intval($year);
    $a = $y % 19;
    $b = intdiv($y, 100);
    $c = $y % 100;
    $d = intdiv($b, 4);
    $e = $b % 4;
    $f = intdiv($b + 8, 25);
    $g = intdiv($b - $f + 1, 3);
    $h = (19 * $a + $b - $d - $g + 15) % 30;
    $i = intdiv($c, 4);
    $k = $c % 4;
    $l = (32 + 2 * $e + 2 * $i - $h - $k) % 7;
    $m = intdiv($a + 11 * $h + 22 * $l, 451);
    $month = intdiv($h + $l - 7 * $m + 114, 31);
    $day = (($h + $l - 7 * $m + 114) % 31) + 1;
    return [$month, $day];
}
function _aot_easter_julian($year) {
    $y = intval($year);
    $a = $y % 4;
    $b = $y % 7;
    $c = $y % 19;
    $d = (19 * $c + 15) % 30;
    $e = (2 * $a + 4 * $b - $d + 34) % 7;
    $month = intdiv($d + $e + 114, 31);
    $day = (($d + $e + 114) % 31) + 1;
    return [$month, $day];
}
function easter_days($year = null, $mode = 0) {
    $y = $year === null ? intval(date('Y')) : intval($year);
    if ($mode === 3) $md = _aot_easter_julian($y);
    else $md = _aot_easter_gregorian($y);
    return _aot_days_from_civil($y, $md[0], $md[1]) - _aot_days_from_civil($y, 3, 21);
}
function easter_date($year = null, $mode = 0) {
    $y = $year === null ? intval(date('Y')) : intval($year);
    if ($y < 1970 || $y > 2037) return false;
    if ($mode === 3) $md = _aot_easter_julian($y);
    else $md = _aot_easter_gregorian($y);
    return _aot_days_from_civil($y, $md[0], $md[1]) * 86400 - __aot_tz_offset();
}

function _aot_cal_greg_to_jdn($month, $day, $year) {
    $a = intdiv(14 - $month, 12);
    $y = $year + 4800 - $a;
    $m = $month + 12 * $a - 3;
    return $day + intdiv(153 * $m + 2, 5) + 365 * $y + intdiv($y, 4)
        - intdiv($y, 100) + intdiv($y, 400) - 32045;
}
function _aot_cal_jdn_to_greg($jdn) {
    $a = $jdn + 32044;
    $b = intdiv(4 * $a + 3, 146097);
    $c = $a - intdiv(146097 * $b, 4);
    $d = intdiv(4 * $c + 3, 1461);
    $e = $c - intdiv(1461 * $d, 4);
    $m = intdiv(5 * $e + 2, 153);
    $day = $e - intdiv(153 * $m + 2, 5) + 1;
    $month = $m + 3 - 12 * intdiv($m, 10);
    $year = 100 * $b + $d - 4800 + intdiv($m, 10);
    return [$month, $day, $year];
}
function _aot_cal_jul_to_jdn($month, $day, $year) {
    $a = intdiv(14 - $month, 12);
    $y = $year + 4800 - $a;
    $m = $month + 12 * $a - 3;
    return $day + intdiv(153 * $m + 2, 5) + 365 * $y + intdiv($y, 4) - 32083;
}
function _aot_cal_jdn_to_jul($jdn) {
    $c = $jdn + 32082;
    $d = intdiv(4 * $c + 3, 1461);
    $e = $c - intdiv(1461 * $d, 4);
    $m = intdiv(5 * $e + 2, 153);
    $day = $e - intdiv(153 * $m + 2, 5) + 1;
    $month = $m + 3 - 12 * intdiv($m, 10);
    $year = $d - 4800 + intdiv($m, 10);
    return [$month, $day, $year];
}
function gregoriantojd($month, $day, $year) {
    return _aot_cal_greg_to_jdn(intval($month), intval($day), intval($year));
}
function juliantojd($month, $day, $year) {
    return _aot_cal_jul_to_jdn(intval($month), intval($day), intval($year));
}
function jdtogregorian($julian_day) {
    $r = _aot_cal_jdn_to_greg(intval($julian_day));
    return $r[0] . '/' . $r[1] . '/' . $r[2];
}
function jdtojulian($julian_day) {
    $r = _aot_cal_jdn_to_jul(intval($julian_day));
    return $r[0] . '/' . $r[1] . '/' . $r[2];
}
function _aot_cal_day_names() {
    return ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
}
function _aot_cal_month_names($full) {
    if ($full) {
        return ['January', 'February', 'March', 'April', 'May', 'June', 'July',
            'August', 'September', 'October', 'November', 'December'];
    }
    return ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
}
function jddayofweek($julian_day, $mode = 0) {
    $dow = (intval($julian_day) + 1) % 7;
    if ($dow < 0) $dow = $dow + 7;
    if ($mode === 1 || $mode === 2) {
        $names = _aot_cal_day_names();
        $fullName = $names[$dow];
        if ($mode === 1) return $fullName;
        return substr($fullName, 0, 3);
    }
    return $dow;
}
function jdmonthname($julian_day, $mode = 0) {
    $jd = intval($julian_day);
    if ($mode === 0 || $mode === 1) {
        $r = _aot_cal_jdn_to_greg($jd);
        $names = _aot_cal_month_names($mode === 1);
        return $names[$r[0] - 1];
    }
    if ($mode === 2 || $mode === 3) {
        $r = _aot_cal_jdn_to_jul($jd);
        $names = _aot_cal_month_names($mode === 3);
        return $names[$r[0] - 1];
    }
    return '';
}
function jdtounix($jday) {
    $jd = intval($jday);
    if ($jd < 2440588 || $jd > 2465440) return false;
    return ($jd - 2440588) * 86400;
}
function unixtojd($timestamp = null) {
    if ($timestamp === null) {
        return intdiv(__aot_time() + __aot_tz_offset(), 86400) + 2440588;
    }
    $ts = intval($timestamp);
    if ($ts < 0) return false;
    if ($ts === 0) {
        return intdiv(__aot_time() + __aot_tz_offset(), 86400) + 2440588;
    }
    return intdiv($ts, 86400) + 2440588;
}
function _aot_cal_days_in_month_meta($cal, $month, $year) {
    if ($month < 1 || $month > 12) return false;
    if ($cal !== 0 && $cal !== 1) return false;
    if ($month === 2) {
        if ($cal === 0) {
            $leap = ($year % 4 === 0 && $year % 100 !== 0) || $year % 400 === 0;
        } else {
            $leap = $year % 4 === 0;
        }
        return $leap ? 29 : 28;
    }
    if ($month === 4 || $month === 6 || $month === 9 || $month === 11) return 30;
    return 31;
}
function cal_days_in_month($calendar, $month, $year) {
    return _aot_cal_days_in_month_meta(intval($calendar), intval($month), intval($year));
}
function cal_to_jd($calendar, $month, $day, $year) {
    $cal = intval($calendar);
    if ($cal === 0) return _aot_cal_greg_to_jdn(intval($month), intval($day), intval($year));
    if ($cal === 1) return _aot_cal_jul_to_jdn(intval($month), intval($day), intval($year));
    return false;
}
function cal_from_jd($jd, $calendar) {
    $cal = intval($calendar);
    $j = intval($jd);
    if ($cal === 0) $r = _aot_cal_jdn_to_greg($j);
    elseif ($cal === 1) $r = _aot_cal_jdn_to_jul($j);
    else return false;
    $dow = ($j + 1) % 7;
    if ($dow < 0) $dow = $dow + 7;
    $dayNames = _aot_cal_day_names();
    $full = _aot_cal_month_names(true);
    $short = _aot_cal_month_names(false);
    return [
        'date' => $r[0] . '/' . $r[1] . '/' . $r[2],
        'month' => $r[0], 'day' => $r[1], 'year' => $r[2],
        'dow' => $dow,
        'abbrevdayname' => substr($dayNames[$dow], 0, 3),
        'dayname' => $dayNames[$dow],
        'abbrevmonth' => $short[$r[0] - 1],
        'monthname' => $full[$r[0] - 1],
    ];
}
function _aot_cal_info_meta($cal) {
    $full = _aot_cal_month_names(true);
    $short = _aot_cal_month_names(false);
    $months = [];
    $abbr = [];
    for ($i = 1; $i <= 12; $i++) {
        $months[$i] = $full[$i - 1];
        $abbr[$i] = $short[$i - 1];
    }
    return [
        'months' => $months,
        'abbrevmonths' => $abbr,
        'maxdaysinmonth' => 31,
        'calname' => $cal === 0 ? 'Gregorian' : 'Julian',
        'calsymbol' => $cal === 0 ? 'CAL_GREGORIAN' : 'CAL_JULIAN',
    ];
}
function cal_info($calendar = -1) {
    $cal = intval($calendar);
    if ($cal === -1) return [0 => _aot_cal_info_meta(0), 1 => _aot_cal_info_meta(1)];
    if ($cal === 0 || $cal === 1) return _aot_cal_info_meta($cal);
    return false;
}
function date_isodate_set($object, $year, $week, $dayOfWeek = 1) {
    if ($object instanceof DateTime) {
        $object->setISODate($year, $week, $dayOfWeek);
        return $object;
    }
    if ($object instanceof DateTimeImmutable) {
        return $object->setISODate($year, $week, $dayOfWeek);
    }
    return false;
}
function date_create_immutable_from_format($format, $datetime, $timezone = null) {
    return DateTimeImmutable::createFromFormat($format, $datetime, $timezone);
}


// ---------------------------------------------------------------------------
// Remaining mbstring helpers: kana conversion, numeric entities, MIME header
// codec, variable conversion, mb_split and regex option state.
// ---------------------------------------------------------------------------
function _aot_kana_h2f() {
    return [
        0xFF61 => 0x3002, 0xFF62 => 0x300C, 0xFF63 => 0x300D, 0xFF64 => 0x3001,
        0xFF65 => 0x30FB, 0xFF66 => 0x30F2,
        0xFF67 => 0x30A1, 0xFF68 => 0x30A3, 0xFF69 => 0x30A5, 0xFF6A => 0x30A7,
        0xFF6B => 0x30A9, 0xFF6C => 0x30E3, 0xFF6D => 0x30E5, 0xFF6E => 0x30E7,
        0xFF6F => 0x30C3, 0xFF70 => 0x30FC,
        0xFF71 => 0x30A2, 0xFF72 => 0x30A4, 0xFF73 => 0x30A6, 0xFF74 => 0x30A8,
        0xFF75 => 0x30AA, 0xFF76 => 0x30AB, 0xFF77 => 0x30AD, 0xFF78 => 0x30AF,
        0xFF79 => 0x30B1, 0xFF7A => 0x30B3, 0xFF7B => 0x30B5, 0xFF7C => 0x30B7,
        0xFF7D => 0x30B9, 0xFF7E => 0x30BB, 0xFF7F => 0x30BD,
        0xFF80 => 0x30BF, 0xFF81 => 0x30C1, 0xFF82 => 0x30C4, 0xFF83 => 0x30C6,
        0xFF84 => 0x30C8, 0xFF85 => 0x30CA, 0xFF86 => 0x30CB, 0xFF87 => 0x30CC,
        0xFF88 => 0x30CD, 0xFF89 => 0x30CE, 0xFF8A => 0x30CF, 0xFF8B => 0x30D2,
        0xFF8C => 0x30D5, 0xFF8D => 0x30D8, 0xFF8E => 0x30DB,
        0xFF8F => 0x30DE, 0xFF90 => 0x30DF, 0xFF91 => 0x30E0, 0xFF92 => 0x30E1,
        0xFF93 => 0x30E2, 0xFF94 => 0x30E4, 0xFF95 => 0x30E6, 0xFF96 => 0x30E8,
        0xFF97 => 0x30E9, 0xFF98 => 0x30EA, 0xFF99 => 0x30EB, 0xFF9A => 0x30EC,
        0xFF9B => 0x30ED, 0xFF9C => 0x30EF, 0xFF9D => 0x30F3,
        0xFF9E => 0x309B, 0xFF9F => 0x309C,
    ];
}
function _aot_kana_f2h_map() {
    return [
        0x3002 => 0xFF61, 0x300C => 0xFF62, 0x300D => 0xFF63, 0x3001 => 0xFF64,
        0x30FB => 0xFF65, 0x30F2 => 0xFF66,
        0x30A1 => 0xFF67, 0x30A3 => 0xFF68, 0x30A5 => 0xFF69, 0x30A7 => 0xFF6A,
        0x30A9 => 0xFF6B, 0x30E3 => 0xFF6C, 0x30E5 => 0xFF6D, 0x30E7 => 0xFF6E,
        0x30C3 => 0xFF6F, 0x30FC => 0xFF70,
        0x30A2 => 0xFF71, 0x30A4 => 0xFF72, 0x30A6 => 0xFF73, 0x30A8 => 0xFF74,
        0x30AA => 0xFF75, 0x30AB => 0xFF76, 0x30AD => 0xFF77, 0x30AF => 0xFF78,
        0x30B1 => 0xFF79, 0x30B3 => 0xFF7A, 0x30B5 => 0xFF7B, 0x30B7 => 0xFF7C,
        0x30B9 => 0xFF7D, 0x30BB => 0xFF7E, 0x30BD => 0xFF7F,
        0x30BF => 0xFF80, 0x30C1 => 0xFF81, 0x30C4 => 0xFF82, 0x30C6 => 0xFF83,
        0x30C8 => 0xFF84, 0x30CA => 0xFF85, 0x30CB => 0xFF86, 0x30CC => 0xFF87,
        0x30CD => 0xFF88, 0x30CE => 0xFF89, 0x30CF => 0xFF8A, 0x30D2 => 0xFF8B,
        0x30D5 => 0xFF8C, 0x30D8 => 0xFF8D, 0x30DB => 0xFF8E,
        0x30DE => 0xFF8F, 0x30DF => 0xFF90, 0x30E0 => 0xFF91, 0x30E1 => 0xFF92,
        0x30E2 => 0xFF93, 0x30E4 => 0xFF94, 0x30E6 => 0xFF95, 0x30E8 => 0xFF96,
        0x30E9 => 0xFF97, 0x30EA => 0xFF98, 0x30EB => 0xFF99, 0x30EC => 0xFF9A,
        0x30ED => 0xFF9B, 0x30EE => 0xFF9C, 0x30EF => 0xFF9C, 0x30F3 => 0xFF9D,
        0x309B => 0xFF9E, 0x309C => 0xFF9F,
    ];
}
function _aot_kana_voiced_map() {
    return [
        0x30AC => [0xFF76, 0xFF9E], 0x30AE => [0xFF77, 0xFF9E],
        0x30B0 => [0xFF78, 0xFF9E], 0x30B2 => [0xFF79, 0xFF9E],
        0x30B4 => [0xFF7A, 0xFF9E],
        0x30B6 => [0xFF7B, 0xFF9E], 0x30B8 => [0xFF7C, 0xFF9E],
        0x30BA => [0xFF7D, 0xFF9E], 0x30BC => [0xFF7E, 0xFF9E],
        0x30BE => [0xFF7F, 0xFF9E],
        0x30C0 => [0xFF80, 0xFF9E], 0x30C2 => [0xFF81, 0xFF9E],
        0x30C4 => [0xFF82, 0xFF9E], 0x30C5 => [0xFF82, 0xFF9E],
        0x30C6 => [0xFF83, 0xFF9E], 0x30C7 => [0xFF83, 0xFF9E],
        0x30C8 => [0xFF84, 0xFF9E], 0x30C9 => [0xFF84, 0xFF9E],
        0x30D0 => [0xFF8A, 0xFF9E], 0x30D3 => [0xFF8B, 0xFF9E],
        0x30D6 => [0xFF8C, 0xFF9E], 0x30D9 => [0xFF8D, 0xFF9E],
        0x30DC => [0xFF8E, 0xFF9E],
        0x30D1 => [0xFF8A, 0xFF9F], 0x30D4 => [0xFF8B, 0xFF9F],
        0x30D7 => [0xFF8C, 0xFF9F], 0x30DA => [0xFF8D, 0xFF9F],
        0x30DD => [0xFF8E, 0xFF9F],
        0x30F4 => [0xFF73, 0xFF9E], 0x30F7 => [0xFF9C, 0xFF9E],
        0x30F8 => [0xFF72, 0xFF9E], 0x30F9 => [0xFF74, 0xFF9E],
        0x30FA => [0xFF75, 0xFF9E],
    ];
}
function _aot_kana_fw_to_hw($cp, $voiced) {
    if (isset($voiced[$cp])) return _aot_utf8_encode_cp($voiced[$cp][0]) . _aot_utf8_encode_cp($voiced[$cp][1]);
    $map = _aot_kana_f2h_map();
    if (isset($map[$cp])) return _aot_utf8_encode_cp($map[$cp]);
    return _aot_utf8_encode_cp($cp);
}
function mb_convert_kana($string, $mode = 'KV', $encoding = null) {
    $s = '' . $string;
    $m = '' . $mode;
    $n = strlen($s);
    $out = '';
    $i = 0;
    $fwToHira = strpos($m, 'H') !== false;
    while ($i < $n) {
        $r = _aot_utf8_cp($s, $i);
        $cp = $r[0];
        $len = $r[1];
        $piece = substr($s, $i, $len);
        $i = $i + $len;
        if ($cp < 0x80) {
            if ($cp === 0x20 && strpos($m, 'S') !== false) {
                $piece = _aot_utf8_encode_cp(0x3000);
            } elseif ((($cp >= 0x30 && $cp <= 0x39) || ($cp >= 0x41 && $cp <= 0x5A)
                || ($cp >= 0x61 && $cp <= 0x7A)) && strpos($m, 'A') !== false) {
                $piece = _aot_utf8_encode_cp($cp + 0xFEE0);
            }
            $out = $out . $piece;
            continue;
        }
        if ($cp === 0x3000 && strpos($m, 's') !== false) {
            $out = $out . ' ';
            continue;
        }
        if ($cp >= 0xFF10 && $cp <= 0xFF19 && strpos($m, 'a') !== false) {
            $out = $out . chr(0x30 + ($cp - 0xFF10));
            continue;
        }
        if ($cp >= 0xFF21 && $cp <= 0xFF3A && strpos($m, 'a') !== false) {
            $out = $out . chr(0x41 + ($cp - 0xFF21));
            continue;
        }
        if ($cp >= 0xFF41 && $cp <= 0xFF5A && strpos($m, 'a') !== false) {
            $out = $out . chr(0x61 + ($cp - 0xFF41));
            continue;
        }
        if ($cp >= 0xFF61 && $cp <= 0xFF9F) {
            if ($fwToHira) {
                $h2f = _aot_kana_h2f();
                $t = isset($h2f[$cp]) ? $h2f[$cp] : $cp;
                if ($t >= 0x30A1 && $t <= 0x30F6) $t = $t - 0x60;
                $out = $out . _aot_utf8_encode_cp($t);
                continue;
            }
            if (strpos($m, 'K') !== false) {
                $h2f = _aot_kana_h2f();
                $t = isset($h2f[$cp]) ? $h2f[$cp] : $cp;
                $out = $out . _aot_utf8_encode_cp($t);
                continue;
            }
            $out = $out . $piece;
            continue;
        }
        if ($cp >= 0x30A1 && $cp <= 0x30F6) {
            if (strpos($m, 'k') !== false) {
                $out = $out . _aot_kana_fw_to_hw($cp, _aot_kana_voiced_map());
                continue;
            }
            if (strpos($m, 'c') !== false) {
                $out = $out . _aot_utf8_encode_cp($cp - 0x60);
                continue;
            }
            $out = $out . $piece;
            continue;
        }
        if (($cp === 0x30FB || $cp === 0x30FC) && strpos($m, 'k') !== false) {
            $out = $out . _aot_kana_fw_to_hw($cp, _aot_kana_voiced_map());
            continue;
        }
        if ($cp >= 0x3041 && $cp <= 0x3094) {
            if (strpos($m, 'h') !== false) {
                $k = $cp + 0x60;
                $out = $out . _aot_kana_fw_to_hw($k, _aot_kana_voiced_map());
                continue;
            }
            if (strpos($m, 'C') !== false) {
                $out = $out . _aot_utf8_encode_cp($cp + 0x60);
                continue;
            }
            $out = $out . $piece;
            continue;
        }
        $out = $out . $piece;
    }
    return $out;
}
function _aot_num_entity_conv_map($convmap) {
    if (!is_array($convmap)) return [];
    $out = [];
    $n = count($convmap);
    $i = 0;
    while ($i + 3 < $n) {
        $out[] = [intval($convmap[$i]), intval($convmap[$i + 1]), intval($convmap[$i + 2]), intval($convmap[$i + 3])];
        $i = $i + 4;
    }
    return $out;
}
function mb_encode_numericentity($string, $convmap, $encoding = null) {
    $s = '' . $string;
    $enc = _aot_enc_name($encoding);
    $ranges = _aot_num_entity_conv_map($convmap);
    $n = strlen($s);
    $i = 0;
    $out = '';
    while ($i < $n) {
        if ($enc === 'UTF-8') {
            $r = _aot_utf8_cp($s, $i);
            $cp = $r[0];
            $len = $r[1];
        } else {
            $cp = ord($s[$i]);
            $len = 1;
        }
        $hit = false;
        foreach ($ranges as $rg) {
            if ($cp >= $rg[0] && $cp <= $rg[1]) {
                $val = ($cp + $rg[2]) & $rg[3];
                $out = $out . '&#' . $val . ';';
                $hit = true;
                break;
            }
        }
        if (!$hit) $out = $out . substr($s, $i, $len);
        $i = $i + $len;
    }
    return $out;
}
function mb_decode_numericentity($string, $convmap, $encoding = null) {
    $s = '' . $string;
    $enc = _aot_enc_name($encoding);
    $ranges = _aot_num_entity_conv_map($convmap);
    $n = strlen($s);
    $i = 0;
    $out = '';
    while ($i < $n) {
        if ($s[$i] === '&' && $i + 2 < $n && $s[$i + 1] === '#') {
            $p = $i + 2;
            $hex = false;
            if ($p < $n && ($s[$p] === 'x' || $s[$p] === 'X')) { $hex = true; $p++; }
            $st = $p;
            while ($p < $n && $p - $st < 10) {
                $c = $s[$p];
                if ($hex) {
                    if (!ctype_xdigit($c)) break;
                } else {
                    if (!ctype_digit($c)) break;
                }
                $p++;
            }
            if ($p > $st && $p < $n && $s[$p] === ';') {
                $digits = substr($s, $st, $p - $st);
                $v = $hex ? hexdec($digits) : intval($digits);
                $done = false;
                foreach ($ranges as $rg) {
                    if ($v >= $rg[0] && $v <= $rg[1]) {
                        $cp = ($v - $rg[2]) & $rg[3];
                        if ($cp < 0) $cp = 0;
                        if ($enc === 'UTF-8') $out = $out . _aot_utf8_encode_cp($cp);
                        elseif ($enc === 'ASCII') $out = $out . ($cp <= 0x7F ? chr($cp) : '?');
                        else $out = $out . ($cp <= 0xFF ? chr($cp) : '?');
                        $done = true;
                        break;
                    }
                }
                if ($done) {
                    $i = $p + 1;
                    continue;
                }
                $out = $out . substr($s, $i, $p + 1 - $i);
                $i = $p + 1;
                continue;
            }
        }
        $out = $out . $s[$i];
        $i = $i + 1;
    }
    return $out;
}
function _aot_mbcv_convert_one($str, $to, $froms) {
    foreach ($froms as $f) {
        $r = mb_convert_encoding($str, $to, $f);
        if ($r !== false) return $r;
    }
    return $str;
}
function _aot_mbcv_walk(&$v, $to, $froms) {
    if (is_string($v)) {
        $v = _aot_mbcv_convert_one($v, $to, $froms);
        return;
    }
    if (is_array($v)) {
        $keys = array_keys($v);
        foreach ($keys as $k) {
            $item = $v[$k];
            if (is_string($item) || is_array($item)) {
                _aot_mbcv_walk($item, $to, $froms);
                $v[$k] = $item;
            }
        }
    }
}
function mb_convert_variables($to_encoding, $from_encoding, &$var, &...$vars) {
    $to = '' . $to_encoding;
    $froms = [];
    if (is_array($from_encoding)) {
        foreach ($from_encoding as $f) $froms[] = '' . $f;
    } else {
        $froms[] = '' . $from_encoding;
    }
    _aot_mbcv_walk($var, $to, $froms);
    foreach ($vars as &$extra) {
        _aot_mbcv_walk($extra, $to, $froms);
    }
    return $froms[0];
}
function mb_encode_mimeheader($string, $charset = 'UTF-8', $transfer_encoding = 'B', $linefeed = "\r\n", $indent = 0) {
    $s = '' . $string;
    $cs = '' . $charset;
    $te = strtoupper('' . $transfer_encoding);
    $n = strlen($s);
    $out = '';
    $i = 0;
    while ($i < $n) {
        $c = $s[$i];
        if ($c === ' ' || $c === "\t") {
            $st = $i;
            while ($i < $n && ($s[$i] === ' ' || $s[$i] === "\t")) $i++;
            $out = $out . substr($s, $st, $i - $st);
            continue;
        }
        $st = $i;
        $ascii = true;
        while ($i < $n && $s[$i] !== ' ' && $s[$i] !== "\t") {
            if (ord($s[$i]) >= 0x80) $ascii = false;
            $i++;
        }
        $word = substr($s, $st, $i - $st);
        if ($ascii) {
            $out = $out . $word;
            continue;
        }
        $conv = mb_convert_encoding($word, $cs, null);
        if ($conv === false) $conv = $word;
        if ($te === 'Q') {
            $body = _aot_q_encode($conv);
            $enc = 'Q';
        } else {
            $body = base64_encode($conv);
            $enc = 'B';
        }
        $out = $out . '=?' . $cs . '?' . $enc . '?' . $body . '?=';
    }
    return $out;
}
function mb_decode_mimeheader($string) {
    return _aot_iconv_mime_decode_line('' . $string, _aot_enc_name(null));
}
function mb_split($pattern, $string, $limit = -1) {
    $pat = '' . $pattern;
    $s = '' . $string;
    if ($pat === '') return [$s];
    $esc = '';
    $pn = strlen($pat);
    for ($i = 0; $i < $pn; $i++) {
        if ($pat[$i] === '/') $esc = $esc . '\\/';
        else $esc = $esc . $pat[$i];
    }
    $re = '/' . $esc . '/u';
    $lim = intval($limit);
    $res = preg_split($re, $s, $lim);
    if ($res === false) return false;
    return $res;
}
function mb_regex_encoding($encoding = null) {
    static $cur = 'UTF-8';
    if ($encoding === null) return $cur;
    $n = _aot_enc_name($encoding);
    if ($n !== 'UTF-8' && $n !== 'ISO-8859-1' && $n !== 'ASCII') return false;
    $cur = $n;
    return true;
}
function mb_regex_set_options($options = null) {
    static $cur = 'pr';
    if ($options === null) return $cur;
    $in = '' . $options;
    $out = '';
    $valid = 'imsxplne';
    $n = strlen($in);
    for ($i = 0; $i < $n; $i++) {
        $c = $in[$i];
        if ($c === 'r') continue;
        if (strpos($valid, $c) !== false) {
            if (strpos($out, $c) === false) $out = $out . $c;
        }
    }
    $cur = $out . 'r';
    return $cur;
}


// ---------------------------------------------------------------------------
// Shell process execution (backed by the rt_proc_run runtime helper).
// ---------------------------------------------------------------------------
function _aot_proc_out($command) {
    $r = __aot_proc_run('' . $command);
    return $r === false ? '' : '' . $r;
}
function _aot_proc_lines($out) {
    $o = rtrim($out);
    if ($o === '') return [];
    $parts = explode("\n", $o);
    $lines = [];
    foreach ($parts as $line) $lines[] = rtrim($line, " \t\r");
    return $lines;
}
function _aot_proc_last_line($out) {
    $lines = _aot_proc_lines($out);
    $n = count($lines);
    if ($n === 0) return '';
    return $lines[$n - 1];
}
function shell_exec($command) {
    $out = _aot_proc_out($command);
    __aot_proc_last_exit();
    if ($out === '') return null;
    return $out;
}
function exec($command, &$output = null, &$result_code = null) {
    $out = _aot_proc_out($command);
    $code = intval(__aot_proc_last_exit());
    $lines = _aot_proc_lines($out);
    $output = $lines;
    $result_code = $code;
    $n = count($lines);
    return $n > 0 ? $lines[$n - 1] : '';
}
function system($command, &$result_code = null) {
    $out = _aot_proc_out($command);
    $code = intval(__aot_proc_last_exit());
    echo $out;
    $result_code = $code;
    return _aot_proc_last_line($out);
}
function passthru($command, &$result_code = null) {
    $out = _aot_proc_out($command);
    $code = intval(__aot_proc_last_exit());
    echo $out;
    $result_code = $code;
    return null;
}
function popen($command, $mode) {
    $m = '' . $mode;
    if ($m === '') return false;
    if ($m[0] !== 'r') return false;   // write-mode pipes are not supported
    $out = _aot_proc_out($command);
    $code = intval(__aot_proc_last_exit());
    $st = ['path' => '', 'data' => $out, 'pos' => 0, 'read' => true, 'write' => false,
        'append' => false, 'closed' => false, 'mode' => $m, 'proc' => true, 'exit' => $code, 'mem' => true];
    return _aot_fs_op(0, $st);
}
function pclose($handle) {
    $st = _aot_fh_get($handle);
    if (!is_array($st) || empty($st['proc']) || !empty($st['closed'])) return -1;
    $st['closed'] = true;
    _aot_fh_set($handle, $st);
    return intval($st['exit']);
}
function proc_open($command, $descriptorspec, &$pipes, $cwd = null, $env = null, $options = null) {
    if (is_array($command)) {
        $parts = [];
        foreach ($command as $c) $parts[] = '' . $c;
        $cmdstr = implode(' ', $parts);
    } else {
        $cmdstr = '' . $command;
    }
    $out = _aot_proc_out($cmdstr);
    $code = intval(__aot_proc_last_exit());
    $pipes = [];
    if (is_array($descriptorspec)) {
        foreach ($descriptorspec as $fd => $spec) {
            $fdi = intval($fd);
            if (!is_array($spec) || count($spec) === 0) continue;
            $type = '' . $spec[0];
            if ($type === 'pipe') {
                $mode = isset($spec[1]) ? '' . $spec[1] : 'r';
                if ($mode === 'r') {
                    $st = ['path' => '', 'data' => '', 'pos' => 0, 'read' => false, 'write' => true,
                        'append' => false, 'closed' => false, 'mode' => 'r', 'proc' => true, 'exit' => 0, 'mem' => true];
                } else {
                    $captured = $fdi === 1 ? $out : '';
                    $ecode = $fdi === 1 ? $code : 0;
                    $st = ['path' => '', 'data' => $captured, 'pos' => 0, 'read' => true,
                        'write' => false, 'append' => false, 'closed' => false, 'mode' => 'w',
                        'proc' => true, 'exit' => $ecode, 'mem' => true];
                }
                $pipes[$fdi] = _aot_fs_op(0, $st);
            } elseif ($type === 'file' && isset($spec[1])) {
                if ($fdi === 1) {
                    $path = '' . $spec[1];
                    $mode = isset($spec[2]) ? '' . $spec[2] : 'w';
                    if ($mode !== '' && $mode[0] === 'a') file_put_contents($path, $out, FILE_APPEND);
                    else file_put_contents($path, $out);
                }
            }
        }
    }
    $pst = ['path' => '', 'data' => '', 'pos' => 0, 'read' => false, 'write' => false,
        'append' => false, 'closed' => false, 'proc' => true, 'exit' => $code,
        'running' => false, 'cmd' => $cmdstr];
    return _aot_fs_op(0, $pst);
}
function proc_close($process) {
    $st = _aot_fh_get($process);
    if (!is_array($st) || empty($st['proc']) || !empty($st['closed'])) return -1;
    $st['closed'] = true;
    _aot_fh_set($process, $st);
    return intval($st['exit']);
}
function proc_get_status($process) {
    $st = _aot_fh_get($process);
    if (!is_array($st) || empty($st['proc']) || !empty($st['closed'])) return false;
    return [
        'command' => isset($st['cmd']) ? $st['cmd'] : '',
        'pid' => 0,
        'running' => false,
        'signaled' => false,
        'stopped' => false,
        'exitcode' => intval($st['exit']),
        'termsig' => 0,
        'stopsig' => 0,
    ];
}
function proc_terminate($process, $signal = 15) {
    $st = _aot_fh_get($process);
    if (!is_array($st) || empty($st['proc']) || !empty($st['closed'])) return false;
    return true;
}
function proc_nice($priority) { return true; }


// ---------------------------------------------------------------------------
// Readiness selection (stream_select / socket_select) and small stream/socket
// compatibility helpers.
// ---------------------------------------------------------------------------
function _aot_select_timeout_ms($seconds, $microseconds = null) {
    if ($seconds === null) return -1;
    $us = $microseconds === null ? 0 : intval($microseconds);
    if ($us < 0) $us = 0;
    return intval($seconds) * 1000 + intdiv($us, 1000);
}
function _aot_select_poll_fds($taggedFds, $timeoutMs) {
    $n = count($taggedFds);
    if ($n === 0) return [];
    $deadline = $timeoutMs < 0 ? -1 : (__aot_time_ms() + $timeoutMs);
    while (true) {
        $ready = [];
        for ($i = 0; $i < $n; $i++) {
            $fd = $taggedFds[$i];
            $r = __aot_sock_poll($fd, 0);
            if (is_int($r) && $r > 0) $ready[intval($fd)] = true;
        }
        if (count($ready) > 0) return $ready;
        if ($timeoutMs === 0) return [];
        if ($deadline >= 0 && __aot_time_ms() >= $deadline) return [];
        // 1ms round-robin poll per descriptor (WSAPoll on PE / epoll on ELF).
        for ($i = 0; $i < $n; $i++) {
            $r = __aot_sock_poll($taggedFds[$i], 1);
            if (is_int($r) && $r > 0) break;
        }
    }
}
function _aot_select_handle_fd($h) {
    $st = _aot_fh_get($h);
    if (!is_array($st) || !empty($st['closed'])) return false;
    if (empty($st['sock'])) return -1;         // regular files are always ready
    return isset($st['fd']) ? intval($st['fd']) : false;
}
function _aot_tls_stream_buffered($h) {
    $st = _aot_fh_get($h);
    if (!is_array($st) || !isset($st['tls']) || !is_array($st['tls'])) return false;
    if (isset($st['rbuf']) && strlen($st['rbuf']) > 0) return true;
    if (isset($st['tls']['app_buf']) && strlen($st['tls']['app_buf']) > 0) return true;
    if (isset($st['tls']['record_buf']) && strlen($st['tls']['record_buf']) > 0) return true;
    if (!empty($st['eof'])) return true;
    return false;
}
function stream_select(&$read, &$write, &$except, $seconds, $microseconds = null) {
    $readArr = is_array($read) ? $read : [];
    $writeArr = is_array($write) ? $write : [];
    $exceptArr = is_array($except) ? $except : [];
    $ms = _aot_select_timeout_ms($seconds, $microseconds);
    $fds = [];
    $readMeta = [];
    $preReady = [];
    foreach ($readArr as $h) {
        $fd = _aot_select_handle_fd($h);
        if ($fd === false) return false;
        $readMeta[] = [$h, $fd];
        if (_aot_tls_stream_buffered($h)) $preReady[$fd] = true;
        elseif ($fd >= 0) $fds[$fd] = $fd;
    }
    $ready = count($fds) > 0 ? _aot_select_poll_fds(array_values($fds), $ms) : [];
    $outRead = [];
    foreach ($readMeta as $m) {
        if ($m[1] < 0 || isset($ready[$m[1]]) || isset($preReady[$m[1]])) $outRead[] = $m[0];
    }
    $outWrite = [];
    foreach ($writeArr as $h) {
        if (_aot_select_handle_fd($h) === false) return false;
        $outWrite[] = $h;
    }
    foreach ($exceptArr as $h) {
        if (_aot_select_handle_fd($h) === false) return false;
    }
    $read = $outRead;
    $write = $outWrite;
    $except = [];
    return count($outRead) + count($outWrite);
}
function socket_select(&$read, &$write, &$except, $seconds, $microseconds = null) {
    $readArr = is_array($read) ? $read : [];
    $writeArr = is_array($write) ? $write : [];
    $exceptArr = is_array($except) ? $except : [];
    $ms = _aot_select_timeout_ms($seconds, $microseconds);
    $fds = [];
    $readMeta = [];
    foreach ($readArr as $s) {
        $fd = false;
        if (is_object($s) && isset($s->fd)) $fd = intval($s->fd);
        elseif (is_int($s)) $fd = $s;
        else return false;
        $readMeta[] = [$s, $fd];
        $fds[$fd] = $fd;
    }
    $ready = _aot_select_poll_fds(array_values($fds), $ms);
    $outRead = [];
    foreach ($readMeta as $m) {
        if (isset($ready[$m[1]])) $outRead[] = $m[0];
    }
    foreach ($writeArr as $s) {
        if (!is_object($s) && !is_int($s)) return false;
    }
    foreach ($exceptArr as $s) {
        if (!is_object($s) && !is_int($s)) return false;
    }
    $read = $outRead;
    $write = $writeArr;
    $except = [];
    return count($outRead) + count($writeArr);
}
function stream_is_local($stream) {
    $fd = _aot_select_handle_fd($stream);
    return $fd === -1;
}
function stream_set_chunk_size($stream, $size) {
    if (_aot_select_handle_fd($stream) === false) return false;
    return 8192;
}
function stream_supports_lock($stream) {
    $fd = _aot_select_handle_fd($stream);
    return $fd === -1;
}
function set_file_buffer($stream, $buffer) {
    return stream_set_write_buffer($stream, $buffer);
}
function socket_set_blocking($socket, $enable) {
    if (!is_object($socket) || !isset($socket->fd)) return false;
    $r = $enable ? socket_set_block($socket) : socket_set_nonblock($socket);
    if ($r) $socket->blocking = (bool)$enable;
    return $r;
}
function socket_set_timeout($stream, $seconds, $microseconds = 0) {
    return stream_set_timeout($stream, $seconds, $microseconds);
}
function socket_clear_error($socket = null) {
    if (is_object($socket) && isset($socket->lastError)) $socket->lastError = 0;
    return null;
}
function socket_get_status($stream) {
    $m = stream_get_meta_data($stream);
    if (!is_array($m)) return false;
    return [
        'timed_out' => $m['timed_out'],
        'blocked' => $m['blocked'],
        'eof' => $m['eof'],
        'stream_type' => $m['stream_type'],
        'mode' => $m['mode'],
        'unread_bytes' => $m['unread_bytes'],
        'seekable' => $m['seekable'],
    ];
}
function _aot_rewrite_vars_state($op = 0, $value = null) {
    static $vars = null;
    if ($vars === null) $vars = [];
    if ($op === 0) return $vars;
    if ($op === 1) { $vars = $value; return true; }
    return false;
}
function output_add_rewrite_var($name, $value) {
    $vars = _aot_rewrite_vars_state(0);
    $vars['' . $name] = '' . $value;
    _aot_rewrite_vars_state(1, $vars);
    return true;
}
function output_reset_rewrite_vars() {
    _aot_rewrite_vars_state(1, []);
    return true;
}


// ---------------------------------------------------------------------------
// HTML translation table, SPL class list and resource listing.
// ---------------------------------------------------------------------------
function get_html_translation_table($table = 0, $flags = 2, $encoding = 'UTF-8') {
    $t = intval($table);
    $fl = intval($flags);
    $allQuotes = ($fl & 3) === 3;
    $dqQuotes = ($fl & 2) !== 0;
    $html5 = ($fl & 48) === 48 || ($fl & 48) === 32;
    $map = [];
    if ($t === 0) {
        $special = [34 => '&quot;', 38 => '&amp;', 39 => ($html5 ? '&apos;' : '&#039;'),
            60 => '&lt;', 62 => '&gt;'];
        foreach ($special as $cp => $ent) {
            if ($cp === 34 && !$dqQuotes) continue;
            if ($cp === 39 && !$allQuotes) continue;
            $map[chr($cp)] = $ent;
        }
        return $map;
    }
    $ents = _aot_entity_map();
    foreach ($ents as $cp => $ename) {
        if ($cp === 34 && !$dqQuotes) continue;
        if ($cp === 39 && !$allQuotes) continue;
        $ch = $cp < 128 ? chr($cp) : _aot_utf8_encode_cp($cp);
        $map[$ch] = '&' . $ename . ';';
    }
    if ($allQuotes && !isset($map["'"])) {
        $map["'"] = $html5 ? '&apos;' : '&#039;';
    }
    return $map;
}
function spl_classes() {
    return ['ArrayObject', 'ArrayIterator', 'SplFixedArray', 'SplDoublyLinkedList',
        'SplStack', 'SplQueue', 'SplHeap', 'SplMinHeap', 'SplMaxHeap', 'SplPriorityQueue',
        'SplObjectStorage', 'Exception', 'Error', 'RuntimeException',
        'InvalidArgumentException', 'LogicException', 'Throwable'];
}
function get_resources($type = null) {
    $t = $type === null ? null : strtolower('' . $type);
    if ($t !== null && $t !== 'stream' && $t !== 'unknown') return false;
    $ids = _aot_fs_op(3);
    $out = [];
    foreach ($ids as $id) {
        $st = _aot_fh_get($id);
        if (is_array($st) && empty($st['closed'])) $out[] = $id;
    }
    return $out;
}


// ---------------------------------------------------------------------------
// HTTP response headers (GET over TCP; follows redirects up to 20 hops).
// ---------------------------------------------------------------------------
function _aot_get_headers_fetch($url) {
    $u = parse_url('' . $url);
    if (!is_array($u) || !isset($u['host'])) return false;
    $host = $u['host'];
    $scheme = isset($u['scheme']) ? strtolower($u['scheme']) : 'http';
    $secure = ($scheme === 'https');
    $port = isset($u['port']) ? intval($u['port']) : ($secure ? 443 : 80);
    $path = isset($u['path']) ? $u['path'] : '/';
    if (isset($u['query']) && $u['query'] !== '') $path = $path . '?' . $u['query'];
    if ($secure) {
        $ctx = stream_context_create(['ssl' => ['peer_name' => $host, 'verify_peer' => true, 'verify_peer_name' => true]]);
        $h = stream_socket_client('ssl://' . $host . ':' . $port, $errno, $errstr, 5, 0, $ctx);
        if ($h === false) return false;
        $req = 'GET ' . $path . ' HTTP/1.0' . "\r\n"
            . 'Host: ' . $host . "\r\n" . 'Connection: close' . "\r\n\r\n";
        fwrite($h, $req);
        $raw = '';
        while (strlen($raw) < 65536) {
            $chunk = fread($h, 4096);
            if ($chunk === false || $chunk === '') break;
            $raw = $raw . $chunk;
            if (strpos($raw, "\r\n\r\n") !== false) break;
        }
        fclose($h);
        return $raw;
    }
    $sock = socket_create(2, 1, 0);
    if ($sock === false) return false;
    if (!socket_connect($sock, $host, $port)) {
        socket_close($sock);
        return false;
    }
    $req = 'GET ' . $path . ' HTTP/1.0' . "\r\n"
        . 'Host: ' . $host . (isset($u['port']) ? ':' . $port : '') . "\r\n"
        . 'Connection: close' . "\r\n\r\n";
    socket_write($sock, $req);
    $raw = '';
    while (strlen($raw) < 65536) {
        $chunk = socket_read($sock, 4096);
        if ($chunk === false || $chunk === '') break;
        $raw = $raw . $chunk;
        if (strpos($raw, "\r\n\r\n") !== false) break;
    }
    socket_close($sock);
    return $raw;
}
function _aot_get_headers_once($url, $format, &$out) {
    $raw = _aot_get_headers_fetch($url);
    if ($raw === false) return false;
    $hp = strpos($raw, "\r\n\r\n");
    if ($hp === false) return false;
    $lines = explode("\r\n", substr($raw, 0, $hp));
    $loc = null;
    for ($i = 0; $i < count($lines); $i++) {
        $line = $lines[$i];
        if ($i === 0) {
            $out[] = $line;
            continue;
        }
        $pos = strpos($line, ':');
        if ($pos === false) {
            $out[] = $line;
            continue;
        }
        $name = trim(substr($line, 0, $pos));
        $val = trim(substr($line, $pos + 1));
        if (strcasecmp($name, 'Location') === 0) $loc = $val;
        if (intval($format) === 1) {
            if (array_key_exists($name, $out)) {
                $prev = $out[$name];
                if (is_array($prev)) $prev[] = $val;
                else $out[$name] = [$prev, $val];
            } else {
                $out[$name] = $val;
            }
        } else {
            $out[] = $line;
        }
    }
    return $loc;
}
function get_headers($url, $format = 0, $context = null) {
    $out = [];
    $cur = '' . $url;
    for ($hop = 0; $hop < 20; $hop++) {
        $loc = _aot_get_headers_once($cur, $format, $out);
        if ($loc === false || $loc === null) break;
        if (strncasecmp($loc, 'http://', 7) === 0) {
            $cur = $loc;
        } elseif (strlen($loc) > 0 && $loc[0] === '/') {
            $u = parse_url($cur);
            $scheme = isset($u['scheme']) ? $u['scheme'] : 'http';
            $host = isset($u['host']) ? $u['host'] : '127.0.0.1';
            $port = isset($u['port']) ? ':' . $u['port'] : '';
            $cur = $scheme . '://' . $host . $port . $loc;
        } else {
            $pos = strrpos($cur, '/');
            $cur = ($pos === false ? $cur : substr($cur, 0, $pos + 1)) . $loc;
        }
    }
    return count($out) > 0 ? $out : false;
}

// ---------------------------------------------------------------------------
// zlib / gzip in-memory compression (DEFLATE stored encoder + full inflate).
// ---------------------------------------------------------------------------
function _aot_adler32($data) {
    $a = 1;
    $b = 0;
    $n = strlen($data);
    for ($i = 0; $i < $n; $i++) {
        $a = $a + ord($data[$i]);
        $b = $b + $a;
        if (($i % 5552) === 5551) {
            $a = $a % 65521;
            $b = $b % 65521;
        }
    }
    $a = $a % 65521;
    $b = $b % 65521;
    $v = ($b << 16) | $a;
    return chr(($v >> 24) & 0xFF) . chr(($v >> 16) & 0xFF)
        . chr(($v >> 8) & 0xFF) . chr($v & 0xFF);
}
function _aot_deflate_stored($data) {
    $n = strlen($data);
    $off = 0;
    $out = '';
    while ($off < $n) {
        $chunk = substr($data, $off, 65535);
        $len = strlen($chunk);
        $nlen = (~$len) & 0xFFFF;
        $flags = ($off + $len >= $n) ? 1 : 0;
        $out = $out . chr($flags)
            . chr($len & 0xFF) . chr(($len >> 8) & 0xFF)
            . chr($nlen & 0xFF) . chr(($nlen >> 8) & 0xFF)
            . $chunk;
        $off = $off + $len;
    }
    if ($out === '') {
        $out = "\x01\x00\x00\xff\xff";
    }
    return $out;
}
function _aot_crc32_le($data) {
    $c = crc32($data);
    return chr($c & 0xFF) . chr(($c >> 8) & 0xFF)
        . chr(($c >> 16) & 0xFF) . chr(($c >> 24) & 0xFF);
}
function _aot_zlib_pack($data, $encoding, $level) {
    $enc = intval($encoding);
    if ($enc !== ZLIB_ENCODING_RAW && $enc !== ZLIB_ENCODING_DEFLATE && $enc !== ZLIB_ENCODING_GZIP) {
        return false;
    }
    $lv = intval($level);
    if ($enc === ZLIB_ENCODING_GZIP) {
        $xfl = ($lv === 9) ? 2 : 0;
        $hdr = "\x1f\x8b\x08\x00\x00\x00\x00\x00" . chr($xfl) . "\x03";
        return $hdr . _aot_deflate_stored($data) . _aot_crc32_le($data)
            . chr(strlen($data) & 0xFF) . chr((strlen($data) >> 8) & 0xFF)
            . chr((strlen($data) >> 16) & 0xFF) . chr((strlen($data) >> 24) & 0xFF);
    }
    $body = _aot_deflate_stored($data);
    if ($enc === ZLIB_ENCODING_RAW) return $body;
    if ($lv <= 0) $flg = 0x01;
    elseif ($lv >= 9) $flg = 0xDA;
    elseif ($lv >= 6) $flg = 0x9C;
    else $flg = 0x5E;
    return "\x78" . chr($flg) . $body . _aot_adler32($data);
}
function _aot_inf_bits(&$br, $need) {
    $v = 0;
    for ($i = 0; $i < $need; $i++) {
        if ($br['cnt'] === 0) {
            if ($br['pos'] >= $br['n']) return -1;
            $br['buf'] = ord($br['data'][$br['pos']]);
            $br['pos'] = $br['pos'] + 1;
            $br['cnt'] = 8;
        }
        $v = $v | (($br['buf'] & 1) << $i);
        $br['buf'] = $br['buf'] >> 1;
        $br['cnt'] = $br['cnt'] - 1;
    }
    return $v;
}
function _aot_inf_tree($lengths, $num) {
    $bc = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for ($i = 0; $i < $num; $i++) {
        $l = $lengths[$i];
        if ($l > 0 && $l <= 15) $bc[$l] = $bc[$l] + 1;
    }
    $next = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    $code = 0;
    for ($bits = 1; $bits <= 15; $bits++) {
        $code = ($code + $bc[$bits - 1]) << 1;
        $next[$bits] = $code;
    }
    $syms = [];
    for ($bits = 1; $bits <= 15; $bits++) {
        for ($s = 0; $s < $num; $s++) {
            if ($lengths[$s] === $bits) {
                $syms[] = $s;
                $next[$bits] = $next[$bits] + 1;
            }
        }
    }
    return [$bc, $syms];
}
function _aot_inf_symbol(&$br, $bc, $syms) {
    $code = 0;
    $first = 0;
    $index = 0;
    for ($len = 1; $len <= 15; $len++) {
        $b = _aot_inf_bits($br, 1);
        if ($b < 0) return -1;
        $code = ($code << 1) | $b;
        $cnt = $bc[$len];
        if ($code - $cnt < $first) {
            return $syms[$index + ($code - $first)];
        }
        $index = $index + $cnt;
        $first = ($first + $cnt) << 1;
    }
    return -1;
}
function _aot_inf_raw($data, $maxlen) {
    $br = ['data' => $data, 'n' => strlen($data), 'pos' => 0, 'buf' => 0, 'cnt' => 0];
    $lenBase = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43,
        51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    $lenExtra = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
        4, 4, 4, 4, 5, 5, 5, 5, 0];
    $distBase = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257,
        385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    $distExtra = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8,
        9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    $clOrder = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    $out = '';
    $final = 0;
    $iters = 0;
    while ($final === 0) {
        $iters = $iters + 1;
        if ($iters > 1024) return false;
        $final = _aot_inf_bits($br, 1);
        $btype = _aot_inf_bits($br, 2);
        if ($final < 0 || $btype < 0) return false;
        if ($btype === 0) {
            $br['buf'] = 0;
            $br['cnt'] = 0;
            $len = _aot_inf_bits($br, 16);
            $nlen = _aot_inf_bits($br, 16);
            if ($len < 0 || $nlen < 0 || ($len ^ 0xFFFF) !== $nlen) return false;
            for ($k = 0; $k < $len; $k++) {
                $b = _aot_inf_bits($br, 8);
                if ($b < 0) return false;
                $out = $out . chr($b);
                if ($maxlen > 0 && strlen($out) > $maxlen) return false;
            }
        } elseif ($btype === 1 || $btype === 2) {
            if ($btype === 1) {
                $litLen = [];
                for ($i = 0; $i < 288; $i++) {
                    if ($i <= 143) $litLen[$i] = 8;
                    elseif ($i <= 255) $litLen[$i] = 9;
                    elseif ($i <= 279) $litLen[$i] = 7;
                    else $litLen[$i] = 8;
                }
                $distLen = [];
                for ($i = 0; $i < 32; $i++) $distLen[$i] = 5;
            } else {
                $hlit = _aot_inf_bits($br, 5) + 257;
                $hdist = _aot_inf_bits($br, 5) + 1;
                $hclen = _aot_inf_bits($br, 4) + 4;
                if ($hlit > 286 || $hdist > 30) return false;
                $clLen = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                for ($i = 0; $i < $hclen; $i++) {
                    $v = _aot_inf_bits($br, 3);
                    if ($v < 0) return false;
                    $clLen[$clOrder[$i]] = $v;
                }
                $clTree = _aot_inf_tree($clLen, 19);
                $clBc = $clTree[0];
                $clSyms = $clTree[1];
                $lengths = [];
                $total = $hlit + $hdist;
                $i = 0;
                while ($i < $total) {
                    $sym = _aot_inf_symbol($br, $clBc, $clSyms);
                    if ($sym < 0) return false;
                    if ($sym < 16) {
                        $lengths[$i] = $sym;
                        $i = $i + 1;
                    } elseif ($sym === 16) {
                        if ($i === 0) return false;
                        $rep = _aot_inf_bits($br, 2) + 3;
                        $prev = $lengths[$i - 1];
                        for ($r = 0; $r < $rep; $r++) {
                            $lengths[$i] = $prev;
                            $i = $i + 1;
                        }
                    } elseif ($sym === 17) {
                        $rep = _aot_inf_bits($br, 3) + 3;
                        for ($r = 0; $r < $rep; $r++) {
                            $lengths[$i] = 0;
                            $i = $i + 1;
                        }
                    } else {
                        $rep = _aot_inf_bits($br, 7) + 11;
                        for ($r = 0; $r < $rep; $r++) {
                            $lengths[$i] = 0;
                            $i = $i + 1;
                        }
                    }
                    if ($i > $total) return false;
                }
                $litLen = [];
                for ($i = 0; $i < $hlit; $i++) $litLen[$i] = $lengths[$i];
                $distLen = [];
                for ($i = 0; $i < $hdist; $i++) $distLen[$i] = $lengths[$hlit + $i];
            }
            $litTree = _aot_inf_tree($litLen, count($litLen));
            $litBc = $litTree[0];
            $litSyms = $litTree[1];
            $distTree = _aot_inf_tree($distLen, count($distLen));
            $distBc = $distTree[0];
            $distSyms = $distTree[1];
            $symIters = 0;
            while (true) {
                $symIters = $symIters + 1;
                if ($symIters > 2000000) return false;
                $sym = _aot_inf_symbol($br, $litBc, $litSyms);
                if ($sym < 0) return false;
                if ($sym < 256) {
                    $out = $out . chr($sym);
                } elseif ($sym === 256) {
                    break;
                } else {
                    $li = $sym - 257;
                    if ($li < 0 || $li >= 29) return false;
                    $extra = _aot_inf_bits($br, $lenExtra[$li]);
                    if ($extra < 0) return false;
                    $length = $lenBase[$li] + $extra;
                    $ds = _aot_inf_symbol($br, $distBc, $distSyms);
                    if ($ds < 0 || $ds >= 30) return false;
                    $dextra = _aot_inf_bits($br, $distExtra[$ds]);
                    if ($dextra < 0) return false;
                    $dist = $distBase[$ds] + $dextra;
                    $olen = strlen($out);
                    if ($dist > $olen) return false;
                    $start = $olen - $dist;
                    for ($k = 0; $k < $length; $k++) {
                        $out = $out . $out[$start + $k];
                    }
                }
                if ($maxlen > 0 && strlen($out) > $maxlen) return false;
            }
        } else {
            return false;
        }
    }
    return $out;
}
function _aot_inflate_wrap($data, $enc, $maxlen) {
    if (!is_string($data)) return false;
    $ml = intval($maxlen);
    if ($ml < 0) $ml = 0;
    $n = strlen($data);
    if ($enc === ZLIB_ENCODING_RAW) {
        return _aot_inf_raw($data, $ml);
    }
    if ($enc === ZLIB_ENCODING_DEFLATE) {
        if ($n < 6) return false;
        $cmf = ord($data[0]);
        $flg = ord($data[1]);
        if (($cmf & 0x0F) !== 8 || (($cmf >> 4) & 0x0F) > 7) return false;
        if ((($cmf << 8) + $flg) % 31 !== 0 || ($flg & 0x20) !== 0) return false;
        $out = _aot_inf_raw(substr($data, 2, $n - 6), $ml);
        if ($out === false) return false;
        if (substr($data, $n - 4, 4) !== _aot_adler32($out)) return false;
        return $out;
    }
    if ($enc === ZLIB_ENCODING_GZIP) {
        if ($n < 18) return false;
        if (ord($data[0]) !== 0x1F || ord($data[1]) !== 0x8B || ord($data[2]) !== 8) return false;
        $flags = ord($data[3]);
        $off = 10;
        if (($flags & 0x04) !== 0) {
            if ($off + 2 > $n) return false;
            $xlen = ord($data[$off]) | (ord($data[$off + 1]) << 8);
            $off = $off + 2 + $xlen;
        }
        if (($flags & 0x08) !== 0) {
            while ($off < $n && ord($data[$off]) !== 0) $off = $off + 1;
            $off = $off + 1;
        }
        if (($flags & 0x10) !== 0) {
            while ($off < $n && ord($data[$off]) !== 0) $off = $off + 1;
            $off = $off + 1;
        }
        if (($flags & 0x02) !== 0) $off = $off + 2;
        if ($off + 8 > $n) return false;
        $out = _aot_inf_raw(substr($data, $off, $n - $off - 8), $ml);
        if ($out === false) return false;
        if (substr($data, $n - 8, 4) !== _aot_crc32_le($out)) return false;
        $sz = strlen($out);
        $expect = chr($sz & 0xFF) . chr(($sz >> 8) & 0xFF)
            . chr(($sz >> 16) & 0xFF) . chr(($sz >> 24) & 0xFF);
        if (substr($data, $n - 4, 4) !== $expect) return false;
        return $out;
    }
    return false;
}
function gzencode($data, $level = -1, $encoding = ZLIB_ENCODING_GZIP) {
    if (!is_string($data)) $data = '' . $data;
    return _aot_zlib_pack($data, $encoding, $level);
}
function gzcompress($data, $level = -1) {
    if (!is_string($data)) $data = '' . $data;
    return _aot_zlib_pack($data, ZLIB_ENCODING_DEFLATE, $level);
}
function gzdeflate($data, $level = -1) {
    if (!is_string($data)) $data = '' . $data;
    return _aot_zlib_pack($data, ZLIB_ENCODING_RAW, $level);
}
function zlib_encode($data, $encoding, $level = -1) {
    if (!is_string($data)) $data = '' . $data;
    return _aot_zlib_pack($data, $encoding, $level);
}
function gzdecode($data, $maxlen = 0) {
    return _aot_inflate_wrap($data, ZLIB_ENCODING_GZIP, $maxlen);
}
function gzuncompress($data, $maxlen = 0) {
    return _aot_inflate_wrap($data, ZLIB_ENCODING_DEFLATE, $maxlen);
}
function gzinflate($data, $maxlen = 0) {
    return _aot_inflate_wrap($data, ZLIB_ENCODING_RAW, $maxlen);
}
function zlib_decode($data, $maxlen = 0) {
    if (!is_string($data)) return false;
    $n = strlen($data);
    if ($n >= 3 && ord($data[0]) === 0x1F && ord($data[1]) === 0x8B && ord($data[2]) === 8) {
        return _aot_inflate_wrap($data, ZLIB_ENCODING_GZIP, $maxlen);
    }
    $cmf = $n >= 2 ? ord($data[0]) : 0;
    if ($n >= 2 && ($cmf & 0x0F) === 8
        && (($cmf >> 4) & 0x0F) <= 7
        && ((($cmf << 8) + ord($data[1])) % 31) === 0) {
        return _aot_inflate_wrap($data, ZLIB_ENCODING_DEFLATE, $maxlen);
    }
    return _aot_inflate_wrap($data, ZLIB_ENCODING_RAW, $maxlen);
}

// ---------------------------------------------------------------------------
// gzip file streams (transparently read plain files, write gzip on close).
// ---------------------------------------------------------------------------
function _aot_gz_mode($mode) {
    $m = '' . $mode;
    if (strpos($m, '+') !== false) return false;
    $n = strlen($m);
    if ($n === 0) return false;
    $c = $m[0];
    if ($c !== 'r' && $c !== 'w' && $c !== 'a') return false;
    for ($i = 1; $i < $n; $i++) {
        $ch = $m[$i];
        if ($ch !== 'b' && $ch !== 't' && !($ch >= '0' && $ch <= '9')) return false;
    }
    return [$c === 'r', $c !== 'r', $c !== 'r', $c === 'w', $c === 'a'];
}
function _aot_gz_load($raw) {
    $n = strlen($raw);
    if ($n >= 2 && ord($raw[0]) === 0x1F && ord($raw[1]) === 0x8B) {
        $d = gzdecode($raw);
        return $d === false ? $raw : $d;
    }
    $cmf = $n >= 2 ? ord($raw[0]) : 0;
    if ($n >= 6 && ($cmf & 0x0F) === 8 && (($cmf >> 4) & 0x0F) <= 7
        && ((($cmf << 8) + ord($raw[1])) % 31) === 0) {
        $d = gzuncompress($raw);
        return $d === false ? $raw : $d;
    }
    return $raw;
}
function _aot_gz_get($h) {
    $st = _aot_fs_op(1, intval($h));
    if (!is_array($st) || empty($st['gz']) || !empty($st['closed'])) return false;
    return $st;
}
function gzopen($filename, $mode, $use_include_path = false) {
    $p = '' . $filename;
    $m = '' . $mode;
    $mi = _aot_gz_mode($m);
    if ($mi === false) return false;
    $read = $mi[0];
    $write = $mi[1];
    $create = $mi[2];
    $trunc = $mi[3];
    $append = $mi[4];
    $exists = file_exists($p);
    if (!$exists && !$create) return false;
    if ($trunc) {
        if (__aot_file_write($p, '') === false) return false;
        $data = '';
    } elseif ($exists) {
        $raw = __aot_file_read($p);
        if ($raw === false) return false;
        $data = _aot_gz_load($raw);
    } else {
        if (__aot_file_write($p, '') === false) return false;
        $data = '';
    }
    $pos = $append ? strlen($data) : 0;
    return _aot_fs_op(0, ['gz' => true, 'path' => $p, 'data' => $data,
        'pos' => $pos, 'read' => $read, 'write' => $write, 'append' => $append,
        'closed' => false, 'mode' => $m]);
}
function gzread($zp, $length) {
    $st = _aot_gz_get($zp);
    if ($st === false || !$st['read']) return false;
    $n = intval($length);
    if ($n <= 0) return false;
    $rem = strlen($st['data']) - $st['pos'];
    if ($rem <= 0) return '';
    if ($n > $rem) $n = $rem;
    $out = substr($st['data'], $st['pos'], $n);
    $st['pos'] = $st['pos'] + $n;
    _aot_fh_set($zp, $st);
    return $out;
}
function gzgets($zp, $length = null) {
    $st = _aot_gz_get($zp);
    if ($st === false || !$st['read']) return false;
    $max = $length === null ? 1024 : intval($length);
    if ($max <= 1) return false;
    $data = $st['data'];
    $pos = $st['pos'];
    $n = strlen($data);
    if ($pos >= $n) return false;
    $end = $pos + $max - 1;
    if ($end > $n) $end = $n;
    $nl = strpos(substr($data, $pos, $end - $pos), "\n");
    if ($nl !== false) $end = $pos + $nl + 1;
    if ($end <= $pos) return false;
    $out = substr($data, $pos, $end - $pos);
    $st['pos'] = $end;
    _aot_fh_set($zp, $st);
    return $out;
}
function gzgetc($zp) {
    $c = gzread($zp, 1);
    if ($c === false || $c === '') return false;
    return $c;
}
function gzwrite($zp, $string, $length = null) {
    $st = _aot_gz_get($zp);
    if ($st === false || !$st['write']) return false;
    $s = '' . $string;
    if ($length !== null) {
        $len = intval($length);
        if ($len < 0) return false;
        $s = substr($s, 0, $len);
    }
    $data = $st['data'];
    $pos = $st['pos'];
    if ($st['append']) {
        $data = $data . $s;
        $pos = strlen($data);
    } else {
        $cur = strlen($data);
        if ($pos > $cur) $data = $data . str_repeat("\0", $pos - $cur);
        $data = substr($data, 0, $pos) . $s . substr($data, $pos + strlen($s));
        $pos = $pos + strlen($s);
    }
    $st['data'] = $data;
    $st['pos'] = $pos;
    _aot_fh_set($zp, $st);
    return strlen($s);
}
function gzputs($zp, $string, $length = null) {
    return gzwrite($zp, $string, $length);
}
function gzeof($zp) {
    $st = _aot_gz_get($zp);
    return $st !== false && $st['read'] && $st['pos'] >= strlen($st['data']);
}
function gztell($zp) {
    $st = _aot_gz_get($zp);
    return $st === false ? false : $st['pos'];
}
function gzrewind($zp) {
    $st = _aot_gz_get($zp);
    if ($st === false) return false;
    $st['pos'] = 0;
    _aot_fh_set($zp, $st);
    return true;
}
function gzseek($zp, $offset, $whence = SEEK_SET) {
    $st = _aot_gz_get($zp);
    if ($st === false) return -1;
    $w = intval($whence);
    if ($w === SEEK_END) return -1;
    $base = $w === SEEK_CUR ? $st['pos'] : 0;
    $target = $base + intval($offset);
    if ($target < 0 || $target > strlen($st['data'])) return -1;
    $st['pos'] = $target;
    _aot_fh_set($zp, $st);
    return 0;
}
function gzpassthru($zp) {
    $st = _aot_gz_get($zp);
    if ($st === false || !$st['read']) return false;
    $out = substr($st['data'], $st['pos']);
    echo $out;
    $st['pos'] = strlen($st['data']);
    _aot_fh_set($zp, $st);
    return strlen($out);
}
function gzclose($zp) {
    $st = _aot_gz_get($zp);
    if ($st === false) return false;
    if ($st['write']) {
        if (__aot_file_write($st['path'], gzencode($st['data'])) === false) return false;
    }
    $st['closed'] = true;
    _aot_fh_set($zp, $st);
    return true;
}
function gzfile($filename, $use_include_path = false) {
    $p = '' . $filename;
    if (!file_exists($p)) return false;
    $raw = __aot_file_read($p);
    if ($raw === false) return false;
    $data = _aot_gz_load($raw);
    $lines = explode("\n", $data);
    $out = [];
    $cnt = count($lines);
    for ($i = 0; $i < $cnt; $i++) {
        if ($i < $cnt - 1) $out[] = $lines[$i] . "\n";
        elseif ($lines[$i] !== '') $out[] = $lines[$i];
    }
    return $out;
}

// ---------------------------------------------------------------------------
// High-priority core helpers: inverse hyperbolic math, solar functions,
// service/protocol tables, introspection and system utilities.
// ---------------------------------------------------------------------------
function atanh($x) {
    $v = $x + 0.0;
    if ($v != $v) return NAN;
    if ($v === 1.0) return INF;
    if ($v === -1.0) return -INF;
    if ($v > 1.0 || $v < -1.0) return NAN;
    return 0.5 * log((1.0 + $v) / (1.0 - $v));
}
function asinh($x) {
    $v = $x + 0.0;
    if ($v != $v) return NAN;
    if ($v === INF) return INF;
    if ($v === -INF) return -INF;
    if ($v < 0.0) return -log(-$v + sqrt($v * $v + 1.0));
    return log($v + sqrt($v * $v + 1.0));
}
function acosh($x) {
    $v = $x + 0.0;
    if ($v != $v || $v < 1.0) return NAN;
    if ($v === INF) return INF;
    return log($v + sqrt($v * $v - 1.0));
}

function _aot_astro_revolution($x) {
    return $x - 360.0 * floor($x / 360.0);
}
function _aot_astro_rev180($x) {
    return $x - 360.0 * floor($x / 360.0 + 0.5);
}
function _aot_astro_sun_ra_dec($d) {
    $rad = M_PI / 180.0;
    $deg = 180.0 / M_PI;
    $M = _aot_astro_revolution(356.0470 + 0.9856002585 * $d);
    $w = 282.9404 + 4.70935E-5 * $d;
    $e = 0.016709 - 1.151E-9 * $d;
    $E = $M + $e * $deg * sin($M * $rad) * (1.0 + $e * cos($M * $rad));
    $x = cos($E * $rad) - $e;
    $y = sqrt(1.0 - $e * $e) * sin($E * $rad);
    $r = sqrt($x * $x + $y * $y);
    $v = atan2($y, $x) * $deg;
    $lon = $v + $w;
    if ($lon >= 360.0) $lon = $lon - 360.0;
    $lx = $r * cos($lon * $rad);
    $ly = $r * sin($lon * $rad);
    $obl = 23.4393 - 3.563E-7 * $d;
    $z = $ly * sin($obl * $rad);
    $y2 = $ly * cos($obl * $rad);
    $RA = atan2($y2, $lx) * $deg;
    $dec = atan2($z, sqrt($lx * $lx + $y2 * $y2)) * $deg;
    return [$RA, $dec, $r];
}
function _aot_astro_rise_set($dayStartUtc, $lon, $lat, $altit, $upperLimb) {
    $rad = M_PI / 180.0;
    $deg = 180.0 / M_PI;
    $d = ($dayStartUtc / 86400.0 + 2440587.5 - 2451545.0) + 2.0 - $lon / 360.0;
    $gmst0 = _aot_astro_revolution(180.0 + 356.0470 + 282.9404
        + (0.9856002585 + 4.70935E-5) * $d);
    $sidtime = _aot_astro_revolution($gmst0 + 180.0 + $lon);
    $pos = _aot_astro_sun_ra_dec($d);
    $sRA = $pos[0];
    $sdec = $pos[1];
    $sr = $pos[2];
    $tsouth = 12.0 - _aot_astro_rev180($sidtime - $sRA) / 15.0;
    $sradius = 0.2666 / $sr;
    if ($upperLimb) $altit = $altit - $sradius;
    $cost = (sin($altit * $rad) - sin($lat * $rad) * sin($sdec * $rad))
        / (cos($lat * $rad) * cos($sdec * $rad));
    $transit = $dayStartUtc + $tsouth * 3600.0;
    if ($cost >= 1.0) return [-1, 0.0, 0.0, $transit];
    if ($cost <= -1.0) return [1, 0.0, 0.0, $transit];
    $t = (acos($cost) * $deg) / 15.0;
    $rise = ($tsouth - $t) * 3600.0 + $dayStartUtc;
    $set = ($tsouth + $t) * 3600.0 + $dayStartUtc;
    return [0, $tsouth - $t, $tsouth + $t, $transit, $rise, $set];
}
function _aot_sun_compute($time, $format, $latitude, $longitude, $zenith, $gmtOffset, $sunset) {
    $fmt = intval($format);
    if ($fmt !== SUNFUNCS_RET_TIMESTAMP && $fmt !== SUNFUNCS_RET_STRING && $fmt !== SUNFUNCS_RET_DOUBLE) {
        return false;
    }
    $tzSec = intval(date('Z', intval($time)));
    $dayStart = intval(floor((intval($time) + $tzSec) / 86400.0)) * 86400 - $tzSec;
    $alt = 90.0 - $zenith;
    $r = _aot_astro_rise_set($dayStart, $longitude, $latitude, $alt, 1);
    if ($r[0] !== 0) return false;
    if ($fmt === SUNFUNCS_RET_TIMESTAMP) {
        return intval($sunset ? $r[5] : $r[4]);
    }
    $off = $gmtOffset === null ? ($tzSec / 3600.0) : ($gmtOffset + 0.0);
    $N = ($sunset ? $r[2] : $r[1]) + $off;
    if ($N > 24.0 || $N < 0.0) $N = $N - floor($N / 24.0) * 24.0;
    if ($fmt === SUNFUNCS_RET_DOUBLE) return $N;
    return sprintf('%02d:%02d', intval($N), intval(60.0 * ($N - intval($N))));
}
function date_sunrise($time, $format = -1, $latitude = -999.0, $longitude = -999.0,
    $zenith = -999.0, $gmt_offset = null) {
    if ($format === -1) $format = SUNFUNCS_RET_STRING;
    if ($latitude === -999.0) $latitude = 31.7667;
    if ($longitude === -999.0) $longitude = 35.2333;
    if ($zenith === -999.0) $zenith = 90.583333;
    return _aot_sun_compute($time, $format, $latitude + 0.0, $longitude + 0.0,
        $zenith + 0.0, $gmt_offset, false);
}
function date_sunset($time, $format = -1, $latitude = -999.0, $longitude = -999.0,
    $zenith = -999.0, $gmt_offset = null) {
    if ($format === -1) $format = SUNFUNCS_RET_STRING;
    if ($latitude === -999.0) $latitude = 31.7667;
    if ($longitude === -999.0) $longitude = 35.2333;
    if ($zenith === -999.0) $zenith = 90.583333;
    return _aot_sun_compute($time, $format, $latitude + 0.0, $longitude + 0.0,
        $zenith + 0.0, $gmt_offset, true);
}
function date_sun_info($time, $latitude, $longitude) {
    $tzSec = intval(date('Z', intval($time)));
    $dayStart = intval(floor((intval($time) + $tzSec) / 86400.0)) * 86400 - $tzSec;
    $lat = $latitude + 0.0;
    $lon = $longitude + 0.0;
    $first = _aot_astro_rise_set($dayStart, $lon, $lat, -35.0 / 60.0, 1);
    $out = [];
    if ($first[0] === -1) { $out['sunrise'] = false; $out['sunset'] = false; }
    elseif ($first[0] === 1) { $out['sunrise'] = true; $out['sunset'] = true; }
    else {
        $out['sunrise'] = intval($first[4]);
        $out['sunset'] = intval($first[5]);
    }
    $out['transit'] = intval($first[3]);
    $twilights = [
        'civil' => -6.0,
        'nautical' => -12.0,
        'astronomical' => -18.0,
    ];
    foreach ($twilights as $name => $alt) {
        $r = _aot_astro_rise_set($dayStart, $lon, $lat, $alt, 0);
        if ($r[0] === -1) { $out[$name . '_twilight_begin'] = false; $out[$name . '_twilight_end'] = false; }
        elseif ($r[0] === 1) { $out[$name . '_twilight_begin'] = true; $out[$name . '_twilight_end'] = true; }
        else {
            $out[$name . '_twilight_begin'] = intval($r[4]);
            $out[$name . '_twilight_end'] = intval($r[5]);
        }
    }
    return $out;
}

function _aot_service_port($service) {
    $s = strtolower('' . $service);
    static $map = null;
    if ($map === null) {
        $map = [
            'echo' => 7, 'discard' => 9, 'daytime' => 13, 'netstat' => 15,
            'ftp' => 21, 'ssh' => 22, 'telnet' => 23, 'smtp' => 25, 'time' => 37,
            'whois' => 43, 'tacacs' => 49, 'domain' => 53, 'dns' => 53,
            'bootps' => 67, 'bootpc' => 68, 'tftp' => 69, 'gopher' => 70,
            'http' => 80, 'www' => 80, 'pop3' => 110, 'sunrpc' => 111,
            'ntp' => 123, 'imap' => 143, 'snmp' => 161, 'snmptrap' => 162,
            'bgp' => 179, 'irc' => 194, 'ldap' => 389, 'https' => 443,
            'smb' => 445, 'syslog' => 514, 'ldaps' => 636, 'rsync' => 873,
            'imaps' => 993, 'pop3s' => 995, 'mysql' => 3306, 'postgres' => 5432,
            'redis' => 6379, 'mongodb' => 27017,
        ];
    }
    return isset($map[$s]) ? $map[$s] : false;
}
function getservbyname($service, $protocol) {
    $p = strtolower('' . $protocol);
    if ($p !== 'tcp' && $p !== 'udp') return false;
    return _aot_service_port($service);
}
function getservbyport($port, $protocol) {
    $p = strtolower('' . $protocol);
    if ($p !== 'tcp' && $p !== 'udp') return false;
    $n = intval($port);
    static $reverse = null;
    if ($reverse === null) {
        $reverse = [
            7 => 'echo', 9 => 'discard', 13 => 'daytime', 21 => 'ftp', 22 => 'ssh',
            23 => 'telnet', 25 => 'smtp', 37 => 'time', 43 => 'whois', 53 => 'domain',
            67 => 'bootps', 68 => 'bootpc', 69 => 'tftp', 70 => 'gopher', 80 => 'http',
            110 => 'pop3', 111 => 'sunrpc', 123 => 'ntp', 143 => 'imap', 161 => 'snmp',
            162 => 'snmptrap', 179 => 'bgp', 194 => 'irc', 389 => 'ldap', 443 => 'https',
            445 => 'microsoft-ds', 514 => 'syslog', 636 => 'ldaps', 873 => 'rsync',
            993 => 'imaps', 995 => 'pop3s', 3306 => 'mysql', 5432 => 'postgres',
            6379 => 'redis', 27017 => 'mongodb',
        ];
    }
    return isset($reverse[$n]) ? $reverse[$n] : false;
}
function getprotobyname($name) {
    $s = strtolower('' . $name);
    static $map = null;
    if ($map === null) {
        $map = ['ip' => 0, 'icmp' => 1, 'igmp' => 2, 'tcp' => 6, 'udp' => 17,
            'ipv6' => 41, 'routing' => 43, 'fragment' => 44, 'gre' => 47,
            'esp' => 50, 'ah' => 51, 'icmpv6' => 58, 'none' => 59, 'ospf' => 89,
            'sctp' => 132];
    }
    return isset($map[$s]) ? $map[$s] : false;
}
function getprotobynumber($number) {
    $n = intval($number);
    static $map = null;
    if ($map === null) {
        $map = [0 => 'ip', 1 => 'icmp', 2 => 'igmp', 6 => 'tcp', 17 => 'udp',
            41 => 'ipv6', 43 => 'routing', 44 => 'fragment', 47 => 'gre',
            50 => 'esp', 51 => 'ah', 58 => 'icmpv6', 59 => 'none', 89 => 'ospf',
            132 => 'sctp'];
    }
    return isset($map[$n]) ? $map[$n] : false;
}

function _aot_crypt_md5($password, $salt, $magic) {
    $slen = strlen($salt);
    if ($slen > 8) $slen = 8;
    $salt = substr($salt, 0, $slen);
    $plen = strlen($password);
    $ctx = $password . $magic . $salt;
    $alt = _aot_md5_raw($password . $salt . $password);
    for ($i = $plen; $i > 0; $i -= 16) {
        $take = $i < 16 ? $i : 16;
        $ctx = $ctx . substr($alt, 0, $take);
    }
    for ($i = $plen; $i > 0; $i = $i >> 1) {
        if (($i & 1) !== 0) $ctx = $ctx . "\0";
        else $ctx = $ctx . substr($password, 0, 1);
    }
    $final = _aot_md5_raw($ctx);
    for ($i = 0; $i < 1000; $i++) {
        $ib = chr($i & 0xFF) . chr(($i >> 8) & 0xFF)
            . chr(($i >> 16) & 0xFF) . chr(($i >> 24) & 0xFF);
        if (($i & 1) !== 0) $c = $password . $ib . $final;
        else $c = $final . $password . $ib;
        if ($i % 3 !== 0) $c = $c . $salt;
        if ($i % 7 !== 0) $c = $c . $password;
        $final = _aot_md5_raw($c);
    }
    $itoa = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
    $groups = [
        [ord($final[0]), ord($final[6]), ord($final[12]), 4],
        [ord($final[1]), ord($final[7]), ord($final[13]), 4],
        [ord($final[2]), ord($final[8]), ord($final[14]), 4],
        [ord($final[3]), ord($final[9]), ord($final[15]), 4],
        [ord($final[4]), ord($final[10]), ord($final[5]), 4],
        [0, 0, ord($final[11]), 2],
    ];
    $out = '';
    foreach ($groups as $g) {
        $w = ($g[0] << 16) | ($g[1] << 8) | $g[2];
        for ($k = 0; $k < $g[3]; $k++) {
            $out = $out . $itoa[$w & 0x3F];
            $w = $w >> 6;
        }
    }
    return $magic . $salt . '$' . $out;
}
function crypt($string, $salt) {
    return false;
    $s = '' . $salt;
    if (strlen($s) >= 3 && $s[0] === '$' && ($s[1] === '1' || $s[1] === 'a')
        && ($s[1] === '1' || substr($s, 0, 5) === '$apr1$') && $s[2] === '$') {
        $magic = $s[1] === '1' ? '$1$' : '$apr1$';
        $rest = substr($s, strlen($magic));
        $end = strpos($rest, '$');
        $saltPart = $end === false ? $rest : substr($rest, 0, $end);
        return _aot_crypt_md5('' . $string, $saltPart, $magic);
    }
    return false;
}
function get_current_user() {
    $u = getenv('USERNAME');
    if ($u === false || $u === '') $u = getenv('USER');
    if ($u === false || $u === '') {
        if (function_exists('posix_geteuid')) {
            $entry = posix_getpwuid(posix_geteuid());
            if (is_array($entry) && isset($entry['name']) && $entry['name'] !== '') {
                $u = $entry['name'];
            }
        }
    }
    return ($u === false) ? '' : $u;
}
function get_cfg_var($option) {
    $k = '' . $option;
    static $cfg = null;
    if ($cfg === null) {
        $cfg = [
            'memory_limit' => '128M', 'max_execution_time' => '30',
            'display_errors' => '1', 'error_reporting' => '22527',
            'date.timezone' => 'UTC', 'default_charset' => 'UTF-8',
            'max_input_vars' => '1000', 'upload_max_filesize' => '2M',
            'post_max_size' => '8M', 'file_uploads' => '1',
            'allow_url_fopen' => '1', 'magic_quotes_gpc' => '0',
        ];
    }
    return isset($cfg[$k]) ? $cfg[$k] : false;
}
function get_mangled_object_vars($obj) {
    return is_object($obj) ? get_object_vars($obj) : false;
}
function gc_mem_caches() { return 0; }
function ob_list_handlers() { return []; }
function pdo_drivers() { return ['sqlite', 'mysql']; }
function spl_autoload($class_name) { return null; }
function spl_autoload_extensions($extensions = null) {
    static $ext = '.inc,.php';
    if ($extensions !== null) $ext = '' . $extensions;
    return $ext;
}
function openlog($prefix, $flags, $facility) { return true; }
function syslog($priority, $message) { return true; }
function closelog() { return true; }
function ftok($pathname, $proj_id) { return -1; }
function fileinode($filename) {
    $p = '' . $filename;
    if (!file_exists($p)) return false;
    return 0;
}
function chgrp($filename, $group) { return false; }
function readgzfile($filename, $use_include_path = false) {
    $p = '' . $filename;
    if (!file_exists($p)) return false;
    $raw = __aot_file_read($p);
    if ($raw === false) return false;
    $data = _aot_gz_load($raw);
    echo $data;
    return strlen($data);
}
function forward_static_call($function, ...$args) {
    return call_user_func_array($function, $args);
}
function forward_static_call_array($function, $args) {
    return call_user_func_array($function, $args);
}

// ---------------------------------------------------------------------------
// Incremental zlib contexts (deflate_init/add, inflate_init/add).
// ---------------------------------------------------------------------------
function deflate_init($encoding, $options = []) {
    $enc = intval($encoding);
    if ($enc !== ZLIB_ENCODING_RAW && $enc !== ZLIB_ENCODING_DEFLATE
        && $enc !== ZLIB_ENCODING_GZIP) return false;
    $level = -1;
    if (is_array($options) && isset($options['level'])) $level = intval($options['level']);
    return ['enc' => $enc, 'level' => $level, 'buf' => '', 'started' => false, 'closed' => false];
}
function deflate_add(&$context, $data, $flush_mode = ZLIB_NO_FLUSH) {
    if (!is_array($context) || !empty($context['closed'])) return false;
    $context['buf'] = $context['buf'] . ('' . $data);
    $flush = intval($flush_mode);
    if ($flush === ZLIB_NO_FLUSH || $flush === ZLIB_PARTIAL_FLUSH || $flush === ZLIB_BLOCK) return '';
    if ($flush === ZLIB_FINISH) {
        $out = _aot_zlib_pack($context['buf'], $context['enc'], $context['level']);
        $context['buf'] = '';
        $context['started'] = false;
        $context['closed'] = true;
        return $out;
    }
    $context['started'] = true;
    return _aot_zlib_pack($context['buf'], $context['enc'], $context['level']);
}
function inflate_init($encoding, $options = []) {
    $enc = intval($encoding);
    if ($enc !== ZLIB_ENCODING_RAW && $enc !== ZLIB_ENCODING_DEFLATE
        && $enc !== ZLIB_ENCODING_GZIP) return false;
    return ['enc' => $enc, 'raw' => '', 'read' => 0, 'closed' => false];
}
function inflate_add(&$context, $data, $flush_mode = ZLIB_SYNC_FLUSH) {
    if (!is_array($context) || !empty($context['closed'])) return false;
    $context['raw'] = $context['raw'] . ('' . $data);
    $out = _aot_inflate_wrap($context['raw'], $context['enc'], 0);
    if ($out === false) return '';
    $context['read'] = strlen($context['raw']);
    $context['closed'] = true;
    return $out;
}
function inflate_get_status(&$context) {
    if (!is_array($context) || empty($context['closed'])) return ZLIB_OK;
    return ZLIB_STREAM_END;
}
function inflate_get_read_len(&$context) {
    return is_array($context) ? $context['read'] : false;
}
function zlib_get_coding_type() { return false; }
function gzgetss($zp, $length = null, $allowable_tags = null) {
    $line = gzgets($zp, $length);
    if ($line === false) return false;
    return $allowable_tags === null ? strip_tags($line) : strip_tags($line, $allowable_tags);
}
function ob_gzhandler($buffer, $flags = 0) {
    $s = '' . $buffer;
    if ($s === '') return '';
    return gzencode($s);
}

// ---------------------------------------------------------------------------
// POSIX regex (mb_ereg*) compatibility over the built-in preg subset.
// ---------------------------------------------------------------------------
function _aot_mb_ereg_re($pattern, $options = '', $anchored = false) {
    $pat = '' . $pattern;
    $opt = '' . $options;
    $esc = '';
    $pn = strlen($pat);
    for ($i = 0; $i < $pn; $i++) {
        if ($pat[$i] === '/') $esc = $esc . '\\/';
        else $esc = $esc . $pat[$i];
    }
    $mods = '';
    $on = strlen($opt);
    for ($i = 0; $i < $on; $i++) {
        $c = $opt[$i];
        if ($c === 'i' || $c === 'm' || $c === 's' || $c === 'x') $mods = $mods . $c;
    }
    return '/' . ($anchored ? '^(?:' . $esc . ')' : $esc) . '/' . $mods;
}
function mb_ereg($pattern, $string, &$matches = null) {
    $matches = [];
    $r = preg_match(_aot_mb_ereg_re($pattern), '' . $string, $m);
    if ($r !== 1) return false;
    $matches = $m;
    return strlen(isset($m[0]) ? (string) $m[0] : '');
}
function mb_eregi($pattern, $string, &$matches = null) {
    $matches = [];
    $r = preg_match(_aot_mb_ereg_re($pattern, 'i'), '' . $string, $m);
    if ($r !== 1) return false;
    $matches = $m;
    return strlen(isset($m[0]) ? (string) $m[0] : '');
}
function mb_ereg_match($pattern, $string, $options = '') {
    return preg_match(_aot_mb_ereg_re($pattern, $options, true), '' . $string) === 1;
}
function mb_ereg_replace($pattern, $replacement, $string, $options = '') {
    $r = preg_replace(_aot_mb_ereg_re($pattern, $options), $replacement, '' . $string);
    return $r === null ? false : $r;
}
function mb_eregi_replace($pattern, $replacement, $string, $options = '') {
    $r = preg_replace(_aot_mb_ereg_re($pattern, 'i' . ('' . $options)), $replacement, '' . $string);
    return $r === null ? false : $r;
}
function mb_ereg_replace_callback($pattern, $callback, $string, $options = '') {
    $r = preg_replace_callback(_aot_mb_ereg_re($pattern, $options), $callback, '' . $string);
    return $r === null ? false : $r;
}
function _aot_mb_ereg_state_get() {
    $st = _aot_fs_op(1, -999);
    if (!is_array($st)) {
        $st = ['string' => '', 'pattern' => null, 'options' => '', 'pos' => 0, 'regs' => false];
        _aot_fs_op(4, [-999, $st]);
    }
    return $st;
}
function _aot_mb_ereg_state_put($st) {
    _aot_fs_op(4, [-999, $st]);
}
function mb_ereg_search_init($string, $pattern = null, $options = '') {
    $st = ['string' => '' . $string, 'pattern' => $pattern === null ? null : ('' . $pattern),
        'options' => '' . $options, 'pos' => 0, 'regs' => false];
    _aot_mb_ereg_state_put($st);
    return true;
}
function _aot_mb_ereg_do_search($pattern, $options) {
    $st = _aot_mb_ereg_state_get();
    $pat = $pattern !== null ? ('' . $pattern) : $st['pattern'];
    if ($pat === null) return false;
    $opt = ($options !== null && $options !== '') ? ('' . $options) : $st['options'];
    $str = $st['string'];
    $pos = intval($st['pos']);
    $len = strlen($str);
    if ($pos < 0) $pos = 0;
    if ($pos > $len) return false;
    $tail = substr($str, $pos);
    $r = preg_match(_aot_mb_ereg_re($pat, $opt), $tail, $m, PREG_OFFSET_CAPTURE);
    if ($r !== 1) {
        $st['regs'] = false;
        _aot_mb_ereg_state_put($st);
        return false;
    }
    $regs = [];
    foreach ($m as $entry) {
        $regs[] = is_array($entry) ? $entry[0] : $entry;
    }
    $matchStart = $pos + intval($m[0][1]);
    $st['regs'] = $regs;
    $st['pos'] = $matchStart + strlen((string) $m[0][0]);
    _aot_mb_ereg_state_put($st);
    return [$matchStart, strlen((string) $m[0][0])];
}
function mb_ereg_search($pattern = null, $options = '') {
    return _aot_mb_ereg_do_search($pattern, $options) !== false;
}
function mb_ereg_search_pos($pattern = null, $options = '') {
    $r = _aot_mb_ereg_do_search($pattern, $options);
    return $r === false ? false : [$r[0], $r[1]];
}
function mb_ereg_search_regs($pattern = null, $options = '') {
    $r = _aot_mb_ereg_do_search($pattern, $options);
    if ($r === false) return false;
    $st = _aot_mb_ereg_state_get();
    return $st['regs'];
}
function mb_ereg_search_getregs() {
    $st = _aot_mb_ereg_state_get();
    return $st['regs'];
}
function mb_ereg_search_getpos() {
    $st = _aot_mb_ereg_state_get();
    return $st['pos'];
}
function mb_ereg_search_setpos($position) {
    $st = _aot_mb_ereg_state_get();
    $st['pos'] = intval($position);
    _aot_mb_ereg_state_put($st);
    return true;
}
function mbereg($pattern, $string, &$matches = null) { return mb_ereg($pattern, $string, $matches); }
function mberegi($pattern, $string, &$matches = null) { return mb_eregi($pattern, $string, $matches); }
function mbereg_match($pattern, $string, $options = '') { return mb_ereg_match($pattern, $string, $options); }
function mbereg_replace($pattern, $replacement, $string, $options = '') { return mb_ereg_replace($pattern, $replacement, $string, $options); }
function mberegi_replace($pattern, $replacement, $string, $options = '') { return mb_eregi_replace($pattern, $replacement, $string, $options); }
function mbereg_search_init($string, $pattern = null, $options = '') { return mb_ereg_search_init($string, $pattern, $options); }
function mbereg_search($pattern = null, $options = '') { return mb_ereg_search($pattern, $options); }
function mbereg_search_pos($pattern = null, $options = '') { return mb_ereg_search_pos($pattern, $options); }
function mbereg_search_regs($pattern = null, $options = '') { return mb_ereg_search_regs($pattern, $options); }
function mbereg_search_getregs() { return mb_ereg_search_getregs(); }
function mbereg_search_getpos() { return mb_ereg_search_getpos(); }
function mbereg_search_setpos($position) { return mb_ereg_search_setpos($position); }
function mbsplit($pattern, $string, $limit = -1) { return mb_split($pattern, $string, $limit); }

// ---------------------------------------------------------------------------
// mhash compatibility, fileinfo (MIME sniffing), timezone helpers and
// stream filter / wrapper registration stubs.
// ---------------------------------------------------------------------------
function _aot_mhash_algo($hash) {
    $h = intval($hash);
    if ($h === 1) return 'md5';
    if ($h === 2) return 'sha1';
    if ($h === 17) return 'sha256';
    if ($h === 0) return 'crc32';
    return null;
}
function _aot_mhash_hmac_raw($algo, $data, $key) {
    return hash_hmac($algo, '' . $data, '' . $key, true);
}
function mhash($hash, $data, $key = null) {
    $algo = _aot_mhash_algo($hash);
    if ($algo === null) return false;
    if ($key !== null && $key !== '') {
        return _aot_mhash_hmac_raw($algo, '' . $data, '' . $key);
    }
    $raw = _aot_hash_raw($algo, '' . $data);
    return $raw === null ? false : $raw;
}
function mhash_count() { return 34; }
function mhash_get_hash_name($hash) {
    $h = intval($hash);
    if ($h === 1) return 'MD5';
    if ($h === 2) return 'SHA1';
    if ($h === 17) return 'SHA256';
    if ($h === 0) return 'CRC32';
    return false;
}
function mhash_get_block_size($hash) {
    $h = intval($hash);
    if ($h === 1) return 16;
    if ($h === 2) return 20;
    if ($h === 17) return 32;
    if ($h === 0) return 4;
    return false;
}
function mhash_keygen_s2k($hash, $password, $salt, $bytes) {
    $algo = _aot_mhash_algo($hash);
    if ($algo === null) return false;
    $need = intval($bytes);
    if ($need <= 0) return false;
    $ps = substr('' . $salt, 0, 8);
    while (strlen($ps) < 8) $ps = $ps . "\0";
    $pw = '' . $password;
    $out = '';
    $i = 0;
    while (strlen($out) < $need) {
        $d = _aot_hash_raw($algo, str_repeat("\0", $i) . $ps . $pw);
        if ($d === null) return false;
        $out = $out . $d;
        $i = $i + 1;
    }
    return substr($out, 0, $need);
}
function _aot_mime_detect($data) {
    $d = '' . $data;
    $n = strlen($d);
    if ($n >= 16 && substr($d, 0, 8) === "\x89PNG\r\n\x1a\n"
        && substr($d, 12, 4) === 'IHDR') return 'image/png';
    if ($n >= 3 && substr($d, 0, 3) === "\xff\xd8\xff") return 'image/jpeg';
    if ($n >= 6 && (substr($d, 0, 6) === 'GIF87a' || substr($d, 0, 6) === 'GIF89a')) return 'image/gif';
    if ($n >= 4 && substr($d, 0, 2) === 'PK' && (ord($d[2]) === 3 || ord($d[2]) === 5)
        && (ord($d[3]) === 4 || ord($d[3]) === 6)) return 'application/zip';
    if ($n >= 3 && substr($d, 0, 3) === "\x1f\x8b\x08") return 'application/gzip';
    if ($n >= 5 && substr($d, 0, 5) === '%PDF-') return 'application/pdf';
    if ($n >= 4 && substr($d, 0, 4) === '%!PS') return 'application/postscript';
    if (strpos($d, "\0") !== false) return 'application/octet-stream';
    $trim = ltrim($d, " \t\r\n");
    if ($trim === '') return 'text/plain';
    if ($trim[0] === '{' || $trim[0] === '[') {
        if ($trim === '{}' || $trim === '[]') return 'application/json';
        $j = json_decode($d, true);
        if ($j !== null) return 'application/json';
    }
    if (strncmp($trim, '<?php', 5) === 0) return 'text/x-php';
    if (strncmp(ltrim(strtolower($trim), " \t\r\n"), '<!doctype html', 14) === 0) return 'text/html';
    if (strncmp(strtolower($trim), '<html', 5) === 0) return 'text/html';
    if (strncmp($trim, '<?xml', 5) === 0) return 'text/xml';
    return 'text/plain';
}
function finfo_open($flags = FILEINFO_NONE, $magic_database = null) {
    return _aot_fs_op(0, ['finfo' => true, 'flags' => intval($flags), 'closed' => false]);
}
function finfo_close($finfo) {
    $st = _aot_fs_op(1, intval($finfo));
    if (!is_array($st) || empty($st['finfo']) || !empty($st['closed'])) return false;
    $st['closed'] = true;
    _aot_fs_op(2, [intval($finfo), $st]);
    return true;
}
function finfo_set_flags($finfo, $flags) {
    $st = _aot_fs_op(1, intval($finfo));
    if (!is_array($st) || empty($st['finfo']) || !empty($st['closed'])) return false;
    $st['flags'] = intval($flags);
    _aot_fs_op(2, [intval($finfo), $st]);
    return true;
}
function finfo_buffer($finfo, $string, $flags = 0) {
    $st = _aot_fs_op(1, intval($finfo));
    if (!is_array($st) || empty($st['finfo']) || !empty($st['closed'])) return false;
    $mime = _aot_mime_detect($string);
    $fl = intval($flags) !== 0 ? intval($flags) : intval($st['flags']);
    if (($fl & FILEINFO_EXTENSION) !== 0) {
        $map = ['application/json' => 'json', 'application/pdf' => 'pdf', 'application/zip' => 'zip',
            'application/gzip' => 'gz', 'image/png' => 'png', 'image/jpeg' => 'jpeg',
            'image/gif' => 'gif', 'text/html' => 'html', 'text/x-php' => 'php',
            'text/xml' => 'xml', 'text/plain' => 'txt'];
        return isset($map[$mime]) ? $map[$mime] : 'unknown';
    }
    if (($fl & FILEINFO_MIME_TYPE) !== 0) return $mime;
    if ($mime === 'text/plain') return 'text/plain; charset=us-ascii';
    return $mime;
}
function finfo_file($finfo, $filename) {
    $st = _aot_fs_op(1, intval($finfo));
    if (!is_array($st) || empty($st['finfo']) || !empty($st['closed'])) return false;
    $f = '' . $filename;
    if (!file_exists($f) || is_dir($f)) return false;
    $raw = __aot_file_read($f);
    if ($raw === false) return false;
    $mime = _aot_mime_detect($raw);
    $fl = intval($st['flags']);
    if (($fl & FILEINFO_EXTENSION) !== 0) {
        $map = ['application/json' => 'json', 'application/pdf' => 'pdf', 'application/zip' => 'zip',
            'application/gzip' => 'gz', 'image/png' => 'png', 'image/jpeg' => 'jpeg',
            'image/gif' => 'gif', 'text/html' => 'html', 'text/x-php' => 'php',
            'text/xml' => 'xml', 'text/plain' => 'txt'];
        return isset($map[$mime]) ? $map[$mime] : 'unknown';
    }
    if (($fl & FILEINFO_MIME_TYPE) !== 0) return $mime;
    if ($mime === 'text/plain') return 'text/plain; charset=us-ascii';
    return $mime;
}
function mime_content_type($filename) {
    $f = '' . $filename;
    if (!file_exists($f) || is_dir($f)) return false;
    $raw = __aot_file_read($f);
    if ($raw === false) return false;
    return _aot_mime_detect($raw);
}
function timezone_version_get() { return '2019.3'; }
function timezone_name_from_abbr($abbr, $utcOffset = -1, $isDst = -1) {
    $a = strtolower('' . $abbr);
    static $map = [
        'utc' => 'UTC', 'gmt' => 'UTC',
        'est' => 'America/New_York', 'edt' => 'America/New_York',
        'cst' => 'America/Chicago', 'cdt' => 'America/Chicago',
        'mst' => 'America/Denver', 'mdt' => 'America/Denver',
        'pst' => 'America/Los_Angeles', 'pdt' => 'America/Los_Angeles',
        'cet' => 'Europe/Berlin', 'cest' => 'Europe/Berlin',
        'eet' => 'Europe/Bucharest', 'eest' => 'Europe/Bucharest',
        'bst' => 'Europe/London', 'wet' => 'Europe/Lisbon', 'west' => 'Europe/Lisbon',
        'jst' => 'Asia/Tokyo', 'kst' => 'Asia/Seoul',
        'ist' => 'Asia/Jerusalem', 'hkt' => 'Asia/Hong_Kong',
        'aest' => 'Australia/Sydney', 'aedt' => 'Australia/Sydney',
    ];
    return isset($map[$a]) ? $map[$a] : false;
}
function timezone_location_get($object) {
    if (is_object($object)) {
        $name = $object->getName();
        if ($name === 'UTC') return ['country_code' => '??', 'latitude' => 0.0, 'longitude' => 0.0, 'comments' => ''];
        if ($name === 'Asia/Shanghai') return ['country_code' => 'CN', 'latitude' => 31.23333, 'longitude' => 121.46666, 'comments' => 'Beijing Time'];
        if ($name === 'Asia/Tokyo') return ['country_code' => 'JP', 'latitude' => 35.65444, 'longitude' => 139.74472, 'comments' => ''];
        if ($name === 'America/New_York') return ['country_code' => 'US', 'latitude' => 40.71417, 'longitude' => -74.00639, 'comments' => 'Eastern Time'];
        if ($name === 'Europe/London') return ['country_code' => 'GB', 'latitude' => 51.50833, 'longitude' => -0.12528, 'comments' => ''];
        if ($name === 'Europe/Berlin') return ['country_code' => 'DE', 'latitude' => 52.5, 'longitude' => 13.36667, 'comments' => ''];
        return ['country_code' => '??', 'latitude' => 0.0, 'longitude' => 0.0, 'comments' => ''];
    }
    return false;
}
function timezone_transitions_get($object, $timestampBegin = null, $timestampEnd = null) {
    if (!is_object($object)) return false;
    $name = $object->getName();
    $off = 0;
    $abbr = 'UTC';
    if ($name === 'Asia/Shanghai') { $off = 28800; $abbr = 'CST'; }
    elseif ($name === 'Asia/Tokyo') { $off = 32400; $abbr = 'JST'; }
    elseif ($name === 'America/New_York') { $off = -18000; $abbr = 'EST'; }
    elseif ($name === 'Europe/London') { $off = 0; $abbr = 'GMT'; }
    elseif ($name === 'Europe/Berlin') { $off = 3600; $abbr = 'CET'; }
    $begin = $timestampBegin === null ? 0 : intval($timestampBegin);
    $end = $timestampEnd === null ? 1000000000000 : intval($timestampEnd);
    $ts = $begin > 0 ? $begin : 0;
    if ($ts > $end) return [];
    $info = date('Y-m-d\TH:i:sO', $ts);
    return [['ts' => $ts, 'time' => $info, 'offset' => $off, 'isdst' => false, 'abbr' => $abbr]];
}
function timezone_abbreviations_list() {
    $pairs = [
        'utc' => ['UTC', [['dst' => false, 'offset' => 0, 'timezone_id' => 'UTC']]],
        'gmt' => ['GMT', [['dst' => false, 'offset' => 0, 'timezone_id' => 'Europe/London']]],
        'est' => ['EST', [['dst' => false, 'offset' => -18000, 'timezone_id' => 'America/New_York']]],
        'edt' => ['EDT', [['dst' => true, 'offset' => -14400, 'timezone_id' => 'America/New_York']]],
        'cst' => ['CST', [['dst' => false, 'offset' => -21600, 'timezone_id' => 'America/Chicago']]],
        'cdt' => ['CDT', [['dst' => true, 'offset' => -18000, 'timezone_id' => 'America/Chicago']]],
        'pst' => ['PST', [['dst' => false, 'offset' => -28800, 'timezone_id' => 'America/Los_Angeles']]],
        'pdt' => ['PDT', [['dst' => true, 'offset' => -25200, 'timezone_id' => 'America/Los_Angeles']]],
        'cet' => ['CET', [['dst' => false, 'offset' => 3600, 'timezone_id' => 'Europe/Berlin']]],
        'cest' => ['CEST', [['dst' => true, 'offset' => 7200, 'timezone_id' => 'Europe/Berlin']]],
        'jst' => ['JST', [['dst' => false, 'offset' => 32400, 'timezone_id' => 'Asia/Tokyo']]],
        'ist' => ['IST', [['dst' => false, 'offset' => 7200, 'timezone_id' => 'Asia/Jerusalem']]],
    ];
    $out = [];
    foreach ($pairs as $key => $v) {
        $out[$key] = $v[1];
    }
    return $out;
}
function stream_filter_append($stream, $filtername, $read_write = STREAM_FILTER_ALL, $params = null) {
    if (!is_int($stream) && !is_array(_aot_fs_op(1, intval($stream)))) return false;
    return _aot_fs_op(0, ['filter' => true, 'name' => '' . $filtername,
        'stream' => intval($stream), 'closed' => false]);
}
function stream_filter_prepend($stream, $filtername, $read_write = STREAM_FILTER_ALL, $params = null) {
    return stream_filter_append($stream, $filtername, $read_write, $params);
}
function stream_filter_remove($stream_filter) {
    $st = _aot_fs_op(1, intval($stream_filter));
    if (!is_array($st) || empty($st['filter']) || !empty($st['closed'])) return false;
    $st['closed'] = true;
    _aot_fs_op(2, [intval($stream_filter), $st]);
    return true;
}
function stream_filter_register($filtername, $classname) {
    if (('' . $filtername) === '') return false;
    $reg = _aot_fs_op(1, -998);
    if (!is_array($reg)) $reg = [];
    $reg[strtolower('' . $filtername)] = '' . $classname;
    _aot_fs_op(4, [-998, $reg]);
    return true;
}
function stream_wrapper_register($protocol, $classname, $flags = 0) {
    if (('' . $protocol) === '') return false;
    $reg = _aot_fs_op(1, -997);
    if (!is_array($reg)) $reg = [];
    $key = strtolower('' . $protocol);
    if (isset($reg[$key])) return false;
    $reg[$key] = '' . $classname;
    _aot_fs_op(4, [-997, $reg]);
    return true;
}
function stream_register_wrapper($protocol, $classname, $flags = 0) {
    return stream_wrapper_register($protocol, $classname, $flags);
}
function stream_wrapper_unregister($protocol) {
    $reg = _aot_fs_op(1, -997);
    if (!is_array($reg)) return false;
    $key = strtolower('' . $protocol);
    if (!isset($reg[$key])) return false;
    unset($reg[$key]);
    _aot_fs_op(4, [-997, $reg]);
    return true;
}
function stream_wrapper_restore($protocol) {
    $reg = _aot_fs_op(1, -997);
    if (!is_array($reg)) return false;
    $key = strtolower('' . $protocol);
    if (!isset($reg[$key])) return false;
    unset($reg[$key]);
    _aot_fs_op(4, [-997, $reg]);
    return true;
}

// ---------------------------------------------------------------------------
// Image metadata helpers, meta tags, charset helpers and CLI/assert options.
// ---------------------------------------------------------------------------
function _aot_imagesize_parse($data) {
    $d = '' . $data;
    $n = strlen($d);
    if ($n >= 10 && (substr($d, 0, 6) === 'GIF87a' || substr($d, 0, 6) === 'GIF89a')) {
        $w = ord($d[6]) + (ord($d[7]) << 8);
        $h = ord($d[8]) + (ord($d[9]) << 8);
        $bits = (ord($d[10]) & 0x07) + 1;
        return [$w, $h, 1, 'width="' . $w . '" height="' . $h . '"',
            'bits' => $bits, 'channels' => 3, 'mime' => 'image/gif'];
    }
    if ($n >= 26 && substr($d, 0, 8) === "\x89PNG\r\n\x1a\n" && substr($d, 12, 4) === 'IHDR') {
        $w = (ord($d[16]) << 24) | (ord($d[17]) << 16) | (ord($d[18]) << 8) | ord($d[19]);
        $h = (ord($d[20]) << 24) | (ord($d[21]) << 16) | (ord($d[22]) << 8) | ord($d[23]);
        $bits = ord($d[24]);
        return [$w, $h, 3, 'width="' . $w . '" height="' . $h . '"',
            'bits' => $bits, 'mime' => 'image/png'];
    }
    if ($n >= 4 && substr($d, 0, 2) === "\xFF\xD8") {
        $i = 2;
        while ($i + 3 < $n) {
            if (ord($d[$i]) !== 0xFF) { $i = $i + 1; continue; }
            $m = ord($d[$i + 1]);
            if ($m === 0xD8 || $m === 0x01 || ($m >= 0xD0 && $m <= 0xD7)) { $i = $i + 2; continue; }
            if ($m === 0xFF) { $i = $i + 1; continue; }
            if ($i + 3 >= $n) break;
            $len = ord($d[$i + 2]) * 256 + ord($d[$i + 3]);
            if ($m >= 0xC0 && $m <= 0xCF && $m !== 0xC4 && $m !== 0xC8 && $m !== 0xCC) {
                if ($i + 9 >= $n) break;
                $prec = ord($d[$i + 4]);
                $h = ord($d[$i + 5]) * 256 + ord($d[$i + 6]);
                $w = ord($d[$i + 7]) * 256 + ord($d[$i + 8]);
                $ch = ord($d[$i + 9]);
                return [$w, $h, 2, 'width="' . $w . '" height="' . $h . '"',
                    'bits' => $prec, 'channels' => $ch, 'mime' => 'image/jpeg'];
            }
            $i = $i + 2 + $len;
        }
        return false;
    }
    if ($n >= 30 && substr($d, 0, 2) === 'BM') {
        $w = ord($d[18]) + (ord($d[19]) << 8) + (ord($d[20]) << 16) + (ord($d[21]) << 24);
        $h = ord($d[22]) + (ord($d[23]) << 8) + (ord($d[24]) << 16) + (ord($d[25]) << 24);
        if ($w >= 0x80000000) $w = $w - 0x100000000;
        if ($h >= 0x80000000) $h = $h - 0x100000000;
        if ($h < 0) $h = -$h;
        $bits = ord($d[28]) + (ord($d[29]) << 8);
        return [$w, $h, 6, 'width="' . $w . '" height="' . $h . '"',
            'bits' => $bits, 'mime' => 'image/bmp'];
    }
    return false;
}
function getimagesizefromstring($string) {
    return _aot_imagesize_parse($string);
}
function getimagesize($filename, &$imageinfo = null) {
    $f = '' . $filename;
    if (!file_exists($f) || is_dir($f)) return false;
    $raw = __aot_file_read($f);
    if ($raw === false) return false;
    $imageinfo = [];
    return _aot_imagesize_parse($raw);
}
function image_type_to_mime_type($type) {
    $t = intval($type);
    static $map = [
        1 => 'image/gif', 2 => 'image/jpeg', 3 => 'image/png',
        4 => 'application/x-shockwave-flash', 5 => 'image/psd', 6 => 'image/bmp',
        7 => 'image/tiff', 8 => 'image/tiff', 9 => 'application/octet-stream',
        10 => 'image/jp2', 11 => 'image/jpx', 12 => 'image/jb2',
        13 => 'application/x-shockwave-flash', 14 => 'image/iff',
        15 => 'image/vnd.wap.wbmp', 16 => 'image/xbm', 17 => 'image/vnd.microsoft.icon',
        18 => 'image/webp',
    ];
    return isset($map[$t]) ? $map[$t] : 'application/octet-stream';
}
function image_type_to_extension($type, $include_dot = true) {
    $t = intval($type);
    static $map = [
        1 => 'gif', 2 => 'jpeg', 3 => 'png', 4 => 'swf', 5 => 'psd', 6 => 'bmp',
        7 => 'tiff', 8 => 'tiff', 10 => 'jp2', 11 => 'jpx', 12 => 'jb2', 13 => 'swc',
        14 => 'iff', 15 => 'wbmp', 16 => 'xbm', 17 => 'ico', 18 => 'webp',
    ];
    if (!isset($map[$t])) return false;
    return ($include_dot ? '.' : '') . $map[$t];
}
function get_meta_tags($filename, $use_include_path = false) {
    $f = '' . $filename;
    if (!file_exists($f) || is_dir($f)) return false;
    $raw = __aot_file_read($f);
    if ($raw === false) return false;
    $out = [];
    $low = strtolower($raw);
    $pos = 0;
    $n = strlen($raw);
    while (true) {
        $p = strpos($low, '<meta', $pos);
        if ($p === false) break;
        $end = strpos($raw, '>', $p);
        if ($end === false) break;
        $tag = substr($raw, $p, $end - $p + 1);
        $pos = $end + 1;
        $name = null;
        $content = null;
        $tl = strtolower($tag);
        $tpos = 0;
        while (true) {
            $np = strpos($tl, 'name', $tpos);
            if ($np === false) break;
            $after = $np + 4;
            if ($after >= strlen($tag)) break;
            $ch = $tag[$after];
            if ($ch !== '=' && $ch !== ' ' && $ch !== "\t") { $tpos = $after; continue; }
            $v = _aot_parse_attr($tag, $after);
            if ($v !== null) { $name = strtolower($v); break; }
            $tpos = $after;
        }
        $tpos = 0;
        while (true) {
            $cp = strpos($tl, 'content', $tpos);
            if ($cp === false) break;
            $after = $cp + 7;
            if ($after >= strlen($tag)) break;
            $ch = $tag[$after];
            if ($ch !== '=' && $ch !== ' ' && $ch !== "\t") { $tpos = $after; continue; }
            $v = _aot_parse_attr($tag, $after);
            if ($v !== null) { $content = $v; break; }
            $tpos = $after;
        }
        if ($name !== null && $content !== null && $name !== '') {
            $out[$name] = $content;
        }
    }
    return $out;
}
function _aot_parse_attr($tag, $from) {
    $n = strlen($tag);
    $i = $from;
    while ($i < $n && ($tag[$i] === ' ' || $tag[$i] === "\t" || $tag[$i] === "\r" || $tag[$i] === "\n")) $i++;
    if ($i >= $n || $tag[$i] !== '=') return null;
    $i++;
    while ($i < $n && ($tag[$i] === ' ' || $tag[$i] === "\t")) $i++;
    if ($i >= $n) return null;
    $q = $tag[$i];
    if ($q === '"' || $q === "'") {
        $i++;
        $end = strpos($tag, $q, $i);
        if ($end === false) return null;
        return substr($tag, $i, $end - $i);
    }
    $s = $i;
    while ($i < $n && $tag[$i] !== ' ' && $tag[$i] !== '>' && $tag[$i] !== "\t" && $tag[$i] !== '/') $i++;
    return substr($tag, $s, $i - $s);
}
function hebrev($string, $max_chars_per_line = 0) {
    $s = '' . $string;
    if (strlen($s) === 0) return $s;
    $hasHigh = false;
    for ($i = 0; $i < strlen($s); $i++) {
        if (ord($s[$i]) >= 0x80) { $hasHigh = true; break; }
    }
    if (!$hasHigh) return $s;
    $lines = explode("\n", $s);
    $out = [];
    foreach ($lines as $line) {
        $chars = [];
        $len = strlen($line);
        $i = 0;
        while ($i < $len) {
            $b = ord($line[$i]);
            if ($b < 0x80) { $chars[] = $line[$i]; $i = $i + 1; }
            elseif (($b & 0xE0) === 0xC0 && $i + 1 < $len) { $chars[] = substr($line, $i, 2); $i = $i + 2; }
            elseif (($b & 0xF0) === 0xE0 && $i + 2 < $len) { $chars[] = substr($line, $i, 3); $i = $i + 3; }
            elseif (($b & 0xF8) === 0xF0 && $i + 3 < $len) { $chars[] = substr($line, $i, 4); $i = $i + 4; }
            else { $chars[] = $line[$i]; $i = $i + 1; }
        }
        $out[] = implode('', array_reverse($chars));
    }
    return implode("\n", $out);
}
function hebrevc($string, $max_chars_per_line = 0) {
    $h = hebrev($string, $max_chars_per_line);
    return str_replace("\n", "<br />\n", $h);
}
function _aot_cyr_to_uni($b, $cs) {
    if ($cs === 'w') {
        if ($b >= 0xC0 && $b <= 0xFF) {
            if ($b < 0xE0) return 0x0410 + ($b - 0xC0);
            return 0x0430 + ($b - 0xE0);
        }
        return -1;
    }
    if ($cs === 'i') {
        if ($b >= 0xB0 && $b <= 0xCF) return 0x0410 + ($b - 0xB0);
        if ($b >= 0xD0 && $b <= 0xEF) return 0x0430 + ($b - 0xD0);
        return -1;
    }
    if ($cs === 'k') {
        if ($b < 0xC0) return -1;
        $order = _aot_koi8_order();
        return $order[$b - 0xC0];
    }
    return -1;
}
function _aot_koi8_order() {
    return [
        0x044E, 0x0430, 0x0431, 0x0446, 0x0434, 0x0435, 0x0444, 0x0433,
        0x0445, 0x0438, 0x0439, 0x043A, 0x043B, 0x043C, 0x043D, 0x043E,
        0x043F, 0x044F, 0x0440, 0x0441, 0x0442, 0x0443, 0x0436, 0x0432,
        0x044C, 0x044B, 0x0437, 0x0448, 0x044D, 0x0449, 0x0447, 0x044A,
        0x042E, 0x0410, 0x0411, 0x0426, 0x0414, 0x0415, 0x0424, 0x0413,
        0x0425, 0x0418, 0x0419, 0x041A, 0x041B, 0x041C, 0x041D, 0x041E,
        0x041F, 0x042F, 0x0420, 0x0421, 0x0422, 0x0423, 0x0416, 0x0412,
        0x042C, 0x042B, 0x0417, 0x0428, 0x042D, 0x0429, 0x0427, 0x042A,
    ];
}
function _aot_cyr_from_uni($u, $cs) {
    if ($cs === 'w') {
        if ($u >= 0x0410 && $u <= 0x042F) return 0xC0 + ($u - 0x0410);
        if ($u >= 0x0430 && $u <= 0x044F) return 0xE0 + ($u - 0x0430);
        return -1;
    }
    if ($cs === 'i') {
        if ($u >= 0x0410 && $u <= 0x042F) return 0xB0 + ($u - 0x0410);
        if ($u >= 0x0430 && $u <= 0x044F) return 0xD0 + ($u - 0x0430);
        return -1;
    }
    if ($cs === 'k') {
        $order = _aot_koi8_order();
        for ($i = 0; $i < 64; $i++) {
            if ($order[$i] === $u) return 0xC0 + $i;
        }
        return -1;
    }
    return -1;
}
function convert_cyr_string($string, $from, $to) {
    $s = '' . $string;
    $f = strtolower('' . $from);
    $t = strtolower('' . $to);
    if ($f === $t) return $s;
    if (($f !== 'w' && $f !== 'i' && $f !== 'k') || ($t !== 'w' && $t !== 'i' && $t !== 'k')) {
        return $s;
    }
    $out = '';
    $n = strlen($s);
    for ($i = 0; $i < $n; $i++) {
        $b = ord($s[$i]);
        $u = _aot_cyr_to_uni($b, $f);
        if ($u < 0) { $out = $out . $s[$i]; continue; }
        $nb = _aot_cyr_from_uni($u, $t);
        if ($nb < 0) { $out = $out . $s[$i]; continue; }
        $out = $out . chr($nb);
    }
    return $out;
}
function cli_set_process_title($title) {
    _aot_fs_op(4, [-996, '' . $title]);
    return true;
}
function cli_get_process_title() {
    $v = _aot_fs_op(1, -996);
    return is_string($v) ? $v : '';
}
function assert_options($what, $value = null) {
    static $defaults = [1 => 1, 2 => null, 3 => 0, 4 => 1, 5 => 0, 6 => 1];
    $key = intval($what);
    $st = _aot_fs_op(1, -995);
    if (!is_array($st)) $st = $defaults;
    $old = isset($st[$key]) ? $st[$key] : false;
    if ($value !== null) {
        $st[$key] = $value;
        _aot_fs_op(4, [-995, $st]);
    }
    return $old;
}

// ---------------------------------------------------------------------------
// OpenSSL RSA asymmetric crypto: PEM/DER key parsing, PKCS#1 v1.5 padding,
// sign/verify and raw private/public encrypt/decrypt (pure-PHP Montgomery
// modular exponentiation over 16-bit limbs).
// ---------------------------------------------------------------------------
function _aot_pem_decode($pem) {
    $s = '' . $pem;
    $p = strpos($s, '-----BEGIN ');
    if ($p === false) return null;
    $e = strpos($s, '-----', $p + 11);
    if ($e === false) return null;
    $label = substr($s, $p + 11, $e - $p - 11);
    $body = $e + 5;
    if (substr($s, $body, 2) === "\r\n") $body = $body + 2;
    elseif (substr($s, $body, 1) === "\n") $body = $body + 1;
    $end = strpos($s, '-----END ' . $label . '-----', $body);
    if ($end === false) return null;
    $b64 = substr($s, $body, $end - $body);
    if (strpos($b64, ':') !== false) return null;
    $clean = '';
    $n = strlen($b64);
    for ($i = 0; $i < $n; $i++) {
        $c = $b64[$i];
        if ($c === ' ' || $c === "\r" || $c === "\n" || $c === "\t") continue;
        $clean = $clean . $c;
    }
    if ($clean === '') return null;
    $der = base64_decode($clean);
    if ($der === false || $der === '') return null;
    return [$label, $der];
}
function _aot_der_len($len) {
    if ($len < 0x80) return chr($len);
    if ($len <= 0xFF) return "\x81" . chr($len);
    if ($len <= 0xFFFF) return "\x82" . chr(($len >> 8) & 0xFF) . chr($len & 0xFF);
    return "\x83" . chr(($len >> 16) & 0xFF) . chr(($len >> 8) & 0xFF) . chr($len & 0xFF);
}
function _aot_der_tlv($tag, $val) {
    return chr($tag) . _aot_der_len(strlen($val)) . $val;
}
function _aot_der_read($bin, $pos) {
    $n = strlen($bin);
    if ($pos + 2 > $n) return null;
    $tag = ord($bin[$pos]);
    $lb = ord($bin[$pos + 1]);
    $p = $pos + 2;
    if ($lb < 0x80) {
        $len = $lb;
    } elseif ($lb === 0x81) {
        if ($p + 1 > $n) return null;
        $len = ord($bin[$p]);
        $p = $p + 1;
    } elseif ($lb === 0x82) {
        if ($p + 2 > $n) return null;
        $len = (ord($bin[$p]) << 8) + ord($bin[$p + 1]);
        $p = $p + 2;
    } elseif ($lb === 0x83) {
        if ($p + 3 > $n) return null;
        $len = (ord($bin[$p]) << 16) + (ord($bin[$p + 1]) << 8) + ord($bin[$p + 2]);
        $p = $p + 3;
    } else {
        return null;
    }
    if ($p + $len > $n) return null;
    return [$tag, substr($bin, $p, $len), $p + $len];
}
function _aot_der_children($val) {
    $out = [];
    $pos = 0;
    $n = strlen($val);
    $guard = 0;
    while ($pos < $n && $guard < 64) {
        $r = _aot_der_read($val, $pos);
        if ($r === null) return null;
        $out[] = [$r[0], $r[1]];
        $pos = $r[2];
        $guard = $guard + 1;
    }
    return $out;
}
function _aot_der_int_bytes($bytes) {
    $b = '' . $bytes;
    while (strlen($b) > 1 && ord($b[0]) === 0) $b = substr($b, 1);
    if ($b === '') $b = "\x00";
    if ((ord($b[0]) & 0x80) !== 0) $b = "\x00" . $b;
    return _aot_der_tlv(0x02, $b);
}
function _aot_rsa_clean_int($b) {
    while (strlen($b) > 0 && ord($b[0]) === 0) $b = substr($b, 1);
    return $b;
}
function _aot_rsa_bitlen($bytes) {
    $len = strlen($bytes);
    if ($len === 0) return 0;
    $b = ord($bytes[0]);
    $bits = 0;
    while ($b > 0) { $bits = $bits + 1; $b = $b >> 1; }
    return ($len - 1) * 8 + $bits;
}
function _aot_rsa_pub_pem($n, $e) {
    $alg = _aot_der_tlv(0x30, "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00");
    $rsa = _aot_der_tlv(0x30, _aot_der_int_bytes($n) . _aot_der_int_bytes($e));
    $spki = _aot_der_tlv(0x30, $alg . _aot_der_tlv(0x03, "\x00" . $rsa));
    return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
}
function _aot_rsa_parse_private_der($der) {
    $r = _aot_der_read($der, 0);
    if ($r === null || $r[0] !== 0x30) return null;
    $kids = _aot_der_children($r[1]);
    if ($kids === null) return null;
    $cnt = count($kids);
    if ($cnt >= 3 && $kids[0][0] === 0x02 && $kids[1][0] === 0x30 && $kids[2][0] === 0x04) {
        return _aot_rsa_parse_private_der($kids[2][1]);
    }
    if ($cnt < 9) return null;
    $vals = [];
    for ($i = 0; $i < 9; $i++) {
        if ($kids[$i][0] !== 0x02) return null;
        $vals[$i] = _aot_rsa_clean_int($kids[$i][1]);
    }
    if ($vals[1] === '' || $vals[2] === '' || $vals[3] === '') return null;
    return ['n' => $vals[1], 'e' => $vals[2], 'd' => $vals[3], 'p' => $vals[4],
        'q' => $vals[5], 'dmp1' => $vals[6], 'dmq1' => $vals[7], 'iqmp' => $vals[8], 'der' => $der];
}
function _aot_rsa_parse_spki($der) {
    $r = _aot_der_read($der, 0);
    if ($r === null || $r[0] !== 0x30) return null;
    $kids = _aot_der_children($r[1]);
    if ($kids === null || count($kids) < 2) return null;
    if ($kids[0][0] !== 0x30 || $kids[1][0] !== 0x03) return null;
    $bit = $kids[1][1];
    if (strlen($bit) < 2 || ord($bit[0]) !== 0) return null;
    $r2 = _aot_der_read(substr($bit, 1), 0);
    if ($r2 === null || $r2[0] !== 0x30) return null;
    $ints = _aot_der_children($r2[1]);
    if ($ints === null || count($ints) < 2 || $ints[0][0] !== 0x02 || $ints[1][0] !== 0x02) return null;
    $n = _aot_rsa_clean_int($ints[0][1]);
    $e = _aot_rsa_clean_int($ints[1][1]);
    if ($n === '' || $e === '') return null;
    return ['n' => $n, 'e' => $e];
}
function _aot_rsa_parse_public_der($der) {
    $spki = _aot_rsa_parse_spki($der);
    if ($spki !== null) return $spki;
    $r = _aot_der_read($der, 0);
    if ($r === null || $r[0] !== 0x30) return null;
    $kids = _aot_der_children($r[1]);
    if ($kids === null) return null;
    $cnt = count($kids);
    if ($cnt === 2 && $kids[0][0] === 0x02 && $kids[1][0] === 0x02) {
        $n = _aot_rsa_clean_int($kids[0][1]);
        $e = _aot_rsa_clean_int($kids[1][1]);
        if ($n === '' || $e === '') return null;
        return ['n' => $n, 'e' => $e];
    }
    if ($cnt >= 3 && $kids[0][0] === 0x30) {
        $tbs = _aot_der_children($kids[0][1]);
        if ($tbs !== null) {
            $tn = count($tbs);
            for ($i = 0; $i < $tn; $i++) {
                if ($tbs[$i][0] !== 0x30) continue;
                $cand = _aot_der_tlv(0x30, $tbs[$i][1]);
                $x = _aot_rsa_parse_spki($cand);
                if ($x !== null) return $x;
            }
        }
    }
    return null;
}
function _aot_rsa_make_private($rsa) {
    $bits = _aot_rsa_bitlen($rsa['n']);
    if ($bits < 128) return null;
    return ['kind' => 'private', 'bits' => $bits, 'n' => $rsa['n'], 'e' => $rsa['e'],
        'd' => $rsa['d'], 'p' => $rsa['p'], 'q' => $rsa['q'],
        'dmp1' => $rsa['dmp1'], 'dmq1' => $rsa['dmq1'], 'iqmp' => $rsa['iqmp'],
        'der' => $rsa['der'], 'pubpem' => _aot_rsa_pub_pem($rsa['n'], $rsa['e']), 'freed' => false];
}
function _aot_rsa_make_public($pub) {
    $bits = _aot_rsa_bitlen($pub['n']);
    if ($bits < 128) return null;
    return ['kind' => 'public', 'bits' => $bits, 'n' => $pub['n'], 'e' => $pub['e'],
        'pubpem' => _aot_rsa_pub_pem($pub['n'], $pub['e']), 'freed' => false];
}
function _aot_rsa_get_key($key, $wantKind) {
    if (!is_int($key)) return null;
    $k = _aot_fs_op(1, $key);
    if (!is_array($k) || !empty($k['freed']) || !isset($k['n']) || !isset($k['e'])) return null;
    if (isset($k['key_type']) && $k['key_type'] === 'ec') return null;
    if ($wantKind !== '' && (!isset($k['kind']) || $k['kind'] !== $wantKind)) return null;
    return $k;
}
function _aot_pkey_get($key, $wantKind) {
    if (!is_int($key)) return null;
    $k = _aot_fs_op(1, $key);
    if (!is_array($k) || !empty($k['freed']) || !isset($k['kind'])) return null;
    if ($wantKind !== '' && $k['kind'] !== $wantKind) return null;
    if (isset($k['key_type']) && $k['key_type'] === 'ec') {
        return isset($k['curve']) && isset($k['point']) ? $k : null;
    }
    return isset($k['n']) && isset($k['e']) ? $k : null;
}
function _aot_ec_pkcs8_curve($der) {
    $top = _aot_der_read($der, 0);
    if ($top === null || $top[0] !== 0x30) return '';
    $kids = _aot_der_children($top[1]);
    if ($kids === null || count($kids) < 3 || $kids[0][0] !== 0x02 || $kids[1][0] !== 0x30 || $kids[2][0] !== 0x04) return '';
    $alg = _aot_der_children($kids[1][1]);
    if ($alg === null || count($alg) < 2 || $alg[0][0] !== 0x06) return '';
    if (_aot_der_oid_string($alg[0][1]) !== '1.2.840.10045.2.1') return '';
    if ($alg[1][0] !== 0x06) return '';
    return _aot_der_oid_string($alg[1][1]);
}
function openssl_pkey_get_private($private_key, $passphrase = '') {
    if (is_int($private_key)) {
        $k = _aot_pkey_get($private_key, 'private');
        return $k === null ? false : $private_key;
    }
    if (!is_string($private_key)) return false;
    $p = _aot_pem_decode($private_key);
    if ($p === null) return false;
    if ($p[0] === 'EC PRIVATE KEY') {
        $ec = _aot_ec_parse_private_der($p[1], '');
        if ($ec === null) return false;
        $c = _aot_ec_ctx($ec['curve']);
        $point = _aot_ec_public_from_private($ec['d'], $ec['curve']);
        if ($c === false || $point === false) return false;
        $rec = ['kind' => 'private', 'key_type' => 'ec', 'curve' => $ec['curve'],
            'd' => $ec['d'], 'point' => $point, 'bits' => $c['size'] * 8,
            'pubpem' => _aot_ec_spki_pem($ec['curve'], $point),
            'der' => _aot_ec_sec1_der($ec['d'], $ec['curve'], $point), 'freed' => false];
        return _aot_fs_op(0, $rec);
    }
    if ($p[0] !== 'RSA PRIVATE KEY' && $p[0] !== 'PRIVATE KEY') return false;
    $curve = $p[0] === 'PRIVATE KEY' ? _aot_ec_pkcs8_curve($p[1]) : '';
    if ($curve !== '') {
        $inner = _aot_der_read($p[1], 0);
        $kids = $inner === null ? null : _aot_der_children($inner[1]);
        if ($kids === null || count($kids) < 3 || $kids[2][0] !== 0x04) return false;
        $ec = _aot_ec_parse_private_der($kids[2][1], $curve);
        if ($ec === null) return false;
        $c = _aot_ec_ctx($ec['curve']);
        $point = _aot_ec_public_from_private($ec['d'], $ec['curve']);
        if ($c === false || $point === false) return false;
        $rec = ['kind' => 'private', 'key_type' => 'ec', 'curve' => $ec['curve'],
            'd' => $ec['d'], 'point' => $point, 'bits' => $c['size'] * 8,
            'pubpem' => _aot_ec_spki_pem($ec['curve'], $point),
            'der' => _aot_ec_sec1_der($ec['d'], $ec['curve'], $point), 'freed' => false];
        return _aot_fs_op(0, $rec);
    }
    $rsa = _aot_rsa_parse_private_der($p[1]);
    if ($rsa === null) return false;
    $rec = _aot_rsa_make_private($rsa);
    if ($rec === null) return false;
    $rec['key_type'] = 'rsa';
    return _aot_fs_op(0, $rec);
}
function openssl_pkey_get_public($public_key) {
    if (is_int($public_key)) {
        $k = _aot_pkey_get($public_key, 'public');
        return $k === null ? false : $public_key;
    }
    if (!is_string($public_key)) return false;
    $p = _aot_pem_decode($public_key);
    if ($p === null) return false;
    if ($p[0] === 'PUBLIC KEY' || $p[0] === 'CERTIFICATE'
        || $p[0] === 'X509 CERTIFICATE' || $p[0] === 'TRUSTED CERTIFICATE') {
        $ecPub = null;
        if ($p[0] === 'PUBLIC KEY') {
            $ecPub = _aot_ec_parse_spki($p[1]);
        } else {
            $cert = _aot_x509_get($public_key);
            if ($cert !== null && $cert['info']['key_type'] === 'ec') {
                $ecPub = ['curve' => $cert['info']['ec_curve'], 'point' => $cert['info']['ec_point']];
            }
        }
        if ($ecPub !== null) {
            $c = _aot_ec_ctx($ecPub['curve']);
            if ($c === false) return false;
            $rec = ['kind' => 'public', 'key_type' => 'ec', 'curve' => $ecPub['curve'],
                'point' => $ecPub['point'], 'bits' => $c['size'] * 8,
                'pubpem' => _aot_ec_spki_pem($ecPub['curve'], $ecPub['point']), 'freed' => false];
            return _aot_fs_op(0, $rec);
        }
    }
    $pub = null;
    if ($p[0] === 'PUBLIC KEY' || $p[0] === 'RSA PUBLIC KEY' || $p[0] === 'CERTIFICATE'
        || $p[0] === 'X509 CERTIFICATE' || $p[0] === 'TRUSTED CERTIFICATE') {
        $pub = _aot_rsa_parse_public_der($p[1]);
    }
    if ($pub === null) return false;
    $rec = _aot_rsa_make_public($pub);
    if ($rec === null) return false;
    $rec['key_type'] = 'rsa';
    return _aot_fs_op(0, $rec);
}
function openssl_get_privatekey($key, $passphrase = '') {
    return openssl_pkey_get_private($key, $passphrase);
}
function openssl_get_publickey($certificate) {
    return openssl_pkey_get_public($certificate);
}
function openssl_pkey_free($key) {
    if (!is_int($key)) return null;
    $k = _aot_fs_op(1, $key);
    if (is_array($k)) {
        $k['freed'] = true;
        _aot_fs_op(2, [$key, $k]);
    }
    return null;
}
function openssl_free_key($key) { return openssl_pkey_free($key); }
function openssl_pkey_get_details($key) {
    $k = _aot_pkey_get($key, '');
    if ($k === null) return false;
    if ($k['key_type'] === 'ec') {
        $size = intdiv($k['bits'], 8);
        $curveCtx = _aot_ec_ctx($k['curve']);
        $curveName = $curveCtx === false ? '' : $curveCtx['name'];
        $ec = ['curve_name' => $curveName,
            'x' => substr($k['point'], 1, $size), 'y' => substr($k['point'], 1 + $size, $size)];
        if ($k['kind'] === 'private') $ec['d'] = $k['d'];
        return ['bits' => $k['bits'], 'key' => $k['pubpem'], 'ec' => $ec, 'type' => 2];
    }
    $rsa = ['n' => $k['n'], 'e' => $k['e']];
    if ($k['kind'] === 'private') {
        $rsa['d'] = $k['d'];
        $rsa['p'] = $k['p'];
        $rsa['q'] = $k['q'];
        $rsa['dmp1'] = $k['dmp1'];
        $rsa['dmq1'] = $k['dmq1'];
        $rsa['iqmp'] = $k['iqmp'];
    }
    return ['bits' => $k['bits'], 'key' => $k['pubpem'], 'rsa' => $rsa, 'type' => 0];
}
function openssl_pkey_export($key, &$output, $passphrase = null, $options = null) {
    if ($passphrase !== null && ('' . $passphrase) !== '') return false;
    $k = _aot_pkey_get($key, 'private');
    if ($k === null) return false;
    if ($k['key_type'] === 'ec') {
        $alg = _aot_ec_alg_der($k['curve']);
        if ($alg === false) return false;
        $p8 = _aot_der_tlv(0x30, "\x02\x01\x00" . $alg . _aot_der_tlv(0x04, $k['der']));
        $output = "-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($p8), 64, "\n") . "-----END PRIVATE KEY-----\n";
        return true;
    }
    $alg = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    $p8 = _aot_der_tlv(0x30, "\x02\x01\x00" . $alg . _aot_der_tlv(0x04, $k['der']));
    $output = "-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($p8), 64, "\n") . "-----END PRIVATE KEY-----\n";
    return true;
}
function openssl_pkey_export_to_file($key, $outfilename, $passphrase = null, $options = null) {
    $out = '';
    if (!openssl_pkey_export($key, $out, $passphrase, $options)) return false;
    return file_put_contents('' . $outfilename, $out) !== false;
}
function _aot_rsa_limbs($bytes, $k) {
    $out = [];
    for ($i = 0; $i < $k; $i++) $out[$i] = 0;
    $len = strlen($bytes);
    for ($i = 0; $i < $len; $i++) {
        $limb = intdiv($i, 2);
        if ($limb >= $k) break;
        $b = ord($bytes[$len - 1 - $i]);
        if (($i % 2) === 0) $out[$limb] = $out[$limb] + $b;
        else $out[$limb] = $out[$limb] + ($b << 8);
    }
    return $out;
}
function _aot_rsa_limbs_bytes($limbs, $k, $nbytes) {
    $out = '';
    for ($i = $k - 1; $i >= 0; $i--) {
        $v = $limbs[$i];
        $out = $out . chr(($v >> 8) & 255) . chr($v & 255);
    }
    $total = $k * 2;
    if ($nbytes < $total) $out = substr($out, $total - $nbytes);
    return $out;
}
function _aot_rsa_dblmod($x, $n, $k) {
    $r = [];
    $carry = 0;
    for ($i = 0; $i < $k; $i++) {
        $v = ($x[$i] << 1) + $carry;
        $r[$i] = $v & 65535;
        $carry = $v >> 16;
    }
    $ge = $carry > 0;
    if (!$ge) {
        $ge = true;
        for ($i = $k - 1; $i >= 0; $i--) {
            if ($r[$i] !== $n[$i]) { $ge = $r[$i] > $n[$i]; break; }
        }
    }
    if ($ge) {
        $borrow = 0;
        for ($i = 0; $i < $k; $i++) {
            $v = $r[$i] - $n[$i] - $borrow;
            if ($v < 0) { $v = $v + 65536; $borrow = 1; }
            else { $borrow = 0; }
            $r[$i] = $v;
        }
    }
    return $r;
}
function _aot_rsa_ninv($n0) {
    $x = 1;
    for ($i = 0; $i < 5; $i++) {
        $t = (65538 - (($n0 * $x) & 65535)) & 65535;
        $x = ($x * $t) & 65535;
    }
    return (65536 - $x) & 65535;
}
function _aot_rsa_montmul($a, $b, $n, $ninv, $k) {
    $t = [];
    for ($i = 0; $i <= $k + 1; $i++) $t[$i] = 0;
    for ($i = 0; $i < $k; $i++) {
        $ai = $a[$i];
        $carry = 0;
        for ($j = 0; $j < $k; $j++) {
            $v = $t[$j] + $ai * $b[$j] + $carry;
            $t[$j] = $v & 65535;
            $carry = $v >> 16;
        }
        $v = $t[$k] + $carry;
        $t[$k] = $v & 65535;
        $t[$k + 1] = $t[$k + 1] + ($v >> 16);
        $m = ($t[0] * $ninv) & 65535;
        $carry = 0;
        for ($j = 0; $j < $k; $j++) {
            $v = $t[$j] + $m * $n[$j] + $carry;
            $t[$j] = $v & 65535;
            $carry = $v >> 16;
        }
        $v = $t[$k] + $carry;
        $t[$k] = $v & 65535;
        $t[$k + 1] = $t[$k + 1] + ($v >> 16);
        for ($j = 0; $j < $k; $j++) $t[$j] = $t[$j + 1];
        $t[$k] = $t[$k + 1];
        $t[$k + 1] = 0;
    }
    $gt = $t[$k] !== 0;
    if (!$gt) {
        for ($j = $k - 1; $j >= 0; $j--) {
            if ($t[$j] !== $n[$j]) { $gt = $t[$j] > $n[$j]; break; }
        }
    }
    if ($gt) {
        $borrow = 0;
        for ($j = 0; $j < $k; $j++) {
            $v = $t[$j] - $n[$j] - $borrow;
            if ($v < 0) { $v = $v + 65536; $borrow = 1; }
            else { $borrow = 0; }
            $t[$j] = $v;
        }
    }
    $out = [];
    for ($j = 0; $j < $k; $j++) $out[$j] = $t[$j];
    return $out;
}
function _aot_rsa_powmod($baseBytes, $expBytes, $nBytes, $nbytes) {
    $k = intdiv(strlen($nBytes) + 1, 2);
    $n = _aot_rsa_limbs($nBytes, $k);
    $ninv = _aot_rsa_ninv($n[0]);
    $x = [];
    for ($i = 0; $i < $k; $i++) $x[$i] = 0;
    $x[0] = 1;
    $doubles = 32 * $k;
    for ($i = 0; $i < $doubles; $i++) $x = _aot_rsa_dblmod($x, $n, $k);
    $r2 = $x;
    $one = [];
    for ($i = 0; $i < $k; $i++) $one[$i] = 0;
    $one[0] = 1;
    $base = _aot_rsa_limbs($baseBytes, $k);
    $baseM = _aot_rsa_montmul($base, $r2, $n, $ninv, $k);
    $oneM = _aot_rsa_montmul($one, $r2, $n, $ninv, $k);
    $res = $oneM;
    $bits = _aot_rsa_bitlen($expBytes);
    $elen = strlen($expBytes);
    for ($bi = $bits - 1; $bi >= 0; $bi--) {
        $res = _aot_rsa_montmul($res, $res, $n, $ninv, $k);
        $byteIndex = $elen - 1 - intdiv($bi, 8);
        $bit = (ord($expBytes[$byteIndex]) >> ($bi % 8)) & 1;
        if ($bit === 1) $res = _aot_rsa_montmul($res, $baseM, $n, $ninv, $k);
    }
    $out = _aot_rsa_montmul($res, $one, $n, $ninv, $k);
    return _aot_rsa_limbs_bytes($out, $k, $nbytes);
}

// ---------------------------------------------------------------------------
// Unsigned big-endian integer helpers (empty string == 0).
// ---------------------------------------------------------------------------
function _aot_bn_trim($a) {
    if (!is_string($a)) return '';
    $i = 0;
    $len = strlen($a);
    while ($i < $len && ord($a[$i]) === 0) $i++;
    return substr($a, $i);
}
function _aot_bn_cmp($a, $b) {
    $a = _aot_bn_trim($a);
    $b = _aot_bn_trim($b);
    $la = strlen($a);
    $lb = strlen($b);
    if ($la !== $lb) return $la < $lb ? -1 : 1;
    for ($i = 0; $i < $la; $i++) {
        $x = ord($a[$i]);
        $y = ord($b[$i]);
        if ($x !== $y) return $x < $y ? -1 : 1;
    }
    return 0;
}
function _aot_bn_add($a, $b) {
    $a = _aot_bn_trim($a);
    $b = _aot_bn_trim($b);
    $la = strlen($a);
    $lb = strlen($b);
    $n = $la > $lb ? $la : $lb;
    $out = '';
    $carry = 0;
    for ($i = 0; $i < $n; $i++) {
        $x = $i < $la ? ord($a[$la - 1 - $i]) : 0;
        $y = $i < $lb ? ord($b[$lb - 1 - $i]) : 0;
        $v = $x + $y + $carry;
        $out = chr($v & 255) . $out;
        $carry = $v >> 8;
    }
    if ($carry > 0) $out = chr($carry) . $out;
    return _aot_bn_trim($out);
}
function _aot_bn_sub($a, $b) {
    $a = _aot_bn_trim($a);
    $b = _aot_bn_trim($b);
    if (_aot_bn_cmp($a, $b) < 0) return '';
    $la = strlen($a);
    $lb = strlen($b);
    $out = '';
    $borrow = 0;
    for ($i = 0; $i < $la; $i++) {
        $x = ord($a[$la - 1 - $i]);
        $y = $i < $lb ? ord($b[$lb - 1 - $i]) : 0;
        $v = $x - $y - $borrow;
        if ($v < 0) { $v = $v + 256; $borrow = 1; }
        else { $borrow = 0; }
        $out = chr($v) . $out;
    }
    return _aot_bn_trim($out);
}
function _aot_bn_mul($a, $b) {
    $a = _aot_bn_trim($a);
    $b = _aot_bn_trim($b);
    $la = strlen($a);
    $lb = strlen($b);
    if ($la === 0 || $lb === 0) return '';
    $res = [];
    for ($i = 0; $i < $la + $lb + 1; $i++) $res[$i] = 0;
    for ($i = 0; $i < $la; $i++) {
        $ai = ord($a[$la - 1 - $i]);
        $carry = 0;
        for ($j = 0; $j < $lb; $j++) {
            $v = $res[$i + $j] + $ai * ord($b[$lb - 1 - $j]) + $carry;
            $res[$i + $j] = $v & 255;
            $carry = $v >> 8;
        }
        $p = $i + $lb;
        while ($carry > 0) {
            $v = $res[$p] + $carry;
            $res[$p] = $v & 255;
            $carry = $v >> 8;
            $p++;
        }
    }
    $out = '';
    for ($i = count($res) - 1; $i >= 0; $i--) $out = $out . chr($res[$i]);
    return _aot_bn_trim($out);
}
function _aot_bn_mod($a, $m) {
    $a = _aot_bn_trim($a);
    $m = _aot_bn_trim($m);
    if ($m === '') return false;
    if (_aot_bn_cmp($a, $m) < 0) return $a;
    $bits = strlen($a) * 8;
    $r = '';
    for ($i = 0; $i < $bits; $i++) {
        $r = _aot_bn_add($r, $r);
        $bit = (ord($a[intdiv($i, 8)]) >> (7 - ($i % 8))) & 1;
        if ($bit === 1) $r = _aot_bn_add($r, "\x01");
        while (_aot_bn_cmp($r, $m) >= 0) $r = _aot_bn_sub($r, $m);
    }
    return $r;
}
function _aot_bn_mulmod($a, $b, $m) {
    return _aot_bn_mod(_aot_bn_mul($a, $b), $m);
}
function _aot_bn_invmod($a, $m) {
    $a = _aot_bn_mod($a, $m);
    if ($a === '' || $a === false) return false;
    $nbytes = strlen($m);
    $exp = _aot_bn_sub($m, str_repeat("\0", $nbytes - 1) . "\x02");
    return _aot_rsa_powmod($a, $exp, $m, $nbytes);
}
function _aot_bn_left_bits($bytes, $bitLen) {
    $have = strlen($bytes) * 8;
    if ($bitLen >= $have) return _aot_bn_trim($bytes);
    $drop = $have - $bitLen;
    $full = intdiv($drop, 8);
    $shift = $drop % 8;
    $out = '';
    for ($i = $full; $i < strlen($bytes); $i++) {
        $v = ord($bytes[$i]);
        if ($shift > 0) {
            $next = $i + 1 < strlen($bytes) ? ord($bytes[$i + 1]) : 0;
            $v = (($v << $shift) | ($next >> (8 - $shift))) & 255;
        }
        $out = $out . chr($v);
    }
    return _aot_bn_trim($out);
}

// ---------------------------------------------------------------------------
// NIST prime curves (P-256 / P-384) with 16-bit limb Montgomery field math.
// ---------------------------------------------------------------------------
function _aot_ec_curve_params($oid) {
    // P-256: 1.2.840.10045.3.1.7
    if ($oid === '1.2.840.10045.3.1.7') {
        return [
            'size' => 32, 'hash' => 'sha256', 'scheme' => 0x0403, 'name' => 'prime256v1',
            'p' => hex2bin('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff'),
            'b' => hex2bin('5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b'),
            'gx' => hex2bin('6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'),
            'gy' => hex2bin('4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'),
            'n' => hex2bin('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'),
        ];
    }
    // P-384: 1.3.132.0.34
    if ($oid === '1.3.132.0.34') {
        return [
            'size' => 48, 'hash' => 'sha384', 'scheme' => 0x0503, 'name' => 'secp384r1',
            'p' => hex2bin('fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff'),
            'b' => hex2bin('b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef'),
            'gx' => hex2bin('aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7'),
            'gy' => hex2bin('3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f'),
            'n' => hex2bin('ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973'),
        ];
    }
    return null;
}
function _aot_ec_ctx($oid) {
    static $cache = null;
    if ($cache === null) $cache = [];
    $key = '' . $oid;
    if (isset($cache[$key])) return $cache[$key];
    $params = _aot_ec_curve_params($key);
    if ($params === null) return false;
    $size = $params['size'];
    $k = intdiv($size + 1, 2);
    $p = _aot_rsa_limbs($params['p'], $k);
    $ninv = _aot_rsa_ninv($p[0]);
    $r2 = [];
    for ($i = 0; $i < $k; $i++) $r2[$i] = 0;
    $r2[0] = 1;
    for ($i = 0; $i < 32 * $k; $i++) $r2 = _aot_rsa_dblmod($r2, $p, $k);
    $one = [];
    for ($i = 0; $i < $k; $i++) $one[$i] = 0;
    $one[0] = 1;
    $oneM = _aot_rsa_montmul($one, $r2, $p, $ninv, $k);
    $bM = _aot_rsa_montmul(_aot_rsa_limbs($params['b'], $k), $r2, $p, $ninv, $k);
    $three = [];
    for ($i = 0; $i < $k; $i++) $three[$i] = 0;
    $three[0] = 3;
    $minusThree = _aot_ec_f_sub($one, $three, $p, $k);
    $minusThreeM = _aot_rsa_montmul($minusThree, $r2, $p, $ninv, $k);
    $gxM = _aot_rsa_montmul(_aot_rsa_limbs($params['gx'], $k), $r2, $p, $ninv, $k);
    $gyM = _aot_rsa_montmul(_aot_rsa_limbs($params['gy'], $k), $r2, $p, $ninv, $k);
    $ctx = [
        'oid' => $key, 'size' => $size, 'k' => $k, 'hash' => $params['hash'],
        'scheme' => $params['scheme'], 'name' => $params['name'],
        'p' => $p, 'pBytes' => $params['p'], 'ninv' => $ninv, 'r2' => $r2,
        'one' => $oneM, 'b' => $bM, 'a' => $minusThreeM,
        'n' => $params['n'], 'nBits' => strlen($params['n']) * 8,
        'g' => [$gxM, $gyM, $oneM],
    ];
    $cache[$key] = $ctx;
    return $ctx;
}
function _aot_ec_f_cmp($a, $b, $k) {
    for ($i = $k - 1; $i >= 0; $i--) {
        if ($a[$i] !== $b[$i]) return $a[$i] > $b[$i] ? 1 : -1;
    }
    return 0;
}
function _aot_ec_f_is_zero($a, $k) {
    for ($i = 0; $i < $k; $i++) if ($a[$i] !== 0) return false;
    return true;
}
function _aot_ec_f_add($a, $b, $p, $k) {
    $r = [];
    $carry = 0;
    for ($i = 0; $i < $k; $i++) {
        $v = $a[$i] + $b[$i] + $carry;
        $r[$i] = $v & 65535;
        $carry = $v >> 16;
    }
    if ($carry > 0 || _aot_ec_f_cmp($r, $p, $k) >= 0) {
        $borrow = 0;
        for ($i = 0; $i < $k; $i++) {
            $v = $r[$i] - $p[$i] - $borrow;
            if ($v < 0) { $v = $v + 65536; $borrow = 1; }
            else { $borrow = 0; }
            $r[$i] = $v;
        }
    }
    return $r;
}
function _aot_ec_f_sub($a, $b, $p, $k) {
    $r = [];
    $borrow = 0;
    for ($i = 0; $i < $k; $i++) {
        $v = $a[$i] - $b[$i] - $borrow;
        if ($v < 0) { $v = $v + 65536; $borrow = 1; }
        else { $borrow = 0; }
        $r[$i] = $v;
    }
    if ($borrow > 0) {
        $carry = 0;
        for ($i = 0; $i < $k; $i++) {
            $v = $r[$i] + $p[$i] + $carry;
            $r[$i] = $v & 65535;
            $carry = $v >> 16;
        }
    }
    return $r;
}
function _aot_ec_f_mul($a, $b, $c) {
    return _aot_rsa_montmul($a, $b, $c['p'], $c['ninv'], $c['k']);
}
function _aot_ec_f_pow($base, $expBytes, $c) {
    $res = $c['one'];
    $bits = strlen($expBytes) * 8;
    for ($i = 0; $i < $bits; $i++) {
        $res = _aot_ec_f_mul($res, $res, $c);
        $bit = (ord($expBytes[intdiv($i, 8)]) >> (7 - ($i % 8))) & 1;
        if ($bit === 1) $res = _aot_ec_f_mul($res, $base, $c);
    }
    return $res;
}
function _aot_ec_f_inv($a, $c) {
    $exp = _aot_bn_sub($c['pBytes'], str_repeat("\0", $c['size'] - 1) . "\x02");
    return _aot_ec_f_pow($a, $exp, $c);
}
function _aot_ec_to_mont($bytes, $c) {
    $limbs = _aot_rsa_limbs($bytes, $c['k']);
    return _aot_ec_f_mul($limbs, $c['r2'], $c);
}
function _aot_ec_from_mont($a, $c) {
    $one = _aot_ec_zero_limbs($c['k']);
    $one[0] = 1;
    return _aot_rsa_limbs_bytes(_aot_ec_f_mul($a, $one, $c), $c['k'], $c['size']);
}
function _aot_ec_inf($c) {
    $z = [];
    for ($i = 0; $i < $c['k']; $i++) $z[$i] = 0;
    return [$z, $z, $z];
}
function _aot_ec_zero_limbs($k) {
    $z = [];
    for ($i = 0; $i < $k; $i++) $z[$i] = 0;
    return $z;
}
function _aot_ec_f_dbl($a, $c) {
    return _aot_ec_f_add($a, $a, $c['p'], $c['k']);
}
function _aot_ec_f_tri($a, $c) {
    return _aot_ec_f_add(_aot_ec_f_dbl($a, $c), $a, $c['p'], $c['k']);
}
function _aot_ec_point_dbl($pt, $c) {
    $k = $c['k'];
    $p = $c['p'];
    $x = $pt[0]; $y = $pt[1]; $z = $pt[2];
    if (_aot_ec_f_is_zero($y, $k) || _aot_ec_f_is_zero($z, $k)) return _aot_ec_inf($c);
    $y2 = _aot_ec_f_mul($y, $y, $c);
    $s = _aot_ec_f_mul($x, $y2, $c);
    $s = _aot_ec_f_dbl($s, $c);
    $s = _aot_ec_f_dbl($s, $c);
    $z2 = _aot_ec_f_mul($z, $z, $c);
    $m = _aot_ec_f_sub($x, $z2, $p, $k);
    $xp = _aot_ec_f_add($x, $z2, $p, $k);
    $m = _aot_ec_f_tri(_aot_ec_f_mul($m, $xp, $c), $c);
    $x3 = _aot_ec_f_sub(_aot_ec_f_mul($m, $m, $c), _aot_ec_f_dbl($s, $c), $p, $k);
    $y4 = _aot_ec_f_mul($y2, $y2, $c);
    $y3 = _aot_ec_f_sub(_aot_ec_f_mul($m, _aot_ec_f_sub($s, $x3, $p, $k), $c),
        _aot_ec_f_dbl(_aot_ec_f_dbl(_aot_ec_f_dbl($y4, $c), $c), $c), $p, $k);
    $z3 = _aot_ec_f_dbl(_aot_ec_f_mul($y, $z, $c), $c);
    return [$x3, $y3, $z3];
}
function _aot_ec_point_add($p1, $p2, $c) {
    $k = $c['k'];
    $p = $c['p'];
    if (_aot_ec_f_is_zero($p1[2], $k)) return $p2;
    if (_aot_ec_f_is_zero($p2[2], $k)) return $p1;
    $x1 = $p1[0]; $y1 = $p1[1]; $z1 = $p1[2];
    $x2 = $p2[0]; $y2 = $p2[1]; $z2 = $p2[2];
    $z1z1 = _aot_ec_f_mul($z1, $z1, $c);
    $z2z2 = _aot_ec_f_mul($z2, $z2, $c);
    $u1 = _aot_ec_f_mul($x1, $z2z2, $c);
    $u2 = _aot_ec_f_mul($x2, $z1z1, $c);
    $s1 = _aot_ec_f_mul($y1, _aot_ec_f_mul($z2, $z2z2, $c), $c);
    $s2 = _aot_ec_f_mul($y2, _aot_ec_f_mul($z1, $z1z1, $c), $c);
    if (_aot_ec_f_cmp($u1, $u2, $k) === 0) {
        if (_aot_ec_f_cmp($s1, $s2, $k) === 0) return _aot_ec_point_dbl($p1, $c);
        return _aot_ec_inf($c);
    }
    $h = _aot_ec_f_sub($u2, $u1, $p, $k);
    $i = _aot_ec_f_mul(_aot_ec_f_dbl($h, $c), _aot_ec_f_dbl($h, $c), $c);
    $j = _aot_ec_f_mul($h, $i, $c);
    $r = _aot_ec_f_dbl(_aot_ec_f_sub($s2, $s1, $p, $k), $c);
    $v = _aot_ec_f_mul($u1, $i, $c);
    $x3 = _aot_ec_f_sub(_aot_ec_f_sub(_aot_ec_f_mul($r, $r, $c), $j, $p, $k),
        _aot_ec_f_dbl($v, $c), $p, $k);
    $y3 = _aot_ec_f_sub(_aot_ec_f_mul($r, _aot_ec_f_sub($v, $x3, $p, $k), $c),
        _aot_ec_f_dbl(_aot_ec_f_mul($s1, $j, $c), $c), $p, $k);
    $t = _aot_ec_f_sub(_aot_ec_f_sub(_aot_ec_f_mul(_aot_ec_f_add($z1, $z2, $p, $k),
        _aot_ec_f_add($z1, $z2, $p, $k), $c), $z1z1, $p, $k), $z2z2, $p, $k);
    $z3 = _aot_ec_f_mul($t, $h, $c);
    return [$x3, $y3, $z3];
}
function _aot_ec_point_mul($scalarBytes, $pt, $c) {
    $scalar = _aot_bn_trim($scalarBytes);
    $res = _aot_ec_inf($c);
    $bits = strlen($scalar) * 8;
    for ($i = 0; $i < $bits; $i++) {
        $res = _aot_ec_point_dbl($res, $c);
        $bit = (ord($scalar[intdiv($i, 8)]) >> (7 - ($i % 8))) & 1;
        if ($bit === 1) $res = _aot_ec_point_add($res, $pt, $c);
    }
    return $res;
}
function _aot_ec_point_affine($pt, $c) {
    $k = $c['k'];
    if (_aot_ec_f_is_zero($pt[2], $k)) return false;
    $zinv = _aot_ec_f_inv($pt[2], $c);
    $zinv2 = _aot_ec_f_mul($zinv, $zinv, $c);
    $zinv3 = _aot_ec_f_mul($zinv2, $zinv, $c);
    return [_aot_ec_from_mont(_aot_ec_f_mul($pt[0], $zinv2, $c), $c),
        _aot_ec_from_mont(_aot_ec_f_mul($pt[1], $zinv3, $c), $c)];
}
function _aot_ec_point_from_bytes($bytes, $c) {
    if (!is_string($bytes) || strlen($bytes) !== 1 + 2 * $c['size'] || ord($bytes[0]) !== 4) return false;
    $size = $c['size'];
    $x = _aot_ec_to_mont(substr($bytes, 1, $size), $c);
    $y = _aot_ec_to_mont(substr($bytes, 1 + $size, $size), $c);
    // y^2 == x^3 - 3x + b in the Montgomery domain
    $lhs = _aot_ec_f_mul($y, $y, $c);
    $x2 = _aot_ec_f_mul($x, $x, $c);
    $x3 = _aot_ec_f_mul($x2, $x, $c);
    $rhs = _aot_ec_f_add(_aot_ec_f_sub($x3, _aot_ec_f_tri($x, $c), $c['p'], $c['k']), $c['b'], $c['p'], $c['k']);
    if (_aot_ec_f_cmp($lhs, $rhs, $c['k']) !== 0) return false;
    return [$x, $y, $c['one']];
}
function _aot_ec_point_to_bytes($pt, $c) {
    $aff = _aot_ec_point_affine($pt, $c);
    if ($aff === false) return false;
    return "\x04" . $aff[0] . $aff[1];
}
function _aot_ecdsa_sig_parse($der) {
    $top = _aot_der_read($der, 0);
    if ($top === null || $top[0] !== 0x30 || $top[2] !== strlen($der)) return false;
    $parts = _aot_der_children($top[1]);
    if ($parts === null || count($parts) !== 2 || $parts[0][0] !== 0x02 || $parts[1][0] !== 0x02) return false;
    return [_aot_rsa_clean_int($parts[0][1]), _aot_rsa_clean_int($parts[1][1])];
}
function _aot_ecdsa_sig_encode($r, $s) {
    $r = _aot_bn_trim($r);
    $s = _aot_bn_trim($s);
    if (ord($r[0]) >= 0x80) $r = "\x00" . $r;
    if (ord($s[0]) >= 0x80) $s = "\x00" . $s;
    $len = strlen($r) + strlen($s) + 4;
    return "\x30" . _aot_der_len($len) . "\x02" . _aot_der_len(strlen($r)) . $r .
        "\x02" . _aot_der_len(strlen($s)) . $s;
}
function _aot_ecdsa_verify($data, $signature, $pointBytes, $curveOid, $hashAlgo = '') {
    $c = _aot_ec_ctx($curveOid);
    if ($c === false) return false;
    if ($hashAlgo === '') $hashAlgo = $c['hash'];
    if ($hashAlgo !== 'sha256' && $hashAlgo !== 'sha384' && $hashAlgo !== 'sha512') return false;
    $sig = _aot_ecdsa_sig_parse($signature);
    if ($sig === false) return false;
    $r = _aot_bn_trim($sig[0]);
    $s = _aot_bn_trim($sig[1]);
    $n = $c['n'];
    if ($r === '' || $s === '' || _aot_bn_cmp($r, $n) >= 0 || _aot_bn_cmp($s, $n) >= 0) return false;
    $q = _aot_ec_point_from_bytes($pointBytes, $c);
    if ($q === false) return false;
    $hash = hash($hashAlgo, $data, true);
    if (!is_string($hash)) return false;
    $z = _aot_bn_left_bits($hash, $c['nBits']);
    $sinv = _aot_bn_invmod($s, $n);
    if ($sinv === false || $sinv === '') return false;
    $u1 = _aot_bn_mulmod($z, $sinv, $n);
    $u2 = _aot_bn_mulmod($r, $sinv, $n);
    $pt = _aot_ec_point_add(_aot_ec_point_mul($u1, $c['g'], $c), _aot_ec_point_mul($u2, $q, $c), $c);
    $aff = _aot_ec_point_affine($pt, $c);
    if ($aff === false) return false;
    return _aot_bn_cmp(_aot_bn_mod($aff[0], $n), $r) === 0;
}
function _aot_ecdsa_sign($data, $privBytes, $curveOid) {
    $c = _aot_ec_ctx($curveOid);
    if ($c === false) return false;
    $d = _aot_bn_trim($privBytes);
    $n = $c['n'];
    if ($d === '' || _aot_bn_cmp($d, $n) >= 0) return false;
    $hash = hash($c['hash'], $data, true);
    if (!is_string($hash)) return false;
    $z = _aot_bn_left_bits($hash, $c['nBits']);
    for ($attempt = 0; $attempt < 64; $attempt++) {
        $k = _aot_bn_mod(random_bytes($c['size']), $n);
        if ($k === '' || $k === false) continue;
        $pt = _aot_ec_point_mul($k, $c['g'], $c);
        $aff = _aot_ec_point_affine($pt, $c);
        if ($aff === false) continue;
        $r = _aot_bn_mod($aff[0], $n);
        if ($r === '' || $r === false) continue;
        $kinv = _aot_bn_invmod($k, $n);
        if ($kinv === false || $kinv === '') continue;
        $dr = _aot_bn_mulmod($d, $r, $n);
        $s = _aot_bn_mod(_aot_bn_mul($kinv, _aot_bn_add($z, $dr)), $n);
        if ($s === '' || $s === false) continue;
        return _aot_ecdsa_sig_encode($r, $s);
    }
    return false;
}
function _aot_ec_oid_der($oid) {
    if ($oid === '1.2.840.10045.3.1.7') return hex2bin('2a8648ce3d030107');
    if ($oid === '1.3.132.0.34') return hex2bin('2b81040022');
    return false;
}
function _aot_ec_alg_der($curveOid) {
    $curveDer = _aot_ec_oid_der($curveOid);
    if ($curveDer === false) return false;
    return _aot_der_tlv(0x30, hex2bin('06072a8648ce3d0201') . _aot_der_tlv(0x06, $curveDer));
}
function _aot_ec_parse_spki($der) {
    $top = _aot_der_read($der, 0);
    if ($top === null || $top[0] !== 0x30 || $top[2] !== strlen($der)) return null;
    $kids = _aot_der_children($top[1]);
    if ($kids === null || count($kids) !== 2 || $kids[0][0] !== 0x30 || $kids[1][0] !== 0x03) return null;
    $alg = _aot_der_children($kids[0][1]);
    if ($alg === null || count($alg) < 2 || $alg[0][0] !== 0x06 || $alg[1][0] !== 0x06) return null;
    if (_aot_der_oid_string($alg[0][1]) !== '1.2.840.10045.2.1') return null;
    $curveOid = _aot_der_oid_string($alg[1][1]);
    $c = _aot_ec_ctx($curveOid);
    if ($c === false) return null;
    $bit = $kids[1][1];
    if (strlen($bit) < 2 || ord($bit[0]) !== 0) return null;
    $point = substr($bit, 1);
    if (_aot_ec_point_from_bytes($point, $c) === false) return null;
    return ['curve' => $curveOid, 'point' => $point];
}
function _aot_ec_parse_private_der($der, $outerCurve) {
    $top = _aot_der_read($der, 0);
    if ($top === null || $top[0] !== 0x30 || $top[2] !== strlen($der)) return null;
    $parts = _aot_der_children($top[1]);
    if ($parts === null || count($parts) < 2 || $parts[0][0] !== 0x02 || $parts[1][0] !== 0x04) return null;
    if (_aot_der_int_small($parts[0][1]) !== 1) return null;
    $d = _aot_bn_trim($parts[1][1]);
    $curve = '' . $outerCurve;
    for ($i = 2; $i < count($parts); $i++) {
        if ($parts[$i][0] === 0xA0) {
            $inner = _aot_der_read($parts[$i][1], 0);
            if ($inner !== null && $inner[0] === 0x06) $curve = _aot_der_oid_string($inner[1]);
        }
    }
    $c = _aot_ec_ctx($curve);
    if ($c === false || $d === '' || _aot_bn_cmp($d, $c['n']) >= 0) return null;
    return ['curve' => $curve, 'd' => $d];
}
function _aot_ec_spki_pem($curveOid, $point) {
    $alg = _aot_ec_alg_der($curveOid);
    if ($alg === false) return false;
    $spki = _aot_der_tlv(0x30, $alg . _aot_der_tlv(0x03, "\x00" . $point));
    return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
}
function _aot_ec_public_from_private($d, $curveOid) {
    $c = _aot_ec_ctx($curveOid);
    if ($c === false) return false;
    $d = _aot_bn_trim($d);
    if ($d === '' || _aot_bn_cmp($d, $c['n']) >= 0) return false;
    return _aot_ec_point_to_bytes(_aot_ec_point_mul($d, $c['g'], $c), $c);
}
function _aot_ec_sec1_der($d, $curveOid, $point) {
    $curveDer = _aot_ec_oid_der($curveOid);
    if ($curveDer === false) return false;
    $size = strlen($d);
    $c = _aot_ec_ctx($curveOid);
    if ($size < $c['size']) $d = str_repeat("\0", $c['size'] - $size) . $d;
    $body = "\x02\x01\x01" . _aot_der_tlv(0x04, $d) .
        _aot_der_tlv(0xA0, _aot_der_tlv(0x06, $curveDer)) .
        _aot_der_tlv(0xA1, _aot_der_tlv(0x03, "\x00" . $point));
    return _aot_der_tlv(0x30, $body);
}
function _aot_rsa_bytes_cmp($a, $b) {
    $a = _aot_rsa_clean_int($a);
    $b = _aot_rsa_clean_int($b);
    $la = strlen($a);
    $lb = strlen($b);
    if ($la !== $lb) return $la < $lb ? -1 : 1;
    for ($i = 0; $i < $la; $i++) {
        $x = ord($a[$i]);
        $y = ord($b[$i]);
        if ($x !== $y) return $x < $y ? -1 : 1;
    }
    return 0;
}
function _aot_rsa_pad_type1($t, $kbytes) {
    $tl = strlen($t);
    if ($tl + 11 > $kbytes) return null;
    return "\x00\x01" . str_repeat("\xff", $kbytes - $tl - 3) . "\x00" . $t;
}
function _aot_rsa_pad_type2($t, $kbytes) {
    $tl = strlen($t);
    if ($tl + 11 > $kbytes) return null;
    return "\x00\x02" . str_repeat("\x01", $kbytes - $tl - 3) . "\x00" . $t;
}
function _aot_rsa_unpad_type1($em) {
    $len = strlen($em);
    if ($len < 11 || $em[0] !== "\x00" || $em[1] !== "\x01") return false;
    for ($i = 2; $i < $len; $i++) {
        $c = $em[$i];
        if ($c === "\x00") {
            if ($i < 10) return false;
            return substr($em, $i + 1);
        }
        if ($c !== "\xff") return false;
    }
    return false;
}
function _aot_rsa_unpad_type2($em) {
    $len = strlen($em);
    if ($len < 11 || $em[0] !== "\x00" || $em[1] !== "\x02") return false;
    for ($i = 2; $i < $len; $i++) {
        if ($em[$i] === "\x00") {
            if ($i < 10) return false;
            return substr($em, $i + 1);
        }
    }
    return false;
}
function _aot_mgf1_sha1($seed, $length) {
    $mask = '';
    for ($counter = 0; strlen($mask) < $length; $counter++) {
        $mask .= sha1($seed . _aot_be32($counter), true);
    }
    return substr($mask, 0, $length);
}
function _aot_rsa_oaep_pad_sha1($message, $modulusLength) {
    $message = '' . $message;
    $hashLength = 20;
    if (strlen($message) > $modulusLength - 2 * $hashLength - 2) return false;
    $dataBlock = sha1('', true) .
        str_repeat("\0", $modulusLength - strlen($message) - 2 * $hashLength - 2) .
        "\x01" . $message;
    $seed = random_bytes($hashLength);
    $maskedData = '';
    $dataMask = _aot_mgf1_sha1($seed, strlen($dataBlock));
    for ($i = 0; $i < strlen($dataBlock); $i++) {
        $maskedData .= chr(ord($dataBlock[$i]) ^ ord($dataMask[$i]));
    }
    $seedMask = _aot_mgf1_sha1($maskedData, $hashLength);
    $maskedSeed = '';
    for ($i = 0; $i < $hashLength; $i++) {
        $maskedSeed .= chr(ord($seed[$i]) ^ ord($seedMask[$i]));
    }
    return "\0" . $maskedSeed . $maskedData;
}
function _aot_rsa_digestinfo($algorithm) {
    $a = intval($algorithm);
    if ($a === 1) return ['sha1', "\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14"];
    if ($a === 2) return ['md5', "\x30\x20\x30\x0c\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x05\x05\x00\x04\x10"];
    if ($a === 7) return ['sha256', "\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20"];
    if ($a === 8) return ['sha384', "\x30\x41\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\x04\x30"];
    if ($a === 9) return ['sha512', "\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40"];
    return null;
}
function _aot_mgf1_sha256($seed, $length) {
    $mask = '';
    for ($counter = 0; strlen($mask) < $length; $counter++) {
        $mask = $mask . hash('sha256', $seed . _aot_be32($counter), true);
    }
    return substr($mask, 0, $length);
}
function _aot_rsa_pss_encode($mHash, $emBits, $salt) {
    $hLen = strlen($mHash);
    $sLen = strlen($salt);
    $emLen = intdiv($emBits + 7, 8);
    if ($emLen < $hLen + $sLen + 2 || $hLen !== 32) return null;
    $mPrime = str_repeat("\0", 8) . $mHash . $salt;
    $H = hash('sha256', $mPrime, true);
    $dbLen = $emLen - $hLen - 1;
    $db = str_repeat("\0", $dbLen - $sLen - 1) . "\x01" . $salt;
    $maskedDB = _aot_xor_bytes($db, _aot_mgf1_sha256($H, $dbLen));
    $unused = 8 * $emLen - $emBits;
    if ($unused > 0) {
        $keep = (1 << (8 - $unused)) - 1;
        $maskedDB = chr(ord($maskedDB[0]) & $keep) . substr($maskedDB, 1);
    }
    return $maskedDB . $H . "\xbc";
}
function _aot_rsa_pss_verify_em($mHash, $em, $emBits, $sLen) {
    $hLen = strlen($mHash);
    $emLen = intdiv($emBits + 7, 8);
    if ($hLen !== 32 || strlen($em) !== $emLen || $emLen < $hLen + $sLen + 2) return false;
    if (ord($em[$emLen - 1]) !== 0xBC) return false;
    $dbLen = $emLen - $hLen - 1;
    $maskedDB = substr($em, 0, $dbLen);
    $H = substr($em, $dbLen, $hLen);
    $unused = 8 * $emLen - $emBits;
    if ($unused > 0) {
        $keep = (1 << (8 - $unused)) - 1;
        if ((ord($maskedDB[0]) & ~$keep) !== 0) return false;
    }
    $db = _aot_xor_bytes($maskedDB, _aot_mgf1_sha256($H, $dbLen));
    if ($unused > 0) {
        $keep = (1 << (8 - $unused)) - 1;
        $db = chr(ord($db[0]) & $keep) . substr($db, 1);
    }
    $psLen = $dbLen - $sLen - 1;
    for ($i = 0; $i < $psLen; $i++) {
        if (ord($db[$i]) !== 0) return false;
    }
    if (ord($db[$psLen]) !== 1) return false;
    $salt = substr($db, $psLen + 1);
    $expected = hash('sha256', str_repeat("\0", 8) . $mHash . $salt, true);
    return hash_equals($H, $expected);
}
function _aot_rsa_pss_sign($data, &$signature, $privateKey, $sLen = 32) {
    $k = _aot_rsa_get_key($privateKey, 'private');
    if ($k === null || !is_int($sLen) || $sLen < 0 || $sLen > 128) return false;
    $nbytes = strlen($k['n']);
    $mHash = hash('sha256', '' . $data, true);
    $salt = $sLen === 0 ? '' : random_bytes($sLen);
    $em = _aot_rsa_pss_encode($mHash, _aot_rsa_bitlen($k['n']) - 1, $salt);
    if ($em === null || strlen($em) !== $nbytes) return false;
    $signature = _aot_rsa_powmod($em, $k['d'], $k['n'], $nbytes);
    return true;
}
function _aot_rsa_pss_verify($data, $signature, $publicKey, $sLen = 32) {
    $k = _aot_rsa_get_key($publicKey, 'public');
    if ($k === null) return false;
    $nbytes = strlen($k['n']);
    $sig = '' . $signature;
    if (strlen($sig) !== $nbytes || _aot_rsa_bytes_cmp($sig, $k['n']) >= 0) return 0;
    $em = _aot_rsa_powmod($sig, $k['e'], $k['n'], $nbytes);
    $mHash = hash('sha256', '' . $data, true);
    return _aot_rsa_pss_verify_em($mHash, $em, _aot_rsa_bitlen($k['n']) - 1, $sLen) ? 1 : 0;
}
function openssl_sign($data, &$signature, $private_key, $algorithm = OPENSSL_ALGO_SHA1) {
    $k = _aot_rsa_get_key($private_key, 'private');
    if ($k === null) return false;
    $di = _aot_rsa_digestinfo($algorithm);
    if ($di === null) return false;
    $nbytes = strlen($k['n']);
    $digest = hash($di[0], '' . $data, true);
    if (!is_string($digest)) return false;
    $em = _aot_rsa_pad_type1($di[1] . $digest, $nbytes);
    if ($em === null) return false;
    $signature = _aot_rsa_powmod($em, $k['d'], $k['n'], $nbytes);
    return true;
}
function openssl_verify($data, $signature, $public_key, $algorithm = OPENSSL_ALGO_SHA1) {
    $k = _aot_rsa_get_key($public_key, 'public');
    if ($k === null) return false;
    $di = _aot_rsa_digestinfo($algorithm);
    if ($di === null) return false;
    $nbytes = strlen($k['n']);
    $sig = '' . $signature;
    if (strlen($sig) !== $nbytes) return 0;
    if (_aot_rsa_bytes_cmp($sig, $k['n']) >= 0) return 0;
    $em = _aot_rsa_powmod($sig, $k['e'], $k['n'], $nbytes);
    $digest = hash($di[0], '' . $data, true);
    if (!is_string($digest)) return 0;
    $expected = _aot_rsa_pad_type1($di[1] . $digest, $nbytes);
    if ($expected === null) return 0;
    if ($em === $expected) return 1;
    return 0;
}
function openssl_private_encrypt($data, &$encrypted, $private_key, $padding = OPENSSL_PKCS1_PADDING) {
    if (intval($padding) !== 1) return false;
    $k = _aot_rsa_get_key($private_key, 'private');
    if ($k === null) return false;
    $nbytes = strlen($k['n']);
    $em = _aot_rsa_pad_type1('' . $data, $nbytes);
    if ($em === null) return false;
    $encrypted = _aot_rsa_powmod($em, $k['d'], $k['n'], $nbytes);
    return true;
}
function openssl_private_decrypt($data, &$decrypted, $private_key, $padding = OPENSSL_PKCS1_PADDING) {
    if (intval($padding) !== 1) return false;
    $k = _aot_rsa_get_key($private_key, 'private');
    if ($k === null) return false;
    $nbytes = strlen($k['n']);
    $c = '' . $data;
    if (strlen($c) > $nbytes) return false;
    if (strlen($c) < $nbytes) $c = str_repeat("\x00", $nbytes - strlen($c)) . $c;
    $em = _aot_rsa_powmod($c, $k['d'], $k['n'], $nbytes);
    $out = _aot_rsa_unpad_type2($em);
    if ($out === false) return false;
    $decrypted = $out;
    return true;
}
function openssl_public_encrypt($data, &$encrypted, $public_key, $padding = OPENSSL_PKCS1_PADDING) {
    $padding = intval($padding);
    if ($padding !== 1 && $padding !== 4) return false;
    $k = _aot_rsa_get_key($public_key, 'public');
    if ($k === null) return false;
    $nbytes = strlen($k['n']);
    $em = $padding === 4
        ? _aot_rsa_oaep_pad_sha1('' . $data, $nbytes)
        : _aot_rsa_pad_type2('' . $data, $nbytes);
    if ($em === null) return false;
    if ($em === false) return false;
    $encrypted = _aot_rsa_powmod($em, $k['e'], $k['n'], $nbytes);
    return true;
}
function openssl_public_decrypt($data, &$decrypted, $public_key, $padding = OPENSSL_PKCS1_PADDING) {
    if (intval($padding) !== 1) return false;
    $k = _aot_rsa_get_key($public_key, 'public');
    if ($k === null) return false;
    $nbytes = strlen($k['n']);
    $c = '' . $data;
    if (strlen($c) > $nbytes) return false;
    if (strlen($c) < $nbytes) $c = str_repeat("\x00", $nbytes - strlen($c)) . $c;
    $em = _aot_rsa_powmod($c, $k['e'], $k['n'], $nbytes);
    $out = _aot_rsa_unpad_type1($em);
    if ($out === false) return false;
    $decrypted = $out;
    return true;
}

// ---------------------------------------------------------------------------
// X.509 certificate and PKCS#10 CSR parsing helpers built on the DER/RSA
// primitives above.
// ---------------------------------------------------------------------------
function _aot_der_oid_string($bytes) {
    $len = strlen($bytes);
    if ($len === 0) return '';
    $first = ord($bytes[0]);
    $parts = [];
    $parts[] = intdiv($first, 40);
    $parts[] = $first % 40;
    $val = 0;
    for ($i = 1; $i < $len; $i++) {
        $b = ord($bytes[$i]);
        $val = ($val << 7) | ($b & 0x7F);
        if (($b & 0x80) === 0) {
            $parts[] = $val;
            $val = 0;
        }
    }
    $out = '' . $parts[0];
    $cnt = count($parts);
    for ($i = 1; $i < $cnt; $i++) $out = $out . '.' . $parts[$i];
    return $out;
}
function _aot_der_int_small($bytes) {
    $v = 0;
    $len = strlen($bytes);
    for ($i = 0; $i < $len; $i++) $v = ($v << 8) | ord($bytes[$i]);
    return $v;
}
function _aot_der_alg_oid($algContent) {
    $kids = _aot_der_children($algContent);
    if ($kids === null || count($kids) < 1) return null;
    if (($kids[0][0] & 0x1F) !== 0x06) return null;
    return _aot_der_oid_string($kids[0][1]);
}
function _aot_x509_name_attrs($nameContent) {
    $rdns = _aot_der_children($nameContent);
    if ($rdns === null) return null;
    $attrs = [];
    $rn = count($rdns);
    for ($i = 0; $i < $rn; $i++) {
        if (($rdns[$i][0] & 0x1F) !== 0x11) return null;
        $items = _aot_der_children($rdns[$i][1]);
        if ($items === null) return null;
        $in = count($items);
        for ($j = 0; $j < $in; $j++) {
            if (($items[$j][0] & 0x1F) !== 0x10) continue;
            $parts = _aot_der_children($items[$j][1]);
            if ($parts === null || count($parts) < 2) continue;
            if (($parts[0][0] & 0x1F) !== 0x06) continue;
            $oid = _aot_der_oid_string($parts[0][1]);
            $attrs[] = [$oid, $parts[1][0], $parts[1][1]];
        }
    }
    return $attrs;
}
function _aot_x509_attr_name($oid, $short) {
    if ($oid === '2.5.4.6') return $short ? 'C' : 'countryName';
    if ($oid === '2.5.4.8') return $short ? 'ST' : 'stateOrProvinceName';
    if ($oid === '2.5.4.7') return $short ? 'L' : 'localityName';
    if ($oid === '2.5.4.10') return $short ? 'O' : 'organizationName';
    if ($oid === '2.5.4.11') return $short ? 'OU' : 'organizationalUnitName';
    if ($oid === '2.5.4.3') return $short ? 'CN' : 'commonName';
    if ($oid === '2.5.4.5') return $short ? 'serialNumber' : 'serialNumber';
    if ($oid === '2.5.4.4') return $short ? 'SN' : 'surname';
    if ($oid === '2.5.4.42') return $short ? 'GN' : 'givenName';
    if ($oid === '2.5.4.12') return $short ? 'title' : 'title';
    if ($oid === '2.5.4.9') return $short ? 'street' : 'streetAddress';
    if ($oid === '2.5.4.17') return $short ? 'postalCode' : 'postalCode';
    if ($oid === '1.2.840.113549.1.9.1') return 'emailAddress';
    if ($oid === '0.9.2342.19200300.100.1.25') return $short ? 'DC' : 'domainComponent';
    if ($oid === '0.9.2342.19200300.100.1.1') return $short ? 'UID' : 'userId';
    return $oid;
}
function _aot_x509_name_array($attrs, $short) {
    $out = [];
    $n = count($attrs);
    for ($i = 0; $i < $n; $i++) {
        $out[_aot_x509_attr_name($attrs[$i][0], $short)] = $attrs[$i][2];
    }
    return $out;
}
function _aot_x509_name_line($attrs) {
    $out = '';
    $n = count($attrs);
    for ($i = 0; $i < $n; $i++) {
        $out = $out . '/' . _aot_x509_attr_name($attrs[$i][0], true) . '=' . $attrs[$i][2];
    }
    return $out;
}
function _aot_x509_time($tag, $s) {
    if ($tag === 0x17) {
        if (strlen($s) < 13) return null;
        $yy = intval(substr($s, 0, 2));
        $year = $yy < 50 ? 2000 + $yy : 1900 + $yy;
        $off = 2;
    } elseif ($tag === 0x18) {
        if (strlen($s) < 15) return null;
        $year = intval(substr($s, 0, 4));
        $off = 4;
    } else {
        return null;
    }
    $mon = intval(substr($s, $off, 2));
    $day = intval(substr($s, $off + 2, 2));
    $hour = intval(substr($s, $off + 4, 2));
    $min = intval(substr($s, $off + 6, 2));
    $sec = intval(substr($s, $off + 8, 2));
    $ts = gmmktime($hour, $min, $sec, $mon, $day, $year);
    return [(string) $s, intval($ts)];
}
function _aot_x509_sig_alg($oid) {
    if ($oid === '1.2.840.113549.1.1.5') return ['RSA-SHA1', 'sha1WithRSAEncryption', 65, 1];
    if ($oid === '1.2.840.113549.1.1.11') return ['RSA-SHA256', 'sha256WithRSAEncryption', 668, 7];
    if ($oid === '1.2.840.113549.1.1.4') return ['RSA-MD5', 'md5WithRSAEncryption', 4, 2];
    if ($oid === '1.2.840.113549.1.1.12') return ['RSA-SHA384', 'sha384WithRSAEncryption', 669, 8];
    if ($oid === '1.2.840.113549.1.1.13') return ['RSA-SHA512', 'sha512WithRSAEncryption', 670, 9];
    if ($oid === '1.2.840.113549.1.1.2') return ['RSA-MD2', 'md2WithRSAEncryption', 3, 0];
    if ($oid === '1.2.840.10045.4.3.2') return ['ECDSA-SHA256', 'ecdsa-with-SHA256', 795, 10];
    if ($oid === '1.2.840.10045.4.3.3') return ['ECDSA-SHA384', 'ecdsa-with-SHA384', 796, 11];
    if ($oid === '1.2.840.10045.4.3.4') return ['ECDSA-SHA512', 'ecdsa-with-SHA512', 797, 12];
    return null;
}
function _aot_x509_sig_hash($sigAlg) {
    if ($sigAlg === 7 || $sigAlg === 10) return 'sha256';
    if ($sigAlg === 8 || $sigAlg === 11) return 'sha384';
    if ($sigAlg === 9 || $sigAlg === 12) return 'sha512';
    return null;
}
function _aot_x509_key_strong($info) {
    if ($info['key_type'] === 'ec') {
        $c = _aot_ec_ctx($info['ec_curve']);
        return $c !== false && $c['size'] >= 32;
    }
    return _aot_rsa_bitlen($info['n']) >= 2048;
}
function _aot_x509_bytes_dec($bytes) {
    $dec = '0';
    $len = strlen($bytes);
    for ($i = 0; $i < $len; $i++) {
        $carry = ord($bytes[$i]);
        $out = '';
        for ($j = strlen($dec) - 1; $j >= 0; $j--) {
            $v = (ord($dec[$j]) - 48) * 256 + $carry;
            $out = chr(48 + ($v % 10)) . $out;
            $carry = intdiv($v, 10);
        }
        while ($carry > 0) {
            $out = chr(48 + ($carry % 10)) . $out;
            $carry = intdiv($carry, 10);
        }
        $dec = $out;
    }
    $dec = ltrim($dec, '0');
    return $dec === '' ? '0' : $dec;
}
function _aot_x509_serial_strings($serial) {
    $hex = strtoupper(bin2hex($serial));
    $len = strlen($serial);
    $fits = $len < 16 || ($len === 16 && ord($serial[0]) < 0x80);
    $sn = $fits ? _aot_x509_bytes_dec($serial) : '0x' . $hex;
    return [$sn, $hex];
}
function _aot_x509_analyze($der) {
    $top = _aot_der_read($der, 0);
    if ($top === null || $top[0] !== 0x30) return null;
    $kids = _aot_der_children($top[1]);
    if ($kids === null || count($kids) < 3) return null;
    if ($kids[0][0] !== 0x30 || $kids[1][0] !== 0x30 || $kids[2][0] !== 0x03) return null;
    $tbsRaw = _aot_der_tlv(0x30, $kids[0][1]);
    $tbs = _aot_der_children($kids[0][1]);
    if ($tbs === null) return null;
    $idx = 0;
    $version = 0;
    if ($tbs[0][0] === 0xA0) {
        $vr = _aot_der_read($tbs[0][1], 0);
        if ($vr === null || $vr[0] !== 0x02) return null;
        $version = _aot_der_int_small($vr[1]);
        $idx = 1;
    }
    if ($idx + 5 >= count($tbs)) return null;
    if ($tbs[$idx][0] !== 0x02 || $tbs[$idx + 1][0] !== 0x30
        || $tbs[$idx + 2][0] !== 0x30 || $tbs[$idx + 3][0] !== 0x30
        || $tbs[$idx + 4][0] !== 0x30 || $tbs[$idx + 5][0] !== 0x30) return null;
    $serial = _aot_rsa_clean_int($tbs[$idx][1]);
    $issuer = _aot_x509_name_attrs($tbs[$idx + 2][1]);
    if ($issuer === null) return null;
    $subject = _aot_x509_name_attrs($tbs[$idx + 4][1]);
    if ($subject === null) return null;
    $vk = _aot_der_children($tbs[$idx + 3][1]);
    if ($vk === null || count($vk) < 2) return null;
    $nb = _aot_x509_time($vk[0][0], $vk[0][1]);
    $na = _aot_x509_time($vk[1][0], $vk[1][1]);
    if ($nb === null || $na === null) return null;
    $spki = _aot_der_tlv(0x30, $tbs[$idx + 5][1]);
    $pub = _aot_rsa_parse_spki($spki);
    $ecPub = null;
    if ($pub === null) $ecPub = _aot_ec_parse_spki($spki);
    if ($pub === null && $ecPub === null) return null;
    // RFC 5280 requires the TBSCertificate signature algorithm to match
    // the outer Certificate.signatureAlgorithm. Accepting a mismatch makes
    // certificate parsing and signature verification disagree about which
    // algorithm authenticated the signed bytes.
    $innerOid = _aot_der_alg_oid($tbs[$idx + 1][1]);
    $outerOid = _aot_der_alg_oid($kids[1][1]);
    if ($innerOid === null || $outerOid === null || $innerOid !== $outerOid) return null;
    $sigBit = $kids[2][1];
    if (strlen($sigBit) < 2 || ord($sigBit[0]) !== 0) return null;
    $alg = _aot_x509_sig_alg($outerOid);
    if ($alg === null) {
        $sn = $outerOid;
        $ln = $outerOid;
        $nid = 0;
        $dig = 0;
    } else {
        $sn = $alg[0];
        $ln = $alg[1];
        $nid = $alg[2];
        $dig = $alg[3];
    }
    $extensions = ['san_dns' => [], 'san_ip' => [], 'san_email' => [], 'san_dir' => [], 'subject_rdns' => [],
        'crl_urls' => [], 'ocsp_urls' => [],
        'is_ca' => null, 'path_len' => null, 'key_usage' => null, 'eku' => [], 'ski' => null, 'aki' => null,
        'name_constraints' => null, 'unknown_critical' => false];
    for ($extIndex = $idx + 6; $extIndex < count($tbs); $extIndex++) {
        if ($tbs[$extIndex][0] === 0xA3) {
            $parsedExtensions = _aot_x509_parse_extensions($tbs[$extIndex][1]);
            if ($parsedExtensions === null) return null;
            $extensions = $parsedExtensions;
        }
    }
    $subjectRdns = _aot_x509_dn_rdns($tbs[$idx + 4][1]);
    if ($subjectRdns === null) return null;
    $extensions['subject_rdns'] = $subjectRdns;
    return ['version' => $version, 'serial' => $serial, 'issuer' => $issuer, 'subject' => $subject,
        'issuerDer' => $tbs[$idx + 2][1], 'subjectDer' => $tbs[$idx + 4][1], 'extensions' => $extensions,
        'notBefore' => $nb[0], 'notBeforeTs' => $nb[1], 'notAfter' => $na[0], 'notAfterTs' => $na[1],
        'sigSn' => $sn, 'sigLn' => $ln, 'sigNid' => $nid, 'sigAlg' => $dig,
        'tbsDer' => $tbsRaw, 'sig' => substr($sigBit, 1),
        'key_type' => $pub !== null ? 'rsa' : 'ec',
        'n' => $pub !== null ? $pub['n'] : '', 'e' => $pub !== null ? $pub['e'] : '',
        'ec_curve' => $ecPub !== null ? $ecPub['curve'] : '',
        'ec_point' => $ecPub !== null ? $ecPub['point'] : ''];
}
function _aot_x509_parse_extensions($explicitContent) {
    $wrapper = _aot_der_read($explicitContent, 0);
    if ($wrapper === null || $wrapper[0] !== 0x30 || $wrapper[2] !== strlen($explicitContent)) return null;
    $items = _aot_der_children($wrapper[1]);
    if ($items === null) return null;
    $out = [
        'san_dns' => [], 'san_ip' => [], 'san_email' => [], 'san_dir' => [], 'subject_rdns' => [],
        'crl_urls' => [], 'ocsp_urls' => [],
        'is_ca' => null, 'path_len' => null,
        'key_usage' => null, 'eku' => [], 'ski' => null, 'aki' => null,
        'name_constraints' => null, 'unknown_critical' => false,
    ];
    $seen = [];
    foreach ($items as $item) {
        if ($item[0] !== 0x30) return null;
        $parts = _aot_der_children($item[1]);
        if ($parts === null || (count($parts) !== 2 && count($parts) !== 3) ||
            $parts[0][0] !== 0x06) return null;
        $oid = _aot_der_oid_string($parts[0][1]);
        if (isset($seen[$oid])) return null;
        $seen[$oid] = true;
        $critical = false;
        $valueIndex = 1;
        if (isset($parts[1]) && $parts[1][0] === 0x01) {
            if (strlen($parts[1][1]) !== 1) return null;
            $critical = ord($parts[1][1]) !== 0;
            $valueIndex = 2;
        }
        if (!isset($parts[$valueIndex]) || $parts[$valueIndex][0] !== 0x04) return null;
        $inner = $parts[$valueIndex][1];
        $decoded = _aot_der_read($inner, 0);
        if ($decoded === null || $decoded[2] !== strlen($inner)) return null;
        if ($oid === '2.5.29.17') {
            if ($decoded[0] !== 0x30) return null;
            $names = _aot_der_children($decoded[1]);
            if ($names === null) return null;
            foreach ($names as $name) {
                if ($name[0] === 0x82) {
                    if (!_aot_tls13_valid_server_name($name[1]) &&
                        !(strlen($name[1]) > 2 && substr($name[1], 0, 2) === '*.' &&
                        _aot_tls13_valid_server_name(substr($name[1], 2)))) return null;
                    $out['san_dns'][] = strtolower($name[1]);
                } elseif ($name[0] === 0x87) {
                    if (strlen($name[1]) !== 4 && strlen($name[1]) !== 16) return null;
                    $out['san_ip'][] = $name[1];
                } elseif ($name[0] === 0x81) {
                    $out['san_email'][] = strtolower($name[1]);
                } elseif ($name[0] === 0xA4) {
                    $inner = _aot_der_read($name[1], 0);
                    if ($inner === null || $inner[0] !== 0x30 || $inner[2] !== strlen($name[1])) return null;
                    $rdns = _aot_x509_dn_rdns($inner[1]);
                    if ($rdns === null) return null;
                    $out['san_dir'][] = $rdns;
                }
            }
        } elseif ($oid === '2.5.29.14') {
            if ($decoded[0] !== 0x04) return null;
            $out['ski'] = $decoded[1];
        } elseif ($oid === '2.5.29.35') {
            if ($decoded[0] !== 0x30) return null;
            $akiParts = _aot_der_children($decoded[1]);
            if ($akiParts === null) return null;
            if (count($akiParts) > 0 && $akiParts[0][0] === 0x80) $out['aki'] = $akiParts[0][1];
        } elseif ($oid === '2.5.29.30') {
            if ($decoded[0] !== 0x30) return null;
            $nc = ['permitted' => null, 'excluded' => null, 'unsupported' => false];
            $ncParts = _aot_der_children($decoded[1]);
            if ($ncParts === null) return null;
            foreach ($ncParts as $part) {
                if ($part[0] !== 0xA0 && $part[0] !== 0xA1) return null;
                $parsed = _aot_x509_parse_general_subtrees($part[1]);
                if ($parsed === null) return null;
                $key = $part[0] === 0xA0 ? 'permitted' : 'excluded';
                $nc[$key] = $parsed['sets'];
                if ($parsed['unsupported']) $nc['unsupported'] = true;
            }
            if ($nc['permitted'] === null && $nc['excluded'] === null) return null;
            $out['name_constraints'] = $nc;
        } elseif ($oid === '2.5.29.19') {
            if ($decoded[0] !== 0x30) return null;
            $constraints = _aot_der_children($decoded[1]);
            if ($constraints === null || count($constraints) > 2) return null;
            $out['is_ca'] = false;
            if (isset($constraints[0])) {
                if ($constraints[0][0] === 0x01 && strlen($constraints[0][1]) === 1) {
                    $out['is_ca'] = ord($constraints[0][1]) !== 0;
                    if (isset($constraints[1])) {
                        if ($constraints[1][0] !== 0x02) return null;
                        $out['path_len'] = _aot_der_int_small($constraints[1][1]);
                    }
                } elseif ($constraints[0][0] === 0x02) {
                    $out['path_len'] = _aot_der_int_small($constraints[0][1]);
                } else {
                    return null;
                }
            }
        } elseif ($oid === '2.5.29.15') {
            if ($decoded[0] !== 0x03 || strlen($decoded[1]) < 2 ||
                ord($decoded[1][0]) > 7) return null;
            $bits = substr($decoded[1], 1);
            $out['key_usage'] = [
                'digital_signature' => (ord($bits[0]) & 0x80) !== 0,
                'key_cert_sign' => (ord($bits[0]) & 0x04) !== 0,
            ];
        } elseif ($oid === '2.5.29.37') {
            if ($decoded[0] !== 0x30) return null;
            $usages = _aot_der_children($decoded[1]);
            if ($usages === null) return null;
            foreach ($usages as $usage) {
                if ($usage[0] !== 0x06) return null;
                $out['eku'][] = _aot_der_oid_string($usage[1]);
            }
        } elseif ($oid === '2.5.29.31') {
            if ($decoded[0] !== 0x30) return null;
            $dps = _aot_der_children($decoded[1]);
            if ($dps === null) return null;
            foreach ($dps as $dp) {
                if ($dp[0] !== 0x30) continue;
                $dpParts = _aot_der_children($dp[1]);
                if ($dpParts === null || count($dpParts) < 1) continue;
                if ($dpParts[0][0] !== 0xA0) continue;
                $names = _aot_der_children($dpParts[0][1]);
                if ($names === null) continue;
                foreach ($names as $nm) {
                    if ($nm[0] === 0x86) $out['crl_urls'][] = $nm[1];
                }
            }
        } elseif ($oid === '1.3.6.1.5.5.7.1.1') {
            if ($decoded[0] !== 0x30) return null;
            $ads = _aot_der_children($decoded[1]);
            if ($ads === null) return null;
            foreach ($ads as $ad) {
                if ($ad[0] !== 0x30) continue;
                $parts = _aot_der_children($ad[1]);
                if ($parts === null || count($parts) < 2 || $parts[0][0] !== 0x06) continue;
                if (_aot_der_oid_string($parts[0][1]) === '1.3.6.1.5.5.7.48.1' && $parts[1][0] === 0x86) {
                    $out['ocsp_urls'][] = $parts[1][1];
                }
            }
        } elseif ($critical) {
            $out['unknown_critical'] = true;
        }
    }
    return $out;
}
function _aot_x509_dn_rdns($nameContent) {
    $rdns = _aot_der_children($nameContent);
    if ($rdns === null) return null;
    $out = [];
    $rn = count($rdns);
    for ($i = 0; $i < $rn; $i++) {
        if (($rdns[$i][0] & 0x1F) !== 0x11) return null;
        $items = _aot_der_children($rdns[$i][1]);
        if ($items === null || count($items) === 0) return null;
        $rdn = [];
        $in = count($items);
        for ($j = 0; $j < $in; $j++) {
            if (($items[$j][0] & 0x1F) !== 0x10) return null;
            $parts = _aot_der_children($items[$j][1]);
            if ($parts === null || count($parts) < 2) return null;
            if (($parts[0][0] & 0x1F) !== 0x06) return null;
            $rdn[] = [_aot_der_oid_string($parts[0][1]), $parts[1][0], $parts[1][1]];
        }
        $out[] = $rdn;
    }
    return $out;
}
function _aot_x509_dn_value_norm($tag, $value) {
    $strTags = [0x13, 0x14, 0x16, 0x1E, 0x0C, 0x12, 0x15, 0x1A, 0x1B];
    if (!in_array($tag, $strTags, true)) return $value;
    // LDAP caseIgnoreMatch: fold ASCII case, trim and collapse whitespace.
    $out = '';
    $pendingSpace = false;
    $len = strlen($value);
    for ($i = 0; $i < $len; $i++) {
        $ch = $value[$i];
        if ($ch === ' ' || $ch === "\t" || $ch === "\r" || $ch === "\n") {
            $pendingSpace = true;
            continue;
        }
        if ($pendingSpace && $out !== '') $out = $out . ' ';
        $pendingSpace = false;
        if ($ch >= 'A' && $ch <= 'Z') $ch = chr(ord($ch) + 32);
        $out = $out . $ch;
    }
    return $out;
}
function _aot_x509_dn_rdn_equal($a, $b) {
    if (count($a) !== count($b)) return false;
    $na = count($a);
    $used = [];
    for ($i = 0; $i < $na; $i++) $used[$i] = false;
    for ($i = 0; $i < $na; $i++) {
        $found = false;
        for ($j = 0; $j < $na; $j++) {
            if ($used[$j]) continue;
            if ($a[$i][0] === $b[$j][0] && $a[$i][1] === $b[$j][1] &&
                _aot_x509_dn_value_norm($a[$i][1], $a[$i][2]) === _aot_x509_dn_value_norm($b[$j][1], $b[$j][2])) {
                $used[$j] = true;
                $found = true;
                break;
            }
        }
        if (!$found) return false;
    }
    return true;
}
function _aot_x509_dn_prefix_matches($prefix, $dn) {
    if (!is_array($prefix) || !is_array($dn)) return false;
    $np = count($prefix);
    if ($np === 0 || count($dn) < $np) return false;
    for ($i = 0; $i < $np; $i++) {
        if (!_aot_x509_dn_rdn_equal($prefix[$i], $dn[$i])) return false;
    }
    return true;
}
function _aot_x509_parse_general_subtrees($content) {
    $sets = ['dns' => [], 'ip' => [], 'email' => [], 'dir' => []];
    $unsupported = false;
    $trees = _aot_der_children($content);
    if ($trees === null || count($trees) === 0) return null;
    foreach ($trees as $tree) {
        if ($tree[0] !== 0x30) return null;
        $parts = _aot_der_children($tree[1]);
        if ($parts === null || count($parts) < 1) return null;
        $base = $parts[0];
        if ($base[0] === 0x82) {
            $sets['dns'][] = strtolower($base[1]);
        } elseif ($base[0] === 0x87) {
            $half = intdiv(strlen($base[1]), 2);
            if ($half !== 4 && $half !== 8 && $half !== 16) return null;
            $sets['ip'][] = [substr($base[1], 0, $half), substr($base[1], $half, $half)];
        } elseif ($base[0] === 0x81) {
            $sets['email'][] = strtolower($base[1]);
        } elseif ($base[0] === 0xA4) {
            $inner = _aot_der_read($base[1], 0);
            if ($inner === null || $inner[0] !== 0x30 || $inner[2] !== strlen($base[1])) return null;
            $rdns = _aot_x509_dn_rdns($inner[1]);
            if ($rdns === null || count($rdns) === 0) return null;
            $sets['dir'][] = $rdns;
        } else {
            $unsupported = true;
        }
    }
    return ['sets' => $sets, 'unsupported' => $unsupported];
}
function _aot_x509_dns_constraint_allows($constraint, $name) {
    $c = strtolower(rtrim('' . $constraint, '.'));
    $n = strtolower(rtrim('' . $name, '.'));
    if ($c === '') return true;
    if ($n === '') return false;
    if (substr($c, 0, 1) === '.') {
        $suffix = substr($c, 1);
        return substr($n, -strlen('.' . $suffix)) === '.' . $suffix;
    }
    if ($n === $c) return true;
    return substr($n, -strlen('.' . $c)) === '.' . $c;
}
function _aot_x509_email_constraint_allows($constraint, $email) {
    $c = strtolower('' . $constraint);
    $e = strtolower('' . $email);
    if ($c === '') return true;
    $at = strrpos($e, '@');
    if ($at === false) return false;
    $host = substr($e, $at + 1);
    if (strpos($c, '@') !== false) return $e === $c;
    if (substr($c, 0, 1) === '.') {
        return substr($host, -strlen($c)) === $c;
    }
    return $host === $c;
}
function _aot_x509_ip_constraint_allows($addr, $mask, $ip) {
    if (strlen($ip) !== strlen($addr) || strlen($mask) !== strlen($addr)) return false;
    for ($i = 0; $i < strlen($ip); $i++) {
        if ((ord($ip[$i]) & ord($mask[$i])) !== (ord($addr[$i]) & ord($mask[$i]))) return false;
    }
    return true;
}
function _aot_x509_name_constraints_allows($nc, $ext) {
    if ($nc === null || !is_array($nc)) return true;
    if (!empty($nc['unsupported'])) return false;
    $dnsNames = isset($ext['san_dns']) ? $ext['san_dns'] : [];
    $ipNames = isset($ext['san_ip']) ? $ext['san_ip'] : [];
    $emailNames = isset($ext['san_email']) ? $ext['san_email'] : [];
    $dnNames = [];
    if (isset($ext['subject_rdns']) && is_array($ext['subject_rdns'])) $dnNames[] = $ext['subject_rdns'];
    if (isset($ext['san_dir']) && is_array($ext['san_dir'])) {
        foreach ($ext['san_dir'] as $d) $dnNames[] = $d;
    }
    if (isset($nc['permitted'])) {
        $p = $nc['permitted'];
        if (count($p['dns']) > 0) {
            foreach ($dnsNames as $name) {
                $ok = false;
                foreach ($p['dns'] as $c) {
                    if (_aot_x509_dns_constraint_allows($c, $name)) { $ok = true; break; }
                }
                if (!$ok) return false;
            }
        }
        if (count($p['ip']) > 0) {
            foreach ($ipNames as $ip) {
                $ok = false;
                foreach ($p['ip'] as $entry) {
                    if (_aot_x509_ip_constraint_allows($entry[0], $entry[1], $ip)) { $ok = true; break; }
                }
                if (!$ok) return false;
            }
        }
        if (count($p['email']) > 0) {
            foreach ($emailNames as $email) {
                $ok = false;
                foreach ($p['email'] as $c) {
                    if (_aot_x509_email_constraint_allows($c, $email)) { $ok = true; break; }
                }
                if (!$ok) return false;
            }
        }
        if (count($p['dir']) > 0) {
            foreach ($dnNames as $dn) {
                $ok = false;
                foreach ($p['dir'] as $prefix) {
                    if (_aot_x509_dn_prefix_matches($prefix, $dn)) { $ok = true; break; }
                }
                if (!$ok) return false;
            }
        }
    }
    if (isset($nc['excluded'])) {
        $x = $nc['excluded'];
        foreach ($dnsNames as $name) {
            foreach ($x['dns'] as $c) {
                if (_aot_x509_dns_constraint_allows($c, $name)) return false;
            }
        }
        foreach ($ipNames as $ip) {
            foreach ($x['ip'] as $entry) {
                if (_aot_x509_ip_constraint_allows($entry[0], $entry[1], $ip)) return false;
            }
        }
        foreach ($emailNames as $email) {
            foreach ($x['email'] as $c) {
                if (_aot_x509_email_constraint_allows($c, $email)) return false;
            }
        }
        foreach ($dnNames as $dn) {
            foreach ($x['dir'] as $prefix) {
                if (_aot_x509_dn_prefix_matches($prefix, $dn)) return false;
            }
        }
    }
    return true;
}
function _aot_x509_dns_match($pattern, $hostname) {
    $pattern = strtolower(rtrim('' . $pattern, '.'));
    $hostname = strtolower(rtrim('' . $hostname, '.'));
    if ($pattern === $hostname) return true;
    if (substr($pattern, 0, 2) !== '*.') return false;
    $suffix = substr($pattern, 2);
    if ($suffix === '' || substr($hostname, -strlen('.' . $suffix)) !== '.' . $suffix) return false;
    $prefix = substr($hostname, 0, strlen($hostname) - strlen('.' . $suffix));
    return $prefix !== '' && strpos($prefix, '.') === false;
}
function _aot_x509_hostname_matches($extensions, $hostname) {
    if (!is_array($extensions) || !is_string($hostname) || $hostname === '') return false;
    $hostname = rtrim($hostname, '.');
    if ($hostname === '' || filter_var($hostname, FILTER_VALIDATE_IP) !== false ||
        !_aot_tls13_valid_server_name($hostname)) return false;
    if (!isset($extensions['san_dns']) || !is_array($extensions['san_dns']) ||
        count($extensions['san_dns']) === 0) return false;
    foreach ($extensions['san_dns'] as $pattern) {
        if (_aot_x509_dns_match($pattern, $hostname)) return true;
    }
    return false;
}
function _aot_x509_ip_matches($extensions, $ipAddress) {
    if (!is_array($extensions) || !is_string($ipAddress) ||
        filter_var($ipAddress, FILTER_VALIDATE_IP) === false ||
        !isset($extensions['san_ip']) || !is_array($extensions['san_ip']) ||
        !function_exists('inet_pton')) return false;
    $packed = @inet_pton($ipAddress);
    if (!is_string($packed)) return false;
    foreach ($extensions['san_ip'] as $candidate) {
        if (is_string($candidate) && strlen($candidate) === strlen($packed) &&
            hash_equals($candidate, $packed)) return true;
    }
    return false;
}
function openssl_x509_check_host($certificate, $name, $flags = 0, &$peer_name = null) {
    $rec = _aot_x509_get($certificate);
    if ($rec === null || !is_string($name) || intval($flags) !== 0) return false;
    $peer_name = null;
    if (!_aot_x509_hostname_matches($rec['info']['extensions'], $name)) return 0;
    $peer_name = $name;
    return 1;
}
function openssl_x509_check_ip($certificate, $ip, $flags = 0) {
    $rec = _aot_x509_get($certificate);
    if ($rec === null || !is_string($ip) || intval($flags) !== 0) return false;
    return _aot_x509_ip_matches($rec['info']['extensions'], $ip) ? 1 : 0;
}
function _aot_x509_path_length_allows($pathLength, $subordinateCaCount) {
    if ($pathLength === null) return true;
    if (!is_int($pathLength) || $pathLength < 0 ||
        !is_int($subordinateCaCount) || $subordinateCaCount < 0) return false;
    return $subordinateCaCount <= $pathLength;
}
function _aot_x509_eku_allows_server_auth($eku) {
    if (!is_array($eku)) return false;
    return count($eku) === 0 ||
        in_array('1.3.6.1.5.5.7.3.1', $eku, true) ||
        in_array('2.5.29.37.0', $eku, true);
}
function _aot_x509_chain_eku_allows_server_auth($chain) {
    if (!is_array($chain) || count($chain) < 1) return false;
    foreach ($chain as $record) {
        if (!is_array($record) || !isset($record['info']['extensions']['eku']) ||
            !_aot_x509_eku_allows_server_auth($record['info']['extensions']['eku'])) return false;
    }
    return true;
}
function _aot_x509_eku_allows_client_auth($eku) {
    if (!is_array($eku)) return false;
    return count($eku) === 0 ||
        in_array('1.3.6.1.5.5.7.3.2', $eku, true) ||
        in_array('2.5.29.37.0', $eku, true);
}
function _aot_x509_chain_eku_allows_client_auth($chain) {
    if (!is_array($chain) || count($chain) < 1) return false;
    foreach ($chain as $record) {
        if (!is_array($record) || !isset($record['info']['extensions']['eku']) ||
            !_aot_x509_eku_allows_client_auth($record['info']['extensions']['eku'])) return false;
    }
    return true;
}
function _aot_x509_sig_cached($childPem, $parentPem) {
    static $cache = null;
    if ($cache === null) $cache = [];
    $key = hash('sha256', $childPem . $parentPem, true);
    if (isset($cache[$key])) return $cache[$key];
    $r = openssl_x509_verify($childPem, $parentPem);
    $cache[$key] = $r;
    return $r;
}
function _aot_x509_sig_allowed($sigAlg) {
    return $sigAlg === 7 || $sigAlg === 8 || $sigAlg === 9 ||
        $sigAlg === 10 || $sigAlg === 11 || $sigAlg === 12;
}
function _aot_x509_record_nc_ok($nc, $record) {
    $ext = $record['info']['extensions'];
    if (!_aot_x509_name_constraints_allows($nc, $ext)) return false;
    $hosts = isset($ext['san_dns']) ? $ext['san_dns'] : [];
    if (count($hosts) === 0 && isset($nc['permitted']['dns']) && count($nc['permitted']['dns']) > 0) {
        $cn = null;
        foreach ($record['info']['subject'] as $attr) {
            if ($attr[1] === 'CN' || $attr[0] === '2.5.4.3') { $cn = $attr[2]; break; }
        }
        if ($cn !== null && is_string($cn)) {
            $ok = false;
            foreach ($nc['permitted']['dns'] as $c) {
                if (_aot_x509_dns_constraint_allows($c, $cn)) { $ok = true; break; }
            }
            if (!$ok) return false;
        }
    }
    if (isset($nc['excluded']['dns'])) {
        foreach ($record['info']['subject'] as $attr) {
            if (($attr[1] === 'CN' || $attr[0] === '2.5.4.3') && is_string($attr[2])) {
                foreach ($nc['excluded']['dns'] as $c) {
                    if (_aot_x509_dns_constraint_allows($c, $attr[2])) return false;
                }
            }
        }
    }
    return true;
}
function _aot_x509_candidate_eligible($cand, $now) {
    $ci = $cand['info'];
    $ce = $ci['extensions'];
    if ($now < $ci['notBeforeTs'] || $now > $ci['notAfterTs']) return false;
    if (!empty($ce['unknown_critical'])) return false;
    if (!_aot_x509_sig_allowed($ci['sigAlg'])) return false;
    if (!_aot_x509_key_strong($ci)) return false;
    if ($ce['is_ca'] !== true) return false;
    $ku = $ce['key_usage'];
    if (is_array($ku) && empty($ku['key_cert_sign'])) return false;
    return _aot_x509_eku_allows_server_auth($ce['eku']) || _aot_x509_eku_allows_client_auth($ce['eku']);
}
function _aot_tls13_chain_dfs($child, $pool, $used, $pathSoFar, $depth, $subCaCount, $now, $verifyRevocation = false, $stapledOcsp = '') {
    if ($depth > 8) return false;
    $childInfo = $child['info'];
    $childExt = $childInfo['extensions'];
    $candidates = [];
    foreach ($pool as $idx => $entry) {
        $cand = $entry['record'];
        $ce = $cand['info']['extensions'];
        if ($cand['info']['subjectDer'] !== $childInfo['issuerDer']) continue;
        if (!_aot_x509_candidate_eligible($cand, $now)) continue;
        if (!_aot_x509_path_length_allows($ce['path_len'], $subCaCount)) continue;
        $score = 0;
        if ($childExt['aki'] !== null && $ce['ski'] !== null && $childExt['aki'] === $ce['ski']) $score = 2;
        if ($entry['anchor']) $score = $score + 1;
        $candidates[] = [$score, $idx, $entry];
    }
    for ($pass = 3; $pass >= 0; $pass--) {
        foreach ($candidates as $c) {
            if ($c[0] !== $pass) continue;
            $idx = $c[1];
            $entry = $c[2];
            if (isset($used[$idx])) continue;
            $cand = $entry['record'];
            $nc = $cand['info']['extensions']['name_constraints'];
            $ncOk = true;
            if ($nc !== null) {
                foreach ($pathSoFar as $lower) {
                    if (!_aot_x509_record_nc_ok($nc, $lower)) { $ncOk = false; break; }
                }
            }
            if (!$ncOk) continue;
            if (_aot_x509_sig_cached($child['pem'], $cand['pem']) !== 1) continue;
            if ($verifyRevocation) {
                $stapled = $depth === 0 ? $stapledOcsp : '';
                if (!_aot_tls13_check_revocation($child['pem'], $cand['pem'], $stapled, $now)) continue;
            }
            $path = [$cand];
            if ($entry['anchor']) return $path;
            $used[$idx] = true;
            $nextPath = $pathSoFar;
            $nextPath[] = $cand;
            $nextSub = $subCaCount;
            if ($depth >= 1 && $childInfo['subjectDer'] !== $childInfo['issuerDer']) $nextSub = $nextSub + 1;
            $rest = _aot_tls13_chain_dfs($cand, $pool, $used, $nextPath, $depth + 1, $nextSub, $now, $verifyRevocation, '');
            if ($rest !== false) return array_merge($path, $rest);
            unset($used[$idx]);
        }
    }
    return false;
}
function _aot_tls13_verify_der_signature($tbs, $sig, $sigOid, $issuerPem) {
    $pub = _aot_openssl_key_lookup($issuerPem, 'public');
    if ($pub === null || !is_string($tbs) || !is_string($sig)) return false;
    $alg = _aot_x509_sig_alg($sigOid);
    if ($alg === null) return false;
    $hash = _aot_x509_sig_hash($alg[3]);
    if ($hash === null) return false;
    if ($pub['key_type'] === 'ec') {
        return _aot_ecdsa_verify($tbs, $sig, $pub['point'], $pub['curve'], $hash);
    }
    $di = _aot_rsa_digestinfo($alg[3]);
    if ($di === null || $di[0] !== $hash) return false;
    $nbytes = strlen($pub['n']);
    if (strlen($sig) !== $nbytes || _aot_rsa_bytes_cmp($sig, $pub['n']) >= 0) return false;
    $digest = hash($hash, $tbs, true);
    if (!is_string($digest)) return false;
    $expected = _aot_rsa_pad_type1($di[1] . $digest, $nbytes);
    if ($expected === null) return false;
    return _aot_rsa_powmod($sig, $pub['e'], $pub['n'], $nbytes) === $expected;
}
function _aot_tls13_parse_crl($data) {
    if (!is_string($data)) return false;
    $der = '';
    if (strpos($data, '-----BEGIN ') !== false) {
        $rest = $data;
        for ($i = 0; $i < 8; $i++) {
            $p = _aot_pem_decode($rest);
            if ($p === null) break;
            if ($p[0] === 'X509 CRL' || $p[0] === 'CRL') { $der = $p[1]; break; }
            $end = strpos($rest, '-----END ' . $p[0] . '-----');
            if ($end === false) break;
            $rest = substr($rest, $end + strlen('-----END ' . $p[0] . '-----'));
        }
    } else {
        $der = $data;
    }
    if ($der === '') return false;
    $top = _aot_der_read($der, 0);
    if ($top === null || $top[0] !== 0x30 || $top[2] !== strlen($der)) return false;
    $kids = _aot_der_children($top[1]);
    if ($kids === null || count($kids) < 3 || $kids[0][0] !== 0x30 ||
        $kids[1][0] !== 0x30 || $kids[2][0] !== 0x03) return false;
    $tbsDer = _aot_der_tlv(0x30, $kids[0][1]);
    $tbs = _aot_der_children($kids[0][1]);
    if ($tbs === null) return false;
    $pos = 0;
    if ($pos < count($tbs) && $tbs[$pos][0] === 0x02) $pos++;
    if ($pos + 3 >= count($tbs) || $tbs[$pos][0] !== 0x30 || $tbs[$pos + 1][0] !== 0x30) return false;
    $sigOid = _aot_der_alg_oid($tbs[$pos][1]);
    $issuerDer = $tbs[$pos + 1][1];
    $nb = _aot_x509_time($tbs[$pos + 2][0], $tbs[$pos + 2][1]);
    if ($sigOid === null || $nb === null) return false;
    $pos += 3;
    $naTs = 0;
    if ($pos < count($tbs) && ($tbs[$pos][0] === 0x17 || $tbs[$pos][0] === 0x18)) {
        $na = _aot_x509_time($tbs[$pos][0], $tbs[$pos][1]);
        if ($na === null) return false;
        $naTs = $na[1];
        $pos++;
    }
    $revoked = [];
    if ($pos < count($tbs) && $tbs[$pos][0] === 0x30) {
        $entries = _aot_der_children($tbs[$pos][1]);
        if ($entries === null) return false;
        foreach ($entries as $entry) {
            if ($entry[0] !== 0x30) return false;
            $fields = _aot_der_children($entry[1]);
            if ($fields === null || count($fields) < 2 || $fields[0][0] !== 0x02) return false;
            $revoked[bin2hex(_aot_rsa_clean_int($fields[0][1]))] = true;
        }
        $pos++;
    }
    if ($pos < count($tbs) && $tbs[$pos][0] === 0xA0) {
        $extWrap = _aot_der_read($tbs[$pos][1], 0);
        if ($extWrap !== null && $extWrap[0] === 0x30) {
            $exts = _aot_der_children($extWrap[1]);
            if ($exts !== null) {
                foreach ($exts as $ext) {
                    if ($ext[0] !== 0x30) continue;
                    $parts = _aot_der_children($ext[1]);
                    if ($parts === null || count($parts) < 2 || $parts[0][0] !== 0x06) continue;
                    // CRLNumber extension (2.5.29.20) must be parseable if critical.
                }
            }
        }
    }
    $sigBit = $kids[2][1];
    if (strlen($sigBit) < 2 || ord($sigBit[0]) !== 0) return false;
    $outerOid = _aot_der_alg_oid($kids[1][1]);
    if ($outerOid !== $sigOid) return false;
    return ['issuerDer' => $issuerDer, 'thisUpdateTs' => $nb[1], 'nextUpdateTs' => $naTs,
        'revoked' => $revoked, 'sigOid' => $sigOid, 'tbsDer' => $tbsDer,
        'sig' => substr($sigBit, 1)];
}
function _aot_tls13_verify_crl($crl, $issuerPem, $now) {
    if (!is_array($crl)) return false;
    $issuer = _aot_x509_get($issuerPem);
    if ($issuer === null) return false;
    if ($crl['issuerDer'] !== $issuer['info']['subjectDer']) return false;
    if ($now < $crl['thisUpdateTs']) return false;
    if ($crl['nextUpdateTs'] > 0 && $now > $crl['nextUpdateTs']) return false;
    return _aot_tls13_verify_der_signature($crl['tbsDer'], $crl['sig'], $crl['sigOid'], $issuerPem);
}
function _aot_tls13_cert_spki_key_hash($certPem) {
    $rec = _aot_x509_get($certPem);
    if ($rec === null) return false;
    $top = _aot_der_read($rec['der'], 0);
    $kids = $top === null ? null : _aot_der_children($top[1]);
    if ($kids === null || count($kids) < 3) return false;
    $tbs = _aot_der_children($kids[0][1]);
    if ($tbs === null) return false;
    for ($i = 0; $i < count($tbs); $i++) {
        if ($tbs[$i][0] !== 0x30) continue;
        $spki = _aot_der_children($tbs[$i][1]);
        if ($spki === null || count($spki) < 2 || $spki[0][0] !== 0x30 || $spki[1][0] !== 0x03) continue;
        $bit = $spki[1][1];
        if (strlen($bit) < 2 || ord($bit[0]) !== 0) return false;
        return sha1(substr($bit, 1), true);
    }
    return false;
}
function _aot_tls13_build_ocsp_request($certPem, $issuerPem) {
    $cert = _aot_x509_get($certPem);
    $issuer = _aot_x509_get($issuerPem);
    if ($cert === null || $issuer === null) return false;
    $keyHash = _aot_tls13_cert_spki_key_hash($issuerPem);
    if ($keyHash === false) return false;
    $hashAlg = "\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00"; // id-sha1
    $certId = _aot_der_tlv(0x30, $hashAlg .
        _aot_der_tlv(0x04, sha1(_aot_der_tlv(0x30, $issuer['info']['subjectDer']), true)) .
        _aot_der_tlv(0x04, $keyHash) .
        _aot_der_tlv(0x02, $cert['info']['serial']));
    $request = _aot_der_tlv(0x30, $certId);
    $tbs = _aot_der_tlv(0x30, "\xa0\x03\x02\x01\x00" . $request);
    return _aot_der_tlv(0x30, $tbs);
}
function _aot_tls13_check_ocsp_response($data, $certPem, $issuerPem, $now) {
    if (!is_string($data) || $data === '') return false;
    $der = '';
    if (strpos($data, '-----BEGIN ') !== false) {
        $p = _aot_pem_decode($data);
        if ($p === null || $p[0] !== 'OCSP RESPONSE') return false;
        $der = $p[1];
    } else {
        $der = $data;
    }
    $top = _aot_der_read($der, 0);
    if ($top === null || $top[0] !== 0x30 || $top[2] !== strlen($der)) return false;
    $kids = _aot_der_children($top[1]);
    if ($kids === null || count($kids) < 2 || $kids[0][0] !== 0x0A ||
        ord($kids[0][1]) !== 0 || $kids[1][0] !== 0xA0) return false;
    $body = _aot_der_read($kids[1][1], 0);
    if ($body === null || $body[0] !== 0x30) return false;
    $bb = _aot_der_children($body[1]);
    if ($bb === null || count($bb) < 2 || $bb[0][0] !== 0x06 || $bb[1][0] !== 0x04) return false;
    if (_aot_der_oid_string($bb[0][1]) !== '1.3.6.1.5.5.7.48.1.1') return false;
    $basic = _aot_der_read($bb[1][1], 0);
    if ($basic === null || $basic[0] !== 0x30 || $basic[2] !== strlen($bb[1][1])) return false;
    $parts = _aot_der_children($basic[1]);
    if ($parts === null || count($parts) < 3 || $parts[0][0] !== 0x30 ||
        $parts[1][0] !== 0x30 || $parts[2][0] !== 0x03) return false;
    $sigBit = $parts[2][1];
    if (strlen($sigBit) < 2 || ord($sigBit[0]) !== 0) return false;
    $respData = _aot_der_children($parts[0][1]);
    if ($respData === null) return false;
    $pos = 0;
    if ($pos < count($respData) && $respData[$pos][0] === 0xA0) $pos++; // version
    if ($pos < count($respData) && ($respData[$pos][0] === 0xA1 || $respData[$pos][0] === 0x04 ||
        $respData[$pos][0] === 0x30)) $pos++; // responderID
    if ($pos + 1 >= count($respData) || $respData[$pos][0] !== 0x18) return false; // producedAt
    $pos++;
    if ($pos >= count($respData) || $respData[$pos][0] !== 0x30) return false;
    $responses = _aot_der_children($respData[$pos][1]);
    if ($responses === null || count($responses) < 1 || $responses[0][0] !== 0x30) return false;
    $single = _aot_der_children($responses[0][1]);
    if ($single === null || count($single) < 3 || $single[0][0] !== 0x30) return false;
    $certId = _aot_der_children($single[0][1]);
    if ($certId === null || count($certId) < 4 || $certId[1][0] !== 0x04 ||
        $certId[2][0] !== 0x04 || $certId[3][0] !== 0x02) return false;
    $cert = _aot_x509_get($certPem);
    $issuer = _aot_x509_get($issuerPem);
    $keyHash = _aot_tls13_cert_spki_key_hash($issuerPem);
    if ($cert === null || $issuer === null || $keyHash === false) return false;
    if ($certId[1][1] !== sha1(_aot_der_tlv(0x30, $issuer['info']['subjectDer']), true) ||
        $certId[2][1] !== $keyHash ||
        _aot_rsa_clean_int($certId[3][1]) !== _aot_rsa_clean_int($cert['info']['serial'])) return false;
    $statusTag = $single[1][0];
    if ($statusTag === 0x80) { // good
        // ok
    } elseif ($statusTag === 0xA1) { // revoked
        return false;
    } else {
        return false; // unknown
    }
    $thisUpdate = _aot_x509_time($single[2][0], $single[2][1]);
    if ($thisUpdate === null || $now < $thisUpdate[1] - 300) return false;
    if (isset($single[3]) && ($single[3][0] === 0x17 || $single[3][0] === 0x18)) {
        $next = _aot_x509_time($single[3][0], $single[3][1]);
        if ($next === null || $now > $next[1]) return false;
    }
    $sigOid = _aot_der_alg_oid($parts[1][1]);
    if ($sigOid === null) return false;
    $signer = $issuerPem;
    if (!_aot_tls13_verify_der_signature(_aot_der_tlv(0x30, $parts[0][1]), substr($sigBit, 1), $sigOid, $signer)) {
        if (count($parts) > 3 && $parts[3][0] === 0xA0) {
            $embedded = _aot_der_children($parts[3][1]);
            if ($embedded !== null && count($embedded) > 0) {
                $cand = "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode(_aot_der_tlv(0x30, $embedded[0][1])), 64, "\n") . "-----END CERTIFICATE-----\n";
                $rec = _aot_x509_get($cand);
                if ($rec !== null && in_array('1.3.6.1.5.5.7.3.9', $rec['info']['extensions']['eku'], true) &&
                    _aot_tls13_verify_der_signature(_aot_der_tlv(0x30, $parts[0][1]), substr($sigBit, 1), $sigOid, $cand)) {
                    return _aot_x509_sig_cached($cand, $issuerPem) === 1;
                }
            }
        }
        return false;
    }
    return true;
}
function _aot_tls13_fetch_url($url) {
    if (!is_string($url) || strncmp($url, 'http://', 7) !== 0) return false;
    $res = Http::request('GET', $url, [], '', ['timeoutMs' => 5000]);
    if (is_array($res) && $res['error'] === '' && $res['status'] === 200) return $res['body'];
    return false;
}
function _aot_tls13_check_revocation($certPem, $issuerPem, $stapled, $now) {
    $cert = _aot_x509_get($certPem);
    if ($cert === null) return false;
    $ext = $cert['info']['extensions'];
    if (is_string($stapled) && $stapled !== '') {
        if (_aot_tls13_check_ocsp_response($stapled, $certPem, $issuerPem, $now)) return true;
        return false; // stapled response is authoritative; do not bypass it
    }
    if (count($ext['ocsp_urls']) > 0) {
        $req = _aot_tls13_build_ocsp_request($certPem, $issuerPem);
        if ($req !== false) {
            $url = $ext['ocsp_urls'][0];
            $sep = strpos($url, '?') === false ? '/' : '&';
            $resp = _aot_tls13_fetch_url($url . $sep . rawurlencode(base64_encode($req)));
            if ($resp !== false && _aot_tls13_check_ocsp_response($resp, $certPem, $issuerPem, $now)) return true;
        }
    }
    if (count($ext['crl_urls']) > 0) {
        $crlData = _aot_tls13_fetch_url($ext['crl_urls'][0]);
        if ($crlData !== false) {
            $crl = _aot_tls13_parse_crl($crlData);
            if ($crl !== false && _aot_tls13_verify_crl($crl, $issuerPem, $now)) {
                $serial = bin2hex($cert['info']['serial']);
                return !isset($crl['revoked'][$serial]);
            }
        }
    }
    return false;
}
function _aot_tls13_verify_certificate_chain($certificates, $trustAnchors, $hostname, $now = null, $checkHostname = true, $ekuPurpose = 'serverAuth', $verifyRevocation = false, $stapledOcsp = '') {
    if (!is_array($certificates) || count($certificates) < 1 ||
        !is_array($trustAnchors) || count($trustAnchors) < 1 ||
        !is_string($hostname) || ($checkHostname && $hostname === '')) return false;
    $now = $now === null ? time() : $now;
    if (!is_int($now) && !is_float($now)) return false;
    $presented = [];
    $seenDer = [];
    foreach ($certificates as $certificate) {
        $record = _aot_x509_get($certificate);
        if ($record === null) return false;
        $info = $record['info'];
        if ($now < $info['notBeforeTs'] || $now > $info['notAfterTs'] ||
            !isset($info['extensions']) || !empty($info['extensions']['unknown_critical']) ||
            !_aot_x509_sig_allowed($info['sigAlg']) ||
            !_aot_x509_key_strong($info)) return false;
        if (!isset($seenDer[$record['der']])) {
            $seenDer[$record['der']] = true;
            $presented[] = $record;
        }
    }
    $leaf = $presented[0];
    if ($ekuPurpose === 'clientAuth') {
        if (!_aot_x509_chain_eku_allows_client_auth($presented)) return false;
    } elseif (!_aot_x509_chain_eku_allows_server_auth($presented)) return false;
    if ($leaf['info']['extensions']['is_ca'] === true) return false;
    if ($checkHostname) {
        if (filter_var($hostname, FILTER_VALIDATE_IP) !== false) {
            if (!_aot_x509_ip_matches($leaf['info']['extensions'], $hostname)) return false;
        } elseif (!_aot_x509_hostname_matches($leaf['info']['extensions'], $hostname)) {
            return false;
        }
    }
    $leafUsage = $leaf['info']['extensions']['key_usage'];
    if (is_array($leafUsage) && empty($leafUsage['digital_signature'])) return false;
    $pool = [];
    foreach ($trustAnchors as $anchor) {
        $record = _aot_x509_get($anchor);
        if ($record === null || $now < $record['info']['notBeforeTs'] ||
            $now > $record['info']['notAfterTs'] ||
            !empty($record['info']['extensions']['unknown_critical'])) return false;
        $pool[] = ['record' => $record, 'anchor' => true];
    }
    $anchorDers = [];
    foreach ($pool as $e) $anchorDers[$e['record']['der']] = true;
    for ($i = 1; $i < count($presented); $i++) {
        if (isset($anchorDers[$presented[$i]['der']])) continue;
        $pool[] = ['record' => $presented[$i], 'anchor' => false];
    }
    $path = [$leaf];
    $found = _aot_tls13_chain_dfs($leaf, $pool, [], $path, 0, 0, $now, $verifyRevocation, $stapledOcsp);
    return $found !== false;
}

function _aot_x509_get($certificate) {
    if (is_int($certificate)) {
        $r = _aot_fs_op(1, $certificate);
        if (!is_array($r) || !empty($r['freed']) || !isset($r['kind']) || $r['kind'] !== 'x509') return null;
        return $r;
    }
    if (!is_string($certificate)) return null;
    $p = _aot_pem_decode($certificate);
    if ($p === null) return null;
    if ($p[0] !== 'CERTIFICATE' && $p[0] !== 'X509 CERTIFICATE' && $p[0] !== 'TRUSTED CERTIFICATE') return null;
    $info = _aot_x509_analyze($p[1]);
    if ($info === null) return null;
    $pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($p[1]), 64, "\n") . "-----END CERTIFICATE-----\n";
    return ['kind' => 'x509', 'der' => $p[1], 'pem' => $pem, 'info' => $info, 'freed' => false];
}
function _aot_openssl_key_lookup($key, $kind) {
    if (is_int($key)) return _aot_pkey_get($key, $kind);
    if (is_string($key)) {
        $h = $kind === 'public' ? openssl_pkey_get_public($key) : openssl_pkey_get_private($key);
        if ($h === false) return null;
        return _aot_pkey_get($h, $kind);
    }
    return null;
}
function openssl_x509_read($certificate) {
    if (is_int($certificate)) {
        $r = _aot_x509_get($certificate);
        return $r === null ? false : $certificate;
    }
    if (!is_string($certificate)) return false;
    $rec = _aot_x509_get($certificate);
    if ($rec === null) return false;
    return _aot_fs_op(0, $rec);
}
function openssl_x509_free($certificate) {
    if (is_int($certificate)) {
        $r = _aot_fs_op(1, $certificate);
        if (is_array($r) && isset($r['kind']) && $r['kind'] === 'x509') {
            $r['freed'] = true;
            _aot_fs_op(2, [$certificate, $r]);
        }
    }
    return null;
}
function openssl_x509_export($certificate, &$output, $no_text = true) {
    $rec = _aot_x509_get($certificate);
    if ($rec === null) return false;
    $output = $rec['pem'];
    return true;
}
function openssl_x509_export_to_file($certificate, $output_filename, $no_text = true) {
    $rec = _aot_x509_get($certificate);
    if ($rec === null) return false;
    return file_put_contents('' . $output_filename, $rec['pem']) !== false;
}
function openssl_x509_fingerprint($certificate, $digest_algo = 'sha1', $raw_output = false) {
    $rec = _aot_x509_get($certificate);
    if ($rec === null) return false;
    $algo = strtolower((string) $digest_algo);
    if ($algo !== 'md5' && $algo !== 'sha1' && $algo !== 'sha256') return false;
    return hash($algo, $rec['der'], $raw_output);
}
function openssl_x509_parse($certificate, $short_names = true) {
    $rec = _aot_x509_get($certificate);
    if ($rec === null) return false;
    $info = $rec['info'];
    $short = $short_names ? true : false;
    $ser = _aot_x509_serial_strings($info['serial']);
    $out = [];
    $out['name'] = _aot_x509_name_line($info['subject']);
    $out['subject'] = _aot_x509_name_array($info['subject'], $short);
    $out['issuer'] = _aot_x509_name_array($info['issuer'], $short);
    $out['version'] = $info['version'];
    $out['serialNumber'] = $ser[0];
    $out['serialNumberHex'] = $ser[1];
    $out['validFrom'] = $info['notBefore'];
    $out['validTo'] = $info['notAfter'];
    $out['validFrom_time_t'] = $info['notBeforeTs'];
    $out['validTo_time_t'] = $info['notAfterTs'];
    $out['signatureTypeSN'] = $info['sigSn'];
    $out['signatureTypeLN'] = $info['sigLn'];
    $out['signatureTypeNID'] = $info['sigNid'];
    return $out;
}
function openssl_x509_check_private_key($certificate, $private_key) {
    $rec = _aot_x509_get($certificate);
    if ($rec === null) return false;
    $key = _aot_openssl_key_lookup($private_key, 'private');
    if ($key === null) return false;
    if ($rec['info']['key_type'] === 'ec' || $key['key_type'] === 'ec') {
        return $rec['info']['key_type'] === 'ec' && $key['key_type'] === 'ec' &&
            $rec['info']['ec_curve'] === $key['curve'] && $rec['info']['ec_point'] === $key['point'];
    }
    if ($rec['info']['n'] === $key['n'] && $rec['info']['e'] === $key['e']) return true;
    return false;
}
function openssl_x509_verify($certificate, $public_key) {
    $rec = _aot_x509_get($certificate);
    if ($rec === null) return -1;
    $pub = _aot_openssl_key_lookup($public_key, 'public');
    if ($pub === null) return -1;
    $info = $rec['info'];
    if ($pub['key_type'] === 'ec' || $info['key_type'] === 'ec') {
        if ($pub['key_type'] !== 'ec' || $info['key_type'] !== 'ec' ||
            ($info['sigAlg'] !== 10 && $info['sigAlg'] !== 11 && $info['sigAlg'] !== 12)) return 0;
        $hash = _aot_x509_sig_hash($info['sigAlg']);
        return _aot_ecdsa_verify($info['tbsDer'], $info['sig'], $pub['point'], $pub['curve'], $hash) ? 1 : 0;
    }
    $di = _aot_rsa_digestinfo($info['sigAlg']);
    if ($di === null) return -1;
    $nbytes = strlen($pub['n']);
    $digest = hash($di[0], $info['tbsDer'], true);
    if (!is_string($digest)) return -1;
    $expected = _aot_rsa_pad_type1($di[1] . $digest, $nbytes);
    if ($expected === null) return 0;
    $sig = $info['sig'];
    if (strlen($sig) !== $nbytes) return 0;
    if (_aot_rsa_bytes_cmp($sig, $pub['n']) >= 0) return 0;
    $em = _aot_rsa_powmod($sig, $pub['e'], $pub['n'], $nbytes);
    if ($em === $expected) return 1;
    return 0;
}
function _aot_csr_parse($csr) {
    if (!is_string($csr)) return null;
    $p = _aot_pem_decode($csr);
    if ($p === null) return null;
    if ($p[0] !== 'CERTIFICATE REQUEST' && $p[0] !== 'NEW CERTIFICATE REQUEST') return null;
    $der = $p[1];
    $top = _aot_der_read($der, 0);
    if ($top === null || $top[0] !== 0x30) return null;
    $kids = _aot_der_children($top[1]);
    if ($kids === null || count($kids) < 2) return null;
    if ($kids[0][0] !== 0x30) return null;
    $info = _aot_der_children($kids[0][1]);
    if ($info === null || count($info) < 3) return null;
    if ($info[0][0] !== 0x02 || $info[1][0] !== 0x30 || $info[2][0] !== 0x30) return null;
    $subject = _aot_x509_name_attrs($info[1][1]);
    if ($subject === null) return null;
    $spki = _aot_der_tlv(0x30, $info[2][1]);
    $pub = _aot_rsa_parse_spki($spki);
    if ($pub === null) return null;
    return ['subject' => $subject, 'n' => $pub['n'], 'e' => $pub['e']];
}
function openssl_csr_get_subject($csr, $short_names = true) {
    $info = _aot_csr_parse($csr);
    if ($info === null) return false;
    return _aot_x509_name_array($info['subject'], $short_names ? true : false);
}
function openssl_csr_get_public_key($csr, $short_names = true) {
    $info = _aot_csr_parse($csr);
    if ($info === null) return false;
    $rec = _aot_rsa_make_public(['n' => $info['n'], 'e' => $info['e']]);
    if ($rec === null) return false;
    return _aot_fs_op(0, $rec);
}

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// XMLWriter procedural API (libxml2-compatible subset).
// ---------------------------------------------------------------------------
function _aot_xw_get($w) {
    $st = _aot_fs_op(1, intval($w));
    if (!is_array($st) || empty($st['xw'])) return null;
    return $st;
}
function _aot_xw_put($w, $st) {
    _aot_fs_op(2, [intval($w), $st]);
    return true;
}
function _aot_xw_esc($s) {
    $out = '' . $s;
    $out = str_replace('&', '&amp;', $out);
    $out = str_replace('<', '&lt;', $out);
    $out = str_replace('>', '&gt;', $out);
    $out = str_replace('"', '&quot;', $out);
    return $out;
}
function _aot_xw_indent($st, $depth) {
    $out = "\n";
    $i = 0;
    while ($i < $depth) {
        $out = $out . $st['istr'];
        $i = $i + 1;
    }
    return $out;
}
function _aot_xw_starttag($st) {
    $n = count($st['stack']);
    if ($n > 0 && !$st['stack'][$n - 1]['closed']) {
        $st['buf'] = $st['buf'] . $st['pend'] . $st['stack'][$n - 1]['nsDecls'] . '>';
        $st['pend'] = '';
        $st['stack'][$n - 1]['closed'] = true;
    }
    return $st;
}
function _aot_xw_open_tag($st, $qname, $nsDecls) {
    $n = count($st['stack']);
    if ($n > 0) {
        $st = _aot_xw_starttag($st);
        $n = count($st['stack']);
        if ($st['indent']) {
            if ($st['stack'][$n - 1]['hasText']) {
                $st['buf'] = $st['buf'] . ' ';
            } else {
                $st['buf'] = $st['buf'] . _aot_xw_indent($st, $n);
            }
        }
        $st['stack'][$n - 1]['hasChild'] = true;
    }
    $st['pend'] = '<' . $qname;
    $st['stack'][] = ['name' => $qname, 'closed' => false,
        'hasChild' => false, 'hasText' => false, 'full' => false, 'nsDecls' => $nsDecls];
    return $st;
}
function _aot_xw_close_elem($st, $full) {
    $n = count($st['stack']);
    if ($n <= 0) return $st;
    $fr = $st['stack'][$n - 1];
    if (!$fr['closed'] && !$fr['hasChild'] && !$fr['hasText'] && !$full) {
        $st['buf'] = $st['buf'] . $st['pend'] . $fr['nsDecls'] . '/>';
        $st['pend'] = '';
        if ($st['indent'] && $n === 1) $st['buf'] = $st['buf'] . "\n";
        array_pop($st['stack']);
        return $st;
    }
    if (!$fr['closed']) {
        $st['buf'] = $st['buf'] . $st['pend'] . $fr['nsDecls'] . '>';
        $st['pend'] = '';
        $fr['closed'] = true;
    }
    if ($st['indent'] && $fr['hasChild']) {
        $st['buf'] = $st['buf'] . _aot_xw_indent($st, $n - 1);
    }
    $st['buf'] = $st['buf'] . '</' . $fr['name'] . '>';
    if ($st['indent'] && $n === 1) {
        $st['buf'] = $st['buf'] . "\n";
    }
    array_pop($st['stack']);
    return $st;
}
function xmlwriter_open_memory() {
    $st = ['xw' => true, 'buf' => '', 'indent' => false, 'istr' => ' ', 'uri' => '',
        'stack' => [], 'pend' => '', 'mode' => 0, 'attrName' => '', 'attrBuf' => '',
        'piTarget' => '', 'piData' => '', 'entityBuf' => '', 'entityParam' => false];
    return _aot_fs_op(0, $st);
}
function xmlwriter_open_uri($uri) {
    $u = '' . $uri;
    if (strncmp($u, 'file://', 7) === 0) $u = substr($u, 7);
    if ($u === '') return false;
    if (@file_put_contents($u, '') === false) return false;
    $st = ['xw' => true, 'buf' => '', 'indent' => false, 'istr' => ' ', 'uri' => $u,
        'stack' => [], 'pend' => '', 'mode' => 0, 'attrName' => '', 'attrBuf' => '',
        'piTarget' => '', 'piData' => '', 'entityBuf' => '', 'entityParam' => false];
    return _aot_fs_op(0, $st);
}
function xmlwriter_set_indent($w, $enable) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st['indent'] = $enable ? true : false;
    return _aot_xw_put($w, $st);
}
function xmlwriter_set_indent_string($w, $indent) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st['istr'] = '' . $indent;
    return _aot_xw_put($w, $st);
}
function xmlwriter_start_document($w, $version = '1.0', $encoding = null, $standalone = null) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    if ($encoding !== null && $encoding === '') return false;
    $s = '<?xml version="' . ('' . $version) . '"';
    if ($encoding !== null) $s = $s . ' encoding="' . ('' . $encoding) . '"';
    if ($standalone !== null) {
        $sv = is_string($standalone) ? (strtolower($standalone) === 'no' ? 'no' : 'yes') : ($standalone ? 'yes' : 'no');
        $s = $s . ' standalone="' . $sv . '"';
    }
    $st['buf'] = $st['buf'] . $s . "?>\n";
    return _aot_xw_put($w, $st);
}
function xmlwriter_end_document($w) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    if (!$st['indent']) $st['buf'] = $st['buf'] . "\n";
    return _aot_xw_put($w, $st);
}
function xmlwriter_start_element($w, $name) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st = _aot_xw_open_tag($st, '' . $name, '');
    return _aot_xw_put($w, $st);
}
function xmlwriter_start_element_ns($w, $prefix, $name, $uri) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $q = ($prefix !== null && $prefix !== '') ? ('' . $prefix . ':' . $name) : ('' . $name);
    $decls = '';
    if ($uri !== null && $uri !== '') {
        if ($prefix !== null && $prefix !== '') {
            $decls = ' xmlns:' . $prefix . '="' . _aot_xw_esc($uri) . '"';
        } else {
            $decls = ' xmlns="' . _aot_xw_esc($uri) . '"';
        }
    }
    $st = _aot_xw_open_tag($st, $q, $decls);
    return _aot_xw_put($w, $st);
}
function xmlwriter_end_element($w) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    if ($st['mode'] === 1) {
        $st['pend'] = $st['pend'] . ' ' . $st['attrName'] . '="' . _aot_xw_esc($st['attrBuf']) . '"';
        $st['mode'] = 0;
    } elseif ($st['mode'] === 2) {
        $st['buf'] = $st['buf'] . ']]>';
        $st['mode'] = 0;
    } elseif ($st['mode'] === 3) {
        $st['buf'] = $st['buf'] . '-->';
        $st['mode'] = 0;
    } elseif ($st['mode'] === 4) {
        $st['buf'] = $st['buf'] . '?>';
        $st['mode'] = 0;
    } elseif ($st['mode'] === 5 || $st['mode'] === 6) {
        if ($st['attrBuf'] !== '') $st['buf'] = $st['buf'] . ' ' . $st['attrBuf'];
        $st['buf'] = $st['buf'] . '>';
        $st['mode'] = 0;
    } elseif ($st['mode'] === 7) {
        if ($st['entityBuf'] !== '') $st['buf'] = $st['buf'] . ' "' . $st['entityBuf'] . '"';
        $st['buf'] = $st['buf'] . '>';
        $st['mode'] = 0;
    }
    $st = _aot_xw_close_elem($st, false);
    return _aot_xw_put($w, $st);
}
function xmlwriter_full_end_element($w) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st = _aot_xw_close_elem($st, true);
    return _aot_xw_put($w, $st);
}
function xmlwriter_write_attribute($w, $name, $value) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st['pend'] = $st['pend'] . ' ' . $name . '="' . _aot_xw_esc($value) . '"';
    return _aot_xw_put($w, $st);
}
function xmlwriter_start_attribute($w, $name) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st['mode'] = 1;
    $st['attrName'] = '' . $name;
    $st['attrBuf'] = '';
    return _aot_xw_put($w, $st);
}
function xmlwriter_end_attribute($w) {
    $st = _aot_xw_get($w);
    if ($st === null || $st['mode'] !== 1) return false;
    $st['pend'] = $st['pend'] . ' ' . $st['attrName'] . '="' . _aot_xw_esc($st['attrBuf']) . '"';
    $st['mode'] = 0;
    return _aot_xw_put($w, $st);
}
function xmlwriter_write_attribute_ns($w, $prefix, $name, $uri, $value) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $q = ($prefix !== null && $prefix !== '') ? ('' . $prefix . ':' . $name) : ('' . $name);
    $s = ' ' . $q . '="' . _aot_xw_esc($value) . '"';
    if ($uri !== null && $uri !== '') {
        if ($prefix !== null && $prefix !== '') {
            $s = $s . ' xmlns:' . $prefix . '="' . _aot_xw_esc($uri) . '"';
        } else {
            $s = $s . ' xmlns="' . _aot_xw_esc($uri) . '"';
        }
    }
    $st['pend'] = $st['pend'] . $s;
    return _aot_xw_put($w, $st);
}
function xmlwriter_text($w, $content) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $s = '' . $content;
    if ($st['mode'] === 1) {
        $st['attrBuf'] = $st['attrBuf'] . $s;
    } elseif ($st['mode'] === 5 || $st['mode'] === 6) {
        $st['attrBuf'] = $st['attrBuf'] . $s;
    } elseif ($st['mode'] === 2 || $st['mode'] === 3) {
        $st['buf'] = $st['buf'] . $s;
    } elseif ($st['mode'] === 4) {
        if ($st['piData'] === '') $st['piData'] = ' ' . $s;
        else $st['piData'] = $st['piData'] . $s;
    } elseif ($st['mode'] === 7) {
        $st['entityBuf'] = $st['entityBuf'] . $s;
    } else {
        $st = _aot_xw_starttag($st);
        $st['buf'] = $st['buf'] . _aot_xw_esc($s);
        $n = count($st['stack']);
        if ($n > 0) $st['stack'][$n - 1]['hasText'] = true;
    }
    return _aot_xw_put($w, $st);
}
function xmlwriter_write_raw($w, $content) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st = _aot_xw_starttag($st);
    $st['buf'] = $st['buf'] . ('' . $content);
    $n = count($st['stack']);
    if ($n > 0) $st['stack'][$n - 1]['hasText'] = true;
    return _aot_xw_put($w, $st);
}
function xmlwriter_write_cdata($w, $content) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st = _aot_xw_starttag($st);
    $st['buf'] = $st['buf'] . '<![CDATA[' . ('' . $content) . ']]>';
    $n = count($st['stack']);
    if ($n > 0) $st['stack'][$n - 1]['hasText'] = true;
    return _aot_xw_put($w, $st);
}
function xmlwriter_start_cdata($w) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st = _aot_xw_starttag($st);
    $st['buf'] = $st['buf'] . '<![CDATA[';
    $st['mode'] = 2;
    $n = count($st['stack']);
    if ($n > 0) $st['stack'][$n - 1]['hasText'] = true;
    return _aot_xw_put($w, $st);
}
function xmlwriter_end_cdata($w) {
    $st = _aot_xw_get($w);
    if ($st === null || $st['mode'] !== 2) return false;
    $st['buf'] = $st['buf'] . ']]>';
    $st['mode'] = 0;
    return _aot_xw_put($w, $st);
}
function xmlwriter_write_comment($w, $content) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st = _aot_xw_starttag($st);
    $st['buf'] = $st['buf'] . '<!--' . ('' . $content) . '-->';
    $n = count($st['stack']);
    if ($n > 0) $st['stack'][$n - 1]['hasChild'] = true;
    return _aot_xw_put($w, $st);
}
function xmlwriter_start_comment($w) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st = _aot_xw_starttag($st);
    $st['buf'] = $st['buf'] . '<!--';
    $st['mode'] = 3;
    $n = count($st['stack']);
    if ($n > 0) $st['stack'][$n - 1]['hasChild'] = true;
    return _aot_xw_put($w, $st);
}
function xmlwriter_end_comment($w) {
    $st = _aot_xw_get($w);
    if ($st === null || $st['mode'] !== 3) return false;
    $st['buf'] = $st['buf'] . '-->';
    $st['mode'] = 0;
    return _aot_xw_put($w, $st);
}
function xmlwriter_write_pi($w, $target, $content) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st = _aot_xw_starttag($st);
    $st['buf'] = $st['buf'] . '<?' . ('' . $target) . ' ' . ('' . $content) . '?>';
    $n = count($st['stack']);
    if ($n > 0) $st['stack'][$n - 1]['hasChild'] = true;
    return _aot_xw_put($w, $st);
}
function xmlwriter_start_pi($w, $target) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st = _aot_xw_starttag($st);
    $st['buf'] = $st['buf'] . '<?' . ('' . $target);
    $st['mode'] = 4;
    $st['piData'] = '';
    $n = count($st['stack']);
    if ($n > 0) $st['stack'][$n - 1]['hasChild'] = true;
    return _aot_xw_put($w, $st);
}
function xmlwriter_end_pi($w) {
    $st = _aot_xw_get($w);
    if ($st === null || $st['mode'] !== 4) return false;
    $st['buf'] = $st['buf'] . $st['piData'] . '?>';
    $st['mode'] = 0;
    return _aot_xw_put($w, $st);
}
function xmlwriter_write_element($w, $name, $content = null) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st = _aot_xw_open_tag($st, '' . $name, '');
    if ($content === null) {
        $st = _aot_xw_close_elem($st, false);
    } else {
        $st = _aot_xw_starttag($st);
        $n = count($st['stack']);
        $st['buf'] = $st['buf'] . _aot_xw_esc($content);
        if ($n > 0) $st['stack'][$n - 1]['hasText'] = true;
        $st = _aot_xw_close_elem($st, false);
    }
    return _aot_xw_put($w, $st);
}
function xmlwriter_write_element_ns($w, $prefix, $name, $uri, $content = null) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $q = ($prefix !== null && $prefix !== '') ? ('' . $prefix . ':' . $name) : ('' . $name);
    $decls = '';
    if ($uri !== null && $uri !== '') {
        if ($prefix !== null && $prefix !== '') {
            $decls = ' xmlns:' . $prefix . '="' . _aot_xw_esc($uri) . '"';
        } else {
            $decls = ' xmlns="' . _aot_xw_esc($uri) . '"';
        }
    }
    $st = _aot_xw_open_tag($st, $q, $decls);
    if ($content === null) {
        $st = _aot_xw_close_elem($st, false);
    } else {
        $st = _aot_xw_starttag($st);
        $n = count($st['stack']);
        $st['buf'] = $st['buf'] . _aot_xw_esc($content);
        if ($n > 0) $st['stack'][$n - 1]['hasText'] = true;
        $st = _aot_xw_close_elem($st, false);
    }
    return _aot_xw_put($w, $st);
}
function xmlwriter_start_dtd($w, $qualified_name) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st['buf'] = $st['buf'] . '<!DOCTYPE ' . ('' . $qualified_name) . ' [';
    return _aot_xw_put($w, $st);
}
function xmlwriter_end_dtd($w) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st['buf'] = $st['buf'] . ']>';
    return _aot_xw_put($w, $st);
}
function xmlwriter_start_dtd_element($w, $qualified_name) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st['buf'] = $st['buf'] . '<!ELEMENT ' . ('' . $qualified_name);
    $st['mode'] = 5;
    $st['attrBuf'] = '';
    return _aot_xw_put($w, $st);
}
function xmlwriter_end_dtd_element($w) {
    $st = _aot_xw_get($w);
    if ($st === null || $st['mode'] !== 5) return false;
    if ($st['attrBuf'] !== '') $st['buf'] = $st['buf'] . ' ' . $st['attrBuf'];
    $st['buf'] = $st['buf'] . '>';
    $st['mode'] = 0;
    return _aot_xw_put($w, $st);
}
function xmlwriter_write_dtd_element($w, $qualified_name, $content) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st['buf'] = $st['buf'] . '<!ELEMENT ' . ('' . $qualified_name) . ' ' . ('' . $content) . '>';
    return _aot_xw_put($w, $st);
}
function xmlwriter_start_dtd_attlist($w, $name) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st['buf'] = $st['buf'] . '<!ATTLIST ' . ('' . $name);
    $st['mode'] = 6;
    $st['attrBuf'] = '';
    return _aot_xw_put($w, $st);
}
function xmlwriter_end_dtd_attlist($w) {
    $st = _aot_xw_get($w);
    if ($st === null || $st['mode'] !== 6) return false;
    if ($st['attrBuf'] !== '') $st['buf'] = $st['buf'] . ' ' . $st['attrBuf'];
    $st['buf'] = $st['buf'] . '>';
    $st['mode'] = 0;
    return _aot_xw_put($w, $st);
}
function xmlwriter_write_dtd_attlist($w, $name, $content) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st['buf'] = $st['buf'] . '<!ATTLIST ' . ('' . $name) . ' ' . ('' . $content) . '>';
    return _aot_xw_put($w, $st);
}
function xmlwriter_start_dtd_entity($w, $name, $is_param = false) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st['buf'] = $st['buf'] . '<!ENTITY ' . ($is_param ? '% ' : '') . ('' . $name);
    $st['mode'] = 7;
    $st['entityBuf'] = '';
    $st['entityParam'] = $is_param ? true : false;
    return _aot_xw_put($w, $st);
}
function xmlwriter_end_dtd_entity($w) {
    $st = _aot_xw_get($w);
    if ($st === null || $st['mode'] !== 7) return false;
    if ($st['entityBuf'] !== '') $st['buf'] = $st['buf'] . ' "' . $st['entityBuf'] . '"';
    $st['buf'] = $st['buf'] . '>';
    $st['mode'] = 0;
    return _aot_xw_put($w, $st);
}
function xmlwriter_write_dtd_entity($w, $name, $content, $pe = false, $pubid = null, $sysid = null) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $st['buf'] = $st['buf'] . '<!ENTITY ' . ('' . $name) . ' "' . ('' . $content) . '">';
    return _aot_xw_put($w, $st);
}
function xmlwriter_flush($w, $empty = true) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $out = $st['buf'];
    if ($empty) {
        $st['buf'] = '';
        if ($st['uri'] !== '') {
            $n = @file_put_contents($st['uri'], $out);
            if ($n === false) return false;
            _aot_xw_put($w, $st);
            return $n;
        }
        _aot_xw_put($w, $st);
    }
    return $out;
}
function xmlwriter_output_memory($w, $empty = true) {
    $st = _aot_xw_get($w);
    if ($st === null) return false;
    $out = $st['buf'];
    if ($empty) {
        $st['buf'] = '';
        _aot_xw_put($w, $st);
    }
    return $out;
}

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// expat-style XML parser (PHP 7.4 libxml backend subset).
// ---------------------------------------------------------------------------
function _aot_xp_get($p) {
    $st = _aot_fs_op(1, intval($p));
    if (!is_array($st) || empty($st['xp'])) return null;
    return $st;
}
function _aot_xp_put($p, $st) {
    _aot_fs_op(2, [intval($p), $st]);
    return true;
}
function xml_error_string($code) {
    $c = intval($code);
    if ($c === 0) return 'No error';
    if ($c === 4) return 'Not well-formed (invalid token)';
    if ($c === 5) return 'Invalid document end';
    if ($c === 26) return 'Undeclared entity error';
    if ($c === 42) return 'Attribute redefined';
    if ($c === 73) return '> required';
    if ($c === 76) return 'Mismatched tag';
    return 'Unknown error';
}
function _aot_xp_new($ns, $encoding, $sep) {
    $st = ['xp' => true, 'buf' => '', 'all' => '', 'pos' => 0, 'line' => 1, 'col' => 1,
        'stack' => [], 'nsMap' => [], 'caseFold' => true, 'ns' => $ns, 'sep' => $sep,
        'target' => $encoding === null ? 'UTF-8' : ('' . $encoding),
        'skipTagStart' => 0, 'skipWhite' => false, 'err' => 0, 'done' => false,
        'rootSeen' => false, 'hStart' => null, 'hEnd' => null, 'hChar' => null,
        'hDefault' => null, 'hPI' => null, 'struct' => false,
        'values' => [], 'index' => [], 'structStack' => [], 'structHasChild' => []];
    return _aot_fs_op(0, $st);
}
function xml_parser_create($encoding = null) {
    return _aot_xp_new(false, $encoding, ':');
}
function xml_parser_create_ns($encoding = null, $separator = ':') {
    return _aot_xp_new(true, $encoding, $separator === null ? ':' : ('' . $separator));
}
function xml_parser_free($p) {
    if (_aot_xp_get($p) === null) return false;
    return true;
}
function xml_parser_set_option($p, $option, $value) {
    $st = _aot_xp_get($p);
    if ($st === null) return false;
    $o = intval($option);
    if ($o === 1) $st['caseFold'] = $value ? true : false;
    elseif ($o === 2) $st['target'] = '' . $value;
    elseif ($o === 3) $st['skipTagStart'] = intval($value);
    elseif ($o === 4) $st['skipWhite'] = $value ? true : false;
    else return false;
    return _aot_xp_put($p, $st);
}
function xml_parser_get_option($p, $option) {
    $st = _aot_xp_get($p);
    if ($st === null) return false;
    $o = intval($option);
    if ($o === 1) return $st['caseFold'] ? 1 : 0;
    if ($o === 2) return $st['target'];
    if ($o === 3) return $st['skipTagStart'];
    if ($o === 4) return $st['skipWhite'] ? 1 : 0;
    return false;
}
function xml_set_element_handler($p, $start, $end) {
    $st = _aot_xp_get($p);
    if ($st === null) return false;
    $st['hStart'] = $start;
    $st['hEnd'] = $end;
    return _aot_xp_put($p, $st);
}
function xml_set_character_data_handler($p, $handler) {
    $st = _aot_xp_get($p);
    if ($st === null) return false;
    $st['hChar'] = $handler;
    return _aot_xp_put($p, $st);
}
function xml_set_default_handler($p, $handler) {
    $st = _aot_xp_get($p);
    if ($st === null) return false;
    $st['hDefault'] = $handler;
    return _aot_xp_put($p, $st);
}
function xml_set_processing_instruction_handler($p, $handler) {
    $st = _aot_xp_get($p);
    if ($st === null) return false;
    $st['hPI'] = $handler;
    return _aot_xp_put($p, $st);
}
function xml_set_unparsed_entity_decl_handler($p, $handler) { return _aot_xp_get($p) !== null; }
function xml_set_notation_decl_handler($p, $handler) { return _aot_xp_get($p) !== null; }
function xml_set_external_entity_ref_handler($p, $handler) { return _aot_xp_get($p) !== null; }
function xml_set_start_namespace_decl_handler($p, $handler) { return _aot_xp_get($p) !== null; }
function xml_set_end_namespace_decl_handler($p, $handler) { return _aot_xp_get($p) !== null; }
function xml_get_error_code($p) {
    $st = _aot_xp_get($p);
    return $st === null ? false : $st['err'];
}
function xml_get_current_line_number($p) {
    $st = _aot_xp_get($p);
    return $st === null ? false : $st['line'];
}
function xml_get_current_column_number($p) {
    $st = _aot_xp_get($p);
    return $st === null ? false : $st['col'];
}
function xml_get_current_byte_index($p) {
    $st = _aot_xp_get($p);
    return $st === null ? false : $st['pos'];
}
function _aot_xp_setpos($st, $pos) {
    $all = $st['all'];
    if ($pos > strlen($all)) $pos = strlen($all);
    $line = 1;
    $col = 1;
    $i = 0;
    while ($i < $pos) {
        if ($all[$i] === "\n") { $line = $line + 1; $col = 1; }
        else $col = $col + 1;
        $i = $i + 1;
    }
    $st['pos'] = $pos;
    $st['line'] = $line;
    $st['col'] = $col;
    return $st;
}
function _aot_xp_fail($st, $code, $pos) {
    $st['err'] = $code;
    if ($code === 4 || $code === 5) {
        $st['pos'] = 0; $st['line'] = 1; $st['col'] = 1;
    } else {
        $st = _aot_xp_setpos($st, $pos);
    }
    return $st;
}
function _aot_xp_fold($st, $s) {
    return $st['caseFold'] ? strtoupper($s) : $s;
}
function _aot_xp_decode($s, &$badOffset) {
    $out = '';
    $n = strlen($s);
    $i = 0;
    $badOffset = -1;
    while ($i < $n) {
        if ($s[$i] !== '&') {
            $out = $out . $s[$i];
            $i = $i + 1;
            continue;
        }
        $rel = strpos(substr($s, $i + 1), ';');
        if ($rel === false) { $out = $out . substr($s, $i); break; }
        $semi = $i + 1 + $rel;
        $ent = substr($s, $i + 1, $semi - $i - 1);
        $ch = '';
        if ($ent === 'amp') $ch = '&';
        elseif ($ent === 'lt') $ch = '<';
        elseif ($ent === 'gt') $ch = '>';
        elseif ($ent === 'quot') $ch = '"';
        elseif ($ent === 'apos') $ch = "'";
        elseif (strlen($ent) > 1 && $ent[0] === '#') {
            $code = 0;
            if ($ent[1] === 'x' || $ent[1] === 'X') $code = hexdec(substr($ent, 2));
            else $code = intval(substr($ent, 1));
            if ($code > 0 && $code < 128) $ch = chr($code);
            elseif ($code >= 128 && $code < 2048) {
                $ch = chr(192 + intval($code / 64)) . chr(128 + ($code % 64));
            } elseif ($code >= 2048 && $code < 65536) {
                $ch = chr(224 + intval($code / 4096)) . chr(128 + (intval($code / 64) % 64)) . chr(128 + ($code % 64));
            }
        }
        if ($ch === '') {
            $badOffset = $semi + 1;
            return $out;
        }
        $out = $out . $ch;
        $i = $semi + 1;
    }
    return $out;
}
function _aot_xp_tag_end($buf, $start) {
    $n = strlen($buf);
    if (substr($buf, $start, 9) === '<![CDATA[') {
        $close = strpos($buf, ']]>', $start + 9);
        if ($close === false) return -1;
        return $close + 3;
    }
    if (substr($buf, $start, 4) === '<!--') {
        $close = strpos($buf, '-->', $start + 4);
        if ($close === false) return -1;
        return $close + 3;
    }
    $quote = '';
    $i = $start + 1;
    while ($i < $n) {
        $c = $buf[$i];
        if ($quote !== '') {
            if ($c === $quote) $quote = '';
        } elseif ($c === '"' || $c === "'") {
            $quote = $c;
        } elseif ($c === '>') {
            return $i + 1;
        } elseif ($c === '<') {
            return -2;
        }
        $i = $i + 1;
    }
    return -1;
}
function _aot_xp_split_attrs($inside, &$errAt) {
    $attrs = [];
    $errAt = -1;
    $n = strlen($inside);
    $i = 0;
    while ($i < $n) {
        while ($i < $n && ($inside[$i] === ' ' || $inside[$i] === "\t" || $inside[$i] === "\n" || $inside[$i] === "\r")) $i = $i + 1;
        if ($i >= $n) break;
        $ns = $i;
        while ($i < $n && $inside[$i] !== '=' && $inside[$i] !== ' ' && $inside[$i] !== "\t" && $inside[$i] !== "\n" && $inside[$i] !== "\r" && $inside[$i] !== '/') $i = $i + 1;
        $name = substr($inside, $ns, $i - $ns);
        while ($i < $n && ($inside[$i] === ' ' || $inside[$i] === "\t" || $inside[$i] === "\n" || $inside[$i] === "\r")) $i = $i + 1;
        if ($i >= $n || $inside[$i] !== '=') return null;
        $i = $i + 1;
        while ($i < $n && ($inside[$i] === ' ' || $inside[$i] === "\t" || $inside[$i] === "\n" || $inside[$i] === "\r")) $i = $i + 1;
        if ($i >= $n || ($inside[$i] !== '"' && $inside[$i] !== "'")) {
            $errAt = $i;
            return null;
        }
        $q = $inside[$i];
        $i = $i + 1;
        $vs = $i;
        while ($i < $n && $inside[$i] !== $q) $i = $i + 1;
        if ($i >= $n) return null;
        $val = substr($inside, $vs, $i - $vs);
        $i = $i + 1;
        if ($name !== '') $attrs[] = [$name, $val];
    }
    return $attrs;
}
function _aot_xp_resolve($st, $name, $isAttr, $nsMap) {
    $colon = strpos($name, ':');
    if ($colon === false) {
        if (!$isAttr && $st['ns'] && isset($nsMap['__default__'])) {
            return _aot_xp_fold($st, $nsMap['__default__'] . $st['sep'] . $name);
        }
        return _aot_xp_fold($st, $name);
    }
    $prefix = substr($name, 0, $colon);
    $local = substr($name, $colon + 1);
    if (isset($nsMap[$prefix])) {
        return _aot_xp_fold($st, $nsMap[$prefix] . $st['sep'] . $local);
    }
    return _aot_xp_fold($st, $name);
}
function _aot_xp_char_emit($st, $p, $raw) {
    $chunkStart = $st['pos'] - strlen($raw);
    $vi = 0;
    $vn = strlen($raw);
    while ($vi < $vn) {
        if ($raw[$vi] === '&') {
            $rel = strpos(substr($raw, $vi + 1), ';');
            if ($rel !== false) {
                $semi = $vi + 1 + $rel;
                $ent = substr($raw, $vi + 1, $semi - $vi - 1);
                $bad = -1;
                _aot_xp_decode('&' . $ent . ';', $bad);
                if ($bad >= 0) return _aot_xp_fail($st, 26, $chunkStart + $semi + 1);
                $vi = $semi + 1;
                continue;
            }
        }
        $vi = $vi + 1;
    }
    if ($st['struct']) {
        $bad = -1;
        $dec = _aot_xp_decode($raw, $bad);
        if ($bad >= 0) return _aot_xp_fail($st, 26, $st['pos'] - strlen($raw) + $bad);
        if ($dec === '') return $st;
        if ($st['skipWhite'] && trim($dec) === '') return $st;
        $n = count($st['structStack']);
        if ($n <= 0) return $st;
        $vals = $st['values'];
        $idx = $st['structStack'][$n - 1];
        if (empty($st['structHasChild'][$idx]) && !isset($vals[$idx]['value'])) {
            $vals[$idx]['value'] = $dec;
            $st['values'] = $vals;
        } else {
            $entry = ['tag' => $vals[$idx]['tag'], 'value' => $dec,
                'type' => 'cdata', 'level' => $n];
            $pos = count($vals);
            $vals[] = $entry;
            $st['values'] = $vals;
            $ix = $st['index'];
            $tag = $entry['tag'];
            if (!isset($ix[$tag])) $ix[$tag] = [];
            $ix[$tag][] = $pos;
            $st['index'] = $ix;
            $st['structHasChild'][$idx] = true;
        }
        return $st;
    }
    if (count($st['stack']) === 0 && trim($raw) !== '') {
        return _aot_xp_fail($st, 4, 0);
    }
    if ($st['hChar'] === null) return $st;
    $i = 0;
    $n = strlen($raw);
    $segStart = 0;
    while ($i < $n) {
        if ($raw[$i] === '&') {
            $rel = strpos(substr($raw, $i + 1), ';');
            if ($rel === false) break;
            $semi = $i + 1 + $rel;
            $ent = substr($raw, $i + 1, $semi - $i - 1);
            $bad = -1;
            $dec = _aot_xp_decode('&' . $ent . ';', $bad);
            if ($bad >= 0) return _aot_xp_fail($st, 26, $st['pos'] - $n + $semi + 1);
            if ($i > $segStart) {
                $s = substr($raw, $segStart, $i - $segStart);
                $cb = $st['hChar']; $cb($p, $s);
            }
            $cb = $st['hChar']; $cb($p, $dec);
            $i = $semi + 1;
            $segStart = $i;
        } else $i = $i + 1;
    }
    if ($segStart < $n) {
        $s = substr($raw, $segStart);
        $cb = $st['hChar']; $cb($p, $s);
    }
    return $st;
}
function _aot_xp_struct_start($st, $name, $attrs, $selfClose, $depth) {
    $vals = $st['values'];
    $idx = count($vals);
    $entry = ['tag' => $name, 'type' => $selfClose ? 'complete' : 'open', 'level' => $depth];
    if (count($attrs) > 0) $entry['attributes'] = $attrs;
    $vals[] = $entry;
    $st['values'] = $vals;
    $ix = $st['index'];
    if (!isset($ix[$name])) $ix[$name] = [];
    $ix[$name][] = $idx;
    $st['index'] = $ix;
    $n = count($st['structStack']);
    if ($n > 0) $st['structHasChild'][$st['structStack'][$n - 1]] = true;
    if ($selfClose) return $st;
    $st['structStack'][] = $idx;
    $st['structHasChild'][] = false;
    return $st;
}
function _aot_xp_struct_end($st, $name, $depth) {
    $n = count($st['structStack']);
    if ($n <= 0) return $st;
    $idx = $st['structStack'][$n - 1];
    $hadChild = $st['structHasChild'][$idx];
    array_pop($st['structStack']);
    array_pop($st['structHasChild']);
    $vals = $st['values'];
    if (!$hadChild) {
        $vals[$idx]['type'] = 'complete';
        $st['values'] = $vals;
    } else {
        $vals[] = ['tag' => $name, 'type' => 'close', 'level' => $depth];
        $st['values'] = $vals;
        $ix = $st['index'];
        if (!isset($ix[$name])) $ix[$name] = [];
        $ix[$name][] = count($vals) - 1;
        $st['index'] = $ix;
    }
    return $st;
}
function _aot_xp_handle_tag($st, $p, $tok, $tokStart, $tokLen) {
    $n = strlen($tok);
    $cnt = count($st['stack']);
    if ($n < 3) return _aot_xp_fail($st, 4, $tokStart);
    if (substr($tok, 0, 4) === '<!--' || substr($tok, 0, 9) === '<![CDATA[') {
        if (substr($tok, 0, 9) === '<![CDATA[') {
            $inner = substr($tok, 9, $n - 12);
            return _aot_xp_char_emit($st, $p, $inner);
        }
        if ($st['struct']) return $st;
        if ($st['hDefault'] !== null) { $cb = $st['hDefault']; $cb($p, $tok); }
        return $st;
    }
    if ($tok[1] === '?') {
        $content = substr($tok, 2, $n - 4);
        $sp = strpos($content, ' ');
        $target = $sp === false ? $content : substr($content, 0, $sp);
        $data = $sp === false ? '' : substr($content, $sp + 1);
        if ($st['struct'] || strtolower($target) === 'xml') return $st;
        if ($st['hPI'] !== null) {
            $cb = $st['hPI']; $cb($p, $target, $data);
        } elseif ($st['hDefault'] !== null) {
            $cb = $st['hDefault']; $cb($p, $tok);
        }
        return $st;
    }
    if ($tok[1] === '!') {
        if ($st['struct']) return $st;
        if ($st['hDefault'] !== null) { $cb = $st['hDefault']; $cb($p, $tok); }
        return $st;
    }
    if ($tok[1] === '/') {
        $rawName = trim(substr($tok, 2, $n - 3));
        $cnt = count($st['stack']);
        if ($cnt <= 0) return _aot_xp_fail($st, 76, $tokStart + $tokLen);
        $fr = $st['stack'][$cnt - 1];
        $res = _aot_xp_resolve($st, $rawName, false, $fr['nsMap']);
        if ($res !== $fr['name']) return _aot_xp_fail($st, 76, $tokStart + $tokLen);
        array_pop($st['stack']);
        $depth = $cnt;
        if ($st['struct']) return _aot_xp_struct_end($st, $res, $depth);
        if ($st['hEnd'] !== null) { $cb = $st['hEnd']; $cb($p, $res); }
        elseif ($st['hDefault'] !== null) { $cb = $st['hDefault']; $cb($p, $tok); }
        return $st;
    }
    $selfClose = ($tok[$n - 2] === '/');
    $insideLen = $selfClose ? ($n - 3) : ($n - 2);
    $inside = substr($tok, 1, $insideLen);
    $sp = -1;
    for ($i = 0; $i < strlen($inside); $i++) {
        $c = $inside[$i];
        if ($c === ' ' || $c === "\t" || $c === "\n" || $c === "\r") { $sp = $i; break; }
    }
    if ($sp === -1) {
        $rawName = $inside;
        $rawAttrs = '';
    } else {
        $rawName = substr($inside, 0, $sp);
        $rawAttrs = substr($inside, $sp);
    }
    if ($rawName === '') return _aot_xp_fail($st, 4, $tokStart);
    $errAt = -1;
    $pairs = _aot_xp_split_attrs($rawAttrs, $errAt);
    if ($pairs === null) return _aot_xp_fail($st, 73, $tokStart + 1 + $sp + ($errAt > 0 ? $errAt : 0));
    $nsMap = $cnt > 0 ? $st['stack'][$cnt - 1]['nsMap'] : [];
    $rawAttrMap = [];
    $decls = [];
    for ($i = 0; $i < count($pairs); $i++) {
        $an = $pairs[$i][0];
        $av = $pairs[$i][1];
        $bad = -1;
        $dv = _aot_xp_decode($av, $bad);
        if ($bad >= 0) return _aot_xp_fail($st, 26, $tokStart + $tokLen);
        if (isset($rawAttrMap[$an])) return _aot_xp_fail($st, 42, $tokStart + $tokLen);
        $rawAttrMap[$an] = true;
        if ($an === 'xmlns') $decls['__default__'] = $dv;
        elseif (strncmp($an, 'xmlns:', 6) === 0) $decls[substr($an, 6)] = $dv;
    }
    foreach ($decls as $k => $v) $nsMap[$k] = $v;
    $attrs = [];
    foreach ($pairs as $pair) {
        $an = $pair[0];
        if ($an === 'xmlns' || strncmp($an, 'xmlns:', 6) === 0) continue;
        $bad = -1;
        $dv = _aot_xp_decode($pair[1], $bad);
        $key = _aot_xp_resolve($st, $an, true, $nsMap);
        $attrs[$key] = $dv;
    }
    $res = _aot_xp_resolve($st, $rawName, false, $nsMap);
    $st['rootSeen'] = true;
    $depth = count($st['stack']) + 1;
    if (!$selfClose) $st['stack'][] = ['name' => $res, 'nsMap' => $nsMap];
    if ($st['struct']) return _aot_xp_struct_start($st, $res, $attrs, $selfClose, $depth);
    if ($st['hStart'] !== null) { $cb = $st['hStart']; $cb($p, $res, $attrs); }
    elseif ($st['hDefault'] !== null) { $cb = $st['hDefault']; $cb($p, $tok); }
    if ($selfClose && $st['hEnd'] !== null) { $cb = $st['hEnd']; $cb($p, $res); }
    elseif ($selfClose && $st['hStart'] === null && $st['hDefault'] !== null) {
        $cb = $st['hDefault']; $cb($p, '</' . $rawName . '>');
    }
    return $st;
}
function _aot_xp_process($st, $p, $isFinal) {
    while ($st['err'] === 0) {
        $buf = $st['buf'];
        $len = strlen($buf);
        if ($len === 0) break;
        if ($buf[0] === '<') {
            $end = _aot_xp_tag_end($buf, 0);
            if ($end === -1) {
                if ($isFinal) return _aot_xp_fail($st, 5, $st['pos']);
                break;
            }
            if ($end === -2) return _aot_xp_fail($st, 4, $st['pos']);
            $tok = substr($buf, 0, $end);
            $tokStart = $st['pos'];
            $st['buf'] = substr($buf, $end);
            $st = _aot_xp_setpos($st, $tokStart + $end);
            $st = _aot_xp_handle_tag($st, $p, $tok, $tokStart, $end);
        } else {
            $lt = strpos($buf, '<');
            if ($lt === false) {
                if (!$isFinal) break;
                $chunk = $buf;
                $chunkStart = $st['pos'];
                $st['buf'] = '';
                $st = _aot_xp_setpos($st, $chunkStart + strlen($chunk));
                $st = _aot_xp_char_emit($st, $p, $chunk);
            } else {
                $chunk = substr($buf, 0, $lt);
                $chunkStart = $st['pos'];
                $st['buf'] = substr($buf, $lt);
                $st = _aot_xp_setpos($st, $chunkStart + $lt);
                $st = _aot_xp_char_emit($st, $p, $chunk);
            }
        }
    }
    if ($st['err'] === 0 && $isFinal) {
        if (count($st['stack']) > 0 || !$st['rootSeen']) {
            $st = _aot_xp_fail($st, 5, $st['pos']);
        }
    }
    return $st;
}
function xml_parse($p, $data, $is_final = false) {
    $st = _aot_xp_get($p);
    if ($st === null || $st['err'] !== 0) return 0;
    $st['all'] = $st['all'] . ('' . $data);
    $st['buf'] = $st['buf'] . ('' . $data);
    $st = _aot_xp_process($st, $p, $is_final ? true : false);
    _aot_xp_put($p, $st);
    return $st['err'] === 0 ? 1 : 0;
}
function xml_parse_into_struct($p, $data, &$values, &$index = null) {
    $st = _aot_xp_get($p);
    if ($st === null) return 0;
    $st['struct'] = true;
    $st['values'] = [];
    $st['index'] = [];
    $st['structStack'] = [];
    $st['structHasChild'] = [];
    $st['all'] = '' . $data;
    $st['buf'] = '' . $data;
    $st = _aot_xp_process($st, $p, true);
    _aot_xp_put($p, $st);
    $values = $st['values'];
    $index = $st['index'];
    return $st['err'] === 0 ? 1 : 0;
}

PHP;
}
