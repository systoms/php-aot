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

    /** @return array<string,Stmt\Function_> lower-case name => function node */
    public static function functions(): array
    {
        if (self::$cache !== null) return self::$cache;
        $parser = new \PhpParser\Parser\Php8(new \PhpParser\Lexer());
        try {
            $stmts = $parser->parse(self::SOURCE);
        } catch (\PhpParser\Error $e) {
            throw new \RuntimeException('Invalid embedded standard library at line ' . $e->getStartLine() . ': ' . $e->getMessage(), 0, $e);
        }
        if ($stmts === null) $stmts = [];
        $out = [];
        foreach ($stmts as $node) {
            if ($node instanceof Stmt\Function_) {
                $out[strtolower($node->name->toString())] = $node;
            }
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
function is_float($v) { return false; }
function is_double($v) { return false; }
function is_callable($v) { return __aot_type_of($v) === 6; }
function is_scalar($v) {
    $t = __aot_type_of($v);
    return $t === 1 || $t === 2 || $t === 3;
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
    return 'unknown type';
}
function intdiv($a, $b) {
    if (!is_int($a)) $a = intval($a);
    if (!is_int($b)) $b = intval($b);
    if ($b === 0) return 0;
    $q = intval($a / $b);
    return $q;
}
function pow($base, $exp) {
    $base = intval($base);
    $exp = intval($exp);
    return $base ** $exp;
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

function is_numeric($v) {
    if (is_int($v)) return true;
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
    if (is_bool($v)) { if ($v) return 1; return 0; }
    if (is_array($v)) { if (count($v) > 0) return 1; return 0; }
    if (is_object($v)) return 1;
    if (!is_string($v)) return 0;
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
    if ($needle === '') throw new ValueError('strpos(): Empty needle');
    $n = strlen($haystack);
    if ($offset < 0) $offset = 0;
    if ($offset > $n) return false;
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

function _aot_str_replace_one($search, $replace, $subject) {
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
        }
    }
    return $out;
}

function str_replace($search, $replace, $subject) {
    if (is_array($subject)) {
        $out = [];
        foreach ($subject as $k => $v) {
            $out[$k] = str_replace($search, $replace, $v);
        }
        return $out;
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
            $subject = _aot_str_replace_one($s, $r, $subject);
            $i = $i + 1;
        }
        return $subject;
    }
    if (!is_string($search)) $search = '' . $search;
    if (!is_string($replace)) $replace = '' . $replace;
    return _aot_str_replace_one($search, $replace, $subject);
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

function basename($path) {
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
    if ($i < 0) return substr($path, 0, $end);
    return substr($path, $i + 1, $end - $i - 1);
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

function _aot_str_ireplace_one($search, $replace, $subject) {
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
    }
    return $out;
}

function str_ireplace($search, $replace, $subject) {
    if (is_array($subject)) {
        $out = [];
        foreach ($subject as $k => $v) {
            $out[$k] = str_ireplace($search, $replace, $v);
        }
        return $out;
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
            $subject = _aot_str_ireplace_one($s, $r, $subject);
            $i = $i + 1;
        }
        return $subject;
    }
    if (!is_string($search)) $search = '' . $search;
    if (!is_string($replace)) $replace = '' . $replace;
    return _aot_str_ireplace_one($search, $replace, $subject);
}

function addslashes($s) {
    if (!is_string($s)) $s = '' . $s;
    $out = '';
    $n = strlen($s);
    for ($i = 0; $i < $n; $i = $i + 1) {
        $c = $s[$i];
        if ($c === "'" || $c === '"' || $c === '\\' || ord($c) === 0) {
            $out = $out . '\\';
        }
        $out = $out . $c;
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

function number_format($number, $decimals = 0, $decimal_separator = '.', $thousands_separator = ',') {
    if (!is_int($number)) $number = intval($number);
    if ($decimals < 0) $decimals = 0;
    if (!is_string($decimal_separator)) $decimal_separator = '' . $decimal_separator;
    if (!is_string($thousands_separator)) $thousands_separator = '' . $thousands_separator;
    $neg = false;
    if ($number < 0) {
        $neg = true;
        $number = -$number;
    }
    $digits = '' . $number;
    $len = strlen($digits);
    $out = '';
    for ($i = 0; $i < $len; $i = $i + 1) {
        if ($i > 0 && ($len - $i) % 3 === 0) $out = $out . $thousands_separator;
        $out = $out . $digits[$i];
    }
    if ($decimals > 0) {
        $out = $out . $decimal_separator;
        for ($i = 0; $i < $decimals; $i = $i + 1) $out = $out . '0';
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

function substr_replace($string, $replace, $offset, $length = null) {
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

function _aot_natcmp($a, $b, $fold) {
    if (!is_string($a)) $a = '' . $a;
    if (!is_string($b)) $b = '' . $b;
    if ($fold) {
        $a = strtolower($a);
        $b = strtolower($b);
    }
    $na = strlen($a);
    $nb = strlen($b);
    $i = 0;
    $j = 0;
    while ($i < $na && $j < $nb) {
        $ca = $a[$i];
        $cb = $b[$j];
        $da = $ca >= '0' && $ca <= '9';
        $db = $cb >= '0' && $cb <= '9';
        if ($da && $db) {
            while ($i < $na && $a[$i] === '0') $i = $i + 1;
            while ($j < $nb && $b[$j] === '0') $j = $j + 1;
            $si = $i;
            $sj = $j;
            while ($i < $na && $a[$i] >= '0' && $a[$i] <= '9') $i = $i + 1;
            while ($j < $nb && $b[$j] >= '0' && $b[$j] <= '9') $j = $j + 1;
            $la = $i - $si;
            $lb = $j - $sj;
            if ($la < $lb) return -1;
            if ($la > $lb) return 1;
            for ($k = 0; $k < $la; $k = $k + 1) {
                $xa = $a[$si + $k];
                $xb = $b[$sj + $k];
                if ($xa < $xb) return -1;
                if ($xa > $xb) return 1;
            }
        } else {
            if ($ca !== $cb) return $ca < $cb ? -1 : 1;
            $i = $i + 1;
            $j = $j + 1;
        }
    }
    if ($i >= $na && $j >= $nb) return 0;
    if ($i >= $na) return -1;
    return 1;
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
            $nv = intval($val);
            $neg = false;
            if ($nv < 0) { $neg = true; $nv = -$nv; }
            $dg = '' . $nv;
            if ($p > 0) $dg = $dg . '.' . str_repeat('0', $p);
            if ($neg) $str = '-' . $dg;
            elseif ($plus) $str = '+' . $dg;
            elseif ($space) $str = ' ' . $dg;
            else $str = $dg;
        } elseif ($spec === 'e' || $spec === 'E') {
            $numeric = true;
            $p = $prec;
            if ($p < 0) $p = 6;
            $nv = intval($val);
            $neg = false;
            if ($nv < 0) { $neg = true; $nv = -$nv; }
            $dg = '' . $nv;
            if ($p > 0) $dg = $dg . '.' . str_repeat('0', $p);
            $ec = 'e';
            if ($spec === 'E') $ec = 'E';
            if ($neg) $str = '-' . $dg . $ec . '+0';
            else $str = $dg . $ec . '+0';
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

function array_keys($array) {
    $out = [];
    if (!is_array($array)) {
        throw new TypeError('array_keys(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $k => $v) $out[] = $k;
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

function array_key_exists($key, $array) {
    if (!is_array($array)) {
        throw new TypeError('array_key_exists(): Argument #2 ($array) must be of type array');
    }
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
        $sum = $sum + intval($v);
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
    $out = [];
    if ($step < 1) $step = 1;
    if ($start <= $end) {
        for ($i = $start; $i <= $end; $i = $i + $step) $out[] = $i;
    } else {
        for ($i = $start; $i >= $end; $i = $i - $step) $out[] = $i;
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
    foreach ($keys as $k) $out[$k] = $value;
    return $out;
}

function array_product($array) {
    $prod = 1;
    if (!is_array($array)) {
        throw new TypeError('array_product(): Argument #1 ($array) must be of type array');
    }
    foreach ($array as $v) {
        if (is_array($v)) continue;
        $prod = $prod * intval($v);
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

function json_encode($value, $flags = 0, $depth = 512) {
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
    $val = intval($digits);
    if ($i < $n && $s[$i] === '.') {
        $i = $i + 1;
        $fracStart = $i;
        while ($i < $n && $s[$i] >= '0' && $s[$i] <= '9') $i = $i + 1;
        if ($i === $fracStart) { $ok = false; return null; }
    }
    if ($i < $n && ($s[$i] === 'e' || $s[$i] === 'E')) {
        $i = $i + 1;
        if ($i < $n && ($s[$i] === '+' || $s[$i] === '-')) $i = $i + 1;
        $expStart = $i;
        while ($i < $n && $s[$i] >= '0' && $s[$i] <= '9') $i = $i + 1;
        if ($i === $expStart) { $ok = false; return null; }
    }
    if ($s[$start] === '-') $val = 0 - $val;
    return $val;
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

function html_entity_decode($string, $flags = 2, $encoding = 'UTF-8') {
    if (!is_string($string)) $string = '' . $string;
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

function _aot_unserialize($s, &$pos) {
    $n = strlen($s);
    if ($pos >= $n) { return null; }
    $c = $s[$pos];
    if ($c === 'N') { $pos = $pos + 2; return null; }
    if ($c === 'b') { $v = ($s[$pos + 2] === '1'); $pos = $pos + 4; return $v; }
    if ($c === 'i') {
        $end = strpos($s, ';', $pos + 2);
        $v = intval(substr($s, $pos + 2, $end - ($pos + 2)));
        $pos = $end + 1;
        return $v;
    }
    if ($c === 's') {
        $colon = strpos($s, ':', $pos + 2);
        $len = intval(substr($s, $pos + 2, $colon - ($pos + 2)));
        $start = $colon + 2;
        $v = substr($s, $start, $len);
        $pos = $start + $len + 2;
        return $v;
    }
    if ($c === 'a' || $c === 'O') {
        $brace = strpos($s, '{', $pos);
        if ($c === 'O') {
            $q1 = strpos($s, '"', $pos);
            $q2 = strpos($s, '"', $q1 + 1);
            $cls = substr($s, $q1 + 1, $q2 - $q1 - 1);
            $colon2 = strpos($s, ':', $q2 + 1);
            $count = intval(substr($s, $q2 + 2, $colon2 - ($q2 + 2)));
            $pos = $brace + 1;
        } else {
            $colon = strpos($s, ':', $pos + 2);
            $count = intval(substr($s, $pos + 2, $colon - ($pos + 2)));
            $pos = $brace + 1;
            $cls = null;
        }
        $arr = [];
        for ($i = 0; $i < $count; $i = $i + 1) {
            $k = _aot_unserialize($s, $pos);
            $val = _aot_unserialize($s, $pos);
            $arr[$k] = $val;
        }
        $pos = $pos + 1;
        return $arr;
    }
    $pos = $n;
    return null;
}

function unserialize($s) {
    if (!is_string($s)) return null;
    $pos = 0;
    return _aot_unserialize($s, $pos);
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

function file_put_contents($path, $data) {
    if (!is_string($path)) $path = '' . $path;
    if (!is_string($data)) $data = '' . $data;
    return __aot_file_write($path, $data);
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
function is_finite($v) { return true; }
function is_nan($v) { return false; }
function is_infinite($v) { return false; }
function token_name($t) { return ''; }
function defineCompatibilityTokens() { return true; }
function mt_rand($min = null, $max = null) {
    if ($min === null) return 0;
    return $min;
}
function rand($min = null, $max = null) { return mt_rand($min, $max); }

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
function pack($format, ...$args) {
    $out = '';
    $n = strlen($format);
    $i = 0;
    $ai = 0;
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
        if ($count === 0) $count = 1;
        if ($code === 'q' || $code === 'Q' || $code === 'P' || $code === 'p'
            || $code === 'J') {
            $bytes = 8;
            $raw = false;
        } elseif ($code === 'v' || $code === 's' || $code === 'S') {
            $bytes = 2;
            $raw = false;
        } elseif ($code === 'V' || $code === 'l' || $code === 'L' || $code === 'N') {
            $bytes = 4;
            $raw = false;
        } elseif ($code === 'C' || $code === 'c') {
            $bytes = 1;
            $raw = false;
        } else {
            $bytes = 0;
            $raw = true;
        }
        $j = 0;
        while ($j < $count) {
            if ($ai < count($args)) {
                $v = $args[$ai];
                $ai = $ai + 1;
            } else {
                $v = 0;
            }
            if ($raw) {
                if (!is_string($v)) $v = '' . $v;
                $out = $out . $v;
            } else {
                $out = $out . _aot_pack_le(intval($v), $bytes);
            }
            $j = $j + 1;
        }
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

PHP;
}
