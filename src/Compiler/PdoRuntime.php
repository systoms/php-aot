<?php

namespace Aot\Compiler;

/**
 * PDO with an embedded SQLite-compatible file/memory engine and a MySQL
 * wire-protocol client, injected into compiled programs (user declarations
 * win). Written in the PHP subset accepted by this compiler.
 *
 * Supported SQL: CREATE TABLE, DROP TABLE, INSERT, SELECT (WHERE / ORDER BY /
 * LIMIT / OFFSET), UPDATE, DELETE, BEGIN/COMMIT/ROLLBACK, plus prepared
 * statements with ? and :name placeholders.
 */
final class PdoRuntime
{
    public static function source(): string
    {
        return <<<'AOT_PDO'
<?php
class PDOException extends RuntimeException {}

function _aot_mysql_read_exact($stream, $length) {
    $data = '';
    while (strlen($data) < $length) {
        $chunk = fread($stream, $length - strlen($data));
        if ($chunk === false || $chunk === '') return false;
        $data .= $chunk;
    }
    return $data;
}

function _aot_mysql_read_packet($stream) {
    $header = _aot_mysql_read_exact($stream, 4);
    if ($header === false) return false;
    $length = ord($header[0]) | (ord($header[1]) << 8) | (ord($header[2]) << 16);
    if ($length > 16777216) return false;
    $payload = _aot_mysql_read_exact($stream, $length);
    if ($payload === false) return false;
    return ['sequence' => ord($header[3]), 'payload' => $payload];
}

function _aot_mysql_write_packet($stream, $payload, $sequence) {
    $length = strlen($payload);
    if ($length > 16777215) return false;
    $packet = chr($length & 255) . chr(($length >> 8) & 255) .
        chr(($length >> 16) & 255) . chr($sequence & 255) . $payload;
    return fwrite($stream, $packet) === strlen($packet);
}

function _aot_mysql_read_lenenc($data, &$position) {
    if ($position >= strlen($data)) return null;
    $first = ord($data[$position]);
    $position = $position + 1;
    if ($first < 251) return $first;
    if ($first === 251) return null;
    if ($first === 252) {
        if ($position + 2 > strlen($data)) return null;
        $value = ord($data[$position]) | (ord($data[$position + 1]) << 8);
        $position = $position + 2;
        return $value;
    }
    if ($first === 253) {
        if ($position + 3 > strlen($data)) return null;
        $value = ord($data[$position]) | (ord($data[$position + 1]) << 8) |
            (ord($data[$position + 2]) << 16);
        $position = $position + 3;
        return $value;
    }
    if ($first === 254) {
        if ($position + 8 > strlen($data)) return null;
        $lo = ord($data[$position]) | (ord($data[$position + 1]) << 8) |
            (ord($data[$position + 2]) << 16) | (ord($data[$position + 3]) << 24);
        $hi = ord($data[$position + 4]) | (ord($data[$position + 5]) << 8) |
            (ord($data[$position + 6]) << 16) | (ord($data[$position + 7]) << 24);
        $position = $position + 8;
        return $hi * 4294967296 + $lo;
    }
    return null;
}

function _aot_mysql_lenenc($value) {
    $value = intval($value);
    if ($value < 251) return chr($value);
    if ($value < 65536) return chr(252) . chr($value & 255) . chr(($value >> 8) & 255);
    if ($value < 16777216) return chr(253) . chr($value & 255) .
        chr(($value >> 8) & 255) . chr(($value >> 16) & 255);
    return chr(254) . pack('V2', $value & 4294967295, intval($value / 4294967296));
}

function _aot_mysql_lenenc_string($value) {
    if ($value === null) return chr(251);
    $value = '' . $value;
    return _aot_mysql_lenenc(strlen($value)) . $value;
}

function _aot_mysql_read_lenenc_string($data, &$position) {
    $length = _aot_mysql_read_lenenc($data, $position);
    if ($length === null) return null;
    if ($length < 0 || $position + $length > strlen($data)) return false;
    $value = substr($data, $position, $length);
    $position = $position + $length;
    return $value;
}

function _aot_mysql_ca_bundle_from_dir($dir) {
    if (!is_dir($dir)) return false;
    $entries = scandir($dir);
    if (!is_array($entries)) return false;
    $bundle = '';
    $prefix = rtrim($dir, '/\\') . '/';
    foreach ($entries as $name) {
        if (strncmp($name, '.', 1) === 0) continue;
        $ext = strtolower(substr($name, -4));
        if ($ext !== '.pem' && $ext !== '.crt') continue;
        $path = $prefix . $name;
        if (!is_file($path)) continue;
        $pem = file_get_contents($path);
        if ($pem !== false && $pem !== '') {
            $bundle .= $pem . (substr($pem, -1) === "\n" ? '' : "\n");
        }
    }
    if ($bundle === '') return false;
    $cache = rtrim(sys_get_temp_dir(), '/\\') . '/aot_mysql_capath_' . md5($dir) . '.pem';
    file_put_contents($cache, $bundle);
    return $cache;
}

function _aot_mysql_scramble($plugin, $password, $salt) {
    if ($password === '') return '';
    if ($plugin === 'mysql_native_password') {
        $stage1 = sha1($password, true);
        $stage2 = sha1($stage1, true);
        $stage3 = sha1($salt . $stage2, true);
        return _aot_mysql_xor($stage1, $stage3);
    }
    if ($plugin === 'caching_sha2_password') {
        $stage1 = hash('sha256', $password, true);
        $stage2 = hash('sha256', $stage1, true);
        $stage3 = hash('sha256', $stage2 . $salt, true);
        return _aot_mysql_xor($stage1, $stage3);
    }
    return false;
}

function _aot_mysql_xor($left, $right) {
    $length = strlen($left);
    if (strlen($right) < $length) $length = strlen($right);
    $result = '';
    for ($i = 0; $i < $length; $i = $i + 1) {
        $result .= chr(ord($left[$i]) ^ ord($right[$i]));
    }
    return $result;
}

// ---------------------------------------------------------------------------
// SQL tokenizer and expression/condition evaluator
// ---------------------------------------------------------------------------
function _aot_sql_tokens($sql) {
    $out = [];
    $n = strlen($sql);
    $i = 0;
    while ($i < $n) {
        $c = $sql[$i];
        if ($c === ' ' || $c === "\t" || $c === "\r" || $c === "\n") { $i = $i + 1; continue; }
        if ($c === '#' || ($c === '-' && $i + 1 < $n && $sql[$i + 1] === '-' &&
            ($i + 2 >= $n || $sql[$i + 2] === ' ' || $sql[$i + 2] === "\t" ||
                $sql[$i + 2] === "\r" || $sql[$i + 2] === "\n"))) {
            while ($i < $n && $sql[$i] !== "\n") $i = $i + 1;
            continue;
        }
        if ($c === '/' && $i + 1 < $n && $sql[$i + 1] === '*') {
            $i += 2;
            while ($i + 1 < $n && !($sql[$i] === '*' && $sql[$i + 1] === '/')) $i++;
            if ($i + 1 < $n) $i += 2;
            continue;
        }
        if ($c === '`') {
            $i++;
            $identifier = '';
            while ($i < $n) {
                if ($sql[$i] === '`') {
                    if ($i + 1 < $n && $sql[$i + 1] === '`') {
                        $identifier .= '`';
                        $i += 2;
                        continue;
                    }
                    $i++;
                    break;
                }
                $identifier .= $sql[$i];
                $i++;
            }
            $out[] = ['t' => 'word', 'v' => $identifier, 'u' => strtoupper($identifier)];
            continue;
        }
        if ($c === "'" || $c === '"') {
            $quote = $c;
            $i = $i + 1;
            $val = '';
            while ($i < $n) {
                if ($sql[$i] === $quote) {
                    if ($i + 1 < $n && $sql[$i + 1] === $quote) {
                        $val .= $quote;
                        $i = $i + 2;
                        continue;
                    }
                    $i = $i + 1;
                    break;
                }
                $val .= $sql[$i];
                $i = $i + 1;
            }
            $out[] = ['t' => 'str', 'v' => $val];
            continue;
        }
        if ($c === '?' || $c === ':' || $c === '=' || $c === '<' || $c === '>' ||
            $c === '!' || $c === '(' || $c === ')' || $c === ',' || $c === ';' ||
            $c === '.' || $c === '*' || $c === '+' || $c === '-' || $c === '/') {
            if ($c === '?') {
                $out[] = ['t' => 'param', 'v' => '?'];
                $i = $i + 1;
                continue;
            }
            if ($c === ':') {
                $j = $i + 1;
                while ($j < $n && (ctype_alnum($sql[$j]) || $sql[$j] === '_')) $j = $j + 1;
                if ($j > $i + 1) {
                    $out[] = ['t' => 'param', 'v' => substr($sql, $i + 1, $j - $i - 1)];
                    $i = $j;
                    continue;
                }
            }
            if ($c === '<' || $c === '>' || $c === '!') {
                if ($i + 1 < $n && $sql[$i + 1] === '=') {
                    $out[] = ['t' => 'op', 'v' => $c . '='];
                    $i = $i + 2;
                    continue;
                }
                if ($c === '<' && $i + 1 < $n && $sql[$i + 1] === '>') {
                    $out[] = ['t' => 'op', 'v' => '<>'];
                    $i = $i + 2;
                    continue;
                }
            }
            if ($c === '=' && $i + 1 < $n && $sql[$i + 1] === '=') {
                $out[] = ['t' => 'op', 'v' => '='];
                $i = $i + 2;
                continue;
            }
            $out[] = ['t' => 'op', 'v' => $c];
            $i = $i + 1;
            continue;
        }
        if ($c === '.' && $i + 1 < $n && ctype_digit($sql[$i + 1])) {
            $j = $i + 1;
            while ($j < $n && ctype_digit($sql[$j])) $j = $j + 1;
            $out[] = ['t' => 'num', 'v' => floatval(substr($sql, $i, $j - $i))];
            $i = $j;
            continue;
        }
        if (ctype_digit($c)) {
            $j = $i;
            while ($j < $n && ctype_digit($sql[$j])) $j = $j + 1;
            $isFloat = false;
            if ($j + 1 < $n && $sql[$j] === '.' && ctype_digit($sql[$j + 1])) {
                $isFloat = true;
                $j = $j + 1;
                while ($j < $n && ctype_digit($sql[$j])) $j = $j + 1;
            }
            if ($j < $n && ($sql[$j] === 'e' || $sql[$j] === 'E')) {
                $k = $j + 1;
                if ($k < $n && ($sql[$k] === '+' || $sql[$k] === '-')) $k = $k + 1;
                if ($k < $n && ctype_digit($sql[$k])) {
                    $isFloat = true;
                    $j = $k;
                    while ($j < $n && ctype_digit($sql[$j])) $j = $j + 1;
                }
            }
            $numText = substr($sql, $i, $j - $i);
            $out[] = ['t' => 'num', 'v' => $isFloat ? floatval($numText) : intval($numText)];
            $i = $j;
            continue;
        }
        if (ctype_alpha($c) || $c === '_') {
            $j = $i;
            while ($j < $n && (ctype_alnum($sql[$j]) || $sql[$j] === '_')) $j = $j + 1;
            $raw = substr($sql, $i, $j - $i);
            $out[] = ['t' => 'word', 'v' => $raw, 'u' => strtoupper($raw)];
            $i = $j;
            continue;
        }
        $i = $i + 1;
    }
    return $out;
}

function _aot_sql_is_word($tokens, $pos, $word) {
    return $pos < count($tokens) && $tokens[$pos]['t'] === 'word' &&
        (isset($tokens[$pos]['u']) ? $tokens[$pos]['u'] : strtoupper($tokens[$pos]['v'])) === $word;
}

function _aot_sql_is_op($tokens, $pos, $op) {
    return $pos < count($tokens) && $tokens[$pos]['t'] === 'op' && $tokens[$pos]['v'] === $op;
}

function _aot_sql_param_value($name, $params, $positionalParams, &$pidx) {
    if ($name === '?') {
        $v = isset($positionalParams[$pidx]) ? $positionalParams[$pidx] : null;
        $pidx = $pidx + 1;
        return $v;
    }
    if (isset($params[$name])) return $params[$name];
    if (isset($params[':' . $name])) return $params[':' . $name];
    return null;
}

function _aot_sql_eval($tokens, &$pos, $row, $params, $positionalParams, &$pidx) {
    $v = _aot_sql_term($tokens, $pos, $row, $params, $positionalParams, $pidx);
    while ($pos < count($tokens) && $tokens[$pos]['t'] === 'op' &&
        ($tokens[$pos]['v'] === '+' || $tokens[$pos]['v'] === '-' ||
         $tokens[$pos]['v'] === '*' || $tokens[$pos]['v'] === '/')) {
        $op = $tokens[$pos]['v'];
        $pos = $pos + 1;
        $rhs = _aot_sql_term($tokens, $pos, $row, $params, $positionalParams, $pidx);
        if ($op === '+') {
            $v = (is_int($v) && is_int($rhs)) ? ($v + $rhs) : (floatval($v) + floatval($rhs));
        } elseif ($op === '-') {
            $v = (is_int($v) && is_int($rhs)) ? ($v - $rhs) : (floatval($v) - floatval($rhs));
        } elseif ($op === '*') {
            $v = (is_int($v) && is_int($rhs)) ? ($v * $rhs) : (floatval($v) * floatval($rhs));
        } else {
            $d = floatval($rhs);
            if ($d == 0.0) return null;
            $v = floatval($v) / $d;
        }
    }
    return $v;
}

function _aot_sql_term($tokens, &$pos, $row, $params, $positionalParams, &$pidx) {
    if ($pos >= count($tokens)) return null;
    $tok = $tokens[$pos];
    if ($tok['t'] === 'op' && $tok['v'] === '-') {
        $pos = $pos + 1;
        return 0 - intval(_aot_sql_term($tokens, $pos, $row, $params, $positionalParams, $pidx));
    }
    if ($tok['t'] === 'op' && $tok['v'] === '+') {
        $pos = $pos + 1;
        return _aot_sql_term($tokens, $pos, $row, $params, $positionalParams, $pidx);
    }
    if ($tok['t'] === 'op' && $tok['v'] === '(') {
        $pos = $pos + 1;
        $v = _aot_sql_eval($tokens, $pos, $row, $params, $positionalParams, $pidx);
        if (_aot_sql_is_op($tokens, $pos, ')')) $pos = $pos + 1;
        return $v;
    }
    if ($tok['t'] === 'num' || $tok['t'] === 'str') {
        $pos = $pos + 1;
        return $tok['v'];
    }
    if ($tok['t'] === 'param') {
        $pos = $pos + 1;
        return _aot_sql_param_value($tok['v'], $params, $positionalParams, $pidx);
    }
    if ($tok['t'] === 'word') {
        $pos = $pos + 1;
        $w = $tok['v'];
        if (strtoupper($w) === 'NULL') return null;
        if (strtoupper($w) === 'TRUE') return 1;
        if (strtoupper($w) === 'FALSE') return 0;
        // Optional table.column qualifier: skip "table."
        if (_aot_sql_is_op($tokens, $pos, '.')) {
            $pos = $pos + 1;
            if ($pos < count($tokens) && $tokens[$pos]['t'] === 'word') {
                $w = $tokens[$pos]['v'];
                $pos = $pos + 1;
            }
        }
        if (isset($row[$w])) return $row[$w];
        return null;
    }
    $pos = $pos + 1;
    return null;
}

function _aot_sql_compare($a, $b) {
    if ($a === null || $b === null) return 0;
    $numA = is_int($a) || is_float($a) || (is_string($a) && is_numeric($a));
    $numB = is_int($b) || is_float($b) || (is_string($b) && is_numeric($b));
    if ($numA && $numB) {
        $fa = floatval($a);
        $fb = floatval($b);
        if ($fa < $fb) return -1;
        if ($fa > $fb) return 1;
        return 0;
    }
    return strcmp(strval($a), strval($b));
}

function _aot_sql_cond_or($tokens, &$pos, $row, $params, $positionalParams, &$pidx) {
    $v = _aot_sql_cond_and($tokens, $pos, $row, $params, $positionalParams, $pidx);
    while (_aot_sql_is_word($tokens, $pos, 'OR')) {
        $pos = $pos + 1;
        $rhs = _aot_sql_cond_and($tokens, $pos, $row, $params, $positionalParams, $pidx);
        $v = ($v || $rhs) ? 1 : 0;
    }
    return $v;
}

function _aot_sql_cond_and($tokens, &$pos, $row, $params, $positionalParams, &$pidx) {
    $v = _aot_sql_cond_not($tokens, $pos, $row, $params, $positionalParams, $pidx);
    while (_aot_sql_is_word($tokens, $pos, 'AND')) {
        $pos = $pos + 1;
        $rhs = _aot_sql_cond_not($tokens, $pos, $row, $params, $positionalParams, $pidx);
        $v = ($v && $rhs) ? 1 : 0;
    }
    return $v;
}

function _aot_sql_cond_not($tokens, &$pos, $row, $params, $positionalParams, &$pidx) {
    if (_aot_sql_is_word($tokens, $pos, 'NOT')) {
        $pos = $pos + 1;
        return _aot_sql_cond_not($tokens, $pos, $row, $params, $positionalParams, $pidx) ? 0 : 1;
    }
    return _aot_sql_cond_cmp($tokens, $pos, $row, $params, $positionalParams, $pidx);
}

function _aot_sql_cond_cmp($tokens, &$pos, $row, $params, $positionalParams, &$pidx) {
    if (_aot_sql_is_op($tokens, $pos, '(')) {
        $pos = $pos + 1;
        $v = _aot_sql_cond_or($tokens, $pos, $row, $params, $positionalParams, $pidx);
        if (_aot_sql_is_op($tokens, $pos, ')')) $pos = $pos + 1;
        return $v;
    }
    $lhs = _aot_sql_eval($tokens, $pos, $row, $params, $positionalParams, $pidx);
    if (_aot_sql_is_word($tokens, $pos, 'IS')) {
        $pos = $pos + 1;
        $neg = false;
        if (_aot_sql_is_word($tokens, $pos, 'NOT')) { $neg = true; $pos = $pos + 1; }
        if (_aot_sql_is_word($tokens, $pos, 'NULL')) {
            $pos = $pos + 1;
            $isNull = ($lhs === null);
            return ($neg ? !$isNull : $isNull) ? 1 : 0;
        }
        return 0;
    }
    $op = '';
    if ($pos < count($tokens) && $tokens[$pos]['t'] === 'op') {
        $o = $tokens[$pos]['v'];
        if ($o === '=' || $o === '!=' || $o === '<>' || $o === '<' || $o === '<=' || $o === '>' || $o === '>=') {
            $op = $o;
            $pos = $pos + 1;
        }
    } elseif (_aot_sql_is_word($tokens, $pos, 'LIKE')) {
        $op = 'LIKE';
        $pos = $pos + 1;
    }
    if ($op === '') return $lhs ? 1 : 0;
    $rhs = _aot_sql_eval($tokens, $pos, $row, $params, $positionalParams, $pidx);
    if ($op === 'LIKE') {
        return _aot_sql_like(strval($lhs), strval($rhs)) ? 1 : 0;
    }
    if ($lhs === null || $rhs === null) return 0;
    $cmp = _aot_sql_compare($lhs, $rhs);
    if ($op === '=') return $cmp === 0 ? 1 : 0;
    if ($op === '!=' || $op === '<>') return $cmp !== 0 ? 1 : 0;
    if ($op === '<') return $cmp < 0 ? 1 : 0;
    if ($op === '<=') return $cmp <= 0 ? 1 : 0;
    if ($op === '>') return $cmp > 0 ? 1 : 0;
    if ($op === '>=') return $cmp >= 0 ? 1 : 0;
    return 0;
}

function _aot_sql_like($text, $pattern) {
    $ti = 0; $pi = 0; $star = -1; $match = 0;
    while ($ti < strlen($text)) {
        if ($pi < strlen($pattern) && ($pattern[$pi] === '_' || $pattern[$pi] === $text[$ti])) {
            $ti = $ti + 1; $pi = $pi + 1;
        } elseif ($pi < strlen($pattern) && $pattern[$pi] === '%') {
            $star = $pi; $pi = $pi + 1; $match = $ti;
        } elseif ($star >= 0) {
            $pi = $star + 1; $match = $match + 1; $ti = $match;
        } else {
            return false;
        }
    }
    while ($pi < strlen($pattern) && $pattern[$pi] === '%') $pi = $pi + 1;
    return $pi === strlen($pattern);
}

// PDO row objects use a declared proxy class because the compiler does not
// yet support PHP's general (object) cast or dynamic stdClass properties.
class PDOFetchObject {
    private $row = [];

    function __construct($row) {
        $this->row = $row;
    }

    function __get($name) {
        if (array_key_exists($name, $this->row)) return $this->row[$name];
        return null;
    }

    function __isset($name) {
        return isset($this->row[$name]);
    }
}

// ---------------------------------------------------------------------------
// PDOStatement
// ---------------------------------------------------------------------------
function _aot_pdo_fetch_func($callback, $values) {
    if (is_array($callback) && count($callback) === 2) {
        $recv = $callback[0];
        $meth = $callback[1];
        if (is_object($recv)) return $recv->$meth(...$values);
        if (is_string($recv)) return __aot_call_static_by_name($recv, $meth, $values);
        return false;
    }
    if (is_string($callback)) return call_user_func_array($callback, $values);
    if (is_object($callback)) return $callback(...$values);
    return false;
}

class PDOStatement {
    public $sql = '';
    public $db = null;
    public $params = [];
    public $boundParams = [];
    public $boundParamTypes = [];
    public $rows = [];
    public $rowValues = [];
    public $pos = 0;
    public $affected = 0;
    public $columns = [];
    public $fetchMode = 2;
    public $fetchColumn = 0;
    public $errorCodeValue = '00000';
    public $errorInfoValue = ['00000', null, null];
    public $lastInsert = 0;
    public $mysqlPrepared = false;
    public $mysqlStatementId = null;
    public $mysqlParamNames = [];
    public $mysqlParamCount = 0;
    public $fetchClass = '';
    public $fetchInto = null;
    public $fetchFunc = null;
    public $fetchClassType = false;
    public $ctorArgs = [];

    function __construct($db, $sql) {
        $this->db = $db;
        $this->sql = $sql;
        $this->fetchMode = $db->defaultFetchMode();
    }

    function __destruct() {
        if ($this->mysqlPrepared && $this->mysqlStatementId !== null &&
            $this->db !== null && $this->db->driver === 'mysql') {
            $this->db->closeMysqlStatement($this->mysqlStatementId);
        }
    }

    function setFetchMode($mode, $argument = null, $constructorArgs = null) {
        $this->fetchMode = intval($mode);
        $base = $this->fetchMode & 15;
        if ($base === 7 && $argument !== null) {
            $this->fetchColumn = intval($argument);
        } elseif ($base === 8 && is_string($argument)) {
            $this->fetchClass = $argument;
            $this->ctorArgs = is_array($constructorArgs) ? $constructorArgs : [];
            $this->fetchInto = null;
        } elseif ($base === 9 && is_object($argument)) {
            $this->fetchInto = $argument;
            $this->fetchClass = '';
            $this->ctorArgs = [];
        } elseif ($base === 10) {
            $this->fetchFunc = $argument;
        }
        $this->fetchClassType = ($this->fetchMode & 128) !== 0;
        return true;
    }

    function normalizeBoundParameter($param) {
        if (is_int($param)) {
            if ($param < 1) return null;
            return $param - 1;
        }
        if (!is_string($param) || $param === '') return null;
        if ($param[0] === ':') $param = substr($param, 1);
        if ($param === '') return null;
        return $param;
    }

    function bindValue($param, $value, $type = 2) {
        $key = $this->normalizeBoundParameter($param);
        if ($key === null) return false;
        $this->boundParams[$key] = $value;
        $this->boundParamTypes[$key] = intval($type);
        return true;
    }

    function bindParam($param, &$variable, $type = 2, $length = 0, $driverOptions = null) {
        $key = $this->normalizeBoundParameter($param);
        if ($key === null) return false;
        $this->boundParams[$key] =& $variable;
        $this->boundParamTypes[$key] = intval($type);
        return true;
    }

    function execute($params = []) {
        if (count($params) === 0 && count($this->boundParams) > 0) {
            $this->params = [];
            foreach ($this->boundParams as $key => $value) {
                $type = isset($this->boundParamTypes[$key]) ? $this->boundParamTypes[$key] : 2;
                if ($type === 0) $value = null;
                elseif ($type === 1) $value = intval($value);
                elseif ($type === 5) $value = $value ? 1 : 0;
                $this->params[$key] = $value;
            }
        } else {
            $this->params = $params;
        }
        $this->pos = 0;
        $this->rows = [];
        $this->rowValues = [];
        $this->affected = 0;
        $this->errorCodeValue = '00000';
        $this->errorInfoValue = ['00000', null, null];
        return $this->db->runStatement($this);
    }

    function formatRow($row, $values, $mode, $columns = null) {
        $fullMode = intval($mode);
        $flags = $fullMode & ~15;
        $mode = $fullMode & 15;
        if ($mode === 0) $mode = $this->fetchMode & 15;
        if ($mode === 3) return array_values($values);
        if ($mode === 10) {
            if ($this->fetchFunc === null) return false;
            return _aot_pdo_fetch_func($this->fetchFunc, array_values($values));
        }
        if ($mode === 7) return array_key_exists($this->fetchColumn, $values) ? $values[$this->fetchColumn] : null;
        if ($columns === null) $columns = $this->columns;
        $case = intval($this->db->getAttribute(PDO::ATTR_CASE));
        $named = [];
        $i = 0;
        foreach ($columns as $column) {
            if ($case === PDO::CASE_LOWER) $column = strtolower($column);
            elseif ($case === PDO::CASE_UPPER) $column = strtoupper($column);
            if (!array_key_exists($i, $values)) { $i = $i + 1; continue; }
            $value = $values[$i];
            if ($mode === 11 && array_key_exists($column, $named)) {
                if (!is_array($named[$column])) $named[$column] = [$named[$column]];
                $named[$column][] = $value;
            } else {
                $named[$column] = $value;
            }
            $i = $i + 1;
        }
        if ($mode === 4) {
            $both = $named;
            for ($i = 0; $i < count($values); $i = $i + 1) $both[$i] = $values[$i];
            return $both;
        }
        if ($mode === 5) return new PDOFetchObject($named);
        if ($mode === 8) {
            $ct = ($flags & 128) !== 0 || $this->fetchClassType;
            $cls = $this->fetchClass;
            $props = $named;
            if ($ct) {
                $vals = array_values($values);
                if (count($vals) < 1) return false;
                $cls = $vals[0];
                $props = [];
                $case2 = intval($this->db->getAttribute(PDO::ATTR_CASE));
                for ($i = 1; $i < count($vals); $i++) {
                    $cname = isset($columns[$i]) ? $columns[$i] : (string) $i;
                    if ($case2 === PDO::CASE_LOWER) $cname = strtolower($cname);
                    elseif ($case2 === PDO::CASE_UPPER) $cname = strtoupper($cname);
                    $props[$cname] = $vals[$i];
                }
            }
            $late = ($flags & 256) !== 0 || ($this->fetchMode & 256) !== 0;
            $obj = __aot_new_object_by_name($cls, $this->ctorArgs, $late ? 0 : 1);
            if ($obj === null) return false;
            foreach ($props as $k => $v) $obj->$k = $v;
            if (!$late) __aot_invoke_ctor($obj, $this->ctorArgs);
            return $obj;
        }
        if ($mode === 9) {
            if ($this->fetchInto === null) return false;
            foreach ($named as $k => $v) $this->fetchInto->$k = $v;
            return $this->fetchInto;
        }
        return $named;
    }

    function fetch($mode = -1, $orientation = 0, $offset = 0) {
        $m = $mode === -1 ? $this->fetchMode : intval($mode);
        if (($m & 15) === 0) $m = ($m & ~15) | ($this->fetchMode & 15);
        if ($this->pos >= count($this->rows)) return false;
        $index = $this->pos;
        $row = $this->rows[$index];
        $values = isset($this->rowValues[$index]) ? $this->rowValues[$index] : array_values($row);
        $this->pos = $this->pos + 1;
        return $this->formatRow($row, $values, $m);
    }

    function fetchAll($mode = -1, $argument = null, $constructorArgs = null) {
        $m = $mode === -1 ? $this->fetchMode : intval($mode);
        $flags = $m & 224;
        $baseMode = $m & 15;
        if ($baseMode === 0) $baseMode = $this->fetchMode & 15;
        $out = [];
        if ($baseMode === 12) {
            if (count($this->columns) !== 2) return false;
            while (true) {
                $values = $this->fetch(3);
                if ($values === false) break;
                $out[$values[0]] = $values[1];
            }
            return $out;
        }
        if ($baseMode === 8 && is_string($argument)) {
            $this->fetchClass = $argument;
            $this->ctorArgs = is_array($constructorArgs) ? $constructorArgs : [];
            $this->fetchInto = null;
        } elseif ($baseMode === 9 && is_object($argument)) {
            $this->fetchInto = $argument;
            $this->fetchClass = '';
        } elseif ($baseMode === 10 && $argument !== null) {
            $this->fetchFunc = $argument;
        }
        if ($baseMode === 8 && (($flags & 128) !== 0 || ($this->fetchMode & 128) !== 0)) {
            $this->fetchClassType = true;
        }
        $columnIndex = $argument === null
            ? (($mode === -1 && $baseMode === 7) ? $this->fetchColumn : (($baseMode === 7 && ($flags & 32) !== 0) ? 1 : 0))
            : intval($argument);
        if ($baseMode === 7 && ($columnIndex < 0 || $columnIndex >= count($this->columns))) {
            throw new ValueError('Column index out of range');
        }
        if (($flags & 96) !== 0) {
            while (true) {
                $values = $this->fetch(3);
                if ($values === false) break;
                if (count($values) === 0) continue;
                $key = $values[0];
                if ($baseMode === 7) {
                    $formatted = $values[$columnIndex];
                } else {
                    $restValues = array_slice($values, 1);
                    $restColumns = array_slice($this->columns, 1);
                    $restRow = [];
                    foreach ($restColumns as $i => $column) {
                        if (array_key_exists($i, $restValues)) $restRow[$column] = $restValues[$i];
                    }
                    $formatted = $this->formatRow($restRow, $restValues, $baseMode | $flags, $restColumns);
                }
                if (($flags & 64) !== 0) {
                    $out[$key] = $formatted;
                } else {
                    if (!isset($out[$key])) $out[$key] = [];
                    $out[$key][] = $formatted;
                }
            }
            return $out;
        }
        if ($baseMode === 7) {
            while (true) {
                $values = $this->fetch(3);
                if ($values === false) break;
                $out[] = $values[$columnIndex];
            }
            return $out;
        }
        while (true) {
            $row = $this->fetch($baseMode);
            if ($row === false) break;
            $out[] = $row;
        }
        return $out;
    }

    function fetchColumn($column = 0) {
        $row = $this->fetch(3);
        if ($row === false) return false;
        $column = intval($column);
        if ($column < 0 || $column >= count($this->columns)) {
            throw new ValueError('Column index out of range');
        }
        return array_key_exists($column, $row) ? $row[$column] : null;
    }

    function nextRowset() {
        if ($this->db === null || $this->db->driver !== 'mysql') return false;
        $this->pos = 0;
        $ok = $this->db->nextMysqlRowset($this);
        if (!$ok) {
            $this->errorCodeValue = $this->db->errorCodeValue;
            $this->errorInfoValue = $this->db->errorInfoValue;
        }
        return $ok;
    }
    function closeCursor() {
        if ($this->db === null || $this->db->driver !== 'mysql') {
            $this->rows = [];
            $this->rowValues = [];
            $this->columns = [];
            $this->pos = 0;
            return true;
        }
        while (($this->db->mysqlServerStatus & 8) !== 0) {
            if (!$this->db->nextMysqlRowset($this)) return false;
        }
        $this->rows = [];
        $this->rowValues = [];
        $this->columns = [];
        $this->pos = 0;
        return true;
    }
    function rowCount() { return $this->affected; }
    function columnCount() { return count($this->columns); }
    function errorCode() { return $this->errorCodeValue; }
    function errorInfo() { return $this->errorInfoValue; }
}

// ---------------------------------------------------------------------------
// PDO + SQLite and MySQL drivers
// ---------------------------------------------------------------------------
class PDO {
    const ERRMODE_SILENT = 0;
    const ERRMODE_WARNING = 1;
    const ERRMODE_EXCEPTION = 2;
    const PARAM_NULL = 0;
    const PARAM_INT = 1;
    const PARAM_STR = 2;
    const PARAM_LOB = 3;
    const PARAM_STMT = 4;
    const PARAM_BOOL = 5;
    const FETCH_DEFAULT = 0;
    const FETCH_LAZY = 1;
    const FETCH_ASSOC = 2;
    const FETCH_NUM = 3;
    const FETCH_BOTH = 4;
    const FETCH_OBJ = 5;
    const FETCH_BOUND = 6;
    const FETCH_COLUMN = 7;
    const FETCH_CLASS = 8;
    const FETCH_INTO = 9;
    const FETCH_FUNC = 10;
    const FETCH_NAMED = 11;
    const FETCH_KEY_PAIR = 12;
    const FETCH_GROUP = 32;
    const FETCH_UNIQUE = 64;
    const FETCH_CLASSTYPE = 128;
    const FETCH_PROPS_LATE = 256;
    const FETCH_SERIALIZE = 512;
    const ATTR_AUTOCOMMIT = 0;
    const ATTR_CASE = 1;
    const ATTR_TIMEOUT = 2;
    const ATTR_ERRMODE = 3;
    const ATTR_DEFAULT_FETCH_MODE = 4;
    const ATTR_DRIVER_NAME = 16;
    const ATTR_STRINGIFY_FETCHES = 17;
    const ATTR_EMULATE_PREPARES = 20;
    const MYSQL_ATTR_INIT_COMMAND = 1002;
    const MYSQL_ATTR_USE_BUFFERED_QUERY = 1000;
    const MYSQL_ATTR_SSL_CA = 1009;
    const MYSQL_ATTR_SSL_CAPATH = 1010;
    const MYSQL_ATTR_SSL_CERT = 1011;
    const MYSQL_ATTR_SSL_CIPHER = 1012;
    const MYSQL_ATTR_SSL_KEY = 1013;
    const MYSQL_ATTR_SSL_VERIFY_SERVER_CERT = 1014;
    const CASE_NATURAL = 0;
    const CASE_LOWER = 1;
    const CASE_UPPER = 2;

    public $dsn = '';
    public $path = '';
    public $memory = false;
    public $attrs = [];
    public $tables = [];
    public $errorCodeValue = '00000';
    public $errorInfoValue = ['00000', null, null];
    public $lastInsertIdValue = 0;
    public $txActive = false;
    public $txSnapshot = [];
    public $driver = 'sqlite';
    public $mysqlStream = false;
    public $mysqlHost = '';
    public $mysqlPort = 3306;
    public $mysqlUser = '';
    public $mysqlPassword = '';
    public $mysqlUnixSocket = false;
    public $mysqlServerStatus = 0;
    public $mysqlBinaryRows = false;
    private $mysqlCharset = 'utf8mb4';

    function __construct($dsn, $username = '', $password = '', $options = []) {
        $this->dsn = $dsn;
        $this->attrs = [
            0 => true, 1 => 0, 2 => 0, 3 => 2, 4 => 2, 17 => false, 20 => true,
        ];
        if (is_array($options)) {
            foreach ($options as $k => $v) $this->attrs[intval($k)] = $v;
        }
        if (strncmp($dsn, 'sqlite:', 7) === 0) {
            $target = substr($dsn, 7);
            if ($target === ':memory:') $this->memory = true;
            else $this->path = $target;
            return;
        }
        if (strncmp($dsn, 'mysql:', 6) === 0) {
            $this->driver = 'mysql';
            $this->connectMysql(substr($dsn, 6), $username, $password, $options);
            return;
        }
        // Construction failures throw regardless of ATTR_ERRMODE.
        throw new PDOException('could not find driver');
    }

    function __destruct() {
        if ($this->mysqlStream !== false && $this->mysqlStream !== null) {
            fclose($this->mysqlStream);
            $this->mysqlStream = false;
        }
    }

    static function getAvailableDrivers() { return ['sqlite', 'mysql']; }

    function connectMysql($dsnOptions, $username, $password, $options) {
        $settings = ['host' => 'localhost', 'port' => 3306, 'dbname' => '', 'charset' => 'utf8mb4', 'unix_socket' => ''];
        foreach (explode(';', $dsnOptions) as $part) {
            $pair = explode('=', $part, 2);
            if (count($pair) === 2) $settings[strtolower(trim($pair[0]))] = trim($pair[1]);
        }
        $this->mysqlHost = '' . $settings['host'];
        $this->mysqlPort = intval($settings['port']);
        $this->mysqlUser = '' . $username;
        $this->mysqlPassword = '' . $password;
        $this->mysqlCharset = $settings['charset'] === '' ? 'utf8mb4' : '' . $settings['charset'];
        $timeout = isset($this->attrs[2]) ? floatval($this->attrs[2]) : 0.0;
        $this->mysqlUnixSocket = $settings['unix_socket'] !== '';
        $mysqlHostTrim = _aot_sock_strip_brackets($this->mysqlHost);
        $address = $this->mysqlUnixSocket
            ? 'unix://' . $settings['unix_socket']
            : 'tcp://' . _aot_sock_url_host($mysqlHostTrim) . ':' . $this->mysqlPort;
        $sslOpts = $this->mysqlSslOptions($options);
        $ctx = count($sslOpts) > 0 ? stream_context_create(['ssl' => $sslOpts]) : null;
        $errorCode = 0;
        $errorMessage = '';
        $this->mysqlStream = stream_socket_client($address, $errorCode, $errorMessage, $timeout, 0, $ctx);
        if ($this->mysqlStream === false) {
            throw new PDOException('SQLSTATE[HY000] [2002] ' . $errorMessage);
        }
        if (!$this->mysqlHandshake($settings['dbname'], $sslOpts)) {
            if ($this->mysqlStream !== false) fclose($this->mysqlStream);
            $this->mysqlStream = false;
            throw new PDOException('MySQL authentication or protocol negotiation failed');
        }
        $charset = '' . $settings['charset'];
        if ($charset !== '') {
            if (preg_match('/^[A-Za-z0-9_]+$/', $charset) !== 1) {
                fclose($this->mysqlStream);
                $this->mysqlStream = false;
                throw new PDOException('Invalid MySQL connection charset');
            }
            if ($this->exec('SET NAMES ' . $charset) === false) {
                fclose($this->mysqlStream);
                $this->mysqlStream = false;
                throw new PDOException('MySQL could not select the requested connection charset');
            }
        }
        if (isset($options[self::MYSQL_ATTR_INIT_COMMAND])) {
            if (!$this->exec($options[self::MYSQL_ATTR_INIT_COMMAND])) {
                fclose($this->mysqlStream);
                $this->mysqlStream = false;
                throw new PDOException('MySQL initialization command failed');
            }
        }
    }

    function mysqlSslOptions($options) {
        if ($this->mysqlUnixSocket) return [];
        $cfg = [];
        $all = [];
        if (is_array($options)) {
            foreach ($options as $k => $v) $all[intval($k)] = $v;
        }
        foreach ($this->attrs as $k => $v) $all[intval($k)] = $v;
        $ca = isset($all[self::MYSQL_ATTR_SSL_CA]) ? '' . $all[self::MYSQL_ATTR_SSL_CA] : '';
        $caPath = isset($all[self::MYSQL_ATTR_SSL_CAPATH]) ? '' . $all[self::MYSQL_ATTR_SSL_CAPATH] : '';
        $cert = isset($all[self::MYSQL_ATTR_SSL_CERT]) ? '' . $all[self::MYSQL_ATTR_SSL_CERT] : '';
        $key = isset($all[self::MYSQL_ATTR_SSL_KEY]) ? '' . $all[self::MYSQL_ATTR_SSL_KEY] : '';
        if ($ca === '' && $caPath === '' && $cert === '' && $key === '') return [];
        if ($ca !== '') $cfg['cafile'] = $ca;
        elseif ($caPath !== '') {
            $bundle = _aot_mysql_ca_bundle_from_dir($caPath);
            $cfg['cafile'] = $bundle === false ? $caPath : $bundle;
        }
        if ($cert !== '') $cfg['local_cert'] = $cert;
        if ($key !== '') $cfg['local_pk'] = $key;
        $verify = !isset($all[self::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT]) ||
            (bool) $all[self::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT];
        $cfg['verify_peer'] = $verify;
        $cfg['verify_peer_name'] = $verify;
        if ($this->mysqlHost !== '') $cfg['peer_name'] = $this->mysqlHost;
        return $cfg;
    }

    function mysqlHandshake($database, $sslOpts = []) {
        $packet = _aot_mysql_read_packet($this->mysqlStream);
        if ($packet === false) return false;
        $greeting = $packet['payload'];
        $length = strlen($greeting);
        if ($length < 34 || ord($greeting[0]) !== 10) return false;
        $pos = 1;
        while ($pos < $length && $greeting[$pos] !== "\0") $pos = $pos + 1;
        $pos = $pos + 1;
        if ($pos + 4 + 8 + 1 + 2 > $length) return false;
        $pos = $pos + 4;
        $salt = substr($greeting, $pos, 8);
        $pos = $pos + 9;
        $capLow = ord($greeting[$pos]) | (ord($greeting[$pos + 1]) << 8);
        $pos = $pos + 2;
        if ($pos >= $length) return false;
        $charset = ord($greeting[$pos]);
        $pos = $pos + 1 + 2;
        if ($pos + 2 > $length) return false;
        $capHigh = ord($greeting[$pos]) | (ord($greeting[$pos + 1]) << 8);
        $serverCaps = $capLow | ($capHigh << 16);
        $pos = $pos + 2;
        $authLength = $pos < $length ? ord($greeting[$pos]) : 0;
        $pos = $pos + 1 + 10;
        $saltLength = $authLength > 8 ? $authLength - 8 : 13;
        if ($saltLength < 13) $saltLength = 13;
        if ($pos < $length) $salt .= substr($greeting, $pos, $saltLength);
        $salt = rtrim($salt, "\0");
        $pos = $pos + $saltLength;
        $plugin = 'mysql_native_password';
        if (($serverCaps & 524288) !== 0 && $pos < $length) {
            $plugin = rtrim(substr($greeting, $pos), "\0");
            if ($plugin === '') $plugin = 'mysql_native_password';
        }
        // CLIENT_MULTI_STATEMENTS (65536) + CLIENT_MULTI_RESULTS (131072)
        // enable stored procedures and multi-statement queries via nextRowset().
        $clientCaps = 1 | 4 | 8 | 512 | 8192 | 32768 | 65536 | 131072 | 524288;
        $clientCaps = $clientCaps & $serverCaps;
        if (($clientCaps & 512) === 0 || ($clientCaps & 32768) === 0) return false;
        if ($database === '') $clientCaps = $clientCaps & ~8;
        $responseSeq = 1;
        if (is_array($sslOpts) && count($sslOpts) > 0) {
            if (($serverCaps & 2048) === 0) return false;
            $clientCaps = $clientCaps | 2048;
            $sslRequest = chr($clientCaps & 255) . chr(($clientCaps >> 8) & 255) .
                chr(($clientCaps >> 16) & 255) . chr(($clientCaps >> 24) & 255) .
                pack('V', 16777216) . chr($charset === 0 ? 45 : $charset) . str_repeat("\0", 23);
            if (!_aot_mysql_write_packet($this->mysqlStream, $sslRequest, 1)) return false;
            if (stream_socket_enable_crypto($this->mysqlStream, true, STREAM_CRYPTO_METHOD_TLS_CLIENT) !== true) {
                return false;
            }
            $responseSeq = 2;
        }
        $auth = _aot_mysql_scramble($plugin, $this->mysqlPassword, $salt);
        if ($auth === false) return false;
        $response = chr($clientCaps & 255) . chr(($clientCaps >> 8) & 255) .
            chr(($clientCaps >> 16) & 255) . chr(($clientCaps >> 24) & 255) .
            pack('V', 16777216) . chr($charset === 0 ? 45 : $charset) . str_repeat("\0", 23) .
            $this->mysqlUser . "\0" . chr(strlen($auth)) . $auth;
        if (($clientCaps & 8) !== 0) $response .= $database . "\0";
        if (($clientCaps & 524288) !== 0) $response .= $plugin . "\0";
        if (!_aot_mysql_write_packet($this->mysqlStream, $response, $responseSeq)) return false;
        $reply = _aot_mysql_read_packet($this->mysqlStream);
        if ($reply === false) return false;
        $payload = $reply['payload'];
        if ($payload !== '' && ord($payload[0]) === 254) {
            $end = strpos($payload, "\0", 1);
            if ($end === false) return false;
            $plugin = substr($payload, 1, $end - 1);
            $salt = rtrim(substr($payload, $end + 1), "\0");
            $auth = _aot_mysql_scramble($plugin, $this->mysqlPassword, $salt);
            if ($auth === false || !_aot_mysql_write_packet($this->mysqlStream, $auth, ($reply['sequence'] + 1) & 255)) return false;
            $reply = _aot_mysql_read_packet($this->mysqlStream);
            if ($reply === false) return false;
            $payload = $reply['payload'];
        }
        if ($payload !== '' && ord($payload[0]) === 1) {
            if (strlen($payload) > 1 && ord($payload[1]) === 3) {
                $reply = _aot_mysql_read_packet($this->mysqlStream);
                if ($reply === false) return false;
                $payload = $reply['payload'];
            } elseif (strlen($payload) > 1 && ord($payload[1]) === 4) {
                if ($plugin !== 'caching_sha2_password' || strlen($salt) === 0 ||
                    !_aot_mysql_write_packet($this->mysqlStream, "\x02", ($reply['sequence'] + 1) & 255)) return false;
                $keyPacket = _aot_mysql_read_packet($this->mysqlStream);
                if ($keyPacket === false || $keyPacket['payload'] === '') return false;
                $keyPayload = $keyPacket['payload'];
                if (ord($keyPayload[0]) === 1) $keyPayload = substr($keyPayload, 1);
                $publicKey = openssl_pkey_get_public($keyPayload);
                if ($publicKey === false) return false;
                $passwordData = $this->mysqlPassword . "\0";
                $encryptedInput = '';
                for ($i = 0; $i < strlen($passwordData); $i++) {
                    $encryptedInput .= chr(ord($passwordData[$i]) ^ ord($salt[$i % strlen($salt)]));
                }
                $encryptedPassword = '';
                if (!openssl_public_encrypt($encryptedInput, $encryptedPassword, $publicKey, OPENSSL_PKCS1_OAEP_PADDING)) {
                    return false;
                }
                if (!_aot_mysql_write_packet($this->mysqlStream, $encryptedPassword, ($keyPacket['sequence'] + 1) & 255)) {
                    return false;
                }
                $reply = _aot_mysql_read_packet($this->mysqlStream);
                if ($reply === false) return false;
                $payload = $reply['payload'];
            }
        }
        if ($payload === '' || ord($payload[0]) !== 0) return false;
        return true;
    }

    function defaultFetchMode() {
        if (isset($this->attrs[4])) return intval($this->attrs[4]);
        return 2;
    }

    function setAttribute($attr, $value) {
        $a = intval($attr);
        if ($a === self::ATTR_EMULATE_PREPARES && $this->driver !== 'mysql') return false;
        if (!in_array($a, [
            self::ATTR_CASE,
            self::ATTR_ERRMODE,
            self::ATTR_DEFAULT_FETCH_MODE,
            self::ATTR_STRINGIFY_FETCHES,
            self::ATTR_EMULATE_PREPARES
        ], true)) return false;
        $this->attrs[$a] = $value;
        return true;
    }

    function getAttribute($attr) {
        $a = intval($attr);
        if ($a === self::ATTR_DRIVER_NAME) return $this->driver;
        if (isset($this->attrs[$a])) return $this->attrs[$a];
        return null;
    }

    function fail($code, $message) {
        $this->errorCodeValue = $code;
        $this->errorInfoValue = [$code, 0, $message];
        $mode = isset($this->attrs[3]) ? intval($this->attrs[3]) : 0;
        if ($mode === 2) throw new PDOException($message);
        return false;
    }

    function errorCode() { return $this->errorCodeValue; }
    function errorInfo() { return $this->errorInfoValue; }
    function lastInsertId($name = '') { return strval($this->lastInsertIdValue); }

    function quote($str, $type = 2) {
        if ($str === null) return "''";
        if ($this->driver !== 'mysql') return "'" . str_replace("'", "''", strval($str)) . "'";
        $hex = bin2hex(strval($str));
        if (intval($type) === self::PARAM_LOB) return "X'" . $hex . "'";
        return "CONVERT(X'" . $hex . "' USING " . $this->mysqlCharset . ')';
    }

    function mysqlValue($value) {
        if ($value === null) return 'NULL';
        if (is_bool($value)) return $value ? '1' : '0';
        if (is_int($value) || is_float($value)) return '' . $value;
        return $this->quote($value);
    }

    function interpolateMysqlSql($sql, $params, $hasPositional) {
        $out = '';
        $quoteChar = '';
        $lineComment = false;
        $blockComment = false;
        $n = strlen($sql);
        $positionalIndex = 0;
        $i = 0;
        while ($i < $n) {
            $c = $sql[$i];
            $next = $i + 1 < $n ? $sql[$i + 1] : '';
            if ($lineComment) {
                $out .= $c;
                if ($c === "\n") $lineComment = false;
                $i = $i + 1;
                continue;
            }
            if ($blockComment) {
                $out .= $c;
                if ($c === '*' && $next === '/') {
                    $out .= '/';
                    $i = $i + 2;
                    $blockComment = false;
                } else $i = $i + 1;
                continue;
            }
            if ($quoteChar !== '') {
                $out .= $c;
                if ($c === '\\' && $i + 1 < $n) {
                    $out .= $next;
                    $i = $i + 2;
                    continue;
                }
                if ($c === $quoteChar) {
                    if ($next === $quoteChar) {
                        $out .= $next;
                        $i = $i + 2;
                        continue;
                    }
                    $quoteChar = '';
                }
                $i = $i + 1;
                continue;
            }
            if ($c === "'" || $c === '"' || $c === '`') {
                $quoteChar = $c;
                $out .= $c;
                $i = $i + 1;
                continue;
            }
            if ($c === '#' || ($c === '-' && $next === '-' &&
                ($i + 2 >= $n || $sql[$i + 2] === ' ' || $sql[$i + 2] === "\t" || $sql[$i + 2] === "\r" || $sql[$i + 2] === "\n"))) {
                $lineComment = true;
                $out .= $c;
                $i = $i + 1;
                continue;
            }
            if ($c === '/' && $next === '*') {
                $blockComment = true;
                $out .= '/*';
                $i = $i + 2;
                continue;
            }
            if ($c === '?' && $hasPositional) {
                if (!array_key_exists($positionalIndex, $params)) return false;
                $out .= $this->mysqlValue($params[$positionalIndex]);
                $positionalIndex = $positionalIndex + 1;
                $i = $i + 1;
                continue;
            }
            if ($c === ':' && $next !== ':' && $i + 1 < $n &&
                (ctype_alpha($next) || $next === '_')) {
                $end = $i + 2;
                while ($end < $n && (ctype_alnum($sql[$end]) || $sql[$end] === '_')) $end = $end + 1;
                $name = substr($sql, $i + 1, $end - $i - 1);
                if (!array_key_exists($name, $params)) return false;
                $out .= $this->mysqlValue($params[$name]);
                $i = $end;
                continue;
            }
            $out .= $c;
            $i = $i + 1;
        }
        return $out;
    }

    function mysqlFailPacket($payload) {
        if ($payload === '' || ord($payload[0]) !== 255) return false;
        $code = strlen($payload) >= 3 ? ord($payload[1]) | (ord($payload[2]) << 8) : 0;
        $position = 3;
        $state = 'HY000';
        if (strlen($payload) >= 9 && $payload[3] === '#') {
            $state = substr($payload, 4, 5);
            $position = 9;
        }
        $message = substr($payload, $position);
        $this->errorCodeValue = $state;
        $this->errorInfoValue = [$state, $code, $message];
        $mode = isset($this->attrs[3]) ? intval($this->attrs[3]) : 2;
        if ($mode === 2) throw new PDOException($message);
        return false;
    }

    function mysqlRewritePreparedSql($sql) {
        $out = '';
        $names = [];
        $quoteChar = '';
        $lineComment = false;
        $blockComment = false;
        $n = strlen($sql);
        $i = 0;
        while ($i < $n) {
            $c = $sql[$i];
            $next = $i + 1 < $n ? $sql[$i + 1] : '';
            if ($lineComment) {
                $out .= $c;
                if ($c === "\n") $lineComment = false;
                $i++;
                continue;
            }
            if ($blockComment) {
                $out .= $c;
                if ($c === '*' && $next === '/') {
                    $out .= '/';
                    $i += 2;
                    $blockComment = false;
                } else $i++;
                continue;
            }
            if ($quoteChar !== '') {
                $out .= $c;
                if ($c === '\\' && $i + 1 < $n) {
                    $out .= $next;
                    $i += 2;
                    continue;
                }
                if ($c === $quoteChar) {
                    if ($next === $quoteChar) {
                        $out .= $next;
                        $i += 2;
                        continue;
                    }
                    $quoteChar = '';
                }
                $i++;
                continue;
            }
            if ($c === "'" || $c === '"' || $c === '`') {
                $quoteChar = $c;
                $out .= $c;
                $i++;
                continue;
            }
            if ($c === '#' || ($c === '-' && $next === '-' &&
                ($i + 2 >= $n || $sql[$i + 2] === ' ' || $sql[$i + 2] === "\t" ||
                    $sql[$i + 2] === "\r" || $sql[$i + 2] === "\n"))) {
                $lineComment = true;
                $out .= $c;
                $i++;
                continue;
            }
            if ($c === '/' && $next === '*') {
                $blockComment = true;
                $out .= '/*';
                $i += 2;
                continue;
            }
            if ($c === '?') {
                $names[] = '?';
                $out .= '?';
                $i++;
                continue;
            }
            if ($c === ':' && $next !== ':' && $next !== '=' &&
                $i + 1 < $n && (ctype_alpha($next) || $next === '_')) {
                $end = $i + 2;
                while ($end < $n && (ctype_alnum($sql[$end]) || $sql[$end] === '_')) $end++;
                $names[] = substr($sql, $i + 1, $end - $i - 1);
                $out .= '?';
                $i = $end;
                continue;
            }
            $out .= $c;
            $i++;
        }
        return ['sql' => $out, 'names' => $names];
    }

    function mysqlPrepareStatement($stmt) {
        if ($this->mysqlStream === false || $this->mysqlStream === null) {
            return $this->fail('HY000', 'MySQL connection is closed');
        }
        $rewritten = $this->mysqlRewritePreparedSql($stmt->sql);
        $stmt->mysqlParamNames = $rewritten['names'];
        if (!_aot_mysql_write_packet($this->mysqlStream, "\x16" . $rewritten['sql'], 0)) {
            return $this->fail('HY000', 'MySQL statement prepare write failed');
        }
        $packet = _aot_mysql_read_packet($this->mysqlStream);
        if ($packet === false || $packet['payload'] === '') {
            return $this->fail('HY000', 'MySQL statement prepare returned an incomplete response');
        }
        $payload = $packet['payload'];
        if (ord($payload[0]) === 255) return $this->mysqlFailPacket($payload);
        if (ord($payload[0]) !== 0 || strlen($payload) < 12) {
            return $this->fail('HY000', 'Invalid MySQL statement prepare response');
        }
        $stmt->mysqlStatementId = unpack('V', substr($payload, 1, 4))[1];
        $columnCount = ord($payload[5]) | (ord($payload[6]) << 8);
        $parameterCount = ord($payload[7]) | (ord($payload[8]) << 8);
        if ($parameterCount !== count($stmt->mysqlParamNames)) {
            $this->closeMysqlStatement($stmt->mysqlStatementId);
            $stmt->mysqlStatementId = null;
            return $this->fail('HY000', 'MySQL prepared parameter count does not match placeholders');
        }
        for ($i = 0; $i < $parameterCount; $i++) {
            $parameter = _aot_mysql_read_packet($this->mysqlStream);
            if ($parameter === false || $parameter['payload'] === '' || ord($parameter['payload'][0]) === 255) {
                $this->closeMysqlStatement($stmt->mysqlStatementId);
                $stmt->mysqlStatementId = null;
                return $this->fail('HY000', 'Incomplete MySQL prepared parameter metadata');
            }
        }
        if ($parameterCount > 0) {
            $terminator = _aot_mysql_read_packet($this->mysqlStream);
            if ($terminator === false) return $this->fail('HY000', 'Missing MySQL prepared parameter terminator');
        }
        for ($i = 0; $i < $columnCount; $i++) {
            $column = _aot_mysql_read_packet($this->mysqlStream);
            if ($column === false || $column['payload'] === '' || ord($column['payload'][0]) === 255) {
                $this->closeMysqlStatement($stmt->mysqlStatementId);
                $stmt->mysqlStatementId = null;
                return $this->fail('HY000', 'Incomplete MySQL prepared result metadata');
            }
        }
        if ($columnCount > 0) {
            $terminator = _aot_mysql_read_packet($this->mysqlStream);
            if ($terminator === false) return $this->fail('HY000', 'Missing MySQL prepared result terminator');
        }
        $stmt->mysqlParamCount = $parameterCount;
        $stmt->mysqlPrepared = true;
        return true;
    }

    function closeMysqlStatement($statementId) {
        if ($this->mysqlStream === false || $this->mysqlStream === null) return false;
        return _aot_mysql_write_packet($this->mysqlStream, "\x19" . pack('V', intval($statementId)), 0);
    }

    function mysqlExecutePayload($stmt, $params) {
        $values = [];
        $types = [];
        $nullBitmap = str_repeat("\0", intdiv($stmt->mysqlParamCount + 7, 8));
        foreach ($stmt->mysqlParamNames as $index => $name) {
            $sourceKey = $name === '?' ? $index : $name;
            if (!array_key_exists($sourceKey, $params)) {
                return false;
            }
            $value = $params[$sourceKey];
            $boundType = isset($stmt->boundParamTypes[$sourceKey]) ? $stmt->boundParamTypes[$sourceKey] : null;
            if ($boundType === self::PARAM_NULL || $value === null) {
                $nullBitmap[intdiv($index, 8)] = chr(ord($nullBitmap[intdiv($index, 8)]) | (1 << ($index % 8)));
                $types[] = chr(6) . chr(0);
                continue;
            }
            if ($boundType === self::PARAM_INT || $boundType === self::PARAM_BOOL) {
                if ($boundType === self::PARAM_BOOL) {
                    $types[] = chr(1) . chr(0);
                    $values[] = chr($value ? 1 : 0);
                } else {
                    $types[] = chr(8) . chr(0);
                    $values[] = pack('P', intval($value));
                }
            } elseif ($boundType === self::PARAM_LOB) {
                $types[] = chr(252) . chr(0);
                $values[] = _aot_mysql_lenenc_string($value);
            } elseif ($boundType === self::PARAM_STR) {
                $types[] = chr(253) . chr(0);
                $values[] = _aot_mysql_lenenc_string($value);
            } elseif (is_bool($value)) {
                $types[] = chr(1) . chr(0);
                $values[] = chr($value ? 1 : 0);
            } elseif (is_int($value)) {
                $types[] = chr(8) . chr(0);
                $values[] = pack('P', $value);
            } elseif (is_float($value)) {
                // MYSQL_TYPE_DOUBLE (8): pack('e') emits an 8-byte IEEE-754
                // double in AOT/Stdlib; declaring type 5 (FLOAT, 4 bytes)
                // would shift every following parameter in the wire payload.
                $types[] = chr(8) . chr(0);
                $values[] = pack('e', $value);
            } else {
                $types[] = chr(253) . chr(0);
                $values[] = _aot_mysql_lenenc_string($value);
            }
        }
        return "\x17" . pack('V', intval($stmt->mysqlStatementId)) . chr(0) . pack('V', 1) .
            $nullBitmap . chr(1) . implode('', $types) . implode('', $values);
    }

    function mysqlBinaryValue($data, &$position, $type, $flags) {
        $unsigned = ($flags & 32) !== 0;
        if ($type === 1 || $type === 13) $length = $type === 1 ? 1 : 2;
        elseif ($type === 2) $length = 2;
        elseif ($type === 3) $length = 4;
        elseif ($type === 9) $length = 3;
        elseif ($type === 8) $length = 8;
        elseif ($type === 4) $length = 4;
        elseif ($type === 5) $length = 8;
        else {
            if ($type === 7 || $type === 10 || $type === 11 || $type === 12) {
                if ($position >= strlen($data)) return false;
                $temporalLength = ord($data[$position]);
                $position++;
                if ($position + $temporalLength > strlen($data)) return false;
                $temporal = substr($data, $position, $temporalLength);
                $position += $temporalLength;
                if ($temporalLength === 0) return '0000-00-00';
                if ($type === 11) {
                    $temporal = str_pad($temporal, 12, "\0");
                    $days = unpack('V', substr($temporal, 1, 4))[1];
                    $hour = ord($temporal[5]) + $days * 24;
                    $time = ($temporal[0] !== "\0" ? '-' : '') .
                        sprintf('%02d:%02d:%02d', $hour, ord($temporal[6]), ord($temporal[7]));
                    if ($temporalLength === 12) {
                        $microseconds = unpack('V', substr($temporal, 8, 4))[1];
                        $time .= '.' . str_pad('' . $microseconds, 6, '0', STR_PAD_LEFT);
                    }
                    return $time;
                }
                $year = unpack('v', substr($temporal, 0, 2))[1];
                $date = sprintf('%04d-%02d-%02d', $year, ord($temporal[2]), ord($temporal[3]));
                if ($temporalLength >= 7) {
                    $date .= sprintf(' %02d:%02d:%02d', ord($temporal[4]), ord($temporal[5]), ord($temporal[6]));
                }
                if ($temporalLength === 11) {
                    $microseconds = unpack('V', $temporal, 7)[1];
                    $date .= '.' . str_pad('' . $microseconds, 6, '0', STR_PAD_LEFT);
                }
                return $date;
            }
            $value = _aot_mysql_read_lenenc_string($data, $position);
            if ($value === false) return false;
            if ($value !== null && in_array($type, [0, 246], true) && is_numeric($value)) return $value;
            return $value;
        }
        if ($position + $length > strlen($data)) return false;
        $raw = substr($data, $position, $length);
        $position += $length;
        if ($type === 4) return unpack('g', $raw)[1];
        if ($type === 5) return unpack('e', $raw)[1];
        if ($length === 1) {
            $value = ord($raw[0]);
            if (!$unsigned && $value >= 128) $value -= 256;
            return $value;
        }
        if ($length === 2) return unpack($unsigned ? 'v' : 's', $raw)[1];
        if ($length === 3) {
            $value = ord($raw[0]) | (ord($raw[1]) << 8) | (ord($raw[2]) << 16);
            if (!$unsigned && $value >= 8388608) $value -= 16777216;
            return $value;
        }
        if ($length === 4) {
            $value = unpack('V', $raw)[1];
            if (!$unsigned && $value >= 2147483648) $value -= 4294967296;
            return $value;
        }
        return unpack($unsigned ? 'P' : 'q', $raw)[1];
    }

    function readMysqlResultSet($stmt, $payload, $binaryRows) {
        $stmt->pos = 0;
        if (ord($payload[0]) === 255) return $this->mysqlFailPacket($payload);
        if (ord($payload[0]) === 0) {
            $offset = 1;
            $affected = _aot_mysql_read_lenenc($payload, $offset);
            $insertId = _aot_mysql_read_lenenc($payload, $offset);
            $this->mysqlServerStatus = strlen($payload) >= $offset + 2
                ? ord($payload[$offset]) | (ord($payload[$offset + 1]) << 8)
                : 0;
            $stmt->affected = intval($affected);
            $stmt->columns = [];
            $stmt->rows = [];
            $stmt->rowValues = [];
            if (intval($insertId) > 0) $this->lastInsertIdValue = intval($insertId);
            return true;
        }
        $offset = 0;
        $columnCount = _aot_mysql_read_lenenc($payload, $offset);
        if ($columnCount === null || $columnCount < 0 || $columnCount > 65535) {
            return $this->fail('HY000', 'Invalid MySQL result column count');
        }
        $columns = [];
        $columnTypes = [];
        $columnFlags = [];
        for ($columnIndex = 0; $columnIndex < $columnCount; $columnIndex = $columnIndex + 1) {
            $columnPacket = _aot_mysql_read_packet($this->mysqlStream);
            if ($columnPacket === false) return $this->fail('HY000', 'Incomplete MySQL column metadata');
            $columnData = $columnPacket['payload'];
            if ($this->mysqlFailPacket($columnData) === false && ord($columnData[0]) === 255) return false;
            $columnPos = 0;
            $fieldParts = [];
            for ($partIndex = 0; $partIndex < 6; $partIndex = $partIndex + 1) {
                $fieldParts[] = _aot_mysql_read_lenenc_string($columnData, $columnPos);
            }
            $columns[] = isset($fieldParts[4]) ? $fieldParts[4] : '';
            $fixedLength = _aot_mysql_read_lenenc($columnData, $columnPos);
            $typeOffset = $columnPos + 6;
            $columnTypes[] = $fixedLength !== null && $typeOffset < strlen($columnData)
                ? ord($columnData[$typeOffset])
                : 253;
            $columnFlags[] = $fixedLength !== null && $typeOffset + 2 < strlen($columnData)
                ? ord($columnData[$typeOffset + 1]) | (ord($columnData[$typeOffset + 2]) << 8)
                : 0;
        }
        $terminator = _aot_mysql_read_packet($this->mysqlStream);
        if ($terminator === false) return $this->fail('HY000', 'Missing MySQL column metadata terminator');
        $rows = [];
        $rowValues = [];
        $atEnd = false;
        while (!$atEnd) {
            $rowPacket = _aot_mysql_read_packet($this->mysqlStream);
            if ($rowPacket === false) return $this->fail('HY000', 'Incomplete MySQL result rows');
            $rowData = $rowPacket['payload'];
            if ($rowData !== '' && ord($rowData[0]) === 255) return $this->mysqlFailPacket($rowData);
            if (strlen($rowData) < 9 && $rowData !== '' && ord($rowData[0]) === 254) {
                if (strlen($rowData) >= 5) $this->mysqlServerStatus = ord($rowData[3]) | (ord($rowData[4]) << 8);
                $atEnd = true;
                continue;
            }
            $values = [];
            if ($binaryRows) {
                $rowPos = 1;
                $bitmapLength = intdiv($columnCount + 9, 8);
                if (ord($rowData[0]) !== 0 || $rowPos + $bitmapLength > strlen($rowData)) {
                    return $this->fail('HY000', 'Malformed MySQL binary row packet');
                }
                $nullBitmap = substr($rowData, $rowPos, $bitmapLength);
                $rowPos += $bitmapLength;
                for ($columnIndex = 0; $columnIndex < $columnCount; $columnIndex++) {
                    $nullByte = intdiv($columnIndex + 2, 8);
                    $nullBit = ($columnIndex + 2) % 8;
                    if ((ord($nullBitmap[$nullByte]) & (1 << $nullBit)) !== 0) {
                        $value = null;
                    } else {
                        $value = $this->mysqlBinaryValue(
                            $rowData,
                            $rowPos,
                            $columnTypes[$columnIndex],
                            $columnFlags[$columnIndex]
                        );
                        if ($value === false) return $this->fail('HY000', 'Malformed MySQL binary column value');
                    }
                    if ($value !== null && !empty($this->attrs[self::ATTR_STRINGIFY_FETCHES])) $value = '' . $value;
                    $values[] = $value;
                }
            } else {
                $rowPos = 0;
                for ($columnIndex = 0; $columnIndex < $columnCount; $columnIndex++) {
                    $value = _aot_mysql_read_lenenc_string($rowData, $rowPos);
                    if ($value === false) return $this->fail('HY000', 'Malformed MySQL row packet');
                    if ($value !== null && (!isset($this->attrs[self::ATTR_STRINGIFY_FETCHES]) || !$this->attrs[self::ATTR_STRINGIFY_FETCHES])) {
                        $type = $columnTypes[$columnIndex];
                        if (in_array($type, [1, 2, 3, 8, 9, 13], true)) $value = intval($value);
                        elseif (in_array($type, [4, 5, 246], true) && is_numeric($value)) $value = floatval($value);
                    }
                    $values[] = $value;
                }
            }
            $row = [];
            foreach ($columns as $columnIndex => $columnName) $row[$columnName] = $values[$columnIndex];
            $rows[] = $row;
            $rowValues[] = $values;
        }
        $stmt->columns = $columns;
        $stmt->rows = $rows;
        $stmt->rowValues = $rowValues;
        $stmt->affected = count($rows);
        return true;
    }
    function nextMysqlRowset($stmt) {
        if ($this->mysqlStream === false || $this->mysqlStream === null) {
            return $this->fail('HY000', 'MySQL connection is closed');
        }
        if (($this->mysqlServerStatus & 8) === 0) return false;
        $packet = _aot_mysql_read_packet($this->mysqlStream);
        if ($packet === false || $packet['payload'] === '') {
            return $this->fail('HY000', 'Incomplete MySQL result set');
        }
        return $this->readMysqlResultSet($stmt, $packet['payload'], $this->mysqlBinaryRows);
    }
    function runMysqlStatement($stmt, $params, $hasPositional) {
        if ($this->mysqlStream === false || $this->mysqlStream === null) {
            return $this->fail('HY000', 'MySQL connection is closed');
        }
        $binaryRows = false;
        if ($stmt->mysqlPrepared) {
            $payload = $this->mysqlExecutePayload($stmt, $params);
            if ($payload === false) return $this->fail('HY093', 'Could not bind MySQL statement parameters');
            $binaryRows = true;
        } else {
            $sql = $this->interpolateMysqlSql($stmt->sql, $params, $hasPositional);
            if ($sql === false) return $this->fail('HY093', 'Could not bind MySQL statement parameters');
            $payload = chr(3) . $sql;
        }
        if (!_aot_mysql_write_packet($this->mysqlStream, $payload, 0)) {
            return $this->fail('HY000', $stmt->mysqlPrepared ? 'MySQL statement execute write failed' : 'MySQL query write failed');
        }
        $packet = _aot_mysql_read_packet($this->mysqlStream);
        if ($packet === false || $packet['payload'] === '') return $this->fail('HY000', 'MySQL query returned an incomplete response');
        $this->mysqlBinaryRows = $binaryRows;
        return $this->readMysqlResultSet($stmt, $packet['payload'], $binaryRows);
    }

    function tablePath($name) {
        return $this->path . '.' . $name . '.json';
    }

    function snapshotTable($name) {
        if (!$this->txActive || $this->memory) return;
        $key = strtolower($name);
        if (array_key_exists($key, $this->txSnapshot)) return;
        $f = $this->tablePath($name);
        $raw = file_exists($f) ? file_get_contents($f) : false;
        $this->txSnapshot[$key] = ['name' => $name, 'raw' => $raw];
    }

    function loadTable($name) {
        $key = strtolower($name);
        if ($this->memory) {
            if (isset($this->tables[$key])) return $this->tables[$key];
            return false;
        }
        // Snapshot lazily so tables first accessed after BEGIN are covered.
        $this->snapshotTable($name);
        $f = $this->tablePath($name);
        if (!file_exists($f)) return false;
        $raw = file_get_contents($f);
        if (!is_string($raw) || $raw === '') return false;
        $data = json_decode($raw, true);
        if (!is_array($data)) return false;
        $this->tables[$key] = $data;
        return $data;
    }

    function saveTable($name, $data) {
        $key = strtolower($name);
        // Also records tables created inside a transaction as absent beforehand.
        $this->snapshotTable($name);
        $this->tables[$key] = $data;
        if ($this->memory) return true;
        $f = $this->tablePath($name);
        $raw = json_encode($data);
        return file_put_contents($f, $raw) !== false;
    }

    function prepare($sql) {
        $stmt = new PDOStatement($this, $sql);
        if ($this->driver === 'mysql' && empty($this->attrs[self::ATTR_EMULATE_PREPARES])) {
            if (!$this->mysqlPrepareStatement($stmt)) {
                $stmt->errorCodeValue = $this->errorCodeValue;
                $stmt->errorInfoValue = $this->errorInfoValue;
                return false;
            }
        }
        return $stmt;
    }

    function query($sql) {
        $stmt = new PDOStatement($this, $sql);
        if (!$stmt->execute([])) return false;
        return $stmt;
    }

    function exec($sql) {
        $stmt = new PDOStatement($this, $sql);
        if (!$stmt->execute([])) return false;
        $total = intval($stmt->rowCount());
        if ($this->driver === 'mysql') {
            while (($this->mysqlServerStatus & 8) !== 0) {
                if (!$this->nextMysqlRowset($stmt)) return false;
                $total = $total + intval($stmt->rowCount());
            }
        }
        return $total;
    }

    function beginTransaction() {
        if ($this->txActive) return false;
        if ($this->driver === 'mysql') {
            if ($this->exec('START TRANSACTION') === false) return false;
            $this->txActive = true;
            return true;
        }
        if ($this->memory) {
            $this->txSnapshot = $this->tables;
        } else {
            $this->txSnapshot = [];
            foreach ($this->tables as $t) {
                if (isset($t['name'])) $this->snapshotTable($t['name']);
            }
        }
        $this->txActive = true;
        return true;
    }

    function inTransaction() { return $this->txActive; }

    function commit() {
        if (!$this->txActive) return false;
        if ($this->driver === 'mysql') {
            if ($this->exec('COMMIT') === false) return false;
            $this->txActive = false;
            return true;
        }
        $this->txActive = false;
        $this->txSnapshot = [];
        return true;
    }

    function rollBack() {
        if (!$this->txActive) return false;
        if ($this->driver === 'mysql') {
            if ($this->exec('ROLLBACK') === false) return false;
            $this->txActive = false;
            return true;
        }
        if ($this->memory) {
            $this->tables = $this->txSnapshot;
        } else {
            foreach ($this->txSnapshot as $k => $snapshot) {
                $name = $snapshot['name'];
                $raw = $snapshot['raw'];
                $f = $this->tablePath($name);
                if ($raw === false) {
                    // No unlink primitive: an empty marker represents absence.
                    if (file_exists($f)) file_put_contents($f, '');
                    unset($this->tables[$k]);
                } else {
                    file_put_contents($f, $raw);
                    $restored = json_decode($raw, true);
                    if (is_array($restored)) $this->tables[$k] = $restored;
                    else unset($this->tables[$k]);
                }
            }
        }
        $this->txActive = false;
        $this->txSnapshot = [];
        return true;
    }

    /** Execute one SQL statement on behalf of a PDOStatement. */
    function runStatement($stmt) {
        $tokens = _aot_sql_tokens($stmt->sql);
        $n = count($tokens);
        $params = $stmt->params;
        if ($params === null) $params = [];
        if (!is_array($params)) return $this->fail('HY093', 'Invalid parameter array');
        $hasPositional = false;
        $hasNamed = false;
        $positionalCount = 0;
        $namedPlaceholders = [];
        foreach ($tokens as $token) {
            if ($token['t'] !== 'param') continue;
            if ($token['v'] === '?') {
                $hasPositional = true;
                $positionalCount = $positionalCount + 1;
            } else {
                $hasNamed = true;
                $namedPlaceholders[$token['v']] = true;
            }
        }
        if ($hasPositional && $hasNamed) {
            return $this->fail('HY093', 'Cannot mix named and positional parameters');
        }
        $positionalParams = [];
        if ($hasPositional) {
            if (count($params) !== $positionalCount) {
                return $this->fail('HY093', 'Invalid number of positional parameters');
            }
            foreach ($params as $key => $value) {
                if (!is_int($key)) {
                    return $this->fail('HY093', 'Positional parameters must use integer keys');
                }
            }
            $positionalParams = array_values($params);
        } elseif ($hasNamed) {
            $providedNames = [];
            foreach ($params as $key => $value) {
                if (!is_string($key)) return $this->fail('HY093', 'Named parameters require string keys');
                $name = (strlen($key) > 0 && $key[0] === ':') ? substr($key, 1) : $key;
                if ($name === '' || array_key_exists($name, $providedNames)) {
                    return $this->fail('HY093', 'Duplicate or invalid named parameter');
                }
                $providedNames[$name] = true;
            }
            foreach ($namedPlaceholders as $name => $unused) {
                if (!array_key_exists($name, $providedNames)) {
                    return $this->fail('HY093', 'Missing named parameter: ' . $name);
                }
            }
            foreach ($providedNames as $name => $unused) {
                if (!array_key_exists($name, $namedPlaceholders)) {
                    return $this->fail('HY093', 'Extra named parameter: ' . $name);
                }
            }
        } elseif (count($params) !== 0) {
            return $this->fail('HY093', 'Statement does not contain parameters');
        }
        if ($this->driver === 'mysql') {
            $mysqlParams = [];
            if ($hasPositional) {
                $mysqlParams = $positionalParams;
            } elseif ($hasNamed) {
                foreach ($params as $key => $value) {
                    $name = (strlen($key) > 0 && $key[0] === ':') ? substr($key, 1) : $key;
                    $mysqlParams[$name] = $value;
                }
            }
            $ok = $this->runMysqlStatement($stmt, $mysqlParams, $hasPositional);
            if (!$ok) {
                $stmt->errorCodeValue = $this->errorCodeValue;
                $stmt->errorInfoValue = $this->errorInfoValue;
            }
            return $ok;
        }
        if ($n === 0) return true;
        $pos = 0;
        $verb = strtoupper($tokens[0]['v']);
        $pos = 1;
        $pidx = 0;

        if ($verb === 'CREATE') {
            if (_aot_sql_is_word($tokens, $pos, 'TABLE')) $pos = $pos + 1;
            else return $stmt->db->fail('42000', 'Expected TABLE');
            $ifNotExists = false;
            if (_aot_sql_is_word($tokens, $pos, 'IF')) {
                $pos = $pos + 1;
                if (_aot_sql_is_word($tokens, $pos, 'NOT')) $pos = $pos + 1;
                if (_aot_sql_is_word($tokens, $pos, 'EXISTS')) $pos = $pos + 1;
                $ifNotExists = true;
            }
            if ($pos >= $n || $tokens[$pos]['t'] !== 'word') return $this->fail('42000', 'Missing table name');
            $tname = $tokens[$pos]['v'];
            $pos = $pos + 1;
            if ($this->loadTable($tname) !== false) {
                if ($ifNotExists) return true;
                return $this->fail('42S01', 'Table already exists: ' . $tname);
            }
            if (!_aot_sql_is_op($tokens, $pos, '(')) return $this->fail('42000', 'Expected column list');
            $pos = $pos + 1;
            $columns = [];
            $primary = '';
            while ($pos < $n && !_aot_sql_is_op($tokens, $pos, ')')) {
                if (_aot_sql_is_word($tokens, $pos, 'PRIMARY')) {
                    $pos = $pos + 1;
                    if (_aot_sql_is_word($tokens, $pos, 'KEY')) $pos = $pos + 1;
                    if (_aot_sql_is_op($tokens, $pos, '(')) {
                        $pos = $pos + 1;
                        if ($pos < $n) $primary = $tokens[$pos]['v'];
                        while ($pos < $n && !_aot_sql_is_op($tokens, $pos, ')')) $pos = $pos + 1;
                        if (_aot_sql_is_op($tokens, $pos, ')')) $pos = $pos + 1;
                    }
                    if (_aot_sql_is_op($tokens, $pos, ',')) $pos = $pos + 1;
                    continue;
                }
                if (_aot_sql_is_word($tokens, $pos, 'UNIQUE') || _aot_sql_is_word($tokens, $pos, 'CONSTRAINT') ||
                    _aot_sql_is_word($tokens, $pos, 'FOREIGN')) {
                    while ($pos < $n && !_aot_sql_is_op($tokens, $pos, ',') && !_aot_sql_is_op($tokens, $pos, ')')) $pos = $pos + 1;
                    if (_aot_sql_is_op($tokens, $pos, ',')) $pos = $pos + 1;
                    continue;
                }
                if ($tokens[$pos]['t'] !== 'word') { $pos = $pos + 1; continue; }
                $col = $tokens[$pos]['v'];
                $pos = $pos + 1;
                $type = '';
                if ($pos < $n && $tokens[$pos]['t'] === 'word') {
                    $type = $tokens[$pos]['v'];
                    $pos = $pos + 1;
                    if (_aot_sql_is_op($tokens, $pos, '(')) {
                        $pos = $pos + 1;
                        while ($pos < $n && !_aot_sql_is_op($tokens, $pos, ')')) $pos = $pos + 1;
                        if (_aot_sql_is_op($tokens, $pos, ')')) $pos = $pos + 1;
                    }
                }
                $autoinc = false;
                $isPrimary = false;
                $notNull = false;
                $defaultVal = null;
                $hasDefault = false;
                while ($pos < $n && !_aot_sql_is_op($tokens, $pos, ',') && !_aot_sql_is_op($tokens, $pos, ')')) {
                    $w = strtoupper($tokens[$pos]['v']);
                    if ($w === 'PRIMARY' || $w === 'KEY') {
                        if ($w === 'PRIMARY') $isPrimary = true;
                        $pos = $pos + 1;
                    } elseif ($w === 'AUTOINCREMENT' || $w === 'AUTO_INCREMENT') {
                        $autoinc = true; $pos = $pos + 1;
                    } elseif ($w === 'NOT') {
                        $notNull = true; $pos = $pos + 2;
                    } elseif ($w === 'DEFAULT') {
                        $pos = $pos + 1;
                        if ($pos < $n) {
                            $dt = $tokens[$pos];
                            if ($dt['t'] === 'num' || $dt['t'] === 'str') $defaultVal = $dt['v'];
                            elseif ($dt['t'] === 'word' && strtoupper($dt['v']) === 'NULL') $defaultVal = null;
                            $hasDefault = true;
                            $pos = $pos + 1;
                        }
                    } else {
                        $pos = $pos + 1;
                    }
                }
                $columns[$col] = ['type' => $type, 'autoinc' => $autoinc, 'primary' => $isPrimary,
                    'notnull' => $notNull, 'default' => $defaultVal, 'hasDefault' => $hasDefault];
                if ($isPrimary && $primary === '') $primary = $col;
                if (_aot_sql_is_op($tokens, $pos, ',')) $pos = $pos + 1;
            }
            if (_aot_sql_is_op($tokens, $pos, ')')) $pos = $pos + 1;
            $table = ['name' => $tname, 'columns' => $columns, 'primary' => $primary,
                'rows' => [], 'autoinc' => 0];
            $this->saveTable($tname, $table);
            $stmt->affected = 0;
            $stmt->columns = [];
            return true;
        }

        if ($verb === 'DROP') {
            if (!_aot_sql_is_word($tokens, $pos, 'TABLE')) return $this->fail('42000', 'Expected TABLE');
            $pos = $pos + 1;
            $ifExists = false;
            if (_aot_sql_is_word($tokens, $pos, 'IF')) {
                $pos = $pos + 1;
                if (_aot_sql_is_word($tokens, $pos, 'EXISTS')) $pos = $pos + 1;
                $ifExists = true;
            }
            if ($pos >= $n || $tokens[$pos]['t'] !== 'word') return $this->fail('42000', 'Missing table name');
            $tname = $tokens[$pos]['v'];
            $existing = $this->loadTable($tname);
            if ($existing === false) {
                if ($ifExists) return true;
                return $this->fail('42S02', 'No such table: ' . $tname);
            }
            $key = strtolower($tname);
            unset($this->tables[$key]);
            if (!$this->memory) file_put_contents($this->tablePath($tname), '');
            $stmt->affected = 0;
            return true;
        }

        if ($verb === 'INSERT') {
            if (_aot_sql_is_word($tokens, $pos, 'OR')) $pos = $pos + 2;
            if (!_aot_sql_is_word($tokens, $pos, 'INTO')) return $this->fail('42000', 'Expected INTO');
            $pos = $pos + 1;
            if ($pos >= $n || $tokens[$pos]['t'] !== 'word') return $this->fail('42000', 'Missing table name');
            $tname = $tokens[$pos]['v'];
            $pos = $pos + 1;
            $table = $this->loadTable($tname);
            if ($table === false) return $this->fail('42S02', 'No such table: ' . $tname);
            $cols = [];
            if (_aot_sql_is_op($tokens, $pos, '(')) {
                $pos = $pos + 1;
                while ($pos < $n && !_aot_sql_is_op($tokens, $pos, ')')) {
                    if ($tokens[$pos]['t'] === 'word') $cols[] = $tokens[$pos]['v'];
                    $pos = $pos + 1;
                    if (_aot_sql_is_op($tokens, $pos, ',')) $pos = $pos + 1;
                }
                if (_aot_sql_is_op($tokens, $pos, ')')) $pos = $pos + 1;
            }
            if (!_aot_sql_is_word($tokens, $pos, 'VALUES')) return $this->fail('42000', 'Expected VALUES');
            $pos = $pos + 1;
            $inserted = 0;
            while ($pos < $n) {
                if (!_aot_sql_is_op($tokens, $pos, '(')) break;
                $pos = $pos + 1;
                $vals = [];
                while ($pos < $n && !_aot_sql_is_op($tokens, $pos, ')')) {
                    if (_aot_sql_is_op($tokens, $pos, ',')) { $pos = $pos + 1; continue; }
                    $v = _aot_sql_eval($tokens, $pos, [], $params, $positionalParams, $pidx);
                    $vals[] = $v;
                }
                if (_aot_sql_is_op($tokens, $pos, ')')) $pos = $pos + 1;
                $row = [];
                $ci = 0;
                $targetCols = count($cols) > 0 ? $cols : array_keys($table['columns']);
                foreach ($targetCols as $col) {
                    if (array_key_exists($ci, $vals)) $row[$col] = $vals[$ci];
                    $ci = $ci + 1;
                }
                // Fill defaults and auto-increment primary key
                foreach ($table['columns'] as $col => $def) {
                    if (!array_key_exists($col, $row)) {
                        if ($def['autoinc']) {
                            $table['autoinc'] = $table['autoinc'] + 1;
                            $row[$col] = $table['autoinc'];
                            $this->lastInsertIdValue = $table['autoinc'];
                        } elseif ($def['hasDefault']) {
                            $row[$col] = $def['default'];
                        } else {
                            $row[$col] = null;
                        }
                    } elseif ($def['autoinc'] && $row[$col] === null) {
                        // SQLite treats an explicit NULL in an INTEGER PRIMARY KEY
                        // as a request for the next generated row id.
                        $table['autoinc'] = $table['autoinc'] + 1;
                        $row[$col] = $table['autoinc'];
                        $this->lastInsertIdValue = $table['autoinc'];
                    } elseif ($def['autoinc'] && is_int($row[$col]) && $row[$col] > $table['autoinc']) {
                        $table['autoinc'] = $row[$col];
                        $this->lastInsertIdValue = $row[$col];
                    }
                }
                $table['rows'][] = $row;
                $inserted = $inserted + 1;
                if (_aot_sql_is_op($tokens, $pos, ',')) $pos = $pos + 1;
                else break;
            }
            $this->saveTable($tname, $table);
            $stmt->affected = $inserted;
            $stmt->columns = [];
            return true;
        }

        if ($verb === 'SELECT') {
            $selectTokens = [];
            while ($pos < $n && !_aot_sql_is_word($tokens, $pos, 'FROM')) {
                $selectTokens[] = $tokens[$pos];
                $pos = $pos + 1;
            }
            if (!_aot_sql_is_word($tokens, $pos, 'FROM')) return $this->fail('42000', 'Expected FROM');
            $pos = $pos + 1;
            if ($pos >= $n || $tokens[$pos]['t'] !== 'word') return $this->fail('42000', 'Missing table name');
            $tname = $tokens[$pos]['v'];
            $pos = $pos + 1;
            $table = $this->loadTable($tname);
            if ($table === false) return $this->fail('42S02', 'No such table: ' . $tname);
            $condTokens = [];
            while ($pos < $n && !_aot_sql_is_word($tokens, $pos, 'ORDER') &&
                !_aot_sql_is_word($tokens, $pos, 'LIMIT')) {
                $condTokens[] = $tokens[$pos];
                $pos = $pos + 1;
            }
            $whereTokens = [];
            if (count($condTokens) > 0) {
                $w = 0;
                if (_aot_sql_is_word($condTokens, $w, 'WHERE')) $w = $w + 1;
                while ($w < count($condTokens)) { $whereTokens[] = $condTokens[$w]; $w = $w + 1; }
            }
            $orderCol = '';
            $orderDesc = false;
            if (_aot_sql_is_word($tokens, $pos, 'ORDER')) {
                $pos = $pos + 1;
                if (_aot_sql_is_word($tokens, $pos, 'BY')) $pos = $pos + 1;
                if ($pos < $n && $tokens[$pos]['t'] === 'word') {
                    $orderCol = $tokens[$pos]['v'];
                    $pos = $pos + 1;
                }
                if (_aot_sql_is_word($tokens, $pos, 'DESC')) { $orderDesc = true; $pos = $pos + 1; }
                elseif (_aot_sql_is_word($tokens, $pos, 'ASC')) { $pos = $pos + 1; }
            }
            $limit = -1;
            $offset = 0;
            if (_aot_sql_is_word($tokens, $pos, 'LIMIT')) {
                $pos = $pos + 1;
                if ($pos < $n && $tokens[$pos]['t'] === 'num') {
                    $limit = $tokens[$pos]['v'];
                    $pos = $pos + 1;
                }
                if (_aot_sql_is_word($tokens, $pos, 'OFFSET')) {
                    $pos = $pos + 1;
                    if ($pos < $n && $tokens[$pos]['t'] === 'num') {
                        $offset = $tokens[$pos]['v'];
                        $pos = $pos + 1;
                    }
                } elseif (_aot_sql_is_op($tokens, $pos, ',')) {
                    $pos = $pos + 1;
                    if ($pos < $n && $tokens[$pos]['t'] === 'num') {
                        $offset = $limit;
                        $limit = $tokens[$pos]['v'];
                        $pos = $pos + 1;
                    }
                }
            }
            // Parse projection list into column names / aliases
            $projection = [];
            $pi = 0;
            $allCols = false;
            while ($pi < count($selectTokens)) {
                if (_aot_sql_is_op($selectTokens, $pi, ',')) { $pi = $pi + 1; continue; }
                if (_aot_sql_is_op($selectTokens, $pi, '*')) { $allCols = true; $pi = $pi + 1; continue; }
                if ($selectTokens[$pi]['t'] === 'word') {
                    $cname = $selectTokens[$pi]['v'];
                    $pi = $pi + 1;
                    if (_aot_sql_is_op($selectTokens, $pi, '.')) {
                        $pi = $pi + 1;
                        if ($pi < count($selectTokens) && $selectTokens[$pi]['t'] === 'word') {
                            $cname = $selectTokens[$pi]['v'];
                            $pi = $pi + 1;
                        }
                    } elseif (_aot_sql_is_op($selectTokens, $pi, '(')) {
                        // Skip function call projection
                        $depth = 1; $pi = $pi + 1;
                        while ($pi < count($selectTokens) && $depth > 0) {
                            if (_aot_sql_is_op($selectTokens, $pi, '(')) $depth = $depth + 1;
                            elseif (_aot_sql_is_op($selectTokens, $pi, ')')) $depth = $depth - 1;
                            $pi = $pi + 1;
                        }
                        continue;
                    }
                    $alias = $cname;
                    if (_aot_sql_is_word($selectTokens, $pi, 'AS')) {
                        $pi = $pi + 1;
                        if ($pi < count($selectTokens) && $selectTokens[$pi]['t'] === 'word') {
                            $alias = $selectTokens[$pi]['v'];
                            $pi = $pi + 1;
                        }
                    }
                    $projection[] = [$cname, $alias];
                    while ($pi < count($selectTokens) && !_aot_sql_is_op($selectTokens, $pi, ',')) $pi = $pi + 1;
                } else {
                    $pi = $pi + 1;
                }
            }
            $matched = [];
            foreach ($table['rows'] as $row) {
                $pidx = 0;
                if (count($whereTokens) > 0) {
                    $cp = 0;
                    $ok = _aot_sql_cond_or($whereTokens, $cp, $row, $params, $positionalParams, $pidx);
                    if (!$ok) continue;
                }
                $matched[] = $row;
            }
            if ($orderCol !== '' && count($matched) > 1) {
                for ($i = 1; $i < count($matched); $i = $i + 1) {
                    for ($j = $i; $j > 0; $j = $j - 1) {
                        $a = isset($matched[$j - 1][$orderCol]) ? $matched[$j - 1][$orderCol] : null;
                        $b = isset($matched[$j][$orderCol]) ? $matched[$j][$orderCol] : null;
                        $c = _aot_sql_compare($a, $b);
                        if (($orderDesc && $c < 0) || (!$orderDesc && $c > 0)) {
                            $tmp = $matched[$j - 1];
                            $matched[$j - 1] = $matched[$j];
                            $matched[$j] = $tmp;
                        } else {
                            break;
                        }
                    }
                }
            }
            $out = [];
            $rowValues = [];
            $idx = 0;
            foreach ($matched as $row) {
                if ($offset > 0 && $idx < $offset) { $idx = $idx + 1; continue; }
                if ($limit >= 0 && count($out) >= $limit) break;
                $values = [];
                if ($allCols && count($projection) === 0) {
                    $out[] = $row;
                    foreach ($table['columns'] as $col => $def) {
                        $values[] = isset($row[$col]) ? $row[$col] : null;
                    }
                } else {
                    $proj = [];
                    foreach ($projection as $p) {
                        $value = isset($row[$p[0]]) ? $row[$p[0]] : null;
                        $proj[$p[1]] = $value;
                        $values[] = $value;
                    }
                    $out[] = $proj;
                }
                $rowValues[] = $values;
                $idx = $idx + 1;
            }
            $stmt->rows = $out;
            $stmt->rowValues = $rowValues;
            $stmt->affected = count($out);
            $cols = [];
            foreach ($table['columns'] as $col => $def) {
                if ($allCols && count($projection) === 0) $cols[] = $col;
            }
            foreach ($projection as $p) $cols[] = $p[1];
            $stmt->columns = $cols;
            return true;
        }

        if ($verb === 'UPDATE') {
            if ($pos >= $n || $tokens[$pos]['t'] !== 'word') return $this->fail('42000', 'Missing table name');
            $tname = $tokens[$pos]['v'];
            $pos = $pos + 1;
            $table = $this->loadTable($tname);
            if ($table === false) return $this->fail('42S02', 'No such table: ' . $tname);
            if (!_aot_sql_is_word($tokens, $pos, 'SET')) return $this->fail('42000', 'Expected SET');
            $pos = $pos + 1;
            $assigns = [];
            while ($pos < $n && !_aot_sql_is_word($tokens, $pos, 'WHERE')) {
                if ($tokens[$pos]['t'] !== 'word') { $pos = $pos + 1; continue; }
                $col = $tokens[$pos]['v'];
                $pos = $pos + 1;
                if (!_aot_sql_is_op($tokens, $pos, '=')) return $this->fail('42000', 'Expected =');
                $pos = $pos + 1;
                $expr = [];
                $depth = 0;
                while ($pos < $n && !_aot_sql_is_op($tokens, $pos, ',') &&
                    !_aot_sql_is_word($tokens, $pos, 'WHERE')) {
                    if (_aot_sql_is_op($tokens, $pos, '(')) $depth = $depth + 1;
                    if (_aot_sql_is_op($tokens, $pos, ')')) $depth = $depth - 1;
                    $expr[] = $tokens[$pos];
                    $pos = $pos + 1;
                }
                $assigns[] = [$col, $expr];
                if (_aot_sql_is_op($tokens, $pos, ',')) $pos = $pos + 1;
            }
            $whereTokens = [];
            if (_aot_sql_is_word($tokens, $pos, 'WHERE')) {
                $pos = $pos + 1;
                while ($pos < $n) { $whereTokens[] = $tokens[$pos]; $pos = $pos + 1; }
            }
            $affected = 0;
            foreach ($table['rows'] as &$row) {
                $pidx = 0;
                if (count($whereTokens) > 0) {
                    $cp = 0;
                    $ok = _aot_sql_cond_or($whereTokens, $cp, $row, $params, $positionalParams, $pidx);
                    if (!$ok) continue;
                }
                $pidx = 0;
                foreach ($assigns as $a) {
                    $ep = 0;
                    $row[$a[0]] = _aot_sql_eval($a[1], $ep, $row, $params, $positionalParams, $pidx);
                }
                $affected = $affected + 1;
            }
            unset($row);
            $this->saveTable($tname, $table);
            $stmt->affected = $affected;
            return true;
        }

        if ($verb === 'DELETE') {
            if (!_aot_sql_is_word($tokens, $pos, 'FROM')) return $this->fail('42000', 'Expected FROM');
            $pos = $pos + 1;
            if ($pos >= $n || $tokens[$pos]['t'] !== 'word') return $this->fail('42000', 'Missing table name');
            $tname = $tokens[$pos]['v'];
            $pos = $pos + 1;
            $table = $this->loadTable($tname);
            if ($table === false) return $this->fail('42S02', 'No such table: ' . $tname);
            $whereTokens = [];
            if (_aot_sql_is_word($tokens, $pos, 'WHERE')) {
                $pos = $pos + 1;
                while ($pos < $n) { $whereTokens[] = $tokens[$pos]; $pos = $pos + 1; }
            }
            $keep = [];
            $removed = 0;
            $rows = $table['rows'];
            $rowCount = count($rows);
            for ($ri = 0; $ri < $rowCount; $ri = $ri + 1) {
                $pidx = 0;
                $delRow = $rows[$ri];
                $drop = true;
                if (count($whereTokens) > 0) {
                    $cp = 0;
                    $ok = _aot_sql_cond_or($whereTokens, $cp, $delRow, $params, $positionalParams, $pidx);
                    $drop = $ok ? true : false;
                }
                if ($drop) {
                    $removed = $removed + 1;
                } else {
                    $keep[] = $delRow;
                }
            }
            $table['rows'] = $keep;
            $this->saveTable($tname, $table);
            $stmt->affected = $removed;
            return true;
        }

        if ($verb === 'BEGIN' || $verb === 'COMMIT' || $verb === 'ROLLBACK' || $verb === 'PRAGMA') {
            if ($this->driver === 'sqlite') {
                if ($verb === 'BEGIN') {
                    if (!$this->beginTransaction()) return $this->fail('HY000', 'Transaction already active');
                } elseif ($verb === 'COMMIT') {
                    if (!$this->commit()) return $this->fail('HY000', 'No active transaction');
                } elseif ($verb === 'ROLLBACK') {
                    if (!$this->rollBack()) return $this->fail('HY000', 'No active transaction');
                }
            }
            $stmt->affected = 0;
            return true;
        }

        return $this->fail('42000', 'Unsupported SQL statement: ' . $verb);
    }
}
AOT_PDO;
    }
}
