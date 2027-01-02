<?php

namespace Aot\Compiler;

/**
 * RESP2 Redis client injected into compiled programs.
 */
final class RedisRuntime
{
    public static function source(): string
    {
        return <<<'AOT_REDIS'
<?php
class RedisException extends RuntimeException {}

class _AotRedisErrorReply {
    public $message = '';
    function __construct($message) { $this->message = $message; }
}

class Redis {
    const MULTI = 1;
    const PIPELINE = 2;
    const OPT_SERIALIZER = 1;
    const OPT_PREFIX = 2;
    const OPT_READ_TIMEOUT = 3;
    const SERIALIZER_NONE = 0;
    const SERIALIZER_PHP = 1;
    const SERIALIZER_IGBINARY = 2;
    const SERIALIZER_JSON = 4;
    const SERIALIZER_MSGPACK = 5;
    const AFTER = 'AFTER';
    const BEFORE = 'BEFORE';
    const LEFT = 'LEFT';
    const RIGHT = 'RIGHT';
    const MULTI_WATCH = 1;
    const OPT_SCAN = 10;
    const SCAN_RETRY = 1;
    const SCAN_NORETRY = 0;

    public $stream = false;
    public $connected = false;
    public $persistent = false;
    public $timeout = 0.0;
    public $readTimeout = 0.0;
    public $database = 0;
    public $prefix = '';
    public $serializer = 0;
    public $lastErrorValue = '';
    public $pipelineMode = 0;
    public $queued = [];
    public $options = [];
    public $authValue = null;
    public $hostValue = '';
    public $portValue = 6379;

    function connect($host, $port = 6379, $timeout = 0.0, $reserved = null, $retryInterval = 0, $readTimeout = 0.0, $context = null) {
        if ($this->connected) $this->close();
        $this->hostValue = '' . $host;
        $this->portValue = intval($port);
        $this->timeout = floatval($timeout);
        $this->readTimeout = floatval($readTimeout);
        $this->persistent = false;
        return $this->openConnection();
    }

    function pconnect($host, $port = 6379, $timeout = 0.0, $persistentId = null, $retryInterval = 0, $readTimeout = 0.0, $context = null) {
        if ($this->connected) $this->close();
        $this->persistent = true;
        $this->hostValue = '' . $host;
        $this->portValue = intval($port);
        $this->timeout = floatval($timeout);
        $this->readTimeout = floatval($readTimeout);
        return $this->openConnection();
    }

    function openConnection() {
        $errorCode = 0;
        $errorMessage = '';
        $this->stream = stream_socket_client(
            'tcp://' . $this->hostValue . ':' . $this->portValue,
            $errorCode,
            $errorMessage,
            $this->timeout
        );
        if ($this->stream === false) {
            $this->connected = false;
            $this->lastErrorValue = $errorMessage;
            return false;
        }
        $this->connected = true;
        if ($this->readTimeout > 0) {
            stream_set_timeout($this->stream, intval($this->readTimeout), intval(($this->readTimeout - intval($this->readTimeout)) * 1000000));
        }
        if ($this->authValue !== null && !$this->auth($this->authValue)) {
            $this->close();
            return false;
        }
        if ($this->database !== 0 && !$this->select($this->database)) {
            $this->close();
            return false;
        }
        return true;
    }

    function close() {
        if (!$this->connected) return false;
        $result = fclose($this->stream);
        $this->stream = false;
        $this->connected = false;
        $this->pipelineMode = 0;
        $this->queued = [];
        return $result;
    }

    function __destruct() {
        if ($this->connected) $this->close();
    }

    function isConnected() { return $this->connected; }
    function getHost() { return $this->hostValue; }
    function getPort() { return $this->portValue; }
    function getDBNum() { return $this->database; }
    function getTimeout() { return $this->timeout; }
    function getReadTimeout() { return $this->readTimeout; }
    function getLastError() { return $this->lastErrorValue === '' ? false : $this->lastErrorValue; }
    function clearLastError() { $this->lastErrorValue = ''; return true; }
    function getOption($option) { return isset($this->options[$option]) ? $this->options[$option] : false; }

    function setOption($option, $value) {
        if (intval($option) === self::OPT_SERIALIZER &&
            !in_array(intval($value), [self::SERIALIZER_NONE, self::SERIALIZER_PHP, self::SERIALIZER_JSON], true)) return false;
        $this->options[$option] = $value;
        if (intval($option) === self::OPT_PREFIX) $this->prefix = '' . $value;
        elseif (intval($option) === self::OPT_SERIALIZER) $this->serializer = intval($value);
        elseif (intval($option) === self::OPT_READ_TIMEOUT) {
            $this->readTimeout = floatval($value);
            if ($this->connected && $this->readTimeout > 0) {
                stream_set_timeout($this->stream, intval($this->readTimeout), intval(($this->readTimeout - intval($this->readTimeout)) * 1000000));
            }
        }
        return true;
    }

    function setPrefix($prefix) {
        $this->prefix = '' . $prefix;
        $this->options[self::OPT_PREFIX] = $this->prefix;
        return true;
    }

    function auth($password) {
        $this->authValue = $password;
        if (!$this->connected) return true;
        $args = ['AUTH'];
        if (is_array($password)) {
            foreach ($password as $part) $args[] = $part;
        } else {
            $args[] = $password;
        }
        return $this->commandArgs($args) === 'OK';
    }

    function select($database) {
        $database = intval($database);
        if (!$this->connected) {
            $this->database = $database;
            return true;
        }
        if ($this->commandArgs(['SELECT', $database]) !== 'OK') return false;
        $this->database = $database;
        return true;
    }

    function ping($message = null) {
        $args = ['PING'];
        if ($message !== null) $args[] = $message;
        $result = $this->commandArgs($args);
        return $result === 'PONG' && $message === null ? true : $result;
    }

    function echo($message) { return $this->commandArgs(['ECHO', $message]); }

    function get($key) {
        $value = $this->commandArgs(['GET', $this->key($key)]);
        return $this->decodeValue($value);
    }

    function set($key, $value, $options = null) {
        $args = ['SET', $this->key($key), $this->encodeValue($value)];
        if (is_array($options)) {
            foreach ($options as $option => $setting) {
                if (is_int($option)) {
                    $word = strtoupper('' . $setting);
                    if ($word === 'NX' || $word === 'XX' || $word === 'KEEPTTL' || $word === 'GET') $args[] = $word;
                    elseif ($word === 'EX' || $word === 'PX' || $word === 'EXAT' || $word === 'PXAT') {
                        $args[] = $word;
                        $args[] = $options[$option + 1] ?? 0;
                    }
                } else {
                    $word = strtoupper('' . $option);
                    if ($word === 'NX' || $word === 'XX' || $word === 'KEEPTTL' || $word === 'GET') {
                        if ($setting) $args[] = $word;
                    } elseif ($word === 'EX' || $word === 'PX' || $word === 'EXAT' || $word === 'PXAT') {
                        $args[] = $word;
                        $args[] = $setting;
                    }
                }
            }
        } elseif ($options !== null && $options !== false && $options !== '') {
            if (is_int($options)) {
                $args[] = 'EX';
                $args[] = $options;
            } else {
                $args[] = strtoupper('' . $options);
            }
        }
        $result = $this->commandArgs($args);
        if ($result === null || $result === false) return false;
        return $result === 'OK' ? true : $this->decodeValue($result);
    }

    function setex($key, $seconds, $value) {
        return $this->successReply(['SETEX', $this->key($key), intval($seconds), $this->encodeValue($value)]);
    }
    function psetex($key, $milliseconds, $value) {
        return $this->successReply(['PSETEX', $this->key($key), intval($milliseconds), $this->encodeValue($value)]);
    }
    function setnx($key, $value) {
        return $this->oneReply(['SETNX', $this->key($key), $this->encodeValue($value)]);
    }
    function getSet($key, $value) {
        return $this->decodeValue($this->commandArgs(['GETSET', $this->key($key), $this->encodeValue($value)]));
    }
    function getDel($key) { return $this->decodeValue($this->commandArgs(['GETDEL', $this->key($key)])); }
    function getEx($key, $options = null) {
        $args = ['GETEX', $this->key($key)];
        if (is_array($options)) foreach ($options as $k => $v) { $args[] = strtoupper('' . $k); if ($v !== true) $args[] = $v; }
        return $this->decodeValue($this->commandArgs($args));
    }

    function mGet($keys) {
        $args = ['MGET'];
        foreach ($keys as $key) $args[] = $this->key($key);
        $values = $this->commandArgs($args);
        if ($this->pipelineMode !== 0) return $this;
        if (!is_array($values)) return false;
        $out = [];
        foreach ($values as $value) $out[] = $this->decodeValue($value);
        return $out;
    }
    function mSet($pairs) {
        $args = ['MSET'];
        foreach ($pairs as $key => $value) { $args[] = $this->key($key); $args[] = $this->encodeValue($value); }
        return $this->successReply($args);
    }
    function mSetNx($pairs) {
        $args = ['MSETNX'];
        foreach ($pairs as $key => $value) { $args[] = $this->key($key); $args[] = $this->encodeValue($value); }
        return $this->oneReply($args);
    }

    function del(...$keys) {
        $args = ['DEL'];
        foreach ($keys as $key) {
            if (is_array($key)) foreach ($key as $nested) $args[] = $this->key($nested);
            else $args[] = $this->key($key);
        }
        return $this->integerReply($args);
    }
    function delete(...$keys) { return $this->del(...$keys); }
    function unlink(...$keys) {
        $args = ['UNLINK'];
        foreach ($keys as $key) { if (is_array($key)) foreach ($key as $v) $args[] = $this->key($v); else $args[] = $this->key($key); }
        return $this->integerReply($args);
    }
    function exists(...$keys) {
        $args = ['EXISTS'];
        foreach ($keys as $key) { if (is_array($key)) foreach ($key as $v) $args[] = $this->key($v); else $args[] = $this->key($key); }
        return $this->integerReply($args);
    }
    function touch(...$keys) {
        $args = ['TOUCH'];
        foreach ($keys as $key) { if (is_array($key)) foreach ($key as $v) $args[] = $this->key($v); else $args[] = $this->key($key); }
        return $this->integerReply($args);
    }
    function expire($key, $seconds, $mode = null) { $args = ['EXPIRE', $this->key($key), intval($seconds)]; if ($mode !== null) $args[] = strtoupper('' . $mode); return $this->oneReply($args); }
    function pExpire($key, $milliseconds, $mode = null) { $args = ['PEXPIRE', $this->key($key), intval($milliseconds)]; if ($mode !== null) $args[] = strtoupper('' . $mode); return $this->oneReply($args); }
    function expireAt($key, $timestamp) { return $this->oneReply(['EXPIREAT', $this->key($key), intval($timestamp)]); }
    function pExpireAt($key, $timestamp) { return $this->oneReply(['PEXPIREAT', $this->key($key), intval($timestamp)]); }
    function ttl($key) { return $this->integerReply(['TTL', $this->key($key)]); }
    function pttl($key) { return $this->integerReply(['PTTL', $this->key($key)]); }
    function persist($key) { return $this->oneReply(['PERSIST', $this->key($key)]); }
    function rename($key, $newKey) { return $this->successReply(['RENAME', $this->key($key), $this->key($newKey)]); }
    function renameNx($key, $newKey) { return $this->oneReply(['RENAMENX', $this->key($key), $this->key($newKey)]); }
    function type($key) { return $this->commandArgs(['TYPE', $this->key($key)]); }
    function keys($pattern) {
        $items = $this->commandArgs(['KEYS', $this->prefix . $pattern]);
        if ($this->pipelineMode !== 0) return $this;
        if (!is_array($items)) return false;
        foreach ($items as $i => $item) if ($this->prefix !== '' && strncmp($item, $this->prefix, strlen($this->prefix)) === 0) $items[$i] = substr($item, strlen($this->prefix));
        return $items;
    }
    function scan(&$iterator, $pattern = null, $count = 0) {
        if ($iterator === null || $iterator === false) $iterator = 0;
        $args = ['SCAN', intval($iterator)];
        if ($pattern !== null) { $args[] = 'MATCH'; $args[] = $this->prefix . $pattern; }
        if (intval($count) > 0) { $args[] = 'COUNT'; $args[] = intval($count); }
        $result = $this->commandArgs($args);
        if ($this->pipelineMode !== 0) return $this;
        if (!is_array($result) || count($result) !== 2) return false;
        $iterator = intval($result[0]);
        $keys = $result[1];
        if (!is_array($keys)) return false;
        foreach ($keys as $i => $key) if ($this->prefix !== '' && strncmp($key, $this->prefix, strlen($this->prefix)) === 0) $keys[$i] = substr($key, strlen($this->prefix));
        return $keys;
    }
    function dbSize() { return $this->integerReply(['DBSIZE']); }
    function flushDB($async = false) { return $this->successReply($async ? ['FLUSHDB', 'ASYNC'] : ['FLUSHDB']); }
    function flushAll($async = false) { return $this->successReply($async ? ['FLUSHALL', 'ASYNC'] : ['FLUSHALL']); }
    function randomKey() {
        $v = $this->commandArgs(['RANDOMKEY']);
        if ($this->pipelineMode !== 0) return $this;
        if (is_string($v) && $this->prefix !== '' &&
            strncmp($v, $this->prefix, strlen($this->prefix)) === 0) {
            return substr($v, strlen($this->prefix));
        }
        return $v;
    }

    function incr($key, $by = 1) { return $this->integerReply(['INCRBY', $this->key($key), intval($by)]); }
    function incrBy($key, $by) { return $this->incr($key, $by); }
    function incrByFloat($key, $by) { return floatval($this->commandArgs(['INCRBYFLOAT', $this->key($key), $by])); }
    function decr($key, $by = 1) { return $this->integerReply(['DECRBY', $this->key($key), intval($by)]); }
    function decrBy($key, $by) { return $this->decr($key, $by); }
    function append($key, $value) { return intval($this->commandArgs(['APPEND', $this->key($key), $value])); }
    function strlen($key) { return intval($this->commandArgs(['STRLEN', $this->key($key)])); }
    function getRange($key, $start, $end) { return $this->commandArgs(['GETRANGE', $this->key($key), intval($start), intval($end)]); }
    function setRange($key, $offset, $value) { return intval($this->commandArgs(['SETRANGE', $this->key($key), intval($offset), $value])); }
    function bitCount($key, $start = null, $end = null) { $args = ['BITCOUNT', $this->key($key)]; if ($start !== null) { $args[] = intval($start); if ($end !== null) $args[] = intval($end); } return intval($this->commandArgs($args)); }
    function bitOp($operation, $destKey, ...$keys) { $args = ['BITOP', strtoupper('' . $operation), $this->key($destKey)]; foreach ($keys as $key) $args[] = $this->key($key); return intval($this->commandArgs($args)); }

    function hSet($key, $field, $value) { return $this->integerReply(['HSET', $this->key($key), $field, $this->encodeValue($value)]); }
    function hSetNx($key, $field, $value) { return $this->oneReply(['HSETNX', $this->key($key), $field, $this->encodeValue($value)]); }
    function hGet($key, $field) { return $this->decodeValue($this->commandArgs(['HGET', $this->key($key), $field])); }
    function hMSet($key, $fields) { $args = ['HMSET', $this->key($key)]; foreach ($fields as $field => $value) { $args[] = $field; $args[] = $this->encodeValue($value); } return $this->successReply($args); }
    function hMGet($key, $fields) { $args = ['HMGET', $this->key($key)]; foreach ($fields as $field) $args[] = $field; $values = $this->commandArgs($args); if ($this->pipelineMode !== 0) return $this; if (!is_array($values)) return false; foreach ($values as $i => $v) $values[$i] = $this->decodeValue($v); return $values; }
    function hGetAll($key) { $raw = $this->commandArgs(['HGETALL', $this->key($key)]); if ($this->pipelineMode !== 0) return $this; if (!is_array($raw)) return false; $out = []; for ($i = 0; $i + 1 < count($raw); $i = $i + 2) $out[$raw[$i]] = $this->decodeValue($raw[$i + 1]); return $out; }
    function hDel($key, ...$fields) { $args = ['HDEL', $this->key($key)]; foreach ($fields as $f) { if (is_array($f)) foreach ($f as $v) $args[] = $v; else $args[] = $f; } return $this->integerReply($args); }
    function hExists($key, $field) { return $this->oneReply(['HEXISTS', $this->key($key), $field]); }
    function hLen($key) { return $this->integerReply(['HLEN', $this->key($key)]); }
    function hKeys($key) { return $this->commandArgs(['HKEYS', $this->key($key)]); }
    function hVals($key) { $v = $this->commandArgs(['HVALS', $this->key($key)]); if ($this->pipelineMode !== 0) return $this; if (!is_array($v)) return false; foreach ($v as $i => $item) $v[$i] = $this->decodeValue($item); return $v; }
    function hIncrBy($key, $field, $by) { return $this->integerReply(['HINCRBY', $this->key($key), $field, intval($by)]); }
    function hIncrByFloat($key, $field, $by) { return floatval($this->commandArgs(['HINCRBYFLOAT', $this->key($key), $field, $by])); }

    function lPush($key, ...$values) { return $this->listPush('LPUSH', $key, $values); }
    function rPush($key, ...$values) { return $this->listPush('RPUSH', $key, $values); }
    function lPushX($key, ...$values) { return $this->listPush('LPUSHX', $key, $values); }
    function rPushX($key, ...$values) { return $this->listPush('RPUSHX', $key, $values); }
    function listPush($cmd, $key, $values) { $args = [$cmd, $this->key($key)]; foreach ($values as $value) $args[] = $this->encodeValue($value); return intval($this->commandArgs($args)); }
    function lPop($key, $count = null) { $args = ['LPOP', $this->key($key)]; if ($count !== null) $args[] = intval($count); $v = $this->commandArgs($args); if (is_array($v)) foreach ($v as $i => $item) $v[$i] = $this->decodeValue($item); else $v = $this->decodeValue($v); return $v; }
    function rPop($key, $count = null) { $args = ['RPOP', $this->key($key)]; if ($count !== null) $args[] = intval($count); $v = $this->commandArgs($args); if (is_array($v)) foreach ($v as $i => $item) $v[$i] = $this->decodeValue($item); else $v = $this->decodeValue($v); return $v; }
    function lLen($key) { return intval($this->commandArgs(['LLEN', $this->key($key)])); }
    function lIndex($key, $index) { return $this->decodeValue($this->commandArgs(['LINDEX', $this->key($key), intval($index)])); }
    function lRange($key, $start, $end) { $v = $this->commandArgs(['LRANGE', $this->key($key), intval($start), intval($end)]); if (!is_array($v)) return false; foreach ($v as $i => $item) $v[$i] = $this->decodeValue($item); return $v; }
    function lSet($key, $index, $value) { return $this->commandArgs(['LSET', $this->key($key), intval($index), $this->encodeValue($value)]) === 'OK'; }
    function lRem($key, $value, $count = 0) { return intval($this->commandArgs(['LREM', $this->key($key), intval($count), $this->encodeValue($value)])); }
    function lTrim($key, $start, $end) { return $this->commandArgs(['LTRIM', $this->key($key), intval($start), intval($end)]) === 'OK'; }

    function sAdd($key, ...$members) { return $this->setCommand('SADD', $key, $members); }
    function sRem($key, ...$members) { return $this->setCommand('SREM', $key, $members); }
    function setCommand($cmd, $key, $members) { $args = [$cmd, $this->key($key)]; foreach ($members as $member) { if (is_array($member)) foreach ($member as $v) $args[] = $this->encodeValue($v); else $args[] = $this->encodeValue($member); } return intval($this->commandArgs($args)); }
    function sIsMember($key, $member) { return intval($this->commandArgs(['SISMEMBER', $this->key($key), $this->encodeValue($member)])) === 1; }
    function sCard($key) { return intval($this->commandArgs(['SCARD', $this->key($key)])); }
    function sMembers($key) { $v = $this->commandArgs(['SMEMBERS', $this->key($key)]); if (!is_array($v)) return false; foreach ($v as $i => $item) $v[$i] = $this->decodeValue($item); return $v; }
    function sPop($key, $count = null) { $args = ['SPOP', $this->key($key)]; if ($count !== null) $args[] = intval($count); return $this->decodeMaybe($this->commandArgs($args)); }
    function sRandMember($key, $count = null) { $args = ['SRANDMEMBER', $this->key($key)]; if ($count !== null) $args[] = intval($count); return $this->decodeMaybe($this->commandArgs($args)); }
    function sInter(...$keys) { return $this->setKeyCommand('SINTER', $keys); }
    function sUnion(...$keys) { return $this->setKeyCommand('SUNION', $keys); }
    function sDiff(...$keys) { return $this->setKeyCommand('SDIFF', $keys); }
    function setKeyCommand($cmd, $keys) { $args = [$cmd]; foreach ($keys as $key) { if (is_array($key)) foreach ($key as $v) $args[] = $this->key($v); else $args[] = $this->key($key); } return $this->decodeList($this->commandArgs($args)); }

    function zAdd($key, ...$members) {
        $args = ['ZADD', $this->key($key)];
        foreach ($members as $item) {
            if (is_array($item)) {
                foreach ($item as $member => $score) { $args[] = $score; $args[] = $this->encodeValue($member); }
            } else $args[] = $item;
        }
        return intval($this->commandArgs($args));
    }
    function zRem($key, ...$members) { $args = ['ZREM', $this->key($key)]; foreach ($members as $v) { if (is_array($v)) foreach ($v as $m) $args[] = $this->encodeValue($m); else $args[] = $this->encodeValue($v); } return intval($this->commandArgs($args)); }
    function zScore($key, $member) { $v = $this->commandArgs(['ZSCORE', $this->key($key), $this->encodeValue($member)]); return $v === null ? false : floatval($v); }
    function zRank($key, $member) { $v = $this->commandArgs(['ZRANK', $this->key($key), $this->encodeValue($member)]); return $v === null ? false : intval($v); }
    function zRevRank($key, $member) { $v = $this->commandArgs(['ZREVRANK', $this->key($key), $this->encodeValue($member)]); return $v === null ? false : intval($v); }
    function zCard($key) { return intval($this->commandArgs(['ZCARD', $this->key($key)])); }
    function zCount($key, $min, $max) { return intval($this->commandArgs(['ZCOUNT', $this->key($key), $min, $max])); }
    function zRange($key, $start, $end, $options = null) { $args = ['ZRANGE', $this->key($key), intval($start), intval($end)]; $ws = is_array($options) && !empty($options['withscores']); if ($ws) $args[] = 'WITHSCORES'; return $this->decodeZRange($this->commandArgs($args), $ws); }
    function zRevRange($key, $start, $end, $options = null) { $args = ['ZREVRANGE', $this->key($key), intval($start), intval($end)]; $ws = is_array($options) && !empty($options['withscores']); if ($ws) $args[] = 'WITHSCORES'; return $this->decodeZRange($this->commandArgs($args), $ws); }
    function zIncrBy($key, $by, $member) { return floatval($this->commandArgs(['ZINCRBY', $this->key($key), $by, $this->encodeValue($member)])); }
    function zRemRangeByRank($key, $start, $end) { return intval($this->commandArgs(['ZREMRANGEBYRANK', $this->key($key), intval($start), intval($end)])); }

    function publish($channel, $message) { return intval($this->commandArgs(['PUBLISH', $channel, $message])); }
    function eval($script, $args = [], $numKeys = 0) { $all = ['EVAL', $script, intval($numKeys)]; foreach ($args as $arg) $all[] = $arg; return $this->commandArgs($all); }
    function evalSha($sha, $args = [], $numKeys = 0) { $all = ['EVALSHA', $sha, intval($numKeys)]; foreach ($args as $arg) $all[] = $arg; return $this->commandArgs($all); }
    function script($command, ...$args) { $all = ['SCRIPT', strtoupper('' . $command)]; foreach ($args as $arg) $all[] = $arg; return $this->commandArgs($all); }
    function rawCommand($command, ...$args) { $all = [$command]; foreach ($args as $arg) $all[] = $arg; return $this->commandArgs($all); }

    function multi($mode = 1) {
        if ($this->pipelineMode !== 0) return false;
        $this->pipelineMode = intval($mode) === 2 ? 2 : 1;
        if ($this->pipelineMode === 1) {
            if (!$this->writeCommand(['MULTI']) || $this->readReply() !== 'OK') {
                $this->pipelineMode = 0;
                return false;
            }
        }
        $this->queued = [];
        return $this;
    }
    function pipeline() { return $this->multi(2); }
    function queueCommand($args) {
        if ($this->pipelineMode === 0) return null;
        $this->queued[] = $args;
        if ($this->pipelineMode === 1) return $this->commandArgs($args);
        return $this;
    }
    function exec() {
        if ($this->pipelineMode === 0) return false;
        $mode = $this->pipelineMode;
        if ($mode === 1) {
            if (!$this->writeCommand(['EXEC'])) $raw = false;
            else $raw = $this->readReply();
        }
        else {
            foreach ($this->queued as $args) {
                if (!$this->writeCommand($args)) {
                    $this->queued = [];
                    $this->pipelineMode = 0;
                    return false;
                }
            }
            $raw = [];
            foreach ($this->queued as $args) {
                $reply = $this->readReply();
                if ($reply instanceof _AotRedisErrorReply) {
                    $this->lastErrorValue = $reply->message;
                    $reply = false;
                }
                $raw[] = $reply;
            }
        }
        $this->queued = [];
        $this->pipelineMode = 0;
        if ($raw === null || $raw === false) return false;
        return $raw;
    }
    function discard() {
        if ($this->pipelineMode === 0) return false;
        $ok = true;
        if ($this->pipelineMode === 1) $ok = $this->commandArgs(['DISCARD']) === 'OK';
        $this->queued = [];
        $this->pipelineMode = 0;
        return $ok;
    }
    function watch(...$keys) { $args = ['WATCH']; foreach ($keys as $k) { if (is_array($k)) foreach ($k as $v) $args[] = $this->key($v); else $args[] = $this->key($k); } return $this->commandArgs($args) === 'OK'; }
    function unwatch() { return $this->commandArgs(['UNWATCH']) === 'OK'; }

    function __call($method, $args) {
        $name = strtoupper('' . $method);
        if ($name === 'DELETE') $name = 'DEL';
        elseif ($name === 'GETSET') $name = 'GETSET';
        elseif ($name === 'HGETALL') {
            return count($args) > 0 ? $this->hGetAll($args[0]) : false;
        }
        $all = [$name];
        foreach ($args as $arg) {
            if (is_array($arg)) foreach ($arg as $value) $all[] = $value;
            else $all[] = $arg;
        }
        return $this->commandArgs($all);
    }

    function key($key) { return $this->prefix . ('' . $key); }
    function integerReply($args) {
        $reply = $this->commandArgs($args);
        if ($this->pipelineMode !== 0) return $this;
        return intval($reply);
    }
    function successReply($args) {
        $reply = $this->commandArgs($args);
        if ($this->pipelineMode !== 0) return $this;
        return $reply === 'OK';
    }
    function oneReply($args) {
        $reply = $this->commandArgs($args);
        if ($this->pipelineMode !== 0) return $this;
        return intval($reply) === 1;
    }

    function encodeValue($value) {
        if ($this->serializer === self::SERIALIZER_PHP) return serialize($value);
        if ($this->serializer === self::SERIALIZER_JSON) return json_encode($value);
        return is_bool($value) ? ($value ? '1' : '0') : ('' . $value);
    }
    function decodeValue($value) {
        if ($value === null || $value === false || is_array($value)) return $value;
        if ($this->serializer === self::SERIALIZER_PHP && is_string($value)) {
            $decoded = @unserialize($value);
            // AOT unserialize() returns null on malformed input (PHP returns
            // false); only accept null here when the payload is a real 'N;'.
            if (($decoded !== false && $decoded !== null) || $value === 'b:0;' || $value === 'N;') return $decoded;
        } elseif ($this->serializer === self::SERIALIZER_JSON) {
            $decoded = json_decode($value, true);
            if (json_last_error() === 0) return $decoded;
        }
        return $value;
    }

    function decodeList($value) {
        if ($this->pipelineMode !== 0) return $this;
        if (!is_array($value)) return false;
        foreach ($value as $i => $item) $value[$i] = $this->decodeValue($item);
        return $value;
    }
    function decodeMaybe($value) {
        if ($this->pipelineMode !== 0) return $this;
        if (is_array($value)) return $this->decodeList($value);
        return $this->decodeValue($value);
    }
    function decodeZRange($value, $withScores) {
        if ($this->pipelineMode !== 0) return $this;
        if (!is_array($value)) return false;
        if ($withScores) {
            for ($i = 0; $i + 1 < count($value); $i = $i + 2) {
                $value[$i] = $this->decodeValue($value[$i]);
                $value[$i + 1] = floatval($value[$i + 1]);
            }
        } else {
            foreach ($value as $i => $item) $value[$i] = $this->decodeValue($item);
        }
        return $value;
    }
    function commandArgs($args) {
        if (!$this->connected || !is_array($args) || count($args) === 0) return false;
        if ($this->pipelineMode === 2) {
            $this->queued[] = $args;
            return $this;
        }
        if ($this->pipelineMode === 1) {
            if (!$this->writeCommand($args)) return false;
            $reply = $this->readReply();
            if ($reply instanceof _AotRedisErrorReply) {
                $this->lastErrorValue = $reply->message;
                return false;
            }
            if ($reply === 'QUEUED') return $this;
            return $reply;
        }
        if (!$this->writeCommand($args)) return false;
        $reply = $this->readReply();
        if ($reply instanceof _AotRedisErrorReply) {
            $this->lastErrorValue = $reply->message;
            return false;
        }
        return $reply;
    }

    function writeCommand($args) {
        if (!$this->connected) return false;
        $wire = '*' . count($args) . "\r\n";
        foreach ($args as $arg) {
            if ($arg === null) $arg = '';
            elseif (is_bool($arg)) $arg = $arg ? '1' : '0';
            elseif (is_array($arg)) $arg = json_encode($arg);
            else $arg = '' . $arg;
            $wire .= '$' . strlen($arg) . "\r\n" . $arg . "\r\n";
        }
        return fwrite($this->stream, $wire) === strlen($wire);
    }

    function readLine() {
        $line = '';
        while (true) {
            $byte = fread($this->stream, 1);
            if ($byte === false || $byte === '') return false;
            if ($byte === "\r") {
                $next = fread($this->stream, 1);
                if ($next === "\n") return $line;
                $line .= $byte . $next;
            } else $line .= $byte;
        }
    }

    function readReply() {
        $prefix = fread($this->stream, 1);
        if ($prefix === false || $prefix === '') { $this->lastErrorValue = 'Redis connection closed while reading a reply'; return false; }
        if ($prefix === '+' || $prefix === '-' || $prefix === ':') {
            $line = $this->readLine();
            if ($line === false) return false;
            if ($prefix === '-') return new _AotRedisErrorReply($line);
            if ($prefix === ':') return intval($line);
            return $line;
        }
        if ($prefix === '$') {
            $length = intval($this->readLine());
            if ($length < 0) return null;
            if ($length > 67108864) { $this->lastErrorValue = 'Redis bulk reply exceeds the 64 MiB limit'; return false; }
            $value = '';
            while (strlen($value) < $length + 2) {
                $chunk = fread($this->stream, $length + 2 - strlen($value));
                if ($chunk === false || $chunk === '') { $this->lastErrorValue = 'Incomplete Redis bulk reply'; return false; }
                $value .= $chunk;
            }
            return substr($value, 0, $length);
        }
        if ($prefix === '*') {
            $count = intval($this->readLine());
            if ($count < 0) return null;
            if ($count > 1000000) { $this->lastErrorValue = 'Redis array reply exceeds the item limit'; return false; }
            $items = [];
            for ($i = 0; $i < $count; $i = $i + 1) {
                $item = $this->readReply();
                if ($item instanceof _AotRedisErrorReply) $item = false;
                $items[] = $item;
            }
            return $items;
        }
        $this->lastErrorValue = 'Invalid RESP reply type: ' . $prefix;
        return false;
    }
}

function _aot_redis_endpoint($endpoint) {
    $value = '' . $endpoint;
    if (strpos($value, '://') !== false) $value = substr($value, strpos($value, '://') + 3);
    $colon = strrpos($value, ':');
    if ($colon === false) return ['host' => $value, 'port' => 6379, 'endpoint' => $value . ':6379'];
    $host = substr($value, 0, $colon);
    $port = intval(substr($value, $colon + 1));
    if ($host === '' || $port < 1 || $port > 65535) return false;
    return ['host' => $host, 'port' => $port, 'endpoint' => $host . ':' . $port];
}

function _aot_redis_crc16($value) {
    $crc = 0;
    for ($i = 0; $i < strlen($value); $i++) {
        $crc = $crc ^ (ord($value[$i]) << 8);
        for ($bit = 0; $bit < 8; $bit++) {
            if (($crc & 32768) !== 0) $crc = (($crc << 1) ^ 4129) & 65535;
            else $crc = ($crc << 1) & 65535;
        }
    }
    return $crc;
}

function _aot_redis_key_tag($key) {
    $start = strpos($key, '{');
    if ($start === false) return $key;
    $end = strpos($key, '}', $start + 1);
    if ($end === false || $end === $start + 1) return $key;
    return substr($key, $start + 1, $end - $start - 1);
}

class RedisCluster {
    public $name = null;
    public $timeout = 0.0;
    public $readTimeout = 0.0;
    public $persistent = false;
    public $authValue = null;
    public $lastErrorValue = '';
    public $options = [];
    private $seedEndpoints = [];
    private $nodes = [];
    private $slotOwners = [];

    function __construct($name, $seeds, $timeout = 0.0, $readTimeout = 0.0, $persistent = false, $auth = null, $context = null) {
        $this->name = $name;
        $this->timeout = floatval($timeout);
        $this->readTimeout = floatval($readTimeout);
        $this->persistent = $persistent ? true : false;
        $this->authValue = $auth;
        $seeds = is_array($seeds) ? $seeds : [$seeds];
        foreach ($seeds as $seed) {
            $parsed = _aot_redis_endpoint($seed);
            if ($parsed !== false) $this->seedEndpoints[] = $parsed['endpoint'];
        }
        if (count($this->seedEndpoints) === 0) throw new RedisException('RedisCluster requires at least one valid seed');
    }

    function getNode($endpoint) {
        $parsed = _aot_redis_endpoint($endpoint);
        if ($parsed === false) return false;
        $key = $parsed['endpoint'];
        if (isset($this->nodes[$key])) return $this->nodes[$key];
        $node = new Redis();
        $connect = $this->persistent ? 'pconnect' : 'connect';
        if (!$node->$connect($parsed['host'], $parsed['port'], $this->timeout, null, 0, $this->readTimeout)) {
            $this->lastErrorValue = '' . $node->getLastError();
            return false;
        }
        if ($this->authValue !== null && !$node->auth($this->authValue)) {
            $this->lastErrorValue = '' . $node->getLastError();
            $node->close();
            return false;
        }
        foreach ($this->options as $option => $value) $node->setOption($option, $value);
        $this->nodes[$key] = $node;
        return $node;
    }

    function refreshSlots() {
        foreach ($this->seedEndpoints as $seed) {
            $node = $this->getNode($seed);
            if ($node === false) continue;
            $ranges = $node->rawCommand('CLUSTER', 'SLOTS');
            if (!is_array($ranges)) {
                $this->lastErrorValue = '' . $node->getLastError();
                continue;
            }
            foreach ($ranges as $range) {
                if (!is_array($range) || count($range) < 3 || !is_array($range[2]) || count($range[2]) < 2) continue;
                $host = '' . $range[2][0];
                if ($host === '') $host = $node->getHost();
                $endpoint = $host . ':' . intval($range[2][1]);
                $start = max(0, intval($range[0]));
                $end = min(16383, intval($range[1]));
                for ($slot = $start; $slot <= $end; $slot++) $this->slotOwners[$slot] = $endpoint;
            }
            if (count($this->slotOwners) > 0) return true;
        }
        return false;
    }

    function slotForKey($key) {
        return _aot_redis_crc16(_aot_redis_key_tag('' . $key)) % 16384;
    }

    function getNodeBySlot($slot) {
        $slot = intval($slot);
        if (!isset($this->slotOwners[$slot])) $this->refreshSlots();
        if (isset($this->slotOwners[$slot])) return $this->getNode($this->slotOwners[$slot]);
        return $this->getNode($this->seedEndpoints[0]);
    }

    function getNodeByKey($key) { return $this->getNodeBySlot($this->slotForKey($key)); }
    function getSlot($key) { return $this->slotForKey($key); }
    function getNodes() {
        if (count($this->slotOwners) === 0) $this->refreshSlots();
        foreach ($this->seedEndpoints as $seed) $this->getNode($seed);
        foreach ($this->slotOwners as $endpoint) $this->getNode($endpoint);
        return array_values($this->nodes);
    }
    function getLastError() { return $this->lastErrorValue === '' ? false : $this->lastErrorValue; }
    function clearLastError() { $this->lastErrorValue = ''; return true; }
    function getOption($option) { return isset($this->options[$option]) ? $this->options[$option] : false; }
    function setOption($option, $value) {
        $this->options[$option] = $value;
        foreach ($this->nodes as $node) $node->setOption($option, $value);
        return true;
    }
    function close() {
        foreach ($this->nodes as $node) $node->close();
        $this->nodes = [];
        $this->slotOwners = [];
        return true;
    }
    function __destruct() { $this->close(); }

    function commandKey($method, $args) {
        $name = strtolower('' . $method);
        if ($name === 'eval' || $name === 'evalsha') {
            if (isset($args[1]) && is_array($args[1]) && count($args[1]) > 0) return $args[1][0];
            return null;
        }
        if ($name === 'publish' || $name === 'pubsub' || $name === 'ping' || $name === 'info' ||
            $name === 'dbsize' || $name === 'flushdb' || $name === 'flushall' || $name === 'script' ||
            $name === 'time' || $name === 'lastsave' || $name === 'role') return null;
        if (!isset($args[0])) return null;
        if (is_array($args[0])) return count($args[0]) > 0 ? $args[0][0] : null;
        return $args[0];
    }

    function setPrefix($prefix) {
        $this->options[Redis::OPT_PREFIX] = '' . $prefix;
        foreach ($this->nodes as $node) $node->setPrefix('' . $prefix);
        return true;
    }
    function getPrefix() {
        return isset($this->options[Redis::OPT_PREFIX]) ? '' . $this->options[Redis::OPT_PREFIX] : '';
    }
    function getMasterAddrByKey($key) {
        $node = $this->getNodeByKey($key);
        if ($node === false) return false;
        return [$node->getHost(), $node->getPort()];
    }
    function getKeysBySlot($slot, $count = 10) {
        $node = $this->getNodeBySlot(intval($slot));
        if ($node === false) return false;
        return $node->rawCommand('CLUSTER', 'GETKEYSINSLOT', intval($slot), intval($count));
    }
    function __call($method, $args) {
        $key = $this->commandKey($method, $args);
        $node = $key === null ? $this->getNode($this->seedEndpoints[0]) : $this->getNodeByKey($key);
        if ($node === false) return false;
        $redirected = 0;
        while (true) {
            $reply = $node->$method(...$args);
            if ($reply !== false) {
                $this->lastErrorValue = '';
                return $reply;
            }
            $error = $node->getLastError();
            if (!is_string($error) || preg_match('/^(MOVED|ASK) ([0-9]+) ([^ ]+)$/', $error, $matches) !== 1 || $redirected >= 5) {
                $this->lastErrorValue = is_string($error) ? $error : '';
                return false;
            }
            $redirect = _aot_redis_endpoint($matches[3]);
            if ($redirect === false) { $this->lastErrorValue = 'Invalid Redis cluster redirect'; return false; }
            $this->lastErrorValue = '';
            if (strtoupper($matches[1]) === 'MOVED') {
                $this->slotOwners[intval($matches[2])] = $redirect['endpoint'];
                // Repeated MOVED redirects indicate a stale slot map: re-read
                // CLUSTER SLOTS from the seeds before continuing.
                if ($redirected >= 2) { $this->slotOwners = []; $this->refreshSlots(); }
            }
            $target = $this->getNode($redirect['endpoint']);
            if ($target === false) return false;
            if (strtoupper($matches[1]) === 'ASK' && $target->rawCommand('ASKING') !== 'OK') return false;
            $node = $target;
            $redirected = $redirected + 1;
        }
    }
}

class RedisArray {
    public $options = [];
    public $lastErrorValue = '';
    private $hosts = [];
    private $instances = [];
    private $timeout = 0.0;
    private $readTimeout = 0.0;
    private $persistent = false;
    private $authValue = null;

    function __construct($hosts, $options = []) {
        if (!is_array($hosts) || count($hosts) === 0) throw new RedisException('RedisArray requires at least one host');
        $this->hosts = array_values($hosts);
        $this->options = is_array($options) ? $options : [];
        $this->timeout = isset($this->options['connect_timeout']) ? floatval($this->options['connect_timeout']) : 0.0;
        $this->readTimeout = isset($this->options['read_timeout']) ? floatval($this->options['read_timeout']) : 0.0;
        $this->persistent = !empty($this->options['persistent']);
        $this->authValue = isset($this->options['auth']) ? $this->options['auth'] :
            (isset($this->options['password']) ? $this->options['password'] : null);
    }

    function hostIndex($key) {
        $tag = _aot_redis_key_tag('' . $key);
        return abs(crc32($tag)) % count($this->hosts);
    }

    function hostForKey($key) { return $this->hosts[$this->hostIndex($key)]; }
    function getHostByKey($key) { return $this->hostForKey($key); }
    function getHosts() { return $this->hosts; }
    function getDistributors() { return ['crc32']; }
    function getOption($name) { return isset($this->options[$name]) ? $this->options[$name] : false; }
    function setOption($name, $value) {
        $this->options[$name] = $value;
        foreach ($this->instances as $node) $node->setOption($name, $value);
        return true;
    }
    function getLastError() { return $this->lastErrorValue === '' ? false : $this->lastErrorValue; }
    function clearLastError() { $this->lastErrorValue = ''; return true; }

    function getInstance($key) {
        return $this->getInstanceForIndex($this->hostIndex($key));
    }
    function getInstanceForIndex($index) {
        $index = intval($index);
        if (isset($this->instances[$index])) return $this->instances[$index];
        $parsed = _aot_redis_endpoint($this->hosts[$index]);
        if ($parsed === false) { $this->lastErrorValue = 'Invalid RedisArray host'; return false; }
        $node = new Redis();
        $connect = $this->persistent ? 'pconnect' : 'connect';
        if (!$node->$connect($parsed['host'], $parsed['port'], $this->timeout, null, 0, $this->readTimeout)) {
            $this->lastErrorValue = '' . $node->getLastError();
            return false;
        }
        if ($this->authValue !== null && !$node->auth($this->authValue)) {
            $this->lastErrorValue = '' . $node->getLastError();
            $node->close();
            return false;
        }
        if (isset($this->options['database'])) $node->select(intval($this->options['database']));
        if (isset($this->options['key_prefix'])) $node->setOption(Redis::OPT_PREFIX, $this->options['key_prefix']);
        if (isset($this->options['serializer'])) $node->setOption(Redis::OPT_SERIALIZER, $this->options['serializer']);
        $this->instances[$index] = $node;
        return $node;
    }

    function close() {
        foreach ($this->instances as $node) $node->close();
        $this->instances = [];
        return true;
    }
    function __destruct() { $this->close(); }

    function mGet($keys) {
        if (!is_array($keys)) return false;
        $out = [];
        foreach ($keys as $index => $key) {
            $node = $this->getInstance($key);
            if ($node === false) return false;
            $out[$index] = $node->get($key);
        }
        ksort($out);
        return array_values($out);
    }
    function del(...$keys) {
        if (count($keys) === 1 && is_array($keys[0])) $keys = $keys[0];
        $groups = [];
        foreach ($keys as $key) {
            $index = $this->hostIndex($key);
            if (!isset($groups[$index])) $groups[$index] = [];
            $groups[$index][] = $key;
        }
        $deleted = 0;
        foreach ($groups as $index => $group) {
            $node = $this->getInstance($group[0]);
            if ($node === false) return false;
            $deleted += $node->del(...$group);
        }
        return $deleted;
    }
    function delete(...$keys) { return $this->del(...$keys); }
    function select($database) {
        for ($index = 0; $index < count($this->hosts); $index++) {
            $node = $this->getInstanceForIndex($index);
            if ($node === false || !$node->select($database)) return false;
        }
        return true;
    }
    function __call($method, $args) {
        if (strtolower('' . $method) === 'rawcommand' && isset($args[1])) {
            $node = $this->getInstance($args[1]);
        } elseif (!isset($args[0])) {
            $node = $this->getInstance('__redis_array_default');
        } else {
            $key = is_array($args[0]) ? (count($args[0]) > 0 ? $args[0][0] : '__redis_array_default') : $args[0];
            $node = $this->getInstance($key);
        }
        if ($node === false) return false;
        $reply = $node->$method(...$args);
        $this->lastErrorValue = $reply === false ? ('' . $node->getLastError()) : '';
        return $reply;
    }
}

class RedisSentinel {
    public $host = '127.0.0.1';
    public $port = 26379;
    public $timeout = 0.0;
    public $readTimeout = 0.0;
    public $persistent = false;
    public $retryInterval = 0;
    public $authValue = null;
    public $lastErrorValue = '';
    private $masterAuth = null;

    function __construct($host = '127.0.0.1', $port = 26379, $timeout = 0.0, $readTimeout = 0.0, $persistent = false, $retryInterval = 0, $auth = null, $context = null) {
        if (is_array($host)) {
            $options = $host;
            $this->host = isset($options['host']) ? '' . $options['host'] : '127.0.0.1';
            $this->port = isset($options['port']) ? intval($options['port']) : 26379;
            $this->timeout = isset($options['timeout']) ? floatval($options['timeout']) : 0.0;
            $this->readTimeout = isset($options['read_timeout']) ? floatval($options['read_timeout']) : 0.0;
            $this->authValue = isset($options['auth']) ? $options['auth'] : null;
            $this->masterAuth = isset($options['master_auth']) ? $options['master_auth'] : null;
        } else {
            $this->host = '' . $host;
            $this->port = intval($port);
            $this->timeout = floatval($timeout);
            $this->readTimeout = floatval($readTimeout);
            $this->persistent = $persistent ? true : false;
            $this->retryInterval = intval($retryInterval);
            $this->authValue = $auth;
        }
    }

    function sentinelCommand($args) {
        $node = new Redis();
        $connect = $this->persistent ? 'pconnect' : 'connect';
        if (!$node->$connect($this->host, $this->port, $this->timeout, null, $this->retryInterval, $this->readTimeout)) {
            $this->lastErrorValue = '' . $node->getLastError();
            return false;
        }
        if ($this->authValue !== null && !$node->auth($this->authValue)) {
            $this->lastErrorValue = '' . $node->getLastError();
            $node->close();
            return false;
        }
        $reply = $node->rawCommand('SENTINEL', ...$args);
        $this->lastErrorValue = $reply === false ? ('' . $node->getLastError()) : '';
        $node->close();
        return $reply;
    }
    function getMasterAddrByName($service) {
        $reply = $this->sentinelCommand(['GET-MASTER-ADDR-BY-NAME', $service]);
        if (!is_array($reply) || count($reply) < 2) return false;
        return ['' . $reply[0], intval($reply[1])];
    }
    function master($service) {
        $address = $this->getMasterAddrByName($service);
        if ($address === false) return false;
        $node = new Redis();
        $connect = $this->persistent ? 'pconnect' : 'connect';
        if (!$node->$connect($address[0], $address[1], $this->timeout, null, 0, $this->readTimeout)) {
            $this->lastErrorValue = '' . $node->getLastError();
            return false;
        }
        if ($this->masterAuth !== null && !$node->auth($this->masterAuth)) return false;
        return $node;
    }
    function getMaster($service) { return $this->master($service); }
    function getSlaves($service) { return $this->sentinelCommand(['SLAVES', $service]); }
    function slaves($service) { return $this->getSlaves($service); }
    function getSentinels($service) { return $this->sentinelCommand(['SENTINELS', $service]); }
    function sentinels($service) { return $this->getSentinels($service); }
    function failover($service) { return $this->sentinelCommand(['FAILOVER', $service]) === 'OK'; }
    function reset($pattern) { return $this->sentinelCommand(['RESET', $pattern]); }
    function monitor($name, $host, $port, $quorum) {
        return $this->sentinelCommand(['MONITOR', $name, $host, intval($port), intval($quorum)]) === 'OK';
    }
    function remove($name) { return $this->sentinelCommand(['REMOVE', $name]) === 'OK'; }
    function isMasterDownByAddr($ip, $port, $quorum, $runId = '') {
        return $this->sentinelCommand(['IS-MASTER-DOWN-BY-ADDR', $ip, intval($port), intval($quorum), $runId]);
    }
    function getLastError() { return $this->lastErrorValue === '' ? false : $this->lastErrorValue; }
    function ping() { return $this->sentinelCommand(['PING']) === 'PONG'; }
}
AOT_REDIS;
    }
}
