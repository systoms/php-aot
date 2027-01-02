<?php
// Minimal RESP2 mock for Redis serializer decoding tests (host PHP).
// Usage: php redis_serializer_mock.php <portfile>
$server = stream_socket_server('tcp://127.0.0.1:0', $ec, $em);
if ($server === false) exit(1);
$name = stream_socket_get_name($server, false);
$port = intval(substr($name, strrpos($name, ':') + 1));
file_put_contents($argv[1], (string) $port);
$strings = []; $sets = []; $zsets = [];
function readResp($conn) {
    $line = fgets($conn);
    if ($line === false) return null;
    $line = rtrim($line, "\r\n");
    if ($line === '') return null;
    if ($line[0] !== '*') return null;
    $n = intval(substr($line, 1));
    $args = [];
    for ($i = 0; $i < $n; $i++) {
        $hdr = rtrim(fgets($conn), "\r\n");
        $len = intval(substr($hdr, 1));
        $buf = '';
        while (strlen($buf) < $len + 2) {
            $chunk = fread($conn, $len + 2 - strlen($buf));
            if ($chunk === false || $chunk === '') return null;
            $buf .= $chunk;
        }
        $args[] = substr($buf, 0, $len);
    }
    return $args;
}
function bulk($s) { return '$' . strlen($s) . "\r\n" . $s . "\r\n"; }
function arr($items) { $out = '*' . count($items) . "\r\n"; foreach ($items as $x) $out .= bulk((string)$x); return $out; }
$conn = stream_socket_accept($server, 180);
if ($conn === false) exit(2);
while (($args = readResp($conn)) !== null) {
    $cmd = strtoupper($args[0]);
    if ($cmd === 'PING') { fwrite($conn, "+PONG\r\n"); continue; }
    if ($cmd === 'SET' && count($args) >= 3) { $strings[$args[1]] = $args[2]; fwrite($conn, "+OK\r\n"); continue; }
    if ($cmd === 'GET') { fwrite($conn, isset($strings[$args[1]]) ? bulk($strings[$args[1]]) : "$-1\r\n"); continue; }
    if ($cmd === 'RANDOMKEY') { $k = count($strings) > 0 ? array_key_first($strings) : ''; fwrite($conn, bulk($k)); continue; }
    if ($cmd === 'SADD') {
        if (!isset($sets[$args[1]])) $sets[$args[1]] = [];
        $added = 0;
        for ($i = 2; $i < count($args); $i++) if (!in_array($args[$i], $sets[$args[1]], true)) { $sets[$args[1]][] = $args[$i]; $added++; }
        fwrite($conn, ':' . $added . "\r\n"); continue;
    }
    if ($cmd === 'SPOP' || $cmd === 'SRANDMEMBER') {
        $list = isset($sets[$args[1]]) ? $sets[$args[1]] : [];
        $cnt = isset($args[2]) ? intval($args[2]) : 0;
        if ($cnt > 0) {
            $take = array_slice($list, 0, $cnt);
            if ($cmd === 'SPOP' && isset($sets[$args[1]])) $sets[$args[1]] = array_slice($list, $cnt);
            fwrite($conn, arr($take));
        } else {
            $v = count($list) > 0 ? $list[0] : null;
            if ($cmd === 'SPOP' && isset($sets[$args[1]])) $sets[$args[1]] = array_slice($list, 1);
            fwrite($conn, $v === null ? "$-1\r\n" : bulk($v));
        }
        continue;
    }
    if ($cmd === 'SINTER') {
        $res = isset($sets[$args[1]]) ? $sets[$args[1]] : [];
        for ($i = 2; $i < count($args); $i++) {
            $other = isset($sets[$args[$i]]) ? $sets[$args[$i]] : [];
            $res = array_values(array_intersect($res, $other));
        }
        fwrite($conn, arr($res)); continue;
    }
    if ($cmd === 'ZADD') {
        if (!isset($zsets[$args[1]])) $zsets[$args[1]] = [];
        $added = 0;
        for ($i = 2; $i + 1 < count($args); $i += 2) {
            $zsets[$args[1]][$args[$i + 1]] = floatval($args[$i]);
            $added++;
        }
        fwrite($conn, ':' . $added . "\r\n"); continue;
    }
    if ($cmd === 'ZRANGE' || $cmd === 'ZREVRANGE') {
        $list = isset($zsets[$args[1]]) ? $zsets[$args[1]] : [];
        uasort($list, function($a, $b) { return $a < $b ? -1 : ($a > $b ? 1 : 0); });
        if ($cmd === 'ZREVRANGE') $list = array_reverse($list, true);
        $ws = in_array('WITHSCORES', $args, true);
        $out = [];
        foreach ($list as $member => $score) {
            $out[] = $member;
            if ($ws) $out[] = (string) $score;
        }
        fwrite($conn, arr($out)); continue;
    }
    fwrite($conn, "+OK\r\n");
}
fclose($conn); fclose($server);
