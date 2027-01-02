<?php
// Minimal MySQL wire mock for multi-result-set (CLIENT_MULTI_RESULTS) tests.
$server = stream_socket_server('tcp://127.0.0.1:0', $ec, $em);
if ($server === false) exit(1);
$name = stream_socket_get_name($server, false);
file_put_contents($argv[1], (string) intval(substr($name, strrpos($name, ':') + 1)));
$conn = stream_socket_accept($server, 90);
if ($conn === false) exit(2);
function sendPacket($conn, $payload, $seq) {
    $len = strlen($payload);
    fwrite($conn, chr($len & 255) . chr(($len >> 8) & 255) . chr(($len >> 16) & 255) . chr($seq & 255) . $payload);
}
function readPacket($conn) {
    $hdr = '';
    while (strlen($hdr) < 4) {
        $c = fread($conn, 4 - strlen($hdr));
        if ($c === false || $c === '') return null;
        $hdr .= $c;
    }
    $len = ord($hdr[0]) | (ord($hdr[1]) << 8) | (ord($hdr[2]) << 16);
    $p = '';
    while (strlen($p) < $len) {
        $c = fread($conn, $len - strlen($p));
        if ($c === false || $c === '') return null;
        $p .= $c;
    }
    return ['seq' => ord($hdr[3]), 'payload' => $p];
}
function u16($v) { return chr($v & 255) . chr(($v >> 8) & 255); }
function columnPacket($name) {
    $parts = ['def', '', '', '', $name, $name];
    $out = '';
    foreach ($parts as $p) $out .= chr(strlen($p)) . $p;
    $out .= "\x0c" . u16(33) . pack('V', 1) . "\xfd" . u16(0) . "\x00\x00";
    return $out;
}
function resultSet($conn, $value, $status, $seq) {
    sendPacket($conn, "\x01", $seq++);
    sendPacket($conn, columnPacket('v'), $seq++);
    sendPacket($conn, "\xfe\x00\x00" . u16($status), $seq++);
    sendPacket($conn, chr(strlen($value)) . $value, $seq++);
    sendPacket($conn, "\xfe\x00\x00" . u16($status), $seq++);
    return $seq;
}
$salt = '12345678abcdefghijklmn';
$greeting = "\x0a" . "8.0.0-multi\0" . pack('V', 1) . substr($salt, 0, 8) . "\0" .
    u16(0xffff) . "\x2d" . u16(0) . u16(0x8423) . "\x15" . str_repeat("\0", 10) .
    substr($salt, 8) . "\0" . "mysql_native_password\0";
sendPacket($conn, $greeting, 0);
readPacket($conn);
sendPacket($conn, "\x00\x00\x00\x02\x00\x00\x00", 2);
while (($p = readPacket($conn)) !== null) {
    $payload = $p['payload'];
    if ($payload === '' || ord($payload[0]) !== 3) {
        sendPacket($conn, "\x00\x00\x00\x02\x00\x00\x00", 1);
        continue;
    }
    $q = substr($payload, 1);
    if ($q === 'SET NAMES utf8mb4') {
        sendPacket($conn, "\x00\x00\x00\x02\x00\x00\x00", 1);
    } elseif ($q === 'SELECT 1; SELECT 2') {
        $s = resultSet($conn, 'one', 0x0008, 1);
        resultSet($conn, 'two', 0x0002, $s);
    } elseif ($q === 'SELECT 1; SELECT 2; SELECT 3') {
        $s = resultSet($conn, 'one', 0x0008, 1);
        $s = resultSet($conn, 'two', 0x0008, $s);
        resultSet($conn, 'three', 0x0002, $s);
    } else {
        sendPacket($conn, "\x00\x00\x00\x02\x00\x00\x00", 1);
    }
}
fclose($conn); fclose($server);
