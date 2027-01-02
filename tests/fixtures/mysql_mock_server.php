<?php

function writePacket($stream, $payload, $sequence)
{
    $length = strlen($payload);
    $packet = chr($length & 255) . chr(($length >> 8) & 255) .
        chr(($length >> 16) & 255) . chr($sequence & 255) . $payload;
    return fwrite($stream, $packet) === strlen($packet);
}

function readPacket($stream)
{
    $header = '';
    while (strlen($header) < 4) {
        $chunk = fread($stream, 4 - strlen($header));
        if ($chunk === false || $chunk === '') return false;
        $header .= $chunk;
    }
    $length = ord($header[0]) | (ord($header[1]) << 8) | (ord($header[2]) << 16);
    $payload = '';
    while (strlen($payload) < $length) {
        $chunk = fread($stream, $length - strlen($payload));
        if ($chunk === false || $chunk === '') return false;
        $payload .= $chunk;
    }
    return ['sequence' => ord($header[3]), 'payload' => $payload];
}

function lenencString($value)
{
    $length = strlen($value);
    if ($length < 251) $prefix = chr($length);
    elseif ($length < 65536) $prefix = chr(252) . pack('v', $length);
    else $prefix = chr(253) . chr($length & 255) . chr(($length >> 8) & 255) . chr(($length >> 16) & 255);
    return $prefix . $value;
}

function columnPacket($table, $name, $type, $length)
{
    return lenencString('def') . lenencString('') . lenencString($table) .
        lenencString($table) . lenencString($name) . lenencString($name) .
        chr(12) . pack('v', 45) . pack('V', $length) . chr($type) .
        pack('v', 0) . chr(0) . pack('v', 0);
}

$preparedMode = ($argv[2] ?? '') === 'prepared';
if (($argv[2] ?? '') === 'unix') {
    $socketPath = $argv[3];
    @unlink($socketPath);
    $server = stream_socket_server('unix://' . $socketPath, $errorCode, $errorMessage);
    $port = $socketPath;
} else {
    $server = stream_socket_server('tcp://127.0.0.1:0', $errorCode, $errorMessage);
    $address = $server !== false ? stream_socket_get_name($server, false) : '';
    $port = (string) (int) substr($address, strrpos($address, ':') + 1);
}
if ($server === false) exit(1);
file_put_contents($argv[1], $port);
// CI runs many native fixtures concurrently; tolerate scheduler contention
// without making a genuinely missing client hang indefinitely.
$client = stream_socket_accept($server, 90);
if ($client === false) exit(2);

$salt = '12345678abcdefghijklm';
$sha2Full = ($argv[2] ?? '') === 'sha2';
$authPlugin = $sha2Full ? 'caching_sha2_password' : 'mysql_native_password';
$capabilities = 1 | 4 | 8 | 512 | 8192 | 32768 | 131072 | 524288;
$greeting = chr(10) . "8.0-test\0" . pack('V', 1234) . substr($salt, 0, 8) . "\0" .
    pack('v', $capabilities & 65535) . chr(45) . pack('v', 2) .
    pack('v', ($capabilities >> 16) & 65535) . chr(21) . str_repeat("\0", 10) .
    substr($salt, 8, 13) . $authPlugin . "\0";
writePacket($client, $greeting, 0);
$login = readPacket($client);
if ($login === false || $login['sequence'] !== 1) exit(3);
$loginPayload = $login['payload'];
$position = 32;
$usernameEnd = strpos($loginPayload, "\0", $position);
if ($usernameEnd === false || substr($loginPayload, $position, $usernameEnd - $position) !== 'user') exit(5);
$position = $usernameEnd + 1;
$authLength = ord($loginPayload[$position]);
$position = $position + 1;
$authResponse = substr($loginPayload, $position, $authLength);
$stage1 = $sha2Full ? hash('sha256', 'secret', true) : sha1('secret', true);
$stage2 = $sha2Full ? hash('sha256', $stage1, true) : sha1($stage1, true);
$stage3 = $sha2Full ? hash('sha256', $stage2 . $salt, true) : sha1($salt . $stage2, true);
$expectedAuth = $stage1 ^ $stage3;
if ($authResponse !== $expectedAuth) exit(6);
if ($sha2Full) {
    writePacket($client, "\x01\x04", 2);
    $keyRequest = readPacket($client);
    if ($keyRequest === false || $keyRequest['sequence'] !== 3 || $keyRequest['payload'] !== "\x02") exit(7);
    $privatePem = <<<'RSAKEY'
-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCWVemdT3VcHVJR
rbfbTUItR6vwljBaSMtXwWTaEKLSyvQaLYets/DyH02t1NhqXghw90jjHo5/Uwjq
ZC+HqOQlC+a6XfJx0Nl9M4MUxC1dOyCirnCpptft/CygCZlNhUJPKHRTxuxi7GvE
V0BCy7rjo84w1Up+/9p7CDZRWH8UVaes8wMJzSUkLmOPn7Fhq2SKqfYjDzhULEAo
NTcpFlL6fBhAfTAaExXREpVhFbadMj7X172VqF7YdnPEckdC/U7avHidwJ0hFsmo
QnsPv3T+eEqJJfFDKvJfegZ1B5l2SZblu9AcQ80CToCp3wOSIBAatqhotfx5FbXT
5+vMUa4HAgMBAAECggEASVV1VRBqnlmLS16jXi3Mx0u7+us4gQIbdx5WtO0CkDMC
ajalhb1OHr3YZaB7RT/DfF+URX4lYsS9h6EBcnqXd97bWTP0zUJkpWdYXOvpeR4b
qF/Rg2Bo2qV1m0ezaZZEp1qDjE5wBz1uwGMTbMH2046XSUjyQwtJp1R1Mq8ppl/2
dOQ+1jJr/4gwIQp3QJ9BpNyHMNuipn6/gjh/8UqCLfWasjLOZKan5H3/DhAbgc9Q
Os5wwpvqp4In7UglA9dXq5DuYbpTnafyo+dZhYdmW/J/TgULpMkq6rE6+UG4466P
gwAGDrofleAyk+lVw3Rs/sEMGbZjZxFULe4mB+PHkQKBgQDO953ud7zkhYWWhDXV
wUYeqJOXIWIeYRRyIGVpFLqwck2XQNhktEjqkq6dJt/WWIlucfJuUXTOkyLj/6hk
7uc6cI2uDCuRs/aL+gQrTXoCswwiyRtUoojQzkv3iKAINd+DEUhcjnNZWwccDsJF
bYdy08Zhjt4/xmW9TZsLWRhKOQKBgQC586KU5C5T94Uc88D630KrWTeosNrzIH5o
fg3hPFpj0cheImjNvX+Qdei/+PAbn1MfaulG5d1XiE4IYtRCgHJE2rwpIIPXWhpe
bv1+TQnQR2VOft0O8pQGGgPqiEUd6aOB7puoakhLGibiyIRXeihTc7/pO/MpqfYJ
ZRbprLq6PwKBgH0hWlveCtdDHuREpOPKiaFpnGoIJfFmEl151rY0cTbStLSY4Pvp
wBgKfQXIhhZqyxR6Ue9+0hc/AB5G6MG1axl7CT3MX98kphA1JaYknnrZU6IIYrzF
0+Aiie1rrg2ovKzamxxSh8zjayX8ilo9gWHcRhmfriFyyvor3Gx8/mGJAoGABEXm
/Ijpz6AmfO3VB27N92YLc2LtBR1ACmKrKvvaD+UoN5GO2vt5zPYIrTCpQ9k7bcNl
LO3nUjWdpW+v9P9CoPZt0Hwgy3gUlwrx5E8c5J5fY5hiuA82+5TpdiA/hlpyGXBE
P3CBzMgDEL8O23vBJXnJdTCde92d+8VI64G+oL0CgYAIplHVI34rl2RfBX6bqBe2
xAZUBCCnEqC+Rit/C+5uC9G1A5xe3vKWzmyOledT8CN9r/WsSzVS6MpUg0Epxh22
YGPHzdAcr3W3maVIQLHISoM32PZJ2/pduxYk+Hcn2DM5lz7gXRv/iXjf6YcHWLtE
FJt8A6V8UQvbvMWuxPfYcg==
-----END PRIVATE KEY-----
RSAKEY;
    $privateKey = openssl_pkey_get_private($privatePem);
    if ($privateKey === false) exit(8);
    $keyDetails = openssl_pkey_get_details($privateKey);
    if (!is_array($keyDetails) || !isset($keyDetails['key'])) exit(9);
    writePacket($client, "\x01" . $keyDetails['key'], 4);
    $encrypted = readPacket($client);
    if ($encrypted === false || $encrypted['sequence'] !== 5 ||
        !openssl_private_decrypt($encrypted['payload'], $clearPassword, $privateKey, OPENSSL_PKCS1_OAEP_PADDING)) exit(10);
    $passwordData = "secret\0";
    $expectedPassword = '';
    for ($i = 0; $i < strlen($passwordData); $i++) {
        $expectedPassword .= chr(ord($passwordData[$i]) ^ ord($salt[$i % strlen($salt)]));
    }
    if ($clearPassword !== $expectedPassword) exit(11);
    writePacket($client, "\0\0\0\x02\0\0\0", 6);
} else {
    writePacket($client, "\0\0\0\x02\0\0\0", 2);
}

while (true) {
    $request = readPacket($client);
    if ($request === false) break;
    $payload = $request['payload'];
    if ($preparedMode && $payload !== '' && ord($payload[0]) === 22) {
        if (substr($payload, 1) !== "SELECT id, label, score FROM demo WHERE id = ? AND label = ? AND ? IS NULL AND note = ':ignored' /* ? */") exit(12);
        $statementId = 41;
        $prepareOk = "\0" . pack('V', $statementId) . pack('v', 3) . pack('v', 3) . "\0" . pack('v', 0);
        writePacket($client, $prepareOk, 1);
        writePacket($client, columnPacket('', 'id', 3, 11), 2);
        writePacket($client, columnPacket('', 'label', 253, 32), 3);
        writePacket($client, columnPacket('', 'optional', 253, 32), 4);
        writePacket($client, "\xfe\0\0\x02\0", 5);
        writePacket($client, columnPacket('demo', 'id', 3, 11), 6);
        writePacket($client, columnPacket('demo', 'label', 253, 32), 7);
        writePacket($client, columnPacket('demo', 'score', 4, 4), 8);
        writePacket($client, "\xfe\0\0\x02\0", 9);
        continue;
    }
    if ($preparedMode && $payload !== '' && ord($payload[0]) === 23) {
        if (strlen($payload) < 32 || unpack('V', substr($payload, 1, 4))[1] !== 41 ||
            ord($payload[5]) !== 0 || unpack('V', substr($payload, 6, 4))[1] !== 1 ||
            ord($payload[10]) !== 4 || ord($payload[11]) !== 1 ||
            ord($payload[12]) !== 8 || ord($payload[13]) !== 0 ||
            ord($payload[14]) !== 253 || ord($payload[15]) !== 0 ||
            ord($payload[16]) !== 6 || ord($payload[17]) !== 0 ||
            unpack('P', substr($payload, 18, 8))[1] !== 7 ||
            substr($payload, 26, 6) !== lenencString('seven')) exit(13);
        writePacket($client, chr(3), 1);
        writePacket($client, columnPacket('demo', 'id', 3, 11), 2);
        writePacket($client, columnPacket('demo', 'label', 253, 32), 3);
        writePacket($client, columnPacket('demo', 'score', 4, 4), 4);
        writePacket($client, "\xfe\0\0\x02\0", 5);
        $binaryRow = "\0\0" . pack('V', 7) . lenencString('seven') . pack('g', 1.5);
        writePacket($client, $binaryRow, 6);
        writePacket($client, "\xfe\0\0\x02\0", 7);
        continue;
    }
    if ($payload !== '' && ord($payload[0]) === 25) continue;
    if ($payload === '' || ord($payload[0]) !== 3) exit(4);
    $sql = trim(substr($payload, 1));
    if (stripos($sql, 'SELECT id, label FROM demo WHERE id = 7') === 0) {
        writePacket($client, chr(2), 1);
        writePacket($client, columnPacket('demo', 'id', 3, 11), 2);
        writePacket($client, columnPacket('demo', 'label', 253, 32), 3);
        writePacket($client, "\xfe\0\0\x02\0", 4);
        writePacket($client, lenencString('7') . lenencString('seven'), 5);
        writePacket($client, "\xfe\0\0\x02\0", 6);
    } else {
        writePacket($client, "\0\0\0\x02\0\0\0", 1);
    }
}

fclose($client);
fclose($server);
if (isset($socketPath)) @unlink($socketPath);
