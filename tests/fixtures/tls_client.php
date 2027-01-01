<?php
// TLS 1.3 interop client. Usage:
//   aot tls_client.php <certdir> <port> <stream|http|curl> [host]
$a = argv();
$dir = $a[1];
$port = intval($a[2]);
$mode = $a[3];
$host = isset($a[4]) && $a[4] !== '' ? $a[4] : '127.0.0.1';
$expect = isset($a[5]) && $a[5] !== '' ? $a[5] : 's_server';
$ca = $dir . '/root.pem';
$body = '';
if ($mode === 'stream') {
    $ctx = stream_context_create(['ssl' => ['cafile' => $ca, 'peer_name' => $host]]);
    $h = stream_socket_client('ssl://' . $host . ':' . $port, $eno, $emsg, 8, 0, $ctx);
    if ($h === false) { echo 'TLS_CLIENT_FAIL: ', $emsg, "\n"; exit(1); }
    fwrite($h, "GET / HTTP/1.1\r\nHost: " . $host . "\r\nConnection: close\r\n\r\n");
    $body = stream_get_contents($h);
    fclose($h);
} elseif ($mode === 'http') {
    $res = http_get('https://' . $host . ':' . $port . '/', [], ['cafile' => $ca]);
    if ($res['error'] !== '') { echo 'TLS_CLIENT_FAIL: ', $res['error'], "\n"; exit(1); }
    $body = $res['body'];
} elseif ($mode === 'curl') {
    $ch = curl_init('https://' . $host . ':' . $port . '/');
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_CAINFO, $ca);
    $body = curl_exec($ch);
    if (curl_errno($ch) !== 0) { echo 'TLS_CLIENT_FAIL: ', curl_error($ch), "\n"; exit(1); }
} elseif ($mode === 'badca') {
    $ch = curl_init('https://' . $host . ':' . $port . '/');
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_CAINFO, $dir . '/decoy.pem');
    curl_exec($ch);
    if (curl_errno($ch) !== 60) {
        echo 'TLS_CLIENT_FAIL: expected verify error 60, got ', curl_errno($ch), "\n"; exit(1);
    }
    echo "TLS_CLIENT_OK: badca-rejected\n";
    exit(0);
} else {
    echo "TLS_CLIENT_FAIL: unknown mode\n"; exit(1);
}
if (strpos('' . $body, $expect) === false) {
    echo "TLS_CLIENT_FAIL: bad response\n"; exit(1);
}
echo 'TLS_CLIENT_OK: ', strlen('' . $body), "\n";
