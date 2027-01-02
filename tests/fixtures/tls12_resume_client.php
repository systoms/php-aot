<?php
// TLS 1.2 session resumption client (two connections in one process).
$a = argv();
$dir = $a[1];
$port = intval($a[2]);
$ctx = stream_context_create(['ssl' => [
    'cafile' => $dir . '/root.pem',
    'peer_name' => '127.0.0.1',
    'session_key' => 'tls12-test-session',
]]);
for ($i = 0; $i < 2; $i++) {
    $h = stream_socket_client('tcp://127.0.0.1:' . $port, $eno, $emsg, 8, 0, $ctx);
    if ($h === false) { echo 'FAIL: ', $emsg, "\n"; exit(1); }
    if (stream_socket_enable_crypto($h, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT) !== true) {
        $st = _aot_fh_get($h);
        echo 'FAIL: ', isset($st['tls_error']) ? $st['tls_error'] : 'crypto', "\n"; exit(1);
    }
    $tls = _aot_fh_get($h)['tls'];
    echo 'conn', $i, ':resumed=', ($tls['tls12_resumed'] ? 'Y' : 'N'), "\n";
    fwrite($h, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    $body = stream_get_contents($h);
    fclose($h);
    if (strpos($body, 'resume12-ok') === false) { echo "FAIL: body\n"; exit(1); }
}
echo "CLIENT_OK\n";
