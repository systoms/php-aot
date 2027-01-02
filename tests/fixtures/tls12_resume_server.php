<?php
// TLS 1.2 session resumption server (two connections in one process).
$a = argv();
$dir = $a[1];
$port = intval($a[2]);
$ctx = stream_context_create(['ssl' => [
    'local_cert' => $dir . '/server_chain.pem',
    'local_pk' => $dir . '/leaf.key',
]]);
$srv = stream_socket_server('tcp://127.0.0.1:' . $port, $errno, $errstr, 12, $ctx);
if ($srv === false) { echo 'FAIL: ', $errstr, "\n"; exit(1); }
file_put_contents($a[3], (string) $port);
for ($i = 0; $i < 2; $i++) {
    $peer = stream_socket_accept($srv, 20);
    if ($peer === false) { echo "FAIL: accept\n"; exit(1); }
    if (stream_socket_enable_crypto($peer, true, STREAM_CRYPTO_METHOD_TLSv1_2_SERVER) !== true) {
        $st = _aot_fh_get($peer);
        echo 'FAIL: ', isset($st['tls_error']) ? $st['tls_error'] : 'crypto', "\n";
        exit(1);
    }
    $tls = _aot_fh_get($peer)['tls'];
    echo 'conn', $i, ':resumed=', ($tls['tls12_resumed'] ? 'Y' : 'N'),
        ':sid=', strlen($tls['session_id']), "\n";
    $req = fread($peer, 4096);
    $body = 'resume12-ok';
    fwrite($peer, "HTTP/1.1 200 OK\r\nContent-Length: " . strlen($body) .
        "\r\nConnection: close\r\n\r\n" . $body);
    fclose($peer);
}
fclose($srv);
echo "SERVER_OK\n";
