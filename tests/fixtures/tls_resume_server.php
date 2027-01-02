<?php
// TLS 1.3 resumption / 0-RTT server (two connections).
// Usage: tls_resume_server <certdir> <port> <ready-file>
$a = argv();
$dir = $a[1];
$port = intval($a[2]);
$ctx = stream_context_create(['ssl' => [
    'local_cert' => $dir . '/chain.pem',
    'local_pk' => $dir . '/leaf.key',
    'max_early_data_size' => 16384,
]]);
$srv = stream_socket_server('tls://127.0.0.1:' . $port, $errno, $errstr, 12, $ctx);
if ($srv === false) { echo 'FAIL: ', $errstr, "\n"; exit(1); }
file_put_contents($a[3], (string) $port);
for ($i = 0; $i < 2; $i++) {
    $peer = stream_socket_accept($srv, 20);
    if ($peer === false) { echo "FAIL: accept\n"; exit(1); }
    if (stream_socket_enable_crypto($peer, true, STREAM_CRYPTO_METHOD_TLSv1_3_SERVER) !== true) {
        $st = _aot_fh_get($peer);
        echo 'FAIL: ', isset($st['tls_error']) ? $st['tls_error'] : 'crypto', "\n";
        exit(1);
    }
    $st = _aot_fh_get($peer);
    $tls = $st['tls'];
    echo 'conn', $i, ':psk=', ($tls['psk_selected'] ? 'Y' : 'N'),
        ':early=', ($tls['early_data_accepted'] ? 'Y' : 'N'),
        ':edata=', $tls['early_data_recv'], "\n";
    $req = fread($peer, 4096);
    $body = 'resume-ok';
    $resp = "HTTP/1.1 200 OK\r\nContent-Length: " . strlen($body) .
        "\r\nConnection: close\r\n\r\n" . $body;
    fwrite($peer, $resp);
    fclose($peer);
}
fclose($srv);
echo "SERVER_OK\n";
