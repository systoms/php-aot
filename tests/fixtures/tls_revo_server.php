<?php
// OCSP stapling server. Usage: tls_revo_server <certdir> <port> <ready-file> [tls12]
$a = argv();
$dir = $a[1];
$port = intval($a[2]);
$tls12 = isset($a[4]) && $a[4] === 'tls12';
$ctx = stream_context_create(['ssl' => [
    'local_cert' => $dir . '/chain.pem',
    'local_pk' => $dir . '/leaf.key',
    'ocsp_response' => $dir . '/good.resp',
]]);
$srv = stream_socket_server(($tls12 ? 'tcp://' : 'tls://') . '127.0.0.1:' . $port, $errno, $errstr, 12, $ctx);
if ($srv === false) { echo 'FAIL: ', $errstr, "\n"; exit(1); }
file_put_contents($a[3], (string) $port);
$peer = stream_socket_accept($srv, 15);
if ($peer === false) { echo "FAIL: accept\n"; exit(1); }
$method = $tls12 ? STREAM_CRYPTO_METHOD_TLSv1_2_SERVER : STREAM_CRYPTO_METHOD_TLSv1_3_SERVER;
if (stream_socket_enable_crypto($peer, true, $method) !== true) {
    $st = _aot_fh_get($peer);
    echo 'FAIL: ', isset($st['tls_error']) ? $st['tls_error'] : 'crypto', "\n";
    exit(1);
}
$tls = _aot_fh_get($peer)['tls'];
echo 'stapled=', strlen($tls['stapled_ocsp']), ' version=', $tls['version'], "\n";
$req = fread($peer, 4096);
$body = 'revo-ok';
fwrite($peer, "HTTP/1.1 200 OK\r\nContent-Length: " . strlen($body) .
    "\r\nConnection: close\r\n\r\n" . $body);
fclose($peer);
fclose($srv);
echo "SERVER_OK\n";
