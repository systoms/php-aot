<?php
// TLS 1.3 interop server. Usage:
//   aot tls_server.php <certdir> <port> [ready-file]
$a = argv();
$dir = $a[1];
$port = intval($a[2]);
$ctx = stream_context_create(['ssl' => [
    'local_cert' => $dir . '/chain.pem',
    'local_pk' => $dir . '/leaf.key',
]]);
$srv = stream_socket_server('tls://127.0.0.1:' . $port, $errno, $errstr, 12, $ctx);
if ($srv === false) { echo 'TLS_SERVER_FAIL: ', $errstr, "\n"; exit(1); }
if (isset($a[3]) && $a[3] !== '') file_put_contents($a[3], (string) $port);
$peer = stream_socket_accept($srv, 15);
if ($peer === false) { echo "TLS_SERVER_FAIL: accept\n"; exit(1); }
if (stream_socket_enable_crypto($peer, true, STREAM_CRYPTO_METHOD_TLSv1_3_SERVER) !== true) {
    $st = _aot_fh_get($peer);
    echo 'TLS_SERVER_FAIL: ', isset($st['tls_error']) ? $st['tls_error'] : 'crypto', "\n";
    exit(1);
}
$req = fread($peer, 4096);
if (strpos('' . $req, 'GET /') === false) { echo "TLS_SERVER_FAIL: bad request\n"; exit(1); }
$body = 'aot-tls13-server';
$resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " . strlen($body) .
    "\r\nConnection: close\r\n\r\n" . $body;
fwrite($peer, $resp);
fclose($peer);
fclose($srv);
echo "TLS_SERVER_OK\n";
