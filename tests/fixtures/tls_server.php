<?php
// TLS 1.3 interop server. Usage:
//   aot tls_server.php <certdir> <port> [ready-file]
$a = argv();
$dir = $a[1];
$port = intval($a[2]);
$ssl = [
    'local_cert' => $dir . '/chain.pem',
    'local_pk' => $dir . '/leaf.key',
];
if (isset($a[3]) && ($a[3] === 'mtls' || $a[3] === 'tls12_mtls')) {
    $ssl['verify_peer'] = true;
    $ssl['cafile'] = $dir . '/root.pem';
}
if (isset($a[5]) && $a[5] === 'debug') $ssl['debug'] = true;
$ctx = stream_context_create(['ssl' => $ssl]);
$tls12 = isset($a[3]) && ($a[3] === 'tls12' || $a[3] === 'tls12_mtls');
$mtls = isset($a[3]) && ($a[3] === 'mtls' || $a[3] === 'tls12_mtls');
$srv = stream_socket_server(($tls12 ? 'tcp://' : 'tls://') . '127.0.0.1:' . $port, $errno, $errstr, 12, $ctx);
if ($srv === false) { echo 'TLS_SERVER_FAIL: ', $errstr, "\n"; exit(1); }
$readyFile = isset($a[4]) && $a[4] !== '' ? $a[4] : (isset($a[3]) && !$tls12 && !$mtls ? $a[3] : '');
if ($readyFile !== '') file_put_contents($readyFile, (string) $port);
$peer = stream_socket_accept($srv, 15);
if ($peer === false) { echo "TLS_SERVER_FAIL: accept\n"; exit(1); }
$method = $tls12 ? STREAM_CRYPTO_METHOD_TLSv1_2_SERVER : STREAM_CRYPTO_METHOD_TLSv1_3_SERVER;
if (stream_socket_enable_crypto($peer, true, $method) !== true) {
    $st = _aot_fh_get($peer);
    echo 'TLS_SERVER_FAIL: ', isset($st['tls_error']) ? $st['tls_error'] : 'crypto', "\n";
    exit(1);
}
if (isset($ssl['debug'])) {
    $tlsState = _aot_fh_get($peer)['tls'];
    echo 'PMS=', bin2hex($tlsState['pre_master_secret']), "\n";
    echo 'CR=', bin2hex($tlsState['client_random']), "\n";
    echo 'SR=', bin2hex($tlsState['server_random']), "\n";
    echo 'MASTER=', bin2hex($tlsState['master_secret']), "\n";
    echo 'SK=', bin2hex($tlsState['tls12_write']['key']), ' SIV=', bin2hex($tlsState['tls12_write']['iv']), "\n";
    echo 'CK=', bin2hex($tlsState['tls12_read']['key']), ' CIV=', bin2hex($tlsState['tls12_read']['iv']), "\n";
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
