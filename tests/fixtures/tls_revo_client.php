<?php
// Revocation client. Usage: tls_revo_client <certdir> <port> [staple|nostaple] [tls12]
$a = argv();
$dir = $a[1];
$port = intval($a[2]);
$mode = isset($a[3]) && $a[3] !== '' ? $a[3] : 'staple';
$tls12 = isset($a[4]) && $a[4] === 'tls12';
$ssl = ['cafile' => $dir . '/root.pem', 'peer_name' => '127.0.0.1', 'verify_revocation' => true];
if ($mode === 'staple') $ssl['ocsp_stapling'] = true;
$ctx = stream_context_create(['ssl' => $ssl]);
if ($tls12) {
    $h = stream_socket_client('tcp://127.0.0.1:' . $port, $eno, $emsg, 8, 0, $ctx);
    if ($h === false) { echo 'CLIENT_FAIL: ', $emsg, "\n"; exit(1); }
    if (stream_socket_enable_crypto($h, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT) !== true) {
        $st = _aot_fh_get($h);
        echo 'CLIENT_FAIL: ', isset($st['tls_error']) ? $st['tls_error'] : 'crypto', "\n"; exit(1);
    }
} else {
    $h = stream_socket_client('ssl://127.0.0.1:' . $port, $eno, $emsg, 8, 0, $ctx);
    if ($h === false) { echo 'CLIENT_FAIL: ', $emsg, "\n"; exit(1); }
}
$tls = _aot_fh_get($h)['tls'];
echo 'client:version=', $tls['version'], ' stapled=', strlen($tls['stapled_ocsp']), "\n";
fwrite($h, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
$body = stream_get_contents($h);
fclose($h);
if (strpos($body, 'revo-ok') === false) { echo "CLIENT_FAIL: body\n"; exit(1); }
echo "CLIENT_OK\n";
