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
} elseif ($mode === 'tls12' || $mode === 'tls12_mtls') {
    $sslOpt = ['cafile' => $ca, 'peer_name' => $host];
    if ($mode === 'tls12_mtls') {
        $sslOpt['local_cert'] = $dir . '/client_chain.pem';
        $sslOpt['local_pk'] = $dir . '/client.key';
    }
    if (isset($a[5]) && $a[5] === 'revocation') $sslOpt['verify_revocation'] = true;
    if (isset($a[6]) && $a[6] === 'debug') $sslOpt['debug'] = true;
    $ctx = stream_context_create(['ssl' => $sslOpt]);
    $h = stream_socket_client('tcp://' . $host . ':' . $port, $eno, $emsg, 8, 0, $ctx);
    if ($h === false) { echo 'TLS_CLIENT_FAIL: ', $emsg, "\n"; exit(1); }
    if (stream_socket_enable_crypto($h, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT) !== true) {
        $st = _aot_fh_get($h);
        echo 'TLS_CLIENT_FAIL: ', isset($st['tls_error']) ? $st['tls_error'] : 'crypto', "\n"; exit(1);
    }
    fwrite($h, "GET / HTTP/1.1\r\nHost: " . $host . "\r\nConnection: close\r\n\r\n");
    $body = stream_get_contents($h);
    fclose($h);
} elseif ($mode === 'mtls') {
    $ctx = stream_context_create(['ssl' => ['cafile' => $ca, 'peer_name' => $host,
        'local_cert' => $dir . '/client_chain.pem', 'local_pk' => $dir . '/client.key']]);
    $h = stream_socket_client('ssl://' . $host . ':' . $port, $eno, $emsg, 8, 0, $ctx);
    if ($h === false) { echo 'TLS_CLIENT_FAIL: ', $emsg, "\n"; exit(1); }
    fwrite($h, "GET / HTTP/1.1\r\nHost: " . $host . "\r\nConnection: close\r\n\r\n");
    $body = stream_get_contents($h);
    fclose($h);
} elseif ($mode === 'curl_mtls') {
    $ch = curl_init('https://' . $host . ':' . $port . '/');
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_CAINFO, $ca);
    curl_setopt($ch, CURLOPT_SSLCERT, $dir . '/client_chain.pem');
    curl_setopt($ch, CURLOPT_SSLKEY, $dir . '/client.key');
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
