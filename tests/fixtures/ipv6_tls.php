<?php
// IPv6 TLS / HTTPS fixture. Usage: ipv6_tls <certdir> <port> server <ready> | client tls|https
$a = argv();
$dir = $a[1];
$port = intval($a[2]);
if ($a[3] === 'server') {
    $ctx = stream_context_create(['ssl' => ['local_cert' => $dir . '/chain6.pem', 'local_pk' => $dir . '/leaf.key']]);
    $srv = stream_socket_server('tls://[::1]:' . $port, $errno, $errstr, 12, $ctx);
    if ($srv === false) { echo 'FAIL: ', $errstr, "\n"; exit(1); }
    file_put_contents($a[4], (string) $port);
    $peer = stream_socket_accept($srv, 15);
    if ($peer === false) { echo "FAIL: accept\n"; exit(1); }
    if (stream_socket_enable_crypto($peer, true, STREAM_CRYPTO_METHOD_TLSv1_3_SERVER) !== true) { echo "FAIL: crypto\n"; exit(1); }
    $req = fread($peer, 1024);
    fwrite($peer, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nv6tls");
    fclose($peer);
    fclose($srv);
    echo "SERVER_OK\n";
} elseif ($a[3] === 'client' && $a[4] === 'tls') {
    $ctx = stream_context_create(['ssl' => ['cafile' => $dir . '/root.pem', 'peer_name' => '::1']]);
    $h = stream_socket_client('ssl://[::1]:' . $port, $eno, $emsg, 8, 0, $ctx);
    if ($h === false) { echo 'FAIL: ', $emsg, "\n"; exit(1); }
    fwrite($h, "GET / HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n");
    $body = stream_get_contents($h);
    fclose($h);
    echo 'TLS6:', substr($body, strpos($body, "\r\n\r\n") + 4), "\n";
} else {
    $res = Http::request('GET', 'https://[::1]:' . $port . '/', [], '', ['cafile' => $dir . '/root.pem']);
    echo 'HTTPS6=', $res['status'], ':', $res['body'], ':', $res['error'], "\n";
}
