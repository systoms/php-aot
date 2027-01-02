<?php
// TLS 1.3 resumption / 0-RTT client (two connections in one process).
// Usage: tls_resume_client <certdir> <port>
$a = argv();
$dir = $a[1];
$port = intval($a[2]);
$ctx = stream_context_create(['ssl' => [
    'cafile' => $dir . '/root.pem',
    'peer_name' => '127.0.0.1',
    'session_key' => 'tls-test-session',
    'early_data' => 'ZERO_RTT_PAYLOAD',
]]);
for ($i = 0; $i < 2; $i++) {
    $h = stream_socket_client('ssl://127.0.0.1:' . $port, $eno, $emsg, 8, 0, $ctx);
    if ($h === false) { echo 'FAIL: ', $emsg, "\n"; exit(1); }
    $st = _aot_fh_get($h);
    echo 'conn', $i, ':psk=', ($st['tls']['psk_selected'] ? 'Y' : 'N'), "\n";
    fwrite($h, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    $body = stream_get_contents($h);
    fclose($h);
    if (strpos($body, 'resume-ok') === false) { echo "FAIL: body\n"; exit(1); }
}
echo "CLIENT_OK\n";
