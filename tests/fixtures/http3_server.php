<?php
// Native AOT HTTP/3 (QUIC) test server.
// Usage: http3_server <certdir> <port> <ready-file> [max-requests]
$a = argv();
$dir = isset($a[1]) ? $a[1] : '';
$port = isset($a[2]) ? intval($a[2]) : 4433;
$ready = isset($a[3]) ? $a[3] : '';
$maxRequests = isset($a[4]) ? intval($a[4]) : 12;
$server = new Http3Server('127.0.0.1', $port, [
    'local_cert' => $dir . '/server_chain.pem',
    'local_pk' => $dir . '/leaf.key',
]);
if ($server->error !== '') { echo 'H3_SERVER_FAIL: ', $server->error, "\n"; exit(1); }
if ($ready !== '') file_put_contents($ready, (string) $port);
$n = $server->serve(function ($req) {
    if ($req['path'] === '/migrate') {
        return ['status' => 200, 'body' => 'migrated=' . (!empty($req['migrated']) ? 'Y' : 'N'),
            'headers' => ['Content-Type' => 'text/plain']];
    }
    if ($req['path'] === '/early') {
        return ['status' => 200, 'body' => 'early=' . (!empty($req['earlyData']) ? 'Y' : 'N'),
            'headers' => ['Content-Type' => 'text/plain']];
    }
    if ($req['path'] === '/resume') {
        return ['status' => 200, 'body' => 'resumed=' . (!empty($req['resumed']) ? 'Y' : 'N'),
            'headers' => ['Content-Type' => 'text/plain']];
    }
    if ($req['path'] === '/big') {
        return ['status' => 200, 'body' => str_repeat('S', 150000),
            'headers' => ['X-Test' => 'h3big', 'Content-Type' => 'text/plain']];
    }
    if ($req['path'] === '/post') {
        return ['status' => 201, 'body' => 'echo:' . $req['body'],
            'headers' => ['X-Echo-Len' => '' . strlen($req['body']), 'Content-Type' => 'text/plain']];
    }
    $xt = isset($req['headers']['x-test']) ? $req['headers']['x-test'] : '-';
    return ['status' => 200, 'body' => 'hello-h3:' . $req['path'] . ':' . $xt,
        'headers' => ['X-Test' => 'aot-h3', 'Content-Type' => 'text/plain']];
}, $maxRequests, 60000);
$server->close();
echo 'H3_SRV_DONE=', $n, "\n";
