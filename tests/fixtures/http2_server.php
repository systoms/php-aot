<?php
// Native AOT HTTP/2 test server (h2c: prior knowledge + HTTP/1.1 Upgrade).
// Usage: http2_server <port> <ready-file> [max-requests]
$a = argv();
$port = intval($a[1]);
$ready = isset($a[2]) ? $a[2] : '';
$maxRequests = isset($a[3]) ? intval($a[3]) : 12;
$http = new HttpServer('127.0.0.1', $port);
if ($ready !== '') file_put_contents($ready, (string) $port);
$n = $http->serve(function ($req) {
    if ($req->path === '/hello') {
        return ['status' => 200, 'body' => 'hello:' . $req->path,
            'headers' => ['X-Test' => 'ok', 'Content-Type' => 'text/plain']];
    }
    if ($req->path === '/echo') {
        return ['status' => 201, 'body' => 'echo:' . $req->method . ':' . $req->httpVersion . ':' . strlen($req->body),
            'headers' => ['X-Test' => 'aot-h2', 'Content-Type' => 'text/plain']];
    }
    if ($req->path === '/post') {
        return ['status' => 200, 'body' => 'echo:' . $req->body,
            'headers' => ['X-Echo-Len' => '' . strlen($req->body), 'Content-Type' => 'text/plain']];
    }
    if ($req->path === '/big') {
        return ['status' => 200, 'body' => str_repeat('S', 150000),
            'headers' => ['X-Test' => 'big', 'Content-Type' => 'text/plain']];
    }
    if ($req->path === '/push') {
        return ['status' => 200, 'body' => 'main-body',
            'headers' => ['Content-Type' => 'text/plain'],
            'push' => [
                ['path' => '/pushed.js', 'body' => 'console.log(1)',
                 'headers' => ['Content-Type' => 'application/javascript'], 'status' => 200],
                ['path' => '/pushed.txt', 'body' => 'pushed-text',
                 'headers' => ['Content-Type' => 'text/plain'], 'status' => 200],
            ]];
    }
    if ($req->method === 'CONNECT') {
        $req->respond(200, '', ['X-Tunnel' => 'aot']);
        for ($i = 0; $i < 10; $i++) {
            $d = $req->readData(65536, 1500);
            if ($d === '') break;
            $req->writeData('tun:' . $d);
            if (strpos($d, 'quit') !== false) {
                $req->endTunnel();
                break;
            }
        }
        return null;
    }
    return ['status' => 200, 'body' => 'path:' . $req->path,
        'headers' => ['X-Test' => 'ok', 'Content-Type' => 'text/plain']];
}, $maxRequests, 8000);
$http->close();
echo "H2_SRV_DONE=$n\n";
