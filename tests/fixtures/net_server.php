<?php
$http = new HttpServer('127.0.0.1', 18771);
$http->serve(function ($req) {
    if ($req->path === '/hello') {
        return ['status' => 200, 'body' => 'hello:' . $req->method . ':' . $req->body,
            'headers' => ['Content-Type' => 'text/plain', 'X-Test' => 'aot']];
    }
    if ($req->path === '/redirect') {
        return ['status' => 302, 'headers' => ['Location' => '/hello']];
    }
    return ['status' => 404, 'body' => 'nope'];
}, 10, 5000);
$http->close();

$ws = new WebSocketServer('127.0.0.1', 18772);
$ws->serve(function ($conn) {
    $msg = $conn->recv();
    if ($msg !== false && $msg['type'] === 'text') {
        $conn->send('echo:' . $msg['data']);
    }
    $conn->close();
}, 1, 5000);
$ws->close();
echo "SERVER_DONE\n";
