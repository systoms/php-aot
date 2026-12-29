<?php
$av = argv();
$httpPort = isset($av[1]) ? intval($av[1]) : 18771;
$wsPort = isset($av[2]) ? intval($av[2]) : 18772;
$s = socket_create(AF_INET, SOCK_STREAM, 0);
echo 'sock=' . ($s !== false ? 'T' : 'F') . '|';
echo 'conn=' . (socket_connect($s, '127.0.0.1', $httpPort) ? 'T' : 'F') . '|';
echo 'write=' . socket_write($s, "GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n") . '|';
$raw = '';
while (true) {
    $chunk = socket_read($s, 4096);
    if ($chunk === false) break;
    $raw .= $chunk;
}
socket_close($s);
echo 'raw=' . (strpos($raw, 'hello:GET:') !== false ? 'T' : 'F') . '|';

$r = http_get('http://127.0.0.1:' . $httpPort . '/hello');
echo 'http=' . $r['status'] . ':' . $r['body'] . ':' . $r['headers']['x-test'] . '|';
$r = http_post('http://127.0.0.1:' . $httpPort . '/hello', 'body123');
echo 'post=' . $r['body'] . '|';
$r = http_request('GET', 'http://127.0.0.1:' . $httpPort . '/redirect', [], '', ['followLocation' => true]);
echo 'redir=' . $r['status'] . ':' . $r['body'] . '|';

$ch = curl_init('http://127.0.0.1:' . $httpPort . '/hello');
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
$body = curl_exec($ch);
echo 'curl=' . $body . ':' . curl_getinfo($ch, CURLINFO_HTTP_CODE) . ':' . curl_errno($ch) . '|';
curl_close($ch);

$ch = curl_init();
curl_setopt_array($ch, [
    CURLOPT_URL => 'http://127.0.0.1:' . $httpPort . '/hello',
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_POST => true,
    CURLOPT_POSTFIELDS => ['a' => '1', 'b' => '2'],
]);
echo 'curlpost=' . curl_exec($ch) . '|';
curl_close($ch);

$m = curl_multi_init();
$m1 = curl_init('http://127.0.0.1:' . $httpPort . '/hello');
curl_setopt($m1, CURLOPT_RETURNTRANSFER, true);
$m2 = curl_init('http://127.0.0.1:' . $httpPort . '/hello');
curl_setopt($m2, CURLOPT_RETURNTRANSFER, true);
$madd = curl_multi_add_handle($m, $m1) . ',' . curl_multi_add_handle($m, $m2);
$mcount = 0;
$guard = 0;
$mrunning = 1;
while ($guard < 30) {
    $mrc = curl_multi_exec($m, $mrunning);
    if ($mrunning <= 0) break;
    curl_multi_select($m, 1);
    $guard++;
}
$minfo = curl_multi_info_read($m, $mq);
while ($minfo !== false) { $mcount++; $minfo = curl_multi_info_read($m, $mq); }
echo 'multi=' . $madd . '|' . curl_multi_getcontent($m1) . '|'
    . curl_multi_getcontent($m2) . '|' . $mcount . '|'
    . curl_getinfo($m1, CURLINFO_HTTP_CODE) . '|';
curl_multi_remove_handle($m, $m1);
curl_multi_remove_handle($m, $m2);
curl_multi_close($m);

$gh = get_headers('http://127.0.0.1:' . $httpPort . '/hello', 1);
echo 'gh=' . $gh[0] . ':' . $gh['X-Test'] . '|';

$ws = new WebSocketClient();
// The server binds the WebSocket port only after finishing the HTTP phase.
$wsOk = false;
for ($try = 0; $try < 20; $try++) {
    $wsOk = $ws->connect('ws://127.0.0.1:' . $wsPort . '/chat');
    if ($wsOk) break;
    usleep(50000);
}
echo 'wsconn=' . ($wsOk ? 'T' : 'F') . '|';
$ws->send('hi-ws');
$m = $ws->recv();
echo 'ws=' . $m['type'] . ':' . $m['data'] . '|';
echo 'accept=' . websocket_accept_key('dGhlIHNhbXBsZSBub25jZQ==') . '|';
$ws->close();
