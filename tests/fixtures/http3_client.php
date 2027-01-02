<?php
// HTTP/3 (QUIC) client interop test against the aioquic server in h3_py_server.py.
// Usage: http3_client <base-url> <cafile>
$a = argv();
$base = isset($a[1]) ? $a[1] : '';
$ca = isset($a[2]) ? $a[2] : '-';
$opt = ['http3' => true, 'cafile' => $ca, 'timeoutMs' => 30000];
if (isset($a[3]) && $a[3] === 'migrate') {
    $mopt = $opt;
    $mopt['migrate'] = true;
    $r = Http::request('GET', $base . '/migrate', [], '', $mopt);
    echo 'm=', $r['body'], ':', ($r['error'] === '' ? '-' : $r['error']), "\n";
    exit(0);
}
if (isset($a[3]) && $a[3] === 'early') {
    $r = Http::request('GET', $base . '/early', [], '', $opt);
    echo 'e1=', $r['body'], ':', ($r['error'] === '' ? '-' : $r['error']), "\n";
    $r = Http::request('GET', $base . '/early', [], '', $opt);
    echo 'e2=', $r['body'], ':', ($r['error'] === '' ? '-' : $r['error']), "\n";
    exit(0);
}
if (isset($a[3]) && $a[3] === 'resume') {
    $r = Http::request('GET', $base . '/resume', [], '', $opt);
    echo 'r1=', $r['body'], ':', ($r['error'] === '' ? '-' : $r['error']), "\n";
    $r = Http::request('GET', $base . '/resume', [], '', $opt);
    echo 'r2=', $r['body'], ':', ($r['error'] === '' ? '-' : $r['error']), "\n";
    exit(0);
}

$r = Http::request('GET', $base . '/hello?x=1', ['X-Test' => 'abc'], '', $opt);
echo 'get=', $r['status'], ':', $r['httpVersion'], ':', $r['body'],
    ':', (isset($r['headers']['x-h3']) ? $r['headers']['x-h3'] : '-'),
    ':', ($r['error'] === '' ? '-' : $r['error']), "\n";

$r = Http::request('POST', $base . '/post', ['X-Test' => 'p'], 'hello-h3-post', $opt);
echo 'post=', $r['status'], ':', strlen($r['body']), ':', substr($r['body'], 0, 12),
    ':', ($r['error'] === '' ? '-' : $r['error']), "\n";

if (!isset($a[3]) || $a[3] !== 'fast') {
    $r = Http::request('GET', $base . '/big', ['X-Test' => 'big'], '', $opt);
    echo 'big=', $r['status'], ':', strlen($r['body']), ':', (strlen($r['body']) === 150000 ? 'B' : 'X'),
        ':', ($r['error'] === '' ? '-' : $r['error']), "\n";
}

// HTTP/3 is not allowed on plain http.
$r = Http::request('GET', 'http://127.0.0.1:1/h3', [], '', ['http3' => true, 'timeoutMs' => 2000]);
echo 'plain=', $r['error'] !== '' ? 'err' : 'ok', "\n";
