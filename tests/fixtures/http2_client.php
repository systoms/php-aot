<?php
// HTTP/2 client fixture. Usage: http2_client <url> <get|post|big|hdr|http1> <cafile>
$a = argv();
$url = $a[1];
$mode = isset($a[2]) ? $a[2] : 'get';
$opt = ['cafile' => $a[3], 'timeoutMs' => 60000];
if ($mode === 'post') {
    $res = Http::request('POST', $url, ['X-Test' => 'p'], 'hello-post-body', $opt);
} elseif ($mode === 'big') {
    $res = Http::request('GET', $url, [], '', $opt);
} elseif ($mode === 'hdr') {
    $res = Http::request('GET', $url, ['X-Big' => str_repeat('H', 20000), 'X-Test' => 'big'], '', $opt);
} elseif ($mode === 'http1') {
    $opt['http2'] = false;
    $res = Http::request('GET', $url, ['X-Test' => 'abc'], '', $opt);
} else {
    $res = Http::request('GET', $url, ['X-Test' => 'abc'], '', $opt);
}
echo 'status=', $res['status'], ' len=', strlen($res['body']), ' head=', substr($res['body'], 0, 40),
    ' echo=', isset($res['headers']['x-echo-len']) ? $res['headers']['x-echo-len'] : '-',
    ' err=', $res['error'], "\n";
