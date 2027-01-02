<?php
// HTTP/2 client helper for h2c / Upgrade / multiplexing / cURL option checks.
// Usage: http2_multi <mode> <base-url> [cafile]
$a = argv();
$mode = isset($a[1]) ? $a[1] : '';
$base = isset($a[2]) ? $a[2] : '';
$ca = isset($a[3]) ? $a[3] : '-';
$ok = 'hello-h2';

if ($mode === 'https_seq') {
    $out = '';
    for ($i = 0; $i < 2; $i++) {
        $r = Http::request('GET', $base . '/s' . $i, ['X-Test' => 'seq' . $i], '',
            ['http2' => true, 'cafile' => $ca, 'timeoutMs' => 30000]);
        $out .= $r['status'] . ':' . $r['httpVersion'] . ':' .
            (strpos($r['body'], $ok) === 0 ? 'B' : 'X') . '/' . ($r['error'] === '' ? '-' : $r['error']) . ';';
    }
    echo 'seq=', $out, "\n";
} elseif ($mode === 'https_curl') {
    $out = '';
    for ($i = 0; $i < 2; $i++) {
        $ch = curl_init($base . '/c' . $i);
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CAINFO => $ca,
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_2_0, CURLOPT_TIMEOUT_MS => 30000]);
        $b = curl_exec($ch);
        $out .= (strpos('' . $b, $ok) === 0 ? 'B' : 'X') . ':' .
            curl_getinfo($ch, CURLINFO_HTTP_VERSION) . ':' . curl_errno($ch) . ';';
        curl_close($ch);
    }
    echo 'curl=', $out, "\n";
} elseif ($mode === 'https_multi') {
    $opt = ['http2' => true, 'cafile' => $ca, 'timeoutMs' => 30000];
    $reqs = [];
    for ($i = 0; $i < 4; $i++) {
        $reqs[] = ['method' => 'GET', 'url' => $base . '/m' . $i, 'headers' => ['X-Test' => 'mu' . $i],
            'body' => '', 'options' => $opt];
    }
    $res = Http::multi($reqs, $opt);
    $out = '';
    foreach ($res as $x) {
        $out .= $x['status'] . ':' . $x['httpVersion'] . ':' .
            (strpos($x['body'], $ok) === 0 ? 'B' : 'X') . ';';
    }
    echo 'multi=', $out, "\n";
    $m = curl_multi_init();
    $hs = [];
    for ($i = 0; $i < 3; $i++) {
        $h = curl_init($base . '/cm' . $i);
        curl_setopt_array($h, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CAINFO => $ca,
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_2_0, CURLOPT_TIMEOUT_MS => 30000]);
        curl_multi_add_handle($m, $h);
        $hs[] = $h;
    }
    $run = 1;
    $guard = 0;
    while ($guard < 300) {
        curl_multi_exec($m, $run);
        if ($run <= 0) break;
        curl_multi_select($m, 1);
        $guard++;
    }
    $out = '';
    foreach ($hs as $h) {
        $out .= (strpos('' . curl_multi_getcontent($h), $ok) === 0 ? 'B' : 'X') . '/';
    }
    $cnt = 0;
    $info = curl_multi_info_read($m, $q);
    while ($info !== false) {
        $cnt++;
        $info = curl_multi_info_read($m, $q);
    }
    echo 'cmulti=', $out, $cnt, ':', curl_getinfo($hs[0], CURLINFO_HTTP_VERSION), "\n";
    curl_multi_close($m);
} elseif ($mode === 'h2c_single') {
    $opt = ['http2' => 'prior', 'timeoutMs' => 15000];
    $r = Http::request('GET', $base . '/hello?k=1', ['X-Test' => 'h2c'], '', $opt);
    echo 'single=', $r['status'], ':', $r['httpVersion'], ':',
        (strpos($r['body'], 'hello-h2c') === 0 ? 'B' : 'X'), ':',
        ($r['error'] === '' ? '-' : $r['error']), "\n";
    $payload = str_repeat('P', 100000);
    $r = Http::request('POST', $base . '/post', ['X-Test' => 'up'], $payload, $opt);
    echo 'post=', $r['status'], ':', isset($r['headers']['x-echo-len']) ? $r['headers']['x-echo-len'] : '-',
        ':', strlen($r['body']), ':', (substr($r['body'], 0, 5) === 'echo:' ? 'B' : 'X'),
        ':', ($r['error'] === '' ? '-' : $r['error']), "\n";
} elseif ($mode === 'h2c_multi') {
    $opt = ['http2' => 'prior', 'timeoutMs' => 15000];
    $reqs = [];
    for ($i = 0; $i < 4; $i++) {
        $reqs[] = ['method' => 'GET', 'url' => $base . '/m' . $i, 'headers' => ['X-Test' => 'mu' . $i],
            'body' => '', 'options' => $opt];
    }
    $res = Http::multi($reqs, $opt);
    $out = '';
    foreach ($res as $x) {
        $out .= $x['status'] . ':' . $x['httpVersion'] . ':' .
            (strpos($x['body'], 'hello-h2c') === 0 ? 'B' : 'X') . ';';
    }
    echo 'multi=', $out, "\n";
    $ch = curl_init($base . '/curl');
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE, CURLOPT_TIMEOUT_MS => 15000]);
    $b = curl_exec($ch);
    echo 'curl=', (strpos('' . $b, 'hello-h2c') === 0 ? 'B' : 'X'), ':',
        curl_getinfo($ch, CURLINFO_HTTP_VERSION), ':', curl_errno($ch), "\n";
    curl_close($ch);
    $m = curl_multi_init();
    $hs = [];
    for ($i = 0; $i < 3; $i++) {
        $h = curl_init($base . '/cm' . $i);
        curl_setopt_array($h, [CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE, CURLOPT_TIMEOUT_MS => 15000]);
        curl_multi_add_handle($m, $h);
        $hs[] = $h;
    }
    $run = 1;
    $guard = 0;
    while ($guard < 300) {
        curl_multi_exec($m, $run);
        if ($run <= 0) break;
        curl_multi_select($m, 1);
        $guard++;
    }
    $out = '';
    foreach ($hs as $h) {
        $out .= (strpos('' . curl_multi_getcontent($h), 'hello-h2c') === 0 ? 'B' : 'X') . '/';
    }
    $cnt = 0;
    $info = curl_multi_info_read($m, $q);
    while ($info !== false) {
        $cnt++;
        $info = curl_multi_info_read($m, $q);
    }
    echo 'cmulti=', $out, $cnt, ':', curl_getinfo($hs[0], CURLINFO_HTTP_VERSION), "\n";
    curl_multi_close($m);
} elseif ($mode === 'upgrade') {
    $opt = ['http2' => 'upgrade', 'timeoutMs' => 15000];
    if ($ca !== '-') $opt['cafile'] = $ca;
    $r = Http::request('GET', $base, ['X-Test' => 'up'], '', $opt);
    echo 'u=', $r['status'], ':', $r['httpVersion'], ':', $r['body'], ':',
        ($r['error'] === '' ? '-' : $r['error']), "\n";
} elseif ($mode === 'http3') {
    $v = curl_version();
    $f = isset($v['features']) ? $v['features'] : 0;
    echo 'feat=', (($f & CURL_VERSION_HTTP2) !== 0 ? 'Y' : 'N'), ':',
        (($f & CURL_VERSION_HTTP3) !== 0 ? 'Y' : 'N'), ';';
    if ($ca === '-') {
        $ch = curl_init('http://127.0.0.1:9/h3');
        curl_setopt($ch, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_3ONLY);
        curl_exec($ch);
        echo 'h3plain=', curl_errno($ch), ':', curl_error($ch), "\n";
        curl_close($ch);
    } else {
        $ch = curl_init($base . '/hello');
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CAINFO => $ca,
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_3, CURLOPT_TIMEOUT_MS => 15000]);
        $b = curl_exec($ch);
        echo 'h3=', substr('' . $b, 0, 8), ':', curl_getinfo($ch, CURLINFO_HTTP_VERSION),
            ':', curl_errno($ch), ':', curl_error($ch), "\n";
        curl_close($ch);
    }
} elseif ($mode === 'push_connect') {
    // Server push (received via callback + pushes array) and CONNECT tunnel.
    $got = [];
    $r = Http::request('GET', $base . '/push', [], '',
        ['http2' => 'prior', 'timeoutMs' => 15000,
         'push' => function ($p) use (&$got) { $got[] = $p['path'] . '=' . $p['status'] . ':' . $p['body']; }]);
    echo 'push=', $r['status'], ':', $r['body'], ':', count($r['pushes']), ':', implode('|', $got),
        ':', ($r['error'] === '' ? '-' : $r['error']), "\n";
    $t = Http::connect($base, ['target' => 'example.com:443', 'http2' => 'prior', 'timeoutMs' => 8000]);
    echo 'connect=', $t->status, ':', (isset($t->headers['x-tunnel']) ? $t->headers['x-tunnel'] : '-'),
        ':', ($t->error === '' ? '-' : $t->error), "\n";
    if ($t->error === '') {
        $t->write('ping');
        $d = $t->read(1024, 4000);
        echo 'tunnel=', $d, ':', ($t->eof ? 'eof' : 'open'), "\n";
        $t->write('quit');
        $d2 = $t->read(1024, 4000);
        echo 'tunnel2=', $d2, "\n";
        $t->close();
    }
} else {
    echo 'UNKNOWN_MODE=', $mode, "\n";
}
