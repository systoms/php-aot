<?php
// Generated self-test cases for HTTP/2 HPACK and ALPN.
return [
    'h2_hpack_huffman' => [<<<'SRC'
<?php
$v = [];
$v[] = _aot_h2_huff_decode(hex2bin('f1e3c2e5f23a6ba0ab90f4ff'));
$v[] = _aot_h2_huff_decode(hex2bin('a8eb10649cbf'));
$v[] = _aot_h2_huff_decode(hex2bin('25a849e95ba97d7f'));
$v[] = _aot_h2_huff_decode(hex2bin('25a849e95bb8e8b4bf'));
echo implode('|', $v), '|', (_aot_h2_huff_decode(hex2bin('ff')) === false ? 'BAD' : 'OK'), "\n";
SRC, "www.example.com|no-cache|custom-key|custom-value|BAD\n", 0],
    'h2_hpack_headers_dynamic' => [<<<'SRC'
<?php
$ctx = ['dyn' => [], 'size' => 0, 'max' => 4096];
$a = _aot_h2_decode_headers(hex2bin('828684410f7777772e6578616d706c652e636f6d'), $ctx);
$b = _aot_h2_decode_headers(hex2bin('828684be58086e6f2d6361636865'), $ctx);
$c = _aot_h2_decode_headers(hex2bin('828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565'), $ctx);
$d = _aot_h2_decode_headers(hex2bin('828684418cf1e3c2e5f23a6ba0ab90f4ff'), $ctx);
$fmt = function ($rows) {
    $o = [];
    foreach ($rows as $r) $o[] = $r[0] . '=' . $r[1];
    return implode(';', $o);
};
echo $fmt($a), "\n", $fmt($b), "\n", $fmt($c), "\n", $fmt($d), "\n",
    'dyn=', count($ctx['dyn']), ' size=', $ctx['size'], "\n";
SRC, ":method=GET;:scheme=http;:path=/;:authority=www.example.com\n:method=GET;:scheme=http;:path=/;:authority=www.example.com;cache-control=no-cache\n:method=GET;:scheme=https;:path=/index.html;:authority=www.example.com;custom-key=custom-value\n:method=GET;:scheme=http;:path=/;:authority=www.example.com\ndyn=4 size=221\n", 0],
    'h2_hpack_encode' => [<<<'SRC'
<?php
echo bin2hex(_aot_h2_huff_encode('www.example.com')), '|',
    bin2hex(_aot_h2_huff_encode('no-cache')), '|',
    (_aot_h2_huff_decode(_aot_h2_huff_encode("AOT h2 / test\x01\xff")) === "AOT h2 / test\x01\xff" ? 'RT' : 'BAD'), "\n";
$enc = ['dyn' => [], 'size' => 0, 'max' => 4096];
$list = [
    [':method', 'GET'], [':scheme', 'http'], [':path', '/'], [':authority', 'example.com'],
    ['authorization', 'Bearer tok'], ['x-test', 'v1'], ['x-test', 'v1'],
];
$block = _aot_h2_encode_headers($list, $enc);
$dec = ['dyn' => [], 'size' => 0, 'max' => 4096];
$rows = _aot_h2_decode_headers($block, $dec);
$o = [];
foreach ($rows as $r) $o[] = $r[0] . '=' . $r[1];
echo implode(';', $o), "\n";
echo 'enc_dyn=', count($enc['dyn']), ';dec_dyn=', count($dec['dyn']),
    ';size_eq=', ($enc['size'] === $dec['size'] ? 'Y' : 'N'),
    ';sens=', (_aot_h2_find_dyn($dec, 'authorization', '', true) === 0 ? 'no' : 'yes'),
    ';reuse=', (_aot_h2_find_dyn($dec, 'x-test', 'v1', false) > 0 ? 'Y' : 'N'), "\n";
// Second encode against the same table should index everything with a shorter block.
$block2 = _aot_h2_encode_headers($list, $enc);
echo 'short=', (strlen($block2) < strlen($block) ? 'Y' : 'N'), ';n=', strlen($block2), "\n";
SRC, "f1e3c2e5f23a6ba0ab90f4ff|a8eb10649cbf|RT\n:method=GET;:scheme=http;:path=/;:authority=example.com;authorization=Bearer tok;x-test=v1;x-test=v1\nenc_dyn=2;dec_dyn=2;size_eq=Y;sens=no;reuse=Y\nshort=Y;n=17\n", 0],
    'h2_hpack_decode_limits' => [<<<'SRC'
<?php
$mk = function () { return ['dyn' => [], 'size' => 0, 'max' => 4096]; };
$c1 = $mk();
echo 'after_field=', (_aot_h2_decode_headers("\x82\x20", $c1) === false ? 'reject' : 'accept'), '|';
$c2 = ['dyn' => [], 'size' => 0, 'max' => 4096, 'limit' => 1024];
echo 'over_limit=', (_aot_h2_decode_headers(_aot_h2_int_encode(2048, 5, 0x20), $c2) === false ? 'reject' : 'accept'), '|';
$c3 = $mk();
echo 'list_cap=', (_aot_h2_decode_headers(str_repeat("\x82", 3), $c3, 10) === false ? 'reject' : 'accept'), '|';
$c4 = $mk();
$r = _aot_h2_decode_headers(_aot_h2_int_encode(2048, 5, 0x20) . "\x82", $c4);
echo 'size_upd=', (is_array($r) && count($r) === 1 && $c4['max'] === 2048 ? 'ok' : 'bad'), '|';
$fb = _aot_h2_frame_bytes(1, 4, 7, 'abc');
echo bin2hex($fb), '|', _aot_h2_settings_b64(), "\n";
SRC, "after_field=reject|over_limit=reject|list_cap=reject|size_upd=ok|000003010400000007616263|AAIAAAAA\n", 0],
    'h2_alpn_tls12_serverhello' => [<<<'SRC'
<?php
$ext = _aot_tls13_alpn_extension('h2,http/1.1');
$extData = substr($ext, 4);
echo 'offer=', bin2hex($extData), '|';
$shExts = _aot_tls13_extension(16, "\x00\x03\x02h2");
$body = "\x03\x03" . str_repeat("\x11", 32) . "\x00" . "\xc0\x2f" . "\x00" .
    _aot_tls13_u16(strlen($shExts)) . $shExts;
$msg = _aot_tls13_frame_handshake(2, $body);
$sh = _aot_tls12_parse_server_hello($msg);
echo ($sh === false ? 'FAIL' : $sh['alpn']), "\n";
SRC, "offer=000c02683208687474702f312e31|h2\n", 0],
    'h3_qpack_roundtrip' => [<<<'SRC'
<?php
$enc = _aot_h3_qpack_encode([[':method', 'GET'], [':scheme', 'https'],
    [':authority', 'example.com'], [':path', '/i'], ['x-custom', 'v1']]);
echo bin2hex($enc), "\n";
$rows = _aot_h3_qpack_decode($enc);
$o = [];
foreach ($rows as $r) $o[] = $r[0] . '=' . $r[1];
echo implode(';', $o), "\n";
$enc2 = _aot_h3_qpack_encode([[':status', '200'], ['content-type', 'text/plain'],
    ['x-long', str_repeat('A', 32)]]);
echo bin2hex($enc2), "\n";
$rows2 = _aot_h3_qpack_decode($enc2);
$o2 = [];
foreach ($rows2 as $r) $o2[] = $r[0] . '=' . $r[1];
echo implode(';', $o2), "\n";
$bad = _aot_h3_qpack_decode("\x00\x00\xff");
echo ($bad === false ? 'BAD' : 'OK'), "|";
$stat = _aot_h3_qpack_encode([[':method', 'CONNECT']]);
echo bin2hex($stat), "|";
$st = _aot_h3_qpack_decode($stat);
echo ($st[0][0] === ':method' && $st[0][1] === 'CONNECT' ? 'T' : 'F'), "\n";
SRC, "0000d1d750882f91d35d055c87a751022f692ef2b12d424f4f027631\n:method=GET;:scheme=https;:authority=example.com;:path=/i;x-custom=v1\n0000d9f52df2b507aa6f98861861861861861861861861861861861861861861861861\n:status=200;content-type=text/plain;x-long=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nBAD|0000cf|T\n", 0],
    'h3_qpack_dynamic' => [<<<'SRC'
<?php
$q = ['qdec' => null, 'qpackLocalCap' => 4096];
$q['qdec'] = _aot_h3_qpack_dec_init();
$dec = &$q['qdec'];
// Encoder stream: Set Dynamic Table Capacity = 100 (5-bit prefix, 0x3F + 0x45).
$buf = "\x3f\x45";
$pos = 0;
while ($pos < strlen($buf)) {
    if (!_aot_h3_qpack_dec_instruction($dec, $buf, $pos)) break;
}
echo 'cap=', $dec['capacity'], "|";
// Insert With Literal Name 'x-test' -> 'v1'.
$buf = "\x46" . "x-test" . "\x02" . "v1";
$pos = 0;
while ($pos < strlen($buf)) {
    if (!_aot_h3_qpack_dec_instruction($dec, $buf, $pos)) break;
}
echo 'ins=', $dec['inserted'], ' size=', $dec['size'], "|";
// Header block: RIC=1 -> Enc=2, Base=1 (S=0, delta 0), dynamic indexed 0.
$block = "\x02\x00\x80";
$rows = _aot_h3_qpack_decode($block, $q);
echo ($rows[0][0] === 'x-test' && $rows[0][1] === 'v1' ? 'idx=T' : 'idx=F'), "|";
// Dynamic name reference: 0x40|0, value literal.
$block = "\x02\x00\x40" . "\x03" . "val";
$rows = _aot_h3_qpack_decode($block, $q);
echo $rows[0][0], '=', $rows[0][1], "|";
// Post-base: insert 'a'->'b' (abs 1) on the encoder stream, block with
// RIC=2 (Enc=3), Base=1 (S=1, delta 0), post-base indexed 0.
$buf = "\x41" . "a" . "\x01" . "b";
$pos = 0;
while ($pos < strlen($buf)) {
    if (!_aot_h3_qpack_dec_instruction($dec, $buf, $pos)) break;
}
$block = "\x03\x80\x10";
$rows = _aot_h3_qpack_decode($block, $q);
echo $rows[0][0], '=', $rows[0][1], "|";
// Unsatisfied Required Insert Count -> blocked.
$block = "\x10\x00\x80";
$rows = _aot_h3_qpack_decode($block, $q);
echo (is_array($rows) && isset($rows['blocked']) ? 'blocked' : 'noblock'), "|";
// Eviction: capacity 100 holds two 38-byte entries; a third evicts the first.
$buf = "\x42" . "c2" . "\x02" . "d2";
$pos = 0;
while ($pos < strlen($buf)) {
    if (!_aot_h3_qpack_dec_instruction($dec, $buf, $pos)) break;
}
echo 'evicted=', (isset($dec['e'][0]) ? 'no' : 'yes'), ' kept=', (isset($dec['e'][2]) ? 'yes' : 'no'), "|";
// Wrap-around RIC decoding: after 3 inserts, Enc for RIC=3 with
// maxEntries = 3 (cap 100 / 32) is (3 mod 6) + 1 = 4.
$block = "\x04\x00\x80";
$rows = _aot_h3_qpack_decode($block, $q);
echo $rows[0][0], '=', $rows[0][1], "\n";
SRC, "cap=100|ins=1 size=40|idx=T|x-test=val|a=b|blocked|evicted=yes kept=yes|c2=d2\n", 0],
];
