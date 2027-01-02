<?php
// Dual-endpoint RESP2 mock for RedisCluster MOVED/ASK redirect tests.
// Usage: php redis_cluster_mock.php <portfile1> <portfile2>
$s1 = stream_socket_server('tcp://127.0.0.1:0', $ec, $em);
$s2 = stream_socket_server('tcp://127.0.0.1:0', $ec, $em);
if ($s1 === false || $s2 === false) exit(1);
function portOf($s) { $n = stream_socket_get_name($s, false); return intval(substr($n, strrpos($n, ':') + 1)); }
$p1 = portOf($s1); $p2 = portOf($s2);
file_put_contents($argv[1], (string) $p1);
file_put_contents($argv[1] . '.2', (string) $p2);
function bulk($s) { return '$' . strlen($s) . "\r\n" . $s . "\r\n"; }
function replyFor($port, $args, $p1, $p2) {
    $cmd = strtoupper($args[0]);
    if ($cmd === 'CLUSTER' && isset($args[1]) && strtoupper($args[1]) === 'SLOTS') {
        // Stale map: all slots claimed by p1, forcing the client to follow MOVED.
        return "*1\r\n*3\r\n:0\r\n:16383\r\n*2\r\n\$9\r\n127.0.0.1\r\n:" . $p1 . "\r\n";
    }
    if ($cmd === 'CLUSTER' && isset($args[1]) && strtoupper($args[1]) === 'GETKEYSINSLOT') {
        return "*2\r\n" . bulk('k1') . bulk('k2');
    }
    if ($cmd === 'ASKING') return "+OK\r\n";
    if ($cmd === 'GET') {
        if ($port === $p1) return "-MOVED 12182 127.0.0.1:$p2\r\n";
        return bulk('from-p2');
    }
    return "+OK\r\n";
}
function writeAll($sock, $data) {
    $off = 0;
    $len = strlen($data);
    while ($off < $len) {
        $n = @fwrite($sock, substr($data, $off));
        if ($n === false || $n === 0) return false;
        $off += $n;
    }
    return true;
}
function parseResp(&$buf) {
    $pos = strpos($buf, "\r\n");
    if ($pos === false) return null;
    $line = substr($buf, 0, $pos);
    if ($line === '' || $line[0] !== '*') return null;
    $n = intval(substr($line, 1));
    $args = [];
    $off = $pos + 2;
    for ($i = 0; $i < $n; $i++) {
        $eol = strpos($buf, "\r\n", $off);
        if ($eol === false) return null;
        $len = intval(substr($buf, $off + 1, $eol - $off - 1));
        if (strlen($buf) < $eol + 2 + $len + 2) return null;
        $args[] = substr($buf, $eol + 2, $len);
        $off = $eol + 2 + $len + 2;
    }
    $buf = substr($buf, $off);
    return $args;
}
$clients = [];
$servedAny = false;
$serverPorts = [(int) $s1 => $p1, (int) $s2 => $p2];
$servers = [1 => $s1, 2 => $s2];
while (true) {
    $read = array_values($servers);
    foreach ($clients as $ci) $read[] = $ci['sock'];
    $write = null; $except = null;
    $sel = @stream_select($read, $write, $except, 5);
    if ($sel === false) {
        foreach ($clients as $cid => $cinfo) {
            if (!is_resource($cinfo['sock']) || feof($cinfo['sock'])) {
                @fclose($cinfo['sock']);
                unset($clients[$cid]);
            }
        }
        continue;
    }
    if ($sel === 0) continue;
    foreach ($read as $r) {
        $id = (int) $r;
        if ($id === (int) $s1 || $id === (int) $s2) {
            $c = stream_socket_accept($r, 0);
            if ($c !== false) {
                stream_set_blocking($c, false);
                $clients[(int) $c] = ['sock' => $c, 'port' => $serverPorts[$id], 'buf' => ''];
                $servedAny = true;
            }
            continue;
        }
        if (!isset($clients[$id])) continue;
        $chunk = fread($r, 65536);
        if ($chunk === false || ($chunk === '' && feof($r))) {
            @fclose($r);
            unset($clients[$id]);
            if ($servedAny && count($clients) === 0) break 2;
            continue;
        }
        if ($chunk === '') continue;
        $clients[$id]['buf'] .= $chunk;
        while (($args = parseResp($clients[$id]['buf'])) !== null) {
            if (!writeAll($r, replyFor($clients[$id]['port'], $args, $p1, $p2))) {
                @fclose($r);
                unset($clients[$id]);
                if ($servedAny && count($clients) === 0) break 2;
                break;
            }
        }
    }
}
