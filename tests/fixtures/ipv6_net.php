<?php
// IPv6 TCP loopback fixture. Usage: ipv6_net <port> server <ready> | client
$a = argv();
$port = intval($a[1]);
if ($a[2] === 'server') {
    $srv = stream_socket_server('tcp://[::1]:' . $port, $errno, $errstr, 12);
    if ($srv === false) { echo 'FAIL: ', $errstr, "\n"; exit(1); }
    file_put_contents($a[3], (string) $port);
    $peer = stream_socket_accept($srv, 15);
    if ($peer === false) { echo "FAIL: accept\n"; exit(1); }
    $data = fread($peer, 1024);
    fwrite($peer, 'v6:' . $data);
    fclose($peer);
    fclose($srv);
    echo "SERVER_OK\n";
} else {
    $h = stream_socket_client('tcp://[::1]:' . $port, $eno, $emsg, 8);
    if ($h === false) { echo 'FAIL: ', $emsg, "\n"; exit(1); }
    fwrite($h, 'ping');
    echo stream_get_contents($h), "\n";
    fclose($h);
}
