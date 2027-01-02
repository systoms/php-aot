<?php

namespace Aot\Compiler;

/**
 * Networking runtime classes and procedural APIs injected into every compiled
 * program (user declarations with the same names win). Everything here is
 * written in the supported PHP subset and compiled to native machine code:
 *
 *   - Socket + socket_*          (TCP/UDP over __aot_sock_* OS primitives)
 *   - Http + http_* + HttpServer (HTTP/1.1 client and server)
 *   - CurlHandle + curl_*        (cURL-compatible client facade)
 *   - WebSocket* + websocket_*   (RFC 6455 handshake and framing)
 */
final class NetRuntime
{
    public static function source(): string
    {
        return <<<'AOT_NET'
<?php
// ---------------------------------------------------------------------------
// Low-level address helpers
// ---------------------------------------------------------------------------
function _aot_sock_addr($ip4, $port) {
    $p = intval($port);
    if ($p < 0) $p = 0;
    if ($p > 65535) $p = 65535;
    return "\x02\x00" . chr(intdiv($p, 256) % 256) . chr($p % 256) . $ip4 . str_repeat("\0", 8);
}

function _aot_sock_af_inet6() {
    return (PHP_OS_FAMILY === 'Linux') ? 10 : 23;
}
function _aot_sock_addr6($ip6, $port) {
    $p = intval($port);
    if ($p < 0) $p = 0;
    if ($p > 65535) $p = 65535;
    return pack('v', _aot_sock_af_inet6()) . chr(intdiv($p, 256) % 256) . chr($p % 256) .
        "\0\0\0\0" . $ip6 . "\0\0\0\0";
}
function _aot_sock_strip_brackets($host) {
    if (is_string($host) && strlen($host) >= 2 && $host[0] === '[' && substr($host, -1) === ']') {
        return substr($host, 1, strlen($host) - 2);
    }
    return $host;
}
function _aot_sock_url_host($host) {
    if (is_string($host) && strpos($host, ':') !== false && $host[0] !== '[') return '[' . $host . ']';
    return $host;
}
/** Resolve an IPv4/IPv6 literal or hostname to ['family' => int, 'addr' => sockaddr bytes]. */
function _aot_sock_resolve_addr($host, $port) {
    $h = _aot_sock_strip_brackets($host);
    if (!is_string($h) || $h === '') return false;
    $ip4 = _aot_sock_parse_ipv4($h);
    if ($ip4 !== false) return ['family' => 2, 'addr' => _aot_sock_addr($ip4, $port)];
    if (strpos($h, ':') !== false) {
        $ip6 = inet_pton($h);
        if (is_string($ip6) && strlen($ip6) === 16) {
            return ['family' => _aot_sock_af_inet6(), 'addr' => _aot_sock_addr6($ip6, $port)];
        }
        return false;
    }
    if (strcasecmp($h, 'localhost') === 0) {
        return ['family' => 2, 'addr' => _aot_sock_addr("\x7f\x00\x00\x01", $port)];
    }
    $servers = _aot_sock_resolvers();
    foreach ($servers as $server) {
        $udp = __aot_sock_open(2, 2, 0);
        if ($udp === false) continue;
        $result = _aot_dns_query($udp, $server, $h, 1);
        __aot_sock_close($udp);
        if ($result !== false) return ['family' => 2, 'addr' => _aot_sock_addr($result, $port)];
    }
    foreach ($servers as $server) {
        $udp = __aot_sock_open(2, 2, 0);
        if ($udp === false) continue;
        $result = _aot_dns_query($udp, $server, $h, 28);
        __aot_sock_close($udp);
        if ($result !== false) return ['family' => _aot_sock_af_inet6(), 'addr' => _aot_sock_addr6($result, $port)];
    }
    return false;
}

function _aot_sock_parse_ipv4($host) {
    if (!is_string($host)) return false;
    $parts = explode('.', $host);
    if (count($parts) !== 4) return false;
    $out = '';
    for ($i = 0; $i < 4; $i = $i + 1) {
        $p = $parts[$i];
        if (strlen($p) === 0 || strlen($p) > 3) return false;
        for ($j = 0; $j < strlen($p); $j = $j + 1) {
            $c = ord($p[$j]);
            if ($c < 48 || $c > 57) return false;
        }
        $n = intval($p);
        if ($n < 0 || $n > 255) return false;
        $out .= chr($n);
    }
    return $out;
}

function _aot_sock_resolvers() {
    $list = [];
    if (file_exists('/etc/resolv.conf')) {
        $conf = file_get_contents('/etc/resolv.conf');
        if (is_string($conf)) {
            $lines = explode("\n", $conf);
            foreach ($lines as $line) {
                $line = trim($line);
                if (strncmp($line, 'nameserver', 10) === 0) {
                    $ns = trim(substr($line, 10));
                    $ip = _aot_sock_parse_ipv4($ns);
                    if ($ip !== false) $list[] = $ip;
                }
            }
        }
    }
    if (count($list) === 0 && getenv('WINDIR') !== false) {
        $out = __aot_proc_run('ipconfig /all');
        if (is_string($out)) {
            $lines = explode("\n", $out);
            foreach ($lines as $line) {
                if (strpos(strtolower($line), 'dns') !== false) {
                    preg_match_all('/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/', $line, $m);
                    foreach ($m[1] as $ip) {
                        $raw = _aot_sock_parse_ipv4($ip);
                        if ($raw !== false) $list[] = $raw;
                    }
                }
            }
        }
    }
    if (count($list) === 0) {
        foreach (['114.114.114.114', '223.5.5.5', '8.8.8.8'] as $ip) {
            $raw = _aot_sock_parse_ipv4($ip);
            if ($raw !== false) $list[] = $raw;
        }
    }
    return $list;
}

function _aot_dns_query($udp, $serverIp, $host, $qtype = 1) {
    $id = "\x12\x34";
    $header = $id . "\x01\x00" . "\x00\x01" . "\x00\x00" . "\x00\x00" . "\x00\x00";
    $qname = '';
    $labels = explode('.', $host);
    foreach ($labels as $label) {
        if (strlen($label) === 0) continue;
        if (strlen($label) > 63) return false;
        $qname .= chr(strlen($label)) . $label;
    }
    $question = $qname . "\x00" . "\x00" . chr(intval($qtype) % 256) . "\x00\x01";
    $query = $header . $question;
    if (__aot_sock_connect($udp, _aot_sock_addr($serverIp, 53)) !== true) return false;
    if (__aot_sock_send($udp, $query) !== strlen($query)) return false;
    if (__aot_sock_poll($udp, 2000) !== 1) return false;
    $resp = __aot_sock_recv($udp, 1024);
    if (!is_string($resp) || strlen($resp) < 12) return false;
    if (substr($resp, 2, 2) !== "\x81\x80" && ord($resp[2]) !== 0x81) return false;
    $qdcount = ord($resp[4]) * 256 + ord($resp[5]);
    $ancount = ord($resp[6]) * 256 + ord($resp[7]);
    $pos = 12;
    for ($i = 0; $i < $qdcount; $i = $i + 1) {
        while ($pos < strlen($resp)) {
            $len = ord($resp[$pos]);
            $pos = $pos + 1;
            if ($len === 0) break;
            if (($len & 0xC0) === 0xC0) { $pos = $pos + 1; break; }
            $pos = $pos + $len;
        }
        $pos = $pos + 4;
    }
    for ($i = 0; $i < $ancount; $i = $i + 1) {
        // Skip answer NAME (labels or compression pointer)
        while ($pos < strlen($resp)) {
            $len = ord($resp[$pos]);
            if (($len & 0xC0) === 0xC0) { $pos = $pos + 2; break; }
            $pos = $pos + 1;
            if ($len === 0) break;
            $pos = $pos + $len;
        }
        if ($pos + 10 > strlen($resp)) return false;
        $rtype = ord($resp[$pos + 2]) * 256 + ord($resp[$pos + 3]);
        $rclass = ord($resp[$pos + 4]) * 256 + ord($resp[$pos + 5]);
        $rdlen = ord($resp[$pos + 8]) * 256 + ord($resp[$pos + 9]);
        $pos = $pos + 10;
        $want = intval($qtype);
        if ($rtype === $want && $rclass === 1 &&
            (($want === 1 && $rdlen === 4) || ($want === 28 && $rdlen === 16)) &&
            $pos + $rdlen <= strlen($resp)) {
            return substr($resp, $pos, $rdlen);
        }
        $pos = $pos + $rdlen;
    }
    return false;
}

/** Resolve an IPv4 literal or hostname to 4 raw network-order bytes. */
function _aot_sock_ipv4($host) {
    $ip = _aot_sock_parse_ipv4($host);
    if ($ip !== false) return $ip;
    if (!is_string($host) || strlen($host) === 0) return false;
    if (strcasecmp($host, 'localhost') === 0) return "\x7f\x00\x00\x01";
    $servers = _aot_sock_resolvers();
    foreach ($servers as $server) {
        $udp = __aot_sock_open(2, 2, 0);
        if ($udp === false) continue;
        $result = _aot_dns_query($udp, $server, $host);
        __aot_sock_close($udp);
        if ($result !== false) return $result;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Socket class and procedural socket_* API
// ---------------------------------------------------------------------------
class Socket {
    const AF_INET = 2;
    const SOCK_STREAM = 1;
    const SOCK_DGRAM = 2;
    public $fd = false;
    public $lastError = 0;
    public $blocking = true;

    function __construct($fd = false) {
        $this->fd = $fd;
    }

    static function create($domain = 2, $type = 1, $protocol = 0) {
        $fd = __aot_sock_open($domain, $type, $protocol);
        if ($fd === false) return false;
        return new Socket($fd);
    }

    function isValid() {
        return $this->fd !== false && $this->fd !== null;
    }

    function bind($address, $port = 0) {
        $res = _aot_sock_resolve_addr($address, $port);
        if ($res === false) { $this->lastError = -2; return false; }
        $ok = __aot_sock_bind($this->fd, $res['addr']);
        $this->lastError = __aot_sock_last_error();
        return $ok;
    }

    function listen($backlog = 128) {
        $ok = __aot_sock_listen($this->fd, $backlog);
        $this->lastError = __aot_sock_last_error();
        return $ok;
    }

    function accept() {
        $fd = __aot_sock_accept($this->fd);
        $this->lastError = __aot_sock_last_error();
        if ($fd === false) return false;
        return new Socket($fd);
    }

    function connect($address, $port) {
        $res = _aot_sock_resolve_addr($address, $port);
        if ($res === false) { $this->lastError = -2; return false; }
        $ok = __aot_sock_connect($this->fd, $res['addr']);
        $this->lastError = __aot_sock_last_error();
        return $ok;
    }

    function send($data) {
        $n = __aot_sock_send($this->fd, $data);
        $this->lastError = __aot_sock_last_error();
        return $n;
    }

    function write($data) {
        return $this->send($data);
    }

    function sendAll($data) {
        $total = 0;
        $len = strlen($data);
        while ($total < $len) {
            $n = $this->send(substr($data, $total));
            if ($n === false || $n <= 0) return false;
            $total = $total + $n;
        }
        return $total;
    }

    function recv($length = 8192) {
        if (!$this->blocking) {
            $r = __aot_sock_poll($this->fd, 0);
            if ($r !== 1) {
                $this->lastError = 0;
                return false;
            }
        }
        $s = __aot_sock_recv($this->fd, $length);
        $this->lastError = __aot_sock_last_error();
        return $s;
    }

    function read($length = 8192) {
        return $this->recv($length);
    }

    function readExactly($length) {
        $buf = '';
        while (strlen($buf) < $length) {
            $chunk = $this->recv($length - strlen($buf));
            if ($chunk === false || strlen($chunk) === 0) return false;
            $buf .= $chunk;
        }
        return $buf;
    }

    function setOption($level, $optname, $value) {
        $ok = __aot_sock_setopt($this->fd, $level, $optname, $value);
        $this->lastError = __aot_sock_last_error();
        return $ok;
    }

    function getOption($level, $optname) {
        $v = __aot_sock_getopt($this->fd, $level, $optname);
        $this->lastError = __aot_sock_last_error();
        return $v;
    }

    function setBlocking($blocking) {
        $this->blocking = $blocking ? true : false;
        return true;
    }

    function poll($timeoutMs = 0) {
        $r = __aot_sock_poll($this->fd, $timeoutMs);
        $this->lastError = __aot_sock_last_error();
        return $r;
    }

    function shutdown($how = 2) {
        $ok = __aot_sock_shutdown($this->fd, $how);
        $this->lastError = __aot_sock_last_error();
        return $ok;
    }

    function close() {
        if (!$this->isValid()) return true;
        $ok = __aot_sock_close($this->fd);
        $this->lastError = __aot_sock_last_error();
        $this->fd = false;
        return $ok;
    }

    function lastError() {
        return $this->lastError;
    }
}

function socket_create($domain = 2, $type = 1, $protocol = 0) {
    return Socket::create($domain, $type, $protocol);
}
function socket_bind($sock, $address, $port = 0) {
    return $sock->bind($address, $port);
}
function socket_listen($sock, $backlog = 128) {
    return $sock->listen($backlog);
}
function socket_accept($sock) {
    return $sock->accept();
}
function socket_connect($sock, $address, $port = 0) {
    return $sock->connect($address, $port);
}
function socket_read($sock, $length = 8192) {
    return $sock->recv($length);
}
function socket_write($sock, $data, $length = 0) {
    if ($length > 0 && $length < strlen($data)) $data = substr($data, 0, $length);
    return $sock->send($data);
}
function socket_send($sock, $data, $length, $flags = 0) {
    if ($length > 0 && $length < strlen($data)) $data = substr($data, 0, $length);
    return $sock->send($data);
}
function socket_recv($sock, &$data, $length, $flags = 0) {
    $data = $sock->recv($length);
    if ($data === false) return false;
    return strlen($data);
}
function socket_set_option($sock, $level, $optname, $value) {
    return $sock->setOption($level, $optname, $value);
}
function socket_get_option($sock, $level, $optname) {
    return $sock->getOption($level, $optname);
}
function socket_getopt($sock, $level, $optname) {
    return $sock->getOption($level, $optname);
}
function socket_setopt($sock, $level, $optname, $value) {
    return $sock->setOption($level, $optname, $value);
}
function socket_create_listen($port, $backlog = 128) {
    $fd = __aot_sock_open(2, 1, 0);
    if ($fd === false) return false;
    $ok = __aot_sock_bind($fd, _aot_sock_addr("\x00\x00\x00\x00", intval($port)));
    if ($ok !== true) {
        __aot_sock_close($fd);
        return false;
    }
    $ok = __aot_sock_listen($fd, intval($backlog));
    if ($ok !== true) {
        __aot_sock_close($fd);
        return false;
    }
    return new Socket($fd);
}
function socket_create_pair($domain, $type, $protocol, &$pair) {
    $pair = [];
    if ($domain !== 2 || $type !== 1) return false;
    $base = 20000 + (getmypid() % 20000);
    $srv = false;
    $chosen = 0;
    for ($tries = 0; $tries < 32; $tries++) {
        $cand = $base + $tries;
        $srv = socket_create_listen($cand, 1);
        if ($srv !== false) { $chosen = $cand; break; }
    }
    if ($srv === false) return false;
    $c1 = socket_create(2, 1, 0);
    if ($c1 === false) { $srv->close(); return false; }
    if (!socket_connect($c1, '127.0.0.1', $chosen)) { $c1->close(); $srv->close(); return false; }
    $c2 = $srv->accept();
    $srv->close();
    if ($c2 === false) { $c1->close(); return false; }
    $pair = [$c1, $c2];
    return true;
}
function socket_import_stream($stream) {
    $st = _aot_fs_op(1, intval($stream));
    if (!is_array($st) || empty($st['sock']) || empty($st['fd'])) return false;
    return new Socket($st['fd']);
}
function socket_export_stream($socket) {
    if (!is_object($socket) || empty($socket->fd)) return false;
    $st = ['path' => '', 'data' => '', 'pos' => 0, 'read' => true, 'write' => true,
        'append' => false, 'closed' => false, 'sock' => true, 'fd' => $socket->fd,
        'rbuf' => '', 'eof' => false, 'mode' => 'r+', 'mem' => true];
    return _aot_fs_op(0, $st);
}
function stream_socket_pair($domain, $type, $protocol) {
    if (intval($domain) !== 2 || intval($type) !== 1) return false;
    $pair = [];
    if (!socket_create_pair(2, 1, 0, $pair)) return false;
    $a = socket_export_stream($pair[0]);
    $b = socket_export_stream($pair[1]);
    if ($a === false || $b === false) return false;
    return [$a, $b];
}
function socket_set_block($sock) { return $sock->setBlocking(true); }
function socket_set_nonblock($sock) { return $sock->setBlocking(false); }
function socket_poll($sock, $timeoutMs = 0) { return $sock->poll($timeoutMs); }
function socket_shutdown($sock, $how = 2) { return $sock->shutdown($how); }
function socket_close($sock) { return $sock->close(); }
function socket_last_error($sock = null) {
    if ($sock !== null) return $sock->lastError();
    return __aot_sock_last_error();
}
function socket_strerror($code) {
    $map = [
        0 => 'Success', 2 => 'No such file or directory', 9 => 'Bad file descriptor',
        11 => 'Resource temporarily unavailable', 13 => 'Permission denied',
        22 => 'Invalid argument', 32 => 'Broken pipe', 98 => 'Address already in use',
        99 => 'Cannot assign requested address', 100 => 'Network is down',
        101 => 'Network is unreachable', 104 => 'Connection reset by peer',
        110 => 'Connection timed out', 111 => 'Connection refused',
        10004 => 'Interrupted system call', 10013 => 'Permission denied',
        10014 => 'Bad address', 10022 => 'Invalid argument',
        10035 => 'Resource temporarily unavailable', 10036 => 'Operation now in progress',
        10038 => 'An operation was attempted on something that is not a socket',
        10048 => 'Only one usage of each socket address is normally permitted',
        10049 => 'The requested address is not valid in its context',
        10054 => 'Connection reset by peer', 10060 => 'Connection timed out',
        10061 => 'Connection refused', -2 => 'Could not resolve host',
    ];
    $c = intval($code);
    if (isset($map[$c])) return $map[$c];
    return 'Unknown socket error ' . $c;
}

// ---------------------------------------------------------------------------
// HTTP/1.1 client and server
// ---------------------------------------------------------------------------
function _aot_http_open($u, $timeoutMs, $options) {
    if ($u['scheme'] === 'https') {
        $ssl = ['verify_peer' => isset($options['verifyPeer']) ? (bool) $options['verifyPeer'] : true,
            'verify_peer_name' => isset($options['verifyPeerName']) ? (bool) $options['verifyPeerName'] : true,
            'peer_name' => $u['host']];
        if (isset($options['cafile'])) $ssl['cafile'] = '' . $options['cafile'];
        if (isset($options['local_cert'])) $ssl['local_cert'] = '' . $options['local_cert'];
        if (isset($options['local_pk'])) $ssl['local_pk'] = '' . $options['local_pk'];
        $h2opt = isset($options['http2']) ? $options['http2'] : true;
        if ($h2opt === 'prior' || $h2opt === 'h2c' || $h2opt === 'prior_knowledge') {
            $ssl['alpn'] = 'h2';
        } elseif ($h2opt) {
            $ssl['alpn'] = 'h2,http/1.1';
        }
        $ctx = stream_context_create(['ssl' => $ssl]);
        $errno = 0;
        $errstr = '';
        $handle = stream_socket_client('ssl://' . _aot_sock_url_host($u['host']) . ':' . $u['port'],
            $errno, $errstr, intval($timeoutMs) / 1000, 0, $ctx);
        if ($handle === false) {
            return ['error' => 'Could not connect to ' . $u['host'] . ':' . $u['port'] .
                ' (' . ($errstr !== '' ? $errstr : 'TLS handshake failed') . ')'];
        }
        $alpn = '';
        $st = _aot_fh_get($handle);
        if (is_array($st) && isset($st['tls']) && is_array($st['tls']) && isset($st['tls']['alpn'])) {
            $alpn = '' . $st['tls']['alpn'];
        }
        return ['handle' => $handle, 'fd' => 0, 'tls' => true, 'error' => '', 'alpn' => $alpn];
    }
    $resolved = _aot_sock_resolve_addr($u['host'], $u['port']);
    if ($resolved === false) {
        return ['error' => 'Could not connect to ' . $u['host'] . ':' . $u['port'] . ' (Could not resolve host)'];
    }
    $sock = __aot_sock_open($resolved['family'], 1, 0);
    if ($sock === false) {
        return ['error' => 'Could not create socket: ' . socket_strerror(__aot_sock_last_error())];
    }
    $connected = __aot_sock_connect($sock, $resolved['addr']);
    if ($connected !== true) {
        $err = 'Could not connect to ' . $u['host'] . ':' . $u['port'] .
            ' (' . socket_strerror(__aot_sock_last_error()) . ')';
        __aot_sock_close($sock);
        return ['error' => $err];
    }
    return ['handle' => 0, 'fd' => $sock, 'tls' => false, 'error' => '', 'alpn' => ''];
}
function _aot_http_send($sock, $tls, $data) {
    if ($tls) {
        $w = fwrite($sock, $data);
        return $w === strlen($data);
    }
    $sent = 0;
    $total = strlen($data);
    while ($sent < $total) {
        $n = __aot_sock_send($sock, substr($data, $sent));
        if ($n === false || $n <= 0) return false;
        $sent = $sent + $n;
    }
    return true;
}
function _aot_http_ready($sock, $tls, $timeoutMs) {
    if ($tls) {
        $r = [$sock];
        $w = [];
        $e = [];
        $sec = intdiv(intval($timeoutMs), 1000);
        $usec = (intval($timeoutMs) % 1000) * 1000;
        return stream_select($r, $w, $e, $sec, $usec) > 0 ? 1 : 0;
    }
    return __aot_sock_poll($sock, $timeoutMs);
}
function _aot_http_recv($sock, $tls, $length) {
    if ($tls) return fread($sock, $length);
    return __aot_sock_recv($sock, $length);
}
function _aot_http_close($sock, $tls) {
    if ($tls) fclose($sock);
    else __aot_sock_close($sock);
}


// ---------------------------------------------------------------------------
// HTTP/2 client/server engine (RFC 7540 / 9113) with HPACK (RFC 7541)
// ---------------------------------------------------------------------------
function _aot_h2_huffman_codes() {
    static $c = null;
    if ($c === null) {
        $c = [
        '1ff8,13','7fffd8,23','fffffe2,28','fffffe3,28','fffffe4,28','fffffe5,28','fffffe6,28','fffffe7,28','fffffe8,28','ffffea,24',
        '3ffffffc,30','fffffe9,28','fffffea,28','3ffffffd,30','fffffeb,28','fffffec,28','fffffed,28','fffffee,28','fffffef,28','ffffff0,28',
        'ffffff1,28','ffffff2,28','3ffffffe,30','ffffff3,28','ffffff4,28','ffffff5,28','ffffff6,28','ffffff7,28','ffffff8,28','ffffff9,28',
        'ffffffa,28','ffffffb,28','14,6','3f8,10','3f9,10','ffa,12','1ff9,13','15,6','f8,8','7fa,11',
        '3fa,10','3fb,10','f9,8','7fb,11','fa,8','16,6','17,6','18,6','0,5','1,5',
        '2,5','19,6','1a,6','1b,6','1c,6','1d,6','1e,6','1f,6','5c,7','fb,8',
        '7ffc,15','20,6','ffb,12','3fc,10','1ffa,13','21,6','5d,7','5e,7','5f,7','60,7',
        '61,7','62,7','63,7','64,7','65,7','66,7','67,7','68,7','69,7','6a,7',
        '6b,7','6c,7','6d,7','6e,7','6f,7','70,7','71,7','72,7','fc,8','73,7',
        'fd,8','1ffb,13','7fff0,19','1ffc,13','3ffc,14','22,6','7ffd,15','3,5','23,6','4,5',
        '24,6','5,5','25,6','26,6','27,6','6,5','74,7','75,7','28,6','29,6',
        '2a,6','7,5','2b,6','76,7','2c,6','8,5','9,5','2d,6','77,7','78,7',
        '79,7','7a,7','7b,7','7ffe,15','7fc,11','3ffd,14','1ffd,13','ffffffc,28','fffe6,20','3fffd2,22',
        'fffe7,20','fffe8,20','3fffd3,22','3fffd4,22','3fffd5,22','7fffd9,23','3fffd6,22','7fffda,23','7fffdb,23','7fffdc,23',
        '7fffdd,23','7fffde,23','ffffeb,24','7fffdf,23','ffffec,24','ffffed,24','3fffd7,22','7fffe0,23','ffffee,24','7fffe1,23',
        '7fffe2,23','7fffe3,23','7fffe4,23','1fffdc,21','3fffd8,22','7fffe5,23','3fffd9,22','7fffe6,23','7fffe7,23','ffffef,24',
        '3fffda,22','1fffdd,21','fffe9,20','3fffdb,22','3fffdc,22','7fffe8,23','7fffe9,23','1fffde,21','7fffea,23','3fffdd,22',
        '3fffde,22','fffff0,24','1fffdf,21','3fffdf,22','7fffeb,23','7fffec,23','1fffe0,21','1fffe1,21','3fffe0,22','1fffe2,21',
        '7fffed,23','3fffe1,22','7fffee,23','7fffef,23','fffea,20','3fffe2,22','3fffe3,22','3fffe4,22','7ffff0,23','3fffe5,22',
        '3fffe6,22','7ffff1,23','3ffffe0,26','3ffffe1,26','fffeb,20','7fff1,19','3fffe7,22','7ffff2,23','3fffe8,22','1ffffec,25',
        '3ffffe2,26','3ffffe3,26','3ffffe4,26','7ffffde,27','7ffffdf,27','3ffffe5,26','fffff1,24','1ffffed,25','7fff2,19','1fffe3,21',
        '3ffffe6,26','7ffffe0,27','7ffffe1,27','3ffffe7,26','7ffffe2,27','fffff2,24','1fffe4,21','1fffe5,21','3ffffe8,26','3ffffe9,26',
        'ffffffd,28','7ffffe3,27','7ffffe4,27','7ffffe5,27','fffec,20','fffff3,24','fffed,20','1fffe6,21','3fffe9,22','1fffe7,21',
        '1fffe8,21','7ffff3,23','3fffea,22','3fffeb,22','1ffffee,25','1ffffef,25','fffff4,24','fffff5,24','3ffffea,26','7ffff4,23',
        '3ffffeb,26','7ffffe6,27','3ffffec,26','3ffffed,26','7ffffe7,27','7ffffe8,27','7ffffe9,27','7ffffea,27','7ffffeb,27','ffffffe,28',
        '7ffffec,27','7ffffed,27','7ffffee,27','7ffffef,27','7fffff0,27','3ffffee,26','3fffffff,30',
        ];
    }
    return $c;
}
function _aot_h2_huffman_map() {
    static $m = null;
    if ($m === null) {
        $m = [];
        $codes = _aot_h2_huffman_codes();
        for ($i = 0; $i < count($codes); $i++) {
            $p = explode(',', $codes[$i]);
            $m[intval($p[1]) . ':' . hexdec($p[0])] = $i;
        }
    }
    return $m;
}
function _aot_h2_huff_decode($data) {
    if (!is_string($data)) return false;
    $map = _aot_h2_huffman_map();
    $out = '';
    $code = 0;
    $len = 0;
    $n = strlen($data);
    for ($i = 0; $i < $n; $i++) {
        $b = ord($data[$i]);
        for ($bit = 7; $bit >= 0; $bit--) {
            $code = ($code << 1) | (($b >> $bit) & 1);
            $len++;
            if ($len > 30) return false;
            $key = $len . ':' . $code;
            if (isset($map[$key])) {
                $sym = $map[$key];
                if ($sym === 256) return false;
                $out .= chr($sym);
                $code = 0;
                $len = 0;
            }
        }
    }
    if ($len > 7) return false;
    if ($len > 0) {
        $mask = (1 << $len) - 1;
        if (($code & $mask) !== $mask) return false;
    }
    return $out;
}
function _aot_h2_huff_encode($s) {
    static $codes = null;
    if ($codes === null) {
        $rows = _aot_h2_huffman_codes();
        $codes = [];
        for ($i = 0; $i < count($rows); $i++) {
            $p = explode(',', $rows[$i]);
            $codes[] = [hexdec($p[0]), intval($p[1])];
        }
    }
    $out = '';
    $acc = 0;
    $bits = 0;
    $n = strlen($s);
    for ($i = 0; $i < $n; $i++) {
        $sym = ord($s[$i]);
        $code = $codes[$sym][0];
        $len = $codes[$sym][1];
        for ($b = $len - 1; $b >= 0; $b--) {
            $acc = ($acc << 1) | (($code >> $b) & 1);
            $bits++;
            if ($bits === 8) {
                $out .= chr($acc);
                $acc = 0;
                $bits = 0;
            }
        }
    }
    if ($bits > 0) {
        $pad = 8 - $bits;
        $acc = ($acc << $pad) | ((1 << $pad) - 1);
        $out .= chr($acc & 255);
    }
    return $out;
}
function _aot_h2_int_encode($value, $prefixBits, $maskByte) {
    $max = (1 << $prefixBits) - 1;
    if ($value < $max) return chr($maskByte | $value);
    $out = chr($maskByte | $max);
    $value -= $max;
    while ($value >= 128) {
        $out .= chr(($value & 0x7f) | 0x80);
        $value = intdiv($value, 128);
    }
    $out .= chr($value);
    return $out;
}
function _aot_h2_str_encode($s) {
    $l = strlen($s);
    return _aot_h2_int_encode($l, 7, 0x00) . $s;
}
function _aot_h2_enc_str($s) {
    $h = _aot_h2_huff_encode($s);
    if (strlen($h) < strlen($s)) {
        return _aot_h2_int_encode(strlen($h), 7, 0x80) . $h;
    }
    return _aot_h2_int_encode(strlen($s), 7, 0x00) . $s;
}
function _aot_h2_encode_header($name, $value) {
    return "\x00" . _aot_h2_str_encode(strtolower($name)) . _aot_h2_str_encode($value);
}
function _aot_h2_static_table() {
    static $t = null;
    if ($t === null) {
        $t = [
            [':authority', ''], [':method', 'GET'], [':method', 'POST'], [':path', '/'],
            [':path', '/index.html'], [':scheme', 'http'], [':scheme', 'https'],
            [':status', '200'], [':status', '204'], [':status', '206'], [':status', '304'],
            [':status', '400'], [':status', '404'], [':status', '500'],
            ['accept-charset', ''], ['accept-encoding', 'gzip, deflate'], ['accept-language', ''],
            ['accept-ranges', ''], ['accept', ''], ['access-control-allow-origin', ''],
            ['age', ''], ['allow', ''], ['authorization', ''], ['cache-control', ''],
            ['content-disposition', ''], ['content-encoding', ''], ['content-language', ''],
            ['content-length', ''], ['content-location', ''], ['content-range', ''],
            ['content-type', ''], ['cookie', ''], ['date', ''], ['etag', ''], ['expect', ''],
            ['expires', ''], ['from', ''], ['host', ''], ['if-match', ''],
            ['if-modified-since', ''], ['if-none-match', ''], ['if-range', ''],
            ['if-unmodified-since', ''], ['last-modified', ''], ['link', ''], ['location', ''],
            ['max-forwards', ''], ['proxy-authenticate', ''], ['proxy-authorization', ''],
            ['range', ''], ['referer', ''], ['refresh', ''], ['retry-after', ''], ['server', ''],
            ['set-cookie', ''], ['strict-transport-security', ''], ['transfer-encoding', ''],
            ['user-agent', ''], ['vary', ''], ['via', ''], ['www-authenticate', ''],
        ];
    }
    return $t;
}
function _aot_h2_lookup($ctx, $index) {
    if ($index < 1) return false;
    if ($index <= 61) {
        $t = _aot_h2_static_table();
        return $t[$index - 1];
    }
    $d = $index - 62;
    $cnt = count($ctx['dyn']);
    $pos = $cnt - 1 - $d;
    if ($pos < 0 || $pos >= $cnt) return false;
    return $ctx['dyn'][$pos];
}
function _aot_h2_dyn_evict(&$ctx) {
    while ($ctx['size'] > $ctx['max'] && count($ctx['dyn']) > 0) {
        $old = array_shift($ctx['dyn']);
        $ctx['size'] -= strlen($old[0]) + strlen($old[1]) + 32;
    }
    if ($ctx['size'] < 0) $ctx['size'] = 0;
}
function _aot_h2_dyn_add(&$ctx, $name, $value) {
    $entrySize = strlen($name) + strlen($value) + 32;
    if ($entrySize > $ctx['max']) {
        $ctx['dyn'] = [];
        $ctx['size'] = 0;
        return;
    }
    $ctx['dyn'][] = [$name, $value];
    $ctx['size'] += $entrySize;
    _aot_h2_dyn_evict($ctx);
}
function _aot_h2_read_int($first, &$pos, $data, $prefixBits) {
    $max = (1 << $prefixBits) - 1;
    $val = $first & $max;
    if ($val < $max) return $val;
    $m = 0;
    $n = strlen($data);
    while ($pos < $n) {
        $b = ord($data[$pos]);
        $pos++;
        $val += ($b & 0x7f) << $m;
        if (($b & 0x80) === 0) return $val;
        $m += 7;
        if ($m > 28) return false;
    }
    return false;
}
function _aot_h2_read_string($data, &$pos) {
    $n = strlen($data);
    if ($pos >= $n) return false;
    $b = ord($data[$pos]);
    $pos++;
    $huff = ($b & 0x80) !== 0;
    $len = _aot_h2_read_int($b, $pos, $data, 7);
    if ($len === false || $len < 0 || $pos + $len > $n) return false;
    $raw = substr($data, $pos, $len);
    $pos += $len;
    if ($huff) return _aot_h2_huff_decode($raw);
    return $raw;
}
function _aot_h2_decode_headers($block, &$ctx, $maxList = 262144) {
    if (!isset($ctx['dyn'])) $ctx['dyn'] = [];
    if (!isset($ctx['size'])) $ctx['size'] = 0;
    if (!isset($ctx['max'])) $ctx['max'] = 4096;
    if (!isset($ctx['limit'])) $ctx['limit'] = 4096;
    $out = [];
    $pos = 0;
    $n = strlen($block);
    $sawField = false;
    $listSize = 0;
    while ($pos < $n) {
        $b = ord($block[$pos]);
        $pos++;
        if (($b & 0x80) !== 0) {
            $idx = _aot_h2_read_int($b, $pos, $block, 7);
            if ($idx === false || $idx === 0) return false;
            $e = _aot_h2_lookup($ctx, $idx);
            if ($e === false) return false;
            $out[] = $e;
            $listSize += strlen($e[0]) + strlen($e[1]) + 32;
            $sawField = true;
        } elseif (($b & 0x40) !== 0) {
            $idx = _aot_h2_read_int($b, $pos, $block, 6);
            if ($idx === false) return false;
            if ($idx > 0) {
                $e = _aot_h2_lookup($ctx, $idx);
                if ($e === false) return false;
                $name = $e[0];
            } else {
                $name = _aot_h2_read_string($block, $pos);
                if ($name === false) return false;
            }
            $val = _aot_h2_read_string($block, $pos);
            if ($val === false) return false;
            _aot_h2_dyn_add($ctx, $name, $val);
            $out[] = [$name, $val];
            $listSize += strlen($name) + strlen($val) + 32;
            $sawField = true;
        } elseif (($b & 0x20) !== 0) {
            if ($sawField) return false;
            $max = _aot_h2_read_int($b, $pos, $block, 5);
            if ($max === false) return false;
            if ($max > $ctx['limit']) return false;
            $ctx['max'] = $max;
            _aot_h2_dyn_evict($ctx);
        } else {
            $idx = _aot_h2_read_int($b, $pos, $block, 4);
            if ($idx === false) return false;
            if ($idx > 0) {
                $e = _aot_h2_lookup($ctx, $idx);
                if ($e === false) return false;
                $name = $e[0];
            } else {
                $name = _aot_h2_read_string($block, $pos);
                if ($name === false) return false;
            }
            $val = _aot_h2_read_string($block, $pos);
            if ($val === false) return false;
            $out[] = [$name, $val];
            $listSize += strlen($name) + strlen($val) + 32;
            $sawField = true;
        }
        if ($maxList > 0 && $listSize > $maxList) return false;
    }
    return $out;
}
function _aot_h2_find_static($name, $value, $nameOnly) {
    $t = _aot_h2_static_table();
    $nameIdx = 0;
    for ($i = 0; $i < 61; $i++) {
        if ($t[$i][0] !== $name) continue;
        if (!$nameOnly && $t[$i][1] === $value) return $i + 1;
        if ($nameIdx === 0) $nameIdx = $i + 1;
    }
    if ($nameOnly) return $nameIdx;
    return 0;
}
function _aot_h2_find_dyn($ctx, $name, $value, $nameOnly) {
    $cnt = count($ctx['dyn']);
    $nameIdx = 0;
    for ($d = 0; $d < $cnt; $d++) {
        $e = $ctx['dyn'][$cnt - 1 - $d];
        if ($e[0] !== $name) continue;
        if (!$nameOnly && $e[1] === $value) return 62 + $d;
        if ($nameIdx === 0) $nameIdx = 62 + $d;
    }
    if ($nameOnly) return $nameIdx;
    return 0;
}
function _aot_h2_encode_headers($list, &$ctx) {
    if (!isset($ctx['dyn'])) $ctx['dyn'] = [];
    if (!isset($ctx['size'])) $ctx['size'] = 0;
    if (!isset($ctx['max'])) $ctx['max'] = 4096;
    if (!isset($ctx['signaled'])) $ctx['signaled'] = $ctx['max'];
    $out = '';
    if ($ctx['signaled'] !== $ctx['max']) {
        $ctx['signaled'] = $ctx['max'];
        $out .= _aot_h2_int_encode($ctx['max'], 5, 0x20);
        _aot_h2_dyn_evict($ctx);
    }
    $n = count($list);
    for ($i = 0; $i < $n; $i++) {
        $name = strtolower('' . $list[$i][0]);
        $value = '' . $list[$i][1];
        $sensitive = ($name === 'authorization' || $name === 'proxy-authorization');
        if (!$sensitive) {
            $idx = _aot_h2_find_static($name, $value, false);
            if ($idx === 0) $idx = _aot_h2_find_dyn($ctx, $name, $value, false);
            if ($idx > 0) {
                $out .= _aot_h2_int_encode($idx, 7, 0x80);
                continue;
            }
        }
        $nidx = _aot_h2_find_static($name, '', true);
        if ($nidx === 0) $nidx = _aot_h2_find_dyn($ctx, $name, '', true);
        if ($sensitive) {
            if ($nidx > 0) $out .= _aot_h2_int_encode($nidx, 4, 0x10) . _aot_h2_enc_str($value);
            else $out .= "\x10" . _aot_h2_enc_str($name) . _aot_h2_enc_str($value);
            continue;
        }
        if ($nidx > 0) $out .= _aot_h2_int_encode($nidx, 6, 0x40) . _aot_h2_enc_str($value);
        else $out .= "\x40" . _aot_h2_enc_str($name) . _aot_h2_enc_str($value);
        _aot_h2_dyn_add($ctx, $name, $value);
    }
    return $out;
}

// --- HTTP/2 frame and connection engine ------------------------------------
function _aot_h2_frame_bytes($type, $flags, $sid, $payload) {
    $len = strlen($payload);
    return chr(($len >> 16) & 255) . chr(($len >> 8) & 255) . chr($len & 255) .
        chr($type & 255) . chr($flags & 255) . pack('N', $sid & 0x7fffffff) . $payload;
}
function _aot_h2_conn_new($sock, $tls, $role) {
    return [
        'sock' => $sock, 'tls' => $tls ? true : false, 'role' => $role,
        'rbuf' => '', 'closed' => false, 'error' => '',
        'goaway' => false, 'goawayLast' => 0, 'goawayCode' => 0,
        'nextSid' => 1, 'lastPeerSid' => 0,
        'streams' => [], 'ready' => [], 'complete' => [],
        'dec' => ['dyn' => [], 'size' => 0, 'max' => 4096, 'limit' => 4096],
        'enc' => ['dyn' => [], 'size' => 0, 'max' => 4096, 'signaled' => 4096, 'limit' => 4096],
        'peerInitialWindow' => 65535, 'sendWindow' => 65535, 'peerMaxFrame' => 16384,
        'peerMaxConcurrent' => 100, 'peerMaxHeaderList' => 0,
        'localMaxFrame' => 16384, 'maxHeaderList' => 262144,
        'expectCont' => 0, 'skipPreface' => 0,
        'contKind' => 'headers', 'pushFrag' => '', 'pushParent' => 0, 'pushEnd' => false,
        'enablePush' => false, 'pushHandler' => null, 'pushes' => [],
        'peerEnablePush' => 1, 'nextPushSid' => 2, 'lastPromiseSid' => 0,
        'pendingPushes' => [],
        'lastActivity' => __aot_monotonic_ms(),
    ];
}
function _aot_h2_stream_new($sid, $kind) {
    return [
        'id' => $sid, 'kind' => $kind, 'sendWindow' => 65535,
        'hfrag' => '', 'hcont' => false, 'hend' => false,
        'method' => '', 'scheme' => '', 'authority' => '', 'path' => '',
        'inHeaders' => [], 'inBody' => '', 'recvEnd' => false, 'recvClosed' => false,
        'status' => 0, 'info' => [], 'trailers' => [], 'headersDone' => false,
        'outBody' => '', 'outOffset' => 0, 'sendEnd' => false, 'sendClosed' => false,
        'queued' => false, 'responded' => false,
        'done' => false, 'error' => '', 'retry' => false,
        'push' => false, 'pushParent' => 0, 'pushNotified' => false, 'reqHeaders' => [],
        'tunnel' => false, 'tunEnd' => false,
    ];
}
function _aot_h2_conn_write_raw(&$c, $data) {
    if ($c['closed']) return false;
    if ($c['tls']) return _aot_http_send($c['sock'], true, $data) ? true : false;
    if (!is_object($c['sock'])) return false;
    return $c['sock']->sendAll($data) !== false;
}
function _aot_h2_conn_write(&$c, $type, $flags, $sid, $payload) {
    return _aot_h2_conn_write_raw($c, _aot_h2_frame_bytes($type, $flags, $sid, $payload));
}
function _aot_h2_conn_ready($c, $timeoutMs) {
    if ($timeoutMs < 0) $timeoutMs = 0;
    if ($c['tls']) return _aot_http_ready($c['sock'], true, $timeoutMs);
    return $c['sock']->poll($timeoutMs);
}
function _aot_h2_conn_read_some(&$c, $timeoutMs) {
    $ready = _aot_h2_conn_ready($c, $timeoutMs);
    if ($ready !== 1) return $ready === 0 ? 0 : -1;
    if ($c['tls']) $chunk = fread($c['sock'], 65536);
    else $chunk = $c['sock']->recv(65536);
    if ($chunk === false || strlen($chunk) === 0) {
        $c['closed'] = true;
        return -1;
    }
    $c['rbuf'] = $c['rbuf'] . $chunk;
    return 1;
}
function _aot_h2_take_frame(&$c) {
    if ($c['skipPreface'] > 0) {
        $need = $c['skipPreface'];
        if (strlen($c['rbuf']) < $need) return false;
        $c['rbuf'] = substr($c['rbuf'], $need);
        $c['skipPreface'] = 0;
    }
    if (strlen($c['rbuf']) < 9) return false;
    $buf = $c['rbuf'];
    $len = (ord($buf[0]) << 16) | (ord($buf[1]) << 8) | ord($buf[2]);
    if ($len > $c['localMaxFrame']) {
        _aot_h2_conn_fail($c, 6, 'HTTP/2 frame too large');
        return false;
    }
    if (strlen($buf) < 9 + $len) return false;
    $type = ord($buf[3]);
    $flags = ord($buf[4]);
    $sid = ((ord($buf[5]) & 0x7f) << 24) | (ord($buf[6]) << 16) | (ord($buf[7]) << 8) | ord($buf[8]);
    $payload = $len > 0 ? substr($buf, 9, $len) : '';
    $c['rbuf'] = substr($buf, 9 + $len);
    return ['type' => $type, 'flags' => $flags, 'sid' => $sid, 'payload' => $payload];
}
function _aot_h2_conn_fail(&$c, $code, $msg) {
    if ($c['error'] === '') $c['error'] = $msg;
    if (!$c['closed'] && !$c['goaway']) {
        $c['goaway'] = true;
        $last = ($c['role'] === 'server') ? $c['lastPeerSid'] : 0;
        _aot_h2_conn_write($c, 7, 0, 0, pack('N', $last & 0x7fffffff) . pack('N', $code));
    }
    $c['closed'] = true;
    foreach ($c['streams'] as $sid => $s) {
        if ($s['done']) continue;
        $c['streams'][$sid]['error'] = $msg;
        $c['streams'][$sid]['done'] = true;
    }
}
function _aot_h2_pump(&$c, $timeoutMs = 0) {
    $deadline = __aot_monotonic_ms() + ($timeoutMs > 0 ? $timeoutMs : 0);
    $made = 0;
    while ($made < 512) {
        $f = _aot_h2_take_frame($c);
        if ($f !== false) {
            _aot_h2_handle_frame($c, $f);
            $c['lastActivity'] = __aot_monotonic_ms();
            $made++;
            if ($c['closed']) return $made;
            continue;
        }
        if ($c['closed']) return $made;
        if ($made > 0) return $made;
        $now = __aot_monotonic_ms();
        $remain = 0;
        if ($timeoutMs > 0) {
            $remain = $deadline - $now;
            if ($remain < 0) $remain = 0;
        }
        $r = _aot_h2_conn_read_some($c, $remain);
        if ($r === 0) return $made;
        if ($r < 0) {
            $c['closed'] = true;
            foreach ($c['streams'] as $sid => $s) {
                if ($s['done']) continue;
                if ($c['streams'][$sid]['error'] === '') {
                    $c['streams'][$sid]['error'] = 'HTTP/2 connection closed';
                }
                $c['streams'][$sid]['done'] = true;
            }
            return $made;
        }
        if ($timeoutMs <= 0) return $made;
    }
    return $made;
}
function _aot_h2_handle_frame(&$c, $f) {
    $type = $f['type'];
    $flags = $f['flags'];
    $sid = $f['sid'];
    $p = $f['payload'];
    if ($c['expectCont'] !== 0) {
        if ($type !== 9 || $sid !== $c['expectCont']) {
            _aot_h2_conn_fail($c, 1, 'HTTP/2 expected CONTINUATION');
            return;
        }
    }
    if ($type === 4) { _aot_h2_on_settings($c, $flags, $p); return; }
    if ($type === 6) { _aot_h2_on_ping($c, $flags, $p); return; }
    if ($type === 8) { _aot_h2_on_window_update($c, $sid, $p); return; }
    if ($type === 1) { _aot_h2_on_headers($c, $flags, $sid, $p); return; }
    if ($type === 9) { _aot_h2_on_continuation($c, $flags, $sid, $p); return; }
    if ($type === 0) { _aot_h2_on_data($c, $flags, $sid, $p); return; }
    if ($type === 3) { _aot_h2_on_rst($c, $sid, $p); return; }
    if ($type === 7) { _aot_h2_on_goaway($c, $p); return; }
    if ($type === 5) { _aot_h2_on_push_promise($c, $flags, $sid, $p); return; }
    if ($type === 2) {
        if (strlen($p) !== 5) { _aot_h2_conn_fail($c, 6, 'HTTP/2 bad PRIORITY frame'); return; }
        if ($sid === 0) { _aot_h2_conn_fail($c, 1, 'HTTP/2 PRIORITY on stream 0'); return; }
        return;
    }
    // Unknown frame types are ignored (RFC 7540 section 4.1).
}
function _aot_h2_on_settings(&$c, $flags, $p) {
    if (($flags & 1) !== 0) return;
    if (strlen($p) % 6 !== 0) { _aot_h2_conn_fail($c, 6, 'HTTP/2 bad SETTINGS length'); return; }
    $n = strlen($p);
    for ($i = 0; $i < $n; $i += 6) {
        $id = (ord($p[$i]) << 8) | ord($p[$i + 1]);
        $val = (ord($p[$i + 2]) << 24) | (ord($p[$i + 3]) << 16) | (ord($p[$i + 4]) << 8) | ord($p[$i + 5]);
        if ($id === 1) {
            $c['enc']['max'] = $val;
            $enc = $c['enc'];
            _aot_h2_dyn_evict($enc);
            $c['enc'] = $enc;
        } elseif ($id === 2) {
            if ($val > 1) { _aot_h2_conn_fail($c, 1, 'HTTP/2 invalid ENABLE_PUSH'); return; }
            $c['peerEnablePush'] = $val;
        } elseif ($id === 3) {
            $c['peerMaxConcurrent'] = $val;
        } elseif ($id === 4) {
            if ($val > 0x7fffffff) { _aot_h2_conn_fail($c, 3, 'HTTP/2 invalid INITIAL_WINDOW_SIZE'); return; }
            $delta = $val - $c['peerInitialWindow'];
            $c['peerInitialWindow'] = $val;
            foreach ($c['streams'] as $ssid => $s) {
                if ($s['sendClosed']) continue;
                $c['streams'][$ssid]['sendWindow'] = $s['sendWindow'] + $delta;
            }
        } elseif ($id === 5) {
            if ($val < 16384 || $val > 16777215) { _aot_h2_conn_fail($c, 1, 'HTTP/2 invalid MAX_FRAME_SIZE'); return; }
            $c['peerMaxFrame'] = $val;
        } elseif ($id === 6) {
            $c['peerMaxHeaderList'] = $val;
        }
    }
    _aot_h2_conn_write($c, 4, 1, 0, '');
}
function _aot_h2_on_ping(&$c, $flags, $p) {
    if (strlen($p) !== 8) { _aot_h2_conn_fail($c, 6, 'HTTP/2 bad PING length'); return; }
    if (($flags & 1) === 0) _aot_h2_conn_write($c, 6, 1, 0, $p);
}
function _aot_h2_on_window_update(&$c, $sid, $p) {
    if (strlen($p) !== 4) { _aot_h2_conn_fail($c, 6, 'HTTP/2 bad WINDOW_UPDATE length'); return; }
    $inc = ((ord($p[0]) & 0x7f) << 24) | (ord($p[1]) << 16) | (ord($p[2]) << 8) | ord($p[3]);
    if ($sid === 0) {
        if ($inc === 0) { _aot_h2_conn_fail($c, 1, 'HTTP/2 zero WINDOW_UPDATE'); return; }
        $c['sendWindow'] = $c['sendWindow'] + $inc;
        if ($c['sendWindow'] > 0x7fffffff) { _aot_h2_conn_fail($c, 3, 'HTTP/2 window overflow'); return; }
        return;
    }
    if (!isset($c['streams'][$sid])) return;
    if ($inc === 0) {
        _aot_h2_conn_write($c, 3, 0, $sid, pack('N', 1));
        $c['streams'][$sid]['error'] = 'HTTP/2 zero WINDOW_UPDATE';
        $c['streams'][$sid]['done'] = true;
        return;
    }
    $nw = $c['streams'][$sid]['sendWindow'] + $inc;
    if ($nw > 0x7fffffff) {
        _aot_h2_conn_write($c, 3, 0, $sid, pack('N', 3));
        $c['streams'][$sid]['error'] = 'HTTP/2 stream window overflow';
        $c['streams'][$sid]['done'] = true;
        return;
    }
    $c['streams'][$sid]['sendWindow'] = $nw;
}
function _aot_h2_on_rst(&$c, $sid, $p) {
    if (strlen($p) !== 4) { _aot_h2_conn_fail($c, 6, 'HTTP/2 bad RST_STREAM length'); return; }
    if ($sid === 0) { _aot_h2_conn_fail($c, 1, 'HTTP/2 RST_STREAM on stream 0'); return; }
    if (!isset($c['streams'][$sid])) return;
    $code = ((ord($p[0]) << 24) | (ord($p[1]) << 16) | (ord($p[2]) << 8) | ord($p[3]));
    $c['streams'][$sid]['recvClosed'] = true;
    $c['streams'][$sid]['sendClosed'] = true;
    if (!$c['streams'][$sid]['done']) {
        $c['streams'][$sid]['error'] = 'HTTP/2 stream reset (error ' . $code . ')';
        $c['streams'][$sid]['retry'] = ($code === 7);
        $c['streams'][$sid]['done'] = true;
    }
}
function _aot_h2_on_goaway(&$c, $p) {
    if (strlen($p) < 8) { _aot_h2_conn_fail($c, 6, 'HTTP/2 bad GOAWAY length'); return; }
    $last = ((ord($p[0]) & 0x7f) << 24) | (ord($p[1]) << 16) | (ord($p[2]) << 8) | ord($p[3]);
    $code = ((ord($p[4]) << 24) | (ord($p[5]) << 16) | (ord($p[6]) << 8) | ord($p[7]));
    $c['goaway'] = true;
    $c['goawayLast'] = $last;
    $c['goawayCode'] = $code;
    foreach ($c['streams'] as $sid => $s) {
        if ($s['done'] || $s['kind'] !== 'client') continue;
        if ($sid > $last) {
            $c['streams'][$sid]['error'] = 'HTTP/2 connection GOAWAY';
            $c['streams'][$sid]['retry'] = true;
            $c['streams'][$sid]['done'] = true;
        }
    }
}
function _aot_h2_on_headers(&$c, $flags, $sid, $p) {
    if ($sid === 0) { _aot_h2_conn_fail($c, 1, 'HTTP/2 HEADERS on stream 0'); return; }
    if (!isset($c['streams'][$sid])) {
        if ($c['role'] === 'client') { _aot_h2_conn_fail($c, 1, 'HTTP/2 HEADERS for idle stream'); return; }
        if (($sid & 1) === 0) { _aot_h2_conn_fail($c, 1, 'HTTP/2 even client stream id'); return; }
        if ($sid <= $c['lastPeerSid']) { _aot_h2_conn_fail($c, 1, 'HTTP/2 non-increasing stream id'); return; }
        $c['streams'][$sid] = _aot_h2_stream_new($sid, 'server');
        $c['streams'][$sid]['sendWindow'] = $c['peerInitialWindow'];
        $c['lastPeerSid'] = $sid;
    } else {
        $s = $c['streams'][$sid];
        if ($s['recvClosed']) {
            _aot_h2_conn_write($c, 3, 0, $sid, pack('N', 5));
            return;
        }
    }
    $pos = 0;
    $len = strlen($p);
    $pad = 0;
    if (($flags & 0x08) !== 0) {
        if ($len < 1) { _aot_h2_conn_fail($c, 1, 'HTTP/2 bad HEADERS padding'); return; }
        $pad = ord($p[0]);
        $pos = 1;
    }
    if (($flags & 0x20) !== 0) {
        if ($len - $pos < 5) { _aot_h2_conn_fail($c, 6, 'HTTP/2 bad HEADERS priority'); return; }
        $pos += 5;
    }
    if ($pos + $pad > $len) { _aot_h2_conn_fail($c, 1, 'HTTP/2 HEADERS padding too long'); return; }
    $frag = substr($p, $pos, $len - $pos - $pad);
    $endHeaders = ($flags & 0x04) !== 0;
    $endStream = ($flags & 0x01) !== 0;
    if ($endHeaders) {
        _aot_h2_headers_block($c, $sid, $frag, $endStream);
    } else {
        $c['streams'][$sid]['hfrag'] = $frag;
        $c['streams'][$sid]['hcont'] = true;
        $c['streams'][$sid]['hend'] = $endStream;
        $c['contKind'] = 'headers';
        $c['expectCont'] = $sid;
    }
}
function _aot_h2_on_continuation(&$c, $flags, $sid, $p) {
    if ($c['expectCont'] !== $sid) {
        _aot_h2_conn_fail($c, 1, 'HTTP/2 unexpected CONTINUATION');
        return;
    }
    if ($c['contKind'] === 'push') {
        $c['pushFrag'] = $c['pushFrag'] . $p;
        if (($flags & 0x04) !== 0) {
            $c['expectCont'] = 0;
            $frag = $c['pushFrag'];
            $c['pushFrag'] = '';
            $c['contKind'] = 'headers';
            _aot_h2_finish_push_promise($c, $c['pushParent'], $frag);
        }
        return;
    }
    if (!isset($c['streams'][$sid])) {
        _aot_h2_conn_fail($c, 1, 'HTTP/2 unexpected CONTINUATION');
        return;
    }
    $frag = $c['streams'][$sid]['hfrag'] . $p;
    if (($flags & 0x04) !== 0) {
        $c['expectCont'] = 0;
        $hend = $c['streams'][$sid]['hend'];
        $c['streams'][$sid]['hfrag'] = '';
        $c['streams'][$sid]['hcont'] = false;
        $c['streams'][$sid]['hend'] = false;
        _aot_h2_headers_block($c, $sid, $frag, $hend);
    } else {
        $c['streams'][$sid]['hfrag'] = $frag;
    }
}
function _aot_h2_on_push_promise(&$c, $flags, $sid, $p) {
    if ($c['role'] !== 'client') { _aot_h2_conn_fail($c, 1, 'HTTP/2 PUSH_PROMISE from client'); return; }
    if (!$c['enablePush']) { _aot_h2_conn_fail($c, 1, 'HTTP/2 PUSH_PROMISE disabled'); return; }
    if ($sid === 0 || !isset($c['streams'][$sid]) || $c['streams'][$sid]['kind'] !== 'client') {
        _aot_h2_conn_fail($c, 1, 'HTTP/2 PUSH_PROMISE on invalid stream'); return;
    }
    $len = strlen($p);
    $pos = 0;
    $pad = 0;
    if (($flags & 0x08) !== 0) {
        if ($len < 1) { _aot_h2_conn_fail($c, 1, 'HTTP/2 bad PUSH_PROMISE padding'); return; }
        $pad = ord($p[0]);
        $pos = 1;
    }
    if ($pos + 4 + $pad > $len) { _aot_h2_conn_fail($c, 1, 'HTTP/2 truncated PUSH_PROMISE'); return; }
    $promised = ((ord($p[$pos]) & 0x7f) << 24) | (ord($p[$pos + 1]) << 16) | (ord($p[$pos + 2]) << 8) | ord($p[$pos + 3]);
    $pos += 4;
    if (($promised & 1) !== 0 || $promised === 0) { _aot_h2_conn_fail($c, 1, 'HTTP/2 PUSH_PROMISE odd stream id'); return; }
    if ($promised <= $c['lastPromiseSid'] || isset($c['streams'][$promised])) {
        _aot_h2_conn_fail($c, 1, 'HTTP/2 PUSH_PROMISE reused stream id'); return;
    }
    $frag = substr($p, $pos, $len - $pos - $pad);
    $c['pushParent'] = $sid;
    $c['pushEnd'] = $promised;
    if (($flags & 0x04) !== 0) {
        _aot_h2_finish_push_promise($c, $sid, $frag);
    } else {
        $c['pushFrag'] = $frag;
        $c['contKind'] = 'push';
        $c['expectCont'] = $sid;
    }
}
function _aot_h2_finish_push_promise(&$c, $parentSid, $block) {
    // Recover the promise stream id from the pending PUSH_PROMISE frame: it is
    // stored on the connection when the header block spans CONTINUATION frames,
    // and parsed from the sentinel entry otherwise.
    $promised = $c['pushEnd'];
    $dec = $c['dec'];
    $list = _aot_h2_decode_headers($block, $dec, $c['maxHeaderList']);
    $c['dec'] = $dec;
    $c['pushEnd'] = 0;
    if ($list === false) { _aot_h2_conn_fail($c, 9, 'HTTP/2 push header decode failed'); return; }
    if ($promised <= $c['lastPromiseSid'] || isset($c['streams'][$promised]) || ($promised & 1) !== 0 || $promised === 0) {
        _aot_h2_conn_fail($c, 1, 'HTTP/2 invalid pushed stream'); return;
    }
    $pseudo = [];
    $regular = [];
    $sawRegular = false;
    foreach ($list as $h) {
        $name = $h[0];
        if ($name === '' || strtolower($name) !== $name) { _aot_h2_conn_fail($c, 1, 'HTTP/2 invalid header name'); return; }
        if ($name[0] === ':') {
            if ($sawRegular) { _aot_h2_conn_fail($c, 1, 'HTTP/2 pseudo header after regular header'); return; }
            if (isset($pseudo[$name])) { _aot_h2_conn_fail($c, 1, 'HTTP/2 duplicate pseudo header'); return; }
            $pseudo[$name] = $h[1];
        } else {
            $sawRegular = true;
            $regular[] = [$name, $h[1]];
        }
    }
    if (!isset($pseudo[':method']) || !isset($pseudo[':scheme']) || !isset($pseudo[':path'])) {
        _aot_h2_conn_fail($c, 1, 'HTTP/2 invalid pushed request headers'); return;
    }
    $hs = [];
    foreach ($regular as $h) {
        $n = $h[0];
        if ($n === 'connection' || $n === 'keep-alive' || $n === 'proxy-connection' ||
            $n === 'transfer-encoding' || $n === 'upgrade') {
            _aot_h2_conn_fail($c, 1, 'HTTP/2 push connection-specific header'); return;
        }
        if (isset($hs[$n])) $hs[$n] = $hs[$n] . ', ' . $h[1];
        else $hs[$n] = $h[1];
    }
    $c['lastPromiseSid'] = $promised;
    $c['streams'][$promised] = _aot_h2_stream_new($promised, 'push');
    $c['streams'][$promised]['method'] = $pseudo[':method'];
    $c['streams'][$promised]['scheme'] = $pseudo[':scheme'];
    $c['streams'][$promised]['authority'] = isset($pseudo[':authority']) ? $pseudo[':authority'] : '';
    $c['streams'][$promised]['path'] = $pseudo[':path'];
    $c['streams'][$promised]['reqHeaders'] = $hs;
    $c['streams'][$promised]['push'] = true;
    $c['streams'][$promised]['pushParent'] = $parentSid;
    $c['streams'][$promised]['sendWindow'] = $c['peerInitialWindow'];
}
function _aot_h2_collect_pushes(&$c) {
    foreach ($c['streams'] as $sid => $s) {
        if (!isset($s['push']) || !$s['push'] || !$s['done'] || $s['pushNotified']) continue;
        $c['streams'][$sid]['pushNotified'] = true;
        if ($s['error'] !== '') continue;
        $entry = ['parent' => $s['pushParent'], 'id' => $sid, 'method' => $s['method'],
            'scheme' => $s['scheme'], 'authority' => $s['authority'], 'path' => $s['path'],
            'status' => $s['status'], 'headers' => $s['inHeaders'], 'body' => $s['inBody'],
            'trailers' => $s['trailers'], 'requestHeaders' => $s['reqHeaders']];
        $handler = $c['pushHandler'];
        if ($handler !== null) {
            $c['pushes'][] = $entry;
            $handler($entry);
            return;
        }
        $c['pushes'][] = $entry;
    }
}
function _aot_h2_has_active_push(&$c) {
    foreach ($c['streams'] as $sid => $s) {
        if (isset($s['push']) && $s['push'] && !$s['done']) return true;
    }
    return false;
}
function _aot_h2_pushes_for($c, $parentSid) {
    $out = [];
    $n = count($c['pushes']);
    for ($i = 0; $i < $n; $i++) {
        if ($c['pushes'][$i]['parent'] === $parentSid) $out[] = $c['pushes'][$i];
    }
    return $out;
}
function _aot_h2_queue_request(&$c, $sid) {
    if (!isset($c['streams'][$sid])) return;
    if ($c['streams'][$sid]['queued']) return;
    $c['streams'][$sid]['queued'] = true;
    $c['ready'][] = $sid;
}
function _aot_h2_headers_block(&$c, $sid, $block, $endStream) {
    $dec = $c['dec'];
    $list = _aot_h2_decode_headers($block, $dec, $c['maxHeaderList']);
    $c['dec'] = $dec;
    if ($list === false) { _aot_h2_conn_fail($c, 9, 'HTTP/2 header decode failed'); return; }
    $s = $c['streams'][$sid];
    $pseudo = [];
    $regular = [];
    $sawRegular = false;
    foreach ($list as $h) {
        $name = $h[0];
        if ($name === '' || strtolower($name) !== $name) {
            _aot_h2_conn_fail($c, 1, 'HTTP/2 invalid header name');
            return;
        }
        if ($name[0] === ':') {
            if ($sawRegular) { _aot_h2_conn_fail($c, 1, 'HTTP/2 pseudo header after regular header'); return; }
            if (isset($pseudo[$name])) { _aot_h2_conn_fail($c, 1, 'HTTP/2 duplicate pseudo header'); return; }
            $pseudo[$name] = $h[1];
        } else {
            $sawRegular = true;
            $regular[] = [$name, $h[1]];
        }
    }
    if ($c['role'] === 'client') {
        if (!isset($pseudo[':status'])) { _aot_h2_conn_fail($c, 1, 'HTTP/2 missing :status'); return; }
        $st = intval($pseudo[':status']);
        if ($st < 100 || $st > 999) { _aot_h2_conn_fail($c, 1, 'HTTP/2 invalid :status'); return; }
        if ($st >= 100 && $st < 200 && $st !== 101) {
            if ($endStream) { _aot_h2_conn_fail($c, 1, 'HTTP/2 1xx with END_STREAM'); return; }
            $c['streams'][$sid]['info'][] = ['status' => $st, 'headers' => $regular];
            return;
        }
        if ($s['headersDone']) {
            if (count($pseudo) > 0) { _aot_h2_conn_fail($c, 1, 'HTTP/2 trailers with pseudo headers'); return; }
            if (!$endStream) { _aot_h2_conn_fail($c, 1, 'HTTP/2 trailers without END_STREAM'); return; }
            $tr = $c['streams'][$sid]['trailers'];
            foreach ($regular as $h) {
                if (isset($tr[$h[0]])) $tr[$h[0]] = $tr[$h[0]] . ', ' . $h[1];
                else $tr[$h[0]] = $h[1];
            }
            $c['streams'][$sid]['trailers'] = $tr;
            $c['streams'][$sid]['recvEnd'] = true;
            $c['streams'][$sid]['done'] = true;
            $c['complete'][] = $sid;
            return;
        }
        $hs = $c['streams'][$sid]['inHeaders'];
        foreach ($regular as $h) {
            if (isset($hs[$h[0]])) $hs[$h[0]] = $hs[$h[0]] . ', ' . $h[1];
            else $hs[$h[0]] = $h[1];
        }
        $c['streams'][$sid]['inHeaders'] = $hs;
        $c['streams'][$sid]['status'] = $st;
        $c['streams'][$sid]['headersDone'] = true;
        // CONNECT 2xx keeps the tunnel stream open even if END_STREAM was set
        // only on informational headers; normal flows finish only on END_STREAM.
        if ($endStream && !$s['tunnel']) {
            $c['streams'][$sid]['recvEnd'] = true;
            $c['streams'][$sid]['done'] = true;
            $c['complete'][] = $sid;
        }
        return;
    }
    if ($s['headersDone']) {
        $hs = $c['streams'][$sid]['inHeaders'];
        foreach ($regular as $h) {
            if (isset($hs[$h[0]])) $hs[$h[0]] = $hs[$h[0]] . ', ' . $h[1];
            else $hs[$h[0]] = $h[1];
        }
        $c['streams'][$sid]['inHeaders'] = $hs;
        if ($endStream) {
            $c['streams'][$sid]['recvEnd'] = true;
            _aot_h2_queue_request($c, $sid);
        }
        return;
    }
    $reqMethod = isset($pseudo[':method']) ? $pseudo[':method'] : '';
    $isConnect = ($reqMethod === 'CONNECT');
    if ($isConnect) {
        if (!isset($pseudo[':authority']) || $pseudo[':authority'] === '' ||
            isset($pseudo[':scheme']) || isset($pseudo[':path'])) {
            _aot_h2_conn_fail($c, 1, 'HTTP/2 invalid CONNECT pseudo header');
            return;
        }
    } elseif (!isset($pseudo[':method']) || !isset($pseudo[':scheme']) || !isset($pseudo[':path'])) {
        _aot_h2_conn_fail($c, 1, 'HTTP/2 missing request pseudo header');
        return;
    }
    foreach ($regular as $h) {
        $n = $h[0];
        if ($n === 'connection' || $n === 'keep-alive' || $n === 'proxy-connection' ||
            $n === 'transfer-encoding' || $n === 'upgrade') {
            _aot_h2_conn_fail($c, 1, 'HTTP/2 connection-specific header');
            return;
        }
        if ($n === 'te' && strtolower($h[1]) !== 'trailers') {
            _aot_h2_conn_fail($c, 1, 'HTTP/2 invalid te header');
            return;
        }
    }
    $hs = [];
    foreach ($regular as $h) {
        if (isset($hs[$h[0]])) $hs[$h[0]] = $hs[$h[0]] . ', ' . $h[1];
        else $hs[$h[0]] = $h[1];
    }
    $c['streams'][$sid]['method'] = $reqMethod;
    $c['streams'][$sid]['scheme'] = isset($pseudo[':scheme']) ? $pseudo[':scheme'] : 'http';
    $c['streams'][$sid]['path'] = isset($pseudo[':path']) ? $pseudo[':path'] : '';
    $c['streams'][$sid]['authority'] = isset($pseudo[':authority']) ? $pseudo[':authority'] : '';
    $c['streams'][$sid]['inHeaders'] = $hs;
    $c['streams'][$sid]['headersDone'] = true;
    if ($isConnect) {
        $c['streams'][$sid]['tunnel'] = true;
    }
    if ($endStream) {
        $c['streams'][$sid]['recvEnd'] = true;
    }
    if ($endStream || $isConnect) {
        _aot_h2_queue_request($c, $sid);
    }
}
function _aot_h2_on_data(&$c, $flags, $sid, $p) {
    if ($sid === 0) { _aot_h2_conn_fail($c, 1, 'HTTP/2 DATA on stream 0'); return; }
    if (!isset($c['streams'][$sid])) {
        if ($c['role'] === 'server' && $sid > $c['lastPeerSid']) {
            _aot_h2_conn_fail($c, 1, 'HTTP/2 DATA on idle stream');
        } else {
            _aot_h2_conn_write($c, 3, 0, $sid, pack('N', 5));
        }
        return;
    }
    $s = $c['streams'][$sid];
    $len = strlen($p);
    $pos = 0;
    $pad = 0;
    if (($flags & 0x08) !== 0) {
        if ($len < 1) { _aot_h2_conn_fail($c, 1, 'HTTP/2 bad DATA padding'); return; }
        $pad = ord($p[0]);
        $pos = 1;
    }
    if ($pos + $pad > $len) { _aot_h2_conn_fail($c, 1, 'HTTP/2 DATA padding too long'); return; }
    $data = substr($p, $pos, $len - $pos - $pad);
    if ($len > 0) {
        _aot_h2_conn_write($c, 8, 0, 0, pack('N', $len));
        if (($flags & 0x01) === 0 && !$s['recvEnd']) _aot_h2_conn_write($c, 8, 0, $sid, pack('N', $len));
    }
    if ($s['recvEnd'] || $s['recvClosed']) {
        _aot_h2_conn_write($c, 3, 0, $sid, pack('N', 5));
        return;
    }
    if ($data !== '') $c['streams'][$sid]['inBody'] = $s['inBody'] . $data;
    if (($flags & 0x01) !== 0) {
        $c['streams'][$sid]['recvEnd'] = true;
        if ($c['role'] === 'server') {
            _aot_h2_queue_request($c, $sid);
        } else {
            $c['streams'][$sid]['done'] = true;
            $c['complete'][] = $sid;
        }
    }
}

// --- HTTP/2 client helpers --------------------------------------------------
function _aot_h2_conn_init_client(&$c) {
    if (!_aot_h2_conn_write_raw($c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")) {
        $c['error'] = 'HTTP/2 preface send failed';
        $c['closed'] = true;
        return false;
    }
    // SETTINGS: ENABLE_PUSH = 0 (or 1 when server push is requested)
    $settings = $c['enablePush'] ? "\x00\x02\x00\x00\x00\x01" : "\x00\x02\x00\x00\x00\x00";
    if (!_aot_h2_conn_write($c, 4, 0, 0, $settings)) {
        $c['error'] = 'HTTP/2 SETTINGS send failed';
        $c['closed'] = true;
        return false;
    }
    return true;
}
function _aot_h2_send_header_block(&$c, $sid, $block, $endStream) {
    $max = $c['peerMaxFrame'];
    if ($max < 16384) $max = 16384;
    if ($max > 16777215) $max = 16777215;
    $first = substr($block, 0, $max);
    $rest = substr($block, $max);
    $flags = ($endStream ? 1 : 0) | ($rest === '' ? 4 : 0);
    if (!_aot_h2_conn_write($c, 1, $flags, $sid, $first)) return false;
    while ($rest !== '') {
        $chunk = substr($rest, 0, $max);
        $rest = substr($rest, $max);
        if (!_aot_h2_conn_write($c, 9, $rest === '' ? 4 : 0, $sid, $chunk)) return false;
    }
    return true;
}
function _aot_h2_submit(&$c, $method, $authority, $path, $headers, $body, $scheme) {
    if ($c['closed'] || $c['error'] !== '' || $c['goaway']) return 0;
    $sid = $c['nextSid'];
    $c['nextSid'] = $sid + 2;
    $c['streams'][$sid] = _aot_h2_stream_new($sid, 'client');
    $c['streams'][$sid]['method'] = $method;
    $c['streams'][$sid]['scheme'] = $scheme;
    $c['streams'][$sid]['authority'] = $authority;
    $c['streams'][$sid]['path'] = $path;
    $c['streams'][$sid]['sendWindow'] = $c['peerInitialWindow'];
    $c['streams'][$sid]['outBody'] = $body;
    $list = [];
    $list[] = [':method', $method];
    $list[] = [':scheme', $scheme];
    $list[] = [':authority', $authority];
    $list[] = [':path', $path];
    foreach ($headers as $k => $v) {
        $name = strtolower(trim('' . $k));
        if ($name === '' || $name[0] === ':') continue;
        if ($name === 'host' || $name === 'connection' || $name === 'keep-alive' ||
            $name === 'proxy-connection' || $name === 'transfer-encoding' ||
            $name === 'upgrade' || $name === 'te' || $name === 'content-length') continue;
        $list[] = [$name, '' . $v];
    }
    if ($body !== '' || $method === 'POST' || $method === 'PUT' || $method === 'PATCH') {
        $list[] = ['content-length', '' . strlen($body)];
    }
    $enc = $c['enc'];
    $block = _aot_h2_encode_headers($list, $enc);
    $c['enc'] = $enc;
    $endStream = strlen($body) === 0;
    if ($endStream) $c['streams'][$sid]['sendEnd'] = true;
    if (!_aot_h2_send_header_block($c, $sid, $block, $endStream)) {
        $c['streams'][$sid]['error'] = 'HTTP/2 HEADERS send failed';
        $c['streams'][$sid]['done'] = true;
        return $sid;
    }
    return $sid;
}
function _aot_h2_submit_connect(&$c, $authority, $headers) {
    if ($c['closed'] || $c['error'] !== '' || $c['goaway']) return 0;
    $sid = $c['nextSid'];
    $c['nextSid'] = $sid + 2;
    $c['streams'][$sid] = _aot_h2_stream_new($sid, 'client');
    $c['streams'][$sid]['method'] = 'CONNECT';
    $c['streams'][$sid]['authority'] = $authority;
    $c['streams'][$sid]['tunnel'] = true;
    $c['streams'][$sid]['sendWindow'] = $c['peerInitialWindow'];
    $list = [[':method', 'CONNECT'], [':authority', $authority]];
    foreach ($headers as $k => $v) {
        $name = strtolower(trim('' . $k));
        if ($name === '' || $name[0] === ':') continue;
        if ($name === 'host' || $name === 'connection' || $name === 'keep-alive' ||
            $name === 'proxy-connection' || $name === 'transfer-encoding' ||
            $name === 'upgrade' || $name === 'te' || $name === 'content-length' ||
            $name === 'proxy-authorization') continue;
        $list[] = [$name, '' . $v];
    }
    $enc = $c['enc'];
    $block = _aot_h2_encode_headers($list, $enc);
    $c['enc'] = $enc;
    if (!_aot_h2_send_header_block($c, $sid, $block, false)) {
        $c['streams'][$sid]['error'] = 'HTTP/2 HEADERS send failed';
        $c['streams'][$sid]['done'] = true;
        return $sid;
    }
    return $sid;
}
function _aot_h2_submit_upgraded(&$c, $method, $authority, $path, $headers, $scheme) {
    $sid = 1;
    $c['nextSid'] = 3;
    $c['streams'][$sid] = _aot_h2_stream_new($sid, 'client');
    $c['streams'][$sid]['method'] = $method;
    $c['streams'][$sid]['scheme'] = $scheme;
    $c['streams'][$sid]['authority'] = $authority;
    $c['streams'][$sid]['path'] = $path;
    $c['streams'][$sid]['sendWindow'] = $c['peerInitialWindow'];
    $c['streams'][$sid]['sendEnd'] = true;
    $c['streams'][$sid]['sendClosed'] = true;
    // The HTTP/1.1 request was already sent, so response headers will not include
    // a duplicate content-length mismatch guard.
    return $sid;
}
function _aot_h2_flush_stream(&$c, $sid) {
    if (!isset($c['streams'][$sid])) return;
    $s = $c['streams'][$sid];
    if ($s['sendEnd'] || $s['sendClosed'] || $c['closed']) return;
    $total = strlen($s['outBody']);
    $off = $s['outOffset'];
    if ($off >= $total) {
        if (_aot_h2_conn_write($c, 0, 1, $sid, '')) $c['streams'][$sid]['sendEnd'] = true;
        return;
    }
    $win = $c['sendWindow'];
    if ($s['sendWindow'] < $win) $win = $s['sendWindow'];
    if ($c['peerMaxFrame'] < $win) $win = $c['peerMaxFrame'];
    if ($win <= 0) return;
    if ($win > $total - $off) $win = $total - $off;
    $chunk = substr($s['outBody'], $off, $win);
    $clen = strlen($chunk);
    $last = ($off + $clen >= $total);
    if (!_aot_h2_conn_write($c, 0, $last ? 1 : 0, $sid, $chunk)) {
        $c['streams'][$sid]['error'] = 'HTTP/2 DATA send failed';
        return;
    }
    $c['streams'][$sid]['outOffset'] = $off + $clen;
    $c['sendWindow'] = $c['sendWindow'] - $clen;
    $c['streams'][$sid]['sendWindow'] = $s['sendWindow'] - $clen;
    if ($last) $c['streams'][$sid]['sendEnd'] = true;
}
function _aot_h2_flush_all(&$c) {
    for ($pass = 0; $pass < 16; $pass++) {
        $before = 0;
        $after = 0;
        foreach ($c['streams'] as $sid => $s) {
            if ($s['kind'] !== $c['role'] || $s['sendEnd'] || $s['sendClosed']) continue;
            $before += $s['outOffset'];
        }
        foreach ($c['streams'] as $sid => $s) {
            if ($s['kind'] !== $c['role'] || $s['sendEnd'] || $s['sendClosed']) continue;
            _aot_h2_flush_stream($c, $sid);
        }
        foreach ($c['streams'] as $sid => $s) {
            if ($s['kind'] !== $c['role'] || $s['sendEnd'] || $s['sendClosed']) continue;
            $after += $s['outOffset'];
        }
        if ($after <= $before) break;
    }
}
function _aot_h2_conn_can_submit(&$c) {
    if ($c['closed'] || $c['error'] !== '' || $c['goaway']) return false;
    $active = 0;
    foreach ($c['streams'] as $sid => $s) {
        if ($s['kind'] === 'client' && !$s['done']) $active++;
    }
    return $active < $c['peerMaxConcurrent'];
}
function _aot_h2_client_wait(&$c, $sid, $timeoutMs) {
    $res = ['status' => 0, 'headers' => [], 'body' => '', 'error' => '', 'trailers' => [], 'pushes' => []];
    $deadline = __aot_monotonic_ms() + intval($timeoutMs);
    while (true) {
        $mainDone = isset($c['streams'][$sid]) && $c['streams'][$sid]['done'];
        if ($mainDone && !_aot_h2_has_active_push($c)) break;
        if ($c['error'] !== '') break;
        _aot_h2_flush_all($c);
        if (isset($c['streams'][$sid]) && ($c['streams'][$sid]['error'] !== '')) break;
        $now = __aot_monotonic_ms();
        if ($now >= $deadline) {
            if ($mainDone) break;
            $res['error'] = 'Read timed out';
            return $res;
        }
        $remain = $deadline - $now;
        $wait = $remain > 100 ? 100 : $remain;
        _aot_h2_pump($c, $wait);
        _aot_h2_collect_pushes($c);
    }
    _aot_h2_collect_pushes($c);
    if (isset($c['streams'][$sid])) {
        $s = $c['streams'][$sid];
        if ($s['error'] !== '') { $res['error'] = $s['error']; return $res; }
        if (!$s['done']) {
            $res['error'] = $c['error'] !== '' ? $c['error'] : 'HTTP/2 response incomplete';
            return $res;
        }
        $res['status'] = $s['status'];
        $res['headers'] = $s['inHeaders'];
        $res['body'] = $s['inBody'];
        $res['trailers'] = $s['trailers'];
        $res['pushes'] = _aot_h2_pushes_for($c, $sid);
        $res['error'] = '';
        return $res;
    }
    $res['error'] = $c['error'] !== '' ? $c['error'] : 'HTTP/2 request failed';
    return $res;
}
function _aot_h2_connect_wait(&$c, $sid, $timeoutMs) {
    $res = ['status' => 0, 'headers' => [], 'error' => ''];
    $deadline = __aot_monotonic_ms() + intval($timeoutMs);
    while (true) {
        if (!isset($c['streams'][$sid])) { $res['error'] = 'HTTP/2 CONNECT stream missing'; return $res; }
        $s = $c['streams'][$sid];
        if ($s['headersDone'] || $s['done']) break;
        if ($s['error'] !== '') { $res['error'] = $s['error']; return $res; }
        if ($c['error'] !== '') { $res['error'] = $c['error']; return $res; }
        if ($c['closed']) { $res['error'] = 'HTTP/2 connection closed'; return $res; }
        $now = __aot_monotonic_ms();
        if ($now >= $deadline) { $res['error'] = 'Read timed out'; return $res; }
        $remain = $deadline - $now;
        $wait = $remain > 100 ? 100 : $remain;
        _aot_h2_pump($c, $wait);
    }
    $s = $c['streams'][$sid];
    if ($s['error'] !== '') { $res['error'] = $s['error']; return $res; }
    if ($s['status'] < 200 || $s['status'] >= 300) {
        $res['status'] = $s['status'];
        $res['headers'] = $s['inHeaders'];
        $res['error'] = 'HTTP/2 CONNECT rejected with status ' . $s['status'];
        return $res;
    }
    $c['streams'][$sid]['tunnel'] = true;
    $res['status'] = $s['status'];
    $res['headers'] = $s['inHeaders'];
    return $res;
}
function _aot_h2_client_run(&$c, $method, $authority, $path, $headers, $body, $timeoutMs, $scheme) {
    $sid = _aot_h2_submit($c, $method, $authority, $path, $headers, $body, $scheme);
    if ($sid === 0) {
        return ['status' => 0, 'headers' => [], 'body' => '',
            'error' => $c['error'] !== '' ? $c['error'] : 'HTTP/2 request failed'];
    }
    return _aot_h2_client_wait($c, $sid, $timeoutMs);
}
function _aot_h2_settings_b64($enablePush = false) {
    $b = base64_encode($enablePush ? "\x00\x02\x00\x00\x00\x01" : "\x00\x02\x00\x00\x00\x00");
    $b = str_replace('+', '-', $b);
    $b = str_replace('/', '_', $b);
    $b = rtrim($b, '=');
    return $b;
}
function _aot_h2_request($sock, $method, $authority, $target, $headers, $body, $timeoutMs, $scheme = 'https', $pushHandler = null, $enablePush = false) {
    $c = _aot_h2_conn_new($sock, true, 'client');
    $c['enablePush'] = $enablePush ? true : false;
    $c['pushHandler'] = $pushHandler;
    if (!_aot_h2_conn_init_client($c)) {
        return ['status' => 0, 'headers' => [], 'body' => '', 'error' => $c['error'] !== '' ? $c['error'] : 'HTTP/2 init failed'];
    }
    return _aot_h2_client_run($c, $method, $authority, $target, $headers, $body, $timeoutMs, $scheme);
}
function _aot_h2_conn_close(&$c) {
    if ($c['closed']) return;
    if (!$c['goaway']) {
        $last = ($c['role'] === 'server') ? $c['lastPeerSid'] : 0;
        _aot_h2_conn_write($c, 7, 0, 0, pack('N', $last & 0x7fffffff) . pack('N', 0));
    }
    $c['closed'] = true;
    if ($c['tls']) {
        fclose($c['sock']);
    } else {
        if (is_object($c['sock'])) $c['sock']->close();
    }
}
function _aot_h2c_conn_open($u, $timeoutMs) {
    $resolved = _aot_sock_resolve_addr($u['host'], $u['port']);
    if ($resolved === false) {
        return ['conn' => null, 'error' => 'Could not connect to ' . $u['host'] . ':' . $u['port'] . ' (Could not resolve host)'];
    }
    $sock = Socket::create($resolved['family'], 1, 0);
    if ($sock === false) {
        return ['conn' => null, 'error' => 'Could not create socket: ' . socket_strerror(__aot_sock_last_error())];
    }
    $ok = $sock->connect($u['host'], $u['port']);
    if ($ok !== true) {
        $err = 'Could not connect to ' . $u['host'] . ':' . $u['port'] . ' (' . socket_strerror($sock->lastError()) . ')';
        $sock->close();
        return ['conn' => null, 'error' => $err];
    }
    $c = _aot_h2_conn_new($sock, false, 'client');
    if (!_aot_h2_conn_init_client($c)) {
        $err = $c['error'] !== '' ? $c['error'] : 'HTTP/2 init failed';
        $sock->close();
        return ['conn' => null, 'error' => $err];
    }
    return ['conn' => $c, 'error' => ''];
}
function _aot_h2c_request($u, $method, $headers, $body, $timeoutMs, $scheme = 'http', $pushHandler = null, $enablePush = false) {
    $o = _aot_h2c_conn_open($u, $timeoutMs);
    if ($o['error'] !== '') return ['status' => 0, 'headers' => [], 'body' => '', 'error' => $o['error'], 'pushes' => []];
    $c = $o['conn'];
    $c['enablePush'] = $enablePush ? true : false;
    $c['pushHandler'] = $pushHandler;
    // Re-send SETTINGS only when push was enabled after the connection handshake
    // (the initial client connection was opened with ENABLE_PUSH=0 above).
    if ($enablePush) _aot_h2_conn_write($c, 4, 0, 0, "\x00\x02\x00\x00\x00\x01");
    $authority = _aot_sock_url_host($u['host']);
    if ($u['port'] != 80) $authority .= ':' . $u['port'];
    $target = $u['path'];
    if ($u['query'] !== '') $target .= '?' . $u['query'];
    $res = _aot_h2_client_run($c, $method, $authority, $target, $headers, $body, $timeoutMs, $scheme);
    _aot_h2_conn_close($c);
    return $res;
}
function _aot_h2_multi_run(&$c, $items) {
    $n = count($items);
    $results = [];
    for ($i = 0; $i < $n; $i++) {
        $results[] = ['status' => 0, 'headers' => [], 'body' => '', 'error' => '', 'done' => false, 'pushes' => []];
        $items[$i]['sid'] = 0;
    }
    while (true) {
        $allDone = true;
        $now = __aot_monotonic_ms();
        $activeDeadline = 0;
        foreach ($items as $i => $it) {
            if ($results[$i]['done']) continue;
            if ($it['sid'] === 0) {
                if ($c['closed'] || $c['error'] !== '' || $c['goaway']) {
                    $results[$i]['error'] = $c['error'] !== '' ? $c['error'] : 'HTTP/2 connection closed';
                    $results[$i]['done'] = true;
                    continue;
                }
                if (_aot_h2_conn_can_submit($c)) {
                    $sid = _aot_h2_submit($c, $it['method'], $it['authority'], $it['path'], $it['headers'], $it['body'], $it['scheme']);
                    $items[$i]['sid'] = $sid;
                    if ($sid === 0) {
                        $results[$i]['error'] = $c['error'] !== '' ? $c['error'] : 'HTTP/2 request failed';
                        $results[$i]['done'] = true;
                        continue;
                    }
                }
            }
            $sid = $items[$i]['sid'];
            if ($sid > 0 && isset($c['streams'][$sid])) {
                $s = $c['streams'][$sid];
                if ($s['error'] !== '') {
                    $results[$i]['error'] = $s['error'];
                    $results[$i]['done'] = true;
                    continue;
                }
                if ($s['done']) {
                    $results[$i]['status'] = $s['status'];
                    $results[$i]['headers'] = $s['inHeaders'];
                    $results[$i]['body'] = $s['inBody'];
                    $results[$i]['trailers'] = $s['trailers'];
                    $results[$i]['error'] = '';
                    $results[$i]['done'] = true;
                    continue;
                }
            }
            $allDone = false;
            $dl = $it['deadline'];
            if ($activeDeadline === 0 || $dl < $activeDeadline) $activeDeadline = $dl;
            if ($now >= $dl) {
                $results[$i]['error'] = 'Read timed out';
                $results[$i]['done'] = true;
                if ($items[$i]['sid'] > 0 && isset($c['streams'][$items[$i]['sid']])) {
                    $c['streams'][$items[$i]['sid']]['error'] = 'Read timed out';
                    $c['streams'][$items[$i]['sid']]['done'] = true;
                    _aot_h2_conn_write($c, 3, 0, $items[$i]['sid'], pack('N', 8));
                }
            }
        }
        if ($allDone) break;
        _aot_h2_flush_all($c);
        $now = __aot_monotonic_ms();
        if ($activeDeadline > 0 && $now >= $activeDeadline) continue;
        $wait = 50;
        if ($activeDeadline > 0) {
            $rem = $activeDeadline - $now;
            if ($rem < $wait) $wait = $rem;
        }
        _aot_h2_pump($c, $wait);
        _aot_h2_collect_pushes($c);
        if ($c['closed'] && $c['error'] !== '') {
            foreach ($items as $i => $it) {
                if ($results[$i]['done']) continue;
                $results[$i]['error'] = $c['error'];
                $results[$i]['done'] = true;
            }
        }
    }
    _aot_h2_collect_pushes($c);
    for ($i = 0; $i < $n; $i++) {
        $psid = isset($items[$i]['sid']) ? $items[$i]['sid'] : 0;
        $results[$i]['pushes'] = $psid > 0 ? _aot_h2_pushes_for($c, $psid) : [];
        unset($results[$i]['done']);
    }
    return $results;
}

// --- HTTP/2 server helpers --------------------------------------------------
function _aot_h2_tunnel_write(&$c, $sid, $data, $end, $timeoutMs) {
    if (!isset($c['streams'][$sid])) return false;
    if ($data !== '' && !$end) {
        $c['streams'][$sid]['outBody'] = $c['streams'][$sid]['outBody'] . $data;
    } elseif ($data !== '' && $end) {
        $c['streams'][$sid]['outBody'] = $c['streams'][$sid]['outBody'] . $data;
    }
    $deadline = __aot_monotonic_ms() + intval($timeoutMs);
    while (true) {
        if ($c['closed'] || $c['error'] !== '') return false;
        if (!isset($c['streams'][$sid])) return false;
        $s = $c['streams'][$sid];
        if ($s['sendEnd'] || $s['sendClosed']) return !$end;
        $total = strlen($s['outBody']);
        $off = $s['outOffset'];
        if ($off >= $total) {
            $c['streams'][$sid]['outBody'] = '';
            $c['streams'][$sid]['outOffset'] = 0;
            if ($end) {
                if (!_aot_h2_conn_write($c, 0, 1, $sid, '')) return false;
                $c['streams'][$sid]['sendEnd'] = true;
                $c['streams'][$sid]['sendClosed'] = true;
            }
            return true;
        }
        $win = $c['sendWindow'];
        if ($s['sendWindow'] < $win) $win = $s['sendWindow'];
        if ($c['peerMaxFrame'] < $win) $win = $c['peerMaxFrame'];
        if ($win > 0) {
            $chunk = substr($s['outBody'], $off, $win);
            if (!_aot_h2_conn_write($c, 0, 0, $sid, $chunk)) return false;
            $clen = strlen($chunk);
            $c['sendWindow'] = $c['sendWindow'] - $clen;
            $c['streams'][$sid]['sendWindow'] = $s['sendWindow'] - $clen;
            $c['streams'][$sid]['outOffset'] = $off + $clen;
            continue;
        }
        $now = __aot_monotonic_ms();
        if ($now >= $deadline) return false;
        $wait = $deadline - $now;
        if ($wait > 50) $wait = 50;
        _aot_h2_pump($c, $wait);
    }
}
function _aot_h2_tunnel_read(&$c, $sid, $maxLen, $timeoutMs) {
    if ($maxLen < 1) $maxLen = 1;
    $deadline = __aot_monotonic_ms() + intval($timeoutMs);
    while (true) {
        if (!isset($c['streams'][$sid])) return '';
        $s = $c['streams'][$sid];
        if (strlen($s['inBody']) > 0) {
            if (strlen($s['inBody']) <= $maxLen) {
                $chunk = $s['inBody'];
                $c['streams'][$sid]['inBody'] = '';
                return $chunk;
            }
            $chunk = substr($s['inBody'], 0, $maxLen);
            $c['streams'][$sid]['inBody'] = substr($s['inBody'], $maxLen);
            return $chunk;
        }
        if ($s['recvEnd'] || $s['recvClosed']) return '';
        if ($c['closed'] || $c['error'] !== '') return '';
        $now = __aot_monotonic_ms();
        if ($now >= $deadline) return '';
        $remain = $deadline - $now;
        $wait = $remain > 50 ? 50 : $remain;
        _aot_h2_pump($c, $wait);
    }
}
function _aot_h2_server_push(&$c, $parentSid, $method, $path, $headers, $body, $status = 200) {
    if ($c['role'] !== 'server' || $c['closed'] || $c['error'] !== '' || $c['goaway']) return 0;
    if ($c['peerEnablePush'] !== 1) return 0;
    if (!isset($c['streams'][$parentSid])) return 0;
    $promised = $c['nextPushSid'];
    if ($promised > 0x7ffffffe) return 0;
    $c['nextPushSid'] = $promised + 2;
    $scheme = $c['streams'][$parentSid]['scheme'] !== '' ? $c['streams'][$parentSid]['scheme'] : 'http';
    $authority = $c['streams'][$parentSid]['authority'];
    if ($authority === '' && isset($c['streams'][$parentSid]['inHeaders']['host'])) {
        $authority = $c['streams'][$parentSid]['inHeaders']['host'];
    }
    $list = [[':method', strtoupper($method)], [':scheme', $scheme],
        [':authority', $authority], [':path', $path]];
    foreach ($headers as $k => $v) {
        $name = strtolower(trim('' . $k));
        if ($name === '' || $name[0] === ':') continue;
        if ($name === 'connection' || $name === 'keep-alive' || $name === 'proxy-connection' ||
            $name === 'transfer-encoding' || $name === 'upgrade' || $name === 'te' ||
            $name === 'content-length' || $name === 'host') continue;
        $list[] = [$name, '' . $v];
    }
    $enc = $c['enc'];
    $block = _aot_h2_encode_headers($list, $enc);
    $c['enc'] = $enc;
    $payload = pack('N', $promised & 0x7fffffff) . $block;
    if (!_aot_h2_conn_write($c, 5, 4, $parentSid, $payload)) return 0;
    $c['streams'][$promised] = _aot_h2_stream_new($promised, 'push');
    $c['streams'][$promised]['method'] = strtoupper($method);
    $c['streams'][$promised]['scheme'] = $scheme;
    $c['streams'][$promised]['authority'] = $authority;
    $c['streams'][$promised]['path'] = $path;
    $c['streams'][$promised]['push'] = true;
    $c['streams'][$promised]['pushParent'] = $parentSid;
    $c['streams'][$promised]['headersDone'] = true;
    $c['streams'][$promised]['sendWindow'] = $c['peerInitialWindow'];
    $c['pendingPushes'][] = ['sid' => $promised, 'status' => intval($status),
        'headers' => $headers, 'body' => '' . $body];
    return $promised;
}
function _aot_h2_server_push_send_pending(&$c, $timeoutMs) {
    $sent = 0;
    while (count($c['pendingPushes']) > 0) {
        $p = array_shift($c['pendingPushes']);
        if (_aot_h2_server_respond($c, $p['sid'], $p['status'], $p['body'], $p['headers'], $timeoutMs)) {
            $sent++;
        } else {
            break;
        }
    }
    return $sent;
}
function _aot_h2_server_init(&$c) {
    return _aot_h2_conn_write($c, 4, 0, 0, '');
}
function _aot_h2_server_respond(&$c, $sid, $status, $body, $headers, $timeoutMs) {
    if (!isset($c['streams'][$sid])) return false;
    $s = $c['streams'][$sid];
    if ($s['sendEnd'] || $s['sendClosed']) return false;
    $status = intval($status);
    $list = [[':status', '' . $status]];
    foreach ($headers as $k => $v) {
        $name = strtolower(trim('' . $k));
        if ($name === '' || $name[0] === ':') continue;
        if ($name === 'connection' || $name === 'keep-alive' || $name === 'proxy-connection' ||
            $name === 'transfer-encoding' || $name === 'upgrade' || $name === 'te' ||
            $name === 'content-length') continue;
        $list[] = [$name, '' . $v];
    }
    if ($s['tunnel'] && $status >= 200 && $status < 300) {
        $enc = $c['enc'];
        $block = _aot_h2_encode_headers($list, $enc);
        $c['enc'] = $enc;
        $c['streams'][$sid]['tunnel'] = true;
        $c['streams'][$sid]['responded'] = true;
        return _aot_h2_send_header_block($c, $sid, $block, false);
    }
    if ($status !== 204 && $status !== 304) $list[] = ['content-length', '' . strlen($body)];
    $sendBody = $body;
    if ($s['method'] === 'HEAD') $sendBody = '';
    if ($status === 204 || $status === 304) $sendBody = '';
    $enc = $c['enc'];
    $block = _aot_h2_encode_headers($list, $enc);
    $c['enc'] = $enc;
    $endStream = strlen($sendBody) === 0;
    $c['streams'][$sid]['outBody'] = $sendBody;
    $c['streams'][$sid]['outOffset'] = 0;
    $c['streams'][$sid]['sendEnd'] = $endStream;
    if (!_aot_h2_send_header_block($c, $sid, $block, $endStream)) return false;
    $deadline = __aot_monotonic_ms() + intval($timeoutMs);
    while (true) {
        if (!isset($c['streams'][$sid])) return false;
        if ($c['streams'][$sid]['sendEnd']) break;
        if ($c['closed'] || $c['error'] !== '') return false;
        _aot_h2_flush_stream($c, $sid);
        if ($c['streams'][$sid]['sendEnd']) break;
        $now = __aot_monotonic_ms();
        if ($now >= $deadline) return false;
        $remain = $deadline - $now;
        _aot_h2_pump($c, $remain > 100 ? 100 : $remain);
    }
    $c['streams'][$sid]['sendClosed'] = true;
    return true;
}
function _aot_h2_server_sniff($sock, $timeoutMs) {
    $pre = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    $buf = '';
    $deadline = __aot_monotonic_ms() + intval($timeoutMs);
    while (strlen($buf) < 24) {
        if ($buf !== substr($pre, 0, strlen($buf))) return ['proto' => 'http1', 'buf' => $buf];
        $now = __aot_monotonic_ms();
        $remain = $deadline - $now;
        if ($remain < 0) $remain = 0;
        $r = $sock->poll($remain);
        if ($r !== 1) break;
        $ch = $sock->recv(1);
        if ($ch === false || strlen($ch) === 0) break;
        $buf .= $ch;
    }
    if ($buf === $pre) return ['proto' => 'h2', 'buf' => ''];
    return ['proto' => 'http1', 'buf' => $buf];
}
class HttpTunnel {
    public $mode = '';
    public $conn = null;
    public $sid = 0;
    public $h1Sock = 0;
    public $h1Tls = false;
    public $timeoutMs = 5000;
    public $status = 0;
    public $headers = [];
    public $error = '';
    public $eof = false;
    public $closed = false;
    public $prebuf = '';

    function write($data) {
        if ($this->closed) return false;
        if ($this->mode === 'h2') {
            $c = $this->conn;
            $ok = _aot_h2_tunnel_write($c, $this->sid, '' . $data, false, $this->timeoutMs);
            $this->conn = $c;
            return $ok;
        }
        if ($this->mode === 'h1') return _aot_http_send($this->h1Sock, $this->h1Tls, '' . $data);
        return false;
    }

    function read($maxLen = 65536, $timeoutMs = 0) {
        if ($this->closed) return '';
        $wait = $timeoutMs > 0 ? intval($timeoutMs) : $this->timeoutMs;
        if ($this->mode === 'h2') {
            $c = $this->conn;
            $data = _aot_h2_tunnel_read($c, $this->sid, intval($maxLen), $wait);
            $this->conn = $c;
            if ($data === '') {
                if (!isset($c['streams'][$this->sid]) || $c['closed'] ||
                    $c['streams'][$this->sid]['recvEnd'] || $c['streams'][$this->sid]['recvClosed']) {
                    $this->eof = true;
                }
            }
            return $data;
        }
        if ($this->mode === 'h1') {
            if ($this->prebuf !== '') {
                $out = substr($this->prebuf, 0, intval($maxLen));
                $this->prebuf = substr($this->prebuf, strlen($out));
                return $out;
            }
            $deadline = __aot_monotonic_ms() + $wait;
            while (true) {
                $now = __aot_monotonic_ms();
                if ($now >= $deadline) return '';
                $remain = $deadline - $now;
                $ready = _aot_http_ready($this->h1Sock, $this->h1Tls, $remain > 100 ? 100 : $remain);
                if ($ready !== 1) continue;
                $chunk = _aot_http_recv($this->h1Sock, $this->h1Tls, intval($maxLen));
                if ($chunk === false || strlen($chunk) === 0) { $this->eof = true; return ''; }
                return $chunk;
            }
        }
        return '';
    }

    function close() {
        if ($this->closed) return true;
        $this->closed = true;
        if ($this->mode === 'h2' && $this->conn !== null) {
            $c = $this->conn;
            if (!isset($c['streams'][$this->sid]) || !$c['streams'][$this->sid]['sendEnd']) {
                _aot_h2_tunnel_write($c, $this->sid, '', true, 500);
            }
            _aot_h2_conn_close($c);
            $this->conn = $c;
            return true;
        }
        if ($this->mode === 'h1') {
            _aot_http_close($this->h1Sock, $this->h1Tls);
            return true;
        }
        return false;
    }
}
class Http {
    static function parseUrl($url) {
        $scheme = 'http';
        $rest = $url;
        $p = strpos($url, '://');
        if ($p !== false) {
            $scheme = strtolower(substr($url, 0, $p));
            $rest = substr($url, $p + 3);
        }
        $path = '/';
        $slash = strpos($rest, '/');
        if ($slash !== false) {
            $path = substr($rest, $slash);
            $rest = substr($rest, 0, $slash);
        }
        $user = '';
        $pass = '';
        $at = strrpos($rest, '@');
        if ($at !== false) {
            $auth = substr($rest, 0, $at);
            $rest = substr($rest, $at + 1);
            $colon = strpos($auth, ':');
            if ($colon !== false) {
                $user = substr($auth, 0, $colon);
                $pass = substr($auth, $colon + 1);
            } else {
                $user = $auth;
            }
        }
        $host = $rest;
        $port = $scheme === 'https' ? 443 : 80;
        if (strlen($host) > 0 && $host[0] === '[') {
            $end = strpos($host, ']');
            if ($end !== false) {
                $hostPart = $host;
                $host = substr($hostPart, 1, $end - 1);
                if ($end + 1 < strlen($hostPart) && $hostPart[$end + 1] === ':') {
                    $port = intval(substr($hostPart, $end + 2));
                }
            }
        } else {
            $colon = strrpos($host, ':');
            if ($colon !== false) {
                $port = intval(substr($host, $colon + 1));
                $host = substr($host, 0, $colon);
            }
        }
        $query = '';
        $q = strpos($path, '?');
        if ($q !== false) {
            $query = substr($path, $q + 1);
            $path = substr($path, 0, $q);
        }
        if ($path === '') $path = '/';
        return [
            'scheme' => $scheme, 'host' => $host, 'port' => $port,
            'path' => $path, 'query' => $query, 'user' => $user, 'pass' => $pass,
        ];
    }

    static function statusText($code) {
        $map = [
            100 => 'Continue', 101 => 'Switching Protocols',
            200 => 'OK', 201 => 'Created', 202 => 'Accepted', 204 => 'No Content',
            206 => 'Partial Content', 301 => 'Moved Permanently', 302 => 'Found',
            303 => 'See Other', 304 => 'Not Modified', 307 => 'Temporary Redirect',
            308 => 'Permanent Redirect', 400 => 'Bad Request', 401 => 'Unauthorized',
            403 => 'Forbidden', 404 => 'Not Found', 405 => 'Method Not Allowed',
            408 => 'Request Timeout', 409 => 'Conflict', 411 => 'Length Required',
            413 => 'Payload Too Large', 414 => 'URI Too Long',
            415 => 'Unsupported Media Type', 418 => "I'm a teapot",
            422 => 'Unprocessable Entity', 429 => 'Too Many Requests',
            500 => 'Internal Server Error', 501 => 'Not Implemented',
            502 => 'Bad Gateway', 503 => 'Service Unavailable', 504 => 'Gateway Timeout',
        ];
        if (isset($map[$code])) return $map[$code];
        return 'Unknown';
    }

    static function request($method, $url, $headers = [], $body = '', $options = []) {
        $result = [
            'status' => 0, 'reason' => '', 'headers' => [], 'body' => '',
            'headerSize' => 0, 'effectiveUrl' => $url, 'error' => '',
            'httpVersion' => '1.1', 'trailers' => [],
        ];
        $maxRedirects = 5;
        if (isset($options['maxRedirects'])) $maxRedirects = intval($options['maxRedirects']);
        $timeoutMs = 5000;
        if (isset($options['timeoutMs'])) $timeoutMs = intval($options['timeoutMs']);
        $result['pushes'] = [];
        $pushOpt = isset($options['push']) ? $options['push'] : null;
        $pushEnable = false;
        $pushHandler = null;
        if ($pushOpt !== null && $pushOpt !== false && $pushOpt !== 0 && $pushOpt !== '0' && $pushOpt !== '') {
            $pushEnable = true;
            if (is_callable($pushOpt)) $pushHandler = $pushOpt;
        }
        $h3mode = isset($options['http3']) && $options['http3'];
        if (isset($options['http2']) && ($options['http2'] === 'http3' || $options['http2'] === 'h3')) $h3mode = true;
        $h2mode = 'tls';
        if (isset($options['http2'])) {
            $hv = $options['http2'];
            if ($hv === false || $hv === 0 || $hv === '0' || $hv === 'off' || $hv === 'none') $h2mode = 'none';
            elseif ($hv === 'prior' || $hv === 'h2c' || $hv === 'prior_knowledge') $h2mode = 'prior';
            elseif ($hv === 'upgrade') $h2mode = 'upgrade';
            elseif ($hv === 'auto') $h2mode = 'auto';
            else $h2mode = $hv ? 'tls' : 'none';
        }
        $curUrl = $url;
        $curMethod = strtoupper($method);
        $curBody = $body;
        for ($redirect = 0; $redirect <= $maxRedirects; $redirect = $redirect + 1) {
            $u = Http::parseUrl($curUrl);
            if ($u['scheme'] !== 'http' && $u['scheme'] !== 'https') {
                $result['error'] = 'Unsupported URL scheme: ' . $u['scheme'];
                return $result;
            }
            $tls = ($u['scheme'] === 'https');
            $authority = _aot_sock_url_host($u['host']) . ':' . $u['port'];
            $target = $u['path'];
            if ($u['query'] !== '') $target .= '?' . $u['query'];
            $reqHeaders = $headers;
            if ($u['user'] !== '') $reqHeaders['Authorization'] = 'Basic ' . base64_encode($u['user'] . ':' . $u['pass']);
            if ($h3mode) {
                $h3res = _aot_h3_request($u, $curMethod, $reqHeaders, $curBody, $timeoutMs, $options);
                if ($h3res['error'] !== '') { $result['error'] = $h3res['error']; return $result; }
                return $h3res;
            }
            $status = 0;
            $reason = '';
            $respHeaders = [];
            $respBody = '';
            $trailers = [];
            $sep = 0;
            $usedH2 = false;
            if (!$tls && $h2mode === 'prior') {
                $h2res = _aot_h2c_request($u, $curMethod, $reqHeaders, $curBody, $timeoutMs, $u['scheme'], $pushHandler, $pushEnable);
                if ($h2res['error'] !== '') { $result['error'] = $h2res['error']; return $result; }
                $status = $h2res['status'];
                $reason = Http::statusText($status);
                $respHeaders = $h2res['headers'];
                $respBody = $h2res['body'];
                $trailers = isset($h2res['trailers']) ? $h2res['trailers'] : [];
                $result['pushes'] = isset($h2res['pushes']) ? $h2res['pushes'] : [];
                $sep = -4;
                $usedH2 = true;
                $result['httpVersion'] = '2.0';
            } else {
                $openOpts = $options;
                if ($h2mode === 'none') $openOpts['http2'] = false;
                elseif ($h2mode === 'prior') $openOpts['http2'] = 'prior';
                elseif ($h2mode === 'upgrade' || $h2mode === 'auto') $openOpts['http2'] = true;
                $opened = _aot_http_open($u, $timeoutMs, $openOpts);
                if ($opened['error'] !== '') {
                    $result['error'] = $opened['error'];
                    return $result;
                }
                $sock = $opened['handle'] !== 0 ? $opened['handle'] : $opened['fd'];
                if ($tls && $h2mode === 'prior' && (!isset($opened['alpn']) || $opened['alpn'] !== 'h2')) {
                    _aot_http_close($sock, $tls);
                    $result['error'] = 'HTTP/2 prior knowledge requires h2 ALPN';
                    return $result;
                }
                if (isset($opened['alpn']) && $opened['alpn'] === 'h2' && $h2mode !== 'none') {
                    $h2res = _aot_h2_request($opened['handle'], $curMethod, $authority, $target, $reqHeaders, $curBody, $timeoutMs, $u['scheme'], $pushHandler, $pushEnable);
                    _aot_http_close($sock, $tls);
                    if ($h2res['error'] !== '') { $result['error'] = $h2res['error']; return $result; }
                    $status = $h2res['status'];
                    $reason = Http::statusText($status);
                    $respHeaders = $h2res['headers'];
                    $respBody = $h2res['body'];
                    $trailers = isset($h2res['trailers']) ? $h2res['trailers'] : [];
                    $result['pushes'] = isset($h2res['pushes']) ? $h2res['pushes'] : [];
                    $sep = -4;
                    $usedH2 = true;
                    $result['httpVersion'] = '2.0';
                } else {
                    $upgrading = (!$tls && ($h2mode === 'upgrade' || $h2mode === 'auto'));
                    $req = $curMethod . ' ' . $target . " HTTP/1.1\r\n";
                    $req .= 'Host: ' . _aot_sock_url_host($u['host']) . ':' . $u['port'] . "\r\n";
                    if ($upgrading) {
                        $req .= "Connection: Upgrade, HTTP2-Settings\r\n";
                        $req .= "Upgrade: h2c\r\n";
                        $req .= 'HTTP2-Settings: ' . _aot_h2_settings_b64() . "\r\n";
                    } else {
                        $req .= "Connection: close\r\n";
                    }
                    $hasUserAgent = false;
                    foreach ($reqHeaders as $k => $v) {
                        $lk = strtolower('' . $k);
                        if ($upgrading && ($lk === 'connection' || $lk === 'upgrade' || $lk === 'http2-settings')) continue;
                        if ($lk === 'user-agent') $hasUserAgent = true;
                        $req .= $k . ': ' . $v . "\r\n";
                    }
                    if (!$hasUserAgent) $req .= "User-Agent: aot-http/1.0\r\n";
                    if (strlen($curBody) > 0 || $curMethod === 'POST' || $curMethod === 'PUT' || $curMethod === 'PATCH') {
                        $req .= 'Content-Length: ' . strlen($curBody) . "\r\n";
                    }
                    $req .= "\r\n" . $curBody;
                    $sendFailed = !_aot_http_send($sock, $tls, $req);
                    if ($sendFailed) {
                        $result['error'] = 'Send failed';
                        _aot_http_close($sock, $tls);
                        return $result;
                    }
                    // Read headers byte-wise (small) until CRLFCRLF
                    $head = '';
                    $headerLimit = 65536;
                    $eof = false;
                    while (strlen($head) < $headerLimit) {
                        $ready = _aot_http_ready($sock, $tls, $timeoutMs);
                        if ($ready !== 1) {
                            $result['error'] = $ready === 0 ? 'Read timed out' : 'Poll failed';
                            _aot_http_close($sock, $tls);
                            return $result;
                        }
                        $chunk = _aot_http_recv($sock, $tls, 1);
                        if ($chunk === false || strlen($chunk) === 0) { $eof = true; break; }
                        $head .= $chunk;
                        if (strlen($head) >= 4 && substr($head, -4) === "\r\n\r\n") break;
                    }
                    $sep = strpos($head, "\r\n\r\n");
                    if ($sep === false) {
                        $result['error'] = 'Malformed HTTP response';
                        _aot_http_close($sock, $tls);
                        return $result;
                    }
                    $headLines = explode("\r\n", substr($head, 0, $sep));
                    $statusLine = $headLines[0];
                    $sp1 = strpos($statusLine, ' ');
                    if ($sp1 !== false) {
                        $sp2 = strpos($statusLine, ' ', $sp1 + 1);
                        if ($sp2 !== false) {
                            $status = intval(substr($statusLine, $sp1 + 1, $sp2 - $sp1 - 1));
                            $reason = substr($statusLine, $sp2 + 1);
                        } else {
                            $status = intval(substr($statusLine, $sp1 + 1));
                        }
                    }
                    $respHeaders = [];
                    for ($i = 1; $i < count($headLines); $i = $i + 1) {
                        $line = $headLines[$i];
                        $colon = strpos($line, ':');
                        if ($colon !== false) {
                            $hk = strtolower(trim(substr($line, 0, $colon)));
                            $hv = trim(substr($line, $colon + 1));
                            $respHeaders[$hk] = $hv;
                        }
                    }
                    if ($upgrading && $status === 101) {
                        $sockObj = new Socket($sock);
                        $c = _aot_h2_conn_new($sockObj, false, 'client');
                        $c['enablePush'] = $pushEnable ? true : false;
                        $c['pushHandler'] = $pushHandler;
                        if (!_aot_h2_conn_init_client($c)) {
                            $sockObj->close();
                            $result['error'] = $c['error'] !== '' ? $c['error'] : 'HTTP/2 upgrade failed';
                            return $result;
                        }
                        $sid = _aot_h2_submit_upgraded($c, $curMethod, $authority, $target, $reqHeaders, $u['scheme']);
                        $h2res = _aot_h2_client_wait($c, $sid, $timeoutMs);
                        _aot_h2_conn_close($c);
                        if ($h2res['error'] !== '') { $result['error'] = $h2res['error']; return $result; }
                        $status = $h2res['status'];
                        $reason = Http::statusText($status);
                        $respHeaders = $h2res['headers'];
                        $respBody = $h2res['body'];
                        $trailers = isset($h2res['trailers']) ? $h2res['trailers'] : [];
                        $result['pushes'] = isset($h2res['pushes']) ? $h2res['pushes'] : [];
                        $sep = -4;
                        $usedH2 = true;
                        $result['httpVersion'] = '2.0';
                    } else {
                        $rawBody = '';
                        $chunked = isset($respHeaders['transfer-encoding']) &&
                            strpos(strtolower($respHeaders['transfer-encoding']), 'chunked') !== false;
                        if ($chunked) {
                            // Read full body until EOF then decode chunk framing
                            while (true) {
                                $ready = _aot_http_ready($sock, $tls, $timeoutMs);
                                if ($ready !== 1) break;
                                $chunk = _aot_http_recv($sock, $tls, 8192);
                                if ($chunk === false || strlen($chunk) === 0) break;
                                $rawBody .= $chunk;
                            }
                            $decoded = '';
                            $pos = 0;
                            while ($pos < strlen($rawBody)) {
                                $crlf = strpos($rawBody, "\r\n", $pos);
                                if ($crlf === false) break;
                                $sizeHex = trim(substr($rawBody, $pos, $crlf - $pos));
                                $semi = strpos($sizeHex, ';');
                                if ($semi !== false) $sizeHex = substr($sizeHex, 0, $semi);
                                $size = _aot_hex_int($sizeHex);
                                $pos = $crlf + 2;
                                if ($size === 0) break;
                                if ($pos + $size > strlen($rawBody)) break;
                                $decoded .= substr($rawBody, $pos, $size);
                                $pos = $pos + $size + 2;
                            }
                            $respBody = $decoded;
                        } elseif (isset($respHeaders['content-length'])) {
                            $need = intval($respHeaders['content-length']);
                            while (strlen($rawBody) < $need) {
                                $ready = _aot_http_ready($sock, $tls, $timeoutMs);
                                if ($ready !== 1) break;
                                $chunk = _aot_http_recv($sock, $tls, $need - strlen($rawBody));
                                if ($chunk === false || strlen($chunk) === 0) break;
                                $rawBody .= $chunk;
                            }
                            $respBody = $rawBody;
                        } else {
                            while (true) {
                                $ready = _aot_http_ready($sock, $tls, $timeoutMs);
                                if ($ready !== 1) break;
                                $chunk = _aot_http_recv($sock, $tls, 8192);
                                if ($chunk === false || strlen($chunk) === 0) break;
                                $rawBody .= $chunk;
                            }
                            $respBody = $rawBody;
                        }
                        _aot_http_close($sock, $tls);
                    }
                }
            }
            $result['status'] = $status;
            $result['reason'] = $reason;
            $result['headers'] = $respHeaders;
            $result['body'] = $respBody;
            $result['headerSize'] = $sep + 4;
            $result['effectiveUrl'] = $curUrl;
            $result['trailers'] = $trailers;
            $result['error'] = '';
            $follow = isset($options['followLocation']) ? $options['followLocation'] : false;
            if ($follow && ($status === 301 || $status === 302 || $status === 303 || $status === 307 || $status === 308)
                && isset($respHeaders['location'])) {
                $loc = $respHeaders['location'];
                if (strncmp($loc, 'http://', 7) !== 0 && strncmp($loc, 'https://', 8) !== 0) {
                    $base = Http::parseUrl($curUrl);
                    $origin = $base['scheme'] . '://' . $base['host'] . ':' . $base['port'];
                    if (strncmp($loc, '/', 1) === 0) {
                        $loc = $origin . $loc;
                    } else {
                        $loc = $origin . $base['path'] . $loc;
                    }
                }
                $curUrl = $loc;
                if ($status === 303) { $curMethod = 'GET'; $curBody = ''; }
                continue;
            }
            return $result;
        }
        $result['error'] = 'Too many redirects';
        return $result;
    }

    /**
     * Perform several HTTP requests, multiplexing same-origin requests over a
     * single HTTP/2 connection when the server supports it.
     * Each item: ['method'=>, 'url'=>, 'headers'=>[], 'body'=>'', 'options'=>[]].
     */
    static function connect($url, $options = []) {
        $timeoutMs = 5000;
        if (isset($options['timeoutMs'])) $timeoutMs = intval($options['timeoutMs']);
        $u = Http::parseUrl($url);
        $tunnel = new HttpTunnel();
        $tunnel->timeoutMs = $timeoutMs;
        if ($u['scheme'] !== 'http' && $u['scheme'] !== 'https') {
            $tunnel->error = 'Unsupported URL scheme: ' . $u['scheme'];
            return $tunnel;
        }
        $target = isset($options['target']) ? '' . $options['target'] : '';
        if ($target === '') $target = _aot_sock_url_host($u['host']) . ':' . $u['port'];
        $headers = isset($options['headers']) && is_array($options['headers']) ? $options['headers'] : [];
        $h2opt = isset($options['http2']) ? $options['http2'] : true;
        $useH2 = !($h2opt === false || $h2opt === 0 || $h2opt === '0' || $h2opt === 'none' || $h2opt === 'http1');
        $tls = ($u['scheme'] === 'https');
        if ($useH2) {
            if ($tls) {
                $openOpts = $options;
                $openOpts['http2'] = true;
                $opened = _aot_http_open($u, $timeoutMs, $openOpts);
                if ($opened['error'] !== '') { $tunnel->error = $opened['error']; return $tunnel; }
                if (!isset($opened['alpn']) || $opened['alpn'] !== 'h2') {
                    _aot_http_close($opened['handle'], true);
                    $tunnel->error = 'HTTP/2 CONNECT requires h2 ALPN';
                    return $tunnel;
                }
                $sock = $opened['handle'];
                $c = _aot_h2_conn_new($sock, true, 'client');
                if (!_aot_h2_conn_init_client($c)) {
                    _aot_http_close($sock, true);
                    $tunnel->error = $c['error'] !== '' ? $c['error'] : 'HTTP/2 init failed';
                    return $tunnel;
                }
            } else {
                $u2 = $u;
                $o = _aot_h2c_conn_open($u2, $timeoutMs);
                if ($o['error'] !== '') { $tunnel->error = $o['error']; return $tunnel; }
                $c = $o['conn'];
            }
            $sid = _aot_h2_submit_connect($c, $target, $headers);
            if ($sid === 0) {
                $emsg = $c['error'] !== '' ? $c['error'] : 'CONNECT failed';
                _aot_h2_conn_close($c);
                $tunnel->error = $emsg;
                return $tunnel;
            }
            $res = _aot_h2_connect_wait($c, $sid, $timeoutMs);
            if ($res['error'] !== '') {
                if ($res['status'] > 0) { $tunnel->status = $res['status']; $tunnel->headers = $res['headers']; }
                $tunnel->error = $res['error'];
                _aot_h2_conn_close($c);
                return $tunnel;
            }
            $tunnel->conn = $c;
            $tunnel->sid = $sid;
            $tunnel->status = $res['status'];
            $tunnel->headers = $res['headers'];
            $tunnel->mode = 'h2';
            return $tunnel;
        }
        $openOpts = $options;
        $openOpts['http2'] = false;
        $opened = _aot_http_open($u, $timeoutMs, $openOpts);
        if ($opened['error'] !== '') { $tunnel->error = $opened['error']; return $tunnel; }
        $sock = $opened['handle'] !== 0 ? $opened['handle'] : $opened['fd'];
        $req = 'CONNECT ' . $target . " HTTP/1.1\r\nHost: " . $target . "\r\n";
        foreach ($headers as $k => $v) {
            $lk = strtolower('' . $k);
            if ($lk === 'host' || $lk === 'connection' || $lk === 'content-length') continue;
            $req .= $k . ': ' . $v . "\r\n";
        }
        $req .= "\r\n";
        if (!_aot_http_send($sock, $tls, $req)) {
            _aot_http_close($sock, $tls);
            $tunnel->error = 'CONNECT send failed';
            return $tunnel;
        }
        $head = '';
        $deadline = __aot_monotonic_ms() + $timeoutMs;
        while (strpos($head, "\r\n\r\n") === false && strlen($head) < 65536) {
            $now = __aot_monotonic_ms();
            if ($now >= $deadline) break;
            $ready = _aot_http_ready($sock, $tls, $deadline - $now);
            if ($ready !== 1) break;
            $chunk = _aot_http_recv($sock, $tls, 1);
            if ($chunk === false || strlen($chunk) === 0) break;
            $head .= $chunk;
        }
        $sep = strpos($head, "\r\n\r\n");
        if ($sep === false) {
            _aot_http_close($sock, $tls);
            $tunnel->error = 'Malformed CONNECT response';
            return $tunnel;
        }
        $lines = explode("\r\n", substr($head, 0, $sep));
        $sp1 = strpos($lines[0], ' ');
        $status = $sp1 !== false ? intval(substr($lines[0], $sp1 + 1)) : 0;
        $rh = [];
        for ($i = 1; $i < count($lines); $i++) {
            $colon = strpos($lines[$i], ':');
            if ($colon !== false) $rh[strtolower(trim(substr($lines[$i], 0, $colon)))] = trim(substr($lines[$i], $colon + 1));
        }
        if ($status < 200 || $status >= 300) {
            _aot_http_close($sock, $tls);
            $tunnel->status = $status;
            $tunnel->headers = $rh;
            $tunnel->error = 'CONNECT rejected with status ' . $status;
            return $tunnel;
        }
        $tunnel->mode = 'h1';
        $tunnel->h1Sock = $sock;
        $tunnel->h1Tls = $tls;
        $tunnel->status = $status;
        $tunnel->headers = $rh;
        return $tunnel;
    }

    static function multi($requests, $options = [])
    {
        $results = [];
        $n = count($requests);
        for ($i = 0; $i < $n; $i++) {
            $results[] = null;
        }
        $groups = [];
        $order = [];
        for ($i = 0; $i < $n; $i++) {
            $req = $requests[$i];
            $rurl = isset($req['url']) ? $req['url'] : '';
            $u = Http::parseUrl($rurl);
            if ($u['scheme'] !== 'http' && $u['scheme'] !== 'https') {
                $results[$i] = ['status' => 0, 'reason' => '', 'headers' => [], 'body' => '',
                    'headerSize' => 0, 'effectiveUrl' => $rurl, 'error' => 'Unsupported URL scheme: ' . $u['scheme'],
                    'httpVersion' => '1.1', 'trailers' => []];
                continue;
            }
            $ropt = isset($req['options']) ? $req['options'] : [];
            $merged = $options;
            foreach ($ropt as $k => $v) $merged[$k] = $v;
            if (isset($merged['http3']) && $merged['http3']) {
                $results[$i] = Http::request(isset($req['method']) ? $req['method'] : 'GET', $rurl,
                    isset($req['headers']) && is_array($req['headers']) ? $req['headers'] : [],
                    isset($req['body']) ? $req['body'] : '', $merged);
                continue;
            }
            $key = $u['scheme'] . '://' . $u['host'] . ':' . $u['port'] . '|' .
                (isset($merged['cafile']) ? $merged['cafile'] : '') . '|' .
                (isset($merged['verifyPeer']) ? ($merged['verifyPeer'] ? '1' : '0') : '1') .
                (isset($merged['http2']) ? ('|' . (is_bool($merged['http2']) ? ($merged['http2'] ? '1' : '0') : $merged['http2'])) : '') .
                '|' . (isset($merged['verifyPeerName']) && !$merged['verifyPeerName'] ? '0' : '1') .
                '|' . (isset($merged['local_cert']) ? $merged['local_cert'] : '') .
                '|' . (isset($merged['local_pk']) ? $merged['local_pk'] : '') .
                '|' . (isset($merged['timeoutMs']) ? intval($merged['timeoutMs']) : 5000);
            if (isset($merged['followLocation']) && $merged['followLocation']) $key .= '|f';
            if (!isset($groups[$key])) { $groups[$key] = []; $order[] = $key; }
            $groups[$key][] = ['idx' => $i, 'req' => $req, 'u' => $u, 'options' => $merged];
        }
        foreach ($order as $key) {
            $items = $groups[$key];
            $first = $items[0];
            $u0 = $first['u'];
            $opts0 = $first['options'];
            $follow = isset($opts0['followLocation']) && $opts0['followLocation'];
            $h2mode = 'tls';
            if (isset($opts0['http2'])) {
                $hv = $opts0['http2'];
                if ($hv === false || $hv === 0 || $hv === '0' || $hv === 'off' || $hv === 'none') $h2mode = 'none';
                elseif ($hv === 'prior' || $hv === 'h2c' || $hv === 'prior_knowledge') $h2mode = 'prior';
                elseif ($hv === 'upgrade') $h2mode = 'upgrade';
                elseif ($hv === 'auto') $h2mode = 'auto';
                else $h2mode = $hv ? 'tls' : 'none';
            }
            $m = count($items);
            $tls0 = ($u0['scheme'] === 'https');
            if ($m === 1 || $h2mode === 'none' || $follow || $h2mode === 'upgrade' || ($h2mode === 'auto' && !$tls0)) {
                foreach ($items as $it) {
                    $r = $it['req'];
                    $rm = isset($r['method']) ? $r['method'] : 'GET';
                    $rb = isset($r['body']) ? $r['body'] : '';
                    $rh = isset($r['headers']) ? $r['headers'] : [];
                    $results[$it['idx']] = Http::request($rm, $r['url'], $rh, $rb, $it['options']);
                }
                continue;
            }
            $timeoutMs = 5000;
            if (isset($opts0['timeoutMs'])) $timeoutMs = intval($opts0['timeoutMs']);
            $tls = ($u0['scheme'] === 'https');
            $conn = null;
            $fallbackHttp1 = false;
            if ($tls) {
                $openOpts = $opts0;
                if ($h2mode === 'prior') $openOpts['http2'] = 'prior';
                else $openOpts['http2'] = true;
                $opened = _aot_http_open($u0, $timeoutMs, $openOpts);
                if ($opened['error'] !== '') {
                    foreach ($items as $it) {
                        $results[$it['idx']] = ['status' => 0, 'reason' => '', 'headers' => [], 'body' => '',
                            'headerSize' => 0, 'effectiveUrl' => $it['req']['url'], 'error' => $opened['error'],
                            'httpVersion' => '1.1', 'trailers' => []];
                    }
                    continue;
                }
                if ($h2mode === 'prior' && (!isset($opened['alpn']) || $opened['alpn'] !== 'h2')) {
                    _aot_http_close($opened['handle'], true);
                    foreach ($items as $it) {
                        $results[$it['idx']] = ['status' => 0, 'reason' => '', 'headers' => [], 'body' => '',
                            'headerSize' => 0, 'effectiveUrl' => $it['req']['url'],
                            'error' => 'HTTP/2 prior knowledge requires h2 ALPN',
                            'httpVersion' => '1.1', 'trailers' => []];
                    }
                    continue;
                }
                if (isset($opened['alpn']) && $opened['alpn'] === 'h2') {
                    $conn = _aot_h2_conn_new($opened['handle'], true, 'client');
                    if (!_aot_h2_conn_init_client($conn)) {
                        $emsg = $conn['error'];
                        _aot_http_close($opened['handle'], true);
                        foreach ($items as $it) {
                            $results[$it['idx']] = ['status' => 0, 'reason' => '', 'headers' => [], 'body' => '',
                                'headerSize' => 0, 'effectiveUrl' => $it['req']['url'], 'error' => $emsg,
                                'httpVersion' => '1.1', 'trailers' => []];
                        }
                        continue;
                    }
                } else {
                    _aot_http_close($opened['handle'], true);
                    $fallbackHttp1 = true;
                }
            } else {
                $o = _aot_h2c_conn_open($u0, $timeoutMs);
                if ($o['error'] !== '') {
                    foreach ($items as $it) {
                        $results[$it['idx']] = ['status' => 0, 'reason' => '', 'headers' => [], 'body' => '',
                            'headerSize' => 0, 'effectiveUrl' => $it['req']['url'], 'error' => $o['error'],
                            'httpVersion' => '1.1', 'trailers' => []];
                    }
                    continue;
                }
                $conn = $o['conn'];
            }
            if ($fallbackHttp1) {
                foreach ($items as $it) {
                    $r = $it['req'];
                    $rm = isset($r['method']) ? $r['method'] : 'GET';
                    $rb = isset($r['body']) ? $r['body'] : '';
                    $rh = isset($r['headers']) ? $r['headers'] : [];
                    $results[$it['idx']] = Http::request($rm, $r['url'], $rh, $rb, $it['options']);
                }
                continue;
            }
            $batch = [];
            foreach ($items as $it) {
                $r = $it['req'];
                $u = $it['u'];
                $target = $u['path'];
                if ($u['query'] !== '') $target .= '?' . $u['query'];
                $rh = isset($r['headers']) ? $r['headers'] : [];
                if ($u['user'] !== '') $rh['Authorization'] = 'Basic ' . base64_encode($u['user'] . ':' . $u['pass']);
                $batch[] = [
                    'idx' => $it['idx'], 'method' => isset($r['method']) ? strtoupper($r['method']) : 'GET',
                    'authority' => _aot_sock_url_host($u['host']) . ':' . $u['port'],
                    'path' => $target, 'headers' => $rh, 'body' => isset($r['body']) ? $r['body'] : '',
                    'scheme' => $u['scheme'], 'deadline' => __aot_monotonic_ms() + $timeoutMs,
                ];
            }
            $mr = _aot_h2_multi_run($conn, $batch);
            if ($conn['tls']) {
                _aot_http_close($conn['sock'], true);
            } else {
                _aot_h2_conn_close($conn);
            }
            for ($j = 0; $j < count($batch); $j++) {
                $idx = $batch[$j]['idx'];
                $res = $mr[$j];
                $origUrl = $requests[$idx]['url'];
                if ($res['error'] !== '') {
                    $results[$idx] = ['status' => 0, 'reason' => '', 'headers' => [], 'body' => '',
                        'headerSize' => 0, 'effectiveUrl' => $origUrl, 'error' => $res['error'],
                        'httpVersion' => '2.0', 'trailers' => []];
                    continue;
                }
                $st = $res['status'];
                $results[$idx] = [
                    'status' => $st, 'reason' => Http::statusText($st), 'headers' => $res['headers'],
                    'body' => $res['body'], 'headerSize' => 0, 'effectiveUrl' => $origUrl,
                    'error' => '', 'httpVersion' => '2.0',
                    'trailers' => isset($res['trailers']) ? $res['trailers'] : [],
                ];
            }
        }
        return $results;
    }

    static function get($url, $headers = [], $options = []) {
        return Http::request('GET', $url, $headers, '', $options);
    }
    static function post($url, $body = '', $headers = [], $options = []) {
        return Http::request('POST', $url, $headers, $body, $options);
    }
}

function _aot_hex_int($hex) {
    $n = 0;
    for ($i = 0; $i < strlen($hex); $i = $i + 1) {
        $c = ord($hex[$i]);
        $d = -1;
        if ($c >= 48 && $c <= 57) $d = $c - 48;
        elseif ($c >= 65 && $c <= 70) $d = $c - 55;
        elseif ($c >= 97 && $c <= 102) $d = $c - 87;
        if ($d < 0) break;
        $n = $n * 16 + $d;
    }
    return $n;
}

function http_request($method, $url, $headers = [], $body = '', $options = []) {
    return Http::request($method, $url, $headers, $body, $options);
}
function http_get($url, $headers = [], $options = []) {
    return Http::get($url, $headers, $options);
}
function http_post($url, $body = '', $headers = [], $options = []) {
    return Http::post($url, $body, $headers, $options);
}
function http_put($url, $body = '', $headers = [], $options = []) {
    return Http::request('PUT', $url, $headers, $body, $options);
}
function http_delete($url, $headers = [], $options = []) {
    return Http::request('DELETE', $url, $headers, '', $options);
}

class HttpRequest {
    public $method = '';
    public $path = '';
    public $query = '';
    public $headers = [];
    public $body = '';
    public $socket = null;
    public $httpVersion = '1.1';
    public $h2Server = null;
    public $h2Index = -1;
    public $h2Sid = 0;
    public $tunnel = false;

    function __construct($method, $path, $headers, $body, $socket, $httpVersion = '1.1', $h2Index = -1, $h2Sid = 0) {
        $this->method = $method;
        $q = strpos($path, '?');
        if ($q !== false) {
            $this->path = substr($path, 0, $q);
            $this->query = substr($path, $q + 1);
        } else {
            $this->path = $path;
        }
        $this->headers = $headers;
        $this->body = $body;
        $this->socket = $socket;
        $this->httpVersion = $httpVersion;
        $this->h2Index = $h2Index;
        $this->h2Sid = $h2Sid;
    }

    function respond($status = 200, $body = '', $headers = []) {
        if ($this->h2Server !== null) {
            return $this->h2Server->respondH2($this->h2Index, $this->h2Sid, $status, $body, $headers);
        }
        if ($this->method === 'CONNECT' && $status >= 200 && $status < 300) {
            $out = 'HTTP/1.1 ' . $status . ' ' . Http::statusText($status) . "\r\n";
            foreach ($headers as $k => $v) $out .= $k . ': ' . $v . "\r\n";
            $out .= "\r\n";
            if ($this->socket === null) return false;
            $this->tunnel = true;
            return $this->socket->sendAll($out) !== false;
        }
        $out = 'HTTP/1.1 ' . $status . ' ' . Http::statusText($status) . "\r\n";
        $out .= 'Content-Length: ' . strlen($body) . "\r\n";
        $out .= "Connection: close\r\n";
        foreach ($headers as $k => $v) $out .= $k . ': ' . $v . "\r\n";
        $out .= "\r\n" . $body;
        if ($this->socket === null) return false;
        return $this->socket->sendAll($out) !== false;
    }
    function push($path, $body = '', $headers = [], $method = 'GET', $status = 200) {
        if ($this->h2Server === null) return 0;
        return $this->h2Server->pushH2($this->h2Index, $this->h2Sid, $path, $body, $headers, $method, $status);
    }
    function readData($maxLen = 65536, $timeoutMs = 5000) {
        if ($this->h2Server !== null) {
            return $this->h2Server->readTunnelH2($this->h2Index, $this->h2Sid, $maxLen, $timeoutMs);
        }
        if ($this->socket === null) return '';
        $deadline = __aot_monotonic_ms() + intval($timeoutMs);
        while (true) {
            $now = __aot_monotonic_ms();
            if ($now >= $deadline) return '';
            $remain = $deadline - $now;
            $r = $this->socket->poll($remain > 100 ? 100 : $remain);
            if ($r === 1) {
                $ch = $this->socket->recv($maxLen);
                if ($ch === false || strlen($ch) === 0) return '';
                return $ch;
            }
        }
    }
    function writeData($data) {
        if ($this->h2Server !== null) {
            return $this->h2Server->writeTunnelH2($this->h2Index, $this->h2Sid, $data);
        }
        if ($this->socket === null) return false;
        return $this->socket->sendAll($data) !== false;
    }
    function endTunnel() {
        if ($this->h2Server !== null) {
            return $this->h2Server->endTunnelH2($this->h2Index, $this->h2Sid);
        }
        if ($this->socket !== null) $this->socket->shutdown(1);
        return true;
    }
}

class HttpServer {
    public $host = '127.0.0.1';
    public $port = 0;
    public $socket = null;
    public $h2Conns = [];
    public $http2 = true;

    function __construct($host = '127.0.0.1', $port = 0) {
        $this->host = $host;
        $sock = Socket::create(2, 1, 0);
        if ($sock === false) return;
        $sock->setOption(SOL_SOCKET, SO_REUSEADDR, 1);
        if (!$sock->bind($host, $port)) { $sock->close(); return; }
        if (!$sock->listen(64)) { $sock->close(); return; }
        $this->socket = $sock;
        if ($port === 0) {
            // Port 0 lets the OS choose; callers pass a concrete port when
            // they need to know it in advance.
            $this->port = 0;
        } else {
            $this->port = $port;
        }
    }

    function readHttp1Request($client, $prebuf, $timeoutMs) {
        $head = '' . $prebuf;
        $sep = strpos($head, "\r\n\r\n");
        while ($sep === false && strlen($head) < 65536) {
            $ready = $client->poll($timeoutMs);
            if ($ready !== 1) return false;
            $ch = $client->recv(1);
            if ($ch === false || strlen($ch) === 0) return false;
            $head .= $ch;
            if (strlen($head) >= 4 && substr($head, -4) === "\r\n\r\n") break;
        }
        $sep = strpos($head, "\r\n\r\n");
        if ($sep === false) return false;
        $lines = explode("\r\n", substr($head, 0, $sep));
        $parts = explode(' ', $lines[0]);
        if (count($parts) < 2) return false;
        $headers = [];
        for ($i = 1; $i < count($lines); $i = $i + 1) {
            $colon = strpos($lines[$i], ':');
            if ($colon !== false) {
                $headers[strtolower(trim(substr($lines[$i], 0, $colon)))] = trim(substr($lines[$i], $colon + 1));
            }
        }
        $body = '';
        if (isset($headers['content-length'])) {
            $need = intval($headers['content-length']);
            if ($need > 0) {
                $body = $client->readExactly($need);
                if ($body === false) return false;
            }
        }
        return new HttpRequest($parts[0], $parts[1], $headers, $body, $client);
    }

    function accept($timeoutMs = 1000) {
        if ($this->socket === null) return false;
        $r = $this->socket->poll($timeoutMs);
        if ($r !== 1) return false;
        $client = $this->socket->accept();
        if ($client === false) return false;
        $req = $this->readHttp1Request($client, '', $timeoutMs);
        if ($req === false) { $client->close(); return false; }
        return $req;
    }

    function pruneH2() {
        $list = [];
        foreach ($this->h2Conns as $c) {
            if (!$c['closed']) $list[] = $c;
        }
        $this->h2Conns = $list;
    }

    function closeH2() {
        // Graceful shutdown: announce GOAWAY, then briefly drain peer frames so
        // a TCP close with unread data does not reset the connection before the
        // peer has consumed the final response.
        foreach ($this->h2Conns as $idx => $c) {
            if (!isset($this->h2Conns[$idx])) continue;
            if (!$this->h2Conns[$idx]['closed'] && !$this->h2Conns[$idx]['goaway']) {
                $last = $this->h2Conns[$idx]['lastPeerSid'];
                _aot_h2_conn_write($this->h2Conns[$idx], 7, 0, 0, pack('N', $last & 0x7fffffff) . pack('N', 0));
                $this->h2Conns[$idx]['goaway'] = true;
            }
        }
        $deadline = __aot_monotonic_ms() + 200;
        while (__aot_monotonic_ms() < $deadline) {
            $open = false;
            for ($idx = 0; $idx < count($this->h2Conns); $idx++) {
                if (!isset($this->h2Conns[$idx])) continue;
                if ($this->h2Conns[$idx]['closed']) continue;
                $open = true;
                _aot_h2_pump($this->h2Conns[$idx], 10);
            }
            if (!$open) break;
        }
        foreach ($this->h2Conns as $idx => $c) {
            if (!isset($this->h2Conns[$idx])) continue;
            if (!$this->h2Conns[$idx]['closed']) {
                _aot_h2_conn_close($this->h2Conns[$idx]);
            }
        }
        $this->h2Conns = [];
    }

    function respondH2($idx, $sid, $status, $body, $headers, $timeoutMs = 5000) {
        if (!isset($this->h2Conns[$idx])) return false;
        if (!isset($this->h2Conns[$idx]['streams'][$sid])) return false;
        $this->h2Conns[$idx]['streams'][$sid]['responded'] = true;
        return _aot_h2_server_respond($this->h2Conns[$idx], $sid, $status, $body, $headers, $timeoutMs);
    }
    function pushH2($idx, $parentSid, $path, $body = '', $headers = [], $method = 'GET', $status = 200) {
        if (!isset($this->h2Conns[$idx])) return 0;
        $sid = _aot_h2_server_push($this->h2Conns[$idx], $parentSid, $method, $path, $headers, $body, $status);
        return $sid;
    }
    function readTunnelH2($idx, $sid, $maxLen = 65536, $timeoutMs = 5000) {
        if (!isset($this->h2Conns[$idx])) return '';
        return _aot_h2_tunnel_read($this->h2Conns[$idx], $sid, $maxLen, $timeoutMs);
    }
    function writeTunnelH2($idx, $sid, $data, $timeoutMs = 5000) {
        if (!isset($this->h2Conns[$idx])) return false;
        return _aot_h2_tunnel_write($this->h2Conns[$idx], $sid, $data, false, $timeoutMs);
    }
    function endTunnelH2($idx, $sid, $timeoutMs = 5000) {
        if (!isset($this->h2Conns[$idx])) return false;
        return _aot_h2_tunnel_write($this->h2Conns[$idx], $sid, '', true, $timeoutMs);
    }

    function pumpH2($callback, &$count, $maxRequests, $timeoutMs) {
        $any = false;
        $n = count($this->h2Conns);
        for ($idx = 0; $idx < $n; $idx++) {
            if (!isset($this->h2Conns[$idx])) continue;
            _aot_h2_pump($this->h2Conns[$idx], 0);
            while (isset($this->h2Conns[$idx]) && count($this->h2Conns[$idx]['ready']) > 0 && $count < $maxRequests) {
                $sid = array_shift($this->h2Conns[$idx]['ready']);
                $c = $this->h2Conns[$idx];
                if (!isset($c['streams'][$sid])) continue;
                $s = $c['streams'][$sid];
                if ($s['responded']) continue;
                $req = new HttpRequest($s['method'], $s['path'], $s['inHeaders'], $s['inBody'],
                    $c['sock'], '2.0', $idx, $sid);
                $req->h2Server = $this;
                $res = $callback($req);
                if (is_array($res) && isset($res['push']) && is_array($res['push']) &&
                    isset($this->h2Conns[$idx])) {
                    for ($pi = 0; $pi < count($res['push']); $pi++) {
                        $p = $res['push'][$pi];
                        if (!is_array($p)) continue;
                        $pPath = isset($p['path']) ? '' . $p['path'] : '/';
                        $pMethod = isset($p['method']) ? '' . $p['method'] : 'GET';
                        $pHeaders = isset($p['headers']) && is_array($p['headers']) ? $p['headers'] : [];
                        $pBody = isset($p['body']) ? '' . $p['body'] : '';
                        $pStatus = isset($p['status']) ? intval($p['status']) : 200;
                        if (isset($this->h2Conns[$idx])) {
                            _aot_h2_server_push($this->h2Conns[$idx], $sid, $pMethod, $pPath, $pHeaders, $pBody, $pStatus);
                        }
                    }
                }
                if (is_array($res) && isset($this->h2Conns[$idx]['streams'][$sid]) &&
                    !$this->h2Conns[$idx]['streams'][$sid]['responded']) {
                    $status = isset($res['status']) ? $res['status'] : 200;
                    $body = isset($res['body']) ? $res['body'] : '';
                    $headers = isset($res['headers']) ? $res['headers'] : [];
                    $req->respond($status, $body, $headers);
                }
                if (isset($this->h2Conns[$idx]['streams'][$sid])) {
                    $this->h2Conns[$idx]['streams'][$sid]['responded'] = true;
                }
                if (isset($this->h2Conns[$idx])) {
                    _aot_h2_server_push_send_pending($this->h2Conns[$idx], 5000);
                }
                $count++;
                $any = true;
            }
        }
        return $any;
    }

    function acceptConn($callback, &$count, $maxRequests, $timeoutMs) {
        if ($this->socket === null) return;
        $client = $this->socket->accept();
        if ($client === false) return;
        $sniff = _aot_h2_server_sniff($client, $timeoutMs);
        if ($sniff['proto'] === 'h2') {
            $c = _aot_h2_conn_new($client, false, 'server');
            _aot_h2_server_init($c);
            $this->h2Conns[] = $c;
            return;
        }
        $req = $this->readHttp1Request($client, $sniff['buf'], $timeoutMs);
        if ($req === false) { $client->close(); return; }
        $upg = isset($req->headers['upgrade']) ? strtolower(trim($req->headers['upgrade'])) : '';
        $connhdr = isset($req->headers['connection']) ? strtolower($req->headers['connection']) : '';
        if ($this->http2 && $upg === 'h2c' && strpos($connhdr, 'upgrade') !== false &&
            isset($req->headers['http2-settings'])) {
            $resp = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
            if ($client->sendAll($resp) === false) { $client->close(); return; }
            $c = _aot_h2_conn_new($client, false, 'server');
            _aot_h2_server_init($c);
            $c['skipPreface'] = 24;
            $sid = 1;
            $c['lastPeerSid'] = 1;
            $c['streams'][$sid] = _aot_h2_stream_new($sid, 'server');
            $target = $req->path;
            if ($req->query !== '') $target .= '?' . $req->query;
            $c['streams'][$sid]['method'] = $req->method;
            $c['streams'][$sid]['scheme'] = 'http';
            $c['streams'][$sid]['path'] = $target;
            $c['streams'][$sid]['inHeaders'] = $req->headers;
            $c['streams'][$sid]['inBody'] = $req->body;
            $c['streams'][$sid]['headersDone'] = true;
            $c['streams'][$sid]['recvEnd'] = true;
            $c['streams'][$sid]['queued'] = true;
            $c['streams'][$sid]['sendWindow'] = 65535;
            $c['ready'][] = $sid;
            $this->h2Conns[] = $c;
            return;
        }
        $res = $callback($req);
        if (is_array($res)) {
            $status = isset($res['status']) ? $res['status'] : 200;
            $body = isset($res['body']) ? $res['body'] : '';
            $headers = isset($res['headers']) ? $res['headers'] : [];
            $req->respond($status, $body, $headers);
        }
        $req->socket->close();
        $count = $count + 1;
    }

    function serve($callback, $maxRequests = 1, $timeoutMs = 1000) {
        if ($this->socket === null) return 0;
        $count = 0;
        $idleDeadline = __aot_monotonic_ms() + intval($timeoutMs);
        while ($count < $maxRequests) {
            $dispatched = $this->pumpH2($callback, $count, $maxRequests, $timeoutMs);
            if ($count >= $maxRequests) break;
            if ($dispatched) {
                $idleDeadline = __aot_monotonic_ms() + intval($timeoutMs);
                continue;
            }
            $this->pruneH2();
            $hasH2 = count($this->h2Conns) > 0;
            if ($hasH2) {
                $activity = false;
                for ($idx = 0; $idx < count($this->h2Conns); $idx++) {
                    if (!isset($this->h2Conns[$idx])) continue;
                    if ($this->h2Conns[$idx]['closed']) { $activity = true; continue; }
                    $got = _aot_h2_pump($this->h2Conns[$idx], 10);
                    if ($got > 0) $activity = true;
                }
                $this->pruneH2();
                if ($this->socket !== null && $this->socket->poll(0) === 1) {
                    $this->acceptConn($callback, $count, $maxRequests, $timeoutMs);
                    $activity = true;
                }
                if ($count >= $maxRequests) break;
                if ($activity) {
                    $idleDeadline = __aot_monotonic_ms() + intval($timeoutMs);
                    continue;
                }
                if (__aot_monotonic_ms() >= $idleDeadline) break;
            } else {
                $now = __aot_monotonic_ms();
                $remain = $idleDeadline - $now;
                if ($remain <= 0) break;
                $r = $this->socket->poll($remain);
                if ($r !== 1) break;
                $this->acceptConn($callback, $count, $maxRequests, $timeoutMs);
                $idleDeadline = __aot_monotonic_ms() + intval($timeoutMs);
            }
        }
        $this->closeH2();
        return $count;
    }

    function close() {
        if ($this->socket !== null) {
            $this->closeH2();
            $this->socket->close();
            $this->socket = null;
        }
    }
}

// ---------------------------------------------------------------------------
// cURL-compatible client facade (HTTP only)
// ---------------------------------------------------------------------------
class CurlHandle {
    public $url = '';
    public $options = [];
    public $errno = 0;
    public $error = '';
    public $info = [];
    public $multiContent = null;
    public $multiDone = false;
    public $paused = 0;

    function __construct($url = '') {
        if ($url !== '') $this->url = $url;
    }

    function reset() {
        $this->url = '';
        $this->options = [];
        $this->errno = 0;
        $this->error = '';
        $this->info = [];
        $this->multiContent = null;
        $this->multiDone = false;
        $this->paused = 0;
    }

    function setOpt($opt, $value) {
        $map = [
            10002 => 'url', 19913 => 'returntransfer', 42 => 'header',
            47 => 'post', 10015 => 'postfields', 10023 => 'httpheader',
            10036 => 'customrequest', 13 => 'timeout', 78 => 'connecttimeout',
            52 => 'followlocation', 68 => 'maxredirs', 10018 => 'useragent',
            44 => 'nobody', 80 => 'httpget', 20011 => 'writefunction',
            20079 => 'headerfunction', 107 => 'httpauth', 10005 => 'userpwd',
            10022 => 'cookie', 10016 => 'referer', 155 => 'timeout_ms',
            156 => 'connecttimeout_ms', 45 => 'failonerror', 84 => 'http_version',
        ];
        if (isset($map[$opt])) {
            $this->options[$map[$opt]] = $value;
            if ($opt === 10002) $this->url = $value;
            return true;
        }
        // TLS options: verify peer/host, CA bundle, TLS version.
        if ($opt === 64 || $opt === 81 || $opt === 10065 || $opt === 32 ||
            $opt === 10025 || $opt === 10087) {
            $names = [64 => 'ssl_verifypeer', 81 => 'ssl_verifyhost',
                10065 => 'cainfo', 32 => 'sslversion',
                10025 => 'sslcert', 10087 => 'sslkey'];
            $this->options[$names[$opt]] = $value;
            return true;
        }
        // Accepted but no-op options (proxy / signalling flags)
        if ($opt === 99 || $opt === 46 ||
            $opt === 3 || $opt === 4 || $opt === 61 ||
            $opt === 41 || $opt === 161 || $opt === 71 || $opt === 74 ||
            $opt === 75) {
            return true;
        }
        $this->errno = 48; // CURLE_UNKNOWN_OPTION
        $this->error = 'Unsupported cURL option: ' . $opt;
        return false;
    }

    function getInfo($opt = 0) {
        if ($opt === 0) return $this->info;
        $map = [
            1048577 => 'url', 2097154 => 'http_code', 1048594 => 'content_type',
            2097163 => 'header_size', 2097172 => 'redirect_count',
            3145731 => 'total_time', 3145733 => 'connect_time',
            3145736 => 'size_download', 2097198 => 'http_version',
        ];
        if (isset($map[$opt]) && isset($this->info[$map[$opt]])) {
            return $this->info[$map[$opt]];
        }
        return 0;
    }

    function initInfo() {
        $this->info = ['url' => $this->url, 'http_code' => 0, 'content_type' => '',
            'header_size' => 0, 'redirect_count' => 0, 'total_time' => 0,
            'connect_time' => 0, 'size_download' => 0, 'http_version' => 0];
    }

    function buildRequest() {
        if ($this->url === '') {
            $this->errno = 3;
            $this->error = 'No URL set!';
            return false;
        }
        $u = Http::parseUrl($this->url);
        if ($u['scheme'] !== 'http' && $u['scheme'] !== 'https') {
            $this->errno = 1;
            $this->error = 'Unsupported protocol: ' . $u['scheme'];
            return false;
        }
        if (isset($this->options['http_version'])) {
            $hv0 = intval($this->options['http_version']);
            if (($hv0 === 30 || $hv0 === 31) && $u['scheme'] !== 'https') {
                $this->errno = 1;
                $this->error = 'HTTP/3 requires https';
                return false;
            }
        }
        $method = 'GET';
        $body = '';
        $headers = [];
        if (isset($this->options['httpheader']) && is_array($this->options['httpheader'])) {
            foreach ($this->options['httpheader'] as $line) {
                $colon = strpos($line, ':');
                if ($colon !== false) {
                    $headers[trim(substr($line, 0, $colon))] = trim(substr($line, $colon + 1));
                }
            }
        }
        if (isset($this->options['useragent'])) $headers['User-Agent'] = $this->options['useragent'];
        if (isset($this->options['cookie'])) $headers['Cookie'] = $this->options['cookie'];
        if (isset($this->options['referer'])) $headers['Referer'] = $this->options['referer'];
        if (isset($this->options['userpwd']) && $u['user'] === '') {
            $headers['Authorization'] = 'Basic ' . base64_encode($this->options['userpwd']);
        }
        if (isset($this->options['post']) && $this->options['post']) $method = 'POST';
        if (isset($this->options['nobody']) && $this->options['nobody']) $method = 'HEAD';
        if (isset($this->options['customrequest'])) $method = strtoupper($this->options['customrequest']);
        if (isset($this->options['httpget']) && $this->options['httpget']) $method = 'GET';
        if (isset($this->options['postfields'])) {
            $pf = $this->options['postfields'];
            if (is_array($pf)) {
                $parts = [];
                foreach ($pf as $k => $v) $parts[] = urlencode($k) . '=' . urlencode($v);
                $body = implode('&', $parts);
                if (!isset($headers['Content-Type'])) {
                    $headers['Content-Type'] = 'application/x-www-form-urlencoded';
                }
            } else {
                $body = $pf;
            }
            if ($method === 'GET') $method = 'POST';
        }
        $options = ['followLocation' => isset($this->options['followlocation']) ? $this->options['followlocation'] : false,
            'maxRedirects' => isset($this->options['maxredirs']) ? intval($this->options['maxredirs']) : 5,
            'timeoutMs' => 5000,
            'verifyPeer' => !isset($this->options['ssl_verifypeer']) || intval($this->options['ssl_verifypeer']) !== 0,
            'verifyPeerName' => !isset($this->options['ssl_verifyhost']) || intval($this->options['ssl_verifyhost']) !== 0];
        if (isset($this->options['http_version'])) {
            $hv = intval($this->options['http_version']);
            if ($hv === 1 || $hv === 2) $options['http2'] = false;
            elseif ($hv === 3) $options['http2'] = 'auto';
            elseif ($hv === 5) $options['http2'] = 'prior';
            elseif ($hv === 30 || $hv === 31) { $options['http3'] = true; $options['http2'] = false; }
            else $options['http2'] = true;
        } else {
            $options['http2'] = true;
        }
        if (isset($this->options['cainfo']) && is_string($this->options['cainfo']) && $this->options['cainfo'] !== '') {
            $options['cafile'] = $this->options['cainfo'];
        }
        if (isset($this->options['sslcert']) && is_string($this->options['sslcert']) && $this->options['sslcert'] !== '') {
            $options['local_cert'] = $this->options['sslcert'];
        }
        if (isset($this->options['sslkey']) && is_string($this->options['sslkey']) && $this->options['sslkey'] !== '') {
            $options['local_pk'] = $this->options['sslkey'];
        }
        if (isset($this->options['timeout'])) $options['timeoutMs'] = intval($this->options['timeout']) * 1000;
        if (isset($this->options['timeout_ms'])) $options['timeoutMs'] = intval($this->options['timeout_ms']);
        return ['method' => $method, 'headers' => $headers, 'body' => $body, 'options' => $options];
    }

    function applyResult($res) {
        $this->info['url'] = $res['effectiveUrl'];
        $this->info['http_code'] = $res['status'];
        $this->info['header_size'] = $res['headerSize'];
        $this->info['size_download'] = strlen($res['body']);
        if (isset($res['httpVersion']) && $res['httpVersion'] === '3.0') $this->info['http_version'] = 4;
        elseif (isset($res['httpVersion']) && $res['httpVersion'] === '2.0') $this->info['http_version'] = 3;
        elseif ($res['status'] > 0) $this->info['http_version'] = 2;
        if (isset($res['headers']['content-type'])) $this->info['content_type'] = $res['headers']['content-type'];
        if ($res['error'] !== '') {
            $msg = $res['error'];
            $lower = strtolower($msg);
            if (strpos($lower, 'certificate') !== false || strpos($lower, 'verification failed') !== false) {
                $this->errno = 60;
            } elseif (strpos($lower, 'tls') !== false || strpos($lower, 'ssl') !== false ||
                strpos($lower, 'handshake') !== false) {
                $this->errno = 35;
            } elseif (strpos($lower, 'resolve') !== false) $this->errno = 6;
            elseif (strpos($lower, 'connect') !== false) $this->errno = 7;
            elseif (strpos($lower, 'timed out') !== false) $this->errno = 28;
            else $this->errno = 56;
            $this->error = $msg;
            return false;
        }
        if (isset($this->options['failonerror']) && $this->options['failonerror'] && $res['status'] >= 400) {
            $this->errno = 22;
            $this->error = 'HTTP error ' . $res['status'];
            return false;
        }
        $rawHeader = '';
        foreach ($res['headers'] as $k => $v) $rawHeader .= $k . ': ' . $v . "\r\n";
        if (isset($this->options['headerfunction'])) {
            $cb = $this->options['headerfunction'];
            foreach (explode("\r\n", $rawHeader) as $line) {
                if ($line === '') continue;
                $cb($this, $line . "\r\n");
            }
        }
        $out = $res['body'];
        if (isset($this->options['header']) && $this->options['header']) $out = $rawHeader . "\r\n" . $out;
        if (isset($this->options['writefunction'])) {
            $cb = $this->options['writefunction'];
            $out = $cb($this, $out);
            if ($out === false) { $this->errno = 23; $this->error = 'Write callback failed'; return false; }
        }
        $ret = isset($this->options['returntransfer']) ? $this->options['returntransfer'] : false;
        if (!$ret) {
            echo $out;
            return true;
        }
        return $out;
    }

    function exec() {
        $this->errno = 0;
        $this->error = '';
        $this->initInfo();
        $prep = $this->buildRequest();
        if ($prep === false) return false;
        $res = Http::request($prep['method'], $this->url, $prep['headers'], $prep['body'], $prep['options']);
        return $this->applyResult($res);
    }
}

function curl_init($url = '') { return new CurlHandle($url); }
function curl_setopt($ch, $opt, $value) { return $ch->setOpt($opt, $value); }
function curl_setopt_array($ch, $options) {
    foreach ($options as $opt => $value) {
        if (!$ch->setOpt($opt, $value)) return false;
    }
    return true;
}
function curl_exec($ch) { return $ch->exec(); }
function curl_getinfo($ch, $opt = 0) { return $ch->getInfo($opt); }
function curl_errno($ch) { return $ch->errno; }
function curl_error($ch) { return $ch->error; }
function curl_close($ch) { $ch->url = ''; $ch->options = []; return true; }
function curl_reset($ch) {
    if (!($ch instanceof CurlHandle)) return null;
    $ch->reset();
    return null;
}
function curl_pause($ch, $bitmask) {
    if (!($ch instanceof CurlHandle)) return null;
    $ch->paused = intval($bitmask);
    return 0;
}
function curl_escape($ch, $string) {
    if (!($ch instanceof CurlHandle)) return null;
    return rawurlencode('' . $string);
}
function curl_unescape($ch, $string) {
    if (!($ch instanceof CurlHandle)) return null;
    return rawurldecode('' . $string);
}
function curl_version() {
    return ['version_number' => 0, 'age' => 0, 'features' => 65536 | 131072 | 1,
        'ssl_version_number' => 0, 'version' => 'aot-curl/1.0',
        'host' => 'x86_64-pc-win32', 'ssl_version' => 'AOT-TLS1.3', 'libz_version' => '',
        'protocols' => ['http', 'https'], 'ssl_support' => true];
}
function _aot_curl_easy_strerror($code) {
    $n = intval($code);
    if ($n === 0) return 'No error';
    if ($n === 1) return 'Unsupported protocol';
    if ($n === 2) return 'Failed initialization';
    if ($n === 3) return 'URL using bad/illegal format or missing URL';
    if ($n === 6) return "Couldn't resolve host name";
    if ($n === 7) return "Couldn't connect to server";
    if ($n === 18) return 'Transferred a partial file';
    if ($n === 22) return 'HTTP response code said error';
    if ($n === 23) return 'Failed writing received data to disk/application';
    if ($n === 27) return 'Out of memory';
    if ($n === 28) return 'Timeout was reached';
    if ($n === 35) return 'SSL connect error';
    if ($n === 42) return 'Operation was aborted by an application callback';
    if ($n === 47) return 'Number of redirects hit maximum amount';
    if ($n === 52) return 'Server returned nothing (no headers, no data)';
    if ($n === 55) return 'Failed sending data to the peer';
    if ($n === 56) return 'Failure when receiving data from the peer';
    if ($n === 60) return 'SSL peer certificate or SSH remote key was not OK';
    return 'Unknown error';
}
function _aot_curl_multi_strerror($code) {
    $n = intval($code);
    if ($n === 0) return 'No error';
    if ($n === 1) return 'Invalid multi handle';
    if ($n === 2) return 'Invalid easy handle';
    if ($n === 3) return 'Out of memory';
    if ($n === 4) return 'Internal error';
    if ($n === 5) return 'Invalid socket argument';
    if ($n === 6) return 'Unknown option';
    if ($n === 7) return 'The easy handle is already added to a multi handle';
    return 'Unknown error';
}
function curl_strerror($errornum) { return _aot_curl_easy_strerror($errornum); }
function curl_multi_strerror($errornum) { return _aot_curl_multi_strerror($errornum); }

class CURLFile {
    public $name = '';
    public $mime = '';
    public $postname = '';
    function __construct($filename, $mime = '', $postname = '') {
        $this->name = '' . $filename;
        $this->mime = '' . $mime;
        $this->postname = '' . $postname;
    }
}
function curl_file_create($filename, $mime_type = '', $postname = '') {
    return new CURLFile($filename, $mime_type, $postname);
}

class CurlShareHandle {
    public $options = [];
    public $errno = 0;
}
function curl_share_init() { return new CurlShareHandle(); }
function curl_share_setopt($sh, $opt, $value) {
    if (!($sh instanceof CurlShareHandle)) return false;
    if ($opt === 1 || $opt === 2) {
        $v = intval($value);
        if ($v >= 2 && $v <= 5) {
            $sh->options[$v] = ($opt === 1);
            $sh->errno = 0;
            return true;
        }
        $sh->errno = $v === 6 ? 5 : 1;
        return false;
    }
    $sh->errno = 1;
    return false;
}
function curl_share_close($sh) {
    if ($sh instanceof CurlShareHandle) $sh->options = [];
    return null;
}
function curl_share_errno($sh) {
    if (!($sh instanceof CurlShareHandle)) return 1;
    return $sh->errno;
}
function curl_share_strerror($errornum) {
    $n = intval($errornum);
    if ($n === 0) return 'No error';
    if ($n === 1) return 'Unknown share option';
    if ($n === 2) return 'Share currently in use';
    if ($n === 3) return 'Invalid share handle';
    if ($n === 4) return 'Out of memory';
    return 'CURLSHcode unknown';
}

class CurlMultiHandle {
    public $handles = [];
    public $contents = [];
    public $pending = [];
    public $errno = 0;
    public $options = [];

    function indexOf($ch) {
        $n = count($this->handles);
        for ($i = 0; $i < $n; $i++) {
            if ($this->handles[$i] === $ch) return $i;
        }
        return -1;
    }

    function add($ch) {
        if ($this->indexOf($ch) >= 0) return 7;
        $ch->multiDone = false;
        $ch->multiContent = null;
        $this->handles[] = $ch;
        $this->contents[] = null;
        return 0;
    }

    function remove($ch) {
        $idx = $this->indexOf($ch);
        if ($idx < 0) return 0;
        $h = [];
        $c = [];
        $n = count($this->handles);
        for ($i = 0; $i < $n; $i++) {
            if ($i === $idx) continue;
            $h[] = $this->handles[$i];
            $c[] = $this->contents[$i];
        }
        $this->handles = $h;
        $this->contents = $c;
        $p = [];
        $pn = count($this->pending);
        for ($i = 0; $i < $pn; $i++) {
            if ($this->pending[$i]['handle'] !== $ch) $p[] = $this->pending[$i];
        }
        $this->pending = $p;
        return 0;
    }

    function execAll() {
        $this->errno = 0;
        $items = [];
        $map = [];
        foreach ($this->handles as $i => $ch) {
            if ($ch->multiDone) continue;
            $ch->multiDone = true;
            $ch->errno = 0;
            $ch->error = '';
            $ch->initInfo();
            $prep = $ch->buildRequest();
            if ($prep === false) {
                $this->contents[$i] = null;
                $ch->multiContent = null;
                $this->pending[] = ['handle' => $ch, 'result' => $ch->errno];
                continue;
            }
            $items[] = ['method' => $prep['method'], 'url' => $ch->url,
                'headers' => $prep['headers'], 'body' => $prep['body'],
                'options' => $prep['options']];
            $map[] = $i;
        }
        if (count($items) > 0) {
            $results = Http::multi($items);
            for ($j = 0; $j < count($items); $j++) {
                $i = $map[$j];
                $ch = $this->handles[$i];
                $res = $ch->applyResult($results[$j]);
                $code = ($res === false) ? $ch->errno : 0;
                if (isset($ch->options['writefunction'])) {
                    $content = null;
                } elseif (!empty($ch->options['returntransfer'])) {
                    $content = ($res === false) ? '' : (is_string($res) ? $res : '');
                } else {
                    $content = null;
                }
                $this->contents[$i] = $content;
                $ch->multiContent = $content;
                $this->pending[] = ['handle' => $ch, 'result' => $code];
            }
        }
        return 0;
    }

    function infoRead(&$queued) {
        $n = count($this->pending);
        if ($n === 0) return false;
        $item = $this->pending[0];
        $rest = [];
        for ($i = 1; $i < $n; $i++) $rest[] = $this->pending[$i];
        $this->pending = $rest;
        $queued = count($rest);
        return ['msg' => 1, 'result' => $item['result'], 'handle' => $item['handle']];
    }
}

function curl_multi_init() { return new CurlMultiHandle(); }
function curl_multi_add_handle($mh, $ch) {
    if (!($mh instanceof CurlMultiHandle) || !($ch instanceof CurlHandle)) return null;
    return $mh->add($ch);
}
function curl_multi_remove_handle($mh, $ch) {
    if (!($mh instanceof CurlMultiHandle) || !($ch instanceof CurlHandle)) return null;
    return $mh->remove($ch);
}
function curl_multi_exec($mh, &$still_running) {
    if (!($mh instanceof CurlMultiHandle)) return 1;
    $still_running = 0;
    return $mh->execAll();
}
function curl_multi_select($mh, $timeout = 1.0) {
    if (!($mh instanceof CurlMultiHandle)) return -1;
    return 0;
}
function curl_multi_getcontent($ch) {
    if (!($ch instanceof CurlHandle)) return null;
    return $ch->multiContent;
}
function curl_multi_info_read($mh, &$queued_messages = null) {
    if (!($mh instanceof CurlMultiHandle)) return false;
    return $mh->infoRead($queued_messages);
}
function curl_multi_errno($mh) {
    if (!($mh instanceof CurlMultiHandle)) return 1;
    return $mh->errno;
}
function curl_multi_setopt($mh, $opt, $value) {
    if (!($mh instanceof CurlMultiHandle)) return false;
    if ($opt === 3 || $opt === 6 || $opt === 7 || $opt === 8 ||
        $opt === 13 || $opt === 30009) {
        $mh->options[$opt] = $value;
        $mh->errno = 0;
        return true;
    }
    $mh->errno = 6;
    return false;
}
function curl_multi_close($mh) {
    if ($mh instanceof CurlMultiHandle) {
        $mh->handles = [];
        $mh->contents = [];
        $mh->pending = [];
    }
    return null;
}

// ---------------------------------------------------------------------------
// WebSocket (RFC 6455)
// ---------------------------------------------------------------------------
function _aot_sha1_hex($data) {
    $len = strlen($data);
    $msg = $data . "\x80";
    while (strlen($msg) % 64 !== 56) $msg .= "\x00";
    $bits = $len * 8;
    for ($i = 7; $i >= 0; $i = $i - 1) {
        $msg .= chr(($bits >> ($i * 8)) & 0xFF);
    }
    $h0 = 0x67452301; $h1 = 0xEFCDAB89; $h2 = 0x98BADCFE;
    $h3 = 0x10325476; $h4 = 0xC3D2E1F0;
    for ($off = 0; $off < strlen($msg); $off = $off + 64) {
        $w = [];
        for ($i = 0; $i < 16; $i = $i + 1) {
            $j = $off + $i * 4;
            $w[$i] = (ord($msg[$j]) << 24) | (ord($msg[$j + 1]) << 16) |
                (ord($msg[$j + 2]) << 8) | ord($msg[$j + 3]);
        }
        for ($i = 16; $i < 80; $i = $i + 1) {
            $v = $w[$i - 3] ^ $w[$i - 8] ^ $w[$i - 14] ^ $w[$i - 16];
            $w[$i] = (($v << 1) | ($v >> 31)) & 0xFFFFFFFF;
        }
        $a = $h0; $b = $h1; $c = $h2; $d = $h3; $e = $h4;
        for ($i = 0; $i < 80; $i = $i + 1) {
            if ($i < 20) {
                $f = ($b & $c) | ((~$b) & $d);
                $k = 0x5A827999;
            } elseif ($i < 40) {
                $f = $b ^ $c ^ $d;
                $k = 0x6ED9EBA1;
            } elseif ($i < 60) {
                $f = ($b & $c) | ($b & $d) | ($c & $d);
                $k = 0x8F1BBCDC;
            } else {
                $f = $b ^ $c ^ $d;
                $k = 0xCA62C1D6;
            }
            $t = (((($a << 5) | ($a >> 27)) & 0xFFFFFFFF) + $f + $e + $k + $w[$i]) & 0xFFFFFFFF;
            $e = $d; $d = $c;
            $c = (($b << 30) | ($b >> 2)) & 0xFFFFFFFF;
            $b = $a; $a = $t;
        }
        $h0 = ($h0 + $a) & 0xFFFFFFFF;
        $h1 = ($h1 + $b) & 0xFFFFFFFF;
        $h2 = ($h2 + $c) & 0xFFFFFFFF;
        $h3 = ($h3 + $d) & 0xFFFFFFFF;
        $h4 = ($h4 + $e) & 0xFFFFFFFF;
    }
    return _aot_hex32($h0) . _aot_hex32($h1) . _aot_hex32($h2) . _aot_hex32($h3) . _aot_hex32($h4);
}

function _aot_hex32($v) {
    $digits = '0123456789abcdef';
    $out = '';
    for ($i = 28; $i >= 0; $i = $i - 4) {
        $out .= $digits[($v >> $i) & 15];
    }
    return $out;
}

function _aot_hex_bytes($hex) {
    $out = '';
    for ($i = 0; $i < strlen($hex); $i = $i + 2) {
        $out .= chr(_aot_hex_int(substr($hex, $i, 2)));
    }
    return $out;
}

function websocket_accept_key($key) {
    return base64_encode(_aot_hex_bytes(_aot_sha1_hex($key . '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')));
}

function websocket_generate_key() {
    $seed = __aot_monotonic_ms();
    $raw = '';
    for ($i = 0; $i < 16; $i = $i + 1) {
        // Split the 63-bit multiplier into two safe literals: native integer
        // literal parsing caps at 62 bits while host PHP wraps at 64 bits.
        $mult = (0x5851F42D * 4294967296) + 0x4C957F2D;
        $seed = ($seed * $mult + 1442695040888963407) & 0x7FFFFFFFFFFFFFFF;
        $raw .= chr((intdiv($seed, 8)) % 256);
    }
    return base64_encode($raw);
}

function _aot_ws_frame($opcode, $payload = '', $mask = false) {
    $op = intval($opcode);
    $len = strlen($payload);
    $head = chr(0x80 | ($op & 0x0F));            // FIN + opcode
    $maskBit = $mask ? 0x80 : 0;                 // MASK bit lives in byte 1
    if ($len < 126) {
        $head .= chr($maskBit | $len);
    } elseif ($len < 65536) {
        $head .= chr($maskBit | 126) . chr(intdiv($len, 256) % 256) . chr($len % 256);
    } else {
        $hi = intdiv($len, 0x100000000);
        $lo = $len % 0x100000000;
        $head .= chr($maskBit | 127) . chr(intdiv($hi, 0x1000000) % 256) . chr(intdiv($hi, 65536) % 256) .
            chr(intdiv($hi, 256) % 256) . chr($hi % 256) .
            chr(intdiv($lo, 0x1000000) % 256) . chr(intdiv($lo, 65536) % 256) .
            chr(intdiv($lo, 256) % 256) . chr($lo % 256);
    }
    if (!$mask) return $head . $payload;
    $key = websocket_generate_key();
    $maskKey = _aot_hex_bytes(_aot_sha1_hex($key));
    $maskKey = substr($maskKey, 0, 4);
    $head .= $maskKey;
    $out = '';
    for ($i = 0; $i < $len; $i = $i + 1) {
        $out .= chr(ord($payload[$i]) ^ ord($maskKey[$i % 4]));
    }
    return $head . $out;
}

function _aot_ws_read_frame($sock, $timeoutMs = 5000, $expectMasked = null) {
    $b = $sock->readExactly(2);
    if ($b === false) return false;
    $b0 = ord($b[0]);
    $b1 = ord($b[1]);
    // RSV bits require a negotiated extension; this runtime negotiates none.
    if (($b0 & 0x70) !== 0) return false;
    $fin = ($b0 & 0x80) !== 0;
    $opcode = $b0 & 0x0F;
    if ($opcode !== 0 && $opcode !== 1 && $opcode !== 2 &&
        $opcode !== 8 && $opcode !== 9 && $opcode !== 10) return false;
    $masked = ($b1 & 0x80) !== 0;
    if ($expectMasked !== null && $masked !== $expectMasked) return false;
    $len = $b1 & 0x7F;
    // Control frames must be final and fit in the inline length encoding.
    if ($opcode >= 8 && (!$fin || $len > 125)) return false;
    if ($len === 126) {
        $ext = $sock->readExactly(2);
        if ($ext === false) return false;
        $len = ord($ext[0]) * 256 + ord($ext[1]);
        if ($len < 126) return false;
    } elseif ($len === 127) {
        $ext = $sock->readExactly(8);
        if ($ext === false || (ord($ext[0]) & 0x80) !== 0) return false;
        $len = 0;
        for ($i = 0; $i < 8; $i = $i + 1) $len = $len * 256 + ord($ext[$i]);
        if ($len < 65536) return false;
    }
    if ($opcode === 8 && $len === 1) return false;
    $maskKey = '';
    if ($masked) {
        $maskKey = $sock->readExactly(4);
        if ($maskKey === false) return false;
    }
    $payload = '';
    if ($len > 0) {
        $payload = $sock->readExactly($len);
        if ($payload === false) return false;
    }
    if ($masked) {
        $raw = $payload;
        $payload = '';
        for ($i = 0; $i < strlen($raw); $i = $i + 1) {
            $payload .= chr(ord($raw[$i]) ^ ord($maskKey[$i % 4]));
        }
    }
    return ['fin' => $fin, 'opcode' => $opcode, 'payload' => $payload, 'masked' => $masked];
}

class WebSocketConnection {
    public $socket = null;
    public $role = 'server';

    function __construct($socket, $role = 'server') {
        $this->socket = $socket;
        $this->role = $role;
    }

    function sendFrame($opcode, $payload = '') {
        $mask = $this->role === 'client';
        return $this->socket->sendAll(_aot_ws_frame($opcode, $payload, $mask)) !== false;
    }

    function send($text) { return $this->sendFrame(1, $text); }
    function sendBinary($data) { return $this->sendFrame(2, $data); }
    function ping($data = '') { return $this->sendFrame(9, $data); }
    function pong($data = '') { return $this->sendFrame(10, $data); }
    function close($code = 1000, $reason = '') {
        $payload = chr(intdiv($code, 256) % 256) . chr($code % 256) . $reason;
        $ok = $this->sendFrame(8, $payload);
        $this->socket->close();
        return $ok;
    }

    /** Receive one data message, coalescing continuation frames and auto-pong. */
    function recv($timeoutMs = 5000) {
        $op = 0;
        $buf = '';
        $fragmented = false;
        while (true) {
            $frame = _aot_ws_read_frame($this->socket, $timeoutMs, $this->role === 'server');
            if ($frame === false) return false;
            $code = $frame['opcode'];
            if ($code === 9) {
                $this->pong($frame['payload']);
                continue;
            }
            if ($code === 10) continue;
            if ($code === 8) {
                return ['type' => 'close', 'code' => 1000, 'data' => $frame['payload']];
            }
            if ($code === 0) {
                if (!$fragmented) return false;
                $buf .= $frame['payload'];
                if ($frame['fin']) return ['type' => $op === 2 ? 'binary' : 'text', 'data' => $buf];
                continue;
            }
            if ($code === 1 || $code === 2) {
                if ($fragmented) return false;
                $op = $code;
                $buf = $frame['payload'];
                if ($frame['fin']) return ['type' => $op === 2 ? 'binary' : 'text', 'data' => $buf];
                $fragmented = true;
                continue;
            }
            return false;
        }
    }
}

class WebSocketServer {
    public $http = null;
    public $host = '127.0.0.1';
    public $port = 0;

    function __construct($host = '127.0.0.1', $port = 0) {
        $this->host = $host;
        $this->port = $port;
        $this->http = new HttpServer($host, $port);
    }

    function accept($timeoutMs = 1000) {
        $req = $this->http->accept($timeoutMs);
        if ($req === false) return false;
        $upgrade = isset($req->headers['upgrade']) ? strtolower($req->headers['upgrade']) : '';
        $key = isset($req->headers['sec-websocket-key']) ? $req->headers['sec-websocket-key'] : '';
        if ($upgrade !== 'websocket' || $key === '') {
            $req->respond(400, 'Expected WebSocket upgrade');
            $req->socket->close();
            return false;
        }
        $accept = websocket_accept_key($key);
        $resp = "HTTP/1.1 101 Switching Protocols\r\n" .
            "Upgrade: websocket\r\nConnection: Upgrade\r\n" .
            'Sec-WebSocket-Accept: ' . $accept . "\r\n\r\n";
        if ($req->socket->sendAll($resp) === false) {
            $req->socket->close();
            return false;
        }
        return new WebSocketConnection($req->socket, 'server');
    }

    function serve($callback, $maxConnections = 1, $timeoutMs = 1000) {
        $count = 0;
        while ($count < $maxConnections) {
            $conn = $this->accept($timeoutMs);
            if ($conn === false) break;
            $callback($conn);
            $count = $count + 1;
        }
        return $count;
    }

    function close() {
        if ($this->http !== null) $this->http->close();
    }
}

class WebSocketClient {
    public $socket = null;
    public $conn = null;
    public $url = '';
    public $error = '';

    function connect($url) {
        $this->error = '';
        $this->url = $url;
        $u = Http::parseUrl($url);
        if ($u['scheme'] !== 'ws') {
            $this->error = 'Unsupported WebSocket scheme: ' . $u['scheme'];
            return false;
        }
        $resolved = _aot_sock_resolve_addr($u['host'], $u['port']);
        if ($resolved === false) { $this->error = 'Could not resolve host'; return false; }
        $sock = Socket::create($resolved['family'], 1, 0);
        if ($sock === false) { $this->error = 'Could not create socket'; return false; }
        if (!$sock->connect($u['host'], $u['port'])) {
            $this->error = 'Could not connect: ' . socket_strerror($sock->lastError());
            return false;
        }
        $key = websocket_generate_key();
        $target = $u['path'];
        if ($u['query'] !== '') $target .= '?' . $u['query'];
        $req = 'GET ' . $target . " HTTP/1.1\r\n" .
            'Host: ' . _aot_sock_url_host($u['host']) . ':' . $u['port'] . "\r\n" .
            "Upgrade: websocket\r\nConnection: Upgrade\r\n" .
            'Sec-WebSocket-Key: ' . $key . "\r\n" .
            "Sec-WebSocket-Version: 13\r\n\r\n";
        if ($sock->sendAll($req) === false) { $sock->close(); $this->error = 'Handshake send failed'; return false; }
        $head = '';
        while (strlen($head) < 65536) {
            $ch = $sock->recv(1);
            if ($ch === false || strlen($ch) === 0) break;
            $head .= $ch;
            if (strlen($head) >= 4 && substr($head, -4) === "\r\n\r\n") break;
        }
        $sep = strpos($head, "\r\n\r\n");
        if ($sep === false || strpos($head, '101') === false) {
            $sock->close();
            $this->error = 'Handshake rejected';
            return false;
        }
        $expected = websocket_accept_key($key);
        $lines = explode("\r\n", substr($head, 0, $sep));
        $matched = false;
        for ($i = 0; $i < count($lines); $i = $i + 1) {
            if (strncmp(strtolower($lines[$i]), 'sec-websocket-accept:', 21) === 0) {
                if (trim(substr($lines[$i], 21)) === $expected) $matched = true;
            }
        }
        if (!$matched) { $sock->close(); $this->error = 'Invalid Sec-WebSocket-Accept'; return false; }
        $this->socket = $sock;
        $this->conn = new WebSocketConnection($sock, 'client');
        return true;
    }

    function send($text) { return $this->conn !== null ? $this->conn->send($text) : false; }
    function sendBinary($data) { return $this->conn !== null ? $this->conn->sendBinary($data) : false; }
    function recv($timeoutMs = 5000) { return $this->conn !== null ? $this->conn->recv($timeoutMs) : false; }
    function ping($data = '') { return $this->conn !== null ? $this->conn->ping($data) : false; }
    function close($code = 1000, $reason = '') {
        if ($this->conn !== null) return $this->conn->close($code, $reason);
        return false;
    }
}

function websocket_encode_frame($opcode, $payload = '', $mask = false) {
    return _aot_ws_frame($opcode, $payload, $mask);
}

// ---------------------------------------------------------------------------
// DNS record queries (checkdnsrr / dns_get_record / getmxrr / gethostbyaddr)
// ---------------------------------------------------------------------------
function _aot_dns_qtype($name) {
    $t = strtoupper('' . $name);
    if ($t === 'A') return 1;
    if ($t === 'NS') return 2;
    if ($t === 'CNAME') return 5;
    if ($t === 'SOA') return 6;
    if ($t === 'PTR') return 12;
    if ($t === 'HINFO') return 13;
    if ($t === 'MX') return 15;
    if ($t === 'TXT') return 16;
    if ($t === 'AAAA') return 28;
    if ($t === 'SRV') return 33;
    if ($t === 'NAPTR') return 35;
    if ($t === 'ANY' || $t === '*') return 255;
    return 0;
}
function _aot_dns_name($resp, $pos) {
    $n = strlen($resp);
    $parts = [];
    $jumps = 0;
    $next = $pos;
    $sawPointer = false;
    while ($pos < $n && $jumps < 16) {
        $len = ord($resp[$pos]);
        if ($len === 0) {
            if (!$sawPointer) $next = $pos + 1;
            break;
        }
        if (($len & 0xC0) === 0xC0) {
            if ($pos + 1 >= $n) return false;
            $target = (($len & 0x3F) << 8) + ord($resp[$pos + 1]);
            if (!$sawPointer) $next = $pos + 2;
            $sawPointer = true;
            $pos = $target;
            $jumps = $jumps + 1;
            continue;
        }
        if (($len & 0xC0) !== 0 || $pos + 1 + $len > $n) return false;
        $parts[] = substr($resp, $pos + 1, $len);
        $pos = $pos + 1 + $len;
        if (!$sawPointer) $next = $pos;
    }
    return [implode('.', $parts), $next];
}
function _aot_dns_query_type($udp, $serverIp, $host, $qtype) {
    $qname = '';
    $labels = explode('.', $host);
    foreach ($labels as $label) {
        if (strlen($label) === 0) continue;
        if (strlen($label) > 63) return false;
        $qname .= chr(strlen($label)) . $label;
    }
    $header = "\x12\x34" . "\x01\x00" . "\x00\x01" . "\x00\x00" . "\x00\x00" . "\x00\x00";
    $query = $header . $qname . "\x00" . chr(($qtype >> 8) & 0xFF) . chr($qtype & 0xFF) . "\x00\x01";
    if (__aot_sock_connect($udp, _aot_sock_addr($serverIp, 53)) !== true) return false;
    if (__aot_sock_send($udp, $query) !== strlen($query)) return false;
    if (__aot_sock_poll($udp, 2000) !== 1) return false;
    $resp = __aot_sock_recv($udp, 2048);
    if (!is_string($resp) || strlen($resp) < 12) return false;
    if ((ord($resp[2]) & 0x80) === 0) return false;
    $rcode = ord($resp[3]) & 0x0F;
    if ($rcode !== 0) return false;
    $qdcount = ord($resp[4]) * 256 + ord($resp[5]);
    $ancount = ord($resp[6]) * 256 + ord($resp[7]);
    $pos = 12;
    for ($i = 0; $i < $qdcount; $i = $i + 1) {
        $nm = _aot_dns_name($resp, $pos);
        if ($nm === false) return false;
        $pos = $nm[1] + 4;
    }
    $out = [];
    for ($i = 0; $i < $ancount; $i = $i + 1) {
        $nm = _aot_dns_name($resp, $pos);
        if ($nm === false) return false;
        $pos = $nm[1];
        if ($pos + 10 > strlen($resp)) return false;
        $rtype = ord($resp[$pos]) * 256 + ord($resp[$pos + 1]);
        $rclass = ord($resp[$pos + 2]) * 256 + ord($resp[$pos + 3]);
        // TTL occupies bytes 4..7, RDLENGTH occupies bytes 8..9.
        $ttl = (ord($resp[$pos + 4]) << 24) + (ord($resp[$pos + 5]) << 16)
            + (ord($resp[$pos + 6]) << 8) + ord($resp[$pos + 7]);
        $rdlen = ord($resp[$pos + 8]) * 256 + ord($resp[$pos + 9]);
        $pos = $pos + 10;
        $rdata = ($pos + $rdlen <= strlen($resp)) ? substr($resp, $pos, $rdlen) : '';
        $pos = $pos + $rdlen;
        if ($rclass !== 1) continue;
        if ($qtype !== 255 && $rtype !== $qtype && $rtype !== 5 && $rtype !== 1) continue;
        $out[] = ['name' => $nm[0], 'type' => $rtype, 'ttl' => $ttl, 'rdata' => $rdata];
    }
    return $out;
}
function _aot_dns_records($host, $qtype) {
    $h = trim('' . $host, " \t\r\n.");
    if ($h === '') return [];
    $ip = _aot_sock_parse_ipv4($h);
    if ($ip !== false) {
        return $qtype === 1 ? [['name' => $h, 'type' => 1, 'ttl' => 0, 'rdata' => $ip]] : [];
    }
    if (strcasecmp($h, 'localhost') === 0) {
        return $qtype === 1 ? [['name' => 'localhost', 'type' => 1, 'ttl' => 0, 'rdata' => "\x7f\x00\x00\x01"]] : [];
    }
    $servers = _aot_sock_resolvers();
    foreach ($servers as $server) {
        $udp = __aot_sock_open(2, 2, 0);
        if ($udp === false) continue;
        $res = _aot_dns_query_type($udp, $server, $h, $qtype);
        __aot_sock_close($udp);
        if (is_array($res) && count($res) > 0) return $res;
    }
    return [];
}
function _aot_dns_rdata_fields($rec) {
    $type = $rec['type'];
    $data = $rec['rdata'];
    $out = ['host' => $rec['name'], 'type' => 'A', 'class' => 'IN', 'ttl' => $rec['ttl']];
    if ($type === 1 && strlen($data) === 4) {
        $out['type'] = 'A';
        $out['ip'] = ord($data[0]) . '.' . ord($data[1]) . '.' . ord($data[2]) . '.' . ord($data[3]);
    } elseif ($type === 28 && strlen($data) === 16) {
        $out['type'] = 'AAAA';
        $parts = [];
        for ($i = 0; $i < 16; $i += 2) $parts[] = str_pad(dechex(ord($data[$i]) * 256 + ord($data[$i + 1])), 4, '0', STR_PAD_LEFT);
        $out['ipv6'] = implode(':', $parts);
    } elseif ($type === 15 && strlen($data) >= 3) {
        $out['type'] = 'MX';
        $out['pri'] = ord($data[0]) * 256 + ord($data[1]);
        $nm = _aot_dns_name($data, 2);
        $out['target'] = $nm === false ? '' : $nm[0];
    } elseif ($type === 2 || $type === 5 || $type === 12) {
        $out['type'] = ($type === 2) ? 'NS' : (($type === 5) ? 'CNAME' : 'PTR');
        $nm = _aot_dns_name($data, 0);
        $out['target'] = $nm === false ? '' : $nm[0];
    } elseif ($type === 16) {
        $out['type'] = 'TXT';
        $entries = [];
        $pos = 0;
        while ($pos < strlen($data)) {
            $l = ord($data[$pos]);
            $pos = $pos + 1;
            $entries[] = substr($data, $pos, $l);
            $pos = $pos + $l;
        }
        $out['entries'] = $entries;
        $out['txt'] = implode('', $entries);
    } elseif ($type === 6) {
        $out['type'] = 'SOA';
        $nm = _aot_dns_name($data, 0);
        $out['mname'] = $nm === false ? '' : $nm[0];
        $p = $nm === false ? 0 : $nm[1];
        $nm2 = _aot_dns_name($data, $p);
        $out['rname'] = $nm2 === false ? '' : $nm2[0];
        $p = $nm2 === false ? $p : $nm2[1];
        if ($p + 20 <= strlen($data)) {
            $out['serial'] = 0; $out['refresh'] = 0; $out['retry'] = 0;
            $out['expire'] = 0; $out['min-ttl'] = 0;
        }
    } else {
        $out['type'] = 'TYPE' . $type;
    }
    return $out;
}
function _aot_dns_type_mask($type) {
    if ($type === DNS_ANY) return [1, 28, 5, 15, 2, 16, 12, 6];
    $map = [
        DNS_A => 1, DNS_NS => 2, DNS_CNAME => 5, DNS_SOA => 6, DNS_PTR => 12,
        DNS_HINFO => 13, DNS_MX => 15, DNS_TXT => 16, DNS_AAAA => 28,
        DNS_SRV => 33, DNS_NAPTR => 35,
    ];
    $types = [];
    foreach ($map as $flag => $qtype) {
        if (((intval($type) & $flag) !== 0) && !in_array($qtype, $types, true)) $types[] = $qtype;
    }
    return $types;
}
function dns_get_record($hostname, $type = DNS_ANY, &$authns = null, &$addtl = null, $raw = false) {
    if (strcasecmp(trim('' . $hostname, " \t\r\n."), 'localhost') === 0) return [];
    $types = _aot_dns_type_mask($type);
    $out = [];
    foreach ($types as $qtype) {
        $recs = _aot_dns_records($hostname, $qtype);
        foreach ($recs as $rec) {
            if ($raw) $out[] = $rec;
            else $out[] = _aot_dns_rdata_fields($rec);
        }
    }
    return $out;
}
function checkdnsrr($host, $type = 'MX') {
    $q = _aot_dns_qtype($type);
    if ($q === 0) return false;
    $types = ($q === 255) ? _aot_dns_type_mask(DNS_ANY) : [$q];
    foreach ($types as $t) {
        if (count(_aot_dns_records($host, $t)) > 0) return true;
    }
    return false;
}
function dns_check_record($host, $type = 'MX') {
    return checkdnsrr($host, $type);
}
function getmxrr($hostname, &$mxhosts, &$weight = null) {
    $mxhosts = [];
    $weight = [];
    $recs = _aot_dns_records($hostname, 15);
    foreach ($recs as $rec) {
        if ($rec['type'] !== 15) continue;
        $f = _aot_dns_rdata_fields($rec);
        $weight[] = $f['pri'];
        $mxhosts[] = $f['target'];
    }
    return count($mxhosts) > 0;
}
function dns_get_mx($hostname, &$mxhosts, &$weight = null) {
    return getmxrr($hostname, $mxhosts, $weight);
}
function gethostbyaddr($ip) {
    $addr = '' . $ip;
    // Check local hosts file first, matching OS resolver behavior for loopback.
    $hostsPath = getenv('WINDIR');
    if ($hostsPath !== false && $hostsPath !== '') $hostsPath = $hostsPath . '\\System32\\drivers\\etc\\hosts';
    else $hostsPath = '/etc/hosts';
    if (file_exists($hostsPath)) {
        $txt = __aot_file_read($hostsPath);
        if (is_string($txt)) {
            $lines = explode("\n", $txt);
            foreach ($lines as $line) {
                $line = trim($line);
                if ($line === '' || $line[0] === '#') continue;
                $parts = preg_split('/\s+/', $line);
                if (count($parts) >= 2 && $parts[0] === $addr) return $parts[1];
            }
        }
    }
    $oct = explode('.', $addr);
    if (count($oct) !== 4 || _aot_sock_parse_ipv4($addr) === false) return false;
    $qname = $oct[3] . '.' . $oct[2] . '.' . $oct[1] . '.' . $oct[0] . '.in-addr.arpa';
    $recs = _aot_dns_records($qname, 12);
    foreach ($recs as $rec) {
        if ($rec['type'] === 12) {
            $f = _aot_dns_rdata_fields($rec);
            return $f['target'];
        }
    }
    // PHP returns the original address when a valid IP has no PTR record.
    return $addr;
}
function gethostname() {
    $h = getenv('COMPUTERNAME');
    if ($h === false || $h === '') $h = getenv('HOSTNAME');
    if ($h === false || $h === '') {
        // Linux CI containers often export neither HOSTNAME nor COMPUTERNAME.
        if (file_exists('/etc/hostname')) {
            $txt = __aot_file_read('/etc/hostname');
            if (is_string($txt)) {
                $name = trim($txt);
                if ($name !== '') return $name;
            }
        }
    }
    return ($h === false) ? '' : $h;
}

// ---------------------------------------------------------------------------
// HTTP/3 over QUIC v1 (RFC 9000 / 9001 / 9114) with QPACK (RFC 9204)
// ---------------------------------------------------------------------------
function _aot_qv($v) {
    $v = intval($v);
    if ($v < 0) $v = 0;
    if ($v < 64) return chr($v);
    if ($v < 16384) return chr(0x40 | (($v >> 8) & 0x3f)) . chr($v & 255);
    if ($v < 1073741824) {
        return chr(0x80 | (($v >> 24) & 0x3f)) . chr(($v >> 16) & 255) .
            chr(($v >> 8) & 255) . chr($v & 255);
    }
    $out = chr(0xC0 | (($v >> 56) & 0x3f));
    for ($i = 6; $i >= 0; $i--) $out .= chr(($v >> (8 * $i)) & 255);
    return $out;
}
function _aot_qv_read($buf, &$pos) {
    $n = strlen($buf);
    if ($pos >= $n) return false;
    $b0 = ord($buf[$pos]);
    $len = 1 << ($b0 >> 6);
    if ($pos + $len > $n) return false;
    if ($len === 1) $v = $b0 & 0x3f;
    elseif ($len === 2) $v = (($b0 & 0x3f) << 8) | ord($buf[$pos + 1]);
    elseif ($len === 4) {
        $v = (($b0 & 0x3f) << 24) | (ord($buf[$pos + 1]) << 16) |
            (ord($buf[$pos + 2]) << 8) | ord($buf[$pos + 3]);
    } else {
        $hi = $b0 & 0x3f;
        $lo = (ord($buf[$pos + 1]) << 24) | (ord($buf[$pos + 2]) << 16) |
            (ord($buf[$pos + 3]) << 8) | ord($buf[$pos + 4]);
        $v = $hi === 0 ? $lo : intval($hi * 4294967296.0 + $lo);
    }
    $pos += $len;
    return $v;
}
function _aot_h3_gcm_seal($key, $nonce, $aad, $plain) {
    $exp = _aot_aes_expand($key);
    if ($exp === false) return false;
    $ct = _aot_aes_gcm_crypt($plain, $exp[0], $exp[1], $nonce);
    $tag = _aot_aes_gcm_tag($exp[0], $exp[1], $nonce, $aad, $ct);
    return $ct . $tag;
}
function _aot_h3_gcm_open($key, $nonce, $aad, $data) {
    $len = strlen($data);
    if ($len < 16) return false;
    $ct = substr($data, 0, $len - 16);
    $tag = substr($data, $len - 16);
    $exp = _aot_aes_expand($key);
    if ($exp === false) return false;
    $want = _aot_aes_gcm_tag($exp[0], $exp[1], $nonce, $aad, $ct);
    if (!hash_equals($want, $tag)) return false;
    return _aot_aes_gcm_crypt($ct, $exp[0], $exp[1], $nonce);
}
function _aot_quic_nonce($iv, $pn) {
    $out = substr($iv, 0, 4);
    for ($i = 0; $i < 8; $i++) {
        $shift = (7 - $i) * 8;
        $out .= chr(ord($iv[4 + $i]) ^ (($pn >> $shift) & 255));
    }
    return $out;
}
function _aot_h3_quic_keyset($secret) {
    $key = _aot_tls13_hkdf_expand_label($secret, 'quic key', '', 16);
    $iv = _aot_tls13_hkdf_expand_label($secret, 'quic iv', '', 12);
    $hp = _aot_tls13_hkdf_expand_label($secret, 'quic hp', '', 16);
    if (!is_string($key) || !is_string($iv) || !is_string($hp)) return false;
    return ['key' => $key, 'iv' => $iv, 'hp' => $hp];
}
function _aot_h3_initial_keys($dcid, $isClient) {
    $salt = hex2bin('38762cf7f55934b34d179ae6a4c80cadccbb7f0a');
    $initial = _aot_tls13_hkdf_extract($salt, $dcid);
    if ($initial === false) return false;
    $sec = _aot_tls13_hkdf_expand_label($initial, $isClient ? 'client in' : 'server in', '', 32);
    if (!is_string($sec)) return false;
    return _aot_h3_quic_keyset($sec);
}
function _aot_h3_initial_keys_both($dcid) {
    $c = _aot_h3_initial_keys($dcid, true);
    $s = _aot_h3_initial_keys($dcid, false);
    if ($c === false || $s === false) return false;
    return ['c' => $c, 's' => $s];
}
function _aot_quic_hp($packet, $pnOffset, $pnLen, $hpKey, $long) {
    $sample = substr($packet, $pnOffset + 4, 16);
    if (strlen($sample) !== 16) return false;
    $exp = _aot_aes_expand($hpKey);
    if ($exp === false) return false;
    $mask = _aot_aes_enc_block($sample, $exp[0], $exp[1]);
    $first = ord($packet[0]) ^ (ord($mask[0]) & ($long ? 0x0f : 0x1f));
    $out = chr($first);
    if ($pnOffset > 1) $out .= substr($packet, 1, $pnOffset - 1);
    for ($i = 0; $i < $pnLen; $i++) {
        $out .= chr(ord($packet[$pnOffset + $i]) ^ ord($mask[1 + $i]));
    }
    $out .= substr($packet, $pnOffset + $pnLen);
    return $out;
}
function _aot_h3_peer_addr() {
    $b = [];
    for ($i = 0; $i < 8; $i++) $b[] = __aot_sock_peer_byte($i);
    $port = ($b[2] << 8) | $b[3];
    $ipb = chr($b[4]) . chr($b[5]) . chr($b[6]) . chr($b[7]);
    $addr = _aot_sock_addr($ipb, $port);
    $key = $b[4] . '.' . $b[5] . '.' . $b[6] . '.' . $b[7] . ':' . $port;
    return ['addr' => $addr, 'key' => $key];
}
function _aot_h3_udp_send(&$q, $data, $toAddr = '') {
    if ($q['role'] === 'client') {
        if (!empty($q['migrated'])) {
            $addr = $toAddr !== '' ? $toAddr : $q['clientPeerAddr'];
            $n = __aot_sock_sendto($q['sock']->fd, $data, $addr);
            return $n !== false && $n > 0;
        }
        return $q['sock']->send($data) !== false;
    }
    $addr = $toAddr !== '' ? $toAddr : $q['peerAddr'];
    $n = __aot_sock_sendto($q['sock']->fd, $data, $addr);
    return $n !== false && $n > 0;
}
function _aot_h3_udp_recv(&$q, $timeoutMs) {
    $r = $q['sock']->poll($timeoutMs);
    if ($r !== 1) return false;
    if ($q['role'] === 'client' && empty($q['migrated'])) {
        $d = $q['sock']->recv(65535);
        if ($d === false || strlen($d) === 0) return false;
        return ['data' => $d, 'key' => $q['peerKey'], 'addr' => $q['peerAddr']];
    }
    $d = __aot_sock_recvfrom($q['sock']->fd, 65535);
    if ($d === false) return false;
    $p = _aot_h3_peer_addr();
    return ['data' => $d, 'key' => $p['key'], 'addr' => $p['addr']];
}
function _aot_h3_ack_frame(&$q, $level) {
    if ($q['ackMin'][$level] < 0) return '';
    $largest = $q['ackMax'][$level];
    $floor = $q['ackMin'][$level];
    // Build acknowledged blocks from largest downwards (max 48 blocks).
    $segs = [];
    $p = $largest;
    while ($p >= $floor && count($segs) < 48) {
        if (isset($q['rxSeen'][$level][$p])) {
            $lo = $p;
            while ($lo - 1 >= $floor && isset($q['rxSeen'][$level][$lo - 1])) $lo--;
            $segs[] = [$p, $lo];
            $p = $lo - 1;
        } else {
            $p--;
        }
    }
    if (count($segs) === 0) return '';
    $out = "\x02" . _aot_qv($largest) . _aot_qv(0) .
        _aot_qv(count($segs) - 1) . _aot_qv($segs[0][0] - $segs[0][1]);
    for ($i = 1; $i < count($segs); $i++) {
        // RFC 9000 19.3.1: decoder computes largest_next = smallest_prev - gap - 2,
        // so the gap value is smallest_prev - largest_next - 2.
        $gap = ($segs[$i - 1][1] - 2) - $segs[$i][0];
        $out .= _aot_qv($gap < 0 ? 0 : $gap) . _aot_qv($segs[$i][0] - $segs[$i][1]);
    }
    return $out;
}
function _aot_h3_send_packet(&$q, $level, $frames, $padTo = 0, $record = true) {
    $isClient = ($q['role'] === 'client');
    if (!isset($q['keys'][$level])) return false;
    $ks = $q['keys'][$level][$isClient ? 'c' : 's'];
    if (!is_array($ks)) return false;
    // RFC 9000: 0-RTT and 1-RTT share the application-data packet number space.
    $space = ($level === 'early') ? 'app' : $level;
    $pn = $q['pnTx'][$space];
    $q['pnTx'][$space] = $pn + 1;
    $pnLen = 4;
    $pnBytes = chr(($pn >> 24) & 255) . chr(($pn >> 16) & 255) . chr(($pn >> 8) & 255) . chr($pn & 255);
    if ($level === 'app') {
        $hdr = chr(0x40 | ($pnLen - 1)) . $q['dcid'];
        $pnOffset = strlen($hdr);
        $long = false;
    } else {
        $typeBits = ($level === 'initial') ? 0x00 : (($level === 'handshake') ? 0x20 : 0x10);
        $prefix = chr(0xC0 | $typeBits | ($pnLen - 1)) . "\x00\x00\x00\x01" .
            chr(strlen($q['dcid'])) . $q['dcid'] . chr(strlen($q['scid'])) . $q['scid'];
        if ($level === 'initial') {
            $token = isset($q['token']) ? $q['token'] : '';
            $prefix .= _aot_qv(strlen($token)) . $token;
        }
        if ($padTo > 0) {
            $lenField = _aot_qv(1200);
            $fixed = strlen($prefix) + strlen($lenField) + $pnLen + 16;
            $plen = $padTo - $fixed;
            if ($plen < strlen($frames)) $plen = strlen($frames);
            if ($plen > strlen($frames)) $frames .= str_repeat("\x00", $plen - strlen($frames));
        }
        $hdr = $prefix . _aot_qv(strlen($frames) + $pnLen + 16);
        $pnOffset = strlen($hdr);
        $long = true;
    }
    $aad = $hdr . $pnBytes;
    $nonce = _aot_quic_nonce($ks['iv'], $pn);
    $ct = _aot_h3_gcm_seal($ks['key'], $nonce, $aad, $frames);
    if ($ct === false) return false;
    $packet = $aad . $ct;
    if ($record) {
        $q['sent'][$space][$pn] = ['t' => __aot_monotonic_ms(), 'frames' => $frames];
        if (count($q['sent'][$space]) > 256) {
            $keys = array_keys($q['sent'][$space]);
            sort($keys);
            for ($i = 0; $i < 64 && count($q['sent'][$space]) > 192; $i++) unset($q['sent'][$space][$keys[$i]]);
        }
    }
    return _aot_quic_hp($packet, $pnOffset, $pnLen, $ks['hp'], $long);
}
function _aot_h3_on_acked(&$q, $level, $lo, $hi, $largest) {
    $now = __aot_monotonic_ms();
    for ($pn = $lo; $pn <= $hi; $pn++) {
        if (isset($q['sent'][$level][$pn])) {
            if ($pn === $largest && !isset($q['rttSampled'][$level][$pn])) {
                $sample = $now - $q['sent'][$level][$pn]['t'];
                if ($sample > 0) {
                    $q['rtt'] = $q['rtt'] < 1 ? $sample : intval(($q['rtt'] * 7 + $sample) / 8);
                    if ($q['rtt'] < 1) $q['rtt'] = 1;
                    $q['rttSampled'][$level][$pn] = true;
                }
            }
            unset($q['sent'][$level][$pn]);
        }
    }
    if ($largest > $q['maxAcked'][$level]) {
        $q['maxAcked'][$level] = $largest;
        $q['rtoMult'][$level] = 1;
    }
    // Packet-threshold fast retransmit: packets 3+ below largest still unacked
    // (and not yet re-sent for a smaller largest) are presumed lost.
    $thresh = $largest - 3;
    if ($thresh > $q['lostMarked'][$level]) {
        $keys = array_keys($q['sent'][$level]);
        sort($keys);
        for ($i = 0; $i < count($keys); $i++) {
            if ($keys[$i] <= $thresh && $keys[$i] > $q['lostMarked'][$level]) {
                $info = $q['sent'][$level][$keys[$i]];
                $pkt = _aot_h3_send_packet($q, $level, $info['frames']);
                if ($pkt !== false) _aot_h3_udp_send($q, $pkt);
            }
        }
        $q['lostMarked'][$level] = $thresh;
    }
}
function _aot_h3x_dbg($msg) {
    @file_put_contents('tests/_h3xdbg.log', $msg . "\n", FILE_APPEND);
}
function _aot_h3_retransmit_check(&$q) {
    if ($q['closed'] || $q['error'] !== '') return;
    $now = __aot_monotonic_ms();
    $levels = ['initial', 'handshake', 'app'];
    for ($li = 0; $li < 3; $li++) {
        $level = $levels[$li];
        if (count($q['sent'][$level]) === 0) { $q['rtoMult'][$level] = 1; continue; }
        $rto = (2 * $q['rtt'] + 200) * $q['rtoMult'][$level];
        $oldest = 0;
        foreach ($q['sent'][$level] as $info) {
            if ($oldest === 0 || $info['t'] < $oldest) $oldest = $info['t'];
        }
        if ($now - $oldest <= $rto) continue;
        _aot_h3c_dbg('RTO level=' . $level . ' pending=' . count($q['sent'][$level]) . ' rto=' . $rto . ' rtt=' . $q['rtt']);
        $pending = $q['sent'][$level];
        $q['sent'][$level] = [];
        $q['rtoMult'][$level] = $q['rtoMult'][$level] < 8 ? $q['rtoMult'][$level] * 2 : 16;
        // RFC 9002: an RTO must not burst-retransmit every outstanding packet.
        // Send a small prefix now and refresh the timestamps of the rest so
        // subsequent RTOs spread them out instead of flooding the socket.
        $burstLimit = 4;
        foreach ($pending as $pn => $info) {
            if ($burstLimit > 0) {
                $burstLimit = $burstLimit - 1;
                $pkt = _aot_h3_send_packet($q, $level, $info['frames']);
                if ($pkt !== false) _aot_h3_udp_send($q, $pkt);
            } else {
                $info['t'] = $now;
                $q['sent'][$level][$pn] = $info;
            }
        }
    }
}
function _aot_h3_dirty_ack(&$q, $level) {
    // A decrypted (ack-eliciting) packet always re-arms an ACK: the peer may be
    // retransmitting because our previous ACK datagram was lost.
    if ($q['forceAck'][$level]) {
        $q['forceAck'][$level] = false;
        $q['ackSentN'][$level] = count($q['rxSeen'][$level]);
        return false;
    }
    if ($q['ackMin'][$level] < 0) return true;
    $n = count($q['rxSeen'][$level]);
    if (isset($q['ackSentN'][$level]) && $q['ackSentN'][$level] === $n) return true;
    $q['ackSentN'][$level] = $n;
    return false;
}
function _aot_h3_send_ack(&$q, $level) {
    if (_aot_h3_dirty_ack($q, $level)) return true;
    $frames = _aot_h3_ack_frame($q, $level);
    if ($frames === '') return true;
    $pad = ($level === 'initial' && $q['role'] === 'client') ? 1200 : 0;
    $pkt = _aot_h3_send_packet($q, $level, $frames, $pad, false);
    if ($pkt === false) return false;
    return _aot_h3_udp_send($q, $pkt);
}
function _aot_h3_open_packet(&$q, $level, $data, $start, $pnOffset, $packetEnd, $long) {
    $isClient = ($q['role'] === 'client');
    if (!isset($q['keys'][$level])) return false;
    $ks = $q['keys'][$level][$isClient ? 's' : 'c'];
    if (!is_array($ks)) return false;
    $space = ($level === 'early') ? 'app' : $level;
    $sampleOff = $pnOffset + 4;
    if ($sampleOff + 16 > $packetEnd) return false;
    $sample = substr($data, $sampleOff, 16);
    $exp = _aot_aes_expand($ks['hp']);
    if ($exp === false) return false;
    $mask = _aot_aes_enc_block($sample, $exp[0], $exp[1]);
    $first = ord($data[$start]) ^ (ord($mask[0]) & ($long ? 0x0f : 0x1f));
    $pnLen = ($first & 3) + 1;
    if ($pnOffset + $pnLen > $packetEnd) return false;
    $pnBytes = '';
    for ($i = 0; $i < $pnLen; $i++) $pnBytes .= chr(ord($data[$pnOffset + $i]) ^ ord($mask[1 + $i]));
    $trunc = 0;
    for ($i = 0; $i < $pnLen; $i++) $trunc = ($trunc << 8) | ord($pnBytes[$i]);
    $largest = $q['pnRxLargest'][$space];
    $bits = $pnLen * 8;
    $win = 1;
    for ($i = 0; $i < $bits; $i++) $win = $win * 2;
    if ($largest < 0) {
        $pn = $trunc;
    } else {
        $expected = $largest + 1;
        $cand = intval($expected / $win) * $win + $trunc;
        $half = intdiv($win, 2);
        if ($cand + $half <= $expected) $cand += $win;
        elseif ($cand > $expected + $half) $cand -= $win;
        $pn = $cand;
    }
    $hdrBefore = substr($data, $start, $pnOffset - $start);
    $aad = chr($first) . substr($hdrBefore, 1) . $pnBytes;
    $ctStart = $pnOffset + $pnLen;
    $ct = substr($data, $ctStart, $packetEnd - $ctStart);
    $payload = _aot_h3_gcm_open($ks['key'], _aot_quic_nonce($ks['iv'], $pn), $aad, $ct);
    if ($payload === false) {
        return false;
    }
    if (isset($q['rxSeen'][$space][$pn])) return false;
    $q['rxSeen'][$space][$pn] = true;
    if ($pn > $largest) $q['pnRxLargest'][$space] = $pn;
    if ($q['ackMin'][$space] < 0 || $pn < $q['ackMin'][$space]) $q['ackMin'][$space] = $pn;
    if ($pn > $q['ackMax'][$space]) $q['ackMax'][$space] = $pn;
    return ['payload' => $payload, 'pn' => $pn];
}
function _aot_h3_crypto_push(&$q, $level, $off, $data) {
    $expected = $q['rxCryptoOff'][$level];
    if ($off + strlen($data) <= $expected) return;
    if ($off > $expected) {
        $q['rxCryptoFrags'][$level][$off] = $data;
        return;
    }
    if ($off < $expected) $data = substr($data, $expected - $off);
    $q['rxCryptoBuf'][$level] .= $data;
    $q['rxCryptoOff'][$level] = $expected + strlen($data);
    while (true) {
        $cur = $q['rxCryptoOff'][$level];
        if (!isset($q['rxCryptoFrags'][$level][$cur])) break;
        $d = $q['rxCryptoFrags'][$level][$cur];
        unset($q['rxCryptoFrags'][$level][$cur]);
        if (strlen($d) === 0) break;
        $q['rxCryptoBuf'][$level] .= $d;
        $q['rxCryptoOff'][$level] = $cur + strlen($d);
    }
    $buf = $q['rxCryptoBuf'][$level];
    $pos = 0;
    $n = strlen($buf);
    while ($n - $pos >= 4) {
        $mlen = (ord($buf[$pos + 1]) << 16) | (ord($buf[$pos + 2]) << 8) | ord($buf[$pos + 3]);
        if ($n - $pos < 4 + $mlen) break;
        $q['rxMsgs'][$level][] = substr($buf, $pos, 4 + $mlen);
        $pos += 4 + $mlen;
    }
    if ($pos > 0) $q['rxCryptoBuf'][$level] = substr($buf, $pos);
}
function _aot_h3_stream_push(&$q, $sid, $off, $data, $fin) {
    if (!isset($q['streams'][$sid])) {
        $q['streams'][$sid] = ['buf' => '', 'off' => 0, 'frags' => [], 'fin' => false,
            'parsed' => false, 'dispatched' => false, 'txOff' => 0];
    }
    if ($fin) {
        $q['streams'][$sid]['fin'] = true;
        $q['streams'][$sid]['finOff'] = $off + strlen($data);
    }
    $exp = $q['streams'][$sid]['off'];
    if ($off + strlen($data) <= $exp) return;
    if ($off > $exp) {
        $q['streams'][$sid]['frags'][$off] = $data;
        return;
    }
    if ($off < $exp) $data = substr($data, $exp - $off);
    $q['streams'][$sid]['buf'] .= $data;
    $q['streams'][$sid]['off'] = $exp + strlen($data);
    while (true) {
        $cur = $q['streams'][$sid]['off'];
        if (!isset($q['streams'][$sid]['frags'][$cur])) break;
        $d = $q['streams'][$sid]['frags'][$cur];
        unset($q['streams'][$sid]['frags'][$cur]);
        if (strlen($d) === 0) break;
        $q['streams'][$sid]['buf'] .= $d;
        $q['streams'][$sid]['off'] = $cur + strlen($d);
    }
}
function _aot_h3_handle_frames(&$q, $level, $data, $pn) {
    $isEarly = ($level === 'early');
    $level = $isEarly ? 'app' : $level;
    $pos = 0;
    $n = strlen($data);
    $firstType = _aot_qv_read($data, $pos);
    $pos = 0;
    while ($pos < $n) {
        $type = _aot_qv_read($data, $pos);
        if ($type === false) break;
        if ($type === 0) continue;
        if ($type === 1) { $q['ackElicit'][$level] = true; continue; }
        if ($type === 2 || $type === 3) {
            $largestAck = _aot_qv_read($data, $pos);
            _aot_qv_read($data, $pos); // ack delay
            $rc = _aot_qv_read($data, $pos); // ack range count
            if ($largestAck === false || $rc === false) break;
            $fr = _aot_qv_read($data, $pos); // first ack range (a length value, not bytes)
            if ($fr === false) break;
            _aot_h3_on_acked($q, $level, $largestAck - $fr, $largestAck, $largestAck);
            $blockLow = $largestAck - $fr;
            for ($i = 0; $i < $rc; $i++) {
                $gap = _aot_qv_read($data, $pos);
                $rl = _aot_qv_read($data, $pos);
                if ($gap === false || $rl === false) break 2;
                $blockHigh = $blockLow - $gap - 2;
                if ($blockHigh >= 0) {
                    _aot_h3_on_acked($q, $level, $blockHigh - $rl, $blockHigh, $largestAck);
                    $blockLow = $blockHigh - $rl;
                }
            }
            if ($type === 3) {
                _aot_qv_read($data, $pos); _aot_qv_read($data, $pos); _aot_qv_read($data, $pos);
            }
            continue;
        }
        if ($type === 4) {
            // RESET_STREAM: stream id, error code, final size
            _aot_qv_read($data, $pos); _aot_qv_read($data, $pos); _aot_qv_read($data, $pos);
            continue;
        }
        if ($type === 5) {
            _aot_qv_read($data, $pos); _aot_qv_read($data, $pos);
            continue;
        }
        if ($type === 6) {
            $off = _aot_qv_read($data, $pos);
            $len = _aot_qv_read($data, $pos);
            if ($off === false || $len === false || $pos + $len > $n) break;
            $chunk = substr($data, $pos, $len);
            $pos += $len;
            _aot_h3_crypto_push($q, $level, $off, $chunk);
            $q['ackElicit'][$level] = true;
            continue;
        }
        if ($type === 7) {
            $len = _aot_qv_read($data, $pos);
            if ($len === false || $pos + $len > $n) break;
            $pos += $len;
            continue;
        }
        if ($type >= 8 && $type <= 15) {
            $flags = $type & 7;
            $sid = _aot_qv_read($data, $pos);
            if ($sid === false) break;
            $off = 0;
            if (($flags & 4) !== 0) {
                $off = _aot_qv_read($data, $pos);
                if ($off === false) break;
            }
            if (($flags & 2) !== 0) {
                $len = _aot_qv_read($data, $pos);
                if ($len === false) break;
            } else {
                $len = $n - $pos;
            }
            if ($len < 0 || $pos + $len > $n) break;
            $chunk = substr($data, $pos, $len);
            $pos += $len;
            if ($isEarly) $q['earlyStreams'][$sid] = true;
            _aot_h3_stream_push($q, $sid, $off, $chunk, ($flags & 1) !== 0);
            $q['ackElicit'][$level] = true;
            continue;
        }
        if ($type === 16) { _aot_qv_read($data, $pos); continue; }
        if ($type === 17) { _aot_qv_read($data, $pos); _aot_qv_read($data, $pos); continue; }
        if ($type === 18 || $type === 19 || $type === 20 || $type === 22 || $type === 23) { _aot_qv_read($data, $pos); continue; }
        if ($type === 21) { _aot_qv_read($data, $pos); _aot_qv_read($data, $pos); continue; }
        if ($type === 24) {
            $seq = _aot_qv_read($data, $pos);
            $ret = _aot_qv_read($data, $pos);
            if ($seq === false || $ret === false || $pos >= $n) break;
            $cl = ord($data[$pos]);
            $pos++;
            if ($pos + $cl + 16 > $n) break;
            $pos += $cl + 16;
            $q['ackElicit'][$level] = true;
            continue;
        }
        if ($type === 25) { _aot_qv_read($data, $pos); continue; }
        if ($type === 26) {
            // RFC 9000 8.2: every PATH_CHALLENGE must be answered with a
            // PATH_RESPONSE carrying the identical 8-byte payload, on the path
            // the challenge arrived on.
            if ($pos + 8 > $n) break;
            $token = substr($data, $pos, 8);
            $pos += 8;
            $pkt = _aot_h3_send_packet($q, 'app', "\x1b" . $token, 0, false);
            if ($pkt !== false) {
                $dest = isset($q['lastSrcAddr']) && $q['lastSrcAddr'] !== '' ? $q['lastSrcAddr'] : '';
                _aot_h3_udp_send($q, $pkt, $dest);
            }
            continue;
        }
        if ($type === 27) {
            if ($pos + 8 > $n) break;
            $token = substr($data, $pos, 8);
            $pos += 8;
            if ($q['migrateChallenge'] !== '' && hash_equals($q['migrateChallenge'], $token)) {
                $q['migrateChallenge'] = '';
                $q['migrated'] = true;
                $q['pathValidated'] = true;
                $pending = $q['migratePending'];
                $q['migratePending'] = ['addr' => '', 'key' => ''];
                if ($q['role'] === 'server' && $pending['addr'] !== '') {
                    $q['peerAddr'] = $pending['addr'];
                    $q['peerKey'] = $pending['key'];
                }
            }
            continue;
        }
        if ($type === 28 || $type === 29) {
            $err = _aot_qv_read($data, $pos);
            if ($type === 28) _aot_qv_read($data, $pos);
            $rl = _aot_qv_read($data, $pos);
            if ($rl === false || $pos + $rl > $n) break;
            $reason = substr($data, $pos, $rl);
            $q['closed'] = true;
            $q['error'] = 'peer closed connection: ' . $err . ' ' . $reason;
            return;
        }
        if ($type === 30) { $q['handshakeDone'] = true; $q['ackElicit'][$level] = true; continue; }
        break;
    }
}
function _aot_h3_process_datagram(&$q, $data, $srcAddr = '', $srcKey = '') {
    $q['lastRx'] = __aot_monotonic_ms();
    if ($srcAddr !== '') { $q['lastSrcAddr'] = $srcAddr; $q['lastSrcKey'] = $srcKey; }
    $len = strlen($data);
    $pos = 0;
    while ($pos < $len) {
        $first = ord($data[$pos]);
        $long = ($first & 0x80) !== 0;
        if (!$long) {
            $level = 'app';
            $pnOffset = $pos + 1 + strlen($q['scid']);
            $packetEnd = $len;
            $start = $pos;
            if ($q['role'] === 'server') {
                // destination CID is our scid; skip
            }
        } else {
            if ($pos + 5 > $len) break;
            $version = (ord($data[$pos + 1]) << 24) | (ord($data[$pos + 2]) << 16) |
                (ord($data[$pos + 3]) << 8) | ord($data[$pos + 4]);
            if ($version !== 1) break;
            $p = $pos + 5;
            $dl = ord($data[$p]);
            $p++;
            if ($p + $dl > $len) break;
            $dcid = substr($data, $p, $dl);
            $p += $dl;
            $sl = ord($data[$p]);
            $p++;
            if ($p + $sl > $len) break;
            $scid = substr($data, $p, $sl);
            $p += $sl;
            $typeBits = ($first >> 4) & 0x03;
            if ($typeBits === 3) break; // Retry not used in tests
            $level = ($typeBits === 0) ? 'initial' : (($typeBits === 1) ? 'early' :
                (($typeBits === 2) ? 'handshake' : ''));
            if ($level === '') break;
            if ($level === 'initial') {
                $tokLen = _aot_qv_read($data, $p);
                if ($tokLen === false) break;
                $p += $tokLen;
                if ($p > $len) break;
                if ($q['role'] === 'server' && !$q['initialKeysSet']) {
                    $q['initialDcid'] = $dcid;
                    $q['keys']['initial'] = _aot_h3_initial_keys_both($dcid);
                    if ($q['keys']['initial'] === false) return false;
                    $q['initialKeysSet'] = true;
                    $q['dcid'] = $scid;
                    $q['peerCid'] = $scid;
                }
                if ($q['role'] === 'client' && !$q['peerCidSet'] && $q['gotSH']) {
                    $q['dcid'] = $scid;
                    $q['peerCid'] = $scid;
                    $q['peerCidSet'] = true;
                }
            }
            $pktLen = _aot_qv_read($data, $p);
            if ($pktLen === false) break;
            $pnOffset = $p;
            $packetEnd = $pnOffset + $pktLen;
            $start = $pos;
            if ($packetEnd > $len) break;
        }
        $opened = _aot_h3_open_packet($q, $level, $data, $start, $pnOffset, $packetEnd, $long);
        if ($opened !== false) {
            $q['forceAck'][$level] = true;
            if ($q['role'] === 'client' && $level === 'initial' && !$q['peerCidSet']) {
                // captured from header above if gotSH already; record server's SCID now
                $chdr = $start;
                $cp = $chdr + 5;
                $cdl = ord($data[$cp]);
                $cp += 1 + $cdl;
                $csl = ord($data[$cp]);
                $cp++;
                if ($cp + $csl <= $len) {
                    $q['peerCid'] = substr($data, $cp, $csl);
                    $q['dcid'] = $q['peerCid'];
                }
            }
            _aot_h3_handle_frames($q, $level, $opened['payload'], $opened['pn']);
            // On the server, derive 0-RTT keys from the ClientHello immediately so
            // 0-RTT packets coalesced in the same datagram can be decrypted.
            if ($q['role'] === 'server' && !$q['shSent'] && count($q['rxMsgs']['initial']) > 0) {
                $chm = _aot_h3_hs_msg($q, 'initial');
                if ($chm !== null) _aot_h3s_server_handshake($q, $chm, isset($q['serverOptions']) ? $q['serverOptions'] : []);
            }
        }
        if (!$long) break;
        if ($packetEnd <= $pos) break;
        $pos = $packetEnd;
    }
    return true;
}
function _aot_h3_new_conn($role, $sock, $scid) {
    return [
        'role' => $role, 'sock' => $sock, 'peerAddr' => '', 'peerKey' => '',
        'scid' => $scid, 'dcid' => '', 'peerCid' => '', 'initialDcid' => '',
        'initialKeysSet' => false, 'peerCidSet' => false, 'token' => '',
        'keys' => ['initial' => null, 'handshake' => null, 'early' => null, 'app' => null],
        'earlyAccepted' => false, 'earlyStreams' => [], 'earlyFrames' => [],
        'serverOptions' => [], 'peerTpRaw' => '',
        'migrated' => false, 'pathValidated' => false, 'migrateChallenge' => '',
        'migratePending' => ['addr' => '', 'key' => ''], 'origSock' => null,
        'lastSrcAddr' => '', 'lastSrcKey' => '', 'clientPeerAddr' => '', 'clientPeerKey' => '',
        'pnTx' => ['initial' => 0, 'handshake' => 0, 'app' => 0],
        'pnRxLargest' => ['initial' => -1, 'handshake' => -1, 'app' => -1],
        'ackMin' => ['initial' => -1, 'handshake' => -1, 'app' => -1],
        'ackMax' => ['initial' => -1, 'handshake' => -1, 'app' => -1],
        'rxSeen' => ['initial' => [], 'handshake' => [], 'app' => []],
        'sent' => ['initial' => [], 'handshake' => [], 'app' => []],
        'rtt' => 60, 'maxAcked' => ['initial' => -1, 'handshake' => -1, 'app' => -1],
        'rtoMult' => ['initial' => 1, 'handshake' => 1, 'app' => 1],
        'lostMarked' => ['initial' => -1, 'handshake' => -1, 'app' => -1],
        'rttSampled' => ['initial' => [], 'handshake' => [], 'app' => []],
        'forceAck' => ['initial' => false, 'handshake' => false, 'app' => false],
        'txCryptoOff' => ['initial' => 0, 'handshake' => 0, 'app' => 0],
        'qdec' => null, 'qdecFed' => [], 'qpackLocalCap' => 4096,
        'ackElicit' => ['initial' => false, 'handshake' => false, 'app' => false],
        'rxCryptoOff' => ['initial' => 0, 'handshake' => 0, 'app' => 0],
        'rxCryptoBuf' => ['initial' => '', 'handshake' => '', 'app' => ''],
        'rxCryptoFrags' => ['initial' => [], 'handshake' => [], 'app' => []],
        'rxMsgs' => ['initial' => [], 'handshake' => [], 'app' => []],
        'streams' => [], 'hsDone' => false, 'handshakeDone' => false,
        'closed' => false, 'error' => '', 'peerTp' => [],
        'clientKey' => '', 'transcript' => '', 'hsSecret' => '', 'cHs' => '', 'sHs' => '',
    ];
}
function _aot_h3_tp_add(&$out, $id, $bytes) {
    $out .= _aot_qv($id) . _aot_qv(strlen($bytes)) . $bytes;
}
function _aot_h3_tp_int(&$out, $id, $v) {
    _aot_h3_tp_add($out, $id, _aot_qv($v));
}
function _aot_h3_client_tp($scid) {
    $tp = '';
    _aot_h3_tp_add($tp, 15, $scid);
    _aot_h3_tp_int($tp, 3, 30000);
    _aot_h3_tp_int($tp, 4, 2097152);
    _aot_h3_tp_int($tp, 5, 1048576);
    _aot_h3_tp_int($tp, 6, 1048576);
    _aot_h3_tp_int($tp, 7, 1048576);
    _aot_h3_tp_int($tp, 8, 16);
    _aot_h3_tp_int($tp, 9, 8);
    _aot_h3_tp_int($tp, 10, 3);
    _aot_h3_tp_int($tp, 11, 25);
    _aot_h3_tp_int($tp, 14, 4);
    return $tp;
}
function _aot_h3_server_tp($origDcid, $scid) {
    $tp = '';
    _aot_h3_tp_add($tp, 0, $origDcid);
    _aot_h3_tp_add($tp, 15, $scid);
    _aot_h3_tp_int($tp, 3, 30000);
    _aot_h3_tp_int($tp, 4, 2097152);
    _aot_h3_tp_int($tp, 5, 1048576);
    _aot_h3_tp_int($tp, 6, 1048576);
    _aot_h3_tp_int($tp, 7, 1048576);
    _aot_h3_tp_int($tp, 8, 16);
    _aot_h3_tp_int($tp, 9, 8);
    _aot_h3_tp_int($tp, 10, 3);
    _aot_h3_tp_int($tp, 11, 25);
    _aot_h3_tp_int($tp, 14, 4);
    return $tp;
}
function _aot_h3_parse_tp($data) {
    $map = [];
    $pos = 0;
    $n = strlen($data);
    while ($pos < $n) {
        $id = _aot_qv_read($data, $pos);
        $len = _aot_qv_read($data, $pos);
        if ($id === false || $len === false || $pos + $len > $n) break;
        $map['' . $id] = substr($data, $pos, $len);
        $pos += $len;
    }
    return $map;
}
function _aot_h3_tp_get($tp, $id, $def = 0) {
    $k = '' . $id;
    if (!isset($tp[$k])) return $def;
    $pos = 0;
    $v = _aot_qv_read($tp[$k], $pos);
    return $v === false ? $def : $v;
}
function _aot_h3_build_client_hello($host, $scid, $pskInfo = null, $early = false) {
    $priv = random_bytes(32);
    $pub = _aot_x25519($priv, "\x09" . str_repeat("\0", 31));
    if (!is_string($pub) || strlen($pub) !== 32) return false;
    $exts = '';
    if ($host !== '' && filter_var($host, FILTER_VALIDATE_IP) === false) {
        $nl = strlen($host);
        $exts .= _aot_tls13_extension(0, _aot_tls13_u16($nl + 3) . "\0" . _aot_tls13_u16($nl) . $host);
    }
    $exts .= _aot_tls13_extension(10, "\x00\x02\x00\x1d");
    $exts .= _aot_tls13_extension(13, "\x00\x08\x08\x04\x04\x03\x08\x05\x05\x03");
    $exts .= _aot_tls13_extension(51, "\x00\x24\x00\x1d\x00\x20" . $pub);
    $exts .= _aot_tls13_extension(43, "\x02\x03\x04");
    $exts .= _aot_tls13_alpn_extension('h3');
    $exts .= _aot_tls13_extension(57, _aot_h3_client_tp($scid));
    $sessionId = '';
    if (is_array($pskInfo) && isset($pskInfo['ticket'])) {
        // RFC 8446 4.1.2: a ClientHello offering a PSK must carry a
        // non-empty legacy_session_id. pre_shared_key stays last.
        $sessionId = random_bytes(32);
        $exts .= _aot_tls13_extension(45, "\x01\x01");
        if ($early) $exts .= _aot_tls13_extension(42, '');
        $ticket = $pskInfo['ticket'];
        $ageAdd = isset($pskInfo['age_add']) ? intval($pskInfo['age_add']) : 0;
        $ageMs = isset($pskInfo['issued']) ? max(0, (time() - intval($pskInfo['issued'])) * 1000) : 0;
        $obf = ($ageAdd + $ageMs) & 0xFFFFFFFF;
        $idData = _aot_tls13_u16(strlen($ticket)) . $ticket .
            chr(($obf >> 24) & 0xFF) . chr(($obf >> 16) & 0xFF) . chr(($obf >> 8) & 0xFF) . chr($obf & 0xFF);
        $pskData = _aot_tls13_u16(strlen($idData)) . $idData .
            _aot_tls13_u16(33) . chr(32) . str_repeat("\0", 32);
        $exts .= _aot_tls13_extension(41, $pskData);
    }
    $body = "\x03\x03" . random_bytes(32) . chr(strlen($sessionId)) . $sessionId .
        "\x00\x02\x13\x01\x01\x00" . _aot_tls13_u16(strlen($exts)) . $exts;
    $message = _aot_tls13_frame_handshake(1, $body);
    if (is_array($pskInfo) && isset($pskInfo['psk']) && $pskInfo['psk'] !== '') {
        $binderKey = _aot_tls13_binder_key($pskInfo['psk']);
        if ($binderKey === false) return false;
        // RFC 8446 4.2.11.2: the transcript hash covers the partial
        // ClientHello up to (not including) the binders list.
        $truncated = substr($message, 0, strlen($message) - 35);
        $binder = hash_hmac('sha256', hash('sha256', $truncated, true), $binderKey, true);
        if (!is_string($binder) || strlen($binder) !== 32) return false;
        $message = substr($message, 0, strlen($message) - 32) . $binder;
    }
    return ['msg' => $message, 'priv' => $priv, 'pub' => $pub, 'session_id' => $sessionId];
}
function _aot_h3_handshake_keys(&$q, $shared, $psk = '') {
    $empty = hash('sha256', '', true);
    $early = $psk !== ''
        ? _aot_tls13_hkdf_extract(str_repeat("\0", 32), $psk)
        : _aot_tls13_hkdf_extract(str_repeat("\0", 32), str_repeat("\0", 32));
    $derived = _aot_tls13_derive_secret($early, 'derived', $empty);
    $hsSecret = _aot_tls13_hkdf_extract($derived, $shared);
    $th = hash('sha256', $q['transcript'], true);
    $cHs = _aot_tls13_derive_secret($hsSecret, 'c hs traffic', $th);
    $sHs = _aot_tls13_derive_secret($hsSecret, 's hs traffic', $th);
    if ($hsSecret === false || $cHs === false || $sHs === false) return false;
    $ck = _aot_h3_quic_keyset($cHs);
    $sk = _aot_h3_quic_keyset($sHs);
    if ($ck === false || $sk === false) return false;
    $q['hsSecret'] = $hsSecret;
    $q['cHs'] = $cHs;
    $q['sHs'] = $sHs;
    $q['keys']['handshake'] = ['c' => $ck, 's' => $sk];
    return true;
}
function _aot_h3_hs_msg(&$q, $level) {
    if (count($q['rxMsgs'][$level]) === 0) return null;
    $m = $q['rxMsgs'][$level][0];
    $rest = [];
    for ($i = 1; $i < count($q['rxMsgs'][$level]); $i++) $rest[] = $q['rxMsgs'][$level][$i];
    $q['rxMsgs'][$level] = $rest;
    return $m;
}
function _aot_h3_parse_ee(&$q, $msg) {
    if (!is_string($msg) || strlen($msg) < 6 || ord($msg[0]) !== 8) return false;
    $bodyLen = _aot_tls13_read_u24($msg, 1);
    if ($bodyLen === false || 4 + $bodyLen !== strlen($msg)) return false;
    $extLen = _aot_tls13_read_u16($msg, 4);
    if ($extLen === false || 6 + $extLen !== strlen($msg)) return false;
    $exts = _aot_tls13_parse_extensions_list(substr($msg, 6));
    if ($exts === false) return false;
    if (!isset($exts[16])) return false;
    $alpn = _aot_tls13_parse_alpn($exts[16]);
    if ($alpn !== 'h3') return false;
    if (isset($exts[57])) {
        $q['peerTp'] = _aot_h3_parse_tp($exts[57]);
        $q['peerTpRaw'] = $exts[57];
    }
    return true;
}
function _aot_h3_verify_cert(&$q, $msg, $host, $verifyPeer, $verifyName, $anchors) {
    $ders = _aot_tls13_parse_certificate($msg);
    if ($ders === false || count($ders) === 0) return false;
    $pems = [];
    for ($i = 0; $i < count($ders); $i++) $pems[] = _aot_tls13_der_cert_to_pem($ders[$i]);
    if ($verifyPeer) {
        if (count($anchors) < 1) return false;
        if (!_aot_tls13_verify_certificate_chain($pems, $anchors, $host, time(), $verifyName, 'serverAuth')) return false;
    }
    $q['peerCert'] = $pems[0];
    return true;
}
function _aot_h3_parse_alpn_list($data) {
    $list = [];
    if (!is_string($data) || strlen($data) < 2) return $list;
    $len = _aot_tls13_read_u16($data, 0);
    if ($len === false || 2 + $len > strlen($data)) return $list;
    $pos = 2;
    $end = 2 + $len;
    while ($pos < $end) {
        $l = ord($data[$pos]);
        $pos++;
        if ($l === 0 || $pos + $l > $end) break;
        $list[] = substr($data, $pos, $l);
        $pos += $l;
    }
    return $list;
}
function _aot_h3_send_handshake_data(&$q, $level, $data, $baseOffset = -1) {
    $max = 1050;
    $off = 0;
    $total = strlen($data);
    if ($baseOffset < 0) $baseOffset = $q['txCryptoOff'][$level];
    while ($off < $total || ($total === 0 && $off === 0)) {
        $chunk = substr($data, $off, $max);
        $frames = '';
        if ($off === 0) $frames = _aot_h3_ack_frame($q, $level);
        $frames .= "\x06" . _aot_qv($baseOffset + $off) . _aot_qv(strlen($chunk)) . $chunk;
        $pad = ($level === 'initial' && $q['role'] === 'client') ? 1200 : 0;
        $pkt = _aot_h3_send_packet($q, $level, $frames, $pad);
        if ($pkt === false) return false;
        if (!_aot_h3_udp_send($q, $pkt)) return false;
        $off += strlen($chunk);
        if ($total === 0) break;
        if (strlen($chunk) === 0) break;
    }
    $q['txCryptoOff'][$level] = $baseOffset + $total;
    return true;
}
function _aot_h3_send_stream(&$q, $sid, $data, $fin, $firstType = -1, $sendLevel = 'app') {
    $payload = $data;
    if ($firstType >= 0) $payload = _aot_qv($firstType) . $data;
    $off = $q['streams'][$sid]['txOff'];
    $total = strlen($payload);
    $pos = 0;
    while ($pos < $total || $total === 0) {
        $chunk = substr($payload, $pos, 1050);
        $len = strlen($chunk);
        $last = ($pos + $len >= $total);
        $ftype = 0x08 | 0x04 | 0x02;
        if ($last && $fin) $ftype |= 0x01;
        $frames = chr($ftype) . _aot_qv($sid) . _aot_qv($off + $pos) . _aot_qv($len) . $chunk;
        if ($sendLevel === 'app' && $q['ackElicit']['app']) {
            $af = _aot_h3_ack_frame($q, 'app');
            if ($af !== '') $frames = $af . $frames;
        }
        if ($sendLevel === 'early') $q['earlyFrames'][] = $frames;
        $pkt = _aot_h3_send_packet($q, $sendLevel, $frames);
        if ($pkt === false) return false;
        if (!_aot_h3_udp_send($q, $pkt)) return false;
        $pos += $len;
        if ($total === 0) break;
        if ($len === 0) break;
    }
    $q['streams'][$sid]['txOff'] = $off + $total;
    return true;
}
function _aot_h3_qpack_static() {
    static $t = null;
    if ($t === null) {
        $rows = [
            ':authority,', ':path,/', 'age,0', 'content-disposition,', 'content-length,0',
            'cookie,', 'date,', 'etag,', 'if-modified-since,', 'if-none-match,',
            'last-modified,', 'link,', 'location,', 'referer,', 'set-cookie,',
            ':method,CONNECT', ':method,DELETE', ':method,GET', ':method,HEAD',
            ':method,OPTIONS', ':method,POST', ':method,PUT', ':scheme,http', ':scheme,https',
            ':status,103', ':status,200', ':status,304', ':status,404', ':status,503',
            'accept,*/*', 'accept,application/dns-message', 'accept-encoding,gzip, deflate, br',
            'accept-ranges,bytes', 'access-control-allow-headers,cache-control',
            'access-control-allow-headers,content-type', 'access-control-allow-origin,*',
            'cache-control,max-age=0', 'cache-control,max-age=2592000',
            'cache-control,max-age=604800', 'cache-control,no-cache', 'cache-control,no-store',
            'cache-control,public, max-age=31536000', 'content-encoding,br', 'content-encoding,gzip',
            'content-type,application/dns-message', 'content-type,application/javascript',
            'content-type,application/json', 'content-type,application/x-www-form-urlencoded',
            'content-type,image/gif', 'content-type,image/jpeg', 'content-type,image/png',
            'content-type,text/css', 'content-type,text/html; charset=utf-8',
            'content-type,text/plain', 'content-type,text/plain;charset=utf-8', 'range,bytes=0-',
            'strict-transport-security,max-age=31536000',
            'strict-transport-security,max-age=31536000; includesubdomains',
            'strict-transport-security,max-age=31536000; includesubdomains; preload',
            'vary,accept-encoding', 'vary,origin', 'x-content-type-options,nosniff',
            'x-xss-protection,1; mode=block', ':status,100', ':status,204', ':status,206',
            ':status,302', ':status,400', ':status,403', ':status,421', ':status,425',
            ':status,500', 'accept-language,', 'access-control-allow-credentials,FALSE',
            'access-control-allow-credentials,TRUE', 'access-control-allow-headers,*',
            'access-control-allow-methods,get', 'access-control-allow-methods,get, post, options',
            'access-control-allow-methods,options', 'access-control-expose-headers,content-length',
            'access-control-request-headers,content-type', 'access-control-request-method,get',
            'access-control-request-method,post', 'alt-svc,clear', 'authorization,',
            "content-security-policy,script-src 'none'; object-src 'none'; base-uri 'none'",
            'early-data,1', 'expect-ct,', 'forwarded,', 'if-range,', 'origin,', 'purpose,prefetch',
            'server,', 'timing-allow-origin,*', 'upgrade-insecure-requests,1', 'user-agent,',
            'x-forwarded-for,', 'x-frame-options,deny', 'x-frame-options,sameorigin',
        ];
        $t = [];
        for ($i = 0; $i < count($rows); $i++) {
            $c = strpos($rows[$i], ',');
            $t[] = [substr($rows[$i], 0, $c), substr($rows[$i], $c + 1)];
        }
    }
    return $t;
}
function _aot_h3_qpack_enc_str($s) {
    $h = _aot_h2_huff_encode($s);
    if (strlen($h) < strlen($s)) return _aot_h2_int_encode(strlen($h), 7, 0x80) . $h;
    return _aot_h2_int_encode(strlen($s), 7, 0x00) . $s;
}
function _aot_h3_qpack_encode($list) {
    $t = _aot_h3_qpack_static();
    $out = "\x00\x00";
    for ($i = 0; $i < count($list); $i++) {
        $name = strtolower('' . $list[$i][0]);
        $value = '' . $list[$i][1];
        $exact = -1;
        $nameIdx = -1;
        $tn = count($t);
        for ($j = 0; $j < $tn; $j++) {
            if ($t[$j][0] !== $name) continue;
            if ($t[$j][1] === $value) { $exact = $j; break; }
            if ($nameIdx < 0) $nameIdx = $j;
        }
        if ($exact >= 0) {
            $out .= _aot_h2_int_encode($exact, 6, 0xC0);
            continue;
        }
        if ($nameIdx >= 0) {
            $out .= _aot_h2_int_encode($nameIdx, 4, 0x50) . _aot_h3_qpack_enc_str($value);
            continue;
        }
        $hn = _aot_h2_huff_encode($name);
        if (strlen($hn) < strlen($name)) {
            $out .= _aot_h2_int_encode(strlen($hn), 3, 0x28) . $hn;
        } else {
            $out .= _aot_h2_int_encode(strlen($name), 3, 0x20) . $name;
        }
        $out .= _aot_h3_qpack_enc_str($value);
    }
    return $out;
}
function _aot_h3_qpack_dec_init() {
    return ['e' => [], 'size' => 0, 'capacity' => 0, 'inserted' => 0];
}
function _aot_h3_qpack_dec_evict(&$dec) {
    while ($dec['size'] > $dec['capacity']) {
        $lowest = -1;
        foreach ($dec['e'] as $abs => $entry) { $lowest = $abs; break; }
        if ($lowest < 0) { $dec['size'] = 0; return; }
        $dec['size'] -= strlen($dec['e'][$lowest][0]) + strlen($dec['e'][$lowest][1]) + 32;
        unset($dec['e'][$lowest]);
    }
}
function _aot_h3_qpack_dec_insert(&$dec, $name, $value) {
    $sz = strlen($name) + strlen($value) + 32;
    if ($sz > $dec['capacity']) return false;
    while ($dec['size'] + $sz > $dec['capacity']) {
        $lowest = -1;
        foreach ($dec['e'] as $abs => $entry) { $lowest = $abs; break; }
        if ($lowest < 0) return false;
        $dec['size'] -= strlen($dec['e'][$lowest][0]) + strlen($dec['e'][$lowest][1]) + 32;
        unset($dec['e'][$lowest]);
    }
    $dec['e'][$dec['inserted']] = [$name, $value];
    $dec['size'] += $sz;
    $dec['inserted']++;
    return true;
}
function _aot_h3_qpack_dec_instruction(&$dec, $buf, &$pos) {
    $n = strlen($buf);
    if ($pos >= $n) return false;
    $b = ord($buf[$pos]);
    $pos++;
    if (($b & 0x80) !== 0) {
        // Insert With Name Reference: T=0x40, name index 6-bit
        $t = ($b & 0x40) !== 0;
        $idx = _aot_h2_read_int($b, $pos, $buf, 6);
        if ($idx === false) return false;
        if ($t) {
            $t2 = _aot_h3_qpack_static();
            if (!isset($t2[$idx])) return false;
            $name = $t2[$idx][0];
        } else {
            $abs = $dec['inserted'] - $idx - 1;
            if ($abs < 0 || !isset($dec['e'][$abs])) return false;
            $name = $dec['e'][$abs][0];
        }
        $val = _aot_h2_read_string($buf, $pos);
        if ($val === false) return false;
        return _aot_h3_qpack_dec_insert($dec, $name, $val);
    }
    if (($b & 0x40) !== 0) {
        // Insert With Literal Name: H=0x20, name length 5-bit
        $huff = ($b & 0x20) !== 0;
        $len = _aot_h2_read_int($b, $pos, $buf, 5);
        if ($len === false || $pos + $len > $n) return false;
        $raw = substr($buf, $pos, $len);
        $pos += $len;
        $name = $huff ? _aot_h2_huff_decode($raw) : $raw;
        if ($name === false) return false;
        $val = _aot_h2_read_string($buf, $pos);
        if ($val === false) return false;
        return _aot_h3_qpack_dec_insert($dec, $name, $val);
    }
    if (($b & 0x20) !== 0) {
        // Set Dynamic Table Capacity: 5-bit prefix
        $cap = _aot_h2_read_int($b, $pos, $buf, 5);
        if ($cap === false) return false;
        $dec['capacity'] = $cap;
        _aot_h3_qpack_dec_evict($dec);
        return true;
    }
    // Duplicate: 5-bit relative index (0x00-0x1F)
    $idx = _aot_h2_read_int($b, $pos, $buf, 5);
    if ($idx === false) return false;
    $abs = $dec['inserted'] - $idx - 1;
    if ($abs < 0 || !isset($dec['e'][$abs])) return false;
    return _aot_h3_qpack_dec_insert($dec, $dec['e'][$abs][0], $dec['e'][$abs][1]);
}
function _aot_h3_qdec_feed(&$q, $sid) {
    if (!isset($q['streams'][$sid])) return;
    $fed = isset($q['qdecFed'][$sid]) ? $q['qdecFed'][$sid] : 0;
    $buf = $q['streams'][$sid]['buf'];
    $n = strlen($buf);
    if ($n < 1 || $fed >= $n) return;
    if ($fed === 0) {
        // First byte of a unidirectional stream is its type; we only consume
        // the peer's QPACK encoder stream (0x02).
        if (ord($buf[0]) !== 0x02) { $q['qdecFed'][$sid] = $n; return; }
        $fed = 1;
    }
    if ($q['qdec'] === null) $q['qdec'] = _aot_h3_qpack_dec_init();
    $dec = $q['qdec'];
    $pos = $fed;
    $done = true;
    while ($pos < $n) {
        $before = $pos;
        if (!_aot_h3_qpack_dec_instruction($dec, $buf, $pos)) { $done = false; break; }
        if ($pos <= $before) { $done = false; break; }
    }
    if ($done) $q['qdecFed'][$sid] = $pos;
    $q['qdec'] = $dec;
}
function _aot_h3_qdec_feed_all(&$q) {
    $want = ($q['role'] === 'client') ? 3 : 2;
    foreach ($q['streams'] as $sid => $st) {
        if (($sid % 4) === $want) _aot_h3_qdec_feed($q, $sid);
    }
}
function _aot_h3_qpack_decode($buf, &$q) {
    $n = strlen($buf);
    if ($n < 2) return false;
    $dec = $q['qdec'] !== null ? $q['qdec'] : _aot_h3_qpack_dec_init();
    $maxEntries = (int) floor($q['qpackLocalCap'] / 32);
    $pos = 0;
    $b = ord($buf[$pos]);
    $pos++;
    $enc = _aot_h2_read_int($b, $pos, $buf, 8);
    if ($enc === false) return false;
    if ($maxEntries < 1) {
        if ($enc !== 0) return false;
        $ric = 0;
    } else {
        $full = 2 * $maxEntries;
        if ($enc > $full) return false;
        if ($enc === 0) {
            $ric = 0;
        } else {
            $maxValue = $dec['inserted'] + $maxEntries;
            $maxWrapped = (int) ($maxValue / $full) * $full;
            $ric = $maxWrapped + $enc - 1;
            if ($ric > $maxValue) {
                if ($ric <= $full) return false;
                $ric -= $full;
            }
            if ($ric === 0) return false;
        }
    }
    if ($ric > $dec['inserted']) {
        return ['blocked' => $ric];
    }
    if ($pos >= $n) return false;
    $b = ord($buf[$pos]);
    $pos++;
    $sign = ($b & 0x80) !== 0;
    $delta = _aot_h2_read_int($b, $pos, $buf, 7);
    if ($delta === false) return false;
    $base = $sign ? $ric - $delta - 1 : $ric + $delta;
    if ($base < 0) return false;
    $t = _aot_h3_qpack_static();
    $out = [];
    while ($pos < $n) {
        $b = ord($buf[$pos]);
        $pos++;
        if (($b & 0x80) !== 0) {
            $idx = _aot_h2_read_int($b, $pos, $buf, 6);
            if ($idx === false) return false;
            if (($b & 0x40) !== 0) {
                if (!isset($t[$idx])) return false;
                $out[] = [$t[$idx][0], $t[$idx][1]];
            } else {
                $abs = $base - $idx - 1;
                if ($abs < 0 || !isset($dec['e'][$abs])) return false;
                $out[] = $dec['e'][$abs];
            }
        } elseif (($b & 0x40) !== 0) {
            // 01 N T Index(4+): literal with name reference
            $t1 = ($b & 0x10) !== 0;
            $idx = _aot_h2_read_int($b, $pos, $buf, 4);
            if ($idx === false) return false;
            if ($t1) {
                if (!isset($t[$idx])) return false;
                $name = $t[$idx][0];
            } else {
                $abs = $base - $idx - 1;
                if ($abs < 0 || !isset($dec['e'][$abs])) return false;
                $name = $dec['e'][$abs][0];
            }
            $val = _aot_h2_read_string($buf, $pos);
            if ($val === false) return false;
            $out[] = [$name, $val];
        } elseif (($b & 0x20) !== 0) {
            $huff = ($b & 0x08) !== 0;
            $len = _aot_h2_read_int($b, $pos, $buf, 3);
            if ($len === false || $pos + $len > $n) return false;
            $raw = substr($buf, $pos, $len);
            $pos += $len;
            $name = $huff ? _aot_h2_huff_decode($raw) : $raw;
            if ($name === false) return false;
            $val = _aot_h2_read_string($buf, $pos);
            if ($val === false) return false;
            $out[] = [$name, $val];
        } elseif (($b & 0x10) !== 0) {
            // 0001 Index(4+): post-base indexed
            $idx = _aot_h2_read_int($b, $pos, $buf, 4);
            if ($idx === false) return false;
            $abs = $base + $idx;
            if (!isset($dec['e'][$abs])) return false;
            $out[] = $dec['e'][$abs];
        } else {
            // 0000 N NameIdx(3+): literal with post-base name reference
            $idx = _aot_h2_read_int($b, $pos, $buf, 3);
            if ($idx === false) return false;
            $abs = $base + $idx;
            if (!isset($dec['e'][$abs])) return false;
            $val = _aot_h2_read_string($buf, $pos);
            if ($val === false) return false;
            $out[] = [$dec['e'][$abs][0], $val];
        }
    }
    return $out;
}
function _aot_h3_client_try_sh(&$q) {
    if ($q['gotSH']) return true;
    $m = _aot_h3_hs_msg($q, 'initial');
    if ($m === null) return false;
    if (ord($m[0]) !== 2) { $q['error'] = 'expected ServerHello'; return false; }
    $sh = _aot_tls13_parse_server_hello($m, isset($q['chSessionId']) ? $q['chSessionId'] : '');
    if ($sh === false) { $q['error'] = 'invalid ServerHello'; return false; }
    $shared = _aot_x25519($q['clientKey'], $sh['key_share']);
    if (!is_string($shared) || strlen($shared) !== 32 || hash_equals($shared, str_repeat("\0", 32))) {
        $q['error'] = 'bad key exchange'; return false;
    }
    $q['pskSelected'] = !empty($sh['psk_selected']) && isset($q['resumePsk']) && $q['resumePsk'] !== '';
    $q['transcript'] .= $m;
    if (!_aot_h3_handshake_keys($q, $shared,
            ($q['pskSelected'] && isset($q['resumePsk'])) ? $q['resumePsk'] : '')) {
        $q['error'] = 'key schedule failed'; return false;
    }
    $q['gotSH'] = true;
    _aot_h3_send_ack($q, 'initial');
    return true;
}
function _aot_h3_client_handshake(&$q, $host, $timeoutMs, $verifyPeer, $verifyName, $anchors, $session = null, $earlySpec = null) {
    $canEarly = false;
    $q['resumePsk'] = is_array($session) && isset($session['psk']) ? $session['psk'] : '';
    // RFC 9000 7.4.1: 0-RTT is only permitted if the remembered server
    // transport parameters allow the early streams and their flow control.
    if (is_array($session) && !empty($session['early']) && isset($session['tp']) &&
        is_array($earlySpec) && $q['resumePsk'] !== '') {
        $tp = _aot_h3_parse_tp($session['tp']);
        if (_aot_h3_tp_get($tp, 4, 0) >= 65536 &&
            _aot_h3_tp_get($tp, 5, 0) >= 16384 &&
            _aot_h3_tp_get($tp, 8, 0) >= 1) $canEarly = true;
    }
    $ch = _aot_h3_build_client_hello($host, $q['scid'], $session, $canEarly);
    if ($ch === false) { $q['error'] = 'HTTP/3 ClientHello build failed'; return false; }
    $q['clientKey'] = $ch['priv'];
    $q['chSessionId'] = $ch['session_id'];
    $q['transcript'] = $ch['msg'];
    $q['gotSH'] = false;
    $frames = "\x06" . _aot_qv(0) . _aot_qv(strlen($ch['msg'])) . $ch['msg'];
    $pkt = _aot_h3_send_packet($q, 'initial', $frames, 1200);
    if ($pkt === false) { $q['error'] = 'HTTP/3 initial packet build failed'; return false; }
    if (!_aot_h3_udp_send($q, $pkt)) { $q['error'] = 'HTTP/3 send failed'; return false; }
    if ($canEarly) {
        $earlySecret = _aot_tls13_early_secret($q['resumePsk']);
        $cEarly = $earlySecret === false ? false :
            _aot_tls13_derive_secret($earlySecret, 'c e traffic', hash('sha256', $ch['msg'], true));
        $ek = $cEarly === false ? false : _aot_h3_quic_keyset($cEarly);
        if ($ek !== false) {
            $q['keys']['early'] = ['c' => $ek, 's' => $ek];
            _aot_h3_client_send_h3_init($q, $earlySpec['authority'], $earlySpec['target'],
                $earlySpec['method'], $earlySpec['headers'], $earlySpec['body'], 'early');
        }
    }
    $deadline = __aot_monotonic_ms() + intval($timeoutMs);
    while (true) {
        if ($q['closed']) { if ($q['error'] === '') $q['error'] = 'QUIC connection closed'; return false; }
        if ($q['hsDone']) return true;
        if (!$q['gotSH']) {
            _aot_h3_client_try_sh($q);
            if ($q['error'] !== '') return false;
        }
        if ($q['gotSH']) {
            $m = _aot_h3_hs_msg($q, 'handshake');
            if ($m !== null) {
                $t = ord($m[0]);
                if ($t === 8) {
                    if (!_aot_h3_parse_ee($q, $m)) { $q['error'] = 'invalid EncryptedExtensions'; return false; }
                    $q['transcript'] .= $m;
                } elseif ($t === 11) {
                    if (!_aot_h3_verify_cert($q, $m, $host, $verifyPeer, $verifyName, $anchors)) {
                        $q['error'] = 'certificate verification failed'; return false;
                    }
                    $q['transcript'] .= $m;
                } elseif ($t === 15) {
                    $cv = _aot_tls13_parse_certificate_verify($m);
                    if ($cv === false || !isset($q['peerCert'])) { $q['error'] = 'invalid CertificateVerify'; return false; }
                    $content = _aot_tls13_certificate_verify_content(hash('sha256', $q['transcript'], true), true);
                    if (!_aot_tls13_verify_certificate_verify($cv, $content, $q['peerCert'])) {
                        $q['error'] = 'CertificateVerify signature invalid'; return false;
                    }
                    $q['transcript'] .= $m;
                } elseif ($t === 20) {
                    if (strlen($m) !== 36) { $q['error'] = 'invalid Finished'; return false; }
                    $th = hash('sha256', $q['transcript'], true);
                    if (!_aot_tls13_verify_finished($q['sHs'], $th, substr($m, 4))) {
                        $q['error'] = 'server Finished verification failed'; return false;
                    }
                    $q['transcript'] .= $m;
                    $serverFinishedHash = hash('sha256', $q['transcript'], true);
                    $cf = _aot_tls13_build_finished($q['cHs'], $serverFinishedHash);
                    if ($cf === false) { $q['error'] = 'client Finished build failed'; return false; }
                    $q['transcript'] .= $cf;
                    $clientFinishedHash = hash('sha256', $q['transcript'], true);
                    $app = _aot_tls13_application_keys_split($q['hsSecret'], $serverFinishedHash, $clientFinishedHash);
                    if ($app === false) { $q['error'] = 'application key schedule failed'; return false; }
                    $ck = _aot_h3_quic_keyset($app['client_traffic_secret']);
                    $sk = _aot_h3_quic_keyset($app['server_traffic_secret']);
                    if ($ck === false || $sk === false) { $q['error'] = 'application keys failed'; return false; }
                    if (isset($q['sessionKey']) && $q['sessionKey'] !== '') {
                        $resumption = _aot_tls13_resumption_secret($app['master_secret'], $clientFinishedHash);
                        if (is_string($resumption) && strlen($resumption) === 32) {
                            $q['resumptionSecret'] = $resumption;
                        }
                    }
                    $q['keys']['app'] = ['c' => $ck, 's' => $sk];
                    // Replay the early frames in 1-RTT: if the server rejected
                    // 0-RTT they are required; if it accepted them, identical
                    // STREAM offsets are ignored as duplicates by the peer.
                    if (count($q['earlyFrames']) > 0) {
                        foreach ($q['earlyFrames'] as $ef) {
                            $ep = _aot_h3_send_packet($q, 'app', $ef);
                            if ($ep !== false) _aot_h3_udp_send($q, $ep);
                        }
                        $q['earlyFrames'] = [];
                    }
                    _aot_h3_client_cache_tp($q);
                    $frames = _aot_h3_ack_frame($q, 'handshake');
                    $frames .= "\x06" . _aot_qv(0) . _aot_qv(strlen($cf)) . $cf;
                    $pkt = _aot_h3_send_packet($q, 'handshake', $frames);
                    if ($pkt === false) { $q['error'] = 'handshake packet failed'; return false; }
                    _aot_h3_udp_send($q, $pkt);
                    $q['hsDone'] = true;
                    return true;
                } else {
                    $q['error'] = 'unexpected handshake message ' . $t; return false;
                }
                continue;
            }
        }
        $now = __aot_monotonic_ms();
        if ($now >= $deadline) { $q['error'] = 'HTTP/3 handshake timeout'; return false; }
        $rem = $deadline - $now;
        $d = _aot_h3_udp_recv($q, $rem > 50 ? 50 : $rem);
        if ($d !== false) {
            _aot_h3_process_datagram($q, $d['data']);
            if ($q['role'] === 'client' && !$q['gotSH']) _aot_h3_client_try_sh($q);
        }
        _aot_h3_retransmit_check($q);
    }
}
function _aot_h3_client_send_h3_init(&$q, $authority, $target, $method, $headers, $body, $sendLevel = 'app') {
    $settings = _aot_qv(1) . _aot_qv(4096) . _aot_qv(7) . _aot_qv(16);
    $ctrl = "\x04" . _aot_qv(strlen($settings)) . $settings;
    _aot_h3_init_tx_stream($q, 2);
    if (!_aot_h3_send_stream($q, 2, $ctrl, false, 0, $sendLevel)) return false;
    _aot_h3_init_tx_stream($q, 6);
    if (!_aot_h3_send_stream($q, 6, '', false, 2, $sendLevel)) return false;
    _aot_h3_init_tx_stream($q, 10);
    if (!_aot_h3_send_stream($q, 10, '', false, 3, $sendLevel)) return false;
    return _aot_h3_send_request_headers($q, 0, strtoupper($method), $authority, $target, $headers, $body, $sendLevel);
}
function _aot_h3_client_cache_tp(&$q) {
    if (!isset($q['sessionKey']) || $q['sessionKey'] === '' || $q['peerTpRaw'] === '') return;
    $cached = _aot_tls13_session_cache('get', $q['sessionKey']);
    if (!is_array($cached)) return;
    $cached['tp'] = $q['peerTpRaw'];
    _aot_tls13_session_cache('put', $q['sessionKey'], $cached);
}
function _aot_h3_init_tx_stream(&$q, $sid) {
    if (!isset($q['streams'][$sid])) {
        $q['streams'][$sid] = ['buf' => '', 'off' => 0, 'frags' => [], 'fin' => false,
            'parsed' => false, 'dispatched' => false, 'txOff' => 0];
    }
}
function _aot_h3_send_request_headers(&$q, $sid, $method, $authority, $target, $headers, $body, $sendLevel = 'app') {
    $list = [[':method', $method], [':scheme', 'https'], [':authority', $authority], [':path', $target]];
    foreach ($headers as $k => $v) {
        $name = strtolower(trim('' . $k));
        if ($name === '' || $name[0] === ':') continue;
        if ($name === 'host' || $name === 'connection' || $name === 'keep-alive' ||
            $name === 'proxy-connection' || $name === 'transfer-encoding' ||
            $name === 'upgrade' || $name === 'te' || $name === 'content-length') continue;
        $list[] = [$name, '' . $v];
    }
    if ($body !== '' || $method === 'POST' || $method === 'PUT' || $method === 'PATCH') {
        $list[] = ['content-length', '' . strlen($body)];
    }
    $block = _aot_h3_qpack_encode($list);
    $payload = "\x01" . _aot_qv(strlen($block)) . $block;
    if ($body !== '') $payload .= "\x00" . _aot_qv(strlen($body)) . $body;
    _aot_h3_init_tx_stream($q, $sid);
    return _aot_h3_send_stream($q, $sid, $payload, true, -1, $sendLevel);
}
function _aot_h3_parse_response_stream($buf, &$q) {
    $headers = [];
    $trailers = [];
    $body = '';
    $status = 0;
    $pos = 0;
    $n = strlen($buf);
    while ($pos < $n) {
        $t = _aot_qv_read($buf, $pos);
        if ($t === false) break;
        $l = _aot_qv_read($buf, $pos);
        if ($l === false || $pos + $l > $n) break;
        $pl = substr($buf, $pos, $l);
        $pos += $l;
        if ($t === 1) {
            $rows = _aot_h3_qpack_decode($pl, $q);
            if (is_array($rows) && isset($rows['blocked'])) return ['blocked' => true];
            if ($rows === false) return ['error' => 'invalid QPACK response headers'];
            if ($status === 0) {
                for ($i = 0; $i < count($rows); $i++) {
                    $nm = $rows[$i][0];
                    $vl = $rows[$i][1];
                    if ($nm === ':status') { $status = intval($vl); continue; }
                    if (isset($headers[$nm])) $headers[$nm] = $headers[$nm] . ', ' . $vl;
                    else $headers[$nm] = $vl;
                }
                if ($status === 0) return ['error' => 'missing :status'];
            } else {
                for ($i = 0; $i < count($rows); $i++) {
                    $nm = $rows[$i][0];
                    $vl = $rows[$i][1];
                    if (isset($trailers[$nm])) $trailers[$nm] = $trailers[$nm] . ', ' . $vl;
                    else $trailers[$nm] = $vl;
                }
            }
        } elseif ($t === 0) {
            $body .= $pl;
        }
    }
    return ['status' => $status, 'headers' => $headers, 'body' => $body,
        'trailers' => $trailers, 'error' => ''];
}
function _aot_h3_client_migrate(&$q, $timeoutMs) {
    $newSock = Socket::create(2, 2, 0);
    if ($newSock === false) return false;
    if ($newSock->bind('0.0.0.0', 0) !== true) { $newSock->close(); return false; }
    $q['origSock'] = $q['sock'];
    $q['sock'] = $newSock;
    $q['migrated'] = true;
    $q['migrateChallenge'] = random_bytes(8);
    $deadline = __aot_monotonic_ms() + intval($timeoutMs);
    while (true) {
        $pkt = _aot_h3_send_packet($q, 'app', "\x1a" . $q['migrateChallenge'], 0, false);
        if ($pkt !== false) _aot_h3_udp_send($q, $pkt);
        $now = __aot_monotonic_ms();
        if ($q['pathValidated'] && $q['migrateChallenge'] === '') return true;
        if ($now >= $deadline) return false;
        $rem = $deadline - $now;
        $d = _aot_h3_udp_recv($q, $rem > 100 ? 100 : $rem);
        if ($d !== false) _aot_h3_process_datagram($q, $d['data'], $d['addr'], $d['key']);
    }
}
function _aot_h3_close_conn(&$q) {
    if (!$q['hsDone'] || !isset($q['keys']['app'])) return;
    $frames = "\x1c" . _aot_qv(0) . _aot_qv(0) . _aot_qv(0);
    $pkt = _aot_h3_send_packet($q, 'app', $frames, 0, false);
    if ($pkt !== false) _aot_h3_udp_send($q, $pkt);
}
function _aot_h3_request($u, $method, $headers, $body, $timeoutMs, $options) {
    $result = ['status' => 0, 'reason' => '', 'headers' => [], 'body' => '',
        'headerSize' => 0, 'effectiveUrl' => '', 'error' => '',
        'httpVersion' => '3.0', 'trailers' => [], 'pushes' => []];
    if ($u['scheme'] !== 'https') {
        $result['error'] = 'HTTP/3 requires https';
        return $result;
    }
    $host = $u['host'];
    $port = intval($u['port']);
    $resolved = _aot_sock_resolve_addr($host, $port);
    if ($resolved === false) { $result['error'] = 'Could not resolve host'; return $result; }
    $sock = Socket::create($resolved['family'], 2, 0);
    if ($sock === false) { $result['error'] = 'Could not create UDP socket'; return $result; }
    if ($sock->connect($host, $port) !== true) {
        $sock->close();
        $result['error'] = 'Could not connect UDP to ' . $host . ':' . $port;
        return $result;
    }
    $q = _aot_h3_new_conn('client', $sock, random_bytes(8));
    $q['clientPeerAddr'] = $resolved['addr'];
    $q['clientPeerKey'] = $host . ':' . $port;
    $q['peerAddr'] = $resolved['addr'];
    $q['peerKey'] = $q['clientPeerKey'];
    $q['initialDcid'] = random_bytes(8);
    $q['dcid'] = $q['initialDcid'];
    $q['keys']['initial'] = _aot_h3_initial_keys_both($q['initialDcid']);
    if ($q['keys']['initial'] === false) { $sock->close(); $result['error'] = 'initial key schedule failed'; return $result; }
    // TLS 1.3 session resumption: reuse a cached ticket for this origin when
    // one is available (keyed separately from the TCP TLS cache).
    $sessionKey = 'h3|' . strtolower($host) . ':' . $port;
    $q['sessionKey'] = $sessionKey;
    $q['hostname'] = $host;
    $session = _aot_tls13_session_cache('get', $sessionKey);
    if (!is_array($session) || !isset($session['ticket']) || !isset($session['psk'])) $session = null;
    $verifyPeer = isset($options['verifyPeer']) ? (bool) $options['verifyPeer'] : true;
    $verifyName = isset($options['verifyPeerName']) ? (bool) $options['verifyPeerName'] : true;
    $anchors = [];
    if ($verifyPeer) {
        if (isset($options['cafile']) && $options['cafile'] !== '') $anchors = _aot_tls13_load_ca_bundle('' . $options['cafile']);
        else $anchors = _aot_tls13_default_anchors();
    }
    $authority = _aot_sock_url_host($host);
    if ($port !== 443) $authority .= ':' . $port;
    $target = $u['path'];
    if ($u['query'] !== '') $target .= '?' . $u['query'];
    $earlySpec = ['authority' => $authority, 'target' => $target,
        'method' => strtoupper($method), 'headers' => $headers, 'body' => $body];
    $earlyAllowed = !(isset($options['early_data']) && $options['early_data'] === false);
    if (!_aot_h3_client_handshake($q, $host, $timeoutMs, $verifyPeer, $verifyName, $anchors,
            $session, $earlyAllowed ? $earlySpec : null)) {
        $emsg = $q['error'] !== '' ? $q['error'] : 'HTTP/3 handshake failed';
        $sock->close();
        $result['error'] = $emsg;
        return $result;
    }
    if (isset($options['migrate']) && $options['migrate'] === true) {
        if (!_aot_h3_client_migrate($q, 3000)) {
            $sock->close();
            $result['error'] = 'HTTP/3 connection migration failed';
            return $result;
        }
    }
    // Open HTTP/3 control, QPACK encoder and decoder streams (1-RTT path).
    if (!_aot_h3_client_send_h3_init($q, $authority, $target, $method, $headers, $body, 'app')) {
        $q['error'] = 'HTTP/3 initial stream send failed';
        $sock->close();
        $result['error'] = $q['error'];
        return $result;
    }
    $deadline = __aot_monotonic_ms() + intval($timeoutMs);
    $parsed = false;
    while (true) {
        if ($q['closed']) {
            $result['error'] = $q['error'] !== '' ? $q['error'] : 'HTTP/3 connection closed';
            break;
        }
        if (isset($q['streams'][0]) && $q['streams'][0]['fin']) {
            $want = isset($q['streams'][0]['finOff']) ? $q['streams'][0]['finOff'] : 0;
            if (strlen($q['streams'][0]['buf']) >= $want) {
                _aot_h3_qdec_feed_all($q);
                $parsed = _aot_h3_parse_response_stream($q['streams'][0]['buf'], $q);
                if (isset($parsed['blocked'])) { $parsed = false; }
                else break;
            }
        }
        $now = __aot_monotonic_ms();
        if ($now >= $deadline) { $result['error'] = 'Read timed out'; break; }
        $rem = $deadline - $now;
        $d = _aot_h3_udp_recv($q, $rem > 50 ? 50 : $rem);
        if ($d !== false) _aot_h3_process_datagram($q, $d['data'], $d['addr'], $d['key']);
        _aot_h3_qdec_feed_all($q);
        // Post-handshake CRYPTO data carries NewSessionTickets; store the
        // latest one so subsequent connections can resume the session.
        while (($m = _aot_h3_hs_msg($q, 'app')) !== null) {
            if (ord($m[0]) === 4) {
                $stLike = ['resumption_master_secret' => isset($q['resumptionSecret']) ? $q['resumptionSecret'] : '',
                    'session_key' => isset($q['sessionKey']) ? $q['sessionKey'] : '',
                    'hostname' => isset($q['hostname']) ? $q['hostname'] : ''];
                _aot_tls13_handle_new_session_ticket($stLike, $m);
                _aot_h3_client_cache_tp($q);
            }
        }
        _aot_h3_send_ack($q, 'handshake');
        _aot_h3_send_ack($q, 'app');
        _aot_h3_retransmit_check($q);
    }
    if ($result['error'] === '' && $parsed === false) {
        $parsed = _aot_h3_parse_response_stream($q['streams'][0]['buf'], $q);
    }
    if ($result['error'] === '') {
        if ($parsed === false) $parsed = ['error' => 'invalid QPACK response headers'];
        if ($parsed['error'] !== '') {
            $result['error'] = $parsed['error'];
        } else {
            $result['status'] = $parsed['status'];
            $result['reason'] = Http::statusText($parsed['status']);
            $result['headers'] = $parsed['headers'];
            $result['body'] = $parsed['body'];
            $result['trailers'] = $parsed['trailers'];
            $result['effectiveUrl'] = 'https://' . $authority . $target;
        }
    }
    _aot_h3_close_conn($q);
    if (isset($q['origSock']) && $q['origSock'] !== null && $q['origSock'] !== false) $q['origSock']->close();
    $sock->close();
    return $result;
}



// ---------------------------------------------------------------------------
// HTTP/3 server (QUIC v1 + TLS 1.3 server + QPACK, RFC 9000/9001/9114/9204)
// ---------------------------------------------------------------------------
function _aot_h3s_peek_ids($data) {
    $n = strlen($data);
    if ($n < 7) return null;
    $first = ord($data[0]);
    if (($first & 0x80) !== 0) {
        if ($n < 6) return null;
        $version = (ord($data[1]) << 24) | (ord($data[2]) << 16) |
            (ord($data[3]) << 8) | ord($data[4]);
        if ($version !== 1) return null;
        $p = 5;
        $dl = ord($data[$p]); $p++;
        if ($p + $dl > $n) return null;
        $dcid = substr($data, $p, $dl);
        $p += $dl;
        if ($p >= $n) return null;
        $sl = ord($data[$p]); $p++;
        if ($p + $sl > $n) return null;
        $scid = substr($data, $p, $sl);
        return ['dcid' => $dcid, 'scid' => $scid,
            'initial' => (($first >> 4) & 3) === 0 && $version === 1];
    }
    // Short header: destination CID is our server SCID (8 bytes).
    if ($n < 1 + 8) return null;
    return ['dcid' => substr($data, 1, 8), 'scid' => '', 'initial' => false];
}
function _aot_h3s_parse_request_stream($buf, &$q) {
    $pos = 0;
    $n = strlen($buf);
    $headers = [];
    $method = '';
    $path = '';
    $authority = '';
    $scheme = '';
    $body = '';
    $gotHeaders = false;
    while ($pos < $n) {
        $t = _aot_qv_read($buf, $pos);
        if ($t === false) break;
        $l = _aot_qv_read($buf, $pos);
        if ($l === false || $pos + $l > $n) break;
        $pl = substr($buf, $pos, $l);
        $pos += $l;
        if ($t === 1 && !$gotHeaders) {
            $rows = _aot_h3_qpack_decode($pl, $q);
            if (is_array($rows) && isset($rows['blocked'])) return ['blocked' => true];
            if ($rows === false) return ['error' => 'invalid QPACK request headers'];
            $gotHeaders = true;
            for ($i = 0; $i < count($rows); $i++) {
                $nm = $rows[$i][0];
                $vl = $rows[$i][1];
                if ($nm === ':method') { $method = $vl; continue; }
                if ($nm === ':path') { $path = $vl; continue; }
                if ($nm === ':authority') { $authority = $vl; continue; }
                if ($nm === ':scheme') { $scheme = $vl; continue; }
                if (isset($headers[$nm])) $headers[$nm] = $headers[$nm] . ', ' . $vl;
                else $headers[$nm] = $vl;
            }
        } elseif ($t === 0) {
            $body .= $pl;
        }
    }
    if (!$gotHeaders) return ['error' => 'missing request headers'];
    $qpos = strpos($path, '?');
    $query = '';
    $cleanPath = $path;
    if ($qpos !== false) {
        $query = substr($path, $qpos + 1);
        $cleanPath = substr($path, 0, $qpos);
    }
    return ['method' => $method, 'path' => $cleanPath, 'query' => $query,
        'authority' => $authority, 'scheme' => $scheme,
        'headers' => $headers, 'body' => $body, 'error' => ''];
}
function _aot_h3s_send_response(&$q, $sid, $status, $body, $headers) {
    if (!isset($q['streams'][$sid])) return false;
    $list = [[':status', '' . intval($status)]];
    foreach ($headers as $k => $v) {
        $name = strtolower(trim('' . $k));
        if ($name === '' || $name[0] === ':') continue;
        if ($name === 'connection' || $name === 'keep-alive' ||
            $name === 'proxy-connection' || $name === 'transfer-encoding' ||
            $name === 'upgrade' || $name === 'te' || $name === 'content-length' ||
            $name === 'host') continue;
        $list[] = [$name, '' . $v];
    }
    $block = _aot_h3_qpack_encode($list);
    $payload = "\x01" . _aot_qv(strlen($block)) . $block;
    $total = strlen($body);
    $pos = 0;
    while ($pos < $total) {
        $chunk = substr($body, $pos, 60000);
        $payload .= "\x00" . _aot_qv(strlen($chunk)) . $chunk;
        $pos += strlen($chunk);
    }
    $ok = _aot_h3_send_stream($q, $sid, $payload, true);
    return $ok;
}
function _aot_h3s_server_handshake(&$q, $chMsg, $options) {
    if ($q['shSent']) return true;
    $ch = _aot_tls13_parse_client_hello($chMsg);
    if ($ch === false) { $q['error'] = 'HTTP/3 invalid ClientHello'; return false; }
    $alpn = '';
    if (isset($ch['extensions'][16])) $alpn = _aot_tls13_parse_alpn($ch['extensions'][16]);
    if ($alpn !== 'h3') { $q['error'] = 'HTTP/3 ALPN mismatch'; return false; }
    if (!in_array(0x1301, $ch['cipher_suites'], true)) { $q['error'] = 'HTTP/3 cipher mismatch'; return false; }
    $priv = random_bytes(32);
    $pub = _aot_x25519($priv, "\x09" . str_repeat("\0", 31));
    if (!is_string($pub) || strlen($pub) !== 32) { $q['error'] = 'HTTP/3 keygen failed'; return false; }
    // PSK resumption: when the ClientHello offers a ticket we issued and its
    // binder verifies, resume without Certificate/CertificateVerify. The
    // ServerHello then carries the pre_shared_key extension so the client
    // knows to use the PSK-based key schedule.
    $psk = '';
    $ticketEntry = null;
    if ($ch['psk_ticket'] !== '' && $ch['psk_binder'] !== '' && strlen($chMsg) > 35) {
        $entry = _aot_tls13_ticket_store('get', $ch['psk_ticket']);
        if (is_array($entry) && isset($entry['psk'])) {
            $binderKey = _aot_tls13_binder_key($entry['psk']);
            if ($binderKey !== false) {
                $partial = substr($chMsg, 0, strlen($chMsg) - 35);
                $expected = hash_hmac('sha256', hash('sha256', $partial, true), $binderKey, true);
                if (is_string($expected) && hash_equals($expected, $ch['psk_binder'])) {
                    $psk = $entry['psk'];
                    $ticketEntry = $entry;
                }
            }
        }
    }
    // RFC 9001 4.5 / RFC 8446 4.2.10: accept 0-RTT only when the ticket
    // enables early data and has not been used before (single-use anti-replay).
    if ($psk !== '' && !empty($ch['early_data']) && is_array($ticketEntry) &&
        !empty($ticketEntry['max_early']) && empty($ticketEntry['used'])) {
        $earlySecret = _aot_tls13_early_secret($psk);
        $cEarly = $earlySecret === false ? false :
            _aot_tls13_derive_secret($earlySecret, 'c e traffic', hash('sha256', $chMsg, true));
        $ek = $cEarly === false ? false : _aot_h3_quic_keyset($cEarly);
        if ($ek !== false) {
            $q['keys']['early'] = ['c' => $ek, 's' => $ek];
            $q['earlyAccepted'] = true;
            $ticketEntry['used'] = true;
            _aot_tls13_ticket_store('put', $ch['psk_ticket'], $ticketEntry);
        }
    }
    $shMsg = _aot_tls13_build_server_hello(random_bytes(32), $ch['session_id'], $pub, $psk !== '');
    if ($shMsg === false) { $q['error'] = 'HTTP/3 cannot build ServerHello'; return false; }
    $q['transcript'] = $chMsg . $shMsg;
    $q['gotSH'] = true;
    $shared = _aot_x25519($priv, $ch['key_share']);
    if (!is_string($shared) || strlen($shared) !== 32 ||
        hash_equals($shared, str_repeat("\0", 32))) {
        $q['error'] = 'HTTP/3 handshake key schedule failed';
        return false;
    }
    if (!_aot_h3_handshake_keys($q, $shared, $psk)) {
        $q['error'] = $q['error'] !== '' ? $q['error'] : 'HTTP/3 handshake key schedule failed';
        return false;
    }
    $q['pskSelected'] = $psk !== '';
    $shSend = _aot_h3_send_handshake_data($q, 'initial', $shMsg);
    if (!$shSend) {
        $q['error'] = $q['error'] !== '' ? $q['error'] : 'HTTP/3 ServerHello send failed';
        return false;
    }
    $eeExts = _aot_tls13_extension(16, "\x00\x03\x02h3");
    if ($q['earlyAccepted']) {
        $eeExts .= _aot_tls13_extension(42, "\x00\x01\x00\x00"); // max_early_data_size = 65536
    }
    $tp = '';
    _aot_h3_tp_add($tp, 0, $q['initialDcid']);
    _aot_h3_tp_int($tp, 1, 30000);
    _aot_h3_tp_int($tp, 3, 65527);
    _aot_h3_tp_int($tp, 4, 1048576);
    _aot_h3_tp_int($tp, 5, 1048576);
    _aot_h3_tp_int($tp, 6, 1048576);
    _aot_h3_tp_int($tp, 7, 1048576);
    _aot_h3_tp_int($tp, 8, 16);
    _aot_h3_tp_int($tp, 9, 8);
    _aot_h3_tp_int($tp, 10, 3);
    _aot_h3_tp_int($tp, 11, 25);
    _aot_h3_tp_int($tp, 14, 4);
    _aot_h3_tp_add($tp, 15, $q['scid']);
    $eeExts .= _aot_tls13_extension(57, $tp);
    $eeMsg = _aot_tls13_frame_handshake(8, _aot_tls13_u16(strlen($eeExts)) . $eeExts);
    $q['transcript'] .= $eeMsg;
    if ($q['pskSelected']) {
        // PSK resumption: EncryptedExtensions is still required; only
        // Certificate/CertificateVerify are omitted.
        if (!_aot_h3_send_handshake_data($q, 'handshake', $eeMsg)) {
            $q['error'] = $q['error'] !== '' ? $q['error'] : 'HTTP/3 handshake send failed';
            return false;
        }
        $finMsg = _aot_tls13_build_finished($q['sHs'], hash('sha256', $q['transcript'], true));
        if ($finMsg === false) { $q['error'] = 'HTTP/3 cannot build server Finished'; return false; }
        $q['transcript'] .= $finMsg;
        $q['serverFinishedHash'] = hash('sha256', $q['transcript'], true);
        $finSend = _aot_h3_send_handshake_data($q, 'handshake', $finMsg);
        if (!$finSend) {
            $q['error'] = $q['error'] !== '' ? $q['error'] : 'HTTP/3 handshake send failed';
            return false;
        }
        $q['shSent'] = true;
        return true;
    }
    $certPem = isset($options['local_cert']) ? '' . $options['local_cert'] : '';
    if ($certPem !== '' && strpos($certPem, '-----BEGIN ') === false) {
        $loaded = file_get_contents($certPem);
        if ($loaded === false) { $q['error'] = 'HTTP/3 cannot read local_cert'; return false; }
        $certPem = $loaded;
    }
    $ders = _aot_tls13_cert_chain_ders($certPem);
    if ($ders === false || count($ders) === 0) { $q['error'] = 'HTTP/3 invalid local_cert'; return false; }
    $certMsg = _aot_tls13_build_certificate_message($ders, '');
    if ($certMsg === false) { $q['error'] = 'HTTP/3 cannot build Certificate'; return false; }
    $q['transcript'] .= $certMsg;
    $keyPem = isset($options['local_pk']) ? '' . $options['local_pk'] : '';
    if ($keyPem !== '' && strpos($keyPem, '-----BEGIN ') === false) {
        $loaded = file_get_contents($keyPem);
        if ($loaded === false) { $q['error'] = 'HTTP/3 cannot read local_pk'; return false; }
        $keyPem = $loaded;
    }
    $privKey = openssl_pkey_get_private($keyPem);
    if ($privKey === false) { $q['error'] = 'HTTP/3 invalid local_pk'; return false; }
    $cvContent = _aot_tls13_certificate_verify_content(hash('sha256', $q['transcript'], true), true);
    $details = openssl_pkey_get_details($privKey);
    $scheme = 0x0804;
    $sig = '';
    if (is_array($details) && $details['type'] === 2) {
        $is384 = isset($details['ec']['curve_name']) && $details['ec']['curve_name'] === 'secp384r1';
        $curveOid = $is384 ? '1.3.132.0.34' : '1.2.840.10045.3.1.7';
        $scheme = $is384 ? 0x0503 : 0x0403;
        $sig = _aot_ecdsa_sign($cvContent, $details['ec']['d'], $curveOid);
        if ($sig === false) { $q['error'] = 'HTTP/3 CertificateVerify sign failed'; return false; }
    } elseif (!_aot_rsa_pss_sign($cvContent, $sig, $privKey, 32)) {
        $q['error'] = 'HTTP/3 CertificateVerify sign failed';
        return false;
    }
    if (isset($ch['extensions'][13])) {
        $offered = _aot_tls13_u16_list($ch['extensions'][13]);
        if (!in_array($scheme, $offered, true)) { $q['error'] = 'HTTP/3 signature algorithm not offered'; return false; }
    }
    $cvMsg = _aot_tls13_build_certificate_verify($scheme, $sig);
    if ($cvMsg === false) { $q['error'] = 'HTTP/3 cannot build CertificateVerify'; return false; }
    $q['transcript'] .= $cvMsg;
    $finMsg = _aot_tls13_build_finished($q['sHs'], hash('sha256', $q['transcript'], true));
    if ($finMsg === false) { $q['error'] = 'HTTP/3 cannot build server Finished'; return false; }
    $q['transcript'] .= $finMsg;
    $q['serverFinishedHash'] = hash('sha256', $q['transcript'], true);
    $blob = $eeMsg . $certMsg . $cvMsg . $finMsg;
    if (!_aot_h3_send_handshake_data($q, 'handshake', $blob)) {
        $q['error'] = $q['error'] !== '' ? $q['error'] : 'HTTP/3 handshake send failed';
        return false;
    }
    $q['shSent'] = true;
    return true;
}
function _aot_h3s_after_crypto(&$q) {
    if (!$q['gotSH'] || $q['hsDone']) return;
    $m = _aot_h3_hs_msg($q, 'handshake');
    if ($m === null) return;
    if (ord($m[0]) !== 20 || strlen($m) !== 36) {
        $q['error'] = 'HTTP/3 invalid client Finished';
        return;
    }
    $th = hash('sha256', $q['transcript'], true);
    if (!_aot_tls13_verify_finished($q['cHs'], $th, substr($m, 4))) {
        $q['error'] = 'HTTP/3 client Finished mismatch';
        return;
    }
    $q['transcript'] .= $m;
    $clientFinHash = hash('sha256', $q['transcript'], true);
    $app = _aot_tls13_application_keys_split($q['hsSecret'], $q['serverFinishedHash'], $clientFinHash);
    if ($app === false) { $q['error'] = 'HTTP/3 application key schedule failed'; return; }
    $ck = _aot_h3_quic_keyset($app['client_traffic_secret']);
    $sk = _aot_h3_quic_keyset($app['server_traffic_secret']);
    if ($ck === false || $sk === false) { $q['error'] = 'HTTP/3 application QUIC keys failed'; return; }
    $q['keys']['app'] = ['c' => $ck, 's' => $sk];
    $q['appMasterSecret'] = $app['master_secret'];
    $q['clientFinishedHash'] = $clientFinHash;
    // Issue a session ticket so the client can resume on its next connection.
    $resumption = _aot_tls13_resumption_secret($app['master_secret'], $clientFinHash);
    if (is_string($resumption) && strlen($resumption) === 32) {
        $nonce = random_bytes(16);
        $ticket = random_bytes(32);
        $psk2 = _aot_tls13_hkdf_expand_label($resumption, 'resumption', $nonce, 32);
        if (is_string($psk2) && strlen($psk2) === 32) {
            _aot_tls13_ticket_store('put', $ticket, ['psk' => $psk2, 'nonce' => $nonce,
                'issued' => time(), 'lifetime' => 3600, 'max_early' => 65536]);
            $nstExts = _aot_tls13_extension(42, "\x00\x01\x00\x00");
            $body = _aot_tls13_u16(0) . _aot_tls13_u16(3600) . random_bytes(4) .
                chr(strlen($nonce)) . $nonce .
                _aot_tls13_u16(strlen($ticket)) . $ticket . _aot_tls13_u16(strlen($nstExts)) . $nstExts;
            $msg = _aot_tls13_frame_handshake(4, $body);
            if ($msg !== false) _aot_h3_send_handshake_data($q, 'app', $msg);
        }
    }
    $pkt = _aot_h3_send_packet($q, 'app', "\x1e");
    if ($pkt !== false) _aot_h3_udp_send($q, $pkt);
    $settings = _aot_qv(1) . _aot_qv(4096) . _aot_qv(7) . _aot_qv(16);
    $ctrl = "\x04" . _aot_qv(strlen($settings)) . $settings;
    _aot_h3_init_tx_stream($q, 3);
    _aot_h3_send_stream($q, 3, $ctrl, false, 0);
    _aot_h3_init_tx_stream($q, 7);
    _aot_h3_send_stream($q, 7, '', false, 2);
    _aot_h3_init_tx_stream($q, 11);
    _aot_h3_send_stream($q, 11, '', false, 3);
    $q['hsDone'] = true;
    // Server-side equivalent of receiving HANDSHAKE_DONE: the 1-RTT epoch is
    // usable as soon as application keys are installed.
    $q['handshakeDone'] = true;
}
class Http3Server {
    public $host = '';
    public $port = 0;
    public $sock = false;
    public $conns = [];
    public $error = '';
    public $options = [];

    function __construct($host, $port, $options = []) {
        $this->host = '' . $host;
        $this->port = intval($port);
        $this->options = $options;
        $sock = Socket::create(2, 2, 0);
        if ($sock === false || $sock->bind($this->host, $this->port) !== true) {
            $this->error = 'HTTP/3 server could not bind ' . $this->host . ':' . $this->port;
            $this->sock = false;
            return;
        }
            $this->sock = $sock;
    }

    function dispatch(&$q, $callback, &$count) {
        if ($q['error'] !== '' || !$q['hsDone']) return;
        $sids = [];
        foreach ($q['streams'] as $sid => $s) {
            if (($sid % 4) === 0 && $s['fin'] && !$s['dispatched']) {
                $want = isset($s['finOff']) ? $s['finOff'] : 0;
                if (strlen($s['buf']) >= $want) $sids[] = $sid;
            }
        }
        for ($i = 0; $i < count($sids); $i++) {
            $sid = $sids[$i];
                        $req = _aot_h3s_parse_request_stream($q['streams'][$sid]['buf'], $q);
            if (isset($req['blocked'])) {
                // Required Insert Count not reached yet: wait for the peer's
                // encoder stream instructions before decoding this stream.
                return;
            }
            $q['streams'][$sid]['dispatched'] = true;
            if ($req['error'] !== '') {
                $q['error'] = $req['error'];
                return;
            }
            $req['httpVersion'] = '3.0';
            $req['resumed'] = !empty($q['pskSelected']);
            $req['earlyData'] = !empty($q['earlyStreams'][$sid]);
            $req['migrated'] = !empty($q['migrated']);
            $res = $callback($req);
            $status = is_array($res) && isset($res['status']) ? intval($res['status']) : 200;
            $body = is_array($res) && isset($res['body']) ? '' . $res['body'] : '';
            $headers = is_array($res) && isset($res['headers']) && is_array($res['headers']) ? $res['headers'] : [];
            _aot_h3s_send_response($q, $sid, $status, $body, $headers);
            $count++;
        }
    }

    function pump(&$q, $callback, &$count) {
        _aot_h3s_after_crypto($q);
        if ($q['error'] !== '') return;
        _aot_h3_qdec_feed_all($q);
        if ($q['hsDone'] && $q['handshakeDone']) {
            $this->dispatch($q, $callback, $count);
        }
        _aot_h3_send_ack($q, 'initial');
        _aot_h3_send_ack($q, 'handshake');
        _aot_h3_send_ack($q, 'app');
        _aot_h3_retransmit_check($q);
    }

    function handle_datagram($data, $peer) {
        $ids = _aot_h3s_peek_ids($data);
        if ($ids === null) return null;
        $foundKey = '';
        foreach ($this->conns as $key => $q) {
            if ($q['scid'] === $ids['dcid'] || ($ids['scid'] !== '' && $q['peerCid'] === $ids['scid'])) {
                $foundKey = $key;
                break;
            }
        }
        if ($foundKey === '') {
            if (!$ids['initial'] || $ids['scid'] === '') return null;
            $scid = random_bytes(8);
            $q = _aot_h3_new_conn('server', $this->sock, $scid);
            $q['serverOptions'] = $this->options;
            $q['peerAddr'] = $peer['addr'];
            $q['peerKey'] = $peer['key'];
            $foundKey = 'c' . bin2hex($ids['scid']);
            $this->conns[$foundKey] = $q;
        }
        $q = $this->conns[$foundKey];
        if ($q['peerAddr'] === '') {
            $q['peerAddr'] = $peer['addr'];
            $q['peerKey'] = $peer['key'];
        }
        // RFC 9000 9.2: a packet from an unseen peer address on an existing
        // connection must be probed before the address becomes the active path.
        if ($q['hsDone'] && $q['peerKey'] !== $peer['key'] &&
            $q['migratePending']['key'] !== $peer['key'] &&
            isset($q['keys']['app']) && is_array($q['keys']['app'])) {
            $q['migrateChallenge'] = random_bytes(8);
            $q['migratePending'] = ['addr' => $peer['addr'], 'key' => $peer['key']];
            $pkt = _aot_h3_send_packet($q, 'app', "\x1a" . $q['migrateChallenge'], 0, false);
            if ($pkt !== false) __aot_sock_sendto($this->sock->fd, $pkt, $peer['addr']);
        }
        _aot_h3_process_datagram($q, $data, $peer['addr'], $peer['key']);
        if (!$q['shSent'] && count($q['rxMsgs']['initial']) > 0) {
            $m = _aot_h3_hs_msg($q, 'initial');
            if ($m !== null) _aot_h3s_server_handshake($q, $m, $this->options);
        }
        $this->conns[$foundKey] = $q;
        return $foundKey;
    }

    function serve($callback, $maxRequests = 12, $timeoutMs = 5000) {
        if ($this->sock === false) return 0;
        $deadline = __aot_monotonic_ms() + intval($timeoutMs);
        $count = 0;
        $lastActivity = __aot_monotonic_ms();
        while ($count < $maxRequests) {
            $now = __aot_monotonic_ms();
            if ($now >= $deadline) break;
            if ($now - $lastActivity > 10000) break;
            foreach ($this->conns as $key => $q) {
                if ($q['closed'] || $q['error'] !== '') { unset($this->conns[$key]); continue; }
                // Drop idle connections (e.g. a client that exited without
                // sending CONNECTION_CLOSE) so their RTO retransmits cannot
                // flood the UDP receive queue and starve new handshakes.
                $lastRx = isset($q['lastRx']) ? $q['lastRx'] : $now;
                if ($now - $lastRx > 1500) { unset($this->conns[$key]); continue; }
                $this->pump($q, $callback, $count);
                if ($q['closed'] || $q['error'] !== '') { unset($this->conns[$key]); continue; }
                $this->conns[$key] = $q;
            }
            if ($count >= $maxRequests) break;
            $remain = $deadline - __aot_monotonic_ms();
            if ($remain <= 0) break;
            $r = $this->sock->poll($remain > 20 ? 20 : $remain);
            if ($r !== 1) continue;
            $drained = 0;
            while ($drained < 64) {
                $d = __aot_sock_recvfrom($this->sock->fd, 65535);
                if ($d === false || strlen($d) === 0) { break; }
                $drained++;
                $p = _aot_h3_peer_addr();
                $key = $this->handle_datagram($d, $p);
                $lastActivity = __aot_monotonic_ms();
                if ($key !== null) {
                    $q = $this->conns[$key];
                    if ($q !== null) {
                        $this->pump($q, $callback, $count);
                        if ($q['closed'] || $q['error'] !== '') unset($this->conns[$key]);
                        else $this->conns[$key] = $q;
                    }
                }
            }
        }
        foreach ($this->conns as $key => $q) {
            if (!$q['closed']) {
                $frames = "\x1c" . _aot_qv(0) . _aot_qv(0) . _aot_qv(0);
                $pkt = _aot_h3_send_packet($q, $q['keys']['app'] !== null ? 'app' : 'initial', $frames, 0, false);
                if ($pkt !== false) _aot_h3_udp_send($q, $pkt);
                _aot_h3_conn_close($q);
            }
        }
        $this->conns = [];
        return $count;
    }

    function close() {
        if ($this->sock !== false) {
            $this->sock->close();
            $this->sock = false;
        }
        $this->conns = [];
    }
}

AOT_NET;
    }
}
