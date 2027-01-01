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

function _aot_dns_query($udp, $serverIp, $host) {
    $id = "\x12\x34";
    $header = $id . "\x01\x00" . "\x00\x01" . "\x00\x00" . "\x00\x00" . "\x00\x00";
    $qname = '';
    $labels = explode('.', $host);
    foreach ($labels as $label) {
        if (strlen($label) === 0) continue;
        if (strlen($label) > 63) return false;
        $qname .= chr(strlen($label)) . $label;
    }
    $question = $qname . "\x00" . "\x00\x01" . "\x00\x01";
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
        if ($rtype === 1 && $rclass === 1 && $rdlen === 4 && $pos + 4 <= strlen($resp)) {
            return substr($resp, $pos, 4);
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
        $ip = _aot_sock_ipv4($address);
        if ($ip === false) { $this->lastError = -2; return false; }
        $ok = __aot_sock_bind($this->fd, _aot_sock_addr($ip, $port));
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
        $ip = _aot_sock_ipv4($address);
        if ($ip === false) { $this->lastError = -2; return false; }
        $ok = __aot_sock_connect($this->fd, _aot_sock_addr($ip, $port));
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
        $ctx = stream_context_create(['ssl' => $ssl]);
        $errno = 0;
        $errstr = '';
        $handle = stream_socket_client('ssl://' . $u['host'] . ':' . $u['port'],
            $errno, $errstr, intval($timeoutMs) / 1000, 0, $ctx);
        if ($handle === false) {
            return ['error' => 'Could not connect to ' . $u['host'] . ':' . $u['port'] .
                ' (' . ($errstr !== '' ? $errstr : 'TLS handshake failed') . ')'];
        }
        return ['handle' => $handle, 'fd' => 0, 'tls' => true, 'error' => ''];
    }
    $sock = __aot_sock_open(2, 1, 0);
    if ($sock === false) {
        return ['error' => 'Could not create socket: ' . socket_strerror(__aot_sock_last_error())];
    }
    $connected = __aot_sock_connect($sock, _aot_sock_addr(_aot_sock_ipv4($u['host']), $u['port']));
    if ($connected !== true) {
        $err = 'Could not connect to ' . $u['host'] . ':' . $u['port'] .
            ' (' . socket_strerror(__aot_sock_last_error()) . ')';
        __aot_sock_close($sock);
        return ['error' => $err];
    }
    return ['handle' => 0, 'fd' => $sock, 'tls' => false, 'error' => ''];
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
                $host = substr($host, 1, $end - 1);
                if ($end + 1 < strlen($host) && $host[$end + 1] === ':') {
                    $port = intval(substr($host, $end + 2));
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

    /**
     * Perform one HTTP/1.1 request. Returns an associative array with
     * status, reason, headers, body, headerSize, effectiveUrl and error.
     */
    static function request($method, $url, $headers = [], $body = '', $options = []) {
        $result = [
            'status' => 0, 'reason' => '', 'headers' => [], 'body' => '',
            'headerSize' => 0, 'effectiveUrl' => $url, 'error' => '',
        ];
        $maxRedirects = 5;
        if (isset($options['maxRedirects'])) $maxRedirects = intval($options['maxRedirects']);
        $timeoutMs = 5000;
        if (isset($options['timeoutMs'])) $timeoutMs = intval($options['timeoutMs']);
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
            if (!$tls && _aot_sock_ipv4($u['host']) === false) {
                $result['error'] = 'Could not resolve host: ' . $u['host'];
                return $result;
            }
            $opened = _aot_http_open($u, $timeoutMs, $options);
            if ($opened['error'] !== '') {
                $result['error'] = $opened['error'];
                return $result;
            }
            $sock = $opened['handle'] !== 0 ? $opened['handle'] : $opened['fd'];
            $target = $u['path'];
            if ($u['query'] !== '') $target .= '?' . $u['query'];
            $req = $curMethod . ' ' . $target . " HTTP/1.1\r\n";
            $req .= 'Host: ' . $u['host'] . ':' . $u['port'] . "\r\n";
            $req .= "Connection: close\r\n";
            $hasUserAgent = false;
            foreach ($headers as $k => $v) {
                if (strtolower($k) === 'user-agent') $hasUserAgent = true;
                $req .= $k . ': ' . $v . "\r\n";
            }
            if (!$hasUserAgent) $req .= "User-Agent: aot-http/1.0\r\n";
            if ($u['user'] !== '') {
                $req .= 'Authorization: Basic ' . base64_encode($u['user'] . ':' . $u['pass']) . "\r\n";
            }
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
            $status = 0;
            $reason = '';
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
            $result['status'] = $status;
            $result['reason'] = $reason;
            $result['headers'] = $respHeaders;
            $result['body'] = $respBody;
            $result['headerSize'] = $sep + 4;
            $result['effectiveUrl'] = $curUrl;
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

    function __construct($method, $path, $headers, $body, $socket) {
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
    }

    function respond($status = 200, $body = '', $headers = []) {
        $out = 'HTTP/1.1 ' . $status . ' ' . Http::statusText($status) . "\r\n";
        $out .= 'Content-Length: ' . strlen($body) . "\r\n";
        $out .= "Connection: close\r\n";
        foreach ($headers as $k => $v) $out .= $k . ': ' . $v . "\r\n";
        $out .= "\r\n" . $body;
        if ($this->socket === null) return false;
        return $this->socket->sendAll($out) !== false;
    }
}

class HttpServer {
    public $host = '127.0.0.1';
    public $port = 0;
    public $socket = null;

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

    function accept($timeoutMs = 1000) {
        if ($this->socket === null) return false;
        $r = $this->socket->poll($timeoutMs);
        if ($r !== 1) return false;
        $client = $this->socket->accept();
        if ($client === false) return false;
        $head = '';
        while (strlen($head) < 65536) {
            $ready = $client->poll($timeoutMs);
            if ($ready !== 1) { $client->close(); return false; }
            $ch = $client->recv(1);
            if ($ch === false || strlen($ch) === 0) { $client->close(); return false; }
            $head .= $ch;
            if (strlen($head) >= 4 && substr($head, -4) === "\r\n\r\n") break;
        }
        $sep = strpos($head, "\r\n\r\n");
        if ($sep === false) { $client->close(); return false; }
        $lines = explode("\r\n", substr($head, 0, $sep));
        $parts = explode(' ', $lines[0]);
        if (count($parts) < 2) { $client->close(); return false; }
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
                if ($body === false) { $client->close(); return false; }
            }
        }
        return new HttpRequest($parts[0], $parts[1], $headers, $body, $client);
    }

    function serve($callback, $maxRequests = 1, $timeoutMs = 1000) {
        $count = 0;
        while ($count < $maxRequests) {
            $req = $this->accept($timeoutMs);
            if ($req === false) break;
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
        return $count;
    }

    function close() {
        if ($this->socket !== null) {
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
            156 => 'connecttimeout_ms', 45 => 'failonerror',
        ];
        if (isset($map[$opt])) {
            $this->options[$map[$opt]] = $value;
            if ($opt === 10002) $this->url = $value;
            return true;
        }
        // TLS options: verify peer/host, CA bundle, TLS version.
        if ($opt === 64 || $opt === 81 || $opt === 10065 || $opt === 32) {
            $names = [64 => 'ssl_verifypeer', 81 => 'ssl_verifyhost',
                10065 => 'cainfo', 32 => 'sslversion'];
            $this->options[$names[$opt]] = $value;
            return true;
        }
        // Accepted but no-op options (proxy / signalling flags)
        if ($opt === 99 || $opt === 84 || $opt === 46 ||
            $opt === 3 || $opt === 4 || $opt === 61 ||
            $opt === 41 || $opt === 161 || $opt === 71 || $opt === 74 ||
            $opt === 75 || $opt === 10018) {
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
            3145736 => 'size_download',
        ];
        if (isset($map[$opt]) && isset($this->info[$map[$opt]])) {
            return $this->info[$map[$opt]];
        }
        return 0;
    }

    function exec() {
        $this->errno = 0;
        $this->error = '';
        $this->info = ['url' => $this->url, 'http_code' => 0, 'content_type' => '',
            'header_size' => 0, 'redirect_count' => 0, 'total_time' => 0,
            'connect_time' => 0, 'size_download' => 0];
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
        if (isset($this->options['cainfo']) && is_string($this->options['cainfo']) && $this->options['cainfo'] !== '') {
            $options['cafile'] = $this->options['cainfo'];
        }
        if (isset($this->options['timeout'])) $options['timeoutMs'] = intval($this->options['timeout']) * 1000;
        if (isset($this->options['timeout_ms'])) $options['timeoutMs'] = intval($this->options['timeout_ms']);
        $res = Http::request($method, $this->url, $headers, $body, $options);
        $this->info['url'] = $res['effectiveUrl'];
        $this->info['http_code'] = $res['status'];
        $this->info['header_size'] = $res['headerSize'];
        $this->info['size_download'] = strlen($res['body']);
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
    return ['version_number' => 0, 'age' => 0, 'features' => 0,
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
        $n = count($this->handles);
        for ($i = 0; $i < $n; $i++) {
            $ch = $this->handles[$i];
            if ($ch->multiDone) continue;
            $ch->multiDone = true;
            $res = $ch->exec();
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
        $ip = _aot_sock_ipv4($u['host']);
        if ($ip === false) { $this->error = 'Could not resolve host'; return false; }
        $sock = Socket::create(2, 1, 0);
        if ($sock === false) { $this->error = 'Could not create socket'; return false; }
        if (!$sock->connect($u['host'], $u['port'])) {
            $this->error = 'Could not connect: ' . socket_strerror($sock->lastError());
            return false;
        }
        $key = websocket_generate_key();
        $target = $u['path'];
        if ($u['query'] !== '') $target .= '?' . $u['query'];
        $req = 'GET ' . $target . " HTTP/1.1\r\n" .
            'Host: ' . $u['host'] . ':' . $u['port'] . "\r\n" .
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
AOT_NET;
    }
}
