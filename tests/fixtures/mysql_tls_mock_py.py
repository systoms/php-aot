#!/usr/bin/env python3
"""MySQL TLS mock server (Python OpenSSL) for PDO MySQL TLS verification."""
import os
import socket
import ssl
import sys

ready_file, cert_dir = sys.argv[1], sys.argv[2]


def send_packet(sock, payload, seq):
    n = len(payload)
    hdr = bytes([n & 255, (n >> 8) & 255, (n >> 16) & 255, seq & 255])
    sock.sendall(hdr + payload)


def read_exact(sock, n):
    out = b''
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            return None
        out += chunk
    return out


def read_packet(sock):
    hdr = read_exact(sock, 4)
    if hdr is None:
        return None
    n = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
    payload = read_exact(sock, n)
    if payload is None:
        return None
    return hdr[3], payload


srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', 0))
srv.listen(1)
port = srv.getsockname()[1]
with open(ready_file, 'w') as f:
    f.write(str(port))

conn, _ = srv.accept()
salt = b'12345678abcdefghijklm'
caps = 1 | 4 | 8 | 512 | 8192 | 32768 | 131072 | 524288 | 2048
greeting = (b'\x0a8.0-tls\x00' + (1234).to_bytes(4, 'little') + salt[:8] + b'\x00' +
            (caps & 0xffff).to_bytes(2, 'little') + bytes([45]) + (2).to_bytes(2, 'little') +
            ((caps >> 16) & 0xffff).to_bytes(2, 'little') + bytes([21]) + b'\x00' * 10 +
            salt[8:21] + b'mysql_native_password\x00')
send_packet(conn, greeting, 0)
sslreq = read_packet(conn)
if sslreq is None or sslreq[0] != 1:
    sys.exit(3)
ccaps = int.from_bytes(sslreq[1][:4], 'little')
if not (ccaps & 2048):
    sys.exit(4)

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(cert_dir, 'server_chain.pem'), os.path.join(cert_dir, 'leaf.key'))
tls = ctx.wrap_socket(conn, server_side=True)
if os.environ.get('MYSQL_TLS_DEBUG'):
    print('TLS', tls.version(), tls.cipher(), flush=True)
login = read_packet(tls)
if login is None or login[0] != 2:
    sys.exit(6)
pos = 32
end = login[1].find(b'\0', pos)
if end < 0 or login[1][pos:end] != b'user':
    sys.exit(7)
send_packet(tls, b'\x00\x00\x00\x02\x00\x00\x00', 3)
for _ in range(6):
    cmd = read_packet(tls)
    if cmd is None:
        break
    seq = (cmd[0] + 1) & 255
    q = cmd[1][1:]
    if q.startswith(b'SELECT 1'):
        send_packet(tls, b'\x01', seq)
        col = (b'\x03def' + b'\x00' + b'\x011' + b'\x011' + b'\x011' + b'\x011' +
               bytes([12]) + (45).to_bytes(2, 'little') + (1).to_bytes(4, 'little') +
               bytes([3]) + (0).to_bytes(2, 'little') + b'\x00' + (0).to_bytes(2, 'little'))
        send_packet(tls, col, seq + 1)
        send_packet(tls, b'\xfe\x00\x00\x00\x00', seq + 2)
        send_packet(tls, b'\x011', seq + 3)
        send_packet(tls, b'\xfe\x00\x00\x00\x00', seq + 4)
    else:
        send_packet(tls, b'\x00\x00\x00\x02\x00\x00\x00', seq)
tls.close()
srv.close()
print('TLS_MOCK_OK', flush=True)
