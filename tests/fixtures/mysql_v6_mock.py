#!/usr/bin/env python3
"""Minimal IPv6 MySQL mock server for PDO MySQL IPv6 tests."""
import socket
import sys

ready = sys.argv[1]
srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('::1', 0))
srv.listen(1)
with open(ready, 'w') as f:
    f.write(str(srv.getsockname()[1]))
conn, _ = srv.accept()


def send_packet(payload, seq):
    n = len(payload)
    conn.sendall(bytes([n & 255, (n >> 8) & 255, (n >> 16) & 255, seq & 255]) + payload)


def read_packet():
    hdr = b''
    while len(hdr) < 4:
        chunk = conn.recv(4 - len(hdr))
        if not chunk:
            return None
        hdr += chunk
    n = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
    payload = b''
    while len(payload) < n:
        chunk = conn.recv(n - len(payload))
        if not chunk:
            return None
        payload += chunk
    return hdr[3], payload


salt = b'12345678abcdefghijklm'
caps = 1 | 4 | 8 | 512 | 8192 | 32768 | 131072 | 524288
greeting = (b'\x0a8.0-v6\x00' + (1234).to_bytes(4, 'little') + salt[:8] + b'\x00' +
            (caps & 0xffff).to_bytes(2, 'little') + bytes([45]) + (2).to_bytes(2, 'little') +
            ((caps >> 16) & 0xffff).to_bytes(2, 'little') + bytes([21]) + b'\x00' * 10 +
            salt[8:21] + b'mysql_native_password\x00')
send_packet(greeting, 0)
login = read_packet()
if login is None or login[0] != 1:
    sys.exit(3)
send_packet(b'\x00\x00\x00\x02\x00\x00\x00', 2)
for _ in range(3):
    cmd = read_packet()
    if cmd is None:
        break
    send_packet(b'\x00\x00\x00\x02\x00\x00\x00', (cmd[0] + 1) & 255)
conn.close()
srv.close()
print('MYSQL_V6_OK')
