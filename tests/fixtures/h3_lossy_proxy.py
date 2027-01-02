#!/usr/bin/env python3
# Lossy UDP proxy for QUIC testing: forwards datagrams between a client-side
# listen port and the real server port, deterministically dropping every
# drop_in-th datagram in the client->server direction and every drop_out-th
# datagram in the server->client direction.
# Usage: h3_lossy_proxy.py <listen_port> <forward_port> <drop_in> <drop_out> <readyfile>
import select
import socket
import sys

def main():
    lport = int(sys.argv[1])
    fport = int(sys.argv[2])
    drop_in = int(sys.argv[3])
    drop_out = int(sys.argv[4])
    ready = sys.argv[5]
    cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cli.bind(('127.0.0.1', lport))
    fwd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    fwd.bind(('127.0.0.1', 0))
    cli_addr = None
    n_in = 0
    n_out = 0
    open(ready, 'w').write(str(lport))
    while True:
        r, _, _ = select.select([cli, fwd], [], [], 5.0)
        for s in r:
            data, addr = s.recvfrom(65535)
            if s is cli:
                cli_addr = addr
                n_in += 1
                if drop_in and n_in % drop_in == 0:
                    continue
                fwd.sendto(data, ('127.0.0.1', fport))
            else:
                n_out += 1
                if drop_out and n_out % drop_out == 0:
                    continue
                if cli_addr is not None:
                    cli.sendto(data, cli_addr)

main()
