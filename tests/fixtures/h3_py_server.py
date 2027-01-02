#!/usr/bin/env python3
# HTTP/3 test server (aioquic) for AOT client interop.
# Usage: python h3_py_server.py <certdir> <port> <readyfile>
# Requires: pip install aioquic
import asyncio, sys
from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration

class H3Server(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = None
        self._req = {}

    def quic_event_received(self, event):
        if self._http is None:
            self._http = H3Connection(self._quic)
        for he in self._http.handle_event(event):
            if isinstance(he, HeadersReceived):
                hdrs = {}
                for k, v in he.headers:
                    hdrs[k.decode()] = v.decode()
                self._req[he.stream_id] = {"headers": hdrs, "body": b""}
                if not he.stream_ended:
                    continue
                self._respond(he.stream_id)
            elif isinstance(he, DataReceived):
                st = self._req.get(he.stream_id)
                if st is None:
                    continue
                st["body"] += he.data
                if he.stream_ended:
                    self._respond(he.stream_id)

    def _respond(self, sid):
        st = self._req.get(sid)
        if not st:
            return
        h = st["headers"]
        path = h.get(":path", "/")
        method = h.get(":method", "GET")
        print("REQ", method, path, "len=" + str(len(st["body"])), "x=" + h.get("x-test", "-"), flush=True)
        if path == "/big":
            status = 200; body = b"B" * 150000; ctype = "text/plain"
        elif path == "/post":
            status = 201; body = b"echo:" + st["body"]; ctype = "text/plain"
        else:
            status = 200
            body = ("hello-h3:" + path + ":" + h.get("x-test", "-")).encode()
            ctype = "text/plain"
        headers = [(b":status", str(status).encode()), (b"content-type", ctype.encode()),
                   (b"x-h3", b"python")]
        self._http.send_headers(stream_id=sid, headers=headers)
        if body:
            self._http.send_data(stream_id=sid, data=body, end_stream=True)
        self.transmit()

async def main():
    certdir = sys.argv[1]; port = int(sys.argv[2]); ready = sys.argv[3]
    cfg = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    cfg.load_cert_chain(certdir + "/server_chain.pem", certdir + "/leaf.key")
    server = await serve("127.0.0.1", port, configuration=cfg, create_protocol=H3Server)
    open(ready, "w").write(str(port))
    await asyncio.sleep(60)
    server.close()

asyncio.run(main())
