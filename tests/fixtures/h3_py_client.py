import asyncio, sys, ssl
from aioquic.asyncio import connect, QuicConnectionProtocol
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration

class H3ClientProto(QuicConnectionProtocol):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._http = None
        self.results = {}
    def quic_event_received(self, event):
        if self._http is None:
            self._http = H3Connection(self._quic)
        for he in self._http.handle_event(event):
            if isinstance(he, HeadersReceived):
                st = self.results.setdefault(he.stream_id, {"status": 0, "headers": [], "body": b"", "done": False})
                st["headers"] = [(k.decode(), v.decode()) for k, v in he.headers]
                for k, v in st["headers"]:
                    if k == ":status":
                        st["status"] = int(v)
                if he.stream_ended:
                    st["done"] = True
            elif isinstance(he, DataReceived):
                st = self.results.setdefault(he.stream_id, {"status": 0, "headers": [], "body": b"", "done": False})
                st["body"] += he.data
                if he.stream_ended:
                    st["done"] = True
    def request(self, path, body=b"", extra=None):
        sid = self._quic.get_next_available_stream_id()
        hdrs = [(b":method", b"GET" if not body else b"POST"), (b":scheme", b"https"),
            (b":authority", b"127.0.0.1"), (b":path", path.encode())]
        for k, v in (extra or []):
            hdrs.append((k.encode(), v.encode()))
        self._http.send_headers(stream_id=sid, headers=hdrs, end_stream=(not body))
        if body:
            self._http.send_data(stream_id=sid, data=body, end_stream=True)
        self.transmit()
        return sid

async def main():
    port = int(sys.argv[1])
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
    cfg.verify_mode = ssl.CERT_NONE
    async with connect("127.0.0.1", port, configuration=cfg, create_protocol=H3ClientProto) as client:
        sid = client.request("/hello?x=1", extra=[("x-test", "py")])
        r = client.results.get(sid)
        wait = 0.0
        while (r is None or not r.get("done")) and wait < 25.0:
            await asyncio.sleep(0.1); wait += 0.1
            r = client.results.get(sid)
        if r is None:
            print("PY: no response")
        else:
            print("PY get status=", r["status"], "body=", r["body"].decode(errors="replace"))
        sid2 = client.request("/post", body=b"py-post-body")
        r2 = client.results.get(sid2)
        wait = 0.0
        while (r2 is None or not r2.get("done")) and wait < 25.0:
            await asyncio.sleep(0.1); wait += 0.1
            r2 = client.results.get(sid2)
        print("PY post status=", r2["status"] if r2 else "-", "body=", r2["body"].decode(errors="replace") if r2 else "-")

asyncio.run(main())
