"""The client of test/nginx/http3.sh: requests over HTTP/3 (aioquic), each
with the result it must have. Usage: http3.py PORT; exits 1 when a check
failed."""
import asyncio, ssl, sys
from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamReset, ConnectionTerminated

class Client(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.h3 = H3Connection(self._quic)
        self.streams = {}
    def quic_event_received(self, event):
        if isinstance(event, StreamReset) and event.stream_id in self.streams:
            s = self.streams[event.stream_id]; s["reset"] = event.error_code
            if not s["done"].done(): s["done"].set_result(None)
        if isinstance(event, ConnectionTerminated):
            for s in self.streams.values():
                if not s["done"].done(): s["closed"] = True; s["done"].set_result(None)
        for e in self.h3.handle_event(event):
            s = self.streams.get(e.stream_id)
            if s is None: continue
            if isinstance(e, HeadersReceived): s["headers"] += e.headers
            if isinstance(e, DataReceived): s["body"] += e.data
            if getattr(e, "stream_ended", False) and not s["done"].done(): s["done"].set_result(None)
    def start(self, method, path, headers=(), authority=b"h3.test", with_authority=True):
        sid = self._quic.get_next_available_stream_id()
        self.streams[sid] = {"headers": [], "body": b"", "done": asyncio.get_event_loop().create_future(), "reset": None, "closed": False}
        h = [(b":method", method.encode()), (b":scheme", b"https"), (b":path", path.encode())]
        if with_authority: h.insert(2, (b":authority", authority))
        return sid, h + list(headers)
    async def request(self, method, path, body=None, headers=(), chunks=None, reset_after=None, timeout=15, **kw):
        sid, h = self.start(method, path, headers, **kw)
        self.h3.send_headers(sid, h, end_stream=body is None and chunks is None)
        if body is not None: self.h3.send_data(sid, body, end_stream=True)
        self.transmit()
        if chunks is not None:
            for i, c in enumerate(chunks):
                if reset_after is not None and i == reset_after:
                    self._quic.reset_stream(sid, 0x10c); self.transmit(); return ("reset-by-us", b"")
                self.h3.send_data(sid, c, end_stream=i == len(chunks) - 1); self.transmit(); await asyncio.sleep(0.01)
        s = self.streams[sid]
        try: await asyncio.wait_for(s["done"], timeout)
        except asyncio.TimeoutError: return ("timeout", s["body"])
        if s["reset"] is not None: return ("reset %x" % s["reset"], s["body"], dict(s["headers"]))
        if s["closed"]: return ("closed", s["body"])
        return (dict(s["headers"]).get(b":status", b"?").decode(), s["body"], dict(s["headers"]))

def conf():
    c = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN); c.verify_mode = ssl.CERT_NONE; c.server_name = "h3.test"; return c

async def main(port):
    failed = 0
    def check(name, got, want):
        nonlocal failed
        ok = got == want
        failed += not ok
        print(("ok      " if ok else "FAIL    ") + name + ("" if ok else f": got {got!r}, want {want!r}"))
    async with connect("127.0.0.1", port, configuration=conf(), create_protocol=Client) as c:
        r = await c.request("GET", "/static/plain.txt"); check("a static file", (r[0], r[1]), ("200", b"plain\n"))
        # Each of these is answered 418 by a rule when what it sees is not
        # what an HTTP/3 request to h3.test has.
        for what in ["proto", "host", "hostvalue", "servername"]:
            r = await c.request("GET", "/static/plain.txt?check=" + what)
            check("what the rules see: " + what, r[0], "200")
        r = await c.request("GET", "/static/plain.txt?check=hostvalue", authority=b"other.test")
        check("the rules see the :authority as the Host header", r[0], "418")
        r = await c.request("GET", "/static/plain.txt?p1=deny"); check("phase 1 deny", r[0], "403")
        r = await c.request("GET", "/proxy/ok"); check("a proxied request", (r[0], r[1]), ("200", b"backend\n"))
        r = await c.request("POST", "/proxy/ok", body=b"a=1&b=2", headers=[(b"content-type", b"application/x-www-form-urlencoded")]); check("a POST", r[0], "200")
        r = await c.request("POST", "/proxy/ok", body=b"a=1&p2=deny", headers=[(b"content-type", b"application/x-www-form-urlencoded")]); check("phase 2 deny (body)", r[0], "403")
        big = b"a=" + b"x" * 400000
        r = await c.request("POST", "/proxy/ok", chunks=[big[i:i+16000] for i in range(0, len(big), 16000)], headers=[(b"content-type", b"application/x-www-form-urlencoded")]); check("a large POST without content-length", r[0], "200")
        r = await c.request("POST", "/proxy/ok", chunks=[big[i:i+16000] for i in range(0, len(big), 16000)] + [b"&p2=deny"], headers=[(b"content-type", b"application/x-www-form-urlencoded")]); check("phase 2 deny at the end of a large body", r[0], "403")
        r = await c.request("GET", "/proxy/ok?p3=deny"); check("phase 3 deny (response header)", r[0], "403")
        # The response is held until phase 4 has run, so the client gets a
        # 403 and none of the body. nginx then resets the stream, as it does
        # for a request a filter ended after the whole upstream response was
        # read (ngx_http_finalize_request sets the connection in error).
        r = await c.request("GET", "/proxy/ok?p4=deny")
        check("phase 4 deny (response body): 403, none of the body", (r[2].get(b":status"), b"backend" in r[1]), (b"403", False))
        r = await c.request("GET", "/static/big.txt"); check("a large static file", (r[0], len(r[1])), ("200", 300000))
        r = await c.request("GET", "/static/plain.txt", with_authority=False, headers=[(b"host", b"h3.test")]); check("a Host header and no :authority", r[0], "200")
        # Many streams at once on the connection, some denied.
        rs = await asyncio.gather(*[c.request("GET", "/proxy/ok" + ("?p1=deny" if i % 3 == 0 else "")) for i in range(60)])
        check("60 streams at once", [r[0] for r in rs], ["403" if i % 3 == 0 else "200" for i in range(60)])
        # Abuse: bodies given up half way, then the connection still serves.
        for _ in range(20):
            await c.request("POST", "/proxy/ok", chunks=[b"a=" + b"y" * 20000] * 10, reset_after=3, headers=[(b"content-type", b"application/x-www-form-urlencoded")])
        r = await c.request("GET", "/static/plain.txt"); check("the connection serves after 20 streams were reset", r[0], "200")
    # Connections that go away with requests in flight.
    for _ in range(10):
        async with connect("127.0.0.1", port, configuration=conf(), create_protocol=Client) as c:
            for i in range(5):
                sid, h = c.start("POST", "/proxy/slow"); c.h3.send_headers(sid, h + [(b"content-type", b"application/x-www-form-urlencoded")]); c.h3.send_data(sid, b"a=1", end_stream=False)
            c.transmit(); await asyncio.sleep(0.05)
    async with connect("127.0.0.1", port, configuration=conf(), create_protocol=Client) as c:
        r = await c.request("GET", "/static/plain.txt?p1=deny"); check("a request is denied after the abuse", r[0], "403")
    return failed

sys.exit(1 if asyncio.run(main(int(sys.argv[1]))) else 0)
