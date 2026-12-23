#!/usr/bin/env python3
"""The backend and the client of test/nginx/stress.sh.

    stress.py backend PORT
    stress.py client  PORT SECONDS THREADS SEED [--h2] [--tls PORT] [--kinds sub,add,threads,fp] [--reloading]

The backend answers by the last segment of the path (`/proxy/big` and
`/gzip/big` are both `big`), so that every location of the stress
configuration can reach every kind of response.

The client runs two kinds of work at once, for SECONDS:

- probes: requests with an exact expected result (a status, a body that
  must arrive whole, a body that must not arrive), which check that the
  connector still does the right thing while the abuse goes on;
- abuse: what breaks a connector that keeps state per request across
  nginx's events (bodies cut short, stalled, in invalid chunks; clients
  that go away while the response comes; pipelined requests; requests
  nginx rejects before any module sees them).

It prints one line per kind of work and exits 1 when a probe failed or a
request that must be answered was not (a hang).
"""

import hashlib
import http.server
import random
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import zlib

MARKER4 = b"attack4-marker"
BIG = (b"0123456789abcdef" * 64 + b"\n") * 293  # about 300 KB
HUGE = BIG * 7  # about 2 MB: over SecResponseBodyLimit
TIMEOUT = 20


# --- backend ---------------------------------------------------------------


class Backend(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def body(self):
        """The request body. One that does not arrive whole leaves the
        connection unusable for a next request: it is closed after the
        response, so that nginx does not send one on it."""
        data = b""
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            # What nginx sends for a chunked request it does not buffer.
            while True:
                try:
                    size = int(self.rfile.readline(100).split(b";")[0], 16)
                except ValueError:
                    self.close_connection = True
                    return data
                piece = self.rfile.read(size + 2)[:size]
                if len(piece) < size:
                    self.close_connection = True
                    return data
                if size == 0:
                    return data
                data += piece
        length = int(self.headers.get("Content-Length") or 0)
        # A body that stops coming on a connection that stays open is
        # nginx's or the connector's doing: say so, the client's probe
        # only sees a hang.
        self.connection.settimeout(8)
        try:
            while len(data) < length:
                piece = self.rfile.read1(length - len(data))
                if not piece:
                    self.close_connection = True
                    break
                data += piece
        except socket.timeout:
            sys.stderr.write(
                "backend: the body of %s %s stalled at %d of %d bytes\n" % (self.command, self.path, len(data), length)
            )
            sys.stderr.flush()
            self.close_connection = True
        finally:
            self.connection.settimeout(None)
        return data

    def send_error(self, code, message=None, explain=None):
        # What http.server answers to a request it cannot parse: the bytes
        # on the connection are not where a request starts.
        sys.stderr.write("backend: %s %s: %r\n" % (code, message, getattr(self, "raw_requestline", b"")[:80]))
        sys.stderr.flush()
        self.close_connection = True
        super().send_error(code, message, explain)

    def reply(self, status, body, headers=(), content_type="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD" and status >= 200 and status not in (204, 304):
            self.wfile.write(body)

    def handle_one(self):
        request_body = self.body()
        kind = self.path.split("?")[0].rstrip("/").rsplit("/", 1)[-1]
        if self.command == "HEAD" and kind in ("drip", "chunked", "abort"):
            # These write their body themselves, and a response to HEAD
            # has none: nginx would find it at the head of the next
            # response on the connection.
            kind = "ok"
        if kind == "echo":
            # What arrived, for the client to compare with what it sent.
            self.reply(200, hashlib.sha1(request_body).hexdigest().encode() + b" %d\n" % len(request_body))
        elif kind == "big":
            self.reply(200, BIG)
        elif kind == "huge":
            self.reply(200, HUGE)
        elif kind == "binary":
            self.reply(200, BIG, content_type="application/octet-stream")
        elif kind == "attack4":
            self.reply(200, b"x" * 5000 + MARKER4 + b"y" * 5000 + b"\n")
        elif kind == "hdr3":
            self.reply(200, b"ok\n", [("X-Deny3", "1")])
        elif kind == "accel":
            # nginx answers with the file instead.
            self.reply(200, b"not this\n", [("X-Accel-Redirect", "/internal/plain.txt")])
        elif kind == "redirect":
            self.reply(302, b"", [("Location", "/proxy/ok")])
        elif kind == "empty":
            self.reply(204, b"")
        elif kind == "slow":
            time.sleep(3)
            self.reply(200, b"ok\n")
        elif kind == "drip":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "4000")
            self.end_headers()
            for _ in range(40):
                self.wfile.write(b"d" * 100)
                self.wfile.flush()
                time.sleep(0.02)
        elif kind == "chunked":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for _ in range(5):
                self.wfile.write(b"400\r\n" + b"c" * 1024 + b"\r\n")
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
        elif kind == "abort":
            # A response cut short.
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "100000")
            self.end_headers()
            self.wfile.write(b"a" * 1000)
            self.wfile.flush()
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
        elif kind == "reset":
            # No response at all.
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
        elif kind.isdigit():
            self.reply(int(kind), b"status %s\n" % kind.encode())
        else:
            self.reply(200, b"ok\n")

    def do(self):
        try:
            self.handle_one()
        except OSError:
            self.close_connection = True

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = do


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256

    def handle_error(self, request, client_address):
        # nginx closes connections to the backend all the time here.
        pass


# --- client ----------------------------------------------------------------


class Hang(Exception):
    """A request that must be answered was not."""


# The port of the TLS listener, when nginx has one: a third of the
# connections are made to it.
TLS_PORT = 0
TLS = ssl.create_default_context()
TLS.check_hostname = False
TLS.verify_mode = ssl.CERT_NONE


def connect(port):
    if TLS_PORT and random.random() < 0.33:
        s = socket.create_connection(("127.0.0.1", TLS_PORT), timeout=TIMEOUT)
        try:
            s = TLS.wrap_socket(s)
        except ssl.SSLError as e:
            s.close()
            raise OSError(e)
    else:
        s = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
    s.settimeout(TIMEOUT)
    return s


class Reader:
    """Reads HTTP/1.1 responses off a socket, one at a time."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def fill(self):
        try:
            data = self.sock.recv(65536)
        except socket.timeout:
            raise Hang("no data in %d s" % TIMEOUT)
        except OSError:
            # Also a TLS connection closed without its close alert.
            data = b""
        self.buf += data
        return bool(data)

    def response(self, head=False):
        """(status, headers, body, complete): `complete` is false when the
        connection closed before the body ended; status 0 when it closed
        before a response head."""
        while b"\r\n\r\n" not in self.buf:
            if not self.fill():
                return 0, {}, b"", False
        raw, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = raw.split(b"\r\n")
        try:
            status = int(lines[0].split()[1])
        except (IndexError, ValueError):
            return 0, {}, b"", False
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(b":")
            headers[name.strip().lower()] = value.strip()
        if head or status in (204, 304) or status < 200:
            return status, headers, b"", True
        if headers.get(b"transfer-encoding") == b"chunked":
            body = b""
            while True:
                while b"\r\n" not in self.buf:
                    if not self.fill():
                        return status, headers, body, False
                size, self.buf = self.buf.split(b"\r\n", 1)
                try:
                    size = int(size.split(b";")[0], 16)
                except ValueError:
                    return status, headers, body, False
                while len(self.buf) < size + 2:
                    if not self.fill():
                        return status, headers, body + self.buf[:size], False
                body += self.buf[:size]
                self.buf = self.buf[size + 2 :]
                if size == 0:
                    return status, headers, body, True
        if b"content-length" in headers:
            length = int(headers[b"content-length"])
            while len(self.buf) < length:
                if not self.fill():
                    body, self.buf = self.buf, b""
                    return status, headers, body, False
            body, self.buf = self.buf[:length], self.buf[length:]
            return status, headers, body, True
        while self.fill():
            pass
        body, self.buf = self.buf, b""
        return status, headers, body, True


def request(method, path, body=None, headers=()):
    head = "%s %s HTTP/1.1\r\nHost: stress.test\r\n" % (method, path)
    for name, value in headers:
        head += "%s: %s\r\n" % (name, value)
    if body is not None:
        head += "Content-Length: %d\r\n" % len(body)
    return head.encode() + b"\r\n" + (body or b"")


def once(port, data, head=False):
    """One request on its own connection."""
    with connect(port) as s:
        s.sendall(data)
        return Reader(s).response(head)


def benign(rng, size):
    """A form body of about `size` bytes that no rule matches."""
    return b"field=" + bytes(rng.choice(b"abcdefghij") for _ in range(size))


class Failure(Exception):
    pass


# nginx is being reloaded during the run: a worker that is shutting down
# closes its idle connections, and a request sent on one at that moment is
# lost. The probes that reuse a connection then stop at such a close
# instead of failing.
RELOADING = False


def closed_by_reload(status):
    return RELOADING and status == 0


def expect(condition, what, got):
    if not condition:
        raise Failure("%s: got %r" % (what, got))


# Each probe checks one thing that must hold whatever else is going on.


def probe_static(port, rng):
    status, _, body, _ = once(port, request("GET", "/static/plain.txt"))
    expect(status == 200 and body == b"plain\n", "a static file", (status, body[:40]))


def probe_phase1_deny(port, rng):
    path = rng.choice(["/static/plain.txt", "/proxy/ok", "/auth/ok", "/mirror/ok", "/gzip/big", "/rewrite/ok"])
    status, _, _, _ = once(port, request("GET", path + "?p1=deny"))
    expect(status == 403, "phase 1 deny on " + path, status)


def probe_phase2_deny(port, rng):
    body = rng.choice([b"a=1&p2=deny", benign(rng, rng.choice([100, 20000])) + b"&x=attack2"])
    status, _, _, _ = once(
        port, request("POST", "/proxy/echo", body, [("Content-Type", "application/x-www-form-urlencoded")])
    )
    expect(status == 403, "phase 2 deny", status)


def probe_phase3_deny(port, rng):
    path = rng.choice(["/proxy/hdr3", "/proxy/ok?p3=deny", "/static/plain.txt?p3=deny"])
    status, _, body, _ = once(port, request("GET", path))
    expect(status == 403 and b"plain" not in body, "phase 3 deny on " + path, (status, body[:40]))


def probe_phase4_deny(port, rng):
    # The head is out already: the response must not look complete. (Only
    # for a body nginx hands over in one piece with its end, or whose end
    # is still to come when the rule matches: a body that was passed on
    # before the phase ran has reached the client: "Gaps" in
    # connectors/nginx/MIGRATION.md.)
    path = rng.choice(["/static/plain.txt?p4=deny", "/static/big.txt?p4=deny"])
    status, _, body, complete = once(port, request("GET", path))
    expect(not (complete and status == 200), "phase 4 deny on " + path, (status, len(body), complete))


def probe_body_forwarded(port, rng):
    # In memory, at the edge of the buffer, and spooled to a file.
    size = rng.choice([0, 1, 100, 8191, 8192, 8193, 20000, 200000, 900000])
    body = benign(rng, size)
    status, _, got, _ = once(
        port, request("POST", "/proxy/echo", body, [("Content-Type", "application/x-www-form-urlencoded")])
    )
    want = hashlib.sha1(body).hexdigest().encode() + b" %d\n" % len(body)
    expect(status == 200 and got == want, "a request body of %d bytes reaches the backend whole" % len(body), (status, got))


def probe_chunked_body_forwarded(port, rng):
    pieces = [benign(rng, rng.choice([1, 50, 5000])) for _ in range(rng.randint(1, 6))]
    wire = b"".join(b"%x\r\n" % len(p) + p + b"\r\n" for p in pieces) + b"0\r\n\r\n"
    head = request(
        "POST",
        "/proxy/echo",
        None,
        [("Transfer-Encoding", "chunked"), ("Content-Type", "application/x-www-form-urlencoded")],
    )
    status, _, got, _ = once(port, head + wire)
    body = b"".join(pieces)
    want = hashlib.sha1(body).hexdigest().encode() + b" %d\n" % len(body)
    expect(status == 200 and got == want, "a chunked request body reaches the backend whole", (status, got))


def probe_multipart(port, rng):
    evil = rng.random() < 0.5
    content = b"evil-upload" if evil else benign(rng, rng.choice([10, 30000]))
    body = (
        b'--B\r\nContent-Disposition: form-data; name="f"; filename="a.txt"\r\n'
        b"Content-Type: text/plain\r\n\r\n" + content + b"\r\n--B--\r\n"
    )
    status, _, _, _ = once(
        port, request("POST", "/proxy/echo", body, [("Content-Type", "multipart/form-data; boundary=B")])
    )
    expect(status == (403 if evil else 200), "an upload (%s)" % ("denied" if evil else "allowed"), status)


def probe_response_whole(port, rng):
    path = rng.choice(["/proxy/big", "/proxy/binary", "/proxy/chunked", "/proxy/drip", "/unbuffered/big", "/off/attack4"])
    status, _, body, complete = once(port, request("GET", path))
    kind = path.rsplit("/", 1)[-1]
    want = {"big": len(BIG), "binary": len(BIG), "chunked": 5120, "drip": 4000, "attack4": 10015}[kind]
    expect(status == 200 and complete and len(body) == want, "the response of %s arrives whole" % path, (status, len(body), complete))
    if kind in ("big", "binary"):
        expect(body == BIG, "the response of %s is unchanged" % path, hashlib.sha1(body).hexdigest())


def probe_response_over_limit(port, rng):
    # ProcessPartial: the response is over SecResponseBodyLimit and still
    # arrives whole.
    status, _, body, complete = once(port, request("GET", "/proxy/huge"))
    expect(status == 200 and complete and body == HUGE, "a response over the limit arrives whole", (status, len(body), complete))


def probe_gzip(port, rng):
    status, headers, body, complete = once(port, request("GET", "/gzip/big", None, [("Accept-Encoding", "gzip")]))
    expect(status == 200 and complete and headers.get(b"content-encoding") == b"gzip", "a gzip response", (status, headers.get(b"content-encoding")))
    expect(zlib.decompress(body, 31) == BIG, "a gzip response is the body", len(body))


def probe_locations(port, rng):
    path, want = rng.choice(
        [
            ("/auth/ok", 200),
            ("/mirror/ok", 200),
            ("/rewrite/ok", 200),
            ("/try/missing", 200),
            ("/return/x", 200),
            ("/ssi/page.txt", 200),
            ("/proxy/404", 404),
            ("/proxy/503", 503),
            ("/proxy/empty", 204),
            ("/proxy/redirect", 302),
            ("/dead/x", 502),
            ("/slowup/slow", 504),
            ("/proxy/reset", 502),
            ("/static/missing.txt", 404),
            ("/detect/ok?p1=deny", 200),
            ("/proxy/ok?px=pass&p5=log", 200),
            ("/accel/accel", 200),
            ("/accel/accel?p3=deny", 403),
        ]
    )
    status, _, body, _ = once(port, request("GET", path))
    expect(status == want, "GET " + path, status)
    if path == "/accel/accel":
        expect(body == b"plain\n", "the file of X-Accel-Redirect", body)
    if path == "/ssi/page.txt":
        expect(body == b"before ok\n after\n", "the SSI page", body)


def probe_error_page(port, rng):
    path, want, text = rng.choice(
        [
            ("/errpage/ok?p1=deny", 403, b"error page 403\n"),
            ("/errpage/hdr3", 403, b"error page 403\n"),
            ("/errpage/503", 503, b"error page 50x\n"),
            ("/named/ok?p1=deny", 200, b"ok\n"),
        ]
    )
    status, _, body, _ = once(port, request("GET", path))
    expect(status == want and body == text, "the error page of " + path, (status, body[:40]))
    # With a body, which the error page must not be given again.
    body = b"a=1&p2=deny"
    status, _, got, _ = once(
        port, request("POST", "/errpage/echo", body, [("Content-Type", "application/x-www-form-urlencoded")])
    )
    expect(status == 403 and got == b"error page 403\n", "the error page of a phase 2 deny", (status, got[:40]))
    # Refused by nginx before the access phase.
    status, _, got, _ = once(port, b"GET /static/plain.txt HTTP/1.1\r\n\r\n")
    expect(status == 400 and got == b"error page 4xx\n", "the error page of a request without Host", (status, got[:40]))
    status, _, got, _ = once(
        port, b"POST /proxy/echo HTTP/1.1\r\nHost: stress.test\r\nContent-Length: 5000000\r\n\r\n"
    )
    expect(status == 413 and got == b"error page 4xx\n", "the error page of a body nginx refuses", (status, got[:40]))


def probe_head(port, rng):
    path = rng.choice(["/static/plain.txt", "/proxy/big", "/proxy/attack4"])
    status, _, _, _ = once(port, request("HEAD", path), head=True)
    expect(status == 200, "HEAD " + path, status)


def probe_keepalive(port, rng):
    # A connection that sees denials and errors must still answer the
    # requests that follow, each with its own response.
    steps = [
        ("/static/plain.txt", 200),
        ("/static/plain.txt?p1=deny", 403),
        ("/proxy/ok", 200),
        ("/proxy/hdr3", 403),
        ("/proxy/404", 404),
        ("/errpage/ok?p1=deny", 403),
        ("/static/plain.txt?p3=deny", 403),
        ("/auth/ok", 200),
    ]
    with connect(port) as s:
        reader = Reader(s)
        for _ in range(rng.randint(3, 12)):
            path, want = rng.choice(steps)
            if rng.random() < 0.3:
                body = benign(rng, rng.choice([10, 9000]))
                s.sendall(request("POST", "/proxy/echo", body, [("Content-Type", "application/x-www-form-urlencoded")]))
                status, headers, got, _ = reader.response()
                if closed_by_reload(status):
                    return
                want_body = hashlib.sha1(body).hexdigest().encode() + b" %d\n" % len(body)
                expect(status == 200 and got == want_body, "a POST on a kept connection", (status, got[:60]))
            else:
                s.sendall(request("GET", path))
                status, headers, _, _ = reader.response()
                if closed_by_reload(status):
                    return
                expect(status == want, "GET %s on a kept connection" % path, status)
            if headers.get(b"connection") == b"close":
                return


def probe_pipelined(port, rng):
    steps = [("/static/plain.txt", 200), ("/static/plain.txt?p1=deny", 403), ("/proxy/ok", 200), ("/proxy/hdr3", 403)]
    chosen = [rng.choice(steps) for _ in range(rng.randint(2, 6))]
    with connect(port) as s:
        s.sendall(b"".join(request("GET", path) for path, _ in chosen))
        reader = Reader(s)
        for n, (path, want) in enumerate(chosen):
            try:
                status, headers, _, _ = reader.response()
            except Hang as e:
                tls = "TLS, " if isinstance(s, ssl.SSLSocket) else ""
                raise Hang("%s (%sresponse %d of %s)" % (e, tls, n + 1, [p for p, _ in chosen]))
            if closed_by_reload(status):
                return
            expect(status == want, "pipelined GET " + path, status)
            if headers.get(b"connection") == b"close":
                return


def probe_expect_continue(port, rng):
    body = benign(rng, 5000)
    with connect(port) as s:
        s.sendall(
            request(
                "POST",
                "/proxy/echo",
                None,
                [("Content-Length", str(len(body))), ("Expect", "100-continue"), ("Content-Type", "application/x-www-form-urlencoded")],
            )
        )
        reader = Reader(s)
        status, _, _, _ = reader.response()
        expect(status == 100, "100 Continue", status)
        s.sendall(body)
        status, _, got, _ = reader.response()
        expect(status == 200 and got.endswith(b" %d\n" % len(body)), "the response after 100 Continue", (status, got))


def probe_slow_body(port, rng):
    # A body that arrives in pieces: the access handler is left and
    # entered again.
    body = benign(rng, 30000) + (b"&x=attack2" if rng.random() < 0.5 else b"")
    denied = body.endswith(b"attack2")
    data = request("POST", "/proxy/echo", body, [("Content-Type", "application/x-www-form-urlencoded")])
    with connect(port) as s:
        step = len(data) // 5 + 1
        for at in range(0, len(data), step):
            s.sendall(data[at : at + step])
            time.sleep(0.02)
        status, _, _, _ = Reader(s).response()
        expect(status == (403 if denied else 200), "a body sent in pieces", status)


def h2_target(port, rng):
    """curl's arguments for HTTP/2, in cleartext or over TLS, and the base URL."""
    if TLS_PORT and rng.random() < 0.5:
        return ["--http2", "-k"], "https://127.0.0.1:%d" % TLS_PORT
    return ["--http2-prior-knowledge"], "http://127.0.0.1:%d" % port


def probe_h2(port, rng):
    path, want = rng.choice([("/static/plain.txt", "200"), ("/proxy/ok?p1=deny", "403"), ("/proxy/big", "200"), ("/proxy/hdr3", "403")])
    how, base = h2_target(port, rng)
    common = ["-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", str(TIMEOUT)] + how
    args = ["curl"] + common
    if rng.random() < 0.4:
        args += ["--data-binary", benign(rng, rng.choice([10, 50000])).decode()]
        path, want = "/proxy/echo", "200"
    # Two requests on one connection: the second must be answered too.
    args += [base + path, "--next"] + common + [base + "/static/plain.txt"]
    got = subprocess.run(args, capture_output=True, text=True).stdout
    expect(got == want + "200", "HTTP/2 %s, then a static file" % path, got)


def probe_cache(port, rng):
    path = rng.choice(["/cache/big", "/cache/ok", "/cache/hdr3", "/cache/ok?p1=deny"])
    status, _, body, complete = once(port, request("GET", path))
    if path == "/cache/big":
        expect(status == 200 and body == BIG, "a cached response arrives whole", (status, len(body), complete))
    elif path == "/cache/ok":
        expect(status == 200 and body == b"ok\n", "a cached response", (status, body[:40]))
    else:
        # From the backend or from the cache, the response is denied.
        expect(status == 403, "GET " + path, status)


def probe_limit(port, rng):
    status, _, _, _ = once(port, request("GET", "/limit/ok"))
    expect(status in (200, 429), "a rate limited location", status)


def probe_sub(port, rng):
    status, _, body, _ = once(port, request("GET", "/sub/ok"))
    expect(status == 200 and body == b"OK\n", "sub_filter", (status, body))
    status, _, _, _ = once(port, request("GET", "/sub/hdr3"))
    expect(status == 403, "phase 3 deny with sub_filter", status)


def probe_add(port, rng):
    status, _, body, _ = once(port, request("GET", "/add/ok"))
    expect(status == 200 and body == b"ok\nok\nok\n", "add_before_body and add_after_body", (status, body))
    status, _, _, _ = once(port, request("GET", "/add/ok?p3=deny"))
    expect(status == 403, "phase 3 deny with add_before_body", status)


def probe_threads(port, rng):
    status, _, body, complete = once(port, request("GET", "/threads/big.txt"))
    expect(status == 200 and complete and body == b"b" * 300000, "a file read by a thread pool", (status, len(body), complete))
    status, _, _, _ = once(port, request("GET", "/threads/big.txt?p1=deny"))
    expect(status == 403, "phase 1 deny with a thread pool", status)


def probe_fp(port, rng):
    # The TLS and HTTP/2 fingerprints of the fingerprint module: nginx has
    # them, and a rule that reads them as TX variables matches.
    curl = ["curl", "-s", "-k", "--http2", "--max-time", str(TIMEOUT), "-o", "/dev/null"]
    base = "https://127.0.0.1:%d" % TLS_PORT
    got = subprocess.run(curl + ["-w", "%header{x-fp} %{http_code}", base + "/fp/ok"], capture_output=True, text=True).stdout
    expect(re.fullmatch(r"ja4=t1\w+ h2=[0-9][^ ]* 200", got), "the fingerprints of an HTTP/2 client", got)
    got = subprocess.run(curl + ["-w", "%{http_code}", base + "/fp/ok?fp=deny"], capture_output=True, text=True).stdout
    expect(got == "403", "a rule on the fingerprints", got)
    # HTTP/1.1, with TLS or without: no HTTP/2 fingerprint, and the rule
    # does not match.
    status, headers, _, _ = once(port, request("GET", "/fp/ok?fp=deny"))
    seen = headers.get(b"x-fp", b"")
    expect(status == 200 and seen.endswith(b" h2="), "no HTTP/2 fingerprint in HTTP/1.1", (status, seen))


# The probes of what an nginx may not have (`--kinds`).
OPTIONAL = {"sub": probe_sub, "add": probe_add, "threads": probe_threads, "fp": probe_fp}


PROBES = [
    probe_static,
    probe_phase1_deny,
    probe_phase2_deny,
    probe_phase3_deny,
    probe_phase4_deny,
    probe_body_forwarded,
    probe_chunked_body_forwarded,
    probe_multipart,
    probe_response_whole,
    probe_response_over_limit,
    probe_gzip,
    probe_locations,
    probe_error_page,
    probe_head,
    probe_keepalive,
    probe_pipelined,
    probe_expect_continue,
    probe_slow_body,
    probe_cache,
    probe_limit,
]

# Abuse: nothing is expected of the response; the checks are made after
# the run (the error log, the workers, what is left on disk).

ANY_PATH = [
    "/static/plain.txt",
    "/proxy/echo",
    "/proxy/big",
    "/proxy/huge",
    "/proxy/drip",
    "/proxy/abort",
    "/proxy/attack4",
    "/errpage/echo",
    "/named/echo",
    "/auth/echo",
    "/mirror/echo",
    "/gzip/big",
    "/unbuffered/echo",
    "/rewrite/echo",
    "/ssi/page.txt",
    "/off/echo",
    "/detect/echo",
    "/slowup/slow",
    "/dead/x",
    "/cache/big",
    "/cache/attack4",
    "/cache/echo",
    "/limit/echo",
]
ANY_QUERY = ["", "?p1=deny", "?p2=deny", "?p3=deny", "?p4=deny", "?p1=redirect", "?p3=redirect", "?p1=drop", "?px=pass&p5=log"]


def any_target(rng):
    return rng.choice(ANY_PATH) + rng.choice(ANY_QUERY)


def abuse_body_cut(port, rng):
    """Part of the body, then the client goes away."""
    size = rng.choice([100, 9000, 100000, 2000000])
    body = benign(rng, min(size, 100000))
    data = request("POST", any_target(rng), None, [("Content-Length", str(size)), ("Content-Type", "application/x-www-form-urlencoded")])
    with connect(port) as s:
        s.sendall(data + body[: rng.randint(0, len(body) - 1)])
        time.sleep(rng.choice([0, 0.01, 0.1]))
        if rng.random() < 0.5:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")


def abuse_body_over_limit(port, rng):
    """A body over SecRequestBodyLimit, and one over client_max_body_size."""
    size = rng.choice([1100000, 1500000, 5000000])
    data = request("POST", any_target(rng), None, [("Content-Length", str(size)), ("Content-Type", "application/x-www-form-urlencoded")])
    with connect(port) as s:
        try:
            s.sendall(data)
            sent = 0
            piece = b"z" * 65536
            while sent < size:
                s.sendall(piece[: size - sent])
                sent += len(piece)
            Reader(s).response()
        except OSError:
            pass


def abuse_bad_chunks(port, rng):
    head = request("POST", any_target(rng), None, [("Transfer-Encoding", "chunked"), ("Content-Type", "application/x-www-form-urlencoded")])
    tail = rng.choice([b"5\r\nhello\r\nZZ\r\n", b"5\r\nhel", b"ffffffffffffffffff\r\n", b"5\r\nhello\r\n0\r\n", b"-1\r\n\r\n"])
    with connect(port) as s:
        try:
            s.sendall(head + tail)
            if rng.random() < 0.5:
                s.settimeout(2)
                Reader(s).response()
        except (OSError, Hang):
            pass


def abuse_reader_leaves(port, rng):
    """The client goes away while the response comes."""
    path = rng.choice(["/proxy/big", "/proxy/huge", "/proxy/drip", "/gzip/big", "/static/big.txt", "/proxy/attack4", "/unbuffered/huge"])
    with connect(port) as s:
        s.sendall(request("GET", path + rng.choice(ANY_QUERY)))
        try:
            s.recv(rng.choice([1, 100, 5000]))
        except OSError:
            pass
        if rng.random() < 0.5:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")


def abuse_pipeline_and_leave(port, rng):
    data = b"".join(request(rng.choice(["GET", "POST", "HEAD"]), any_target(rng), rng.choice([None, b"a=1", b"x=attack2"])) for _ in range(rng.randint(2, 8)))
    with connect(port) as s:
        try:
            s.sendall(data[: rng.randint(1, len(data))])
            if rng.random() < 0.5:
                s.recv(200)
        except OSError:
            pass


def abuse_malformed(port, rng):
    """What nginx answers itself, before the access phase."""
    data = rng.choice(
        [
            b"GET / HTTP/9.9\r\n\r\n",
            b"GARBAGE\r\n\r\n",
            b"GET /static/plain.txt HTTP/1.1\r\n\r\n",  # no Host: 400
            b"GET /" + b"a" * 20000 + b" HTTP/1.1\r\nHost: x\r\n\r\n",  # 414
            b"GET /static/plain.txt HTTP/1.1\r\nHost: x\r\nX-Big: " + b"b" * 40000 + b"\r\n\r\n",  # 400
            b"GET /static/plain.txt HTTP/1.0\r\n\r\n",
            b"GET /static/plain.txt\r\n",  # HTTP/0.9
            b"POST /proxy/echo HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n",
            b"POST /proxy/echo HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
            b"GET /static/../../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n",
            b"GET /static/plain.txt?p1=%00deny HTTP/1.1\r\nHost: x\r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n",
            b"GET /proxy/ok HTTP/1.1\r\nHost: x\r\nRange: bytes=0-1,5-6\r\nIf-Modified-Since: Sat, 01 Jan 2050 00:00:00 GMT\r\n\r\n",
            b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03",  # a TLS hello
            b"",
        ]
    )
    with connect(port) as s:
        try:
            s.sendall(data)
            s.settimeout(3)
            Reader(s).response()
        except (OSError, Hang):
            pass


def abuse_h2_leaves(port, rng):
    """An HTTP/2 stream reset while the body goes either way."""
    how, base = h2_target(port, rng)
    args = ["curl", "-s", "-o", "/dev/null", "--max-time", rng.choice(["0.01", "0.03", "0.1"])] + how
    if rng.random() < 0.5:
        args += ["--limit-rate", "20k", "--data-binary", "y" * 200000]
    subprocess.run(args + [base + any_target(rng)], capture_output=True)


ABUSE = [abuse_body_cut, abuse_body_over_limit, abuse_bad_chunks, abuse_reader_leaves, abuse_pipeline_and_leave, abuse_malformed]


def client(port, seconds, threads, seed, h2, kinds):
    probes = PROBES + ([probe_h2] if h2 else []) + [OPTIONAL[kind] for kind in kinds]
    abuse = ABUSE + ([abuse_h2_leaves] if h2 else [])
    deadline = time.time() + seconds
    lock = threading.Lock()
    counts = {}
    failures = []

    def work(n):
        rng = random.Random(seed * 1000 + n)
        # Half of the threads probe, half abuse.
        kinds = probes if n % 2 == 0 else abuse
        while time.time() < deadline:
            kind = rng.choice(kinds)
            error = None
            try:
                kind(port, rng)
            except Failure as e:
                error = str(e)
            except Hang as e:
                error = "%s: hang (%s)" % (kind.__name__, e)
            except OSError as e:
                # A probe must get its answer; abuse may be refused.
                if kinds is probes:
                    error = "%s: %s" % (kind.__name__, e)
            with lock:
                done, failed = counts.get(kind.__name__, (0, 0))
                counts[kind.__name__] = (done + 1, failed + (error is not None))
                if error and len(failures) < 40:
                    # With the time, to find it in nginx's error log.
                    failures.append(time.strftime("%H:%M:%S ") + error)

    pool = [threading.Thread(target=work, args=(n,), daemon=True) for n in range(threads)]
    for t in pool:
        t.start()
    for t in pool:
        t.join(seconds + 4 * TIMEOUT)
    stuck = sum(t.is_alive() for t in pool)
    for name in sorted(counts):
        done, failed = counts[name]
        print("%-32s %6d run %4d failed" % (name, done, failed))
    for failure in failures:
        print("FAILED  " + failure)
    if stuck:
        print("FAILED  %d client threads never finished" % stuck)
    return 1 if failures or stuck else 0


def main():
    if sys.argv[1] == "backend":
        Server(("127.0.0.1", int(sys.argv[2])), Backend).serve_forever()
    else:
        port, seconds, threads, seed = (int(a) for a in sys.argv[2:6])
        global RELOADING, TLS_PORT
        RELOADING = "--reloading" in sys.argv
        options = sys.argv[6:]
        if "--tls" in options:
            TLS_PORT = int(options[options.index("--tls") + 1])
        kinds = options[options.index("--kinds") + 1].split(",") if "--kinds" in options else []
        sys.exit(client(port, seconds, threads, seed, "--h2" in options, [k for k in kinds if k]))


if __name__ == "__main__":
    main()
