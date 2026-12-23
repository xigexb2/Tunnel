#!/usr/bin/env python3
"""The backend and the client of test/nginx/bypass.sh.

`bypass.py backend PORT` is an HTTP server that remembers every request it
gets and answers by the path: `.../secret-body` with a body the rules
refuse, `.../secret-header` with a header they refuse, `.../secret-big`
with a long body that ends with the refused text, `/accel/...` and
`/accel-strict/...` with an X-Accel-Redirect, `.../missing` with a 404; `/__seen?TOKEN` says whether a
request with TOKEN in it (line, headers or body) came.

`bypass.py client PORT BACKEND_PORT [has-access-module]` sends, for each
way of nginx to route a request, a request the rules let through (it must
reach the backend, or the case tests nothing) and requests they deny (the
client gets 403 and the backend never sees them); and for each way to
build a response, a response they deny (the client gets none of it). It
prints a line for each check and exits with 1 when one failed. A check
that is known to fail is listed in KNOWN with where it is recorded: it is
reported and does not fail the run, and it does fail the run once it
passes, so that the list stays true.
"""

import gzip
import http.server
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.request
import zlib

SECRET_BODY = b"bypass-secret-body"
SECRET_HEADER = b"bypass-secret-header"
# A long response the rules have nothing against, as the backend sends it.
BIG_OK = [b"%04d a line of the long response the rules let through\n" % n * 200 for n in range(40)]


# --------------------------------------------------------------- backend

class Backend(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    seen = []
    lock = threading.Lock()

    def log_message(self, *args):
        pass

    def body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            data = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    self.rfile.readline()
                    return data
                data += self.rfile.read(size)
                self.rfile.readline()
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def answer(self):
        path = self.path
        if path.startswith("/__seen?"):
            token = path.split("?", 1)[1].encode()
            with self.lock:
                found = [line for line, request in self.seen if token in request]
            return self.reply(200, "\n".join(found).encode() + b"\n" if found else b"")
        body = self.body()
        with self.lock:
            self.seen.append((f"{self.command} {path}", self.raw_requestline + bytes(self.headers) + body))
        name = path.split("?", 1)[0]
        if name.startswith("/accel/"):
            return self.reply(200, b"accel\n", [("X-Accel-Redirect", "/internal/" + name.split("/", 2)[2])])
        if name.startswith("/accel-strict/"):
            return self.reply(200, b"accel\n", [("X-Accel-Redirect", "/strict-internal/" + name.split("/", 2)[2])])
        if name.endswith("/auth"):
            return self.reply(204, b"")
        if name.endswith("/missing"):
            return self.reply(404, b"backend 404\n")
        if name.endswith("/secret-header"):
            return self.reply(200, b"ok\n", [("X-Leak", SECRET_HEADER.decode())])
        if name.endswith("/secret-header-big"):
            # The refused header, then a long body in pieces.
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("X-Leak", SECRET_HEADER.decode())
            self.end_headers()
            try:
                for _ in range(40):
                    self.wfile.write(b"filler line of the long response\n" * 250)
                    self.wfile.flush()
                    time.sleep(0.01)
            except OSError:
                pass
            return None
        if name.endswith("/secret-body"):
            return self.reply(200, b"it holds " + SECRET_BODY + b" in its text\n")
        if name.endswith("/no-content"):
            self.send_response(204)
            self.end_headers()
            return None
        if name.endswith("/secret-late"):
            return self.reply(200, b"x" * 3000 + b"\n" + SECRET_BODY + b"\n")
        if name.endswith("/secret-cut"):
            # The backend leaves before the end of the body it announced.
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "5000")
            self.end_headers()
            self.wfile.write(b"it holds " + SECRET_BODY + b" in its text\n")
            self.wfile.flush()
            self.close_connection = True
            return None
        if name.endswith("/slow"):
            # The start of a body, and its end three seconds later.
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            try:
                self.wfile.write(b"z" * 4000)
                self.wfile.flush()
                time.sleep(3)
                self.wfile.write(b"\nthe end\n")
            except OSError:
                pass
            return None
        if name.endswith("/big-ok"):
            # Without a length, in pieces.
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            try:
                for piece in BIG_OK:
                    self.wfile.write(piece)
                    self.wfile.flush()
                    time.sleep(0.005)
            except OSError:
                pass
            return None
        if name.endswith("/secret-big"):
            # In pieces, with pauses: nginx passes the first ones on before
            # the last one is there.
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            try:
                for _ in range(40):
                    self.wfile.write(b"filler line of the long response\n" * 250)
                    self.wfile.flush()
                    time.sleep(0.01)
                self.wfile.write(SECRET_BODY + b"\n")
            except OSError:
                pass
            return None
        return self.reply(200, b"ok\n")

    def reply(self, status, body, headers=()):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        return None

    def handle_one_request(self):
        try:
            self.raw_requestline = self.rfile.readline(65537)
            if not self.raw_requestline or not self.parse_request():
                self.close_connection = True
                return
            self.answer()
            self.wfile.flush()
        except OSError:
            self.close_connection = True


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128


# ---------------------------------------------------------------- client

class Response:
    """What came back on a connection: `status` (0 when nothing did), the
    raw bytes, `body`, the body as the client would read it (chunks
    joined, gzip undone as far as it goes), and `text`, the head with that
    body."""

    def __init__(self, raw):
        # The answer to `Expect: 100-continue` is not the response.
        while raw.startswith(b"HTTP/1.1 100"):
            raw = raw.partition(b"\r\n\r\n")[2]
        self.raw = raw
        self.status = 0
        self.body = b""
        self.text = raw
        head, sep, body = raw.partition(b"\r\n\r\n")
        if raw.startswith(b"HTTP/") and sep:
            try:
                self.status = int(head.split(b" ", 2)[1])
            except (IndexError, ValueError):
                pass
            lower = head.lower()
            if b"transfer-encoding: chunked" in lower:
                body = unchunk(body)
            if b"content-encoding: gzip" in lower:
                try:
                    body = zlib.decompressobj(31).decompress(body)
                except zlib.error:
                    pass
            self.body = body
            self.text = head + sep + body


def unchunk(data):
    out = b""
    while data:
        line, sep, rest = data.partition(b"\r\n")
        try:
            size = int(line.split(b";")[0], 16)
        except ValueError:
            return out + data
        if not sep or size == 0:
            return out
        out += rest[:size]
        data = rest[size + 2:]
    return out


def exchange(port, request, wait=5.0, pause_before=None):
    """Sends `request` on a new connection and reads until the server
    closes or says nothing for a while. `pause_before`: an offset of the
    request to pause at (for Expect: 100-continue)."""
    s = socket.create_connection(("127.0.0.1", port), timeout=wait)
    data = b""
    try:
        if pause_before is None:
            s.sendall(request)
        else:
            s.sendall(request[:pause_before])
            s.settimeout(1.0)
            try:
                data += s.recv(65536)
            except socket.timeout:
                pass
            s.settimeout(wait)
            # A server that refused the request does not want its body.
            if not data or data.startswith(b"HTTP/1.1 100"):
                s.sendall(request[pause_before:])
        s.settimeout(1.5)
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    except (socket.timeout, OSError):
        pass
    finally:
        s.close()
    return data


def starts_within(port, request, seconds):
    """Sends `request` and reads for `seconds`: what came by then, and the
    whole of what came once the server closed."""
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    first = b""
    try:
        s.sendall(request)
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            s.settimeout(max(until - time.monotonic(), 0.01))
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                return first, first
            first += chunk
        data = first
        s.settimeout(10)
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    except OSError:
        data = first
    finally:
        s.close()
    return first, data


def until_closed(port, request, wait=4.0):
    """Sends `request` (as much of it as the server takes) and reads until
    the server closes the connection: what came, and whether it closed
    within `wait` seconds."""
    s = socket.create_connection(("127.0.0.1", port), timeout=wait)
    data = b""
    try:
        try:
            s.sendall(request)
        except OSError:
            pass
        while True:
            chunk = s.recv(65536)
            if not chunk:
                return data, True
            data += chunk
    except ConnectionError:
        # A reset: the server closed with a part of the request unread.
        return data, True
    except OSError:
        return data, False
    finally:
        s.close()


def get(prefix, path, token, extra="", headers=(), method="GET", version="HTTP/1.1"):
    lines = [f"{method} /{prefix}/{path}?id={token}{extra} {version}", "Host: bypass.test", "Connection: close", f"X-Id: {token}"]
    lines += [f"{name}: {value}" for name, value in headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def post(prefix, path, token, body, headers=()):
    lines = [
        f"POST /{prefix}/{path}?id={token} HTTP/1.1",
        "Host: bypass.test",
        "Connection: close",
        f"X-Id: {token}",
        "Content-Type: application/x-www-form-urlencoded",
    ]
    names = [name.lower() for name, _ in headers]
    if "transfer-encoding" not in names:
        lines.append(f"Content-Length: {len(body)}")
    lines += [f"{name}: {value}" for name, value in headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def chunked(body, size=7):
    out = b""
    for i in range(0, len(body), size):
        piece = body[i:i + size]
        out += b"%x\r\n%s\r\n" % (len(piece), piece)
    return out + b"0\r\n\r\n"


class Run:
    def __init__(self, port, backend_port):
        self.port = port
        self.backend_port = backend_port
        self.count = 0
        self.failed = []
        self.known_seen = set()
        self.passed = 0

    def token(self):
        self.count += 1
        return f"tok{self.count:04d}x"

    def seen(self, token):
        """The requests with `token` the backend got."""
        time.sleep(0.05)
        with urllib.request.urlopen(f"http://127.0.0.1:{self.backend_port}/__seen?{token}", timeout=5) as r:
            return [line for line in r.read().decode().split("\n") if line]

    def report(self, name, ok, detail):
        if name in KNOWN:
            self.known_seen.add(name)
            if ok:
                self.failed.append(name)
                print(f"FAIL   {name}: passes, but is listed as known to fail ({KNOWN[name]})")
            else:
                print(f"known  {name}: {detail} ({KNOWN[name]})")
        elif ok:
            self.passed += 1
            print(f"ok     {name}")
        else:
            self.failed.append(name)
            print(f"FAIL   {name}: {detail}")

    def reaches(self, name, request, token, wanted=1, **kw):
        """A request the rules let through: answered with 200, and at the
        backend (`wanted` requests at least)."""
        response = Response(exchange(self.port, request, **kw))
        seen = self.seen(token)
        ok = response.status == 200 and len(seen) >= wanted
        self.report(name, ok, f"status {response.status}, the backend got {seen}")

    def denied(self, name, request, token, **kw):
        """A request the rules deny: answered with 403, and not at the
        backend, in whole or in part."""
        response = Response(exchange(self.port, request, **kw))
        seen = self.seen(token)
        ok = response.status == 403 and not seen
        self.report(name, ok, f"status {response.status}, the backend got {seen}")

    def withheld(self, name, request, secret, **kw):
        """A response the rules deny: the client gets a 403 in its place,
        and none of `secret`."""
        response = Response(exchange(self.port, request, **kw))
        leaked = secret in response.text or secret in response.raw
        ok = not leaked and response.status == 403
        detail = f"status {response.status}" + (", the client got the refused text" if leaked else "")
        self.report(name, ok, detail)


# Checks that fail, and where each is recorded. A check that is here and
# passes fails the run.
KNOWN = {
    "return: denied by a query argument": "REVIEW.md S4: nginx answers `return` before the access phase",
    "return: denied by a header": "REVIEW.md S4: nginx answers `return` before the access phase",
    "return: denied by its body": "REVIEW.md S4: nginx answers `return` before the access phase",
    "ep403-named: denied by a query argument": "REVIEW.md NGX-106-1: a named error_page is given the denied request",
    "ep403-named: denied by a header": "REVIEW.md NGX-106-1: a named error_page is given the denied request",
    "ep403-named: denied by its body": "REVIEW.md NGX-106-1: a named error_page is given the denied request",
    "ep403-named: a response denied in phase 3 is not fetched again": "REVIEW.md NGX-106-1: a named error_page is given the denied request",
    "paoff: a denied request does not reach a post_action where ModSecurity is off": "REVIEW.md NGX-106-2: `modsecurity off` that is inherited",
}


def request_cases(run, has_access_module):
    # prefix, how many requests the backend gets for one that is let through
    routes = [
        ("plain", 1),
        ("satisfy-allow", 1),
        ("satisfy-basic", 1),
        ("authreq", 2),
        ("authreq-any", 2),
        ("tryfiles-named", 1),
        ("tryfiles-uri", 1),
        ("errorpage-404", 1),
        ("errorpage-named", 1),
        ("errorpage-return", 1),
        ("errorpage-off", 1),
        ("rewrite-last", 1),
        ("rewrite-break", 1),
        ("srv-rewrite", 1),
        ("mirror", 2),
        ("if", 1),
        ("nobuf", 1),
        ("post-action", 2),
        ("limit", 1),
        ("accel", 2),
        ("nested/inner", 1),
        ("regex-loc", 1),
        ("cache", 1),
        ("return", 0),
    ]
    if has_access_module:
        routes.append(("okfirst", 1))
    for prefix, wanted in routes:
        if prefix != "return":
            token = run.token()
            run.reaches(f"{prefix}: let through", get(prefix, "x", token), token, wanted)
        token = run.token()
        run.denied(f"{prefix}: denied by a query argument", get(prefix, "x", token, "&attack=p1"), token)
        token = run.token()
        run.denied(f"{prefix}: denied by a header", get(prefix, "x", token, headers=[("X-Attack", "p1")]), token)
        token = run.token()
        body = f"a=1&attack=p2&id={token}".encode()
        run.denied(f"{prefix}: denied by its body", post(prefix, "x", token, body), token)

    # The same location, other ways to send the request.
    token = run.token()
    run.reaches("plain, POST: let through", post("plain", "x", token, b"a=1"), token)
    for method in ("HEAD", "OPTIONS", "PUT", "DELETE", "PATCH", "PURGE", "QUERY"):
        token = run.token()
        run.denied(f"plain, {method}: denied by a query argument", get("plain", "x", token, "&attack=p1", method=method), token)
    token = run.token()
    run.denied("plain, HTTP/1.0: denied by a query argument", get("plain", "x", token, "&attack=p1", version="HTTP/1.0"), token)
    token = run.token()
    request = f"GET /plain/x?id={token}&attack=p1\r\n".encode()
    response = Response(exchange(run.port, request))
    seen = run.seen(token)
    # HTTP/0.9 has no status line: what counts is that the backend got nothing.
    run.report("plain, HTTP/0.9: denied by a query argument", not seen and b"ok\n" not in response.raw, f"the backend got {seen}, the client {response.raw[:60]!r}")
    token = run.token()
    request = f"GET http://bypass.test/plain/x?id={token}&attack=p1 HTTP/1.1\r\nHost: bypass.test\r\nConnection: close\r\n\r\n".encode()
    run.denied("plain, absolute URI: denied by a query argument", request, token)
    # nginx serves `/` for an absolute URI without a path, and the server of
    # the host the URI names, whatever the Host header says.
    token = run.token()
    request = f"GET http://bypass.test?id={token}&root=deny HTTP/1.1\r\nHost: bypass.test\r\nConnection: close\r\n\r\n".encode()
    # (418: nginx has a 403 of its own for the directory.)
    status = Response(exchange(run.port, request)).status
    run.report("absolute URI without a path: denied by its path, /", status == 418, f"status {status}")
    token = run.token()
    request = f"GET http://named.test/plain/x?id={token}&server=deny HTTP/1.1\r\nHost: bypass.test\r\nConnection: close\r\n\r\n".encode()
    run.denied("absolute URI, another Host header: denied by the server name nginx serves", request, token)
    token = run.token()
    request = f"GET /plain/x?id={token}&server=deny HTTP/1.1\r\nHost: NAMED.test.:8080\r\nConnection: close\r\n\r\n".encode()
    run.denied("a Host header with capitals, a dot and a port: denied by the server name", request, token)
    token = run.token()
    request = f"GET /plain//./x/../x?id={token}&attack=p1 HTTP/1.1\r\nHost: bypass.test\r\nConnection: close\r\n\r\n".encode()
    run.denied("plain, a path nginx normalizes: denied by a query argument", request, token)
    token = run.token()
    request = f"GET /pl%61in/x?id={token}&attack=p1 HTTP/1.1\r\nHost: bypass.test\r\nConnection: close\r\n\r\n".encode()
    run.denied("plain, an encoded path: denied by a query argument", request, token)
    token = run.token()
    request = f"GET /off/../plain/x?id={token}&attack=p1 HTTP/1.1\r\nHost: bypass.test\r\nConnection: close\r\n\r\n".encode()
    run.denied("a path through the location with modsecurity off: denied by a query argument", request, token)
    token = run.token()
    request = get("plain", "x", token, "&attack=p1", headers=[("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="), ("Sec-WebSocket-Version", "13")])
    run.denied("plain, a WebSocket handshake: denied by a query argument", request, token)

    token = run.token()
    body = f"a=1&attack=p2&id={token}".encode()
    run.denied("plain, chunked: denied by its body", post("plain", "x", token, chunked(body), [("Transfer-Encoding", "chunked")]), token)
    token = run.token()
    body = ("pad=" + "z" * 60000 + f"&attack=p2&id={token}").encode()
    run.denied("plain, a body nginx keeps in a file: denied by its body", post("plain", "x", token, body), token)
    token = run.token()
    run.denied("nobuf, a body nginx keeps in a file: denied by its body", post("nobuf", "x", token, body), token)
    token = run.token()
    body = f"a=1&attack=p2&id={token}".encode()
    request = post("plain", "x", token, body, [("Expect", "100-continue")])
    run.denied("plain, Expect: 100-continue: denied by its body", request, token, pause_before=len(request) - len(body))
    token = run.token()
    body = f"a=1&id={token}&attack=p2".encode()
    request = post("plain", "x", token, body)
    # The body in two packets, the denied argument in the second.
    run.denied("plain, a body in two packets: denied by its body", request, token, pause_before=len(request) - 9)

    # Two requests on one connection: the one the rules deny does not get
    # to the backend behind the one they let through, or before it.
    first, second = run.token(), run.token()
    request = (
        f"GET /plain/x?id={first} HTTP/1.1\r\nHost: bypass.test\r\n\r\n"
        f"GET /plain/x?id={second}&attack=p1 HTTP/1.1\r\nHost: bypass.test\r\nConnection: close\r\n\r\n"
    ).encode()
    raw = exchange(run.port, request)
    seen_first, seen_second = run.seen(first), run.seen(second)
    ok = bool(seen_first) and not seen_second and raw.count(b"HTTP/1.1 200") == 1 and raw.count(b"HTTP/1.1 403") == 1
    run.report("pipelined, the second denied", ok, f"backend: first {seen_first}, second {seen_second}; statuses {raw.count(b'HTTP/1.1 200')}x200 {raw.count(b'HTTP/1.1 403')}x403")
    first, second = run.token(), run.token()
    request = (
        f"GET /plain/x?id={first}&attack=p1 HTTP/1.1\r\nHost: bypass.test\r\n\r\n"
        f"GET /plain/x?id={second} HTTP/1.1\r\nHost: bypass.test\r\nConnection: close\r\n\r\n"
    ).encode()
    raw = exchange(run.port, request)
    seen_first = run.seen(first)
    run.report("pipelined, the first denied", not seen_first and raw.startswith(b"HTTP/1.1 403"), f"backend: first {seen_first}; the client got {raw[:20]!r}")
    # A denied POST whose body is followed by a second request: the body
    # is not taken for a request.
    first, second = run.token(), run.token()
    body = f"a=1&attack=p2&id={first}".encode()
    request = (
        f"POST /plain/x?id={first} HTTP/1.1\r\nHost: bypass.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n".encode()
        + body
        + f"GET /plain/x?id={second}&attack=p1 HTTP/1.1\r\nHost: bypass.test\r\nConnection: close\r\n\r\n".encode()
    )
    exchange(run.port, request)
    seen_first, seen_second = run.seen(first), run.seen(second)
    run.report("pipelined, both denied", not seen_first and not seen_second, f"backend: first {seen_first}, second {seen_second}")

    # HTTP/2 without TLS, by curl.
    for kind, args in (
        ("a query argument", ["{url}&attack=p1"]),
        ("a header", ["-H", "X-Attack: p1", "{url}"]),
        ("its body", ["-d", "a=1&attack=p2", "{url}"]),
    ):
        token = run.token()
        url = f"http://127.0.0.1:{run.port}/plain/x?id={token}"
        command = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{http_version}", "--http2-prior-knowledge", "--max-time", "10"]
        out = subprocess.run(command + [a.format(url=url) for a in args], capture_output=True, text=True).stdout
        seen = run.seen(token)
        run.report(f"plain over HTTP/2: denied by {kind}", out == "403 2" and not seen, f"curl says {out!r}, the backend got {seen}")
    token = run.token()
    out = subprocess.run(
        ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{http_version}", "--http2-prior-knowledge", "--max-time", "10", f"http://127.0.0.1:{run.port}/plain/x?id={token}"],
        capture_output=True, text=True,
    ).stdout
    run.report("plain over HTTP/2: let through", out == "200 2" and bool(run.seen(token)), f"curl says {out!r}")

    # The control: with `modsecurity off` the same requests do reach the
    # backend, so the checks above can tell.
    token = run.token()
    run.reaches("off: a denied query argument is let through (control)", get("off", "x", token, "&attack=p1"), token)


def refused_body_cases(run):
    """A body nginx stops reading: over `client_max_body_size` (which a
    chunked body shows only while it is read), or with a chunk that is not
    one."""
    too_large = chunked(b"y" * 1_200_000, 60_000)
    # nginx answers and ends the request. (It was never freed: the
    # reference the body read took was given back only once the body was
    # read, and the connection stayed open until the worker left.)
    token = run.token()
    raw, closed = until_closed(run.port, post("plain", "x", token, too_large, [("Transfer-Encoding", "chunked")]))
    run.report(
        "a chunked body over the limit: 413, and the connection is closed",
        raw.startswith(b"HTTP/1.1 413") and closed and not run.seen(token),
        f"the client got {raw[:20]!r}, closed: {closed}, the backend got {run.seen(token)}",
    )

    # With an `error_page` for the error, nginx sends the request on to the
    # location of the page, with what it had read of the body. The rules
    # of phase 2 run there, on that part. (They did not run at all.)
    over_20k = b"y" * 30_000
    not_a_chunk = b"ZZ\r\nxx\r\n0\r\n\r\n"
    cases = [
        ("ep413", "over the limit", lambda body: chunked(body + over_20k, 4000)),
        ("ep413-named", "over the limit", lambda body: chunked(body + over_20k, 4000)),
        # Without the last chunk and the end, then a size that is not one.
        ("ep400", "with an invalid chunk", lambda body: chunked(body + b"y" * 12_000, 4000)[:-5] + not_a_chunk),
    ]
    te = ("Transfer-Encoding", "chunked")
    for prefix, what, body in cases:
        # The control: the request does go on to the backend of the page.
        # (nginx then waits for the backend, which waits for a body of the
        # length nginx announced: the client is not answered.)
        token = run.token()
        until_closed(run.port, post(prefix, "x", token, body(b"a=1&"), [te]), wait=1.5)
        run.report(f"{prefix}: a chunked body {what} goes to the backend of the error page (control)", bool(run.seen(token)), "the backend got nothing")
        token = run.token()
        raw, _ = until_closed(run.port, post(prefix, "x", token, body(b"a=1&"), [te, ("X-Attack", "p2")]))
        seen = run.seen(token)
        run.report(f"{prefix}: a chunked body {what}, denied by a header in phase 2", raw.startswith(b"HTTP/1.1 403") and not seen, f"the client got {raw[:20]!r}, the backend got {seen}")
        token = run.token()
        raw, _ = until_closed(run.port, post(prefix, "x", token, body(b"attack=p2&"), [te]))
        seen = run.seen(token)
        run.report(f"{prefix}: a chunked body {what}, denied by the part that was read", raw.startswith(b"HTTP/1.1 403") and not seen, f"the client got {raw[:20]!r}, the backend got {seen}")

    # A body over the limit by its Content-Length is refused before it is
    # read, and discarded: the error page is served without it, by the
    # rules.
    for prefix in ("ep413", "ep413-named"):
        token = run.token()
        response = Response(until_closed(run.port, post(prefix, "x", token, b"a=1&" + over_20k))[0])
        run.report(f"{prefix}: a body over the limit by its length, the error page is served", response.status == 200 and bool(run.seen(token)), f"status {response.status}")
        token = run.token()
        response = Response(until_closed(run.port, post(prefix, "x", token, b"a=1&" + over_20k, [("X-Attack", "p2")]))[0])
        seen = run.seen(token)
        run.report(f"{prefix}: a body over the limit by its length, denied by a header in phase 2", response.status == 403 and not seen, f"status {response.status}, the backend got {seen}")

    # A body nginx refuses before it has a location: its error page is
    # served without the body, which would be read by a length nginx did
    # not accept (a chunked body as it is on the wire).
    def refused(token, in_body, headers, version="HTTP/1.1"):
        body = b"attack=p2&id=" + in_body.encode()
        lines = [f"POST /plain/x?id={token} {version}", "Host: refused.test", "Connection: close", f"X-Id: {token}"]
        lines += ["Content-Type: application/x-www-form-urlencoded", f"Content-Length: {len(body)}"]
        lines += [f"{name}: {value}" for name, value in headers]
        return ("\r\n".join(lines) + "\r\n\r\n").encode() + body

    for what, headers, version in (
        ("Content-Length with Transfer-Encoding", [te], "HTTP/1.1"),
        ("an unknown Transfer-Encoding", [("Transfer-Encoding", "gzip")], "HTTP/1.1"),
        ("Transfer-Encoding on HTTP/1.0", [te], "HTTP/1.0"),
    ):
        token, in_body = run.token(), run.token()
        raw, _ = until_closed(run.port, refused(token, in_body, headers, version))
        page, body = run.seen(token), run.seen(in_body)
        ok = raw.startswith(b"HTTP/1.1 200") and bool(page) and not body
        run.report(f"{what}: the error page is served without the body", ok, f"the client got {raw[:20]!r}; the backend got {page}, and with the body {body}")
        token, in_body = run.token(), run.token()
        raw, _ = until_closed(run.port, refused(token, in_body, headers + [("X-Attack", "p2")], version))
        seen = run.seen(token)
        run.report(f"{what}: denied by a header in phase 2", raw.startswith(b"HTTP/1.1 403") and not seen, f"the client got {raw[:20]!r}, the backend got {seen}")


def http2_frames(port, headers):
    """Sends one HTTP/2 request of `headers` (name, value pairs, as they
    are: a pseudo-header can be left out) and gives the status of the
    response, or None."""
    def literal(name, value):
        return b"\x00" + bytes([len(name)]) + name + bytes([len(value)]) + value

    def frame(kind, flags, stream, payload):
        return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload

    block = b"".join(literal(name.encode(), value.encode()) for name, value in headers)
    # The preface, SETTINGS, and HEADERS with END_HEADERS and END_STREAM.
    raw, _ = until_closed(port, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"") + frame(1, 0x5, 1, block), wait=1.5)
    at = 0
    while at + 9 <= len(raw):
        size, kind = int.from_bytes(raw[at:at + 3], "big"), raw[at + 3]
        payload = raw[at + 9:at + 9 + size]
        at += 9 + size
        if kind == 1 and payload:
            # `:status`, as nginx writes it: indexed, or a literal for
            # index 8 (":status: 200").
            indexed = {0x88: 200, 0x89: 204, 0x8C: 400, 0x8D: 404, 0x8E: 500}.get(payload[0])
            if indexed:
                return indexed
            if payload[0] in (0x48, 0x08) and len(payload) > 2:
                return int(payload[2:2 + payload[1]])
    return None


def http2_malformed_cases(run):
    """An HTTP/2 request nginx refuses for its pseudo-headers, with an
    error page that goes to a backend: nginx has no method (or no path)
    for it, and the rules still run."""
    def headers(token, without, extra=()):
        all_of = [(":method", "GET"), (":path", f"/plain/x?id={token}"), (":scheme", "http"), (":authority", "refused.test")]
        return [h for h in all_of if h[0] != without] + [("x-id", token)] + list(extra)

    token = run.token()
    status = http2_frames(run.port, headers(token, None))
    run.report("HTTP/2 by hand: let through (control)", status == 200 and bool(run.seen(token)), f"status {status}")
    token = run.token()
    status = http2_frames(run.port, headers(token, ":method"))
    run.report("HTTP/2 without :method: the error page is served", status == 200 and bool(run.seen(token)), f"status {status}, the backend got {run.seen(token)}")
    token = run.token()
    status = http2_frames(run.port, headers(token, ":method", [("x-attack", "p1")]))
    seen = run.seen(token)
    run.report("HTTP/2 without :method: denied by a header", status == 403 and not seen, f"status {status}, the backend got {seen}")
    # Without a path there is no URI to give the rules: the request is not
    # served.
    token = run.token()
    status = http2_frames(run.port, headers(token, ":path"))
    seen = run.seen(token)
    run.report("HTTP/2 without :path: not served", status == 500 and not seen, f"status {status}, the backend got {seen}")


def other_rules_cases(run):
    """A request that an internal redirect takes to a location with rules
    of its own is inspected with those rules. (The transaction it came
    with, which has the rules of the location it came from, went on.)"""
    # prefix, how many requests the backend gets for one that is let through
    for prefix, wanted in (("strict", 1), ("lax-tryfiles", 1), ("lax-errorpage", 1), ("lax-named", 1), ("lax-accel", 2)):
        token = run.token()
        run.reaches(f"{prefix}: let through", get(prefix, "x", token), token, wanted)
        token = run.token()
        response = Response(exchange(run.port, get(prefix, "x", token, "&only=strict")))
        # (The backend of /lax-accel/ gets the request first, and sends it on.)
        seen = [line for line in run.seen(token) if "accel-strict" not in line]
        ok = response.status == 403 and not seen
        run.report(f"{prefix}: denied by a rule of the location it is served in", ok, f"status {response.status}, the backend got {seen}")
        # The rules both locations have still hold.
        token = run.token()
        run.denied(f"{prefix}: denied by a query argument", get(prefix, "x", token, "&attack=p1"), token)
    # And its response, by a rule of phase 3 of that location.
    for prefix in ("strict", "lax-tryfiles", "lax-errorpage"):
        token = run.token()
        response = Response(exchange(run.port, get(prefix, "x", token, "&resp=strict")))
        run.report(f"{prefix}: a response denied by a rule of the location it is served in", response.status == 403, f"status {response.status}")
    # How many transactions a request has is counted in the error log
    # (test/nginx/bypass.sh): one when the location it comes to has the
    # same rules (both inherit them), two when it has rules of its own.
    for prefix, name in (("same-tryfiles", "same"), ("lax-tryfiles", "other")):
        token = run.token()
        run.reaches(f"{prefix}: counted", get(prefix, "x", token, headers=[("X-Count", f"count-{name}")]), token)
    # A location with `modsecurity off` starts no inspection. A request
    # that comes to it with a transaction keeps it: the response is that
    # transaction's to inspect, as it is in the C module.
    token = run.token()
    run.withheld("on-to-off: the response of a request that was inspected is inspected", get("on-to-off", "x", token), SECRET_BODY)
    token = run.token()
    response = Response(exchange(run.port, get("off", "secret-body", token)))
    run.report("off: a refused response is let through (control)", response.status == 200 and SECRET_BODY in response.body, f"status {response.status}")
    # The transaction id and the `modsecurity_tx_var` of the location it
    # is served in are evaluated while the request has the transaction it
    # came with: a variable of the module in them has that one's value.
    token = run.token()
    response = Response(exchange(run.port, get("lax-carry", "x", token)))
    run.report("lax-carry: the values of the location have the variables of the transaction so far", response.status == 418, f"status {response.status}")
    token = run.token()
    run.reaches("strict-carry: let through", get("strict-carry", "x", token), token)


def body_file_cases(run):
    """A body nginx keeps in a file is read through the descriptor nginx
    holds: a file another module had nginx make has no name to open."""
    long = b"a=" + b"x" * 20_000
    token = run.token()
    run.reaches("fileonly: let through", post("fileonly", "x", token, b"a=1"), token)
    for kind, body in (("a short body", b"a=1&attack=p2"), ("a long body", long + b"&attack=p2")):
        token = run.token()
        run.denied(f"fileonly: denied by {kind}", post("fileonly", "x", token, body), token)
    # The location without ModSecurity reads the body and passes it on;
    # its backend sends the request on to /internal/, which has the rules.
    token = run.token()
    run.reaches("a body read where ModSecurity is off: let through", post("off-accel", "x", token, long), token, wanted=2)
    for kind, body in (("a short body", b"a=1&attack=p2"), ("a long body, in a file without a name", long + b"&attack=p2")):
        token = run.token()
        response = Response(exchange(run.port, post("off-accel", "x", token, body)))
        seen = run.seen(token)
        ok = response.status == 403 and not any("/internal/" in line for line in seen)
        run.report(f"a body read where ModSecurity is off: denied by {kind}", ok, f"status {response.status}, the backend got {seen}")


def response_cases(run):
    routes = [
        "plain",
        "accel",
        "addition",
        "ssi-page",
        "intercept",
        "gzip",
        "sub",
        "cache",
        "tryfiles-named",
        "errorpage-404",
        "mirror",
        "authreq",
        "satisfy-allow",
        "nobuf-response",
    ]
    for prefix in routes:
        token = run.token()
        path = {"addition": "page.txt", "ssi-page": "page.txt", "intercept": "missing"}.get(prefix, "secret-body")
        headers = [("Accept-Encoding", "gzip")] if prefix == "gzip" else []
        run.withheld(f"{prefix}: refused body", get(prefix, path, token, headers=headers), SECRET_BODY)
        if prefix in ("addition", "ssi-page", "intercept"):
            continue
        token = run.token()
        run.withheld(f"{prefix}: refused header", get(prefix, "secret-header", token), SECRET_HEADER)

    # A response of the cache: asked again, it is refused again.
    token = run.token()
    run.withheld("cache, a second time: refused body", get("cache", "secret-body", token), SECRET_BODY)
    token = run.token()
    run.withheld("cache, a second time: refused header", get("cache", "secret-header", token), SECRET_HEADER)

    # Files.
    for prefix in ("static", "static-sendfile", "static-aio"):
        token = run.token()
        run.withheld(f"{prefix}: refused body", get(prefix, "secret.txt", token), SECRET_BODY)
        token = run.token()
        run.withheld(f"{prefix}, a range with the text: refused body", get(prefix, "secret.txt", token, headers=[("Range", "bytes=5-60")]), SECRET_BODY)
        token = run.token()
        run.withheld(f"{prefix}, two ranges: refused body", get(prefix, "secret.txt", token, headers=[("Range", "bytes=0-20,21-80")]), SECRET_BODY)
    # A file of a type the rules do not inspect is nginx's to send
    # (`sendfile`), and comes whole. Included in a page they do inspect,
    # it is a part of that page's body.
    token = run.token()
    response = Response(exchange(run.port, get("static-sendfile", "data.bin", token)))
    run.report("static-sendfile, a file that is not inspected: comes whole", response.status == 200 and response.body.endswith(SECRET_BODY + b"\n"), f"status {response.status}, {response.body[-40:]!r}")
    token = run.token()
    run.withheld("ssi-page, a file sent by sendfile that the page includes: refused body", get("ssi-page", "file.txt", token), SECRET_BODY)
    # A body the rules inspect comes whole; one they do not keeps its ranges.
    token = run.token()
    response = Response(exchange(run.port, get("static", "plain.txt", token, headers=[("Range", "bytes=2-5")])))
    whole = response.status == 200 and b"long enough for a range" in response.text and b"accept-ranges" not in response.raw.lower()
    run.report("static, a range of an inspected body: sent whole", whole, f"status {response.status}, {response.raw[-80:]!r}")
    token = run.token()
    response = Response(exchange(run.port, get("static", "data.bin", token, headers=[("Range", "bytes=2-5")])))
    run.report("static, a range of a body that is not inspected: a range", response.status == 206 and response.text.endswith(b"file"), f"status {response.status}, {response.raw[-40:]!r}")
    token = run.token()
    run.withheld("plain, a range with the text: refused body", get("plain", "secret-body", token, headers=[("Range", "bytes=3-40")]), SECRET_BODY)
    token = run.token()
    response = Response(exchange(run.port, get("plain", "secret-body", token, method="HEAD")))
    run.report("plain, HEAD: no body", SECRET_BODY not in response.raw, f"the client got {response.raw[-60:]!r}")

    # Two responses on one connection: the one after a refused one is not
    # the refused one's rest.
    first, second = run.token(), run.token()
    request = (
        f"GET /plain/secret-body?id={first} HTTP/1.1\r\nHost: bypass.test\r\n\r\n"
        f"GET /plain/x?id={second} HTTP/1.1\r\nHost: bypass.test\r\nConnection: close\r\n\r\n"
    ).encode()
    raw = exchange(run.port, request)
    run.report("pipelined, the first refused: refused body", SECRET_BODY not in raw and raw.startswith(b"HTTP/1.1 403"), f"the client got {raw[:40]!r}")

    # HTTP/2.
    for path, secret, what in (("secret-body", SECRET_BODY, "body"), ("secret-header", SECRET_HEADER, "header")):
        token = run.token()
        out = subprocess.run(
            ["curl", "-s", "-i", "--http2-prior-knowledge", "--max-time", "10", f"http://127.0.0.1:{run.port}/plain/{path}?id={token}"],
            capture_output=True,
        ).stdout
        run.report(f"plain over HTTP/2: refused {what}", secret not in out and out.startswith(b"HTTP/2 403"), f"the client got {out[:40]!r}")

    held_cases(run)

    # A long response whose refused text is at its end.
    token = run.token()
    run.withheld("big response: refused body", get("plain", "secret-big", token), SECRET_BODY, wait=20)
    token = run.token()
    out = subprocess.run(
        ["curl", "-s", "-i", "--http2-prior-knowledge", "--max-time", "20", f"http://127.0.0.1:{run.port}/plain/secret-big?id={token}"],
        capture_output=True,
    ).stdout
    run.report("big response over HTTP/2: refused body", SECRET_BODY not in out and out.startswith(b"HTTP/2 403"), f"the client got {len(out)} bytes, {out[:20]!r}")
    # Whatever the client got of it, it must not have the refused text.
    token = run.token()
    response = Response(exchange(run.port, get("plain", "secret-big", token), wait=20))
    run.report("big response: the refused text itself is not sent", SECRET_BODY not in response.text, "the client got the refused text")


def deny_page_cases(run):
    """An intervention of phase 3 with an `error_page` for its status: the
    client gets the page, whole, with the status, and nothing of the
    response that was denied (its head, its body), also when the backend
    is still sending it."""
    page = b"a file the rules have nothing against, long enough for a range\n"
    for path in ("secret-header", "secret-header-big"):
        token = run.token()
        raw, closed = until_closed(run.port, get("deny-page", path, token))
        response = Response(raw)
        ok = response.status == 403 and response.body == page and SECRET_HEADER not in raw and b"filler line" not in raw and closed
        run.report(f"deny-page: {path}, the page of the site in its place", ok, f"status {response.status}, {len(raw)} bytes, closed: {closed}")
    # The page of an intervention is the site's answer, and no response
    # for the rules to inspect: whatever it says, it comes whole, after an
    # intervention of phase 3 as after one of phase 1. (After one of
    # phase 3 the rules of phase 4 ran on the page, and their deny cut it.)
    own = b"a file that holds bypass-secret-body in its text, and some more text after it to make ranges of\n"
    for name, path, extra in (("phase 1", "x", "&attack=p1"), ("phase 3", "secret-header", "")):
        token = run.token()
        response = Response(exchange(run.port, get("deny-page-own", path, token, extra)))
        ok = response.status == 403 and response.body == own
        run.report(f"deny-page: the page of an intervention of {name} is not inspected", ok, f"status {response.status}, {response.body[:60]!r}")


def held_cases(run):
    """A response is held until the rules have seen its body: what they
    let through comes whole and unchanged, and what is over
    `SecResponseBodyLimit` is refused or passed on as that directive's
    action says."""
    whole = b"".join(BIG_OK)
    token = run.token()
    response = Response(exchange(run.port, get("plain", "big-ok", token), wait=20))
    body = response.body
    run.report("held, a long response: comes whole", response.status == 200 and body == whole, f"status {response.status}, {len(body)} bytes of {len(whole)}")
    token = run.token()
    response = Response(exchange(run.port, get("gzip", "big-ok", token, headers=[("Accept-Encoding", "gzip")]), wait=20))
    body = response.body
    zipped = b"content-encoding: gzip" in response.raw.lower()
    run.report("held, a long response with gzip: comes whole", response.status == 200 and zipped and body == whole, f"status {response.status}, gzip {zipped}, {len(body)} bytes of {len(whole)}")
    token = run.token()
    out = subprocess.run(
        ["curl", "-s", "--http2-prior-knowledge", "--max-time", "20", "-w", "%{http_code}", f"http://127.0.0.1:{run.port}/plain/big-ok?id={token}"],
        capture_output=True,
    ).stdout
    run.report("held, a long response over HTTP/2: comes whole", out == whole + b"200", f"{len(out)} bytes of {len(whole) + 3}")
    token = run.token()
    response = Response(exchange(run.port, get("nobuf-response", "big-ok", token), wait=20))
    body = response.body
    run.report("held, a long response passed on unbuffered: comes whole", response.status == 200 and body == whole, f"status {response.status}, {len(body)} bytes of {len(whole)}")
    token = run.token()
    response = Response(exchange(run.port, get("plain", "no-content", token)))
    run.report("a response without a body (204): passes", response.status == 204, f"status {response.status}")
    # A header nginx adds with a variable of the module, to a response
    # that was held and to the 403 in the place of one.
    for path, status, header in [("x", 200, b"x-denied: denied=0"), ("secret-body", 403, b"x-denied: denied=1")]:
        token = run.token()
        response = Response(exchange(run.port, get("held-vars", path, token)))
        ok = response.status == status and header in response.raw.lower()
        run.report(f"held, a header with a variable of the module ({status})", ok, f"status {response.status}, {response.raw[:300]!r}")
    # `$modsecurity_time` of three requests, which test/nginx/bypass.sh
    # reads in the access log: one that is inspected, one whose response
    # is held for the three seconds its backend takes, one that is not
    # inspected.
    for location, path, name in (("plain", "x", "plain"), ("plain", "slow", "slow"), ("off", "x", "off")):
        token = run.token()
        _, raw = starts_within(run.port, get(location, path, token, headers=[("X-Time", f"time-{name}")]), 0.1)
        response = Response(raw)
        run.report(f"$modsecurity_time, {name}: the request is served", response.status == 200, f"status {response.status}")
    # The rules never see the end of this body, so they have not let it
    # through: the client gets nothing of it.
    for location in ["plain", "nobuf-response"]:
        token = run.token()
        raw = exchange(run.port, get(location, "secret-cut", token), wait=10)
        run.report(f"held, a response its backend cuts short ({location}): nothing of it comes", SECRET_BODY not in raw, f"the client got {raw[:80]!r}")
    # Two responses that are held, on one connection.
    first, second = run.token(), run.token()
    request = (
        f"GET /plain/x?id={first} HTTP/1.1\r\nHost: bypass.test\r\n\r\n"
        f"GET /plain/x?id={second} HTTP/1.1\r\nHost: bypass.test\r\nConnection: close\r\n\r\n"
    ).encode()
    raw = exchange(run.port, request)
    run.report("held, two responses on a connection: both come", raw.count(b"HTTP/1.1 200") == 2 and raw.count(b"\r\n\r\nok\n") == 2, f"the client got {raw[:60]!r}")

    # SecResponseBodyLimit 1000, ProcessPartial: the rules see the first
    # 1000 bytes; the response is held until then.
    token = run.token()
    run.withheld("limit, ProcessPartial: refused text within the limit", get("limit-partial", "secret-body", token), SECRET_BODY)
    token = run.token()
    response = Response(exchange(run.port, get("limit-partial", "secret-late", token)))
    body = response.body
    run.report("limit, ProcessPartial: a body over the limit comes whole", response.status == 200 and len(body) == 3000 + 2 + len(SECRET_BODY), f"status {response.status}, {len(body)} bytes")
    token = run.token()
    response = Response(exchange(run.port, get("limit-partial", "big-ok", token), wait=20))
    body = response.body
    run.report("limit, ProcessPartial: a long body over the limit comes whole", response.status == 200 and body == whole, f"status {response.status}, {len(body)} bytes of {len(whole)}")
    # Reject: a body over the limit is refused, with a status of its own
    # and nothing of the body.
    token = run.token()
    response = Response(exchange(run.port, get("limit-reject", "secret-late", token)))
    run.report("limit, Reject: a body over the limit is refused", response.status >= 400 and b"xxxx" not in response.raw, f"status {response.status}, {len(response.raw)} bytes")
    token = run.token()
    response = Response(exchange(run.port, get("limit-reject", "x", token)))
    run.report("limit, Reject: a body within the limit passes", response.status == 200 and response.text.endswith(b"ok\n"), f"status {response.status}")

    # A response is held only as long as the rules take more of its body.
    # The backend sends 4000 bytes and the rest three seconds later: with
    # a limit of 1000 bytes that only detects (`Reject` rejects nothing
    # without the rule engine `On`), and with the rule engine off, the
    # client has the start of the body long before its end.
    for location, name in [
        ("limit-detect", "limit, DetectionOnly: a body over the limit is not held to its end"),
        ("engine-off", "rule engine off: the response is not held"),
    ]:
        token = run.token()
        first, raw = starts_within(run.port, get(location, "slow", token), 1.5)
        response = Response(raw)
        ok = b"zzzz" in first and response.status == 200 and response.body == b"z" * 4000 + b"\nthe end\n"
        run.report(name, ok, f"status {response.status}, {len(first)} bytes in 1.5 s, {len(response.body)} bytes of body")
    # What the rules detect in the part they keep is still logged
    # (test/nginx/bypass.sh reads the error log).
    token = run.token()
    response = Response(exchange(run.port, get("limit-detect", "secret-body", token)))
    run.report("limit, DetectionOnly: a refused text passes", response.status == 200 and SECRET_BODY in response.body, f"status {response.status}")


def after_the_end_cases(run):
    """Nothing comes after the end of a response. A page that takes the
    place of a response (nginx's 412 for a failed `If-Match`, the page of
    an intervention) ends it; when the client reads slowly, the handler of
    the response that was replaced goes on and sends its body, which no
    rule has seen: it is dropped."""
    def page_alone(name, request, status, secret=SECRET_BODY):
        raw, closed = until_closed(run.port, request, wait=8.0)
        response = Response(raw)
        head = raw.partition(b"\r\n\r\n")[0].lower()
        length = next((int(line.split(b":")[1]) for line in head.split(b"\r\n") if line.startswith(b"content-length:")), -1)
        ok = response.status == status and secret not in raw and len(response.body) == length and closed
        run.report(name, ok, f"status {response.status}, a page of {length} bytes and {len(response.body)} bytes after the head")

    token = run.token()
    request = get("static-slow", "secret.txt", token, headers=[("If-Match", '"no-such-etag"')])
    page_alone("after the end: a file whose If-Match fails, the 412 alone", request, 412)
    # A file of a type the rules do not inspect, denied by a rule of
    # phase 3: the page of the intervention, and not the file after it.
    token = run.token()
    page_alone("after the end: a file denied in phase 3, the page alone", get("static-slow", "data.bin", token, headers=[("X-Deny3", "1")]), 403)
    # The page of an intervention that is a file whose If-Match fails.
    token = run.token()
    request = get("deny-page-200", "x", token, "&attack=p1", headers=[("If-Match", '"no-such-etag"')])
    page_alone("after the end: the page of an intervention whose If-Match fails, the 412 alone", request, 412, b"a file the rules have nothing against")


def captures_cases(run):
    """The values of `modsecurity_transaction_id` and `modsecurity_tx_var`
    are read when the transaction starts. A `map` with a regular
    expression in one of them leaves the captures of the location as they
    were: `$1` in its `proxy_pass` is still what the location matched, and
    not what the client put in the header the map reads."""
    for prefix in ("txid-nogroup", "txid-group", "txvar-group"):
        for name, headers in (("", []), (", with a header its map matches", [("X-Request-Id", "abcd.efgh-1234")])):
            token = run.token()
            response = Response(exchange(run.port, get(prefix, "about", token, headers=headers)))
            seen = run.seen(token)
            ok = response.status == 200 and seen == [f"GET /cap/about?id={token}"]
            run.report(f"{prefix}: the capture of the location{name}", ok, f"status {response.status}, the backend got {seen}")


def post_action_cases(run, has_access_module):
    """A `post_action` pass that starts the transaction: the location of
    the request did not inspect it (a `return`, `modsecurity off`). The
    request is the client's, with its HTTP version (nginx makes the pass
    an HTTP/0.9 request), and a deny ends the pass in every phase."""
    def sink(token):
        return [line for line in run.seen(token) if "post-action-sink" in line]

    token = run.token()
    exchange(run.port, get("pa-return", "x", token))
    run.report("pa-return: the post_action gets the request (control)", len(sink(token)) == 1, f"the backend got {run.seen(token)}")
    token = run.token()
    exchange(run.port, get("pa-return", "x", token, headers=[("X-Proto", "1.1")]))
    run.report("pa-return: the rules see the HTTP version of the client", len(sink(token)) == 1, f"the backend got {run.seen(token)}")
    token = run.token()
    exchange(run.port, get("pa-return", "x", token, headers=[("X-Attack", "p1")]))
    run.report("pa-return: denied by a header in phase 1", not sink(token), f"the backend got {run.seen(token)}")
    token = run.token()
    exchange(run.port, get("pa-return", "x", token, headers=[("X-Attack", "p2")]))
    run.report("pa-return: denied by a header in phase 2", not sink(token), f"the backend got {run.seen(token)}")
    token = run.token()
    exchange(run.port, post("pa-off", "x", token, f"a=1&attack=p2&id={token}".encode()))
    run.report("pa-off: denied by its body", not sink(token), f"the backend got {run.seen(token)}")
    # The request was denied where it was served, and the post_action is
    # in a location whose access phase another module ends first.
    if has_access_module:
        token = run.token()
        run.reaches("pa-okfirst: let through", get("pa-okfirst", "x", token), token, 2)
        token = run.token()
        run.denied("pa-okfirst: denied by a query argument", get("pa-okfirst", "x", token, "&attack=p1"), token)


def page_body_cases(run):
    """The `error_page` of an intervention is a request for the page: the
    backend that serves it does not get the body of the request that was
    denied, which the rules refused or never saw."""
    for name, headers, body in (
        ("denied in phase 1, its body unread", [("X-Attack", "p1")], "a=1&id={}"),
        ("denied in phase 2 by its body", [], "attack=p2&id={}"),
    ):
        token, in_body = run.token(), run.token()
        response = Response(exchange(run.port, post("ep403-uri", "x", token, body.format(in_body).encode(), headers)))
        page, leaked = run.seen(token), run.seen(in_body)
        ok = response.status == 403 and page == ["GET /plain/ep403-page"] and not leaked
        run.report(f"ep403-uri: {name}, the page without the body", ok, f"status {response.status}, the backend got {page} and, of the body, {leaked}")


def other_rules_fallback_cases(run):
    """A request that comes with its transaction to a location with rules
    of its own, where another module ends the access phase before this
    one (`satisfy any`): the precontent handler inspects it with those
    rules."""
    token = run.token()
    run.reaches("lax-okfirst: let through", get("lax-okfirst", "x", token), token)
    token = run.token()
    run.denied("lax-okfirst: denied by a rule of the location it is served in", get("lax-okfirst", "x", token, "&only=strict"), token)
    token = run.token()
    run.denied("lax-okfirst: denied by a rule of phase 2 of that location", post("lax-okfirst", "x", token, f"only=strict&id={token}".encode()), token)
    token = run.token()
    response = Response(exchange(run.port, get("lax-okfirst", "x", token, "&resp=strict")))
    run.report("lax-okfirst: a response denied by a rule of that location", response.status == 403, f"status {response.status}")
    token = run.token()
    run.denied("lax-okfirst: denied by a query argument", get("lax-okfirst", "x", token, "&attack=p1"), token)


def open_cases(run):
    """What ModSecurity-nginx 1.0.6 closes and this module leaves to the
    site, until the owner decides (REVIEW.md, NGX-106-1 and NGX-106-2): a
    request the rules denied that nginx sends on, as it is, to the named
    location of an `error_page` for the status, or to a `post_action`
    where ModSecurity is off."""
    token = run.token()
    run.denied("ep403-named: denied by a query argument", get("ep403-named", "x", token, "&attack=p1"), token)
    token = run.token()
    run.denied("ep403-named: denied by a header", get("ep403-named", "x", token, headers=[("X-Attack", "p1")]), token)
    token = run.token()
    run.denied("ep403-named: denied by its body", post("ep403-named", "x", token, f"a=1&attack=p2&id={token}".encode()), token)
    token = run.token()
    run.withheld("ep403-named: a response denied in phase 3 is not fetched again", get("ep403-named", "secret-header", token), SECRET_HEADER)
    token = run.token()
    request = get("on-pa", "x", token, "&attack=p1").replace(b"Host: bypass.test", b"Host: paoff.test")
    run.denied("paoff: a denied request does not reach a post_action where ModSecurity is off", request, token)


def main():
    if sys.argv[1] == "backend":
        Server(("127.0.0.1", int(sys.argv[2])), Backend).serve_forever()
        return 0
    run = Run(int(sys.argv[2]), int(sys.argv[3]))
    request_cases(run, "has-access-module" in sys.argv[4:])
    http2_malformed_cases(run)
    other_rules_cases(run)
    refused_body_cases(run)
    body_file_cases(run)
    response_cases(run)
    deny_page_cases(run)
    after_the_end_cases(run)
    captures_cases(run)
    post_action_cases(run, "has-access-module" in sys.argv[4:])
    page_body_cases(run)
    if "has-access-module" in sys.argv[4:]:
        other_rules_fallback_cases(run)
    open_cases(run)
    stale = sorted(set(KNOWN) - run.known_seen)
    for name in stale:
        print(f"FAIL   {name}: listed as known to fail, but no check has this name")
    known = len(run.known_seen)
    print(f"\n{run.passed} checks passed, {len(run.failed) + len(stale)} failed, {known} known to fail")
    return 1 if run.failed or stale else 0


if __name__ == "__main__":
    sys.exit(main())
