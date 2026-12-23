"""The clients of test/nginx/fingerprint.sh. Each records the ClientHello it
sends and works out here, apart from the module, what its fingerprints are;
then the ones nginx has for it must be the same.

Usage: fingerprint.py WORK_DIR PORT [ROUNDS]; exits 1 when a check failed.
PORT is the first of the ports of fingerprint.sh's nginx.conf."""
import concurrent.futures, hashlib, os, random, re, socket, ssl, struct, subprocess, sys, time

WORK, PORT = sys.argv[1], int(sys.argv[2])
ROUNDS = int(sys.argv[3]) if len(sys.argv) > 3 else 400
TLS, PLAIN, TLS_PROXY, PLAIN_PROXY, RETRY, STREAM, STREAM_OFF, STREAM_PASS, STREAM_PASS_TLS = range(PORT, PORT + 9)
TIMEOUT = 5

failed = 0


def check(what, got, wanted):
    global failed
    if got == wanted:
        print("ok      " + what)
    else:
        failed += 1
        print("FAIL    %s\n        got    %s\n        wanted %s" % (what, got, wanted))


# --- What the fingerprints are ---------------------------------------------

def grease(value):
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def numbers(data):
    return [n for (n,) in struct.iter_unpack(">H", data) if not grease(n)]


def tls_fingerprints(hello, transport="t", wire=False):
    """greased, JA3, its hash and JA4 of a ClientHello, with the header of
    its message."""
    assert hello[0] == 1
    at = 4
    version, = struct.unpack_from(">H", hello, at)
    at += 34
    at += 1 + hello[at]
    size, = struct.unpack_from(">H", hello, at)
    raw = hello[at + 2:at + 2 + size]
    ciphers = numbers(raw)
    at += 2 + size
    at += 1 + hello[at]
    end = at + 2 + struct.unpack_from(">H", hello, at)[0]
    at += 2
    extensions = []
    while at < end:
        kind, size = struct.unpack_from(">HH", hello, at)
        extensions.append((kind, hello[at + 4:at + 4 + size]))
        at += 4 + size
    content = dict(extensions)
    kinds = [kind for kind, _ in extensions if not grease(kind)]
    groups = numbers(content.get(10, b"")[2:])
    formats = list(content.get(11, b"")[1:])
    algorithms = numbers(content.get(13, b"")[2:])
    highest = max(numbers(content[43][1:])) if 43 in content else version
    alpn = content[16][3:3 + content[16][2]].decode() if 16 in content else "00"

    join = lambda values: "-".join(map(str, values))
    ja3 = ",".join([str(version), join(ciphers), join(kinds if wire else sorted(kinds)), join(groups), join(formats)])
    part = lambda values: ",".join("%04x" % value for value in values)
    digest = lambda text: hashlib.sha256(text.encode()).hexdigest()[:12] if text else "0" * 12
    hashed = part(sorted(kind for kind in kinds if kind not in (0, 16)))
    if hashed and algorithms:
        hashed += "_" + part(algorithms)
    ja4 = "%s%s%s%02d%02d%s%s_%s_%s" % (
        transport, {0x304: "13", 0x303: "12"}[highest], "d" if 0 in kinds else "i", len(ciphers), len(kinds),
        alpn[0], alpn[-1], digest(part(sorted(ciphers))), digest(hashed))
    greased = "1" if len(ciphers) < len(raw) // 2 else "0"
    return [greased, ja3, hashlib.md5(ja3.encode()).hexdigest(), ja4]


# --- HTTP/2 ----------------------------------------------------------------

def frame(kind, flags, stream, payload):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def literal(name, value, indexed=False):
    return bytes([0x40 if indexed else 0, len(name)]) + name + bytes([len(value)]) + value


class Opening:
    """What a client may open an HTTP/2 connection with, by chance."""

    def __init__(self, r, path):
        settings = [(r.choice([0x0A0A, 0x1A1A, 1, 3, 4, 6, 0x99]), r.choice([0, 1, 100, 65535, 65536])) for _ in range(r.randrange(6))]
        if r.random() < 0.5:
            settings.insert(0, (2, 0))
        cut = r.randrange(len(settings) + 1)
        pack = lambda part: b"".join(struct.pack(">HI", *setting) for setting in part)
        self.data = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, pack(settings[:cut]))
        if cut < len(settings):
            self.data += frame(4, 0, 0, pack(settings[cut:]))
        window = r.choice([0, r.randrange(1, 2 ** 30)])
        if window:
            self.data += frame(8, 0, 0, struct.pack(">I", window))
        if r.random() < 0.3:
            self.data += frame(2, 0, 3, struct.pack(">IB", 0, 200)) + frame(0x77, 0, 0, b"x" * 100)
        forms = {
            "m": [b"\x82", literal(b":method", b"GET"), b"\x02\x03GET", b"\x42\x03GET", b"\0\x85\xb9\x49\x53\x39\xe4\x03GET"],
            "s": [b"\x87", b"\x86", literal(b":scheme", b"https", True)],
            "p": [bytes([form, len(path)]) + path for form in (0x44, 0x04)] + [literal(b":path", path)],
            "a": [literal(b":authority", b"fp.test"), b"\x41\x07fp.test", b"\x01\x07fp.test"],
        }
        order = list("msap")
        r.shuffle(order)
        block = b"".join(r.choice(forms[letter]) for letter in order) + literal(b"x-more", b"1", True)
        priority, fields, flags = "0", b"", 1
        if r.random() < 0.5:
            exclusive, depends, weight = r.randrange(2), r.choice([0, 3]), r.randrange(256)
            fields, flags = struct.pack(">IB", exclusive << 31 | depends, weight), flags | 0x20
            priority = "1:%d:%d:%d" % (exclusive, depends, weight + 1)
        padding = b""
        if r.random() < 0.3:
            padding = bytes(r.randrange(200))
            fields, flags = bytes([len(padding)]) + fields, flags | 8
        if r.random() < 0.3:
            cut = r.randrange(1, len(block) + 1)
            self.data += frame(1, flags, 1, fields + block[:cut] + padding) + frame(9, 4, 1, block[cut:])
        else:
            self.data += frame(1, flags | 4, 1, fields + block + padding)
        shown = ";".join("%d:%d" % setting for setting in settings if not grease(setting[0]))
        self.fingerprint = "%s|%d|%s|%s" % (shown, window, priority, ",".join(order))

    def pieces(self, r):
        """The data, cut in up to four places (or none)."""
        cuts = sorted(r.randrange(1, len(self.data)) for _ in range(r.choice([0, 0, 1, 2, 4])))
        return [self.data[a:b] for a, b in zip([0] + cuts, cuts + [len(self.data)]) if a < b]


def answered(data):
    """Whether the frames a server sent have the answer to stream 1, or
    the end of it. (The body may have no window to come in.)"""
    while len(data) >= 9:
        size, kind, stream = int.from_bytes(data[:3]), data[3], int.from_bytes(data[5:9])
        if len(data) < 9 + size:
            return False
        if stream == 1 and kind in (1, 3) or kind == 7:
            return True
        data = data[9 + size:]
    return False


# --- Clients ---------------------------------------------------------------

def connect(port, before=b""):
    sock = socket.create_connection(("127.0.0.1", port), TIMEOUT)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if before:
        sock.sendall(before)
    return sock


class Tls:
    """A TLS client that keeps its ClientHello, and that sends its last
    handshake message only with the first data: in one packet, as fast
    clients do."""

    def __init__(self, port, alpn=None, name="fp.test", before=b"", version=None, ciphers=None, **_):
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        if alpn:
            context.set_alpn_protocols(alpn)
        if version:
            context.maximum_version = version
        if ciphers:
            context.set_ciphers(ciphers)
        self.sock = connect(port, before)
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_hostname=name)
        self.hello, self.closed = None, False
        while True:
            try:
                self.tls.do_handshake()
                return
            except ssl.SSLWantReadError:
                sent = self.outgoing.read()
                if self.hello is None:
                    self.hello = sent[5:]
                self.sock.sendall(sent)
                self.more()

    def more(self):
        data = self.sock.recv(65536)
        if data:
            self.incoming.write(data)
        else:
            self.closed = True
            self.incoming.write_eof()

    def send(self, data):
        self.tls.write(data)
        self.sock.sendall(self.outgoing.read())

    def receive(self):
        while True:
            try:
                return self.tls.read(65536)
            except ssl.SSLWantReadError:
                self.more()
            except ssl.SSLError:
                return b""

    def close(self):
        self.sock.close()


class Plain:
    def __init__(self, port, before=b""):
        self.sock = connect(port, before)
        self.send, self.close = self.sock.sendall, self.sock.close

    def receive(self):
        return self.sock.recv(65536)


def until(client, done):
    data = b""
    while not done(data):
        piece = client.receive()
        if not piece:
            break
        data += piece
    return data


def http1(client, path, close=True, headers=b""):
    """The body of the answer to an HTTP/1.1 request, read from `client`."""
    client.send(b"GET %s HTTP/1.1\r\nHost: fp.test\r\n%s%s\r\n" % (path, headers, b"Connection: close\r\n" if close else b""))
    def done(data):
        head, end, body = data.partition(b"\r\n\r\n")
        size = re.search(rb"Content-Length: (\d+)", head)
        return end and size and len(body) >= int(size[1])
    return until(client, done).partition(b"\r\n\r\n")[2].decode().strip()


def http2(client, opening, r, before=b""):
    for i, piece in enumerate(opening.pieces(r)):
        if i:
            time.sleep(0.002)
        client.send(piece if i else before + piece)
    until(client, answered)


# --- What nginx says -------------------------------------------------------

def logged(paths):
    """The variables nginx logged for the requests of `paths`, in order."""
    wanted = set(paths)
    for _ in range(100):
        found = {}
        with open(os.path.join(WORK, "logs", "fp.log")) as log:
            for line in log:
                path, *values = line.rstrip("\n").split("|", 5)
                if path in wanted:
                    found[path] = values
        if len(found) == len(wanted):
            break
        time.sleep(0.05)
    return [found.get(path) for path in paths]


def many(what, count, client):
    """Runs `client(i, path, r)` `count` times, some at once; each returns
    what nginx must have logged."""
    paths = ["/%s/%d" % (what.replace(" ", "-"), i) for i in range(count)]
    def run(i):
        try:
            return client(i, paths[i].encode(), random.Random("%s %d" % (what, i)))
        except OSError as error:
            return repr(error)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        wanted = list(pool.map(run, range(count)))
    wrong = [(path, got, want) for path, got, want in zip(paths, logged(paths), wanted) if got != want]
    check("%s: %d connections" % (what, count), (len(wrong), wrong[:1]), (0, []))


V1 = b"PROXY TCP4 192.0.2.1 192.0.2.2 56324 443\r\n"
V2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c" + bytes([192, 0, 2, 1, 192, 0, 2, 2, 1, 2, 1, 187])
NONE = ["-"] * 4


def tls_http2(port, **options):
    def client(i, path, r):
        opening = Opening(r, path)
        tls = Tls(port, ["h2", "http/1.1"], version=r.choice([ssl.TLSVersion.TLSv1_2, None]),
                  **{name: r.choice(choice) for name, choice in options.items()})
        http2(tls, opening, r)
        tls.close()
        return tls_fingerprints(tls.hello) + [opening.fingerprint]
    return client


def plain_http2(port, before=(b"",)):
    def client(i, path, r):
        opening = Opening(r, path)
        # The PROXY protocol header alone, or with the first data.
        header, alone = r.choice(before), r.random() < 0.5
        plain = Plain(port, header if alone else b"")
        http2(plain, opening, r, b"" if alone else header)
        plain.close()
        return NONE + [opening.fingerprint]
    return client


def http_over_tls():
    for version in ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3:
        for alpn in None, ["http/1.1"], ["x", "http/1.1"]:
            path = "/http1/%s/%d" % (version.name, len(alpn or []))
            tls = Tls(TLS, alpn, version=version)
            http1(tls, path.encode(), close=False)
            http1(tls, path.encode() + b"/again")
            wanted = tls_fingerprints(tls.hello) + ["-"]
            check("HTTP/1.1, %s, ALPN %s, two requests" % (version.name, alpn), logged([path, path + "/again"]), [wanted] * 2)
            tls.close()
    tls = Tls(TLS, name=None, ciphers="ECDHE+AESGCM")
    http1(tls, b"/no-name")
    check("no server name", logged(["/no-name"]), [tls_fingerprints(tls.hello) + ["-"]])
    many("HTTP 2 over TLS", ROUNDS, tls_http2(TLS))
    many("HTTP 2 over TLS for another server", ROUNDS // 10, tls_http2(TLS, name=["other.test", None]))
    many("HTTP 2 over TLS after a PROXY header", ROUNDS // 10, tls_http2(TLS_PROXY, before=[V1, V2]))
    many("HTTP 2 over TLS with a HelloRetryRequest", ROUNDS // 10, tls_http2(RETRY))

    # More than one request: the fingerprint is the one of the connection.
    r, opening = random.Random(1), Opening(random.Random(1), b"/first")
    tls = Tls(TLS, ["h2"])
    http2(tls, opening, r)
    tls.send(frame(1, 0x25, 3, b"\0\0\0\x01\x07" + b"\x84\x87\x82\x41\x07fp.test"[1:] + b"\x04\x07/second"))
    time.sleep(0.2)
    tls.close()
    check("the second request of an HTTP/2 connection", logged(["/second"]), [tls_fingerprints(tls.hello) + [opening.fingerprint]])


def refused():
    # nginx refuses the request while half of its headers are still to come.
    tls = Tls(TLS, ["h2"])
    tls.send(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"\0\x03\0\0\0\x09"))
    time.sleep(0.05)
    tls.send(frame(1, 5, 1, b"\x82\x87\x04\x08/refused" + literal(b"BAD", b"1") + bytes(500))[:100])
    until(tls, answered)
    tls.close()
    check("a request refused before it is complete", logged(["/refused"]), [tls_fingerprints(tls.hello) + ["3:9|0|0|m,s,p"]])
    # A handshake that fails: the client is told why.
    for what, options in ("no common protocol", {"alpn": ["none"]}), ("no common cipher", {"ciphers": "AES128-SHA", "version": ssl.TLSVersion.TLSv1_2, "alpn": ["h2"]}):
        try:
            Tls(TLS, **options)
            got = "a handshake"
        except ssl.SSLError as error:
            # (An older Python has no name for each alert.)
            got = repr(error) if isinstance(error, ssl.SSLEOFError) else "an alert"
        check("%s: the client gets an alert" % what, got, "an alert")


def plain():
    many("HTTP 2 without TLS", ROUNDS, plain_http2(PLAIN))
    many("HTTP 2 without TLS after a PROXY header", ROUNDS // 10, plain_http2(PLAIN_PROXY, [V1, V2]))
    # Methods that start as the preface or a PROXY header do, in pieces.
    for start, rest in (b"G", b"ET"), (b"P", b"RI"), (b"PR", b"OPFIND"), (b"", b"POST"):
        client = Plain(PLAIN)
        if start:
            client.send(start)
            time.sleep(0.02)
        path = b"/plain-" + start + rest
        client.send(rest + b" " + path + b" HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        until(client, lambda data: False)
        check("HTTP/1.1 without TLS, %s" % (start + rest).decode(), logged([path.decode()]), [NONE + ["-"]])


def directives():
    for path, off, wire in ("/no-ja3/", "greased ja3", False), ("/no-ja4/", "ja4", False), ("/wire/", "", True), ("/if/?off=1", "ja4", False), ("/if/", "", False):
        tls = Tls(TLS)
        got = http1(tls, path.encode()).split("|")
        tls.close()
        greased, ja3, ja3_hash, ja4 = tls_fingerprints(tls.hello, wire=wire)
        check("the directives of %s" % path, got, ["", "", "", ja4] if "ja3" in off else [greased, ja3, ja3_hash, "" if "ja4" in off else ja4])
    # One connection, both orders.
    tls = Tls(TLS)
    got = [http1(tls, path, close=False).split("|")[1] for path in (b"/both/", b"/wire/", b"/both/")]
    tls.close()
    check("both orders on one connection", got, [tls_fingerprints(tls.hello, wire=wire)[1] for wire in (False, True, False)])


def openssl(*arguments, port=TLS, data=b""):
    """Runs `openssl s_client`; its output and its ClientHello."""
    command = ["openssl", "s_client", "-connect", "127.0.0.1:%d" % port, "-servername", "fp.test", "-msg", "-nocommands", "-ign_eof", *arguments]
    out = subprocess.run(command, input=data, capture_output=True, timeout=20).stdout.decode("latin-1")
    hello = re.search(r">>> TLS 1\.\d, Handshake \[length \w+\], ClientHello\n((?:    .*\n)+)", out)
    return out, bytes.fromhex(hello[1].replace("\n", " ")) if hello else None


def unknown_extensions():
    # 2570 and 56026 are GREASE; nobody knows the others.
    request = b"GET /unknown HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    _, hello = openssl("-serverinfo", "17613,2570,65000,21,56026", data=request)
    wanted = tls_fingerprints(hello)
    check("the ClientHello has extensions nobody knows", {"17613", "65000"} <= set(wanted[1].split(",")[2].split("-")), True)
    check("extensions OpenSSL does not know", logged(["/unknown"]), [wanted + ["-"]])


def early_data():
    session = os.path.join(WORK, "session")
    for what, alpn in ("HTTP 2", "h2"), ("HTTP 1.1", "http/1.1"):
        for size in "small", "large":
            path = "/early/%s/%s" % (alpn[:2], size)
            opening = Opening(random.Random(what + size), path.encode())
            data, fingerprint = opening.data, opening.fingerprint
            if alpn != "h2":
                data, fingerprint = b"GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" % path.encode(), "-"
            elif size == "large":
                # More than a TLS record, in front of the request.
                head = data.index(b"SM\r\n\r\n") + 6
                data = data[:head] + frame(0x77, 0, 0, bytes(16000)) + data[head:]
            openssl("-alpn", alpn, "-sess_out", session, data=b"GET /ticket HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            with open(session + ".data", "wb") as file:
                file.write(data)
            out, hello = openssl("-alpn", alpn, "-sess_in", session, "-early_data", session + ".data")
            check("%s in early data, %s: nginx took it" % (what, size), "Early data was accepted" in out, True)
            check("%s in early data, %s" % (what, size), logged([path]), [tls_fingerprints(hello) + [fingerprint]])


def stream():
    def ask(port, alpn=None):
        tls = Tls(port, alpn)
        tls.send(b"x")
        got = until(tls, lambda data: data.endswith(b"\n")).decode().strip().split("|")
        tls.close()
        return got, tls.hello
    for alpn in None, ["h2"]:
        got, hello = ask(STREAM, alpn)
        check("stream, ALPN %s" % alpn, got, tls_fingerprints(hello))
    got, hello = ask(STREAM_OFF)
    greased, ja3, ja3_hash, _ = tls_fingerprints(hello, wire=True)
    check("the directives in stream", got, [greased, ja3, ja3_hash, ""])
    many("HTTP 2 passed on by stream", ROUNDS // 10, plain_http2(STREAM_PASS))
    many("HTTP 2 passed on by stream after its TLS", ROUNDS // 10, tls_http2(STREAM_PASS_TLS))


def http3():
    try:
        import asyncio
        from aioquic import tls
        from aioquic.asyncio import connect as quic_connect
        from aioquic.asyncio.protocol import QuicConnectionProtocol
        from aioquic.h3.connection import H3Connection
        from aioquic.h3.events import HeadersReceived
        from aioquic.quic.configuration import QuicConfiguration
    except ImportError:
        print("skip    HTTP/3 (this python has no aioquic)")
        return
    hellos, push = [], tls.push_client_hello
    def record(buffer, hello):
        # aioquic 1.10 writes into a BufferWriter, a bytearray; before, into
        # a Buffer with a position.
        if isinstance(buffer, bytearray):
            start = len(buffer)
            push(buffer, hello)
            hellos.append(bytes(buffer[start:]))
        else:
            start = buffer.tell()
            push(buffer, hello)
            hellos.append(buffer.data_slice(start, buffer.tell()))
    tls.push_client_hello = record

    class Client(QuicConnectionProtocol):
        def __init__(self, *args, **options):
            super().__init__(*args, **options)
            self.h3, self.answered = H3Connection(self._quic), asyncio.get_running_loop().create_future()
        def quic_event_received(self, event):
            for e in self.h3.handle_event(event):
                if isinstance(e, HeadersReceived) and not self.answered.done():
                    self.answered.set_result(True)

    async def run():
        configuration = QuicConfiguration(alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE, server_name="fp.test")
        async with quic_connect("127.0.0.1", TLS, configuration=configuration, create_protocol=Client) as client:
            client.h3.send_headers(client._quic.get_next_available_stream_id(), [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fp.test"), (b":path", b"/http3")], end_stream=True)
            client.transmit()
            await asyncio.wait_for(client.answered, TIMEOUT)
    asyncio.run(run())
    if "NO_QUIC_FINGERPRINT" in os.environ:
        check("HTTP/3, with an nginx that keeps the ClientHello from the module", logged(["/http3"]), [["-"] * 5])
    else:
        check("HTTP/3", logged(["/http3"]), [tls_fingerprints(hellos[0], "q") + ["-"]])


for part in http_over_tls, refused, plain, directives, unknown_extensions, early_data, stream, http3:
    try:
        part()
    except Exception as error:
        failed += 1
        print("FAIL    %s: %r" % (part.__name__, error))
sys.exit(failed > 0)
