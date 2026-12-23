#!/usr/bin/env python3
"""A WebSocket echo backend and client for test/nginx/smoke.sh (stdlib only).

    websocket.py server PORT LOG
        Answers every handshake with 101 and echoes each message back until
        the client closes. Appends the X-Case header and the request line of
        each handshake it gets to LOG, so the test can tell which ones nginx
        let through.

    websocket.py client PORT [-H 'Name: value']... PATH [MESSAGE]...
        Sends a handshake for PATH, prints the response's status code, and,
        after a 101, sends each MESSAGE and prints "echo <reply>" for each,
        then closes. Prints "error <reason>" on a timeout or a bad reply.
"""

import base64
import hashlib
import os
import socket
import socketserver
import struct
import sys

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def accept_key(key: bytes) -> bytes:
    return base64.b64encode(hashlib.sha1(key + GUID).digest())


def read_head(sock: socket.socket) -> bytes:
    """Reads up to the end of an HTTP head; leaves what follows unread."""
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        byte = sock.recv(1)
        if not byte:
            raise EOFError("connection closed in the head")
        head += byte
    return head


def recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError("connection closed in a frame")
        data += part
    return data


def read_frame(sock: socket.socket):
    """Returns (opcode, payload), unmasked."""
    b0, b1 = recv_exact(sock, 2)
    length = b1 & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", recv_exact(sock, 2))
    elif length == 127:
        (length,) = struct.unpack("!Q", recv_exact(sock, 8))
    mask = recv_exact(sock, 4) if b1 & 0x80 else None
    payload = recv_exact(sock, length)
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return b0 & 0x0F, payload


def frame(opcode: int, payload: bytes, masked: bool) -> bytes:
    """A final frame; a client masks its frames, a server does not."""
    head = bytes([0x80 | opcode])
    bit = 0x80 if masked else 0
    if len(payload) < 126:
        head += bytes([bit | len(payload)])
    elif len(payload) < 1 << 16:
        head += bytes([bit | 126]) + struct.pack("!H", len(payload))
    else:
        head += bytes([bit | 127]) + struct.pack("!Q", len(payload))
    if not masked:
        return head + payload
    mask = os.urandom(4)
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(10)
        try:
            head = read_head(sock).decode("latin-1")
        except (OSError, EOFError):
            return  # a connection without a request: the test's readiness probe
        lines = head.split("\r\n")
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        with open(self.server.log, "a") as log:
            log.write(f"{headers.get('x-case', '-')} {lines[0]}\n")
        key = headers.get("sec-websocket-key", "").encode()
        sock.sendall(
            b"HTTP/1.1 101 Switching Protocols\r\n"
            b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Accept: " + accept_key(key) + b"\r\n\r\n"
        )
        while True:
            try:
                opcode, payload = read_frame(sock)
            except (OSError, EOFError):
                return  # nginx closed the connection: the client is gone
            if opcode == 0x8:
                sock.sendall(frame(0x8, payload, masked=False))
                return
            sock.sendall(frame(opcode, payload, masked=False))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def client(port: int, args: list) -> None:
    headers, positional = [], []
    while args:
        arg = args.pop(0)
        if arg == "-H":
            headers.append(args.pop(0))
        else:
            positional.append(arg)
    path, messages = positional[0], positional[1:]
    key = base64.b64encode(os.urandom(16))
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        request = (
            f"GET {path} HTTP/1.1\r\nHost: smoke.test\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key.decode()}\r\nSec-WebSocket-Version: 13\r\n"
        )
        request += "".join(h + "\r\n" for h in headers) + "\r\n"
        sock.sendall(request.encode("latin-1"))
        head = read_head(sock).decode("latin-1")
        print(head.split(" ", 2)[1])
        if not head.startswith("HTTP/1.1 101 "):
            return
        if f"\r\nsec-websocket-accept: {accept_key(key).decode()}\r\n".lower() not in head.lower():
            print("error bad Sec-WebSocket-Accept")
            return
        for message in messages:
            sock.sendall(frame(0x1, message.encode(), masked=True))
            opcode, payload = read_frame(sock)
            print(f"echo {payload.decode()}" if opcode == 0x1 else f"error opcode {opcode}")
        sock.sendall(frame(0x8, struct.pack("!H", 1000), masked=True))
        opcode, _ = read_frame(sock)
        if opcode != 0x8:
            print(f"error opcode {opcode} for the close")
    except (OSError, EOFError) as e:
        print(f"error {e}")
    finally:
        sock.close()


def main() -> None:
    if sys.argv[1] == "server":
        server = Server(("127.0.0.1", int(sys.argv[2])), Echo)
        server.log = sys.argv[3]
        server.serve_forever()
    else:
        client(int(sys.argv[2]), sys.argv[3:])


if __name__ == "__main__":
    main()
