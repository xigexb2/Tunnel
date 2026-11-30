#!/usr/bin/env python3
"""验证真实设备应用双栈虚拟接口及撤销后的主机路由回收。"""

import argparse
from contextlib import ExitStack
from http.cookiejar import CookieJar
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import signal
import socket
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

from smoke_pki import create_seed


def run(*args, **options):
    return subprocess.run(args, capture_output=True, text=True, timeout=40, **options)


def until(check, description, timeout=25):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        if check():
            return
        sleep(0.2)
    raise RuntimeError(description)


def ports(count):
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for listener in sockets:
            listener.bind(("127.0.0.1", 0))
        return [f"127.0.0.1:{listener.getsockname()[1]}" for listener in sockets]


def start(stack, log_path, *args):
    with log_path.open("wb") as log:
        process = subprocess.Popen(args, cwd=log_path.parent, stdout=log, stderr=subprocess.STDOUT)

    def stop():
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    stack.callback(stop)
    return process


def check_process(process, log_path):
    if process.poll() is not None:
        raise RuntimeError(f"进程提前退出，退出码 {process.returncode}\n"
                           + log_path.read_text(encoding="utf-8", errors="replace")[-5000:])


def management(address):
    opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))

    def request(method, path, data=None):
        body = json.dumps(data).encode("utf-8") if data is not None else None
        headers = {"Content-Type": "application/json", "X-Xigexb-Request": "1"}
        req = Request(f"http://{address}/api/v1{path}", data=body, headers=headers, method=method)
        with opener.open(req, timeout=5) as response:
            return json.load(response)

    return request


def private_addresses():
    octet = 64 + secrets.randbelow(64)
    subnet = 1 + secrets.randbelow(253)
    v4 = f"100.{octet}.{subnet}"
    v6 = ipaddress.IPv6Address(0xFD00 << 112 | secrets.randbits(104) << 8)
    return ((f"{v4}.1", f"{v4}.2"), (str(v6 + 1), str(v6 + 2)))


def tunnel_device(address):
    if platform.system() == "Darwin":
        device = None
        for line in run("ifconfig", "-a", check=True).stdout.splitlines():
            if match := re.match(r"^(utun\d+):", line):
                device = match[1]
            elif line and not line[0].isspace():
                device = None
            elif device and len(parts := line.split()) >= 2 and parts[0] in ("inet", "inet6"):
                if ipaddress.ip_address(parts[1].split("%")[0]) == ipaddress.ip_address(address):
                    return device
        return None
    for link in json.loads(run("ip", "-j", "address", "show", check=True).stdout):
        if any(record["local"] == address for record in link.get("addr_info", [])):
            return link["ifname"]
    return None


def host_route(address, device):
    if platform.system() == "Darwin":
        family = "-inet6" if ":" in address else "-inet"
        selected = run("route", "-n", "get", family, address).stdout
        return (re.search(rf"^\s*interface:\s+{re.escape(device)}$", selected, re.MULTILINE) is not None
                and re.search(r"^\s*flags:\s+<[^>]*\bHOST\b", selected, re.MULTILINE) is not None)
    family, bits = ("-6", 128) if ":" in address else ("-4", 32)
    routes = json.loads(run("ip", family, "-j", "route", "show", "exact",
                            f"{address}/{bits}", check=True).stdout)
    return any(route.get("dev") == device for route in routes)


def enroll(server, client, root, request, enroll_address):
    material = root / "data/managed/materials"
    identity = root / "provider"
    invite = request("POST", "/devices", {"role": "provider", "label": "TUN 发布验证"})
    (root / "invite").write_text(invite["token"], encoding="utf-8")
    run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-subj", "/CN=Tunnel publish smoke", "-keyout", root / "bootstrap.key",
        "-out", root / "bootstrap.csr", check=True)
    run(server, "issue-enrollment-certificate", "--offline-root",
        root / "offline-enrollment", "--csr", root / "bootstrap.csr",
        "--output", root / "bootstrap.pem", check=True, cwd=root)
    common = ["--root", material / "pki/root.pem", "--transport-token-file",
              material / "transport.token", "--identity", identity]
    run(client, *common, "--endpoint", f"wss://{enroll_address}", "enroll", "--token-file",
        root / "invite", "--bootstrap-cert", root / "bootstrap.pem",
        "--bootstrap-key", root / "bootstrap.key", check=True, cwd=root)
    for filename in ("invite", "bootstrap.csr", "bootstrap.pem", "bootstrap.key"):
        (root / filename).unlink()
    assets = identity / "plugin-assets/secrets"
    assets.mkdir(parents=True)
    (assets / "site.key").write_text(secrets.token_hex(32), encoding="utf-8")
    return invite["id"], common


def verify(args, root):
    admin, control, relay, gateway, enroll_address, listen_v4, listen_v6 = ports(7)
    password = secrets.token_urlsafe(24)
    password_path = root / "password"
    password_path.write_text(password, encoding="utf-8")
    server_log = root / "server.log"
    client_log = root / "client.log"
    request = management(admin)
    addresses = private_addresses()
    seed = create_seed(root, [args.server], enrollment=True)

    with ExitStack() as stack:
        server = start(stack, server_log, args.server, "run", "--data", root / "data",
                       "--managed-pki-seed", seed,
                       "--admin-password-file", password_path, "--admin", admin, "--control",
                       control, "--relay", relay, "--gateway", gateway, "--enroll", enroll_address)

        def login():
            check_process(server, server_log)
            try:
                return request("POST", "/login", {"username": "admin", "password": password})
            except URLError as error:
                if getattr(error, "code", None) is not None:
                    raise
                return False

        until(login, "网关管理入口未就绪", timeout=55)
        password_path.unlink()
        device, common = enroll(args.server, args.client, root, request, enroll_address)
        client = start(stack, client_log, args.client, *common, "--endpoint", f"wss://{control}",
                       "run", "--relay-endpoint", f"wss://{relay}")

        def online():
            check_process(client, client_log)
            return any(row["id"] == device and row["online"] for row in request("GET", "/devices"))

        until(online, "正式设备未上线")
        path = f"/devices/{device}/runtime-extensions"
        networks = [{"role": "provider", "local_ip": local, "destination_ip": peer,
                     "listen": listen, "key_file": "site.key"}
                    for (local, peer), listen in zip(addresses, (listen_v4, listen_v6))]

        def apply(revision, configurations):
            result = request("PUT", path, {"expected_revision": revision, "profile": {
                "plugins": [], "virtual_networks": configurations}})

            def applied():
                check_process(client, client_log)
                actual = request("GET", path)
                return actual["applied"] and actual["applied_revision"] == result["revision"]

            until(applied, "虚拟网络配置未应用")
            return result["revision"]

        revision = apply("0", networks)
        interfaces = []
        for local, peer in addresses:
            interface = tunnel_device(local)
            assert interface and host_route(peer, interface), "对端路由未绑定虚拟接口"
            interfaces.append((local, peer, interface))
        print(f"{platform.system()} 已建立双栈虚拟接口及对端主机路由", flush=True)
        apply(revision, [])
        for local, peer, interface in interfaces:
            until(lambda: not tunnel_device(local) and not host_route(peer, interface), "虚拟接口或路由未回收")
        print(f"{platform.system()} 下发撤销后回收了双栈虚拟接口和主机路由", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("client", type=lambda path: Path(path).resolve(strict=True))
    args = parser.parse_args()
    if platform.system() not in ("Darwin", "Linux"):
        parser.error("此验证需要 macOS 或 Linux 的真实虚拟接口")
    os.umask(0o077)
    with TemporaryDirectory(prefix="tunnel-tun-") as directory:
        verify(args, Path(directory))


if __name__ == "__main__":
    main()
