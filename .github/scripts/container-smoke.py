#!/usr/bin/env python3
"""验证原生架构静态镜像及空卷部署后的持久化。"""

import argparse
from contextlib import ExitStack
from http.cookiejar import CookieJar
from io import BytesIO
import json
import os
from pathlib import Path
import re
import secrets
import socket
from subprocess import CalledProcessError, run
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

from smoke_pki import create_seed


SEED_TARGET = "/run/xigexb/bootstrap-pki"
SEED_FILES = ("root.pem", "issuer.pem", "issuer.key")


def command(*args, env=None):
    result = run(args, capture_output=True, text=True, env=env, timeout=90)
    if result.returncode:
        raise CalledProcessError(result.returncode, args, stderr=result.stderr)
    return result.stdout


def compose_executable():
    try:
        command("docker", "compose", "version")
    except CalledProcessError:
        command("docker-compose", "version")
        return ["docker-compose"]
    return ["docker", "compose"]


def verify_state_directory(container):
    output = run(["docker", "cp", f"{container}:/opt/xigexb/data", "-"],
                 check=True, capture_output=True, timeout=15).stdout
    with tarfile.open(fileobj=BytesIO(output)) as metadata:
        directory, = metadata.getmembers()
        assert directory.isdir()
        assert (directory.uid, directory.gid, directory.mode) == (10001, 10001, 0o700)


def check_image(root, arch, role, image, emulator):
    config = json.loads(command("docker", "image", "inspect", image))[0]
    entrypoint = f"/usr/local/bin/{role}"
    assert (config["Os"], config["Architecture"]) == ("linux", arch)
    assert config["Config"]["User"] == "10001:10001"
    assert config["Config"]["Entrypoint"] == [entrypoint]

    platform = ["--platform", f"linux/{arch}"]
    container = command("docker", "create", "--pull", "never", *platform, image, "--help").strip()
    binary = root / role
    try:
        command("docker", "cp", f"{container}:{entrypoint}", str(binary))
        if role == "server":
            verify_state_directory(container)
    finally:
        command("docker", "rm", container)
    header = command("readelf", "-h", str(binary))
    machine = {"amd64": "Advanced Micro Devices X86-64", "arm64": "AArch64"}[arch]
    assert re.search(rf"Machine:\s+{re.escape(machine)}$", header, re.MULTILINE)
    assert "INTERP" not in command("readelf", "-Wl", str(binary))
    assert "(NEEDED)" not in command("readelf", "-d", str(binary))

    cli = ["docker", "run", "--rm", "--network", "none", "--pull", "never", *platform]
    if emulator:
        cli.extend(["--mount", f"type=bind,src={emulator},dst=/emulator,readonly", "--entrypoint", "/emulator"])
    cli.append(image)
    if emulator:
        cli.append(entrypoint)
    assert "Usage:" in command(*cli, "--help")
    subcommands = ("run",) if role == "server" else ("enroll", "run", "verify")
    for subcommand in subcommands:
        assert "Usage:" in command(*cli, subcommand, "--help")
    print(f"{arch} {role} {config['Id']} 静态 ELF、运行用户和命令行通过", flush=True)


def reserve_loopback_ports():
    names = ("ADMIN", "GATEWAY", "CONTROL", "RELAY")
    with ExitStack() as stack:
        listeners = [stack.enter_context(socket.socket()) for _ in names]
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return {name: listener.getsockname()[1] for name, listener in zip(names, listeners)}


def verify_console(port, password):
    opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
    url = f"http://127.0.0.1:{port}"
    deadline = monotonic() + 30
    while True:
        try:
            with opener.open(url + "/", timeout=3) as response:
                page = response.read().decode("utf-8")
                break
        except URLError:
            if monotonic() >= deadline:
                raise
            sleep(0.25)
    assert '<div id="app">' in page
    asset = re.search(r'src="(/assets/[^"]+\.js)"', page)
    assert asset, "管理台缺少 JavaScript 入口"
    with opener.open(url + asset[1], timeout=5) as response:
        assert response.read(1), "管理台 JavaScript 入口为空"
    request = Request(
        url + "/api/v1/login",
        data=json.dumps({"username": "admin", "password": password}).encode(),
        headers={"Content-Type": "application/json", "X-Xigexb-Request": "1"},
    )
    with opener.open(request, timeout=5) as response:
        assert response.headers.get("Set-Cookie")
    with opener.open(url + "/api/v1/me", timeout=5) as response:
        assert json.load(response)["username"] == "admin"


def emulator_override(root, arch, emulator):
    override = root / "compose-emulator.json"
    override.write_text(json.dumps({"services": {"server": {
        "platform": f"linux/{arch}",
        "entrypoint": ["/emulator", "/usr/local/bin/server"],
        "volumes": [{"type": "bind", "source": str(emulator), "target": "/emulator", "read_only": True}],
    }}}), encoding="utf-8")
    return ["-f", str(override)]


def initial_compose(root, compose, base, emulator):
    server_command = [root / "server"]
    if emulator:
        server_command.insert(0, emulator)
    seed = create_seed(root, server_command)
    # 测试容器保留生产 UID，仅在首次运行时加入宿主测试用户组
    seed.chmod(0o750)
    for item in seed.iterdir():
        item.chmod(0o640)
    permissions = root / "compose-seed-group.json"
    permissions.write_text(json.dumps({"services": {"server": {
        "group_add": [str(os.getgid())],
    }}}), encoding="utf-8")
    return [*compose, "-f", str(base.with_name("compose.pki.yaml")), "-f", str(permissions)], seed


def verify_deployment(root, arch, server, emulator):
    project = f"tunnel-image-{secrets.token_hex(6)}"
    compose_file = Path(__file__).resolve().parents[2] / "deploy" / "compose.yaml"
    compose = [*compose_executable(), "-p", project, "-f", str(compose_file)]
    if emulator:
        compose.extend(emulator_override(root, arch, emulator))
    first_compose, seed = initial_compose(root, compose, compose_file, emulator)
    ports = reserve_loopback_ports()
    password = secrets.token_urlsafe(24)
    env = {key: value for key, value in os.environ.items() if not key.startswith("XIGEXB_")}
    env.update(XIGEXB_DATABASE="sqlite", XIGEXB_SERVER_IMAGE=server, XIGEXB_ADMIN_PASSWORD=password)
    env.update({f"XIGEXB_{name}_ADDR": f"127.0.0.1:{port}" for name, port in ports.items()})

    def start(configuration, *options):
        command(*configuration, "up", "-d", "--no-build", *options, env=env)
        verify_console(ports["ADMIN"], password)

    def root_certificate(configuration, name):
        output = root / name
        command(*configuration, "cp", "server:/opt/xigexb/data/managed/materials/pki/root.pem", str(output), env=env)
        return output.read_bytes()

    def seed_mounts(configuration):
        container = command(*configuration, "ps", "-q", "server", env=env).strip()
        inspect = command("docker", "inspect", "--format", "{{json .Mounts}}", container)
        return [item for item in json.loads(inspect) if item["Destination"].startswith(SEED_TARGET)]

    try:
        env["XIGEXB_MANAGED_PKI_SEED_DIR"] = str(seed)
        start(first_compose)
        mounts = {(item["Source"], item["Destination"], item["RW"]) for item in seed_mounts(first_compose)}
        expected = {(str(seed / name), f"{SEED_TARGET}/{name}", False) for name in SEED_FILES}
        assert mounts == expected, "首次安装只读挂载的材料与预期不一致"
        initial_ca = root_certificate(first_compose, "initial-ca.pem")
        assert initial_ca == (root / "offline-root/root.pem").read_bytes(), "运行根证书与部署方的根证书不一致"
        del env["XIGEXB_ADMIN_PASSWORD"]
        del env["XIGEXB_MANAGED_PKI_SEED_DIR"]
        start(compose, "--force-recreate")
        assert not seed_mounts(compose), "重建后仍挂载首次安装的种子目录"
        assert root_certificate(compose, "restored-ca.pem") == initial_ca, "重建后根证书发生变化"
        print("Compose 使用用户根 CA 和只读种子首次启动，移除挂载重建后保留账号和根证书", flush=True)
    finally:
        command(*compose, "down", "--volumes", env=env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=("amd64", "arm64"))
    parser.add_argument("server")
    parser.add_argument("client")
    parser.add_argument("--emulator", type=lambda path: Path(path).resolve(strict=True))
    args = parser.parse_args()
    with TemporaryDirectory(prefix="tunnel-image-", dir=os.environ.get("TUNNEL_SMOKE_TMPDIR")) as directory:
        root = Path(directory)
        check_image(root, args.arch, "server", args.server, args.emulator)
        check_image(root, args.arch, "client", args.client, args.emulator)
        verify_deployment(root, args.arch, args.server, args.emulator)


if __name__ == "__main__":
    try:
        main()
    except CalledProcessError as error:
        raise SystemExit(f"{error}\n{error.stderr}") from error
