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
    header = command("readelf", "-h", str(binary), env={**os.environ, "LC_ALL": "C"})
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


def deployment_config(root, emulator, ports, password):
    server_command = [root / "server"]
    if emulator:
        server_command.insert(0, emulator)
    config = root / "config"
    config.mkdir(mode=0o750)
    seed = config / "pki"
    create_seed(root, server_command).rename(seed)
    secrets_dir = config / "secrets"
    secrets_dir.mkdir(mode=0o750)
    password_file = secrets_dir / "admin-password"
    password_file.write_text(password, encoding="utf-8")
    # CI 将测试用户组加入生产 UID 的补充组，仅开放测试配置的读取权限。
    seed.chmod(0o750)
    for path in (*seed.iterdir(), password_file):
        path.chmod(0o640)
    source = Path(__file__).resolve().parents[2] / "deploy" / "server.yml"
    template = source.read_text(encoding="utf-8")
    settings = {"host": "127.0.0.1"}
    settings.update({name.lower(): f"127.0.0.1:{port}" for name, port in ports.items()})
    lines = []
    for line in template.splitlines():
        key = line.partition(":")[0]
        lines.append(f'{key}: "{settings[key]}"' if key in settings else line)
    (config / "server.yml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return config, seed, password_file


def verify_deployment(root, arch, server, emulator):
    project = f"tunnel-image-{secrets.token_hex(6)}"
    compose_file = Path(__file__).resolve().parents[2] / "deploy" / "compose.yaml"
    compose = [*compose_executable(), "-p", project, "-f", str(compose_file)]
    if emulator:
        compose.extend(emulator_override(root, arch, emulator))
    permissions = root / "compose-test-group.json"
    permissions.write_text(json.dumps({"services": {"server": {
        "group_add": [str(os.getgid())],
    }}}), encoding="utf-8")
    compose.extend(["-f", str(permissions), "--profile", "server"])
    ports = reserve_loopback_ports()
    password = secrets.token_urlsafe(24)
    config, seed, password_file = deployment_config(root, emulator, ports, password)
    env = {key: value for key, value in os.environ.items() if not key.startswith(("XIGEXB_", "TUNNEL_"))}
    env.update(TUNNEL_SERVER_IMAGE=server, TUNNEL_SERVER_CONFIG_DIR=str(config))

    def start(*options):
        command(*compose, "up", "-d", "--pull", "never", *options, "server", env=env)
        verify_console(ports["ADMIN"], password)

    def root_certificate(configuration, name):
        output = root / name
        command(*configuration, "cp", "server:/opt/xigexb/data/managed/materials/pki/root.pem", str(output), env=env)
        return output.read_bytes()

    try:
        start()
        container = command(*compose, "ps", "-q", "server", env=env).strip()
        mounts = json.loads(command("docker", "inspect", "--format", "{{json .Mounts}}", container))
        mount, = [item for item in mounts if item["Destination"] == "/run/xigexb"]
        assert (mount["Source"], mount["RW"]) == (str(config), False), "部署配置须只读挂载"
        initial_ca = root_certificate(compose, "initial-ca.pem")
        assert initial_ca == (root / "offline-root/root.pem").read_bytes(), "运行根证书与部署方的根证书不一致"
        seed.rename(root / "imported-pki")
        password_file.unlink()
        start("--force-recreate")
        assert root_certificate(compose, "restored-ca.pem") == initial_ca, "重建后根证书发生变化"
        print("同一 Compose 配置完成首次登录，移除导入材料后重建仍保留账号和根证书", flush=True)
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
