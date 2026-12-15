"""校验发布源码，检查本机可执行文件并打包发布制品。"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import tarfile
import tomllib
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / ".ignore" / "release-output"
ROLES = ("server", "client")
MACHINES = {
    "linux": {"amd64": 62, "arm64": 183},
    "macos": {"amd64": 0x01000007, "arm64": 0x0100000C},
    "windows": {"amd64": 0x8664, "arm64": 0xAA64},
}


def verify_source():
    """确认检出的提交与手工指定的 main 提交一致。"""
    revision = os.environ["RELEASE_REVISION"]
    if re.fullmatch(r"[0-9a-f]{40}", revision) is None:
        raise ValueError("请输入 40 位小写 Git 提交 SHA")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if revision != head:
        raise ValueError(f"发布构建须检出指定提交，实际提交 {head}")
    return revision


def release_version():
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    version = workspace["workspace"]["package"]["version"]
    manifest = json.loads((ROOT / "web/console/package.json").read_text(encoding="utf-8"))
    if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) is None or version != manifest["version"]:
        raise ValueError("原生程序和管理台的正式版本须一致")
    return f"v{version}"


def check_machine(binary, operating_system, architecture):
    """核对 ELF、Mach-O 或 PE 文件头中的 64 位架构标记。"""
    expected = MACHINES[operating_system][architecture]
    with binary.open("rb") as executable:
        header = executable.read(64)
        machine = None
        if operating_system == "linux" and header.startswith(b"\x7fELF\x02\x01"):
            machine = struct.unpack_from("<H", header, 18)[0]
        elif operating_system == "macos" and header.startswith(b"\xcf\xfa\xed\xfe"):
            machine = struct.unpack_from("<I", header, 4)[0]
        elif operating_system == "windows" and header.startswith(b"MZ"):
            executable.seek(struct.unpack_from("<I", header, 60)[0])
            pe_header = executable.read(26)
            if pe_header.startswith(b"PE\0\0") and struct.unpack_from("<H", pe_header, 24)[0] == 0x20B:
                machine = struct.unpack_from("<H", pe_header, 4)[0]
    if machine != expected:
        raise ValueError(f"{binary.name} 架构与 {operating_system}/{architecture} 不符")


def tar_package(destination, entries):
    """使用固定归档时间与权限写入 gzip 压缩包。"""
    with (
        destination.open("wb") as output,
        gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode="w") as archive,
    ):
        for name, source, mode in entries:
            entry = tarfile.TarInfo(name)
            entry.mode = mode
            if isinstance(source, bytes):
                entry.size = len(source)
                archive.addfile(entry, io.BytesIO(source))
            else:
                entry.size = source.stat().st_size
                with source.open("rb") as contents:
                    archive.addfile(entry, contents)


def zip_package(destination, entries):
    """以相同的成员名和权限写入 Windows 发布包。"""
    with zipfile.ZipFile(destination, "w") as archive:
        for name, source, mode in entries:
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (0o100000 | mode) << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            with source.open("rb") as contents, archive.open(entry, "w") as compressed:
                shutil.copyfileobj(contents, compressed)


def write_provenance(revision, variant, packages):
    hashes = {}
    for package in packages:
        with package.open("rb") as contents:
            hashes[package.name] = hashlib.file_digest(contents, "sha256").hexdigest()
    record = {"revision": revision, "variant": variant, "sha256": hashes}
    (OUTPUT / f"provenance-{variant}.json").write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8", newline="\n"
    )


def package_native(revision, version, cross_compiled):
    operating_system = os.environ["RELEASE_OS"]
    architecture = os.environ["RELEASE_ARCH"]
    target = os.environ["RELEASE_TARGET"]
    variant = f"{operating_system}-{architecture}"
    windows = operating_system == "windows"
    directory = ROOT / "target" / target / "release"
    packages = []
    for role in ROLES:
        binary = directory / (f"{role}.exe" if windows else role)
        check_machine(binary, operating_system, architecture)
        if not cross_compiled:
            subprocess.run([str(binary), "--help"], check=True, stdout=subprocess.DEVNULL, timeout=30)
        entries = [
            (binary.name, binary, 0o755),
            (f"{role}.yml", ROOT / "deploy" / f"{role}.yml", 0o644),
            ("LICENSE", ROOT / "LICENSE", 0o644),
        ]
        extension = "zip" if windows else "tar.gz"
        package = OUTPUT / f"xigexb-tunnel-{version}-{variant}-{role}.{extension}"
        (zip_package if windows else tar_package)(package, entries)
        packages.append(package)
    write_provenance(revision, variant, packages)


def package_compose(revision, version):
    entries = [("LICENSE", ROOT / "LICENSE", 0o644)]
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    repository = workspace["workspace"]["package"]["repository"]
    for filename in ("README.md", "README.en.md"):
        # 发布包保留部署模板的本地链接，其他资料链接到本次构建对应的源码提交。
        guide = (ROOT / "deploy" / filename).read_text(encoding="utf-8")
        guide = guide.replace("](../docs/", f"]({repository}/blob/{revision}/docs/")
        guide = guide.replace("](monitor/)", f"]({repository}/tree/{revision}/deploy/monitor)")
        guide = guide.replace("](smoke/", f"]({repository}/blob/{revision}/deploy/smoke/")
        entries.append((f"deploy/{filename}", guide.encode("utf-8"), 0o644))
    for filename in ("nginx-console.conf", "server.yml", "client.yml"):
        entries.append((f"deploy/{filename}", ROOT / "deploy" / filename, 0o644))
    for role in ROLES:
        relative = f"deploy/{role}/docker-compose.yml"
        content = (ROOT / relative).read_bytes()
        # 部署模板统一跟随最新镜像，归档名称和来源信息仍使用本次发布版本。
        image = f"xigexb/xigexb-tunnel{role[0]}:latest".encode("ascii")
        if image not in content:
            raise ValueError(f"{relative} 须使用对应角色的 latest 镜像")
        entries.append((relative, content, 0o644))
        relative = f"deploy/{role}/app.yml"
        entries.append((relative, ROOT / relative, 0o644))
    package = OUTPUT / f"xigexb-tunnel-{version}-compose.tar.gz"
    tar_package(package, entries)
    write_provenance(revision, "compose", [package])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("verify", "toolchain", "native", "compose"))
    parser.add_argument("--cross-compiled", action="store_true", help="交叉构建时核对文件架构")
    args = parser.parse_args()
    command = args.command
    if command == "toolchain":
        config = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
        print(config["toolchain"]["channel"])
        return
    revision = verify_source()
    version = release_version()
    if command == "verify":
        print(f"{revision} {version}")
        return
    OUTPUT.mkdir(parents=True, exist_ok=True)
    if command == "native":
        package_native(revision, version, args.cross_compiled)
    else:
        package_compose(revision, version)


if __name__ == "__main__":
    main()
