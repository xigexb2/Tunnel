"""按正式发布清单验收归档、来源证据与镜像索引。"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import stat
import struct
import subprocess
import tarfile
import tempfile
import zipfile
from contextlib import ExitStack
from pathlib import Path
from typing import BinaryIO


ROLES = ("server", "client", "endpoint")
MACOS_SDK = "27.3"
MACHINES = {
    "linux": {"amd64": 62, "arm64": 183},
    "macos": {"amd64": 0x01000007, "arm64": 0x0100000C},
    "windows": {"amd64": 0x8664, "arm64": 0xAA64},
}
INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


def native_roles(system: str) -> tuple[str, ...]:
    """所有已支持的系统与架构都必须同时交付服务端、客户端和 Endpoint。"""
    if system not in MACHINES:
        raise ValueError(f"不支持的发布系统 {system}")
    return ROLES


def native_name(version: str, system: str, arch: str, role: str) -> str:
    """将正式版本、平台和角色转成唯一归档文件名。"""
    extension = "zip" if system == "windows" else "tar.gz"
    return f"xigexb-tunnel-{version}-{system}-{arch}-{role}.{extension}"


def native_template(root: Path, role: str) -> Path:
    """返回原生程序包使用的部署模板，Endpoint 模板位于独立部署目录。"""
    if role == "endpoint":
        return root / "deploy" / "endpoint" / "app.yml"
    return root / "deploy" / f"{role}.yml"


def _check_macos_sdk(stream: BinaryIO, header: bytes, name: str) -> None:
    """直接核对 Mach-O 构建版本，防止旧 SDK 的同架构产物混入归档。"""
    count, size = struct.unpack_from("<II", header, 16)
    if not 0 < count <= size // 8 or not 32 <= size <= 4 * 1024 * 1024:
        raise ValueError(f"{name} 的 Mach-O 加载命令范围无效")
    # 顺序读取，兼容从 tar.gz 解出的不可回退文件流。
    commands = header[32:] + stream.read(size - 32)
    offset = 0
    found = False
    for _ in range(count):
        if offset + 8 > len(commands):
            raise ValueError(f"{name} 的 Mach-O 加载命令不完整")
        kind, length = struct.unpack_from("<II", commands, offset)
        if length < 8 or length % 8 or offset + length > len(commands):
            raise ValueError(f"{name} 的 Mach-O 加载命令长度无效")
        if kind == 0x32:  # LC_BUILD_VERSION
            if found or length < 24:
                raise ValueError(f"{name} 的构建版本记录无效")
            platform, _, sdk, tools = struct.unpack_from("<IIII", commands, offset + 8)
            version = f"{sdk >> 16}.{(sdk >> 8) & 255}"
            if platform != 1 or version != MACOS_SDK or length != 24 + tools * 8:
                raise ValueError(f"{name} 需要 macOS SDK {MACOS_SDK}，实际平台 {platform}、SDK {version}")
            found = True
        offset += length
    if not found or offset != size:
        raise ValueError(f"{name} 缺少有效的 macOS SDK 构建记录")


def check_machine(stream: BinaryIO, system: str, arch: str, name: str) -> None:
    """读取可执行文件头，交叉构建也必须检查真实的目标架构。"""
    header = stream.read(64)
    machine = None
    if len(header) != 64:
        raise ValueError(f"{name} 可执行文件头不完整")
    if system == "linux" and header.startswith(b"\x7fELF\x02\x01"):
        machine = struct.unpack_from("<H", header, 18)[0]
    elif system == "macos" and header.startswith(b"\xcf\xfa\xed\xfe"):
        # 仅接受目标架构的 64 位 Mach-O 可执行文件，拒绝同架构的对象文件及动态库。
        machine, file_type = struct.unpack_from("<I4xI", header, 4)
        if file_type != 2:
            raise ValueError(f"{name} 不是 Mach-O 可执行文件")
        _check_macos_sdk(stream, header, name)
    elif system == "windows" and header.startswith(b"MZ"):
        offset = struct.unpack_from("<I", header, 60)[0]
        if not 64 <= offset <= 1024 * 1024:
            raise ValueError(f"{name} 的 PE 文件头偏移无效")
        stream.seek(offset)
        pe = stream.read(26)
        if len(pe) == 26 and pe.startswith(b"PE\0\0") and struct.unpack_from("<H", pe, 24)[0] == 0x20B:
            machine = struct.unpack_from("<H", pe, 4)[0]
    if machine != MACHINES[system][arch]:
        raise ValueError(f"{name} 架构与 {system}/{arch} 不符")


def _check_archive(
    path: Path, expected: dict[str, bytes | Path | None], system: str = "", arch: str = ""
) -> None:
    """不解压到磁盘，核对唯一成员、普通文件类型、权限、模板内容和完整性。"""
    remaining = expected.copy()
    with ExitStack() as stack:
        zipped = path.suffix == ".zip"
        if zipped:
            archive = stack.enter_context(zipfile.ZipFile(path))
            members = archive.infolist()
        else:
            compressed = stack.enter_context(gzip.open(path, "rb"))
            archive = stack.enter_context(tarfile.open(fileobj=compressed, mode="r:"))
            members = archive
        for member in members:
            if zipped:
                name, mode = member.filename, member.external_attr >> 16
                regular = stat.S_ISREG(mode)
            else:
                name, mode, regular = member.name, member.mode, member.isreg()
            if not regular or name not in remaining:
                raise ValueError(f"{path.name} 存在非法或重复成员 {name}")
            source = remaining.pop(name)
            if stat.S_IMODE(mode) != (0o755 if source is None else 0o644):
                raise ValueError(f"{path.name} 内 {name} 权限不正确")
            with (archive.open(member) if zipped else archive.extractfile(member)) as stream:
                if source is None:
                    check_machine(stream, system, arch, path.name)
                    # 读至末尾触发压缩流完整性检查，不将整个程序载入内存。
                    while stream.read(1024 * 1024):
                        pass
                else:
                    data = source.read_bytes() if isinstance(source, Path) else source
                    if stream.read(len(data) + 1) != data:
                        raise ValueError(f"{path.name} 内 {name} 与发布源码不符")
        if remaining:
            raise ValueError(f"{path.name} 缺少 {sorted(remaining)}")
        if not zipped:
            # tar 结束符之后仍有填充和 gzip 校验尾部。
            while chunk := compressed.read(65536):
                if chunk.strip(b"\x00"):
                    raise ValueError(f"{path.name} 包含额外数据")


def _sha256(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"缺少普通文件 {path.name}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _check_provenance(
    output: Path, revision: str, variant: str, names: list[str], sums: dict[str, str]
) -> None:
    record = output / f"provenance-{variant}.json"
    sums[record.name] = _sha256(record)
    hashes = {name: _sha256(output / name) for name in names}
    expected = {"revision": revision, "variant": variant, "sha256": hashes}
    if json.loads(record.read_bytes()) != expected:
        raise ValueError(f"{record.name} 的提交、平台、文件清单或 SHA-256 不符")
    sums.update(hashes)


def verify_packages(
    root: Path, output: Path, revision: str, version: str,
    compose: list[tuple[str, bytes | Path, int]], *, write_sums: bool,
) -> None:
    """首次验收通过后生成校验文件，最终复核时只读检查原校验文件。"""
    variants = {
        (system, arch): {role: native_name(version, system, arch, role) for role in native_roles(system)}
        for system, arches in MACHINES.items() for arch in arches
    }
    compose_name = f"xigexb-tunnel-{version}-compose.tar.gz"
    expected = {name for files in variants.values() for name in files.values()}
    expected.add(compose_name)
    expected.add("provenance-compose.json")
    expected.update(f"provenance-{system}-{arch}.json" for system, arch in variants)
    actual = {p.name for p in output.iterdir() if p.name.startswith(("xigexb-tunnel-", "provenance-"))}
    if actual != expected:
        raise ValueError(f"发布清单不符，缺少 {sorted(expected - actual)}，多出 {sorted(actual - expected)}")

    sums = {}
    for (system, arch), files in variants.items():
        _check_provenance(output, revision, f"{system}-{arch}", list(files.values()), sums)
        for role, name in files.items():
            executable = f"{role}.exe" if system == "windows" else role
            entries = {
                executable: None,
                f"{role}.yml": native_template(root, role),
                "LICENSE": root / "LICENSE",
            }
            _check_archive(output / name, entries, system, arch)
    _check_provenance(output, revision, "compose", [compose_name], sums)
    _check_archive(output / compose_name, {name: source for name, source, _ in compose})

    target = output / "SHA256SUMS"
    content = "".join(f"{sums[name]}  {name}\n" for name in sorted(sums)).encode("utf-8")
    if write_sums:
        temp = tempfile.NamedTemporaryFile(dir=output, delete=False)
        staging = Path(temp.name)
        try:
            with temp:
                temp.write(content)
            staging.replace(target)
        finally:
            staging.unlink(missing_ok=True)
    elif target.is_symlink() or not target.is_file() or target.read_bytes() != content:
        raise ValueError("SHA256SUMS 缺失或与正式发布清单不一致")
    native_count = sum(len(files) for files in variants.values())
    print(f"程序包 {native_count}，部署包 1，来源记录 {len(variants) + 1}，校验文件 {target}")


def _regctl(*args: str) -> bytes:
    """沿用调用环境中的代理和凭据，仅读取远端索引和摘要。"""
    command = [os.environ.get("REGCTL", "regctl"), *args]
    return subprocess.check_output(command, timeout=60)


def _digest(reference: str) -> str:
    digest = _regctl("image", "digest", reference).decode("ascii").strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise ValueError(f"{reference} 返回了无效摘要")
    return digest


def _check_index(reference: str, raw: bytes, digest: str) -> None:
    """拒绝单架构、缺失、重复和额外平台，只豁免明确标记的构建证明。"""
    if f"sha256:{hashlib.sha256(raw).hexdigest()}" != digest:
        raise ValueError(f"{reference} 索引内容与声明摘要不符")
    index = json.loads(raw)
    if not isinstance(index, dict) or index.get("schemaVersion") != 2 or index.get("mediaType") not in INDEX_TYPES:
        raise ValueError(f"{reference} 不是多架构镜像索引")
    manifests = index.get("manifests")
    if not isinstance(manifests, list):
        raise ValueError(f"{reference} 缺少平台列表")
    platforms = {}
    for item in manifests:
        if not isinstance(item, dict) or item.get("mediaType") not in MANIFEST_TYPES:
            raise ValueError(f"{reference} 的平台描述无效")
        platform = item.get("platform")
        if not isinstance(platform, dict):
            raise ValueError(f"{reference} 的平台字段无效")
        key = f"{platform.get('os')}/{platform.get('architecture')}"
        annotations = item.get("annotations", {})
        if not isinstance(annotations, dict):
            raise ValueError(f"{reference} 的平台注解无效")
        if key == "unknown/unknown" and annotations.get("vnd.docker.reference.type") == "attestation-manifest":
            continue
        child = item.get("digest")
        if not isinstance(child, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", child):
            raise ValueError(f"{reference} 的 {key} 摘要无效")
        if key in platforms or child in platforms.values():
            raise ValueError(f"{reference} 平台或子清单重复 {key}")
        platforms[key] = child
    if set(platforms) != {"linux/amd64", "linux/arm64"}:
        raise ValueError(f"{reference} 需要 linux/amd64 和 linux/arm64，实际为 {sorted(platforms)}")


def verify_images(version: str, *, with_latest: bool) -> None:
    """先验收版本镜像。设置 latest 后必须再次检查两个标签的远端摘要。"""
    for role in ROLES:
        repository = f"docker.io/xigexb/xigexb-tunnel{role[0]}"
        reference = f"{repository}:{version}"
        digest = _digest(reference)
        raw = _regctl("manifest", "get", f"{repository}@{digest}", "--format", "raw-body")
        _check_index(reference, raw, digest)
        if with_latest and _digest(f"{repository}:latest") != digest:
            raise ValueError(f"{repository}:latest 与 {version} 的摘要不一致")
        status = "latest 摘要一致" if with_latest else "未检查 latest"
        print(f"{reference} linux/amd64 linux/arm64 {digest} {status}")
