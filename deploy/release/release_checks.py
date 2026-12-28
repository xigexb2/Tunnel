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


ROLES = ("server", "client")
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
    """macOS 仅分发客户端，Linux 与 Windows 同时分发两种角色。"""
    return ("client",) if system == "macos" else ROLES


def native_name(version: str, system: str, arch: str, role: str) -> str:
    """将正式版本、平台和角色转成唯一归档文件名。"""
    extension = "zip" if system == "windows" else "tar.gz"
    return f"xigexb-tunnel-{version}-{system}-{arch}-{role}.{extension}"


def check_machine(stream: BinaryIO, system: str, arch: str, name: str) -> None:
    """读取可执行文件头，交叉构建也必须检查真实的目标架构。"""
    header = stream.read(64)
    machine = None
    if len(header) != 64:
        raise ValueError(f"{name} 可执行文件头不完整")
    if system == "linux" and header.startswith(b"\x7fELF\x02\x01"):
        machine = struct.unpack_from("<H", header, 18)[0]
    elif system == "macos" and header.startswith(b"\xcf\xfa\xed\xfe"):
        machine = struct.unpack_from("<I", header, 4)[0]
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
                f"{role}.yml": root / "deploy" / f"{role}.yml",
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
    print(f"程序包 10，部署包 1，来源记录 7，校验文件 {target}")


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
