#!/usr/bin/env python3
"""在内置工具链中核对 Apple SDK，制备镜像时另做离线链接验证。"""

import argparse
import json
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path


ROOT = Path("/opt/macos-sdk")
VERSION = "27.3"
TARGETS = {"x86_64-apple-darwin": 0x01000007, "aarch64-apple-darwin": 0x0100000C}
SDK_FILES = ("SDKSettings.json", "usr/lib/libSystem.tbd", "usr/include/stdlib.h", "usr/include/stdio.h")


def check_sdk() -> str:
    """普通编译仅检查固定路径、关键文件和目标声明，避免逐次遍历整个 SDK。"""
    if os.environ.get("SDKROOT") != str(ROOT) or ROOT.resolve(strict=True) != ROOT or ROOT.is_mount():
        raise ValueError("必须使用构建镜像内置的 /opt/macos-sdk")
    target = Path("/etc/tunnel-rust-target").read_text(encoding="utf-8").strip()
    if target not in TARGETS:
        raise ValueError("不支持的 macOS Rust 目标")
    for name in SDK_FILES:
        path = (ROOT / name).resolve(strict=True)
        if not path.is_relative_to(ROOT) or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"macOS SDK 关键文件无效：{name}")
    settings = json.loads((ROOT / "SDKSettings.json").read_bytes())
    if not isinstance(settings, dict) or settings.get("Version") != VERSION or (
        settings.get("CanonicalName") != f"macosx{VERSION}"
    ):
        raise ValueError(f"需要 macOS SDK {VERSION}")
    targets = settings.get("SupportedTargets")
    mac = targets.get("macosx") if isinstance(targets, dict) else None
    arches = mac.get("Archs") if isinstance(mac, dict) else None
    if not isinstance(arches, list) or not all(arch in arches for arch in ("arm64", "x86_64")):
        raise ValueError("macOS SDK 必须同时支持 arm64 和 x86_64")
    return target


def check_tree() -> None:
    """限制 SDK 上下文内容，防止误将无关目录或指向镜像其他位置的链接一同发布。"""
    allowed = {"System", "usr", "SDKSettings.plist", "SDKSettings.json", "Entitlements.plist"}
    if any(path.name not in allowed for path in ROOT.iterdir()):
        raise ValueError("SDK 根目录包含额外文件，请使用独立的 SDK 目录")
    for path in ROOT.rglob("*"):
        if path.name in {".local", ".git"}:
            raise ValueError("SDK 中包含无关的本地配置或代码仓库")
        if path.is_symlink() and (path.readlink().is_absolute() or not path.resolve().is_relative_to(ROOT)):
            raise ValueError(f"越界的 SDK 符号链接：{path}")


def probe(target: str) -> None:
    """离线编译并链接最小 Rust 程序，核对 Mach-O 架构与实际使用的 SDK。"""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        subprocess.run(["cargo", "new", "--quiet", "--vcs", "none", "probe"], cwd=root, check=True)
        work = root / "probe"
        subprocess.run(["cargo", "build", "--offline", "--release", "--target", target], cwd=work, check=True)
        binary = work / "target" / target / "release/probe"
        with binary.open("rb") as stream:
            if stream.read(8) != struct.pack("<II", 0xFEEDFACF, TARGETS[target]):
                raise ValueError(f"未生成预期的 Mach-O 目标：{target}")
        headers = subprocess.check_output(["llvm-objdump", "--macho", "--private-headers", binary], text=True)
        if not re.search(rf"^\s*sdk\s+{re.escape(VERSION)}(?:\.0)?$", headers, re.MULTILINE):
            raise ValueError(f"链接器未使用 macOS SDK {VERSION}")
        print(f"{target} 已使用内置 macOS SDK {VERSION} 完成离线链接")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", action="store_true", help="检查 SDK 树并实际执行离线链接")
    try:
        rust_target = check_sdk()
        if parser.parse_args().probe:
            check_tree()
            probe(rust_target)
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"macOS 构建工具链校验失败：{error}") from error
