"""验证 Endpoint 是否纳入源码、原生包、镜像和 Compose 构建矩阵。"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TARGETS = {
    ("linux", "amd64"): ("x86_64-unknown-linux-musl", "linux/amd64"),
    ("linux", "arm64"): ("aarch64-unknown-linux-musl", "linux/amd64"),
    ("windows", "amd64"): ("x86_64-pc-windows-msvc", "linux/amd64"),
    ("windows", "arm64"): ("aarch64-pc-windows-msvc", "linux/amd64"),
    ("macos", "amd64"): ("x86_64-apple-darwin", "linux/amd64"),
    ("macos", "arm64"): ("aarch64-apple-darwin", "linux/amd64"),
}


def text(path: str) -> str:
    """读取仓库内的 UTF-8 文本。"""
    return (ROOT / path).read_text(encoding="utf-8")


def require(path: str, fragment: str) -> None:
    """确认构建入口包含必须的 Endpoint 片段。"""
    if fragment not in text(path):
        raise RuntimeError(f"{path} 缺少构建片段 {fragment!r}")


def static_checks() -> None:
    """检查源码构建、归档校验、镜像和 Compose 的静态接入。"""
    source = "deploy/build/source-builder-entrypoint.sh"
    for fragment in (
        "roles=${BUILD_ROLES:-server,client,endpoint}",
        "endpoint) build_endpoint=1",
        "build_role endpoint",
        "linux/amd64",
        "linux/arm64",
        "windows/amd64",
        "windows/arm64",
        "macos/amd64",
        "macos/arm64",
    ):
        require(source, fragment)

    for path in ("deploy/Dockerfile", "deploy/Dockerfile.runtime"):
        for fragment in (
            "AS endpoint-build" if path == "deploy/Dockerfile" else "FROM runtime AS endpoint",
            "package endpoint" if path == "deploy/Dockerfile" else "COPY --chmod=0755 endpoint /app/endpoint",
            "FROM runtime AS endpoint",
            "deploy/endpoint/app.yml",
        ):
            require(path, fragment)

    # Endpoint 入口执行 WAF，必须从带目标架构 libxml2 的服务端工具链构建，
    # 同时强制静态链接，避免 scratch 运行镜像缺少动态库。
    require("deploy/Dockerfile", "FROM server-toolchain AS endpoint-build")
    require("deploy/Dockerfile", "export TUNNEL_LIBXML2_LIB_DIR=/usr/lib")
    require("deploy/release/builder_targets.py", 'image_role = "server" if role == "endpoint" else role')
    require("deploy/release/build_native.py", 'export TUNNEL_LIBXML2_LIB_DIR={libxml2}')

    require("deploy/Dockerfile", "SERVER_ARM64_BUILDER_IMAGE")
    require("deploy/Dockerfile", "rustup target add aarch64-unknown-linux-musl")
    require("deploy/Dockerfile", "aarch64-musl-linker.py")
    require("deploy/Dockerfile", "install -d /usr/lib/pkgconfig")
    require("deploy/build/aarch64-musl-linker.py", 'os.execvp("zig"')
    require("deploy/Dockerfile.dockerignore", "!deploy/build/aarch64-musl-linker.py")

    require("deploy/release/release_checks.py", "ROLES = (\"server\", \"client\", \"endpoint\")")
    require("deploy/release/release_checks.py", "def native_template(root: Path, role: str) -> Path:")
    require("deploy/release/package.py", "for role in checks.ROLES")
    require("deploy/release/package.py", "checks.native_template(ROOT, role)")
    require("deploy/endpoint/docker-compose.yml", "xigexb/xigexb-tunnela:latest")
    require("deploy/endpoint/docker-compose.yml", "TUNNEL_ENDPOINT_KEY")
    require("deploy/endpoint/docker-compose.yml", "TUNNEL_ENDPOINT_ROOT")


def preview(arguments: list[str]) -> str:
    """执行不启动容器的构建预览，验证命令组合和目标架构。"""
    revision = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=30,
    ).strip()
    environment = os.environ.copy()
    environment["RELEASE_REVISION"] = revision
    result = subprocess.run(
        [sys.executable, *arguments], cwd=ROOT, env=environment,
        check=True, capture_output=True, text=True, timeout=180,
    )
    return result.stdout


def dry_run_checks() -> None:
    """逐一预览六个系统架构，确认 Endpoint 使用真实目标且不启用 QEMU。"""
    for (system, arch), (target, platform) in TARGETS.items():
        output = preview([
            "deploy/release/build_native.py", "--os", system, "--arch", arch,
            "--jobs", "1", "--dry-run",
        ])
        expected = f"cargo build --release --locked -p endpoint --target {target}"
        if system == "windows":
            expected = f"cargo xwin build --release --locked -p endpoint --target {target}"
        if expected not in output:
            raise RuntimeError(f"{system}/{arch} 未生成 Endpoint 目标构建命令")
        if f"--platform {platform}" not in output:
            raise RuntimeError(f"{system}/{arch} 未固定构建容器平台 {platform}")
        if "qemu" in output.lower():
            raise RuntimeError(f"{system}/{arch} 构建预览出现 QEMU")

    compose = preview(["deploy/release/package.py", "--dry-run", "compose"])
    if "deploy/release/package.py compose" not in compose:
        raise RuntimeError("Compose 打包预览未生成")


def main() -> None:
    """运行 Endpoint 构建矩阵的静态检查和容器预览。"""
    static_checks()
    dry_run_checks()
    print("Endpoint 构建矩阵验证通过：源码、六个平台原生包、三类镜像和 Compose")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Endpoint 构建矩阵验证失败：{error}") from error
