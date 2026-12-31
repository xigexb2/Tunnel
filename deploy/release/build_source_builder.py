"""构建并发布统一源码构建镜像，镜像只允许进入私有仓库。"""

from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path
from urllib.parse import urlparse


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REGISTRY = "mirrors.sweetsbyte.com/docker-public-local"
DEFAULT_NAMESPACE = "xigexb"
DEFAULT_TAG = "source-rust1.101.0-node26.15-pnpm12.31-zig0.17.1"
PROXY_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
FORBIDDEN_REGISTRIES = {"docker.io", "index.docker.io", "registry-1.docker.io"}


def path_context(value: str) -> Path:
    """校验独立的构建上下文，拒绝仓库内临时目录和不存在的路径。"""
    path = Path(value).expanduser().resolve()
    if not path.is_dir():
        raise argparse.ArgumentTypeError(f"构建上下文不存在：{path}")
    if ROOT in path.parents or path == ROOT:
        raise argparse.ArgumentTypeError("构建上下文必须位于仓库外的独立目录")
    return path


def jobs_value(value: str) -> int:
    """限制 libxml2 构建并发，避免镜像制备占满宿主机。"""
    try:
        jobs = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("--jobs 必须是正整数") from error
    if not 1 <= jobs <= 30:
        raise argparse.ArgumentTypeError("--jobs 必须在 1 到 30 之间")
    return jobs


def parse_args() -> argparse.Namespace:
    """解析私服地址、SDK 上下文和构建资源参数。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", default=os.getenv("TUNNEL_SOURCE_BUILDER_REGISTRY", DEFAULT_REGISTRY))
    parser.add_argument("--namespace", default=os.getenv("TUNNEL_IMAGE_NAMESPACE", DEFAULT_NAMESPACE))
    parser.add_argument("--tag", default=os.getenv("TUNNEL_SOURCE_BUILDER_TAG", DEFAULT_TAG))
    parser.add_argument("--windows-sdk", required=True, type=path_context,
                        help="包含 x86_64/xwin 和 aarch64/xwin 的独立 Windows SDK 缓存目录")
    parser.add_argument("--macos-sdk", required=True, type=path_context,
                        help="已获授权的 macOS SDK 27.3 根目录")
    parser.add_argument("--builder", default=os.getenv("TUNNEL_BUILDX_BUILDER", ""))
    parser.add_argument("--jobs", type=jobs_value, default=2, help="镜像内 C/C++ 并发数，默认 2")
    parser.add_argument("--push", action="store_true", help="推送到私服，默认只加载到本地")
    parser.add_argument("--dry-run", action="store_true", help="只打印构建参数，不启动 Buildx")
    return parser.parse_args()


def validate_registry(registry: str, namespace: str, tag: str) -> None:
    """拒绝 Docker Hub 和不安全的镜像路径。"""
    if "://" in registry or not registry or registry.split("/", 1)[0].lower() in FORBIDDEN_REGISTRIES:
        raise SystemExit("源码构建镜像必须发布到私服，禁止使用 Docker Hub")
    if not all(value and ".." not in value for value in (registry, namespace, tag)):
        raise SystemExit("镜像仓库、命名空间和标签不能为空或包含路径穿越")


def local_credentials(registry: str) -> tuple[str, str] | None:
    """只读取明确命名的私服凭据，绝不把 SMTP 字段当作镜像凭据。"""
    env_file = ROOT / ".local"
    if not env_file.is_file():
        return None
    values: dict[str, str] = {}
    for raw in env_file.read_text(encoding="utf-8").splitlines():
        key, separator, value = raw.partition("=")
        if separator and key.strip() in {"TUNNEL_REGISTRY_USERNAME", "TUNNEL_REGISTRY_PASSWORD", "TUNNEL_REGISTRY_URL"}:
            values[key.strip()] = value.strip().strip('"').strip("'")
    if not values:
        return None
    if set(values) != {"TUNNEL_REGISTRY_USERNAME", "TUNNEL_REGISTRY_PASSWORD", "TUNNEL_REGISTRY_URL"}:
        raise SystemExit(".local 中的私服凭据必须同时包含 TUNNEL_REGISTRY_URL、TUNNEL_REGISTRY_USERNAME 和 TUNNEL_REGISTRY_PASSWORD")
    configured = urlparse(values["TUNNEL_REGISTRY_URL"]).hostname
    expected = registry.split("/", 1)[0].lower()
    if configured is None or configured.lower() != expected:
        raise SystemExit(".local 私服地址与 --registry 不一致")
    return values["TUNNEL_REGISTRY_USERNAME"], values["TUNNEL_REGISTRY_PASSWORD"]


def login_if_configured(registry: str) -> None:
    """通过标准输入调用 Docker 登录，密码不进入命令行、日志或镜像层。"""
    credentials = local_credentials(registry)
    if credentials is None:
        return
    username, password = credentials
    host = registry.split("/", 1)[0]
    subprocess.run(
        ["docker", "login", host, "--username", username, "--password-stdin"],
        input=password + "\n", text=True, cwd=ROOT, check=True,
    )


def build_command(args: argparse.Namespace) -> list[str]:
    """构造固定 Linux AMD64 构建容器命令，目标程序由 Rust 和 Zig 交叉编译。"""
    image = f"{args.registry.rstrip('/')}/{args.namespace}/xigexb-tunnel-source-builder:{args.tag}"
    command = ["docker", "buildx", "build", "--file", "deploy/build/Dockerfile.source-builder",
               "--target", "source-builder-all", "--platform", "linux/amd64",
               "--build-context", f"windows-sdk={args.windows_sdk}",
               "--build-context", f"macos-sdk={args.macos_sdk}",
               "--build-arg", f"LIBXML2_BUILD_JOBS={args.jobs}", "--tag", image]
    if args.builder:
        command[3:3] = ["--builder", args.builder]
    for name in PROXY_NAMES:
        if os.environ.get(name):
            command.extend(("--build-arg", name))
    command.append("--push" if args.push else "--load")
    command.append(".")
    return command


def main() -> int:
    """构建私服源码构建镜像并返回 Buildx 状态。"""
    args = parse_args()
    validate_registry(args.registry, args.namespace, args.tag)
    command = build_command(args)
    if args.dry_run:
        print(" ".join(command))
        return 0
    if args.push:
        login_if_configured(args.registry)
    try:
        subprocess.run(command, cwd=ROOT, check=True)
    except FileNotFoundError as error:
        raise SystemExit("未找到 docker，请安装 Docker Desktop 或 Docker Engine") from error
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
