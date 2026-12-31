"""启动预制源码构建容器，宿主机只负责挂载源码和输出目录。"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
from pathlib import Path
from urllib.parse import urlparse


PROXY_ENV = (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
)
DEFAULT_IMAGE = os.environ.get(
    "TUNNEL_SOURCE_BUILDER_IMAGE",
    "mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-rust1.101.0-node26.15-pnpm12.31-zig0.17.1",
)
SYSTEMS = ("linux", "windows", "macos")
ARCHITECTURES = ("amd64", "arm64")
REGISTRY_KEYS = {"TUNNEL_REGISTRY_URL", "TUNNEL_REGISTRY_USERNAME", "TUNNEL_REGISTRY_PASSWORD"}


def existing_directory(value: str) -> Path:
    """校验本地源码目录，避免把文件或不存在的路径交给 Docker。"""
    path = Path(value).expanduser().resolve()
    if not path.is_dir():
        raise argparse.ArgumentTypeError(f"源码目录不存在：{path}")
    return path


def output_directory(value: str) -> Path:
    """创建并返回输出目录，输出目录必须是宿主机目录。"""
    path = Path(value).expanduser().resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


def checked_jobs(value: str) -> int:
    """限制容器 CPU 数，默认值由命令行参数设置为 2。"""
    try:
        jobs = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("--jobs 必须是正整数") from error
    if not 1 <= jobs <= 30:
        raise argparse.ArgumentTypeError("--jobs 必须在 1 到 30 之间")
    return jobs


def parser() -> argparse.ArgumentParser:
    """定义源码来源、构建目标、输出目录和资源参数。"""
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--image", default=DEFAULT_IMAGE, help="私服源码构建镜像")
    result.add_argument("--tag", help="GitHub 仓库中的 Git 标签")
    result.add_argument("--source", type=existing_directory, help="本地源码目录，本地源码优先")
    result.add_argument(
        "--repository", default="https://github.com/xigexb2/Tunnel.git",
        help="GitHub 仓库地址，未提供 --source 时使用",
    )
    result.add_argument("--os", choices=SYSTEMS, help="单独构建一个系统，省略时构建全部系统")
    result.add_argument("--arch", choices=ARCHITECTURES, help="单独构建一个架构，省略时构建全部架构")
    result.add_argument("--output", required=True, type=output_directory, help="构建产物输出目录")
    result.add_argument("--jobs", type=checked_jobs, default=2, help="容器 CPU 数，默认 2")
    result.add_argument("--host-network", action="store_true", help="使用宿主网络访问回环代理")
    result.add_argument("--dry-run", action="store_true", help="只打印 docker run，不启动容器")
    return result


def validate(args: argparse.Namespace) -> None:
    """校验来源和仓库参数，避免构建容器启动后才发现输入无效。"""
    if args.source is None and not args.tag:
        raise SystemExit("必须提供 --source 或 --tag，二者同时提供时优先使用 --source")
    if (args.os is None) != (args.arch is None):
        raise SystemExit("--os 和 --arch 必须同时提供，均省略时构建六个目标")
    if args.source is None and not safe_git_ref(args.tag or ""):
        raise SystemExit("--tag 必须是安全的 Git 标签，例如 v0.0.10 或 release/2026.12")
    if not re.fullmatch(r"https://[^\s]+\.git", args.repository):
        raise SystemExit("--repository 必须是 HTTPS Git 仓库地址")


def safe_git_ref(value: str) -> bool:
    """限制 Git 标签字符，避免 shell 注入和 Git 特殊引用语义。"""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/+\-]{0,127}", value):
        return False
    return all((
        ".." not in value, "@{" not in value, "//" not in value,
        not value.endswith((".", "/")), not value.startswith(("-", ".")),
    ))


def container_command(args: argparse.Namespace) -> list[str]:
    """构造资源有界、来源明确且只挂载必要目录的 Docker 命令。"""
    command = [
        "docker", "run", "--rm", "-i", "--cpus", str(args.jobs),
        "--workdir", "/workspace", "--env", f"BUILD_JOBS={args.jobs}",
        "--env", f"BUILD_TARGETS={target_list(args)}",
        "--mount", f"type=bind,source={args.output},target=/output",
    ]
    if args.host_network:
        command.extend(("--network", "host"))
    if args.source is not None:
        command.extend((
            "--mount", f"type=bind,source={args.source},target=/src-input,readonly",
            "--env", "SOURCE_MODE=local",
        ))
    else:
        command.extend((
            "--env", "SOURCE_MODE=github", "--env", f"GIT_REPOSITORY={args.repository}",
            "--env", f"GIT_REF={args.tag}",
        ))
    for name in PROXY_ENV:
        if os.environ.get(name):
            # 只传环境变量名，让 Docker 从宿主环境读取值，命令行不展开代理凭据。
            command.extend(("--env", name))
    command.extend((args.image, "/opt/tunnel/bin/source-build"))
    return command


def target_list(args: argparse.Namespace) -> str:
    """生成默认六目标清单，显式目标只启动一个构建组合。"""
    if args.os and args.arch:
        return f"{args.os}/{args.arch}"
    return ",".join(f"{system}/{arch}" for system in SYSTEMS for arch in ARCHITECTURES)


def login_from_local(image: str) -> None:
    """使用明确命名的私服凭据登录，绝不读取 SMTP 配置或打印密码。"""
    env_file = Path(__file__).resolve().parents[2] / ".local"
    if not env_file.is_file():
        return
    values: dict[str, str] = {}
    for raw in env_file.read_text(encoding="utf-8").splitlines():
        key, separator, value = raw.partition("=")
        if separator and key.strip() in REGISTRY_KEYS:
            values[key.strip()] = value.strip().strip('"').strip("'")
    if not values:
        return
    if set(values) != REGISTRY_KEYS:
        raise SystemExit(".local 中的私服凭据必须同时包含 TUNNEL_REGISTRY_URL、TUNNEL_REGISTRY_USERNAME 和 TUNNEL_REGISTRY_PASSWORD")
    host = image.split("/", 1)[0].lower()
    configured = urlparse(values["TUNNEL_REGISTRY_URL"]).hostname
    if configured is None or configured.lower() != host:
        raise SystemExit(".local 私服地址与源码构建镜像地址不一致")
    subprocess.run(
        ["docker", "login", host, "--username", values["TUNNEL_REGISTRY_USERNAME"], "--password-stdin"],
        input=values["TUNNEL_REGISTRY_PASSWORD"] + "\n", text=True, check=True,
    )


def main() -> int:
    """启动一次源码构建容器并将退出码传回宿主机。"""
    args = parser().parse_args()
    validate(args)
    command = container_command(args)
    if args.dry_run:
        print(subprocess.list2cmdline(command) if os.name == "nt" else shlex.join(command))
        return 0
    try:
        login_from_local(args.image)
        subprocess.run(command, check=True)
    except FileNotFoundError as error:
        raise SystemExit("未找到 docker，请安装 Docker Desktop 或 Docker Engine") from error
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"源码构建容器失败，退出码 {error.returncode}") from error
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
