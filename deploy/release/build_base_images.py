"""构建、校验和推送 Tunnel 的预制构建基础镜像。"""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PULL_REGISTRY = "mirrors.sweetsbyte.com/docker"
DEFAULT_PUSH_REGISTRY = "mirrors.sweetsbyte.com/docker-public-local"
DEFAULT_NAMESPACE = "xigexb"
DEFAULT_LIBXML2_VERSION = "2.14.6"
DEFAULT_LIBXML2_SHA256 = "7ce458a0affeb83f0b55f1f4f9e0e55735dbfc1a9de124ee86fb4a66b597203a"


@dataclass(frozen=True)
class BaseImage:
    """描述一个独立职责的预制构建镜像。"""

    name: str
    dockerfile: str
    tag: str
    description: str


IMAGES = (
    BaseImage(
        "console",
        "deploy/build/Dockerfile.console-builder",
        "node24-pnpm12.23.0",
        "管理台 Node.js 和 pnpm 构建环境",
    ),
    BaseImage(
        "client",
        "deploy/build/Dockerfile.client-builder",
        "rust1.100.1-alpine3.23",
        "客户端 Rust 和原生依赖构建环境",
    ),
    BaseImage(
        "server",
        "deploy/build/Dockerfile.server-builder",
        "rust1.100.1-alpine3.23-libxml2.2.14.6",
        "服务端 Rust、WAF 和 libxml2 构建环境",
    ),
)


def image_reference(registry: str, namespace: str, image: BaseImage, suffix: str) -> str:
    """组合不含凭据的镜像引用。"""
    repository = f"{namespace}/xigexb-tunnel-build-{image.name}"
    if registry in ("", "docker.io"):
        repository = f"docker.io/{repository}"
    else:
        repository = f"{registry.rstrip('/')}/{repository}"
    return f"{repository}:{image.tag}{suffix}"


def command_text(command: list[str]) -> str:
    """使用 shell 安全格式显示待执行命令。"""
    return shlex.join(command)


def run(command: list[str], dry_run: bool) -> None:
    """执行外部命令或在 dry-run 模式下仅打印命令。"""
    print(f"$ {command_text(command)}")
    if not dry_run:
        subprocess.run(command, cwd=ROOT, check=True)


def check_tools(dry_run: bool) -> None:
    """检查 Docker 和 Buildx 可用性，不探测或输出登录凭据。"""
    if dry_run:
        return
    run(["docker", "version", "--format", "{{.Server.Version}}"], False)
    run(["docker", "buildx", "version"], False)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "build", "verify"))
    parser.add_argument("--image", choices=("all", "console", "client", "server"), default="all")
    parser.add_argument("--registry", default=os.environ.get("TUNNEL_IMAGE_REGISTRY", ""), help=argparse.SUPPRESS)
    parser.add_argument(
        "--pull-registry",
        default=os.environ.get("TUNNEL_PULL_REGISTRY", DEFAULT_PULL_REGISTRY),
        help="基础镜像拉取仓库",
    )
    parser.add_argument(
        "--push-registry",
        default=os.environ.get("TUNNEL_PUSH_REGISTRY", DEFAULT_PUSH_REGISTRY),
        help=argparse.SUPPRESS,
    )
    parser.add_argument("--namespace", default=os.environ.get("TUNNEL_IMAGE_NAMESPACE", DEFAULT_NAMESPACE))
    parser.add_argument("--builder", default=os.environ.get("TUNNEL_BUILDX_BUILDER", ""))
    parser.add_argument("--platform", default=os.environ.get("TUNNEL_BUILD_PLATFORMS", "linux/amd64"))
    parser.add_argument("--tag-suffix", default=os.environ.get("TUNNEL_BASE_TAG_SUFFIX", ""))
    parser.add_argument("--libxml2-version", default=DEFAULT_LIBXML2_VERSION)
    parser.add_argument("--libxml2-sha256", default=DEFAULT_LIBXML2_SHA256)
    parser.add_argument("--push", action="store_true", help="构建完成后推送镜像")
    parser.add_argument("--pull", action="store_true", help="构建前拉取基础镜像更新")
    parser.add_argument("--dry-run", action="store_true", help="只打印命令，不执行 Docker")
    return parser.parse_args()


def selected_images(name: str) -> tuple[BaseImage, ...]:
    if name == "all":
        return IMAGES
    return tuple(image for image in IMAGES if image.name == name)


def selected_registry(args: argparse.Namespace, pushing: bool) -> str:
    """选择构建或校验所用的仓库地址。"""
    if args.registry:
        return args.registry
    return args.push_registry if pushing else args.pull_registry


def build_command(args: argparse.Namespace, image: BaseImage) -> list[str]:
    reference = image_reference(selected_registry(args, args.push), args.namespace, image, args.tag_suffix)
    command = ["docker", "buildx", "build"]
    if args.builder:
        command.extend(["--builder", args.builder])
    command.extend(["--file", image.dockerfile, "--platform", args.platform, "--tag", reference])
    if args.pull:
        command.append("--pull")
    if args.push:
        command.append("--push")
    elif "," not in args.platform:
        command.append("--load")
    else:
        command.append("--output=type=oci,dest=.ignore/release-output/" + image.name + "-builder.oci")
    if image.name == "server":
        command.extend(
            [
                "--build-arg",
                f"LIBXML2_VERSION={args.libxml2_version}",
                "--build-arg",
                f"LIBXML2_SHA256={args.libxml2_sha256}",
            ]
        )
    command.append(".")
    return command


def verify_command(args: argparse.Namespace, image: BaseImage) -> list[str]:
    """生成只读的远端镜像清单检查命令。"""
    reference = image_reference(selected_registry(args, False), args.namespace, image, args.tag_suffix)
    return ["docker", "buildx", "imagetools", "inspect", reference]


def main() -> None:
    args = parse_args()
    images = selected_images(args.image)
    if not images:
        raise SystemExit(f"未知基础镜像：{args.image}")
    if args.command == "plan":
        for image in images:
            reference = image_reference(selected_registry(args, False), args.namespace, image, args.tag_suffix)
            print(f"{image.name}\t{reference}\t{image.dockerfile}\t{image.description}")
        return

    check_tools(args.dry_run)
    if args.command == "build":
        if not args.dry_run:
            (ROOT / ".ignore" / "release-output").mkdir(parents=True, exist_ok=True)
        for image in images:
            run(build_command(args, image), args.dry_run)
        return

    for image in images:
        run(verify_command(args, image), args.dry_run)


if __name__ == "__main__":
    main()
