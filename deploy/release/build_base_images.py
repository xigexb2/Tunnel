"""构建、校验和发布 Tunnel 预制镜像，将 latest 更新留给独立的晋升步骤。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

if __package__:
    from . import builder_targets as targets
    from . import release_checks as checks
else:
    import builder_targets as targets
    import release_checks as checks


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ".ignore/release-output"
REGCTL = os.environ.get("REGCTL", "regctl")
Builder = targets.Builder
ALL_IMAGES = targets.BASE_IMAGES + targets.NATIVE_IMAGES
GROUPS = {
    "base": targets.BASE_IMAGES,
    "native": targets.NATIVE_IMAGES,
    "macos": tuple(image for image in ALL_IMAGES if image.os_name == "macos"),
    "windows": tuple(image for image in ALL_IMAGES if image.os_name == "windows"),
    "all": ALL_IMAGES,
}


def parse_args() -> argparse.Namespace:
    """校验发布参数，任何写操作之前先检查完整的目标集合。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "build", "verify", "lock", "promote"))
    names = tuple(image.name for image in GROUPS["all"])
    parser.add_argument("--image", choices=(*GROUPS, *names), default="all")
    parser.add_argument("--registry", default=os.getenv("TUNNEL_IMAGE_REGISTRY", ""), help="统一指定读写地址，优先于单独配置")
    parser.add_argument("--pull-registry", default=os.getenv("TUNNEL_PULL_REGISTRY", targets.DEFAULT_PULL_REGISTRY))
    parser.add_argument("--push-registry", default=os.getenv("TUNNEL_PUSH_REGISTRY", targets.DEFAULT_PUSH_REGISTRY))
    parser.add_argument("--namespace", default=os.getenv("TUNNEL_IMAGE_NAMESPACE", targets.DEFAULT_NAMESPACE))
    parser.add_argument("--builder", default=os.getenv("TUNNEL_BUILDX_BUILDER", ""))
    parser.add_argument("--platform", default=os.getenv("TUNNEL_BUILD_PLATFORMS", ""), help="仅用于通用镜像")
    parser.add_argument("--tag-suffix", default=os.getenv("TUNNEL_BASE_TAG_SUFFIX", ""))
    parser.add_argument("--libxml2-version", default=targets.DEFAULT_LIBXML2_VERSION)
    parser.add_argument("--libxml2-sha256", default=targets.DEFAULT_LIBXML2_SHA256)
    parser.add_argument("--libxml2-build-jobs", type=int, default=8, help="单次编译 libxml2 的最大并发数")
    parser.add_argument("--libxml2-source-dir", default=os.getenv("TUNNEL_LIBXML2_SOURCE_DIR", ""),
                        help="可选的 libxml2.tar.xz 所在目录，传给交叉构建上下文")
    parser.add_argument("--push", action="store_true", help="仅发布构建版本标签")
    parser.add_argument("--pull", action="store_true", help="构建前拉取基础镜像更新")
    parser.add_argument("--with-latest", action="store_true", help="额外检查版本与 latest 的摘要一致")
    parser.add_argument("--dry-run", action="store_true", help="只打印命令，不访问容器引擎或仓库")
    args = parser.parse_args()
    args.locked = targets.read_lock()
    args.images = GROUPS.get(args.image) or tuple(image for image in GROUPS["all"] if image.name == args.image)
    if (args.push or args.pull) and args.command not in ("build", "plan"):
        parser.error("--push 和 --pull 仅适用于 build 或 plan")
    if args.with_latest and args.command != "verify":
        parser.error("--with-latest 仅适用于 verify")
    if args.platform:
        if not any(len(image.platforms) > 1 for image in args.images):
            parser.error("目标专用镜像的运行平台固定，不接受 --platform")
        supplied = args.platform.split(",")
        if sorted(supplied) != sorted(targets.LINUX_PLATFORMS):
            if args.push or args.command != "build" or args.platform not in targets.LINUX_PLATFORMS:
                parser.error("通用镜像发布必须同时包含 linux/amd64 和 linux/arm64")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.libxml2_version):
        parser.error("libxml2 版本必须为三段数字")
    ceiling = int(os.environ.get("TUNNEL_BUILD_JOB_LIMIT", "40"))
    if not 1 <= args.libxml2_build_jobs <= ceiling <= 40:
        parser.error("libxml2 并发数须在 1 到 TUNNEL_BUILD_JOB_LIMIT 之间，上限 40")
    args.libxml2_sha256 = args.libxml2_sha256.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", args.libxml2_sha256):
        parser.error("libxml2 SHA-256 必须是 64 位十六进制字符串")
    default_version = args.libxml2_version == targets.DEFAULT_LIBXML2_VERSION
    if default_version != (args.libxml2_sha256 == targets.DEFAULT_LIBXML2_SHA256):
        parser.error("自定义 libxml2 版本和对应的 SHA-256 必须同时指定")
    for path in (args.registry or args.pull_registry, args.registry or args.push_registry, args.namespace):
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9./:_-]*", path) or "://" in path:
            parser.error("仓库和命名空间应使用不含协议及凭据的镜像路径")
    for image in args.images:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", image.tag(args.libxml2_version) + args.tag_suffix):
            parser.error("镜像标签包含非法字符或长度超限")
    return args


def reference(args: argparse.Namespace, image: Builder, *, write: bool = False) -> str:
    registry = args.registry or (args.push_registry if write else args.pull_registry)
    return image.reference(registry, args.namespace, args.libxml2_version, args.tag_suffix)


def version_key(args: argparse.Namespace, image: Builder) -> str:
    return f"{image.name}:{image.tag(args.libxml2_version)}{args.tag_suffix}"


def local_macos(args: argparse.Namespace, image: Builder) -> bool:
    """本地标签仅用于试构建和对应预览，锁定、校验和晋升使用统一的仓库配置"""
    return image.os_name == "macos" and args.command in ("plan", "build") and not args.push


def destination_ref(args: argparse.Namespace, image: Builder) -> str:
    """预制内置 SDK 的镜像时，未指定推送就只使用本机标签"""
    if local_macos(args, image):
        return image.local_reference(args.libxml2_version, args.tag_suffix)
    return reference(args, image, write=args.push)


def source_reference(args: argparse.Namespace, image: Builder) -> str:
    """已核验依赖固定到锁内摘要，首次构建新版本时才使用对应标签"""
    if local_macos(args, image):
        return image.local_reference(args.libxml2_version, args.tag_suffix)
    ref = reference(args, image)
    locked = args.locked.get(version_key(args, image))
    return f"{ref}@{locked}" if locked else ref


def reuse_published(args: argparse.Namespace, image: Builder) -> bool:
    """仓库中已有的版本只能复用，网络错误和认证失败均不得视为首次发布。"""
    if not args.push or args.dry_run:
        return False
    ref = reference(args, image, write=True)
    expected = args.locked.get(version_key(args, image))
    found = subprocess.run(
        [REGCTL, "image", "digest", ref], capture_output=True, text=True, timeout=90, cwd=ROOT,
    )
    if found.returncode:
        if "[http 404]" not in found.stderr:
            raise ValueError(f"无法确认 {ref} 是否存在，停止推送：{found.stderr.strip()}")
        if expected:
            raise ValueError(f"已锁定的 {ref} 缺失，请按原摘要恢复或使用新版本")
        return False
    actual = found.stdout.strip()
    if not expected or actual != expected:
        raise ValueError(f"{ref} 已存在且未锁定或摘要不符，拒绝覆盖")
    if digest(reference(args, image), False) != expected:
        raise ValueError(f"{ref} 的读写入口摘要不一致")
    print(f"复用 {ref} {expected}", flush=True)
    return True


def run(command: list[str], dry_run: bool, *, capture: bool = False) -> bytes:
    """所有外部命令以参数列表执行，预览模式禁止外部调用。"""
    print(f"$ {shlex.join(command)}", flush=True)
    if dry_run:
        return b""
    if capture:
        return subprocess.check_output(command, cwd=ROOT, timeout=90)
    subprocess.run(command, cwd=ROOT, check=True)
    return b""


def build_command(args: argparse.Namespace, image: Builder) -> list[str]:
    """通用镜像由 Buildx 构建，交叉工具链在 Linux AMD64 上执行。"""
    destination = destination_ref(args, image)
    if image.os_name == "linux" and not image.is_linux_cross:
        source = source_reference(args, Builder(image.role))
        if not args.push:
            destination = f"ocidir://{OUTPUT}/{image.name}-builder:{destination.rsplit(':', 1)[1]}"
        return [REGCTL, "image", "copy", "--platform", image.platforms[0], source, destination]

    # 禁用附带证明，保证单架构专用镜像直接发布为镜像清单。
    command = ["docker", "buildx", "build", "--provenance=false"]
    if args.builder:
        command.extend(["--builder", args.builder])
    platform = ",".join(image.platforms)
    if len(image.platforms) > 1 and args.platform:
        platform = args.platform
    command.extend(["--file", image.dockerfile, "--platform", platform, "--tag", destination])
    if image.is_linux_cross:
        command.extend(["--target", f"cross-{image.role}"])
    command.extend(targets.network_options(buildx=True))
    # 本地 macOS 服务端必须继承刚加载的同架构客户端，禁止强制重新拉取。
    if args.pull and not (local_macos(args, image) and image.role == "server"):
        command.append("--pull")
    if args.push:
        command.append("--push")
    elif "," not in platform:
        command.append("--load")
    else:
        command.append(f"--output=type=oci,dest={OUTPUT}/{image.name}-builder.oci")
    build_args = {}
    if image.os_name == "macos" and image.role == "client":
        sdk = targets.macos_sdk(preview=args.dry_run or args.command == "plan")
        command.extend(["--build-context", f"macos-sdk={sdk}"])
    if image.role == "server" and (image.is_linux_cross or image.os_name in targets.CROSS_TAGS) \
            and args.libxml2_source_dir:
        source = Path(args.libxml2_source_dir).resolve()
        if not source.is_dir() or not (source / "libxml2.tar.xz").is_file():
            raise ValueError("--libxml2-source-dir 必须包含 libxml2.tar.xz")
        command.extend(["--build-context", f"libxml2-download={source}"])
    if image.os_name == "macos" and image.role == "server":
        build_args = {
            "TARGET_CPU": image.arch,
            "BASE_IMAGE": source_reference(args, Builder("client", "macos", image.arch)),
        }
    elif image.os_name in targets.CROSS_TAGS or image.is_linux_cross:
        build_args = {
            "TARGET_OS": image.os_name,
            "TARGET_CPU": image.arch,
            "ROLE": image.role,
            "BASE_IMAGE": source_reference(args, Builder("client")),
        }
    elif image.role == "server":
        build_args["RUST_IMAGE"] = source_reference(args, Builder("client"))
    # 各平台单独构建目标静态库，禁止跨系统复用 Linux 服务端静态库。
    if image.role == "server":
        build_args.update({
            "LIBXML2_VERSION": args.libxml2_version,
            "LIBXML2_SHA256": args.libxml2_sha256,
            "LIBXML2_BUILD_JOBS": str(args.libxml2_build_jobs),
        })
    for key, value in build_args.items():
        command.extend(["--build-arg", f"{key}={value}"])
    return [*command, "deploy/build"]


def digest(ref: str, dry_run: bool) -> str:
    """版本与 latest 均解析顶层摘要，避免误取本机架构的子镜像。"""
    result = run([REGCTL, "image", "digest", ref], dry_run, capture=True)
    if dry_run:
        return "sha256:<verified-digest>"
    value = result.decode("ascii").strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise ValueError(f"{ref} 返回的镜像摘要无效")
    return value


def check_single(image: Builder, raw: bytes, actual: str) -> str:
    """Buildx 可附带构建证明，但专用仓库只能包含一个可运行平台。"""
    if f"sha256:{hashlib.sha256(raw).hexdigest()}" != actual:
        raise ValueError(f"{image.name} 清单内容与摘要不符")
    manifest = json.loads(raw)
    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != 2:
        raise ValueError(f"{image.name} 清单格式无效")
    if manifest.get("mediaType") in checks.MANIFEST_TYPES:
        return actual
    if manifest.get("mediaType") not in checks.INDEX_TYPES or not isinstance(manifest.get("manifests"), list):
        raise ValueError(f"{image.name} 不是受支持的单镜像或索引")
    runnable = []
    for item in manifest["manifests"]:
        if not isinstance(item, dict) or item.get("mediaType") not in checks.MANIFEST_TYPES:
            raise ValueError(f"{image.name} 子清单格式无效")
        platform = item.get("platform", {})
        annotations = item.get("annotations", {})
        if not isinstance(platform, dict) or not isinstance(annotations, dict):
            raise ValueError(f"{image.name} 子清单平台或注解格式无效")
        kind = annotations.get("vnd.docker.reference.type")
        key = f"{platform.get('os')}/{platform.get('architecture')}"
        if key != "unknown/unknown" or kind != "attestation-manifest":
            child = item.get("digest")
            if not isinstance(child, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", child):
                raise ValueError(f"{image.name} 子清单摘要无效")
            runnable.append((key, child))
    if tuple(key for key, _ in runnable) != image.platforms:
        raise ValueError(f"{image.name} 需要 {image.platforms}，实际为 {runnable}")
    return runnable[0][1]


def check_config(image: Builder, raw: bytes, libxml2_version: str = targets.DEFAULT_LIBXML2_VERSION) -> None:
    """交叉工具链宿主平台相同，额外核对目标系统、架构和角色。"""
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("config"), dict):
        raise ValueError(f"{image.name} 镜像配置格式无效")
    platform = f"{data.get('os')}/{data.get('architecture')}"
    if platform != image.platforms[0]:
        raise ValueError(f"{image.name} 配置声明了错误的运行平台 {platform}")
    if image.os_name in targets.CROSS_TAGS or image.is_linux_cross:
        image.check_cross_config(data["config"], libxml2_version)


def verify(args: argparse.Namespace, image: Builder, children: dict[str, dict[str, str]]) -> str:
    """读取固定摘要的清单，阻止校验后被换标的镜像进入晋升流程。"""
    if image.os_name == "linux" and not image.is_linux_cross and image.role not in children:
        verify(args, Builder(image.role), children)
    ref = reference(args, image)
    actual = digest(ref, args.dry_run)
    key = version_key(args, image)
    expected = args.locked.get(key)
    if not args.dry_run:
        if expected and actual != expected:
            raise ValueError(f"{key} 版本摘要漂移，期望 {expected}，实际 {actual}")
        if not expected and args.command != "lock":
            raise ValueError(f"{key} 未锁定，请先用 lock 核验并记录新版本")
    pinned = f"{ref.rsplit(':', 1)[0]}@{actual}"
    raw = run([REGCTL, "manifest", "get", pinned, "--format", "raw-body"], args.dry_run, capture=True)
    if len(image.platforms) > 1:
        children[image.role] = {}
        if not args.dry_run:
            checks._check_index(ref, raw, actual)
            children[image.role] = {
                item["platform"]["architecture"]: item["digest"]
                for item in json.loads(raw)["manifests"]
                if item["platform"]["os"] == "linux"
            }
    else:
        if not args.dry_run:
            child = check_single(image, raw, actual)
            if image.os_name == "linux" and not image.is_linux_cross and child != children[image.role][image.arch]:
                raise ValueError(f"{ref} 与通用镜像的 {image.platforms[0]} 子清单不一致")
        inspect = [REGCTL, "image", "inspect", "--platform", image.platforms[0], "--format", "raw-body", pinned]
        config = run(inspect, args.dry_run, capture=True)
        if not args.dry_run:
            check_config(image, config, args.libxml2_version)
    if not args.dry_run:
        print(f"{ref} {','.join(image.platforms)} {actual}")
    return actual


def check_latest(args: argparse.Namespace, image: Builder, expected: str) -> None:
    """从实际拉取入口确认版本标签没有漂移，且最新标签和版本摘要相同。"""
    ref = reference(args, image)
    latest = f"{ref.rsplit(':', 1)[0]}:latest"
    if digest(latest, args.dry_run) != expected or digest(ref, args.dry_run) != expected:
        raise ValueError(f"{latest} 与已核验的 {ref} 摘要不一致")


def main() -> None:
    args = parse_args()
    if args.command == "plan":
        for image in args.images:
            source = image.dockerfile or shlex.join(build_command(args, image)[:-1])
            destination = destination_ref(args, image)
            print(f"{image.name}\t{destination}\t{','.join(image.platforms)}\t{source}")
        return
    if args.command == "build":
        # 只在预制 macOS 客户端工具链时导入 SDK，服务端继承同架构客户端的完整工具链。
        if not args.dry_run and any(
            image.os_name == "macos" and image.role == "client"
            and not (args.push and version_key(args, image) in args.locked)
            for image in args.images
        ):
            targets.macos_sdk(preview=False)
        if not args.dry_run and not args.push:
            (ROOT / OUTPUT).mkdir(parents=True, exist_ok=True)
        for image in args.images:
            if not args.dry_run and local_macos(args, image) and image.role == "server":
                Builder("client", "macos", image.arch).inspect_local(args.tag_suffix)
            if not reuse_published(args, image):
                run(build_command(args, image), args.dry_run)
        return

    # 先校验本批全部版本，再逐仓库更新 latest，防止缺失目标时部分提前晋升。
    children: dict[str, dict[str, str]] = {}
    versions = [(image, verify(args, image, children)) for image in args.images]
    if args.command == "lock":
        if not args.dry_run:
            targets.record_versions({version_key(args, image): actual for image, actual in versions})
        return
    for image, actual in versions:
        if args.command == "promote":
            repository = reference(args, image, write=True).rsplit(":", 1)[0]
            if not args.dry_run and digest(reference(args, image, write=True), False) != actual:
                raise ValueError(f"{repository} 写入入口与已验证的版本摘要不符")
            source = f"{reference(args, image).rsplit(':', 1)[0]}@{actual}"
            run([REGCTL, "image", "copy", source, f"{repository}:latest"], args.dry_run)
        if args.command == "promote" or args.with_latest:
            check_latest(args, image, actual)


if __name__ == "__main__":
    if sys.stdout.encoding.lower() != "utf-8":
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from error
