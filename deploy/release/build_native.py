"""使用预制容器编译指定平台的正式程序，并交给发布脚本分角色打包。"""

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

if __package__:
    from . import package
    from .builder_targets import console_builder, native_builder
    from .release_checks import MACHINES, native_roles
else:
    import package
    from builder_targets import console_builder, native_builder
    from release_checks import MACHINES, native_roles


ROOT = package.ROOT
WORK = ROOT / ".ignore"
ARCHES = {"amd64": "x86_64", "arm64": "aarch64"}
SUFFIXES = {"linux": "unknown-linux-musl", "windows": "pc-windows-msvc", "macos": "apple-darwin"}
RUST_PATHS = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "apps", "crates",
              "third_party/h3", "third_party/modsecurity-rs")


def _mount(source: Path, dest: str, *, readonly: bool = False) -> list[str]:
    """仅挂载专用输入或输出路径，避免把源码树、凭据和其他任务一并交给容器。"""
    if "," in str(source):
        raise ValueError("Docker 挂载目录不得包含逗号")
    options = ",readonly" if readonly else ""
    return ["--mount", f"type=bind,source={source},target={dest}{options}"]


def _volume(key: str, dest: str) -> list[str]:
    return ["--mount", f"type=volume,source=tunnel-native-{key},target={dest}"]


def _cache_key(revision: str, image: str, target: str, *paths: str) -> str:
    """以提交内的依赖锁和工具链文件为准，隔离不同版本与目标的依赖缓存。"""
    objects = subprocess.check_output(
        ["git", "rev-parse", *(f"{revision}:{path}" for path in paths)], cwd=ROOT, timeout=30
    )
    return hashlib.sha256(f"{image}:{target}:".encode() + objects).hexdigest()[:20]


def _external(name: str, preview: bool) -> Path:
    """外部 SDK 与许可缓存由操作人员提供，不写入镜像或发布归档。"""
    if preview:
        return Path(f"<{name}>")
    value = os.environ.get(name)
    if not value:
        raise ValueError(f"请先设置 {name}")
    source = Path(value).resolve(strict=True)
    if not source.is_dir() or not any(source.iterdir()):
        raise ValueError(f"{name} 必须是已准备好的非空目录")
    local = ROOT / ".local"
    if source == WORK or source.is_relative_to(local) or ROOT.is_relative_to(source):
        raise ValueError(f"{name} 必须使用独立目录")
    return source


def _snapshot(revision: str, paths: tuple[str, ...], tar: Path, preview: bool) -> None:
    """按提交导出白名单目录，容器从标准输入读取归档，不挂载开发工作区。"""
    # 归档提交对应的树对象，避免写入部分精简版 tar 无法识别的全局 PAX 提交头。
    command = ["git", "archive", "--format=tar", f"{revision}^{{tree}}", "--", *paths]
    if preview:
        print(f"{shlex.join(command)} > {tar.name}")
        return
    tracked = subprocess.check_output(
        ["git", "ls-tree", "-rz", "--name-only", revision, "--", *paths], cwd=ROOT, timeout=60
    )
    for name in tracked.split(b"\0"):
        if {b".local", b".ignore", b".env"}.intersection(name.split(b"/")):
            raise ValueError("发布源码包含本地配置或临时目录")
    with tar.open("xb") as stream:
        subprocess.run(command, cwd=ROOT, stdout=stream, check=True, timeout=300)


def _run(
    args: argparse.Namespace, tar: Path, platform: str, mounts: list[str], image: str, script: str
) -> None:
    """限制单次容器使用的 CPU，并在取消或超时时只清理本次任务记录的容器。"""
    cid = tar.with_suffix(".cid")
    command = [
        "docker", "run", "--rm", "-i", "--cidfile", str(cid), "--platform", platform,
        "--cpus", str(args.jobs), "--workdir", "/build",
        "--env", f"CARGO_BUILD_JOBS={args.jobs}", "--env", f"CMAKE_BUILD_PARALLEL_LEVEL={args.jobs}",
        *mounts, image, "sh", "-ec", f"tar -xf -; {script}",
    ]
    if args.dry_run:
        print(f"{shlex.join(command)} < {tar.name}")
        return
    try:
        with tar.open("rb") as stream:
            subprocess.run(command, cwd=ROOT, stdin=stream, check=True, timeout=6 * 3600)
    except (KeyboardInterrupt, subprocess.TimeoutExpired):
        if cid.is_file():
            identifier = cid.read_text(encoding="ascii").strip()
            if re.fullmatch("[0-9a-f]{64}", identifier):
                subprocess.run(["docker", "rm", "-f", identifier], timeout=60, check=False)
        raise
    finally:
        cid.unlink(missing_ok=True)


@contextmanager
def _console_lock(path: Path) -> Iterator[None]:
    """同一提交并行构建多个目标时，只允许一个任务生成管理台资源。"""
    with path.open("a+b") as stream:
        if os.name == "nt":
            import msvcrt

            stream.seek(0)
            deadline = time.monotonic() + 3600
            while True:
                try:
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise TimeoutError("等待管理台资源超时")
                    time.sleep(1)
        else:
            import fcntl

            fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def _console(args: argparse.Namespace, revision: str, work: Path) -> Path:
    """按提交和管理台镜像隔离资源包；安装依赖、打包和生成嵌入文件均在容器内。"""
    image = console_builder()
    key = hashlib.sha256(f"{image}:{revision}".encode()).hexdigest()
    cache = WORK / "native-console"
    bundle = cache / f"{key}.json"
    out = work / "assets"
    tar = work / "console.tar"

    def compile_console() -> None:
        _snapshot(revision, ("web/console",), tar, args.dry_run)
        lock = _cache_key(revision, image, "linux/amd64", "web/console/pnpm-lock.yaml")
        mounts = _volume(f"{lock}-pnpm-store", "/pnpm/store") + _mount(out, "/out")
        _run(args, tar, "linux/amd64", mounts, image, (
            "cd web/console; pnpm install --frozen-lockfile --store-dir /pnpm/store; "
            "pnpm build; cp dist-embed/console.json /out/console.json"
        ))

    if args.dry_run:
        compile_console()
        return out / "console.json"
    cache.mkdir(exist_ok=True)
    with _console_lock(cache / f"{key}.lock"):
        if not bundle.exists():
            out.mkdir()
            compile_console()
            generated = out / "console.json"
            if generated.is_symlink() or "/index.html" not in json.loads(generated.read_bytes()):
                raise ValueError("管理台资源缺少首页")
            generated.replace(bundle)
        if bundle.is_symlink() or not bundle.is_file():
            raise ValueError("管理台资源缓存必须是普通文件")
    return bundle


def _compile(
    args: argparse.Namespace, revision: str, role: str, target: str, tar: Path, out: Path,
    bundle: Path | None,
) -> None:
    """按目标和角色选择预制镜像，不覆盖镜像内的 Cargo 工具或镜像源配置。"""
    image = native_builder(role, args.os, args.arch)
    platform = f"linux/{args.arch}" if args.os == "linux" else "linux/amd64"
    key = _cache_key(revision, image, target, "Cargo.lock", "rust-toolchain.toml")
    mounts = _mount(out, "/out")
    for subdir in ("registry", "git"):
        mounts += _volume(f"{key}-{subdir}", f"/usr/local/cargo/{subdir}")
    steps = []
    if args.os != "linux":
        steps.append(f'test "$(cat /etc/tunnel-rust-target)" = {target}')
    if role == "server" and bundle is not None:
        mounts += _mount(bundle, "/console.json", readonly=True)
        steps.extend(["mkdir -p web/console/dist-embed", "cp /console.json web/console/dist-embed/"])
    if args.os == "windows":
        mounts += _mount(_external("XWIN_CACHE_DIR", args.dry_run), "/xwin")
        mounts.extend(["--env", "XWIN_CACHE_DIR=/xwin"])
    elif args.os == "macos":
        mounts += _mount(_external("MACOS_SDK_DIR", args.dry_run), "/opt/macos-sdk", readonly=True)
        mounts.extend(["--env", "SDKROOT=/opt/macos-sdk"])
    cargo = "cargo xwin" if args.os == "windows" else "cargo"
    binary = f"{role}.exe" if args.os == "windows" else role
    # target 在容器销毁时释放。只把当前角色的产物带出容器。
    steps.extend([
        f"{cargo} build --release --locked -p {role} --target {target}",
        f"cp target/{target}/release/{binary} /out/{binary}",
        f"chmod 0755 /out/{binary}",
    ])
    _run(args, tar, platform, mounts, image, "; ".join(steps))


def _build(args: argparse.Namespace, revision: str, work: Path) -> None:
    target = f"{ARCHES[args.arch]}-{SUFFIXES[args.os]}"
    roles = native_roles(args.os)
    if args.os != "linux":
        _external("XWIN_CACHE_DIR" if args.os == "windows" else "MACOS_SDK_DIR", args.dry_run)
    bundle = _console(args, revision, work) if "server" in roles else None
    tar = work / "rust.tar"
    _snapshot(revision, RUST_PATHS, tar, args.dry_run)
    out = work / "target" / target / "release"
    if not args.dry_run:
        out.mkdir(parents=True)
    for role in roles:
        _compile(args, revision, role, target, tar, out, bundle)
    env = {
        "RELEASE_REVISION": revision, "RELEASE_OS": args.os, "RELEASE_ARCH": args.arch,
        "RELEASE_TARGET": target, "RELEASE_TARGET_DIR": str(work / "target"),
    }
    command = [sys.executable, "-B", "deploy/release/package.py", "native", "--cross-compiled"]
    if args.dry_run:
        print(shlex.join([f"{k}={v}" for k, v in env.items()] + command))
    else:
        subprocess.run(command, cwd=ROOT, env={**os.environ, **env}, check=True, timeout=600)


def main() -> None:
    """每次只编译一组平台，外层调度须确保所有构建的总并发符合资源预算。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os", required=True, choices=tuple(MACHINES))
    parser.add_argument("--arch", required=True, choices=tuple(ARCHES))
    parser.add_argument("--jobs", type=int, default=8, help="单个容器的 CPU 和 Cargo 并发上限")
    parser.add_argument("--dry-run", action="store_true", help="仅预览命令，不启动容器或写入发布目录")
    args = parser.parse_args()
    ceiling = int(os.environ.get("TUNNEL_BUILD_JOB_LIMIT", "40"))
    if not 1 <= ceiling <= 40:
        parser.error("TUNNEL_BUILD_JOB_LIMIT 必须在 1 到 40 之间")
    if not 1 <= args.jobs <= ceiling:
        parser.error(f"--jobs 必须在 1 到 {ceiling} 之间")
    if args.dry_run and "RELEASE_REVISION" not in os.environ:
        os.environ["RELEASE_REVISION"] = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=30
        ).strip()
    revision = package.verify_source()
    package.release_version()
    if args.dry_run:
        _build(args, revision, WORK / "<native-work>")
        return
    WORK.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=WORK, prefix="native-") as temp:
        _build(args, revision, Path(temp))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        raise SystemExit(f"容器构建失败：{error}") from error
