"""使用预制容器编译指定平台的正式程序，并交给发布脚本分角色打包。"""

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

if __package__:
    from . import container_runner, package, packager
    from .builder_targets import Builder, MACOS_SDK_ROOT, console_builder, native_builder, network_options
    from .container_runner import mount as _mount
    from .release_checks import MACHINES, native_roles
else:
    import container_runner
    import package
    import packager
    from builder_targets import Builder, MACOS_SDK_ROOT, console_builder, native_builder, network_options
    from container_runner import mount as _mount
    from release_checks import MACHINES, native_roles


ROOT = package.ROOT
WORK = ROOT / ".ignore"
ARCHES = {"amd64": "x86_64", "arm64": "aarch64"}
SUFFIXES = {"linux": "unknown-linux-musl", "windows": "pc-windows-msvc", "macos": "apple-darwin"}
RUST_PATHS = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "apps", "crates",
              "third_party/h3", "third_party/modsecurity-rs")


def _volume(key: str, dest: str) -> list[str]:
    return ["--mount", f"type=volume,source=tunnel-native-{key},target={dest}"]


def _cache_key(revision: str, image: str, target: str, *paths: str) -> str:
    """以提交内的依赖锁和工具链文件为准，隔离不同版本与目标的依赖缓存。"""
    objects = subprocess.check_output(
        ["git", "rev-parse", *(f"{revision}:{path}" for path in paths)], cwd=ROOT, timeout=30
    )
    return hashlib.sha256(f"{image}:{target}:".encode() + objects).hexdigest()[:20]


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
    options = network_options()
    if args.local_images:
        options.append("--pull=never")
    if args.host_network:
        options.extend(["--network", "host"])
    command = [
        "docker", "run", "--rm", "-i", "--cidfile", str(cid), "--platform", platform,
        "--cpus", str(args.jobs), "--workdir", "/build",
        "--env", f"CARGO_BUILD_JOBS={args.jobs}", "--env", f"CMAKE_BUILD_PARALLEL_LEVEL={args.jobs}",
        *options, *mounts, image, "sh", "-ec", f"tar -xf -; {script}",
    ]
    if args.dry_run:
        print(f"{shlex.join(command)} < {tar.name}")
        return
    with tar.open("rb") as stream:
        container_runner.run(command, cid, 6 * 3600, stdin=stream)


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
    image = console_builder(local=args.local_images, preview=args.dry_run)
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
    bundle: Path,
) -> None:
    """按目标和角色选择预制镜像，不覆盖镜像内的 Cargo 工具或镜像源配置。"""
    image = native_builder(role, args.os, args.arch, local=args.local_images, preview=args.dry_run)
    # 容器运行平台由构建镜像决定。Linux ARM64 使用 AMD64 + Zig 交叉链，禁止回退到 QEMU。
    platform = Builder(role, args.os, args.arch).platforms[0]
    key = _cache_key(revision, image, target, "Cargo.lock", "rust-toolchain.toml")
    mounts = _mount(out, "/out")
    for subdir in ("registry", "git"):
        mounts += _volume(f"{key}-{subdir}", f"/usr/local/cargo/{subdir}")
    steps = []
    if args.os != "linux":
        steps.append(f'test "$(cat /etc/tunnel-rust-target)" = {target}')
    if args.os == "macos":
        # 所有 macOS 角色均使用镜像内置的 SDK，不允许宿主挂载覆盖工具链。
        steps.extend([
            f'test "$SDKROOT" = {MACOS_SDK_ROOT}',
            'test -s "$SDKROOT/SDKSettings.json"',
            'test -s "$SDKROOT/usr/lib/libSystem.tbd"',
            "/opt/tunnel/bin/check-macos-sdk",
        ])
    if role == "endpoint" and args.os == "linux":
        # Endpoint 启用本地 WAF，显式指定目标架构静态 libxml2，避免链接到
        # 构建容器中的动态库而在 scratch 运行镜像启动失败。
        libxml2 = "/opt/libxml2-arm64/lib" if args.arch == "arm64" else "/usr/lib"
        steps.insert(0, f"export TUNNEL_LIBXML2_LIB_DIR={libxml2}")
    if role == "server":
        mounts += _mount(bundle, "/console.json", readonly=True)
        steps.extend(["mkdir -p web/console/dist-embed", "cp /console.json web/console/dist-embed/"])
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
    # 在耗时编译前确认打包器可用，编译结束后再次比对实际归档镜像。
    packager_image = packager.IMAGE.for_build(local=args.local_images, preview=args.dry_run)
    bundle = _console(args, revision, work)
    tar = work / "rust.tar"
    _snapshot(revision, RUST_PATHS, tar, args.dry_run)
    out = work / "target" / target / "release"
    if not args.dry_run:
        out.mkdir(parents=True)
    for role in roles:
        _compile(args, revision, role, target, tar, out, bundle)
    env = {
        "RELEASE_OS": args.os, "RELEASE_ARCH": args.arch,
        "RELEASE_TARGET": target, "RELEASE_TARGET_DIR": str(work / "target"),
    }
    packager.run(
        "native", revision, package.release_version(), local=args.local_images, preview=args.dry_run,
        native=env, cross_compiled=True, expected_image=packager_image,
    )


def main() -> None:
    """每次只编译一组平台，外层调度须确保所有构建的总并发符合资源预算。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os", required=True, choices=tuple(MACHINES))
    parser.add_argument("--arch", required=True, choices=tuple(ARCHES))
    parser.add_argument("--jobs", type=int, default=8, help="单个容器的 CPU 和 Cargo 并发上限")
    parser.add_argument("--local-images", action="store_true", help="仅使用本地验证镜像，产物写入 .ignore/local-build-output")
    parser.add_argument("--host-network", action="store_true", help="显式使用宿主网络以访问回环代理")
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
