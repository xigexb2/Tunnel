"""调度断网打包容器，用独立 Git 检出保留提交、标签、模板和版本校验"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path
from typing import Mapping

if __package__:
    from . import container_runner, release_checks
    from .builder_targets import Builder
else:
    import container_runner
    import release_checks
    from builder_targets import Builder


ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / ".ignore"
IMAGE = Builder("packager")
FILES = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "web/console/package.json", "LICENSE", "deploy")
COMMANDS = ("native", "compose", "verify-packages", "verify-archives")


def snapshot(directory: Path, revision: str, tag: str) -> None:
    """只从本地仓库取指定提交和待核验标签，不共享宿主 Git 配置、凭据或历史"""
    directory.mkdir()
    # 忽略宿主的 GIT_DIR、GIT_WORK_TREE 和 URL 重写，避免临时检出误操作其他工作区。
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update({
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ALLOW_PROTOCOL": "file", "GIT_TERMINAL_PROMPT": "0",
    })

    def git(*args: str) -> None:
        subprocess.run(
            ["git", "-c", "core.autocrlf=false", "-c", "core.hooksPath=/dev/null", *args],
            cwd=directory, timeout=180, check=True, env=env,
        )

    git("init", "--quiet")
    refs = [f"{revision}:refs/packager/source"]
    if tag:
        refs.append(f"refs/tags/{tag}:refs/tags/{tag}")
    git(
        "fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules",
        "--no-write-fetch-head", str(ROOT), *refs,
    )
    git("update-ref", "--no-deref", "HEAD", revision)
    git("checkout", "--quiet", revision, "--", *FILES)


def native_options(env: Mapping[str, str], preview: bool) -> list[str]:
    """只把本次原生程序目录以只读方式交给容器"""
    system, arch, target = env["RELEASE_OS"], env["RELEASE_ARCH"], env["RELEASE_TARGET"]
    if arch not in release_checks.MACHINES.get(system, {}):
        raise ValueError("不支持的原生包目标平台")
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", target):
        raise ValueError("无效的 Rust 目标三元组")
    root = Path(env.get("RELEASE_TARGET_DIR", ROOT / "target")).resolve()
    source = root / target / "release"
    if not preview:
        if not source.resolve(strict=True).is_relative_to(root):
            raise ValueError("原生程序目录超出输入范围")
        for role in release_checks.native_roles(system):
            executable = source / (f"{role}.exe" if system == "windows" else role)
            if executable.is_symlink() or not executable.is_file():
                raise ValueError(f"缺少普通文件 {executable}")
    return [
        "--env", f"RELEASE_OS={system}", "--env", f"RELEASE_ARCH={arch}",
        "--env", f"RELEASE_TARGET={target}", "--env", "RELEASE_TARGET_DIR=/target",
        *container_runner.mount(source, f"/target/{target}/release", readonly=True),
    ]


def output_path(local: bool) -> Path:
    """未锁定的验证镜像使用独立目录，不覆盖正式发布文件"""
    if local:
        output = WORK / "local-build-output"
        if output.is_symlink() or output.resolve() != WORK.resolve() / output.name:
            raise ValueError("本地验证输出不得转向其他目录")
    else:
        output = Path(os.environ.get("RELEASE_OUTPUT", WORK / "release-output"))
    resolved = output.resolve()
    protected = (WORK, ROOT / ".git", ROOT / ".local", Path.home())
    if any(path.resolve().is_relative_to(resolved) for path in protected):
        raise ValueError("请指定专用的打包输出目录")
    if any(resolved.is_relative_to((ROOT / name).resolve()) for name in (".git", ".local")):
        raise ValueError("打包输出不得使用仓库元数据或凭据目录")
    return resolved


def run(
    command: str, revision: str, version: str, *, local: bool, preview: bool,
    native: Mapping[str, str] | None = None, cross_compiled: bool = False,
    expected_image: str | None = None,
) -> None:
    """只允许调用离线包操作，远程镜像验收由宿主独立完成"""
    if command not in COMMANDS or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("不支持的离线打包命令或提交")
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("正式打包版本须为三段数字")
    image = IMAGE.for_build(local=local, preview=preview)
    if expected_image is not None and image != expected_image:
        raise ValueError("打包镜像在编译过程中发生变化，请重新验证")
    output = output_path(local)
    options = ["--pull=never"] if local else []
    if hasattr(os, "getuid"):
        options.extend(["--user", f"{os.getuid()}:{os.getgid()}"])
    if command == "native":
        options.extend(native_options(native if native is not None else os.environ, preview))
    if command != "native" and cross_compiled:
        raise ValueError("交叉编译标记仅适用于原生包")

    def execute(work: Path) -> None:
        checkout = work / "source"
        cid = work / "packager.cid"
        argv = [
            "docker", "run", "--rm", "--cidfile", str(cid), "--platform", IMAGE.platforms[0],
            "--network", "none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--workdir", "/build", "--env", f"RELEASE_REVISION={revision}",
            "--env", "RELEASE_OUTPUT=/out", "--env", "GIT_CONFIG_COUNT=1",
            "--env", "GIT_CONFIG_KEY_0=safe.directory", "--env", "GIT_CONFIG_VALUE_0=/build",
            *options, *container_runner.mount(checkout, "/build", readonly=True),
            *container_runner.mount(output, "/out", readonly=command == "verify-archives"),
            image, "python", "-B", "deploy/release/package.py", command,
        ]
        if cross_compiled:
            argv.append("--cross-compiled")
        if preview:
            print(shlex.join(argv))
            return
        snapshot(checkout, revision, version if command.startswith("verify-") else "")
        if command in ("native", "compose"):
            output.mkdir(parents=True, exist_ok=True)
        if not output.is_dir():
            raise ValueError("缺少待验收的打包目录")
        container_runner.run(argv, cid, 900)

    if preview:
        execute(WORK / "<packager-work>")
        return
    WORK.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=WORK, prefix="packager-") as temp:
        execute(Path(temp))


if __name__ == "__main__":
    if __package__:
        from .package import cli
    else:
        from package import cli
    cli()
