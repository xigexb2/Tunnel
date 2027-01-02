"""校验发布源码，在断网打包容器内生成和检查原生程序包及部署包"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tomllib
import zipfile
from pathlib import Path

if __package__:
    from . import release_checks as checks
else:
    import release_checks as checks


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = Path(os.environ.get("RELEASE_OUTPUT", ROOT / ".ignore" / "release-output"))
IN_PACKAGER = Path("/etc/tunnel-packager").is_file()


def verify_source():
    """确认检出的提交与手工指定的 main 提交一致。"""
    revision = os.environ["RELEASE_REVISION"]
    if re.fullmatch(r"[0-9a-f]{40}", revision) is None:
        raise ValueError("请输入 40 位小写 Git 提交 SHA")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if revision != head:
        raise ValueError(f"发布构建须检出指定提交，实际提交 {head}")
    return revision


def release_version():
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    version = workspace["workspace"]["package"]["version"]
    manifest = json.loads((ROOT / "web/console/package.json").read_text(encoding="utf-8"))
    if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) is None or version != manifest["version"]:
        raise ValueError("原生程序和管理台的正式版本须一致")
    return f"v{version}"


def verify_tag(revision: str, version: str) -> None:
    """发布时核对轻量或附注标签指向的提交和两个程序的锁定版本。"""
    tag = f"refs/tags/{version}^{{commit}}"
    commit = subprocess.check_output(
        ["git", "rev-parse", "--verify", tag], cwd=ROOT, text=True, timeout=30
    ).strip()
    if commit != revision:
        raise ValueError(f"{version} 指向 {commit}，与发布提交 {revision} 不一致")
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    for role in checks.ROLES:
        versions = [p["version"] for p in lock["package"] if p["name"] == role and "source" not in p]
        if versions != [version[1:]]:
            raise ValueError(f"Cargo.lock 中 {role} 的版本与 {version} 不一致")


def tar_package(destination, entries):
    """使用固定归档时间与权限写入 gzip 压缩包。"""
    with (
        destination.open("wb") as output,
        gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode="w") as archive,
    ):
        for name, source, mode in entries:
            entry = tarfile.TarInfo(name)
            entry.mode = mode
            if isinstance(source, bytes):
                entry.size = len(source)
                archive.addfile(entry, io.BytesIO(source))
            else:
                entry.size = source.stat().st_size
                with source.open("rb") as contents:
                    archive.addfile(entry, contents)


def zip_package(destination, entries):
    """以相同的成员名和权限写入 Windows 发布包。"""
    with zipfile.ZipFile(destination, "w") as archive:
        for name, source, mode in entries:
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (0o100000 | mode) << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            with source.open("rb") as contents, archive.open(entry, "w") as compressed:
                shutil.copyfileobj(contents, compressed)


def write_provenance(revision, variant, packages):
    hashes = {}
    for package in packages:
        with package.open("rb") as contents:
            hashes[package.name] = hashlib.file_digest(contents, "sha256").hexdigest()
    record = {"revision": revision, "variant": variant, "sha256": hashes}
    (OUTPUT / f"provenance-{variant}.json").write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8", newline="\n"
    )


def package_native(revision, version, cross_compiled):
    operating_system = os.environ["RELEASE_OS"]
    architecture = os.environ["RELEASE_ARCH"]
    target = os.environ["RELEASE_TARGET"]
    if architecture not in checks.MACHINES.get(operating_system, {}):
        raise ValueError(f"不支持的发布平台 {operating_system}/{architecture}")
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", target):
        raise ValueError("目标必须是单个 Rust 目标三元组")
    variant = f"{operating_system}-{architecture}"
    windows = operating_system == "windows"
    # 容器构建仅导出本次程序，避免读取共享工作区的旧目标文件。
    directory = Path(os.environ.get("RELEASE_TARGET_DIR", ROOT / "target")) / target / "release"
    # 所有原生角色均通过架构检查后才写包，防止缺件时仅更新其中一份。
    binaries = {}
    for role in checks.native_roles(operating_system):
        binary = directory / (f"{role}.exe" if windows else role)
        if binary.is_symlink() or not binary.is_file():
            raise ValueError(f"缺少普通文件 {binary}")
        with binary.open("rb") as executable:
            checks.check_machine(executable, operating_system, architecture, binary.name)
        if not cross_compiled:
            subprocess.run([str(binary), "--help"], check=True, stdout=subprocess.DEVNULL, timeout=30)
        binaries[role] = binary
    packages = []
    for role, binary in binaries.items():
        entries = [
            (binary.name, binary, 0o755),
            (f"{role}.yml", checks.native_template(ROOT, role), 0o644),
            ("LICENSE", ROOT / "LICENSE", 0o644),
        ]
        package = OUTPUT / checks.native_name(version, operating_system, architecture, role)
        (zip_package if windows else tar_package)(package, entries)
        packages.append(package)
    write_provenance(revision, variant, packages)


def compose_entries(revision: str) -> list[tuple[str, bytes | Path, int]]:
    """生成部署包和正式校验共用的模板清单。"""
    entries = [("LICENSE", ROOT / "LICENSE", 0o644)]
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    repository = workspace["workspace"]["package"]["repository"]
    for filename in ("README.md", "README.en.md"):
        # 发布包保留部署模板的本地链接，其他资料链接到本次构建对应的源码提交。
        guide = (ROOT / "deploy" / filename).read_text(encoding="utf-8")
        guide = guide.replace("](../docs/", f"]({repository}/blob/{revision}/docs/")
        guide = guide.replace("](monitor/)", f"]({repository}/tree/{revision}/deploy/monitor)")
        guide = guide.replace("](smoke/", f"]({repository}/blob/{revision}/deploy/smoke/")
        entries.append((f"deploy/{filename}", guide.encode("utf-8"), 0o644))
    for filename in ("nginx-console.conf", "server.yml", "client.yml"):
        entries.append((f"deploy/{filename}", ROOT / "deploy" / filename, 0o644))
    for role in checks.ROLES:
        relative = f"deploy/{role}/docker-compose.yml"
        content = (ROOT / relative).read_bytes()
        # 部署模板统一跟随最新镜像，归档名称和来源信息仍使用本次发布版本。
        image = f"xigexb/xigexb-tunnel{role[0]}:latest".encode("ascii")
        if image not in content:
            raise ValueError(f"{relative} 须使用对应角色的 latest 镜像")
        entries.append((relative, content, 0o644))
        relative = f"deploy/{role}/app.yml"
        entries.append((relative, ROOT / relative, 0o644))
    return entries


def package_compose(revision: str, version: str) -> None:
    """打包部署模板并记录提交及归档摘要。"""
    package = OUTPUT / f"xigexb-tunnel-{version}-compose.tar.gz"
    tar_package(package, compose_entries(revision))
    write_provenance(revision, "compose", [package])


def main() -> None:
    """保留单平台打包入口，将全量验收与正式发布前的联合复核分开。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=(
        "verify", "toolchain", "native", "compose", "verify-packages", "verify-archives",
        "verify-images", "verify-release",
    ))
    parser.add_argument("--cross-compiled", action="store_true", help="交叉构建时核对文件架构")
    parser.add_argument("--with-latest", action="store_true", help="单独检查镜像时同步核对 latest 摘要")
    parser.add_argument("--local-images", action="store_true", help="使用本地验证镜像和隔离输出目录")
    parser.add_argument("--dry-run", action="store_true", help="预览打包命令，不调用 Docker 或远端仓库")
    args = parser.parse_args()
    command = args.command
    if args.cross_compiled and command != "native":
        parser.error("--cross-compiled 仅适用于 native")
    if args.with_latest and command != "verify-images":
        parser.error("--with-latest 仅适用于 verify-images，verify-release 始终检查 latest")
    if args.local_images and command not in ("native", "compose", "verify-packages", "verify-archives"):
        parser.error("--local-images 仅适用于独立打包和包校验")
    if args.dry_run and (IN_PACKAGER or command in ("verify-images", "verify-release")):
        parser.error("--dry-run 仅用于宿主机预览离线打包和包校验")
    if command == "toolchain":
        config = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
        print(config["toolchain"]["channel"])
        return
    if args.dry_run and "RELEASE_REVISION" not in os.environ:
        os.environ["RELEASE_REVISION"] = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=30,
        ).strip()
    revision = verify_source()
    version = release_version()
    if command == "verify":
        print(f"{revision} {version}")
        return
    if command.startswith("verify-") and not args.dry_run:
        verify_tag(revision, version)
    if not IN_PACKAGER and command != "verify-images":
        if __package__:
            from . import packager
        else:
            import packager
        # 正式复核的本地归档与远程镜像分开检查，不向打包器传递仓库凭据。
        packager.run(
            "verify-archives" if command == "verify-release" else command, revision, version,
            local=args.local_images, preview=args.dry_run, cross_compiled=args.cross_compiled,
        )
        if command != "verify-release":
            return
    if command.startswith("verify-"):
        if IN_PACKAGER and command != "verify-images":
            checks.verify_packages(
                ROOT, OUTPUT, revision, version, compose_entries(revision),
                write_sums=command == "verify-packages",
            )
        if command in ("verify-images", "verify-release"):
            checks.verify_images(version, with_latest=args.with_latest or command == "verify-release")
        print(f"{command} 通过 {version} {revision}")
        return
    OUTPUT.mkdir(parents=True, exist_ok=True)
    if command == "native":
        package_native(revision, version, args.cross_compiled)
    else:
        package_compose(revision, version)


def cli() -> None:
    """统一处理直接入口和打包调度入口的命令失败"""
    try:
        main()
    except (OSError, ValueError, KeyError, EOFError, tarfile.TarError, zipfile.BadZipFile,
            subprocess.SubprocessError) as error:
        raise SystemExit(f"发布校验失败：{error}") from error


if __name__ == "__main__":
    cli()
