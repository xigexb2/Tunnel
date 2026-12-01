#!/usr/bin/env python3
"""从经过验收的构建输出生成单个架构的发布制品。"""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile


SOURCE_URL = "https://github.com/xigexb2/Tunnel"
CLIENTS = ("linux-x64", "linux-arm64", "windows-x64", "macos-x64", "macos-arm64")
ARCHITECTURES = ("amd64", "arm64")
COMPONENTS = tuple(f"client-{name}" for name in CLIENTS) + tuple(
    f"{kind}-linux-{arch}" for arch in ARCHITECTURES for kind in ("server", "images")
)
FULL_REVISION = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?")


def run(*args, **options):
    return subprocess.check_output(args, text=True, encoding="utf-8", **options).strip()


def write_text(path, content):
    with path.open("w", encoding="utf-8", newline="\n") as destination:
        destination.write(content)


def write_json(path, content):
    write_text(path, json.dumps(content, ensure_ascii=False, indent=2, sort_keys=True) + "\n")


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as contents:
        for block in iter(lambda: contents.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def workspace_version(source):
    manifest = (source / "Cargo.toml").read_text(encoding="utf-8")
    if not re.search(r"(?m)^\s*\[workspace\.package\]\s*$", manifest):
        raise ValueError("Cargo.toml 缺少 workspace.package")
    section = re.split(r"(?m)^\s*\[workspace\.package\]\s*$", manifest, maxsplit=1)[1]
    body = re.split(r"(?m)^\s*\[", section, maxsplit=1)[0]
    values = re.findall(r'(?m)^\s*version\s*=\s*"([^"]+)"\s*(?:#.*)?$', body)
    if len(values) != 1 or not VERSION.fullmatch(values[0]):
        raise ValueError("工作区版本必须是可用于 OCI 标签的语义版本")
    return values[0]


def source_info(args):
    """验证完整 Git 对象，并采用版本文件约束发布标签。"""
    if not FULL_REVISION.fullmatch(args.revision):
        raise ValueError("必须提供完整的 Git 提交哈希")
    if args.source_archive is None:
        root = run("git", "-C", args.source, "rev-parse", "--show-toplevel")
        revision = run("git", "-C", args.source, "rev-parse", "HEAD")
        if Path(root).resolve() != args.source or run("git", "-C", args.source, "status", "--porcelain"):
            raise ValueError("制品须使用干净的源码根目录")
    else:
        with args.source_archive.open("rb") as archive:
            revision = run("git", "get-tar-commit-id", stdin=archive)
    if revision != args.revision:
        raise ValueError("构建源码与制品声明的提交不一致")

    version = workspace_version(args.source)
    if args.tag and args.tag != f"v{version}":
        raise ValueError(f"发布标签 {args.tag} 与工作区版本 {version} 不一致")
    return {
        "repository": SOURCE_URL,
        "revision": revision,
        "version": version,
        "tag": args.tag or revision,
    }


def copy_dependencies(source, destination, include_web):
    shutil.copyfile(source / "Cargo.lock", destination / "Cargo.lock")
    if include_web:
        shutil.copyfile(source / "web/console/pnpm-lock.yaml", destination / "pnpm-lock.yaml")


def generate_sbom(syft, output, source_version):
    """只扫描实际随该制品交付的项目依赖锁文件。"""
    with tempfile.TemporaryDirectory(prefix="tunnel-sbom-") as directory:
        dependency_dir = Path(directory)
        for name in ("Cargo.lock", "pnpm-lock.yaml"):
            lock = output / name
            if lock.is_file():
                shutil.copyfile(lock, dependency_dir / name)
        sbom = output / "dependencies.spdx.json"
        subprocess.run(
            (
                syft, "scan", "dir:.", "--source-name", "xigexb-tunnel",
                "--source-version", source_version, "-o", f"spdx-json={sbom}",
            ),
            check=True,
            cwd=dependency_dir,
            timeout=120,
        )
        with sbom.open(encoding="utf-8") as content:
            document = json.load(content)
        if not document.get("spdxVersion", "").startswith("SPDX-") or len(document.get("packages", [])) < 2:
            raise ValueError("依赖清单没有识别到锁文件中的实际软件包")
    return run(syft, "version")


def archive_bundle(destination, inputs):
    """将程序、静态资源与配置打包到固定的归档路径。"""
    if destination.suffix == ".zip":
        with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path, name, _ in inputs:
                archive.write(path, name)
        return
    with destination.open("wb") as file:
        with gzip.GzipFile(filename="", mode="wb", fileobj=file, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|") as archive:
                for path, name, mode in inputs:
                    metadata = tarfile.TarInfo(name)
                    metadata.size = path.stat().st_size
                    metadata.mode = mode
                    with path.open("rb") as contents:
                        archive.addfile(metadata, contents)


def bundle_name(kind, platform_name):
    extension = "zip" if platform_name == "windows-x64" else "tar.gz"
    return f"xigexb-tunnel-{kind}-{platform_name}.{extension}"


def pack_client(args, output):
    system = {"Darwin": "macos", "Windows": "windows", "Linux": "linux"}.get(platform.system())
    processor = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}
    architecture = processor.get(platform.machine().lower())
    if args.platform != f"{system}-{architecture}":
        raise ValueError("客户端制品须经过对应架构的原生操作系统验收")
    expected_binary = "client.exe" if args.platform == "windows-x64" else "client"
    if args.binary.name != expected_binary:
        raise ValueError(f"客户端文件名应为 {expected_binary}")
    bundle = bundle_name("client", args.platform)
    inputs = (
        (args.binary, expected_binary, 0o755),
        (args.source / "LICENSE", "LICENSE", 0o644),
        (args.source / "deploy/client.yml", "client.yml", 0o644),
    )
    archive_bundle(output / bundle, inputs)
    return {
        "kind": "client",
        "platform": args.platform,
        "binary": expected_binary,
        "bundle": bundle,
        "kernel": platform.release(),
    }


def pack_server(args, output, source):
    platform_name = f"linux-{args.arch}"
    bundle = bundle_name("server", platform_name)
    image = f"xigexb-tunnels:{source['tag']}"
    image_info = inspect_image(image, "server", args.arch, source)
    with tempfile.TemporaryDirectory(prefix="tunnel-native-") as directory:
        root = Path(directory)
        container = run("docker", "create", "--platform", f"linux/{args.arch}", image_info["image_id"])
        try:
            run("docker", "cp", f"{container}:/usr/local/bin/server", root / "server")
            run("docker", "cp", f"{container}:/opt/xigexb/web/console/dist", root / "dist")
        finally:
            run("docker", "rm", container)
        if not (root / "dist/index.html").is_file():
            raise ValueError("已验收的服务端镜像缺少 Web 控制台入口")
        inputs = [
            (root / "server", "server", 0o755),
            (args.source / "LICENSE", "LICENSE", 0o644),
            (args.source / "deploy/server.yml", "server.yml", 0o644),
        ]
        inputs.extend(
            (path, f"web/console/{path.relative_to(root).as_posix()}", 0o644)
            for path in sorted((root / "dist").rglob("*")) if path.is_file()
        )
        archive_bundle(output / bundle, inputs)
    return {
        "kind": "server",
        "platform": platform_name,
        "binary": "server",
        "bundle": bundle,
        "source_image_id": image_info["image_id"],
        "execution": args.execution,
    }


def inspect_image(name, role, arch, source):
    item, = json.loads(run("docker", "image", "inspect", name))
    config = item["Config"]
    labels = config.get("Labels") or {}
    expected = {
        "org.opencontainers.image.revision": source["revision"],
        "org.opencontainers.image.version": source["version"],
        "org.opencontainers.image.source": source["repository"],
    }
    if any(labels.get(key) != value for key, value in expected.items()):
        raise ValueError(f"{role} 镜像的来源标签与制品声明不一致")
    if item["Os"] != "linux" or item["Architecture"] != arch:
        raise ValueError(f"{role} 镜像架构与目标不一致")
    if config["Entrypoint"] != [f"/usr/local/bin/{role}"] or config["User"] != "10001:10001":
        raise ValueError(f"{role} 镜像入口或运行身份与运行契约不一致")
    return {"name": name, "image_id": item["Id"], "repo_digests": item.get("RepoDigests") or []}


def pack_container(args, output, source):
    images = {}
    pairs = (("server", "xigexb-tunnels", args.server_build), ("client", "xigexb-tunnelc", args.client_build))
    for role, repository, build in pairs:
        name = f"{repository}:{source['tag']}"
        item = inspect_image(name, role, args.arch, source)
        with build.open(encoding="utf-8") as payload:
            metadata = json.load(payload)
        config_digest = metadata.get("containerimage.config.digest")
        if config_digest is not None and config_digest != item["image_id"]:
            raise ValueError(f"{role} 构建记录与已验收镜像不一致")
        item["build_manifest_digest"] = metadata.get("containerimage.digest")
        images[role] = item
        shutil.copyfile(build, output / f"{role}-build.json")

    with (output / "images.tar.gz").open("wb") as compressed:
        docker = subprocess.Popen(
            ("docker", "image", "save", *(entry["name"] for entry in images.values())),
            stdout=subprocess.PIPE,
        )
        with docker:
            try:
                subprocess.run(("gzip", "-n", "-c"), stdin=docker.stdout, stdout=compressed, check=True)
            finally:
                docker.stdout.close()
            if docker.wait():
                raise ValueError("导出 Docker 镜像失败")
    return {
        "kind": "images",
        "platform": f"linux-{args.arch}",
        "execution": args.execution,
        "images": images,
    }


def package(args, source):
    output = args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise FileExistsError(f"制品目录已经存在 {output}")
    if not args.verification.is_file() or args.verification.stat().st_size == 0:
        raise ValueError("制品需要非空的实测日志")
    with tempfile.TemporaryDirectory(prefix=".tunnel-package-", dir=output.parent) as directory:
        staging = Path(directory) / output.name
        staging.mkdir()
        is_client = args.operation == "client"
        if is_client:
            data = pack_client(args, staging)
        elif args.operation == "server":
            data = pack_server(args, staging, source)
        else:
            data = pack_container(args, staging, source)
        shutil.copyfile(args.source / "LICENSE", staging / "LICENSE")
        copy_dependencies(args.source, staging, include_web=not is_client)
        shutil.copyfile(args.verification, staging / "verification.log")
        syft = shutil.which(args.syft)
        if not syft:
            raise FileNotFoundError("找不到用于生成发布依赖清单的 Syft")
        scanner = generate_sbom(str(Path(syft).resolve()), staging, source["version"])
        files = {asset.name: digest(asset) for asset in sorted(staging.iterdir())}
        manifest = {
            "schema": 1,
            "component": output.name,
            "source": source,
            "sbom_generator": scanner,
            "sbom_scope": "workspace-cargo-lock" if is_client else "workspace-cargo-and-pnpm-lock",
            **data,
            "files": files,
        }
        write_json(staging / "artifact.json", manifest)
        files["artifact.json"] = digest(staging / "artifact.json")
        write_text(staging / "SHA256SUMS", "".join(f"{value}  {name}\n" for name, value in sorted(files.items())))
        staging.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=lambda path: Path(path).resolve(), default=Path.cwd())
    parser.add_argument("--source-archive", type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--tag", default="")
    operations = parser.add_subparsers(dest="operation", required=True)
    operations.add_parser("source")
    client = operations.add_parser("client")
    client.add_argument("--platform", choices=CLIENTS, required=True)
    client.add_argument("--binary", type=Path, required=True)
    server = operations.add_parser("server")
    container = operations.add_parser("container")
    container.add_argument("--server-build", type=Path, required=True)
    container.add_argument("--client-build", type=Path, required=True)
    for operation in (server, container):
        operation.add_argument("--arch", choices=ARCHITECTURES, required=True)
        operation.add_argument("--execution", choices=("native", "emulated"), required=True)
    for operation in (client, server, container):
        operation.add_argument("--output-root", type=Path, required=True)
        operation.add_argument("--verification", type=Path, required=True)
        operation.add_argument("--syft", default="syft")
    args = parser.parse_args()
    source = source_info(args)
    if args.operation == "source":
        print(json.dumps(source, ensure_ascii=False))
        return
    if args.operation == "client":
        name = f"client-{args.platform}"
    else:
        kind = "server" if args.operation == "server" else "images"
        name = f"{kind}-linux-{args.arch}"
    args.output = args.output_root.resolve() / name
    package(args, source)


if __name__ == "__main__":
    main()
