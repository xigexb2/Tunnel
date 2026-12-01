#!/usr/bin/env python3
"""逐件校验同一次构建的制品，并生成可审查的版本汇总。"""

import argparse
import json
from pathlib import Path
import re
import shutil
import tempfile

from pack import ARCHITECTURES, COMPONENTS, FULL_REVISION, archive_bundle, bundle_name, digest, write_json, write_text


SHA256 = re.compile(r"[0-9a-f]{64}")
BASE_FILES = {"Cargo.lock", "LICENSE", "dependencies.spdx.json", "verification.log"}
IMAGE_FILES = {"pnpm-lock.yaml", "images.tar.gz", "server-build.json", "client-build.json"}
COMPOSE_FILES = ("compose.yaml", ".env.example", "server.yml", "client.yml", "nginx-console.conf", "README.md")


def read_json(path):
    with path.open(encoding="utf-8") as document:
        return json.load(document)


def component(directory, revision):
    """确认成品文件集合、架构、来源及校验值均与清单相符。"""
    path = directory / "artifact.json"
    manifest = read_json(path)
    if manifest["component"] != directory.name or manifest["source"]["revision"] != revision:
        raise ValueError(f"{directory.name} 的制品身份或 Git 提交不匹配")
    declared = manifest["files"]
    if directory.name.startswith("client-"):
        platform = directory.name[len("client-"):]
        binary = "client.exe" if platform == "windows-x64" else "client"
        bundle = bundle_name("client", platform)
        if (manifest["kind"], manifest["platform"], manifest["binary"], manifest["bundle"]) != (
            "client", platform, binary, bundle
        ):
            raise ValueError(f"{directory.name} 的程序或平台不匹配")
        expected = BASE_FILES | {bundle}
    elif directory.name.startswith("server-"):
        platform = directory.name[len("server-"):]
        bundle = bundle_name("server", platform)
        if (manifest["kind"], manifest["platform"], manifest["binary"], manifest["bundle"]) != (
            "server", platform, "server", bundle
        ) or manifest["execution"] not in {"native", "emulated"}:
            raise ValueError(f"{directory.name} 的程序或验收平台不匹配")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", manifest["source_image_id"]):
            raise ValueError(f"{directory.name} 缺少对应服务端镜像 ID")
        expected = BASE_FILES | {"pnpm-lock.yaml", bundle}
    else:
        platform = directory.name[len("images-"):]
        if manifest["kind"] != "images" or manifest["platform"] != platform:
            raise ValueError(f"{directory.name} 的镜像平台不匹配")
        expected = BASE_FILES | IMAGE_FILES
        check_images(manifest)
    children = tuple(directory.iterdir())
    if set(declared) != expected or {asset.name for asset in children} != expected | {"artifact.json", "SHA256SUMS"}:
        raise ValueError(f"{directory.name} 的实际文件集合与制品约定不一致")
    if any(not asset.is_file() or asset.is_symlink() for asset in children):
        raise ValueError(f"{directory.name} 存在非普通文件")
    for name, value in declared.items():
        if not SHA256.fullmatch(value) or digest(directory / name) != value:
            raise ValueError(f"{directory.name}/{name} 的 SHA-256 核验失败")
    sums = {**declared, "artifact.json": digest(path)}
    expected_sums = "".join(f"{value}  {name}\n" for name, value in sorted(sums.items()))
    if (directory / "SHA256SUMS").read_text(encoding="utf-8") != expected_sums:
        raise ValueError(f"{directory.name} 的校验和文件不匹配")
    return manifest


def check_images(manifest):
    repositories = {"server": "xigexb-tunnels", "client": "xigexb-tunnelc"}
    images = manifest["images"]
    if set(images) != set(repositories):
        raise ValueError("镜像制品应同时包含 server 与 client")
    for role, repository in repositories.items():
        image = images[role]
        if image["name"] != f"{repository}:{manifest['source']['tag']}":
            raise ValueError(f"{role} 镜像的仓库或标签不匹配")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image["image_id"]):
            raise ValueError(f"{role} 镜像缺少完整镜像 ID")
    if manifest["execution"] not in {"native", "emulated"}:
        raise ValueError("镜像验收执行架构无效")


def release_note(source, manifests, completeness):
    lines = [
        f"# xigexb-tunnel {source['version']}",
        "",
        f"候选标识为 {source['tag']}，来源提交为 {source['revision']}。",
        "",
        "## 制品和实测日志",
        "",
    ]
    for item in manifests:
        name = item["component"]
        execution = item.get("execution")
        if item["kind"] == "server":
            label = "从已验收的对应架构镜像提取服务端与 Web 控制台"
        else:
            label = {"native": "原生镜像运行", "emulated": "QEMU 镜像运行"}.get(execution, "原生客户端运行")
        lines.append(f"- {name}，{label}。证据见 {name}/verification.log。")
    lines += [
        "",
        "## 验收范围",
        "",
        f"制品覆盖状态为 {completeness}。每个制品目录包含项目许可证、依赖锁文件、SPDX 清单及校验和。",
        "发布决策还需查阅对应制品的功能、容量、长稳和故障恢复验收报告。",
        "",
    ]
    return "\n".join(lines)


def check_server_images(manifests):
    by_name = {item["component"]: item for item in manifests}
    for arch in ARCHITECTURES:
        server = by_name.get(f"server-linux-{arch}")
        images = by_name.get(f"images-linux-{arch}")
        if server and images and (
            server["source_image_id"] != images["images"]["server"]["image_id"]
            or server["execution"] != images["execution"]
        ):
            raise ValueError(f"linux-{arch} 原生服务端与已验收镜像不一致")


def create_downloads(inputs, staging, manifests):
    downloads = staging / "downloads"
    downloads.mkdir()
    for item in manifests:
        if "bundle" in item:
            shutil.copyfile(inputs / item["component"] / item["bundle"], downloads / item["bundle"])
    source = Path(__file__).resolve().parents[3]
    compose = [(source / "deploy" / name, name, 0o644) for name in COMPOSE_FILES]
    compose.append((source / "LICENSE", "LICENSE", 0o644))
    archive_bundle(downloads / "xigexb-tunnel-compose.tar.gz", compose)
    write_text(downloads / "SHA256SUMS", "".join(
        f"{digest(path)}  {path.name}\n" for path in sorted(downloads.iterdir())
    ))


def assemble(inputs, output, revision, platform_check):
    names = {directory.name for directory in inputs.iterdir()}
    required = set(COMPONENTS)
    if platform_check == "full":
        if names != required:
            raise ValueError(f"多平台制品集合不完整。缺少 {sorted(required - names)}，额外 {sorted(names - required)}")
    elif not names or names - required:
        raise ValueError("候选制品目录为空或含未定义制品")
    manifests = [component(inputs / name, revision) for name in sorted(names)]
    source = manifests[0]["source"]
    if any(manifest["source"] != source for manifest in manifests):
        raise ValueError("全部制品的仓库、版本、标签及提交必须相同")
    check_server_images(manifests)
    if platform_check == "full" and any(item.get("execution") == "emulated" for item in manifests):
        raise ValueError("完整模式需要两个原生架构的镜像验收证据")
    completeness = "full" if names == required and all(
        item.get("execution") != "emulated" for item in manifests
    ) else "partial"
    if output.exists():
        raise FileExistsError(f"汇总目录已经存在 {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".tunnel-assembly-", dir=output.parent) as directory:
        staging = Path(directory) / output.name
        staging.mkdir()
        report = {
            "schema": 1,
            "source": source,
            "coverage": completeness,
            "missing_components": sorted(required - names),
            "components": manifests,
        }
        write_json(staging / "release.json", report)
        write_text(staging / "release-notes.md", release_note(source, manifests, completeness))
        for name in sorted(names):
            shutil.copytree(inputs / name, staging / name)
        create_downloads(inputs, staging, manifests)
        paths = sorted(path for path in staging.rglob("*") if path.is_file())
        write_text(
            staging / "SHA256SUMS",
            "".join(f"{digest(path)}  {path.relative_to(staging).as_posix()}\n" for path in paths),
        )
        staging.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("output", type=lambda path: Path(path).resolve())
    parser.add_argument("--revision", required=True)
    parser.add_argument("--platform-check", choices=("full", "partial"), default="full")
    args = parser.parse_args()
    if not FULL_REVISION.fullmatch(args.revision):
        parser.error("必须提供完整的 Git 提交哈希")
    if args.output == args.inputs or args.output in args.inputs.parents or args.inputs in args.output.parents:
        parser.error("制品输入和汇总输出必须独立")
    assemble(args.inputs, args.output, args.revision, args.platform_check)


if __name__ == "__main__":
    main()
