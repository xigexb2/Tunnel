"""集中定义预制构建镜像的仓库、版本和运行平台。"""

from __future__ import annotations

import json
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

if __package__:
    from . import release_checks as checks
else:
    import release_checks as checks


DEFAULT_PULL_REGISTRY = "mirrors.sweetsbyte.com/docker"
DEFAULT_PUSH_REGISTRY = "mirrors.sweetsbyte.com/docker-public-local"
DEFAULT_NAMESPACE = "xigexb"
LOCK_FILE = Path(__file__).resolve().parents[1] / "build/images.lock.json"
DEFAULT_LIBXML2_VERSION = "2.15.4"
DEFAULT_LIBXML2_SHA256 = "98087fd181d9070724f3fbc65c7377db03038eb92bd882374daff44940138821"
RUST_TAG = "rust1.101.0-alpine3.25.1"
CONSOLE_TAG = "node26.15.1-pnpm12.31.0"
CROSS_TAGS = {"windows": f"{RUST_TAG}-xwin1", "macos": f"{RUST_TAG}-darwin1"}
LINUX_PLATFORMS = ("linux/amd64", "linux/arm64")
NATIVE_TARGETS = tuple(
    (role, os_name, arch)
    for os_name, machines in checks.MACHINES.items()
    for role in checks.native_roles(os_name)
    for arch in machines
)


@dataclass(frozen=True)
class Builder:
    """区分构建容器的运行架构和原生程序的目标架构。"""

    role: str
    os_name: str = ""
    arch: str = ""

    @property
    def name(self) -> str:
        return f"{self.role}-{self.os_name}-{self.arch}" if self.os_name else self.role

    @property
    def platforms(self) -> tuple[str, ...]:
        if not self.os_name:
            return LINUX_PLATFORMS
        return (f"linux/{self.arch}",) if self.os_name == "linux" else ("linux/amd64",)

    @property
    def dockerfile(self) -> str:
        """Linux 单架构版本复用对应通用镜像的子清单。"""
        if self.os_name == "linux":
            return ""
        kind = "cross" if self.os_name else self.role
        return f"deploy/build/Dockerfile.{kind}-builder"

    def tag(self, libxml2_version: str = DEFAULT_LIBXML2_VERSION) -> str:
        if self.os_name in CROSS_TAGS:
            return CROSS_TAGS[self.os_name]
        if self.role == "console":
            return CONSOLE_TAG
        if self.role == "server":
            return f"{RUST_TAG}-libxml2.{libxml2_version}"
        return RUST_TAG

    def reference(
        self,
        registry: str = DEFAULT_PULL_REGISTRY,
        namespace: str = DEFAULT_NAMESPACE,
        libxml2_version: str = DEFAULT_LIBXML2_VERSION,
        suffix: str = "",
    ) -> str:
        """版本标签包含实际使用的服务端 XML 库版本。"""
        repository = f"{registry.rstrip('/')}/{namespace}/xigexb-tunnel-build-{self.name}"
        return f"{repository}:{self.tag(libxml2_version)}{suffix}"

    def pinned(self) -> str:
        """正式程序构建只接受已经入库的版本，拒绝标签漂移。"""
        key = f"{self.name}:{self.tag()}"
        expected = read_lock().get(key)
        if not expected:
            raise ValueError(f"缺少构建镜像摘要 {key}")
        return f"{self.reference()}@{expected}"


def read_lock() -> dict[str, str]:
    """按仓库与版本锁定顶层摘要，允许相同制品在不同仓库入口使用。"""
    data = json.loads(LOCK_FILE.read_bytes())
    if not isinstance(data, dict) or not all(
        isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) for value in data.values()
    ):
        raise ValueError(f"镜像摘要清单无效 {LOCK_FILE}")
    return data


def record_versions(versions: dict[str, str]) -> None:
    """已有版本只读，新增记录使用同目录临时文件原子替换。"""
    locked = read_lock()
    for key, actual in versions.items():
        if locked.setdefault(key, actual) != actual:
            raise ValueError(f"{key} 已锁定其他摘要，请使用新版本")
    payload = (json.dumps(locked, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if LOCK_FILE.read_bytes() == payload:
        return
    with tempfile.NamedTemporaryFile(dir=LOCK_FILE.parent, delete=False) as output:
        staging = Path(output.name)
        output.write(payload)
    try:
        staging.replace(LOCK_FILE)
    finally:
        staging.unlink(missing_ok=True)


BASE_IMAGES = tuple(Builder(role) for role in ("console", "client", "server"))
NATIVE_IMAGES = tuple(Builder(*target) for target in NATIVE_TARGETS)


def native_builder(role: str, os_name: str, arch: str) -> str:
    """只允许正式发布清单中的角色、系统和架构组合。"""
    if (role, os_name, arch) not in NATIVE_TARGETS:
        raise ValueError(f"不支持的构建目标 {role}/{os_name}/{arch}")
    return Builder(role, os_name, arch).pinned()


def console_builder() -> str:
    """返回固定版本的管理台构建镜像。"""
    return Builder("console").pinned()
