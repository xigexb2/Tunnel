"""集中定义预制构建镜像的仓库、版本和运行平台。"""

from __future__ import annotations

import json
import os
import re
import subprocess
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
ZIG_TAG = "zig0.17.1-r6"
ZIG_VERSION = "0.17.1"
NETWORK_REVISION = "net1"
CONSOLE_TAG = f"node26.15.1-pnpm12.31.0-{NETWORK_REVISION}"
PACKAGER_TAG = f"python3-{NETWORK_REVISION}"
MACOS_SDK = checks.MACOS_SDK
MACOS_SDK_ROOT = "/opt/macos-sdk"
MACOS_ARCHES = ("x86_64", "arm64")
MACOS_REQUIREMENT = f"macOS SDK {MACOS_SDK}，架构须含 {', '.join(MACOS_ARCHES)}"
WINDOWS_SDK = "10.0.26100.9457"
MSVC_CRT = "14.52.37029"
CROSS_TAGS = {
    "windows": f"rust1.101.0-xwin0.25.0-sdk{WINDOWS_SDK}-crt{MSVC_CRT}-r4-{ZIG_TAG}-{NETWORK_REVISION}",
    "macos": f"{RUST_TAG}-darwin4-sdk{MACOS_SDK}-{ZIG_TAG}-{NETWORK_REVISION}",
}
LINUX_CROSS_TAG = f"{RUST_TAG}-{ZIG_TAG}-{NETWORK_REVISION}"
PROXY_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
PROXY_ENV = (*PROXY_NAMES, *(name.lower() for name in PROXY_NAMES))
BUILD_ENV = (
    *PROXY_ENV, "CARGO_HTTP_PROXY", "TUNNEL_CARGO_INDEX", "NPM_CONFIG_REGISTRY",
    "PNPM_CONFIG_REGISTRY", "TUNNEL_NPM_REGISTRY", "RUSTUP_DIST_SERVER", "RUSTUP_UPDATE_ROOT",
)


def is_relative_to(path: Path, root: Path) -> bool:
    """兼容 Python 3.8，判断路径是否位于指定目录内。"""
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True
LINUX_PLATFORMS = ("linux/amd64", "linux/arm64")
NATIVE_TARGETS = tuple(
    (role, os_name, arch)
    for os_name, machines in checks.MACHINES.items()
    # macOS 服务端使用同架构的客户端工具链，首次发布时先准备所有客户端。
    for role in sorted(checks.native_roles(os_name), key=lambda value: value == "server")
    for arch in machines
)


def network_options(*, buildx: bool = False) -> list[str]:
    """按名称传递白名单参数，命令行和预览均不展开代理凭据"""
    # BuildKit 的预定义代理参数默认不会写入镜像历史，其他配置仅在运行容器时传入。
    names = PROXY_ENV if buildx else BUILD_ENV
    flag = "--build-arg" if buildx else "--env"
    return [part for name in names if name in os.environ for part in (flag, name)]


def check_macos_settings(path: Path) -> None:
    """核对 SDK 内部标识，避免以重命名目录或单架构 SDK 构建双架构程序"""
    try:
        settings = json.loads(path.read_bytes())
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"无法读取 SDKSettings.json，需要 {MACOS_REQUIREMENT}") from error
    if not isinstance(settings, dict):
        raise ValueError(f"SDKSettings.json 格式错误，需要 {MACOS_REQUIREMENT}")
    version = settings.get("Version")
    canonical = settings.get("CanonicalName")
    targets = settings.get("SupportedTargets")
    macos = targets.get("macosx") if isinstance(targets, dict) else None
    arches = macos.get("Archs") if isinstance(macos, dict) else None
    if (
        version != MACOS_SDK or canonical != f"macosx{MACOS_SDK}"
        or not isinstance(arches, list) or not all(arch in arches for arch in MACOS_ARCHES)
    ):
        raise ValueError(
            f"需要 {MACOS_REQUIREMENT}，规范名 macosx{MACOS_SDK}，"
            f"实际版本 {version!r}，规范名 {canonical!r}，架构 {arches!r}"
        )


def macos_sdk(*, preview: bool) -> Path:
    """首次预制客户端工具链前核对 SDK 声明和关键文件，预览时不读取本机 SDK"""
    if preview:
        return Path("<MACOS_SDK_DIR>")
    value = os.environ.get("MACOS_SDK_DIR")
    if not value:
        raise ValueError(f"请设置 MACOS_SDK_DIR，需要 {MACOS_REQUIREMENT}")
    source = Path(value).resolve()
    root = Path(__file__).resolve().parents[2]
    if (
        is_relative_to(root, source) or source == root / ".ignore"
        or any(is_relative_to(source, root / part) for part in (".local", ".git"))
    ):
        raise ValueError(f"MACOS_SDK_DIR 必须使用独立目录，需要 {MACOS_REQUIREMENT}")
    for relative in ("SDKSettings.json", "usr/lib/libSystem.tbd", "usr/include/stdlib.h", "usr/include/stdio.h"):
        path = source / relative
        if not path.is_file() or not is_relative_to(path.resolve(), source) or not path.stat().st_size:
            raise ValueError(f"MACOS_SDK_DIR 缺少有效的 {relative}，需要 {MACOS_REQUIREMENT}")
    check_macos_settings(source / "SDKSettings.json")
    return source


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
        if self.role == "packager":
            return ("linux/amd64",)
        if not self.os_name:
            return LINUX_PLATFORMS
        if self.is_linux_cross:
            return ("linux/amd64",)
        return (f"linux/{self.arch}",) if self.os_name == "linux" else ("linux/amd64",)

    @property
    def is_linux_cross(self) -> bool:
        """Linux ARM64 使用 AMD64 容器和 Zig 交叉链，避免 QEMU 执行 rustc。"""
        return self.os_name == "linux" and self.arch == "arm64"

    @property
    def dockerfile(self) -> str:
        """Linux 单架构版本复用对应通用镜像的子清单。"""
        if self.is_linux_cross:
            return "deploy/build/Dockerfile.linux-cross-builder"
        if self.os_name == "linux":
            return ""
        if self.os_name == "macos" and self.role == "server":
            return "deploy/build/Dockerfile.macos-server-builder"
        kind = "cross" if self.os_name else self.role
        return f"deploy/build/Dockerfile.{kind}-builder"

    def tag(self, libxml2_version: str = DEFAULT_LIBXML2_VERSION) -> str:
        """交叉镜像单独标记 SDK 和工具链版本，只有服务端携带 XML 库"""
        xml = f"-libxml2.{libxml2_version}" if self.role == "server" else ""
        if self.os_name in CROSS_TAGS:
            return CROSS_TAGS[self.os_name] + xml
        if self.is_linux_cross:
            return LINUX_CROSS_TAG + xml
        if self.role == "console":
            return CONSOLE_TAG
        if self.role == "packager":
            return PACKAGER_TAG
        return f"{RUST_TAG}{xml}-{NETWORK_REVISION}"

    def reference(
        self,
        registry: str = DEFAULT_PULL_REGISTRY,
        namespace: str = DEFAULT_NAMESPACE,
        libxml2_version: str = DEFAULT_LIBXML2_VERSION,
        suffix: str = "",
    ) -> str:
        """所有构建镜像共用仓库入口和命名空间，摘要锁键与仓库路径独立"""
        prefix = f"{registry.rstrip('/')}/{namespace}"
        return f"{prefix}/xigexb-tunnel-build-{self.name}:{self.tag(libxml2_version)}{suffix}"

    def pinned(self, *, preview: bool = False) -> str:
        """仅在预览时展示待锁定标签，实际构建必须命中已核验的版本"""
        key = f"{self.name}:{self.tag()}"
        expected = read_lock().get(key)
        if not expected:
            if preview:
                return self.reference()
            raise ValueError(f"缺少构建镜像摘要 {key}，请先核验并锁定，或用 --local-images 本地验证")
        return f"{self.reference()}@{expected}"

    def local_reference(self, libxml2_version: str = DEFAULT_LIBXML2_VERSION, suffix: str = "") -> str:
        """本地验证使用独立仓库名，避免影响正式版本的缓存标签"""
        return f"local/xigexb-tunnel-build-{self.name}:{self.tag(libxml2_version)}{suffix}"

    def check_cross_config(self, config: dict, libxml2_version: str = DEFAULT_LIBXML2_VERSION) -> None:
        """按角色和目标检查交叉镜像，macOS 的本地验证与正式锁定使用同一套条件"""
        labels = config.get("Labels")
        if not isinstance(labels, dict):
            raise ValueError(f"{self.name} 缺少交叉构建标签")
        required = {
            "target-os": self.os_name,
            "target-cpu": self.arch,
            "role": self.role,
            "zig": ZIG_VERSION,
        }
        if self.os_name == "macos":
            required.update({"macos-sdk": MACOS_SDK, "macos-sdk-bundled": "1"})
            env = config.get("Env")
            expected = f"SDKROOT={MACOS_SDK_ROOT}"
            if (
                not isinstance(env, list) or not all(isinstance(item, str) for item in env)
                or [item for item in env if item.partition("=")[0] == "SDKROOT"] != [expected]
            ):
                raise ValueError(f"{self.name} 必须唯一声明 {expected}")
        if self.os_name == "windows":
            required.update({
                "windows-sdk": WINDOWS_SDK, "msvc-crt": MSVC_CRT,
                "msvc-headers": MSVC_CRT, "msvc-redist": MSVC_CRT,
            })
        if self.role == "server":
            required["libxml2"] = libxml2_version
        elif "org.xigexb.builder.libxml2" in labels:
            raise ValueError(f"{self.name} 不应包含服务端 XML 库标签")
        for key, value in required.items():
            if labels.get(f"org.xigexb.builder.{key}") != value:
                raise ValueError(f"{self.name} 缺少或错误设置了目标标签 {key}={value}")

    def for_build(self, *, local: bool, preview: bool) -> str:
        """本地验证以本机镜像 ID 隔离缓存并固定实际运行对象，不访问远程仓库"""
        if not local:
            return self.pinned(preview=preview)
        return self.local_reference() if preview else self.inspect_local()

    def inspect_local(self, suffix: str = "") -> str:
        """先从本机确认架构和内置 SDK，禁止缺失镜像时自动查找同名的远端标签"""
        tag = self.local_reference(suffix=suffix)
        fields = "{{.Id}} {{.Os}}/{{.Architecture}}"
        if self.os_name == "macos":
            # 只取标签和 SDKROOT，其他环境变量可能包含与当前验证无关的敏感信息。
            fields += (
                "\n{{json .Config.Labels}}\n"
                '{{range .Config.Env}}{{if eq (index (split . "=") 0) "SDKROOT"}}{{println .}}{{end}}{{end}}'
            )
        identity = subprocess.check_output(
            ["docker", "image", "inspect", "--format", fields, tag],
            text=True, timeout=30,
        ).strip()
        summary, _, metadata = identity.partition("\n")
        image_id, _, platform = summary.partition(" ")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) or platform != self.platforms[0]:
            raise ValueError(f"本地镜像 {tag} 缺少有效 ID 或平台不是 {self.platforms[0]}")
        if self.os_name == "macos":
            labels, _, environment = metadata.partition("\n")
            self.check_cross_config({"Labels": json.loads(labels or "null"), "Env": environment.splitlines()})
        return image_id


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


BASE_IMAGES = tuple(Builder(role) for role in ("console", "client", "server", "packager"))
# Endpoint 启用本地 WAF，需要带 libxml2 的服务端构建工具链。
# 这里只复用服务端原生依赖，不会把服务端程序编译进 Endpoint。
NATIVE_IMAGES = tuple(Builder(*target) for target in NATIVE_TARGETS if target[0] != "endpoint")


def native_builder(
    role: str, os_name: str, arch: str, *, local: bool = False, preview: bool = False,
) -> str:
    """只允许正式发布清单中的角色、系统和架构组合。"""
    if (role, os_name, arch) not in NATIVE_TARGETS:
        raise ValueError(f"不支持的构建目标 {role}/{os_name}/{arch}")
    # Endpoint 的本地 WAF 依赖 libxml2，必须使用服务端工具链中的目标架构静态库。
    image_role = "server" if role == "endpoint" else role
    return Builder(image_role, os_name, arch).for_build(local=local, preview=preview)


def console_builder(*, local: bool = False, preview: bool = False) -> str:
    """管理台与原生程序使用同一套镜像来源规则"""
    return Builder("console").for_build(local=local, preview=preview)
