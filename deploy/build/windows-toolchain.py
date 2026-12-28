"""准备固定版本的 Windows 交叉构建工具链，应用依赖由每次构建单独解析。"""

import hashlib
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

# 对应 Visual Studio 18.13.2 正式通道的 MSVC 14.52.37029 与 Windows SDK 10.0.26100.9457。
BASE = "https://download.visualstudio.microsoft.com/download/pr/aad09a18-fd5d-45d3-91e5-9fc87e932d9f"
TARGETS = {
    "x86_64": {
        "arch": "x64",
        "sdk": "55170236ce14d38d5b47293da1188595a487f91140ebe97750422ef9b3b31f05",
        "crt": "6edd6287ecc29f70b9e80aa2f2405a677c113b32181632995ea7f2776ff7a821",
        "redist": "40d09d7e3ee369b84c7fb47cb76e773c54f2614e24d72fbcbf38a3821f67f86b",
    },
    "aarch64": {
        "arch": "arm64",
        "sdk": "b65799d2cc663d8d97b17ab77f489bdabcd540b8f1bc20cc9912b665711a08b5",
        "crt": "5a20239a64977fbe015bea66f9d422c85777097293c9823e44e6b5da0c3f735a",
        "redist": "3ec7dc6c7d665e64b86f0f517d090377e9f08b4b479447e163ecc2376d481613",
    },
}


def verify_tree(root: Path, name: str, expected: str) -> None:
    """校验解包后全部普通文件的内容和相对路径，不受归档时间或属主影响。"""
    result = hashlib.sha256()
    folder = root / name
    for path in sorted(folder.rglob("*"), key=lambda p: p.as_posix()):
        if path.is_symlink():
            if not path.resolve(strict=True).is_relative_to(folder):
                raise ValueError(f"{name} 包含越界链接")
        elif path.is_file():
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            result.update(f"{digest}  {path.relative_to(root).as_posix()}\n".encode())
    if result.hexdigest() != expected:
        raise ValueError(f"{name} 内容与锁定版本不符，请核对正式通道后更新版本和摘要")


def install_runtime(cache: Path, root: Path, target: dict[str, str]) -> None:
    """只保留选定目标架构的正式 CRT 运行库，排除不可分发的调试组件。"""
    arch = target["arch"]
    filename = f"Microsoft.VC.14.52.CRT.Redist.{arch.upper()}.base.vsix"
    digest = target["redist"]
    payload = cache / filename
    with tempfile.TemporaryDirectory() as temporary:
        if not payload.is_file():
            payload = Path(temporary) / filename
            subprocess.run(
                ["curl", "--fail", "--silent", "--show-error", "--retry", "3", "--max-time", "300",
                 "--location", "--proto", "=https", "-o", payload, f"{BASE}/{digest}/{filename}"],
                check=True,
            )
        if hashlib.sha256(payload.read_bytes()).hexdigest() != digest:
            raise ValueError("MSVC 运行库校验失败")
        root.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(payload) as archive:
            for file in archive.namelist():
                if not file.startswith(f"Contents/VC/Redist/MSVC/14.52.37025/{arch}/Microsoft.VC145.CRT/"):
                    continue
                if not file.endswith(".dll"):
                    continue
                dest = root / Path(file).name
                # 微软为 ARM64 附带的 x64 兼容组件独立放置，避免误当作原生 DLL。
                if arch == "arm64" and dest.name == "vcruntime140_1.dll":
                    dest = root / "compat-x64" / dest.name
                    dest.parent.mkdir(exist_ok=True)
                dest.write_bytes(archive.read(file))
        for file in ("msvcp140.dll", "vcruntime140.dll"):
            if not (root / file).is_file():
                raise ValueError(f"缺少运行库 {file}")


def main() -> None:
    """下载仅发生在预制镜像阶段，也可使用已缓存的同架构工具链。"""
    cpu = os.environ["XWIN_ARCH"]
    target = TARGETS[cpu]
    cache = Path("/cache")
    root = Path(os.environ["XWIN_CACHE_DIR"]) / "xwin"
    if (cache / "xwin/DONE").is_file():
        shutil.copytree(cache / "xwin", root, symlinks=True)
    else:
        subprocess.run(["cargo", "xwin", "cache", "xwin"], check=True, timeout=3600)
    if (root / "DONE").read_text().splitlines()[0] != cpu:
        raise ValueError("工具链架构不匹配")
    for name in ("sdk", "crt"):
        verify_tree(root, name, target[name])
    install_runtime(cache, Path(os.environ["MSVC_REDIST_DIR"]), target)


if __name__ == "__main__":
    main()
