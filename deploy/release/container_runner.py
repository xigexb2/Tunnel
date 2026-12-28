"""为构建与打包容器统一限制挂载范围，并按本次调用记录回收容器"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import BinaryIO


def mount(source: Path, dest: str, *, readonly: bool = False) -> list[str]:
    """只允许单个绑定目录或文件，禁止路径插入额外挂载选项"""
    if any(char in str(source) for char in ',"\r\n'):
        raise ValueError("Docker 挂载路径不得包含逗号、双引号或换行符")
    options = ",readonly" if readonly else ""
    return ["--mount", f"type=bind,source={source},target={dest}{options}"]


def run(command: list[str], cid: Path, timeout: int, *, stdin: BinaryIO | None = None) -> None:
    """只清理本次启动且拥有独立标识文件的容器，不处理已有容器"""
    if cid.exists() or cid.is_symlink():
        raise ValueError("容器标识路径已被占用")
    try:
        subprocess.run(command, stdin=stdin, check=True, timeout=timeout)
    except (KeyboardInterrupt, subprocess.TimeoutExpired):
        if cid.is_file() and not cid.is_symlink():
            identifier = cid.read_text(encoding="ascii").strip()
            if re.fullmatch(r"[0-9a-f]{64}", identifier):
                subprocess.run(["docker", "rm", "-f", identifier], timeout=60, check=False)
        raise
    finally:
        cid.unlink(missing_ok=True)
