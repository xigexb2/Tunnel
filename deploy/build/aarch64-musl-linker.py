#!/usr/bin/env python3
"""为 Rust 的 musl ARM64 目标提供无 QEMU 的 Zig 链接器适配。"""

import os
import pathlib
import sys


def main() -> None:
    """保留 Rust 传入的链接参数，并将 C 链接交给构建平台的 LLVM。"""
    args = [
        "--target=aarch64-linux-musl"
        if value in ("--target=aarch64-unknown-linux-musl", "aarch64-unknown-linux-musl")
        else value
        for value in sys.argv[1:]
    ]
    if "-nostartfiles" in args or "-nodefaultlibs" in args:
        linker_args: list[str] = []
        for value in args:
            if value.startswith("-Wl,"):
                linker_args.extend(item for item in value[4:].split(",") if item)
            elif value in ("-nostartfiles", "-nodefaultlibs", "-nostdlib"):
                continue
            elif value.startswith("-mfix-cortex-a53-") or value.startswith("-fuse-ld="):
                continue
            elif value.startswith("--target="):
                continue
            else:
                linker_args.append(value)
        # aws-lc-sys 可能需要 Zig 生成的运行库来补齐未定义行为检查符号。
        runtime = next(pathlib.Path("/root/.cache/zig").rglob("libubsan_rt.a"), None)
        if runtime is not None:
            linker_args.append(str(runtime))
        compiler_runtime = next(pathlib.Path("/root/.cache/zig").rglob("libcompiler_rt.a"), None)
        if compiler_runtime is not None:
            linker_args.append(str(compiler_runtime))
        os.execv("/usr/local/bin/tunnel-ld.lld", ["ld.lld", *linker_args])
    if "--target=aarch64-linux-musl" not in args:
        args.insert(0, "--target=aarch64-linux-musl")
    os.execvp("zig", ["zig", "cc", *args])


if __name__ == "__main__":
    main()
