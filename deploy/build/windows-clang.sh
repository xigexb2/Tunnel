#!/bin/sh
# cargo-xwin 为 clang-cl 生成 /imsvc，部分原生依赖在 ARM64 上改用 clang 编译汇编文件。
set -eu
case "$0" in
    *clang-cl) exec /usr/lib/llvm23/bin/clang-cl "$@" ;;
esac
for arg do
    shift
    if [ "$arg" = /imsvc ]; then arg=-isystem; fi
    set -- "$@" "$arg"
done
exec /usr/lib/llvm23/bin/clang "$@"
