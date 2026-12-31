#!/bin/sh
# 使用镜像内置的 Apple SDK 交叉编译目标静态库，避免系统动态库影响 WAF 的 XML 能力。
set -eu
: "${SDKROOT:?}" "${MACOSX_DEPLOYMENT_TARGET:?}" "${LIBXML2_VERSION:?}" "${LIBXML2_SHA256:?}"
install_dir=${TUNNEL_LIBXML2_INSTALL_DIR:-/opt/libxml2}
case "$TARGET_CPU" in
    amd64) cpu=x86_64; arch=x86_64 ;;
    arm64) cpu=aarch64; arch=arm64 ;;
    *) echo '不支持的 macOS 目标架构' >&2; exit 2 ;;
esac
jobs=${LIBXML2_BUILD_JOBS:-8}
case "$jobs" in ''|*[!0-9]*|0) echo '编译并发数无效' >&2; exit 2 ;; esac
test "$(cat /etc/tunnel-rust-target)" = "$cpu-apple-darwin"
/opt/tunnel/bin/check-macos-sdk
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
if [ -f /cache/libxml2.tar.xz ]; then
    cp /cache/libxml2.tar.xz .
else
    wget -O libxml2.tar.xz "https://download.gnome.org/sources/libxml2/${LIBXML2_VERSION%.*}/libxml2-$LIBXML2_VERSION.tar.xz"
fi
echo "$LIBXML2_SHA256  libxml2.tar.xz" | sha256sum -c -
tar -xJf libxml2.tar.xz
cc=$(command -v "$cpu-apple-cc")
linker=$cc
if [ "$cpu" = aarch64 ] && [ -n "${TUNNEL_ZIG_CC_AARCH64_APPLE_DARWIN:-}" ]; then
    cc=$TUNNEL_ZIG_CC_AARCH64_APPLE_DARWIN
elif [ "$cpu" = x86_64 ] && [ -n "${TUNNEL_ZIG_CC_X86_64_APPLE_DARWIN:-}" ]; then
    cc=$TUNNEL_ZIG_CC_X86_64_APPLE_DARWIN
fi
cmake -S "libxml2-$LIBXML2_VERSION" -B out -G 'Unix Makefiles' \
    -DCMAKE_SYSTEM_NAME=Darwin -DCMAKE_SYSTEM_PROCESSOR="$arch" \
    -DCMAKE_OSX_ARCHITECTURES="$arch" -DCMAKE_OSX_SYSROOT="$SDKROOT" \
    -DCMAKE_OSX_DEPLOYMENT_TARGET="$MACOSX_DEPLOYMENT_TARGET" \
    -DCMAKE_C_COMPILER="$cc" -DCMAKE_AR="$(command -v llvm-ar)" \
    -DCMAKE_RANLIB="$(command -v llvm-ranlib)" \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$install_dir" \
    -DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DLIBXML2_WITH_PROGRAMS=OFF -DLIBXML2_WITH_TESTS=OFF -DLIBXML2_WITH_PYTHON=OFF \
    -DLIBXML2_WITH_ZLIB=OFF -DLIBXML2_WITH_ICONV=OFF -DLIBXML2_WITH_ICU=OFF \
    -DLIBXML2_WITH_HTTP=OFF -DLIBXML2_WITH_LEGACY=OFF -DLIBXML2_WITH_MODULES=OFF
cmake --build out --parallel "$jobs"
cmake --install out
lib="$install_dir/lib/libxml2.a"
test -s "$lib"
llvm-nm --defined-only "$lib" > symbols
for symbol in xmlReadMemory xmlXPathEvalExpression xmlSchemaParse xmlValidateDtd; do
    grep -Eq "[[:space:]]_${symbol}$" symbols
done
# 将库内各目标文件全部交给链接器，检查架构、符号和系统库依赖。
printf '%s\n' 'int main(void) { return 0; }' > probe.c
# Zig 负责目标架构的 C 编译，最终链接交给带 SDK 版本识别能力的 Apple Clang wrapper。
"$linker" probe.c "-Wl,-force_load,$lib" -o probe
llvm-objdump --macho --private-headers probe > headers
# llvm-objdump 不同版本会在 SDK 行尾追加字段，只核对 SDK 主次版本。
grep -Eq 'sdk[[:space:]]+27\.3(\.0)?' headers
llvm-objdump --macho --dylibs-used probe > libraries
if grep -Fq 'libxml2' libraries; then
    echo '静态链接检查不通过，意外依赖系统 libxml2' >&2
    exit 1
fi
