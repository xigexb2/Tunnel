#!/bin/sh
# 使用当前目标的 Windows SDK 和 CRT 生成可静态链接的 XML 库。
set -eu
: "${XWIN_CACHE_DIR:?}" "${XWIN_ARCH:?}" "${LIBXML2_VERSION:?}" "${LIBXML2_SHA256:?}"
install_dir=${TUNNEL_LIBXML2_INSTALL_DIR:-/opt/libxml2}
jobs=${LIBXML2_BUILD_JOBS:-8}
case "$jobs" in ''|*[!0-9]*|0) echo '编译并发数无效' >&2; exit 2 ;; esac
root="$XWIN_CACHE_DIR/xwin"
target="$XWIN_ARCH-pc-windows-msvc"
test "$(head -1 "$root/DONE")" = "$XWIN_ARCH"
export INCLUDE="$root/crt/include;$root/sdk/include/ucrt;$root/sdk/include/um;$root/sdk/include/shared"
export LIB="$root/crt/lib/$XWIN_ARCH;$root/sdk/lib/ucrt/$XWIN_ARCH;$root/sdk/lib/um/$XWIN_ARCH"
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
cmake -S "libxml2-$LIBXML2_VERSION" -B out -G Ninja \
    -DCMAKE_SYSTEM_NAME=Windows -DCMAKE_SYSTEM_PROCESSOR="$XWIN_ARCH" \
    -DCMAKE_C_COMPILER=clang-cl -DCMAKE_C_COMPILER_TARGET="$target" \
    -DCMAKE_LINKER=lld-link -DCMAKE_AR="$(command -v llvm-lib)" \
    -DCMAKE_RC_COMPILER=llvm-rc -DCMAKE_MT=llvm-mt \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$install_dir" \
    -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY -DBUILD_SHARED_LIBS=OFF \
    -DLIBXML2_WITH_PROGRAMS=OFF -DLIBXML2_WITH_TESTS=OFF -DLIBXML2_WITH_PYTHON=OFF \
    -DLIBXML2_WITH_ZLIB=OFF -DLIBXML2_WITH_ICONV=OFF -DLIBXML2_WITH_ICU=OFF \
    -DLIBXML2_WITH_HTTP=OFF -DLIBXML2_WITH_LEGACY=OFF -DLIBXML2_WITH_MODULES=OFF
cmake --build out --parallel "$jobs" > build.log 2>&1 || {
    grep -E "error:|error [A-Z]+[0-9]+|FAILED|fatal|No such file" build.log | head -40 >&2
    tail -6 build.log >&2
    exit 1
}
cmake --install out
cd "$install_dir/lib"
ln -s libxml2s.lib xml2.lib
test -s xml2.lib
llvm-nm --defined-only xml2.lib > "$work/symbols"
for symbol in xmlReadMemory xmlXPathEvalExpression xmlSchemaParse xmlValidateDtd; do
    grep -Eq "[[:space:]]$symbol$" "$work/symbols"
done
