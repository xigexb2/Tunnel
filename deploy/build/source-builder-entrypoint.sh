#!/bin/sh
set -eu

# 仅从本地挂载或 GitHub 标签获取源码，本地挂载优先。
WORK=/workspace/source
rm -rf "$WORK"
mkdir -p "$WORK"
if [ "${SOURCE_MODE:-}" = "local" ]; then
    test -d /src-input
    # 不把宿主机的 Git 元数据、临时构建物和本地凭据带入构建容器。
    tar -C /src-input \
        --exclude=.git --exclude=.ignore --exclude=.local --exclude=target \
        --exclude=node_modules --exclude=dist --exclude=dist-embed \
        -cf - . | tar -C "$WORK" -xf -
elif [ "${SOURCE_MODE:-}" = "github" ]; then
    test -n "${GIT_REPOSITORY:-}" && test -n "${GIT_REF:-}"
    git clone --depth 1 --branch "$GIT_REF" "$GIT_REPOSITORY" "$WORK"
else
    echo "SOURCE_MODE 必须是 local 或 github" >&2
    exit 2
fi

test -f "$WORK/Cargo.toml"
test -f "$WORK/Cargo.lock"
jobs=${BUILD_JOBS:-2}
case "$jobs" in
    ''|*[!0-9]*) echo "BUILD_JOBS 必须是正整数" >&2; exit 2 ;;
esac
test "$jobs" -ge 1
test "$jobs" -le 30
cd "$WORK"
export CARGO_BUILD_JOBS="$jobs" CMAKE_BUILD_PARALLEL_LEVEL="$jobs"
if [ -d web/console ]; then
    cd web/console
    pnpm install --frozen-lockfile
    pnpm build
    cd "$WORK"
    test -s web/console/dist-embed/console.json
fi

build_role() {
    role=$1
    if [ "$role" = server ]; then
        if [ "$os" = windows ]; then
            test -s "$TUNNEL_LIBXML2_LIB_DIR/xml2.lib" || {
                echo "目标 $os/$arch 缺少对应目标架构的 xml2.lib" >&2
                exit 2
            }
        else
            test -s "$TUNNEL_LIBXML2_LIB_DIR/libxml2.a" || {
                echo "目标 $os/$arch 缺少对应目标架构的静态 libxml2" >&2
                exit 2
            }
        fi
    fi
    if [ "$os" = windows ]; then
        cargo xwin build --release --locked -p "$role" --target "$target"
        binary="$role.exe"
    else
        cargo build --release --locked -p "$role" --target "$target"
        binary=$role
    fi
    output="/output/xigexb-tunnel-${os}-${arch}-${role}"
    mkdir -p "$output"
    cp "target/$target/release/$binary" "$output/$binary"
    cp "deploy/$role/app.yml" "$output/app.yml"
    cp LICENSE "$output/LICENSE"
}

build_target() {
    spec=$1
    os=${spec%/*}
    arch=${spec#*/}
    case "$spec" in
        linux/amd64)
            target=x86_64-unknown-linux-musl
            export TUNNEL_LIBXML2_LIB_DIR=/opt/libxml2/linux-amd64/lib
            export PKG_CONFIG_PATH=/opt/libxml2/linux-amd64/lib/pkgconfig
            ;;
        linux/arm64)
            target=aarch64-unknown-linux-musl
            export TUNNEL_LIBXML2_LIB_DIR=/opt/libxml2/linux-arm64/lib
            export PKG_CONFIG_PATH=/opt/libxml2/linux-arm64/lib/pkgconfig
            export PKG_CONFIG_ALLOW_CROSS=1
            ;;
        windows/amd64)
            target=x86_64-pc-windows-msvc
            export XWIN_ARCH=x86_64 XWIN_CACHE_DIR=/opt/windows-sdk/x86_64
            export TUNNEL_LIBXML2_LIB_DIR=/opt/libxml2/windows-amd64/lib
            ;;
        windows/arm64)
            target=aarch64-pc-windows-msvc
            export XWIN_ARCH=aarch64 XWIN_CACHE_DIR=/opt/windows-sdk/aarch64
            export TUNNEL_LIBXML2_LIB_DIR=/opt/libxml2/windows-arm64/lib
            ;;
        macos/amd64)
            target=x86_64-apple-darwin
            export CC_x86_64_apple_darwin=/usr/local/bin/x86_64-apple-cc
            export CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER=/usr/local/bin/x86_64-apple-cc
            export TUNNEL_LIBXML2_LIB_DIR=/opt/libxml2/macos-amd64/lib
            ;;
        macos/arm64)
            target=aarch64-apple-darwin
            export CC_aarch64_apple_darwin=/usr/local/bin/aarch64-apple-cc
            export CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER=/usr/local/bin/aarch64-apple-cc
            export TUNNEL_LIBXML2_LIB_DIR=/opt/libxml2/macos-arm64/lib
            ;;
        *) echo "不支持的构建目标 $spec" >&2; exit 2 ;;
    esac
    if [ "$os" = windows ]; then
        command -v cargo-xwin >/dev/null 2>&1 || {
            echo "目标 $spec 需要内置 cargo-xwin 和 Windows SDK，当前镜像未提供" >&2
            exit 2
        }
        test -d "${WINDOWS_SDK_ROOT:-/opt/windows-sdk}/$XWIN_ARCH/xwin" || {
            echo "目标 $spec 缺少合法 Windows SDK，请构建带 windows-sdk 上下文的镜像" >&2
            exit 2
        }
    fi
    if [ "$os" = macos ]; then
        test -s "${MACOS_SDK_ROOT:-/opt/macos-sdk}/SDKSettings.json" || {
            echo "目标 $spec 缺少 macOS SDK，请构建带 macos-sdk 上下文的镜像" >&2
            exit 2
        }
    fi
    build_role server
    build_role client
    printf '%s\n' "源码构建完成：$spec，输出目录 /output/xigexb-tunnel-${os}-${arch}-<role>"
}

targets=${BUILD_TARGETS:-linux/amd64,linux/arm64,windows/amd64,windows/arm64,macos/amd64,macos/arm64}
old_ifs=$IFS
IFS=,
for spec in $targets; do
    test -n "$spec"
    build_target "$spec"
done
IFS=$old_ifs

# 生成可追溯的工具链和产物清单，校验文件不参与自身哈希。
{
    printf 'source_mode=%s\n' "${SOURCE_MODE:-unknown}"
    printf 'repository=%s\n' "${GIT_REPOSITORY:-local}"
    printf 'git_ref=%s\n' "${GIT_REF:-local}"
    printf 'targets=%s\n' "$targets"
    printf 'jobs=%s\n' "$jobs"
    rustc --version
    cargo --version
    zig version
    node --version
    npm --version
    pnpm --version
} > /output/BUILD-MANIFEST.txt
find /output -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > /output/SHA256SUMS
