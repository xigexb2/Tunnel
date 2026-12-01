#!/usr/bin/env bash
# 基于冻结源码构建、验证并归档同架构 Linux 镜像及服务端程序
set -euo pipefail

if (( $# < 3 || $# > 5 )); then
    echo "用法：$0 <Git 归档 tar> <制品根目录> <amd64|arm64> [发布标签或空值] [QEMU 路径]" >&2
    exit 2
fi

source_archive=$(realpath -- "$1")
output_root=$(realpath -m -- "$2")
architecture=$3
release_tag=${4:-}
emulator=${5:-}
case "$architecture" in
    amd64|arm64) ;;
    *) echo "镜像架构只支持 amd64 和 arm64" >&2; exit 2 ;;
esac

revision=$(git get-tar-commit-id < "$source_archive")
if [[ -n "${TUNNEL_RELEASE_EXPECTED_REVISION:-}" && "$revision" != "$TUNNEL_RELEASE_EXPECTED_REVISION" ]]; then
    echo "源码归档与本次集成验收的 Git 提交不一致" >&2
    exit 2
fi
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
source_root="$scratch/source"
mkdir "$source_root"
tar -xf "$source_archive" -C "$source_root"

packer="$source_root/.github/scripts/release/pack.py"
source_options=(--source "$source_root" --source-archive "$source_archive" --revision "$revision" --tag "$release_tag")
identity=$(python3 "$packer" "${source_options[@]}" source)
read -r version image_tag < <(python3 -c 'import json, sys; data = json.load(sys.stdin); print(data["version"], data["tag"])' <<< "$identity")
docker_architecture=$(docker info --format '{{.Architecture}}')
case "$docker_architecture" in
    x86_64|amd64) native_architecture=amd64 ;;
    aarch64|arm64) native_architecture=arm64 ;;
    *) echo "当前 Docker 守护进程架构不受支持" >&2; exit 2 ;;
esac

execution=native
smoke_options=()
if [[ "$architecture" != "$native_architecture" ]]; then
    execution=emulated
    if [[ -n "$emulator" ]]; then
        smoke_options+=(--emulator "$emulator")
    fi
elif [[ -n "$emulator" ]]; then
    echo "QEMU 参数仅适用于异架构镜像验收" >&2
    exit 2
fi

server_image="xigexb-tunnels:$image_tag"
client_image="xigexb-tunnelc:$image_tag"
if [[ -e "$output_root/images-linux-$architecture" || -e "$output_root/server-linux-$architecture" ]]; then
    echo "目标架构已有制品，请选择新的输出目录" >&2
    exit 2
fi

build_image() {
    local role=$1 image=$2
    docker buildx build --load --platform "linux/$architecture" --target "$role" \
        --file "$source_root/deploy/Dockerfile" \
        --label "org.opencontainers.image.revision=$revision" \
        --label "org.opencontainers.image.version=$version" \
        --label "org.opencontainers.image.source=https://github.com/xigexb2/Tunnel" \
        --metadata-file "$scratch/$role-build.json" --tag "$image" "$source_root"
}

build_image server "$server_image"
build_image client "$client_image"
python3 "$source_root/.github/scripts/container-smoke.py" \
    "$architecture" "$server_image" "$client_image" "${smoke_options[@]}" | tee "$scratch/verification.log"
python3 "$packer" "${source_options[@]}" container \
    --arch "$architecture" --execution "$execution" --output-root "$output_root" \
    --server-build "$scratch/server-build.json" --client-build "$scratch/client-build.json" \
    --verification "$scratch/verification.log" --syft "${TUNNEL_RELEASE_SYFT:-syft}"
python3 "$packer" "${source_options[@]}" server \
    --arch "$architecture" --execution "$execution" --output-root "$output_root" \
    --verification "$scratch/verification.log" --syft "${TUNNEL_RELEASE_SYFT:-syft}"
