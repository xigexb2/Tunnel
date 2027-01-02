ARG CONSOLE_BUILDER_IMAGE=mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-console:node26.15.1-pnpm12.31.0-net1@sha256:a04fa7d97d3f5d3081cc70ed997813ed7936e36752146a11ffc96c9a97f44319
ARG CLIENT_BUILDER_IMAGE=mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-client:rust1.101.0-alpine3.25.1-net1@sha256:476cb836e7c87cc6f047e8c0f7de1680f14fae4b90f43231b7c1a32fe354b67f
ARG SERVER_BUILDER_IMAGE=mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-server:rust1.101.0-alpine3.25.1-libxml2.2.15.4-net1@sha256:0b33e66a225d478eda7544c7ba8b6d8632320cd1fd0717477039c26abd70b139
# ARM64 服务端运行镜像在 AMD64 构建平台复用专用 libxml2 交叉工具链。
ARG SERVER_ARM64_BUILDER_IMAGE=mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-server-linux-arm64:rust1.101.0-alpine3.25.1-zig0.17.1-r6-net1-libxml2.2.15.4@sha256:35e6487f55f127e6fea0f799fc794a61752a3ef8f2df7dfe84be99836b8219ba
ARG LIBXML2_SHARED_DIR=/opt/libxml2-shared
ARG ALPINE_IMAGE=mirrors.sweetsbyte.com/docker/library/alpine:3.25.1
ARG BUSYBOX_IMAGE=mirrors.sweetsbyte.com/docker/library/busybox:1.37.0

# 管理台只输出静态资源，多个目标架构共用原生构建结果。
FROM --platform=$BUILDPLATFORM ${CONSOLE_BUILDER_IMAGE} AS web
ARG BUILDPLATFORM
ARG CONSOLE_BUILDER_IMAGE
ARG NPM_REGISTRY=https://registry.npmmirror.com
ENV NPM_CONFIG_REGISTRY=${NPM_REGISTRY}
WORKDIR /build
COPY web/console/package.json web/console/pnpm-lock.yaml web/console/pnpm-workspace.yaml ./
RUN --mount=type=cache,id=tunnel-console-pnpm-store-${BUILDPLATFORM}-${CONSOLE_BUILDER_IMAGE},target=/pnpm/store \
    pnpm config set registry "${NPM_REGISTRY}" && \
    pnpm install --frozen-lockfile --store-dir /pnpm/store
COPY web/console/ ./
RUN pnpm build

# 用完整镜像引用隔离工具链版本。对同一目标的编译和复制加锁，避免并行构建串用产物。
# 固定在构建平台运行交叉工具链，禁止在单架构构建节点上通过 QEMU 执行编译器。
FROM --platform=$BUILDPLATFORM ${SERVER_ARM64_BUILDER_IMAGE} AS server-arm64-tools

FROM --platform=$BUILDPLATFORM ${SERVER_BUILDER_IMAGE} AS server-toolchain
ARG TARGETARCH
COPY deploy/build/aarch64-musl-linker.py /usr/local/bin/aarch64-musl-linker.py
COPY --from=server-arm64-tools /opt/libxml2-arm64 /opt/libxml2-arm64
COPY --from=server-arm64-tools /opt/libxml2-arm64-shared /opt/libxml2-arm64-shared
RUN if [ "$TARGETARCH" = "arm64" ]; then \
        if ! command -v zig >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then \
            apk add --no-cache zig python3; \
        fi && \
        if ! rustup target list --installed | grep -Fx 'aarch64-unknown-linux-musl' >/dev/null; then \
            rustup target add aarch64-unknown-linux-musl; \
        fi && \
        find /usr/local/rustup/toolchains -path '*/gcc-ld/ld.lld' -type f \
            -exec ln -sf {} /usr/local/bin/tunnel-ld.lld \; && \
        install -Dm0755 /usr/local/bin/aarch64-musl-linker.py \
            /usr/local/bin/aarch64-unknown-linux-musl-cc && \
        ln -sf /usr/local/bin/aarch64-unknown-linux-musl-cc \
            /usr/local/bin/aarch64-linux-musl-gcc && \
        printf '%s\n' '#!/bin/sh' 'exec zig ar "$@"' \
            > /usr/local/bin/aarch64-linux-musl-ar && \
        chmod 0755 /usr/local/bin/aarch64-linux-musl-ar && \
        printf '%s\n' 'int main(void) { return 0; }' > /tmp/zig-ubsan.c && \
        zig cc --target=aarch64-linux-musl -fsanitize=undefined \
            /tmp/zig-ubsan.c -o /tmp/zig-ubsan && \
        test -n "$(find /root/.cache/zig -name libubsan_rt.a -print -quit)" && \
        rm -f /tmp/zig-ubsan.c /tmp/zig-ubsan; \
    fi
ENV CC_aarch64_unknown_linux_musl=/usr/local/bin/aarch64-unknown-linux-musl-cc \
    AR_aarch64_unknown_linux_musl=/usr/local/bin/aarch64-linux-musl-ar \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=/usr/local/bin/aarch64-unknown-linux-musl-cc \
    PKG_CONFIG_ALLOW_CROSS=1

FROM server-toolchain AS server-build
ARG TARGETPLATFORM
ARG TARGETARCH
ARG SERVER_BUILDER_IMAGE
ARG LIBXML2_SHARED_DIR
WORKDIR /build
COPY rust-toolchain.toml ./
COPY Cargo.toml Cargo.lock ./
COPY apps/ apps/
COPY crates/ crates/
COPY third_party/h3/ third_party/h3/
COPY third_party/modsecurity-rs/ third_party/modsecurity-rs/
COPY --from=web /build/dist-embed/console.json ./web/console/dist-embed/console.json
RUN --mount=type=cache,id=tunnel-server-cargo-registry-${TARGETPLATFORM}-${SERVER_BUILDER_IMAGE},target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=tunnel-server-cargo-git-${TARGETPLATFORM}-${SERVER_BUILDER_IMAGE},target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=tunnel-server-target-${TARGETPLATFORM}-${SERVER_BUILDER_IMAGE},target=/build/target,sharing=locked \
    if [ "$TARGETARCH" = "arm64" ]; then \
        cp /opt/libxml2-arm64/lib/libxml2.a /usr/lib/libxml2.a && \
        rm -rf /usr/include/libxml2 && \
        cp -a /opt/libxml2-arm64/include/libxml2 /usr/include/libxml2 && \
        install -d /usr/lib/pkgconfig && \
        cp /opt/libxml2-arm64/lib/pkgconfig/libxml-2.0.pc /usr/lib/pkgconfig/libxml-2.0.pc && \
        rm -rf "${LIBXML2_SHARED_DIR}" && \
        cp -a /opt/libxml2-arm64-shared "${LIBXML2_SHARED_DIR}"; \
    fi && \
    test -s "${LIBXML2_SHARED_DIR}/lib/libxml2.so" && \
    if [ "$TARGETARCH" = "arm64" ]; then \
        rustup target list --installed | grep -Fx 'aarch64-unknown-linux-musl' && \
        cargo build --profile container --locked --package server --target aarch64-unknown-linux-musl && \
        install -Dm0755 target/aarch64-unknown-linux-musl/container/server /out/server; \
    else \
        cargo build --profile container --locked --package server && \
        install -Dm0755 target/container/server /out/server; \
    fi

# 客户端使用构建平台运行的交叉工具链，避免 ARM64 目标触发 QEMU。
FROM --platform=$BUILDPLATFORM ${CLIENT_BUILDER_IMAGE} AS client-toolchain
ARG TARGETARCH
COPY deploy/build/aarch64-musl-linker.py /usr/local/bin/aarch64-musl-linker.py
RUN if [ "$TARGETARCH" = "arm64" ]; then \
        if ! command -v zig >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then \
            apk add --no-cache zig python3; \
        fi && \
        rustup target add aarch64-unknown-linux-musl && \
        find /usr/local/rustup/toolchains -path '*/gcc-ld/ld.lld' -type f \
            -exec ln -sf {} /usr/local/bin/tunnel-ld.lld \; && \
        install -Dm0755 /usr/local/bin/aarch64-musl-linker.py \
            /usr/local/bin/aarch64-unknown-linux-musl-cc && \
        ln -sf /usr/local/bin/aarch64-unknown-linux-musl-cc \
            /usr/local/bin/aarch64-linux-musl-gcc && \
        printf '%s\n' '#!/bin/sh' 'exec zig ar "$@"' \
            > /usr/local/bin/aarch64-linux-musl-ar && \
        chmod 0755 /usr/local/bin/aarch64-linux-musl-ar && \
        printf '%s\n' 'int main(void) { return 0; }' > /tmp/zig-ubsan.c && \
        zig cc --target=aarch64-linux-musl -fsanitize=undefined \
            /tmp/zig-ubsan.c -o /tmp/zig-ubsan && \
        test -n "$(find /root/.cache/zig -name libubsan_rt.a -print -quit)" && \
        rm -f /tmp/zig-ubsan.c /tmp/zig-ubsan; \
    fi
ENV CC_aarch64_unknown_linux_musl=/usr/local/bin/aarch64-unknown-linux-musl-cc \
    AR_aarch64_unknown_linux_musl=/usr/local/bin/aarch64-linux-musl-ar \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=/usr/local/bin/aarch64-unknown-linux-musl-cc \
    PKG_CONFIG_ALLOW_CROSS=1

FROM client-toolchain AS client-build
ARG TARGETPLATFORM
ARG TARGETARCH
ARG CLIENT_BUILDER_IMAGE
WORKDIR /build
COPY rust-toolchain.toml ./
COPY Cargo.toml Cargo.lock ./
COPY apps/ apps/
COPY crates/ crates/
COPY third_party/h3/ third_party/h3/
COPY third_party/modsecurity-rs/ third_party/modsecurity-rs/
RUN --mount=type=cache,id=tunnel-client-cargo-registry-${TARGETPLATFORM}-${CLIENT_BUILDER_IMAGE},target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=tunnel-client-cargo-git-${TARGETPLATFORM}-${CLIENT_BUILDER_IMAGE},target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=tunnel-client-target-${TARGETPLATFORM}-${CLIENT_BUILDER_IMAGE},target=/build/target,sharing=locked \
    if [ "$TARGETARCH" = "arm64" ]; then \
        rustup target list --installed | grep -Fx 'aarch64-unknown-linux-musl' && \
        cargo build --profile container --locked --package client --target aarch64-unknown-linux-musl && \
        install -Dm0755 target/aarch64-unknown-linux-musl/container/client /out/client; \
    else \
        cargo build --profile container --locked --package client && \
        install -Dm0755 target/container/client /out/client; \
    fi

# Endpoint 执行本地 WAF，需要服务端工具链提供目标架构 libxml2 静态库。
# 工具链只提供编译依赖，最终阶段仍只复制 Endpoint 二进制。
FROM server-toolchain AS endpoint-build
ARG TARGETPLATFORM
ARG TARGETARCH
ARG SERVER_BUILDER_IMAGE
WORKDIR /build
COPY rust-toolchain.toml ./
COPY Cargo.toml Cargo.lock ./
COPY apps/ apps/
COPY crates/ crates/
COPY third_party/h3/ third_party/h3/
COPY third_party/modsecurity-rs/ third_party/modsecurity-rs/
RUN --mount=type=cache,id=tunnel-endpoint-cargo-registry-${TARGETPLATFORM}-${SERVER_BUILDER_IMAGE},target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=tunnel-endpoint-cargo-git-${TARGETPLATFORM}-${SERVER_BUILDER_IMAGE},target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=tunnel-endpoint-target-${TARGETPLATFORM}-${SERVER_BUILDER_IMAGE},target=/build/target,sharing=locked \
    if [ "$TARGETARCH" = "arm64" ]; then \
        cp /opt/libxml2-arm64/lib/libxml2.a /usr/lib/libxml2.a && \
        rm -rf /usr/include/libxml2 && \
        cp -a /opt/libxml2-arm64/include/libxml2 /usr/include/libxml2 && \
        install -d /usr/lib/pkgconfig && \
        cp /opt/libxml2-arm64/lib/pkgconfig/libxml-2.0.pc /usr/lib/pkgconfig/libxml-2.0.pc; \
    fi && \
    export TUNNEL_LIBXML2_LIB_DIR=/usr/lib && \
    if [ "$TARGETARCH" = "arm64" ]; then \
        rustup target list --installed | grep -Fx 'aarch64-unknown-linux-musl' && \
        cargo build --profile container --locked --package endpoint --target aarch64-unknown-linux-musl && \
        install -Dm0755 target/aarch64-unknown-linux-musl/container/endpoint /out/endpoint; \
    else \
        cargo build --profile container --locked --package endpoint && \
        install -Dm0755 target/container/endpoint /out/endpoint; \
    fi

FROM --platform=$BUILDPLATFORM ${BUSYBOX_IMAGE} AS runtime-dirs
RUN install -d -m 0755 /runtime/cert && \
    install -d -m 0700 -o 10001 -g 10001 /runtime/data /runtime/logs

# 在构建平台下载目标架构的运行依赖，不执行目标架构程序，避免 QEMU。
FROM --platform=$BUILDPLATFORM ${ALPINE_IMAGE} AS runtime-packages
ARG TARGETARCH
RUN set -eu; case "$TARGETARCH" in \
        amd64) apk_arch=x86_64 ;; \
        arm64) apk_arch=aarch64 ;; \
        *) echo "不支持的 Linux 架构: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    mkdir -p /runtime-root && \
    apk --arch "$apk_arch" --root /runtime-root --repositories-file /etc/apk/repositories \
        --keys-dir /etc/apk/keys --initdb --no-cache --allow-untrusted --no-scripts \
        add sqlite postgresql18-client mariadb-client mariadb-connector-c && \
    install -d -m 0700 -o 10001 -g 10001 /runtime-root/app/backups

FROM scratch AS runtime
COPY --from=runtime-dirs /runtime/ /app/
WORKDIR /app
USER 10001:10001

FROM ${ALPINE_IMAGE} AS server
ARG LIBXML2_SHARED_DIR
COPY --from=runtime-packages /runtime-root/ /
# 预置服务端 WAF 使用的固定版本动态库，兼容外部构建的动态二进制。
COPY --from=server-build ${LIBXML2_SHARED_DIR}/lib/libxml2.so* /usr/lib/
COPY --from=runtime-dirs /runtime/ /app/
WORKDIR /app
USER 10001:10001
COPY --from=server-build --chmod=0755 /out/server /app/xts
COPY --chmod=0644 deploy/server/app.yml /app/app.yml
EXPOSE 9650/tcp 9650/udp 9651/tcp 9652/tcp 9652/udp 9653/tcp 9653/udp 9654/udp
ENTRYPOINT ["/app/xts"]
CMD ["run"]

FROM runtime AS client
COPY --from=client-build --chmod=0755 /out/client /app/xtc
COPY --chmod=0644 deploy/client/app.yml /app/app.yml
ENTRYPOINT ["/app/xtc"]
CMD ["run"]

FROM runtime AS endpoint
COPY --from=endpoint-build --chmod=0755 /out/endpoint /app/endpoint
COPY --chmod=0644 deploy/endpoint/app.yml /app/app.yml
ENTRYPOINT ["/app/endpoint"]
