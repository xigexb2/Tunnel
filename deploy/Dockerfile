FROM node:24-bookworm-slim AS web
WORKDIR /build
RUN npm install --global pnpm@12.23.0
COPY web/console/package.json web/console/pnpm-lock.yaml web/console/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/console/ ./
RUN pnpm build

FROM alpine:3.23 AS libxml2-source
ARG LIBXML2_VERSION=2.14.6
ARG LIBXML2_SHA256=7ce458a0affeb83f0b55f1f4f9e0e55735dbfc1a9de124ee86fb4a66b597203a
RUN apk add --no-cache build-base cmake ca-certificates tar xz && update-ca-certificates
WORKDIR /src
RUN wget -O libxml2.tar.xz "https://download.gnome.org/sources/libxml2/2.14/libxml2-${LIBXML2_VERSION}.tar.xz" && \
    echo "${LIBXML2_SHA256}  libxml2.tar.xz" | sha256sum -c - && \
    tar -xJf libxml2.tar.xz

FROM libxml2-source AS libxml2-static
ARG LIBXML2_VERSION=2.14.6
WORKDIR /src/libxml2-${LIBXML2_VERSION}
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/opt/libxml2 \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
        -DBUILD_SHARED_LIBS=OFF \
        -DLIBXML2_WITH_PYTHON=OFF \
        -DLIBXML2_WITH_ZLIB=OFF \
        -DLIBXML2_WITH_LZMA=OFF \
        -DLIBXML2_WITH_ICONV=OFF \
        -DLIBXML2_WITH_ICU=OFF \
        -DLIBXML2_WITH_HTTP=OFF \
        -DLIBXML2_WITH_LEGACY=OFF && \
    cmake --build build --parallel 8 && \
    cmake --install build

FROM libxml2-source AS libxml2-shared
ARG LIBXML2_VERSION=2.14.6
WORKDIR /src/libxml2-${LIBXML2_VERSION}
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/opt/libxml2 \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
        -DBUILD_SHARED_LIBS=ON \
        -DLIBXML2_WITH_PYTHON=OFF \
        -DLIBXML2_WITH_ZLIB=OFF \
        -DLIBXML2_WITH_LZMA=OFF \
        -DLIBXML2_WITH_ICONV=OFF \
        -DLIBXML2_WITH_ICU=OFF \
        -DLIBXML2_WITH_HTTP=OFF \
        -DLIBXML2_WITH_LEGACY=OFF && \
    cmake --build build --parallel 8 && \
    cmake --install build

FROM rust:1.100.1-alpine3.23 AS rust
WORKDIR /build
# AWS-LC 依赖 C 编译器和汇编器，Pingora 的 zlib-ng 还需要 CMake。
RUN apk add --no-cache build-base cmake pkgconf
# Alpine 3.23 自带的 libxml2 仍为 2.13.x，低于 modsecurity-rs XML 处理器要求的 2.14。
# 将固定版本的静态库放入系统搜索路径，使 server 二进制不依赖运行时的 libxml2 动态库。
COPY --from=libxml2-static /opt/libxml2/lib/libxml2.a /usr/lib/libxml2.a
COPY --from=libxml2-static /opt/libxml2/lib/pkgconfig/libxml-2.0.pc /usr/lib/pkgconfig/libxml-2.0.pc
ENV PKG_CONFIG_PATH=/usr/lib/pkgconfig
# 限制编译并行度，避免在共享构建机上耗尽 CPU 和内存。
ENV CARGO_BUILD_JOBS=8
# 从项目工具链文件安装编译器及其组件
COPY rust-toolchain.toml ./
RUN rustup show active-toolchain || rustup toolchain install --no-self-update
COPY Cargo.toml Cargo.lock ./
COPY apps/ apps/
COPY crates/ crates/
COPY third_party/h3/ third_party/h3/
COPY third_party/modsecurity-rs/ third_party/modsecurity-rs/

FROM rust AS server-build
COPY --from=web /build/dist-embed/console.json ./web/console/dist-embed/console.json
RUN cargo build --profile container --locked --package server

FROM rust AS client-build
RUN cargo build --profile container --locked --package client

FROM --platform=$BUILDPLATFORM busybox:1.37.0 AS runtime-dirs
RUN install -d -m 0755 /runtime/cert && \
    install -d -m 0700 -o 10001 -g 10001 /runtime/data /runtime/logs

FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine3.23@sha256:f70850ef6ce341e8b6427f677049145d63c0b7ce002d4d7e3d464828b1b96dcd AS acme
ARG TARGETOS
ARG TARGETARCH
ENV GOTOOLCHAIN=local
WORKDIR /lego-src
# 上游 v5.8.2 固定源码，升级 WebSocket 依赖以修复 GO-2026-6278。
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    lego_version=v5.8.2 && \
    websocket_version=v1.5.4-0.20240701034025-d67f41855da4 && \
    go mod download "github.com/go-acme/lego/v5@$lego_version" && \
    cp -R "$(go env GOMODCACHE)/github.com/go-acme/lego/v5@$lego_version/." . && \
    chmod u+w go.mod go.sum && \
    go mod edit "-require=github.com/gorilla/websocket@$websocket_version" && \
    go mod download "github.com/gorilla/websocket@$websocket_version" && \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -mod=readonly -trimpath \
        -tags=urfave_cli_no_template,ozzo_validation_no_template,grpcnotrace,validator_novalidatefn \
        -ldflags="-s -w -X main.version=${lego_version#v}" -o /lego . && \
    test -s /etc/ssl/certs/ca-certificates.crt

FROM scratch AS runtime
COPY --from=runtime-dirs /runtime/ /app/
WORKDIR /app
USER 10001:10001

FROM alpine:3.23 AS server
RUN apk add --no-cache sqlite postgresql18-client mariadb-client mariadb-connector-c && \
    install -d -m 0700 -o 10001 -g 10001 /app/backups
# 预置同一固定版本的动态库，供以动态方式构建的外部 server 二进制使用。
COPY --from=libxml2-shared /opt/libxml2/lib/libxml2.so* /usr/lib/
COPY --from=runtime-dirs /runtime/ /app/
WORKDIR /app
USER 10001:10001
COPY --from=server-build --chmod=0755 /build/target/container/server /app/xts
COPY --chmod=0644 deploy/server/app.yml /app/app.yml
COPY --from=acme --chmod=0755 /lego /app/lego
COPY --from=acme --chmod=0644 /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ENV TUNNEL_ACME_LEGO=/app/lego
EXPOSE 9650/tcp 9650/udp 9651/tcp 9652/tcp 9652/udp 9653/tcp 9653/udp 9654/udp
ENTRYPOINT ["/app/xts"]
CMD ["run"]

FROM runtime AS client
COPY --from=client-build --chmod=0755 /build/target/container/client /app/xtc
COPY --chmod=0644 deploy/client/app.yml /app/app.yml
ENTRYPOINT ["/app/xtc"]
CMD ["run"]
