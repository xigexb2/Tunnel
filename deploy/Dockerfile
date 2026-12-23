FROM node:24-bookworm-slim AS web
WORKDIR /build
RUN npm install --global pnpm@12.23.0
COPY web/console/package.json web/console/pnpm-lock.yaml web/console/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/console/ ./
RUN pnpm build

FROM rust:1.100.1-alpine3.23 AS rust
WORKDIR /build
# AWS-LC 依赖 C 编译器和汇编器，Pingora 的 zlib-ng 还需要 CMake。
RUN apk add --no-cache build-base cmake
# 从项目工具链文件安装编译器及其组件
COPY rust-toolchain.toml ./
RUN rustup show active-toolchain || rustup toolchain install --no-self-update
COPY Cargo.toml Cargo.lock ./
COPY apps/ apps/
COPY crates/ crates/
COPY third_party/h3/ third_party/h3/

FROM rust AS server-build
COPY --from=web /build/dist-embed/console.json ./web/console/dist-embed/console.json
RUN cargo build --profile container --locked --package server
RUN cargo build --profile container --locked --package tunnel-waf --bin coraza-worker

FROM rust AS client-build
RUN cargo build --profile container --locked --package client

FROM --platform=$BUILDPLATFORM busybox:1.37.0 AS runtime-dirs
RUN install -d -m 0755 /runtime/cert && \
    install -d -m 0700 -o 10001 -g 10001 /runtime/data /runtime/logs /runtime/run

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
COPY --from=runtime-dirs /runtime/ /app/
WORKDIR /app
USER 10001:10001
COPY --from=server-build --chmod=0755 /build/target/container/server /app/xts
COPY --from=server-build --chmod=0755 /build/target/container/coraza-worker /app/coraza-worker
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
