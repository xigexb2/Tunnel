
ARG CONSOLE_BUILDER_IMAGE=mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-console:node24-pnpm12.23.0
ARG CLIENT_BUILDER_IMAGE=mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-client:rust1.100.1-alpine3.23
ARG SERVER_BUILDER_IMAGE=mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-server:rust1.100.1-alpine3.23-libxml2.2.14.6

FROM ${CONSOLE_BUILDER_IMAGE} AS web
ARG NPM_REGISTRY=https://registry.npmmirror.com
ENV NPM_CONFIG_REGISTRY=${NPM_REGISTRY}
WORKDIR /build
COPY web/console/package.json web/console/pnpm-lock.yaml web/console/pnpm-workspace.yaml ./
RUN --mount=type=cache,id=tunnel-pnpm-store,target=/pnpm/store \
    pnpm config set registry "${NPM_REGISTRY}" && \
    pnpm config set store-dir /pnpm/store && \
    pnpm install --frozen-lockfile
COPY web/console/ ./
RUN pnpm build

FROM ${SERVER_BUILDER_IMAGE} AS server-build
ARG TARGETPLATFORM
WORKDIR /build
COPY rust-toolchain.toml ./
COPY Cargo.toml Cargo.lock ./
COPY apps/ apps/
COPY crates/ crates/
COPY third_party/h3/ third_party/h3/
COPY third_party/modsecurity-rs/ third_party/modsecurity-rs/
COPY --from=web /build/dist-embed/console.json ./web/console/dist-embed/console.json
RUN --mount=type=cache,id=tunnel-server-cargo-registry-${TARGETPLATFORM},target=/usr/local/cargo/registry \
    --mount=type=cache,id=tunnel-server-cargo-git-${TARGETPLATFORM},target=/usr/local/cargo/git \
    --mount=type=cache,id=tunnel-server-target-${TARGETPLATFORM},target=/build/target \
    cargo build --profile container --locked --package server && \
    install -Dm0755 target/container/server /out/server

FROM ${CLIENT_BUILDER_IMAGE} AS client-build
ARG TARGETPLATFORM
WORKDIR /build
COPY rust-toolchain.toml ./
COPY Cargo.toml Cargo.lock ./
COPY apps/ apps/
COPY crates/ crates/
COPY third_party/h3/ third_party/h3/
COPY third_party/modsecurity-rs/ third_party/modsecurity-rs/
RUN --mount=type=cache,id=tunnel-client-cargo-registry-${TARGETPLATFORM},target=/usr/local/cargo/registry \
    --mount=type=cache,id=tunnel-client-cargo-git-${TARGETPLATFORM},target=/usr/local/cargo/git \
    --mount=type=cache,id=tunnel-client-target-${TARGETPLATFORM},target=/build/target \
    cargo build --profile container --locked --package client && \
    install -Dm0755 target/container/client /out/client

FROM --platform=$BUILDPLATFORM busybox:1.37.0 AS runtime-dirs
RUN install -d -m 0755 /runtime/cert && \
    install -d -m 0700 -o 10001 -g 10001 /runtime/data /runtime/logs

FROM scratch AS runtime
COPY --from=runtime-dirs /runtime/ /app/
WORKDIR /app
USER 10001:10001

FROM alpine:3.23 AS server
RUN apk add --no-cache sqlite postgresql18-client mariadb-client mariadb-connector-c && \
    install -d -m 0700 -o 10001 -g 10001 /app/backups
# 预置服务端 WAF 使用的固定版本动态库，兼容外部构建的动态二进制。
COPY --from=server-build /opt/libxml2-shared/lib/libxml2.so* /usr/lib/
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
