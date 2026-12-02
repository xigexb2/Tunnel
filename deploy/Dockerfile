FROM node:24-bookworm-slim AS web
WORKDIR /build
RUN npm install --global pnpm@12.23.0
COPY web/console/package.json web/console/pnpm-lock.yaml web/console/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/console/ ./
RUN pnpm build

FROM rust:1.95.0-alpine3.23 AS rust
WORKDIR /build
# 从项目工具链文件安装编译器及其组件
COPY rust-toolchain.toml ./
RUN rustup show active-toolchain || rustup toolchain install --no-self-update
COPY Cargo.toml Cargo.lock ./
COPY apps/ apps/
COPY crates/ crates/
RUN cargo build --profile container --locked --workspace
RUN install -d -m 0700 -o 10001 -g 10001 /runtime/data

FROM scratch AS runtime
WORKDIR /app
USER 10001:10001

FROM goacme/lego:v5.8.2@sha256:35bc1a435059c2404229a97485668e74c1152dd0233fbe896bfc18c3961e6392 AS acme

FROM runtime AS server
COPY --from=rust /build/target/container/server /app/xts
COPY --from=web /build/dist /app/web/console/dist
COPY --from=rust --chown=10001:10001 /runtime/data/ /app/data/
COPY --from=acme /lego /app/lego
COPY --from=acme /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ENV TUNNEL_ACME_LEGO=/app/lego
EXPOSE 8989/tcp
ENTRYPOINT ["/app/xts"]
CMD ["run", "--config", "/app/app.yml"]

FROM runtime AS client
COPY --from=rust /build/target/container/client /app/xtc
ENTRYPOINT ["/app/xtc"]
CMD ["run", "--config", "/app/app.yml"]
