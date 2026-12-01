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
WORKDIR /opt/xigexb
USER 10001:10001

FROM runtime AS server
COPY --from=rust /build/target/container/server /usr/local/bin/server
COPY --from=web /build/dist /opt/xigexb/web/console/dist
COPY --from=rust --chown=10001:10001 /runtime/ /opt/xigexb/
EXPOSE 8989/tcp
ENTRYPOINT ["/usr/local/bin/server"]

FROM runtime AS client
COPY --from=rust /build/target/container/client /usr/local/bin/client
ENTRYPOINT ["/usr/local/bin/client"]
