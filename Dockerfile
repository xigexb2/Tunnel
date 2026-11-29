FROM node:24-bookworm-slim AS web
WORKDIR /build
RUN npm install --global pnpm@12.23.0
COPY web/console/package.json web/console/pnpm-lock.yaml web/console/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/console/ ./
RUN pnpm build

FROM rust:1.100.1-alpine AS rust
WORKDIR /build
RUN apk add --no-cache build-base
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY apps/ apps/
COPY crates/ crates/
RUN cargo build --profile container --locked --workspace

FROM scratch AS runtime
WORKDIR /opt/xigexb
USER 10001:10001

FROM runtime AS server
COPY --from=rust /build/target/container/server /usr/local/bin/server
COPY --from=web /build/dist /opt/xigexb/web/console/dist
EXPOSE 8989/tcp
ENTRYPOINT ["/usr/local/bin/server"]

FROM runtime AS client
COPY --from=rust /build/target/container/client /usr/local/bin/client
ENTRYPOINT ["/usr/local/bin/client"]
