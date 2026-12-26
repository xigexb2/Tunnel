# Build from source

[Documentation](README.md) · [简体中文](../zh-cn/build.md)

Install the Rust toolchain pinned by the repository, Node.js 24, and the pnpm version specified in `package.json`. From the repository root, build the console before compiling the Rust binaries. The console build writes `web/console/dist/` and atomically publishes `web/console/dist-embed/console.json`. Cargo embeds that asset bundle into the server binary. [Rust toolchain](../../rust-toolchain.toml) · [Console dependencies](../../web/console/package.json)

The builder images use the ByteDance Rust sparse mirror at `https://rsproxy.cn/index/` for crates.io and the Taobao npm mirror at `https://registry.npmmirror.com` for npm and pnpm. Use the same mirrors for local verification so dependency sources stay consistent across builds.

The project provides three reusable builder images. The console image fixes Node.js 24 and pnpm 12.23.0. The client image fixes Rust 1.100.1 and the native CMake toolchain. The server image adds libxml2 2.14.6 to the same Rust toolchain. Client builds do not require the console or libxml2. Prepare a new tag when the builder environment changes. Source changes only invalidate the affected compile layers.

Prepare the builder images in the designated build environment. Keep validation and compilation on the approved build environment, and do not use deployment nodes as compilation hosts. Limit parallelism and remove unused `target` and `.ignore` intermediates after validation. When Docker Hub is unavailable, pull the builder images from the company registry.

```sh
docker pull mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-console:node24-pnpm12.23.0
docker pull mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-client:rust1.100.1-alpine3.23
docker pull mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-server:rust1.100.1-alpine3.23-libxml2.2.14.6
```

The builder images use fixed Node.js, pnpm, Rust, and libxml2 versions. Recreate them when the builder environment changes. Source changes only invalidate the affected compile layers. Formal server and client images continue to use the Docker Hub addresses from the deployment guide.

AWS-LC needs a C toolchain for the target platform. Install GCC or Clang and system development headers on Linux, Xcode Command Line Tools on macOS, or the Visual Studio C++ Build Tools for Windows MSVC. On Windows x64, you can also install NASM to assemble locally. For cross-compilation, install the target C toolchain as well.

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --locked -p server -p client
```

Container builds use separate client and server builders. BuildKit persists Cargo registry data, Git dependencies, target files, and the pnpm store. The affected cache is regenerated when `Cargo.lock`, the target architecture, the Rust toolchain, WAF features, or the libxml2 version changes.

```sh
DOCKER_BUILDKIT=1 docker buildx build --target client \
  --build-arg CLIENT_BUILDER_IMAGE=mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-client:rust1.100.1-alpine3.23 \
  --tag xigexb/xigexb-tunnelc:latest --load .

DOCKER_BUILDKIT=1 docker buildx build --target server \
  --build-arg CONSOLE_BUILDER_IMAGE=mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-console:node24-pnpm12.23.0 \
  --build-arg SERVER_BUILDER_IMAGE=mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-server:rust1.100.1-alpine3.23-libxml2.2.14.6 \
  --tag xigexb/xigexb-tunnels:latest --load .
```

Native x64 and ARM64 builds for Windows, Linux, and macOS share the size-optimized Release settings with container builds. Release binaries omit debug information and strip symbols. For native distribution, use only the `server` and `client` executables, named `server.exe` and `client.exe` on Windows. When cross-compiling, add `--target <target-triple>` and use the output in `target/<target-triple>/release/`.

## Deploy the build outputs

1. Copy `target/release/server` and `deploy/server.yml` into the server deployment directory.
2. Copy `target/release/client` and `deploy/client.yml` into the client deployment directory.
3. On Windows, use the corresponding `.exe` files. Configure the required server gateway hostname or IP address and use it in the client's control endpoint. Fill in the rest of the configuration and start each binary from its deployment directory. [Native startup and directory layout](../../deploy/README.en.md#start-native-binaries)

If you already have binaries or container images, see [Setup](setup.md).

## Verify the build

After building the console, check formatting, lint the workspace, and run its tests from the repository root. [Transport and protocol smoke tests](../../deploy/smoke/README.md)

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Run the transport smoke tests locally or on your own build machine. Use debug server and client builds from the same commit and isolate their CA and database. The tests exercise enrollment, the control connection, forwarding, certificate renewal, and revocation. The report records the SHA-256 of each input binary. [Protocol smoke commands](../../deploy/smoke/README.md)

## Source map

| Implementation | Source |
| --- | --- |
| Server and client startup configuration and commands | [Server](../../apps/server/src/main.rs) · [Client](../../apps/client/src/main.rs) · [Configuration](../../crates/tunnel-config/) |
| Gateway listeners, routing, and device work streams | [Gateway](../../crates/tunnel-gateway/) · [Client runtime](../../crates/tunnel-client-runtime/) · [Sessions](../../crates/tunnel-session/) |
| Enrollment, certificates, and application transport | [Device identity](../../crates/tunnel-device-identity/) · [PKI](../../crates/tunnel-pki/) · [Wire protocol](../../crates/tunnel-protocol/) · [Transport](../../crates/tunnel-transport/) · [MQTT](../../crates/tunnel-mqtt/) |
| Console, management API, and authorization | [Web console](../../web/console/) · [Management API](../../crates/tunnel-management/) · [Authorization](../../crates/tunnel-authorization/) |
| Database, backups, and operational services | [Storage](../../crates/tunnel-storage/) · [Backups](../../apps/server/src/backup.rs) · [Notifications](../../crates/tunnel-notifications/) · [GeoX](../../crates/tunnel-geox/) · [Logging](../../crates/tunnel-logging/) |
