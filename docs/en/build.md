# Build from source

[Documentation](README.md) · [简体中文](../zh-cn/build.md)

Install the Rust toolchain pinned by the repository, Node.js 24, and the pnpm version specified in `package.json`. From the repository root, build the console before compiling the Rust binaries. The console build writes `web/console/dist/` and atomically publishes `web/console/dist-embed/console.json`. Cargo embeds that asset bundle into the server binary. [Rust toolchain](../../rust-toolchain.toml) · [Console dependencies](../../web/console/package.json)

AWS-LC needs a C toolchain for the target platform. Install GCC or Clang and system development headers on Linux, Xcode Command Line Tools on macOS, or the Visual Studio C++ Build Tools for Windows MSVC. On Windows x64, you can also install NASM to assemble locally. For cross-compilation, install the target C toolchain as well.

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --locked -p server -p client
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
