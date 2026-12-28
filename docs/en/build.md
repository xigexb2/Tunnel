# Build from source

[Documentation](README.md) · [简体中文](../zh-cn/build.md)

**All official release builds run in prebuilt containers.** Host installations of Rust, Node.js, and package managers are for development, debugging, and local checks only. Follow the [release requirements](release.md) for six client archives, four server archives, and two dual-platform runtime images.

## Prebuilt environments

Before building the server, run `pnpm --dir web/console install --frozen-lockfile` and `pnpm --dir web/console build` in the console builder. This produces `web/console/dist/` and atomically writes `web/console/dist-embed/console.json`. Cargo embeds that bundle into the server. Use `--locked` for Rust builds. [Rust toolchain](../../rust-toolchain.toml) · [Console dependencies](../../web/console/package.json)

The builder images use the ByteDance Rust sparse mirror at `https://rsproxy.cn/index/` for crates.io and the Taobao npm mirror at `https://registry.npmmirror.com` for npm and pnpm. Use the same mirrors for local verification so dependency sources stay consistent across builds.

The console builder includes Node.js 26.15.1, npm 12.2.3, and pnpm 12.31.0. The client and server builders use Alpine 3.25.1, Rust 1.101.0, and CMake. The server builder also includes libxml2 2.15.4 for the WAF.

Limit parallelism in the build environment and clean up unused intermediates in `target` and `.ignore` after verification. Pull the following builders from the private registry.

```sh
docker pull mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-console:node26.15.1-pnpm12.31.0
docker pull mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-client:rust1.101.0-alpine3.25.1
docker pull mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-server:rust1.101.0-alpine3.25.1-libxml2.2.15.4
```

All three builders in the private registry support `linux/amd64` and `linux/arm64`. For each builder, `latest` and the corresponding version tag above point to the same multi-platform image index. Reuse these images while the toolchain and dependencies stay the same. Use the version tags to pin the build environment.

When rebuilding the server builder, `deploy/build/Dockerfile.server-builder` downloads the source archive from GNOME by default. To supply it locally, save the unmodified [official libxml2-2.15.4.tar.xz archive](https://download.gnome.org/sources/libxml2/2.15/libxml2-2.15.4.tar.xz) as `/path/to/dir/libxml2.tar.xz` and add `--build-context libxml2-download=/path/to/dir` to `docker buildx build`. Both paths verify the SHA-256 digest against `LIBXML2_SHA256` before extraction and stop the build on a mismatch.

## Target-specific builders

The [native build script](../../deploy/release/build_native.py) uses ten separate target images. Each repository follows the pattern `mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-<role>-<os>-<arch>`, where the architecture is `amd64` or `arm64`. The table distinguishes the target operating system from the platform running the container.

| Target OS | Role | Container platform | Version tag |
| --- | --- | --- | --- |
| `linux` | `client` | `linux/<arch>` | `rust1.101.0-alpine3.25.1` |
| `linux` | `server` | `linux/<arch>` | `rust1.101.0-alpine3.25.1-libxml2.2.15.4` |
| `windows` | `client`, `server` | `linux/amd64` | `rust1.101.0-alpine3.25.1-xwin1` |
| `macos` | `client` | `linux/amd64` | `rust1.101.0-alpine3.25.1-darwin1` |

Each Linux target image comes from the corresponding role's dual-platform base image. For macOS or Windows, check the target SDK, compiler, linker, and native dependencies in the prebuilt container. Follow the [release requirements](release.md) to mount the required SDK or cache. Never link Linux static or shared libraries into binaries for other operating systems. If a target environment is missing, prepare and verify its container before continuing the release build.

Isolate caches by role, target platform, toolchain, and lockfile. Separate compiled outputs by WAF features and libxml2 version as well. Use the Docker Hub repositories in the [deployment guide](../../deploy/README.en.md) for server and client runtime images.

## Maintain private builder images

Run the [base image script](../../deploy/release/build_base_images.py) only when the build environment changes. By default, it handles three general-purpose builders and ten target images. Select a subset with `--image base`, `--image native`, or a name such as `--image server-linux-arm64`. Review the plan, push and verify the version tags, then update each repository's `latest`. Stop if any step fails.

```sh
python deploy/release/build_base_images.py plan
python deploy/release/build_base_images.py build --push
python deploy/release/build_base_images.py lock
python deploy/release/build_base_images.py verify
python deploy/release/build_base_images.py promote
python deploy/release/build_base_images.py verify --with-latest
```

Maintain version tags in the [builder target list](../../deploy/release/builder_targets.py). Use a new tag whenever the toolchain, base OS, or native libraries change. For a rebuild with the same tool versions, advance the revision, for example from `xwin1` to `xwin2`. The script reuses existing locked versions and stops if the digest changes or an existing tag has no lock entry.

`lock` checks platforms, roles, target architectures and Linux child manifests before adding new SHA-256 digests to the [image lockfile](../../deploy/build/images.lock.json). Review the changes, update the default references in both runtime Dockerfiles and commit the definitions, versions and digests together. Native and runtime builds use pinned digests. For a rollback, check out the earlier definitions and lockfile from Git, verify them again and run `promote`. Keep historical version tags.

Append `--dry-run` to preview `build`, `lock`, `verify`, or `promote`. To update `latest`, the script uses `regctl` to copy the verified version digest within each repository. These commands manage private builders only. Follow the [release requirements](release.md) to push and verify public runtime images.

## Local development

AWS-LC needs a C toolchain for the target platform. Install GCC or Clang and system development headers on Linux, Xcode Command Line Tools on macOS, or the Visual Studio C++ Build Tools for Windows MSVC. On Windows x64, you can also install NASM to assemble locally. For cross-compilation, install the target C toolchain as well.

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --locked -p server -p client
```

## Single-platform image checks

The following `--load` commands load images for the current platform locally. An official release requires one image index per role covering both `linux/amd64` and `linux/arm64`. Follow the [release requirements](release.md) to compare the digests of the version tag and `latest`.

```sh
DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target client \
  --tag xigexb/xigexb-tunnelc:latest --load .

DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target server \
  --tag xigexb/xigexb-tunnels:latest --load .
```

Native and container binaries use the same size-optimized Release settings, omit debug information, and strip symbols. For cross-compilation, add `--target <target-triple>` and use the output in `target/<target-triple>/release/`. Build only `-p client` for macOS. Build `-p server -p client` for Linux and Windows. Windows executables have an `.exe` extension.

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
