# Build from source

[Documentation](README.md) · [简体中文](../zh-cn/build.md)

Build the console, native binaries, and runtime images in prebuilt containers. A separate packaging container compresses files, generates provenance records, and verifies archives. The host coordinates these steps with Python 3.11 or later, Git, and Docker. Follow the [release requirements](release.md) for six client archives, six server archives, six Endpoint archives, and three dual-platform runtime images.

## Retrieve native binaries

The compiler copies each executable to a temporary directory mounted from the host. The packaging container reads that directory and writes an archive containing the executable, its matching YAML configuration, and `LICENSE` to the host. Official builds use `.ignore/release-output/` by default. Set `RELEASE_OUTPUT` to choose a different directory. Local image checks always use `.ignore/local-build-output/`.

Select the archive for the operating system, architecture, and role. Extract the Windows `.zip` to get `client.exe`, `server.exe`, or `endpoint.exe`. Extract the Linux or macOS `.tar.gz` to get `client`, `server`, or `endpoint`. Keep the configuration file alongside the executable and follow the [native startup instructions](../../deploy/README.en.md#start-native-binaries). The target machine can run these binaries without Docker.

## Prebuilt environments

The [builder target list](../../deploy/release/builder_targets.py) defines 16 images, comprising four base images and twelve native builders by role, OS, and architecture. Run `python deploy/release/build_base_images.py plan` to see their names, versions, and platforms. The plan describes build targets. Official builds require verified digests from the [image lockfile](../../deploy/build/images.lock.json).

All 16 builders share the same registry settings, including the four macOS images. The default pull endpoint is `mirrors.sweetsbyte.com/docker`. Anonymous access is read-only. Uploading images or updating tags at `mirrors.sweetsbyte.com/docker-public-local` requires credentials with write access. Both endpoints use the path `xigexb/xigexb-tunnel-build-{name}`.

In `build_base_images.py`, `--pull-registry` and `--push-registry` set the read and write endpoints separately. The `--registry` option sets both and takes precedence over the individual options. Use `--namespace` to change the default namespace of `xigexb`. These options apply to all remote builder images.

| Purpose | Container platform | Tools and dependencies |
| --- | --- | --- |
| Console | `linux/amd64`, `linux/arm64` | Node.js 26.15.1, npm 12.2.3, pnpm 12.31.0 |
| General client and server builders | `linux/amd64`, `linux/arm64` | Alpine 3.25.1, Rust 1.101.0, and CMake. The server also includes libxml2 2.15.4 |
| Linux AMD64 client, server, and Endpoint | `linux/amd64` | Use the matching Rust base image. Endpoint reuses the client toolchain |
| Linux ARM64 client, server, and Endpoint | `linux/amd64` | Use the Rust `aarch64-unknown-linux-musl` target and Zig 0.17.1 without running an ARM64 `rustc` in QEMU |
| Windows client, server, and Endpoint | `linux/amd64` | Cross-compile MSVC targets with `cargo-xwin`, `clang-cl`, and Zig 0.17.1 |
| macOS client, server, and Endpoint | `linux/amd64` | Cross-compile with Clang, LLD, Zig 0.17.1, and the built-in macOS SDK 27.3 |
| Packaging and archive verification | `linux/amd64` | Dedicated Python and Git environment with networking disabled |

For both architectures, the Windows client, server, and Endpoint builders include Windows SDK 10.0.26100.9457, MSVC CRT 14.52.37029, headers, and matching runtime DLLs. Endpoint reuses the client builder. Use the built-in toolchain without mounting an external cache. The Windows server builder uses `clang-cl` to compile libxml2 2.15.4 for the target architecture and links it statically.

The [native build script](../../deploy/release/build_native.py) runs `pnpm install --frozen-lockfile` and `pnpm build` in the console container. Cargo embeds the generated `web/console/dist-embed/console.json` into the server. Rust builds use `--locked`. Each target independently builds the server, client, and Endpoint. Endpoint reuses the client builder image without WAF dependencies. Dependency caches are isolated by image, target, toolchain, and lockfile. Builds from the same commit and image can share console assets. [Rust toolchain](../../rust-toolchain.toml) · [Console dependencies](../../web/console/package.json)

## macOS SDK and target architectures

The client, server, and Endpoint builders include **macOS SDK 27.3**. Endpoint reuses the client builder. When compiling any of the three roles with the `darwin3-sdk27.3-net1` image series, the host needs no SDK installation or mount. Before using the SDK or distributing images containing it, check the permissions granted by the applicable license. [Apple Xcode support](https://developer.apple.com/support/xcode/)

Set `MACOS_SDK_DIR` only when creating or rebuilding the client builder for a target architecture. Point it to the licensed SDK root from Apple Command Line Tools 27.3. The script supplies the SDK through the `macos-sdk` build context and copies it into `/opt/macos-sdk` in the image. The SDK root must contain `SDKSettings.json`, `usr/lib/libSystem.tbd`, `usr/include/stdlib.h`, and `usr/include/stdio.h`.

In `SDKSettings.json`, `Version` must be `27.3`, `CanonicalName` must be `macosx27.3`, and `SupportedTargets.macosx.Archs` must include both `x86_64` and `arm64`. Both architectures are required even for a single-target build. The build stops if the file is missing or any field fails validation.

| Release architecture | SDK architecture | Rust target | Client builder | Server builder | Endpoint builder |
| --- | --- | --- | --- | --- | --- |
| `amd64` | `x86_64` | `x86_64-apple-darwin` | `client-macos-amd64` | `server-macos-amd64` | Reuses `client-macos-amd64` |
| `arm64` | `arm64` | `aarch64-apple-darwin` | `client-macos-arm64` | `server-macos-arm64` | Reuses `client-macos-arm64` |

Each server builder inherits the SDK from the client builder in its row and includes a static libxml2 2.15.4 library for the target architecture. Preparing the server builder requires neither `MACOS_SDK_DIR` nor a separate SDK build context. Never link Linux libraries into binaries for other operating systems.

Local verification and official image locking both check the labels `org.xigexb.builder.macos-sdk=27.3` and `org.xigexb.builder.macos-sdk-bundled=1`. Each builder must declare exactly one `SDKROOT=/opt/macos-sdk`.

The SDK version determines which headers and system library interfaces are available at compile time. The [cross-compilation image](../../deploy/build/Dockerfile.cross-builder) sets the minimum deployment target with `MACOSX_DEPLOYMENT_TARGET=11.0`. Verify runtime compatibility separately on devices with the relevant architecture and OS version.

## Package sources and proxies

The [builder entrypoint](../../deploy/build/builder-env.sh) defaults to the ByteDance Rust mirror and the Taobao npm mirror. Pass settings through the process environment to keep proxy credentials out of source files, images, and logs.

| Environment variable | Usage |
| --- | --- |
| `TUNNEL_CARGO_INDEX` | Defaults to `sparse+https://rsproxy.cn/index/`. Set another HTTP(S) sparse index or use `crates-io` to restore the official source |
| `RUSTUP_DIST_SERVER`, `RUSTUP_UPDATE_ROOT` | Default to `https://rsproxy.cn` and `https://rsproxy.cn/rustup` respectively |
| `TUNNEL_NPM_REGISTRY` | Configures both npm and pnpm, defaulting to `https://registry.npmmirror.com/`. Use `NPM_CONFIG_REGISTRY` and `PNPM_CONFIG_REGISTRY` for separate sources |
| `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` | Uppercase and lowercase names are supported. Configure HTTP, HTTPS, or SOCKS proxies and a bypass list. Override the Cargo proxy with `CARGO_HTTP_PROXY` |

The native build script passes settings by variable name to compilation containers. If the proxy listens only on the host loopback interface, add `--host-network` where host networking is supported. When preparing base images, the script passes only standard proxy variables to BuildKit. The packaging container always runs offline.

## Verify with local images

To prepare macOS builders locally, set `MACOS_SDK_DIR` as described above and use the `default` Buildx builder with the `docker` driver. The following command omits `--push` and loads the images into local Docker under `local/xigexb-tunnel-build-{name}:<version>`. The script prepares the client builders first. Each server builder uses the local client builder for the same target architecture. When preparing a server builder separately, first check that the matching client builder is loaded.

```sh
python deploy/release/build_base_images.py build --image macos --builder default
```

Application builds with local images also need `console` and `packager`. The Windows example below requires `server-windows-amd64` and `client-windows-amd64` as well. Use `local/xigexb-tunnel-build-{name}:<version>` tags matching the target list for all images. From the repository root, set `RELEASE_REVISION` to the full SHA of the current commit, then run these commands.

```sh
python deploy/release/build_native.py --os windows --arch amd64 --local-images
python deploy/release/package.py compose --local-images
```

`--local-images` checks local image platforms, runs containers by image ID, and disables pulls of builder images. Compilation may still download project dependencies. Local artifacts always go to `.ignore/local-build-output`, separate from official release files. This mode leaves the registry and lockfile unchanged. Append `--dry-run` to preview commands.

To check Endpoint coverage without starting compilation containers, run the matrix verifier below. It previews all six native targets and confirms the Endpoint Rust target, container platform, no-QEMU path, three runtime images, and Compose template.

```sh
python deploy/release/verify_endpoint_build.py
```

## Maintain builder images

When the environment changes and a new builder version is ready to publish, run the [base image script](../../deploy/release/build_base_images.py) in the order below. The default selection includes all 16 images. To publish a subset, specify the same `--image` option at every step. Stop if any step fails.

| Option | Scope |
| --- | --- |
| `--image macos` | Four macOS client and server builders |
| `--image base` | Console, general client and server builders, and packager |
| `--image native` | All 12 native builders for Linux, Windows, and macOS. Endpoint reuses the client builders |
| `--image server-linux-arm64` | Example of selecting one builder by name |

```sh
python deploy/release/build_base_images.py plan
python deploy/release/build_base_images.py build --push
python deploy/release/build_base_images.py lock
python deploy/release/build_base_images.py verify
python deploy/release/build_base_images.py promote
python deploy/release/build_base_images.py verify --with-latest
```

Use a new version tag whenever the toolchain, OS, native dependencies, or build logic changes. The script reuses locked versions with matching digests and refuses to overwrite existing tags with changed or unregistered digests.

`lock` checks platforms, roles, target architectures, Linux child manifests, and the version labels for the Windows SDK, CRT, macOS SDK, and libxml2 in cross-compiled server builders. On success it adds the new SHA-256 digests to the image lockfile. Review the changes and update the builder references in `deploy/Dockerfile`, `deploy/Dockerfile.runtime`, and the Dockerfiles under `deploy/build/`. Lock any missing digests for the current version before an official build.

Append `--dry-run` to preview `build`, `lock`, `verify`, or `promote`. The `promote` command uses `regctl` to point each repository's `latest` to its verified version digest. Keep historical tags. To roll back, check out the earlier definitions and lockfile from Git, verify them again, and run `promote`.

When rebuilding the server builder, the default source is GNOME. To supply the archive locally, save the unmodified [official libxml2-2.15.4.tar.xz archive](https://download.gnome.org/sources/libxml2/2.15/libxml2-2.15.4.tar.xz) as `/path/to/dir/libxml2.tar.xz` and add `--build-context libxml2-download=/path/to/dir` to `docker buildx build`. Both paths verify the SHA-256 digest against `LIBXML2_SHA256` before extraction and stop the build on a mismatch.

## Single-platform image checks

The following `--load` commands load images for the current platform locally. An official release requires one image index per role for the server, client, and Endpoint, each covering both `linux/amd64` and `linux/arm64`. Follow the [release requirements](release.md) to compare the digests of the version tag and `latest`.

```sh
DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target client \
  --tag xigexb/xigexb-tunnelc:latest --load .

DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target server \
  --tag xigexb/xigexb-tunnels:latest --load .

DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target endpoint \
  --tag xigexb/xigexb-tunnela:latest --load .
```

## Deploy the build outputs

Select the archive for the target platform from the appropriate output directory. Extract the executable and matching YAML configuration into each role's deployment directory. Windows executables have an `.exe` extension. Configure the server gateway hostname or IP address and use it in the client's control endpoint. [Native startup and directory layout](../../deploy/README.en.md#start-native-binaries)

If you already have binaries or container images, see [Setup](setup.md).

## Verify the build

Prepare the source and console bundle from the same commit in the prebuilt Rust container. Run formatting checks, lint the workspace, and run its tests.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Run the [transport and protocol smoke tests](../../deploy/smoke/README.md) in an isolated container. Use debug server and client builds from the same commit and isolate their CA and database. The tests exercise enrollment, the control connection, forwarding, certificate renewal, and revocation. The report records the SHA-256 of each input binary. Clean up temporary files from this build after verification.

## Source map

| Implementation | Source |
| --- | --- |
| Server and client startup configuration and commands | [Server](../../apps/server/src/main.rs) · [Client](../../apps/client/src/main.rs) · [Configuration](../../crates/tunnel-config/) |
| Gateway listeners, routing, and device work streams | [Gateway](../../crates/tunnel-gateway/) · [Client runtime](../../crates/tunnel-client-runtime/) · [Sessions](../../crates/tunnel-session/) |
| Enrollment, certificates, and application transport | [Device identity](../../crates/tunnel-device-identity/) · [PKI](../../crates/tunnel-pki/) · [Wire protocol](../../crates/tunnel-protocol/) · [Transport](../../crates/tunnel-transport/) · [MQTT](../../crates/tunnel-mqtt/) |
| Console, management API, and authorization | [Web console](../../web/console/) · [Management API](../../crates/tunnel-management/) · [Authorization](../../crates/tunnel-authorization/) |
| Database, backups, and operational services | [Storage](../../crates/tunnel-storage/) · [Backups](../../apps/server/src/backup.rs) · [Notifications](../../crates/tunnel-notifications/) · [GeoX](../../crates/tunnel-geox/) · [Logging](../../crates/tunnel-logging/) |
