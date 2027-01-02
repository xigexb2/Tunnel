# Tunnel source build documentation

## 1. Scope

This directory documents the unified source-builder image. Regular users need Docker and an output directory only. The host does not need Rust, rustup, Zig, Python, Node.js, npm, pnpm, Vim, GCC, G++, Clang, LLVM, LLD, CMake, Ninja, pkg-config, Perl, xz, curl, wget, the Windows SDK, or the macOS SDK.

The image contains the complete toolchain, the Windows SDK, the MSVC cross-compilation cache, macOS SDK 27.3, and static libxml2 for all six targets. It runs in a `linux/amd64` container. Rust, Zig, Clang, and LLD perform every target build. QEMU is forbidden.

The image is published only to the private registry. The examples use `mirrors.sweetsbyte.com/docker-public-local`. Do not replace this address with Docker Hub.

## 2. Build the current directory with one command

Run this command from the repository root. The current directory is mounted read-only at `/src-input`, and output is mounted at `/output`. The container detects `Cargo.toml` and `Cargo.lock` in `/src-input` and gives local source priority.

```sh
docker run --rm --cpus 2 -e BUILD_JOBS=2 -v "$PWD:/src-input:ro" -v "$PWD/.ignore/source-build/output:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

The command parts have these purposes.

| Argument | Purpose |
| --- | --- |
| `--rm` | Removes the container after it exits |
| `--cpus 2` | Limits the container to two CPU cores |
| `-e BUILD_JOBS=2` | Uses two parallel jobs for Cargo, CMake, and frontend builds |
| `-v "$PWD:/src-input:ro"` | Mounts the current source tree read-only |
| `-v "$PWD/.ignore/source-build/output:/output"` | Writes compiled programs back to the current directory |
| `/opt/tunnel/bin/source-build` | Starts the source build entrypoint inside the image |

PowerShell also uses one `docker run` command. Use `${PWD}` in the paths.

```powershell
docker run --rm --cpus 2 -e BUILD_JOBS=2 -v "${PWD}:/src-input:ro" -v "${PWD}/.ignore/source-build/output:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

## 3. Build a Git tag with one command

Do not mount `/src-input` for tag builds. Pass `GIT_REF` and the container shallow-clones that ref from `GIT_REPOSITORY`. The command below builds `v0.0.10`. Replace the tag with the required version.

```sh
docker run --rm --cpus 2 -e BUILD_JOBS=2 -e GIT_REF=v0.0.10 -e GIT_REPOSITORY=https://github.com/xigexb2/Tunnel.git -e HTTP_PROXY -e HTTPS_PROXY -e ALL_PROXY -e NO_PROXY -v "$PWD/.ignore/source-build/output/v0.0.10:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

`GIT_REF` is a Git tag or another safe Git ref. `GIT_REPOSITORY` may point to any reachable HTTPS Git repository. If `/src-input` is mounted together with `GIT_REF`, local source always wins and the remote repository is not mixed into the build.

Proxy variables are passed from the host environment. If the proxy binds only to the Linux host loopback interface, append `--network host`. Docker Desktop on Windows and macOS must use a proxy address reachable from the container. The container's `127.0.0.1` is not the host address.

## 4. Change the CPU allocation

The default is two cores. To use eight cores, change both `--cpus` and `BUILD_JOBS` to 8.

```sh
docker run --rm --cpus 8 -e BUILD_JOBS=8 -v "$PWD:/src-input:ro" -v "$PWD/.ignore/source-build/output:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

The accepted range is 1 through 30. The combined CPU allocation of concurrent containers must remain within 30 cores. Changing only `--cpus` leaves the build parallelism at the `BUILD_JOBS` value.

## 5. Select server, client, or endpoint

The default is `BUILD_ROLES=server,client,endpoint`. Use the following command for server only. The entrypoint builds `web/console` first and then compiles the Rust server.

```sh
docker run --rm --cpus 2 -e BUILD_JOBS=2 -e BUILD_ROLES=server -v "$PWD:/src-input:ro" -v "$PWD/.ignore/source-build/output-server:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

Use this command for client only. This mode skips the frontend build.

```sh
docker run --rm --cpus 2 -e BUILD_JOBS=2 -e BUILD_ROLES=client -v "$PWD:/src-input:ro" -v "$PWD/.ignore/source-build/output-client:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

Accepted values are `server`, `client`, `endpoint`, and comma-separated combinations.

## 6. Build outputs

Each command builds all six system and architecture combinations. Every combination produces one `client`, one `server`, and one `endpoint` by default. Use `BUILD_ROLES` to choose the roles.

When `server` is selected, the entrypoint runs `pnpm install --frozen-lockfile` and `pnpm build` in `web/console`, verifies `dist-embed/console.json`, and only then compiles the Rust server. A client-only build skips the frontend, so it does not download unrelated frontend dependencies.

| System | Architecture | Rust target | Output directories |
| --- | --- | --- | --- |
| Linux | `amd64` | `x86_64-unknown-linux-musl` | `xigexb-tunnel-linux-amd64-client`, `xigexb-tunnel-linux-amd64-server`, `xigexb-tunnel-linux-amd64-endpoint` |
| Linux | `arm64` | `aarch64-unknown-linux-musl` | `xigexb-tunnel-linux-arm64-client`, `xigexb-tunnel-linux-arm64-server`, `xigexb-tunnel-linux-arm64-endpoint` |
| Windows | `amd64` | `x86_64-pc-windows-msvc` | `xigexb-tunnel-windows-amd64-client`, `xigexb-tunnel-windows-amd64-server`, `xigexb-tunnel-windows-amd64-endpoint` |
| Windows | `arm64` | `aarch64-pc-windows-msvc` | `xigexb-tunnel-windows-arm64-client`, `xigexb-tunnel-windows-arm64-server`, `xigexb-tunnel-windows-arm64-endpoint` |
| macOS | `amd64` | `x86_64-apple-darwin` | `xigexb-tunnel-macos-amd64-client`, `xigexb-tunnel-macos-amd64-server`, `xigexb-tunnel-macos-amd64-endpoint` |
| macOS | `arm64` | `aarch64-apple-darwin` | `xigexb-tunnel-macos-arm64-client`, `xigexb-tunnel-macos-arm64-server`, `xigexb-tunnel-macos-arm64-endpoint` |

All directories are created below mounted `/output`. `BUILD-MANIFEST.txt` records the source, ref, targets, and tool versions. `SHA256SUMS` records SHA-256 checksums for the build outputs.

## 7. Custom frontend, Rust registries, and offline caches

The image defaults to the Taobao npm/pnpm mirror at `https://registry.npmmirror.com/` and the ByteDance Rust mirror at `sparse+https://rsproxy.cn/index/`. Override either source for one build with environment variables. This example uses private endpoints.

```sh
docker run --rm --cpus 2 -e BUILD_JOBS=2 -e BUILD_ROLES=server,client,endpoint -e NPM_CONFIG_REGISTRY=https://npm.example.internal/ -e PNPM_CONFIG_REGISTRY=https://npm.example.internal/ -e CARGO_REGISTRIES_CRATES_IO_INDEX=sparse+https://cargo.example.internal/index/ -e CARGO_REGISTRIES_CRATES_IO_PROTOCOL=sparse -e HTTP_PROXY=http://172.16.8.171:9444 -e HTTPS_PROXY=http://172.16.8.171:9444 -v "$PWD:/src-input:ro" -v "$PWD/.ignore/source-build/output-private:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

This changes dependency endpoints without changing targets, roles, or artifact layout. For an offline build, prepare Cargo, npm, and pnpm caches first. Add `--network none`, `-e CARGO_NET_OFFLINE=true`, `-e NPM_CONFIG_OFFLINE=true`, and `-e npm_config_offline=true` to the same `docker run`, then mount the caches read-only at `/usr/local/cargo` and `/root/.npm`. Missing cache entries must fail the build instead of silently reaching the public network.

The image maintainer can also set the defaults while preparing the image. `NPM_REGISTRY` controls npm and pnpm, while `CARGO_REGISTRY_INDEX` controls Cargo. An enterprise-owned complete Rust/Node base builder can be selected with `BASE_IMAGE=private-registry/path`. It must provide the Rust toolchain, rustup, Alpine package manager, and the standard compiler tools expected by the Dockerfile. A runtime-only image is not a valid replacement.

```sh
docker buildx build --file deploy/build/Dockerfile.source-builder --target source-builder-full --platform linux/amd64 --build-context windows-sdk=/path/to/windows-sdk-cache --build-context macos-sdk=/path/to/MacOSX.sdk --build-arg NPM_REGISTRY=https://npm.example.internal/ --build-arg CARGO_REGISTRY_INDEX=sparse+https://cargo.example.internal/index/ --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 --push .
```

## 8. Platform and QEMU constraints

The build container itself must run on a real `linux/amd64` Docker node. An ARM host must not let Docker Desktop or BuildKit emulate the `linux/amd64` container with QEMU. Use a remote native amd64 Docker node and switch the Docker context to that node when the workstation is ARM-based.

The image never starts Windows, macOS, or ARM Linux programs during the build. It therefore never uses QEMU to emulate target programs. Rust targets, Zig, Clang, LLD, cargo-xwin, the Windows SDK, and the macOS SDK are fixed inside the image.

## 9. Private image maintainer flow

Regular users do not run this section. An image maintainer supplies an independent Windows SDK cache directory and a licensed macOS SDK 27.3 directory, then runs the following seven commands one at a time. Each command pushes one private-registry tag. The `full` image keeps all six targets, while each target image fixes its default `BUILD_TARGETS` value.

```sh
docker buildx build --file deploy/build/Dockerfile.source-builder --target source-builder-full --platform linux/amd64 --build-context windows-sdk=/path/to/windows-sdk-cache --build-context macos-sdk=/path/to/MacOSX.sdk --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 --push .
```

```sh
docker buildx build --file deploy/build/Dockerfile.source-builder --target source-builder-linux-amd64 --platform linux/amd64 --build-context windows-sdk=/path/to/windows-sdk-cache --build-context macos-sdk=/path/to/MacOSX.sdk --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-linux-amd64-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 --push .
```

```sh
docker buildx build --file deploy/build/Dockerfile.source-builder --target source-builder-linux-arm64 --platform linux/amd64 --build-context windows-sdk=/path/to/windows-sdk-cache --build-context macos-sdk=/path/to/MacOSX.sdk --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-linux-arm64-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 --push .
```

```sh
docker buildx build --file deploy/build/Dockerfile.source-builder --target source-builder-windows-amd64 --platform linux/amd64 --build-context windows-sdk=/path/to/windows-sdk-cache --build-context macos-sdk=/path/to/MacOSX.sdk --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-windows-amd64-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 --push .
```

```sh
docker buildx build --file deploy/build/Dockerfile.source-builder --target source-builder-windows-arm64 --platform linux/amd64 --build-context windows-sdk=/path/to/windows-sdk-cache --build-context macos-sdk=/path/to/MacOSX.sdk --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-windows-arm64-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 --push .
```

```sh
docker buildx build --file deploy/build/Dockerfile.source-builder --target source-builder-macos-amd64 --platform linux/amd64 --build-context windows-sdk=/path/to/windows-sdk-cache --build-context macos-sdk=/path/to/MacOSX.sdk --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-macos-amd64-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 --push .
```

```sh
docker buildx build --file deploy/build/Dockerfile.source-builder --target source-builder-macos-arm64 --platform linux/amd64 --build-context windows-sdk=/path/to/windows-sdk-cache --build-context macos-sdk=/path/to/MacOSX.sdk --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-macos-arm64-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 --push .
```

The Windows context must contain `x86_64/xwin/DONE`, `x86_64/xwin/sdk/include/um/windows.h`, `aarch64/xwin/DONE`, and `aarch64/xwin/sdk/include/um/windows.h`. The macOS SDK root must contain `SDKSettings.json`, `usr/lib/libSystem.tbd`, `usr/include/stdlib.h`, and `usr/include/stdio.h`, and it must be version 27.3.

`.local` is read only for explicitly named `TUNNEL_REGISTRY_URL`, `TUNNEL_REGISTRY_USERNAME`, and `TUNNEL_REGISTRY_PASSWORD`. SMTP usernames and passwords are never treated as registry credentials. When private-registry credentials are absent, log in with the Docker credential helper before publishing.

## 10. Build dual-architecture Linux runtime images

Runtime images are published only to the private registry and must contain both `linux/amd64` and `linux/arm64`. The following command builds the server runtime image inside BuildKit containers. Replace `v0.0.10` with the release tag.

```sh
docker buildx build --file deploy/Dockerfile --target server --platform linux/amd64,linux/arm64 --build-arg NPM_REGISTRY=https://registry.npmmirror.com/ --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnels:v0.0.10 --push .
```

Use the following command for the client runtime image.

```sh
docker buildx build --file deploy/Dockerfile --target client --platform linux/amd64,linux/arm64 --build-arg NPM_REGISTRY=https://registry.npmmirror.com/ --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnelc:v0.0.10 --push .
```

Use the following command for the Endpoint runtime image.

```sh
docker buildx build --file deploy/Dockerfile --target endpoint --platform linux/amd64,linux/arm64 --build-arg NPM_REGISTRY=https://registry.npmmirror.com/ --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnela:v0.0.10 --push .
```

All three commands use private base images and private destination tags. The `deploy/Dockerfile` accepts `CONSOLE_BUILDER_IMAGE`, `SERVER_BUILDER_IMAGE`, and `CLIENT_BUILDER_IMAGE` build arguments for enterprise-owned frontend, server, and client builder images. The Endpoint build stage reuses `CLIENT_BUILDER_IMAGE`. They never push to Docker Hub. Verify that Buildx uses real multi-architecture nodes before building. Do not emulate a missing architecture with QEMU.

## 11. Common failures

- `请挂载包含 Cargo.toml/Cargo.lock 的源码目录，或设置 GIT_REF Git 标签` means that neither local source nor `GIT_REF` was supplied.
- `缺少合法 Windows SDK` or `缺少 macOS SDK` means that the selected tag is not a `source-builder-full` or target-specific image containing both SDKs.
- `BUILD_JOBS 必须在 1 到 30 之间` means that the concurrency value is outside the resource limit.
- A GitHub clone failure requires checking `GIT_REPOSITORY`, `GIT_REF`, and proxy variables.
- A Docker platform emulation warning on an ARM host requires stopping the build and switching to a real `linux/amd64` Docker node. QEMU is not allowed.
- `BUILD_ROLES` accepts `server`, `client`, `endpoint`, and comma-separated combinations.
- An unreachable custom registry or a missing offline cache must stop the build. Do not bypass the container with host tools.
