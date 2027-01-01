# Release requirements

[Documentation](README.md) · [简体中文](../zh-cn/release.md) · [Build environments](build.md) · [Packaging and verification script](../../deploy/release/package.py)

These requirements apply to future official releases. For historical versions, check the assets on the corresponding GitHub Release.

## Release contents

Linux, Windows, and macOS each require the client, server, and Endpoint on `amd64` and `arm64`. Package each operating system, architecture, and role separately for a total of **six client archives, six server archives, and six Endpoint archives**. Stop the release if any combination is missing.

| `RELEASE_OS` | `RELEASE_ARCH` | `client` | `server` | `endpoint` | Format |
| --- | --- | --- | --- | --- | --- |
| `linux` | `amd64` | Required | Required | Required | `.tar.gz` |
| `linux` | `arm64` | Required | Required | Required | `.tar.gz` |
| `windows` | `amd64` | Required | Required | Required | `.zip` |
| `windows` | `arm64` | Required | Required | Required | `.zip` |
| `macos` | `amd64` | Required | Required | Required | `.tar.gz` |
| `macos` | `arm64` | Required | Required | Required | `.tar.gz` |

Name each native archive `xigexb-tunnel-vX.Y.Z-<os>-<arch>-<role>` and append the extension in the table. Each archive contains the executable, its matching YAML configuration, and `LICENSE`. Also publish `xigexb-tunnel-vX.Y.Z-compose.tar.gz`. Its Compose templates track `latest`.

The Docker Hub repositories `xigexb/xigexb-tunnelc` for the client, `xigexb/xigexb-tunnels` for the server, and `xigexb/xigexb-tunnela` for Endpoint must each include `linux/amd64` and `linux/arm64`. In each repository, `latest` and the current `vX.Y.Z` must point to the same multi-platform image index.

## Pin the version and build environment

1. On `dev`, check the versions in `Cargo.toml`, `Cargo.lock`, and `web/console/package.json`. Update the Chinese and English release notes and website documentation. After the build and functional checks pass, merge `dev` into `main` and tag that commit as `vX.Y.Z`.
2. Build all artifacts from a clean checkout of the same commit. Set `RELEASE_REVISION` to its full 40-character lowercase SHA. The host uses Python 3.11 or later, Git, and Docker to coordinate builds and packaging. Keep `.git` and the release tag in the checkout. The default output directory is `.ignore/release-output`. Use `RELEASE_OUTPUT` to select a separate writable directory for this release.
3. Build the console, native binaries, and runtime images in [prebuilt containers](build.md). A dedicated offline container compresses and verifies archives. Use `pnpm install --frozen-lockfile` for the console and `--locked` for Rust. Isolate caches by role, target platform, toolchain, and lockfile. Before cross-compiling, check the target SDK, compiler, linker, and native libraries. Never link Linux libraries into Windows or macOS executables.
4. Check the required builder and `packager` versions against the digests in the [image lockfile](../../deploy/build/images.lock.json). Pause official builds if a digest is missing. Use `--local-images` to test native builds, packaging, and archive verification locally. Their output always goes to `.ignore/local-build-output`. Rebuild with locked images for an official release.

## Build and package in containers

Run the [native build script](../../deploy/release/build_native.py) from the repository root on the host. Linux builds use Linux containers matching the target architecture. Windows and macOS builds use `linux/amd64` containers for cross-compilation.

- Both Windows builders include Windows SDK 10.0.26100.9457, MSVC CRT 14.52.37029, and runtime DLLs. Cross-compile directly with `cargo-xwin` and `clang-cl` without mounting an external Windows toolchain. Linux and Windows servers both use libxml2 2.15.4. Windows links this library statically.
- Use separate macOS client and server builders for each architecture. Supply the licensed [macOS SDK 27.3](build.md#macos-sdk-and-target-architectures) through `MACOS_SDK_DIR` when preparing the client builder. The matching server builder inherits the SDK and includes a static libxml2 2.15.4 library. Preparing the server builder and compiling either role require no host SDK mount. All builder images allow anonymous read-only access. Uploads require write credentials. Check the applicable license before distributing images containing the SDK.
- Append `--dry-run` to preview the plan. The preview skips SDK and cache availability checks. The `--jobs` option limits CPUs and parallel jobs per container and defaults to 8. Use `TUNNEL_BUILD_JOB_LIMIT` to lower the per-build limit. Allocate resources across all concurrent builds.

```sh
python deploy/release/build_native.py --os linux --arch amd64
python deploy/release/build_native.py --os linux --arch arm64
python deploy/release/build_native.py --os windows --arch amd64
python deploy/release/build_native.py --os windows --arch arm64
python deploy/release/build_native.py --os macos --arch amd64
python deploy/release/build_native.py --os macos --arch arm64
```

Each target prepares the console before compiling the server, client, and Endpoint. Targets can share console assets generated from the same commit and builder image. The script sets `RELEASE_OS`, `RELEASE_ARCH`, and the Rust target triple in `RELEASE_TARGET`. The [packaging script](../../deploy/release/packager.py) mounts the binary directory read-only in an offline container. The container runs `package.py native --cross-compiled` to check executable architectures and compress the archives. This step skips execution. Record runtime checks on the target platform separately.

## Pre-release verification

Collect the archives and provenance records from all six platforms. Run these commands from the repository root to create the Compose archive and verify the complete set in offline containers.

```sh
python deploy/release/package.py compose
python deploy/release/package.py verify-packages
python deploy/release/package.py verify-archives
```

`verify-packages` checks the current commit, version tag, lockfile, archive contents, executable architectures, and provenance records. For macOS, it also checks the Mach-O file type and `LC_BUILD_VERSION` to confirm the executable targets macOS and uses SDK 27.3. On success, it creates `SHA256SUMS` covering 19 archives (18 native packages and one Compose archive) and seven `provenance-*.json` files. The `verify-archives` command rechecks the archives and existing checksum file with read-only access. Upload those 26 files and the checksum file to a draft GitHub Release for a total of **27 assets**.

Start with the build arguments for each of the three roles in the [deployment guide](../../deploy/README.en.md#deploy-from-source). For release builds, replace `--load` in each single-platform example with `--platform linux/amd64,linux/arm64 --output type=oci,dest=<file-path>`. Give each role its own output path and use the release version tag. Use a dedicated registry tool to push each complete multi-platform index and its child images to the corresponding repository. The following command reads the remote indexes with `regctl`. Use `REGCTL` to specify its path.

```sh
python deploy/release/package.py verify-images
```

Once both version indexes contain the required architectures, point each repository's `latest` to its verified version index. During combined verification, an offline container checks the archives and existing `SHA256SUMS`. The host uses `regctl` to check the remote version images and `latest` digests. Registry credentials stay on the host.

```sh
python deploy/release/package.py verify-release
```

Use `verify-images --with-latest` to recheck images separately. Stop if any archive or platform is missing or verification fails. After the combined checks pass, confirm the names and digests of the draft assets, publish the GitHub release notes and assets, and clean up temporary files from this build.
