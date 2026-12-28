# Release requirements

[Documentation](README.md) · [简体中文](../zh-cn/release.md) · [Build environments](build.md) · [Packaging and verification script](../../deploy/release/package.py)

These requirements apply to future official releases. For historical versions, check the assets on the corresponding GitHub Release.

## Release contents

Package each operating system, architecture, and role separately for a total of **six client archives and four server archives**. Only the client ships on macOS.

| `RELEASE_OS` | `RELEASE_ARCH` | `client` | `server` | Format |
| --- | --- | --- | --- | --- |
| `linux` | `amd64` | Required | Required | `.tar.gz` |
| `linux` | `arm64` | Required | Required | `.tar.gz` |
| `windows` | `amd64` | Required | Required | `.zip` |
| `windows` | `arm64` | Required | Required | `.zip` |
| `macos` | `amd64` | Required | Omitted | `.tar.gz` |
| `macos` | `arm64` | Required | Omitted | `.tar.gz` |

Name each native archive `xigexb-tunnel-vX.Y.Z-<os>-<arch>-<role>` and append the extension in the table. Each archive contains the executable, its matching YAML configuration, and `LICENSE`. Also publish `xigexb-tunnel-vX.Y.Z-compose.tar.gz`. Its Compose templates track `latest`.

Both Docker Hub repositories, `xigexb/xigexb-tunnelc` for the client and `xigexb/xigexb-tunnels` for the server, must include `linux/amd64` and `linux/arm64`. In each repository, `latest` and the current `vX.Y.Z` must point to the same multi-platform image index.

## Pin the version and build environment

1. On `dev`, check the versions in `Cargo.toml`, `Cargo.lock`, and `web/console/package.json`. Update the Chinese and English release notes and website documentation. After the build and functional checks pass, merge `dev` into `main` and tag that commit as `vX.Y.Z`.
2. Build all artifacts from a clean checkout of the same commit. Set `RELEASE_REVISION` to its full 40-character lowercase SHA. The host uses Python 3.11 or later, Git, and Docker to coordinate builds and packaging. Keep `.git` and the release tag in the checkout. The default output directory is `.ignore/release-output`. Use `RELEASE_OUTPUT` to select a separate writable directory for this release.
3. Build the console, native binaries, and runtime images in [prebuilt containers](build.md). Host toolchains are for development only. Use `pnpm install --frozen-lockfile` for the console and `--locked` for Rust. Isolate caches by role, target platform, toolchain, and lockfile. Before cross-compiling, check the target SDK, compiler, linker, and native libraries. Never link Linux libraries into Windows or macOS executables.

## Build and package in containers

Run the [native build script](../../deploy/release/build_native.py) from the repository root on the host. Linux builds use Linux containers matching the target architecture. Windows and macOS builds use `linux/amd64` containers for cross-compilation.

- For Windows, set `XWIN_CACHE_DIR` to a cache containing the licensed Windows SDK and MSVC CRT for the preinstalled `cargo-xwin`.
- For macOS, set `MACOS_SDK_DIR` to the root of the licensed SDK. The script mounts it read-only at `/opt/macos-sdk`.
- Append `--dry-run` to preview the plan. The preview skips SDK and cache availability checks. The `--jobs` option limits CPUs and parallel jobs per container and defaults to 8. Use `TUNNEL_BUILD_JOB_LIMIT` to lower the per-build limit. Allocate resources across all concurrent builds.

```sh
python deploy/release/build_native.py --os linux --arch amd64
python deploy/release/build_native.py --os linux --arch arm64
python deploy/release/build_native.py --os windows --arch amd64
python deploy/release/build_native.py --os windows --arch arm64
python deploy/release/build_native.py --os macos --arch amd64
python deploy/release/build_native.py --os macos --arch arm64
```

Linux and Windows builds prepare the console before compiling the server and client. Targets can share console assets generated from the same commit and builder image. macOS builds include only the client. The script sets `RELEASE_OS`, `RELEASE_ARCH`, and the Rust target triple in `RELEASE_TARGET`, then calls `package.py native --cross-compiled` automatically. This checks executable architectures and skips execution. Record runtime checks on the target platform separately.

## Pre-release verification

Collect the archives and provenance records from all six platforms, create the deployment archive, and verify the complete set.

```sh
python deploy/release/package.py compose
python deploy/release/package.py verify-packages
```

Verification checks the current commit, version tag, lockfile, archive contents, executable architectures, and provenance records. On success, it creates `SHA256SUMS` covering 11 archives and seven `provenance-*.json` files. Upload those 18 files and the checksum file to a draft GitHub Release for a total of **19 assets**.

Start with the build arguments for each role in the [deployment guide](../../deploy/README.en.md#deploy-from-source). For release builds, replace `--load` in each single-platform example with `--platform linux/amd64,linux/arm64 --output type=oci,dest=<file-path>`. Give each role its own output path and use the release version tag. Use a dedicated registry tool to push each complete multi-platform index and its child images to the corresponding repository. The following command reads the remote indexes with `regctl`. Use `REGCTL` to specify its path.

```sh
python deploy/release/package.py verify-images
```

Once both version indexes contain the required architectures, point each repository's `latest` to its verified version index. Then recheck the archives, the existing `SHA256SUMS`, the version images, and the `latest` digests together.

```sh
python deploy/release/package.py verify-release
```

Use `verify-images --with-latest` to recheck images separately. Stop if any archive or platform is missing or verification fails. After the combined checks pass, confirm the names and digests of the draft assets, publish the GitHub release notes and assets, and clean up temporary files from this build.
