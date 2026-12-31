# Tunnel source build runbook

This runbook starts at the repository root and uses containers for the console, native programs, and runtime images. The host only coordinates Python, Git, and Docker. Do not install Rust, Node.js, the Windows SDK, the macOS SDK, or native dependencies directly on the host for this build.

Commands are listed in execution order. Confirm each command succeeds before running the next one, except for cleanup commands. Every path is relative to the current repository directory `.`. An official build requires a clean worktree fixed to the single commit that will be delivered.

## 1. Build outputs and container boundaries

A complete build produces the following outputs.

| Type | Result |
| --- | --- |
| Linux native programs | One `client` archive and one `server` archive for `amd64` and `arm64` |
| Windows native programs | One `client` archive and one `server` archive for `amd64` and `arm64` |
| macOS native programs | One `client` archive and one `server` archive for `amd64` and `arm64` |
| Runtime images | `xigexb/xigexb-tunnelc` and `xigexb/xigexb-tunnels`, each containing `linux/amd64` and `linux/arm64` |

The native phase therefore produces 12 archives. Each `build_native.py` invocation creates the console bundle in a container and then builds both `client` and `server` for that operating system and architecture.

| System | Architecture | Rust triple | Native archive |
| --- | --- | --- | --- |
| Linux | `amd64` | `x86_64-unknown-linux-musl` | `.tar.gz` |
| Linux | `arm64` | `aarch64-unknown-linux-musl` | `.tar.gz` |
| Windows | `amd64` | `x86_64-pc-windows-msvc` | `.zip` |
| Windows | `arm64` | `aarch64-pc-windows-msvc` | `.zip` |
| macOS | `amd64` | `x86_64-apple-darwin` | `.tar.gz` |
| macOS | `arm64` | `aarch64-apple-darwin` | `.tar.gz` |

Linux ARM64 is cross-compiled in a `linux/amd64` container with Zig. The build must not run an ARM64 `rustc` through QEMU. Windows and macOS targets are also cross-compiled in `linux/amd64` containers. The macOS builders include the licensed macOS SDK 27.3. Windows builders include Windows SDK 10.0.26100.9457 and the matching MSVC CRT.

## 2. Create a separate build directory

Build outputs are kept separate from the source tree under `.ignore/source-build/`. Git ignores this directory, while the native archives remain available for review and upload.

### 2.1 Confirm the current directory is the repository root

```sh
git rev-parse --show-toplevel
```

The output must be the absolute path of the current Tunnel repository. Keep running all later commands from this directory.

### 2.2 Create the separate output directory

PowerShell:

```powershell
New-Item -ItemType Directory -Force .ignore/source-build/release-output | Out-Null
```

Linux, macOS, or Git Bash:

```sh
mkdir -p .ignore/source-build/release-output
```

This creates the output directory for this build batch. Do not point it at `.git`, the user home directory, or another project.

### 2.3 Check the worktree

```sh
git status --short
```

The output must be empty. Save or commit any reported source, configuration, or build-script changes before continuing.

### 2.4 Record the build commit

```sh
git rev-parse HEAD
```

This records the commit shared by every native archive and container image. All six native targets must use the same commit.

### 2.5 Set the official build environment

PowerShell:

```powershell
$env:RELEASE_REVISION = (git rev-parse HEAD).Trim()
```

```powershell
$env:RELEASE_OUTPUT = '.ignore/source-build/release-output'
```

Linux, macOS, or Git Bash:

```sh
export RELEASE_REVISION="$(git rev-parse HEAD)"
```

```sh
export RELEASE_OUTPUT="$PWD/.ignore/source-build/release-output"
```

`RELEASE_REVISION` must be the 40-character lowercase SHA of the current commit. `RELEASE_OUTPUT` sends native and Compose archives to the separate directory. Set both variables again after opening a new terminal.

### 2.6 Verify the source version

```sh
python deploy/release/package.py verify
```

This checks the current commit, workspace version, `Cargo.toml`, `Cargo.lock`, and console version against the build requirements. It does not start a compiler container. Fix the version or commit state if it fails.

## 3. Prepare the container build environment

### 3.1 Check Docker Buildx

```sh
docker buildx version
```

This confirms that Buildx is available on the host. Do not continue to multi-platform builds if this command fails.

### 3.2 List available builders

```sh
docker buildx ls
```

This confirms that a usable BuildKit builder exists. Official multi-platform images require a builder that supports multiple platforms.

### 3.3 List the prebuilt image plan

```sh
python deploy/release/build_base_images.py plan
```

This lists the console, general compiler, Linux, Windows, macOS, and offline packager images. The script defines four base images and twelve native builders. Official builds use the verified digests in `deploy/build/images.lock.json`.

### 3.4 Build the prebuilt images

Run this command only when the locked images are unavailable or the toolchain has changed. This command also builds in Docker and does not compile on the host.

```sh
python deploy/release/build_base_images.py build --push
```

This builds and pushes all prebuilt images. Before the first macOS image build, set `MACOS_SDK_DIR` to a licensed macOS SDK 27.3. Without registry write access, do not use `--push` until a writable registry credential is available.

### 3.5 Lock the image digests

```sh
python deploy/release/build_base_images.py lock
```

This reads the actual image digests, platforms, SDK, CRT, and libxml2 labels, then writes verified digests to the image lock file. Stop if locking fails.

### 3.6 Verify the build images

```sh
python deploy/release/build_base_images.py verify
```

This checks that every required builder matches the lockfile digest. Run it even when the build environment has not changed. Re-lock and re-verify before rebuilding any affected target after a digest change.

## 4. Build native programs for all six targets

The following six commands must use the same source, lockfiles, and `RELEASE_OUTPUT`. Each command builds both roles, so all six commands produce six `client` archives and six `server` archives.

One container uses eight CPU workers by default. The total CPU allocation across concurrent jobs must stay within 30 cores. Serial execution in the order below is recommended for reproducibility and disk control.

### 4.1 Linux amd64 client and server

```sh
python deploy/release/build_native.py --os linux --arch amd64 --jobs 8
```

This compiles `x86_64-unknown-linux-musl` in a Linux amd64 container and creates Linux amd64 `client` and `server` archives.

### 4.2 Linux arm64 client and server

```sh
python deploy/release/build_native.py --os linux --arch arm64 --jobs 8
```

This compiles `aarch64-unknown-linux-musl` in a `linux/amd64` container with the Zig cross toolchain. It does not run an ARM64 Rust compiler through QEMU.

### 4.3 Windows amd64 client and server

```sh
python deploy/release/build_native.py --os windows --arch amd64 --jobs 8
```

This cross-compiles `x86_64-pc-windows-msvc` with the built-in Windows SDK, MSVC CRT, `cargo-xwin`, and `clang-cl`. The result is a Windows amd64 `.zip` archive.

### 4.4 Windows arm64 client and server

```sh
python deploy/release/build_native.py --os windows --arch arm64 --jobs 8
```

This cross-compiles `aarch64-pc-windows-msvc` with the same Windows container toolchain. The result is a Windows arm64 `.zip` archive.

### 4.5 macOS amd64 client and server

```sh
python deploy/release/build_native.py --os macos --arch amd64 --jobs 8
```

This cross-compiles `x86_64-apple-darwin` with the built-in macOS SDK 27.3, Clang, LLD, and Zig. The host does not mount an SDK.

### 4.6 macOS arm64 client and server

```sh
python deploy/release/build_native.py --os macos --arch arm64 --jobs 8
```

This cross-compiles `aarch64-apple-darwin` with the same macOS container toolchain. The result is a macOS arm64 `.tar.gz` archive.

### 4.7 List the native archives

PowerShell:

```powershell
Get-ChildItem .ignore/source-build/release-output
```

Linux, macOS, or Git Bash:

```sh
find .ignore/source-build/release-output -maxdepth 1 -type f -print
```

This confirms that the output directory contains 12 native archives. Each archive also has a provenance record. Do not continue to image publication with a missing target.

## 5. Package and verify the native programs offline

### 5.1 Create the Compose archive

```sh
python deploy/release/package.py compose
```

This creates the Compose deployment archive in the offline packager container. The packager reads the deployment templates from the current commit without network access.

### 5.2 Verify native archives

```sh
python deploy/release/package.py verify-packages
```

This checks the 12 native packages, including members, version, commit, provenance records, and executable architecture. An official release commit must already have a version tag pointing to `RELEASE_REVISION` because this command verifies the tag.

### 5.3 Recheck archives and checksums

```sh
python deploy/release/package.py verify-archives
```

This read-only check rechecks the archives and `SHA256SUMS`. macOS programs also undergo Mach-O and SDK build-version checks. Stop image construction if this command fails.

## 6. Build dual-platform runtime images

Runtime images use the `server` and `client` targets in `deploy/Dockerfile`. Do not replace the container build stages with binaries copied from the host. The following commands create one multi-platform index for each role.

### 6.1 Set the image version tag

First print the source version.

```sh
python -c "import tomllib; print('v' + tomllib.load(open('Cargo.toml', 'rb'))['workspace']['package']['version'])"
```

This prints the version tag to use, such as `v0.0.10`. Set `RELEASE_VERSION` to that exact output and keep it equal to the native archive version.

PowerShell:

```powershell
$env:RELEASE_VERSION = 'v0.0.10'
```

Linux, macOS, or Git Bash:

```sh
export RELEASE_VERSION='v0.0.10'
```

Replace the example with the value printed by the previous command.

### 6.2 Build the dual-platform server image

```sh
docker buildx build --file deploy/Dockerfile --target server --platform linux/amd64,linux/arm64 --provenance=false --tag xigexb/xigexb-tunnels:${RELEASE_VERSION} --push .
```

BuildKit builds the server runtime image in containers and pushes one index containing `linux/amd64` and `linux/arm64` to `xigexb/xigexb-tunnels`. Do not create `latest` after a failed build.

### 6.3 Build the dual-platform client image

```sh
docker buildx build --file deploy/Dockerfile --target client --platform linux/amd64,linux/arm64 --provenance=false --tag xigexb/xigexb-tunnelc:${RELEASE_VERSION} --push .
```

BuildKit builds the client runtime image in containers and pushes the two-platform index to `xigexb/xigexb-tunnelc`. Build the client and server repositories separately.

### 6.4 Verify the version image indexes

```sh
python deploy/release/package.py verify-images
```

This first checks that both version tags contain `linux/amd64` and `linux/arm64`. Copy the indexes to `latest` only after this command succeeds.

### 6.5 Copy verified indexes to latest

Run these commands only after the version indexes pass verification. `regctl image copy` copies the complete multi-platform index instead of only the host architecture.

```sh
regctl image copy docker.io/xigexb/xigexb-tunnels:${RELEASE_VERSION} docker.io/xigexb/xigexb-tunnels:latest
```

This makes the server `latest` tag point to the built version index.

```sh
regctl image copy docker.io/xigexb/xigexb-tunnelc:${RELEASE_VERSION} docker.io/xigexb/xigexb-tunnelc:latest
```

This makes the client `latest` tag point to the built version index. Registry credentials are read from the host Docker or `regctl` login state and are never written to source or image layers.

### 6.6 Verify remote image indexes

```sh
python deploy/release/package.py verify-images --with-latest
```

This checks that both version tags and both `latest` tags contain exactly `linux/amd64` and `linux/arm64`, then compares the top-level version and `latest` digests.

### 6.7 Run the combined release check

```sh
python deploy/release/package.py verify-release
```

This jointly verifies native archives, the Compose archive, checksums, and remote container images. Stop publication if any package, platform, provenance record, or image platform is missing.

## 7. Clean temporary content from this batch

Keep the release archives, `SHA256SUMS`, and `provenance-*.json`. Build scripts clean per-task containers under `.ignore`. After confirming that no other project uses the same Buildx builder, remove unused BuildKit cache.

```sh
docker buildx prune --force --filter until=24h
```

This removes BuildKit cache unused for 24 hours. It can affect a shared builder. Use a dedicated builder or skip this command when the builder is shared.

When the archives are no longer needed, remove only this batch directory.

PowerShell:

```powershell
Remove-Item -Recurse -Force .ignore/source-build
```

Linux, macOS, or Git Bash:

```sh
rm -rf .ignore/source-build
```

## 8. Stop conditions

- Stop when `RELEASE_REVISION` differs from the current commit.
- Stop when the worktree is dirty, the version tag does not point to the current commit, or the Cargo and console versions differ.
- Stop when a builder digest is missing from `deploy/build/images.lock.json`.
- Stop on any failed platform build. Do not substitute another platform for the missing target.
- Stop when `verify-packages`, `verify-archives`, or `verify-images` fails. Do not create or update `latest`.
- Never link a Linux library into a Windows or macOS program, and never bypass the prebuilt containers with a host toolchain.
