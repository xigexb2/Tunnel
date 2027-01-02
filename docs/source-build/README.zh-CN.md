# Tunnel 源码构建文档

## 1. 适用范围

本目录描述统一源码构建镜像的使用方式。普通使用者只需要 Docker 和一个输出目录，不需要在宿主机安装 Rust、rustup、Zig、Python、Node.js、npm、pnpm、Vim、GCC、G++、Clang、LLVM、LLD、CMake、Ninja、pkg-config、Perl、xz、curl、wget、Windows SDK 或 macOS SDK。

镜像内置完整工具链、Windows SDK、MSVC 交叉编译缓存、macOS SDK 27.3，以及 Linux、Windows、macOS 六个目标的静态 libxml2。镜像在 `linux/amd64` 容器中运行，目标程序全部由 Rust、Zig、Clang 和 LLD 交叉编译，构建过程禁止 QEMU。

镜像只发布到私服，示例地址为 `mirrors.sweetsbyte.com/docker-public-local`。不要改成 Docker Hub 地址。

## 2. 一条命令构建当前目录源码

从源码仓库根目录执行下面这一条命令。当前目录以只读方式挂载到 `/src-input`，输出目录挂载到 `/output`。容器会自动识别 `/src-input/Cargo.toml` 和 `/src-input/Cargo.lock`，并优先使用本地源码。

```sh
docker run --rm --cpus 2 -e BUILD_JOBS=2 -v "$PWD:/src-input:ro" -v "$PWD/.ignore/source-build/output:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

命令各部分的作用如下。

| 参数 | 作用 |
| --- | --- |
| `--rm` | 容器退出后自动删除容器，避免留下临时容器 |
| `--cpus 2` | 限制容器最多使用 2 个 CPU 核 |
| `-e BUILD_JOBS=2` | 让 Cargo、CMake 和前端构建统一使用 2 个并发任务 |
| `-v "$PWD:/src-input:ro"` | 只读挂载当前源码目录 |
| `-v "$PWD/.ignore/source-build/output:/output"` | 将编译后的程序写回当前目录的输出目录 |
| 镜像后的 `/opt/tunnel/bin/source-build` | 启动镜像内置的源码构建入口 |

Windows PowerShell 仍然只需要一条 `docker run`，路径使用 `${PWD}`。

```powershell
docker run --rm --cpus 2 -e BUILD_JOBS=2 -v "${PWD}:/src-input:ro" -v "${PWD}/.ignore/source-build/output:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

## 3. 一条命令构建 Git 标签源码

不挂载 `/src-input` 时，容器读取 `GIT_REF`，从 `GIT_REPOSITORY` 浅克隆对应标签。下面命令构建 `v0.0.10`，使用时将标签替换成要编译的版本。

```sh
docker run --rm --cpus 2 -e BUILD_JOBS=2 -e GIT_REF=v0.0.10 -e GIT_REPOSITORY=https://github.com/xigexb2/Tunnel.git -e HTTP_PROXY -e HTTPS_PROXY -e ALL_PROXY -e NO_PROXY -v "$PWD/.ignore/source-build/output/v0.0.10:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

`GIT_REF` 是 Git 标签或其他安全的 Git 引用。`GIT_REPOSITORY` 可以替换成可访问的 HTTPS Git 仓库。代码同时挂载并设置 `GIT_REF` 时，本地源码优先，远程仓库不会参与本次编译。

代理变量从宿主机环境传入。代理只绑定 Linux 宿主机回环地址时，在命令中加入 `--network host`。Windows 和 macOS 的 Docker Desktop 应填写容器可访问的代理地址，不能把容器内的 `127.0.0.1` 当作宿主机地址。

## 4. 修改并发核数

默认使用 2 核。需要使用 8 核时，把 `--cpus` 和 `BUILD_JOBS` 同时改成 8。

```sh
docker run --rm --cpus 8 -e BUILD_JOBS=8 -v "$PWD:/src-input:ro" -v "$PWD/.ignore/source-build/output:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

允许的范围是 1 到 30。多个容器并行运行时，总 CPU 限制仍然不得超过 30 核。只修改 `--cpus` 而不修改 `BUILD_JOBS` 时，容器仍按 `BUILD_JOBS` 的值并行。

## 5. 选择 server、client 或 endpoint

默认值是 `BUILD_ROLES=server,client,endpoint`。只构建服务端时使用下面命令，入口会先构建 `web/console`，再编译 Rust 服务端。

```sh
docker run --rm --cpus 2 -e BUILD_JOBS=2 -e BUILD_ROLES=server -v "$PWD:/src-input:ro" -v "$PWD/.ignore/source-build/output-server:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

只构建客户端时使用下面命令。该模式跳过前端构建。

```sh
docker run --rm --cpus 2 -e BUILD_JOBS=2 -e BUILD_ROLES=client -v "$PWD:/src-input:ro" -v "$PWD/.ignore/source-build/output-client:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

允许值为 `server`、`client`、`endpoint` 以及这些角色的逗号组合。

## 6. 构建结果

每次命令默认构建六个系统和架构组合，并且每个组合生成一个 `client`、一个 `server` 和一个 `endpoint`。角色可以通过 `BUILD_ROLES` 选择，默认值是 `server,client,endpoint`。

选择 `server` 时，入口先执行 `web/console` 的 `pnpm install --frozen-lockfile` 和 `pnpm build`，确认 `dist-embed/console.json` 生成后，再编译 Rust 服务端。选择 `client` 时跳过前端构建。这样服务端制品始终包含先完成的管理台资源，客户端构建不会下载无关的前端依赖。

| 系统 | 架构 | Rust 目标 | 输出目录 |
| --- | --- | --- | --- |
| Linux | `amd64` | `x86_64-unknown-linux-musl` | `xigexb-tunnel-linux-amd64-client`、`xigexb-tunnel-linux-amd64-server`、`xigexb-tunnel-linux-amd64-endpoint` |
| Linux | `arm64` | `aarch64-unknown-linux-musl` | `xigexb-tunnel-linux-arm64-client`、`xigexb-tunnel-linux-arm64-server`、`xigexb-tunnel-linux-arm64-endpoint` |
| Windows | `amd64` | `x86_64-pc-windows-msvc` | `xigexb-tunnel-windows-amd64-client`、`xigexb-tunnel-windows-amd64-server`、`xigexb-tunnel-windows-amd64-endpoint` |
| Windows | `arm64` | `aarch64-pc-windows-msvc` | `xigexb-tunnel-windows-arm64-client`、`xigexb-tunnel-windows-arm64-server`、`xigexb-tunnel-windows-arm64-endpoint` |
| macOS | `amd64` | `x86_64-apple-darwin` | `xigexb-tunnel-macos-amd64-client`、`xigexb-tunnel-macos-amd64-server`、`xigexb-tunnel-macos-amd64-endpoint` |
| macOS | `arm64` | `aarch64-apple-darwin` | `xigexb-tunnel-macos-arm64-client`、`xigexb-tunnel-macos-arm64-server`、`xigexb-tunnel-macos-arm64-endpoint` |

所有目录都在挂载的 `/output` 下。`BUILD-MANIFEST.txt` 记录来源、标签、目标和工具链版本。`SHA256SUMS` 记录所有编译结果的 SHA-256 校验和。

## 7. 自定义前端源、Rust 源和离线缓存

镜像默认使用淘宝 npm/pnpm 镜像 `https://registry.npmmirror.com/` 和字节系 Rust 镜像 `sparse+https://rsproxy.cn/index/`。单次构建可以通过环境变量覆盖这两个源，下面命令使用企业私服。

```sh
docker run --rm --cpus 2 -e BUILD_JOBS=2 -e BUILD_ROLES=server,client,endpoint -e NPM_CONFIG_REGISTRY=https://npm.example.internal/ -e PNPM_CONFIG_REGISTRY=https://npm.example.internal/ -e CARGO_REGISTRIES_CRATES_IO_INDEX=sparse+https://cargo.example.internal/index/ -e CARGO_REGISTRIES_CRATES_IO_PROTOCOL=sparse -e HTTP_PROXY=http://172.16.8.171:9444 -e HTTPS_PROXY=http://172.16.8.171:9444 -v "$PWD:/src-input:ro" -v "$PWD/.ignore/source-build/output-private:/output" mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 /opt/tunnel/bin/source-build
```

作用是只改变依赖下载地址，不改变目标、角色和输出目录。需要离线构建时，提前准备 Cargo、npm 和 pnpm 缓存，然后在同一条 `docker run` 中增加 `--network none -e CARGO_NET_OFFLINE=true -e NPM_CONFIG_OFFLINE=true -e npm_config_offline=true`，并把缓存只读挂载到 `/usr/local/cargo` 和 `/root/.npm`。缺少缓存时必须失败，不能偷偷访问公网。

镜像维护者也可以在制备镜像时覆盖默认源。`NPM_REGISTRY` 控制 npm/pnpm，`CARGO_REGISTRY_INDEX` 控制 Cargo。企业如果维护了完整的 Rust/Node 基础构建镜像，还可以传入 `BASE_IMAGE=私服地址`。自定义基础镜像必须提供 Dockerfile 使用的 Rust、rustup、Alpine 包管理器和标准编译工具，不能只提供运行时镜像。

```sh
docker buildx build --file deploy/build/Dockerfile.source-builder --target source-builder-full --platform linux/amd64 --build-context windows-sdk=/path/to/windows-sdk-cache --build-context macos-sdk=/path/to/MacOSX.sdk --build-arg NPM_REGISTRY=https://npm.example.internal/ --build-arg CARGO_REGISTRY_INDEX=sparse+https://cargo.example.internal/index/ --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnel-source-builder:source-full-rust1.101.0-node26.15-pnpm12.31-zig0.17.1 --push .
```

## 8. 平台和 QEMU 约束

目标程序是交叉编译产物，构建容器本身必须在真实的 `linux/amd64` Docker 节点上运行。ARM 宿主机不能让 Docker Desktop 或 BuildKit 使用 QEMU 模拟 `linux/amd64` 构建容器。需要在 ARM 工作站上使用远程真实 amd64 Docker 节点，并将 Docker 上下文切换到该节点。

镜像不会启动 Windows、macOS 或 ARM Linux 程序来完成构建验证，因此不会使用 QEMU 模拟目标程序。Rust target、Zig、Clang、LLD、cargo-xwin、Windows SDK 和 macOS SDK 都在镜像中固定提供。

## 9. 镜像维护者制备并发布私服镜像

普通使用者不执行本节。镜像维护者需要提供独立于仓库的 Windows SDK 缓存目录和已获授权的 macOS SDK 27.3 目录，然后逐条执行下面七条命令。每条命令只推送一个私服镜像标签。`full` 镜像保留六个目标，六个目标镜像则通过 `BUILD_TARGETS` 固定各自的默认目标。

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

Windows 上下文必须包含 `x86_64/xwin/DONE`、`x86_64/xwin/sdk/include/um/windows.h`、`aarch64/xwin/DONE` 和 `aarch64/xwin/sdk/include/um/windows.h`。macOS SDK 根目录必须包含 `SDKSettings.json`、`usr/lib/libSystem.tbd`、`usr/include/stdlib.h` 和 `usr/include/stdio.h`，并且版本为 27.3。

`.local` 只读取明确命名的 `TUNNEL_REGISTRY_URL`、`TUNNEL_REGISTRY_USERNAME` 和 `TUNNEL_REGISTRY_PASSWORD`。SMTP 用户名和密码不会被当作镜像仓库凭据。没有私服凭据时，应先使用 Docker 凭据助手登录私服，再执行发布命令。

## 10. 构建 Linux 双架构运行镜像

运行镜像只发布到私服，并且必须同时包含 `linux/amd64` 和 `linux/arm64`。下面命令在 BuildKit 容器中构建服务端运行镜像，`v0.0.10` 替换为要发布的版本标签。

```sh
docker buildx build --file deploy/Dockerfile --target server --platform linux/amd64,linux/arm64 --build-arg NPM_REGISTRY=https://registry.npmmirror.com/ --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnels:v0.0.10 --push .
```

客户端运行镜像使用下面命令。

```sh
docker buildx build --file deploy/Dockerfile --target client --platform linux/amd64,linux/arm64 --build-arg NPM_REGISTRY=https://registry.npmmirror.com/ --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnelc:v0.0.10 --push .
```

Endpoint 运行镜像使用下面命令。

```sh
docker buildx build --file deploy/Dockerfile --target endpoint --platform linux/amd64,linux/arm64 --build-arg NPM_REGISTRY=https://registry.npmmirror.com/ --tag mirrors.sweetsbyte.com/docker-public-local/xigexb/xigexb-tunnela:v0.0.10 --push .
```

这三条命令都只使用私服基础镜像和私服目标标签，不推送 Docker Hub。`deploy/Dockerfile` 支持通过 `CONSOLE_BUILDER_IMAGE`、`SERVER_BUILDER_IMAGE` 和 `CLIENT_BUILDER_IMAGE` 三个 `--build-arg` 替换企业自建的前端、服务端和客户端构建镜像。Endpoint 构建阶段复用 `CLIENT_BUILDER_IMAGE`。构建前应确认 Buildx 使用真实的多架构节点，不能以 QEMU 模拟缺少的架构。

## 11. 常见失败原因

- 输出 `请挂载包含 Cargo.toml/Cargo.lock 的源码目录，或设置 GIT_REF Git 标签` 时，说明没有提供本地源码，也没有设置 `GIT_REF`。
- 输出 `缺少合法 Windows SDK` 或 `缺少 macOS SDK` 时，说明使用的标签不是包含 `source-builder-full` 或目标专用阶段产物的私服镜像。
- 输出 `BUILD_JOBS 必须在 1 到 30 之间` 时，说明并发参数超出总资源限制。
- GitHub 拉取失败时，检查 `GIT_REPOSITORY`、`GIT_REF` 和代理变量。
- ARM 宿主机出现 Docker 平台模拟提示时，停止构建并切换到真实 `linux/amd64` Docker 节点，禁止使用 QEMU。
- `BUILD_ROLES` 支持 `server`、`client`、`endpoint` 以及这些角色的逗号组合。
- 自定义源不可达或离线缓存缺少依赖时，构建必须停止，不能使用宿主机工具链绕过容器。
