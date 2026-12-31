# Tunnel 源码构建操作手册

## 0. 推荐使用统一源码构建容器

普通使用者不需要在宿主机安装 Rust、rustup、Zig、Python、Node.js、npm、pnpm、Vim、GCC、G++、Clang、LLVM、LLD、CMake、Ninja、pkg-config、Perl、xz、curl 或 wget。上述工具以及六个目标的 Rust 交叉编译入口都在私服源码构建镜像中。

统一镜像固定使用 `linux/amd64` 构建容器。Linux ARM64、Windows 两种架构和 macOS 两种架构均由 Rust、Zig、Clang、LLD 和 cargo-xwin 交叉编译，构建过程禁止使用 QEMU 模拟目标编译器。Windows SDK、macOS SDK 27.3、MSVC CRT 和各目标的静态 libxml2 必须在镜像制备阶段校验并写入镜像，运行者无需配置这些工具。

如果宿主机是 ARM 架构，必须为 Buildx 配置真实的 `linux/amd64` 构建节点。不能让 Docker Desktop 或 BuildKit 通过 QEMU 模拟整个构建容器。

源码构建镜像只发布到私服，禁止推送 Docker Hub。镜像制备者在仓库根目录执行下面的命令，两个 SDK 上下文必须位于仓库外的独立目录。`--push` 只允许指向私服。

```sh
python deploy/release/build_source_builder.py --windows-sdk /path/to/windows-sdk-cache --macos-sdk /path/to/MacOSX.sdk --jobs 2 --push
```

该命令会校验 Windows `x86_64/xwin`、`aarch64/xwin` 缓存和 macOS SDK 27.3，然后在容器内制备并推送统一镜像。当前工作区的 `.local` 只发现邮件配置，没有发现 `TUNNEL_REGISTRY_URL`、`TUNNEL_REGISTRY_USERNAME` 和 `TUNNEL_REGISTRY_PASSWORD`。缺少私服凭据时，脚本不会把邮件密码当作镜像凭据，推送需要使用已登录的 Docker 凭据助手或补齐明确命名的私服配置。

Windows 上下文必须包含 `x86_64/xwin/DONE`、`x86_64/xwin/sdk/include/um/windows.h`、`aarch64/xwin/DONE` 和 `aarch64/xwin/sdk/include/um/windows.h`。macOS 上下文必须是包含 `SDKSettings.json`、`usr/lib/libSystem.tbd`、`usr/include/stdlib.h` 和 `usr/include/stdio.h` 的 macOS SDK 27.3 根目录。镜像构建阶段会拒绝版本、规范名或目标架构不匹配的 SDK。

### 0.1 使用本地源码

本地源码目录只读挂载到容器，宿主机只需要 Python 和 Docker。容器默认一次构建 Linux、Windows、macOS 的 `amd64` 和 `arm64`，每个目标都生成 `client` 与 `server`。

```sh
python deploy/release/source_builder.py --source . --output .ignore/source-build/output/local --jobs 2
```

### 0.2 使用 GitHub 标签源码

只给出标签时，容器从配置的 GitHub 仓库拉取同名标签。Git 拉取、Cargo、npm 和 pnpm 都继承标准代理变量。

```sh
python deploy/release/source_builder.py --tag v0.0.10 --output .ignore/source-build/output/v0.0.10 --jobs 2
```

如果代理只监听宿主机回环地址，再追加下面的参数。

```sh
python deploy/release/source_builder.py --tag v0.0.10 --output .ignore/source-build/output/v0.0.10 --jobs 2 --host-network
```

同时提供 `--source` 和 `--tag` 时始终使用本地源码，标签只作为记录信息，不会混合两份源码。`--jobs` 默认是 2，允许范围是 1 到 30，Docker、Cargo、CMake 和前端构建统一使用该值。输出目录通过容器的 `/output` 挂载，容器不会把编译结果写入镜像层。

只验证一个目标时，同时指定系统和架构。

```sh
python deploy/release/source_builder.py --source . --output .ignore/source-build/output/windows-arm64 --os windows --arch arm64 --jobs 2
```

运行器会拒绝缺少源码来源、缺少输出目录、非法 Git 标签和超出 CPU 上限的参数。目标构建失败时返回非零状态，不创建 `latest`，输出目录保留 `BUILD-MANIFEST.txt`、`SHA256SUMS` 和已经完成目标的程序目录。

这份手册从仓库根目录开始，使用容器完成管理台、原生程序和运行镜像的构建。宿主机只负责调用 Python、Git 和 Docker，不在宿主机直接安装 Rust、Node.js、Windows SDK、macOS SDK 或原生依赖。

文档中的命令按执行顺序逐条列出。除清理命令外，每条命令都应确认成功后再执行下一条。所有路径都相对于当前仓库目录 `.`。正式构建要求工作树干净，并固定到要交付的同一提交。

## 1. 构建结果和容器边界

一次完整构建包含以下结果。

| 类型 | 结果 |
| --- | --- |
| Linux 原生程序 | `amd64` 和 `arm64` 各生成一个 `client` 包和一个 `server` 包 |
| Windows 原生程序 | `amd64` 和 `arm64` 各生成一个 `client` 包和一个 `server` 包 |
| macOS 原生程序 | `amd64` 和 `arm64` 各生成一个 `client` 包和一个 `server` 包 |
| 运行镜像 | `xigexb/xigexb-tunnelc` 和 `xigexb/xigexb-tunnels`，每个镜像都包含 `linux/amd64` 与 `linux/arm64` |

因此原生程序阶段生成 12 个归档。每次执行 `build_native.py` 都会在容器内生成管理台资源，然后同时编译该系统架构的 `client` 和 `server`。

目标和 Rust 三元组如下。

| 系统 | 架构 | Rust 三元组 | 原生归档 |
| --- | --- | --- | --- |
| Linux | `amd64` | `x86_64-unknown-linux-musl` | `.tar.gz` |
| Linux | `arm64` | `aarch64-unknown-linux-musl` | `.tar.gz` |
| Windows | `amd64` | `x86_64-pc-windows-msvc` | `.zip` |
| Windows | `arm64` | `aarch64-pc-windows-msvc` | `.zip` |
| macOS | `amd64` | `x86_64-apple-darwin` | `.tar.gz` |
| macOS | `arm64` | `aarch64-apple-darwin` | `.tar.gz` |

Linux ARM64 在 `linux/amd64` 容器中使用 Zig 交叉编译，不能通过 QEMU 运行 ARM64 `rustc`。Windows 和 macOS 目标也在 `linux/amd64` 容器中交叉编译。macOS 构建镜像内置已授权的 macOS SDK 27.3，Windows 构建镜像内置 Windows SDK 10.0.26100.9457 和对应的 MSVC CRT。

## 2. 准备独立构建目录

构建输出与仓库源码分离，统一放在 `.ignore/source-build/`。该目录被 Git 忽略，原生归档仍会保留在其中，便于核对和上传。

### 2.1 确认当前目录是仓库根目录

作用是避免从子目录执行脚本，导致相对路径和输出目录不一致。

```sh
git rev-parse --show-toplevel
```

输出应为当前 Tunnel 仓库的绝对路径。后续命令都保持在该目录执行。

### 2.2 创建独立输出目录

PowerShell：

```powershell
New-Item -ItemType Directory -Force .ignore/source-build/release-output | Out-Null
```

Linux、macOS 或 Git Bash：

```sh
mkdir -p .ignore/source-build/release-output
```

作用是建立本批次的正式原生包输出目录。不要把输出目录指向 `.git`、用户主目录或其他项目目录。

### 2.3 检查工作树

```sh
git status --short
```

作用是确认没有未提交的源码、配置或构建脚本改动。输出必须为空。若输出不为空，先保存或提交相关改动，再继续构建。

### 2.4 记录构建提交

```sh
git rev-parse HEAD
```

作用是记录所有原生包和容器镜像共同使用的提交。正式构建必须从同一个提交开始，不能在六个平台之间切换提交。

### 2.5 设置正式构建环境变量

PowerShell：

```powershell
$env:RELEASE_REVISION = (git rev-parse HEAD).Trim()
```

```powershell
$env:RELEASE_OUTPUT = '.ignore/source-build/release-output'
```

Linux、macOS 或 Git Bash：

```sh
export RELEASE_REVISION="$(git rev-parse HEAD)"
```

```sh
export RELEASE_OUTPUT="$PWD/.ignore/source-build/release-output"
```

`RELEASE_REVISION` 必须是当前提交的 40 位小写 SHA。`RELEASE_OUTPUT` 使正式原生包和 Compose 包写入独立目录。关闭当前终端后需要重新设置这两个变量。

### 2.6 校验源码版本

```sh
python deploy/release/package.py verify
```

作用是检查当前提交、工作区版本、`Cargo.toml`、`Cargo.lock` 和管理台版本是否满足构建脚本要求。这个命令不启动编译容器，失败时先修复版本或提交状态。

## 3. 准备容器构建环境

### 3.1 检查 Docker Buildx

```sh
docker buildx version
```

作用是确认宿主机提供 Buildx。版本命令失败时不能继续使用下面的多架构构建命令。

### 3.2 查看可用构建器

```sh
docker buildx ls
```

作用是确认存在可用的 BuildKit 构建器。正式双架构镜像应使用支持多平台的构建器，并在构建前保持该构建器处于可用状态。

### 3.3 查看预制镜像计划

```sh
python deploy/release/build_base_images.py plan
```

作用是列出管理台、通用编译器、Linux、Windows、macOS 和断网打包容器。脚本定义了 4 个基础镜像和 12 个原生构建镜像。正式构建使用 `deploy/build/images.lock.json` 中已核验的摘要。

### 3.4 构建预制镜像

只有在镜像仓库中不存在锁定版本，或工具链发生变更时执行下面的命令。构建镜像本身仍然使用 Docker，不在宿主机编译。

```sh
python deploy/release/build_base_images.py build --push
```

作用是按构建目标生成并推送全部预制镜像。macOS 镜像首次构建前必须设置 `MACOS_SDK_DIR`，并提供已获授权的 macOS SDK 27.3。没有写入权限时不要执行 `--push`，先准备可写的镜像仓库凭据。

### 3.5 锁定构建镜像摘要

```sh
python deploy/release/build_base_images.py lock
```

作用是读取实际镜像摘要、平台、SDK、CRT 和 libxml2 标签，并把通过检查的摘要写入镜像锁文件。锁定失败时不得开始原生程序构建。

### 3.6 验证构建镜像

```sh
python deploy/release/build_base_images.py verify
```

作用是确认所有需要的构建镜像与锁文件摘要一致。构建环境未变化时，至少执行此命令。镜像摘要变化时先重新锁定和复核，再重新构建全部受影响的目标。

## 4. 依次构建六个平台的原生程序

下面六条命令必须使用同一份源码、同一套锁文件和同一个 `RELEASE_OUTPUT`。每条命令都会构建两个角色，所以六条命令完成后应得到 6 个 `client` 归档和 6 个 `server` 归档。

单个容器默认使用 8 个 CPU 并发。多个命令并行时，所有任务的总 CPU 不得超过 30 核。为便于复现和控制磁盘，建议按下面顺序串行执行。

### 4.1 构建 Linux amd64 的 client 和 server

```sh
python deploy/release/build_native.py --os linux --arch amd64 --jobs 8
```

作用是使用 Linux amd64 容器编译 `x86_64-unknown-linux-musl`，生成 Linux amd64 的 `client` 与 `server` 归档。

### 4.2 构建 Linux arm64 的 client 和 server

```sh
python deploy/release/build_native.py --os linux --arch arm64 --jobs 8
```

作用是使用 `linux/amd64` 编译容器和 Zig 交叉工具链编译 `aarch64-unknown-linux-musl`。容器不会通过 QEMU 运行 ARM64 Rust 编译器。

### 4.3 构建 Windows amd64 的 client 和 server

```sh
python deploy/release/build_native.py --os windows --arch amd64 --jobs 8
```

作用是使用内置 Windows SDK、MSVC CRT、`cargo-xwin` 和 `clang-cl` 交叉编译 `x86_64-pc-windows-msvc`。输出为 Windows amd64 的 `.zip` 归档。

### 4.4 构建 Windows arm64 的 client 和 server

```sh
python deploy/release/build_native.py --os windows --arch arm64 --jobs 8
```

作用是使用同一套 Windows 容器工具链交叉编译 `aarch64-pc-windows-msvc`。输出为 Windows arm64 的 `.zip` 归档。

### 4.5 构建 macOS amd64 的 client 和 server

```sh
python deploy/release/build_native.py --os macos --arch amd64 --jobs 8
```

作用是使用内置 macOS SDK 27.3、Clang、LLD 和 Zig 交叉编译 `x86_64-apple-darwin`。宿主机不挂载 SDK。

### 4.6 构建 macOS arm64 的 client 和 server

```sh
python deploy/release/build_native.py --os macos --arch arm64 --jobs 8
```

作用是使用同一套 macOS 容器工具链交叉编译 `aarch64-apple-darwin`。输出为 macOS arm64 的 `.tar.gz` 归档。

### 4.7 查看原生归档

PowerShell：

```powershell
Get-ChildItem .ignore/source-build/release-output
```

Linux、macOS 或 Git Bash：

```sh
find .ignore/source-build/release-output -maxdepth 1 -type f -print
```

作用是确认输出目录已经出现 12 个原生程序归档。每个归档还会有对应的来源记录，不能用缺少平台的结果继续镜像发布。

## 5. 打包和离线校验原生程序

### 5.1 生成 Compose 归档

```sh
python deploy/release/package.py compose
```

作用是使用断网打包容器生成 Compose 部署归档。该容器只读取当前提交的部署模板，不访问网络。

### 5.2 校验原生归档

```sh
python deploy/release/package.py verify-packages
```

作用是检查 12 个原生包的文件成员、版本、提交、来源记录和可执行文件架构。正式发布提交必须已经有与 `RELEASE_REVISION` 一致的版本标签，因为此命令会校验标签指向。

### 5.3 复核归档和校验和

```sh
python deploy/release/package.py verify-archives
```

作用是以只读方式复核归档和 `SHA256SUMS`。macOS 程序还会检查 Mach-O 类型与 SDK 构建版本。校验失败时停止镜像构建。

## 6. 构建双架构运行镜像

运行镜像使用 `deploy/Dockerfile` 的 `server` 和 `client` 目标。不要把宿主机生成的二进制复制进构建上下文来替代容器内的构建阶段。下面命令分别生成服务端和客户端的多架构镜像索引。

### 6.1 设置镜像版本标签

先查看源码版本。

```sh
python -c "import tomllib; print('v' + tomllib.load(open('Cargo.toml', 'rb'))['workspace']['package']['version'])"
```

作用是输出应使用的版本标签，例如 `v0.0.10`。把输出值设置为 `RELEASE_VERSION`，并确保它与原生归档版本一致。

PowerShell：

```powershell
$env:RELEASE_VERSION = 'v0.0.10'
```

Linux、macOS 或 Git Bash：

```sh
export RELEASE_VERSION='v0.0.10'
```

上面的示例值必须替换成上一条命令输出的实际版本。

### 6.2 构建服务端双架构镜像

```sh
docker buildx build --file deploy/Dockerfile --target server --platform linux/amd64,linux/arm64 --provenance=false --tag xigexb/xigexb-tunnels:${RELEASE_VERSION} --push .
```

作用是由 BuildKit 在容器中构建服务端运行镜像，并将 `linux/amd64` 与 `linux/arm64` 的同版本索引推送到 `xigexb/xigexb-tunnels`。构建失败时不要创建 `latest`。

### 6.3 构建客户端双架构镜像

```sh
docker buildx build --file deploy/Dockerfile --target client --platform linux/amd64,linux/arm64 --provenance=false --tag xigexb/xigexb-tunnelc:${RELEASE_VERSION} --push .
```

作用是由 BuildKit 在容器中构建客户端运行镜像，并将两个 Linux 架构的同版本索引推送到 `xigexb/xigexb-tunnelc`。客户端和服务端必须分别构建，不能互换仓库。

### 6.4 校验版本镜像索引

```sh
python deploy/release/package.py verify-images
```

作用是先检查两个版本标签已经分别包含 `linux/amd64` 与 `linux/arm64`。该命令通过后才允许把版本索引复制到 `latest`。

### 6.5 将版本索引复制到 latest

版本镜像通过校验后，再执行下面两条命令。`regctl image copy` 复制完整的多架构索引，不会只复制当前主机架构。

```sh
regctl image copy docker.io/xigexb/xigexb-tunnels:${RELEASE_VERSION} docker.io/xigexb/xigexb-tunnels:latest
```

作用是让服务端 `latest` 指向已经构建并推送的版本索引。

```sh
regctl image copy docker.io/xigexb/xigexb-tunnelc:${RELEASE_VERSION} docker.io/xigexb/xigexb-tunnelc:latest
```

作用是让客户端 `latest` 指向已经构建并推送的版本索引。镜像仓库凭据只从宿主机的 Docker 或 `regctl` 登录状态读取，不写入源码和镜像层。

### 6.6 校验远端镜像索引

```sh
python deploy/release/package.py verify-images --with-latest
```

作用是检查两个版本标签和两个 `latest` 标签是否都包含且仅包含 `linux/amd64` 与 `linux/arm64`，并核对版本索引与 `latest` 的顶层摘要。

### 6.7 执行联合验收

```sh
python deploy/release/package.py verify-release
```

作用是同时复核原生归档、Compose 归档、校验和以及远端容器镜像。缺少程序包、架构、来源记录或镜像平台时必须停止发布。

## 7. 清理本批次临时内容

正式归档、`SHA256SUMS` 和 `provenance-*.json` 需要保留。构建脚本使用 `.ignore` 下的临时目录并在单次任务结束时清理容器。确认没有其他项目使用同一个 Buildx 构建器后，再清理未使用的 BuildKit 缓存。

```sh
docker buildx prune --force --filter until=24h
```

作用是删除 24 小时以前未使用的 BuildKit 缓存。该命令可能影响共享构建器，使用共享构建器时应改用专用构建器或跳过此命令。

不再需要本批次归档时，可删除独立目录。

PowerShell：

```powershell
Remove-Item -Recurse -Force .ignore/source-build
```

Linux、macOS 或 Git Bash：

```sh
rm -rf .ignore/source-build
```

## 8. 常见停止条件

- `RELEASE_REVISION` 与当前提交不一致时停止。
- 工作树不干净、版本标签不指向当前提交或 `Cargo.toml` 与管理台版本不一致时停止。
- 构建镜像摘要不在 `deploy/build/images.lock.json` 中时停止。
- 任一平台构建失败时停止，不用其他平台替代缺失平台。
- `verify-packages`、`verify-archives` 或 `verify-images` 失败时停止，不创建或更新 `latest`。
- 不把 Linux 库链接到 Windows 或 macOS 程序，也不使用宿主机工具链绕过预制容器。
