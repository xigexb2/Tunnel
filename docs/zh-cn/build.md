# 从源码编译

[文档首页](README.md) · [English](../en/build.md)

管理台、原生程序和运行镜像均在预制容器中构建。独立的打包容器负责压缩、生成来源记录和校验归档。宿主机使用 Python 3.11 或更新版本、Git 和 Docker 调度这些步骤。按[正式发布规范](release.md)准备 6 个客户端包、6 个服务端包、6 个 Endpoint 包及三组双架构运行镜像。

## 取得原生程序

编译容器把可执行文件复制到宿主机挂载的临时目录，打包容器再把程序、同名 YAML 配置和 `LICENSE` 写入宿主机上的归档。正式构建默认输出到 `.ignore/release-output/`，可用 `RELEASE_OUTPUT` 指定独立目录。本地镜像验证固定输出到 `.ignore/local-build-output/`。

按系统、架构和角色选择归档。解压 Windows 的 `.zip` 可取得 `client.exe`、`server.exe` 或 `endpoint.exe`，解压 Linux 或 macOS 的 `.tar.gz` 可取得 `client`、`server` 或 `endpoint`。保留配置文件，按[原生启动说明](../../deploy/README.md#原生启动)运行。目标机器无需安装 Docker。

## 预制构建环境

[构建目标清单](../../deploy/release/builder_targets.py)定义 4 个基础镜像和 12 个按角色、系统和架构区分的专用构建镜像，共 16 个。执行 `python deploy/release/build_base_images.py plan` 可查看名称、版本和运行平台。计划只描述构建目标，正式构建使用[镜像锁文件](../../deploy/build/images.lock.json)中已核验的摘要。

全部 16 个构建镜像共用仓库设置，包括 4 个 macOS 镜像。默认从 `mirrors.sweetsbyte.com/docker` 匿名拉取，匿名访问仅限读取。上传到 `mirrors.sweetsbyte.com/docker-public-local` 或更新标签须提供有写入权限的凭据。两个入口均使用 `xigexb/xigexb-tunnel-build-{name}` 路径。

`build_base_images.py` 的 `--pull-registry` 和 `--push-registry` 分别设置读取和写入地址。`--registry` 统一设置读写地址，优先于上述两个参数。`--namespace` 设置命名空间，默认为 `xigexb`。这些参数对所有远端构建镜像生效。

| 用途 | 容器运行平台 | 工具和依赖 |
| --- | --- | --- |
| 管理台 | `linux/amd64`、`linux/arm64` | Node.js 26.15.1、npm 12.2.3、pnpm 12.31.0 |
| 客户端、服务端通用基础镜像 | `linux/amd64`、`linux/arm64` | Alpine 3.25.1、Rust 1.101.0 和 CMake。服务端另含 libxml2 2.15.4 |
| Linux AMD64 客户端、服务端、Endpoint | `linux/amd64` | 使用对应角色的 Rust 基础镜像，Endpoint 复用客户端工具链 |
| Linux ARM64 客户端、服务端、Endpoint | `linux/amd64` | 使用 Rust `aarch64-unknown-linux-musl` target 和 Zig 0.17.1，容器内不运行 ARM64 `rustc` |
| Windows 客户端、服务端、Endpoint | `linux/amd64` | 用 `cargo-xwin`、`clang-cl` 和 Zig 0.17.1 交叉编译 MSVC 目标 |
| macOS 客户端、服务端、Endpoint | `linux/amd64` | 用 Clang、LLD、Zig 0.17.1 和镜像内置的 macOS SDK 27.3 交叉编译 |
| 打包和归档校验 | `linux/amd64` | 独立的 Python 和 Git 环境，运行时关闭网络 |

两种架构的 Windows 客户端、服务端和 Endpoint 构建镜像均内置 Windows SDK 10.0.26100.9457、MSVC CRT 14.52.37029、头文件和对应的运行时 DLL。Endpoint 复用客户端构建镜像。使用镜像内的工具链，无需挂载外部缓存。Windows 服务端使用 `clang-cl` 为目标架构编译 libxml2 2.15.4 并静态链接。

[原生包构建脚本](../../deploy/release/build_native.py)在管理台容器中执行 `pnpm install --frozen-lockfile` 和 `pnpm build`。Cargo 将生成的 `web/console/dist-embed/console.json` 嵌入服务端。Rust 构建使用 `--locked`。每个目标会独立编译服务端、客户端和 Endpoint，Endpoint 与客户端共用无 WAF 构建镜像。按镜像、目标、工具链和锁文件隔离依赖缓存，同一提交及镜像生成的管理台资源可以复用。[Rust 工具链](../../rust-toolchain.toml) · [前端依赖](../../web/console/package.json)

## macOS SDK 与目标架构

客户端、服务端和 Endpoint 均使用构建镜像内置的 **macOS SDK 27.3**。Endpoint 复用客户端构建镜像。使用 `darwin3-sdk27.3-net1` 系列镜像编译三类程序时，宿主机无需安装或挂载 SDK。使用 SDK 或分发含 SDK 的构建镜像前，须根据实际许可核对相应授权范围。[Apple Xcode 支持信息](https://developer.apple.com/support/xcode/)

仅在首次制备对应架构的客户端构建镜像或重建该镜像时，设置 `MACOS_SDK_DIR` 指向合法授权的 Apple Command Line Tools 27.3 中的 SDK 根目录。脚本通过 `macos-sdk` 构建上下文将 SDK 写入镜像的 `/opt/macos-sdk`。根目录须包含 `SDKSettings.json`、`usr/lib/libSystem.tbd`、`usr/include/stdlib.h` 和 `usr/include/stdio.h`。

`SDKSettings.json` 中的 `Version` 须为 `27.3`，`CanonicalName` 须为 `macosx27.3`，`SupportedTargets.macosx.Archs` 须同时包含 `x86_64` 和 `arm64`。即使只构建一个目标，也须通过双架构检查。文件缺失或任一字段不匹配时，构建停止。

| 发布架构 | SDK 目标架构 | Rust 目标 | 客户端构建镜像 | 服务端构建镜像 | Endpoint 构建镜像 |
| --- | --- | --- | --- | --- | --- |
| `amd64` | `x86_64` | `x86_64-apple-darwin` | `client-macos-amd64` | `server-macos-amd64` | 复用 `client-macos-amd64` |
| `arm64` | `arm64` | `aarch64-apple-darwin` | `client-macos-arm64` | `server-macos-arm64` | 复用 `client-macos-arm64` |

服务端构建镜像从同一行的客户端镜像继承 SDK，预置目标架构的 libxml2 2.15.4 静态库。制备服务端镜像时无需再设置 `MACOS_SDK_DIR` 或提供 SDK 构建上下文。禁止将 Linux 库链接到其他系统的程序。

本地验证和正式锁定时，均须检查构建镜像的 `org.xigexb.builder.macos-sdk=27.3` 和 `org.xigexb.builder.macos-sdk-bundled=1` 标签，并确认镜像仅声明一个 `SDKROOT=/opt/macos-sdk`。

SDK 版本决定编译时使用的头文件和系统库接口。[交叉编译镜像](../../deploy/build/Dockerfile.cross-builder)用 `MACOSX_DEPLOYMENT_TARGET=11.0` 指定最低部署目标。实际运行兼容性须在对应架构和系统版本的设备上单独验证。

## 包源与代理

[构建环境入口](../../deploy/build/builder-env.sh)默认使用字节 Rust 镜像和淘宝 npm 镜像。通过进程环境传入配置，避免把代理凭据写入源码、镜像或日志。

| 环境变量 | 用法 |
| --- | --- |
| `TUNNEL_CARGO_INDEX` | 默认 `sparse+https://rsproxy.cn/index/`。可指定其他 HTTP(S) 稀疏索引或用 `crates-io` 恢复官方源 |
| `RUSTUP_DIST_SERVER`、`RUSTUP_UPDATE_ROOT` | 默认分别为 `https://rsproxy.cn` 和 `https://rsproxy.cn/rustup` |
| `TUNNEL_NPM_REGISTRY` | 同时设置 npm 和 pnpm 源，默认 `https://registry.npmmirror.com/`。也可分别设置 `NPM_CONFIG_REGISTRY` 和 `PNPM_CONFIG_REGISTRY` |
| `HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`、`NO_PROXY` | 支持大小写变量名。可配置 HTTP、HTTPS 或 SOCKS 代理，并指定直连名单。Cargo 可单独设置 `CARGO_HTTP_PROXY` |

原生构建脚本按变量名将配置传入编译容器。代理仅在宿主回环地址监听时，可在支持宿主网络的环境中显式添加 `--host-network`。构建基础镜像时，脚本只向 BuildKit 转交标准代理变量。打包容器始终断网。

## 本地镜像验证

本地制备 macOS 构建镜像时，先按上文配置 `MACOS_SDK_DIR`，使用 Buildx 的 `default` 构建器和 `docker` 驱动。以下命令省略 `--push`，将镜像加载到本地 Docker，标签为 `local/xigexb-tunnel-build-{name}:<版本>`。脚本先制备客户端镜像，再以同一目标架构的本地客户端镜像为基础制备服务端镜像。单独制备服务端镜像时，先确认对应客户端镜像已加载。

```sh
python deploy/release/build_base_images.py build --image macos --builder default
```

使用本地镜像编译应用时，还需准备 `console` 和 `packager` 镜像。以下示例以 Windows 为目标，另需 `server-windows-amd64` 和 `client-windows-amd64`。所有镜像均使用与目标清单匹配的 `local/xigexb-tunnel-build-{name}:<版本>` 标签。在仓库根目录设置 `RELEASE_REVISION` 为当前提交的完整 SHA，然后运行以下命令。

```sh
python deploy/release/build_native.py --os windows --arch amd64 --local-images
python deploy/release/package.py compose --local-images
```

`--local-images` 检查本地镜像平台，按镜像 ID 启动容器并禁止拉取构建镜像。编译时仍可能下载项目依赖。验证产物固定写入 `.ignore/local-build-output`，与正式发布目录隔离。此模式不发布镜像，也不更新锁文件。可追加 `--dry-run` 仅预览命令。

可在不启动编译容器的情况下检查 Endpoint 是否覆盖源码构建、六个平台原生包、三类双架构镜像和 Compose 模板。该脚本会逐个运行六个原生构建预览，并确认 Endpoint 使用正确的 Rust target、构建平台和无 QEMU 路径。

```sh
python deploy/release/verify_endpoint_build.py
```

## 维护构建镜像

仅在构建环境变更且准备发布新版本时，按以下顺序运行[基础镜像脚本](../../deploy/release/build_base_images.py)。默认处理全部 16 个镜像。分组发布时，每一步均指定相同的 `--image` 参数。任何一步失败时停止。

| 参数 | 范围 |
| --- | --- |
| `--image macos` | 4 个 macOS 客户端和服务端构建镜像 |
| `--image base` | 管理台、通用客户端、通用服务端和打包镜像 |
| `--image native` | Linux、Windows 和 macOS 的 12 个原生构建镜像，Endpoint 复用客户端镜像 |
| `--image server-linux-arm64` | 按名称选择单个构建镜像的示例 |

```sh
python deploy/release/build_base_images.py plan
python deploy/release/build_base_images.py build --push
python deploy/release/build_base_images.py lock
python deploy/release/build_base_images.py verify
python deploy/release/build_base_images.py promote
python deploy/release/build_base_images.py verify --with-latest
```

工具链、系统、原生依赖或构建逻辑变更时使用新版本标签。脚本复用已锁定且摘要一致的版本，拒绝覆盖摘要变化或同名未登记的镜像。

`lock` 核对平台、角色、目标架构和 Linux 子清单，并检查 Windows SDK、CRT、macOS SDK 和交叉编译服务端的 libxml2 版本标签。通过后将新的 SHA-256 追加到镜像锁文件。核对变更，同步 `deploy/Dockerfile`、`deploy/Dockerfile.runtime` 和 `deploy/build/` 下各 Dockerfile 的基础镜像引用。缺少当前版本的摘要时，先完成锁定再正式构建。

`build`、`lock`、`verify` 和 `promote` 均支持 `--dry-run`。`promote` 使用 `regctl` 将各仓库的 `latest` 指向已核验的版本摘要。保留历史版本标签。回退时从 Git 取回对应的构建定义和锁文件，重新校验后执行 `promote`。

自行构建服务端基础镜像时，默认从 GNOME 下载源码包。也可将[官方源码包 libxml2-2.15.4.tar.xz](https://download.gnome.org/sources/libxml2/2.15/libxml2-2.15.4.tar.xz) 原样保存为 `/path/to/dir/libxml2.tar.xz`，给 `docker buildx build` 添加 `--build-context libxml2-download=/path/to/dir`。两种方式都会在解压前按 `LIBXML2_SHA256` 校验 SHA-256，校验失败即停止构建。

## 单平台镜像验证

下面的 `--load` 命令用于将当前平台的镜像加载到本地。正式发布还须为服务端、客户端和 Endpoint 各生成一份包含 `linux/amd64` 和 `linux/arm64` 的镜像索引，并按[发布规范](release.md)核对版本标签与 `latest` 的摘要。

```sh
DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target client \
  --tag xigexb/xigexb-tunnelc:latest --load .

DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target server \
  --tag xigexb/xigexb-tunnels:latest --load .

DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target endpoint \
  --tag xigexb/xigexb-tunnela:latest --load .
```

## 部署编译产物

从对应输出目录选择目标平台的归档，将其中的程序及同名 YAML 配置解压到各自的部署目录。Windows 可执行文件带 `.exe` 后缀。启动前配置服务端网关域名或 IP，客户端控制地址使用相同的主机。 [原生启动与目录布局](../../deploy/README.md#原生启动)

使用已有程序或容器镜像时，参见 [安装与上手](setup.md)。

## 验证构建

在预制 Rust 容器中准备同一提交的源码和管理台资源，运行格式检查、工作区静态检查和测试。

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

在隔离容器中运行[传输与协议验收](../../deploy/smoke/README.md)。使用同一提交的调试版服务端和客户端，以独立 CA 与数据库验证领证、控制连接、转发、证书续期及撤权。验收报告记录输入产物的 SHA-256。完成验证后清理本次构建产生的临时文件。

## 源码入口

| 查找的实现 | 入口 |
| --- | --- |
| 服务端、客户端启动配置与命令 | [服务端](../../apps/server/src/main.rs) · [客户端](../../apps/client/src/main.rs) · [配置](../../crates/tunnel-config/) |
| 网关监听、路由、设备工作流 | [网关](../../crates/tunnel-gateway/) · [客户端运行时](../../crates/tunnel-client-runtime/) · [会话](../../crates/tunnel-session/) |
| 领证、证书与业务传输 | [设备身份](../../crates/tunnel-device-identity/) · [PKI](../../crates/tunnel-pki/) · [线协议](../../crates/tunnel-protocol/) · [传输](../../crates/tunnel-transport/) · [MQTT](../../crates/tunnel-mqtt/) |
| 管理台、管理 API 和权限模型 | [Web 管理台](../../web/console/) · [管理 API](../../crates/tunnel-management/) · [授权](../../crates/tunnel-authorization/) |
| 数据库、备份和运维扩展 | [存储](../../crates/tunnel-storage/) · [备份](../../apps/server/src/backup.rs) · [通知](../../crates/tunnel-notifications/) · [GeoX](../../crates/tunnel-geox/) · [日志](../../crates/tunnel-logging/) |
