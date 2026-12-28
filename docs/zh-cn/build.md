# 从源码编译

[文档首页](README.md) · [English](../en/build.md)

**正式发布全部使用预制容器构建。** 本机安装的 Rust、Node.js 和包管理器仅供开发、调试和辅助检查。按[正式发布规范](release.md)准备 6 个客户端包、4 个服务端包及两组双架构运行镜像。

## 预制构建环境

构建服务端之前，先在管理台构建容器内运行 `pnpm --dir web/console install --frozen-lockfile` 和 `pnpm --dir web/console build`。前端构建生成 `web/console/dist/` 并原子写入 `web/console/dist-embed/console.json`，Cargo 将该资源包嵌入服务端。Rust 构建使用 `--locked`。[Rust 工具链](../../rust-toolchain.toml) · [前端依赖](../../web/console/package.json)

构建基础镜像将 crates.io sparse 索引指向字节 Rust 镜像 `https://rsproxy.cn/index/`，npm 与 pnpm registry 指向淘宝镜像 `https://registry.npmmirror.com`。本地验证时使用相同镜像，避免构建环境与验证环境的依赖来源不一致。

管理台构建镜像包含 Node.js 26.15.1、npm 12.2.3 和 pnpm 12.31.0。客户端和服务端构建镜像使用 Alpine 3.25.1、Rust 1.101.0 和 CMake。服务端构建镜像还预置了 WAF 所需的 libxml2 2.15.4。

在专用构建环境中限制并行度，验证后清理未使用的 `target` 和 `.ignore` 中间文件。从私服拉取以下基础镜像。

```sh
docker pull mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-console:node26.15.1-pnpm12.31.0
docker pull mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-client:rust1.101.0-alpine3.25.1
docker pull mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-server:rust1.101.0-alpine3.25.1-libxml2.2.15.4
```

三个私服构建镜像均支持 `linux/amd64` 和 `linux/arm64`。每个镜像的 `latest` 与上面对应的版本标签指向同一个多架构镜像索引。工具链和依赖版本未变时，可直接复用镜像。需要固定构建环境时，请使用版本标签。

自行构建服务端基础镜像时，`deploy/build/Dockerfile.server-builder` 默认从 GNOME 下载源码包。也可将[官方源码包 libxml2-2.15.4.tar.xz](https://download.gnome.org/sources/libxml2/2.15/libxml2-2.15.4.tar.xz) 原样保存为 `/path/to/dir/libxml2.tar.xz`，给 `docker buildx build` 添加 `--build-context libxml2-download=/path/to/dir`。两种方式都会在解压前按 `LIBXML2_SHA256` 校验 SHA-256，校验失败即停止构建。

## 各目标的构建镜像

[原生包构建脚本](../../deploy/release/build_native.py)使用 10 个独立的目标镜像。仓库命名为 `mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-<角色>-<系统>-<架构>`，其中架构为 `amd64` 或 `arm64`。镜像运行平台与最终程序的目标系统分别见下表。

| 目标系统 | 角色 | 容器运行平台 | 版本标签 |
| --- | --- | --- | --- |
| `linux` | `client` | `linux/<架构>` | `rust1.101.0-alpine3.25.1` |
| `linux` | `server` | `linux/<架构>` | `rust1.101.0-alpine3.25.1-libxml2.2.15.4` |
| `windows` | `client`、`server` | `linux/amd64` | `rust1.101.0-alpine3.25.1-xwin1` |
| `macos` | `client` | `linux/amd64` | `rust1.101.0-alpine3.25.1-darwin1` |

Linux 的目标镜像取自对应角色的双架构基础镜像。为 macOS 或 Windows 构建时，须先核对预制容器内的目标 SDK、编译器、链接器和原生依赖，按[发布规范](release.md)挂载所需 SDK 或缓存。不得将 Linux 的静态库或动态库链接到其他系统的程序。缺少目标环境时，须先补齐并验证容器，再继续正式构建。

构建缓存按角色、目标平台、工具链和锁文件隔离。编译产物还要区分 WAF 功能选项和 libxml2 版本。正式服务端和客户端运行镜像使用[部署文档](../../deploy/README.md)中的 Docker Hub 地址。

## 维护私服构建镜像

仅在构建环境变更时运行[基础镜像脚本](../../deploy/release/build_base_images.py)。默认处理 3 个通用基础镜像和 10 个目标镜像。可用 `--image base`、`--image native` 或 `--image server-linux-arm64` 选择范围。先查看计划，再按顺序推送并核对版本标签，确认通过后才更新各仓库的 `latest`。任何一步失败时停止。

```sh
python deploy/release/build_base_images.py plan
python deploy/release/build_base_images.py build --push
python deploy/release/build_base_images.py lock
python deploy/release/build_base_images.py verify
python deploy/release/build_base_images.py promote
python deploy/release/build_base_images.py verify --with-latest
```

版本标签由[构建目标清单](../../deploy/release/builder_targets.py)维护。工具链、基础系统或原生依赖变更时使用新标签。同一工具版本下重做环境时增加修订号，例如将 `xwin1` 改为 `xwin2`。已锁定的同版本镜像直接复用，发现摘要变化或同名未登记版本时停止推送。

`lock` 检查平台、角色、目标架构和 Linux 子清单后，将新版本的 SHA-256 追加到[镜像锁文件](../../deploy/build/images.lock.json)。核对变更并同步两个运行镜像 Dockerfile 的默认引用，将镜像定义、版本和摘要一起提交。原生程序与运行镜像构建均使用固定摘要。回退时从 Git 取回对应版本的构建定义和锁文件，重新校验后执行 `promote`。保留历史版本标签。

`build`、`lock`、`verify` 和 `promote` 均支持 `--dry-run` 预览。更新 `latest` 时，脚本使用 `regctl` 复制各仓库已经核对过的版本摘要。上述命令仅管理私服构建环境，正式运行镜像另按[发布规范](release.md)推送和验收。

## 本地开发辅助

AWS-LC 编译需要目标平台的 C 工具链。Linux 安装 GCC 或 Clang 及系统开发头文件，macOS 安装 Xcode Command Line Tools，Windows MSVC 安装 Visual Studio C++ Build Tools。Windows x64 构建还可安装 NASM 以使用本地汇编器。交叉编译时同时准备对应目标的 C 工具链。

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --locked -p server -p client
```

## 单平台镜像验证

下面的 `--load` 命令用于将当前平台的镜像加载到本地。正式发布还须为两个角色各生成一份包含 `linux/amd64` 和 `linux/arm64` 的镜像索引，并按[发布规范](release.md)核对版本标签与 `latest` 的摘要。

```sh
DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target client \
  --tag xigexb/xigexb-tunnelc:latest --load .

DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target server \
  --tag xigexb/xigexb-tunnels:latest --load .
```

原生程序和容器中的程序共用体积优化的 Release 配置，禁用调试信息并剥离符号。交叉编译时追加 `--target <目标三元组>`，产物位于 `target/<目标三元组>/release/`。macOS 仅构建 `-p client`。Linux 和 Windows 构建 `-p server -p client`，Windows 可执行文件带 `.exe` 后缀。

## 部署编译产物

1. 将 `target/release/server` 和 `deploy/server.yml` 复制到服务端部署目录。
2. 将 `target/release/client` 和 `deploy/client.yml` 复制到客户端部署目录。
3. Windows 使用对应的 `.exe`。启动前必须配置服务端网关域名或 IP，客户端控制地址使用相同的主机。填好两端配置后，从各自的部署目录启动。 [原生启动与目录布局](../../deploy/README.md#原生启动)

使用已有程序或容器镜像时，参见 [安装与上手](setup.md)。

## 验证构建

前端构建完成后，在仓库根目录运行格式检查、工作区静态检查和测试。 [传输与协议验收](../../deploy/smoke/README.md)

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

在本地或自有构建机运行传输烟测。使用同一提交的调试版服务端和客户端，以隔离 CA 与数据库验证领证、控制连接、转发、证书续期及撤权。验收报告记录输入产物的 SHA-256。 [协议验收命令](../../deploy/smoke/README.md)

## 源码入口

| 查找的实现 | 入口 |
| --- | --- |
| 服务端、客户端启动配置与命令 | [服务端](../../apps/server/src/main.rs) · [客户端](../../apps/client/src/main.rs) · [配置](../../crates/tunnel-config/) |
| 网关监听、路由、设备工作流 | [网关](../../crates/tunnel-gateway/) · [客户端运行时](../../crates/tunnel-client-runtime/) · [会话](../../crates/tunnel-session/) |
| 领证、证书与业务传输 | [设备身份](../../crates/tunnel-device-identity/) · [PKI](../../crates/tunnel-pki/) · [线协议](../../crates/tunnel-protocol/) · [传输](../../crates/tunnel-transport/) · [MQTT](../../crates/tunnel-mqtt/) |
| 管理台、管理 API 和权限模型 | [Web 管理台](../../web/console/) · [管理 API](../../crates/tunnel-management/) · [授权](../../crates/tunnel-authorization/) |
| 数据库、备份和运维扩展 | [存储](../../crates/tunnel-storage/) · [备份](../../apps/server/src/backup.rs) · [通知](../../crates/tunnel-notifications/) · [GeoX](../../crates/tunnel-geox/) · [日志](../../crates/tunnel-logging/) |
