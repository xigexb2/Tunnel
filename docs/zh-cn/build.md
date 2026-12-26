# 从源码编译

[文档首页](README.md) · [English](../en/build.md)

安装仓库锁定的 Rust 工具链、Node.js 24 和 `package.json` 指定的 pnpm 版本。从仓库根目录先构建管理台，再编译 Rust 程序。前端构建生成 `web/console/dist/`，并原子写入 `web/console/dist-embed/console.json`。Cargo 从该资源包读取并嵌入服务端二进制。 [Rust 工具链](../../rust-toolchain.toml) · [前端依赖](../../web/console/package.json)

构建基础镜像将 crates.io sparse 索引指向字节 Rust 镜像 `https://rsproxy.cn/index/`，npm 与 pnpm registry 指向淘宝镜像 `https://registry.npmmirror.com`。本地验证时使用相同镜像，避免构建环境与验证环境的依赖来源不一致。

项目提供三个可复用的构建基础镜像。管理台镜像固定 Node.js 24 和 pnpm 12.23.0，客户端镜像固定 Rust 1.100.1 及 CMake 原生工具链，服务端镜像在同一 Rust 工具链上预置 libxml2 2.14.6。客户端构建不需要管理台和 libxml2。镜像版本发生变化时重新准备新 tag，源码变化只使对应的编译层失效。

在指定的构建环境准备基础镜像。构建与验证使用专用构建环境，已部署的业务节点不作为默认编译环境。构建机应限制并行度，完成验证后清理未使用的 `target` 和 `.ignore` 中间文件。无法访问 Docker Hub 时，从公司私服拉取基础镜像。

```sh
docker pull mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-console:node24-pnpm12.23.0
docker pull mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-client:rust1.100.1-alpine3.23
docker pull mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-server:rust1.100.1-alpine3.23-libxml2.2.14.6
```

基础镜像由固定版本的 Node.js、pnpm、Rust 和 libxml2 组成。版本变化时重新准备基础镜像，源码变化只使对应的编译层失效。正式服务端和客户端镜像仍按部署文档使用 Docker Hub 地址。

AWS-LC 编译需要目标平台的 C 工具链。Linux 安装 GCC 或 Clang 及系统开发头文件，macOS 安装 Xcode Command Line Tools，Windows MSVC 安装 Visual Studio C++ Build Tools。Windows x64 构建还可安装 NASM 以使用本地汇编器。交叉编译时同时准备对应目标的 C 工具链。

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --locked -p server -p client
```

使用预制基础镜像构建容器时，客户端和服务端分别复用自己的 builder。BuildKit 会持久化 Cargo registry、Git 依赖、target 和 pnpm store。`Cargo.lock`、目标架构、Rust 工具链、WAF feature 或 libxml2 版本发生变化时对应缓存会重新生成。

```sh
DOCKER_BUILDKIT=1 docker buildx build --target client \
  --build-arg CLIENT_BUILDER_IMAGE=mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-client:rust1.100.1-alpine3.23 \
  --tag xigexb/xigexb-tunnelc:latest --load .

DOCKER_BUILDKIT=1 docker buildx build --target server \
  --build-arg CONSOLE_BUILDER_IMAGE=mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-console:node24-pnpm12.23.0 \
  --build-arg SERVER_BUILDER_IMAGE=mirrors.sweetsbyte.com/docker/xigexb/xigexb-tunnel-build-server:rust1.100.1-alpine3.23-libxml2.2.14.6 \
  --tag xigexb/xigexb-tunnels:latest --load .
```

Windows、Linux、macOS 的 x64 和 ARM64 原生构建与容器构建共用体积优化的 Release 配置。产物禁用调试信息并剥离符号。原生发布只取 `server` 和 `client` 可执行文件，Windows 上文件名为 `server.exe` 和 `client.exe`。交叉编译时追加 `--target <目标三元组>`，产物位于 `target/<目标三元组>/release/`。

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
