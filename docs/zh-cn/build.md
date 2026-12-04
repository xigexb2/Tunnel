# 从源码编译

[文档首页](README.md) · [English](../en/build.md)

安装仓库锁定的 Rust 工具链、Node.js 24 和 `package.json` 指定的 pnpm 版本。从仓库根目录执行。 [Rust 工具链](../../rust-toolchain.toml) · [前端依赖](../../web/console/package.json)

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --locked -p server -p client
```

Windows、Linux、macOS 的 x64 和 ARM64 原生构建与容器构建共用体积优化的 Release 配置。产物禁用调试信息并剥离符号。原生发布只取 `server` 和 `client` 可执行文件，Windows 上文件名为 `server.exe` 和 `client.exe`。交叉编译时追加 `--target <目标三元组>`，产物位于 `target/<目标三元组>/release/`。

## 部署编译产物

1. 将 `target/release/server` 和 `deploy/server.yml` 复制到服务端部署目录，并把 `web/console/dist/` 复制到该目录的相同相对位置。
2. 将 `target/release/client` 和 `deploy/client.yml` 复制到客户端部署目录。
3. Windows 使用对应的 `.exe`。启动前必须配置服务端网关域名或 IP，客户端控制地址使用相同的主机。填好两端配置后，从各自的部署目录启动。 [原生启动与目录布局](../../deploy/README.md#原生启动)

使用已有程序或容器镜像时，参见 [安装与上手](setup.md)。
