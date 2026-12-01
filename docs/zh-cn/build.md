# 从源码编译

[文档首页](README.md) · [English](../en/build.md)

安装仓库锁定的 Rust 工具链、Node.js 24 和 `package.json` 指定的 pnpm 版本。从仓库根目录执行。 [Rust 工具链](../../rust-toolchain.toml) · [前端依赖](../../web/console/package.json)

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --locked -p server -p client
```

## 部署编译产物

1. 将 `target/release/server` 和 `deploy/server.yml` 复制到服务端部署目录，并把 `web/console/dist/` 复制到该目录的相同相对位置。
2. 将 `target/release/client` 和 `deploy/client.yml` 复制到客户端部署目录。
3. Windows 使用对应的 `.exe`。填好两端配置后，从各自的部署目录启动。 [原生启动与目录布局](../../deploy/README.md#原生启动)

使用已有程序或容器镜像时，参见 [安装与上手](setup.md)。
