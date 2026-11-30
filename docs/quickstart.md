# 快速开始

本页从源码在 Windows 上的 PowerShell 7 中启动本机管理台，使用默认 SQLite 数据库。需要项目锁定的 Rust 工具链、Node.js 24 和 pnpm 12.23.0。 [Rust 工具链](../rust-toolchain.toml) · [控制台依赖](../web/console/package.json)

## 1. 构建制品

从项目根目录执行。

```powershell
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --workspace --locked
```

## 2. 首次启动

使用新的 `data` 目录，输入 12–256 字节的初始管理员密码。服务端会初始化 SQLite，生成签发材料、通信口令和通知包装密钥。密码也可由部署环境通过 `--admin-password-file` 提供。

```powershell
$env:XIGEXB_ADMIN_PASSWORD = Read-Host '初始管理员密码' -MaskInput
try {
    .\target\release\server.exe run --data .\data
} finally {
    Remove-Item Env:XIGEXB_ADMIN_PASSWORD -ErrorAction SilentlyContinue
}
```

访问本机 `http://127.0.0.1:8443`，使用账号 `admin` 和初始密码登录。身份材料与 SQLite 数据保存在 `data`。后续保留原目录，直接执行 `server run --data .\data`，使用现有密码登录。 [运行参考](runtime-reference.md)

## 3. 注册设备和创建映射

在控制台创建提供端与访问端的设备邀请。启用独立报名监听前，准备独立报名 CA、设备报名证书和私钥。设备正式私钥由客户端在报名时生成。 [注册和第一条映射](12-running.md#设备注册与第一条映射)

容器启动、外部数据库和证书轮换的操作见运行指南。 [运行指南](12-running.md)
