# 快速开始

本页从源码在 Windows 上的 PowerShell 7 中启动本机管理台，使用默认 SQLite 数据库。需要项目锁定的 Rust 工具链、Node.js 24 和 pnpm 12.23.0。 [Rust 工具链](../rust-toolchain.toml) · [控制台依赖](../web/console/package.json)

## 1. 构建制品

从项目根目录执行。

```powershell
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --workspace --locked
```

## 2. 初始化管理员和服务身份

使用新目录建立本机评估环境。管理员命令会交互提示两次输入密码。离线根目录包含私钥，按签发材料保管。

```powershell
.\target\release\server.exe init-admin --data .\data
.\target\release\server.exe init-pki --pki .\pki --offline-root .\offline-root
$transportToken = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
[IO.File]::WriteAllText((Join-Path (Get-Location) 'transport.token'), $transportToken)
Remove-Variable transportToken
```

## 3. 启动并登录

```powershell
.\target\release\server.exe run --pki .\pki --data .\data --transport-token-file .\transport.token
```

访问本机 `http://127.0.0.1:8443`，使用账号 `admin` 和第 2 步输入的密码登录。启动日志会输出管理监听地址。命令、构建产物和管理台路径以运行参考为准。 [运行参考](runtime-reference.md)

## 4. 注册设备和创建映射

在控制台创建提供端与访问端的设备邀请。启用独立报名监听前，准备独立报名 CA、设备报名证书和私钥。设备正式私钥由客户端在报名时生成。 [注册和第一条映射](12-running.md#设备注册与第一条映射)

容器构建、外部数据库和证书轮换的操作见运行指南。自动生成部署材料与内置逐级升级的状态可按 U29、U30 查阅。 [运行指南](12-running.md) · [功能矩阵](03-feature-parity.md)
