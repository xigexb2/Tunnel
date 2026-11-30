# xigexb-tunnel

xigexb-tunnel 是用 Rust 编写的内网穿透与集中管理平台，以 FRP 与中微子代理为功能参考，覆盖同等穿透与运维场景，并在设备身份、配置生效、直连回退和运维恢复上扩展能力。部署由 `server`、`client` 和随服务端提供的 Web 管理台组成。

- **公网接入**。TCP 和 UDP 支持独立端口与 WSS 路径。HTTP 按域名、路径或用户分流，HTTPS 支持 SNI 透传和 TLS 终止，TCPMUX 支持 HTTP CONNECT。
- **私有访问**。STCP 和 SUDP 按访问设备和映射密钥授权。XTCP 尝试通过 QUIC 直连，协商失败时自动使用服务端中继。
- **通信与中继**。注册、设备控制、工作中继、WSS 业务和管理台使用专用端口。工作中继支持 WSS、QUIC 或 KCP。设备与服务端之间同时校验双向 TLS 证书和高强度通信口令。
- **集中运维**。控制台管理设备、访问者、端口池、端口组、域名、安全组和证书轮换，并提供代理诊断、历史流量、任务调度和审计记录。告警可通过钉钉、企业微信、飞书、Webhook 和 SMTP 发送。

默认数据库为 SQLite，也可选择 PostgreSQL 或 MySQL。服务端和客户端 Docker 镜像分别为 `xigexb-tunnels` 与 `xigexb-tunnelc`。

## 开始使用

在本机启动服务端后，从管理台注册提供端与访问设备，再为已有服务创建映射。构建、首次登录、设备注册和监听示例见 [运行指南](docs/12-running.md)。

客户端与服务端使用 [Xigexb Tunnel Protocol v1](docs/11-protocol-v1.md)。项目使用自有 `server` 与 `client` 交付和验收。FRP 与中微子客户端互通、旧隧道协议和旧配置格式兼容均在项目范围外。功能目标与验收进度见 [功能对齐矩阵](docs/03-feature-parity.md)。

## 设计文档

服务端最小部署、系统自动初始化、内置逐级升级和发布门槛见 [部署、升级与运维验收方案](docs/13-deployment-and-operations.md)。

- [总体架构](docs/01-architecture.md)
- [端口、业务协议与传输](docs/06-ports-and-transports.md)
- [告警与通知](docs/07-notifications.md)
- [证书与通信安全](docs/08-certificates-and-security.md)
- [自动与手动轮换](docs/10-rotation-management.md)
