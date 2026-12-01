# xigexb-tunnel

xigexb-tunnel 是 Rust 内网穿透与集中管理平台，由 `server`、`client` 和 Web 管理台组成。当前支持原生 TCP／UDP 和 WSS 路径映射、HTTP 路由、HTTPS 透传和终止、TCPMUX，以及 STCP／SUDP／XTCP 私有访问。提供端工作中继支持 WSS、QUIC 和 KCP。SQLite 为默认数据库，也可接入 PostgreSQL 或 MySQL。

- [快速开始](docs/quickstart.md) 从源码启动服务端和本机管理台。
- [容器部署](docs/12-running.md#容器构建) 使用 `deploy/` 下的 Compose 和镜像构建配置。
- [文档首页](docs/README.md) 查找运行操作、参数参考、协议和设计。
- [功能状态](docs/03-feature-parity.md) 查看每项能力的设计、代码入口和复验状态。
- [贡献指南](CONTRIBUTING.md) · [安全问题报告](SECURITY.md)

FRP 和中微子代理是功能参考。交付和验收使用 [Xigexb Tunnel Protocol v1](docs/11-protocol-v1.md) 和本项目客户端。
