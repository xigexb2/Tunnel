<h1 align="center">
  <a href="https://tunnel-projects.xigexb.top/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="web/console/src/brand/logo-dark.svg">
      <img src="web/console/src/brand/logo.svg" width="420" alt="xigexb-tunnel">
    </picture>
  </a>
</h1>

<p align="center">用 Rust 编写的内网穿透工具</p>

<p align="center">
  <a href="https://tunnel-projects.xigexb.top/">官网</a> ·
  <a href="https://tunnel-projects.xigexb.top/docs/">官方文档</a> ·
  <a href="https://tunnel-projects.xigexb.top/docs/quick-start.html">快速开始</a> ·
  <a href="README.en.md">English</a>
</p>

## xigexb-tunnel 是什么？

xigexb-tunnel 将内网的 SSH、Web 等服务接入可达的网关，也支持授权设备之间的私有访问。它由服务端 `server`、客户端 `client` 和 Web 管理台组成。

## 工作方式

在可达的主机运行 `server`，在提供或访问内网服务的主机运行 `client`。客户端统一注册，同一客户端可在不同映射中提供服务或发起访问。原生穿透使用网关的 TCP / UDP 端口，路由穿透使用网关的域名和路径，访问者穿透为逐台授权的设备提供本机入口。

## 默认服务协议

| 端口 | 协议 |
| --- | --- |
| `9650/TCP`、`9650/UDP` | Web 管理台和管理 API。设备领证使用网关直连的 HTTP/3（UDP）。 |
| `9651` | 业务控制，负责认证、配置下发和状态回报 |
| `9652` | 工作中继，转发业务流量 |
| `9653` | 访问者协议，接入获授权的穿透映射 |
| `9654/UDP` | KCP 工作中继，默认监听 `0.0.0.0:9654` |

`9651`–`9654` 的结构化消息使用 MessagePack v1 协议。升级时先更新服务端，再分批更新同一应用大版本的客户端。 [发布兼容约定](docs/zh-cn/reference.md#发布兼容约定)

## 快速开始

以下步骤对应当前源码。使用公开发行包时，请按对应标签的文档和配置部署。 [公开发行列表](https://github.com/xigexb2/Tunnel/releases)

1. 获取服务端和客户端。服务端内置 Web 管理台。启动前必须配置客户端实际连接的网关域名或 IP，并准备 CA 材料和初始管理员密码。 [部署指南](deploy/README.md) · [从源码编译](docs/zh-cn/build.md)
2. 打开 `http://服务器地址:9650/` 登录管理台，在「客户端 → 列表」添加客户端。解压证书 ZIP，填写控制地址、领证地址和客户端密钥后启动客户端。 [安装与上手](https://tunnel-projects.xigexb.top/docs/quick-start.html)
3. 在「资源 → 穿透映射」创建映射，通过配置的入口访问内网服务。 [使用示例](https://tunnel-projects.xigexb.top/docs/examples.html)

两端默认在可执行文件旁创建 `data/` 和 `logs/`。容器内的默认位置为 `/app/data` 和 `/app/logs`。 [目录设置](deploy/README.md#数据和日志目录)

## 使用场景

| 场景 | 功能 |
| --- | --- |
| 访问内网 SSH 或转发 UDP 服务 | TCP / UDP 端口映射 |
| 通过域名访问内网 Web 应用 | Web 反向代理，支持 HTTP、HTTPS、WebSocket 和 HTTP/3 |
| 仅向授权设备开放内网服务 | STCP / SUDP，或使用 XTCP 尝试直连 |
| 通过同一 TCP 入口访问多个服务 | TCPMUX，在管理台从端口池选用端口，按 CONNECT 目标名称与可选用户名分流 |
| 在授权设备之间转发 IP 流量 | 虚拟网络 |

## 功能

- 使用设备证书与通信口令认证，在管理台集中配置设备、映射和项目权限。
- 支持 WSS 路径映射。默认工作中继在 `9652` 提供 TCP/TLS、QUIC、WS 内层 TLS 和 WSS，在 `9654/UDP` 提供 KCP。
- 通过管理台查看设备状态、流量和日志，配置告警与 Prometheus 指标。服务端支持 SQLite、PostgreSQL 和 MySQL。 [功能说明](docs/zh-cn/features.md)

[仓库内文档](docs/zh-cn/README.md) · [配置参考](docs/zh-cn/reference.md) · [贡献指南](CONTRIBUTING.md) · [Apache-2.0 许可证](LICENSE)
