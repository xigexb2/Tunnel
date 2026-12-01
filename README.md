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

在可达的主机运行 `server`，在能访问内网服务的主机运行 `client`。设备连接后，在管理台指定提供端、目标地址和访问入口。公网映射使用网关的端口或域名，私有映射由授权访问端在本机提供入口。

## 快速开始

1. 使用已有二进制或 Docker 镜像部署服务端，准备网关域名、CA 材料和初始管理员密码。 [部署指南](deploy/README.md) · [从源码编译](docs/zh-cn/build.md)
2. 登录管理台，注册客户端设备并连接网关。 [安装与上手](https://tunnel-projects.xigexb.top/docs/quick-start.html)
3. 创建映射，通过配置的入口访问内网服务。 [使用示例](https://tunnel-projects.xigexb.top/docs/examples.html)

## 使用场景

| 场景 | 功能 |
| --- | --- |
| 访问内网 SSH 或转发 UDP 服务 | TCP / UDP 端口映射 |
| 通过域名访问内网 Web 应用 | HTTP / HTTPS 路由、TLS 透传或终止 |
| 仅向授权设备开放内网服务 | STCP / SUDP，或使用 XTCP 尝试直连 |
| 通过同一 TCP 入口访问多个服务 | TCPMUX |
| 在授权设备之间转发 IP 流量 | 虚拟网络 |

## 功能

- 使用设备证书与通信口令认证，在管理台集中配置设备、映射和项目权限。
- 支持 WSS 路径映射，提供端可使用 WSS、QUIC 或 KCP 工作中继。
- 通过管理台查看设备状态、流量和日志，配置告警与 Prometheus 指标。服务端支持 SQLite、PostgreSQL 和 MySQL。 [功能说明](docs/zh-cn/features.md)

[仓库内文档](docs/zh-cn/README.md) · [配置参考](docs/zh-cn/reference.md) · [贡献指南](CONTRIBUTING.md) · [Apache-2.0 许可证](LICENSE)
