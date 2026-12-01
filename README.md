# xigexb-tunnel

**简体中文** · [English](README.en.md)

xigexb-tunnel 是用 Rust 编写的内网穿透工具。它通过公网网关发布内网的 SSH、Web 等服务，也支持仅授权设备访问的私有映射。

## 工作方式

在可达的主机上运行 `server`，在内网服务旁运行 `client`。设备连接网关后，在 Web 管理台创建映射、指定目标并管理访问权限。私有映射由访问端设备在本机提供入口。

## 快速开始

1. 使用已有二进制或 Docker 镜像部署服务端。 [部署指南](deploy/README.md) · [从源码编译](docs/zh-cn/build.md)
2. 注册客户端设备并启动连接。 [安装与上手](docs/zh-cn/setup.md)
3. 在管理台创建映射。 [使用示例](docs/zh-cn/examples.md)

## 功能

- 使用 TCP、UDP 或 WSS 路径映射转发内网服务。
- 使用域名发布 HTTP 和 HTTPS 服务，支持 HTTPS 透传、终止以及 TCPMUX。
- 使用 STCP、SUDP、XTCP 或虚拟网络连接授权设备。
- 在管理台集中配置设备、映射、访问权限和告警。 [功能说明](docs/zh-cn/features.md)

[文档](docs/zh-cn/README.md) · [配置参考](docs/zh-cn/reference.md) · [贡献指南](CONTRIBUTING.md) · [Apache-2.0 许可证](LICENSE)
