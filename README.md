<h1 align="center">
  <a href="https://tunnel-projects.xigexb.top/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="web/console/src/brand/logo-dark.svg">
      <img src="web/console/src/brand/logo.svg" width="420" alt="xigexb-tunnel">
    </picture>
  </a>
</h1>

<p align="center">用 Rust 实现的内网穿透工具</p>

<p align="center">
  <a href="https://tunnel-projects.xigexb.top/">官网</a> ·
  <a href="https://tunnel-projects.xigexb.top/docs/">官方文档</a> ·
  <a href="https://tunnel-projects.xigexb.top/docs/quick-start.html">快速开始</a> ·
  <a href="README.en.md">English</a>
</p>

## xigexb tunnel 是什么？

Xigexb Tunnel 将内网的 SSH、Web 等服务接入可达的网关，也支持授权设备之间的私有访问。它由服务端 `server`、客户端 `client` 和
Web 管理台组成。

## 工作方式

在可达的主机运行 `server`。如果网关能直接访问业务目标，可选择「服务器直连」，无需部署客户端。其他内网服务由运行 `client`
的设备提供。同一客户端可在不同映射中提供服务或发起访问。原生穿透使用网关的 TCP / UDP
端口，路由穿透使用网关的域名和路径，访问者穿透为逐台授权的设备提供本机入口。

## 默认服务协议

| 端口           | 协议                                                             |
|----------------|------------------------------------------------------------------|
| `9650/TCP`     | 明文 HTTP 管理台与管理 API。公网浏览器 HTTPS 由前置 Nginx 提供。 |
| `9650/UDP`     | 严格 PQC HTTP/3，提供原生客户端领证、通信口令与信任更新。        |
| `9651/TCP`     | 控制通道，负责认证、配置下发和状态回报。                         |
| `9652/TCP+UDP` | 工作中继，转发业务流量。                                         |
| `9653/TCP+UDP` | 访问者通道，接入获授权的穿透映射。                               |
| `9654/UDP`     | KCP 工作中继，默认监听 `0.0.0.0:9654`。                          |

设备控制、工作中继和访问者会话采用 ML-DSA-87 双向证书认证、TLS 1.3、`MLKEM1024` 密钥交换与 `TLS_AES_256_GCM_SHA384`
套件。原生直连客户端使用登记密钥和公开的 `root.pem`，通过 PQC HTTP/3 提交带持钥证明的 CSR。设备证书过期或旧身份失效时，客户端自动重新领证。每个实例应独享一个登记密钥。
[配置参考](docs/zh-cn/reference.md) · [证书轮换](docs/zh-cn/operations.md#证书轮换)

## 快速开始

部署请先看[单向升级说明](docs/zh-cn/setup.md#从正式版-v001-v008-升级)。
保留原数据库、数据卷、证书和设备身份，先替换服务端镜像或程序并正常启动，再逐台替换客户端。已安装实例跳过首次初始化。升级后禁止降级，旧程序不得回接已升级的库或卷。

原生部署请按[发布清单](docs/zh-cn/release.md#发布清单)选择 Linux、Windows 或 macOS 对应架构的 `server` 和 `client`。后续正式版本均覆盖 `amd64` 和 `arm64`。历史版本请以对应发行页的附件为准。

从源码编译 macOS 客户端或服务端时，使用内置 [macOS SDK 27.3](docs/zh-cn/build.md#macos-sdk-与目标架构) 的构建镜像，宿主机无需另装 SDK。镜像支持匿名拉取，SDK 的使用和分发须符合实际授权。

服务端默认使用 SQLite，首次启动自动创建 `data/state.db`。也可选择 [PostgreSQL 或 MySQL](deploy/README.md#可选数据库)
。请使用同一版本的服务端和客户端。

1. 设置网关地址和管理员初始密码。首次部署时，按 [Compose 指南](deploy/README.md#服务端) 执行
   `docker compose run --rm init-ca`，或在原生部署目录执行 `./server init-ca`。随后启动服务端，自动签发 Tunnel
   CA。[生成根 CA](docs/zh-cn/setup.md#生成根-ca) · [从源码编译](docs/zh-cn/build.md)
2. 首次安装只创建 `admin`。通过可信网络中的 `http://服务器地址:9650/` 或前置 Nginx 的 HTTPS
   入口，用初始密码登录。需要客户端时，在「客户端 → 列表」添加客户端。原生接入可用公开根证书 `root.pem`、客户端密钥和 HTTP/3
   领证地址，也可使用部署 ZIP。MQTT 接入使用对应的部署
   ZIP。 [安装与上手](https://tunnel-projects.xigexb.top/docs/quick-start.html)
3. 在「资源 →
   穿透映射」创建映射，通过配置的入口访问内网服务。 [使用示例](https://tunnel-projects.xigexb.top/docs/examples.html)

原生客户端可将控制地址写为 `tls://api.tunnel.example.com`，领证地址写为 `https://api.tunnel.example.com`。保留协议前缀，使用反向代理的
443 端口时显式填写 `:443`。 [客户端默认端口](docs/zh-cn/reference.md#客户端配置)

使用 Docker 时保留服务端的 `./data:/app/data` 挂载，避免重建容器时丢失数据库。各客户端在自己的 `data/`
中保存身份。 [目录设置](deploy/README.md#数据和日志目录)

## 使用场景

| 场景                                    | 功能                                                                                                                                                                               |
|-----------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 访问内网 SSH 或转发 UDP 服务            | TCP / UDP 端口映射                                                                                                                                                                 |
| 通过域名访问内网 Web 应用               | [Web 反向代理](docs/zh-cn/examples.md#用-web-反向代理发布内网应用)支持 HTTP、HTTPS、WS、WSS 回源，入口可开启 HTTP/3                                                                |
| 为公网业务域名启用 HTTPS、WSS 和 HTTP/3 | [上传业务证书](docs/zh-cn/examples.md#部署业务证书)或配置 [ACME 签发机构、私钥、验证和自动重试](docs/zh-cn/acme.md)。默认通过 Let’s Encrypt 自动签发和续签，支持 DNS-01 和 HTTP-01 |
| 复用已有 Web 反代配置                   | 在管理台[导入或导出 Nginx 和 Pingora YAML 路由](docs/zh-cn/examples.md#导入和导出-web-路由)                                                                                        |
| 仅向授权设备开放内网服务                | STCP / SUDP，或使用 XTCP 尝试直连                                                                                                                                                  |
| 通过同一 TCP 入口访问多个服务           | 在管理台选择端口池中的端口，让 Web 反向代理、WS/WSS、HTTPS 透传和 TCPMUX [共享监听](docs/zh-cn/examples.md#在同一端口接入多种协议)                                                 |
| 在授权设备之间转发 IP 流量              | 虚拟网络                                                                                                                                                                           |

## 功能

公网业务入口使用常规 TLS。受控服务端与原生客户端之间的控制和业务转发链路均强制使用后量子密码（PQC）。

- 使用设备证书与通信口令认证，在管理台集中配置设备、映射和账号权限。
- 支持 WSS 路径映射。默认工作中继在 `9652` 提供 TCP/TLS、QUIC、WS 内层 TLS 和 WSS，在 `9654/UDP` 提供 KCP。
- [MQTT 5 接入](docs/zh-cn/examples.md#通过-mqtt-broker-接入内网客户端)支持 `plain`、`tls` 和 `pqc` 三种 Broker 连接方式，默认
  `pqc`。隧道内层控制和业务转发始终使用双向 PQC。
- 原生客户端每 15 秒上报
  CPU、内存和工作目录所在文件系统的使用情况。可[查看系统资源并按客户端设置告警](docs/zh-cn/operations.md#客户端资源监控和告警)。
- 在管理台查看设备状态、流量和日志，配置 Prometheus
  指标。按映射设置[目标健康检查和告警](docs/zh-cn/operations.md#目标健康检查和告警)，发现 TCP 连接失败、UDP 无回包、HTTP
  502/503 等异常。
- 单网关可在控制台配置手动和定时备份，将数据库归档保存在 S3
  兼容对象存储，并按备份时点完整恢复数据库。 [运行与恢复](docs/zh-cn/operations.md#备份与恢复)

[仓库内文档](docs/zh-cn/README.md) · [配置参考](docs/zh-cn/reference.md) · [管理 API](docs/zh-cn/management-api.md) · [贡献指南](CONTRIBUTING.md) · [Apache-2.0 许可证](LICENSE)

## 致谢

感谢 [frp](https://github.com/fatedier/frp) 和 [中微子（Neutrino Proxy）](https://github.com/dromara/neutrino-proxy)
为本项目的内网穿透功能设计提供参考。
