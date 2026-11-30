# 端口、业务协议与单端口路径穿透规范

本文是端口、业务类型和传输组合的设计规范，包含规划中的接口。当前可运行的监听、认证与 CLI 参数以 [运行参考](runtime-reference.md) 为准。

## 1. 两个配置域

**自身通信**用于 client / server 身份认证、心跳、配置和状态。控制连接在专用端口使用 WSS、TCP/TLS 或 WS 内层 TLS。注册另用独立 WSS 端口及独立的报名 CA。

**穿透业务**承载内网 TCP、UDP 等服务的数据。目标业务类型为 TCP、UDP、HTTP、HTTPS、TCPMUX、STCP、SUDP、XTCP。工作中继提供 TCP/TLS、KCP、QUIC、WS（内层 TLS）和 WSS。原生链路统一强制 TLS 1.3 与 mTLS。八类业务、底层传输、外部入口和内部目标使用独立字段。

设备业务入口在专用端口（默认 8989）按 URL 路径分流到不同内网 TCP / UDP 端口，支持 WSS、WS 内层 TLS、HTTP/1.1 升级、HTTP/2 双流。注册、控制、工作中继、Web 管理和公网应用使用各自的专用端口。

## 2. 单端口、多路径、多目标

| 公网 URL 示例 | 内网目标示例 | 业务语义 |
| --- | --- | --- |
| `wss://tunnel.example.com:8989/ssh` | provider-a 的 `127.0.0.1:22` | TCP 字节流 |
| `wss://tunnel.example.com:8989/mysql` | provider-b 的 `192.168.1.20:3306` | TCP 字节流 |
| `wss://tunnel.example.com:8989/dns` | provider-a 的 `192.168.1.1:53` | UDP 数据报 |
| `wss://tunnel.example.com:8989/app` | provider-c 的 `127.0.0.1:8080` | TCP 字节流，可承载内层 HTTP |

这些路径在同一个 HTTP/WebSocket listener 上分流，不为每条映射创建公网监听。管理员配置 Host、路径、映射 ID、provider、内网目标及访问权限；server 按已生效版本解析路径，不能由远端自由提交任意内网地址。不同用户共享端口时仍逐映射鉴权和统计。

完整链路：

```mermaid
flowchart LR
    A["SSH / 数据库 / UDP 应用"] --> V["访问侧 client：本地 TCP/UDP 入口"]
    V -->|"设备业务 WSS：8989"| S["server：路径路由与授权"]
    S -->|"已认证 provider 数据通道"| P["内网侧 client"]
    P --> B["内网 TCP/UDP 目标端口"]
```

访问侧 client 可与 provider 使用同一个 `client` 程序，配置 visitor / provider 角色，不增加第三种必需程序或镜像。访问者也可用实现公开隧道协议的 SDK；普通 SSH、数据库和 DNS 程序直接连接本地 TCP / UDP 入口，由 client 封装。普通 TCP/UDP 应用自身不产生 URL 或 WS 帧，不能宣称任意原生程序直接连 8989 就能选择 `/ssh`。浏览器可使用获授权的 WS SDK，但不能直接创建任意原生 TCP / UDP socket。

控制、中继与设备业务入口分别验证 TLS 1.3 双向证书和通信口令。设备业务入口仅处理业务路径，控制与工作中继路径在各自端口处理。未开放打洞探测 UDP 时，XTCP 使用服务器中继。

## 3. 配置与表单契约

以下为待实现 TOML schema 示例；密钥从 secret 加载，示例不包含固定凭据。

```toml
[device_ingress]
listen = "0.0.0.0:8989"
tls_enabled = true
certificate_ref = "public-ingress-certificate"
client_auth = "required"
client_ca_ref = "device-ca"
transport_token_file = "/run/secrets/transport.token"

[[tunnels]]
id = "ssh-a"
type = "tcp"
provider_client_id = "provider-a"
local_addr = "127.0.0.1:22"
relay_protocol = "wss"
access_policy_ref = "operators"

[tunnels.entry]
kind = "web_tunnel"
host = "tunnel.example.com"
path = "/ssh"
mode = "websocket"

[[tunnels]]
id = "dns-a"
type = "udp"
provider_client_id = "provider-a"
local_addr = "192.168.1.1:53"
relay_protocol = "wss"
access_policy_ref = "dns-users"

[tunnels.entry]
kind = "web_tunnel"
host = "tunnel.example.com"
path = "/dns"
mode = "websocket"
```

映射页提供：业务类型、外部入口模式（独立端口 / Web URL）、共享入口选择、域名、路径、访问权限、内网设备与目标、业务中继传输、限速、连接预算、超时。创建 `/ssh` 不要求申请独立公网端口。访问者页生成对应本地监听与目标 URL 配置，密钥不进入 URL 查询串；页面显示完整链路、配置生效版本及最终继承值。

业务类型八类全部有配置入口；Web URL 接入首批明确验收 TCP / UDP，私有与 P2P 业务沿用访问授权、打洞和回退语义。HTTP / HTTPS / TCPMUX 仍保留原生入口，不将其原有行为统统改为 WS；不同入口与业务组合在能力矩阵说明，非法组合保存时拒绝。业务中继传输可逐映射指定，缺省继承客户端业务默认；自身通信配置不被单条映射修改。

## 4. 数据封装与 HTTP 模式

WS 握手只负责建立承载连接；使用版本化隧道子协议，握手后以二进制包络表达 Open、OpenResult、Data、Datagram、HalfClose、Close、Error。服务端在授权完成前禁止拨号内网目标。限制帧、重组消息、控制包和每会话待发字节，网络字节序与错误码由协议规范固定。

- TCP：连续有序字节，保留双向半关闭；WS 关闭并不等价于 TCP 单向 EOF，使用 HalfClose 帧表达。内网拨号结果须明确返回，不以 Upgrade 成功冒充业务可用。
- UDP：每包有明确长度、关联会话与对端标识；数据报不拼成无边界字节流。规定最大包长、TTL、响应次数、速率及会话上限。WS/TCP 承载有队头阻塞，不承诺原生 UDP 的时延特征。
- 路径通常一条映射，可对同一路径建立多条 WS 会话服务并发连接。首版优先一条 TCP 连接对应一条 WS；后续多路复用另行协商，必须具备流级背压，不能把 WS 帧边界当 TCP 消息边界。
- provider 到 server 的中继与 visitor 到 server 的接入分别协商。两侧可为不同传输；server 做受限流 / 数据报适配，不把 QUIC、KCP 等同为 UDP 业务。

在管理端将访问者的业务入口 `gateway_endpoint` 设为 `https://主机:8989`，业务入口通过 TLS ALPN 协商 HTTP/2。`POST /路径/sessions` 创建会话，`PUT` 与 `GET` 在同一条 mTLS 连接上各领取一次上传与下载流，三个请求使用同一路径。会话标识通过 `x-xigexb-http-session` 传递。每个请求核对通信口令、设备身份和控制会话代次，启用 OIDC 时也校验设备令牌。配对后复验申请时的业务类型、映射快照及托管访问授权，按既有的限速、配额和撤权规则转发。配对预算为 8 秒，证书失效和设备撤权可提前结束配对。传输使用原生长度帧和 HTTP/2 流控。

HTTP 模式不是一次普通 GET 就能完成任意 TCP/UDP 交互。必须明确 client / SDK、HTTP 版本、代理缓冲、流式转发与超时条件；部署预检和诊断检测长连接是否被反代缓冲或截断。中断后结束业务会话，不自动重放不确定已送达的 SSH / SQL 等业务数据。只有按协议实现并验收的 HTTP 双流模式才可标记支持，不能仅提供 WS 后宣称 HTTP 隧道完成。

设备访问者的入口地址由管理端下发。独立业务口和设备共端口都支持以下承载。

| 入口地址 | 设备协议 |
| --- | --- |
| `wss://` | 外层双向 TLS，WebSocket 帧 |
| `ws://` | WebSocket 外层，双向 TLS 内层和 WSS |
| `https+h1://` | 双向 TLS，HTTP/1.1 升级为原生长度帧 |
| `https://` | 双向 TLS，HTTP/2 双流 |
| `http://` 或 `http+h1://` | HTTP/1.1 外层升级，双向 TLS 内层和 HTTP/1.1 原生流 |
| `http+h2://` | HTTP/1.1 外层升级，双向 TLS 内层和 HTTP/2 双流 |

明文外层只建立承载及匹配 Host、路径和协议。认证字段与业务数据只在内层 TLS 后发送。HTTP/1.1 的原生业务流使用专用 Upgrade 标记。控制、工作中继仍使用各自商定的握手。

## 5. 默认独立监听与受限部署

| 角色 | 建议默认监听 | 备注 |
| --- | --- | --- |
| 设备注册 WSS | 例如 8992/TCP | 显式启用，信任独立报名 CA |
| 设备控制 WSS、TCP/TLS、WS 内层 TLS | 8990/TCP | 默认绑定回环，TCP/TLS 和 WS 内层 TLS 须协商控制 ALPN |
| 提供端工作中继 WSS | 8991/TCP | 默认绑定回环 |
| 提供端工作中继 QUIC | 例如 7101/UDP | 显式启用 |
| 提供端工作中继 KCP | 例如 7102/UDP | 显式启用 |
| 提供端工作中继 TCP/TLS | 例如 7103/TCP | 显式启用 |
| 提供端工作中继 WS 内层 TLS | 例如 7104/TCP | 显式启用 |
| NAT 探测 | 例如 7004/UDP | 未启用时 XTCP 使用中继 |
| 设备业务 WSS | 8989/TCP | 默认绑定回环，多条映射按路径区分 |
| 设备 Web 共端口 | `--device-web` 显式启用 | 使用 `--device-web-host` 授权 Host，按角色和路径分流，协商与三个角色分别限额 |
| Web 管理 | 回环 8443/TCP | 单独监听 |
| 公网应用代理 | 部署时配置 | HTTP、HTTPS、TCPMUX 及原生 TCP/UDP 映射 |

注册、控制、中继、设备业务、管理和公网代理分别占用独立服务端口。原生端口池排除这些预留端口。网络部署需发布各设备所用端口，客户端使用可达地址和证书所包含的 DNS 名或 IP。外部 Web 代理可按 Host 和保留路径，将同一外部 WS 地址上的控制请求与 WS 内层 TLS 中继请求分发至各自服务端口。

## 6. 路由、安全与一致性

保留 `/_xigexb/` 命名空间。按明确 Host 与规范化路径匹配，默认精确路径；前缀模式必须显式配置与预览。拒绝歧义编码、编码斜杠、路径穿越和冲突路由。HTTPS 双流仅移除一次固定 `/sessions` 后缀，按精确业务路径和 HTTP 方法处理。同一 TLS 连接的会话标识只对应创建时的映射快照，路由切换后须另建会话。

WSS 在 Upgrade 之前检查有效客户端证书及路径授权，之后再校验会话绑定；WS+内层 TLS 只能先做有界预检，内层 mTLS 完成后才授权与拨号，详见证书规范；Web 管理 Cookie 不自动授予隧道权限，浏览器业务 SDK 必须具备受管理客户端证书或通过本地原生 client 桥接，额外使用短期访问授权与 Origin 策略，不能靠 bearer 绕过双向证书。Host / SNI / 可信反代头、请求头长度、连接数、握手速率和未认证超时受控。负载认证与 URL 路由规则不依赖前端隐藏按钮。

路径修改按配置 revision 原子切换，新连接走新映射，存量连接按原快照及排空期限续租；仅可延续既有 connection_id，不得据旧 revision 新拨号。撤权 / 删除与普通修改分开，前者禁止旧连接续租。端口池不能占用已保留的共享入口，但多个合法路径可以共享其端口；路径唯一键考虑 gateway、listener、Host、规范化路径与匹配模式。

## 7. 原生验收

各项能力使用原生客户端和服务端验收。

必须执行以下集成与端到端场景，不编写单元测试：

1. 设备业务端口同时转发 SSH、MySQL 和 UDP DNS，设备控制和工作中继分别走各自端口。
2. 使用完整的端口矩阵验证错角色路径、缺失证书、错 CA 和缺失口令，关闭 UDP 探测后验证 XTCP 中继回落。
3. WS/WSS 与 HTTP 双流两种 URL 接入，各自验证大文件、TCP 半关闭、多 UDP 对端、慢读、断线、限速和长期连接。
4. 相同路径不同用户权限、跨租户替换 ID、路由冲突、编码绕过、保留路径覆盖、凭据轮换与即时吊销。
5. 八类业务、五类业务中继、三类自身通信选择分别记录合法组合；不同传输两端、背压和数据报边界不得遗漏。
6. 外层 Nginx / CDN / 网关的 Upgrade、流式缓冲、超时与长度限制单独验证；不是任意 CDN 都必然支持。
7. 配置修改、旧连接排空、server 重启、孤立 HTTP 半会话回收、容器端口发布及指标归属。
