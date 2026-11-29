# 端口、业务协议与单端口路径穿透规范

版本：1.7；本规范按用户最终确认修订，是端口与路径行为的权威说明。当前为待实现设计。

## 1. 两个配置域

**自身通信**用于 client / server 身份认证、心跳、配置和状态。支持独立 TCP（强制 TLS 1.3），或通过 HTTP 入口的 WS/WSS 保留路径接入；不要求自身通信支持 KCP / QUIC。

**穿透业务**承载内网 TCP、UDP 等服务的数据。业务类型完整覆盖 FRP 的 TCP、UDP、HTTP、HTTPS、TCPMUX、STCP、SUDP、XTCP；业务中继的底层传输覆盖 tcp、kcp、quic、websocket、wss。原生链路 TLS 1.3 / mTLS 为强制基线，不能与业务 HTTPS 混淆；配置项存在不代表允许关闭。八类业务、底层传输、外部入口和内部目标是不同字段，不做一个混杂的“协议”下拉框。

用户最终确认的重点是：**只开放一个公网端口，例如 8989，通过不同 WS URL 路径，把封装的数据转发到不同内网 TCP / UDP 端口。** 内网目标无需是 WebSocket 服务。80 / 443 是同一能力的常见部署值，不是端口硬编码。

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
    V -->|"WS/WSS URL：公网唯一 8989"| S["server：路径路由与授权"]
    S -->|"已认证 provider 数据通道"| P["内网侧 client"]
    P --> B["内网 TCP/UDP 目标端口"]
```

访问侧 client 可与 provider 使用同一个 `client` 程序，配置 visitor / provider 角色，不增加第三种必需程序或镜像。访问者也可用实现公开隧道协议的 SDK；普通 SSH、数据库和 DNS 程序直接连接本地 TCP / UDP 入口，由 client 封装。普通 TCP/UDP 应用自身不产生 URL 或 WS 帧，不能宣称任意原生程序直接连 8989 就能选择 `/ssh`。浏览器可使用获授权的 WS SDK，但不能直接创建任意原生 TCP / UDP socket。

公网只有 8989 时，内网 provider 的通信与中继也可通过该端口的保留路径主动接入：`/_xigexb/control` 与 `/_xigexb/relay`。它们使用不同 WS 连接、认证角色及资源预算，和 `/ssh` 等业务路径隔离。独立通信 / 中继监听仍是标准部署模式；共享入口是显式开启的受限网络模式。只有一个外部端口时不强制开放打洞 UDP，直接使用服务器中继，并显示“当前部署未开放打洞探测”。

原生 client/server 不允许裸 WS 明文：`ws` 传输必须建立内层 TLS，Web URL 入口默认 `wss` 并验证证书与设备身份，8989 同样可以终止 TLS。共享入口中 TLS 可请求但不强求证书仅用于初次注册，全部运行态路径仍严格要求 mTLS；标准配置契约明确如下。证书、安全注册及轮换见 [证书规范](08-certificates-and-security.md)。仅 80/443 开放的部署换端口与证书配置即可，不改变路径路由模型。

## 3. 配置与表单契约

以下为待实现 TOML schema 示例；密钥从 secret 加载，示例不包含固定凭据。

```toml
[web_ingress]
listen = "0.0.0.0:8989"
tls_enabled = true
certificate_ref = "public-ingress-certificate"
client_auth = "request_optional_enforce_on_operational_requests"
enrollment_route_enabled = true
client_ca_ref = "device-ca"
allow_control_route = true
allow_relay_route = true
admin_enabled = false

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

用户要求的 HTTP URL 模式也作为明确交付项：当 WS Upgrade 被网关禁用时，用 SDK / client 的 HTTPS 流式隧道，使用证书与设备授权保护两个方向。`POST /路径/sessions` 认证并创建短期会话，响应 session_id；后续独立上传与下载请求组成双向通道，复用同一映射授权和帧格式。每个创建 / 上传 / 下载请求都强制 mTLS 并携带受控访问授权，session_id 本身不是访问凭据。会话绑定设备 ID、证书代次、设备控制会话 epoch、映射 / 路由 revision、方向与截止时间；所有后续请求必须匹配，禁止跨设备拼接上下行。初版运行中不跨证书代次拼接 HTTP 双流，轮换后新建业务会话；不能自动重放旧负载。每个方向仅有一个有效请求，领取 / 关闭以原子状态转换处理，孤立半会话有截止清理，定义有界序号和帧校验。上传 / 下载任务有字节和时间预算，不在内存中缓存完整请求体。

HTTP 模式不是一次普通 GET 就能完成任意 TCP/UDP 交互。必须明确 client / SDK、HTTP 版本、代理缓冲、流式转发与超时条件；部署预检和诊断检测长连接是否被反代缓冲或截断。中断后结束业务会话，不自动重放不确定已送达的 SSH / SQL 等业务数据。只有按协议实现并验收的 HTTP 双流模式才可标记支持，不能仅提供 WS 后宣称 HTTP 隧道完成。

## 5. 默认独立监听与受限部署

| 角色 | 建议默认监听 | 备注 |
| --- | --- | --- |
| 自身通信 | 7000/TCP，强制 TLS 1.3 | 或共享 HTTP 入口上的保留 WS/WSS 路径 |
| 业务中继 TCP | 7003/TCP，强制 TLS 1.3 | 所有服务端转发数据；不仅 P2P 回退 |
| 业务中继 QUIC | 7101/UDP | 显式启用 |
| 业务中继 KCP | 7102/UDP | 显式启用 |
| 业务中继 WS | 7105/TCP | 或共享入口专用路径 |
| 业务中继 WSS | 7106/TCP | 或共享入口专用路径 |
| NAT 探测 / 打洞辅助 | 7004/UDP | 未开放时自动中继，不阻断 Web 隧道 |
| Web 管理 | 回环 8443/TCP | 和业务穿透为不同角色，默认不暴露共享入口 |
| 共享 Web 隧道入口 | 8989/TCP 示例，可配置 80/443 | 一个监听，多路径；不要求同时开放其他公网端口 |
| Metrics / SSH 网关 | 9090/TCP / 7022/TCP | 单独启用和授权 |
| 原生业务入口 | HTTP 80、HTTPS 443、TCPMUX 1337 等 | 与共享入口冲突时合并到统一路由器或更换端口 |

同一个地址端口只能由一个入口拥有者绑定；复用通过统一路由器实现，不能让两个监听器争抢。各角色仍有独立处理器、证书策略、访问权限、连接池和指标，控制与数据不共享一条复用会话。公开 URL 来自 advertise 配置，不从不可信 Host / 转发头推导。

默认仅 TCP 通信和 TCP+TLS 中继启用；五类业务中继的实现仍为完整交付范围。Docker 单端口模式仅发布 8989/TCP 即可覆盖 Web 路径穿透，provider / visitor 均主动连入；管理回环通过受控运维通道访问。原生映射与打洞若启用，必须另外发布对应端口，网页配置不能绕过 Docker / 防火墙限制。

## 6. 路由、安全与一致性

保留 `/_xigexb/` 命名空间，业务用户不得覆盖。按明确 Host 与规范化路径匹配，默认精确路径；前缀模式必须显式配置与预览。拒绝歧义编码、编码斜杠绕过、路径穿越和冲突路由，不对同一路径多次解码。查询参数不改变目标映射，禁止任意 target 参数形成开放代理。HTTP 双流派生路由（例如 `/ssh/sessions` 与会话上传 / 下载路径）在保存映射时一并预留，不能再分配为另一映射；匹配同时考虑方法、模式及派生路由，不让 `/ssh` 的精确匹配规则错误拒绝自身 HTTP 子接口。路由切换不能让已创建的 session_id 改指其他目标。

WSS 在 Upgrade 之前检查有效客户端证书及路径授权，之后再校验会话绑定；WS+内层 TLS 只能先做有界预检，内层 mTLS 完成后才授权与拨号，详见证书规范；Web 管理 Cookie 不自动授予隧道权限，浏览器业务 SDK 必须具备受管理客户端证书或通过本地原生 client 桥接，额外使用短期访问授权与 Origin 策略，不能靠 bearer 绕过双向证书。Host / SNI / 可信反代头、请求头长度、连接数、握手速率和未认证超时受控。负载认证与 URL 路由规则不依赖前端隐藏按钮。

路径修改按配置 revision 原子切换，新连接走新映射，存量连接按原快照及排空期限续租；仅可延续既有 connection_id，不得据旧 revision 新拨号。撤权 / 删除与普通修改分开，前者禁止旧连接续租。端口池不能占用已保留的共享入口，但多个合法路径可以共享其端口；路径唯一键考虑 gateway、listener、Host、规范化路径与匹配模式。

## 7. 兼容边界与验收

FRP 功能对齐不意味着原版 frpc 自动理解自定义 URL 路由。新增单端口路径穿透使用 Rust client / SDK 原生协议；旧协议适配必须单独证明。原版控制 / 工作复用模式与本平台角色隔离存在冲突时明确标记不兼容，不为兼容悄悄合并授权角色。

必须执行以下集成与端到端场景，不编写单元测试：

1. 防火墙只允许一个 8989/TCP，三个路径同时转发 SSH、MySQL、UDP DNS，provider 与 visitor 均不依赖其他公网端口。
2. 替换成单个 443/TCP，控制、provider 中继和 visitor 路径共享入口；关闭 UDP 探测后自动使用中继。
3. WS/WSS 与 HTTP 双流两种 URL 接入，各自验证大文件、TCP 半关闭、多 UDP 对端、慢读、断线、限速和长期连接。
4. 相同路径不同用户权限、跨租户替换 ID、路由冲突、编码绕过、保留路径覆盖、凭据轮换与即时吊销。
5. 八类业务、五类业务中继、三类自身通信选择分别记录合法组合；不同传输两端、背压和数据报边界不得遗漏。
6. 外层 Nginx / CDN / 网关的 Upgrade、流式缓冲、超时与长度限制单独验证；不是任意 CDN 都必然支持。
7. 配置修改、旧连接排空、server 重启、孤立 HTTP 半会话回收、容器仅发布单端口及指标归属。
