# 完整功能对齐矩阵

## 1. 使用规则

功能基线为 [FRP a2c975e](https://github.com/fatedier/frp/tree/a2c975efb5e55102068065d61cfc17ffe34e939d) 和 [中微子代理 612fad1](https://github.com/dromara/neutrino-proxy/tree/612fad1f86f93198cf5c9d2759c99b9d5c12d4eb)。P0 至 P6 与总体方案的交付阶段对应，表格记录目标与验收要求。当前可用入口和部署说明见 [运行指南](12-running.md)。

F 表示 FRP，N 表示中微子，U 表示融合平台新增的机制。来源路径相对于对应上游仓库。字段、接口、默认值和配置组合按具体业务场景验收。

每项功能以 Rust 实现、配置或 API 入口、适用的控制台操作或诊断，以及正常与边界场景的集成验收为准。

## 2. 代理与接入能力

| ID | 来源 | 功能 | Rust 模块 / 页面落点 | 阶段 | 必须验证 |
| --- | --- | --- | --- | --- | --- |
| F01 | F/N | TCP 多映射 | forwarding/tcp；映射页 | P1 | 多目标、多端口、半关闭、大文件、拨号失败 |
| F02 | F/N | UDP 多映射 | forwarding/udp；映射页 | P2 | 数据报边界、来源隔离、TTL、响应次数与超时 |
| F03 | F/N | HTTP 域名 / 子域名 | forwarding/http；域名与映射页 | P2 | Host 规范化、重复域名、路由优先级 |
| F04 | F | HTTP 路径 / 用户路由 | route；高级映射 | P2 | 基本认证、路径、routeByHTTPUser 的等价结果 |
| F05 | F | HTTP 头与 Host 改写 | http；高级映射 | P2 | 请求 / 响应头、跳跃头、长连接多请求 |
| F06 | F/N | HTTPS 透传 / SNI | forwarding/tls；域名页 | P2 | 分片 ClientHello、无 SNI、非法报文 |
| F07 | F/N | TLS 终止与强制 HTTPS | tls / plugins；证书页 | P2/P4 | 证书信任、轮换、域名策略与 HTTP 转换 |
| F08 | F | WebSocket / 流式业务 | forwarding/http | P2 | 升级、长响应、背压、断线 |
| F09 | F | TCPMUX HTTP CONNECT | forwarding/tcpmux | P2 | 认证、分流、透传、头大小限制 |
| F10 | F | STCP provider / visitor | visitor/stcp；访问者页 | P3 | 私有访问、允许用户、密钥、未授权拒绝 |
| F11 | F | SUDP provider / visitor | visitor/sudp；访问者页 | P3 | UDP 私有访问、会话隔离、编码差异 |
| F12 | F/U | server 辅助 NAT 探测 / 打洞 | nathole；P2P 页 | P4 | server 信令、授权候选、辅助地址策略、失败原因 |
| F13 | F/U | XTCP 保活 / 自动 server 中继回退 | visitor/xtcp | P4 | 打洞超时自动中继、迟到成功去重、断流后新连接回退、重试间隔 |
| F14 | F | 负载均衡组 | public_ingress / 公网域名与路由 | P3 | 组密钥、成员变更、目标分配与失效 |
| F15 | F | TCP / HTTP 健康检查 | public_ingress/health | P3 | 公网路由的超时、失败阈值、间隔、路径与请求头 |
| F16 | F | PROXY protocol v1 / v2 | protocol/proxy_protocol / 原生映射 | P3 | 目标收到正确来源，非可信上游拒绝 |
| F17 | F | SSH 反向隧道网关 | ssh-gateway；接入页 | P4 | 标准 SSH 客户端、公钥、主机密钥、资源归属 |
| F18 | F | 虚拟网络 provider / visitor | virtual-net；网络页 | P4 | Linux / macOS 路由、接口、权限、清理 |

来源：F 的 `pkg/config/v1/proxy.go`、`visitor.go`、`server.go`、`pkg/nathole/`、`pkg/ssh/`、`pkg/vnet/`；N 的 PortMappingService、VisitorChannelService 与 DomainService。

## 3. 传输、连接、认证与配置

| ID | 来源 | 功能 | Rust 落点 | 阶段 | 必须验证 |
| --- | --- | --- | --- | --- | --- |
| T01 | F/N | TCP / TLS 自身通信及业务中继 | transport/tls | P1 | 证书、握手超时、双向认证、断线 |
| T02 | F | QUIC 业务中继 | transport/quic | P3 | 流隔离、并发流数、保活、idle timeout |
| T03 | F | KCP 业务中继 | transport/kcp | P3 | 丢包、乱序、会话隔离、清理与资源限制 |
| T04 | F | WebSocket / WSS 接入与业务中继 | transport/ws | P2/P3 | 反代环境、分帧、背压、TLS |
| T05 | F | 按角色隔离的流复用 | transport/mux | P3 | 流级窗口、慢流、并发限制、断连影响 |
| T06 | F/N | 工作连接池 | session/pool | P1/P3 | 借还、耗尽、空闲过期、补充与上限 |
| T07 | F/N | 心跳 / 重连 / 在线状态 | session | P1 | 抖动、退避、重复设备、旧会话清理 |
| T08 | F | 业务压缩与加密选项 | transport / compatibility | P3/P5 | 实际压缩格式、Token 加密输入、传输层次、旧算法隔离 |
| T09 | F | Token / TokenSource | auth / config | P3 | 登录、心跳 / 工作流范围、可恢复兼容 secret 与原生摘要分离 |
| T10 | F | OIDC 客户端 / 服务端 | auth/oidc | P3 | issuer、audience、expiry、凭据和 CA |
| T11 | F | DNS、上行代理、本地源 IP | client/dialer | P3 | 目标解析、自定义 DNS、代理 URL、地址族 |
| T12 | F | 连接池与传输细项 | config / transport | P3 | keepalive、timeout、包长、pool、TLS 字段 |
| T13 | F | 文件配置与 includes | config | P1/P5 | 原生配置文件、重复与未知字段 |
| T14 | F | 本地 Store 与代理 / visitor CRUD | client/local-api | P3 | 持久化、重载、启停、所有权与恢复 |
| T15 | F | 日志、独立 metrics 与诊断 | tunnel-logging / 诊断页 | P1/P6 | 级别、输出、保留、认证、端口隔离 |
| T16 | F | Feature gates、metadata、annotations | domain/config | P3 | 能力声明、未知 gate、元数据透传 |
| T17 | F | 端口范围与每客户端端口上限 | gateway / port allocation | P2 | 申请、冲突、释放、额度和双栈 |
| T18 | F | CLI / SDK 对等控制入口 | apps / control | P3/P5 | 启停、校验、状态、重载、自动化接入 |

来源：`pkg/config/v1/client.go`、`server.go`、`common.go`、`store.go`、`client/http/controller.go`、`pkg/auth/`、`pkg/sdk/`、`cmd/`。

日志与诊断以原生客户端和服务端的可观测性为准。

## 4. 客户端与服务端插件

| ID | 来源 | 功能 | Rust 落点 | 阶段 | 必须验证 |
| --- | --- | --- | --- | --- | --- |
| P01 | F | http2http | plugins/reverse_http | P4 | 固定内网上游、Header / Host 设置、流式转发、目标故障 |
| P02 | F | http2https | plugins/reverse_http | P4 | 固定内网上游、显式 CA、证书名称与 SNI、Header |
| P03 | F | https2http | plugins/reverse_http | P4 | 回环 TLS 1.3 终止、HTTP/1.1 转发、监听证书 |
| P04 | F | https2https | plugins/reverse_http | P4 | 回环 TLS 1.3 终止、上游 SNI 与证书校验、超时 |
| P05 | F | http_proxy | plugins/http_proxy | P4 | CONNECT、认证、目标授权 |
| P06 | F | socks5 | plugins/socks5 | P4 | 认证、地址类型、支持的命令与 UDP 行为 |
| P07 | F | static_file | plugins/static-file | P4 | 目录、权限、路径穿越、符号链接 |
| P08 | F | unix_domain_socket | plugins/unix_domain_socket | P4 | Linux / macOS 本地路径、半关闭与权限，Windows 明确拒绝 |
| P09 | F | tls2raw | plugins/tls_raw | P4 | 回环 TLS 1.3、固定私网上游、双向半关闭、握手失败不拨号 |
| P10 | F | virtual_net 客户端插件 | virtual-net | P4 | 地址、接口、路由和资源清理 |
| P11 | F | virtual_net visitor 插件 | visitor / virtual-net | P4 | destinationIP、授权与返回路径 |
| P12 | F | 服务端 Login / NewProxy 钩子 | plugins/server-http | P4 | 拒绝、修改内容、顺序、超时 |
| P13 | F | CloseProxy / Ping 钩子 | plugins/server-http | P4 | 清理、认证更新、失败策略 |
| P14 | F | NewWorkConn / NewUserConn 钩子 | plugins/server-http | P4 | 接入拒绝、错误隔离与审计 |

来源：`pkg/config/v1/proxy_plugin.go`、`visitor_plugin.go`、`pkg/plugin/client/`、`pkg/plugin/server/`。插件字段和命令支持范围需逐项对齐，模块名称存在不代表功能完成。

## 5. 中微子管理与控制台

| ID | 来源 | 功能 | 融合落点 | 阶段 | 必须验证 |
| --- | --- | --- | --- | --- | --- |
| N01 | N | 登录、退出、密码、会话 | auth；登录 / 用户中心 | P1/P2 | 禁用、过期、限速、脱敏与审计 |
| N02 | N | 用户管理与归属 | users / RBAC；用户页 | P2 | 普通用户与管理员数据边界 |
| N03 | N | License 管理 | credential；设备凭据页 | P1/P2 | 创建、轮换、启停、吊销、历史关联 |
| N04 | N | 端口映射 CRUD / 启停 | tunnel / reconcile；映射页 | P1/P2 | 页面保存到真实生效、失败反馈 |
| N05 | N | 端口池 | port-pool；端口页 | P2 | 可分配、禁用联动、占用与批量 |
| N06 | N | 端口组 | port-group；端口页 | P2 | 分组授权、变更与关联 |
| N07 | N | 协议管理 | protocol catalog；协议页 | P2 | 支持类型、展示、自定义标签，不伪装任意协议解析能力 |
| N08 | N | 域名 / 子域名 / HTTPS 策略 | domain / route；域名页 | P2 | 归属、唯一、禁用、强制 HTTPS |
| N09 | N | 安全组与规则 | resources/security / 安全组 | P2 | IPv4 / IPv6 白名单和黑名单、协议、入口端口、默认动作、命中预览和存量撤权 |
| N10 | N | 上下行限速 | limiter；映射 / 凭据页 | P2 | 单连接与聚合、热更新、继承规则 |
| N11 | N | 首页指标与图表 | telemetry / API；概览 | P1/P2 | 在线、连接、流量、异常、延迟提示 |
| N12 | N | 用户流量报表 / 月报 | reporting；报表页 | P2 | 时间、用户权限、汇总与导出 |
| N13 | N | License 流量报表 / 月报 | reporting；设备 / 凭据报表 | P2 | 凭据轮换后历史可追踪，不重复累计 |
| N14 | N | 分钟 / 小时 / 日 / 月聚合 | scheduler / reporting | P2 | 幂等、迟到、失败恢复、时区 |
| N15 | N | 定时任务管理 | scheduler；任务页 | P2 | Quartz 秒 / 问号、时区 / DST、白名单、手动执行、停用、互斥与补偿 |
| N16 | N | 任务执行日志 | job-runs；日志页 | P2 | 状态、耗时、重试与错误详情 |
| N17 | N | 登录记录 | audit；登录日志 | P2 | 成败、来源、权限与保留期 |
| N18 | N | 客户端连接记录 | connection-events；连接日志 | P2 | 连接 / 断开、代次、原因与版本 |
| N19 | N | 历史数据清理 | retention；任务页 | P2 | 分批、汇总水位、资源删除后报表 |
| N20 | N | 管理前端完整重建 | web/console | P1-P6 | Vue3 / AntDV / VXE；高级能力有入口；权限非仅前端 |

来源：服务端 controller、service、job、dal/entity；前端 router、views/proxy、views/system、views/report、views/log。

参考仓库 `_client_plus/neutrino-proxy-client-android` 在本次可见文件清单中没有实际文件，不能据空目录宣称存在可复刻 Android App。已确认的核心 client 支持以实际源码和发布目标为准；移动端安装包若需另行交付，应有实际源代码 / 产品范围，不以空目录补造功能。

## 6. 融合、数据库与发布

| ID | 来源 | 功能 | 设计落点 | 阶段 | 必须验证 |
| --- | --- | --- | --- | --- | --- |
| U01 | U | 期望 / 实际配置版本 | config-revision / outbox | P1 | 原子保存、重试、旧 revision 在途请求 / 既有连接续租、迟到回执、预留监听未接入、持久化 Commit 崩溃恢复 |
| U02 | U | 客户端能力协商 | protocol / session | P1/P3 | 不支持配置拒绝，禁止静默降级 |
| U03 | U | 原生配置归属 | ownership | P1/P5 | 本地配置与平台托管配置各自生效 |
| U04 | U | 64 位实时统计与批次去重 | telemetry / storage | P1/P2/P4 | 长连接、2GiB+、重放水位、JS 大整数；直连报告与中继计量分离 |
| U05 | U | 流量总配额 | quota | P3/P6 | 持久化预留、重启不重发额度；中心硬配额强制中继 |
| U06 | U | SQLite 默认 WAL | storage-sqlite | P1 | 短事务、busy timeout、写队列、checkpoint、备份 |
| U07 | U | PostgreSQL 支持 | storage-postgres | P2 | 同场景、迁移、锁、重试、备份恢复 |
| U08 | U | MySQL 支持 | storage-mysql | P2 | InnoDB、方言、排序规则、死锁、DDL 恢复 |
| U09 | U | 跨库迁移 | migration | P5/P6 | 停新流、排空、最后统计、写入冻结、资源 ID、失败回退 |
| U14 | U | 可靠统计日志 | telemetry/journal | P6 | 磁盘满、损坏、重放、去重、水位 |
| U15 | U | server / client 制品 | apps / release | P6 | Rust 独立运行，无 Go / Java 核心依赖 |
| U16 | U | 两个 Docker 镜像 | deploy/docker | P6 | xigexb-tunnels / xigexb-tunnelc，amd64/arm64 |
| U17 | U | 完整诊断与恢复 | operations | P6 | 端口发布、证书、资源泄漏、备份恢复 |
| U18 | U | 独立角色与完整中继 / Web 入口复用 | relay / transport；接入与诊断页 | P1/P3/P4 | 默认角色分端口；Web 80/443 显式路径复用；五种中继传输、异构两端、授权与自动回退 |
| U19 | F/U | 逐映射业务与中继传输配置 | tunnel/config；映射表单 | P1-P4 | 八类业务、五种传输、继承来源、能力交集、配置生效与旧连接排空 |
| U20 | U | 钉钉通知 | notifications/dingtalk；通知页 | P2 | 机器人密钥、签名 / 关键词策略、业务码、限频与测试 |
| U21 | U | 企业微信通知 | notifications/wecom；通知页 | P2 | 群机器人、接收策略、业务码、脱敏和发送记录 |
| U22 | U | 飞书通知 | notifications/feishu；通知页 | P2 | 自定义机器人、签名、业务码、版本化消息适配 |
| U23 | U | 通用 Webhook 通知 | notifications/webhook；通知页 | P2 | JSON、可选 HMAC、自定义受控头、幂等键、SSRF 与重定向 |
| U24 | U | SMTP 邮件通知 | notifications/email；通知页 | P2 | TLS / STARTTLS、认证、收件人授权、部分拒收与退信边界 |
| U25 | U | 告警规则与可靠投递 | alerts / outbox / deliveries；告警中心 | P2/P6 | 故障 / 恢复、去重、静默、租约、防风暴、有界重试、人工重发与跨租户隔离 |
| U26 | U | 专用业务端口 URL 路径穿透 TCP / UDP | forwarding/web-tunnel；映射页 | P2/P3 | 多路径多内网目标、UDP 边界、TCP 半关闭；控制及工作中继使用各自专用端口；HTTP 双流单列验收 |
| U27 | U | 加密链路与完整证书生命周期 | security / pki；证书中心 | P1-P6 | 控制 / 中继 TLS 1.3+强制 mTLS、可信 CSR 注册与自动短期签发 / 密钥轮换、SAN / 用途、签发幂等与原子身份代次、P2P 身份 / 授权租约、续期、吊销清理、CA 轮换、热更新、单端口 WSS 与无明文降级 |
| U28 | U | 自动与 Web 手动轮换 | security / rotation；证书 / 凭据中心 | P1/P2/P6 | 定时与点击同一状态机、资源代次、重复 / 冲突、真实进度、取消 / 重试、撤旧和外部能力限制 |

端口 / 业务组合以 [协议规范](06-ports-and-transports.md) 为准；通知为用户追加能力，见 [通知设计](07-notifications.md)，不归因为上游已有功能。


## 7. 字段级与行为级完成记录

实施时，每个条目附以下记录：

| 字段 | 要求 |
| --- | --- |
| 基线引用 | 仓库、提交、文件、符号 / 字段 |
| Rust 实现 | crate、入口、配置 schema 与错误码 |
| Web 管理 | 对应页面、表单、权限与实际状态 |
| 行为差异 | 默认值、增强安全策略、平台限制、迁移规则 |
| 组合覆盖 | 代理类型 × 传输 × 认证 × 压缩 / 加密 |
| 验收证据 | 集成场景记录、日志摘要、压测条件 |
| 验收状态 | 记录原生客户端与服务端的实际结果 |

支持矩阵应明确不成立的组合：例如 HTTPS 透传不能修改明文 HTTP 头；UDP 数据报与 TCP 字节流不是同一语义；操作系统不支持 TUN 时不能假装启动成功。

“完整实现”不要求复制上游错误、未实现 TODO 或不安全默认值，但每项行为变化必须说明。不得把未完成能力改名为“增强功能”后从最终验收中移除。

当前验证范围如下。容器验收使用 Linux amd64 的自有服务端与客户端。

| 条目 | 已验证范围 | 待对齐范围 |
| --- | --- | --- |
| F14、F15 | 公网 HTTP、HTTPS 终止、HTTPS 透传和 TCPMUX 按成员健康和在线状态轮询，建连失败时切换成员。原生 TCP 支持八个同账号目标，三库验证了轮询、建连回退、端口授权撤回和重启恢复。 | 原生 TCP 主动健康探测、UDP 负载组和组密钥自注册 |
| F16 | 原生 TCP、公网 HTTPS 透传及 TCPMUX 支持 PROXY v1/v2，地址取自网关实际接收的套接字。IPv4 和 IPv6 已复验。 | 其余适用入口的协议头转发 |
| N09 | 公网和原生入口按真实来源、协议与监听端口执行 IPv4 / IPv6 规则。优先级、命中预览、停用整组和撤销旧连接已验证。 | 操作系统防火墙的规则编排 |
| N10 | 原生 TCP、UDP 和 WSS 支持映射双向聚合及逐连接限速。逐连接限速按方向继承实际提供端默认值，支持热更新。三库容器复验覆盖 TCP 等待、UDP 整包丢弃、重启恢复和映射覆盖优先级。 | XTCP 直连限速 |
| F12、F13 | 双侧 NAT 环境验证 XTCP 直连、失败后经同映射中继、恢复直连及路径计数。可以指定独立 STCP 备用路径，已复验限时切换、备用密钥校验和迟到协商。 | 外部 STUN、辅助候选和独立 P2P 签发 CA |
| F17 | 独立 SSH 网关支持标准 OpenSSH，以 Ed25519 公钥分配固定 TCP 监听。已复验主机密钥、越权拒绝、半关闭、并发转发，以及热更新时按公钥或端口撤销存量连接。 | 平台账号联动、控制台配置和其他反向代理类型 |
| P05 | 普通 HTTP/1.1 正向代理和 CONNECT 均使用 Basic 认证与固定目标白名单。已验证持久连接、流式消息、逐跳头清理、预读数据和半关闭。 | 使用代表性并发量进行性能验收 |
| P06 | SOCKS5 TCP CONNECT 支持认证及域名、IPv4、IPv6。固定目标白名单及 BIND、UDP ASSOCIATE 的拒绝行为已复验。 | 使用代表性并发量进行性能验收 |
| P07 | 静态文件支持条件请求、单段和多段 Range、gzip、索引与可选目录列表，已复验认证和发布目录隔离。 | macOS 实际转发 |
| P12、P13、P14 | 登录、控制心跳和工作连接支持各自的顺序准入链。已验证 WSS、QUIC、KCP 工作连接被拒绝不会拨号目标，已有转发继续工作。心跳拒绝会结束对应控制会话，所有拒绝原因写入审计。 | 映射注册、关闭、内容修改和用户连接钩子 |
| T11 | 已验证 WSS、QUIC、KCP 自定义 DNS 与源 IP，WSS 经 HTTP CONNECT 和 SOCKS5 上行代理，保留原目标 TLS 校验。已验证按需继承进程代理、显式配置优先及 `NO_PROXY` 匹配。 | 系统代理自动发现、NTLM 和 UDP 工作中继代理 |
| T14、T18 | 回环管理 API 和 CLI 支持查询状态、重载和停机。访问者可持久化增删改及启停。提供端可在主配置授权的范围内持久化目标许可，撤回后拒绝新连接。已验证写盘回滚和重启恢复。 | 提供端自主发布实际映射、显式所有权转移和完整 SDK 操作 |
| T15 | 两端支持文件日志。服务端支持独立 Prometheus 入口、专用 Bearer 口令和 TLS，已验证真实转发指标及停机。 | 代表性持续负载下的抓取开销 |
| N05、N06 | 端口池支持在服务端组合筛选和分页，控制台可以跨页选择。已验证权限、双协议占用和批量操作回滚。 | 批量并发变更与代表性大端口池性能 |
| N07 | 八类内置协议展示服务端实际入口状态。管理员可配置展示标签，三库复验覆盖权限、Unicode、审计和重启恢复。 | |
| N12、N13 | 历史流量支持账号及设备维度的游标分页、租户隔离和 CSV 导出。三库验证了 5,003 条完整导出、同桶稳定排序、64 位字节量、取消下载及后续批次失败时中止下载。 | 凭据历史维度的全场景核对和后台导出任务 |
| U14 | 有界采样按设备分批，同时提交设备和账号汇总。可启用日志保存未确认批次。三库已验证首批提交、后续批次写入失败、强杀重放、目录独占、校验失败和确认水位去重。 | 跨实例日志迁移、真实磁盘满告警和最近采样窗口恢复 |
| U28 | 独立 WSS、KCP、QUIC 工作流验证通信口令热轮换、限时兼容旧口令和管理员只读状态。 | 自动生成与分发通信口令 |
