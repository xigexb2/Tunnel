# 功能对齐与扩展验收矩阵

## 1. 使用规则

功能基线为 [FRP a2c975e](https://github.com/fatedier/frp/tree/a2c975efb5e55102068065d61cfc17ffe34e939d) 和 [中微子代理 612fad1](https://github.com/dromara/neutrino-proxy/tree/612fad1f86f93198cf5c9d2759c99b9d5c12d4eb)。P0 至 P6 与总体方案的交付阶段对应。表格在 `6c0cfb4` 的历史盘点上按 2.0 实施与复验结果逐项更新。 [验收记录](verification.md) · [运行指南](12-running.md)

F 表示 FRP，N 表示中微子，U 表示融合平台新增的机制。来源路径相对于对应上游仓库。业务等价以相同输入、结果、授权边界和失败行为验收。字段、接口、默认值和组合以本项目约定为准。FRP 和中微子客户端互通、旧协议、旧配置、旧 API 与旧插件接口兼容在范围外。

| 状态列 | 判定依据 |
| --- | --- |
| 设计完成 | 已有可供实施的功能目标、约束和验收条件。 |
| 已实现 | 核对当前源码与可进入的 CLI、API 或管理页。`是` 表示条目可用，`部分` 表示仍有功能差距，`待实现` 表示未找到对应可用入口。 |
| 已复验 | 依据可追溯的运行记录。`是` 表示覆盖整条功能，`部分` 表示只覆盖所列场景，`待补证` 表示当前未找到运行证据，`待复验` 表示新验收场景待执行。 |

编译和前端构建结果记入验收记录，功能项的复验状态依据对应业务场景的实测结果。

## 2. 代理与接入能力

| ID | 来源 | 功能 | 当前代码入口与边界 | 阶段 | 必须验证 | 设计完成 | 已实现 | 已复验 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| F01 | F/N | TCP 多映射 | [TCP 原生入口](../crates/tunnel-gateway/src/native/tcp.rs) | P1 | 多目标、多端口、半关闭、大文件、拨号失败 | 是 | 是 | 部分 |
| F02 | F/N | UDP 多映射 | [UDP 原生入口](../crates/tunnel-gateway/src/native/udp.rs) | P2 | 数据报边界、来源隔离、TTL、响应次数与超时 | 是 | 是 | 部分 |
| F03 | F/N | HTTP 域名 / 子域名 | [公网 HTTP 入口](../crates/tunnel-gateway/src/public_ingress/http.rs) | P2 | Host 规范化、重复域名、路由优先级 | 是 | 是 | 部分 |
| F04 | F | HTTP 路径 / 用户路由 | [公网 HTTP 入口](../crates/tunnel-gateway/src/public_ingress/http.rs) | P2 | 基本认证、路径规则、按 HTTP 用户路由及冲突优先级 | 是 | 是 | 部分 |
| F05 | F | HTTP 头与 Host 改写 | [公网 HTTP 入口](../crates/tunnel-gateway/src/public_ingress/http.rs) | P2 | 请求 / 响应头、跳跃头、长连接多请求 | 是 | 是 | 部分 |
| F06 | F/N | HTTPS 透传 / SNI | [HTTPS 入口](../crates/tunnel-gateway/src/public_ingress/https.rs) | P2 | 分片 ClientHello、无 SNI、非法报文 | 是 | 是 | 部分 |
| F07 | F/N | TLS 终止与强制 HTTPS | [HTTPS 入口](../crates/tunnel-gateway/src/public_ingress/https.rs) | P2/P4 | 证书信任、轮换、域名策略与 HTTP 转换 | 是 | 是 | 部分 |
| F08 | F | WebSocket / 流式业务 | [公网 HTTP 入口](../crates/tunnel-gateway/src/public_ingress/http.rs) | P2 | 升级、长响应、背压、断线 | 是 | 是 | 部分 |
| F09 | F | TCPMUX HTTP CONNECT | [CONNECT 入口](../crates/tunnel-gateway/src/public_ingress/tcpmux.rs) | P2 | 认证、分流、透传、头大小限制 | 是 | 是 | 部分 |
| F10 | F | STCP provider / visitor | [私有访问入口](../crates/tunnel-gateway/src/private_access.rs) | P3 | 私有访问、允许用户、密钥、未授权拒绝 | 是 | 是 | 部分 |
| F11 | F | SUDP provider / visitor | [私有访问入口](../crates/tunnel-gateway/src/private_access.rs) | P3 | UDP 私有访问、会话隔离、编码差异 | 是 | 是 | 部分 |
| F12 | F/U | server 辅助 NAT 探测 / 打洞 | [XTCP 协商与回退](../crates/tunnel-gateway/src/p2p.rs)。支持网关探测、可选 STUN 和辅助候选。部署根下的中间 CA 为授权访问签发短期叶证书。 | P4 | server 信令、授权候选、辅助地址策略、失败原因 | 是 | 是 | 部分 |
| F13 | F/U | XTCP 保活 / 自动 server 中继回退 | [XTCP 协商与回退](../crates/tunnel-gateway/src/p2p.rs)。支持同一托管授权下的 QUIC 会话复用、主动预热、保活、有界退避重建和独立 STCP 备用路径。 | P4 | 预热、打洞超时自动中继、迟到成功去重、断流后新连接回退、重试间隔 | 是 | 是 | 部分 |
| F14 | F | 负载均衡组 | [原生 TCP / UDP 负载组](../crates/tunnel-gateway/src/native/backends.rs)和[公网路由](../crates/tunnel-gateway/src/public_ingress.rs)都由管理台配置成员 | P3 | 管理台成员变更、目标分配与失效 | 是 | 是 | 部分 |
| F15 | F | TCP / HTTP 健康检查 | [原生 TCP 主动探测](../crates/tunnel-gateway/src/native/health.rs)及[公网主动探测](../crates/tunnel-gateway/src/public_ingress/health.rs) | P3 | 公网路由的超时、失败阈值、间隔、路径与请求头 | 是 | 是 | 部分 |
| F16 | F | PROXY protocol v1 / v2 | [PROXY 头编码](../crates/tunnel-protocol/src/proxy_protocol.rs)。支持显式可信上游入站 PROXY v1/v2、原生 UDP 出站 v2 以及适用 TCP 入口出站 v1/v2。 | P3 | 目标收到正确来源，非可信上游拒绝 | 是 | 是 | 部分 |
| F17 | F | SSH 反向隧道网关 | [独立 SSH 网关](../apps/server/src/ssh_gateway.rs)和[平台 SSH 授权](../apps/server/src/ssh_gateway/managed.rs)，支持账号、公钥、固定 TCP 端口授权与存量撤权 | P4 | 标准 SSH 客户端、公钥、主机密钥、资源归属 | 是 | 是 | 部分 |
| F18 | F | 虚拟网络 provider / visitor | [虚拟网络运行指南](virtual-network.md)。两端通过 TUN 和 STCP 建立双栈主机路由 | P4 | Linux / macOS 路由、接口、权限、清理 | 是 | 是 | 部分 |

来源：F 的 `pkg/config/v1/proxy.go`、`visitor.go`、`server.go`、`pkg/nathole/`、`pkg/ssh/`、`pkg/vnet/`；N 的 PortMappingService、VisitorChannelService 与 DomainService。

## 3. 传输、连接、认证与配置

| ID | 来源 | 功能 | 当前代码入口与边界 | 阶段 | 必须验证 | 设计完成 | 已实现 | 已复验 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T01 | F/N | TCP / TLS 自身通信及业务中继 | [TCP/TLS 设备控制](../crates/tunnel-gateway/src/connections/native_control.rs)和[TCP/TLS 工作中继](../crates/tunnel-gateway/src/stream_relay.rs)均使用原生长度帧 | P1 | 证书、握手超时、双向认证、断线 | 是 | 是 | 部分 |
| T02 | F | QUIC 业务中继 | [QUIC／KCP 工作中继](../crates/tunnel-gateway/src/datagram_relay.rs) | P3 | 流隔离、并发流数、保活、idle timeout | 是 | 是 | 部分 |
| T03 | F | KCP 业务中继 | [QUIC／KCP 工作中继](../crates/tunnel-gateway/src/datagram_relay.rs) | P3 | 丢包、乱序、会话隔离、清理与资源限制 | 是 | 是 | 部分 |
| T04 | F | WebSocket / WSS 接入与业务中继 | [WSS](../crates/tunnel-transport/src/client_websocket.rs)与[控制 WS 内层 TLS](../crates/tunnel-gateway/src/connections/native_control.rs)。工作中继支持同类承载 | P2/P3 | 反代环境、分帧、背压、TLS | 是 | 是 | 部分 |
| T05 | F | 按角色隔离的流复用 | [工作流与传输参数](../crates/tunnel-transport/src/relay_transport.rs)。QUIC 工作流使用原生复用，其余四类工作中继支持在认证承载上启用 Yamux | P3 | 流级窗口、慢流、并发限制、断连影响 | 是 | 是 | 是 |
| T06 | F/N | 工作连接池 | [提供端工作连接池](../crates/tunnel-client-runtime/src/relay_pool.rs)。支持预热、空闲回收和耗尽后拨号 | P1/P3 | 借还、耗尽、空闲过期、补充与上限 | 是 | 是 | 是 |
| T07 | F/N | 心跳 / 重连 / 在线状态 | 客户端在认证握手中声明主动心跳间隔，默认 10 秒，由服务端按声明计时。连续缺 6 次为一个周期，连续两个周期确认离线。 [客户端会话循环](../crates/tunnel-client-runtime/src/lib.rs) · [运行指南](12-running.md#独立入口与中继传输) | P1 | 两周期离线、短断重连、稳定恢复、退避、重复设备、旧会话清理 | 是 | 是 | 部分 |
| T08 | F | 业务压缩与加密选项 | [工作中继特性](../crates/tunnel-transport/src/relay_transport/features.rs)。五类工作中继强制 TLS，支持逐映射继承、启用或关闭有界 Deflate | P3/P5 | 自有压缩协商、解压边界、传输加密层次与非法组合 | 是 | 是 | 部分 |
| T09 | F | 通信口令与凭据来源 | [WSS 与通信口令](../crates/tunnel-transport/src/lib.rs) | P3 | 口令加载、控制与工作连接的校验范围、错误处理和轮换 | 是 | 是 | 部分 |
| T10 | F | OIDC 客户端 / 服务端 | [设备 OIDC](runtime-reference.md#设备-oidc-认证)。设备身份绑定、RS256/ES256、公钥集合和 HTTPS 客户端凭据 | P3 | issuer、audience、expiry、凭据和 CA | 是 | 是 | 是 |
| T11 | F | DNS、上行代理、本地源 IP | [客户端拨号器](../crates/tunnel-transport/src/dialer.rs) | P3 | 目标解析、自定义 DNS、代理 URL、地址族 | 是 | 是 | 部分 |
| T12 | F | 连接池与传输细项 | [工作流与传输参数](../crates/tunnel-transport/src/relay_transport.rs)。支持有界连接池和拨号预算、专用握手、票据期限以及各中继的保活和包长参数。 | P3 | keepalive、timeout、包长、pool、TLS 字段 | 是 | 是 | 部分 |
| T13 | F | 服务端和客户端启动配置 | 当工作目录有 `server.yml` 或 `client.yml` 时，相关程序读取对应默认文件。支持 YAML 环境变量与默认值、显式 TOML 和客户端 `includes`。 [启动配置](12-running.md#服务端和客户端启动配置) · [专项复验](verification.md#启动配置主动心跳与告警复验) | P1/P5 | 两端默认文件、显式 TOML、相对路径、参数优先级、离线核验、重复与未知字段、循环引用与脱敏 | 是 | 是 | 是 |
| T14 | F | 访问者与映射配置 | [Web 管理入口](../crates/tunnel-management/src/lib.rs)。映射和监听由管理台保存，访问端经认证控制会话应用短期配置，变更及下线会收回监听。 | P3 | 发布、重载、启停、权限与恢复 | 是 | 是 | 部分 |
| T15 | F/U | 日志、独立 metrics 与诊断 | [独立指标入口](../apps/server/src/metrics.rs)及[设备日志](12-running.md#配置履历与客户端日志)。管理台支持授权范围内实时跟随、历史和导出。 | P1/P6 | 级别、输出、保留、认证、端口隔离 | 是 | 是 | 是 |
| T16 | F | Feature gates、metadata、annotations | 设备认证上线时上报版本、系统、架构、可取得的主机名、控制能力和主动心跳间隔。 [设备能力声明](runtime-reference.md#设备能力声明) · [运行指南](12-running.md#独立入口与中继传输) | P3 | 能力声明、未知 gate、公开元数据、在线状态与权限 | 是 | 是 | 部分 |
| T17 | F | 端口范围与每客户端端口上限 | [原生端口分配](../crates/tunnel-gateway/src/native/port.rs) | P2 | 申请、冲突、释放、额度和双栈 | 是 | 是 | 部分 |
| T18 | F | CLI / SDK 运维入口 | [原生 CLI](../apps/client/src/main.rs)。支持本机运行、报名、校验、状态、重载和停机。Rust 自动化使用同一 [运维接口](../crates/tunnel-client-runtime/src/operations.rs) | P3/P5 | 启停、校验、状态、重载、自动化接入 | 是 | 是 | 是 |
| T19 | U | 公网 HTTP/1.1、HTTP/2、HTTP/3 和 WS/WSS | [公网运行指南](12-running.md#httphttps-和-tcpmux-公共入口)。各 HTTP 版本共用路由，WS/WSS 通过 HTTP/1.1 Upgrade。 | P3 | 实际协商与转发、HTTP/3 证书热更新、撤销存量流 | 是 | 是 | 是 |

来源：`pkg/config/v1/client.go`、`server.go`、`common.go`、`store.go`、`client/http/controller.go`、`pkg/auth/`、`pkg/sdk/`、`cmd/`。

日志与诊断以原生客户端和服务端的可观测性为准。

## 4. 客户端与服务端插件

| ID | 来源 | 功能 | 当前代码入口与边界 | 阶段 | 必须验证 | 设计完成 | 已实现 | 已复验 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P01 | F | http2http | [反向代理插件](../crates/tunnel-client-runtime/src/plugins/reverse_http.rs) | P4 | 固定内网上游、Header / Host 设置、流式转发、目标故障 | 是 | 是 | 部分 |
| P02 | F | http2https | [反向代理插件](../crates/tunnel-client-runtime/src/plugins/reverse_http.rs) | P4 | 固定内网上游、显式 CA、证书名称与 SNI、Header | 是 | 是 | 部分 |
| P03 | F | https2http | [反向代理插件](../crates/tunnel-client-runtime/src/plugins/reverse_http.rs) | P4 | 回环 TLS 1.3 终止、HTTP/1.1 转发、监听证书 | 是 | 是 | 部分 |
| P04 | F | https2https | [反向代理插件](../crates/tunnel-client-runtime/src/plugins/reverse_http.rs) | P4 | 回环 TLS 1.3 终止、上游 SNI 与证书校验、超时 | 是 | 是 | 部分 |
| P05 | F | http_proxy | [HTTP 正向代理](../crates/tunnel-client-runtime/src/plugins/http_proxy.rs) | P4 | CONNECT、认证、目标授权 | 是 | 是 | 部分 |
| P06 | F | socks5 | [SOCKS5 插件](../crates/tunnel-client-runtime/src/plugins/socks5.rs)。固定目标 CONNECT，支持按需启用受限 BIND 和 UDP ASSOCIATE | P4 | 认证、地址类型、支持的命令与 UDP 行为 | 是 | 是 | 部分 |
| P07 | F | static_file | [静态文件插件](../crates/tunnel-client-runtime/src/plugins/static_file.rs) | P4 | 目录、权限、路径穿越、符号链接 | 是 | 是 | 部分 |
| P08 | F | unix_domain_socket | [Unix Socket 插件](../crates/tunnel-client-runtime/src/plugins/unix_domain_socket.rs) | P4 | Linux / macOS 本地路径、半关闭与权限，Windows 明确拒绝 | 是 | 是 | 部分 |
| P09 | F | tls2raw | [TLS 转 TCP 插件](../crates/tunnel-client-runtime/src/plugins/tls_raw.rs) | P4 | 回环 TLS 1.3、固定私网上游、双向半关闭、握手失败不拨号 | 是 | 是 | 部分 |
| P10 | F | virtual_net 客户端插件 | [虚拟网络提供端](virtual-network.md)。使用本机 TUN 和 STCP 目标 | P4 | 地址、接口、路由和资源清理 | 是 | 是 | 部分 |
| P11 | F | virtual_net visitor 插件 | [虚拟网络访问端](virtual-network.md)。按已授权地址安装单主机路由 | P4 | destinationIP、授权与返回路径 | 是 | 是 | 部分 |
| P12 | F | 服务端 Login / NewProxy 钩子 | [服务端准入链](../apps/server/src/run/hooks.rs) | P4 | 拒绝、修改内容、顺序、超时 | 是 | 是 | 是 |
| P13 | F | CloseProxy / Ping 钩子 | [服务端准入链](../apps/server/src/run/hooks.rs) | P4 | 清理、认证更新、失败策略 | 是 | 是 | 是 |
| P14 | F | NewWorkConn / NewUserConn 钩子 | [服务端准入链](../apps/server/src/run/hooks.rs) | P4 | 接入拒绝、错误隔离与审计 | 是 | 是 | 是 |

来源：`pkg/config/v1/proxy_plugin.go`、`visitor_plugin.go`、`pkg/plugin/client/`、`pkg/plugin/server/`。插件按实际业务操作、授权条件和失败行为验收，接口与配置采用本项目定义。

## 5. 中微子管理与控制台

| ID | 来源 | 功能 | 当前代码入口与边界 | 阶段 | 必须验证 | 设计完成 | 已实现 | 已复验 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| N01 | N | 登录、退出、密码、会话 | [控制台账号与登录审计](../crates/tunnel-management/src/accounts.rs)。账号支持禁用、恢复、角色变更和重置密码，旧会话按授权版本失效。 | P1/P2 | 禁用、过期、限速、脱敏与审计 | 是 | 是 | 部分 |
| N02 | N | 用户管理与归属 | [平台角色](../crates/tunnel-authorization/src/lib.rs)。支持管理员、运维人员、操作员、只读审计员。个人空间沿用账号归属，团队空间独立校验项目角色。 | P2 | 四类账号数据与权限边界、停用、降权及跨项目组合 | 是 | 是 | 部分 |
| N03 | N | License 管理 | [设备轮换与吊销入口](../crates/tunnel-management/src/device_rotation.rs)。设备可暂停和恢复，凭据吊销和设备接入状态分别管理。 | P1/P2 | 创建、轮换、启停、吊销、历史关联 | 是 | 是 | 部分 |
| N04 | N | 端口映射 CRUD / 启停 | [平台映射入口](../crates/tunnel-management/src/mappings.rs) | P1/P2 | 页面保存到真实生效、失败反馈 | 是 | 是 | 部分 |
| N05 | N | 端口池 | [端口资源](../crates/tunnel-storage/src/resources/ports.rs) | P2 | 可分配、禁用联动、占用与批量 | 是 | 是 | 部分 |
| N06 | N | 端口组 | [端口资源](../crates/tunnel-storage/src/resources/ports.rs) | P2 | 分组授权、变更与关联 | 是 | 是 | 部分 |
| N07 | N | 协议管理 | [协议目录](../crates/tunnel-management/src/protocol_catalog.rs) | P2 | 支持类型、展示、自定义标签，不伪装任意协议解析能力 | 是 | 是 | 是 |
| N08 | N | 域名 / 子域名 / HTTPS 策略 | [域名与公网路由](../crates/tunnel-management/src/public_ingress.rs) | P2 | 归属、唯一、禁用、强制 HTTPS | 是 | 是 | 部分 |
| N09 | N | 安全组与规则 | [安全组策略](../crates/tunnel-storage/src/resources/security.rs) | P2 | IPv4 / IPv6 白名单和黑名单、协议、入口端口、默认动作、命中预览和存量撤权 | 是 | 是 | 是 |
| N10 | N | 上下行限速 | [映射与凭据限速 API](../crates/tunnel-management/src/bandwidth.rs)。设备默认值可继承，支持新版 XTCP 提供端执行直连带宽策略。 | P2 | 单连接与聚合、热更新、继承规则 | 是 | 是 | 部分 |
| N11 | N | 首页指标与图表 | [状态与统计 API](../crates/tunnel-management/src/lib.rs)。管理台显示在线、连接、异常和中继速率图表。 | P1/P2 | 在线、连接、流量、异常、延迟提示 | 是 | 是 | 是 |
| N12 | N | 用户流量报表 / 月报 | [历史流量与导出入口](../crates/tunnel-management/src/operation_history/api/traffic.rs) | P2 | 时间、用户权限、汇总与导出 | 是 | 是 | 部分 |
| N13 | N | License 流量报表 / 月报 | [历史流量与导出入口](../crates/tunnel-management/src/operation_history/api/traffic.rs)，支持按凭据代次查询、分页和后台 CSV 导出 | P2 | 凭据轮换后历史可追踪，不重复累计 | 是 | 是 | 部分 |
| N14 | N | 分钟 / 小时 / 日 / 月聚合 | [聚合与报表](../crates/tunnel-storage/src/history/report.rs) | P2 | 幂等、迟到、失败恢复、时区 | 是 | 是 | 部分 |
| N15 | N | 定时任务管理 | [任务调度与清理](../crates/tunnel-management/src/operation_history.rs) | P2 | Quartz 秒 / 问号、时区 / DST、白名单、手动执行、停用、互斥与补偿 | 是 | 是 | 部分 |
| N16 | N | 任务执行日志 | [运维记录 API](../crates/tunnel-management/src/operation_history/api.rs) | P2 | 状态、耗时、重试与错误详情 | 是 | 是 | 部分 |
| N17 | N | 登录记录 | [控制台账号与登录审计](../crates/tunnel-management/src/accounts.rs) | P2 | 成败、来源、权限与保留期 | 是 | 是 | 部分 |
| N18 | N | 客户端连接记录 | [运维记录 API](../crates/tunnel-management/src/operation_history/api.rs) | P2 | 连接 / 断开、代次、原因与版本 | 是 | 是 | 部分 |
| N19 | N | 历史数据清理 | [任务调度与清理](../crates/tunnel-management/src/operation_history.rs) | P2 | 分批、汇总水位、资源删除后报表 | 是 | 是 | 是 |
| N20 | N | 管理前端完整重建 | [管理台入口](../web/console/src/App.vue)与 [OpenAPI](../crates/tunnel-management/src/openapi.rs)。业务接口按方法核对，核心 TypeScript 类型由服务端定义生成。 | P1-P6 | Vue3 / AntDV / VXE、业务接口合约、权限与主要流程 | 是 | 是 | 部分 |

来源：服务端 controller、service、job、dal/entity；前端 router、views/proxy、views/system、views/report、views/log。

参考仓库 `_client_plus/neutrino-proxy-client-android` 在本次可见文件清单中没有实际文件，不能据空目录宣称存在可复刻 Android App。已确认的核心 client 支持以实际源码和发布目标为准；移动端安装包若需另行交付，应有实际源代码 / 产品范围，不以空目录补造功能。

## 6. 融合、数据库与发布

| ID | 来源 | 功能 | 当前代码入口与边界 | 阶段 | 必须验证 | 设计完成 | 已实现 | 已复验 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| U01 | U | 期望 / 实际配置版本 | [映射生效流程](../crates/tunnel-management/src/mappings/lifecycle.rs)与[历史回滚](../crates/tunnel-management/src/mappings/rollback.rs)。已应用版本可回滚为新版本，TCP 和 STCP 停用支持限时排空。 | P1 | 两阶段生效、重放、旧版在途和存量、迟到回执、预留监听、崩溃恢复、回滚和停用 | 是 | 是 | 部分 |
| U02 | U | 客户端能力协商 | [设备公开配置](runtime-reference.md#设备能力声明)、兼容代次与已启用能力的在线 API，逐映射中继和压缩交集在保存和运行时检查 | P1/P3 | 不支持配置拒绝，禁止静默降级 | 是 | 是 | 部分 |
| U03 | U | 平台业务配置下发 | [映射版本管理](../crates/tunnel-management/src/mappings/lifecycle.rs)。平台统一下发映射、访问者监听、插件和虚拟网络配置。设备以身份和入口启动；旧端业务发布和本地访问均被拒绝。 | P1/P5 | 正式认证、租户隔离、离线重连、撤销与存量排空 | 是 | 是 | 部分 |
| U04 | U | 64 位实时统计与批次去重 | [64 位流量采样](../crates/tunnel-session/src/history/flow.rs)。访问端与提供端均可重连补报已落盘样本。提供端样本单独核对，部分水位保留未结算状态，访问端字节只归集一次。 | P1/P2/P4 | 长连接、2GiB+、重放水位、JS 大整数；直连报告与中继计量分离 | 是 | 部分 | 部分 |
| U05 | U | 流量总配额 | [持久化映射配额](../crates/tunnel-storage/src/mappings/route_quota.rs)。双向预留，受限 XTCP 使用中继 | P3/P6 | 持久化预留、重启不重发额度；中心硬配额强制中继 | 是 | 是 | 部分 |
| U06 | U | SQLite 默认 WAL | [SQLite 初始化](../crates/tunnel-storage-sqlite/src/lib.rs)与[双写队列](../crates/tunnel-storage/src/write_queue.rs)。管理和流量各自限量等待，两类同时积压时交替放行。 | P1 | 短事务、锁等待、队列公平与饱和、checkpoint、备份 | 是 | 是 | 部分 |
| U07 | U | PostgreSQL 支持 | 业务读写、升级、备份恢复和跨库迁移使用 PostgreSQL 专用 SQLx 连接与事务，网关选举和业务连接分别准入。[PostgreSQL 初始化](../crates/tunnel-storage-postgres/src/lib.rs) · [验收记录](verification.md#三库原生仓储与接管复验) | P2 | 同场景、迁移、锁、重试、备份恢复 | 是 | 是 | 是 |
| U08 | U | MySQL 支持 | 业务读写、升级、备份恢复和跨库迁移使用 MySQL 专用 SQLx 连接与事务，按已声明的数据类型读取二进制排序规则的文本列。[MySQL 初始化](../crates/tunnel-storage-mysql/src/lib.rs) · [验收记录](verification.md#三库原生仓储与接管复验) | P2 | InnoDB、方言、排序规则、死锁、DDL 恢复 | 是 | 是 | 是 |
| U09 | U | 跨库迁移 | [跨库迁移入口](../apps/server/src/transfer.rs)。兼容三库六种迁移方向 | P5/P6 | 停新流、排空、最后统计、写入冻结、资源 ID、失败回退 | 是 | 是 | 是 |
| U14 | U | 可靠统计日志 | [流量恢复日志](../crates/tunnel-management/src/operation_history/journal.rs) | P6 | 磁盘满、损坏、重放、去重、水位 | 是 | 是 | 是 |
| U15 | U | server / client 制品 | [原生 CLI](../apps/client/src/main.rs) | P6 | Rust 独立运行，无 Go / Java 核心依赖 | 是 | 是 | 部分 |
| U16 | U | 两个 Docker 镜像 | AMD64 已验证服务端、客户端镜像运行及 Compose 重建。ARM64 在成都 3 实机验证了两个 scratch 镜像及 Compose 重建。GitHub Actions 实跑移出本批验收。[镜像构建目标](../deploy/Dockerfile) · [验收记录](verification.md) | P6 | xigexb-tunnels / xigexb-tunnelc 在 amd64/arm64 上运行，Compose 重建后保留持久化数据 | 是 | 是 | 是 |
| U17 | U | 完整诊断与恢复 | [运维诊断与指标](../apps/server/src/metrics.rs)。分开报告原生入口监听、宿主端口发布声明和主动拨号结果，SQLite WAL 检查点及持续积压已接入指标。 | P6 | 端口发布、证书、资源泄漏、备份恢复 | 是 | 部分 | 部分 |
| U18 | U | 独立角色与完整中继 / Web 入口复用 | [独立与共端口设备入口](06-ports-and-transports.md#5-默认独立监听与受限部署)。五种独立中继、按 Host 和路径的 WSS、WS 内层 TLS、HTTPS 双流 | P1/P3/P4 | 默认角色分端口；Web 80/443 显式路径复用；五种中继传输、异构两端、授权与自动回退 | 是 | 是 | 部分 |
| U19 | F/U | 逐映射业务与中继传输配置 | [管理台入口](../web/console/src/App.vue)。映射和公网路由可选择五种工作中继，留空继承提供端默认值。网关检查提供端能力并将工作票据绑定实际使用的协议 | P1-P4 | 八类业务、五种传输、继承来源、能力交集、配置生效与旧连接排空 | 是 | 是 | 部分 |
| U20 | U | 钉钉通知 | 隔离实例已完成正式群机器人投递。 [机器人消息适配](../crates/tunnel-notifications/src/http_sender/payload.rs) · [验收记录](verification.md#2026-年-12-月成都公网复验) | P2 | 机器人密钥、签名 / 关键词策略、业务码、限频与测试 | 是 | 是 | 部分 |
| U21 | U | 企业微信通知 | [机器人消息适配](../crates/tunnel-notifications/src/http_sender/payload.rs) | P2 | 按确认范围验收代码支持，已有受控接收端记录 | 是 | 是 | 是 |
| U22 | U | 飞书通知 | [机器人消息适配](../crates/tunnel-notifications/src/http_sender/payload.rs) | P2 | 按确认范围验收代码支持，已有受控接收端记录 | 是 | 是 | 是 |
| U23 | U | 通用 Webhook 通知 | [Webhook 发送](../crates/tunnel-notifications/src/http_sender.rs) | P2 | JSON、可选 HMAC、自定义受控头、幂等键、SSRF 与重定向 | 是 | 是 | 部分 |
| U24 | U | SMTP 邮件通知 | 成都 2 隔离实例以 465 隐式 TLS 完成认证，SMTP 服务端接受测试邮件。 [SMTP 发送](../crates/tunnel-notifications/src/email.rs) · [验收记录](verification.md#2026-年-12-月成都公网复验) | P2 | TLS / STARTTLS、认证、收件人授权、部分拒收与退信边界 | 是 | 是 | 部分 |
| U25 | U | 告警规则与可靠投递 | 客户端离线、中继总流量和速率、Linux CPU、内存和数据盘支持配置规则。故障和恢复按规则绑定的渠道投递，支持持久限频、旧任务抑制、有界重试和断库恢复审计。 [规则与采样](07-notifications.md#网关运维规则) · [专项复验](verification.md#启动配置主动心跳与告警复验) | P2/P6 | 触发与恢复等待、短断、持续故障去重、静默、频控、租约、人工重发与跨租户隔离 | 是 | 部分 | 部分 |
| U26 | U | 专用业务端口 URL 路径穿透 TCP / UDP | [设备业务入口](06-ports-and-transports.md#4-数据封装与-http-模式)。专用和共端口支持 WSS、WS 内层双向 TLS，以及 HTTP/1.1 和 HTTP/2 承载。 | P2/P3 | 多路径多内网目标、UDP 边界、TCP 半关闭、专用和共端口 | 是 | 是 | 是 |
| U27 | U | 加密链路与完整证书生命周期 | [PKI 与信任目录](../crates/tunnel-pki/src/lib.rs)。支持部署根导入、设备 mTLS、XTCP 短期证书和独立签名租约、托管中间 CA 实际切换。 | P1-P6 | 控制 / 中继 TLS 1.3+强制 mTLS、可信 CSR 注册与自动短期签发 / 密钥轮换、SAN / 用途、签发幂等与原子身份代次、P2P 身份 / 授权租约、续期、吊销清理、CA 轮换、热更新、单端口 WSS 与无明文降级 | 是 | 部分 | 部分 |
| U28 | U | 自动与 Web 手动轮换 | [统一轮换操作](../crates/tunnel-management/src/gateway_rotation/operations.rs)。设备、网关和托管中间 CA 支持定时和页面操作。公网证书支持自动与手动加载签发方发布的材料。材料请求跨重启幂等。 | P1/P2/P6 | 定时与点击同一状态机、资源代次、重复 / 冲突、真实进度、取消 / 重试、撤旧和外部能力限制 | 是 | 部分 | 部分 |
| U29 | U | 最小部署与自动初始化 | [首次部署引导](../apps/server/src/run/bootstrap.rs)和[单机 Compose](../deploy/compose.yaml)。导入部署方根与中间 CA，按需导入独立报名根。自动创建网关叶身份、通信口令和通知密钥。 | P1/P6 | 三库空库、缺根拒绝、初始密码、自动创建系统数据、幂等续跑、原数据卷升级、网页登录 | 是 | 是 | 部分 |
| U30 | U | 内置逐级升级与禁止降级 | [内置版本检查与迁移](../crates/tunnel-storage/src/upgrade.rs)。支持历史无版本库导入、迁移台账及运行锁。SQLite 原生备份带恢复围栏。受控恢复命令可预检备份恢复点的绑定和安全材料、废止旧凭据、重新核验设备和分阶段恢复 | P6 | 三库跨版本、独占锁、强杀续跑、真实状态校验、旧版本拒绝、备份后前向恢复 | 是 | 部分 | 部分 |
| U31 | U | 自有客户端滚动升级 | [协议兼容窗口](11-protocol-v1.md)。原生 v1 的设备代次支持 0–1，双方能力按协商结果使用 | P3/P6 | 版本窗口、两端能力交集、灰度中止、异版本和离线重连 | 是 | 是 | 是 |
| U32 | U | 安全组停用与受保护入口联动 | [安全组管理 API](../crates/tunnel-management/src/resources/security.rs)和[管理台](../web/console/src/ingress/SecurityGroups.vue)。支持按影响版本批量原子换绑，提交后撤销旧授权。 | P2/P6 | 阻止隐式放宽、批量影响预览、存量撤权、并发绑定、失败保留保护 | 是 | 是 | 是 |
| U33 | U | 容量与故障恢复发布门槛 | [容量与故障恢复验收](13-deployment-and-operations.md#4-容量与故障恢复发布门槛)。已覆盖起步档和提高档混合短测、强杀恢复、容量饱和和撤权，优化制品 72 小时采样进行中。外库候选节点可在既有进程中重新竞选 | P6 | 分档性能、72 小时长稳、有界拒绝、DB 故障、强杀、三库恢复 | 是 | 部分 | 部分 |
| U34 | U | 一键链路诊断 | [链路诊断管理台](../web/console/src/operations/LinkDiagnostics.vue)。支持分段检查、主动 TCP 探测及脱敏导出 | P4/P6 | 端口、证书、授权、中继、目标、回退及脱敏导出 | 是 | 是 | 部分 |
| U35 | U | 临时私有访问授权 | [临时授权管理](../crates/tunnel-management/src/private_access/grants.rs)。时窗和撤销绑定设备与映射，收敛中继与直连授权 | P4/P6 | 资源和时段约束、到期、人工撤销、存量切断、审计及直连 | 是 | 是 | 部分 |
| U36 | U | 声明式配置与变更预览 | [声明式映射管理](../web/console/src/operations/MappingPlan.vue)。支持映射批量预览、校验和原子应用 | P5/P6 | 差异、端口冲突、能力与访问范围、基线过期、幂等应用 | 是 | 是 | 部分 |
| U37 | U | 团队与项目空间 | [项目空间管理](../web/console/src/projects/ProjectWorkspace.vue)。个人与项目空间、成员和可撤销服务账号 | P5/P6 | 个人资源迁移、项目隔离、服务账号、移除成员后资源保留 | 是 | 是 | 是 |
| U38 | U | 主备网关与站点容灾 | 双宿主通过正常退出、数据库分区与强杀接管。关闭成都 2 的隔离网关和全部站点测试通道后，独立于成都 2 的固定公网入口按活动代次自动切至成都 3。PostgreSQL 和 MySQL 均复验 171、172 和广元 Dell 原客户端重连与业务恢复。[主备网关](../apps/server/src/run/gateway_ha.rs) · [验收记录](verification.md#2026-年-12-月成都公网复验) | P6 | 隔离演练整站接入路径失联、固定公网入口切换、业务恢复时间、网络分区围栏、自动重连、计量去重和权限收敛 | 是 | 是 | 是 |

新增条目的完整契约见 [部署、升级与运维验收方案](13-deployment-and-operations.md)。端口及业务组合见 [端口与传输规范](06-ports-and-transports.md)。U20–U25、U27 和 U28 为必交付项。

## 7. 原生功能验收记录

实施时，每个条目附以下记录：

| 字段 | 要求 |
| --- | --- |
| 基线引用 | 仓库、提交、对应业务场景和来源入口 |
| Rust 实现 | crate、入口、配置 schema 与错误码 |
| Web 管理 | 对应页面、表单、权限与实际状态 |
| 行为差异 | 自有默认值、安全策略、平台限制与可观察差异 |
| 组合覆盖 | 代理类型 × 传输 × 认证 × 压缩 / 加密 |
| 验收证据 | 集成场景记录、日志摘要、压测条件 |
| 验收状态 | 记录原生客户端与服务端的实际结果 |

支持矩阵应明确不成立的组合：例如 HTTPS 透传不能修改明文 HTTP 头；UDP 数据报与 TCP 字节流不是同一语义；操作系统不支持 TUN 时不能假装启动成功。

对齐和扩展均按实际行为验收，并记录与参考场景的可观察差异。实现中的条目保留原编号和验收要求，完成状态以自有客户端、服务端及适用管理入口的实测结果为准。

逐项复验场景、环境、版本和结果见 [验收记录](verification.md)。
