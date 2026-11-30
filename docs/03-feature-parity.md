# 功能对齐与扩展验收矩阵

## 1. 使用规则

功能基线为 [FRP a2c975e](https://github.com/fatedier/frp/tree/a2c975efb5e55102068065d61cfc17ffe34e939d) 和 [中微子代理 612fad1](https://github.com/dromara/neutrino-proxy/tree/612fad1f86f93198cf5c9d2759c99b9d5c12d4eb)。P0 至 P6 与总体方案的交付阶段对应，表格记录目标与验收要求，已有验收结果见第 7 节。当前可用入口和部署说明见 [运行指南](12-running.md)。

F 表示 FRP，N 表示中微子，U 表示融合平台新增的机制。来源路径相对于对应上游仓库。业务等价以相同输入、结果、授权边界和失败行为验收。字段、接口、默认值和组合以本项目约定为准。FRP 和中微子客户端互通、旧协议、旧配置、旧 API 与旧插件接口兼容在范围外。

每项功能以 Rust 实现、配置或 API 入口、适用的控制台操作或诊断，以及正常与边界场景的集成验收为准。逐条使用三个状态列。设计完成指已有目标、边界和验收场景。已实现按当前可用功能标注。已复验以仓库留存的运行证据为准。部分表示当前证据只覆盖该条目的部分目标。待补证表示尚未找到对应证据，待复验表示已有相关实现但本方案的新验收场景尚待执行。详细已复验范围见第 7 节。实现状态根据当前代码入口和运行指南标注。

## 2. 代理与接入能力

| ID | 来源 | 功能 | Rust 模块 / 页面落点 | 阶段 | 必须验证 | 设计完成 | 已实现 | 已复验 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| F01 | F/N | TCP 多映射 | forwarding/tcp；映射页 | P1 | 多目标、多端口、半关闭、大文件、拨号失败 | 是 | 是 | 待补证 |
| F02 | F/N | UDP 多映射 | forwarding/udp；映射页 | P2 | 数据报边界、来源隔离、TTL、响应次数与超时 | 是 | 是 | 待补证 |
| F03 | F/N | HTTP 域名 / 子域名 | forwarding/http；域名与映射页 | P2 | Host 规范化、重复域名、路由优先级 | 是 | 是 | 待补证 |
| F04 | F | HTTP 路径 / 用户路由 | route；高级映射 | P2 | 基本认证、路径规则、按 HTTP 用户路由及冲突优先级 | 是 | 是 | 待补证 |
| F05 | F | HTTP 头与 Host 改写 | http；高级映射 | P2 | 请求 / 响应头、跳跃头、长连接多请求 | 是 | 是 | 待补证 |
| F06 | F/N | HTTPS 透传 / SNI | forwarding/tls；域名页 | P2 | 分片 ClientHello、无 SNI、非法报文 | 是 | 是 | 待补证 |
| F07 | F/N | TLS 终止与强制 HTTPS | tls / plugins；证书页 | P2/P4 | 证书信任、轮换、域名策略与 HTTP 转换 | 是 | 是 | 待补证 |
| F08 | F | WebSocket / 流式业务 | forwarding/http | P2 | 升级、长响应、背压、断线 | 是 | 是 | 待补证 |
| F09 | F | TCPMUX HTTP CONNECT | forwarding/tcpmux | P2 | 认证、分流、透传、头大小限制 | 是 | 是 | 待补证 |
| F10 | F | STCP provider / visitor | visitor/stcp；访问者页 | P3 | 私有访问、允许用户、密钥、未授权拒绝 | 是 | 是 | 待补证 |
| F11 | F | SUDP provider / visitor | visitor/sudp；访问者页 | P3 | UDP 私有访问、会话隔离、编码差异 | 是 | 是 | 待补证 |
| F12 | F/U | server 辅助 NAT 探测 / 打洞 | nathole；P2P 页 | P4 | server 信令、授权候选、辅助地址策略、失败原因 | 是 | 部分 | 部分 |
| F13 | F/U | XTCP 保活 / 自动 server 中继回退 | visitor/xtcp | P4 | 打洞超时自动中继、迟到成功去重、断流后新连接回退、重试间隔 | 是 | 部分 | 部分 |
| F14 | F | 负载均衡组 | public_ingress / 公网域名与路由 | P3 | 组密钥、成员变更、目标分配与失效 | 是 | 部分 | 部分 |
| F15 | F | TCP / HTTP 健康检查 | public_ingress/health | P3 | 公网路由的超时、失败阈值、间隔、路径与请求头 | 是 | 是 | 部分 |
| F16 | F | PROXY protocol v1 / v2 | protocol/proxy_protocol / 原生映射 | P3 | 目标收到正确来源，非可信上游拒绝 | 是 | 部分 | 部分 |
| F17 | F | SSH 反向隧道网关 | ssh-gateway；接入页 | P4 | 标准 SSH 客户端、公钥、主机密钥、资源归属 | 是 | 部分 | 部分 |
| F18 | F | 虚拟网络 provider / visitor | virtual-net；网络页 | P4 | Linux / macOS 路由、接口、权限、清理 | 是 | 待实现 | 待实现后复验 |

来源：F 的 `pkg/config/v1/proxy.go`、`visitor.go`、`server.go`、`pkg/nathole/`、`pkg/ssh/`、`pkg/vnet/`；N 的 PortMappingService、VisitorChannelService 与 DomainService。

## 3. 传输、连接、认证与配置

| ID | 来源 | 功能 | Rust 落点 | 阶段 | 必须验证 | 设计完成 | 已实现 | 已复验 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T01 | F/N | TCP / TLS 自身通信及业务中继 | transport/tls | P1 | 证书、握手超时、双向认证、断线 | 是 | 待实现 | 待实现后复验 |
| T02 | F | QUIC 业务中继 | transport/quic | P3 | 流隔离、并发流数、保活、idle timeout | 是 | 是 | 部分 |
| T03 | F | KCP 业务中继 | transport/kcp | P3 | 丢包、乱序、会话隔离、清理与资源限制 | 是 | 是 | 部分 |
| T04 | F | WebSocket / WSS 接入与业务中继 | transport/ws | P2/P3 | 反代环境、分帧、背压、TLS | 是 | 部分 | 部分 |
| T05 | F | 按角色隔离的流复用 | transport/mux | P3 | 流级窗口、慢流、并发限制、断连影响 | 是 | 部分 | 待补证 |
| T06 | F/N | 工作连接池 | session/pool | P1/P3 | 借还、耗尽、空闲过期、补充与上限 | 是 | 待实现 | 待实现后复验 |
| T07 | F/N | 心跳 / 重连 / 在线状态 | session | P1 | 抖动、退避、重复设备、旧会话清理 | 是 | 是 | 待补证 |
| T08 | F | 业务压缩与加密选项 | transport | P3/P5 | 自有压缩协商、解压边界、传输加密层次与非法组合 | 是 | 部分 | 待补证 |
| T09 | F | 通信口令与凭据来源 | auth / config | P3 | 口令加载、控制与工作连接的校验范围、错误处理和轮换 | 是 | 是 | 部分 |
| T10 | F | OIDC 客户端 / 服务端 | auth/oidc | P3 | issuer、audience、expiry、凭据和 CA | 是 | 待实现 | 待实现后复验 |
| T11 | F | DNS、上行代理、本地源 IP | client/dialer | P3 | 目标解析、自定义 DNS、代理 URL、地址族 | 是 | 是 | 部分 |
| T12 | F | 连接池与传输细项 | config / transport | P3 | keepalive、timeout、包长、pool、TLS 字段 | 是 | 部分 | 待补证 |
| T13 | F | 文件配置与 includes | config | P1/P5 | 原生配置文件、重复与未知字段 | 是 | 是 | 待补证 |
| T14 | F | 本地 Store 与代理 / visitor CRUD | client/local-api | P3 | 持久化、重载、启停、所有权与恢复 | 是 | 部分 | 部分 |
| T15 | F | 日志、独立 metrics 与诊断 | tunnel-logging / 诊断页 | P1/P6 | 级别、输出、保留、认证、端口隔离 | 是 | 是 | 部分 |
| T16 | F | Feature gates、metadata、annotations | domain/config | P3 | 能力声明、未知 gate、元数据透传 | 是 | 部分 | 待补证 |
| T17 | F | 端口范围与每客户端端口上限 | gateway / port allocation | P2 | 申请、冲突、释放、额度和双栈 | 是 | 是 | 待补证 |
| T18 | F | CLI / SDK 对等控制入口 | apps / control | P3/P5 | 启停、校验、状态、重载、自动化接入 | 是 | 部分 | 部分 |

来源：`pkg/config/v1/client.go`、`server.go`、`common.go`、`store.go`、`client/http/controller.go`、`pkg/auth/`、`pkg/sdk/`、`cmd/`。

日志与诊断以原生客户端和服务端的可观测性为准。

## 4. 客户端与服务端插件

| ID | 来源 | 功能 | Rust 落点 | 阶段 | 必须验证 | 设计完成 | 已实现 | 已复验 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P01 | F | http2http | plugins/reverse_http | P4 | 固定内网上游、Header / Host 设置、流式转发、目标故障 | 是 | 是 | 待补证 |
| P02 | F | http2https | plugins/reverse_http | P4 | 固定内网上游、显式 CA、证书名称与 SNI、Header | 是 | 是 | 待补证 |
| P03 | F | https2http | plugins/reverse_http | P4 | 回环 TLS 1.3 终止、HTTP/1.1 转发、监听证书 | 是 | 是 | 待补证 |
| P04 | F | https2https | plugins/reverse_http | P4 | 回环 TLS 1.3 终止、上游 SNI 与证书校验、超时 | 是 | 是 | 待补证 |
| P05 | F | http_proxy | plugins/http_proxy | P4 | CONNECT、认证、目标授权 | 是 | 是 | 部分 |
| P06 | F | socks5 | plugins/socks5 | P4 | 认证、地址类型、支持的命令与 UDP 行为 | 是 | 部分 | 部分 |
| P07 | F | static_file | plugins/static-file | P4 | 目录、权限、路径穿越、符号链接 | 是 | 是 | 部分 |
| P08 | F | unix_domain_socket | plugins/unix_domain_socket | P4 | Linux / macOS 本地路径、半关闭与权限，Windows 明确拒绝 | 是 | 是 | 待补证 |
| P09 | F | tls2raw | plugins/tls_raw | P4 | 回环 TLS 1.3、固定私网上游、双向半关闭、握手失败不拨号 | 是 | 是 | 待补证 |
| P10 | F | virtual_net 客户端插件 | virtual-net | P4 | 地址、接口、路由和资源清理 | 是 | 待实现 | 待实现后复验 |
| P11 | F | virtual_net visitor 插件 | visitor / virtual-net | P4 | destinationIP、授权与返回路径 | 是 | 待实现 | 待实现后复验 |
| P12 | F | 服务端 Login / NewProxy 钩子 | plugins/server-http | P4 | 拒绝、修改内容、顺序、超时 | 是 | 部分 | 部分 |
| P13 | F | CloseProxy / Ping 钩子 | plugins/server-http | P4 | 清理、认证更新、失败策略 | 是 | 部分 | 部分 |
| P14 | F | NewWorkConn / NewUserConn 钩子 | plugins/server-http | P4 | 接入拒绝、错误隔离与审计 | 是 | 部分 | 部分 |

来源：`pkg/config/v1/proxy_plugin.go`、`visitor_plugin.go`、`pkg/plugin/client/`、`pkg/plugin/server/`。插件按实际业务操作、授权条件和失败行为验收，接口与配置采用本项目定义。

## 5. 中微子管理与控制台

| ID | 来源 | 功能 | 融合落点 | 阶段 | 必须验证 | 设计完成 | 已实现 | 已复验 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| N01 | N | 登录、退出、密码、会话 | auth；登录 / 用户中心 | P1/P2 | 禁用、过期、限速、脱敏与审计 | 是 | 是 | 待补证 |
| N02 | N | 用户管理与归属 | users / RBAC；用户页 | P2 | 普通用户与管理员数据边界 | 是 | 是 | 待补证 |
| N03 | N | License 管理 | credential；设备凭据页 | P1/P2 | 创建、轮换、启停、吊销、历史关联 | 是 | 部分 | 待补证 |
| N04 | N | 端口映射 CRUD / 启停 | tunnel / reconcile；映射页 | P1/P2 | 页面保存到真实生效、失败反馈 | 是 | 是 | 待补证 |
| N05 | N | 端口池 | port-pool；端口页 | P2 | 可分配、禁用联动、占用与批量 | 是 | 是 | 部分 |
| N06 | N | 端口组 | port-group；端口页 | P2 | 分组授权、变更与关联 | 是 | 是 | 部分 |
| N07 | N | 协议管理 | protocol catalog；协议页 | P2 | 支持类型、展示、自定义标签，不伪装任意协议解析能力 | 是 | 是 | 是 |
| N08 | N | 域名 / 子域名 / HTTPS 策略 | domain / route；域名页 | P2 | 归属、唯一、禁用、强制 HTTPS | 是 | 是 | 待补证 |
| N09 | N | 安全组与规则 | resources/security / 安全组 | P2 | IPv4 / IPv6 白名单和黑名单、协议、入口端口、默认动作、命中预览和存量撤权 | 是 | 部分 | 部分 |
| N10 | N | 上下行限速 | limiter；映射 / 凭据页 | P2 | 单连接与聚合、热更新、继承规则 | 是 | 部分 | 部分 |
| N11 | N | 首页指标与图表 | telemetry / API；概览 | P1/P2 | 在线、连接、流量、异常、延迟提示 | 是 | 部分 | 待补证 |
| N12 | N | 用户流量报表 / 月报 | reporting；报表页 | P2 | 时间、用户权限、汇总与导出 | 是 | 是 | 部分 |
| N13 | N | License 流量报表 / 月报 | reporting；设备 / 凭据报表 | P2 | 凭据轮换后历史可追踪，不重复累计 | 是 | 部分 | 部分 |
| N14 | N | 分钟 / 小时 / 日 / 月聚合 | scheduler / reporting | P2 | 幂等、迟到、失败恢复、时区 | 是 | 是 | 待补证 |
| N15 | N | 定时任务管理 | scheduler；任务页 | P2 | Quartz 秒 / 问号、时区 / DST、白名单、手动执行、停用、互斥与补偿 | 是 | 是 | 待补证 |
| N16 | N | 任务执行日志 | job-runs；日志页 | P2 | 状态、耗时、重试与错误详情 | 是 | 是 | 待补证 |
| N17 | N | 登录记录 | audit；登录日志 | P2 | 成败、来源、权限与保留期 | 是 | 是 | 待补证 |
| N18 | N | 客户端连接记录 | connection-events；连接日志 | P2 | 连接 / 断开、代次、原因与版本 | 是 | 是 | 待补证 |
| N19 | N | 历史数据清理 | retention；任务页 | P2 | 分批、汇总水位、资源删除后报表 | 是 | 部分 | 待补证 |
| N20 | N | 管理前端完整重建 | web/console | P1-P6 | Vue3 / AntDV / VXE；高级能力有入口；权限非仅前端 | 是 | 部分 | 待补证 |

来源：服务端 controller、service、job、dal/entity；前端 router、views/proxy、views/system、views/report、views/log。

参考仓库 `_client_plus/neutrino-proxy-client-android` 在本次可见文件清单中没有实际文件，不能据空目录宣称存在可复刻 Android App。已确认的核心 client 支持以实际源码和发布目标为准；移动端安装包若需另行交付，应有实际源代码 / 产品范围，不以空目录补造功能。

## 6. 融合、数据库与发布

| ID | 来源 | 功能 | 设计落点 | 阶段 | 必须验证 | 设计完成 | 已实现 | 已复验 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| U01 | U | 期望 / 实际配置版本 | config-revision / outbox | P1 | 原子保存、重试、旧 revision 在途请求 / 既有连接续租、迟到回执、预留监听未接入、持久化 Commit 崩溃恢复 | 是 | 部分 | 待补证 |
| U02 | U | 客户端能力协商 | protocol / session | P1/P3 | 不支持配置拒绝，禁止静默降级 | 是 | 部分 | 待补证 |
| U03 | U | 原生配置归属 | ownership | P1/P5 | 本地配置与平台托管配置各自生效 | 是 | 部分 | 待补证 |
| U04 | U | 64 位实时统计与批次去重 | telemetry / storage | P1/P2/P4 | 长连接、2GiB+、重放水位、JS 大整数；直连报告与中继计量分离 | 是 | 部分 | 待补证 |
| U05 | U | 流量总配额 | quota | P3/P6 | 持久化预留、重启不重发额度；中心硬配额强制中继 | 是 | 待实现 | 待实现后复验 |
| U06 | U | SQLite 默认 WAL | storage-sqlite | P1 | 短事务、busy timeout、写队列、checkpoint、备份 | 是 | 部分 | 待补证 |
| U07 | U | PostgreSQL 支持 | storage-postgres | P2 | 同场景、迁移、锁、重试、备份恢复 | 是 | 部分 | 待补证 |
| U08 | U | MySQL 支持 | storage-mysql | P2 | InnoDB、方言、排序规则、死锁、DDL 恢复 | 是 | 部分 | 待补证 |
| U09 | U | 跨库迁移 | migration | P5/P6 | 停新流、排空、最后统计、写入冻结、资源 ID、失败回退 | 是 | 待实现 | 待实现后复验 |
| U14 | U | 可靠统计日志 | telemetry/journal | P6 | 磁盘满、损坏、重放、去重、水位 | 是 | 是 | 部分 |
| U15 | U | server / client 制品 | apps / release | P6 | Rust 独立运行，无 Go / Java 核心依赖 | 是 | 是 | 待补证 |
| U16 | U | 两个 Docker 镜像 | deploy/docker | P6 | xigexb-tunnels / xigexb-tunnelc，amd64/arm64 | 是 | 部分 | 待补证 |
| U17 | U | 完整诊断与恢复 | operations | P6 | 端口发布、证书、资源泄漏、备份恢复 | 是 | 部分 | 待补证 |
| U18 | U | 独立角色与完整中继 / Web 入口复用 | relay / transport；接入与诊断页 | P1/P3/P4 | 默认角色分端口；Web 80/443 显式路径复用；五种中继传输、异构两端、授权与自动回退 | 是 | 部分 | 待补证 |
| U19 | F/U | 逐映射业务与中继传输配置 | tunnel/config；映射表单 | P1-P4 | 八类业务、五种传输、继承来源、能力交集、配置生效与旧连接排空 | 是 | 部分 | 待补证 |
| U20 | U | 钉钉通知 | notifications/dingtalk；通知页 | P2 | 机器人密钥、签名 / 关键词策略、业务码、限频与测试 | 是 | 是 | 待补证 |
| U21 | U | 企业微信通知 | notifications/wecom；通知页 | P2 | 群机器人、接收策略、业务码、脱敏和发送记录 | 是 | 是 | 待补证 |
| U22 | U | 飞书通知 | notifications/feishu；通知页 | P2 | 自定义机器人、签名、业务码、版本化消息适配 | 是 | 是 | 待补证 |
| U23 | U | 通用 Webhook 通知 | notifications/webhook；通知页 | P2 | JSON、可选 HMAC、自定义受控头、幂等键、SSRF 与重定向 | 是 | 是 | 待补证 |
| U24 | U | SMTP 邮件通知 | notifications/email；通知页 | P2 | TLS / STARTTLS、认证、收件人授权、部分拒收与退信边界 | 是 | 是 | 待补证 |
| U25 | U | 告警规则与可靠投递 | alerts / outbox / deliveries；告警中心 | P2/P6 | 故障 / 恢复、去重、静默、租约、防风暴、有界重试、人工重发与跨租户隔离 | 是 | 部分 | 待补证 |
| U26 | U | 专用业务端口 URL 路径穿透 TCP / UDP | forwarding/web-tunnel；映射页 | P2/P3 | 多路径多内网目标、UDP 边界、TCP 半关闭；控制及工作中继使用各自专用端口；HTTP 双流单列验收 | 是 | 部分 | 待补证 |
| U27 | U | 加密链路与完整证书生命周期 | security / pki；证书中心 | P1-P6 | 控制 / 中继 TLS 1.3+强制 mTLS、可信 CSR 注册与自动短期签发 / 密钥轮换、SAN / 用途、签发幂等与原子身份代次、P2P 身份 / 授权租约、续期、吊销清理、CA 轮换、热更新、单端口 WSS 与无明文降级 | 是 | 部分 | 待补证 |
| U28 | U | 自动与 Web 手动轮换 | security / rotation；证书 / 凭据中心 | P1/P2/P6 | 定时与点击同一状态机、资源代次、重复 / 冲突、真实进度、取消 / 重试、撤旧和外部能力限制 | 是 | 部分 | 部分 |
| U29 | U | 最小部署与自动初始化 | server/bootstrap；首次登录 | P1/P6 | 三库空库、只填数据库和初始密码、自动创建系统数据与安全材料、幂等续跑、网页登录 | 是 | 部分 | 待复验 |
| U30 | U | 内置逐级升级与禁止降级 | server/migration；部署日志 | P6 | 三库跨版本、独占锁、强杀续跑、真实状态校验、旧版本拒绝、备份后前向恢复 | 是 | 待实现 | 待实现后复验 |
| U31 | U | 自有客户端滚动升级 | protocol / release；设备页 | P3/P6 | 版本窗口、两端能力交集、灰度中止、异版本和离线重连 | 是 | 部分 | 待复验 |
| U32 | U | 安全组停用与受保护入口联动 | authorization；安全组 | P2/P6 | 阻止隐式放宽、批量影响预览、存量撤权、并发绑定、失败保留保护 | 是 | 待实现 | 待实现后复验 |
| U33 | U | 容量与故障恢复发布门槛 | operations / release；验收报告 | P6 | 分档性能、72 小时长稳、有界拒绝、DB 故障、强杀、三库恢复 | 是 | 待实现 | 待实现后复验 |
| U34 | U | 一键链路诊断 | operations；映射页 | P4/P6 | 端口、证书、授权、中继、目标、回退及脱敏导出 | 是 | 部分 | 待复验 |
| U35 | U | 临时私有访问授权 | authorization；私有访问页 | P4/P6 | 资源和时段约束、到期、人工撤销、存量切断、审计及直连 | 是 | 待实现 | 待实现后复验 |
| U36 | U | 声明式配置与变更预览 | config-revision；批量操作 | P5/P6 | 差异、端口冲突、能力与访问范围、基线过期、幂等应用 | 是 | 待实现 | 待实现后复验 |
| U37 | U | 团队与项目空间 | resources / RBAC；团队管理 | P5/P6 | 个人资源迁移、项目隔离、服务账号、移除成员后资源保留 | 是 | 待实现 | 待实现后复验 |
| U38 | U | 主备网关与站点容灾 | gateway / coordination；运维 | P6 | 接管时间、网络分区围栏、自动重连、计量去重和权限收敛 | 是 | 待实现 | 待实现后复验 |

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

当前验证范围如下。容器验收使用 Linux amd64 的自有服务端与客户端。

| 条目 | 已验证范围 | 待对齐范围 |
| --- | --- | --- |
| F14、F15 | 公网 HTTP、HTTPS 终止、HTTPS 透传和 TCPMUX 按成员健康和在线状态轮询，建连失败时切换成员。原生 TCP 支持八个同账号目标，三库验证了轮询、建连回退、端口授权撤回和重启恢复。 | 原生 TCP 主动健康探测、UDP 负载组和组密钥自注册 |
| F16 | 原生 TCP、公网 HTTPS 透传及 TCPMUX 支持 PROXY v1/v2，地址取自网关实际接收的套接字。IPv4 和 IPv6 已复验。 | 其余适用入口的协议头转发 |
| N09 | 公网和原生入口按真实来源、协议与监听端口执行 IPv4 / IPv6 规则。优先级、命中预览、当前版本停用整组的行为和撤销旧连接已验证。 | 操作系统防火墙的规则编排，2.0 停用安全组行为由 U32 独立验收 |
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
