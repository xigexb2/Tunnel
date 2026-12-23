
# 扩展能力落地说明

本文记录映射级连接控制、DDNS、故障转移、安全防护、可用性监控、WAF 和 Web 终端的当前边界。控制协议代次保持不变。

## DDNS

内网客户端接收服务端下发的 `ProbePlan`，按地址族访问多个 HTTPS 探测源。首个探测源建议使用 Tunnel 自身的回显端点，外部探测源用于交叉确认。客户端通过已认证控制连接上报 `ProbeObservation`，服务端校验客户端、任务、配置版本、序列号、时间窗口和地址族。

服务端默认执行 DNS 服务商更新。更新前必须满足确认次数和最小变更间隔。不存在同名同类型记录时新增，存在时只更新该条记录，
不删除其它记录。服务商返回的记录 ID、当前值和 Tunnel 上次写入值应持久化，后续发现远端记录被外部修改时进入 `Conflict` 状态
并停止自动覆盖。

`client_managed` 会把解密后的服务商配置通过已认证控制连接短时下发给客户端，由客户端使用相同的代理策略探测公网地址并直接调用 DNS 适配器。`hybrid` 任务只有在服务端进入连续失败回退状态后才把 `takeover` 标记交给客户端，服务端恢复为 `Healthy` 后客户端停止写入。客户端回执只携带地址、记录标识和成功标记，不上传服务商错误详情。当前客户端直连适配器覆盖 AliDNS、Route 53 和自定义 HTTPS Webhook，Cloudflare 与 DNSPod 仍由服务端托管适配器处理。默认禁止客户端和服务端同时写同一条记录。

## 映射级连接策略

原生 TCP 和 UDP 入口已接入有界的总连接配额、来源配额和 IPv6 `/64` 聚合。配额耗尽时拒绝新连接，已有连接继续运行。`native_route_connection_quota` 保存映射级策略，管理端通过 `/mapping-connection-quotas/{path}` 按版本更新，监听发布和重启恢复都会加载该策略，已有监听支持热刷新。

多后端使用主动健康检查和被动熔断。连续失败达到阈值后进入冷却窗口，恢复后允许探测重新打开。故障切换只作用于新连接，已建立连接保持原目标。
同一角色和优先级下的后端按 `weight` 进行加权轮询，单次连接建立会按排序依次尝试每个候选目标。

## PROXY Protocol v1

原生 TCP 映射支持 PROXY Protocol v1 和 v2。v1 只允许 TCP，v2 继续支持 TCP 和 UDP。无真实来源的主动探测使用 `UNKNOWN` 或 `LOCAL` 语义，目标地址族不一致时拒绝编码。

## SPA 和 Guard

`tunnel-firewall` 提供一次性 nonce、时间窗口、签名校验和租约模型。Guard 使用有界时间窗口统计来源事件，支持观察、挑战和递增封禁决策，IPv6 来源可按 `/64` 聚合。防火墙规则的落地应使用独立 nftables 表，外部规则清理后由守护任务恢复。

## 可用性时间线

`tunnel-availability` 保存有界探测样本和故障事件，记录状态变化、延迟、原因、恢复时间以及窗口可用率。调度器应复用现有健康检查和通知队列，恢复事件必须去重。

## WAF

`tunnel-waf` 只处理已终止的 HTTP/HTTPS 入口。引擎提供检测和阻断两种模式，限制请求头、请求体和处理超时，策略输入是 ModSecurity SecLang 文本。核心使用固定 revision 的纯 Rust `networking-incubator/coraza-rs`，不链接 Go、cgo、libcoraza 或 C FFI。`coraza-worker` 是独立的纯 Rust 进程，通过 4 字节大端长度前缀的 JSON 帧接入。在 Linux 和 macOS 上使用权限为 0600 的 Unix Socket，Windows 使用 Named Pipe。两种管道都支持策略重载、请求并发上限、单帧上限和空闲超时。服务端设置 `TUNNEL_WAF_WORKER_SOCKET` 后优先调用 worker，worker 故障时按 `TUNNEL_WAF_WORKER_FAIL_OPEN` 决定回退本地引擎或返回 503。

进程内引擎与 worker 使用相同的 Coraza-rs SecLang 编译和事务阶段。Tunnel 负责策略生命周期、上下文转换、请求/响应体有界缓冲、worker 隔离和故障策略。Coraza-rs 当前 revision 对 `initcol`、`expirevar` 的持久集合语义仍未实现，`tunnel-waf` 会在编译时拒绝包含这些动作的策略，避免把未生效的规则静默当成已启用。其余解析告警会记录到服务日志。当前交付是可运行的纯 Rust Coraza 集成路径，持久集合动作仍需上游或后续实现后才能纳入完整兼容范围。

## Web 终端

`tunnel-webterminal` 提供短期一次性票据、Origin 白名单、二进制帧预算、会话撤销和 SFTP 路径规范化。当前 WebSocket 会在票据、来源、映射归属、启用状态、TCP 类型全部通过后桥接到原生 TCP 映射。它不会启动管理服务进程 Shell，SSH 网关和本机 Shell 仍按显式授权边界处理。

## 当前接入状态

DDNS 已接入任务表、任务列表、任务创建、任务删除、服务端回显、客户端 HTTPS 探测、控制连接上报和观测结果接口。客户端按任务周期调度探测，服务端会持久化序列号、确认样本、冲突状态和待更新状态。服务端已接入 Cloudflare、DNSPod、AliDNS、Route 53 和自定义 HTTPS Webhook，凭据使用设备密钥加密存储，后台调度器具有有界并发和重试退避。客户端自助链路已接入客户端适配器、所有权检查和更新结果回执。AliDNS 使用其账户要求的最小 600 秒 TTL，低于该值会在本地拒绝并保持任务失败状态。

## 日志与数据库查询

连接活动日志在没有 CIDR 条件时使用总数查询和数据库分页，避免先读取全部历史记录再由应用内存分页。端口资源兼容列表接口也只读取首屏并返回总数，详细列表继续使用分页接口。MySQL 运行池延长空闲回收窗口并设置有限连接生命周期，减少已被服务端关闭的空闲连接在回收探测时产生 `Packet empty`。

## 验证边界

- `cargo check`、`cargo test` 和 `cargo build` 已在 41dev 使用 Rust 1.100.1 覆盖新增领域 crate、协议、存储、网关和管理模块。
- PROXY v1/v2、XTCP、WAF、Web 终端、可用性和存储升级 fixture 已通过。
- 控制台 `pnpm build` 已通过。
- 服务端托管 AliDNS 已在 41dev 通过真实新增、已有记录更新、权威 DNS 查询和删除清理验收。172dev 的 `client_managed` 客户端直连也已通过真实验收，使用 171dev HTTP 代理完成公网探测、AliDNS 新增、控制连接回执、权威 DNS 查询和清理。
- WAF 已包含可选的独立纯 Rust Coraza worker，已验证 SecLang 编译、请求/响应阶段、帧协议、策略重载、超时、长度限制和故障回退。Linux/macOS 使用 Unix Socket，Windows 使用 Named Pipe。nftables 目前验证了规则渲染和 API 边界，实际内核规则恢复以及浏览器 SSH 端到端链路仍需在 41dev 的隔离环境继续验收。
- 连接活动日志的 MySQL 真实慢查询和断线重连仍需在 41dev 的目标数据库版本上做现场压测，当前已完成代码级分页和连接生命周期修复。SQLite 现场重启后的日志区间未再出现 `slow statement`、`Packet empty` 或 `connection on-release`。
