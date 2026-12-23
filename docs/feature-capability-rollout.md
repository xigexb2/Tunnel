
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

`tunnel-waf` 只处理已终止的 HTTP/HTTPS 入口。引擎提供检测和阻断两种模式，限制请求头、请求体和处理超时，策略输入是 ModSecurity SecLang 文本。核心使用固定 revision 的 Rust `modsecurity-rs`，没有集成 Go、cgo、libmodsecurity 或独立 Coraza worker。`modsecurity-rs` 的 `modsecurity-native` 会按功能使用 PCRE2、Lua、LMDB 和 libxml2 等系统原生库，属于 Rust 引擎的底层依赖，不能表述为零 C FFI。WAF 引擎、持久集合和策略重载全部运行在 server 主进程内，每个请求直接创建事务并执行请求头、请求体、响应头和响应体阶段。启用响应体检查时，公网和管理 Web 的响应（包括 SSE）都会按 `max_body_bytes` 有界缓冲后再执行 response body phase，超出大小或读取总超时会拒绝响应，避免流式路径绕过规则。长连接响应因此必须在 WAF 预算内结束，管理 Web 还受 `request_timeout_ms` 的读取总超时约束。关闭响应体 WAF 时仍保留原有流式背压。策略保存到数据库运行状态并在重启时恢复，损坏或编译失败会阻止启动，不使用 Unix Socket、Named Pipe 或独立 worker。服务端会把持久集合固定到数据目录下的 `waf/` 子目录。

进程内引擎使用 ModSecurity SecLang 编译和事务阶段。Tunnel 负责策略生命周期、上下文转换、请求/响应体有界缓冲和故障策略。持久集合由引擎在主进程内管理，支持 `initcol`、`expirevar` 以及 IP、SESSION、USER、GLOBAL、RESOURCE 集合的 TTL 清理。Lua `exec` 和 `SecRuleScript` 在策略加载时编译，匹配时执行脚本的 `main` 函数，语法或运行错误会写入 ModSecurity 调试日志而不会使主进程崩溃。脚本路径按 ModSecurity 规则中的路径解析，部署时应把脚本文件置于受保护的服务目录。策略编译失败时保留旧的有效引擎，不会静默启用不完整规则。

管理 API 的 `PUT /api/v1/waf/policy` 接受完整 SecLang 文本、检测或阻断模式和资源预算，同时提供 `enabled` 与 `management_enabled` 两个入口开关。新规则库的两个开关默认关闭。规则库接口 `PUT /api/v1/waf/catalog` 以全量对象替换独立规则文本和作用域绑定，规则可分别关联 `global`、`client`、`mapping` 或 `management`。每条规则必须包含非空 SecLang 文本，避免把“已启用但无规则”误认为有效防护。客户端开关默认关闭，单条 `PublicRouteConfig.waf_enabled` 省略时继承所属客户端开关，显式值可以覆盖客户端默认。业务开启后，按全局、客户端、业务的稳定顺序组合规则。`management_enabled` 只控制 Tunnel 管理 TCP Web，设备初始领证 HTTP/3 不进入管理 WAF。读取 0.0.6 旧 `policy` 记录时，为保持升级前行为，缺失的旧 `enabled` 按已启用迁移，并设置兼容回退标记。迁移校验成功后会先写入新的 `catalog` 运行状态，再删除旧的 `policy` 记录，删除失败会阻止启动，避免在未完成迁移时继续提供服务。关闭入口只跳过检查，规则仍然保留并可随时重新启用。规则库写入和 SecLang 编译仅允许管理员，失败时保留旧配置。HTTPS 透传、TCPMUX、WS/WSS 和原生 TCP/UDP 不会被 HTTP WAF 检查，因为这些入口没有在 Tunnel 内终止可解析的 HTTP 消息。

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
- WAF 已融合到 server 主进程，已验证 SecLang 编译、请求/响应阶段、持久集合、`exec`、策略原子重载、超时和长度限制。nftables 目前验证了规则渲染和 API 边界，实际内核规则恢复以及浏览器 SSH 端到端链路仍需在 41dev 的隔离环境继续验收。
- 连接活动日志的 MySQL 真实慢查询和断线重连仍需在 41dev 的目标数据库版本上做现场压测，当前已完成代码级分页和连接生命周期修复。SQLite 现场重启后的日志区间未再出现 `slow statement`、`Packet empty` 或 `connection on-release`。
