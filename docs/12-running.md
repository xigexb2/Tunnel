# 运行指南

本文记录当前版本的运行命令、部署模式和恢复步骤。完整交付目标见 [部署、升级与运维方案](13-deployment-and-operations.md)。

首次构建和本机登录按 [快速开始](quickstart.md) 完成。默认监听、CLI 和认证方式见 [运行参考](runtime-reference.md)。

| 操作 | 章节 |
| --- | --- |
| 注册设备、选择工作中继 | [设备注册](#设备注册与第一条映射) · [中继配置](#独立入口与中继传输) |
| 私有访问和公网入口 | [私有访问](#stcpsudp-与-xtcp-私有访问) · [原生端口](#原生-tcp-和-udp-端口) · [安全组](#安全组与入口防火墙规则) |
| 维护实例 | [数据库与账号](#数据库与账号) · [容器构建](#容器构建) · [证书与凭据轮换](#证书与凭据轮换) |
| 观察运行状态 | [告警与通知](#告警与通知) · [文件日志](#文件日志) · [Prometheus 指标](#prometheus-指标) |

## 设备注册与第一条映射

本节接续快速开始。全新托管数据卷已生成独立报名根，停止本机服务后增加报名监听参数。

```powershell
.\target\release\server.exe run --data .\data --host 127.0.0.1 --enroll 127.0.0.1:8992
$rootCert = '.\data\managed\materials\pki\root.pem'
$transportToken = '.\data\managed\materials\transport.token'
```

将 `data/managed/materials/offline-root` 移至独立的离线密钥存储，保留其中正式设备根和 `enrollment/` 报名根。新卷上的报名公开根位于 `pki/enrollment-root.pem`，服务端按数据库登记的托管材料指纹校验该文件。自管 PKI 和已有外部报名 CA 的部署可继续指定 `--enrollment-client-ca`，文件仅包含独立报名 CA 的公开证书。未生成托管报名根的历史卷在启用报名监听时也需要此参数。

每台设备在本地生成报名私钥和 CSR，将 CSR 交给离线签发方。以下命令以提供端为例，访问端使用自己的文件和密钥。

```powershell
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -subj '/CN=provider-enrollment' -keyout provider-bootstrap.key -out provider-bootstrap.csr
server issue-enrollment-certificate --offline-root offline-root/enrollment --csr provider-bootstrap.csr --output provider-bootstrap.pem
```

签发命令在离线设备执行，输出仅用于客户端认证的短期证书。将证书传回原设备并限制本地报名私钥和通信口令文件的读权限。通过受保护的通道将通信口令分发给授权设备。

使用快速开始设置的管理员密码登录。创建提供端和访问端邀请，并分别保存一次性令牌。首次报名使用专用端口 `8992`，完成后设备使用本地生成私钥对应的正式证书。无需注册设备时可以省略 `--enroll` 和 `--enrollment-client-ca`。

```powershell
.\target\release\client.exe --endpoint wss://127.0.0.1:8992 --root $rootCert --identity .\provider --transport-token-file $transportToken enroll --token-file .\provider.token --bootstrap-cert .\provider-bootstrap.pem --bootstrap-key .\provider-bootstrap.key
.\target\release\client.exe --endpoint wss://127.0.0.1:8992 --root $rootCert --identity .\visitor --transport-token-file $transportToken enroll --token-file .\visitor.token --bootstrap-cert .\visitor-bootstrap.pem --bootstrap-key .\visitor-bootstrap.key
.\target\release\client.exe --endpoint wss://127.0.0.1:8990 --root $rootCert --identity .\provider --transport-token-file $transportToken provider --relay-endpoint wss://127.0.0.1:8991 --allow 127.0.0.1:6379 --allow 127.0.0.1:5353
.\target\release\client.exe --endpoint wss://127.0.0.1:8990 --root $rootCert --identity .\visitor --transport-token-file $transportToken visit --gateway-endpoint wss://127.0.0.1:8989 --path /tcp --listen 127.0.0.1:16379 --protocol tcp
```

在控制台创建 `/tcp` 指向提供端的 `127.0.0.1:6379`。另建 `/udp` 指向 `127.0.0.1:5353`，使用另一套访问端身份启动 `client visit --path /udp --listen 127.0.0.1:15353 --protocol udp`。两条业务使用同一端口 `8989` 上的不同 URL。访问端应用连接本地监听，TCP 和 UDP 由客户端封装进 WSS。

## 独立入口与中继传输

默认控制端口为 `8990/TCP`，WSS 工作中继为 `8991/TCP`，设备业务 WSS 为 `8989/TCP`，Web 管理为回环 `8443/TCP`。设备监听可通过 `--control`、`--relay`、`--gateway` 修改。管理台的 `--admin` 仅接受回环地址。入口角色使用各自的端口，通信口令、证书和映射授权依次校验。远程客户端使用服务端证书包含的 DNS 名称或 IP，并配置相应的非回环监听及防火墙规则。

控制监听同时接受 `--endpoint wss://127.0.0.1:8990`、`--endpoint tls://127.0.0.1:8990` 和 `--endpoint ws://127.0.0.1:8990`。`tcp://` 是控制端 TCP/TLS 的别名。报名时 `--endpoint` 使用独立的 WSS 报名地址。

可为 `server run` 同时启用多种工作中继监听。提供端通过 `--relay-endpoint` 指定默认地址，并可通过重复传入 `--relay-alternate-endpoint` 配置其他协议的地址。

| 提供端工作连接 | `client provider --relay-endpoint` | 需发布的端口 |
| --- | --- | --- |
| WSS | `wss://127.0.0.1:8991` | TCP 8991 |
| QUIC | `quic://127.0.0.1:7101` | UDP 7101 |
| TCP/TLS | `tls://127.0.0.1:7103` | `--tcp-relay 127.0.0.1:7103` |
| WS 内层 TLS | `ws://127.0.0.1:7104` | `--ws-tls-relay 127.0.0.1:7104` |
| KCP | `kcp://127.0.0.1:7102` | UDP 7102 |

五种中继均要求双向 TLS 1.3 与通信口令。注册、控制及设备业务使用独立监听。JSON 和 TOML 的 `transport_token_file` 引用本地口令文件，`relay_endpoint` 用于提供端，`gateway_endpoint` 用于访问端。

提供端的文件配置使用 `relay_endpoint` 指定默认地址，并通过 `relay_endpoints` 数组声明其他地址。每种协议最多一个地址。连接池只预热默认地址，其他协议按业务请求建立工作连接。

```toml
relay_endpoint = "wss://127.0.0.1:8991"
relay_endpoints = ["quic://127.0.0.1:7101", "tls://127.0.0.1:7103"]
```

映射和公网路由可以指定 `relay_protocol`，取值为 `tcp`、`kcp`、`quic`、`websocket` 和 `wss`。留空时，每个提供端使用自己的默认地址。管理 API 返回选定或继承的协议来源，以及在当前在线能力已确认时的有效协议。配置变更影响新工作连接，既有工作流继续使用建立时的协议。XTCP 直连继续使用其专有协议，映射的工作中继配置用于经过网关的业务路径。

外部 Web 代理可按 Host 和路径共用一个外部 `ws://主机:端口`。控制路径 `/_xigexb/control` 转发至 `--control`，中继路径 `/_xigexb/relay` 转发至 `--ws-tls-relay`。代理需保留路径和 WebSocket 子协议并透传二进制帧。每条连接各自完成内层双向 TLS 认证。

提供端可在配置文件设定 `relay_pool_size = 2`，或者在 `provider` 子命令添加 `--relay-pool-size 2`。取值范围是 `0–8`，默认 `0`。每个控制会话独立预热尚未绑定票据的认证连接。连接借出后仅服务一条业务，闲置超过三秒后回收。连接池耗尽时通过同一种中继传输即时拨号，换证或重连时回收旧控制会话的空闲连接。

提供端可使用 `--relay-multiplex` 和 `--relay-compression` 单独启用工作流复用或压缩。文件配置对应 `relay_multiplex = true` 和 `relay_compression = true`。QUIC 使用自身的流复用，其他四种工作中继在已认证承载上启用 Yamux。网关必须确认启用的功能，部署时先升级网关再修改提供端配置。压缩仅作用于提供端与网关之间的工作数据，业务入口与直连保持原编码。

映射和公网路由的「中继压缩」提供继承、开启、关闭三种选项。管理 API 使用 `relay_compression`，省略或传入 `null` 继承提供端设置，`true` 和 `false` 分别明确开启和关闭。提供端按协议和压缩策略选择连接池，压缩策略变更后新工作流使用新设置，已建立的工作流继续使用原设置。逐映射覆盖需要支持该能力的提供端。XTCP 的此项策略用于经过网关的中继。

多网卡主机可以在客户端主配置中选择连接服务端时使用的源地址、DNS 和上行代理。下面的字段均可单独设置。修改拨号配置后需要重启客户端。

```toml
[dial]
source_ip = "192.0.2.10"
dns_server = "192.0.2.53:53"
upstream_proxy = "http://proxy.example.com:3128"
```

`source_ip` 必须是客户端本机的单播地址。客户端只尝试同一地址族的对端地址。`dns_server` 支持 `IPv4:端口` 和 `[IPv6]:端口`，设置后由该 DNS 服务器解析入口域名。启用上行代理时，客户端解析代理主机，代理解析目标主机。TLS 仍使用原入口的主机名和证书。

上行代理支持 `http://`（HTTP CONNECT）和 `socks5://`，用于报名、控制、设备业务和 WSS 工作中继。启用上行代理的客户端通过授权中继访问 XTCP。代理配置与 QUIC 或 KCP 工作中继组合时会报错。单命令模式使用 `--source-ip`、`--dns-server` 和 `--upstream-proxy`，都写在子命令前。认证 URL 可以写为 `http://用户名:密码@代理:端口` 或对应的 SOCKS5 URL，特殊字符需百分号编码。通过 `--upstream-proxy-file` 从受保护的 UTF-8 文件读取认证 URL。在可信网络上使用需要用户名密码的上行代理。

需要沿用进程的代理环境时，在 `[dial]` 中设置 `use_environment_proxy = true`，或在单命令模式的子命令前加 `--use-environment-proxy`。客户端依次从 `https_proxy`、`HTTPS_PROXY`、`http_proxy`、`all_proxy`、`ALL_PROXY` 选择第一个非空值。大写 `HTTP_PROXY` 不参与选择。显式配置的代理优先且适用于全部入口。

`no_proxy` 或 `NO_PROXY` 为环境代理指定直连范围。两者同时存在时使用小写值，包括空值。逗号分隔的条目可为域名、IP、IP 网段或 `*`。`example.com` 匹配该域名及其子域，`.example.com` 和 `*.example.com` 仅匹配子域。主机可用 `example.com:443` 或 `[::1]:443` 限定端口。网段只匹配入口中直接填写的 IP。QUIC 和 KCP 工作中继可使用匹配直连规则的入口。

## STCP、SUDP 与 XTCP 私有访问

新建映射时选择 WSS 路径，再选 STCP、SUDP 或 XTCP 和默认访问设备。在访问者页添加本账号的其他访问设备。客户端使用设备证书和映射专属密钥，多个映射可共用设备业务端口。密钥只在创建或轮换时显示，保存到访问端的密钥文件后通过 `--secret-file` 或 `secret_file` 引用。将下载的访问者配置片段合入客户端配置，并填写顶层 `transport_token_file` 和 `gateway_endpoint`。

访问者页的「临时私有访问」按映射和本账号设备设置生效与到期时间。生效时间留空时立即启用，授权最长七天。签发会关闭该设备对此映射的旧连接。到期后网关结束中继，XTCP 不会获得超过同一到期时间的直连租约。手动撤销会终止信令并停止续租，信令不可达时由当前租约控制关闭上界。到期或撤销后，可在同一页面重新签发。 [临时授权入口](../crates/tunnel-management/src/private_access/grants.rs)

```powershell
.\target\release\client.exe --endpoint wss://127.0.0.1:8990 --root .\pki\root.pem --identity .\visitor --transport-token-file .\transport.token visit --gateway-endpoint wss://127.0.0.1:8989 --path /private/ssh --listen 127.0.0.1:10022 --protocol stcp --secret-file .\private-ssh.key
```

SUDP 的本地入口使用 UDP，多个来源分别保持会话和数据报边界。停用单个访问者仅撤销该设备的存量会话。轮换映射密钥撤销该映射的旧会话，客户端可以替换本地密钥文件后执行 `client reload`。无效的重载会保留正在使用的配置。

运行配置文件时，用 `client run --config client.toml --admin 127.0.0.1:18090 --admin-token-file admin.token` 启用回环管理入口。`client status`、`client reload` 和 `client stop` 使用相同的 `--admin` 和 `--admin-token-file`。通过 Bearer 认证访问 `GET /api/v1/visitors/{name}`，可查询单个访问者已生效的配置版本、监听状态和配置来源。访问者名称放在一个 URL 路径段内，中文和斜线应做百分号编码。

在主配置中设置 `visitor_store_file = "visitor-store.json"` 可启用访问者存储。客户端会在首次写入时创建 JSON 文件，父目录必须预先存在，同一个存储目录由一个运行中的客户端持有。通过 `GET /api/v1/visitors` 查看全部访问者，`POST /api/v1/visitors` 新增记录，`PUT`、`PATCH` 和 `DELETE /api/v1/visitors/{name}` 分别替换、启停和删除存储中的记录。`PATCH` 请求体为 `{"enabled":false}`。主文件及包含文件中的访问者仍通过配置重载管理。

新增和替换请求使用访问者的 `name`、`path`、`listen`、`protocol`、可选的 `enabled` 及私有协议所需的 `secret_file`。将密钥文件预先放到存储文件同目录的 `visitor-secrets` 子目录，请求只传其文件名。启用访问者需要配置独立的 `gateway_endpoint`。客户端会在持久化前校验配置和新增监听，失败时保留现有状态。存储文件路径变更需要重启。

提供端可配置 `provider_store_file = "store/targets.json"` 和 `provider_store_allow = ["127.0.0.1:6379", "[::1]:6379"]`。预先创建存储的父目录并设置独立的 `relay_endpoint`。通过同一个回环管理入口访问 `GET /api/v1/provider/targets` 查看来自主文件、包含项、插件和存储的许可目标。对集合发出 POST 新增记录，对 `/api/v1/provider/targets/{address}` 执行 PUT、PATCH 和 DELETE 分别替换、启停和删除存储记录。对地址使用百分号编码。POST 和 PUT 使用 `{"target":"127.0.0.1:6379","enabled":true}`，PATCH 仅传 `enabled`。API 写入受主文件的精确地址清单约束。网关仍负责管理实际映射，本地撤回许可应用于新连接，现有连接继续排空。

现有的设备业务 TCP 和 UDP 映射可把名称和内网目标委托给该映射的提供端。先在平台读取 `GET /api/v1/mapping-ownership/redis`，然后用同一路径提交 PUT，发送 `{"source":"local","expected_revision":"7","allowed_targets":["127.0.0.1:6379"]}`。用 GET 返回的版本替换示例中的数字。目标必须是精确的 IP 和端口。交接递增配置版本，接口返回新的 `desired_revision`。平台仍负责设备、路径、业务类型、访问权限和紧急停用。

提供端启用 `provider_store_file` 和回环管理后，用本机 Bearer 令牌请求 `PUT /api/v1/provider/mappings/redis`，发送 `{"expected_revision":"8","label":"内网 Redis","target":"127.0.0.1:6379"}`。填写交接后或最近一次成功发布的配置版本。设备须在线，目标同时通过平台委托和本机已启用的许可。GET `/api/v1/provider/mappings` 返回本地记录和确认版本。若发送中断，重复相同的 PUT 会复用已落盘的请求标识。成功更新后，新连接使用新目标，已有连接继续用建立时的目标。

平台可用 `{"source":"managed","expected_revision":"9"}` 对所有权接口执行 PUT，携带当前版本收回委托。现行映射随即恢复平台编辑权限，提供端先前保留的本地请求失去发布权限。

XTCP 直连需要服务端启用 UDP 探测，例如 `--p2p-probe 127.0.0.1:7004`。绑定通配地址时，用 `--p2p-advertise IP:端口` 显式公布客户端可达的地址，并在防火墙或容器发布对应 UDP 端口。双方从各自建连使用的 UDP 套接字探测，复用同一套接字建立双向认证的 QUIC；服务端通过已认证 WSS 交换限本次访问使用的 CA，并在双方准备好后提交直连。初始协商最长 3 秒。未开放探测、探测超时或当前网络无法建立直连时，同一映射自动经服务器中继。运行中的 TCP 断开后由应用重新连接。

可以在 XTCP 访问者配置中加入 `fallback = { path = "/backup", secret_file = "backup.key", direct_timeout_ms = 700 }`，指定另一个已授权的 STCP 路径。直连等待可设为 100 至 3000 毫秒，省略时为 3000 毫秒。配置后，直连未建立时仅尝试该 STCP 路径，备用路径失败时本次连接结束。单命令 `client visit` 对应 `--fallback-path`、`--fallback-secret-file` 和 `--fallback-timeout-ms`。备用路径使用自己的密钥和访问设备授权。

代理诊断显示 XTCP 探测入口、提供端能力、活跃会话、最近一次协商失败的阶段及最近成功路径。探测诊断分开显示两端是否发出请求、是否确认回程挑战，以及本次协商耗时。只有成功接管同次失败协商的中继才记为回落。路径转换按同一映射最近两次已确认路径计数，服务重启后重新累计。历史流量页的「客户端直连」按账号或提供端设备查看与导出访问端自报的字节量。访问端每 15 秒上报有变化的累计值，正常关闭时再上报并等待入库确认。未收到末次上报的连接在其建立时间桶中保留为未结算。强制配额、计费和独立核对不使用该自报结果。

默认使用网关通过 UDP 回程挑战确认的候选地址。可在客户端进程配置 `XIGEXB_P2P_STUN_SERVER=stun.example.com:3478`，使用直连套接字查询额外的 STUN 映射。网关接受与已确认候选 IP 相同的 STUN 结果，或按设备显式批准的其他 IP。STUN 查询使用协商总预算内的最多 320 毫秒，超时后继续使用网关候选。

同网或拥有多出口的设备还可设置 `XIGEXB_P2P_ASSISTED_ADDRESS` 为可达的本机 IP，端口取自本次 UDP 套接字。网关通过 `XIGEXB_P2P_ASSISTED_FILE` 在启动时加载 UTF-8 JSON，内容为设备 ID 到已批准 IP 列表的映射，如 `{"设备UUID":["192.168.50.20"]}`，请用实际设备 UUID 替换键。每端最多发布一条 STUN 结果和一条辅助地址。双方都支持附加候选时才交换，QUIC 仍须通过本次访问的双向证书验证。不同出口或限制严格的 NAT 仍可能使用中继。每次直连使用临时签发 CA，独立托管 P2P 签发 CA 仍待接入。

## HTTP、HTTPS 和 TCPMUX 公共入口

按需在 `server run` 添加对应的监听参数。以下示例使用回环地址，外部部署应将入口绑定到业务网络并发布对应端口。

```powershell
--http-proxy 127.0.0.1:8080 --https-proxy 127.0.0.1:9443 --tcpmux-proxy 127.0.0.1:1337
--https-terminate 127.0.0.1:8444 --https-identity-pem .\business.pem
```

在控制台打开“公网域名与路由”。管理员先分配域名，账号再为自己的域名创建路由并绑定来源安全组。HTTP 入口按 Host、路径及配置的 HTTP 用户选路。提供端应将路由目标加入本地许可列表。可设置 Basic 认证、Host 改写、请求头和响应头改写，以及强制 HTTPS。启用 HTTPS 终止时，可用与证书匹配的 SNI 访问相同 HTTP 路由。HTTPS 透传按 SNI 分流，由目标应用提供业务证书。TCPMUX 按 CONNECT authority 分流，普通模式由网关返回 200，透传模式由目标处理 CONNECT。

域名匹配不区分 ASCII 大小写，支持精确域名和 `*.example.net` 形式的通配域名。精确域先匹配，后续通配回退仅限同一账号。更换目标时，已有流按原目标排空。停用、删除、修改授权或更换安全组会关闭已有流。

HTTP、HTTPS 终止、HTTPS 透传和 TCPMUX 路由可为目标启用 PROXY protocol v1 或 v2。上游先解析协议头，再处理 TLS 或业务数据。地址来自网关实际接收的连接。HTTP 的每个后端工作连接均写入本次请求所属接入连接的地址。切换版本会关闭现有流，新连接采用当前设置。启用 PROXY 后，独立健康探测使用 v1 的 UNKNOWN 或 v2 的 LOCAL 帧。

可给公网路由配置 TCP 或 HTTP 健康检查，指定探测间隔、超时和连续失败阈值。HTTP 探测还可设置路径与请求头，收到 2xx 即视为成功。提供端需要允许探测目标。达到失败阈值后暂停新连接，探测成功后恢复。公网路由列表显示最近检查结果。

HTTP、HTTPS 终止、HTTPS 透传和 TCPMUX 路由可在表单中配置最多 8 个同账号目标。HTTPS 透传和 TCPMUX 使用 TCP 健康探测。网关轮询已在线且未被探测判定为故障的目标。在发送业务数据前建连失败时，网关会尝试组内其他目标。路由列表显示每个成员的在线和健康状态，整组共用路由的 Basic 认证和安全组。

业务证书使用一个 PEM 文件，按叶证书、可选中间证书链的顺序提供证书，并附一个匹配的私钥。替换时先写好完整文件再原子替换。服务每 5 秒核对候选文件，有效证书用于新连接，已有连接继续使用握手时的证书至对应连接或证书到期。HTTP 入口支持 HTTP/1.1 流式传输及 WebSocket。要保护外部 Basic 凭据，应使用 HTTPS 终止或在受信网络内访问。

## 声明式映射与项目空间

映射页的「清单预览与应用」接受 JSON 映射清单。预览会列出新增、更新和跳过项，并检查端口、设备及来源授权变化。确认应用时使用该次预览的基线，期间已有配置发生变动时须重新预览。整批校验通过后才发布。 [映射清单页面](../web/console/src/operations/MappingPlan.vue)

在控制台的空间选择器切换「个人空间」或团队项目。原有账号资源继续在个人空间，设备及映射的标识保持可用。项目管理员可配置成员角色、创建设备和映射，并签发仅用于当前项目的服务凭据。移除成员时，原会话立即失去该项目的访问权限，项目资产保留在空间内。公网域名仍须由平台管理员登记并分配给项目。 [项目空间页面](../web/console/src/projects/ProjectWorkspace.vue)

集成调用可用 `X-Xigexb-Project` 指定项目 UUID。服务凭据使用 `Authorization: Bearer`，项目范围来自凭据的登记绑定。凭据仅在创建时交付，撤销后原凭据请求会被拒绝。

## 原生 TCP 和 UDP 端口

在已有 `server run` 参数上添加 `--native-bind 127.0.0.1 --native-ports 18080,19000-19100 --native-max-ports-per-provider 8`。请根据部署环境选择监听 IP。未设置 `--native-bind` 时原生入口关闭。开启后，允许端口默认是 1024–65535，设备级上限默认不启用。TCP 和 UDP 可以共用端口号。

在控制台新建映射，选择“原生端口”，填写监听端口、提供端和内网目标。访问设备直接连接服务端设置的 IP 和端口。提供端使用已注册的设备证书、目标允许列表和启动时选择的中继传输。业务端口承载目标协议自身的认证及加密，例如 SSH 或 HTTPS。

管理员可在「端口资源」按端口号或端口组筛选，跨页勾选端口后批量调整。打开「协议目录」可查看实际入口状态。管理员可为内置协议保存、停用或清除展示名称，便于区分业务用途，入口状态仍随服务端配置更新。

原生 TCP 和 UDP 映射的「负载组」可添加最多 7 个同账号目标，加上主目标共 8 个。TCP 新连接和 UDP 新来源在可用成员间分配，首选目标建连失败时在发送业务数据前尝试其他成员。UDP 持续会话使用同一个后端，启用响应次数和超时策略时同一来源优先沿用上次选中的后端。端口授权、来源安全组和映射级总限额作用于整组，流量按实际提供端计量。

原生 TCP 映射可以对每个成员执行 TCP 建连或 HTTP 健康检查。HTTP 可设置路径和请求头，成功条件为 HTTP 2xx。失败达到配置阈值时，成员暂停接收新连接并继续接受探测。探测恢复后自动恢复接入。映射详情显示每个成员的设备在线和探测状态。

管理端保存前试绑定新端口。同端口更换内网目标时，现有 TCP 连接和 UDP 会话保留原目标，新连接和新会话使用新目标。更换外部端口时，TCP 已有连接可继续使用原目标，UDP 则在新端口建立新会话。停用及删除会关闭关联会话。停用释放系统监听并保留分配，删除释放分配。重启时恢复已启用的监听，绑定失败的映射可在详情页重试。每个 UDP 来源有独立会话，空闲 60 秒回收。队列满或响应超过按请求字节计算的额度时丢弃数据报。

## 安全组与入口防火墙规则

在控制台打开“安全组”，按需批量添加白名单或黑名单。每行填一个 IPv4、IPv6 或 CIDR。只允许指定来源时，将默认动作设为拒绝，再添加允许规则。需要封禁少量来源时，可将默认动作设为允许，再添加拒绝规则。数字越小优先级越高，相同优先级按列表顺序，首条命中即决定允许或拒绝。

规则可同时限制协议和网关入口端口，也可填写备注。只填起始端口时匹配一个端口，同时填写起止端口时包含两个边界。TCP 和 UDP 即使使用同一个端口也可独立授权。规则按网关直接看到的对端 IP 判定。来源经反向代理时，此 IP 是代理建立连接时使用的地址。

在映射或公网路由中绑定本账号的安全组。HTTP、HTTPS 终止、HTTPS 透传、TCPMUX、原生 TCP/UDP 和设备业务入口按实际接入协议与监听端口判定。可用“命中预览”输入来源 IP、协议和入口端口确认结果。

安全组存在绑定时，编辑停用和删除操作会返回冲突。通过安全组列表的停用操作预览受影响的入口并确认，系统会保留绑定、拒绝这些入口的新连接，并发起对存量会话的撤权。预览后绑定发生变化时需要重新确认。重新启用后按规则处理新连接。更换安全组或解除绑定需单独确认，解除绑定会撤去该安全组的来源限制。失联的 XTCP 直连按其授权租约收敛。

原生 TCP 映射可选择向上游发送 PROXY protocol v1 或 v2，默认关闭。开启前请确认上游能解析该版本，切换版本会关闭该映射的已有连接。协议头里的地址与端口来自网关接入连接。

在「穿透映射」详情中可分别设置入向和出向的映射共享额度及单连接额度，各自设置速率与突发容量。数据同时消耗两层额度，已有连接在配置保存后使用新限额。TCP 超出额度时等待，UDP 超额时丢弃完整数据报，按数据报来源维护单会话额度。XTCP 经服务器中继时适用限速。

在设备凭据页可以设置提供端的双向单连接默认限速。映射的单连接配置按方向优先，未设置的方向继承实际接入的提供端默认值。映射共享额度独立计算，凭据变更会应用到已有的网关中继连接。

XTCP 使用访问端信令连接的对端 IP 和设备业务监听端口判定。服务端通过信令撤销直连。信令失联时，直连最迟在当前租约到期后断开，单次租约最长 30 秒。控制、报名、中继和管理端口由各入口的认证及部署环境的防火墙保护。

## HTTP 与 HTTPS 反向代理插件

`http2http` 和 `http2https` 把回环监听上的 HTTP/1.1 请求转发给固定的私网或回环地址。将映射的提供端目标设为插件的 `listen`。启动时，客户端会把该地址加入本地允许列表。

```toml
[[plugins]]
type = "http2http"
listen = "127.0.0.1:18082"
upstream = "192.168.1.20:8080"
rewrite_host = "inventory.internal"
request_headers = { "X-Application" = "inventory" }

[[plugins]]
type = "http2https"
listen = "127.0.0.1:18083"
upstream = "192.168.1.20:8443"
tls_server_name = "inventory.internal"
tls_ca_file = "inventory-ca.pem"
rewrite_host = "inventory.internal"
```

HTTPS 上游使用 `tls_ca_file` 中的 PEM 信任根校验服务器证书和 `tls_server_name`。如果业务应用需要在提供端插件终止 TLS，可以用 `https2http` 在回环地址接收 TLS 1.3 连接，再转发到固定的 HTTP 上游。

```toml
[[plugins]]
type = "https2http"
listen = "127.0.0.1:18084"
upstream = "192.168.1.20:8080"
tls_cert_file = "service-chain.pem"
tls_key_file = "service-key.pem"
```

`https2https` 同时配置监听证书和上游信任根。下面的配置在回环地址接收 TLS 1.3 连接，然后重新建立一条 HTTPS 连接访问固定上游。监听证书用于客户端校验，`tls_server_name` 用于上游 SNI 和证书名称校验。

```toml
[[plugins]]
type = "https2https"
listen = "127.0.0.1:18085"
upstream = "192.168.1.20:8443"
tls_cert_file = "service-chain.pem"
tls_key_file = "service-key.pem"
tls_server_name = "inventory.internal"
tls_ca_file = "inventory-ca.pem"
rewrite_host = "inventory.internal"
```

相对文件路径以主配置目录为准，私钥应放在静态文件发布目录之外。`rewrite_host` 可省略，省略时保留请求的 `Host`。请求和响应体按流转发。插件会移除逐跳头和请求中的转发来源头，并拒绝 `CONNECT`、协议升级、代理形式的请求目标和 `Expect`。插件配置变更后重启客户端。

## TLS 到原始 TCP 插件

`tls2raw` 在客户端的独立回环端口接收 TLS 1.3，完成握手后拨号到固定的私网或回环 TCP 地址，并双向转发解密后的字节流。公开访问时，在服务端创建 TCP 映射，将目标设为插件的 `listen`。访问方通过映射进行 TLS 握手，并校验证书和服务名称。

```toml
[[plugins]]
type = "tls2raw"
listen = "127.0.0.1:18086"
upstream = "192.168.1.20:9000"
tls_cert_file = "service-chain.pem"
tls_key_file = "service-key.pem"
```

每个插件监听最多处理 128 个连接，TLS 握手和上游拨号各限时 5 秒。证书和私钥的相对路径以主配置目录为准，私钥应放在静态文件发布目录之外。修改配置或替换证书后重启客户端。

## HTTP 正向代理与 CONNECT 插件

`http_proxy` 在客户端的回环端口接收 HTTP/1.1 正向代理请求和 CONNECT。它先校验 Basic 凭据，再按 `allowed_targets` 查找固定目标。普通请求以 `http://` 绝对地址到达插件，未指定端口时使用 80。HTTPS 通过 CONNECT 建立隧道。目标只允许私网或回环地址。通过穿透访问时，将受授权的私有 TCP 映射指向插件的监听地址。

```toml
[[plugins]]
type = "http_proxy"
listen = "127.0.0.1:18087"
http_user = "reader"
http_password_file = "connect.password"
allowed_targets = { "inventory.internal:80" = "192.168.1.20:8080", "inventory.internal:443" = "192.168.1.20:8443" }
```

密码文件路径相对于主配置目录。更新配置后需重启客户端。

## SOCKS5 插件

`socks5` 在回环端口要求用户名和密码认证。TCP CONNECT 可使用域名、IPv4 或 IPv6，只连接 `allowed_targets` 中指定的固定地址。启用 `allow_bind` 后，BIND 在回环临时端口等待最多 15 秒，只接受白名单中对应的确定源 IP 和源端口。启用 `allow_udp` 后，同一身份的 TCP 控制连接持有回环 UDP 关联，发往白名单的 IPv4、IPv6 或域名目标。UDP 支持完整报文，TCP 关闭或 UDP 关联闲置 60 秒后释放。两个扩展命令默认关闭。

```toml
[[plugins]]
type = "socks5"
listen = "127.0.0.1:18088"
username = "operator"
password_file = "socks5.password"
allowed_targets = { "inventory.internal:8080" = "192.168.1.20:8080" }
allow_bind = false
allow_udp = false
```

密码文件路径相对于主配置目录，更新配置后重启客户端。

## 静态文件插件

在提供端的主 TOML 配置中添加以下条目。JSON 主配置使用同名字段组成的 `plugins` 数组。相对路径以主配置所在的目录为准。

```toml
[[plugins]]
type = "static_file"
listen = "127.0.0.1:18081"
local_path = "site"
strip_prefix = "assets"
http_user = "reader"
http_password_file = "static-file.password"
```

`client run --config` 启动插件并把回环监听地址加入本地目标许可。将现有 TCP 或 HTTP 映射的目标设为 `127.0.0.1:18081`，通过映射入口请求 `/assets/` 或 `/assets/name.html`。若 HTTP 入口另有 Basic 认证，保留一处认证以便客户端使用单个 Authorization 请求头。使用 HTTP Basic 时，请通过 HTTPS 访问公网入口。

`local_path` 是指定的发布目录。GET 和 HEAD 支持按 MIME 类型响应、条件请求和单段或多段字节范围。客户端接受 gzip 时，完整响应可流式压缩。目录地址自动补齐结尾斜线，有 `index.html` 时优先返回该文件。需要列出没有索引页的目录时设置 `directory_listing = true`。省略 `strip_prefix` 时使用根路径。省略用户名和密码文件即可关闭插件认证。插件设置变更和密码文件更换在重启客户端后生效。

## Unix 域套接字插件

在 Linux 或 macOS 上，将下面的条目加入提供端的主 TOML 配置。JSON 主配置使用相同字段组成的 `plugins` 数组。

```toml
[[plugins]]
type = "unix_domain_socket"
listen = "127.0.0.1:18082"
unix_path = "run/service.sock"
```

`unix_path` 指向本地服务的流套接字，相对路径从主配置目录解析。将现有 TCP 映射的目标设为回环监听 `127.0.0.1:18082` 即可转发。客户端运行账号需要有权访问套接字，套接字所在目录应由该服务或本机管理员管理。目标变化需要重启客户端。Windows 上配置该插件会在校验和启动时报错。

## 数据库与账号

| 数据库 | 启动方式 |
| --- | --- |
| SQLite | 默认，`--data` 指定目录。自动创建 `state.db`，WAL、短事务、外键和 5 秒锁等待 |
| PostgreSQL | `init-admin` 与 `run` 均加 `--database postgres`，设置环境变量 `XIGEXB_DATABASE_URL` 为 PostgreSQL 连接字符串 |
| MySQL | `init-admin` 与 `run` 均加 `--database mysql`，设置同名环境变量为 MySQL 连接字符串 |

首次部署 PostgreSQL 或 MySQL 时，请创建专用数据库，并授予服务端使用的数据库账号建表和写入权限。

`server run` 使用 `--admin-password-file`、`XIGEXB_ADMIN_PASSWORD_FILE` 或 `XIGEXB_ADMIN_PASSWORD` 读取初始密码。初始化完成后按现有密码登录。已使用外部签发材料的实例沿用原 `--pki` 和原通信口令文件或口令环文件，已有通知配置还需沿用原通知包装密钥。

托管模式通过 `managed/installation.id` 和 `managed/database.id` 将数据卷及运行材料绑定到数据库。托管材料缺失时，恢复原卷和同一代次材料再启动。升级步骤和历史制品的数据库访问隔离见 [内置逐级升级](13-deployment-and-operations.md#2-内置逐级升级)。

控制台支持管理员、操作员和只读账号。操作员可以配置自己的设备和映射，只读账号可以查看自己的资源。设备、映射和运行统计均按账号隔离。映射关联的提供端和访问端必须属于同一账号，同名路径可由不同账号独立使用。当前在线情况可在概览查看，落库流量汇总可在历史流量页查询。

历史流量按筛选条件在服务端分页，最新时间桶优先，同一时间桶按账号和设备稳定排序。CSV 分批读取并导出筛选范围内的全部结果，读取批次期间仍在写入的时间桶可能更新。控制台允许取消下载，超时为 120 秒。调用 `GET /api/v1/history/traffic` 时传入 `limit` 启用分页，可将响应里的 `next_cursor` 传给后续请求，单页最多 200 条。

用 `server run --flow-journal ./data/traffic-journal` 或 `XIGEXB_FLOW_JOURNAL` 启用流量统计恢复日志。目录的父级须存在，服务账号须有写入权限，每个运行实例使用自己的持久目录。采样批次先落盘再写数据库，重启时优先重放，数据库在聚合事务中记录确认水位。日志只有一个待确认批次，上限 32 MiB。写入失败时任务报错并保留待提交批次，已接受的连接继续传输。校验失败或日志属于其他数据库时，启动会报错，并保留原文件供恢复。备份和恢复数据库时应配对保管日志目录。

每批默认扫描最多 256 台设备。用 `--flow-batch-devices` 可将上限设为 1 至 1024。每次采集最多扫描 16 批，未处理的设备在下次采集时接着扫描。每个批次的设备和账号汇总一起提交。单批失败时，已经提交的批次可继续查询。

统计覆盖已落盘的中继采样批次。服务强杀时仍可能丢失当前采样窗口，或尚未来得及成功写盘的数据。Unix 文件系统会同步日志文件与目录，Windows 验证范围以进程恢复为准。

### 备份与受控恢复

1. 排空业务并停止 Tunnel 服务及自动拉起机制。在同一停机窗口保存数据库、`--data` 数据目录、已启用的流量日志目录和部署所需的外部密钥材料。离线根按原有权限单独归档。在备份清单记下数据库引擎版本、服务端版本、备份时间和配套数据卷。把备份之后发生的吊销、邀请撤销和授权变更保存在独立的运维记录中。
2. 将备份还原到隔离目标，再使用支持该结构版本的服务端启动。SQLite 可使用 `.backup` 保存一致副本，或在确认没有活动连接后用同一快照保留 `state.db` 及仍存在的 WAL 文件。PostgreSQL 可用 `pg_dump --format=custom` 保存数据库并用 `pg_restore` 还原。MySQL 可用 `mysqldump --single-transaction --no-tablespaces` 保存并还原到专用库。外部数据库的账号、对象归属及写权限按目标实例准备。托管部署需要同一恢复点的数据库和数据卷，外部部署需要原 PKI、通信口令及对应的通知包装密钥。
3. 历史制品首次迁入带版本门槛的实例时，SQLite 切换到独立服务账号并收紧恢复卷权限。PostgreSQL 停用旧登录角色并终止其活动会话。MySQL 锁定旧账号、回收旧写权限并终止其活动会话。部署前检查旧账号已无写入路径。
4. 隔离外部接入，使用管理员登录核对结构升级、材料代次和应用数据。按备份之后的外部运维记录重新执行设备吊销、邀请撤销及授权限制，确认重启后仍然生效，再开放设备入口和业务映射。缺少可验证的撤权记录时，沿用受控恢复模式重新确认设备身份。 [证书恢复约束](08-certificates-and-security.md)

### PostgreSQL 与 MySQL 主备网关

两个网关使用同一写入数据库，每台设置不同的 `--gateway-node-id` 或 `XIGEXB_GATEWAY_NODE_ID`。SQLite 使用本机数据卷。候选节点查验数据库版本，在接管前等待租约和旧业务数据库会话释放。普通外部库实例也参加选举，数据库已有活动网关时退出。节点通过服务管理器在异常退出后重新进入候选状态。

为所有候选节点准备相同的在线 PKI、独立报名 CA、当前通信口令及启用的通知包装密钥，保持各节点的数据目录和流量待确认日志各自独占。托管模式可以在受控窗口内准备同代材料，确保证书、口令和数据库记录随轮换同步。节点使用一致的公布主机名、协议和原生端口范围。

在两端启用独立指标入口，由负载均衡或路由接管机制通过 `/healthz` 选择活动节点，按同一结果切换访问、控制、中继、报名和业务协议的入口。清除旧节点转发和残余连接，确保直接访问旧节点也受网络入口围栏约束。跨站共用同一具备单写者围栏的数据库。既有连接在故障时中止，客户端重连后按原设备身份和已持久化的映射建立新连接。

数据库租约为 12 秒，每 2 秒续租。进程按请求开始时间计算本地 9 秒截止点，未续租时关闭全部入口和连接。接管还需等待旧 SQL 会话释放，测量恢复时间时包含备节点恢复监听、业务入口切换和设备重连。旧节点未落库的流量日志可在受控恢复时按原日志身份重放，统计水位留在共用数据库。

### 在数据库引擎之间迁移

使用 `xigexb-tunnels migrate-database` 在 SQLite、PostgreSQL、MySQL 中选择不同引擎。先阻断新流并停止源库及目标库的所有网关，等待旧连接清理和最后的流量汇总。保留源库的一致备份、对应的数据目录、托管与外部安全材料、撤权记录和统计日志。源库须先完成当前版本的数据库升级，目标库使用空库。

SQLite 端传入 `--source-data` 或 `--target-data`。外部数据库使用 `XIGEXB_SOURCE_DATABASE_URL` 或 `XIGEXB_TARGET_DATABASE_URL` 提供连接地址和运行凭据。下例将 SQLite 状态迁移至空 PostgreSQL，目标库凭据从环境读取。

```bash
xigexb-tunnels migrate-database \
  --source-database sqlite --source-data ./data \
  --target-database postgres
```

程序在持有两库的排他锁时冻结源库，按依赖顺序复制业务数据。目标数据和提交回执在同一事务写入，每张表以行数和内容摘要复核。设备、资源、凭据绑定、撤权状态和已提交的统计保留原有标识。目标启动前沿用原有同代的 PKI、通信口令和包装密钥，并保留或恢复经核对的统计日志。完成管理员登录、旧设备重连和撤权复核后恢复入口转发。

连接中断或迁移结果不明时用原参数重试。目标有完成回执时返回已提交。目标确认尚未提交且业务表已回滚为空时，可用原参数追加 `--abort` 解冻源库。已成功交接的源库保持冻结，灾难恢复继续按已选恢复点和撤权记录操作。

## SSH 反向 TCP 接入

独立网关适合已有 OpenSSH 的主机。为网关准备 Ed25519 主机私钥，配置每个用户可用的 Ed25519 公钥和固定反向监听地址。

```json
{
  "host_key": "ssh_host_ed25519_key",
  "users": [
    {
      "username": "edge",
      "public_keys": ["ssh-ed25519 <替换为设备公钥内容>"],
      "listen": ["127.0.0.1:22022"]
    }
  ]
}
```

```sh
server serve-ssh-gateway --listen 127.0.0.1:7022 --config ssh-gateway.json
ssh -N -o ExitOnForwardFailure=yes -R 127.0.0.1:22022:127.0.0.1:22 -p 7022 edge@gateway.example.net
```

实际远程接入时将网关监听改为设备可达的地址，并在设备端预置网关主机公钥。配置授权固定 TCP 端口。每个用户名独占其配置的监听端点，设备离线后网关释放端口。业务目标由发起 OpenSSH 连接的设备选择。

网关每 2 秒读取授权 JSON。请写好完整文件后原子替换。删除公钥后，网关断开使用该公钥认证的会话。撤销监听端点后，网关立即关闭对应监听和业务流。无效配置保留最近通过校验的授权。更换主机密钥需要重启网关。

### 使用平台账号授权

在管理台「账号与权限」的「SSH 反向监听授权」中选择已完成首次改密的管理员或操作员，配置一把 Ed25519 公钥及最多 16 个固定 TCP 端口。公钥和端口分别只能归属一个账号。OpenSSH 的连接用户名使用平台账号名。

使用平台服务的同一个数据库启动 SSH 网关。通过 `--managed-forward-bind` 和 `--managed-forward-ports` 限制该实例可监听的业务地址及端口。平台端口组另外约束端口授权，平台授权只对该网关部署范围内的端口生效。

```sh
server serve-ssh-gateway --listen 127.0.0.1:7022 --data ./data \
  --managed-host-key ./ssh_host_ed25519_key \
  --managed-forward-bind 127.0.0.1 --managed-forward-ports 22022,22023
```

PostgreSQL 或 MySQL 使用 `--database postgres` 或 `--database mysql`，并配置与平台服务一致的 `XIGEXB_DATABASE_URL`。网关每 2 秒刷新授权，单次读取最多等待 3 秒。账号、公钥或端口撤权后关闭对应业务流。授权查询失败时关闭当前平台授权，查询恢复后接受重新认证和申请监听。主机私钥由部署方保存，管理台只接收客户端公钥。

## 服务端准入钩子

可为 `server run` 重复传入 `--device-login-hook 127.0.0.1:18090` 配置最多四个回环 HTTP 端点，插件和服务端需共用同一网络命名空间。网关验证设备身份和通信口令后，按顺序发送 `POST /api/v1/hooks/device-login`。请求包含版本、事件、请求 ID、设备、归属账号、设备角色和套接字来源。插件返回 HTTP 200 和 `{"decision":"allow"}` 或 `{"decision":"deny"}`。

全部插件放行后才建立新控制会话。拒绝、超时、错误响应或并发达到上限时拒绝此次登录，记录 `device_login_hook` 操作审计。整链时限默认 1,000 毫秒，并发默认 32，可用 `--device-login-hook-timeout-ms` 和 `--device-login-hook-max-inflight` 调整。

使用 `--control-heartbeat-hook` 和 `--work-connection-hook` 配置控制心跳及工作连接准入。对应路径为 `/api/v1/hooks/control-heartbeat` 和 `/api/v1/hooks/work-connection`，使用相同的决策响应。每条链独立配置至多四个端点、整链时限和并发，调整参数后缀为 `-timeout-ms` 和 `-max-inflight`。心跳准入失败会结束该控制会话。工作连接钩子在认证之后和目标拨号之前检查 WSS、QUIC、KCP、TCP/TLS 和 WS 内层 TLS 的新工作连接，请求带 `transport` 字段。工作连接准入失败只拒绝本次新连接。审计动作分别为 `heartbeat_hook` 和 `work_connection_hook`。

| 参数 | POST 路径 | 行为 |
| --- | --- | --- |
| `--new-proxy-hook` | `/api/v1/hooks/new-proxy` | 决定映射能否写入。放行可返回 `{"decision":"allow","label":"新展示名称"}`，后续端点读取修改后的名称。 |
| `--close-proxy-hook` | `/api/v1/hooks/close-proxy` | 停用或删除完成并关闭存量连接后通知。扩展异常记录审计，资源保持关闭。 |
| `--new-user-connection-hook` | `/api/v1/hooks/new-user-connection` | 业务通过网关的既有授权后，在分配工作连接或协商直连前决定是否接入。UDP 按来源会话检查，XTCP 中继回退使用新接入的授权判断。 |

这三类事件发送版本、事件、请求 ID、资源归属以及 `route` 内的 `path`、`kind`、`provider`。注册额外携带 `label`，业务接入额外携带来自实际套接字的 `source_ip` 和适用时的 `device_id`。管理台单条和批量应用均执行注册准入，预览只计算差异。每条链使用与已有钩子相同的时限、并发和响应契约。

## 告警与通知

启动 `server run` 前，设置环境变量 `XIGEXB_NOTIFICATION_KEY_FILE` 指向通知加密密钥文件，或设置 `XIGEXB_NOTIFICATION_KEYRING_FILE` 指向密钥环文件。每个密钥由 32 个随机字节经无填充 Base64URL 编码生成。Unix 文件权限可设为 `0600` 或 `0400`，Windows 使用文件权限限制读取账号。服务端使用密钥加密机器人令牌、Webhook 凭据和 SMTP 密码。恢复数据库备份时需要保留该备份使用的密钥。未配置密钥时，通知历史仍可查看，发送和配置写入不可用。

在控制台“告警与通知”配置钉钉、企业微信、飞书、Webhook 或 SMTP 渠道。发送测试返回投递 ID，接收端确认结果出现在投递记录。HTTP 渠道默认使用 HTTPS 443，SMTP 使用 TLS 465 或 STARTTLS 587。通过 `XIGEXB_NOTIFICATION_PRIVATE_HOSTS` 可为自建渠道批准特定域名与私网地址，格式为 `主机=IP`，多个条目用分号分隔。通过 `XIGEXB_NOTIFICATION_CA_FILE` 可添加自建 CA 的 PEM 信任根。

持久化告警支持设备离线、设备证书到期、定时任务失败、网关证书到期和网关轮换失败。数据库不可用场景使用最近验证的运维渠道尽力发送，故障期间不产生持久化投递记录。Webhook 可用 `X-Notification-Id` 去重。启用 HMAC 时，对 UTF-8 文本 `Unix秒.投递ID.` 后接原始 JSON 字节计算 HMAC-SHA256，结果使用标准 Base64 编码。

## 文件日志

服务端和客户端默认将日志写入标准输出。用 `--log-dir <目录>` 或 `XIGEXB_LOG_DIR` 启用文件日志后，分别写入 `server.log` 和 `client.log`。`ERROR` 同时写入文件和标准输出，其余日志只写文件。命令输出的检查结果和 JSON 仍走标准输出。

`--log-level` 与 `XIGEXB_LOG_LEVEL` 支持 `debug`、`info`、`warn`、`error`，默认 `info`。命令行参数优先于环境变量。两者都未设置时，兼容以 `RUST_LOG` 指定上述单个级别。

日志在 UTC 日期切换或活动文件达到 100 MiB 时轮换。进程启动时也会检查上次活动文件是否需要轮换。归档在后台以 gzip 压缩，分别保留最近 30 份服务端或客户端归档。若压缩未完成，原文件保留并在下次启动时重试。同一活动日志文件只允许一个进程使用。多实例部署请分别指定日志目录。

容器启用文件日志时可将日志目录放在已挂载且可写的状态目录下，也可以将独立持久卷挂载到 `--log-dir` 指定的位置。目录须允许镜像运行用户 UID/GID 10001 写入。

## Prometheus 指标

用 `server run --metrics 127.0.0.1:9100 --metrics-token-file metrics.token` 启用独立监听。口令文件保存 32 字节随机数的无填充 Base64URL 编码。在 Prometheus 的 `authorization.credentials_file` 中引用该文件抓取 `/metrics`。`/healthz` 可直接探活。监听非回环地址时，需要额外提供 `--metrics-tls-cert` 和 `--metrics-tls-key`，Scrape 配置使用 HTTPS 并校验证书。

指标使用 `xigexb_tunnel_` 前缀，按当前网关进程汇总设备、映射、会话、流量和错误。累计计数从进程启动时开始；需要按账号或映射查看持久化用量时使用管理台报表。

## 容器构建

Dockerfile 提供 `server` 与 `client` 两个构建目标。两个镜像均基于 `scratch`，运行身份为 UID/GID 10001。Linux Compose 使用宿主机网络，浏览器直接访问宿主机回环管理入口。默认数据卷在首次挂载时继承运行用户的权限。使用自定义绑定目录时需授予 UID/GID 10001 读写权限。

首次启动时在 Bash 中读取密码并构建镜像。安装的 Compose 命令为 `docker-compose` 时可直接替换下方的 `docker compose`。

```bash
read -rsp '初始管理员密码：' XIGEXB_ADMIN_PASSWORD
printf '\n'
export XIGEXB_ADMIN_PASSWORD
docker compose up -d --build
unset XIGEXB_ADMIN_PASSWORD
```

在宿主机打开 `http://127.0.0.1:8443`，用 `admin` 和初始密码登录。登录成功后可执行 `docker compose up -d --force-recreate` 清除容器环境中的初始密码。保留同一个 Compose 项目及其数据卷，重建后继续使用现有密码。接入外部数据库时配置 `XIGEXB_DATABASE=postgres` 或 `mysql`，并提供 `XIGEXB_DATABASE_URL`。

远程访问通过部署主机上的受信 HTTPS 反向代理，后端仍指向回环管理入口。二进制使用 `--admin-secure-cookie`，Compose 设置 `XIGEXB_ADMIN_SECURE_COOKIE=true`，使登录及退出响应都携带 `Secure`。将反向代理设为控制台唯一的远程入口，并在外部 URL 使用 HTTPS。

```sh
docker build --target server -t xigexb-tunnels .
docker build --target client -t xigexb-tunnelc .
```

构建主机无法拉取构建镜像时，可用 `Dockerfile.runtime` 打包预编译产物。构建上下文包含与运行平台匹配的静态 `server`、`client` 和前端 `console/`。使用 `install -d -m 0700 state/data` 准备服务端的空数据目录，镜像会将其归属设置为 UID/GID 10001。

客户端原生构建覆盖 Windows x64、Linux x64 和 ARM64、macOS Intel 和 Apple Silicon。仓库的客户端构建工作流在对应平台编译并检查入口。

## 证书与凭据轮换

在设备证书轮换页可设置自动轮换提前量、发起手动换证和查看历史。提前量以设备证书到期时间为准，默认 12 小时。离线设备等待重新连接，领取前可以取消。设备本地生成新私钥、核验签发证书并保存，然后使用新证书重新连接。服务端收到新证书的双向认证后切换活动代次，拒绝使用旧证书建立新连接。已建立的中继连接最多排空一小时，且受双方证书有效期限制。

管理员密码可在控制台手动修改。

管理员可在证书轮换中心查看网关叶证书、设置自动换钥周期、手动续签或更换私钥。手动操作需验证当前管理员密码。网关把当前身份保存在 `--data` 指定目录下的 `gateway/gateway-identity.json`。这个目录需要由运行账号控制并可写，备份时按私钥材料保护。后续握手使用新证书，已有连接继续受原证书到期时间约束。

### CA 与根证书切换

默认托管部署继续沿用原数据卷。在离线环境生成后继签发材料，向服务端提供在线中间 CA 的证书、私钥和公开根，并设置 `XIGEXB_PKI_SUCCESSOR_DIR`。在「证书与凭据轮换 → 网关与凭据」按顺序准备重叠信任、启用后继 CA、撤下旧根。每个阶段将验证后的文件发布到 `managed/generations/<代次>`，数据库选定代次后，使用原启动配置重启服务端。页面会核对运行中加载的代次。对异根切换，在启用后继 CA 前向客户端分发该代次中的 `pki/root.pem`。撤旧前，服务端核对未吊销且仍有效的设备证书，旧根仍被使用时阻止发布。托管报名根的公开文件随代次保留，两类根私钥各自离线保管。

外部 `--pki` 部署也可以在同一个页面准备阶段。根据操作记录中显示的输出目录重新配置 `--pki` 并重启。命令行部署可按以下流程进行。

用 `server init-pki` 生成后继签发目录和离线根目录。准备阶段检查证书、私钥和签发链，并写入尚不存在的目录。部署时只分发各阶段目录中的 `root.pem` 给客户端，服务器保留中间 CA 私钥。若运行时指定了 `--host`，准备各阶段时使用同一个值。

1. 执行 `server stage-pki --phase trust --current pki-current --successor pki-next --output pki-overlap`。以 `server run --pki pki-overlap` 启动服务端，把 `pki-overlap/root.pem` 分发到各客户端并验证原证书仍能连接。这个阶段继续使用当前 CA 签发。
2. 客户端部署重叠信任包后，执行 `server stage-pki --phase activate --current pki-overlap --successor pki-next --output pki-active`，重启服务端并指定 `--pki pki-active`。验证网关证书已经由后继 CA 签发，再通过设备轮换更新已登记设备的证书。
3. 确认所有仍需接入的设备已使用后继 CA 签发的证书后，执行 `server stage-pki --phase retire --current pki-active --output pki-retired`。把 `pki-retired/root.pem` 分发到客户端，并以 `--pki pki-retired` 重启服务端。撤旧后，仍依赖旧根的设备需要更新证书才能连接。

每次启动沿用同一个 `--data` 和数据库配置。目录预检不会切换在运行的签发者，切换由运维人员分发信任包、重启并验证握手。

沿用当前根证书时，在离线环境执行 `server issue-pki-successor --offline-root pki-offline --output pki-next`，把生成的 `pki-next` 签发目录交给服务端运维人员，离线根私钥保存在原处。按前两步启用后继 CA 即可，客户端信任包继续使用原根。

### 通知密钥轮换

托管部署通过 `XIGEXB_NOTIFICATION_SUCCESSOR_KEYRING_FILE` 选择候选密钥环。新写入密钥使用从未使用过的编号，保留当前可读密钥，然后在管理台执行「发布后继密钥环」并重启。启动时设置 `XIGEXB_NOTIFICATION_AUTO_REWRAP=true` 可以自动开始迁移，也可以在管理台手动执行。迁移完成后，候选环可移除已退役的读取密钥并保留相同的当前写入密钥，重新发布前会确认所有在库密文均可用该环读取。配置文件与代次目录按现有密钥文件的权限要求保管。备份恢复需要使用同一恢复点的数据库和托管卷。

外部密钥环仍由部署配置管理，加载后可在轮换页迁移和核对在库密文。命令行可以使用下列流程。

切换到密钥环时，将原单密钥文件的内容填入 `old`，另生成 `new`。`active` 指定新写入使用的密钥编号。`legacy` 指定读取旧版无编号密文使用的密钥，可以在迁移结束后移除。后续密钥轮换应为每把新密钥选择新的编号。

```json
{"active":"new","legacy":"old","keys":{"old":"<旧密钥>","new":"<新密钥>"}}
```

1. 取消 `XIGEXB_NOTIFICATION_KEY_FILE`，改用 `XIGEXB_NOTIFICATION_KEYRING_FILE`，然后重启所有访问同一数据库的服务端。确认这些进程已用新密钥写入后，再开始迁移。
2. 执行 `server rewrap-notification-keys --data state --keyring old-new.json`，数据库参数与服务端一致。传入每批输出的 `--after-id` 扫描后续批次，直至游标显示“无”。遇到冲突时从头重扫。命令中断后可重新运行，已完成的行会通过真实性检查并跳过。
3. 准备只包含新密钥的密钥环，从头分批执行 `server rewrap-notification-keys --data state --keyring new-only.json --verify-only`。所有批次通过后，改用这个密钥环重启服务端。需要恢复旧数据库备份时，使用与该备份匹配的密钥。

### 原生通信口令轮换

服务端使用 `--transport-token-ring-file transport-ring.json` 启用口令环。首次迁移时以 `{"revision":1,"active":"<当前口令>"}` 启动，客户端继续使用各自的单口令文件。口令使用同一格式，由 32 个随机字节经无填充 Base64URL 编码。Unix 口令环只允许文件所有者读写，Windows 通过文件权限限制读取账号。

1. 在同一目录写入完整的新配置，再原子替换 `transport-ring.json`。把 `revision` 递增，`active` 改为新口令，并设置 `"previous":{"token":"<当前口令>","expires_at":<Unix 秒>}`。旧值必须是切换前正在使用的口令，截止时间距加载时最多一小时。服务端每两秒检查文件，日志中的“通信口令环已生效”记录已启用的版本和旧口令截止时间。
2. 安全分发新口令，逐台替换单口令文件并重启客户端。重启会结束该客户端进程的连接。注册、控制、访问和 WSS／KCP／QUIC 中继工作流均需通过双向 TLS 和当前口令校验。
3. 迁移完成后发布更高版本，只保留新 `active`。在旧口令截止前也可以用此步骤提前撤下旧值。即使之后未更新文件，旧口令到期也无法用于新的 WSS 升级或 QUIC 工作流。已完成升级的控制和业务会话继续受原证书、设备授权和会话期限约束。

服务端读取完整且合法的新配置后才会发布，坏文件保留上一份有效配置。运行时口令环版本只能递增，同一代旧口令的截止时间保持固定。重启时以部署目录中的完整文件为准。容器部署应挂载口令环所在目录，使同目录原子替换对容器可见。

管理员可在「网关与凭据」查看当前口令模式、版本、成功加载时间和旧口令截止时间。文件读取或校验失败时，页面继续显示正在生效的版本。恢复同一有效配置时，加载状态恢复，成功加载时间保留为该版本生效时刻。口令计数从网关进程启动起累计。旧口令从配置中撤下后，其后续尝试计入其他口令拒绝。计数覆盖通过双向 TLS、到达口令校验阶段的请求。
