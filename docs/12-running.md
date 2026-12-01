# 运行指南

本文记录当前版本的运行命令、部署模式和恢复步骤。完整交付目标见 [部署、升级与运维方案](13-deployment-and-operations.md)。

首次构建和本机登录按 [快速开始](quickstart.md) 完成。默认监听、CLI 和认证方式见 [运行参考](runtime-reference.md)。

| 操作 | 章节 |
| --- | --- |
| 部署入口 | [Nginx 管理入口](#nginx-管理入口) · [Tunnel 公网业务入口](#httphttps-和-tcpmux-公共入口) |
| 注册设备、选择工作中继 | [设备注册](#设备注册与第一条映射) · [中继配置](#独立入口与中继传输) |
| 私有访问和公网入口 | [私有访问](#stcpsudp-与-xtcp-私有访问) · [原生端口](#原生-tcp-和-udp-端口) · [安全组](#安全组与入口防火墙规则) |
| 维护实例 | [数据库与账号](#数据库与账号) · [容器构建](#容器构建) · [证书与凭据轮换](#证书与凭据轮换) |
| 观察运行状态 | [告警与通知](#告警与通知) · [文件日志](#文件日志) · [Prometheus 指标](#prometheus-指标) |

## 设备注册与第一条映射

本节接续快速开始。先在离线环境准备独立报名根 CA。首次安装可将其公开证书放在签发材料目录的 `enrollment-root.pem`。也可在启用报名时通过 `--enrollment-client-ca` 指定该公开证书。停止本机服务后增加报名监听参数。

```powershell
.\target\release\server.exe run --data .\data --host 127.0.0.1 --enroll 127.0.0.1:8992 --enrollment-client-ca .\enrollment-root.pem
$rootCert = '.\data\managed\materials\pki\root.pem'
$transportToken = '.\data\managed\materials\transport.token'
```

报名根与正式设备根使用各自的私钥和证书。通过首次安装导入的报名公开根由服务端按托管材料代次校验，运行时显式提供的公开报名根优先。已有数据卷中如仍保存历史根私钥，将其迁至离线密钥存储。为设备签发报名证书时使用仅可签发客户端叶证书的独立离线根。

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
.\target\release\client.exe --endpoint wss://127.0.0.1:8990 --root $rootCert --identity .\provider --transport-token-file $transportToken run --relay-endpoint wss://127.0.0.1:8991
.\target\release\client.exe --endpoint wss://127.0.0.1:8990 --root $rootCert --identity .\visitor --transport-token-file $transportToken run
```

在控制台创建两条设备业务映射。TCP 可指向提供端的 `127.0.0.1:6379`，UDP 可指向 `127.0.0.1:5353`。为选定访问端分别设置回环监听 `127.0.0.1:16379` 和 `127.0.0.1:15353`。设备收到配置并应用后，本地应用连接各自的监听地址。

### 服务端和客户端启动配置

`server run` 默认读取当前目录的 `server.yml`。启动参数的连字符在配置键中替换为下划线，列表参数可用 YAML 序列。配置内的证书、数据、日志等相对路径以配置文件所在目录为基准。显式命令行参数和对应环境变量优先于配置文件。 [服务端配置示例](../deploy/server.yml)

`client run` 默认读取当前目录的 `client.yml`，可先用 `client verify` 核验正式身份及中继配置。客户端配置包括服务端地址、信任根、设备身份、主动心跳间隔、日志级别、日志目录和工作中继参数。映射、访问者和插件由管理台配置并下发。 [客户端配置示例](../deploy/client.yml)

连接配置和主动心跳间隔可通过 `client reload` 生效。修改日志级别或日志目录后，重启客户端生效。

启动配置使用 UTF-8，支持通过 `--config <路径>` 显式选择 `.yml`、`.yaml` 或 `.toml`。旧 JSON 启动文件需要改写为 YAML 或 TOML。每份配置最多 64 KiB。客户端的 `includes` 以声明它的文件所在目录为基准，最多读取 32 份文件，最多嵌套 8 层。证书、身份目录、口令和代理认证文件的相对路径也按各自声明文件解析。

选用 TOML 时可以运行 `server --config ./server.toml run` 和 `client --config ./client.toml run`。配置键沿用 YAML 示例，TOML 中的字符串加引号，例如 `control = "0.0.0.0:8990"` 和 `endpoint = "wss://tunnel.example.com:8990"`。

YAML 配置值支持 `${VAR}` 和 `${VAR:-默认值}`。`${VAR}` 读取进程环境变量，变量未设置时启动报告变量名，已设置为空时保留空字符串。`${VAR:-默认值}` 在变量未设置或为空时使用默认值。变量可占据整个值，也可嵌入带引号的监听地址、URL 或路径。整个值为变量时，整数和布尔字段会按各自类型解析。用 `$$` 写字面量 `$`。TOML 配置请直接填写值。

```yaml
# server.yml
control: "${XIGEXB_TUNNEL_BIND:-0.0.0.0}:${XIGEXB_TUNNEL_CONTROL_PORT:-8990}"
admin: "127.0.0.1:${XIGEXB_TUNNEL_ADMIN_PORT:-8443}"
```

```yaml
# client.yml
endpoint: "${XIGEXB_TUNNEL_ENDPOINT:-wss://tunnel.example.com:8990}"
```

显式命令行参数覆盖文件默认值。普通参数对应同名下划线字段，备用工作中继使用 `relay_endpoints` 字符串数组。可用 `--relay-multiplex=false`、`--relay-compression=false` 或 `--use-environment-proxy=false` 覆盖文件里的开启设置。新设备报名时，可以复用身份文件配置并通过 `--endpoint` 指向报名入口，一次性报名令牌和报名证书仍由 `enroll` 子命令参数提供。

## 独立入口与中继传输

默认控制端口为 `8990/TCP`，WSS 工作中继为 `8991/TCP`，设备业务 WSS 为 `8989/TCP`，Web 管理为回环 `8443/TCP`。设备监听可通过 `--control`、`--relay`、`--gateway` 修改。管理台的 `--admin` 仅接受回环地址。入口角色使用各自的端口，通信口令、证书和映射授权依次校验。远程客户端使用服务端证书包含的 DNS 名称或 IP，并配置相应的非回环监听及防火墙规则。

控制监听同时接受 `--endpoint wss://127.0.0.1:8990`、`--endpoint tls://127.0.0.1:8990` 和 `--endpoint ws://127.0.0.1:8990`。`tcp://` 是控制端 TCP/TLS 的别名。报名时 `--endpoint` 使用独立的 WSS 报名地址。

设备身份有效时，客户端持续尝试恢复中断的控制连接。每次建连和认证最多等待 12 秒，失败后按 1、2、4、8、16、30 秒的基数退避，每次加入向下最多 25% 的随机抖动。稳定在线满 15 秒或完成身份轮换后，退避回到起步间隔。恢复后按当前控制会话重新确认设备配置和工作中继。

客户端上线时在已认证控制握手中上报版本、系统、架构、可取得的主机名、控制能力和主动心跳间隔。间隔由客户端的 `control_heartbeat_secs` 决定，范围 1 至 300 秒，默认 10 秒。服务端按客户端声明的间隔计时。每连续缺失 6 次为一个周期，连续缺失 12 次确认离线，默认在最后一次收到心跳约 120 秒后确认。收到新的心跳即重新计时，告警还会遵循规则配置的触发等待时间。

可为 `server run` 同时启用多种工作中继监听。提供端通过 `--relay-endpoint` 指定默认地址，并可通过重复传入 `--relay-alternate-endpoint` 配置其他协议的地址。

| 提供端工作连接 | `client run --relay-endpoint` | 需发布的端口 |
| --- | --- | --- |
| WSS | `wss://127.0.0.1:8991` | TCP 8991 |
| QUIC | `quic://127.0.0.1:7101` | UDP 7101 |
| TCP/TLS | `tls://127.0.0.1:7103` | `--tcp-relay 127.0.0.1:7103` |
| WS 内层 TLS | `ws://127.0.0.1:7104` | `--ws-tls-relay 127.0.0.1:7104` |
| KCP | `kcp://127.0.0.1:7102` | UDP 7102 |

五种中继均要求双向 TLS 1.3 与通信口令。注册、控制及设备业务使用独立监听。`--transport-token-file` 引用本地通信口令。提供端每种协议最多使用一个工作中继地址。连接池只预热默认地址，其他协议按业务请求建立工作连接。

映射和公网路由可以指定 `relay_protocol`，取值为 `tcp`、`kcp`、`quic`、`websocket` 和 `wss`。留空时，每个提供端使用自己的默认地址。管理 API 返回选定或继承的协议来源，以及在当前在线能力已确认时的有效协议。配置变更影响新工作连接，既有工作流继续使用建立时的协议。XTCP 直连继续使用其专有协议，映射的工作中继配置用于经过网关的业务路径。

在专用监听之外，`server run --device-web 0.0.0.0:443 --device-web-host tunnel.example.com` 可启用设备共端口。客户端把控制 `endpoint`、提供端 `relay_endpoint` 和访问端 `gateway_endpoint` 均设为 `wss://tunnel.example.com:443`，访问端也可选择 `https://tunnel.example.com:443` 使用 HTTP 双流。网关匹配显式 Host 和保留路径，业务映射继续使用原路径。监听也支持 `ws://tunnel.example.com:80`，三个角色分别协商内层双向 TLS。业务入口绑定外层与内层路径，使用同一路径完成两层升级。设置证书和信任根时使用实际域名。

访问端的管理台业务入口支持 HTTP/1.1 原生流和 HTTP/2 双流。选用 `https+h1://` 使用直接 TLS 的 HTTP/1.1，`https://` 使用 HTTP/2，`http://` 或 `http+h2://` 使用 HTTP 外层升级及内层双向 TLS。 [业务传输矩阵](06-ports-and-transports.md#4-数据封装与-http-模式)

外部 Web 代理可按 Host 和路径共用一个外部 `ws://主机:端口`。控制路径 `/_xigexb/control` 转发至 `--control`，中继路径 `/_xigexb/relay` 转发至 `--ws-tls-relay`。代理需保留路径和 WebSocket 子协议并透传二进制帧。每条连接各自完成内层双向 TLS 认证。

提供端启动 `client run` 时可添加 `--relay-pool-size 2`。取值范围是 `0–8`，默认 `0`。每个控制会话独立预热尚未绑定票据的认证连接。连接借出后仅服务一条业务，闲置超过三秒后回收。连接池耗尽时通过同一种中继传输即时拨号，换证或重连时回收旧控制会话的空闲连接。

提供端可使用 `--relay-multiplex` 和 `--relay-compression` 单独启用工作流复用或压缩。QUIC 使用自身的流复用，其他四种工作中继在已认证承载上启用 Yamux。网关必须确认启用的功能，部署时先升级网关再修改提供端配置。压缩仅作用于提供端与网关之间的工作数据，业务入口与直连保持原编码。

映射和公网路由的「中继压缩」提供继承、开启、关闭三种选项。管理 API 使用 `relay_compression`，省略或传入 `null` 继承提供端设置，`true` 和 `false` 分别明确开启和关闭。提供端按协议和压缩策略选择连接池，压缩策略变更后新工作流使用新设置，已建立的工作流继续使用原设置。逐映射覆盖需要支持该能力的提供端。XTCP 的此项策略用于经过网关的中继。

### 工作中继调优

| 参数 | 范围与默认值 | 生效位置 |
| --- | --- | --- |
| `--relay-dial-timeout-ms` | 100–30000 毫秒，默认 10000 | 提供端发起工作连接或子流的总预算 |
| `--relay-pool-idle-ms`、`--relay-pool-refill-ms` | 空闲时间 1000–30000，默认 3000。检查和失败退避间隔 100–10000，默认 500，须小于空闲时间 | 提供端连接池。`--relay-pool-size` 仍为 0–8，只预热默认工作档位 |
| `--relay-handshake-timeout-ms` | 100–30000 毫秒，默认 5000 | 服务端专用工作中继的握手期限 |
| `--relay-ticket-timeout-ms` | 100–30000 毫秒，默认 8000 | 网关等待提供端绑定工作票据的期限 |
| `--relay-tcp-keepalive-secs` | 0 或 5–600 秒，默认 0 | 提供端 TCP 工作载体和服务端专用 TCP 工作中继。0 保留系统默认设置 |
| `--relay-quic-idle-timeout-secs`、`--relay-quic-keepalive-secs` | 空闲超时 10–900 秒，默认 300。保活间隔须小于本端空闲超时，0 关闭。提供端省略时为 15 秒或空闲超时减 1 秒的较小值，网关省略时关闭 | 双端 QUIC 工作中继 |
| `--relay-yamux-max-streams` | 1–32，默认 32 | 提供端每条 Yamux 承载累计打开的流数。满额后切换承载，已建立的流继续转发 |
| `--relay-quic-max-streams` | 1–256，默认 256 | 服务端每条 QUIC 工作连接的并发双向流 |
| `--relay-kcp-mtu`、`--relay-kcp-idle-timeout-secs` | MTU 576–1400 字节，默认 1200。空闲超时 10–900 秒，默认 300 | 双端 KCP 工作中继 |

提供端可在 `client run` 后添加 `--relay-dial-timeout-ms 4000 --relay-pool-idle-ms 5000 --relay-tcp-keepalive-secs 10`。

TLS 1.3、双向设备认证和协议帧的安全上限由原生协议固定。共享 Web 入口沿用该入口的握手和 TCP 设置。

多网卡主机可以使用 `--source-ip`、`--dns-server` 和 `--upstream-proxy`，这些参数置于 `run` 或 `enroll` 前。

`--source-ip` 必须是客户端本机的单播地址。客户端只尝试同一地址族的对端地址。`dns_server` 支持 `IPv4:端口` 和 `[IPv6]:端口`，设置后由该 DNS 服务器解析入口域名。启用上行代理时，客户端解析代理主机，代理解析目标主机。TLS 仍使用原入口的主机名和证书。

上行代理支持 `http://`（HTTP CONNECT）和 `socks5://`，用于报名、控制、设备业务和 WSS 工作中继。启用上行代理的客户端通过授权中继访问 XTCP。代理配置与 QUIC 或 KCP 工作中继组合时会报错。单命令模式使用 `--source-ip`、`--dns-server` 和 `--upstream-proxy`，都写在子命令前。认证 URL 可以写为 `http://用户名:密码@代理:端口` 或对应的 SOCKS5 URL，特殊字符需百分号编码。通过 `--upstream-proxy-file` 从受保护的 UTF-8 文件读取认证 URL。在可信网络上使用需要用户名密码的上行代理。

需要沿用进程的代理环境时，在 `client.yml` 中设置 `use_environment_proxy: true`，也可以在子命令前加 `--use-environment-proxy`。客户端依次从 `https_proxy`、`HTTPS_PROXY`、`http_proxy`、`all_proxy`、`ALL_PROXY` 选择第一个非空值。大写 `HTTP_PROXY` 不参与选择。显式配置的代理优先且适用于全部入口。

`no_proxy` 或 `NO_PROXY` 为环境代理指定直连范围。两者同时存在时使用小写值，包括空值。逗号分隔的条目可为域名、IP、IP 网段或 `*`。`example.com` 匹配该域名及其子域，`.example.com` 和 `*.example.com` 仅匹配子域。主机可用 `example.com:443` 或 `[::1]:443` 限定端口。网段只匹配入口中直接填写的 IP。QUIC 和 KCP 工作中继可使用匹配直连规则的入口。

## STCP、SUDP 与 XTCP 私有访问

新建映射时选择设备业务入口，再选 STCP、SUDP 或 XTCP 和默认访问设备。在访问者页设置设备的回环监听。客户端使用正式设备证书接收该设备的业务配置及授权材料。多个映射可共用设备业务端口。

访问者页的「临时私有访问」按映射和本账号设备设置生效与到期时间。生效时间留空时立即启用，授权最长七天。签发会关闭该设备对此映射的旧连接。到期后网关结束中继，XTCP 不会获得超过同一到期时间的直连租约。手动撤销会终止信令并停止续租，信令不可达时由当前租约控制关闭上界。到期或撤销后，可在同一页面重新签发。 [临时授权入口](../crates/tunnel-management/src/private_access/grants.rs)

SUDP 本地入口使用 UDP，多个来源分别保持会话和数据报边界。停用单个访问者仅撤销该设备的存量会话。轮换映射密钥会撤销旧会话，新材料随认证配置下发。

XTCP 直连需要服务端启用 UDP 探测，例如 `--p2p-probe 127.0.0.1:7004`。绑定通配地址时，用 `--p2p-advertise IP:端口` 显式公布客户端可达的地址，并在防火墙或容器发布对应 UDP 端口。双方从各自建连使用的 UDP 套接字探测，复用同一套接字建立双向认证的 QUIC；服务端通过已认证 WSS 交换限本次访问使用的 CA，并在双方准备好后提交直连。初始协商最长 3 秒。未开放探测、探测超时或当前网络无法建立直连时，同一映射自动经服务器中继。访问端进入故障恢复状态后，仍在协商的旧代次连接也经授权中继。运行中的 TCP 断开后由应用重新连接。

代理诊断显示 XTCP 探测入口、提供端能力、活跃会话、最近一次协商失败的阶段及最近成功路径。探测诊断分开显示两端是否发出请求、是否确认回程挑战，以及本次协商耗时。只有成功接管同次失败协商的中继才记为回落。路径转换按同一映射最近两次已确认路径计数，服务重启后重新累计。双方声明复用能力、使用托管双向证书并且未配置逐连接准入钩子时，同一授权下的 QUIC 会话最多并发承载 16 条业务流。按需会话空闲 18 秒后回收。托管访问者收到首条业务后会在后台持续尝试恢复直连，与前台共用恢复间隔和每小时重试上限。重试配额随时间释放，访问授权有效期间可继续探测。访问端设置 `XIGEXB_XTCP_PREWARM=1` 可在授权生效后立即预建和保活直连。后台建立的直连会话在收到业务流后才拨内网目标。托管 XTCP 可配置本设备已获授权的 STCP 备用路径，两条路径分别检查授权。主映射启用硬配额时经主映射中继计量。

默认使用网关通过 UDP 回程挑战确认的候选地址。可在客户端进程配置 `XIGEXB_P2P_STUN_SERVER=stun.example.com:3478`，使用直连套接字查询额外的 STUN 映射。网关接受与已确认候选 IP 相同的 STUN 结果，或按设备显式批准的其他 IP。STUN 查询使用协商总预算内的最多 320 毫秒，超时后继续使用网关候选。配置的 STUN 服务应与网关 UDP 探测使用不同的目标地址或端口。网关确认地址与 STUN 地址使用同一 IPv4 且端口相差 1 至 8 时，客户端沿端口变化方向补充最多 12 个候选。QUIC 仍需完成双向认证并校验信令给出的对端证书指纹。

同网或拥有多出口的设备还可设置 `XIGEXB_P2P_ASSISTED_ADDRESS` 为可达的本机 IP，端口取自本次 UDP 套接字。网关通过 `XIGEXB_P2P_ASSISTED_FILE` 在启动时加载 UTF-8 JSON，内容为设备 ID 到已批准 IP 列表的映射，如 `{"设备UUID":["192.168.50.20"]}`，请用实际设备 UUID 替换键。每端最多发布一条 STUN 结果和一条辅助地址。双方都支持附加候选时才交换，QUIC 仍须通过本次访问的双向证书验证。不同出口或限制严格的 NAT 仍可能使用中继。网关使用部署根签署的当前中间 CA，为双方签发绑定访问 ID、设备和角色的短期证书。双方经认证信令获得本次会话的签发链和对端叶证书指纹。未协商这种签发方式的访问经已授权中继。

支持签名租约的双方校验网关签发的绝对期限和单调序号。访问端用于直连报表，提供端独立对账。已协商检查点的设备每 15 秒保存有变化的累计水位，重连后可补报已落盘样本。网关按授权访问和累计水位去重。异常退出后可能缺少最后一份持久化样本之后的数据，对账保留未结算状态。

## HTTP、HTTPS 和 TCPMUX 公共入口

Tunnel 直接监听穿透业务端口。明文入口接收 HTTP/1.1、HTTP/2 prior knowledge 和 WS。HTTPS 入口直接加载业务证书，通过 ALPN 协商 HTTP/1.1 或 HTTP/2，也处理 WSS 升级。HTTP/3 由 Tunnel 在 UDP 上通过 QUIC 接收。以下配置可加入 `server.yml`，请使用实际业务地址和证书路径。

```yaml
http_proxy: "0.0.0.0:8080"
https_terminate: "0.0.0.0:8444"
https_http3: "0.0.0.0:8444"
https_identity_chain_pem: cert/business-fullchain.pem
https_identity_key_pem: cert/business-privkey.pem
```

此例将 TCP 和 UDP 的 `8444` 分配给业务。HTTPS 客户端可经 `Alt-Svc` 发现同端口的 HTTP/3。按部署分配给 Nginx 和 Tunnel 不同的 TCP 地址或端口，同一宿主机上的同一个 TCP 监听地址只由一个进程占用。

也可以按需通过 `server run` 的命令行配置各监听。以下为回环测试示例。

```powershell
--http-proxy 127.0.0.1:8080 --https-proxy 127.0.0.1:9443 --tcpmux-proxy 127.0.0.1:1337
--https-terminate 127.0.0.1:8444 --https-identity-pem .\business.pem
--https-http3 127.0.0.1:8444
```

在控制台打开“公网域名与路由”。管理员先分配域名，账号再为自己的域名创建路由并绑定来源安全组。HTTP 入口按 Host、路径及配置的 HTTP 用户选路。路由目标随平台授权下发至提供端。可设置 Basic 认证、Host 改写、请求头和响应头改写，以及强制 HTTPS。启用 HTTPS 终止时，可用与证书匹配的 SNI 访问相同 HTTP 路由。HTTPS 透传按 SNI 分流，由目标应用提供业务证书。TCPMUX 按 CONNECT authority 分流，普通模式由网关返回 200，透传模式由目标处理 CONNECT。

公网专用入口默认按需监听。启用某组第一条路由时，网关先校验证书并试绑套接字，再保存配置。停用或删除最后一条启用路由后，网关关闭该组监听并等待端口回收。HTTP、HTTPS 终止和 HTTP/3 共用一个路由组。HTTPS 透传和 TCPMUX 分别管理，可独立收回。页面分别显示配置地址与实际绑定状态。需预先监听的部署可设置 `--public-listen-always`。

域名匹配不区分 ASCII 大小写，支持精确域名和 `*.example.net` 形式的通配域名。精确域先匹配，后续通配回退仅限同一账号。更换目标时，已有流按原目标排空。停用、删除、修改授权或更换安全组会关闭已有流。

HTTP、HTTPS 终止、HTTPS 透传和 TCPMUX 路由可为目标启用 PROXY protocol v1 或 v2。上游先解析协议头，再处理 TLS 或业务数据。地址来自网关实际接收的连接。HTTP 的每个后端工作连接均写入本次请求所属接入连接的地址。切换版本会关闭现有流，新连接采用当前设置。启用 PROXY 后，独立健康探测使用 v1 的 UNKNOWN 或 v2 的 LOCAL 帧。

可给公网路由配置 TCP 或 HTTP 健康检查，指定探测间隔、超时和连续失败阈值。HTTP 探测还可设置路径与请求头，收到 2xx 即视为成功。提供端需要允许探测目标。达到失败阈值后暂停新连接，探测成功后恢复。公网路由列表显示最近检查结果。

HTTP、HTTPS 终止、HTTPS 透传和 TCPMUX 路由可在表单中配置最多 8 个同账号目标。HTTPS 透传和 TCPMUX 使用 TCP 健康探测。网关轮询已在线且未被探测判定为故障的目标。在发送业务数据前建连失败时，网关会尝试组内其他目标。路由列表显示每个成员的在线和健康状态，整组共用路由的 Basic 认证和安全组。

业务证书使用一个 PEM 文件，按叶证书、可选中间证书链的顺序提供证书，并附一个匹配的私钥。替换时先写好完整文件再原子替换。服务每 5 秒核对候选文件，有效证书用于新连接，已有连接继续使用握手时的证书至对应连接或证书到期。明文 HTTP 入口支持 HTTP/1.1 和 HTTP/2 prior knowledge。HTTPS 终止通过 ALPN 协商 `h2` 或 `http/1.1`。业务请求使用同一套 Host、路径、来源和账号授权，并使用 HTTP/1.1 流式回源。WS 和 WSS 通过 HTTP/1.1 Upgrade 转发数据帧。普通 HTTP 请求体和响应体等待下一帧超过 60 秒时结束对应流。HTTP/3 另有 QUIC 应用读写时限，路由被停用或撤权时取消正在等待流控的存量响应。要保护外部 Basic 凭据，应使用 HTTPS 终止或在受信网络内访问。

外部 ACME 签发器可通过 `--https-identity-chain-pem` 和 `--https-identity-key-pem` 提供 `fullchain.pem` 与 `privkey.pem`。签发挑战和续期由外部签发器执行。部署令服务账号只读访问实际发布文件。HTTPS 和 HTTP/3 均在证书链、私钥以及两者匹配性通过校验后启用新代次。签发器分步更新两个文件时，如候选暂时不匹配，服务继续使用仍在有效期内的旧代次。

管理员可在「证书与凭据轮换」查看 HTTPS 和 HTTP/3 各自采用的证书代次。外部签发器发布新材料后会自动加载，也可使用网关证书轮换权限和二次验证立即检查并加载。页面报告实际生效结果以及证书、密钥暂时不匹配等错误。

「证书与凭据轮换」的「公网业务证书」页分别显示已验证材料、HTTPS 和 HTTP/3 实际应用的代次。具有 `gateway_leaf` 资源授权的运维人员可使用当前密码和验证码立即重载部署已配置的证书。代次由公开证书链计算。监听器按需停用时，其应用代次为空。部署同时配置两种入口时，两者共用同一候选证书源。

配置 `--https-http3` 后，网关在该 UDP 地址通过 QUIC 接收 HTTP/3，使用同一 PEM 文件、HTTP 路由和流式回源。HTTPS 终止通过 `Alt-Svc` 公布 HTTP/3，可为同一端口号分别发布 TCP 和 UDP。部署时同时开放所需的 TCP 与 UDP。

## 配置履历与客户端日志

新建或启用映射后，网关先保存期望版本，提供端确认后才开放该映射的新业务接入。设备离线时显示待启用，可以停用或删除来撤销待办。启用中的映射更新在确认前继续使用原生效版本。批量操作一次保存整批期望配置，各启用项独立确认。管理 API 返回操作编号、期望版本和已生效版本，可在配置履历中跟进。

在管理台打开「配置履历」，按资源、设备或操作编号查找变更。设备配置保存后，通过当前设备控制会话下发。时间线显示保存、下发、设备准备、服务端提交、设备确认和失败等实际发生的阶段。访问者和设备扩展收到新版本后应用并回复。离线时保留期望配置，设备重连后领取可应用的版本。网关侧独立生效的配置显示网关已生效，便于与设备回执区分。

在设备列表打开「设备日志」查看控制连接、配置应用、证书更新、工作中继及目标拨号事件。实时跟随每三秒读取新增记录，可翻阅历史或下载 JSONL。客户端在身份目录的 `logs/device-events.log` 按每份 256 KiB 轮换，最多保留三份归档。网关每台设备保留最近 2,000 条已上传的事件。实时上报使用同一条已认证控制连接，网关持久化后确认批次。

设备日志页显示当前保留记录中的设备丢弃事件总数。跟随期间若上次读取的游标落后于网关保留窗口，页面还会显示已无法补读的网关记录数，并从最早仍可查询的记录继续接收。

## 声明式映射与项目空间

映射页的「清单预览与应用」接受 JSON 映射清单。预览会列出新增、更新和跳过项，并检查端口、设备及来源授权变化。确认应用时使用该次预览的基线，期间已有配置发生变动时须重新预览。整批校验通过后才发布。 [映射清单页面](../web/console/src/operations/MappingPlan.vue)

在控制台的空间选择器切换「个人空间」或团队项目。原有账号资源继续在个人空间，设备及映射的标识保持可用。个人空间按账号角色授权，团队空间按项目成员角色授权。启用状态和首次改密要求适用于两类空间。项目管理员可配置成员角色、创建设备和映射，并签发仅用于当前项目的服务凭据。移除成员时，原会话立即失去该项目的访问权限，项目资产保留在空间内。公网域名由平台管理员登记并分配给项目。 [项目空间页面](../web/console/src/projects/ProjectWorkspace.vue)

集成调用可用 `X-Xigexb-Project` 指定项目 UUID。服务凭据使用 `Authorization: Bearer`，项目范围来自凭据的登记绑定。凭据仅在创建时交付，撤销后原凭据请求会被拒绝。

## 原生 TCP 和 UDP 端口

在已有 `server run` 参数上添加 `--native-bind 127.0.0.1 --native-ports 18080,19000-19100 --native-max-ports-per-provider 8`。请根据部署环境选择监听 IP。未设置 `--native-bind` 时原生入口关闭。开启后，允许端口默认是 1024–65535，设备级上限默认不启用。TCP 和 UDP 可以共用端口号。

在控制台新建映射，选择“原生端口”，填写监听端口、提供端和内网目标。访问设备直接连接服务端设置的 IP 和端口。提供端使用已注册的设备证书，根据管理端下发的目标和工作中继请求建立连接。业务端口承载目标协议自身的认证及加密，例如 SSH 或 HTTPS。

停用映射默认立即断开连接。TCP 和 STCP 可选择等待连接排空，范围为 1 至 300 秒，默认 30 秒。网关立即停止接受新业务，在截止时间关闭仍存活的连接。原生 TCP 当即释放监听，托管访问端在排空期间保留旧本地监听，新的访问请求由网关拒绝。详情面板可以提前结束排空。重新启用后，新业务使用新代次，已经排空中的连接继续沿用旧代次的截止时间。删除映射和撤销授权会终止对应的存量流量。UDP、SUDP 和 XTCP 使用强制停用，失联直连按原短期租约收敛。控制、中继和 Web 共用端口随服务运行，仍有启用路由的公网业务组继续监听。

通过 `PATCH /api/v1/mappings/{path}` 停用时传入 `enabled=false`，可选 `disable_mode=force` 或 `disable_mode=drain`。排空模式可传入 `drain_seconds`。停用响应及停用映射列表的 `drain_until` 是当前排空截止的 Unix 秒，没有仍存活的排空连接时为空。

在启用的映射详情中打开「历史版本」，可查看和比较当前生命周期内已生效的配置。确认回滚后，管理端以当前期望版本作为并发条件提交新的递增版本，沿用设备准备和生效确认。删除后按同一路径新建的映射从新的生命周期开始。升级前可恢复的版本以库中仍有快照的配置为准。

管理员可在「端口资源」按端口号或端口组筛选，跨页勾选端口后批量调整。打开「协议目录」可查看实际入口状态。运维人员和管理员可为内置协议保存、停用或清除展示名称，便于区分业务用途，入口状态仍随服务端配置更新。

原生 TCP 和 UDP 映射的「负载组」可添加最多 7 个同账号目标，加上主目标共 8 个。TCP 新连接和 UDP 新来源在可用成员间分配，首选目标建连失败时在发送业务数据前尝试其他成员。UDP 持续会话使用同一个后端，启用响应次数和超时策略时同一来源优先沿用上次选中的后端。端口授权、来源安全组和映射级总限额作用于整组，流量按实际提供端计量。

在 Web 管理台的映射详情中打开「负载组与健康检查」，添加、修改或移除提供端和目标地址。管理台保存后由网关更新监听快照。

原生 TCP 映射可以对每个成员执行 TCP 建连或 HTTP 健康检查。HTTP 可设置路径和请求头，成功条件为 HTTP 2xx。失败达到配置阈值时，成员暂停接收新连接并继续接受探测。探测恢复后自动恢复接入。映射详情显示每个成员的设备在线和探测状态。

管理端保存前试绑定新端口。同端口更换内网目标时，现有 TCP 连接和 UDP 会话保留原目标，新连接和新会话使用新目标。更换外部端口、停用或删除时，网关先关闭对应的旧监听和会话，释放实际套接字后才返回成功。停用映射保留期望端口，其他映射可以启用同一端口。再次启用原映射时，若同协议端口已被使用，管理台会报告冲突。重启时恢复已启用的监听，绑定失败的映射可在详情页重试。每个 UDP 来源有独立会话，空闲 60 秒回收。队列满或响应超过按请求字节计算的额度时丢弃数据报。

## 安全组与入口防火墙规则

在控制台打开“安全组”，按需批量添加白名单或黑名单。每行填一个 IPv4、IPv6 或 CIDR。只允许指定来源时，将默认动作设为拒绝，再添加允许规则。需要封禁少量来源时，可将默认动作设为允许，再添加拒绝规则。数字越小优先级越高，相同优先级按列表顺序，首条命中即决定允许或拒绝。

规则可同时限制协议和网关入口端口，也可填写备注。只填起始端口时匹配一个端口，同时填写起止端口时包含两个边界。TCP 和 UDP 即使使用同一个端口也可独立授权。默认按网关直接看到的对端 IP 判定。启用下文的可信上游设置后，TCP 入口也可使用可信 PROXY 头携带的来源地址。

在映射或公网路由中绑定本账号的安全组。HTTP、HTTPS 终止、HTTPS 透传、TCPMUX、原生 TCP/UDP 和设备业务入口按实际接入协议与监听端口判定。可用“命中预览”输入来源 IP、协议和入口端口确认结果。

安全组存在绑定时，编辑停用和删除操作会返回冲突。通过安全组列表的停用操作预览受影响的入口并确认，系统会保留绑定、拒绝这些入口的新连接，并发起对存量会话的撤权。预览后规则或绑定发生变化时需要重新确认。重新启用后按规则处理新连接。更换安全组或解除绑定需单独确认，解除绑定会撤去该安全组的来源限制。失联的 XTCP 直连按其授权租约收敛。

要一次更换全部关联入口，在源安全组选择“批量换绑”，核对入口列表并选中启用的目标组。直接调用 API 时，向 `POST /api/v1/security-groups/{id}/replace` 提交影响预览中的 `source_revision`、目标组 ID `target_id` 和目标组的 `target_revision`。任一确认版本失效会返回 HTTP 409，原绑定仍生效。换绑成功后网关向列出的入口发出存量连接撤销信号，新连接由目标组判定。

直接调用管理 API 编辑安全组时，从列表读取该组的 `revision`，在保存时传入 `expected_revision`。替换已有绑定或解除绑定时传入 `previous_group_id`。控制台同时提交新旧组的规则版本，避免在规则变化后应用旧确认。停用整组继续使用影响预览返回的 `revision`。

原生 TCP 映射可选择向上游发送 PROXY protocol v1 或 v2，默认关闭。开启前请确认上游能解析该版本，切换版本会关闭该映射的已有连接。协议头里的地址与端口来自网关接入连接。

服务器可重复指定 `--public-trusted-proxy-ip` 或 `--native-trusted-proxy-ip`，分别信任公网业务 TCP 入口和原生 TCP 端口的上游代理地址。受信连接需在业务数据或 TLS 握手前发送 PROXY v1/v2。安全组使用头部提供的来源地址和网关实际监听端口，出站 PROXY 使用已确认的源和目的地址。其他来源使用套接字地址。

原生 UDP 映射支持出站 PROXY v2。服务器需要将 `--native-bind` 配置为确定的监听 IP。提供端须声明 UDP PROXY v2 能力，并在每个数据报前附加来源及目的地址。业务报文上限预留最多 52 字节的 v2 地址头，用于保留单个 UDP 数据报边界。

在「穿透映射」详情中可分别设置入向和出向的映射共享额度及单连接额度，各自设置速率与突发容量。数据同时消耗两层额度，普通代理的已有连接随配置更新。TCP 超出额度时等待，UDP 超额时丢弃完整数据报，按数据报来源维护单会话额度。XTCP 直连的授权策略由提供端执行，直连映射共享额度在同一提供端进程内计量，网关中继沿用网关额度。修改 XTCP 映射限速会撤销已有会话并在重新建连时应用，提供端默认值变动后网关停止续租旧策略。需要网关强制核查的总流量配额继续使用中继。

在设备凭据页可以设置提供端的双向单连接默认限速。映射的单连接配置按方向优先，未设置的方向继承实际接入的提供端默认值。映射共享额度独立计算，凭据变更会应用到已有的网关中继连接。

XTCP 使用访问端信令连接的对端 IP 和设备业务监听端口判定。服务端通过信令撤销直连。信令失联时，直连最迟在当前租约到期后断开，单次租约最长 30 秒。控制、报名、中继和管理端口由各入口的认证及部署环境的防火墙保护。

## 托管插件

在「设备 → 托管扩展」发布提供端的插件，所有监听限于非零回环地址。将映射的提供端目标指向插件回环端口，再按需授权访问设备或配置公网入口。网关保存期望版本，通过正式设备控制连接下发。页面依据设备绑定回执显示生效状态。

设备启动只填写连接信息。插件所用的既有内容和凭据按下表放入设备身份目录中的素材区。管理端引用相对子目录的路径。

| 用途 | 子目录 | 配置字段 |
| --- | --- | --- |
| 发布静态目录 | `plugin-assets/files` | `local_path` |
| 密码、证书、私钥、虚拟网络预共享密钥 | `plugin-assets/secrets` | `http_password_file`、`password_file`、`tls_cert_file`、`tls_key_file`、`tls_ca_file`、`key_file` |
| Unix 域套接字 | `plugin-assets/sockets` | `unix_path` |

下面配置在设备上监听 `127.0.0.1:8087`，发布 `plugin-assets/files/site`。相对路径由客户端核对实际位置，并拒绝越过对应素材目录的引用。

```json
{
  "plugins": [
    {
      "type": "static_file",
      "listen": "127.0.0.1:8087",
      "local_path": "site",
      "directory_listing": false
    }
  ],
  "virtual_networks": []
}
```

| 插件 | 主要字段 |
| --- | --- |
| `http2http` | `listen`、`upstream`，可选 `rewrite_host`、`request_headers` |
| `http2https` | 在 HTTP 反向代理字段上提供 `tls_server_name`、`tls_ca_file` |
| `https2http` | 在 HTTP 反向代理字段上提供 `tls_cert_file`、`tls_key_file` |
| `https2https` | 同时配置入口证书私钥及上游 TLS 主机名、CA |
| `tls2raw` | `listen`、`upstream`、`tls_cert_file`、`tls_key_file` |
| `http_proxy` | `listen`、`http_user`、`http_password_file`、`allowed_targets` |
| `socks5` | `listen`、`username`、`password_file`、`allowed_targets`，按需启用 `allow_bind` 或 `allow_udp` |
| `static_file` | `listen`、`local_path`，可选 `strip_prefix`、`directory_listing` 或成对的 HTTP 认证字段 |
| `unix_domain_socket` | `listen`、`unix_path`，需要设备进程本身有套接字权限 |

正向代理继续要求身份认证。目标名单将业务目标绑定到实际拨号的地址和端口。迁移时，在管理台录入旧插件条目，将原绝对路径改为相应素材区的相对路径。虚拟接口单独沿用 STCP 资源授权。 [托管虚拟网络](virtual-network.md)


## 数据库与账号

| 数据库 | 启动方式 |
| --- | --- |
| SQLite | 默认，`--data` 指定目录。自动创建 `state.db`，WAL、短事务、外键和 5 秒锁等待 |
| PostgreSQL | `init-admin` 与 `run` 均加 `--database postgres`，设置环境变量 `XIGEXB_DATABASE_URL` 为 PostgreSQL 连接字符串 |
| MySQL | `init-admin` 与 `run` 均加 `--database mysql`，设置同名环境变量为 MySQL 连接字符串 |

首次部署 PostgreSQL 或 MySQL 时，请创建专用数据库，并授予服务端使用的数据库账号建表和写入权限。

`server run` 使用 `--admin-password-file`、`XIGEXB_ADMIN_PASSWORD_FILE` 或 `XIGEXB_ADMIN_PASSWORD` 读取初始密码。初始化完成后按现有密码登录。已使用外部签发材料的实例沿用原 `--pki` 和原通信口令文件或口令环文件，已有通知配置还需沿用原通知包装密钥。

托管模式通过 `managed/installation.id` 和 `managed/database.id` 将数据卷及运行材料绑定到数据库。托管材料缺失时，恢复原卷和同一代次材料再启动。升级步骤和历史制品的数据库访问隔离见 [内置逐级升级](13-deployment-and-operations.md#2-内置逐级升级)。

控制台支持管理员、运维人员、操作员和只读账号。运维人员可管理定时任务、查看任务执行记录和维护协议目录，也可配置自己的设备和映射。操作员可配置自己的设备和映射，只读账号可查看自己的资源。账号管理、全局证书和密钥轮换由管理员执行。设备、映射和运行统计均按账号隔离。映射关联的提供端和访问端必须属于同一账号，同名路径可由不同账号独立使用。当前在线情况可在概览查看，落库流量汇总可在历史流量页查询。

管理员可调整运维人员、操作员和只读账号的角色、禁用状态及登录密码。修改需确认当前管理员密码并匹配账号版本。修改提交后原有 Cookie 失效，管理员重置密码后用户须在首次登录时改密。禁用账号或降为只读会关闭该账号个人设备的控制与转发连接，持久化设备和映射继续保留。项目主体拥有自己的设备和服务凭据，成员账号的访问继续按账号状态和项目角色校验。

设备暂停和恢复由具有该资源配置权限的账号执行，提交时确认操作人密码和设备授权版本。暂停停止新接入，并终止网关承载的存量连接。恢复后可使用仍有效的正式证书重连。永久吊销仍需重新报名。端点间的 P2P 直连按已有授权租约收敛，平台授权的独立 SSH 网关按其刷新周期应用账号停用。

历史流量按筛选条件在服务端分页，最新时间桶优先，同一时间桶按账号和所选维度的标识稳定排序。控制台导出 CSV 时提交后台任务，完成后下载，等待期间可取消。后台任务按提交时的筛选范围分批读取，读取期间仍在写入的时间桶可能更新。每个后台文件最多 16 MiB，超出时可缩小查询范围。任务从提交起保留十分钟，网关退出后需重新提交。

调用 `GET /api/v1/history/traffic` 时传入 `limit` 启用分页，可将响应里的 `next_cursor` 传给后续请求，单页最多 200 条。后台任务使用 `POST /api/v1/history/traffic/exports` 提交，在任务路径查询状态、下载或取消。原同步流式 CSV 仍可通过 `GET /api/v1/history/traffic.csv` 获取。

中继报表支持账号、设备、凭据代次、映射路径和网关节点五种维度。凭据字段形如 `设备 UUID/代次`，取实际绑定工作连接的证书代次。映射路径为设备或原生入口路径，公网路由用 `/_xigexb/public/<公网路由 UUID>`。节点取主备配置的节点名，独立网关记作 `local`。API 可设置 `dimension=credential|mapping|node`，并通过 `resource` 精确筛选所选维度。新增维度从升级后实际采集时开始记录。直连自报按账号和设备单独查询。

用 `server run --flow-journal ./data/traffic-journal` 或 `XIGEXB_FLOW_JOURNAL` 启用流量统计恢复日志。目录的父级须存在，服务账号须有写入权限，每个运行实例使用自己的持久目录。采样批次先落盘再写数据库，重启时优先重放，数据库在聚合事务中记录确认水位。日志只有一个待确认批次，上限 32 MiB。写入失败时任务报错并保留待提交批次，已接受的连接继续传输。校验失败或日志属于其他数据库时，启动会报错，并保留原文件供恢复。备份和恢复数据库时应配对保管日志目录。

每批默认扫描最多 256 个计量键，每个计量键对应一组账号、设备、凭据代次和映射。用 `--flow-batch-devices` 可将上限设为 1 至 1024。每次采集最多扫描 16 批，其余计量键留给下次采集。每个批次的内容摘要和各维度汇总一起提交，重复批次只入账一次，编号相同且内容不同会停止重放。单批失败时，已经提交的批次可继续查询。

XTCP 报表区分服务端计量、有端点数据、部分上报和未收到数据。访问端每 15 秒上报有变化的累计值，正常结束时先保存末次报告。网关未确认时，同一设备可在重连或重启后补报，网关按原访问编号和设备身份幂等入账。本地最多保存 256 条报告，最长七天。提供端独立上报正常结束的末次样本，报表显示一致或不一致，流量只按访问端数据归集一次。未收到末次报告的会话仍可能缺报，强制配额和账单核验使用服务端中继计量。

保留任务在清理前持久化各粒度水位。分钟保留 7 天，小时保留 90 天，日保留 730 天，月汇总长期保留。任务按小批删除，服务重启后会继续处理已标记的清理批次。迟到数据只补入仍保留的粒度，资源删除后历史仍可按采样时的归属查询。

统计覆盖已落盘的中继采样批次。服务强杀时仍可能丢失当前采样窗口，或尚未来得及成功写盘的数据。Unix 文件系统会同步日志文件与目录，Windows 验证范围以进程恢复为准。

### 备份与受控恢复

1. 排空业务并停止 Tunnel 服务及自动拉起机制。在同一停机窗口保存数据库、`--data` 数据目录、已启用的流量日志目录和部署所需的外部密钥材料。离线根按原有权限单独归档。在备份清单记下数据库引擎版本、服务端版本、备份时间和配套数据卷。把备份之后发生的吊销、邀请撤销和授权变更保存在独立的运维记录中。
2. SQLite 可在停机窗口执行 `server backup-sqlite --data ./data --output ./backup/state.db`，快照通过完整性检查后才发布，目标目录须支持同目录硬链接。PostgreSQL 可使用 `pg_dump --format=custom` 和 `pg_restore`。MySQL 使用受控在线备份工具的原生备份包，或停库后按数据库引擎文档恢复存储快照。外部数据库的账号、对象归属及写权限按目标实例准备。托管部署需要同一恢复点的数据库和数据卷，外部部署需要原 PKI、通信口令及对应的通知包装密钥。
3. 历史制品首次迁入带版本门槛的实例时，SQLite 切换到独立服务账号并收紧恢复卷权限。PostgreSQL 停用旧登录角色并终止其活动会话。MySQL 锁定旧账号、回收旧写权限并终止其活动会话。部署前检查旧账号已无写入路径。
4. 将备份还原到隔离目标。使用目标制品执行 `server inspect-database --database sqlite --data ./restore` 核对台账和结构。PostgreSQL 或 MySQL 使用相应的 `--database`，并通过 `XIGEXB_DATABASE_URL` 指向隔离库。SQLite 原生备份带恢复围栏。外部引擎备份和历史 SQLite 备份在启动前须先进入恢复围栏。
5. 用 `server secure-recovery --data ./restore enter --confirm-isolation` 进入恢复，记录结果中的 `recovery_id`。确认旧网关和入口已隔离。命令会废止保存在备份中的邀请。用 `server secure-recovery --data ./restore devices --recovery-id <编号>` 核对设备。
6. 用 `reset --recovery-id <编号> --admin-password-file <文件>` 设置新管理员密码并废止旧凭据、会话和授权。已有映射和公网路由保留配置并停用。为重新核验的设备执行 `invite --recovery-id <编号> --device <设备编号> --output <新文件>`。邀请有效期为 10 分钟。尚未获得新证书且未被停用或吊销的设备，可以在后续停机窗口为其重签邀请。
7. 用 `finish --recovery-id <编号> --confirm-isolation` 完成恢复围栏检查。隔离后至少等待 30 秒，使旧直连授权收敛。启动服务后以新管理员密码登录，让核验过的设备用邀请重新报名。在管理台核对并恢复所需账号、授权、映射和通知渠道，再开放外部入口。 [证书恢复约束](08-certificates-and-security.md)

同一个 SQLite 数据卷只允许一个网关取得运行权。流量报表、配置履历和设备日志查询使用至多 4 个只读连接，与单写连接分开。管理写入和流量写入分别有 64 个和 16 个等待槽，两类都有请求时交替放行。等待写入许可和取得连接共用 5 秒预算。服务每分钟在写连接空闲时执行一次 PASSIVE checkpoint，WAL 待回收页数达到 4096 时记录积压。

### PostgreSQL 与 MySQL 主备网关

两个候选网关连接同一套 PostgreSQL 或 MySQL，由写库授予单一活动租约。两台的 `server.yml` 都将 `database` 配为 `postgres` 或 `mysql`，并通过 `XIGEXB_DATABASE_URL` 指向同一个写入地址。每台设置不同的 `gateway_node_id`，也可通过 `--gateway-node-id` 或 `XIGEXB_GATEWAY_NODE_ID` 设置。网关之间的选举状态由数据库传递。候选节点查验数据库版本，在接管前等待租约和旧业务数据库会话释放。普通外部库实例也参加选举，数据库已有活动网关时退出。SQLite 使用本机数据卷。

候选网关遇到数据库长断时，先回收旧代的监听与连接。数据库恢复后，同一进程可重新竞选。旧代被明确更替或未能在租约硬截止内收敛时，进程退出并由服务管理器负责拉起。两个网关同时无法访问写库时，入口停止向失去运行权的网关转发，等待写库恢复并重新选出活动节点。跨站部署时，数据库写入地址和公网前置入口都需要在目标站点故障期间继续可用。

为所有候选节点准备相同的在线 PKI、独立报名 CA、当前通信口令及启用的通知包装密钥，保持各节点的数据目录和流量待确认日志各自独占。托管模式可以在受控窗口内准备同代材料，确保证书、口令和数据库记录随轮换同步。节点使用一致的公布主机名、协议和原生端口范围。

在两端启用独立指标入口，由负载均衡或路由接管机制通过 `/healthz` 选择活动节点，按同一结果切换访问、控制、中继、报名和业务协议的入口。清除旧节点转发和残余连接，确保直接访问旧节点也受网络入口围栏约束。跨站共用同一具备单写者围栏的数据库。既有连接在故障时中止，客户端重连后按原设备身份和已持久化的映射建立新连接。

持有有效且最近确认过的外部数据库租约时，`/healthz` 返回 200，并通过 `X-Xigexb-Gateway-Generation` 标识活动代次。续租失败或节点进入停机排空时返回 503。截止前及时续租可让同一代恢复就绪。指标抓取继续通过独立的认证入口进行。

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

独立网关适合已有 OpenSSH 的主机。为网关准备 Ed25519 主机私钥，配置每个用户可用的 Ed25519 公钥和固定反向监听地址。独立 SSH 网关默认读取当前目录的 `ssh-gateway.yml`，也可以用 `--config <路径>` 选择 YAML 或 TOML。它使用独立于主网关 `server.yml` 的本地授权配置。

```yaml
host_key: ssh_host_ed25519_key
users:
  - username: edge
    public_keys:
      - "ssh-ed25519 <替换为设备公钥内容>"
    listen:
      - "127.0.0.1:22022"
```

```sh
server serve-ssh-gateway --listen 127.0.0.1:7022
ssh -N -o ExitOnForwardFailure=yes -R 127.0.0.1:22022:127.0.0.1:22 -p 7022 edge@gateway.example.net
```

实际远程接入时将网关监听改为设备可达的地址，并在设备端预置网关主机公钥。配置授权固定 TCP 端口。每个用户名独占其配置的监听端点，设备离线后网关释放端口。业务目标由发起 OpenSSH 连接的设备选择。

网关每 2 秒读取授权配置。请写好完整文件后原子替换。删除公钥后，网关断开使用该公钥认证的会话。撤销监听端点后，网关立即关闭对应监听和业务流。无效配置保留最近通过校验的授权。更换主机密钥需要重启网关。

### 使用平台账号授权

在管理台「账号与权限」的「SSH 反向监听授权」中选择已完成首次改密的管理员、运维人员或操作员，配置一把 Ed25519 公钥及最多 16 个固定 TCP 端口。公钥和端口分别只能归属一个账号。OpenSSH 的连接用户名使用平台账号名。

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

使用 `--control-heartbeat-hook` 和 `--work-connection-hook` 配置控制心跳及工作连接准入。对应路径为 `/api/v1/hooks/control-heartbeat` 和 `/api/v1/hooks/work-connection`，使用相同的决策响应。每条链独立配置至多四个端点、整链时限和并发，调整参数后缀为 `-timeout-ms` 和 `-max-inflight`。心跳准入失败会结束该控制会话。控制会话等待心跳决策期间仍可接收已协商的设备配置回执和日志。工作连接钩子在认证之后和目标拨号之前检查 WSS、QUIC、KCP、TCP/TLS 和 WS 内层 TLS 的新工作连接。请求带 `transport`，并在 `work` 中包含经校验的 `path`、`ticket` 和 `control_generation`。工作连接准入失败只拒绝本次新连接。审计动作分别为 `heartbeat_hook` 和 `work_connection_hook`。

| 参数 | POST 路径 | 行为 |
| --- | --- | --- |
| `--new-proxy-hook` | `/api/v1/hooks/new-proxy` | 决定映射能否写入。放行可返回 `{"decision":"allow","label":"新展示名称"}`，后续端点读取修改后的名称。 |
| `--close-proxy-hook` | `/api/v1/hooks/close-proxy` | 已启用资源被停用或删除后，异步通知扩展。扩展异常记录审计，资源保持关闭。 |
| `--new-user-connection-hook` | `/api/v1/hooks/new-user-connection` | 业务通过网关的既有授权后，在分配工作连接或协商直连前决定是否接入。UDP 按来源会话检查，XTCP 中继回退使用新接入的授权判断。 |

这三类事件发送版本、事件、请求 ID、资源归属以及 `route` 内的 `path`、`kind`、`provider`。注册额外携带 `label`，业务接入额外携带来自实际套接字的 `source_ip` 和适用时的 `device_id`。管理台单条和批量应用均执行注册准入，预览只计算差异。每条链使用与已有钩子相同的时限、并发和响应契约。

关闭事件的 `request_id` 与配置操作的 `operation_id` 相同。接收端可用该标识去重。`origin` 为 `web`，`source` 区分 `mapping`、`mapping_plan` 和 `public_route`，`action` 为 `disable` 或 `delete`。重复停用和删除已停用的资源沿用此前的运行关闭结果。关闭通知共享整链时限，并为后续端点预留预算。派送在 `close_proxy_hook` 操作审计记录结果。所有端点确认时结果为 `delivered`。已关闭路由遇到套接字释放错误时仍派送通知，端口回收结果以配置操作历史为准。

公网 HTTP 路由（含 HTTPS 终止）支持注册时持久化注解和每次业务接入的临时注解。插件可在放行响应中返回 `headers`，每个方向最多 8 个头，名称使用 `x-tunnel-hook-` 加小写字母、数字或连字符，值最多 256 字节。

```json
{
  "decision": "allow",
  "headers": {
    "request": {"x-tunnel-hook-policy": "reviewed"},
    "response": {"x-tunnel-hook-result": "accepted"}
  }
}
```

同一事件的后续插件收到前序已通过校验的注解。同名注解采用后序值，业务接入产生的注解优先于路由中持久化的值。网关先完成路由、来源和账号校验，再应用注解，并移除业务客户端与上游提供的同命名空间头。注册仍可改写展示名称。登录、心跳、工作连接、关闭及原生 TCP、UDP、设备隧道、HTTPS 透传和 TCPMUX 的接入使用放行或拒绝决策。公网 HTTP 和 TCPMUX 接入收到显式拒绝时返回 403，准入链不可用时返回 503。返回超出当前事件允许字段的响应会记入审计并拒绝本次准入。

## 告警与通知

启动 `server run` 前，设置环境变量 `XIGEXB_NOTIFICATION_KEY_FILE` 指向通知加密密钥文件，或设置 `XIGEXB_NOTIFICATION_KEYRING_FILE` 指向密钥环文件。每个密钥由 32 个随机字节经无填充 Base64URL 编码生成。Unix 文件权限可设为 `0600` 或 `0400`，Windows 使用文件权限限制读取账号。服务端使用密钥加密机器人令牌、Webhook 凭据和 SMTP 密码。恢复数据库备份时需要保留该备份使用的密钥。未配置密钥时，通知历史仍可查看，发送和配置写入不可用。

在控制台“告警与通知”配置钉钉、企业微信、飞书、Webhook 或 SMTP 渠道。发送测试返回投递 ID，接收端确认结果出现在投递记录。HTTP 渠道默认使用 HTTPS 443，SMTP 使用 TLS 465 或 STARTTLS 587。通过 `XIGEXB_NOTIFICATION_PRIVATE_HOSTS` 可为自建渠道批准特定域名与私网地址，格式为 `主机=IP`，多个条目用分号分隔。通过 `XIGEXB_NOTIFICATION_CA_FILE` 可添加自建 CA 的 PEM 信任根。

持久化告警支持设备离线、设备证书到期、定时任务失败、网关证书到期和网关轮换失败。数据库不可用场景使用最近验证的运维渠道尽力发送，故障期间不产生持久化投递记录。Webhook 可用 `X-Notification-Id` 去重。启用 HMAC 时，对 UTF-8 文本 `Unix秒.投递ID.` 后接原始 JSON 字节计算 HMAC-SHA256，结果使用标准 Base64 编码。

在告警规则中选择事件、资源和接收渠道。管理员可配置业务工作连接失败率、活跃会话、中继总流量、中继平均速率、Linux CPU、内存和数据盘使用率，以及工作中继不可用告警。指标规则按观察窗口、触发阈值、恢复阈值及各自持续时间判断。客户端离线规则在心跳确认离线后执行触发等待，恢复在线后执行恢复等待。相同持续故障在进入告警时发出故障通知，状态恢复后按原规则投递恢复通知。可按需设置每日静默及重复故障抑制，告警详情显示抑制次数，投递记录显示抑制原因。 [指标口径](07-notifications.md#网关运维规则)

## 文件日志

服务端和客户端默认将日志写入标准输出。用 `--log-dir <目录>` 或 `XIGEXB_LOG_DIR` 启用文件日志后，分别写入 `server.log` 和 `client.log`。`ERROR` 同时写入文件和标准输出，其余日志只写文件。命令输出的检查结果和 JSON 仍走标准输出。

`--log-level` 与 `XIGEXB_LOG_LEVEL` 支持 `debug`、`info`、`warn`、`error`，默认 `info`。命令行参数优先于环境变量。两者都未设置时，兼容以 `RUST_LOG` 指定上述单个级别。

日志在 UTC 日期切换或活动文件达到 100 MiB 时轮换。进程启动时也会检查上次活动文件是否需要轮换。归档在后台以 gzip 压缩，分别保留最近 30 份服务端或客户端归档。若压缩未完成，原文件保留并在下次启动时重试。同一活动日志文件只允许一个进程使用。多实例部署请分别指定日志目录。

容器启用文件日志时可将日志目录放在已挂载且可写的状态目录下，也可以将独立持久卷挂载到 `--log-dir` 指定的位置。目录须允许镜像运行用户 UID/GID 10001 写入。

## Prometheus 指标

用 `server run --metrics 127.0.0.1:9100 --metrics-token-file metrics.token` 启用独立监听。口令文件保存 32 字节随机数的无填充 Base64URL 编码。在 Prometheus 的 `authorization.credentials_file` 中引用该文件抓取 `/metrics`。`/healthz` 可直接探活。监听非回环地址时，需要额外提供 `--metrics-tls-cert` 和 `--metrics-tls-key`，Scrape 配置使用 HTTPS 并校验证书。

指标使用 `xigexb_tunnel_` 前缀，按当前网关进程汇总设备、映射、会话、流量和错误。累计计数从进程启动时开始；需要按账号或映射查看持久化用量时使用管理台报表。

工作票据耗时采用固定桶直方图，统计从控制队列派发到提供端绑定确认的时间，单位为秒。管理概览显示当前账号或项目最近一次工作绑定的耗时及数据年龄。异常计数分别记录等待超时、连接关闭、请求取消和派发队列拒绝。监听数、原生转发许可、运行时任务及全局调度队列深度用于核对路由发布和并发卸载后的资源回收。Linux 额外输出进程 RSS、打开的 FD 数和 FD 软上限。签发链有效期以 Unix 秒提供。

工作中继按已启用协议导出 `relay_waiting_work_streams`、`relay_bound_work_streams` 和 `relay_yamux_carriers`（均带 `xigexb_tunnel_` 前缀）。第一项统计网关已通过中继传输握手且仍在等待读取工作票据的流，第二项统计票据完成绑定后仍持有的流。Yamux 另记录物理承载数量，QUIC 直接使用原生逻辑流指标。网关读数涵盖预热连接和即时拨号，设备内部的配置容量与本地空闲队列需查设备侧日志或配置。

在相同的指标端口访问 `/readyz` 可检查网关租约和数据库可达性。数据库检查限时一秒，失败时返回 `503`，不返回连接详情。`/healthz` 保留原有探活语义。

## 容器构建

`deploy/Dockerfile` 提供 `server` 与 `client` 两个构建目标。两个镜像均基于 `scratch`，运行身份为 UID/GID 10001。Linux Compose 使用宿主机网络，浏览器直接访问宿主机回环管理入口。默认数据卷在首次挂载时继承运行用户的权限。使用自定义绑定目录时需授予 UID/GID 10001 读写权限。以下命令从仓库根目录执行。

首次启动时，先按快速开始准备已签的在线 PKI 目录。使用 `deploy/compose.pki.yaml` 只读挂载公开根和在线中间 CA 材料。确保容器 UID/GID 10001 可读取这三个在线文件。安装的 Compose 命令为 `docker-compose` 时可直接替换下方的 `docker compose`。

```bash
read -rsp '初始管理员密码：' XIGEXB_ADMIN_PASSWORD
printf '\n'
export XIGEXB_ADMIN_PASSWORD
export XIGEXB_MANAGED_PKI_SEED_DIR=/path/to/deployment-pki
docker compose -f deploy/compose.yaml -f deploy/compose.pki.yaml up -d --build
unset XIGEXB_ADMIN_PASSWORD
```

在宿主机打开 `http://127.0.0.1:8443`，用 `admin` 和初始密码登录。登录成功后可执行 `docker compose -f deploy/compose.yaml up -d --force-recreate` 清除容器环境中的初始密码。后续启动只加载 `deploy/compose.yaml`。接入外部数据库时配置 `XIGEXB_DATABASE=postgres` 或 `mysql`，并提供 `XIGEXB_DATABASE_URL`。

从仓库根目录的旧 Compose 文件切换时，先用 `docker compose ls --all` 查找原项目名。在每条新命令中沿用原 `-p` 参数，或导出原项目名到 `COMPOSE_PROJECT_NAME`。Compose 根据项目名查找原 `state` 数据卷，重建后继续使用原账号和证书。

远程管理访问使用部署主机上的 Nginx，后端连接回环管理入口。 [Nginx 管理入口](#nginx-管理入口)

```sh
docker build -f deploy/Dockerfile --target server -t xigexb-tunnels .
docker build -f deploy/Dockerfile --target client -t xigexb-tunnelc .
```

构建主机无法拉取构建镜像时，可用 `deploy/Dockerfile.runtime` 打包预编译产物。将 `docker build` 的 `-f` 参数设为 `deploy/Dockerfile.runtime`，最后一个参数设为预编译产物目录。该目录包含与运行平台匹配的静态 `server`、`client` 和前端 `console/`。在该目录内用 `install -d -m 0700 state/data` 准备服务端的空数据目录，镜像会将其归属设置为 UID/GID 10001。

客户端原生构建覆盖 Windows x64、Linux x64 和 ARM64、macOS Intel 和 Apple Silicon。仓库的客户端构建工作流在对应平台编译并检查入口。

## Nginx 管理入口

Tunnel 管理监听保持 `127.0.0.1:8443`。浏览器使用 Nginx 上的 HTTPS 管理域名，Nginx 同机代理到回环地址。运行二进制时启用 `--admin-secure-cookie`，也可以在 `server.yml` 设置 `admin_secure_cookie: true`。Compose 可设置 `XIGEXB_ADMIN_SECURE_COOKIE=true`。登录和退出响应的会话 Cookie 均携带 `Secure`。

Nginx 示例在 `443/TCP` 加载管理域名的证书，保留 WebSocket 的 Upgrade，关闭管理状态和设备日志 SSE 的响应缓冲。浏览器重连游标和项目请求头随请求转发。示例可放在 Nginx `http` 块内包含的配置目录。 [Nginx 配置示例](../deploy/nginx-console.conf)

公网业务域名及其证书由 Tunnel 的独立业务端口处理。设备控制、注册和工作中继仍使用各自的设备入口及双向认证。 [Tunnel 公网业务入口](#httphttps-和-tcpmux-公共入口)

## 证书与凭据轮换

在设备证书轮换页可设置自动轮换提前量、发起手动换证和查看历史。提前量以设备证书到期时间为准，默认 12 小时。离线设备等待重新连接，领取前可以取消。设备本地生成新私钥、核验签发证书并保存，然后使用新证书重新连接。服务端收到新证书的双向认证后切换活动代次，拒绝使用旧证书建立新连接。已建立的中继连接最多排空一小时，且受双方证书有效期限制。

管理员密码可在控制台手动修改。

管理员可在证书轮换中心查看网关叶证书、设置自动换钥周期、手动续签或更换私钥。手动操作需验证当前管理员密码。网关把当前身份保存在 `--data` 指定目录下的 `gateway/gateway-identity.json`。这个目录需要由运行账号控制并可写，备份时按私钥材料保护。后续握手使用新证书，已有连接继续受原证书到期时间约束。

网关叶证书、自动策略、PKI 信任、通知包装密钥及通信口令可独立授权。用 `--rotation-auth-file` 或 `XIGEXB_ROTATION_AUTH_FILE` 指定服务账号独享的 JSON 文件，按账号配置独立认证器及允许的资源。未配置时页面保留查看，敏感手动操作不可用。自动轮换仍按已配置策略执行。

文件的 `operators` 数组中每项包含 `username`、`totp_secret` 和 `resources`。`totp_secret` 是与独立认证器共享的 20 至 64 字节随机密钥，使用无填充的大写 Base32。资源值为 `gateway_leaf`、`gateway_policy`、`pki_trust`、`wrapping_key` 和 `transport_token`。操作需要当前密码与 6 位认证器验证码，同一时间步的验证码跨重启和主备只可使用一次。多节点安装相同授权文件，按节点独立保护文件权限。

### CA 与根证书切换

同根轮换可使用 `XIGEXB_PKI_SUCCESSOR_DIR` 提供离线预签目录。在「证书与凭据轮换 → 网关与凭据」点击「立即轮换中间 CA」并通过二次验证。预签目录包含公开根、后继中间 CA 和对应私钥。支持按中间 CA 到期时间自动触发，设置 `XIGEXB_PKI_AUTO_ADVANCE_BEFORE_SECS` 为 3600 至 2592000 秒。自动和手动使用相同校验及轮换队列。

部署方明确授权当前网关签署后继中间 CA 时，可另设 `XIGEXB_PKI_ROTATION_SIGNER_DIR`，提供与当前签发根一致的 `root.pem` 和匹配的 `root.key`。这是可访问根私钥的显式运行权限，默认使用离线管理。若同时配置预签目录，优先使用其中的后继材料。新签发者必须延长有效期，且保持原信任根。签发或预检失败时继续使用当前代次。

托管部署将同根候选发布到 `managed/generations/<代次>`。服务进程关闭旧运行代次并重新打开监听，可能短暂中断控制、转发和直连信令。管理会话在重开时结束，重新登录后可查看实际加载代次。异根切换按页面顺序准备重叠信任、启用后继 CA 和撤下旧根。启用前先向客户端分发该代次的 `pki/root.pem`，撤旧前服务端检查是否仍有有效设备依赖旧根，按页面指示重启服务端并核对实际代次。排队中的材料操作可取消，失败后可基于原有效代次重新发起。

外部 `--pki` 部署也可以在同一个页面准备阶段。根据操作记录中显示的输出目录重新配置 `--pki` 并重启。命令行部署可按以下流程进行。

由部署方准备新根 CA，再用 `server init-pki` 签发后继中间 CA。准备阶段检查证书、私钥和签发链，并写入尚不存在的目录。客户端只接收各阶段目录中的 `root.pem`，服务器使用中间 CA 私钥。若运行时指定了 `--host`，准备各阶段时使用同一个值。

1. 执行 `server stage-pki --phase trust --current pki-current --successor pki-next --output pki-overlap`。以 `server run --pki pki-overlap` 启动服务端，把 `pki-overlap/root.pem` 分发到各客户端并验证原证书仍能连接。这个阶段继续使用当前 CA 签发。
2. 客户端部署重叠信任包后，执行 `server stage-pki --phase activate --current pki-overlap --successor pki-next --output pki-active`，重启服务端并指定 `--pki pki-active`。验证网关证书已经由后继 CA 签发，再通过设备轮换更新已登记设备的证书。
3. 确认所有仍需接入的设备已使用后继 CA 签发的证书后，执行 `server stage-pki --phase retire --current pki-active --output pki-retired`。把 `pki-retired/root.pem` 分发到客户端，并以 `--pki pki-retired` 重启服务端。撤旧后，仍依赖旧根的设备需要更新证书才能连接。

每次启动沿用同一个 `--data` 和数据库配置。目录预检不会切换在运行的签发者，切换由运维人员分发信任包、重启并验证握手。

沿用当前根证书时，在离线环境执行 `server issue-pki-successor --offline-root pki-offline --output pki-next`，把生成的 `pki-next` 签发目录交给服务端运维人员，离线根私钥保存在原处。按前两步启用后继 CA 即可，客户端信任包继续使用原根。

### 通知密钥轮换

托管部署通过 `XIGEXB_NOTIFICATION_SUCCESSOR_KEYRING_FILE` 选择候选密钥环。新写入密钥使用从未使用过的编号，保留当前可读密钥，然后在管理台执行「发布后继密钥环」并重启。启动时设置 `XIGEXB_NOTIFICATION_AUTO_REWRAP=true` 可以自动开始迁移，也可以在管理台手动执行。迁移完成后，候选环可移除已退役的读取密钥并保留相同的当前写入密钥，重新发布前会确认所有在库密文均可用该环读取。配置文件与代次目录按现有密钥文件的权限要求保管。备份恢复需要使用同一恢复点的数据库和托管卷。

托管部署也可在管理台执行「生成并发布新包装密钥」。新密钥由服务进程生成，保留已有读密钥，重启加载新代次后可按相同流程迁移既有密文。密钥环最多保留八把密钥，达到上限后先迁移密文，再按前述步骤发布已移除退役密钥的候选环。

外部密钥环仍由部署配置管理，加载后可在轮换页迁移和核对在库密文。命令行可以使用下列流程。

切换到密钥环时，将原单密钥文件的内容填入 `old`，另生成 `new`。`active` 指定新写入使用的密钥编号。`legacy` 指定读取旧版无编号密文使用的密钥，可以在迁移结束后移除。后续密钥轮换应为每把新密钥选择新的编号。

```json
{"active":"new","legacy":"old","keys":{"old":"<旧密钥>","new":"<新密钥>"}}
```

1. 取消 `XIGEXB_NOTIFICATION_KEY_FILE`，改用 `XIGEXB_NOTIFICATION_KEYRING_FILE`，然后重启所有访问同一数据库的服务端。确认这些进程已用新密钥写入后，再开始迁移。
2. 执行 `server rewrap-notification-keys --data state --keyring old-new.json`，数据库参数与服务端一致。传入每批输出的 `--after-id` 扫描后续批次，直至游标显示“无”。遇到冲突时从头重扫。命令中断后可重新运行，已完成的行会通过真实性检查并跳过。
3. 准备只包含新密钥的密钥环，从头分批执行 `server rewrap-notification-keys --data state --keyring new-only.json --verify-only`。所有批次通过后，改用这个密钥环重启服务端。需要恢复旧数据库备份时，使用与该备份匹配的密钥。

### 原生通信口令轮换

托管模式可在「网关与凭据」执行「生成并发布新通信口令」。任务在受限卷内生成新口令，发布包含新旧两代的口令环，并在网关重启加载数据库选定的代次后确认。自生成时起最多兼容旧口令一小时。管理员通过受控渠道提供页面标出的 `transport.token` 文件，替换设备本地口令文件、重启并核对重连。确认所需设备已使用新口令后，可提交「撤下旧通信口令」，并重启网关完成提前撤下。超过截止时间后，旧口令自动停止用于新接入。托管代次目录用于备份与恢复，按密钥文件的权限要求保管。

外部口令由部署方维护，管理台显示实际运行代次及等待运维更新的状态。

服务端使用 `--transport-token-ring-file transport-ring.json` 启用口令环。首次迁移时以 `{"revision":1,"active":"<当前口令>"}` 启动，客户端继续使用各自的单口令文件。口令使用同一格式，由 32 个随机字节经无填充 Base64URL 编码。Unix 口令环只允许文件所有者读写，Windows 通过文件权限限制读取账号。

1. 在同一目录写入完整的新配置，再原子替换 `transport-ring.json`。把 `revision` 递增，`active` 改为新口令，并设置 `"previous":{"token":"<当前口令>","expires_at":<Unix 秒>}`。旧值必须是切换前正在使用的口令，截止时间距加载时最多一小时。服务端每两秒检查文件，日志中的“通信口令环已生效”记录已启用的版本和旧口令截止时间。
2. 安全分发新口令，逐台替换单口令文件并重启客户端。重启会结束该客户端进程的连接。注册、控制、访问和 WSS／KCP／QUIC 中继工作流均需通过双向 TLS 和当前口令校验。
3. 迁移完成后发布更高版本，只保留新 `active`。在旧口令截止前也可以用此步骤提前撤下旧值。即使之后未更新文件，旧口令到期也无法用于新的 WSS 升级或 QUIC 工作流。已完成升级的控制和业务会话继续受原证书、设备授权和会话期限约束。

服务端读取完整且合法的新配置后才会发布，坏文件保留上一份有效配置。运行时口令环版本只能递增，同一代旧口令的截止时间保持固定。重启时以部署目录中的完整文件为准。容器部署应挂载口令环所在目录，使同目录原子替换对容器可见。

管理员可在「网关与凭据」查看当前口令模式、版本、成功加载时间和旧口令截止时间。文件读取或校验失败时，页面继续显示正在生效的版本。恢复同一有效配置时，加载状态恢复，成功加载时间保留为该版本生效时刻。口令计数从网关进程启动起累计。旧口令从配置中撤下后，其后续尝试计入其他口令拒绝。计数覆盖通过双向 TLS、到达口令校验阶段的请求。
