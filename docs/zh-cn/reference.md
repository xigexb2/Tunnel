# 配置与命令参考

[文档首页](README.md) · [English](../en/reference.md) · [安装与上手](setup.md)

Tunnel 原生设备的 TLS 入口仅协商 TLS 1.3、ML-DSA-87 证书认证、`MLKEM1024` 密钥交换和 `TLS_AES_256_GCM_SHA384` 套件。QUIC Initial 包按 RFC 9001 使用 AES-128-GCM，握手和应用数据使用协商的套件。公网管理 Web 由前置 Nginx 持有公信证书。业务 HTTPS 透传由目标服务握手。MQTT Broker、业务 HTTPS 上游和指标抓取方按各自的 TLS 边界配置信任与算法。 [TLS 实现](../../crates/tunnel-pki/src/tls.rs) · [RFC 9001 §5.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.2)

## 服务端配置

`server run` 优先读取当前目录的 `app.yml`，其次读取 `server.yml`。用 `--config` 或 `TUNNEL_SERVER_CONFIG` 可以指定文件。启动参数可写成下划线形式的 YAML 键，例如 `--native-bind` 对应 `native_bind`。命令行和对应环境变量优先于文件。文件内的相对路径以配置文件所在目录为基准。 [服务端模板](../../deploy/server.yml)

| 配置键 | 作用与默认值 |
| --- | --- |
| `host` | 必填。填写客户端实际连接的网关域名或 IP，网关证书将其写入 SAN。优先读取 `--host`，其次是 `TUNNEL_HOST` 和配置文件中的 `host`。缺少此值时服务端拒绝启动。 |
| `database` | 默认 `sqlite`，无需连接串。也可通过 `TUNNEL_DATABASE` 或 `--database` 选择 `postgres` 或 `mysql`，同时设置 `TUNNEL_DATABASE_URL`。首次启动自动建表，更换数据库不会迁移数据。 [数据库示例](../../deploy/README.md#可选数据库) |
| `data_path`、`log_path` | [数据和日志目录](#数据和日志目录)，两端共用。 |
| `tunnel_cert_path` | 根证书目录，默认是工作目录下的 `cert/`，容器内为 `/app/cert`。执行 `server init-ca` 生成根证书和私钥。可用 `TUNNEL_CERT_PATH` 或 `--tunnel-cert-path` 指定其他目录。[生成根 CA](setup.md#生成根-ca) |
| `root_ca_pem_path` | 根证书文件，默认 `cert/root.pem`。环境变量 `ROOT_CA_PEM_PATH`，命令行 `--root-ca-pem-path`。 |
| `root_ca_key_path` | 根私钥文件，默认 `cert/root.key`。环境变量 `ROOT_CA_KEY_PATH`，命令行 `--root-ca-key-path`。 |
| `native_bind` | 原生 TCP/UDP 映射与路由穿透动态监听共用的本地绑定 IP，默认为 `0.0.0.0`。端口由各业务从端口池选择。 |
| `advertised_control_port`、`advertised_web_port` | 配置导出使用的对外控制端口和 HTTP/3 领证端口。网关外有 NAT 或 Docker 端口转发时填外部端口，域名使用 `host`。 |
| `advertised_relay_port`、`advertised_quic_port`、`advertised_kcp_port` | 客户端导出配置使用的 TLS、QUIC 和 KCP 公网端口。FRP QUIC 需先启用独立监听，可在导出表单覆盖公网端口。 |
| `admin` | 默认监听 `0.0.0.0:9650`。TCP 提供明文 HTTP 管理台和管理 API，UDP 在同一地址和端口上提供使用网关证书的 PQC HTTP/3 领证入口。经 Nginx 反代时直接采用 `X-Real-IP`，没有该头时读取 `X-Forwarded-For` 第一段。 |
| `gateway` | 访问者网关默认监听 `0.0.0.0:9653`。TCP 承载 WSS 和 TCP/TLS，UDP 承载 QUIC 和 XTCP 探测。 |
| `control` | 设备控制默认监听 `0.0.0.0:9651`。使用 TCP 双向 TLS，并校验设备通信口令。 |
| `relay` | 工作中继默认监听 `0.0.0.0:9652`。TCP 承载 TCP/TLS、WS 内层 TLS 和 WSS，UDP 承载 QUIC。 |
| `kcp_relay` | KCP 工作中继默认监听 `0.0.0.0:9654`（UDP）。仅在修改监听地址或端口时设置。 |
| `p2p_probe` | 可指定独立的 XTCP 探测监听，默认复用网关 UDP。客户端使用网关主机名解析所得的地址和探测监听端口。 |
| `ssh_gateway_listen` | 与主服务同机运行独立 SSH 网关时，给两个进程设置同一个 `TUNNEL_SSH_GATEWAY_LISTEN`。主服务会预留该端口号。SSH 客户端须支持 `mlkem768x25519-sha256`，可用 `ssh -Q kex` 检查。网关主机和用户身份使用 OpenSSH Ed25519 密钥。此入口按 SSH 协商算法。 |

### 其他服务端配置键

| 配置键 | 默认值 | 用途 |
| --- | --- | --- |
| `database_url` | — | PostgreSQL 或 MySQL 的连接串。也可通过 `TUNNEL_DATABASE_URL` 提供。 |
| `pki` | — | 首次安装导入的外部 PKI 目录。须同时提供初始通信口令或口令环，导入后使用数据库内材料。 |
| `device_key_secret_file` | — | 首次安装时可从外部文件导入设备包装密钥。未指定时自动生成，之后从数据库读取。环境变量 `TUNNEL_DEVICE_KEY_SECRET_FILE`。 |
| `transport_token_file` | — | 首次导入外部 PKI 时使用的固定通信口令文件。 |
| `transport_token_ring_file` | — | 首次导入外部 PKI 时使用的通信口令环文件，与固定口令互斥。 |
| `flow_batch_devices` | `256` | 每批次扫描的设备、凭据和映射组合数量，1–1024。 |
| `mqtt_profiles` | — | 可选的 MQTT 中继初始配置文件。对应 `--mqtt-profiles` 和 `TUNNEL_MQTT_PROFILES`。首次初始化 MQTT 配置时导入数据库，后续启动从数据库加载。每个中继通过 `security` 选择 Broker 连接方式，省略时为 `pqc`。可在「资源 → 中继 MQTT」新建和管理托管中继。 [服务端 MQTT 设置](#geox-数据下载代理与-mqtt-中继) |
| `device_web` / `device_web_host` | — | 设备控制、中继和访问共用的双向 TLS Web 地址及唯一允许的域名或 IP。两个字段必须同时设置。 |
| `quic_relay` | 跟随 `relay` | 覆盖 QUIC 中继 UDP 地址。 |
| `tcp_relay` / `ws_tls_relay` | — | 独立 TCP/TLS 或外层 WebSocket、内层双向 TLS 的工作中继。 |
| `public_trusted_proxy_ip` / `native_trusted_proxy_ip` | `[]` | 公网及原生 TCP 接入分别使用的可信上游代理 IP 列表。 |
| `TUNNEL_SERVER_P2P_ASSISTED_FILE` | — | 服务端网关读取的 XTCP 辅助地址授权 JSON 文件。旧名 `TUNNEL_P2P_ASSISTED_FILE` 仅作为兼容别名，不能同时设置。 |
| `native_max_ports_per_provider` | `0` | 单个提供端同时启用的原生映射数上限，`0` 表示不限。 |
| `relay_handshake_timeout_ms` / `relay_ticket_timeout_ms` | `5000` / `8000` | 专用中继握手和工作票据绑定时限，各 100–30000 毫秒。 |
| `relay_tcp_keepalive_secs` | `0` | TCP 保活启动前的空闲秒数。`0` 关闭，启用时 5–600。 |
| `relay_quic_idle_timeout_secs` | `300` | QUIC 空闲超时，10–900 秒。 |
| `relay_quic_keepalive_secs` | `0` | 服务端默认关闭。非零时须小于本端 QUIC 空闲超时。 |
| `relay_quic_max_streams` | `256` | 每条 QUIC 工作连接接收的并发双向流上限，1–256。 |
| `relay_kcp_mtu` | `1200` | KCP MTU，576–1400 字节。 |
| `relay_kcp_idle_timeout_secs` | `300` | KCP 空闲超时，10–900 秒。 |
| `metrics` | — | 独立 Prometheus 地址，须同时提供口令文件。非回环地址须使用 TLS。 |
| `metrics_token_file` | — | 32 字节随机值的无填充 Base64URL 编码，供指标 Bearer 鉴权。 |
| `metrics_tls_cert` / `metrics_tls_key` | — | ML-DSA-87 PEM 证书链和匹配私钥，须成对配置并启用 `metrics`。采集端须信任其证书链，并支持 `MLKEM1024` 与 `TLS_AES_256_GCM_SHA384`。 |
| `oidc_server_file` | — | 控制和访问入口的 OIDC 策略文件。环境变量 `TUNNEL_OIDC_SERVER_FILE`。 |
| `device_login_hook` / `control_heartbeat_hook` / `work_connection_hook` | `[]` | 设备登录、控制心跳和工作连接钩子地址列表。 |
| `new_proxy_hook` / `close_proxy_hook` / `new_user_connection_hook` | `[]` | 映射创建或修改、映射下线和新业务连接钩子地址列表。 |
| `<hook>_timeout_ms` / `<hook>_max_inflight` | `1000` / `32` | 在上面任一完整钩子键后追加后缀。对应钩子须已配置。整链 25–5000 毫秒，并发额度 1–256。 |

空库启动时，服务端用根证书和私钥签发 Tunnel CA，将在线签发材料写入数据库。默认目录无需配置。自定义目录和单独指定文件路径两种方式互斥，文件路径参数填写服务端可读的路径，切勿填入 PEM 内容。

首次初始化 `admin` 时，必须通过环境变量 `TUNNEL_INIT_ADMIN_PASSWORD` 或命令行参数 `--admin-password` 提供 12–256 字节的密码。两者同时设置时，命令行优先。服务端启动配置文件不接受初始密码。初始化完成后即可移除该设置，后续登录使用数据库保存的密码哈希。

表中端口是程序默认值。容器使用桥接网络时按部署需求发布端口。 [Nginx 示例](../../deploy/nginx-console.conf)

新装实例的端口组和端口池为空。在「资源 → 端口资源」创建端口组并登记 `1–65535` 范围内的外部端口后，才能创建使用该端口的原生 TCP 或 UDP 映射。TCP 和 UDP 可分别使用同一业务端口号。服务端专用监听端口也可以登记，配置原生映射时仍按服务端保留端口、宿主机端口占用及操作系统权限校验。删除端口组前，须将组内端口移至其他组或从端口池删除。

服务端每 45 秒自动实测一次端口池的绑定状态。「端口资源」中的行内「测试」可随时复测单个端口。

首次部署时，「资源 → 常用目标 → 服务端口」会为管理员账号初始化常见开源服务端口，例如 PostgreSQL `5432`、Redis / Valkey `6379` 和 MQTT `1883`。创建新账号时也会为该账号初始化预设。

管理台新建原生映射和业务路由时，「转发来源地址」默认关闭。开启后通过 HAProxy PROXY v2 协议传递原始来源 IP 和端口。仅在目标服务能解析该二进制协议头时开启。

原生 TCP/UDP 转发到 HTTP、HTTPS、WS 或 WSS 时，可在目标请求头中填写固定值，或从连接填入实际来源 IP 和端口。Web 反向代理使用 `request_header_rules` 和 `response_header_rules`，规则可引用进入网关时的原始请求头。引用的头缺失时保留对应头的原值。设置固定的上游 Host 时，使用 `name: host`、`source: fixed` 和目标值。

新建访问者穿透时选择来源客户端 A 及其监听地址、端口，再选择目标客户端 B 及目的地址、端口。来源端实际绑定成功后才保存。入口协议和目标协议可分别选择，XTCP 直连使用 TCP 入口和 TCP 目标。

在 macOS 上，新建访问者 TCP 监听、FRP 或中微子 TCP 业务监听时，现有的通配地址或具体地址监听都可能占用该端口。如果系统仍将端口保留在 `TIME_WAIT`，待端口释放后可重新申请。

前置 Nginx 负责终止公网 HTTPS，再通过 HTTP 回源到服务端的 `9650/TCP` 管理入口。Tunnel 直接采用 Nginx 写入的 `X-Real-IP`，没有该头时读取 `X-Forwarded-For` 第一段，两个来源头都不存在时回退到实际 TCP 对端。无需 Unix 套接字或运行目录挂载。设备领证直连默认的 `9650/UDP` PQC HTTP/3 入口。修改 `admin` 地址或端口会同时改变 TCP 管理和 UDP 领证监听。 [Nginx 示例](../../deploy/nginx-console.conf) · [部署配置](../../deploy/README.md#https-管理入口)

### 兼容客户端

在「系统 → 兼容客户端」分别开启 FRP 和中微子，按协议配置网关证书。两个协议均支持自动生成证书或上传已有证书链与配套私钥。创建实例后，在「客户端 → 列表」的实例详情管理配置、映射与导出文件。协议关闭时保留已有记录，新建表单只显示当前启用的类型。 [FRP 接入](frp.md) · [中微子 Proxy 接入](neutrino.md)

| 类型 | 客户端认证 | 客户端部署所需材料 |
| --- | --- | --- |
| 原生 | `client_key` 领证，由原生 Tunnel CA 签发 PQC 设备证书 | `client.yml` 与 `cert/root.pem`（首次领证和自动重新领证） |
| FRP | 实例的 `clientID`、`auth.token` 和配套的客户端证书 | `frpc.toml`、`frp-ca.pem`、`frpc-cert.pem`、`frpc-key.pem` |
| 中微子 | 新实例将 Tunnel ID 写入 `client-id`，将密钥写入 `license-key` | `app.yml`，TLS 接入再配合中微子统一的 `neutrino-trust.jks` |

共享 TCP 入口跟随 `control`（默认 `9651/TCP`）。两种兼容协议使用各自的 TLS 策略，原生端继续协商其 PQC 握手。业务端口按映射或代理单独登记并授权。更改公网端口只影响配置导出的连接地址，服务器仍在配置的监听地址上接收连接。

### 服务器直连

网关可以通过 IPv4 访问目标时，在提供端选择「服务器直连」（`provider: "server"`）。由服务端解析目标域名并建立连接，无需注册客户端。目标地址中的 `127.0.0.1` 指服务端所在的网络环境。普通用户的角色已启用且具备相应配置权限时，可使用全局端口或授权给本账号的端口。仅授权给某台客户端的端口不能用于服务器直连，域名仍需授权。

支持原生 TCP 到 TCP、UDP 到 UDP、Web 反向代理、HTTPS 透传、TCPMUX 和 WebSocket 转 TCP/UDP。同一组后端统一使用服务器直连或客户端。直连时省略工作中继协议和压缩配置。

### Web 反向代理

在路由上设置 `listen_port`，值为端口池中已启用并授权的端口号。多个域名和路径可共用这个 TCP 入口。设置 `web_tls` 开启 HTTPS/WSS，并在「域名与证书」配置证书。设置 `web_http3` 后再监听同号 UDP，要求开启 TLS 且 UDP 未被原生映射占用。`force_https` 要求同一端口启用 `web_tls`。由 Nginx 终止 TLS 时，将业务站点转发到业务 TCP 入口，保留 `Host` 和 WebSocket 升级头。 [路由示例](examples.md)

入口协议与回源协议分别配置。Web 路由使用 `kind: "http"`，主目标 `target` 和后端 `backends[].target` 遵循下表。同组可以混用 HTTP 和 HTTPS，或混用 WS 和 WSS。两组不能合并到同一条路由。

| 回源地址 | 默认端口 | 请求类型 |
| --- | --- | --- |
| `http://`、`https://` | 80、443 | 普通 HTTP 请求和 WebSocket 升级请求 |
| `ws://`、`wss://` | 80、443 | 仅 WebSocket 升级请求 |
| `主机:端口` | 必填 | 按 HTTP 回源，默认保留来访 `Host` |

- 目标最长 512 字节，主机可填 IPv4 或 ASCII 域名。URL 可带最长 128 字节的路径前缀，不接受用户信息、查询参数或片段。
- 省略回源路径时保留请求路径。显式路径替换匹配前缀，原请求的查询参数保留。例如路由前缀为 `/api/`，目标为 `https://origin.example.com/v2/`，则 `/api/items?id=1` 转为 `/v2/items?id=1`。
- URL 默认使用目标主机和非默认端口作为 `Host`。可用 `web_proxy.host_mode` 改变策略，显式请求头改写优先。HTTPS/WSS 默认按目标主机校验源站证书，可用 `web_proxy.ssl_name` 指定证书校验名和 SNI。改写 `Host` 不会改变证书校验名。

网关沿用 Hyper 处理共享 TCP 入口的 HTTP/1.1 和 HTTP/2，统一管理业务域名与入口证书。回源使用 [Pingora 的 HTTP/1 客户端会话](../../crates/tunnel-gateway/src/public_ingress/http/upstream.rs)（`pingora-core`、`pingora-http` 0.9.1）处理请求、响应和 WebSocket 升级。[导入和导出 Web 路由](examples.md#导入和导出-web-路由)

### 动态监听与端口复用

在「资源 → 端口资源」登记、启用并授权端口，再到「穿透映射 → 路由穿透」选择入口。每条路由可独立选端口，多种协议也能共用一个 TCP 监听。无需在服务端启动命令中指定业务端口。 [同端口示例](examples.md#在同一端口接入多种协议)

| 管理台入口 | 必填端口字段 | 同一 TCP 端口的选路规则 |
| --- | --- | --- |
| 业务路由 · TCPMUX | `listen_port` | 明文 HTTP CONNECT 按目标名称和可选用户名分流。 |
| 业务路由 · HTTPS 透传 | `listen_port` | 按 TLS 握手中的 SNI 选择目标，由目标服务持有证书并完成握手。 |
| WebSocket 转 TCP/UDP · WS 或 WSS | `port` | WebSocket 升级请求优先匹配协议、精确域名和精确路径，再查找 Web 反向代理路由。 |
| Web 反向代理 | `listen_port` | 按域名和路径转发 HTTP 请求。开启 `web_tls` 时由 Tunnel 终止 TLS。 |

同一端口上，HTTPS 透传与 Tunnel 终止 TLS 的 HTTPS 或 WSS 路由不能匹配同一个 SNI。TLS 握手早于 HTTP 请求，换 URL 路径无法区分这两种处理方式。请使用不同域名或端口。由 Tunnel 终止业务 TLS 时，在「域名与证书」为各域名[配置业务证书](examples.md#部署业务证书)。

同域同路径可以分别配置 HTTP 与 HTTPS 反向代理。启用强制跳转时，HTTPS 路由也要处理明文请求，因此不能同时配置匹配条件相同的 HTTP 路由。

[正式版 v0.0.1-v0.0.9 单向升级](setup.md#从正式版-v001-v009-升级)时，HTTP 和 TCPMUX 沿用 `listen_port`，WS/WSS 沿用 `port`，HTTPS 透传从旧 `--https-proxy` 读取端口。网关重建 TLS Web 和透传路由的匹配键，保留路由 ID、认证、目标和安全组。按原业务归属补充端口授权，多账号共享入口仅为原账号补充授权。TCP 和 UDP 分开校验。同端口 TLS 终止与透传的域名范围冲突时拒绝升级。

原部署暂可保留 `--http-proxy`、`--https-proxy`、`--https-terminate`、`--public-listen-always` 及对应 YAML 或环境变量。升级后改由 `native_bind` 和已启用的路由动态监听。已安装库保留原身份和管理员，旧 `--managed-pki-seed`、`TUNNEL_MANAGED_PKI_SEED`、`--admin-password-file`、`TUNNEL_ADMIN_PASSWORD_FILE` 和 YAML 中的 `admin_password`、`admin_password_file` 不会重新初始化身份或读取旧密码文件。验收后移除旧参数和首次初始化密码，保留数据库配置、证书和数据卷。

启用首条路由时，网关绑定端口。禁用或删除最后一条路由后，网关释放该端口。提供端离线期间保留监听，服务端重启后按已启用的路由恢复。原生 TCP 映射独占其 TCP 端口。同号 UDP 独立分配，原生 UDP 映射和 HTTP/3 不能同时占用同一个 UDP 端口。

### ACME 验证方式和凭据

由 Tunnel 终止的公网业务 HTTPS、WSS 和 HTTP/3 仅使用常规 ECDSA P-256、P-384 或 RSA 站点证书，不使用 PQC。当前内置 ACME 在服务端进程内支持 HTTP-01 和 DNS-01，可生成 ECDSA、RSA2048、RSA3072、RSA4096 与 RSA8192 私钥。管理员可配置[签发机构、六档密钥算法和 DNS 高级参数](acme.md)。手动上传请准备[完整 PEM 证书链和对应私钥](examples.md#上传和下载)。

受控服务端与原生客户端之间的控制和业务转发链路始终强制使用 PQC，包括 ML-DSA-87 双向证书认证与 `MLKEM1024` 密钥交换。公网证书的更换不会改变这两类链路的认证要求。

HTTP-01 使用 `provider: "http01"`，省略 DNS 服务商和凭据字段。要求公网 `80/TCP` 可访问该域名的验证路径。DNS-01 通过 TXT 记录验证域名，支持通配域名。

下表列出支持 DNS-01 的服务商。仅在「资源 → DNS 凭据」维护认证字段。签发或续签时选择凭据即可，调用接口时传入 `credential_id` 并使用[对应的 ACME 服务商标识](management-api.md#业务证书与续签)。

| 服务商 | 凭据服务商标识 | DNS-01 所需的凭据字段 |
| --- | --- | --- |
| Cloudflare | `cloudflare` | `api_token` |
| 阿里云 DNS | `ali_dns` | `access_key_id`, `access_key_secret` |
| 腾讯云 DNSPod | `tencentcloud` | `secret_id`, `secret_key` |
| Amazon Route 53 | `route53` | `access_key_id`, `secret_access_key` |
| 华为云 DNS | `huaweicloud` | `access_key_id`, `access_key_secret`, `region` |
| 百度智能云 DNS | `baiducloud` | `access_key_id`, `access_key_secret` |
| DNS.LA | `dnsla` | `access_key_id`, `access_key_secret` |
| Gname | `gname` | `access_key_id`, `access_key_secret` |
| DigitalOcean | `digitalocean` | `api_token` |
| GoDaddy v3 | `godaddyv3` | `access_key_id`, `access_key_secret` |
| Porkbun | `porkbun` | `access_key_id`, `access_key_secret` |
| Linode | `linode` | `api_token` |
| Vultr | `vultr` | `api_token` |
| Vercel | `vercel` | `api_token` |
| Netlify | `netlify` | `api_token` |
| Gandi LiveDNS | `gandiv5` | `api_token` |

阿里云凭据使用 `ali_dns`，签发和续签接口使用 `alidns`。Route 53 的动态 DNS 任务还需要 `hosted_zone_id`。DNS-01 验证会自行查找区域。腾讯云 DNSPod 的 DNS-01 验证使用 `tencentcloud` 的 SecretId 和 SecretKey。传统 DNSPod Token（`dnspod`）和自定义 Webhook 仅供动态 DNS 使用。`tencentcloud`、`dnsla` 和 `gname` 仅供 DNS-01 使用。

凭据值须为 1–256 个不含空格的可见 ASCII 字符。华为云 `region` 为 1–64 个小写字母、数字或短横线，首尾须是字母或数字，例如 `cn-north-4`。仅填写所选服务商要求的字段。将权限限制在验证所需的 DNS 区域和操作。[签发和下载](examples.md#部署业务证书) · [管理 API](management-api.md#业务证书与续签)

### 目标健康检查

为每条映射、业务路由或转换路径分别设置 `health_check`。检查同组的每个目标，使用其业务拨号地址和端口。控制连接的 `online` 只表示提供端在线，目标可用性查看 `health`。[管理台设置与告警示例](operations.md#目标健康检查和告警)

| `kind` | 检查成功的条件 |
| --- | --- |
| `tcp` | 在超时前成功建立到目标的 TCP 连接。 |
| `udp` | 发送一个数据报，收到同一目标的首个回包且内容符合预期。 |
| `tls` | 完成 TLS 握手和证书校验。适合检查 HTTPS 透传后的目标。 |
| `http` | 发送 GET 或 HEAD，状态码和所设正文条件均符合预期。Web 反代目标使用 HTTPS 或 WSS URL 时沿用其 TLS 设置。 |
| `https` | 完成 TLS 校验，再按 HTTP 模式检查状态码和可选的正文条件。 |
| `ws` | 明文 WebSocket 升级返回 101，并通过升级响应头和握手应答校验。 |
| `wss` | 完成 TLS 校验后通过 WebSocket 升级校验。 |

- `interval_seconds` 为 1–3600 秒，`timeout_seconds` 为 1–30 秒且不超过间隔，`failure_threshold` 为 1–20 次连续失败。三个字段均为整数。
- 七种模式均支持 `recovery_threshold`（连续成功恢复阈值，整数 1–20，默认 1）和可选的 `max_latency_ms`（整数 1 至 `timeout_seconds × 1000` 毫秒）。耗时覆盖从建立连接到本次探测判定完成的全过程。超过耗时上限即使尚未超时也计为失败。
- 仅 UDP 目标可用 `udp`，且只能选此模式。`udp_payload_hex` 和 `udp_expect_hex` 各为偶数位十六进制字符串，解码后各不超过 1024 字节。发送值留空会发送空数据报。预期值留空接受任意回包，填写时要求整个回包匹配。无回包会超时。
- HTTP、HTTPS、WS、WSS 的 `path` 默认 `/`，最长 512 字节，直接指向源站，不套用 Web 路由路径替换。可选 `headers` 最多 24 个，请求头名称和值合计不超过 8192 字节。WS/WSS 只检查升级握手，不收发业务消息。
- 仅 HTTP 和 HTTPS 可用 `expected_statuses`。空列表接受 200–399，自定义列表最多 32 个互不重复的 100–599 状态码。仅 TLS、HTTPS、WSS 支持 `server_name`，填写 DNS 名称可指定 SNI 和证书校验名，实际连接地址不变。

#### HTTP 和 HTTPS 正文检查

`method` 默认 `GET`。只需检查响应头和状态码时可选 `HEAD`，此时不能配置正文条件。使用 `GET` 可以设置以下任一项或两项。检查状态码通过后，所有已设置的条件都必须满足。

| 字段 | 要求 |
| --- | --- |
| `body_contains` | 正文必须出现指定文本。必含文本本身不能包含禁用文本。 |
| `body_not_contains` | 正文不得出现指定文本。 |

每项为 1–256 个 UTF-8 字节，不能全为空白。设置正文条件时，网关自动发送 `Accept-Encoding: identity`，不允许在 `headers` 自定义 `Accept-Encoding`。最多检查响应正文的前 64 KiB，超过限制仍无法判定时以 `body_too_large` 记为失败。建议使用返回简短文本的健康接口。[HTTP 200 业务异常示例](operations.md#识别-http-200-时的业务异常)

#### 成功与恢复

首次结果前为 `pending`。未达到失败阈值时，失败记为 `degraded`，下一次成功即可回到 `healthy`。连续失败达到 `failure_threshold` 后进入 `unhealthy`，此时才要求连续成功达到 `recovery_threshold`。恢复过程中状态仍为 `unhealthy`，原因是 `recovering`。中途再次失败，连续成功次数清零，目标仍为异常。

成员快照中的 `checked_at_ms` 记录最近检查时间，`latency_ms` 记录本次耗时。`consecutive_failures` 和 `consecutive_successes` 分别记录连续失败和成功次数。结合 `http_status` 与 `reason` 可区分状态码异常、耗时超限（`response_too_slow`）、缺少必含文本（`body_mismatch`）和出现禁用文本（`body_forbidden`）。

### 管理入口的访问限制

按默认策略，同一客户端 IP 第 11 次连续密码验证失败时会被封禁 30 天，系统最多保留 10,000 条有效封禁。这些值可在「安全 → 安全管理」中调整。封禁记录保存在数据库，服务重启后继续生效，容量满时淘汰最早的记录。命中封禁的请求在管理台页面、静态资源和管理 API 路由前被拦截，已建立的实时事件流在下一次采样时结束。直连返回空的 HTTP 444 并关闭 HTTP/1.x 连接。Nginx 部署示例收到上游 444 时直接断开客户端连接。

## 二进制隧道协议

Tunnel 服务端和客户端使用 MessagePack `v1` 帧。当前连接协议代次为 `1`。同一协议代次内保持双向版本兼容，旧客户端可以连接新版服务端，新客户端也可以连接旧版服务端，基础连接和转发功能应保持可用。新增能力必须先经过能力协商，旧端不会被要求处理未知能力。只有无法保持线协议兼容时才提升协议代次，并在发布说明中明确标注。数据库格式升级另行处理，升级后的数据库禁止由旧程序回接。 [协议代次定义](../../crates/tunnel-protocol/src/lib.rs) · [握手校验](../../crates/tunnel-transport/src/protocol_version.rs)

| 默认端口 | 用途与结构化消息 | 原生 ALPN | WSS 子协议 |
| --- | --- | --- | --- |
| `9651/TCP` | 业务控制。设备认证、心跳、配置下发和回执 | `xigexb-control/msgpack/1` 及控制功能的协商变体 | `xigexb-tunnel.control.msgpack.v1` |
| `9652/TCP`、`9652/UDP` 和 `9654/UDP` | 工作中继。中继认证、工作票据和数据流协商 | `xigexb-relay/msgpack/1`（TLS）、`xigexb-relay/quic-msgpack/1`（QUIC） | `xigexb-tunnel.relay.msgpack.v1` |
| `9653/TCP` 和 `9653/UDP` | 访问者。访问认证、授权映射选择和会话协商 | `xigexb-visitor/msgpack/1`（TLS 和 QUIC） | `xigexb-tunnel.visitor.msgpack.v1` |

使用 WebSocket 承载内层 TLS 时，按角色选择 `xigexb-tunnel.control-inner-tls.msgpack.v1`、`xigexb-tunnel.relay-inner-tls.msgpack.v1` 或 `xigexb-tunnel.visit-inner-tls.msgpack.v1`。内层 TLS 会话协商相应的原生 ALPN。

业务控制、工作中继和访问者连接使用三套独立的 v1 协议，结构化消息统一使用 MessagePack。原始业务负载按字节流或数据报转发。管理 API 在明文 HTTP 上交换 JSON，设备领证在直连 PQC HTTP/3 上交换 JSON。

- **代次与能力。** 建立连接时验证协议角色和代次。可选能力经协商后启用。未来新增的可选字段或消息仅在对端声明对应能力后发送。破坏线协议契约的变更需要升级代次。
- **认证、加密与压缩。** 设备连接使用 TLS 1.3、ML-DSA-87 双向证书认证和 `MLKEM1024` 密钥交换。双方为每条连接派生会话密钥，并用 `TLS_AES_256_GCM_SHA384` 保护控制和业务数据。工作中继单独协商业务帧的 DEFLATE 压缩，仅在压缩能减小负载时使用，并限制解包后的大小。控制帧和认证帧按对应协议编码，经已建立的加密连接发送。

### 结构化消息帧

| 字段 | 字节数 | 编码 |
| --- | ---: | --- |
| 帧头 | 2 | `A9 B8` |
| 版本与角色 | 1 | 高 4 位为版本 `1`，低 4 位为角色。业务控制 `1`、工作中继 `2`、访问者 `3` |
| 控制字 | 1 | 初版为 `0` |
| 序号 | 2 | `u16` 大端。每条逻辑流的两个方向各从 `0` 开始，递增到 `65535` 后回卷 |
| 命令字 | 1 | `u8`。`0x01`–`0x06` 为握手，请求从 `0x10` 起，响应从 `0x40` 起 |
| 载荷长度 | 3 | `u24` 大端，表示 MessagePack 载荷的字节数 |
| 载荷 | 可变 | MessagePack 结构化消息 |
| 校验值 | 4 | CRC32 IEEE，大端。覆盖版本与角色字段至载荷末尾 |
| 帧尾 | 2 | `C3 D7` |

结构化帧的固定开销为 16 字节，总长度最多 71,680 字节。同一代次内命令字编号保持稳定。应用字节流与数据报使用业务数据帧。CRC32 检测帧损坏，TLS 提供认证与抗篡改保护。 [命令字定义](../../crates/tunnel-protocol/src/binary/message.rs)

### 客户端资源上报

双方通过 ALPN `xigexb-control/msgpack/resources/1` 或 WSS 头 `x-xigexb-device-resources: 1` 确认能力后，原生客户端通过已认证且就绪的业务控制通道向网关单向发送 `Request::DeviceResources { report }`。固定命令字为 `0x27`，操作名为 `device_resources`，无需响应。沿用当前 MessagePack v1 帧、握手代次和控制端口。原生客户端经 MQTT 接入时也使用这一消息。FRP 和中微子客户端不发送此消息。 [报告字段与校验](../../crates/tunnel-protocol/src/device_resources/mod.rs)

- 控制连接就绪后自动开始采样，首次计算 CPU 使用率需要短暂采样间隔，之后每 15 秒上报一次。无需新增监听或挂载。
- 网关以当前控制连接识别客户端，报告不携带设备编号、主机名或文件路径。仅当前连接代次的有效报告可更新样本。同一连接的最小接收间隔为 10 秒。旧代次、超频或数值无效的报告会被丢弃，不会刷新上次有效报告的时间。
- 网关以服务端接收时间记录样本，按客户端在内存保留最近连续的至多 120 条。相邻样本间隔超过 45 秒时重新开始记录。最新样本超过 45 秒后不可用，连接断开或被接管后清空样本。原始样本不写入数据库。管理接口只返回[最新资源样本](management-api.md#客户端资源快照)，[告警规则](operations.md#客户端资源监控和告警)按实际窗口样本判断。

## 客户端配置

原生客户端优先读取当前目录的 `app.yml`，其次读取 `client.yml`。用 `--config` 或 `TUNNEL_CLIENT_CONFIG` 可以指定文件。容器客户端的默认启动命令使用镜像内置的 `/app/app.yml`。`includes` 可加载独立文件，相对路径从各自所在的文件解析，同一个配置键只声明一次。 [原生客户端模板](../../deploy/client.yml) · [容器部署说明](../../deploy/README.md#客户端)

原生客户端的配置文件、环境变量与命令行使用同一套端口规则。服务端入口优先使用 `tunnel_server_*` 配置键和 `TUNNEL_SERVER_*` 环境变量。主端点可以只写主机名，程序会补充 `tls://` 和 `9651/TCP`，并从主机推导 Web 和中继默认入口。IPv6 地址必须使用 `[2001:db8::1]` 或 `[2001:db8::1]:9651` 形式。显式填写的端口保持不变。反向代理使用 443 时，请写成 `https://api.tunnel.example.com:443`。

| 配置键 | 协议 | 默认端口 |
| --- | --- | --- |
| `tunnel_server_endpoint` | `tls://`、`tcp://`、`ws://`、`wss://`，也可只写主机 | `9651/TCP` |
| `tunnel_server_web_endpoint` | `https://`（HTTP/3） | `9650/UDP` |
| `tunnel_server_relay_endpoint`、`tunnel_server_relay_endpoints` | `tls://`、`ws://`、`wss://`、`quic://` | `9652/TCP` 或 `9652/UDP` |
| `tunnel_server_relay_endpoint`、`tunnel_server_relay_endpoints` | `kcp://` | `9654/UDP` |

| 配置键 | 作用 |
| --- | --- |
| `tunnel_server_endpoint` | 服务端主端点，例如 `api.tunnel.example.com`。裸主机默认使用 `tls://` 和 `9651/TCP`。也支持 `tls`、`tcp`、`ws`、`wss`、`http`、`https` 方案，省略端口时按方案推导控制入口。主机部分须与服务端配置的 `host` 一致，以通过 TLS 证书验证。旧键 `endpoint` 仍兼容。 |
| `certificate` | 从管理台下载的 ZIP 中解压出的客户端证书链，模板路径为 `cert/client.pem`。 |
| `certificate_key` | 客户端 PEM 私钥，模板路径为 `cert/client.key`。 |
| `tunnel_ca` | Tunnel CA 证书，模板路径为 `cert/tunnel-ca.pem`。 |
| `root` | 公开 ML-DSA-87 根证书 PEM 文件。对应 `--root` 和 `TUNNEL_CLIENT_ROOT`。有此设置时，原生接入选择根证书领证模式，客户端使用登记密钥申请证书并在本机生成私钥。设备证书过期或身份失效时，客户端使用当前登记密钥和根证书[自动重新领证](operations.md#证书轮换)。MQTT 接入使用部署包中的 PEM。 |
| `data_path`、`log_path` | 本机状态和身份保存在数据目录。见 [数据和日志目录](#数据和日志目录)。 |
| `client_key` | 管理台签发的客户端密钥。可直接填写在 YAML 中，也可通过 `TUNNEL_CLIENT_KEY` 提供。新密钥由 64 个小写十六进制字符组成。 |
| `tunnel_server_web_endpoint` | 网关直连 HTTP/3 的 HTTPS 地址，例如 `https://api.tunnel.example.com`。也可通过 `--web-endpoint` 或 `TUNNEL_SERVER_WEB_ENDPOINT` 设置。省略时从主端点推导 `9650/UDP`。旧键 `web_endpoint` 和旧环境变量仍兼容。客户端通过此地址获取传输口令和更新证书信任。 |
| `web_ca` | 可选。用于验证网关证书的 CA PEM 文件，也可用 `--web-ca` 指定。显式设置时以该文件为准。未设置时，客户端信任已保存的 Tunnel CA 和本机 `tunnel_ca` 指向的证书。首次启动使用 ZIP 中的 `tunnel-ca.pem`。 |
| `tunnel_server_relay_endpoint` / `tunnel_server_relay_endpoints` | 服务端的主中继和额外中继地址。只填写主端点时，客户端从主端点主机推导 Web 和中继默认入口。`tunnel_server_relay_endpoint` 只写裸主机时，以 TLS 为主中继并自动补充同端口 QUIC 和默认 `9654` KCP 候选。服务端 KCP 监听独立于 TLS/QUIC，中继端口自定义时请显式提供 `kcp://` 地址。为主中继填写协议或提供额外中继地址后，优先按显式协议和端口连接，不会为已列出的地址再补同协议候选；未填写主中继时仍按默认规则选择主中继。旧键 `relay_endpoint` / `relay_endpoints` 仍兼容。 |
| `control_heartbeat_secs` | 主动控制心跳间隔，默认 10 秒，范围 1–300 秒。 |
| `source_ip`、`dns_server` | 按需设置出站源 IP 或 DNS 服务器。 |
| `log_level` | 日志级别，也可用 `TUNNEL_LOG_LEVEL` 设置，两端共用。 |

### 其他客户端配置键

| 配置键 | 默认值 | 用途 |
| --- | --- | --- |
| `upstream_proxy` | — | 无认证信息的 HTTP CONNECT 或 SOCKS5 代理 URL。与 `upstream_proxy_file` 互斥。 |
| `upstream_proxy_file` | — | 包含代理 URL 的普通 UTF-8 文件，最大 2050 字节。需要凭据时使用此字段。 |
| `use_environment_proxy` | `false` | 未配置显式代理时，允许按拨号路径读取进程的代理环境变量。 |
| `relay_pool_size` | `0` | 按需连接池上限，0–8。0 禁用备用连接，0 或 1 只使用一个复用槽，2–8 允许 QUIC 或 Yamux 按负载扩容。非零值要求设置默认中继。 |
| `relay_multiplex` / `relay_compression` | `false` / `false` | 分别启用复用与压缩，要求设置默认中继。 |
| `relay_dial_timeout_ms` | `10000` | 认证工作中继的总拨号预算，100–30000 毫秒。 |
| `relay_pool_idle_ms` | `3000` | 复用连接无活跃业务流或备用连接未取用时的保留时间，1000–30000 毫秒。 |
| `relay_pool_refill_ms` | `500` | 复用扩容冷却、非复用需求采样窗口和初始退避间隔，100–10000 毫秒且小于池空闲时间。 |
| `relay_yamux_max_streams` | `32` | 每条 Yamux 承载累计打开的流数，1–32。 |

客户端也支持以下环境变量，Docker Compose 通过它们传入连接地址和凭据。

| 环境变量 | 用途 |
| --- | --- |
| `TUNNEL_SERVER_ENDPOINT` | 服务端控制地址，对应 `tunnel_server_endpoint`。可只写主机，默认 `tls://主机:9651`。 |
| `TUNNEL_CLIENT_ROOT` | 对应 `root`，原生客户端首次领证和自动重新领证使用的公开根证书 PEM 路径。 |
| `TUNNEL_CLIENT_KEY` | 管理台签发的客户端密钥。 |
| `TUNNEL_CLIENT_CERTIFICATE` | 客户端 PEM 证书链路径，对应 `certificate`。容器中使用容器内的路径。 |
| `TUNNEL_CLIENT_CERTIFICATE_KEY` | 客户端 PEM 私钥的路径，对应 `certificate_key`。 |
| `TUNNEL_CLIENT_TUNNEL_CA` | Tunnel CA 证书路径，对应 `tunnel_ca`。 |
| `TUNNEL_CLIENT_WEB_CA` | 用于验证网关证书的 CA PEM 路径，对应 `web_ca`。 |
| `TUNNEL_SERVER_RELAY_ENDPOINT` | 可选的服务端工作中继地址，对应 `tunnel_server_relay_endpoint`。 |
| `TUNNEL_SERVER_RELAY_ENDPOINTS` | 逗号分隔的额外服务端工作中继地址，对应 `tunnel_server_relay_endpoints`。 |
| `TUNNEL_SERVER_WEB_ENDPOINT` | 网关直连 HTTP/3 的 HTTPS 地址，对应 `tunnel_server_web_endpoint`。 |
| `TUNNEL_CLIENT_P2P_STUN_SERVER` | 客户端 XTCP 的 STUN 候选列表，格式为逗号分隔的 `主机:端口`，最多四项。 |
| `TUNNEL_CLIENT_P2P_ASSISTED_ADDRESS` | 客户端 XTCP 使用的已授权辅助 IPv4 或 IPv6 地址。 |
| `TUNNEL_CLIENT_XTCP_PREWARM` | 客户端是否在授权生效后预热 XTCP，设置为 `1` 开启。 |
| `TUNNEL_P2P_STUN_SERVER`、`TUNNEL_P2P_ASSISTED_ADDRESS`、`TUNNEL_XTCP_PREWARM` | 旧版本客户端本地策略变量，仅作为兼容别名保留，不能与对应的 `TUNNEL_CLIENT_*` 同时设置。 |
| `TUNNEL_CLIENT_ENDPOINT`、`TUNNEL_CLIENT_WEB_ENDPOINT`、`TUNNEL_CLIENT_RELAY_ENDPOINT(S)` | v0.0.6 兼容别名，仅用于旧部署。新部署请使用 `TUNNEL_SERVER_*`。 |

服务端和客户端按显式 CLI 参数、环境变量、配置文件、程序默认值的顺序读取启动配置。同一端点的 canonical 键和 v0.0.6 兼容键或环境变量同时出现时会直接拒绝，避免优先级掩盖配置错误。客户端连接的远端服务端入口统一使用 `TUNNEL_SERVER_*`，客户端自身的身份、密钥、证书和本地策略继续使用 `TUNNEL_CLIENT_*`。两端共用下表中的目录变量。映射和访问权限通过管理台配置。客户端连接后接收授权配置。

实际参数以同一制品的 `server run --help`、`client --help` 和 `client run --help` 为准。`includes` 和 `mqtt` 由客户端配置文件解析。`tunnel_server_relay_endpoints` 是文件键，对应可重复的 `--relay-alternate-endpoint`，旧键 `relay_endpoints` 仍兼容。

## 数据和日志目录

| 配置键 | 命令行 | 环境变量 | 默认位置 |
| --- | --- | --- | --- |
| `data_path` | `--data-path` | `TUNNEL_DATA_PATH` | 可执行文件同级的 `data/`。Docker 中为 `/app/data`。 |
| `log_path` | `--log-path` | `TUNNEL_LOG_PATH` | SQLite 服务端和客户端默认使用各自数据目录同级的 `logs/`。MySQL 和 PostgreSQL 服务端默认使用可执行文件同级的 `logs/`。容器默认位置为 `/app/logs`。 |

服务端使用 SQLite 时，`data_path` 仅用于 `state.db` 及其 WAL、SHM 和锁文件。文件日志应写入 SQLite 数据目录之外。如果 `log_path` 指向 SQLite 数据目录或其子目录，服务端仅输出控制台日志。运行配置、账号与权限、托管证书和密钥、流量及状态快照均在数据库中。MySQL 和 PostgreSQL 部署使用专用数据库，无需服务端 `data/` 目录。客户端身份和本机状态保存在客户端的数据目录。`logs/` 保存可清理的运行日志。启动配置和显式引用的外部材料仍按配置路径读取。

## 备份与恢复

系统管理员打开「系统 → 系统设置 → 备份」。完整备份和恢复要求单网关独占数据库。普通备份在线执行。覆盖恢复期间会暂时关闭网关监听。

- **存储与计划**归档统一保存在 S3 兼容对象存储。配置服务地址、区域、存储桶和访问凭据，可以选择对象前缀和路径风格寻址。服务地址使用 HTTPS，回环 IP 可使用路径风格 HTTP。保存前可测试上传、读取和清理权限。配置存储后，定时备份默认按 `Asia/Shanghai` 时区每天 00:00 执行。每次备份成功后检查过期记录，默认保留期为 7 天。
- **计划延后**到点时如有备份或恢复任务，计划备份会在当天空闲后执行。服务启动或计划时间变更后从下一个到点时刻开始执行。夏令时跳过计划时刻时，当天延至第一个有效时刻。夏令时回拨时采用首次出现的计划时刻。
- **归档内容**每份 `.tar.gz` 包含专用数据库完整的逻辑导出 `database.sql` 和完整性清单。SQLite 存储文件、日志和备份目录独立于归档。限制归档读取权限，因为托管证书和密钥包含在数据库中。单独保管启动配置及显式引用的外部材料，将根私钥存入离线环境。
- **备份索引**备份设置和归档索引保存在数据库。覆盖恢复会还原备份设置，并保留现有归档记录。`TUNNEL_BACKUP_DIR` 可指定任务暂存和恢复检查点目录。 [从 S3 恢复到新主机](operations.md#从-s3-恢复到新主机)
- **创建、下载与恢复**点击「手动备份」提交任务，记录显示完成后可下载。服务端校验下载归档的大小和 SHA-256 摘要，恢复前再次验证归档。选择已完成的记录，先确认覆盖范围，再输入管理员的双因素动态码。未启用双因素认证的管理员输入当前密码。恢复要求使用同一数据库引擎和当前数据库结构。归档覆盖数据库，删除备份后新增的业务记录。备份恢复不支持降级，不得将旧程序连接到已升级的库或卷。网关重新可用后，在页面检查恢复结果并核对客户端和映射。
- **删除归档**从备份记录中删除归档时，网关先向原桶发出 S3 单对象删除请求，再移除数据库记录。存储删除失败时可按原记录重试。 [删除备份](operations.md#删除备份)

原生部署需在服务端进程的 `PATH` 提供当前数据库引擎的工具。仓库服务端镜像内置 SQLite、PostgreSQL 和 MariaDB 命令行工具。自建镜像时也需为所选引擎提供工具。

| 数据库 | 备份与恢复工具 |
| --- | --- |
| SQLite | `sqlite3` |
| MySQL | `mysqldump` 与 `mysql`。也可用 `mariadb-dump` 与 `mariadb`。 |
| PostgreSQL | `pg_dump` 与 `psql`。 |

使用 MariaDB 原生工具时，MySQL 连接配置中的 `REQUIRED`、`VERIFY_CA` 和 `VERIFY_IDENTITY` 均启用服务端证书校验。为数据库配置可验证的证书，并使用证书匹配的主机名连接。

归档恢复会将账号、双因素认证配置、设备与授权恢复到备份时点。此后发生的停用和撤权须在重新开放网络入口前核对并重新落实。安全事件后的恢复应在隔离环境使用受控恢复流程。 [受控恢复](operations.md#受控恢复)

## 时区选择

定时备份、任务计划和通知规则的每日静默使用同一个可搜索下拉列表。列表固定提供 419 项常用 IANA 时区标识，常用地区可以用中文城市名查找，也可以搜索 `Asia/Singapore`、`America/New_York` 等标识。输入内容用于筛选，保存时选用列表项。 [时区目录](../../web/console/src/display/time-zone-ids.ts)

## 运行状态与指标

配置 `metrics` 与 `metrics_token_file` 后，服务端在独立监听上提供以下端点。绑定非回环地址时须配置支持 PQC 的 TLS 证书链和私钥。

| 路径 | 检查内容 |
| --- | --- |
| `/healthz` | 指标监听可用时返回 `200`。 |
| `/readyz` | 检查网关的数据库连接。连接可用时返回 `200`，数据库不可用时返回 `503`。 |
| `/metrics` | 通过独立 Bearer 口令验证后输出 Prometheus 文本指标。 |

这三个端点支持 GET 和 HEAD，健康与就绪查询可直接访问。覆盖恢复等停机维护可能暂时关闭指标监听。 [指标实现](../../apps/server/src/metrics.rs) · [备份和转发告警](../../deploy/monitor/)

## 常用命令

| 命令 | 用途 |
| --- | --- |
| `server --config server.yml run` | 启动网关、管理台和已配置的入口。 |
| `server init-ca` | 在证书目录生成有效期 36500 天的 ML-DSA-87 根证书和私钥，拒绝覆盖已有文件。 [生成根 CA](setup.md#生成根-ca) |
| `server init-pki --pki DIR --offline-root OFFLINE_DIR` | 可选的离线签发工具。常规首次部署由服务端自动签发 Tunnel CA。 |
| `server issue-pki-successor --offline-root DIR --output NEXT_DIR` / `server stage-pki --help` | 离线签发后继 CA 并准备根轮换阶段。 |
| `server init-admin` | 初始化本机管理员，使用 `TUNNEL_INIT_ADMIN_PASSWORD` 或 `--admin-password` 提供初始密码。 |
| `server export-openapi` | 导出 API 定义。 |
| `server inspect-database` | 核对数据库格式和结构。`schema_ready` 为 `null` 表示空库，为 `false` 表示当前结构尚未建成，为 `true` 表示当前结构可用。 |
| `server restore-from-s3` | 从 OSS 归档恢复同引擎空库并进入受控恢复。 |
| `server secure-recovery --help` / `server rewrap-notification-keys --help` | 查看受控恢复和通知渠道存储密钥重加密命令。 |
| `client --config client.yml verify` | 离线检查客户端密钥、中继配置和证书。已保存本机证书时，检查当前证书并输出其到期时间。 |
| `client --config client.yml run` | 连接网关并运行已授权的映射。 |
| `client --config client.yml status` / `reload` / `stop` | 查询、重载或停止对应数据目录的本机实例。 |

运行 `server run --help`、`server --help` 或 `client --help` 查看当前制品支持的完整参数。

## GeoX 数据、下载代理与 MQTT 中继

「安全 → GeoX 数据」可开启地理规则和自动更新。更新间隔默认 24 小时，最短 30 分钟。四个默认 HTTPS 地址取自 MetaCubeX 的 GeoIP、GeoSite、Country MMDB 和 ASN 数据，可逐项改用自定义来源或恢复默认。

安全组来源条件和「安全管理 → IP 封禁 → 封禁规则」支持 IP、CIDR、`GEOIP,CN`（中国大陆）、`GEOIP,!CN`（中国大陆以外的已知地理地址）、`GEOIP,LAN`（局域网）和 `IP-ASN,13335`（自治系统编号）。可用 `GEOIP,US` 和 `GEOIP,JP` 匹配美国、日本。GeoSite 文件可更新，来源规则按来源 IP 匹配。封禁可永久生效，也可设置期限。

「系统 → 代理配置」支持 HTTP、HTTPS、SOCKS5 与 SOCKS5H。为代理指定备用项后，下载会沿备用链依次尝试。系统拒绝形成循环的配置。

在「资源 → 中继 MQTT」登记 Broker 的地址、认证、MQTT 主题命名空间及连接方式。登记 MQTT 接入客户端时绑定一个中继，再应用新客户端配置。Broker 要求双向 TLS 时可填写客户端证书和私钥。此后可以在穿透中为该目标选择 MQTT 工作中继。添加穿透时也可打开 MQTT 资源配置。

服务端中继配置使用 `security`，客户端使用 `mqtt.broker.security`，取值如下。省略时使用 `pqc`。三种模式的内层控制和工作流都使用部署包中的设备证书和 Tunnel CA，强制双向 PQC 认证。

| `security` | Broker 连接 | Broker 证书材料 |
| --- | --- | --- |
| `plain` | 明文 MQTT 5 | 省略 CA、客户端证书和私钥。 |
| `tls` | 常规 TLS 1.2 或 1.3 | 省略 `ca_pem` 时信任内置公共根。填写后只信任指定 CA，可用于私有 CA。 |
| `pqc` | TLS 1.3，`MLKEM1024`、`TLS_AES_256_GCM_SHA384` | 启用中继时须配置 ML-DSA-87 Broker CA。 |

在中继列表查看「配置状态」和「运行状态」。中继启用后，运行状态会显示在线、等待接入、连接中和重试的设备数量，以及最近连接成功、最近异常和状态更新的时间。排查重试时，先按异常阶段检查 Broker 连接、主题订阅、设备 TLS、授权或控制流。 [MQTT 状态接口](management-api.md#mqtt-中继状态)

### MQTT 文件字段

| 键 | 用途 |
| --- | --- |
| `mqtt.server_name` | 与隧道网关证书 SAN 匹配的域名或 IP。 |
| `mqtt.topics.namespace` / `mqtt.topics.device` | Topic 命名空间和设备标识，各由 1–80 个 ASCII 字母、数字、连字符或下划线组成。 |
| `mqtt.broker.host` / `mqtt.broker.port` / `mqtt.broker.client_id` | Broker 的主机名或 IP、与所选模式匹配的非零端口和 MQTT Client ID。通过部署包提供；文件字段要求显式配置。 |
| `mqtt.broker.security` | `plain`、`tls` 或 `pqc`，默认 `pqc`。 |
| `mqtt.broker.ca_pem` | Broker CA 文件。`pqc` 必填，`tls` 可选，`plain` 省略。相对路径以包含 `mqtt` 的配置文件为准。 |
| `mqtt.broker.username` / `mqtt.broker.password_file` / `mqtt.broker.password` | 使用口令认证时设置用户名，并选择密码文件或内联密码。 |
| `mqtt.broker.client_cert_pem` / `mqtt.broker.client_key_pem` | Broker 要求双向认证时，成对配置与所选 TLS 模式匹配的证书链和私钥。`plain` 省略。 |

## 管理 API

[管理 API 指南](management-api.md)包含契约导出、登录会话与接口权限的完整示例。

管理接口统一使用 `/api/v1` 前缀。`GET /api/v1/openapi.json` 提供 OpenAPI 定义，`server export-openapi` 可离线导出同一契约。登录会话 Cookie 的默认有效期为 24 小时。需要写操作校验的请求须携带 `X-Xigexb-Request: 1`。

提交控制台账号密码时，浏览器使用一次性加密挑战生成密文。公网或局域网部署须通过 HTTPS 访问控制台，服务端本机可使用回环地址。服务端使用独立随机盐和 Argon2id 保存密码哈希。默认连续五次密码验证失败后，登录需要输入验证码。

系统管理员可在「安全 → 安全管理」调整密码强度规则、登录失败与验证码阈值、封禁时长及容量，查看或清除失败记录，并添加、调整或解除 IP 封禁。密码强度规则在设置新密码时应用。

平台内置管理员（`admin`）和用户（`user`）两个角色。首次安装只创建管理员账号 `admin`。用户角色默认禁用，初始授权为空。管理员可在「系统 → 账号与权限」创建用户，配置用户角色的页面与操作权限，并启用该角色。角色开关和单个账号的启停相互独立，用户须满足两项启用条件才能登录或使用会话。管理 API 逐项校验操作授权，用户访问设备、映射等资源时同时受资源归属限制。

登录后可从右上角账号菜单打开「双因素认证」。先验证当前密码，再把页面显示的密钥添加到身份验证器，最后输入验证器生成的动态码完成绑定。停用双因素认证须输入动态码。动态码按 RFC 6238 生成，每 30 秒更新，由 6 位 ASCII 数字组成。

启用后，登录须提交账号密码和双因素动态码。修改密码、管理用户账号、变更客户端接入状态、撤销客户端身份、下载客户端证书和恢复备份等敏感操作使用双因素动态码再次确认。未启用双因素认证的账号使用当前密码确认。一次成功验证会消耗对应时间步的动态码。

启用时生成 10 枚一次性恢复码，仅在绑定成功时显示，可离线保存。服务端只保存摘要。无法使用验证器时，先提交密码，再用一枚恢复码登录。勾选重设双因素认证后，会消费该恢复码并解除旧绑定，旧绑定的其余恢复码随之失效。登录后可重新绑定验证器。恢复码用于登录和紧急重设，启用双因素认证时，常规敏感操作和主动停用仍须使用验证器动态码。 [管理 API](management-api.md#two-factor-authentication)
