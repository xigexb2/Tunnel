# 配置与命令参考

[文档首页](README.md) · [English](../en/reference.md) · [安装与上手](setup.md)

## 服务端配置

`server run` 优先读取当前目录的 `app.yml`，其次读取 `server.yml`。用 `--config` 或 `TUNNEL_SERVER_CONFIG` 可以指定文件。启动参数可写成下划线形式的 YAML 键，例如 `--native-bind` 对应 `native_bind`。命令行和对应环境变量优先于文件。文件内的相对路径以配置文件所在目录为基准。 [服务端模板](../../deploy/server.yml)

| 配置键 | 作用与默认值 |
| --- | --- |
| `host` | 必填。填写客户端实际连接的网关域名或 IP，网关证书将其写入 SAN。优先读取 `--host`，其次是 `TUNNEL_HOST` 和配置文件中的 `host`。缺少此值时服务端拒绝启动。 |
| `database` | 默认 `sqlite`。可选 `postgres`、`mysql`，通过 `TUNNEL_DATABASE_URL` 设置连接字符串。 |
| `data_path`、`log_path` | [数据和日志目录](#数据和日志目录)，两端共用。 |
| `flow_journal` | 流量统计批次持久化，默认 `false`。启用后，待确认批次保存在数据目录的 `flow-journal/`。可使用 `--flow-journal` 或 `TUNNEL_FLOW_JOURNAL=true` 开启。 |
| `managed_pki_seed` | 首次安装导入的 PQC 材料目录。包含 `root.pem`、`issuer.pem` 和 `issuer.key`。可用 `--managed-pki-seed` 或 `TUNNEL_MANAGED_PKI_SEED` 设置。 [离线签发](setup.md#生成根-ca) |
| `admin_password` | 初始管理员密码。也可使用 `--admin-password` 或 `TUNNEL_INIT_ADMIN_PASSWORD`。 |
| `admin_password_file` | 可选的初始管理员密码文件。服务端只在初始化管理员时读取。 |
| `admin` | 默认监听 `0.0.0.0:9650`。TCP 提供明文 HTTP 管理台和管理 API。UDP 提供使用网关证书的 PQC HTTP/3 领证入口。 |
| `gateway` | 访问者网关默认监听 `0.0.0.0:9653`。TCP 承载 WSS 和 TCP/TLS，UDP 承载 QUIC 和 XTCP 探测。 |
| `control` | 设备控制默认监听 `0.0.0.0:9651`。使用 TCP 双向 TLS，并校验设备通信口令。 |
| `relay` | 工作中继默认监听 `0.0.0.0:9652`。TCP 承载 TCP/TLS、WS 内层 TLS 和 WSS，UDP 承载 QUIC。 |
| `kcp_relay` | KCP 工作中继默认监听 `0.0.0.0:9654`（UDP）。仅在修改监听地址或端口时设置。 |
| `p2p_probe` | 可指定独立的 XTCP 探测监听，默认复用网关 UDP。客户端使用网关主机名解析所得的地址和探测监听端口。 |
| `acme_lego`、`acme_staging` | 兼容既有启动配置。Tunnel 内置的 Let's Encrypt DNS-01 签发已停用。使用外部签发的 ML-DSA-65 证书，或在 Nginx 上管理面向浏览器的公网证书。 |
| `ssh_gateway_listen` | 与主服务同机运行独立 SSH 网关时，给两个进程设置同一个 `TUNNEL_SSH_GATEWAY_LISTEN`。主服务会预留该端口号。SSH 客户端须支持 `mlkem768x25519-sha256`，可用 `ssh -Q kex` 检查。网关主机和用户身份使用 OpenSSH Ed25519 密钥。 |

初始管理员密码按命令行、环境变量、配置文件的顺序读取。对应的直接设置是 `--admin-password`、`TUNNEL_INIT_ADMIN_PASSWORD` 和 YAML 或 TOML 中的 `admin_password`。也可在任一层使用 `--admin-password-file`、`TUNNEL_ADMIN_PASSWORD_FILE` 或 `admin_password_file`。同一优先级同时设置时，直接值优先。管理员初始化后可移除临时密码设置。

表中端口是程序默认值。容器使用桥接网络时按部署需求发布端口。 [Nginx 示例](../../deploy/nginx-console.conf)

新装实例的端口组和端口池为空。在「资源 → 端口资源」创建端口组并登记 `1–65535` 范围内的外部端口后，才能创建使用该端口的原生 TCP 或 UDP 映射。服务端自身的监听端口按端口号保留，TCP 和 UDP 均不可用于穿透。TCP 和 UDP 可分别使用同一业务端口号。服务端在映射启用并生效后按需监听，实际绑定受宿主机端口占用和操作系统权限约束。删除端口组前，须将组内端口移至其他组或从端口池删除。

服务端每 45 秒自动实测一次端口池的绑定状态。「端口资源」中的行内「测试」可随时复测单个端口。

首次部署时，「资源 → 常用目标 → 服务端口」会为管理员的个人空间初始化常见开源服务端口，例如 PostgreSQL `5432`、Redis / Valkey `6379` 和 MQTT `1883`。创建新账号时也会为其个人空间初始化预设。升级会保留既有预设，旧账号沿用原有服务端口列表。

管理台新建原生映射和业务路由时，「转发来源地址」默认关闭。开启后通过 HAProxy PROXY v2 协议传递原始来源 IP 和端口。仅在目标服务能解析该二进制协议头时开启。

原生 TCP/UDP 转发到 HTTP、HTTPS、WS 或 WSS 时，可在目标请求头中填写固定值，或从连接填入实际来源 IP 和端口。Web 反向代理的请求头和响应头还可引用进入网关时的原始请求头。引用的头缺失时保留对应头的原值。

新建访问者穿透时选择来源客户端 A 及其监听地址、端口，再选择目标客户端 B 及目的地址、端口。来源端实际绑定成功后才保存。入口协议和目标协议可分别选择，XTCP 直连使用 TCP 入口和 TCP 目标。

前置 Nginx 负责终止公网 HTTPS。管理请求可通过 HTTP 回源到 `9650/TCP`，也可通过同机的 `/run/xigexb-tunnel/admin.sock` 转发。TCP 管理入口使用实际对端 IP。套接字模式下，Nginx 用 `$remote_addr` 覆盖 `X-Real-IP`，Tunnel 校验该头并用 `X-Forwarded-Proto: https` 设置安全会话 Cookie。设备领证使用独立的 `9650/UDP` PQC HTTP/3 入口。 [Nginx 示例](../../deploy/nginx-console.conf) · [部署配置](../../deploy/README.md#https-管理入口)

### Web 反向代理

在路由上设置 `listen_port`，值为端口池中已启用并授权的端口号。多个域名和路径可共用这个 TCP 入口。设置 `web_tls` 开启 HTTPS/WSS，并在「域名与证书」配置证书。设置 `web_http3` 后再监听同号 UDP，要求开启 TLS 且 UDP 未被原生映射占用。由 Nginx 终止 TLS 时，将业务站点转发到业务 TCP 入口，保留 `Host` 和 WebSocket 升级头。 [路由示例](examples.md)

### 固定业务监听

在「穿透映射 → 路由穿透 → 业务路由」选择 TCPMUX，并从端口池选择已启用且已授权的 TCP 端口。同一端口上的多条 TCPMUX 路由按 CONNECT 目标名称和可选用户名分流。升级后，编辑未设置端口的既有 TCPMUX 路由，选好端口再启用。升级前移除旧启动配置项 `tcpmux_proxy`。 [TCPMUX 示例](examples.md#用-tcpmux-共享-tcp-入口)

既有未指定业务端口的 Web 路由使用启动配置中的 `http_proxy`（HTTP/WS）、`https_terminate`（HTTPS/WSS）和 `https_http3`（HTTP/3）。由 Tunnel 终止 TLS 时，为每个业务域名在「域名与证书」上传 ML-DSA-65 证书链和私钥，对端需支持 `X25519MLKEM768`。HTTPS 透传使用 `https_proxy`，网关按 SNI 选择路由，目标服务完成 TLS 握手。专用 WebSocket TCP/UDP 路由还需登记对应监听端口。固定监听默认按启用的路由绑定，设置 `public_listen_always` 可以预先绑定。

按默认策略，同一客户端 IP 第 11 次连续密码验证失败时会被封禁 30 天，系统最多保留 10,000 条有效封禁。这些值可在「安全 → 安全管理」中调整。封禁记录保存在本地数据目录，服务重启后继续生效，容量满时淘汰最早的记录。命中封禁的请求在管理台页面、静态资源和管理 API 路由前被拦截，已建立的实时事件流在下一次采样时结束。直连返回空的 HTTP 444 并关闭 HTTP/1.x 连接。Nginx 部署示例收到上游 444 时直接断开客户端连接。

## 二进制隧道协议

Tunnel 服务端和客户端自动使用二进制协议 `v1`。

| 默认端口 | 用途与结构化消息 | 原生 ALPN | WSS 子协议 |
| --- | --- | --- | --- |
| `9651/TCP` | 业务控制。设备认证、心跳、配置下发和回执 | `xigexb-control/msgpack/1` 及控制功能的协商变体 | `xigexb-tunnel.control.msgpack.v1` |
| `9652/TCP`、`9652/UDP` 和 `9654/UDP` | 工作中继。中继认证、工作票据和数据流协商 | `xigexb-relay/msgpack/1`（TLS）、`xigexb-relay/quic-msgpack/1`（QUIC） | `xigexb-tunnel.relay.msgpack.v1` |
| `9653/TCP` 和 `9653/UDP` | 访问者。访问认证、授权映射选择和会话协商 | `xigexb-visitor/msgpack/1`（TLS 和 QUIC） | `xigexb-tunnel.visitor.msgpack.v1` |

使用 WebSocket 承载内层 TLS 时，按角色选择 `xigexb-tunnel.control-inner-tls.msgpack.v1`、`xigexb-tunnel.relay-inner-tls.msgpack.v1` 或 `xigexb-tunnel.visit-inner-tls.msgpack.v1`。内层 TLS 会话协商相应的原生 ALPN。

业务控制、工作中继和访问者连接使用三套独立的 v1 协议，结构化消息统一使用 MessagePack。原始业务负载按字节流或数据报转发。管理 API 在明文 HTTP 上交换 JSON，设备领证在直连 PQC HTTP/3 上交换 JSON。

- **代次与能力。** 建立连接时验证协议角色和代次。可选能力经协商后启用。未来新增的可选字段或消息仅在对端声明对应能力后发送。破坏线协议契约的变更需要升级代次。
- **认证与压缩。** 设备连接使用 TLS 1.3、ML-DSA-65 双向证书认证和 `X25519MLKEM768` 密钥交换。工作中继单独协商业务帧的 DEFLATE 压缩，仅在压缩能减小负载时使用，并限制解包后的大小。控制帧和认证帧按对应协议编码后直接发送。

### 发布兼容约定

从首版二进制协议开始，同一应用大版本内且使用相同证书和握手策略的版本，发布前须核对新旧服务端与客户端互通。两端共同支持的功能可继续使用，新增功能按实际协商能力启用。

应用版本与线上协议版本独立。两端完成 TLS 握手后再协商应用协议。延用相同信任策略升级时，先更新服务端，确认已有客户端重新上线和业务正常，再分批更新客户端。

传统证书到严格 PQC 的切换同时更换信任材料和握手算法。严格 PQC 端点在 TLS 握手阶段拒绝传统证书和只支持传统密钥交换的对端。部署前签发并分发新身份，在同一维护窗口切换两端。回滚使用一致的旧版本两端和切换前的备份。 [生成 PQC 部署材料](setup.md#生成根-ca) · [发布验收](../../deploy/compat/README.md#严格-pqc)

客户端详情显示最近成功握手的协议代次和时间。以后服务端同时支持多个代次时，停用旧代次前先核对各节点上的客户端和旧代次连接。离线且缺少记录的客户端需要单独确认。 [发布验收](../../deploy/compat/README.md)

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

## 客户端配置

原生客户端优先读取当前目录的 `app.yml`，其次读取 `client.yml`。用 `--config` 或 `TUNNEL_CLIENT_CONFIG` 可以指定文件。容器客户端的默认启动命令使用镜像内置的 `/app/app.yml`。`includes` 可加载独立文件，相对路径从各自所在的文件解析，同一个配置键只声明一次。 [原生客户端模板](../../deploy/client.yml) · [容器部署说明](../../deploy/README.md#客户端)

| 配置键 | 作用 |
| --- | --- |
| `endpoint` | 设备控制入口，例如 `tls://api.tunnel.example.com:9651`。主机部分须与服务端配置的 `host` 一致，以通过 TLS 证书验证。 |
| `certificate` | 从管理台下载的 ZIP 中解压出的客户端证书链，模板路径为 `cert/client.pem`。 |
| `certificate_key` | 客户端 PEM 私钥，模板路径为 `cert/client.key`。 |
| `tunnel_ca` | Tunnel CA 证书，模板路径为 `cert/tunnel-ca.pem`。 |
| `root` | 原生客户端的公开 ML-DSA-65 根证书路径，也可用 `--root` 指定。使用登记密钥直连 HTTP/3 首次领证，省略三个客户端 PEM 配置项。 |
| `data_path`、`log_path` | 本机状态和身份保存在数据目录。见 [数据和日志目录](#数据和日志目录)。 |
| `client_key` | 管理台签发的客户端密钥。可直接填写在 YAML 中，也可通过 `TUNNEL_CLIENT_KEY` 提供。新密钥由 64 个小写十六进制字符组成。 |
| `web_endpoint` | 网关直连 HTTP/3 的 HTTPS 地址，例如 `https://api.tunnel.example.com:9650`。也可通过 `--web-endpoint` 或 `TUNNEL_CLIENT_WEB_ENDPOINT` 设置。只填写协议、主机和可选端口。省略端口时使用 `9650/UDP`。客户端通过此地址获取传输口令和更新证书信任。 |
| `web_ca` | 可选。用于验证网关证书的 CA PEM 文件，也可用 `--web-ca` 指定。显式设置时以该文件为准。未设置时，客户端信任已保存的 Tunnel CA 和本机 `tunnel_ca` 指向的证书。首次启动使用 ZIP 中的 `tunnel-ca.pem`。 |
| `relay_endpoint` / `relay_endpoints` | 提供端的主中继和额外中继地址。全部省略时，优先使用控制地址主机的 KCP `9654/UDP`。KCP 不可用时，可切换到在 `9652/TCP` 通过认证的备用中继。设置其他主中继时，在其主机上补充默认 KCP 地址。显式指定的地址优先。 |
| `control_heartbeat_secs` | 主动控制心跳间隔，默认 10 秒，范围 1–300 秒。 |
| `source_ip`、`dns_server` | 按需设置出站源 IP 或 DNS 服务器。 |
| `log_level` | 日志级别，也可用 `TUNNEL_LOG_LEVEL` 设置，两端共用。 |

客户端也支持以下环境变量，Docker Compose 通过它们传入连接地址和凭据。

| 环境变量 | 用途 |
| --- | --- |
| `TUNNEL_CLIENT_ENDPOINT` | 控制地址，对应 `endpoint`。主机部分须与服务端配置的网关域名或 IP 一致。 |
| `TUNNEL_CLIENT_KEY` | 管理台签发的客户端密钥。 |
| `TUNNEL_CLIENT_CERTIFICATE` | 客户端 PEM 证书链路径，对应 `certificate`。容器中使用容器内的路径。 |
| `TUNNEL_CLIENT_CERTIFICATE_KEY` | 客户端 PEM 私钥的路径，对应 `certificate_key`。 |
| `TUNNEL_CLIENT_TUNNEL_CA` | Tunnel CA 证书路径，对应 `tunnel_ca`。 |
| `TUNNEL_CLIENT_WEB_CA` | 用于验证网关证书的 CA PEM 路径，对应 `web_ca`。 |
| `TUNNEL_CLIENT_RELAY_ENDPOINT` | 可选的工作中继地址，对应 `relay_endpoint`。 |
| `TUNNEL_CLIENT_RELAY_ENDPOINTS` | 逗号分隔的额外工作中继地址，对应 `relay_endpoints`。 |
| `TUNNEL_CLIENT_WEB_ENDPOINT` | 网关直连 HTTP/3 的 HTTPS 地址，对应 `web_endpoint`。 |

服务端和客户端按显式 CLI 参数、环境变量、配置文件、程序默认值的顺序读取启动配置。服务端环境变量通常使用 `TUNNEL_<大写字段名>`，客户端通常使用 `TUNNEL_CLIENT_<大写字段名>`。两端共用下表中的目录变量。映射和访问权限通过管理台配置。客户端连接后接收授权配置。

## 数据和日志目录

| 配置键 | 命令行 | 环境变量 | 默认位置 |
| --- | --- | --- | --- |
| `data_path` | `--data-path` | `TUNNEL_DATA_PATH` | 可执行文件同级的 `data/`。Docker 中为 `/app/data`。 |
| `log_path` | `--log-path` | `TUNNEL_LOG_PATH` | 数据目录同级的 `logs/`。Docker 使用默认数据目录时，日志目录为 `/app/logs`。 |

程序启动时创建缺失的目录。只把 `data_path` 设为 `/srv/tunnel/state` 时，日志默认写入 `/srv/tunnel/logs`。使用自定义容器内路径时，将可写目录挂载到对应位置。启动配置和外部证书仍按各自的配置路径读取。

## 常用命令

| 命令 | 用途 |
| --- | --- |
| `server run --config server.yml` | 启动网关、管理台和已配置的入口。 |
| `server inspect-database` / `server backup-sqlite` | 查看数据库版本与迁移状态，或在停机窗口生成 SQLite 快照。 |
| `client --config client.yml verify` | 离线检查客户端密钥、中继配置和证书。已保存本机证书时，检查当前证书并输出其到期时间。 |
| `client --config client.yml run` | 连接网关并运行已授权的映射。 |
| `client --config client.yml status` / `reload` / `stop` | 查询、重载或停止对应数据目录的本机实例。 |

运行 `server run --help`、`server --help` 或 `client --help` 查看当前制品支持的完整参数。

## GeoX 数据、下载代理与 MQTT 中继

「安全 → GeoX 数据」可开启地理规则和自动更新。更新间隔默认 24 小时，最短 30 分钟。四个默认 HTTPS 地址取自 MetaCubeX 的 GeoIP、GeoSite、Country MMDB 和 ASN 数据，可逐项改用自定义来源或恢复默认。

安全组来源条件和「安全管理 → IP 封禁 → 封禁规则」支持 IP、CIDR、`GEOIP,CN`（中国大陆）、`GEOIP,!CN`（中国大陆以外的已知地理地址）、`GEOIP,LAN`（局域网）和 `IP-ASN,13335`（自治系统编号）。可用 `GEOIP,US` 和 `GEOIP,JP` 匹配美国、日本。GeoSite 文件可更新，来源规则按来源 IP 匹配。封禁可永久生效，也可设置期限。

「系统 → 代理配置」支持 HTTP、HTTPS、SOCKS5 与 SOCKS5H。为代理指定备用项后，下载会沿备用链依次尝试。系统拒绝形成循环的配置。

在「资源 → 中继 MQTT」登记 Broker 的地址、认证、MQTT 主题命名空间及 TLS 配置。登记 MQTT 接入客户端时绑定一个中继，再应用新客户端配置。Broker 要求双向 TLS 时可填写客户端证书和私钥。此后可以在穿透中为该目标选择 MQTT 工作中继。添加穿透时也可打开 MQTT 资源配置。

## 管理 API

管理接口统一使用 `/api/v1` 前缀。`GET /api/v1/openapi.json` 提供 OpenAPI 定义，`server export-openapi` 可离线导出同一契约。浏览器登录会话 Cookie 的默认有效期为 24 小时，自动化可使用项目服务账号的 `Authorization: Bearer <token>`。浏览器的写请求须携带 `X-Xigexb-Request: 1`，可通过 `X-Xigexb-Project` 选择项目。

提交控制台账号密码时，浏览器使用一次性加密挑战生成密文。公网或局域网部署须通过 HTTPS 访问控制台，服务端本机可使用回环地址。服务端使用独立随机盐和 Argon2id 保存密码哈希。默认连续五次密码验证失败后，登录需要输入验证码。

系统管理员可在「安全 → 安全管理」调整密码强度规则、登录失败与验证码阈值、封禁时长及容量，查看或清除失败记录，并添加、调整或解除 IP 封禁。密码强度规则在设置新密码时应用。

系统管理员可在「系统 → 账号与权限」为平台角色分配页面与操作权限。控制台根据当前权限显示菜单和按钮，管理 API 对操作独立校验。进入项目后，项目成员还受其项目角色和资源归属限制。

本机可通过 `server admin --token-file project.token status` 查询项目状态，也可使用 `devices` 和 `mappings` 列出资源。
