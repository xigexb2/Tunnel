# 运行参考

本文对应当前源码的 CLI、配置和运行入口。可执行程序的 `--help` 提供该制品支持的全部参数。

## 服务端命令

| 命令 | 行为 |
| --- | --- |
| `server init-admin` | 使用交互密码或 `--password-file` 初始化管理员，数据库选项与 `run` 共用 |
| `server init-pki` | 准备签发目录与离线根目录 |
| `server run` | 检查数据库版本，初始化或加载安全材料，打开管理台和选定的业务监听 |
| `server issue-pki-successor` | 通过离线根签发后继中间 CA |
| `server issue-enrollment-certificate` | 从独立离线报名根签署客户端 CSR，输出短期报名证书 |
| `server stage-pki` | 生成信任重叠、启用新签发者或撤旧阶段的材料 |
| `server rewrap-notification-keys` | 分批重新包装通知渠道凭据，支持只读验证 |
| `server serve-ssh-gateway` | 独立启动 Ed25519 公钥认证的反向 TCP 网关，支持本地授权文件和平台账号授权 |
| `server migrate-database` | 持双端排他锁把业务数据从源库事务迁移到另一引擎的空库 |

[服务端 CLI](../apps/server/src/main.rs) · [服务端启动参数](../apps/server/src/run.rs)

## 客户端命令

| 命令 | 行为 |
| --- | --- |
| `client enroll` | 使用报名身份和一次性邀请完成注册 |
| `client provider` | 在已注册身份下提供允许列表中的内网目标 |
| `client visit` | 建立本地访问入口并访问映射 |
| `client run` / `client verify` | 启动或校验 TOML／JSON 配置 |
| `client status` / `client reload` / `client stop` | 通过已启用的回环管理 API 查询、重载或停止配置运行模式 |

[客户端 CLI](../apps/client/src/main.rs) · [配置解析](../apps/client/src/config.rs) · [回环管理 API](../apps/client/src/configured/api.rs)

## 监听与认证

| 角色 | 默认绑定或启用参数 | 当前认证与传输 |
| --- | --- | --- |
| Web 管理 | `127.0.0.1:8443`，`--admin` | Axum HTTP，使用 `HttpOnly`、`SameSite=Strict` 的会话 Cookie。经受信 HTTPS 代理访问时可启用 `--admin-secure-cookie` |
| 设备报名 | 按需设置 `--enroll`，使用新卷的托管报名根或通过 `--enrollment-client-ca` 指定外部报名根 | WSS、TLS 1.3、独立报名证书、通信口令与一次性邀请 |
| 设备控制 | `127.0.0.1:8990`，`--control` | WSS、TCP/TLS 或 WS 内层 TLS。均要求双向 TLS 1.3、正式设备证书和通信口令 |
| 设备业务 | `127.0.0.1:8989`，`--gateway` | WSS、TLS 1.3、正式设备证书、通信口令和映射授权 |
| 工作中继 | WSS 默认 `127.0.0.1:8991`。使用 `--quic-relay`、`--kcp-relay`、`--tcp-relay` 或 `--ws-tls-relay` 启用独立端口 | 双向 TLS 1.3、通信口令和单次工作票据 |
| 公网应用 | `--native-bind`、`--http-proxy`、`--https-proxy`、`--https-terminate`、`--tcpmux-proxy` 按需启用 | 按映射、路由及各协议执行认证、证书与安全组策略 |
| Prometheus | `--metrics` 按需启用 | 独立 Bearer 口令，非回环绑定须提供 PEM 证书与私钥 |

管理监听只接受回环地址。普通 Docker bridge 的端口发布无法直接连接容器的管理回环监听。Linux 可用宿主机网络访问该监听。业务监听可单独配置绑定地址和发布范围。 [服务端参数](../apps/server/src/run.rs) · [管理鉴权](../crates/tunnel-management/src/accounts.rs) · [Prometheus 入口](../apps/server/src/metrics.rs)

## 设备 OIDC 认证

设置服务端 `--oidc-server-file` 或 `XIGEXB_OIDC_SERVER_FILE` 后，控制和业务访问入口在设备证书、通信口令之外还会验证 OIDC 访问令牌。服务端 JSON 设置 `issuer`、`audience`、`subjects` 和 `jwks`。`issuer` 为发行方 HTTPS 地址。`subjects` 以管理台显示的设备 UUID 为键，以该设备对应的发行方 `sub` 为值。`jwks` 填写发行方发布的公钥集合。支持 `RS256` 和 `ES256` 的 `at+jwt` 访问令牌，最长有效期一小时。发行方换签名键时，部署包含旧新公钥的 JWKS，待旧令牌到期后再移除旧键并重载服务。

客户端配置 `XIGEXB_OIDC_CLIENT_FILE` 以使用 OAuth 2.0 客户端凭据流程。JSON 填写 `token_endpoint`、`client_id`、`client_secret_file`，并可设置 `scope`、`resource`、`ca_file`。相对路径以配置文件目录为基准。默认使用公开根，私有身份提供方使用 `ca_file` 指定根证书。客户端在令牌即将到期时刷新，服务端按授权有效期关闭会话，客户端随后重新认证。由独立凭据进程签发时，使用 `XIGEXB_OIDC_TOKEN_FILE` 提供短期令牌并原子更新文件。

先在发行方为每台设备绑定对应主体和专用受众，再启用服务端策略。设备一次性报名入口继续使用独立报名证书、通信口令和邀请。 [签名验证](../crates/tunnel-gateway/src/server_hooks/oidc.rs) · [客户端取令牌](../crates/tunnel-transport/src/oidc_token/endpoint.rs)

## 映射流量硬配额

在控制台的映射详情可配置累计入向和出向额度。配置接口为 `GET/PUT /api/v1/mapping-quotas/{path}`，保存时提交读取到的 `revision`，以及 `ingress` 和 `egress`。额度和版本使用十进制字符串，`null` 表示该方向不限额，`"0"` 表示停止该映射新建业务连接。入向为外部访问方到内网目标，出向方向相反。

网关在转发前向数据库预留字节额度，同映射的会话共享额度。尚未使用的预留在重启或变更配额时视为已消耗，每个方向每次预留至少 64 KiB，剩余额度不足时只预留剩余部分。原生 TCP、UDP、设备 WSS 和私有中继使用同一扣减规则。端口和独立公网域名路由按各自配置管理。

已存量占用的额度保留。变更配额时关闭已有会话。为 XTCP 首次启用硬配额后，网关等待 30 秒直连租约窗口结束，再仅通过中继受理该映射的新访问。 [映射硬配额](../crates/tunnel-management/src/mappings/quota.rs)

## 数据库和运行状态

SQLite 为默认数据库，`--data` 默认指向 `data`。PostgreSQL 和 MySQL 通过 `--database` 选择并从 `XIGEXB_DATABASE_URL` 读取连接字符串。数据库打开时检查 `tunnel_schema_versions` 并执行制品内置的迁移。管理与业务入口在启动校验完成后提供服务。 [数据库入口](../apps/server/src/main.rs) · [数据库升级](../crates/tunnel-storage/src/upgrade.rs)

SQLite 的迁移锁和运行锁位于数据目录，部署文件系统须支持文件锁。PostgreSQL 与 MySQL 的锁与数据库连接同寿命，客户端连接需要保持会话。MySQL 每个库提供 32 个运行连接锁槽，每个服务实例的连接池上限为 8。 [升级锁](../crates/tunnel-storage/src/upgrade/fence.rs)

外部数据库的活动实例持有共享租约。配置 `--gateway-node-id` 后，该实例可作为后备候选等待接管。数据引擎迁移接受独立的 `XIGEXB_SOURCE_DATABASE_URL` 和 `XIGEXB_TARGET_DATABASE_URL`，SQLite 端改用对应方向的数据目录。 [主备与迁移运行指南](12-running.md#postgresql-与-mysql-主备网关)

空库通过 `--admin-password-file`、`XIGEXB_ADMIN_PASSWORD_FILE` 或 `XIGEXB_ADMIN_PASSWORD` 提供初始密码。默认在 `data/managed/materials` 管理 PKI、通信口令和通知包装密钥。外部模式同时提供 `--pki` 与口令文件或口令环文件。管理写请求使用 `X-Xigexb-Request: 1`。登录入口为 `POST /api/v1/login`，登录成功后可凭会话 Cookie 调用 `GET /api/v1/me`。 [启动初始化](../apps/server/src/run/bootstrap.rs) · [管理 API 路由](../crates/tunnel-management/src/lib.rs)
