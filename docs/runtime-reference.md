# 运行参考

本文对应当前源码的 CLI、配置和运行入口。可执行程序的 `--help` 提供该制品支持的全部参数。

## 服务端命令

| 命令 | 行为 |
| --- | --- |
| `server init-admin` | 使用交互密码或 `--password-file` 初始化管理员，数据库选项与 `run` 共用 |
| `server init-pki` | 用部署方已有的 `root.pem` 和 `root.key` 签发在线中间 CA，并发布公开根与中间 CA 材料 |
| `server run` | 检查数据库版本，初始化或加载安全材料，打开管理台和选定的业务监听 |
| `server admin` | 读取本机项目状态、设备和映射，执行映射启停、配置变更和进度查询 |
| `server export-openapi` | 将管理 API 契约以纯 JSON 写入标准输出，可在服务离线时用于生成接口类型 |
| `server issue-pki-successor` | 通过离线根签发后继中间 CA |
| `server issue-enrollment-certificate` | 从独立离线报名根签署客户端 CSR，输出短期报名证书 |
| `server stage-pki` | 生成信任重叠、启用新签发者或撤旧阶段的材料 |
| `server rewrap-notification-keys` | 分批重新包装通知渠道凭据，支持只读验证 |
| `server serve-ssh-gateway` | 独立启动 Ed25519 公钥认证的反向 TCP 网关，支持本地授权文件和平台账号授权 |
| `server migrate-database` | 持双端排他锁把业务数据从源库事务迁移到另一引擎的空库 |
| `server inspect-database` | 校验现有数据库结构与迁移台账，输出引擎版本、已完成步骤、待恢复步骤和目标版本 |
| `server backup-sqlite` | 在 SQLite 停机窗口生成并校验独立快照，将快照标记为受控恢复，输出路径须尚不存在 |
| `server secure-recovery` | 在隔离恢复点查询阶段、进入围栏、重置授权、核验设备、签发短期邀请及确认退出 |

[服务端 CLI](../apps/server/src/main.rs) · [服务端启动参数](../apps/server/src/run.rs)

托管首次安装通过 `--managed-pki-seed DIR` 或 `XIGEXB_MANAGED_PKI_SEED` 导入 `root.pem`、`issuer.pem`、`issuer.key` 和可选的独立 `enrollment-root.pem`。服务端验证签发链、密钥和用途后才登记材料。已完成首次安装的部署从数据库登记的数据卷加载材料。

## 客户端命令

| 命令 | 行为 |
| --- | --- |
| `client enroll` | 使用报名身份和一次性邀请完成注册 |
| `client run` | 使用正式设备身份连接控制入口，接收并应用平台业务配置。提供端可在启动时指定工作中继的地址及传输参数 |
| `client verify` | 使用与 `run` 相同的连接及中继参数，离线核验证书、信任根、通信口令格式和中继参数，输出 JSON |
| `client status` | 按本机身份目录查询运行状态和控制连接状态，输出 JSON |
| `client reload` | 让运行实例重新读取启动配置，校验通过后切换控制连接 |
| `client stop` | 停止对应身份目录的本地客户端实例，完成本地资源回收后返回 |

[客户端 CLI](../apps/client/src/main.rs) · [本机 Rust 运维接口](../crates/tunnel-client-runtime/src/operations.rs)

## 管理端自动化

`server admin --token-file <文件> status` 查询本机回环管理监听。可用子命令包括 `devices`、`mappings`、`enable /业务路径`、`disable /业务路径`、`apply --file <JSON 文件>`、`operation <操作编号>`。凭据取自管理台的项目服务账号，权限和资源归属沿用管理 API。指定其他回环监听时加 `--address`。每次成功操作向标准输出写一行 JSON，请求失败时退出码非零。配置文件随 `apply` 提供 `expected_revision` 和 `mapping`，以操作状态确认设备实际生效。

`GET /api/v1/openapi.json` 提供管理接口的 OpenAPI 定义，覆盖会话、状态、设备和项目授权、映射、安全组、流量报表、维护任务、告警通知、证书轮换和事件流。项目服务凭据使用 `Authorization: Bearer`，可按当前项目授权读取或配置资源。管理项目成员、服务凭据、全局任务及网关证书需要对应的登录会话权限。浏览器使用管理会话 Cookie，并可携带 `X-Xigexb-Project` 选择项目。写接口另需 `X-Xigexb-Request: 1`。数据库预检、备份和迁移通过本机服务端 CLI 执行。

修改核心管理接口定义后，从仓库根目录重新生成控制台的 TypeScript 类型。

```sh
cargo run --locked --quiet -p server -- export-openapi | pnpm --dir web/console generate:api
```

生成器也接收 OpenAPI JSON 文件路径。在 `generate:api` 后追加 `--check` 可检查生成结果是否与仓库中的类型文件一致。

`GET /api/v1/events` 推送当前空间的网关状态、设备和映射。`snapshot` 提供初始或更新快照，`current` 表示本轮快照内容未变化。重连可携带 `Last-Event-ID`，服务端以 `reset` 发送当前完整快照供重建。`GET /api/v1/devices/{device}/logs/events` 按设备日志持久游标续接，超出保留窗口时返回已裁剪条数。控制台切换空间、退出或关闭日志窗口时终止对应连接。反向代理应关闭这两个 SSE 路径的响应缓冲，并保留项目请求头和重连游标。

## 监听与认证

| 角色 | 默认绑定或启用参数 | 当前认证与传输 |
| --- | --- | --- |
| Web 管理 | `127.0.0.1:8443`，`--admin` | Axum HTTP，使用 `HttpOnly`、`SameSite=Strict` 的会话 Cookie。经受信 HTTPS 代理访问时可启用 `--admin-secure-cookie` |
| 设备报名 | 按需设置 `--enroll`，使用已导入的独立报名根或通过 `--enrollment-client-ca` 指定公开报名根 | WSS、TLS 1.3、独立报名证书、通信口令与一次性邀请 |
| 设备控制 | `127.0.0.1:8990`，`--control` | WSS、TCP/TLS 或 WS 内层 TLS。均要求双向 TLS 1.3、正式设备证书和通信口令 |
| 设备业务 | `127.0.0.1:8989`，`--gateway` | WSS、TLS 1.3、正式设备证书、通信口令和映射授权 |
| 工作中继 | WSS 默认 `127.0.0.1:8991`。使用 `--quic-relay`、`--kcp-relay`、`--tcp-relay` 或 `--ws-tls-relay` 启用独立端口 | 双向 TLS 1.3、通信口令和单次工作票据 |
| 公网应用 | `--native-bind`、`--http-proxy`、`--https-proxy`、`--https-terminate`、`--tcpmux-proxy` 按需启用 | 按映射、路由及各协议执行认证、证书与安全组策略 |
| Prometheus | `--metrics` 按需启用 | 独立 Bearer 口令，非回环绑定须提供 PEM 证书与私钥 |

管理监听只接受回环地址。普通 Docker bridge 的端口发布无法直接连接容器的管理回环监听。Linux 可用宿主机网络访问该监听。业务监听可单独配置绑定地址和发布范围。 [服务端参数](../apps/server/src/run.rs) · [管理鉴权](../crates/tunnel-management/src/accounts.rs) · [Prometheus 入口](../apps/server/src/metrics.rs)

部署可用 `XIGEXB_PORT_PUBLICATION` 声明原生映射的宿主机端口发布情况。宿主网络填 `host`。Docker bridge 填 `bridge,tcp:20000-20049,udp:20500`，协议后的数值对应 Docker `ports` 的**容器侧端口**。`bridge` 单独表示原生入口未发布任何端口。不设置时显示发布状态未知。诊断独立显示网关监听、部署声明和主动拨号结果，外部可达性仍需从业务访问网络确认。使用反向代理或域名路径的入口按对应部署规则验证。

## 设备能力声明

客户端随已认证的控制会话声明程序支持的能力。管理 API `GET /api/v1/devices` 返回当前的兼容代次、已启用的能力和工作中继能力。访问监听和业务映射由管理端下发。

## 设备 OIDC 认证

设置服务端 `--oidc-server-file` 或 `XIGEXB_OIDC_SERVER_FILE` 后，控制和业务访问入口在设备证书、通信口令之外还会验证 OIDC 访问令牌。服务端 JSON 设置 `issuer`、`audience`、`subjects` 和 `jwks`。`issuer` 为发行方 HTTPS 地址。`subjects` 以管理台显示的设备 UUID 为键，以该设备对应的发行方 `sub` 为值。`jwks` 填写发行方发布的公钥集合。支持 `RS256` 和 `ES256` 的 `at+jwt` 访问令牌，最长有效期一小时。发行方换签名键时，部署包含旧新公钥的 JWKS，待旧令牌到期后再移除旧键并重载服务。

客户端配置 `XIGEXB_OIDC_CLIENT_FILE` 以使用 OAuth 2.0 客户端凭据流程。JSON 填写 `token_endpoint`、`client_id`、`client_secret_file`，并可设置 `scope`、`resource`、`ca_file`。相对路径以配置文件目录为基准。默认使用公开根，私有身份提供方使用 `ca_file` 指定根证书。客户端在令牌即将到期时刷新，服务端按授权有效期关闭会话，客户端随后重新认证。由独立凭据进程签发时，使用 `XIGEXB_OIDC_TOKEN_FILE` 提供短期令牌并原子更新文件。

先在发行方为每台设备绑定对应主体和专用受众，再启用服务端策略。设备一次性报名入口继续使用独立报名证书、通信口令和邀请。 [签名验证](../crates/tunnel-gateway/src/server_hooks/oidc.rs) · [客户端取令牌](../crates/tunnel-transport/src/oidc_token/endpoint.rs)

## 映射流量硬配额

在控制台的映射详情可配置累计入向和出向额度。配置接口为 `GET/PUT /api/v1/mapping-quotas/{path}`，保存时提交读取到的 `revision`，以及 `ingress` 和 `egress`。额度和版本使用十进制字符串，`null` 表示该方向不限额，`"0"` 表示停止该映射新建业务连接。入向为外部访问方到内网目标，出向方向相反。

网关在转发前向数据库预留字节额度，同映射的会话共享额度。尚未使用的预留在重启或变更配额时视为已消耗，每个方向每次预留至少 64 KiB，剩余额度不足时只预留剩余部分。原生 TCP、UDP、设备 WSS 和私有中继使用同一扣减规则。端口和独立公网域名路由按各自配置管理。

已存量占用的额度保留。变更配额时关闭已有会话。为 XTCP 首次启用硬配额后，网关等待 30 秒直连租约窗口结束，再仅通过中继受理该映射的新访问。 [映射硬配额](../crates/tunnel-management/src/mappings/quota.rs)

## 数据库和运行状态

SQLite 为默认数据库，`--data` 默认指向 `data`。PostgreSQL 和 MySQL 通过 `--database` 选择并从 `TUNNEL_DATABASE_URL` 读取连接字符串。数据库打开时检查 `tunnel_schema_versions` 并执行制品内置的迁移。管理与业务入口在启动校验完成后提供服务。 [数据库入口](../apps/server/src/main.rs) · [数据库升级](../crates/tunnel-storage/src/upgrade.rs)

SQLite 的迁移锁和运行锁位于数据目录，部署文件系统须支持文件锁。PostgreSQL 与 MySQL 的锁与数据库连接同寿命，客户端连接需要保持会话。MySQL 每个库提供 32 个运行连接锁槽，每个服务实例的连接池上限为 8。 [升级锁](../crates/tunnel-storage/src/upgrade/fence.rs)

外部数据库的活动实例持有共享租约。配置 `--gateway-node-id` 后，该实例可作为后备候选等待接管。数据引擎迁移接受独立的 `XIGEXB_SOURCE_DATABASE_URL` 和 `XIGEXB_TARGET_DATABASE_URL`，SQLite 端改用对应方向的数据目录。 [主备与迁移运行指南](12-running.md#postgresql-与-mysql-主备网关)

空库通过 `--admin-password-file`、`XIGEXB_ADMIN_PASSWORD_FILE` 或 `XIGEXB_ADMIN_PASSWORD` 提供初始密码。默认在 `data/managed/materials` 管理 PKI、通信口令和通知包装密钥。外部模式同时提供 `--pki` 与口令文件或口令环文件。管理写请求使用 `X-Xigexb-Request: 1`。登录入口为 `POST /api/v1/login`，登录成功后可凭会话 Cookie 调用 `GET /api/v1/me`。 [启动初始化](../apps/server/src/run/bootstrap.rs) · [管理 API 路由](../crates/tunnel-management/src/lib.rs)
