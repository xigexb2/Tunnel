# 运行参考

本文对应当前源码的 CLI、配置和运行入口。可执行程序的 `--help` 提供该制品支持的全部参数。

## 服务端命令

| 命令 | 行为 |
| --- | --- |
| `server init-admin` | 使用交互密码或 `--password-file` 初始化管理员，数据库选项与 `run` 共用 |
| `server init-pki` | 准备签发目录与离线根目录 |
| `server run` | 加载运行身份与通信口令，打开数据库、管理台和选定的设备及业务监听 |
| `server issue-pki-successor` | 通过离线根签发后继中间 CA |
| `server stage-pki` | 生成信任重叠、启用新签发者或撤旧阶段的材料 |
| `server rewrap-notification-keys` | 分批重新包装通知渠道凭据，支持只读验证 |
| `server serve-ssh-gateway` | 独立启动 Ed25519 公钥认证的反向 TCP 网关 |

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
| Web 管理 | `127.0.0.1:8443`，`--admin` | Axum HTTP，使用 `HttpOnly`、`SameSite=Strict` 的控制台 Cookie，当前未设置 `Secure` 属性。远程访问由受信 HTTPS 代理提供外部入口 |
| 设备报名 | 显式设置 `--enroll` 和 `--enrollment-client-ca` | WSS、TLS 1.3、独立报名证书、通信口令与一次性邀请 |
| 设备控制 | `127.0.0.1:8990`，`--control` | WSS、TLS 1.3、正式设备证书和通信口令 |
| 设备业务 | `127.0.0.1:8989`，`--gateway` | WSS、TLS 1.3、正式设备证书、通信口令和映射授权 |
| 工作中继 | WSS 默认 `127.0.0.1:8991`，QUIC／KCP 由 `--quic-relay`／`--kcp-relay` 启用 | 双向 TLS 1.3、通信口令和单次工作票据 |
| 公网应用 | `--native-bind`、`--http-proxy`、`--https-proxy`、`--https-terminate`、`--tcpmux-proxy` 按需启用 | 按映射、路由及各协议执行认证、证书与安全组策略 |
| Prometheus | `--metrics` 按需启用 | 独立 Bearer 口令，非回环绑定须提供 PEM 证书与私钥 |

管理监听只接受回环地址。普通 Docker bridge 的端口发布无法直接连接容器的管理回环监听。Linux 可用宿主机网络访问该监听。业务监听可单独配置绑定地址和发布范围。 [服务端参数](../apps/server/src/run.rs) · [管理鉴权](../crates/tunnel-management/src/accounts.rs) · [Prometheus 入口](../apps/server/src/metrics.rs)

## 数据库和运行状态

SQLite 为默认数据库，`--data` 默认指向 `data`。PostgreSQL 和 MySQL 通过 `--database` 选择并从 `XIGEXB_DATABASE_URL` 读取连接字符串。三库启动时调用现行 schema 初始化与系统数据写入。默认启动参数仍需指向 PKI 和通信口令材料。 [数据库入口](../apps/server/src/main.rs) · [存储初始化](../crates/tunnel-storage/src/lib.rs)

当前管理路由集中注册于管理 crate，各子模块提供专用路由。空库直接运行时仍有默认管理员引导路径，实际部署先执行 `init-admin` 设置密码。管理写请求使用 `X-Xigexb-Request: 1`。登录入口为 `POST /api/v1/login`，登录成功后可凭会话 Cookie 调用 `GET /api/v1/me`。 [管理 API 路由](../crates/tunnel-management/src/lib.rs)
