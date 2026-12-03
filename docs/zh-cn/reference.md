# 配置与命令参考

[文档首页](README.md) · [English](../en/reference.md) · [安装与上手](setup.md)

## 服务端配置

`server run` 优先读取当前目录的 `app.yml`，其次读取 `server.yml`。用 `--config` 或 `TUNNEL_SERVER_CONFIG` 可以指定文件。启动参数可写成下划线形式的 YAML 键，例如 `--admin-secure-cookie` 对应 `admin_secure_cookie`。命令行和对应环境变量优先于文件。文件内的相对路径以配置文件所在目录为基准。 [服务端模板](../../deploy/server.yml)

| 配置键 | 作用与默认值 |
| --- | --- |
| `host` | 客户端连接时使用的网关域名或 IP。默认 `127.0.0.1`，网关证书使用此地址。 |
| `database` | 默认 `sqlite`。可选 `postgres`、`mysql`，通过 `TUNNEL_DATABASE_URL` 设置连接字符串。 |
| `data` | 数据与托管身份目录，默认 `data`。Compose 示例直接挂载 `./data`。 |
| `root_ca_pem_path`、`root_ca_key_path` | 首次启动默认读取 `cert/root.pem` 和 `cert/root.key`，支持环境变量 `ROOT_CA_PEM_PATH` 和 `ROOT_CA_KEY_PATH`。 |
| `managed_pki_seed` | 首次安装用的 `root.pem`、`issuer.pem` 和 `issuer.key` 所在目录。 |
| `admin_password_file` | 初始管理员密码文件。服务端只在初始化管理员时读取。 |
| `admin` | 默认监听 `0.0.0.0:9650` 的 TCP 和 UDP。TCP 提供管理台及 API 的 HTTP/1.1 和明文 HTTP/2，UDP 使用 Tunnel 网关证书提供 HTTP/3。经 HTTPS 反代时启用 `admin_secure_cookie`。 |
| `admin_trusted_proxies` | 管理 API 信任的反向代理 IP 或 CIDR 列表，默认为空。也可重复使用 `--admin-trusted-proxies`，或在 `TUNNEL_ADMIN_TRUSTED_PROXIES` 中用逗号分隔。 |
| `gateway` | 访问者网关默认监听 `0.0.0.0:9653`。TCP 承载 WSS 和 TCP/TLS，UDP 承载 QUIC 和 XTCP 探测。 |
| `control` | 设备控制默认监听 `0.0.0.0:9651`。使用 TCP 双向 TLS，并校验设备通信口令。 |
| `relay` | 工作中继默认监听 `0.0.0.0:9652`。TCP 承载 TCP/TLS、WS 内层 TLS 和 WSS，UDP 承载 QUIC。 |
| `p2p_probe`、`p2p_advertise` | XTCP 探测默认复用网关 UDP 端口。外部 UDP 映射不同时，在 `p2p_advertise` 填客户端可达的地址。可用 `p2p_probe` 指定独立监听。 |
| `http_proxy`、`https_proxy`、`https_terminate`、`tcpmux_proxy` | 按需启用 HTTP 域名路由、HTTPS 透传、HTTPS 终止、HTTP CONNECT 监听。 |
| `https_http3` | 使用 QUIC 终止 HTTP/3 的 UDP 监听地址，可以与 TCP 的 `https_terminate` 使用同一端口号。须配置 `https_identity_pem`，也可分别配置 `https_identity_chain_pem` 与 `https_identity_key_pem`。 |
| `acme_lego` | DNS-01 签发使用的 lego 可执行文件，也可通过 `TUNNEL_ACME_LEGO` 设置。服务端镜像内置 lego。 |
| `acme_staging` | 切换至 Let's Encrypt 测试环境，默认 `false`，需同时设置 `acme_lego` 或 `TUNNEL_ACME_LEGO`。请在使用独立数据库和数据目录的测试实例启用，签发的测试证书不受公共浏览器信任。 |
| `ssh_gateway_listen` | 与主服务同机运行独立 SSH 网关时，给两个进程设置同一个 `TUNNEL_SSH_GATEWAY_LISTEN`。主服务会预留该端口号。 |
| `web` | 管理台静态资源目录，默认 `web/console/dist`。 |

部署模板通过 `TUNNEL_INIT_ADMIN_PASSWORD` 环境变量设置初始管理员密码。若另行配置了 `admin_password_file`，服务端优先读取文件。管理员初始化完成后，后续启动可省略该变量。

表中端口是程序默认值。宿主机与容器之间的端口映射由部署方配置。经 Nginx 的 HTTPS 入口访问管理台时，将 `admin_secure_cookie` 设置为 `true`。 [Nginx 示例](../../deploy/nginx-console.conf)

新装实例的端口组和端口池为空。在「资源 → 端口资源」创建端口组并登记 `1–65535` 范围内的外部端口后，才能创建使用该端口的原生 TCP 或 UDP 映射。服务端自身的监听端口按端口号保留，TCP 和 UDP 均不可用于穿透。TCP 和 UDP 可分别使用同一业务端口号。服务端在映射启用并生效后按需监听，实际绑定受宿主机端口占用和操作系统权限约束。删除端口组前，须将组内端口移至其他组或从端口池删除。

直连管理接口时，服务端使用 TCP 对端地址。经 Nginx 访问时，在 `admin_trusted_proxies` 填入 Tunnel 实际收到的反代连接源 IP。Nginx 作为公网入口时，用其观测到的客户端 IP 覆盖 `X-Forwarded-For`。多级反代从公网入口开始建立转发链，后续反代依次追加其对端地址。服务端从右向左跳过已配置的代理地址，采用第一个非代理地址。

按默认策略，同一客户端 IP 第 11 次连续密码验证失败时会被封禁 30 天，系统最多保留 10,000 条有效封禁。这些值可在「安全 → 安全管理」中调整。封禁记录保存在本地数据目录，服务重启后继续生效，容量满时淘汰最早的记录。命中封禁的请求在管理台页面、静态资源和管理 API 路由前被拦截，已建立的实时事件流在下一次采样时结束。直连返回空的 HTTP 444 并关闭 HTTP/1.x 连接。Nginx 部署示例收到上游 444 时直接断开客户端连接。

## 客户端配置

原生客户端优先读取当前目录的 `app.yml`，其次读取 `client.yml`。用 `--config` 或 `TUNNEL_CLIENT_CONFIG` 可以指定文件。容器客户端的默认启动命令使用镜像内置的 `/app/app.yml`。`includes` 可加载独立文件，相对路径从各自所在的文件解析，同一个配置键只声明一次。 [原生客户端模板](../../deploy/client.yml) · [容器部署说明](../../deploy/README.md#客户端)

| 配置键 | 作用 |
| --- | --- |
| `endpoint` | 设备控制入口，例如 `tls://api.tunnel.example.com:9651`。 |
| `root` | 与服务端匹配的公开根 CA 证书文件。 |
| `identity` | 本设备身份目录。默认使用配置文件同级的 `identity/`，容器内置配置使用 `/app/data/`。 |
| `client_key` | 管理台签发的客户端密钥。通过环境变量 `TUNNEL_CLIENT_KEY` 设置，新密钥由 64 个小写十六进制字符组成。 |
| `client_key_endpoint` | 初次领证所用的 Nginx HTTPS 源地址，例如 `https://tunnel.example.com`。 |
| `relay_endpoint` / `relay_endpoints` | 提供端使用的一个或多个工作中继入口。 |
| `control_heartbeat_secs` | 主动控制心跳间隔，默认 10 秒，范围 1–300 秒。 |
| `source_ip`、`dns_server` | 按需设置出站源 IP 或 DNS 服务器。 |
| `log_level`、`log_dir` | 设置日志级别和可选文件日志目录。 |

客户端也支持以下环境变量，Docker Compose 通过它们传入连接地址和凭据。

| 环境变量 | 用途 |
| --- | --- |
| `TUNNEL_CLIENT_ENDPOINT` | 控制地址，对应 `endpoint`。 |
| `TUNNEL_CLIENT_KEY` | 管理台签发的客户端密钥。 |
| `TUNNEL_CLIENT_RELAY_ENDPOINT` | 可选的工作中继地址，对应 `relay_endpoint`。 |
| `TUNNEL_CLIENT_RELAY_ENDPOINTS` | 逗号分隔的额外工作中继地址，对应 `relay_endpoints`。 |
| `TUNNEL_CLIENT_KEY_ENDPOINT` | HTTPS 领证源地址，对应 `client_key_endpoint`。 |

服务端和客户端按显式 CLI 参数、环境变量、配置文件、程序默认值的顺序读取启动配置。服务端环境变量使用 `TUNNEL_<大写字段名>`，客户端使用 `TUNNEL_CLIENT_<大写字段名>`。两端日志共用 `TUNNEL_LOG_DIR` 和 `TUNNEL_LOG_LEVEL`。映射和访问权限通过管理台配置。客户端连接后接收授权配置。

## 常用命令

| 命令 | 用途 |
| --- | --- |
| `server run --config server.yml` | 启动网关、管理台和已配置的入口。 |
| `server init-pki --offline-root offline-root --pki pki` | 使用离线根 CA 签发在线中间 CA。 |
| `server inspect-database` / `server backup-sqlite` | 查看数据库版本与迁移状态，或在停机窗口生成 SQLite 快照。 |
| `client --config client.yml verify` | 离线检查登记密钥、公开根 CA 和中继配置。本机已领证时，也检查正式设备身份并输出其到期时间。 |
| `client --config client.yml run` | 连接网关并运行已授权的映射。 |
| `client --config client.yml status` / `reload` / `stop` | 查询、重载或停止对应身份目录的本机实例。 |

运行 `server run --help`、`server --help` 或 `client --help` 查看当前制品支持的完整参数。

## 管理 API

管理接口统一使用 `/api/v1` 前缀。`GET /api/v1/openapi.json` 提供 OpenAPI 定义，`server export-openapi` 可离线导出同一契约。浏览器登录会话 Cookie 的默认有效期为 24 小时，自动化可使用项目服务账号的 `Authorization: Bearer <token>`。浏览器的写请求须携带 `X-Xigexb-Request: 1`，可通过 `X-Xigexb-Project` 选择项目。

提交控制台账号密码时，浏览器使用一次性加密挑战生成密文。公网或局域网部署须通过 HTTPS 访问控制台，服务端本机可使用回环地址。服务端使用独立随机盐和 Argon2id 保存密码哈希。默认连续五次密码验证失败后，登录需要输入验证码。

系统管理员可在「安全 → 安全管理」调整密码强度规则、登录失败与验证码阈值、封禁时长及容量，查看或清除失败记录，并添加、调整或解除 IP 封禁。密码强度规则在设置新密码时应用。

系统管理员可在「系统 → 账号与权限」为平台角色分配页面与操作权限。控制台根据当前权限显示菜单和按钮，管理 API 对操作独立校验。进入项目后，项目成员还受其项目角色和资源归属限制。

本机可通过 `server admin --token-file project.token status` 查询项目状态，也可使用 `devices` 和 `mappings` 列出资源。
