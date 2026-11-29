# 运行指南

项目根目录执行以下命令。Rustup 会使用仓库锁定的 Rust 1.100.1。前端使用 Node 24 和 pnpm 12.23.0。

```powershell
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --workspace --locked
.\target\release\server.exe init-pki --pki .\pki --offline-root .\offline-root
.\target\release\server.exe run --pki .\pki --data .\data --host 127.0.0.1 --gateway 127.0.0.1:8989 --admin 127.0.0.1:8443
```

打开 `http://127.0.0.1:8443`。空数据库启动后，首次以 `admin` / `admin` 登录并立即改密。需要预设强密码时，在首次启动前执行 `server init-admin`。改密后创建提供端和访问端邀请，把每个设备自己的临时令牌放到单独文件。客户端只需要根证书 `pki/root.pem` 和首次注册令牌。保留离线根私钥在 `offline-root`，服务端运行只需 `pki`。远程客户端访问时，使用服务端证书包含的 DNS 名称或 IP，并调整 `--gateway` 监听地址。

```powershell
.\target\release\client.exe --endpoint wss://127.0.0.1:8989 --root .\pki\root.pem --identity .\provider enroll --token-file .\provider.token
.\target\release\client.exe --endpoint wss://127.0.0.1:8989 --root .\pki\root.pem --identity .\visitor enroll --token-file .\visitor.token
.\target\release\client.exe --endpoint wss://127.0.0.1:8989 --root .\pki\root.pem --identity .\provider provider --allow 127.0.0.1:6379 --allow 127.0.0.1:5353
.\target\release\client.exe --endpoint wss://127.0.0.1:8989 --root .\pki\root.pem --identity .\visitor visit --path /tcp --listen 127.0.0.1:16379 --protocol tcp
```

在控制台创建 `/tcp` 指向提供端的 `127.0.0.1:6379`。另建 `/udp` 指向 `127.0.0.1:5353`，使用另一套访问端身份启动 `client visit --path /udp --listen 127.0.0.1:15353 --protocol udp`。两条业务使用同一端口 `8989` 上的不同 URL。访问端应用连接本地监听，TCP 和 UDP 由客户端封装进 WSS。

## 独立入口与中继传输

分端口时，为 `server run` 添加 `--control 127.0.0.1:7000 --relay 127.0.0.1:7106`，保留 `--gateway 127.0.0.1:8989` 作为业务入口。客户端的全局 `--endpoint` 改为 `wss://127.0.0.1:7000`。提供端加 `--relay-endpoint wss://127.0.0.1:7106`，访问端加 `--gateway-endpoint wss://127.0.0.1:8989`。

可为 `server run` 添加 `--quic-relay 127.0.0.1:7101`、`--kcp-relay 127.0.0.1:7102`，或同时开启两个监听。每个提供端使用下表中的一个中继地址。

| 提供端工作连接 | `client provider --relay-endpoint` | 需发布的端口 |
| --- | --- | --- |
| WSS | `wss://127.0.0.1:7106` | TCP 7106 |
| QUIC | `quic://127.0.0.1:7101` | UDP 7101 |
| KCP | `kcp://127.0.0.1:7102` | UDP 7102 |

分端口时三种中继均要求通过双向 TLS 握手，地址中的主机名或 IP 需与服务端证书匹配。QUIC 和 KCP 只用于提供端工作连接，设备注册、控制及 WSS 路径访问仍使用各自的 WSS 入口。跨主机使用时替换示例的监听和访问地址，并按需在防火墙或容器中发布端口。

## STCP、SUDP 与 XTCP 私有访问

新建映射时选择 WSS 路径，再选 STCP、SUDP 或 XTCP 和默认访问设备。在访问者页添加本账号的其他访问设备。客户端使用设备证书和映射专属密钥，映射不占独立公网端口。密钥只在创建或轮换时显示，保存到访问端的密钥文件后通过 `--secret-file` 或 `secret_file` 引用。访问者配置下载件包含密钥路径，部署时配套保存密钥文件。

```powershell
.\target\release\client.exe --endpoint wss://127.0.0.1:8989 --root .\pki\root.pem --identity .\visitor visit --path /private/ssh --listen 127.0.0.1:10022 --protocol stcp --secret-file .\private-ssh.key
```

SUDP 的本地入口使用 UDP，多个来源分别保持会话和数据报边界。停用单个访问者仅撤销该设备的存量会话。轮换映射密钥撤销该映射的旧会话，客户端可以替换本地密钥文件后执行 `client reload`。无效的重载会保留正在使用的配置。

XTCP 直连需要服务端启用 UDP 探测，例如 `--p2p-probe 127.0.0.1:7004`。绑定通配地址时，用 `--p2p-advertise IP:端口` 显式公布客户端可达的地址，并在防火墙或容器发布对应 UDP 端口。双方从各自建连使用的 UDP 套接字探测，复用同一套接字建立双向认证的 QUIC；服务端通过已认证 WSS 交换限本次访问使用的 CA，并在双方准备好后提交直连。初始协商最长 3 秒。未开放探测、探测超时或当前网络无法建立直连时，同一映射自动经服务器中继。运行中的 TCP 断开后由应用重新连接。

代理诊断显示 XTCP 探测入口、提供端能力、当前直连数、历史成功和协商失败次数。中继流量统计仅包含通过服务端的数据。当前实现使用服务端所见的单组候选，不同出口或限制严格的 NAT 可能触发中继。外部 STUN、辅助地址、显式备用访问者、独立 P2P 签发 CA 和端点直连流量上报仍待接入。

## HTTP、HTTPS 和 TCPMUX 公共入口

按需在 `server run` 添加对应的监听参数。以下示例使用回环地址，外部部署应将入口绑定到业务网络并发布对应端口。

```powershell
--http-proxy 127.0.0.1:8080 --https-proxy 127.0.0.1:9443 --tcpmux-proxy 127.0.0.1:1337
--https-terminate 127.0.0.1:8444 --https-identity-pem .\business.pem
```

在控制台打开“公网域名与路由”。管理员先分配域名，账号再为自己的域名创建路由并绑定来源安全组。HTTP 入口按 Host、路径及配置的 HTTP 用户选路。提供端应将路由目标加入本地许可列表。可设置 Basic 认证、Host 改写、请求头和响应头改写，以及强制 HTTPS。启用 HTTPS 终止时，可用与证书匹配的 SNI 访问相同 HTTP 路由。HTTPS 透传按 SNI 分流，由目标应用提供业务证书。TCPMUX 按 CONNECT authority 分流，普通模式由网关返回 200，透传模式由目标处理 CONNECT。

域名匹配不区分 ASCII 大小写，支持精确域名和 `*.example.net` 形式的通配域名。精确域先匹配，后续通配回退仅限同一账号。更换目标时，已有流按原目标排空。停用、删除、修改授权或更换安全组会关闭已有流。

业务证书使用一个 PEM 文件，按叶证书、可选中间证书链的顺序提供证书，并附一个匹配的私钥。替换时先写好完整文件再原子替换。服务每 5 秒核对候选文件，有效证书用于新连接，已有连接继续使用握手时的证书至对应连接或证书到期。HTTP 入口支持 HTTP/1.1 流式传输及 WebSocket。要保护外部 Basic 凭据，应使用 HTTPS 终止或在受信网络内访问。

## 原生 TCP 和 UDP 端口

在已有 `server run` 参数上添加 `--native-bind 127.0.0.1 --native-ports 18080,19000-19100 --native-max-ports-per-provider 8`。请根据部署环境选择监听 IP。未设置 `--native-bind` 时原生入口关闭。开启后，允许端口默认是 1024–65535，设备级上限默认不启用。TCP 和 UDP 可以共用端口号。

在控制台新建映射，选择“原生端口”，填写监听端口、提供端和内网目标。访问设备直接连接服务端设置的 IP 和端口。提供端使用已注册的设备证书、目标允许列表和启动时选择的中继传输。业务端口承载目标协议自身的认证及加密，例如 SSH 或 HTTPS。

管理端保存前试绑定新端口。同端口更换内网目标时，现有 TCP 连接和 UDP 会话保留原目标，新连接和新会话使用新目标。更换外部端口时，TCP 已有连接可继续使用原目标，UDP 则在新端口建立新会话。停用及删除会关闭关联会话。停用释放系统监听并保留分配，删除释放分配。重启时恢复已启用的监听，绑定失败的映射可在详情页重试。每个 UDP 来源有独立会话，空闲 60 秒回收。队列满或响应超过按请求字节计算的额度时丢弃数据报。

## 迁移 FRP 的 TCP 和 UDP 配置

先在 xigexb-tunnel 中注册提供端，取得设备 ID 和本地身份目录。以下命令使用新的控制入口和设备证书转换 `frpc.toml`，要求输出目录尚不存在。

```powershell
$providerId = '替换为提供端设备 ID'
.\target\release\client.exe import-frp --config .\frpc.toml --endpoint wss://127.0.0.1:8989 --root .\pki\root.pem --identity .\provider --provider $providerId --output-dir .\frp-migration
.\target\release\client.exe verify --config .\frp-migration\client.json
.\target\release\client.exe run --config .\frp-migration\client.json
```

检查 `mappings.json` 中的公网端口、目标地址和启停状态，再在控制台创建原生端口映射，或将数组中的每个对象作为请求体提交到 `POST /api/v1/mappings`。服务端仍按当前账号、端口池和监听状态校验每条记录。生成的客户端配置只允许启用映射对应的目标。之后需要启用迁移时停用的映射，先把它的目标加入客户端的 `allow`。

支持 FRP 现代 TOML 中的 `tcp` 和 `udp` 代理、`user` 命名空间、`start` 筛选及单项 `enabled`。代理名称和命名空间使用字母、数字、短横线及下划线，目标使用数字 IP。旧地址、端口和令牌认证由命令参数中的入口和设备证书取代。INI、包含项、访问者、其他代理类型、插件及自定义传输设置会明确报错。

## 数据库与账号

| 数据库 | 启动方式 |
| --- | --- |
| SQLite | 默认，`--data` 指定目录。自动创建 `state.db`，WAL、短事务、外键和 5 秒锁等待 |
| PostgreSQL | `init-admin` 与 `run` 均加 `--database postgres`，设置环境变量 `XIGEXB_DATABASE_URL` 为 PostgreSQL 连接字符串 |
| MySQL | `init-admin` 与 `run` 均加 `--database mysql`，设置同名环境变量为 MySQL 连接字符串 |

首次部署 PostgreSQL 或 MySQL 时，请创建专用数据库，并授予服务端使用的数据库账号建表和写入权限。

控制台支持管理员、操作员和只读账号。操作员可以配置自己的设备和映射，只读账号可以查看自己的资源。设备、映射和运行统计均按账号隔离。映射关联的提供端和访问端必须属于同一账号，同名路径可由不同账号独立使用。当前在线情况可在概览查看，落库流量汇总可在历史流量页查询。

## 告警与通知

启动 `server run` 前，设置环境变量 `XIGEXB_NOTIFICATION_KEY_FILE` 指向通知加密密钥文件。文件保存 32 个随机字节的无填充 Base64URL 编码。Unix 文件权限可设为 `0600` 或 `0400`，Windows 使用文件权限限制读取账号。服务端使用该密钥加密机器人令牌、Webhook 凭据和 SMTP 密码。重启及恢复数据库备份时应使用原密钥。未配置密钥时，通知历史仍可查看，发送和配置写入不可用。

在控制台“告警与通知”配置钉钉、企业微信、飞书、Webhook 或 SMTP 渠道。发送测试返回投递 ID，接收端确认结果出现在投递记录。HTTP 渠道默认使用 HTTPS 443，SMTP 使用 TLS 465 或 STARTTLS 587。通过 `XIGEXB_NOTIFICATION_PRIVATE_HOSTS` 可为自建渠道批准特定域名与私网地址，格式为 `主机=IP`，多个条目用分号分隔。通过 `XIGEXB_NOTIFICATION_CA_FILE` 可添加自建 CA 的 PEM 信任根。

持久化告警支持设备离线、设备证书到期、定时任务失败、网关证书到期和网关轮换失败。数据库不可用场景使用最近验证的运维渠道尽力发送，故障期间不产生持久化投递记录。Webhook 可用 `X-Notification-Id` 去重。启用 HMAC 时，对 UTF-8 文本 `Unix秒.投递ID.` 后接原始 JSON 字节计算 HMAC-SHA256，结果使用标准 Base64 编码。

## 容器构建

Dockerfile 提供两个构建目标。客户端镜像只包含静态链接的客户端程序，服务端镜像再加入控制台静态资源。两个镜像均基于 `scratch`，运行时使用 UID/GID 10001。挂载的状态目录需授予该用户读写权限。管理后台绑定在回环地址，Linux 可用宿主机网络访问该地址。

```sh
docker build --target server -t xigexb-tunnels .
docker build --target client -t xigexb-tunnelc .
```

构建主机无法拉取构建镜像时，可用 `Dockerfile.runtime` 打包预编译产物。构建上下文包含与运行平台匹配的静态 `server`、`client` 和前端 `console/`。

客户端原生构建覆盖 Windows x64、Linux x64 和 ARM64、macOS Intel 和 Apple Silicon。仓库的客户端构建工作流在对应平台编译并检查入口。

## 证书与凭据轮换

在设备证书轮换页可设置自动轮换提前量、发起手动换证和查看历史。提前量以设备证书到期时间为准，默认 12 小时。离线设备等待重新连接，领取前可以取消。设备本地生成新私钥、核验签发证书并保存，然后使用新证书重新连接。服务端收到新证书的双向认证后切换活动代次，拒绝使用旧证书建立新连接。已建立的中继连接最多排空一小时，且受双方证书有效期限制。

管理员密码可在控制台手动修改。

管理员可在证书轮换中心查看网关叶证书、设置自动换钥周期、手动续签或更换私钥。手动操作需验证当前管理员密码。网关把当前身份保存在 `--data` 指定目录下的 `gateway/gateway-identity.json`。这个目录需要由运行账号控制并可写，备份时按私钥材料保护。后续握手使用新证书，已有连接继续受原证书到期时间约束。
