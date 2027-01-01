# 安装与上手

[文档首页](README.md) · [English](../en/setup.md)

## 从正式版 v0.0.1-v0.0.9 升级

**正式发布的 `v0.0.1`、`v0.0.2`、`v0.0.3`、`v0.0.4`、`v0.0.5`、`v0.0.6`、`v0.0.7`、`v0.0.8` 和 `v0.0.9` 原库均支持直接单向升级到 `v0.0.10`。** 这些版本的数据库格式均已登记，`v0.0.10` 会在正常网关启动时匹配历史格式签名并执行对应的受控迁移。无需手动执行 SQL、重建数据库、重新领证或运行 `init-ca`。升级后禁止降级。不要让旧镜像或旧程序重新连接已升级的数据库或数据卷。

后续版本统一沿用同一套迁移机制。每次发布改变持久化结构时，程序会保留源格式签名、目标格式签名和幂等迁移步骤，并把正式支持的历史签名登记到迁移计划。启动时只按数据库登记的签名选择计划，直接把受支持的历史格式迁移到当前格式。迁移完成后数据库只接受当前格式，未知格式、更新版本格式和旧程序回接都会被拒绝。MySQL 的每个断点标记同时绑定源签名和当前目标签名，重启只能继续同一目标，不能切换到其他版本或执行降级。

1. 确认原服务端已安装完成，备份数据库、数据卷、启动配置、证书和身份材料，等待备份、恢复等维护任务结束。停止原服务端，避免两个版本同时写入。保留原数据库类型和连接，SQLite 保留原数据库目录。旧 Compose 仅设置 `TUNNEL_DATABASE_URL` 时，服务端可根据 `mysql://`、`postgres://` 或 `postgresql://` 确定驱动。显式指定的驱动与 URL 冲突时会报错。
2. 先替换服务端镜像或二进制文件，沿用原配置、启动参数和挂载，以 `server run` 正常启动。**已有 HTTPS 透传路由须保留原 `--https-proxy` 地址**，首次升级需要其中的端口。升级逻辑仅在网关正常启动时执行，只读检查、备份与恢复命令不会触发升级。
3. 核对管理台登录、域名和路由、端口授权及实际转发。以前由 Tunnel 终止公网 TLS 的 ML-DSA-87 证书须更换为受信任的[常规站点证书](examples.md#部署业务证书)，再验证 HTTPS、WSS 和 HTTP/3。保留原 Tunnel CA 和设备身份，受控链路继续使用 PQC。
4. 服务端通过验收后，保留每台客户端的身份目录、证书、登记密钥和连接配置，逐台替换客户端镜像或程序。检查上线和实际访问。确认完成后再清理[旧启动参数](reference.md#动态监听与端口复用)。新客户端执行 `run` 并验证旧 `current.json` 后自动升级本机身份格式，保留证书、私钥、令牌和待确认请求。离线 `check` 不会改写身份文件。旧客户端不得回接升级后的身份卷。

服务端会拒绝未注册、无法识别或结构异常的旧库及未完成受控恢复的库。保留原始数据并核对启动错误，避免以空库绕过检查。SQLite 和 PostgreSQL 使用事务升级。MySQL 结构变更中断时，使用同一目标版本和原配置重新启动，程序会核对已记录的升级状态后继续。后续版本会继续保留已发布迁移计划，并按数据库中登记的源格式签名选择迁移路径，从受支持的历史版本直接升级到当前版本。备份恢复只用于恢复匹配结构和数据库引擎的数据，不提供降级路径。

## 准备安装包或镜像

按[正式发布规范](release.md)，Linux、Windows 和 macOS 的 `amd64` 和 `arm64` 均须分别提供客户端、服务端和 Endpoint 程序包。三类容器镜像均支持 `linux/amd64` 和 `linux/arm64`。历史版本可下载的文件以对应的 GitHub Release 为准。

- **原生程序**选择与目标系统和架构匹配的 `server`、`client` 和 `endpoint`。服务端二进制内置 Web 管理台。将配置模板复制到各自的部署目录。下文以所需程序表示已在 `PATH` 中的命令，直接从当前目录运行时用 `./server`、`./client`、`./endpoint`，Windows PowerShell 用 `.\server.exe`、`.\client.exe`、`.\endpoint.exe`。 [从源码编译](build.md)
- **Docker 镜像**使用 Linux 宿主机网络，按角色选择服务端、客户端和 Endpoint 模板。先按 [Compose 部署](../../deploy/README.md#服务端) 填写 `.env` 并准备 `cert/` 和 `data/`。 [构建镜像](../../deploy/README.md#从源码部署)

服务端默认使用 SQLite，在可执行文件同级创建 `data/state.db`。Compose 将 `./data` 挂载到 `/app/data` 以便重建容器后保留数据库。每个客户端使用独立的身份目录和登记密钥。 [数据和日志目录](reference.md#数据和日志目录)

## 生成根 CA

请确认所用的 `xigexb/xigexb-tunnels:latest` 镜像或服务端程序支持 `init-ca`。在服务端部署目录选择一条命令，生成有效期 36500 天的 ML-DSA-87 根证书 `cert/root.pem` 和私钥 `cert/root.key`。已有文件时会拒绝覆盖。已有这对文件的部署直接跳过。

| 部署方式 | 生成命令 |
| --- | --- |
| 原生程序 | `./server init-ca` |
| [新版 Compose 模板](../../deploy/README.md#服务端) | `docker compose run --rm init-ca` |

容器用户 `10001` 在生成时需要对 `cert/` 有写权限，正常运行时以只读方式挂载该目录。单独使用 Docker 时参见 [Docker 启动](../../deploy/README.md#docker-启动)。

<details>
<summary>可选的 OpenSSL 3.5 及以上版本生成方式</summary>

```sh
(
  set -e
  umask 077
  mkdir -p cert
  cd cert
  test ! -e root.key
  test ! -e root.pem
  openssl req -x509 -newkey ML-DSA-87 -noenc -days 36500 \
    -subj '/CN=Tunnel Root CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash' \
    -keyout root.key -out root.pem
)
```

</details>

`root.key` 是未加密的根私钥。仅允许服务端运行账号读取，在 Linux 上设为 `0600`，另行加密备份并离线保管。使用根证书领证的客户端只需收到公开证书 `root.pem`，严禁向客户端分发 `root.key` 或挂载服务端的证书目录。 [ML-DSA 的 X.509 编码](https://www.rfc-editor.org/rfc/rfc9881.html)

## 首次启动服务端

必须设置客户端实际连接的网关域名或 IP。可通过 `--host`、`TUNNEL_HOST` 或配置文件中的 `host` 设置。服务端缺少此值时拒绝启动，网关证书的 SAN 使用这个值。Compose 模板要求填写 `TUNNEL_HOST`。 [服务端配置](reference.md#服务端配置) · [服务端配置模板](../../deploy/server.yml)

SQLite 无需连接串。选择 [PostgreSQL 或 MySQL](../../deploy/README.md#可选数据库) 时，先创建专用空库并配置连接串。更换数据库不会自动迁移已有数据。

首次安装使用空库，由服务端直接创建当前结构。已有部署请按[正式版 v0.0.1-v0.0.9 单向升级流程](#从正式版-v001-v009-升级)操作。

系统内置两个角色，管理员（`admin`）和用户（`user`）。空库安装只创建管理员账号 `admin`。首次启动前，通过环境变量 `TUNNEL_INIT_ADMIN_PASSWORD` 或命令行参数 `--admin-password` 设置 12–256 字节的初始密码。初始化成功后即可移除该设置，后续启动从数据库读取已保存的密码哈希。 [服务端配置](reference.md#服务端配置)

服务端首次启动时用根证书和私钥自动签发 Tunnel CA，将签发材料写入数据库。后续启动从数据库加载签发材料。网关证书默认每 6 小时轮换一次。

原生部署执行 `./server --config ./server.yml run`。Compose 部署执行 `docker compose up -d server`，模板已将 `./cert` 只读挂载到 `/app/cert`。

根证书与私钥放在同一目录且文件名保持默认时，只需设置 `TUNNEL_CERT_PATH=/srv/ca` 或 `--tunnel-cert-path /srv/ca`。若要分别指定文件，以下两行任选其一。参数值为服务端可读的文件路径，不能与目录选项混用。 [证书路径](reference.md#服务端配置)

```sh
ROOT_CA_PEM_PATH=/srv/ca/root.pem ROOT_CA_KEY_PATH=/srv/keys/root.key server run
server run --root-ca-pem-path /srv/ca/root.pem --root-ca-key-path /srv/keys/root.key
```

在可信网络使用 `http://服务器地址:9650/`，对外通过前置 Nginx 的 HTTPS 入口访问。用 `admin` 和初始密码登录。后续启动沿用原数据库和启动配置。 [HTTPS 入口配置](../../deploy/README.md#https-管理入口) · [证书轮换](operations.md#证书轮换)

需要开放普通用户登录时，在「系统 → 账号与权限」创建用户，并配置和启用 `user` 角色。该角色默认禁用，初始授权为空。 [账号与权限](reference.md#管理-api)

系统管理员在「系统 → 系统设置 → 备份」配置 OSS 后，可以创建首份备份。默认每天北京时间 00:00 在线备份，归档在 OSS 保留 7 天。覆盖恢复期间会中断控制台和客户端连接。 [备份与恢复](operations.md#备份与恢复)

## 添加并启动客户端

如果所有业务目标都由网关直接连接，可跳过此节，按[服务器直连](reference.md#服务器直连)的要求分配端口和域名。

在「客户端 → 列表」中为每个程序实例创建一条记录。同机运行两个客户端时，分别登记，名称由用户指定。原生客户端始终可选。FRP 和中微子穿透客户端在管理员开启相应协议后出现在添加表单中。新建后，在该客户端详情的「配置与证书」预览或复制配置、下载单个文件或部署包。 [FRP 客户端](frp.md) · [中微子穿透客户端](neutrino.md)

原生客户端通过网关的直连 HTTP/3 领证和获取传输口令。该入口使用 ML-DSA-87 服务端证书、`MLKEM1024` 密钥交换和 `TLS_AES_256_GCM_SHA384` 套件。放行网关的 `9650/UDP`，通常只需设置 `tunnel_server_endpoint`，程序会自动推导 Web 和中继默认入口。自定义领证入口时设置 `tunnel_server_web_endpoint`，例如 `https://api.tunnel.example.com:443`。需要固定中继时，再设置 `tunnel_server_relay_endpoint` 或 `tunnel_server_relay_endpoints`。 [入口配置](../../deploy/README.md#https-管理入口) · [ML-KEM 标准](https://csrc.nist.gov/pubs/fips/203/final)

1. 在管理台「客户端 → 列表」点击「添加客户端」，选择原生客户端并填写名称。通过「客户端密钥」复制登记密钥。
2. 通过受信渠道将公开的部署根证书 `root.pem` 放入客户端的 `cert/`，在 `client.yml` 中设置 `root: cert/root.pem`。采用此方式时，从配置中移除 `certificate`、`certificate_key` 和 `tunnel_ca`。使用 Compose 模板时，在客户端 `environment` 中增加 `TUNNEL_CLIENT_ROOT: /app/cert/root.pem`。
3. 在 `client.yml` 设置 `tunnel_server_endpoint: api.tunnel.example.com` 和登记密钥 `client_key`，或通过 `TUNNEL_CLIENT_KEY` 提供密钥。只填写主端点时，Web 和中继入口会自动从该主机推导。需要自定义领证或显式覆盖中继候选时，再设置 `tunnel_server_web_endpoint`、`tunnel_server_relay_endpoint` 或 `tunnel_server_relay_endpoints`。运行 `client --config ./client.yml run`。
4. 客户端用预置的根证书验证网关，在本机生成 ML-DSA-87 私钥和 CSR，并通过直连 HTTP/3 领取证书和传输口令。随后通过 `9651/TCP` 建立双向 TLS 控制连接。在管理台确认客户端上线。 [配置参考](reference.md#客户端配置)

客户端详情「配置与证书」中的原生部署包采用根证书领证模式，通常只包含公开的 `cert/root.pem` 和配置文件。启动后客户端使用登记密钥通过 HTTP/3 自动申请设备证书，并将身份保存到 `data/`。也可在「原生证书轮换」页下载预签发的证书 ZIP，将 `client.pem`、`client.key` 和 `tunnel-ca.pem` 解压到 `cert/`，并通过三个 PEM 配置项部署。证书从签发起最长有效 24 小时。Linux 将 `client.key` 设为 `0600`，容器内由 UID `10001` 读取。MQTT 接入使用这套 PEM 部署方式。 [容器部署](../../deploy/README.md#客户端)

客户端证书默认每 6 小时轮换，客户端在线后执行。用户保存过的轮换策略按所设的到期提前量执行。

**保留 `client_key` 和 `root.pem`。** 原生直连客户端优先使用有效的本机身份。设备证书过期、身份丢失或已无法认证时，客户端会自动生成新的设备密钥并[重新领证](operations.md#证书轮换)。在管理台更换登记密钥后，更新客户端的 `client_key` 并重新启动，原 `data/` 目录可以继续使用。

登记密钥可以授权其他设备替换现有身份。妥善保管含有密钥的配置和部署包，限制读取权限。迁移到新主机前先停旧实例，避免两个实例交替领证、断开彼此的连接。

KCP 中继默认使用控制地址的主机和 `9654/UDP`。跨主机部署时，放行到服务端的 `9654/UDP`。 [工作中继设置](reference.md#客户端配置)

创建原生 TCP 或 UDP 映射前，先在「资源 → 端口资源」登记外部端口。可登记完整的 `1–65535` 端口空间，同一业务端口号可分别用于 TCP 和 UDP。映射启用时仍需满足操作系统端口绑定和权限条件。[原生端口映射示例](examples.md#通过-tcp-端口访问内网-ssh)

在「穿透映射 → 路由穿透」从端口池选择已授权的 TCP 端口。「业务路由」中的 HTTPS 透传和 TCPMUX 可以与 Web 反向代理、WS 和 WSS 共用同一个端口。网关根据启用的路由动态监听。 [端口复用示例](examples.md#在同一端口接入多种协议) · [TCPMUX 示例](examples.md#用-tcpmux-共享-tcp-入口)

由 Tunnel 终止 HTTPS、WSS 或 HTTP/3 时，先为域名[部署业务证书](examples.md#部署业务证书)。需要 ACME 自动签发时，按部署方式[启用内置签发器并准备域名验证入口](../../deploy/README.md#业务证书自动签发)。
