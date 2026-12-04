# 安装与上手

[文档首页](README.md) · [English](../en/setup.md)

## 准备安装包或镜像

- **原生程序**选择与目标系统和架构匹配的 `server` 和 `client`。服务端二进制内置 Web 管理台。将配置模板复制到各自的部署目录。下文以 `server`、`client` 表示已在 `PATH` 中的命令，直接从当前目录运行时用 `./server`、`./client`，Windows PowerShell 用 `.\server.exe`、`.\client.exe`。 [从源码编译](build.md)
- **Docker 镜像**在 Linux 上使用对应的宿主机网络 Compose 文件。在文件内填写本地镜像标签，服务端还需在 `environment` 设置 `TUNNEL_DATABASE_URL`，连接已有的 MySQL。 [Compose 部署布局](../../deploy/README.md#docker-compose-启动) · [构建两端镜像](../../deploy/README.md#从源码部署)

下文适用于当前 `dev` 的两端程序。正式版 `v0.0.1` 使用该标签的原生资源包、Compose 模板与设备报名流程。 [v0.0.1 安装说明](https://github.com/xigexb2/Tunnel/blob/v0.0.1/docs/zh-cn/setup.md) · [公开发行列表](https://github.com/xigexb2/Tunnel/releases)

两端默认在可执行文件旁创建 `data/` 和 `logs/`，容器默认使用 `/app/data` 和 `/app/logs`。自定义目录使用 `data_path`、`log_path`。 [数据和日志目录](reference.md#数据和日志目录)

## 生成根 CA

部署根 CA、Tunnel CA、网关及设备证书使用 ML-DSA-65。先在离线签发环境生成根证书和根私钥，再签发初始 Tunnel CA。

```sh
server init-pki-root --output ./offline-root
server init-pki --pki ./pki --offline-root ./offline-root
```

也可使用 OpenSSL 3.5 或更新版本生成离线根，再执行上述 `server init-pki`。

```sh
umask 077
mkdir offline-root
openssl req -x509 -newkey ML-DSA-65 -noenc -days 3650 \
  -subj "/CN=Tunnel Root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout offline-root/root.key -out offline-root/root.pem
```

将 `pki/` 中的公开根证书 `root.pem`、Tunnel CA 证书 `issuer.pem` 和 Tunnel CA 私钥 `issuer.key` 部署到服务端。离线环境保管 `offline-root/root.key`。通过受信渠道向客户端分发公开根证书。 [ML-DSA 的 X.509 编码](https://www.rfc-editor.org/rfc/rfc9881.html)

## 首次启动服务端

必须设置客户端实际连接的网关域名或 IP。可通过 `--host`、`TUNNEL_HOST` 或配置文件中的 `host` 设置。服务端缺少此值时拒绝启动，网关证书的 SAN 使用这个值。Compose 模板要求填写 `TUNNEL_HOST`。 [服务端配置](reference.md#服务端配置) · [服务端配置模板](../../deploy/server.yml)

使用 MySQL 或 PostgreSQL 时，先创建专用数据库并配置有建表权限的账号。初始管理员密码为 12–256 字节，命令行、环境变量、配置文件依次优先。可使用 `--admin-password`、`TUNNEL_INIT_ADMIN_PASSWORD` 或 `admin_password`，也可指定密码文件。管理员初始化后可移除临时设置。 [密码设置](reference.md#服务端配置)

首次启动时，服务端将离线签发的 Tunnel CA 导入数据目录的 `secrets/managed/`，并用它签发网关和客户端证书。网关证书默认每 6 小时轮换一次。

`managed_pki_seed` 在首次安装时导入。已有实例按迁移步骤更新持久化的签发材料。 [迁移已有部署](#迁移已有部署)

轮换 Tunnel CA 时，在离线环境运行 `server issue-pki-successor --offline-root ./offline-root --output ./pki-successor`。将生成的目录部署到服务器，通过 `TUNNEL_PKI_SUCCESSOR_DIR` 指定该目录，再在「资源 → 证书轮换 → 网关与密钥」启用后继证书。 [Compose 模板](../../deploy/server/docker-compose.yml)

直连客户端可将部署根 CA 的公开证书设为 `web_ca`，由客户端通过 HTTP/3 自动接收同一根 CA 下新签发的 Tunnel CA。若沿用默认的 Tunnel CA 信任，轮换时通过可信渠道分发新 Tunnel CA 的公开证书，替换已部署客户端的 `tunnel-ca.pem`，并保留本机数据目录、客户端证书和私钥。更换部署根 CA 时，先通过可信渠道在客户端安装由管理员核验的新信任证书。

原生部署执行 `server --config ./server.yml run --managed-pki-seed ./pki`。Compose 将 `pki/` 的三个文件放入部署目录的 `cert/`，再执行 `docker compose up -d --pull never server`。

在浏览器打开 `http://服务器地址:9650/`，用 `admin` 和初始密码登录。后续启动需保留原数据库及数据目录。 [HTTPS 入口配置](../../deploy/README.md#https-管理入口)

## 添加并启动客户端

客户端通过网关的直连 HTTP/3 领证和获取传输口令。该入口使用 ML-DSA-65 服务端证书和 `X25519MLKEM768` 混合密钥交换。放行网关的 `9650/UDP`，并设置 `web_endpoint`，例如 `https://api.tunnel.example.com:9650`。 [入口配置](../../deploy/README.md#https-管理入口) · [TLS 1.3 混合密钥交换](https://www.rfc-editor.org/rfc/rfc10024.html)

1. 在管理台「客户端 → 列表」点击「添加客户端」并填写名称。通过「客户端密钥」复制登记密钥。
2. 通过受信渠道将公开的部署根证书 `root.pem` 放入客户端的 `cert/`，在 `client.yml` 中设置 `root: cert/root.pem`。采用此方式时，从配置中移除 `certificate`、`certificate_key` 和 `tunnel_ca`。
3. 在 `client.yml` 设置控制入口 `endpoint`、HTTP/3 领证入口 `web_endpoint` 和登记密钥 `client_key`，或通过 `TUNNEL_CLIENT_KEY` 提供密钥。运行 `client --config ./client.yml run`。
4. 客户端用预置的根证书验证网关，在本机生成 ML-DSA-65 私钥和 CSR，并通过直连 HTTP/3 领取证书和传输口令。随后通过 `9651/TCP` 建立双向 TLS 控制连接。在管理台确认客户端上线。 [配置参考](reference.md#客户端配置)

也可在客户端详情的「证书」页下载预签发的证书 ZIP，将 `client.pem`、`client.key` 和 `tunnel-ca.pem` 解压到 `cert/`，并通过三个 PEM 配置项部署。证书从签发起最长有效 24 小时。Linux 将 `client.key` 设为 `0600`，容器内由 UID `10001` 读取。MQTT 接入使用这套 PEM 部署方式。 [容器部署](../../deploy/README.md#客户端)

客户端证书默认每 6 小时轮换，客户端在线后执行。用户保存过的轮换策略按所设的到期提前量执行。同一 PQC 信任域内升级或迁移时，保留客户端的数据目录、密钥和连接配置。

KCP 中继默认使用控制地址的主机和 `9654/UDP`。跨主机部署时，放行到服务端的 `9654/UDP`。 [工作中继设置](reference.md#客户端配置)

创建原生 TCP 或 UDP 映射前，先在「资源 → 端口资源」登记外部端口。可登记的范围为 `1–65535`，服务端自身的监听端口除外。同一业务端口号可分别用于 TCP 和 UDP。 [原生端口映射示例](examples.md#通过-tcp-端口访问内网-ssh)

TCPMUX 在「穿透映射 → 路由穿透 → 业务路由」中配置。启用路由前，从端口池选择已授权的 TCP 端口。 [TCPMUX 示例](examples.md#用-tcpmux-共享-tcp-入口)

## 迁移已有部署

在同一维护窗口切换服务端和客户端的证书与程序。停服备份数据库、数据目录、客户端身份目录和离线根 CA。SQLite 数据库随数据目录备份，MySQL 或 PostgreSQL 同时使用各自的数据库备份工具。 [发布兼容约定](reference.md#发布兼容约定)

已有托管部署使用新服务端程序执行以下命令，将离线签发的在线材料导入原数据卷。

```sh
server migrate-managed-pki --data-path ./data --candidate ./pki --host api.tunnel.example.com
```

使用 MySQL 或 PostgreSQL 时增加 `--database mysql` 或 `--database postgres`，通过 `TUNNEL_DATABASE_URL` 提供原连接串。命令核验数据库和数据卷绑定，保留通信口令与通知密钥，发布新的材料代次。使用显式 `--pki` 的部署在停机后改用新签发的在线目录，并沿用通信口令文件或口令环。

已经上线的传统客户端可由所属账号通过 `POST /api/v1/clients/{id}/rotate` 授权迁移。请求包含 `pqc_migration: true` 和当前 `expected_generation`。原生客户端通过受信渠道安装新 PQC 根，使用原登记密钥和独立数据目录，经 `9650/UDP` 发起 HTTP/3 领证。MQTT 客户端在授权后通过管理台二次认证下载新的证书 ZIP，并为 Broker 配置 PQC CA。新证书完成连接认证后，服务端切换活动证书并保留客户端标识与映射。 [客户端配置模板](../../deploy/client.yml) · [使用示例](examples.md)
