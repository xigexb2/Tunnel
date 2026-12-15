# 安装与上手

[文档首页](README.md) · [English](../en/setup.md)

## 准备安装包或镜像

- **原生程序**选择与目标系统和架构匹配的 `server` 和 `client`。服务端二进制内置 Web 管理台。将配置模板复制到各自的部署目录。下文以 `server`、`client` 表示已在 `PATH` 中的命令，直接从当前目录运行时用 `./server`、`./client`，Windows PowerShell 用 `.\server.exe`、`.\client.exe`。 [从源码编译](build.md)
- **Docker 镜像**在 Linux 使用宿主机网络 Compose 模板。服务端在 `.env` 配置专用 MySQL 库，准备证书和备份工作目录。客户端在 `.env` 配置连接参数，准备证书和身份目录。确保容器 UID `10001` 具有所需读写权限。 [Compose 部署](../../deploy/README.md#docker-compose-启动) · [构建两端镜像](../../deploy/README.md#从源码部署)

从同一源码提交构建服务端和客户端，使用本页对应的部署模板。 [从源码编译](build.md)

服务端的 SQLite 数据库默认位于 `data/state.db`，Docker 中位于 `/app/data/state.db`。MySQL 和 PostgreSQL 直接保存服务端运行状态。客户端仍在本机 `data/` 保存身份。 [数据和日志目录](reference.md#数据和日志目录)

全新安装时，为网关准备专用空数据库或空 SQLite 数据目录。每个客户端使用空身份目录和新的登记密钥。

## 生成根 CA

在服务端部署目录使用 OpenSSL 3.5 或更高版本生成 `cert/root.pem` 和 `cert/root.key`。已有这两个文件时直接使用，避免覆盖原有根证书和私钥。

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

`root.key` 是未加密的根私钥。仅允许服务端运行账号读取，在 Linux 上设为 `0600`，另行加密备份并离线保管。使用根证书领证的客户端只需收到公开证书 `root.pem`，严禁向客户端分发 `root.key` 或挂载服务端的证书目录。 [ML-DSA 的 X.509 编码](https://www.rfc-editor.org/rfc/rfc9881.html)

## 首次启动服务端

必须设置客户端实际连接的网关域名或 IP。可通过 `--host`、`TUNNEL_HOST` 或配置文件中的 `host` 设置。服务端缺少此值时拒绝启动，网关证书的 SAN 使用这个值。Compose 模板要求填写 `TUNNEL_HOST`。 [服务端配置](reference.md#服务端配置) · [服务端配置模板](../../deploy/server.yml)

使用 MySQL 或 PostgreSQL 时，创建专用空数据库并为服务账号授予建表权限。首次启动会建立完整的当前结构。服务端发现不支持的旧格式会拒绝启动。

系统内置两个角色，管理员（`admin`）和用户（`user`）。空库安装只创建管理员账号 `admin`。首次启动前，通过环境变量 `TUNNEL_INIT_ADMIN_PASSWORD` 或命令行参数 `--admin-password` 设置 12–256 字节的初始密码。初始化成功后即可移除该设置，后续启动从数据库读取已保存的密码哈希。 [服务端配置](reference.md#服务端配置)

服务端首次启动时用根证书和私钥自动签发 Tunnel CA，将签发材料写入数据库。后续启动从数据库加载签发材料。网关证书默认每 6 小时轮换一次。

原生部署在上述工作目录执行 `server --config ./server.yml run`。Compose 将 `./cert` 只读挂载到 `/app/cert`，需让容器用户 `10001` 能进入目录并读取两个文件。镜像内置启动命令。 [Compose 服务端与权限设置](../../deploy/README.md#服务端)

根证书与私钥放在同一目录且文件名保持默认时，只需设置 `TUNNEL_CERT_PATH=/srv/ca` 或 `--tunnel-cert-path /srv/ca`。若要分别指定文件，以下两行任选其一。参数值为服务端可读的文件路径，不能与目录选项混用。 [证书路径](reference.md#服务端配置)

```sh
ROOT_CA_PEM_PATH=/srv/ca/root.pem ROOT_CA_KEY_PATH=/srv/keys/root.key server run
server run --root-ca-pem-path /srv/ca/root.pem --root-ca-key-path /srv/keys/root.key
```

在可信网络使用 `http://服务器地址:9650/`，对外通过前置 Nginx 的 HTTPS 入口访问。用 `admin` 和初始密码登录。后续启动沿用原数据库和启动配置。 [HTTPS 入口配置](../../deploy/README.md#https-管理入口) · [证书轮换](operations.md#证书轮换)

需要开放普通用户登录时，在「系统 → 账号与权限」创建用户，并配置和启用 `user` 角色。该角色默认禁用，初始授权为空。 [账号与权限](reference.md#管理-api)

系统管理员在「系统 → 系统设置 → 备份」配置 OSS 后，可以创建首份备份。默认每天北京时间 00:00 在线备份，归档在 OSS 保留 7 天。覆盖恢复期间会中断控制台和客户端连接。 [备份与恢复](operations.md#备份与恢复)

## 添加并启动客户端

在「客户端 → 列表」中为每个程序实例创建一条记录。同机运行两个客户端时，分别登记，名称由用户指定。原生客户端始终可选。FRP 和中微子穿透客户端在管理员开启相应协议后出现在添加表单中。新建后，在该客户端详情的「配置与证书」预览或复制配置、下载单个文件或部署包。 [FRP 客户端](frp.md) · [中微子穿透客户端](neutrino.md)

原生客户端通过网关的直连 HTTP/3 领证和获取传输口令。该入口使用 ML-DSA-87 服务端证书、`MLKEM1024` 密钥交换和 `TLS_AES_256_GCM_SHA384` 套件。放行网关的 `9650/UDP`，并设置 `web_endpoint`，例如 `https://api.tunnel.example.com:9650`。 [入口配置](../../deploy/README.md#https-管理入口) · [ML-KEM 标准](https://csrc.nist.gov/pubs/fips/203/final)

1. 在管理台「客户端 → 列表」点击「添加客户端」，选择原生客户端并填写名称。通过「客户端密钥」复制登记密钥。
2. 通过受信渠道将公开的部署根证书 `root.pem` 放入客户端的 `cert/`，在 `client.yml` 中设置 `root: cert/root.pem`。采用此方式时，从配置中移除 `certificate`、`certificate_key` 和 `tunnel_ca`。使用 Compose 模板时，在客户端 `environment` 中增加 `TUNNEL_CLIENT_ROOT: /app/cert/root.pem`。
3. 在 `client.yml` 设置控制入口 `endpoint`、HTTP/3 领证入口 `web_endpoint` 和登记密钥 `client_key`，或通过 `TUNNEL_CLIENT_KEY` 提供密钥。运行 `client --config ./client.yml run`。
4. 客户端用预置的根证书验证网关，在本机生成 ML-DSA-87 私钥和 CSR，并通过直连 HTTP/3 领取证书和传输口令。随后通过 `9651/TCP` 建立双向 TLS 控制连接。在管理台确认客户端上线。 [配置参考](reference.md#客户端配置)

也可在客户端详情的「证书」页下载预签发的证书 ZIP，将 `client.pem`、`client.key` 和 `tunnel-ca.pem` 解压到 `cert/`，并通过三个 PEM 配置项部署。证书从签发起最长有效 24 小时。Linux 将 `client.key` 设为 `0600`，容器内由 UID `10001` 读取。MQTT 接入使用这套 PEM 部署方式。 [容器部署](../../deploy/README.md#客户端)

客户端证书默认每 6 小时轮换，客户端在线后执行。用户保存过的轮换策略按所设的到期提前量执行。

KCP 中继默认使用控制地址的主机和 `9654/UDP`。跨主机部署时，放行到服务端的 `9654/UDP`。 [工作中继设置](reference.md#客户端配置)

创建原生 TCP 或 UDP 映射前，先在「资源 → 端口资源」登记外部端口。可登记完整的 `1–65535` 端口空间，同一业务端口号可分别用于 TCP 和 UDP。映射启用时仍需满足操作系统端口绑定和权限条件。[原生端口映射示例](examples.md#通过-tcp-端口访问内网-ssh)

在「穿透映射 → 路由穿透」从端口池选择已授权的 TCP 端口。「业务路由」中的 HTTPS 透传和 TCPMUX 可以与 Web 反向代理、WS 和 WSS 共用同一个端口。网关根据启用的路由动态监听。 [端口复用示例](examples.md#在同一端口接入多种协议) · [TCPMUX 示例](examples.md#用-tcpmux-共享-tcp-入口)
