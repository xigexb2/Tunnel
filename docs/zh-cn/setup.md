# 安装与上手

[文档首页](README.md) · [English](../en/setup.md)

## 准备安装包或镜像

- **原生程序**选择与目标系统和架构匹配的 `server` 和 `client`。服务端二进制内置 Web 管理台。将配置模板复制到各自的部署目录。下文以 `server`、`client` 表示已在 `PATH` 中的命令，直接从当前目录运行时用 `./server`、`./client`，Windows PowerShell 用 `.\server.exe`、`.\client.exe`。 [从源码编译](build.md)
- **Docker 镜像**在 Linux 上使用对应的宿主机网络 Compose 文件。在文件内填写本地镜像标签，服务端还需在 `environment` 设置 `TUNNEL_DATABASE_URL`，连接已有的 MySQL。 [Compose 部署布局](../../deploy/README.md#docker-compose-启动) · [构建两端镜像](../../deploy/README.md#从源码部署)

公开发行的各端程序使用各自版本标签对应的配置。升级时先更新服务端，再分批更新同一应用大版本的客户端。 [公开发行列表](https://github.com/xigexb2/Tunnel/releases) · [发布兼容约定](reference.md#发布兼容约定)

两端默认在可执行文件旁创建 `data/` 和 `logs/`，容器默认使用 `/app/data` 和 `/app/logs`。自定义目录使用 `data_path`、`log_path`。 [数据和日志目录](reference.md#数据和日志目录)

## 生成根 CA

在新建的服务端部署目录运行以下 OpenSSL 3 命令，生成根证书 `cert/root.pem` 和根私钥 `cert/root.key`。

```sh
mkdir -p cert
openssl req -x509 -newkey ec -noenc -days 3650 \
  -pkeyopt ec_paramgen_curve:prime256v1 \
  -subj "/CN=Tunnel Root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout cert/root.key -out cert/root.pem
chmod 600 cert/root.key
```

已有根 CA 时可直接使用。根证书需允许签发 Tunnel CA，匹配的根私钥使用无密码的 PKCS #8 格式。文件名可以自定义。启动时用 `ROOT_CA_PEM_PATH` 指向根证书，用 `ROOT_CA_KEY_PATH` 指向根私钥。Docker 中填写容器内的路径，例如 `/app/cert/company.pem` 和 `/app/cert/company.key`。

## 首次启动服务端

必须设置客户端实际连接的网关域名或 IP。可通过 `--host`、`TUNNEL_HOST` 或配置文件中的 `host` 设置。服务端缺少此值时拒绝启动，网关证书的 SAN 使用这个值。Compose 模板要求填写 `TUNNEL_HOST`。 [服务端配置](reference.md#服务端配置) · [服务端配置模板](../../deploy/server.yml)

使用 MySQL 或 PostgreSQL 时，先创建专用数据库并配置有建表权限的账号。初始管理员密码为 12–256 字节，命令行、环境变量、配置文件依次优先。可使用 `--admin-password`、`TUNNEL_INIT_ADMIN_PASSWORD` 或 `admin_password`，也可指定密码文件。管理员初始化后可移除临时设置。 [密码设置](reference.md#服务端配置)

首次启动时，服务端用根 CA 自动生成 **Tunnel CA 证书**和私钥，保存到数据目录的 `secrets/managed/`，之后用 Tunnel CA 签发网关和客户端证书。保留根证书和根私钥供 Tunnel CA 轮换使用。服务端默认在 Tunnel CA 证书到期前 7 天用同一根 CA 生成新证书。网关证书默认每 6 小时轮换一次。

需要手动轮换时，使用管理员账号登录管理台，在「资源 → 证书轮换 → 网关与密钥」点击「轮换 Tunnel CA 证书」并确认。

直连客户端可将部署根 CA 的公开证书设为 `web_ca`，由客户端通过 HTTP/3 自动接收同一根 CA 下新签发的 Tunnel CA。若沿用默认的 Tunnel CA 信任，轮换时通过可信渠道分发新 Tunnel CA 的公开证书，替换已部署客户端的 `tunnel-ca.pem`，并保留本机数据目录、客户端证书和私钥。更换部署根 CA 时，先通过可信渠道在客户端安装由管理员核验的新信任证书。

原生部署执行 `server --config ./server.yml run`。构建或加载本地镜像后，在服务端部署目录执行 `docker compose up -d --pull never server`。

在浏览器打开 `http://服务器地址:9650/`，用 `admin` 和初始密码登录。后续启动需保留原数据库及数据目录。 [HTTPS 入口配置](../../deploy/README.md#https-管理入口)

## 添加并启动客户端

客户端通过网关的直连 HTTP/3 领证和获取传输口令。请放行管理 UDP 端口，默认为 `9650/UDP`，并用网关域名配置 `web_endpoint`，例如 `https://api.tunnel.example.com:9650`。 [HTTPS 入口配置](../../deploy/README.md#https-管理入口)

1. 在管理台「客户端 → 列表」点击「添加客户端」并填写名称。服务端会为这个客户端生成专属证书。在「连接客户端」窗口或客户端详情的「证书」页点击「下载客户端证书」。首次下载时输入当前账号密码，同一登录会话在验证后的 5 分钟内可直接下载。通过「客户端密钥」复制该客户端的密钥。
2. 将下载的 ZIP 解压到客户端部署目录的 `cert/`，得到 `client.pem`、`client.key` 和 `tunnel-ca.pem`。证书从签发起最长有效 24 小时，请在到期前启动客户端。Linux 将 `client.key` 的权限设为 `0600`，容器部署将属主设为 UID `10001` 并确保该用户可读取其余证书。
3. 原生部署在 `client.yml` 中设置 `endpoint`，主机部分须与服务端的网关域名或 IP 一致。用 `web_endpoint` 配置网关直连 HTTP/3 的 HTTPS 地址，将管理台的客户端密钥填入 `client_key`，并让 `certificate`、`certificate_key`、`tunnel_ca` 分别指向解压出的三个文件。执行 `client --config ./client.yml run`。Compose 部署设置 `TUNNEL_CLIENT_ENDPOINT`、`TUNNEL_CLIENT_WEB_ENDPOINT` 和 `TUNNEL_CLIENT_KEY`，再执行 `docker compose up -d --pull never client`。 [容器部署说明](../../deploy/README.md#客户端) · [配置参考](reference.md#客户端配置)
4. 首次启动时，客户端加载 PEM 文件，通过网关的直连 HTTP/3 证明持有客户端私钥并取得传输口令，再连接 `9651/TCP` 的双向 TLS 控制入口。在管理台确认客户端上线。

客户端证书默认每 6 小时轮换，客户端在线后执行。用户保存过的轮换策略按所设的到期提前量执行。升级或迁移时保留客户端的数据目录、密钥和连接配置。使用 `root` 的既有客户端可继续使用原根证书。 [客户端配置模板](../../deploy/client.yml) · [使用示例](examples.md)

KCP 中继默认使用控制地址的主机和 `9654/UDP`。跨主机部署时，放行到服务端的 `9654/UDP`。 [工作中继设置](reference.md#客户端配置)

创建原生 TCP 或 UDP 映射前，先在「资源 → 端口资源」登记外部端口。可登记的范围为 `1–65535`，服务端自身的监听端口除外。同一业务端口号可分别用于 TCP 和 UDP。 [原生端口映射示例](examples.md#通过-tcp-端口访问内网-ssh)

TCPMUX 在「穿透映射 → 路由穿透 → 业务路由」中配置。启用路由前，从端口池选择已授权的 TCP 端口。 [TCPMUX 示例](examples.md#用-tcpmux-共享-tcp-入口)
