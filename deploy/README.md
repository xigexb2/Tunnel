# 部署 Tunnel

[English](README.en.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases)

从同一源码版本构建服务端、客户端和管理台，并使用同版本部署文件。 [从源码部署](#从源码部署)

## Docker Compose 启动

在 Linux 服务端和各客户端分别建部署目录，复制各自的 Compose 文件。两端镜像均内置 `/app/app.yml`。将 `image` 改为已构建或已加载的同版本镜像标签。绑定挂载使用相对路径，容器以 `10001:10001` 运行，重启策略为 `always`。 [服务端文件](server/) · [客户端文件](client/)

两个角色在 Compose 的服务定义中使用逐行列表设置容器权限。

```yaml
cap_drop:
  - ALL
security_opt:
  - "no-new-privileges:true"
```

### 服务端

此示例使用 `network_mode: host`。使用桥接网络时，由部署方通过 Docker 的 `ports` 映射所需的 TCP 和 UDP 端口。保留原数据库、数据卷和客户端身份目录后，按新端口配置升级服务器和客户端。

1. Compose 模板要求设置 `TUNNEL_HOST`。填写客户端实际连接的网关域名或 IP，网关证书的 SAN 使用这个值。程序也可通过 `--host` 或配置文件中的 `host` 读取该值，缺少时拒绝启动。默认使用 MySQL，连接串由 `TUNNEL_DATABASE_URL` 提供。选择 PostgreSQL 或 SQLite 时将 `TUNNEL_DATABASE` 设为 `postgres` 或 `sqlite`。使用 MySQL 或 PostgreSQL 时，创建专用数据库并授予其账号建表和数据写入权限。
2. 在部署目录创建 `cert/`、`data/` 和 `logs/`。使用 OpenSSL 3 生成 `cert/root.pem` 和 `cert/root.key`。使用自定义文件名时，在 `ROOT_CA_PEM_PATH` 和 `ROOT_CA_KEY_PATH` 中填写容器内路径，例如 `/app/cert/company.pem` 和 `/app/cert/company.key`。将根私钥的属主设为容器用户 UID `10001`，权限设为 `0600`。确保 UID/GID `10001:10001` 可读取根证书，并可写入数据和日志目录。首次启动时服务端自动生成 Tunnel CA 证书和私钥，保存在 `data/secrets/managed/`。保留根证书和根私钥供轮换使用。 [生成根 CA](../docs/zh-cn/setup.md#生成根-ca)
3. 首次启动导出 12–256 字节的 `TUNNEL_INIT_ADMIN_PASSWORD`，再执行 `docker compose up -d --pull never server`。初始化后可移除临时密码。为 Nginx 设置管理台域名和 HTTPS 证书，把 `proxy-ip` 改为 Tunnel 主机。Nginx 终止 TLS 并转发至 `9650/TCP`。管理台记录连接对端地址。 [Nginx 配置](nginx-console.conf)

默认服务端监听如下。Nginx 的公开 HTTPS 入口使用 `443/TCP` 和 `443/UDP`，支持 HTTP/1.1、HTTP/2 和 HTTP/3。选择带 HTTP/3 模块的 Nginx，并允许公网 UDP 443 到达 Nginx。

| Tunnel 监听 | 用途 |
| --- | --- |
| `9650/TCP`、`9650/UDP` | 管理台、管理 API 和设备领证。TCP 提供 HTTP/1.1 和明文 HTTP/2，并作为 Nginx 上游。UDP 在部署网络内直接提供 HTTP/3。 |
| `9651/TCP` | 业务控制协议（MessagePack）。双向 TLS 控制连接，校验设备证书和通信口令。 |
| `9652/TCP`、`9652/UDP` | 工作中继协议（MessagePack）。TCP 承载 TCP/TLS、WS 内层 TLS 和 WSS，UDP 承载 QUIC。工作连接需要设备证书、通信口令和工作票据。 |
| `9653/TCP`、`9653/UDP` | 访问者协议（MessagePack）。TCP 承载 WSS 和 TCP/TLS，UDP 承载 QUIC 和 XTCP 探测。业务连接按设备证书、通信口令和映射授权校验。 |
| `9654/UDP` | KCP 工作中继，默认监听 `0.0.0.0:9654`。跨主机使用时放行 UDP。 |

业务控制、工作中继和访问者连接使用三套独立的 v1 协议，结构化消息统一使用 MessagePack。原始业务负载按字节流或数据报转发。`9650` 的管理台、管理 API 和 HTTPS 领证继续使用 HTTP，管理 API 与领证接口使用 JSON。服务端与所有客户端须使用同一源码版本同步升级。 [协议协商标识](../docs/zh-cn/reference.md#二进制隧道协议)

直连 `9650/UDP` 时，通过网关域名访问并信任 `cert/root.pem` 中的部署根证书。管理认证沿用 HTTP 凭据或会话。公网浏览器通过 `443/TCP` 或 `443/UDP` 接入 Nginx，并校验站点证书。

业务域名使用从端口池选择的 Web 反向代理端口。同一端口可按域名与路径分流多个网页、API 和 WebSocket 服务。使用 Nginx 时，将业务站点转发到所选业务端口，将管理站点转发到 `9650/TCP`。 [业务配置示例](../docs/zh-cn/examples.md#用-web-反向代理发布内网应用)

Nginx 将 `/_xigexb/device-key` 请求转发到 `9650/TCP`。客户端使用密钥和解压后的 PEM 文件获取传输口令及当前 Tunnel CA 证书。XTCP 在可达时使用对等 QUIC 直连，超时后从 `9653` 经网关转到提供端所用的工作中继。探测默认公布网关域名解析到的同地址族 IP 和访问者端口。如果外部 UDP 映射使用不同地址或端口，在 `p2p_advertise` 填写客户端可达的外部地址。

在「资源 → 端口资源」登记 `1–65535` 范围内的业务端口后，才能创建原生 TCP 或 UDP 映射。TCP 和 UDP 可分别使用同一业务端口号，网关在各映射启用并生效后按需监听。服务端自身的监听端口号保留给服务端。端口池和端口组初始为空。

备份或迁移时，停止服务端，复制 `data/` 和对应数据库。SQLite 数据库随 `data/` 复制，MySQL 或 PostgreSQL 使用数据库备份。根 CA 放在 `cert/` 或自定义位置时，另外保留原根证书和私钥。恢复后设置服务账号所需的属主与权限，再启动服务。迁移客户端时保留身份目录、密钥和连接配置。

### 客户端

设置控制地址 `TUNNEL_CLIENT_ENDPOINT`，主机部分须与服务端配置的网关域名或 IP 一致。用 `TUNNEL_CLIENT_KEY_ENDPOINT` 设置服务器 Web HTTPS 地址，用 `TUNNEL_CLIENT_KEY` 设置管理台显示的客户端密钥。也可在 `app.yml` 填写 `endpoint`、`client_key_endpoint`、`client_key`，再启用 Compose 中的 `./app.yml:/app/app.yml:ro` 挂载。

客户端默认通过控制地址的主机连接 `9654/UDP` KCP 中继。可用 `relay_endpoint`、`relay_endpoints` 或对应的 `TUNNEL_CLIENT_RELAY_ENDPOINT`、`TUNNEL_CLIENT_RELAY_ENDPOINTS` 配置其他中继。指定主中继后，客户端用该主机补充默认 KCP 地址。显式 KCP 地址优先于自动地址。

将管理台下载的 ZIP 解压到 `cert/`，得到 `client.pem`、`client.key` 和 `tunnel-ca.pem`。Compose 将 `./cert` 只读挂载到 `/app/cert`，镜像从该目录读取三份 PEM 文件。将 `client.key` 的属主设为 UID `10001`、权限设为 `0600`，并确保容器用户能读取其他证书和写入 `data/`、`logs/`。私有 Web CA 通过 `TUNNEL_CLIENT_WEB_CA` 指定容器内证书路径。

文件位置不同时，可在 `app.yml` 设置 `certificate`、`certificate_key` 和 `tunnel_ca`，或使用 `TUNNEL_CLIENT_CERTIFICATE`、`TUNNEL_CLIENT_CERTIFICATE_KEY` 和 `TUNNEL_CLIENT_TUNNEL_CA`。使用容器内的路径。

使用 `root` 配置的既有客户端升级时，保留原身份目录和根证书，并把原启动配置只读挂载到 `/app/app.yml`。保留其容器内原路径。

执行 `docker compose up -d --pull never client`。容器以镜像内置的启动命令读取 `/app/app.yml`。使用 `docker compose exec -T client /app/xtc status --config /app/app.yml` 查看连接状态。 [添加并启动客户端](../docs/zh-cn/setup.md#添加并启动客户端)

## Docker 启动

使用相同的服务端和客户端目录并准备挂载文件。下列命令使用本页构建的两个本地镜像。启动服务端前在当前 shell 中导出上一节所述的 `TUNNEL_HOST` 和 `TUNNEL_DATABASE_URL`，首次启动还需导出 `TUNNEL_INIT_ADMIN_PASSWORD`。

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_HOST -e TUNNEL_DATABASE -e TUNNEL_DATABASE_URL \
  -e TUNNEL_P2P_ADVERTISE -e TUNNEL_INIT_ADMIN_PASSWORD \
  -e ROOT_CA_PEM_PATH -e ROOT_CA_KEY_PATH \
  -v "$PWD/cert:/app/cert:ro" \
  -v "$PWD/data:/app/data" -v "$PWD/logs:/app/logs" \
  tunnel-local/server:dev
```

在运行下方客户端命令的 shell 中导出 `TUNNEL_CLIENT_ENDPOINT`、`TUNNEL_CLIENT_KEY_ENDPOINT`、`TUNNEL_CLIENT_KEY` 以及部署需要的可选中继环境变量。

```sh
docker run -d --restart always --name tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_CLIENT_ENDPOINT -e TUNNEL_CLIENT_KEY_ENDPOINT -e TUNNEL_CLIENT_KEY \
  -e TUNNEL_CLIENT_CERTIFICATE -e TUNNEL_CLIENT_CERTIFICATE_KEY -e TUNNEL_CLIENT_TUNNEL_CA \
  -e TUNNEL_CLIENT_WEB_CA \
  -e TUNNEL_CLIENT_RELAY_ENDPOINT -e TUNNEL_CLIENT_RELAY_ENDPOINTS \
  -v "$PWD/cert:/app/cert:ro" -v "$PWD/data:/app/data" -v "$PWD/logs:/app/logs" \
  tunnel-local/client:dev
```

## 原生启动

使用同一源码构建出的两端二进制及管理台资源。启动服务端前，设置 `host`、`TUNNEL_HOST` 或 `--host`，填写客户端实际连接的网关域名或 IP。首次启动还需设置 `admin_password`，也可使用 `--admin-password`、`TUNNEL_INIT_ADMIN_PASSWORD` 或 `admin_password_file`。通过 Nginx HTTPS 域名打开管理台，添加客户端并下载证书 ZIP。Windows 使用 `.\server.exe` 或 `.\client.exe`。 [服务端模板](server.yml) · [客户端模板](client.yml)

```sh
./server --config ./server.yml run
./client --config ./client.yml run
```

## 从源码部署

在同一源码检出目录的仓库根目录构建两端镜像，然后把对应镜像标签分别填入服务端和客户端 Compose 文件。

```sh
docker build -f deploy/Dockerfile --target server -t tunnel-local/server:dev .
docker build -f deploy/Dockerfile --target client -t tunnel-local/client:dev .
```

使用已编译的 `client` 二进制和 `deploy/Dockerfile.runtime` 打包时，将 `deploy/client/app.yml` 一同放入构建上下文，保留其相对路径。打包服务端时同样保留 `deploy/server/app.yml`。镜像使用对应角色的模板作为 `/app/app.yml`。

如果在其他主机构建，可用 `docker image save` 和 `docker image load` 传输镜像，并确保目标架构匹配。需要原生程序时，编译后按原生命令启动。 [构建说明](../docs/zh-cn/build.md)
