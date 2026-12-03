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

1. 在启动环境中设置 `TUNNEL_HOST` 为客户端使用的网关域名。默认使用 MySQL，连接串通过 `TUNNEL_DATABASE_URL` 提供。选择 PostgreSQL 或 SQLite 时将 `TUNNEL_DATABASE` 设为 `postgres` 或 `sqlite`。使用 MySQL 或 PostgreSQL 时，创建专用数据库并授予其账号建表和数据写入权限。
2. 在部署目录创建 `cert/`、`data/` 和 `logs/`。使用 OpenSSL 3 生成 `cert/root.pem` 和 `cert/root.key`。使用自定义文件名时，在 `ROOT_CA_PEM_PATH` 和 `ROOT_CA_KEY_PATH` 中填写容器内路径，例如 `/app/cert/company.pem` 和 `/app/cert/company.key`。将根私钥的属主设为容器用户 UID `10001`，权限设为 `0600`。确保 UID/GID `10001:10001` 可读取根证书，并可写入数据和日志目录。首次启动时服务端自动生成 Tunnel CA 证书和私钥，保存在 `data/secrets/managed/`。保留根证书和根私钥供轮换使用。 [生成根 CA](../docs/zh-cn/setup.md#生成根-ca)
3. 将 `TUNNEL_ADMIN_TRUSTED_PROXIES` 设为 Tunnel 实际看到的 Nginx 连接源 IP 或 CIDR。首次启动导出 12–256 字节的 `TUNNEL_INIT_ADMIN_PASSWORD`，再执行 `docker compose up -d --pull never server`。初始化完成后可移除临时密码变量。为 Nginx 设置管理台域名和 HTTPS 证书，让容器内的 `proxy-ip` 指向 Tunnel 主机。通过 HTTPS 登录，并将 `9650/TCP` 的访问范围限制在反代或受信网络。 [Nginx 配置](nginx-console.conf)

默认服务端监听如下。Nginx 的公开 HTTPS 入口使用 `443/TCP` 和 `443/UDP`，支持 HTTP/1.1、HTTP/2 和 HTTP/3。选择带 HTTP/3 模块的 Nginx，并允许公网 UDP 443 到达 Nginx。

| Tunnel 监听 | 用途 |
| --- | --- |
| `9650/TCP`、`9650/UDP` | 管理台、管理 API 和设备领证。TCP 提供 HTTP/1.1 和明文 HTTP/2，并作为 Nginx 上游。UDP 在部署网络内直接提供 HTTP/3。 |
| `9651/TCP` | 业务控制协议（MessagePack）。双向 TLS 控制连接，校验设备证书和通信口令。 |
| `9652/TCP`、`9652/UDP` | 工作中继协议（MessagePack）。TCP 承载 TCP/TLS、WS 内层 TLS 和 WSS，UDP 承载 QUIC。工作连接需要设备证书、通信口令和工作票据。 |
| `9653/TCP`、`9653/UDP` | 访问者协议（MessagePack）。TCP 承载 WSS 和 TCP/TLS，UDP 承载 QUIC 和 XTCP 探测。业务连接按设备证书、通信口令和映射授权校验。 |

业务控制、工作中继和访问者连接使用三套独立的 v1 协议，结构化消息统一使用 MessagePack。原始业务负载按字节流或数据报转发。`9650` 的管理台、管理 API 和 HTTPS 领证继续使用 HTTP，管理 API 与领证接口使用 JSON。服务端与所有客户端须使用同一源码版本同步升级。 [协议协商标识](../docs/zh-cn/reference.md#二进制隧道协议)

直连 `9650/UDP` 时，通过网关域名访问并信任 `cert/root.pem` 中的部署根证书。管理认证沿用 HTTP 凭据或会话。公网浏览器通过 `443/TCP` 或 `443/UDP` 接入 Nginx，并校验站点证书。

Nginx 将 `/_xigexb/device-key` 请求转发到 `9650/TCP`。客户端使用密钥和证书包中的身份获取传输口令及当前 Tunnel CA 证书。XTCP 在可达时使用对等 QUIC 直连，超时后从 `9653` 经网关转到 `9652` 上的工作中继。探测默认公布网关域名解析到的同地址族 IP 和访问者端口。如果外部 UDP 映射使用不同地址或端口，在 `p2p_advertise` 填写客户端可达的外部地址。

在「资源 → 端口资源」登记 `1–65535` 范围内的业务端口后，才能创建原生 TCP 或 UDP 映射。TCP 和 UDP 可分别使用同一业务端口号，网关在各映射启用并生效后按需监听。服务端自身的监听端口号保留给服务端。端口池和端口组初始为空。

升级已有实例时先停止服务端，保留数据库和对应的 `data/`。若原安全材料位于 `data/` 的顶层，以服务账号创建权限为 `0700` 的 `data/secrets/`，再把现有的 `managed`、`device-key.secret`、`gateway`、`acme` 和 `rotation-stages` 原样移入，保留属主和权限。若旧客户端使用 `device/` 作为容器数据挂载，将同一目录改挂载到 `/app/data`，以保留身份。

### 客户端

在启动环境中设置 `TUNNEL_CLIENT_ENDPOINT=tls://api.tunnel.example.com:9651`、`TUNNEL_CLIENT_KEY_ENDPOINT=https://tunnel.example.com` 和管理台签发的 `TUNNEL_CLIENT_KEY`。把两个域名改为真实控制域名和 Nginx HTTPS 域名。提供服务的客户端可设置 `TUNNEL_CLIENT_RELAY_ENDPOINT=wss://api.tunnel.example.com:9652`，并通过逗号分隔的 `TUNNEL_CLIENT_RELAY_ENDPOINTS` 声明额外协议，例如 `tls://api.tunnel.example.com:9652,ws://api.tunnel.example.com:9652,quic://api.tunnel.example.com:9652`。将管理台下载的证书包保存为 `cert/client-certificate.json`。Compose 将 `./cert` 只读挂载到 `/app/cert`。证书包文件的属主设为容器用户 UID `10001`，权限设为 `0600`，并让容器用户可写入 `data/` 和 `logs/`。使用自定义文件名时，将 `TUNNEL_CLIENT_CERTIFICATE` 指向容器内的路径，例如 `/app/cert/site-a.json`。Nginx 的 HTTPS 站点使用私有 CA 时，通过 `TUNNEL_CLIENT_WEB_CA` 指定该站点 CA 证书的容器内路径。

使用 `root` 配置的既有客户端升级时，保留原身份目录和根证书，并把原启动配置只读挂载到 `/app/app.yml`。保留其容器内原路径。

执行 `docker compose up -d --pull never client`。容器以镜像内置的启动命令读取 `/app/app.yml`。使用 `docker compose exec -T client /app/xtc status --config /app/app.yml` 查看连接状态。 [添加并启动客户端](../docs/zh-cn/setup.md#添加并启动客户端)

## Docker 启动

使用相同的服务端和客户端目录并准备挂载文件。下列命令使用本页构建的两个本地镜像。启动服务端前在当前 shell 中导出上一节所述的 `TUNNEL_HOST`、`TUNNEL_DATABASE_URL` 和 `TUNNEL_ADMIN_TRUSTED_PROXIES`，首次启动还需导出 `TUNNEL_INIT_ADMIN_PASSWORD`。

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_HOST -e TUNNEL_DATABASE -e TUNNEL_DATABASE_URL \
  -e TUNNEL_ADMIN_TRUSTED_PROXIES -e TUNNEL_P2P_ADVERTISE -e TUNNEL_INIT_ADMIN_PASSWORD \
  -e ROOT_CA_PEM_PATH -e ROOT_CA_KEY_PATH \
  -v "$PWD/cert:/app/cert:ro" \
  -v "$PWD/data:/app/data" -v "$PWD/logs:/app/logs" \
  tunnel-local/server:dev
```

在运行下方客户端命令的 shell 中导出 `TUNNEL_CLIENT_ENDPOINT`、`TUNNEL_CLIENT_KEY_ENDPOINT`、`TUNNEL_CLIENT_KEY` 以及部署需要的可选中继环境变量。证书包使用自定义路径时也导出 `TUNNEL_CLIENT_CERTIFICATE`。

```sh
docker run -d --restart always --name tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_CLIENT_ENDPOINT -e TUNNEL_CLIENT_KEY_ENDPOINT -e TUNNEL_CLIENT_KEY \
  -e TUNNEL_CLIENT_CERTIFICATE -e TUNNEL_CLIENT_WEB_CA \
  -e TUNNEL_CLIENT_RELAY_ENDPOINT -e TUNNEL_CLIENT_RELAY_ENDPOINTS \
  -v "$PWD/cert:/app/cert:ro" -v "$PWD/data:/app/data" -v "$PWD/logs:/app/logs" \
  tunnel-local/client:dev
```

## 原生启动

使用同一源码构建出的两端二进制及管理台资源。服务端首次启动前设置 `TUNNEL_INIT_ADMIN_PASSWORD` 或 `admin_password_file`，再通过 Nginx HTTPS 域名打开管理台，添加客户端并下载证书包。Windows 使用 `.\server.exe` 或 `.\client.exe`。 [服务端模板](server.yml) · [客户端模板](client.yml)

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
