# 部署 Tunnel

[English](README.en.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases)

服务端内置 Web 管理台。使用同一源码提交构建的两端程序或镜像及相应模板。 [从源码部署](#从源码部署)

## 数据和日志目录

服务端和客户端启动时默认在可执行文件旁创建 `data/` 和 `logs/`。容器默认使用 `/app/data` 和 `/app/logs`，Compose 示例把宿主目录 `./data` 和 `./logs` 分别挂载到这两个位置。

自定义目录时，命令行的 `--data-path`、`--log-path` 优先于环境变量 `TUNNEL_DATA_PATH`、`TUNNEL_LOG_PATH`，再到配置文件的 `data_path`、`log_path`。只设置数据目录时，日志写到该目录同级的 `logs/`。例如 `/srv/tunnel/state` 对应 `/srv/tunnel/logs`。程序会在有权限的位置创建缺失的目录。容器使用自定义路径时，一并调整相应的可写挂载。证书和配置文件继续按各自的配置路径读取。 [配置参考](../docs/zh-cn/reference.md#数据和日志目录)

## Docker Compose 启动

在 Linux 服务端和各客户端分别建部署目录，复制各自的 Compose 文件。两端镜像均内置 `/app/app.yml`。将模板中的 `RELEASE_TAG` 替换为同一版本的实际镜像标签。在各自的部署目录运行 `docker compose pull server` 或 `docker compose pull client`，也可加载已构建的对应镜像。绑定挂载使用相对路径，容器以 `10001:10001` 运行，重启策略为 `always`。 [服务端文件](server/) · [客户端文件](client/)

首次启动前，在各自部署目录准备 `cert/`、`data/` 和 `logs/`。模板要求挂载源目录已存在。用以下命令创建新的数据和日志目录，并将私有读写权限授予容器用户。

```sh
mkdir -p cert
sudo install -d -m 0700 -o 10001 -g 10001 data logs
```

两个角色在 Compose 的服务定义中使用逐行列表设置容器权限。

```yaml
cap_drop:
  - ALL
security_opt:
  - "no-new-privileges:true"
```

### 服务端

此示例使用 `network_mode: host`。使用桥接网络时，由部署方通过 Docker 的 `ports` 映射所需的 TCP 和 UDP 端口。

1. Compose 模板要求设置 `TUNNEL_HOST`。填写客户端实际连接的网关域名或 IP，网关证书的 SAN 使用这个值。程序也可通过 `--host` 或配置文件中的 `host` 读取该值，缺少时拒绝启动。默认使用 MySQL，连接串由 `TUNNEL_DATABASE_URL` 提供。选择 PostgreSQL 或 SQLite 时将 `TUNNEL_DATABASE` 设为 `postgres` 或 `sqlite`。使用 MySQL 或 PostgreSQL 时，创建专用空库并授予其账号建表和数据写入权限。首次启动直接建立完整的当前结构，遇到不支持的数据库格式会拒绝启动。
2. 在离线环境生成 ML-DSA-65 根 CA 并签发 Tunnel CA。将生成的 `root.pem`、`issuer.pem` 和 `issuer.key` 放到服务端部署目录的 `cert/`。将 `issuer.key` 的属主设为容器用户 UID `10001`，权限设为 `0600`。确保 UID/GID `10001:10001` 能读取这三个文件并写入 `data/`、`logs/`。首次启动通过 `TUNNEL_MANAGED_PKI_SEED` 导入材料，根私钥留在离线环境。 [生成根 CA](../docs/zh-cn/setup.md#生成根-ca)
3. 首次启动导出 12–256 字节的 `TUNNEL_INIT_ADMIN_PASSWORD`，再执行 `docker compose up -d --pull never server`。空库安装只创建 `admin`。在服务端本机打开 `http://127.0.0.1:9650/`，远程浏览器使用配置好的 Nginx HTTPS 地址。用 `admin` 和初始密码登录。初始化成功后可移除环境变量，后续启动使用数据库保存的密码哈希。

服务端默认监听下列端口。

| Tunnel 监听 | 用途 |
| --- | --- |
| `9650/TCP` | 管理台和管理 API，提供 HTTP/1.1 和明文 HTTP/2。 |
| `9650/UDP` | 客户端领证和传输口令领取，使用 PQC HTTP/3。 |
| `9651/TCP` | 业务控制协议（MessagePack）。双向 TLS 控制连接，校验设备证书和通信口令。 |
| `9652/TCP`、`9652/UDP` | 工作中继协议（MessagePack）。TCP 承载 TCP/TLS、WS 内层 TLS 和 WSS，UDP 承载 QUIC。工作连接需要设备证书、通信口令和工作票据。 |
| `9653/TCP`、`9653/UDP` | 访问者协议（MessagePack）。TCP 承载 WSS 和 TCP/TLS，UDP 承载 QUIC 和 XTCP 探测。业务连接按设备证书、通信口令和映射授权校验。 |
| `9654/UDP` | KCP 工作中继，默认监听 `0.0.0.0:9654`。跨主机使用时放行 UDP。 |

业务控制、工作中继和访问者连接使用三套独立的 v1 协议，结构化消息统一使用 MessagePack。原始业务负载按字节流或数据报转发。Tunnel 控制的 TLS 1.3 和 QUIC 入口采用 ML-DSA-65 证书和 `X25519MLKEM768` 密钥交换。管理 API 与设备领证接口使用 HTTP JSON。 [协议协商标识](../docs/zh-cn/reference.md#二进制隧道协议)

### HTTPS 管理入口

在同一台 Linux 主机上运行 Tunnel 和 Nginx。配置管理台域名和站点证书，监听 `443/TCP`，需要 HTTP/3 时再启用 `443/UDP`。运行目录准备就绪后，Tunnel 启动时自动创建 `/run/xigexb-tunnel/admin.sock`，Nginx 使用示例中的 `tunnel_admin` 上游接入。上游 `Host` 使用站点域名，`X-Forwarded-Proto` 设为 `https`，`X-Real-IP` 由 Nginx 用 `$remote_addr` 覆盖。通过此 HTTPS 入口登录时，Tunnel 自动设置安全 Cookie。 [Nginx 配置](nginx-console.conf)

使用 TCP 回源时，将 `tunnel_admin` 中的后端地址设为 Tunnel 的 `9650/TCP`。Tunnel 以实际 TCP 对端作为客户端 IP，使用明文 HTTP 的会话 Cookie 策略。使用上面的管理套接字配置可保留浏览器来源地址，并让 Tunnel 生成带 `Secure` 属性的 Cookie。

为原生部署创建 `/run/xigexb-tunnel`，属主为 Tunnel 服务用户，属组为 Nginx 工作进程可访问的专用共享组。目录权限使用 `2750`，使 Tunnel 创建的 `0660` 套接字继承目录组。使用 Compose 时，在部署目录创建同样权限的 `run/`，属主为容器使用的 UID `10001`。在 Tunnel 容器挂载 `./run:/run/xigexb-tunnel:rw`，在同机 Nginx 容器将同一宿主目录只读挂载到 `/run/xigexb-tunnel`。核对 Nginx 工作进程的有效组或附加组包含套接字所属组。 [服务端模板](server/docker-compose.yml) · [配置参考](../docs/zh-cn/reference.md#服务端配置)

管理浏览器直连 `9650/TCP` 时使用 HTTP。公网 HTTPS 由 Nginx 使用站点证书终止，例如 Let’s Encrypt 签发的证书。通过防火墙将管理 TCP 访问限定到本机、反代或受信管理网络，同时为设备开放所需的 UDP 端口。

设备领证使用网关的 PQC HTTP/3。将 `web_endpoint` 设为 `https://网关域名:9650`，并让客户端能访问对应 UDP 端口。省略端口时使用 `9650/UDP`。服务端的 `admin` 设置同时决定管理 TCP 和领证 UDP 的监听地址及端口，自定义时在客户端填写实际可达的 UDP 端口。客户端先验证服务端证书。首次根证书领证还需要登记密钥和 CSR 持钥证明。后续使用设备身份领取传输口令及适用的 Tunnel CA 证书。

业务域名使用从端口池选择的 Web 反向代理端口。同一端口可按域名与路径分流多个网页、API 和 WebSocket 服务。使用 Nginx 时，将业务站点转发到所选业务端口，将管理站点转发到管理套接字。 [业务配置示例](../docs/zh-cn/examples.md#用-web-反向代理发布内网应用)

TCPMUX 在管理台的「穿透映射 → 路由穿透 → 业务路由」中创建，从端口池选择监听端口。 [TCPMUX 示例](../docs/zh-cn/examples.md#用-tcpmux-共享-tcp-入口)

流量统计的待确认批次默认关闭磁盘持久化。需要时，在服务端 Compose 的 `environment` 中设置 `TUNNEL_FLOW_JOURNAL: "true"`。待确认批次保存在数据目录的 `flow-journal/`，使用默认挂载时在宿主机 `./data/flow-journal/` 下。 [服务端配置](../docs/zh-cn/reference.md#服务端配置)

XTCP 在可达时使用对等 QUIC 直连，超时后从 `9653` 经网关转到提供端所用的工作中继。探测地址按网关主机名解析。容器使用桥接网络时，向客户端开放与探测监听相同的 UDP 端口。

在「资源 → 端口资源」登记 `1–65535` 范围内的业务端口后，才能创建原生 TCP 或 UDP 映射。TCP 和 UDP 可分别使用同一业务端口号，网关在各映射启用并生效后按需监听。服务端自身的监听端口号保留给服务端。端口池和端口组初始为空。

单网关部署可在管理台「系统 → 系统设置 → 备份」创建并恢复服务端归档。使用停机文件备份时，停止服务端后复制数据目录和日志目录，SQLite 默认随数据目录复制，MySQL 或 PostgreSQL 使用数据库工具备份。离线备份根 CA 证书和根私钥。恢复后设置服务账号所需的属主与权限，再启动服务。客户端备份包含数据目录、登记密钥和连接配置。 [备份与恢复](../docs/zh-cn/reference.md#备份与恢复)

### 客户端

设置控制地址 `TUNNEL_CLIENT_ENDPOINT`，主机部分须与服务端配置的网关域名或 IP 一致。用 `TUNNEL_CLIENT_WEB_ENDPOINT` 设置网关直连 HTTP/3 的 HTTPS 地址，用 `TUNNEL_CLIENT_KEY` 设置管理台显示的客户端密钥。也可在 `app.yml` 填写 `endpoint`、`web_endpoint`、`client_key`，再启用 Compose 中的 `./app.yml:/app/app.yml:ro` 挂载。

通过根证书直接领证时，将通过受信渠道取得的公开根证书放到 `./cert/root.pem`，设置 `TUNNEL_CLIENT_ROOT=/app/cert/root.pem`。使用自定义 `app.yml` 时可设置 `root: /app/cert/root.pem`。客户端会在本机生成设备私钥。首次领证用于尚未上线的客户端。 [添加并启动客户端](../docs/zh-cn/setup.md#添加并启动客户端)

客户端默认通过控制地址的主机连接 `9654/UDP` KCP 中继。可用 `relay_endpoint`、`relay_endpoints` 或对应的 `TUNNEL_CLIENT_RELAY_ENDPOINT`、`TUNNEL_CLIENT_RELAY_ENDPOINTS` 配置其他中继。指定主中继后，客户端用该主机补充默认 KCP 地址。显式 KCP 地址优先于自动地址。

使用预签发证书时，将管理台下载的 ZIP 解压到 `cert/`，得到 `client.pem`、`client.key` 和 `tunnel-ca.pem`。Compose 将 `./cert` 只读挂载到 `/app/cert`，镜像从该目录读取三份 PEM 文件。将 `client.key` 的属主设为 UID `10001`、权限设为 `0600`，并确保容器用户能读取其他证书和写入 `data/`、`logs/`。首次使用 ZIP 中的 `tunnel-ca.pem` 验证网关证书。将部署根 CA 的公开证书放入客户端的 `cert/`，并将 `TUNNEL_CLIENT_WEB_CA` 设为容器内的 PEM 路径，可让客户端自动接收同一根 CA 下新签发的 Tunnel CA。沿用默认信任时，轮换后更新客户端的 `tunnel-ca.pem`。MQTT 接入使用其专用部署包中的 PEM 和 Broker 配置。 [Tunnel CA 轮换](../docs/zh-cn/setup.md#首次启动服务端)

文件位置不同时，可在 `app.yml` 设置 `certificate`、`certificate_key` 和 `tunnel_ca`，或使用 `TUNNEL_CLIENT_CERTIFICATE`、`TUNNEL_CLIENT_CERTIFICATE_KEY` 和 `TUNNEL_CLIENT_TUNNEL_CA`。使用容器内的路径。

执行 `docker compose up -d --pull never client`。容器以镜像内置的启动命令读取 `/app/app.yml`。使用 `docker compose exec -T client /app/xtc status --config /app/app.yml` 查看连接状态。 [添加并启动客户端](../docs/zh-cn/setup.md#添加并启动客户端)

### 重新部署与验收

1. 在现有部署目录记录当前镜像和配置，备份数据库、数据目录、日志及证书。保留挂载路径、服务端密钥和客户端身份。完整数据卷备份也应保留 `.tunnel-backups` 中的索引与密钥。 [备份与恢复](../docs/zh-cn/reference.md#备份与恢复)
2. 准备与目标主机架构匹配的镜像，在各自的部署目录运行 `docker compose config --quiet`。待计划中的备份或恢复完成后，先部署服务端，再部署客户端。使用对应角色的 `docker compose up -d --pull never` 命令应用镜像和配置，服务重建期间连接会中断。
3. 在服务端主机请求 `http://127.0.0.1:9650/api/v1/openapi.json`，确认管理监听响应。使用 Nginx 时，检查配置并通过上线域名访问同一路径，再登录控制台核对设备与映射。控制台和客户端状态应一致，客户端命令返回的 `phase` 为 `online`。最后通过一条已启用的映射核对实际业务转发。

配置了独立指标监听时，可在该监听上用 `/healthz` 检查服务状态，用 `/readyz` 检查数据库可达性与网关租约。维护或切换期间，监听可能暂时关闭。 [监控端点](../docs/zh-cn/reference.md#运行状态与指标)

## Docker 启动

使用相同的服务端和客户端目录并准备挂载文件。下列命令使用本页构建的两个本地镜像。启动服务端前在当前 shell 中导出上一节所述的 `TUNNEL_HOST` 和 `TUNNEL_DATABASE_URL`，首次启动还需导出 `TUNNEL_INIT_ADMIN_PASSWORD`。

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_HOST -e TUNNEL_DATABASE -e TUNNEL_DATABASE_URL \
  -e TUNNEL_DATA_PATH -e TUNNEL_LOG_PATH \
  -e TUNNEL_FLOW_JOURNAL \
  -e TUNNEL_INIT_ADMIN_PASSWORD \
  -e TUNNEL_MANAGED_PKI_SEED=/app/cert \
  --mount "type=bind,src=$PWD/cert,dst=/app/cert,readonly" \
  --mount "type=bind,src=$PWD/data,dst=/app/data" \
  --mount "type=bind,src=$PWD/logs,dst=/app/logs" \
  tunnel-local/server:dev
```

导出 `TUNNEL_CLIENT_ENDPOINT`、`TUNNEL_CLIENT_WEB_ENDPOINT` 和 `TUNNEL_CLIENT_KEY`。使用根证书领证时，将公开根证书放在 `cert/root.pem`，设置 `TUNNEL_CLIENT_ROOT=/app/cert/root.pem`。使用预签发证书 ZIP 时，按包内三份 PEM 部署。

```sh
docker run -d --restart always --name tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_CLIENT_ENDPOINT -e TUNNEL_CLIENT_WEB_ENDPOINT -e TUNNEL_CLIENT_KEY \
  -e TUNNEL_DATA_PATH -e TUNNEL_LOG_PATH \
  -e TUNNEL_CLIENT_CERTIFICATE -e TUNNEL_CLIENT_CERTIFICATE_KEY -e TUNNEL_CLIENT_TUNNEL_CA \
  -e TUNNEL_CLIENT_ROOT -e TUNNEL_CLIENT_WEB_CA \
  -e TUNNEL_CLIENT_RELAY_ENDPOINT -e TUNNEL_CLIENT_RELAY_ENDPOINTS \
  --mount "type=bind,src=$PWD/cert,dst=/app/cert,readonly" \
  --mount "type=bind,src=$PWD/data,dst=/app/data" \
  --mount "type=bind,src=$PWD/logs,dst=/app/logs" \
  tunnel-local/client:dev
```

## 原生启动

启动服务端前，设置 `host`、`TUNNEL_HOST` 或 `--host`，填写客户端实际连接的网关域名或 IP。空库安装需要为 `admin` 提供初始密码，可使用 `admin_password`、`--admin-password`、`TUNNEL_INIT_ADMIN_PASSWORD` 或 `admin_password_file`。后续启动使用数据库保存的密码哈希。在本机使用 `http://127.0.0.1:9650/`，远程使用管理站点的 HTTPS 地址。登录后添加客户端并获取登记密钥。客户端可用可信的公开根证书直连领证，也可下载预签发证书 ZIP。Windows 使用 `.\server.exe` 或 `.\client.exe`。 [服务端模板](server.yml) · [客户端模板](client.yml)

```sh
./server --config ./server.yml run --managed-pki-seed ./pki
./client --config ./client.yml run
```

需要持久化待确认的流量统计时，在服务端配置中设置 `flow_journal: true`，或执行 `./server --config ./server.yml run --flow-journal`。

## 从源码部署

在同一源码检出目录的仓库根目录构建两端镜像，然后把对应镜像标签分别填入服务端和客户端 Compose 文件。

```sh
docker build -f deploy/Dockerfile --target server -t tunnel-local/server:dev .
docker build -f deploy/Dockerfile --target client -t tunnel-local/client:dev .
```

使用已编译的 `client` 二进制和 `deploy/Dockerfile.runtime` 打包时，将 `deploy/client/app.yml` 一同放入构建上下文，保留其相对路径。打包服务端时同样保留 `deploy/server/app.yml`。镜像使用对应角色的模板作为 `/app/app.yml`。

如果在其他主机构建，可用 `docker image save` 和 `docker image load` 传输镜像，并确保目标架构匹配。需要原生程序时，编译后按原生命令启动。 [构建说明](../docs/zh-cn/build.md)

协议工作流在推送 `dev`、推送 `v*` 标签、向 `dev` 提交拉取请求或手动触发时运行。它构建管理台及两端程序，再运行 `v1_wire` 线格式测试和端到端协议验收。本地也可用同一版本的程序运行验收，按报告中的 SHA-256 追溯制品。 [CI 工作流](../.github/workflows/protocol-smoke.yml) · [协议验收命令](smoke/README.md)
