# 部署 Tunnel

[English](README.en.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases)

服务端内置 Web 管理台。使用同一源码提交构建的两端程序或镜像及相应模板。 [从源码部署](#从源码部署)

## 数据和日志目录

服务端运行状态保存在数据库，包括账号、角色、托管证书、密钥和运行时快照。SQLite 将 `state.db` 及其附属文件放入 `data/`，容器内为 `/app/data`。MySQL 和 PostgreSQL 部署连接专用数据库。客户端仍在本机 `data/` 保存身份。

`logs/` 保存可清理的运行日志，可按需挂载 `./logs:/app/logs`。SQLite 服务端的文件日志应位于其数据目录之外。服务端将暂存文件和恢复检查点写入默认的 `/app/backups`，完成的 `.tar.gz` 归档统一保存在 S3 兼容对象存储。 [目录配置](../docs/zh-cn/reference.md#数据和日志目录) · [备份配置](../docs/zh-cn/reference.md#备份与恢复)

## Docker Compose 启动

在 Linux 部署一个网关实例，并在网关和各客户端分别建部署目录，复制各自的 Compose 文件。两端镜像均内置 `/app/app.yml`。发布包已填入镜像标签。使用源码模板时，将两端的 `RELEASE_TAG` 替换为同一版本的镜像标签。在各自的部署目录运行 `docker compose pull server` 或 `docker compose pull client`，也可加载已构建的对应镜像。绑定挂载使用相对路径，容器以 `10001:10001` 运行，重启策略为 `always`。 [服务端文件](server/) · [客户端文件](client/)

全新安装时，为网关准备专用空库和根证书及私钥。每个客户端使用独立的身份目录和登记密钥。 [全新安装](../docs/zh-cn/setup.md)

### 服务端

1. 创建专用 MySQL 空库，为数据库账号授予建表和数据写入权限。将客户端实际连接的网关域名或 IP、连接串和 12–256 字节的初始管理员密码写入同目录下的 `.env`。替换示例值并将文件权限设为 `0600`。

   ```dotenv
   TUNNEL_HOST=api.tunnel.example.com
   TUNNEL_DATABASE_URL='mysql://tunnel:REPLACE_ME@127.0.0.1:3306/tunnel'
   TUNNEL_INIT_ADMIN_PASSWORD='REPLACE_WITH_ADMIN_PASSWORD'
   ```

2. 按[生成根 CA](../docs/zh-cn/setup.md#生成根-ca)在服务端部署目录生成 `cert/root.pem` 和 `cert/root.key`。模板将 `./cert:/app/cert:ro` 只读挂载到默认目录。按下列命令让容器用户 `10001` 可读，并限制私钥权限。单独加密备份根私钥，离线保管。

   ```sh
   sudo install -d -m 0700 -o 10001 -g 10001 backups
   sudo chown 10001:10001 cert cert/root.pem cert/root.key
   sudo chmod 0700 cert
   sudo chmod 0644 cert/root.pem
   sudo chmod 0600 cert/root.key
   ```

   仅在自定义位置时设置容器内路径。用 `TUNNEL_CERT_PATH` 指定目录，或用 `ROOT_CA_PEM_PATH` 和 `ROOT_CA_KEY_PATH` 分别指定文件，二选一。两端镜像均提供默认启动命令。

3. 执行 `docker compose up -d server`。首次启动自动签发 Tunnel CA 并将签发材料写入数据库。在服务端本机打开 `http://127.0.0.1:9650/` 并用 `admin` 与初始密码登录。管理入口经 Nginx 对外提供 HTTPS。初始化成功后可从 `.env` 删除初始密码，数据库会保留已设置的密码哈希。 [配置 HTTPS](#https-管理入口)

模板使用 Linux 宿主机网络。SQLite 部署在服务端 `environment` 中增加 `TUNNEL_DATABASE: sqlite`，删除 `TUNNEL_DATABASE_URL`，创建 UID `10001` 可写的 `data/` 并增加 `./data:/app/data`。PostgreSQL 部署增加 `TUNNEL_DATABASE: postgres` 并使用 PostgreSQL 连接串。 [数据库配置](../docs/zh-cn/reference.md#服务端配置)

服务端默认监听下列端口。

| Tunnel 监听 | 用途 |
| --- | --- |
| `9650/TCP` | 管理台和管理 API，提供 HTTP/1.1 和明文 HTTP/2。 |
| `9650/UDP` | 客户端领证和传输口令领取，使用 PQC HTTP/3。 |
| `9651/TCP` | 原生客户端通过双向 TLS 建立 MessagePack 控制连接。启用 FRP 或中微子后，这些客户端也可从此端口接入。 |
| `9652/TCP`、`9652/UDP` | 工作中继协议（MessagePack）。TCP 承载 TCP/TLS、WS 内层 TLS 和 WSS，UDP 承载 QUIC。工作连接需要设备证书、通信口令和工作票据。 |
| `9653/TCP`、`9653/UDP` | 访问者协议（MessagePack）。TCP 承载 WSS 和 TCP/TLS，UDP 承载 QUIC 和 XTCP 探测。业务连接按设备证书、通信口令和映射授权校验。 |
| `9654/UDP` | 原生 KCP 工作中继与 FRP KCP 共享此入口。跨主机使用时放行 UDP。 |

FRP 和中微子 Proxy 默认关闭。管理员在「系统 → 兼容客户端」开启对应协议并配置网关证书，随后在「客户端 → 列表」添加实例。打开实例详情即可取得配置和证书。FRP 使用该实例的客户端 ID、密钥和独立证书，中微子使用该实例的密钥及协议共享的 JKS 信任库。FRP QUIC 需要单独启用 UDP 监听。 [FRP 接入](../docs/zh-cn/frp.md) · [中微子 Proxy 接入](../docs/zh-cn/neutrino.md)

放行实际使用的控制端口和业务端口。使用桥接网络时发布对应端口。外部端口经 NAT 转换时，可在服务端部署目录的 `.env` 中分别设置 `TUNNEL_ADVERTISED_CONTROL_PORT`、`TUNNEL_ADVERTISED_WEB_PORT`、`TUNNEL_ADVERTISED_QUIC_PORT` 和 `TUNNEL_ADVERTISED_KCP_PORT`，使导出的客户端配置使用可达的端口号。 [服务端配置](../docs/zh-cn/reference.md#服务端配置)

业务控制、工作中继和访问者连接使用三套独立的 v1 协议，结构化消息统一使用 MessagePack。原始业务负载按字节流或数据报转发。Tunnel 控制的 TLS 1.3 和 QUIC 入口采用 ML-DSA-87 证书、`MLKEM1024` 密钥交换和 `TLS_AES_256_GCM_SHA384` 套件。管理 API 与设备领证接口使用 HTTP JSON。 [协议协商标识](../docs/zh-cn/reference.md#二进制隧道协议)

### HTTPS 管理入口

在同一台 Linux 主机上运行 Tunnel 和 Nginx。配置管理台域名和站点证书，监听 `443/TCP`，需要 HTTP/3 时再启用 `443/UDP`。运行目录准备就绪后，Tunnel 启动时自动创建 `/run/xigexb-tunnel/admin.sock`，Nginx 使用示例中的 `tunnel_admin` 上游接入。上游 `Host` 使用站点域名，`X-Forwarded-Proto` 设为 `https`，`X-Real-IP` 由 Nginx 用 `$remote_addr` 覆盖。通过此 HTTPS 入口登录时，Tunnel 自动设置安全 Cookie。 [Nginx 配置](nginx-console.conf)

使用 TCP 回源时，将 `tunnel_admin` 中的后端地址设为 Tunnel 的 `9650/TCP`。Tunnel 以实际 TCP 对端作为客户端 IP，使用明文 HTTP 的会话 Cookie 策略。使用上面的管理套接字配置可保留浏览器来源地址，并让 Tunnel 生成带 `Secure` 属性的 Cookie。

为原生部署创建 `/run/xigexb-tunnel`，属主为 Tunnel 服务用户，属组为 Nginx 工作进程可访问的专用共享组。目录权限使用 `2750`，使 Tunnel 创建的 `0660` 套接字继承目录组。使用 Compose 时，在部署目录创建同样权限的 `run/`，属主为容器使用的 UID `10001`。在 Tunnel 容器挂载 `./run:/run/xigexb-tunnel`，在同机 Nginx 容器将同一宿主目录只读挂载到 `/run/xigexb-tunnel`。核对 Nginx 工作进程的有效组或附加组包含套接字所属组。 [服务端模板](server/docker-compose.yml) · [配置参考](../docs/zh-cn/reference.md#服务端配置)

管理浏览器直连 `9650/TCP` 时使用 HTTP。公网 HTTPS 由 Nginx 使用站点证书终止，例如 Let’s Encrypt 签发的证书。通过防火墙将管理 TCP 访问限定到本机、反代或受信管理网络，同时为设备开放所需的 UDP 端口。

设备领证使用网关的 PQC HTTP/3。将 `web_endpoint` 设为 `https://网关域名:9650`，并让客户端能访问对应 UDP 端口。省略端口时使用 `9650/UDP`。服务端的 `admin` 设置同时决定管理 TCP 和领证 UDP 的监听地址及端口，自定义时在客户端填写实际可达的 UDP 端口。客户端先验证服务端证书。首次根证书领证还需要登记密钥和 CSR 持钥证明。后续使用设备身份领取传输口令及适用的 Tunnel CA 证书。

业务域名使用从端口池选择的 Web 反向代理端口。同一端口可按域名与路径分流多个网页、API 和 WebSocket 服务。使用 Nginx 时，将业务站点转发到所选业务端口，将管理站点转发到管理套接字。 [业务配置示例](../docs/zh-cn/examples.md#用-web-反向代理发布内网应用)

在「穿透映射 → 路由穿透」从端口池选择已授权的业务端口，无需修改服务启动命令。HTTPS 透传、TCPMUX、WS、WSS 和 Web 反向代理可以共用 TCP 入口。启用首条路由时网关绑定端口，停用或删除最后一条时释放。桥接网络下要预先发布所选端口。 [端口复用示例](../docs/zh-cn/examples.md#在同一端口接入多种协议) · [TCPMUX 示例](../docs/zh-cn/examples.md#用-tcpmux-共享-tcp-入口)

XTCP 在可达时使用对等 QUIC 直连，超时后从 `9653` 经网关转到提供端所用的工作中继。探测地址按网关主机名解析。容器使用桥接网络时，向客户端开放与探测监听相同的 UDP 端口。

在「资源 → 端口资源」登记 `1–65535` 范围内的业务端口后，才能创建原生 TCP 或 UDP 映射。TCP 和 UDP 可分别使用同一业务端口号，网关在各映射启用并生效后按需监听。服务端专用监听端口也可登记，配置原生映射时仍按服务端保留端口、宿主机端口占用及操作系统权限校验。端口池和端口组初始为空。

在「系统 → 系统设置 → 备份」配置 OSS 后可在线创建数据库归档。使用 `server restore-from-s3` 将归档导入新主机的同引擎空库。单独备份根证书、启动配置和外部材料，根私钥加密后离线保管。客户端备份保留本机身份、登记密钥和连接配置。 [备份与恢复](../docs/zh-cn/operations.md#备份与恢复)

### 客户端

1. 在管理台添加客户端并获取登记密钥，下载证书 ZIP。在客户端部署目录执行 `mkdir -p cert`，再将 `client.pem`、`client.key` 和 `tunnel-ca.pem` 解压到 `cert/`。

   ```sh
   sudo install -d -m 0700 -o 10001 -g 10001 data
   chmod 0644 cert/client.pem cert/tunnel-ca.pem
   sudo chown 10001:10001 cert/client.key
   sudo chmod 0600 cert/client.key
   ```

2. 将控制地址、网关直连 HTTP/3 地址和登记密钥写入客户端部署目录的 `.env`，替换示例值并将文件权限设为 `0600`。地址主机名须与服务端的 `TUNNEL_HOST` 一致。

   ```dotenv
   TUNNEL_CLIENT_ENDPOINT=tls://api.tunnel.example.com:9651
   TUNNEL_CLIENT_WEB_ENDPOINT=https://api.tunnel.example.com:9650
   TUNNEL_CLIENT_KEY='REPLACE_WITH_CLIENT_KEY'
   ```

3. 执行 `docker compose up -d client`。运行 `docker compose exec -T client /app/xtc status`，并在管理台确认客户端在线。客户端默认使用网关的 `9654/UDP` KCP 工作中继。

使用根证书直接领证时，客户端仅复制公开根证书到 `./cert/root.pem`，并在 Compose 的客户端 `environment` 中增加 `TUNNEL_CLIENT_ROOT: /app/cert/root.pem`。切勿分发根私钥或挂载服务端证书目录。自定义 YAML 时，增加 `./app.yml:/app/app.yml:ro` 并使用容器内的路径。 [客户端配置](../docs/zh-cn/reference.md#客户端配置) · [MQTT 部署](../docs/zh-cn/examples.md#通过-mqtt-broker-接入内网客户端) · [证书轮换](../docs/zh-cn/operations.md#证书轮换)

### 重新部署与验收

1. 记录当前镜像和启动配置。确认 OSS 中有可读取的当前数据库归档，另行保管显式引用的外部材料。客户端保留本机身份及连接配置。 [备份与恢复](../docs/zh-cn/reference.md#备份与恢复)
2. 准备由同一源码提交构建且与目标主机架构匹配的镜像，在各自的部署目录运行 `docker compose config --quiet`。等正在运行的备份或恢复任务结束后，先部署服务端，再部署客户端。使用 `docker compose up -d --pull never --force-recreate server` 和 `docker compose up -d --pull never --force-recreate client` 重建服务，重建期间连接会中断。
3. 在服务端主机请求 `http://127.0.0.1:9650/api/v1/openapi.json`，确认管理监听响应。使用 Nginx 时，检查配置并通过上线域名访问同一路径，再登录控制台核对设备与映射。控制台和客户端状态应一致，客户端命令返回的 `phase` 为 `online`。最后通过一条已启用的映射核对实际业务转发。

配置了独立指标监听时，可在该监听上用 `/healthz` 检查服务状态，用 `/readyz` 检查数据库可达性。覆盖恢复等停机维护可能暂时关闭指标监听。 [监控端点](../docs/zh-cn/reference.md#运行状态与指标) · [Prometheus 和业务回包告警示例](monitor/)

数据库格式相同时可继续使用现有实例。遇到不受支持的格式时，保留原始数据库并检查镜像版本。回退涉及不同数据库格式时，使用与旧版服务端、客户端及启动配置匹配的数据库恢复点。全新安装使用专用空库。 [安装与上手](../docs/zh-cn/setup.md) · [恢复流程](../docs/zh-cn/operations.md#备份与恢复)

## Docker 启动

使用前文的 MySQL 部署目录和证书文件，并准备从源码构建的本地镜像。先在服务端部署目录导出 `TUNNEL_HOST`、`TUNNEL_DATABASE_URL` 和首次启动所需的 `TUNNEL_INIT_ADMIN_PASSWORD`，再运行命令。

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_HOST -e TUNNEL_DATABASE_URL -e TUNNEL_INIT_ADMIN_PASSWORD \
  -v "$PWD/cert:/app/cert:ro" -v "$PWD/backups:/app/backups" \
  tunnel-local/server:dev
```

在客户端部署目录准备证书 ZIP 中的 PEM 文件和数据目录，导出 `TUNNEL_CLIENT_ENDPOINT`、`TUNNEL_CLIENT_WEB_ENDPOINT` 和 `TUNNEL_CLIENT_KEY`。

```sh
docker run -d --restart always --name tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_CLIENT_ENDPOINT -e TUNNEL_CLIENT_WEB_ENDPOINT -e TUNNEL_CLIENT_KEY \
  -v "$PWD/cert:/app/cert:ro" -v "$PWD/data:/app/data" \
  tunnel-local/client:dev
```

## 原生启动

启动服务端前，设置 `host`、`TUNNEL_HOST` 或 `--host`，填写客户端实际连接的网关域名或 IP。空库安装时，在工作目录准备 `cert/root.pem` 和 `cert/root.key`，通过 `TUNNEL_INIT_ADMIN_PASSWORD` 或 `--admin-password` 提供管理员初始密码。服务端自动签发 Tunnel CA，后续启动从数据库读取签发材料和密码哈希。使用其他证书目录时，设置 `tunnel_cert_path`、`TUNNEL_CERT_PATH` 或 `--tunnel-cert-path`。

在本机使用 `http://127.0.0.1:9650/`，远程使用管理站点的 HTTPS 地址。登录后添加客户端并获取登记密钥。客户端可用可信的公开根证书直连领证，也可下载预签发证书 ZIP。Windows 使用 `.\server.exe` 或 `.\client.exe`。 [服务端模板](server.yml) · [客户端模板](client.yml)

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

在本地或自有构建机使用同一提交构建管理台及两端程序，运行 `v1_wire` 线格式测试和端到端协议验收。按报告中的 SHA-256 追溯制品。 [协议验收命令](smoke/README.md)
