# 部署 Tunnel

[English](README.en.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases)

服务端内置 Web 管理台。Docker 部署使用 `xigexb/xigexb-tunnels:latest`、`xigexb/xigexb-tunnelc:latest` 和 `xigexb/xigexb-tunnela:latest`。首次部署前，用 `docker run --rm xigexb/xigexb-tunnels:latest init-ca --help` 确认服务端镜像支持 `init-ca`。

## 数据和日志目录

默认使用 SQLite，首次启动自动创建 `data/state.db`。Compose 将 `./data` 挂载到 `/app/data`，保存账号、映射、托管证书和密钥。重建容器时保留此目录。每个客户端使用独立的 `data/` 保存身份。

`logs/` 保存可清理的运行日志，可按需挂载 `./logs:/app/logs`。SQLite 服务端的文件日志应位于其数据目录之外。完成的 `.tar.gz` 归档统一保存在 S3 兼容对象存储。 [目录配置](../docs/zh-cn/reference.md#数据和日志目录) · [备份配置](../docs/zh-cn/reference.md#备份与恢复)

连接活动日志保存在服务端数据库中，包含穿透连接时间线、来源 IP、安全组决策和双向字节统计。管理台在「穿透映射 → 活动日志」和「安全组 → 活动连接」提供查询，来源 IP 支持精确值和 CIDR。系统管理员可在「系统 → 系统设置 → 活动日志」配置保留天数，默认保留 30 天。该保留策略只清理活动记录，不会清理容器标准输出或 `logs/` 下的运行日志。字段、权限和清理行为见[连接活动日志](../docs/zh-cn/activity-logs.md)。

## 从正式版 v0.0.1-v0.0.9 升级

正式 `v0.0.1`、`v0.0.2`、`v0.0.3`、`v0.0.4`、`v0.0.5`、`v0.0.6`、`v0.0.7`、`v0.0.8` 和 `v0.0.9` 均支持直接替换镜像或程序后自动单向升级到 v0.0.10。先备份并停旧服务端，保持同一数据库、数据卷、证书和身份材料。首次启动保留原参数，特别是 HTTPS 透传使用的 `--https-proxy`。跳过 `init-ca`，先升级服务端，验收后再逐台升级客户端。原公网 PQC 证书须更换为受信任的常规站点证书。升级后禁止降级，旧程序不得接入已升级的库或卷。后续版本继续沿用按数据库格式签名匹配迁移计划的机制，支持从受支持的历史格式直接升级到 v0.0.10。[完整步骤和限制](../docs/zh-cn/setup.md#从正式版-v001-v009-升级) · [启动参数与端口转换](../docs/zh-cn/reference.md#动态监听与端口复用)

## Docker Compose 启动

在 Linux 上为服务端、各客户端和各 Endpoint 分别创建部署目录，复制[服务端模板](server/docker-compose.yml)、[客户端模板](client/docker-compose.yml)和[Endpoint 模板](endpoint/docker-compose.yml)。

### 服务端

1. 在服务端 Compose 文件旁创建 `.env`，填写客户端可达的网关域名或 IP 和 12–256 字节的初始密码，权限设为 `0600`。默认使用 SQLite。已有外部数据库的部署请保留[原数据库配置](#可选数据库)。

   ```dotenv
   TUNNEL_HOST=api.tunnel.example.com
   TUNNEL_DATABASE=sqlite
   TUNNEL_INIT_ADMIN_PASSWORD='REPLACE_WITH_ADMIN_PASSWORD'
   ```

2. 让容器用户 `10001` 可写证书和数据目录，首次部署时生成根 CA。

   ```sh
   sudo install -d -m 0700 -o 10001 -g 10001 cert data
   docker compose run --rm init-ca
   ```

   `init-ca` 在宿主机生成 `./cert/root.pem` 和 `./cert/root.key`，拒绝覆盖已有文件。请将根私钥加密备份并离线保管。正常运行时服务端只读挂载 `./cert:/app/cert:ro`。 [自定义证书路径](../docs/zh-cn/setup.md#首次启动服务端)

3. 执行 `docker compose up -d server`。首次启动自动签发 Tunnel CA 并将签发材料写入数据库。在服务端本机打开 `http://127.0.0.1:9650/` 并用 `admin` 与初始密码登录。管理入口经 Nginx 对外提供 HTTPS。初始化成功后可从 `.env` 删除初始密码，数据库会保留已设置的密码哈希。 [配置 HTTPS](#https-管理入口)

#### 可选数据库

如需 PostgreSQL 或 MySQL，首次启动前创建专用空库，授予建表和读写权限。将 `.env` 中的 `TUNNEL_DATABASE` 改为下表的值，同时填写 `TUNNEL_DATABASE_URL`。

| 数据库 | `TUNNEL_DATABASE` | `TUNNEL_DATABASE_URL` 示例 |
| --- | --- | --- |
| SQLite（默认） | `sqlite` | 无需设置 |
| PostgreSQL | `postgres` | `postgres://tunnel:REPLACE_ME@127.0.0.1:5432/tunnel` |
| MySQL | `mysql` | `mysql://tunnel:REPLACE_ME@127.0.0.1:3306/tunnel` |

更换数据库不会自动迁移数据。重新部署时沿用原数据库类型和连接信息，SQLite 沿用原数据目录。 [数据库配置](../docs/zh-cn/reference.md#服务端配置)

#### 默认监听

| Tunnel 监听 | 用途 |
| --- | --- |
| `9650/TCP` | 管理台和管理 API，提供 HTTP/1.1 和明文 HTTP/2。 |
| `9650/UDP` | 客户端领证和传输口令领取，使用 PQC HTTP/3。 |
| `9651/TCP` | 原生客户端通过双向 TLS 建立 MessagePack 控制连接。启用 FRP 或中微子后，这些客户端也可从此端口接入。 |
| `9652/TCP`、`9652/UDP` | 工作中继协议（MessagePack）。TCP 承载 TCP/TLS、WS 内层 TLS 和 WSS，UDP 承载 QUIC。工作连接需要设备证书、通信口令和工作票据。 |
| `9653/TCP`、`9653/UDP` | 访问者协议（MessagePack）。TCP 承载 WSS 和 TCP/TLS，UDP 承载 QUIC 和 XTCP 探测。业务连接按设备证书、通信口令和映射授权校验。 |
| `9654/UDP` | 原生 KCP 工作中继与 FRP KCP 共享此入口。跨主机使用时放行 UDP。 |

FRP 和中微子 Proxy 默认关闭。管理员在「系统 → 兼容客户端」开启对应协议并配置网关证书，随后在「客户端 → 列表」添加实例。打开实例详情即可取得配置和证书。FRP 使用该实例的客户端 ID、密钥和独立证书，中微子使用该实例的密钥及协议共享的 JKS 信任库。FRP QUIC 需要单独启用 UDP 监听。 [FRP 接入](../docs/zh-cn/frp.md) · [中微子 Proxy 接入](../docs/zh-cn/neutrino.md)

放行实际使用的控制端口和业务端口。使用桥接网络时发布对应端口。外部端口经 NAT 转换时，可在服务端 Compose 的 `environment` 中分别设置 `TUNNEL_ADVERTISED_CONTROL_PORT`、`TUNNEL_ADVERTISED_WEB_PORT`、`TUNNEL_ADVERTISED_RELAY_PORT`、`TUNNEL_ADVERTISED_QUIC_PORT` 和 `TUNNEL_ADVERTISED_KCP_PORT`，使导出的客户端配置使用可达的端口号。 [服务端配置](../docs/zh-cn/reference.md#服务端配置)

业务控制、工作中继和访问者连接使用三套独立的 v1 协议，结构化消息统一使用 MessagePack。原始业务负载按字节流或数据报转发。原生设备的 TLS 1.3 和 QUIC 入口采用 ML-DSA-87 证书、`MLKEM1024` 密钥交换和 `TLS_AES_256_GCM_SHA384` 套件。管理 API 与设备领证接口使用 HTTP JSON。 [协议协商标识](../docs/zh-cn/reference.md#二进制隧道协议)

### HTTPS 管理入口

在同一台 Linux 主机上运行 Tunnel 和 Nginx。配置管理台域名和站点证书，监听 `443/TCP`，需要 HTTP/3 时再启用 `443/UDP`。Tunnel 通过 `9650/TCP` 提供管理台和管理 API，Nginx 使用示例中的 `tunnel_admin` 上游以 HTTP 回源。上游 `Host` 使用站点域名。通过此 HTTPS 入口登录时，公网 TLS 由 Nginx 终止，会话仍按 Tunnel 的 TCP 管理入口处理。 [Nginx 配置](nginx-console.conf)

Tunnel 通过 Nginx 转发时直接采用 `X-Real-IP`，没有该头时读取 `X-Forwarded-For` 的第一段，两个来源头都不存在时回退到实际 TCP 对端。

WAF 已融合在 Tunnel 服务端主进程中。策略在服务端内存中编译、原子替换并直接检查请求和响应，同时保存到数据库运行状态并在重启时恢复。策略损坏或重新编译失败会阻止服务启动，不会静默关闭 WAF。不需要 Unix Socket、Named Pipe 或独立 worker。管理 API 的 `PUT /api/v1/waf/policy` 可提交完整 SecLang 规则、模式、预算和入口开关，两个入口开关默认关闭。`PUT /api/v1/waf/catalog` 可管理独立规则库并把规则关联到全局、客户端、单个穿透业务或管理 Web。客户端开关默认关闭，单个业务的 `waf_enabled` 省略时继承客户端开关。规则库写入只允许管理员。管理 WAF 只覆盖管理 TCP Web，设备初始领证 HTTP/3 不进入管理 WAF。HTTPS 透传、TCPMUX、WS/WSS、原生 TCP/UDP 不会进入 HTTP WAF。使用持久集合时，服务端会自动在数据目录下创建受控的 `waf/` 子目录，不需要单独部署 WAF 进程。使用容器桥接网络时，将 `9650/TCP` 发布到宿主机，并让 Nginx 回源到宿主机地址。使用 `network_mode: host` 时，Nginx 可回源到 `127.0.0.1:9650`。 [服务端模板](server/docker-compose.yml) · [配置参考](../docs/zh-cn/reference.md#服务端配置)

管理浏览器直连 `9650/TCP` 时使用 HTTP。公网 HTTPS 由 Nginx 使用站点证书终止，例如 Let’s Encrypt 签发的证书。通过防火墙将管理 TCP 访问限定到本机、反代或受信管理网络，同时为设备开放所需的 UDP 端口。

设备领证使用网关的 PQC HTTP/3。客户端只需设置 `tunnel_server_endpoint` 或 `TUNNEL_SERVER_ENDPOINT`，程序会从主端点推导 `https://网关域名:9650`。自定义领证端口或反向代理时，显式设置 `tunnel_server_web_endpoint` 或 `TUNNEL_SERVER_WEB_ENDPOINT`。服务端的 `admin` 设置同时决定管理 TCP 和领证 UDP 的监听地址及端口，自定义时在客户端填写实际可达的 UDP 端口。客户端先验证服务端证书。首次根证书领证还需要登记密钥和 CSR 持钥证明。后续使用设备身份领取传输口令及适用的 Tunnel CA 证书。

业务域名使用从端口池选择的 Web 反向代理端口。同一端口可按域名与路径分流多个网页、API 和 WebSocket 服务。使用 Nginx 时，将业务站点转发到所选业务端口，将管理站点转发到 Tunnel 的 `9650/TCP`。 [业务配置示例](../docs/zh-cn/examples.md#用-web-反向代理发布内网应用)

在「穿透映射 → 路由穿透」从端口池选择已授权的业务端口，无需修改服务启动命令。HTTPS 透传、TCPMUX、WS、WSS 和 Web 反向代理可以共用 TCP 入口。启用首条路由时网关绑定端口，停用或删除最后一条时释放。桥接网络下要预先发布所选端口。 [端口复用示例](../docs/zh-cn/examples.md#在同一端口接入多种协议) · [TCPMUX 示例](../docs/zh-cn/examples.md#用-tcpmux-共享-tcp-入口)

XTCP 在可达时使用对等 QUIC 直连，超时后从 `9653` 经网关转到提供端所用的工作中继。探测地址按网关主机名解析。容器使用桥接网络时，向客户端开放与探测监听相同的 UDP 端口。

在「资源 → 端口资源」登记 `1–65535` 范围内的业务端口后，才能创建原生 TCP 或 UDP 映射。TCP 和 UDP 可分别使用同一业务端口号，网关在各映射启用并生效后按需监听。服务端专用监听端口也可登记，配置原生映射时仍按服务端保留端口、宿主机端口占用及操作系统权限校验。端口池和端口组初始为空。

在「系统 → 系统设置 → 备份」配置 OSS 后可在线创建数据库归档。使用 `server restore-from-s3` 将归档导入新主机的同引擎空库。单独备份根证书、启动配置和外部材料，根私钥加密后离线保管。客户端备份保留本机身份、登记密钥和连接配置。 [备份与恢复](../docs/zh-cn/operations.md#备份与恢复)

### 业务证书自动签发

公网业务 HTTPS、WSS 和 HTTP/3 仅使用常规 ECDSA P-256、P-384 或 RSA 站点证书。内置 ACME 签发器在服务端进程内支持 HTTP-01 和 DNS-01，并支持随机 ECDSA、RSA2048、RSA3072、RSA4096 与 RSA8192 私钥。DNS-01 可使用 Cloudflare、阿里云 DNS、DNSPod、DigitalOcean、Linode、Vultr、Route 53、华为云、百度智能云、DNS.LA、Gname、GoDaddy、Porkbun、Vercel、Netlify 和 Gandi。管理员可[配置全局机构、按域名覆盖及高级选项](../docs/zh-cn/acme.md)。受控服务端与原生客户端之间的控制、业务转发仍强制使用 PQC。

服务端内置纯 Rust ACME 签发器，与服务端运行在同一进程内，不需要额外安装或启动外部程序。原生部署默认关闭自动签发。设置 `TUNNEL_ACME_STAGING=true` 可将签发机构切换到隔离测试目录，生产环境保持默认值即可。服务端账号需要能够写入数据目录和系统临时目录，并能访问所选 ACME 机构。

- **DNS-01** 在「资源 → DNS 凭据」保存服务商密钥，签发时选择对应的凭据。服务端创建并清理 TXT 验证记录，支持有限次数指数退避和 DNS 传播等待。配置代理但未填写 DoH 解析器时，使用阿里云 DoH 与 Cloudflare DoH 作为备用解析器。通配域名使用 DNS-01 验证。
- **HTTP-01** 要求明确的域名，签发和续签时公网 `80/TCP` 必须能访问 `/.well-known/acme-challenge/`。Tunnel 会尝试临时监听 `0.0.0.0:80`。如果该端口已被占用或服务账号无绑定权限，可复用已启用的 Tunnel 明文 HTTP 业务入口。前置反代须将验证路径转发到该入口并保留原始 `Host` 和完整路径。没有可用的入口时，请改用 DNS-01 或手动上传证书。

若 Nginx 已接收该域名的公网 80 端口，可在其 `server` 块加入以下片段。示例假设 Nginx 能通过 `127.0.0.1:62500` 访问已启用的 Tunnel HTTP 业务入口。请替换为实际地址，避免将验证请求重定向或发往管理端口。

```nginx
location ^~ /.well-known/acme-challenge/ {
    proxy_set_header Host $http_host;
    proxy_pass http://127.0.0.1:62500;
}
```

可在独立测试部署中使用 `--acme-staging` 或 `TUNNEL_ACME_STAGING=true` 验证流程。测试证书不受普通浏览器信任。上述设置仅用于[业务域名证书](../docs/zh-cn/examples.md#部署业务证书)，管理站点 HTTPS 和设备 PQC 证书分别配置。

### 客户端

1. 在管理台添加客户端并获取登记密钥。客户端详情「配置与证书」中的原生客户端部署包采用根证书领证模式，ZIP 内只有公开的 `cert/root.pem` 和配置文件。启动后客户端使用 `.env` 中的登记密钥，通过 HTTP/3 自动申请设备证书，并将身份保存到 `data/`。需要预签发证书时，改在「原生证书轮换」页下载证书 ZIP，再将 `client.pem`、`client.key` 和 `tunnel-ca.pem` 解压到 `cert/`。

   ```sh
   sudo install -d -m 0700 -o 10001 -g 10001 data logs
   chmod 0644 cert/client.pem cert/tunnel-ca.pem
   sudo chown 10001:10001 cert/client.key
   sudo chmod 0600 cert/client.key
   ```

2. 将控制地址、网关直连 HTTP/3 地址和登记密钥写入客户端部署目录的 `.env`，替换示例值并将文件权限设为 `0600`。地址主机名须与服务端的 `TUNNEL_HOST` 一致。

   ```dotenv
   TUNNEL_SERVER_ENDPOINT=api.tunnel.example.com
   TUNNEL_CLIENT_KEY='REPLACE_WITH_CLIENT_KEY'
   ```

   只填写一个服务端主端点即可。裸主机默认使用 `tls://api.tunnel.example.com:9651`，HTTP/3 领证默认使用 `https://api.tunnel.example.com:9650`，中继自动尝试 TLS、QUIC 和 KCP。反向代理或自定义端口时，显式设置 `TUNNEL_SERVER_WEB_ENDPOINT`、`TUNNEL_SERVER_RELAY_ENDPOINT` 或 `TUNNEL_SERVER_RELAY_ENDPOINTS`。中继主地址只写裸主机时仍会补充 QUIC 和 KCP，带协议主地址或额外中继列表会按显式协议和端口优先连接。客户端登记密钥、根证书和证书材料仍使用 `TUNNEL_CLIENT_*`。旧的 `TUNNEL_CLIENT_ENDPOINT`、`TUNNEL_CLIENT_WEB_ENDPOINT` 和 `TUNNEL_CLIENT_RELAY_ENDPOINT(S)` 只作为兼容别名保留。

3. 执行 `docker compose up -d client`。运行 `docker compose exec -T client /app/xtc status`，并在管理台确认客户端在线。客户端会自动尝试服务端提供的 TLS、QUIC 和 KCP 工作中继。

使用根证书直接领证时，客户端仅复制公开根证书到 `./cert/root.pem`，并在 Compose 的客户端 `environment` 中增加 `TUNNEL_CLIENT_ROOT: /app/cert/root.pem`。切勿分发根私钥或挂载服务端证书目录。自定义 YAML 时，增加 `./app.yml:/app/app.yml:ro` 并使用容器内的路径。 [客户端配置](../docs/zh-cn/reference.md#客户端配置) · [MQTT 部署](../docs/zh-cn/examples.md#通过-mqtt-broker-接入内网客户端) · [证书轮换](../docs/zh-cn/operations.md#证书轮换)

保留 `TUNNEL_CLIENT_KEY` 和 `TUNNEL_CLIENT_ROOT`。设备证书过期或原身份失效时，直连客户端会自动重新领证。更换登记密钥后，更新 `.env` 并执行 `docker compose up -d client`，保留原 `./data` 挂载。用新公钥重新领证会让旧身份失效并断开旧会话，请先停止使用同一登记密钥的其他实例。

### 重新部署与验收

1. 记录当前镜像和启动配置。确认 OSS 中有可读取的当前数据库归档，另行保管显式引用的外部材料。客户端保留本机身份及连接配置。 [备份与恢复](../docs/zh-cn/reference.md#备份与恢复)
2. 在各部署目录运行 `docker compose config --quiet` 并执行 `docker compose pull`。等当前备份或恢复任务结束后，先执行 `docker compose up -d server`，再在各客户端执行 `docker compose up -d client`。容器重建期间连接会中断。
3. 在服务端主机请求 `http://127.0.0.1:9650/api/v1/openapi.json`，确认管理监听响应。使用 Nginx 时，检查配置并通过上线域名访问同一路径，再登录控制台核对设备与映射。控制台和客户端状态应一致，客户端命令返回的 `phase` 为 `online`。最后通过一条已启用的映射核对实际业务转发。

配置了独立指标监听时，可在该监听上用 `/healthz` 检查服务状态，用 `/readyz` 检查数据库可达性。覆盖恢复等停机维护可能暂时关闭指标监听。 [监控端点](../docs/zh-cn/reference.md#运行状态与指标) · [Prometheus 和业务回包告警示例](monitor/)

遇到不支持的数据库格式时，请保留原库并检查镜像版本。恢复备份要求数据库引擎和结构匹配，不能用于降级。[恢复流程](../docs/zh-cn/operations.md#备份与恢复)

## Docker 启动

在部署目录准备权限并生成根 CA，已有根证书和私钥时跳过生成命令。

```sh
sudo install -d -m 0700 -o 10001 -g 10001 cert data
docker run --rm --network none -v "$PWD/cert:/app/cert" xigexb/xigexb-tunnels:latest init-ca
```

导出 `TUNNEL_HOST` 和 `TUNNEL_INIT_ADMIN_PASSWORD`，以只读方式挂载证书目录并启动服务端。

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_HOST -e TUNNEL_DATABASE=sqlite -e TUNNEL_INIT_ADMIN_PASSWORD \
  -v "$PWD/cert:/app/cert:ro" -v "$PWD/data:/app/data" \
  xigexb/xigexb-tunnels:latest
```

在客户端部署目录准备证书 ZIP 中的 PEM 文件和数据目录，导出 `TUNNEL_SERVER_ENDPOINT` 和 `TUNNEL_CLIENT_KEY`。需要自定义 Web 或中继入口时，再导出相应的 `TUNNEL_SERVER_WEB_ENDPOINT` 或 `TUNNEL_SERVER_RELAY_ENDPOINT`。

```sh
docker run -d --restart always --name tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_SERVER_ENDPOINT -e TUNNEL_SERVER_WEB_ENDPOINT \
  -e TUNNEL_SERVER_RELAY_ENDPOINT -e TUNNEL_SERVER_RELAY_ENDPOINTS -e TUNNEL_CLIENT_KEY \
  -v "$PWD/cert:/app/cert:ro" -v "$PWD/data:/app/data" \
  xigexb/xigexb-tunnelc:latest
```

## 原生启动

按[正式发布规范](../docs/zh-cn/release.md)选择程序包。Linux、Windows 和 macOS 的 `amd64` 和 `arm64` 均须分别提供服务端、客户端和 Endpoint。历史版本请以对应发行页的附件为准。

首次部署在工作目录执行 `./server init-ca`，生成 `cert/root.pem` 和 `cert/root.key`。设置 `TUNNEL_HOST` 和 `TUNNEL_INIT_ADMIN_PASSWORD` 后启动服务端，程序自动签发 Tunnel CA 并写入数据库。 [自定义路径与参数](../docs/zh-cn/setup.md#首次启动服务端)

在本机使用 `http://127.0.0.1:9650/`，远程使用管理站点的 HTTPS 地址。登录后添加客户端或 Endpoint 并获取对应登记密钥。客户端和 Endpoint 可用可信的公开根证书直连领证，也可下载预签发证书 ZIP。Windows 使用 `.\server.exe`、`.\client.exe` 或 `.\endpoint.exe`。 [服务端模板](server.yml) · [客户端模板](client.yml) · [Endpoint 模板](endpoint/app.yml)

```sh
./server --config ./server.yml run
./client --config ./client.yml run
./endpoint --server-endpoint tls://edge.example.com:9651 --endpoint-key "$TUNNEL_ENDPOINT_KEY" --root /etc/xigexb/root.pem
```

## 从源码部署

下文的 `--load` 命令用于本地单平台验证。正式发布时，所有构建都在预制容器中完成。客户端、服务端和 Endpoint 运行镜像均须覆盖 `linux/amd64` 和 `linux/arm64`，各自的 `latest` 与版本标签须指向同一多架构索引摘要。

运行镜像构建使用 `deploy/Dockerfile` 中固定摘要的管理台、客户端和服务端构建镜像，Endpoint 复用客户端构建镜像。构建环境变更时，先按[构建说明](../docs/zh-cn/build.md)核验构建镜像、锁定新摘要并同步 Dockerfile。原生构建脚本的 `--local-images` 仅使用本地验证镜像，产物单独存放，不会更新正式锁文件。

Linux、Windows 和 macOS 服务端构建镜像都包含 libxml2 2.15.4。Windows 和 macOS 服务端静态链接各自目标架构的 XML 库。Windows 客户端和服务端构建镜像内置 SDK、MSVC CRT 及运行时 DLL。macOS 客户端构建镜像内置 [macOS SDK 27.3](../docs/zh-cn/build.md#macos-sdk-与目标架构)，服务端镜像从对应架构的客户端构建镜像继承 SDK。编译两端程序无需宿主机 SDK。所有构建镜像均支持匿名只读访问，上传需提供写入凭据。SDK 的使用与分发须符合实际授权。

原生程序包和 Compose 包在断网容器中压缩和校验。详见[正式发布规范](../docs/zh-cn/release.md)。

确认对应构建镜像可用后，在仓库根目录执行以下命令，生成与 Compose 模板同名的本地镜像。

```sh
DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target server \
  --tag xigexb/xigexb-tunnels:latest --load .

DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target client \
  --tag xigexb/xigexb-tunnelc:latest --load .

DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target endpoint \
  --tag xigexb/xigexb-tunnela:latest --load .
```

构建容器时限制 BuildKit 并行度，完成验证后清理没有使用的中间缓存。服务端运行镜像保留兼容外部服务端二进制的动态库。客户端运行镜像使用 scratch，不包含 Rust、Node.js、pnpm 或 libxml2。

使用已编译的 `client` 或 `endpoint` 二进制和 `deploy/Dockerfile.runtime` 打包时，将对应的 `deploy/client/app.yml` 或 `deploy/endpoint/app.yml` 一同放入构建上下文，保留其相对路径。打包服务端时提供 `server` 二进制并保留 `deploy/server/app.yml`。镜像使用对应角色的模板作为 `/app/app.yml`，WAF 随服务端主进程提供。

使用 `docker image save` 和 `docker image load` 传输单平台镜像时，确保目标架构匹配。部署原生程序时，解压对应平台的归档并按原生命令启动。

在预制容器中使用同一提交构建管理台及两端程序，运行 `v1_wire` 线格式测试和端到端协议验收。按报告中的 SHA-256 追溯制品。 [协议验收命令](smoke/README.md)
