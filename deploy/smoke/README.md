# 传输与协议验收

在隔离环境的项目根目录执行。需要支持 ML-DSA-87 的 Node.js 26.15.1、Python 3 和 OpenSSL 3。如果环境里只有 `python3` 命令，先设置 `TUNNEL_SMOKE_PYTHON=python3`。管理台验收通过服务端的 `9650/TCP` 回环监听完成，无需准备 Unix 套接字目录。

```sh
node deploy/smoke/check.mjs target/debug/server target/debug/client
```

测试使用同一版本的服务端和客户端、回环地址、临时 ML-DSA-87 CA 和 SQLite。运行前释放本机回环地址的 `9652/TCP`、`9652/UDP` 和 `9654/UDP`。macOS 可用 `TUNNEL_SMOKE_PYTHON=python3` 指定 Python，管理验收走本机回环 HTTP，HTTPS 可信反向代理场景在 Linux 上验证。

- 直连 HTTP/3 首次领证和本机生成设备密钥，TCP 管理入口及 HTTPS 反代拒绝设备领证。
- 控制认证、STCP/SUDP、访问者监听端口预留，以及 TCP/TLS、WSS、WS、QUIC 和 KCP 的 TCP/UDP 转发。
- 客户端证书续期、本地指纹确认、续期后的 TCP/UDP 转发。
- 网关重启后原客户端继续运行并恢复 TCP/UDP 转发。
- 两个方向的 XTCP 直连和探测不可达时的工作中继。
- KCP 不可达时使用默认 TCP 中继，显式 KCP 及撤权保持各自行为。

任一场景失败时进程返回非零。报告位于 `.ignore/tunnel-smoke-*/report.json`，记录输入产物的 SHA-256、领证方式及各场景结果。需要保留报告时先归档 `report.json`，再清理该次临时目录。

## S3 在线备份与双因素恢复

预先安装本次验收数据库对应的命令行导出和导入工具、`tar` 和系统 CA 证书包。脚本通过本机回环发出 S3 协议请求，初始化存储客户端仍需系统根证书。缺少根证书时，保存 S3 配置可能返回 HTTP 400。外部数据库使用独立空库，连接串文件建议仅供当前用户读取。

```sh
node deploy/smoke/online-backup.mjs target/debug/server target/debug/client
node deploy/smoke/backup-restore.mjs target/debug/server target/debug/client
bash deploy/smoke/database-containers.sh target/debug/server target/debug/client
```

在线备份检查 S3 写入延迟时的连接连续性、备份指标和上传失败记录。恢复烟测下载 S3 归档，检查 SQL 和清单、动态码二次确认、会话撤销及恢复后源对象保留。容器脚本依次准备 PostgreSQL 和 MySQL 专用空库，可通过 `TUNNEL_SMOKE_POSTGRES_IMAGE` 和 `TUNNEL_SMOKE_MYSQL_IMAGE` 选择与本机命令行工具匹配的镜像。

## Linux Compose 安装与回退

先在 Linux 隔离主机加载当前及上一版的服务端、客户端镜像。使用能运行 Docker 并为隔离目录设置 UID 10001 的账号执行。Compose 每个版本使用自己的临时数据库、证书和客户端身份目录。验证当前版本重启及切回上一版后，设备仍可在原映射上完成 TCP/UDP 回包。

```sh
sudo node deploy/smoke/compose.mjs \
  tunnel-local/server:candidate tunnel-local/client:candidate \
  tunnel-local/server:previous tunnel-local/client:previous
```

默认执行 `docker compose`。使用独立 Compose 可执行文件时设置 `TUNNEL_SMOKE_COMPOSE=docker-compose`。报告记录 Docker 镜像 ID 和结果。

## MQTT 与跨主机 IPv4

MQTT 验收需要支持 ML-DSA-87、`MLKEM1024` 与 `TLS_AES_256_GCM_SHA384` 的 OpenSSL，以及 Linux Docker 中使用相同能力的 Mosquitto 镜像。预先在 Docker 中加载该镜像，并将 `PQC_MOSQUITTO_IMAGE` 设为对应镜像标签。脚本临时签发独立 Broker 证书，并按管理 API 导出的主题设置独立两账号的 ACL。

```sh
node deploy/smoke/mqtt.mjs target/debug/server target/debug/client "$PQC_MOSQUITTO_IMAGE"
node deploy/smoke/xtcp-ipv4.mjs ./server-linux ./client-linux test-a test-b 192.0.2.10
```

跨主机脚本需要两台测试主机的 SSH、Node.js 和 `timeout`，网关 IPv4 需对两台设备及执行验收的机器可达。执行者应使用测试网段和可信的 SSH 主机别名。两边各验证 128 KiB 回包，报告记录双向直连与探测不可达时的中继，以及应用可观察的回包耗时。使用运营商 CGNAT、移动热点等环境时，应单独保存每种网络的报告。

设置 `TUNNEL_SMOKE_XTCP_SOAK_SECONDS=180` 可在重新直连后继续双向发包，并报告整个观测时段、次数、传输量和延迟。
