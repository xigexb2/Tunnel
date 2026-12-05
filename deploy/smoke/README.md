# 传输与协议验收

在隔离环境的项目根目录执行。需要支持 ML-DSA 的 Node.js 24、Python 3 和 OpenSSL 3。Linux 上，为运行验收的用户准备权限为 `0700` 的 `/run/xigexb-tunnel` 目录，服务端在其中监听 `admin.sock`。

```sh
sudo install -d -m 0700 -o "$(id -u)" -g "$(id -g)" /run/xigexb-tunnel
node deploy/smoke/check.mjs target/debug/server target/debug/client
```

测试使用同一版本的服务端和客户端、回环地址、临时 ML-DSA-65 CA 和 SQLite。运行前释放本机回环地址的 `9652/TCP`、`9652/UDP` 和 `9654/UDP`。

- 直连 HTTP/3 首次领证和本机生成设备密钥，TCP 管理入口及 HTTPS 反代拒绝设备领证。
- 控制认证、STCP/SUDP、访问者监听端口预留，以及 TCP/TLS、WSS、WS、QUIC 和 KCP 的 TCP/UDP 转发。
- 客户端证书续期、本地指纹确认、续期后的 TCP/UDP 转发。
- 两个方向的 XTCP 直连和探测不可达时的工作中继。
- KCP 不可达时使用默认 TCP 中继，显式 KCP 及撤权保持各自行为。

任一场景失败时进程返回非零。报告位于 `.ignore/tunnel-smoke-*/report.json`，记录输入产物的 SHA-256、领证方式及各场景结果。需要保留报告时先归档 `report.json`，再清理该次临时目录。
