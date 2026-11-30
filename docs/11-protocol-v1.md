# Xigexb Tunnel Protocol v1

本文记录 v1 线上契约。跨版本支持窗口、能力交集与分批升级要求见 [部署与运维验收方案](13-deployment-and-operations.md#21-自有客户端滚动升级)。
线上子协议名为 `xigexb-tunnel.v1`。客户端在 HTTP/1.1 WebSocket Upgrade 时声明子协议，服务端接受后回显。在建立双向 TLS 1.3 后，客户端于 Upgrade 请求附带唯一的 `Authorization: Bearer <通信口令>`。通信口令由 32 个随机字节编码成 43 个无填充 Base64URL 字符。缺少口令、口令错误或出现重复认证头时均拒绝升级。WSS、QUIC 和 KCP 工作中继均使用 WebSocket Upgrade 校验通信口令，随后使用 `bind` 兑换一次性工作票据。QUIC 将 Upgrade 承载在已认证的双向 QUIC 流上，KCP 将 Upgrade 承载在内层 TLS 上。网关禁用 TLS 会话恢复，证书和密钥按代次发布。

注册、控制、中继和设备业务 WSS 分别绑定专用端口。注册入口仅信任独立的报名 CA，客户端出示预先取得的报名证书，并同时提交一次性注册授权与设备自己生成的 CSR。其余入口在双向 TLS 握手时验证设备证书，并检查服务端登记的证书指纹。Web 管理及面向公网应用的代理使用其他监听端口。

| URL 路径 | 建连方 | 首条控制消息 | 用途 |
| --- | --- | --- | --- |
| `/_xigexb/enroll` | 持报名证书的未注册设备 | `enroll`，字段 `token`、`csr` | 一次性授权和设备自己的 PEM CSR |
| `/_xigexb/control` | 已注册设备 | `control` | 收到 `ready` 后接收心跳和工作命令 |
| `/_xigexb/control` | 已注册设备 | `renew`，字段 `csr` | 使用当前身份申请新证书 |
| `/_xigexb/relay` | 提供端 | `bind`，字段 `ticket` | 兑换与设备和控制连接代次绑定的一次性票据 |
| 业务路径，例如 `/apps/redis` | 访问端 | `visit`，字段 `kind` | 按路径、设备和 `tcp` 或 `udp` 选择已启用映射 |

控制消息是 WebSocket 二进制消息，内容为 UTF-8 JSON 对象，`op` 指明操作，拒绝未知字段。单条消息和帧各限 70 KiB，控制收发超时 10 秒。证书响应是 `certificate`，含 PEM `chain` 和 Unix 秒 `expires_at`。失败响应是 `error`，含 `message`。业务路径按字节比较，限 128 字节，每段使用 ASCII 字母、数字、短横线或下划线。路径禁用查询参数、百分号编码、空段和 `/_xigexb` 保留空间。

建立工作连接时，服务端向提供端发送 `open`，包含 `ticket`、目标 `target` 和 `kind`。提供端检查本地许可列表后建立工作连接，收到票据确认再拨号。目标就绪后，提供端发送 `ready`，网关才向访问端发 `ready`。访问请求无法提供或覆盖目标地址。

进入数据阶段后，每条 WebSocket 二进制消息的首字节为标签，剩余部分为原始负载。

| 标签 | 含义 | 负载 |
| --- | --- | --- |
| `0x01` | TCP 字节 | 1 至 16,384 字节 |
| `0x02` | TCP 半关闭 | 0 字节。对端关闭 TCP 写侧，反方向仍可继续传输 |
| `0x03` | UDP 数据报 | 0 至 65,507 字节。一条消息对应一个数据报 |

TCP 在两个方向均完成半关闭时结束。途中关闭 WebSocket 或收到错误帧视为传输失败。服务端分别认证访问端与提供端，使用两条独立的 TLS 会话中继。协议消息与非 WSS 中继入口见 [协议消息定义](../crates/tunnel-protocol/src/lib.rs) 和 [WSS 中继](../crates/tunnel-gateway/src/relay.rs) 和 [QUIC／KCP 中继](../crates/tunnel-gateway/src/datagram_relay.rs)。

提供端在控制连接的 Upgrade 请求中发送 `x-xigexb-udp-session: 1`，访问端在 UDP 业务连接的 Upgrade 请求中发送同一标头。两端都声明支持时，服务端在控制连接上发送 `open_datagrams`，字段为 `ticket` 与 `target`。提供端仍用 `bind` 兑换票据并发送 `ready`。随后网关向访问端发送 `ready_datagrams`。缺少任一能力声明时，服务端继续发送 `open` 和 `ready`，在每条工作连接上传输一份请求数据报和一份响应数据报。

会话模式下，两端均可持续发送 `0x03` 帧。访问端为每个本地来源地址和端口建立独立会话，提供端在会话期间使用同一个目标 UDP 套接字。访问端每个本地监听最多维护 256 个来源，每个来源队列可等待 16 个数据报，超限时丢弃新数据报。会话在任一端断开、双向均空闲 60 秒、映射停用或证书到达有效期时结束，最长持续 1 小时。
