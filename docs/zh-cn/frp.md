# 接入 FRP 客户端

[文档首页](README.md) · [English](../en/frp.md)

本页使用官方 frpc v0.72.0。每个运行中的 frpc 实例在「客户端 → 列表」中登记一次。同一台主机上的两个 frpc 也分别使用自己的客户端 ID、密钥、证书和私钥。 [frp v0.72.0](https://github.com/fatedier/frp/releases/tag/v0.72.0)

## 开启 FRP 并创建实例

1. 管理员在「系统 → 兼容客户端 → FRP」开启协议。为网关生成包含外部域名或 IP 的服务端证书，或上传已有证书链及匹配的私钥。此处管理 FRP 入口的信任材料，原生客户端仍使用 Tunnel PQC 证书，中微子使用自己的 JKS。
2. 在「资源 → 端口资源」登记并启用业务端口。本例使用 `16022/TCP`。按 FRP 业务端口策略授权该端口或所属组。对 frpc 放行控制入口，对访问者放行业务端口。 [端口池](reference.md#服务端配置)
3. 在「客户端 → 列表」添加 FRP 客户端，填写名称。在该实例详情中签发客户端证书，或导入由受信 CA 签发的实例证书及其匹配的私钥。实例证书的签发、轮换和吊销均按客户端记录操作。
4. 打开该实例的「配置与证书」。导出会将本实例 ID 填入 `clientID`，将本实例密钥填入 `auth.token`。选择传输方式，核对客户端可达的网关域名和外部端口，按需添加要发布的代理。使用 NAT 或 Docker 端口映射时，导出配置中的端口应填写外部端口。
5. 预览或复制 `frpc.toml`，也可下载部署包。将 `frpc.toml`、网关信任证书 `frp-ca.pem`、本实例证书 `frpc-cert.pem` 和私钥 `frpc-key.pem` 放入同一个工作目录，并限制配置及私钥的读取权限。导入外部网关证书时，确认客户端的信任文件包含实际签发 CA。

## 配置 frpc

下例将网关的 `16022/TCP` 转发至运行 frpc 的机器上的 `127.0.0.1:22`。共享 TCP 入口默认使用网关的 `control` 端口 `9651`。保留导出配置中的 TLS 首字节标记，网关据此区分 FRP 和其他 TLS 客户端。设备 ID、密钥及证书应取自同一条客户端记录。

```toml
serverAddr = "tunnel.example.com"
serverPort = 9651
clientID = "REPLACE_WITH_TUNNEL_CLIENT_ID"

auth.method = "token"
auth.token = "REPLACE_WITH_THIS_CLIENT_KEY"

transport.protocol = "tcp"
transport.tcpMux = true
transport.tls.enable = true
transport.tls.disableCustomTLSFirstByte = false
transport.tls.trustedCaFile = "./frp-ca.pem"
transport.tls.certFile = "./frpc-cert.pem"
transport.tls.keyFile = "./frpc-key.pem"

[[proxies]]
name = "ssh"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 16022
```

在 frpc 工作目录执行以下命令。

```sh
frpc verify -c ./frpc.toml
frpc -c ./frpc.toml
```

代理注册成功后，从可访问网关业务端口的主机连接 SSH，使用目标 SSH 服务的账号。

```sh
ssh -p 16022 user@tunnel.example.com
```

非零的 `remotePort` 指定业务端口。未登记、未授权或无法绑定的端口会导致注册失败。`remotePort = 0` 时，Tunnel 从可用且已获授权的端口中分配，在注册响应中返回实际端口。发布 UDP 服务时，将代理 `type` 设为 `"udp"`，并放行对应的业务 UDP 端口。frpc 的 `user` 可为代理名称添加前缀。 [frpc v0.72.0 配置示例](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## TCP 负载均衡

多个 TCP 代理可共享同一个监听端口。为每个代理填写不同的 `name`，并设置相同的 `loadBalancer.group`、`loadBalancer.groupKey` 和 `remotePort`。全组使用 `remotePort = 0` 时，第一个成员从端口池分配获授权的端口，其余成员使用同一端口。请求端口或组密钥不一致时，代理加入失败。最后一个成员关闭后释放端口。 [FRP v0.72.0 TCP 负载均衡实现](https://github.com/fatedier/frp/blob/v0.72.0/server/group/tcp.go)

## 连接选项

- frpc 默认使用 FRP v1。要使用 v2，在 frpc 设置 `transport.wireProtocol = "v2"`。「FRP 协议版本」设为自动时接受两种格式，也可仅接收 v1 或 v2。
- `transport.protocol = "websocket"` 在 FRP 路径 `/~!frp` 升级后建立内层 TLS。`"wss"` 在 HTTP 升级前建立外层 TLS。使用 WSS 时，选择支持该模式的独立 FRP 入口。
- KCP 跟随原生 `kcp_relay`（默认 `9654/UDP`），使用内层 TLS 验证实例证书。已配置的旧 FRP KCP 监听可与共享入口并存。
- QUIC 使用在系统 FRP 页设置的独立 UDP 监听和相应的 TLS 握手。使用端口映射时，在导出表单填写该 FRP QUIC 入口实际可达的对外端口。普通 UDP **业务代理**通过对应的 `[[proxies]]` 和业务端口收发，可经 TCP 控制入口工作。
- 实例认证要求 frpc 出示自己的证书和匹配的私钥，同时使用该实例的 Token。

- TCP、WebSocket、WSS 或 KCP 的复用开关须一致。关闭时，关闭「Yamux（TCP 复用）」并在 frpc 设 `transport.tcpMux = false`。
- 开启「验证心跳（HeartBeats）」或「验证新工作连接（NewWorkConns）」时，在 frpc 的 `auth.additionalScopes` 中分别加入 `"HeartBeats"` 或 `"NewWorkConns"`。 [frpc v0.72.0 配置示例](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## HTTP、HTTPS 和 TCPMUX 入口

在「FRP」标签页设置「HTTP 监听地址」提供 HTTP 域名路由，设置「HTTPS 监听地址」提供 HTTPS SNI 透传，设置「TCPMUX 监听地址」提供基于 HTTP CONNECT 的 TCPMUX。各业务端口均须在端口池登记并按前述规则授权，监听 IP 须与原生业务绑定地址一致。使用独立监听时，首个代理注册后绑定该端口，最后一个关闭后释放。

使用旧版独立 FRP 控制监听时，在原生业务绑定地址为 `0.0.0.0` 时，可将控制、HTTP 和 HTTPS 监听地址都设为 `0.0.0.0:9657`，让它们共用一个 TCP 套接字。将 TCPMUX 设为独立地址，例如 `0.0.0.0:15002`。为业务路由授权 `9657` 和 `15002`。

HTTPS 与控制入口共用地址时，TCP/TLS 客户端需设置 `transport.tls.disableCustomTLSFirstByte = false`。共享套接字将带 FRP 标记（`0x17`）的 TLS 握手分配给 FRP 控制连接，将标准 TLS 握手分配给 HTTPS 业务。WebSocket 可在升级后使用内层 TLS。WSS 使用标准 TLS 握手，须将控制地址与 HTTPS 业务地址分开。 [FRP 端口复用](https://gofrp.org/en/docs/features/common/server-manage/#port-reuse)

在 frpc 中设置相应的代理 `type`。HTTP 和 HTTPS 可配置 `customDomains`，也可设置 `subdomain`，与管理台的「HTTP / HTTPS 子域名后缀」组合。将业务域名指向 Tunnel 服务端。HTTPS 透传由目标服务完成 TLS 握手。TCPMUX 须设置 `multiplexer = "httpconnect"`，并将 CONNECT 目标主机名填入 `customDomains`。打开「TCPMUX 转发 CONNECT 请求」时，Tunnel 会将 CONNECT 请求传给目标服务。 [frpc v0.72.0 配置示例](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## 从旧版 FRP 接入切换

升级后，可以按实例切换旧配置。先保留现有独立监听和共享 Token 或 OIDC 设置，为一台 frpc 建立 FRP 客户端记录，签发证书并导出配置。重启这一个 frpc，确认管理台显示该实例在线，再从访问者一侧连接它的业务端口。完成所有实例的切换后，可在 FRP 设置中关闭旧监听。

## 旧版 OIDC 认证

已有 OIDC 部署可在「客户端认证」中维护原来的 OIDC 策略。其中 `issuer` 为令牌发行方的 HTTPS 地址，`audience` 为预期受众，`jwks.keys` 为发行方的公开签名密钥数组。`algorithms` 可限定签名算法，缺省为 `["RS256"]`。「OIDC 主体（sub）」可将登录限定为指定的 JWT `sub`。

启用 OIDC 时打开「强制控制连接使用 TLS」。在 frpc 中设置 `auth.method = "oidc"`，并按令牌提供方配置 `auth.oidc`。两端均省略 token 时，OIDC 模式使用空 FRP 协议密钥。需要显式协议密钥时，在「FRP Token」和 frpc 的 `auth.token` 中填入同一个值。 [frpc v0.72.0 OIDC 配置](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml#L37)
