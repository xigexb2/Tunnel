# 接入 FRP 客户端

[文档首页](README.md) · [English](../en/frp.md)

本页使用官方 frpc v0.72.0。以管理员身份登录后，在「系统 → 兼容客户端」的「FRP」标签页管理服务端设置。FRP 默认关闭，默认控制地址为 `0.0.0.0:9657`（TCP）。 [frp v0.72.0](https://github.com/fatedier/frp/releases/tag/v0.72.0)

## 配置 Tunnel

1. 在「资源 → 端口资源」将 `16022` 登记到启用的端口组，并启用该端口。对 frpc 放行 `9657/TCP`，对访问者放行 `16022/TCP`。 [安装与上手](setup.md) · [端口池](reference.md#服务端配置)
2. 在「FRP」标签页打开「启用 FRP」，设置「FRP Token」。在「业务端口授权」中选择第 1 步的端口组，也可在「允许的端口和区间」填入 `16022`。该字段支持单个端口和包含两端的区间，例如 `16022, 18080-18099`。用换行、空格或逗号分隔各项。
3. 打开「强制控制连接使用 TLS」。选择「生成服务端证书」，将 frpc 实际访问的域名或 IP 填为证书备用名称（SAN）。生成操作会立即保存新的自签证书和私钥。使用已有证书时，导入对应的服务端 PEM 证书链和配套 PEM 私钥。点击「保存 FRP 设置」，Tunnel 将配置写入数据库并应用到入口。
4. 使用生成的证书时，在「服务端证书链（PEM）」中点击「查看 → 下载 PEM」，得到供 frpc 信任的 `frp-ca.pem`。使用已导入的证书时，把其签发 CA 证书部署到 frpc。证书下载提供公开材料，服务端私钥留在 Tunnel。

FRP 业务端口须在端口池中登记并启用，且所属组已启用。端口命中允许的组或允许的端口和区间，即可通过授权。两项留空时，控制连接仍可登录，业务代理无法注册。各 FRP 客户端共用此策略。TCP 和 UDP 业务监听使用服务端的原生业务绑定地址，与原生映射共用端口池。

## 配置 frpc

在「FRP」标签页可打开「客户端配置预览」，选择传输方式，填写客户端可达的服务端地址和端口，再添加本地目标和业务端口。点击「复制配置」或「下载 frpc.toml」。将导出的配置和所用的公开信任证书部署到运行 frpc 的设备。选择 OIDC 时，在预览中填写客户端 ID、客户端密钥、受众和令牌端点。配置含凭据，限制文件读取权限。

在运行 SSH 服务的设备上保存 `frpc.toml`。将 `serverAddr` 和 `serverPort` 改为 frpc 实际可达的地址和控制端口，填写与管理台一致的 token。将公开信任证书保存为 `frp-ca.pem`。本例访问客户端上的 `127.0.0.1:22`。

```toml
serverAddr = "tunnel.example.com"
serverPort = 9657

auth.method = "token"
auth.token = "REPLACE_WITH_FRP_TOKEN"

transport.protocol = "tcp"
transport.tcpMux = true
transport.tls.enable = true
transport.tls.trustedCaFile = "./frp-ca.pem"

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
- frpc 使用 `transport.protocol = "websocket"` 时，以 `transport.tls.enable = true` 在 WebSocket 内运行 TLS。使用 `"wss"` 时，先完成 TLS 握手，再升级为 WebSocket。二者使用 TCP 控制地址和 FRP 固定路径 `/~!frp`。
- 使用 KCP 或 QUIC 时，在管理台配置相应的 UDP 监听地址。在 frpc 将 `transport.protocol` 设为 `"kcp"` 或 `"quic"`，将 `serverPort` 设为 frpc 可达的 UDP 端口，并放行该端口。KCP 可通过 `transport.tls.enable = true` 启用内层 TLS，QUIC 使用 TLS 握手。
- 各 FRP 传输启用 TLS 时使用「TLS」中的服务端证书。设置「客户端证书信任 CA（PEM）」时，在 frpc 配置由该 CA 签发的 `transport.tls.certFile` 和配套的 `transport.tls.keyFile`。
- TCP、WebSocket、WSS 或 KCP 的复用开关须一致。关闭时，关闭「Yamux（TCP 复用）」并在 frpc 设 `transport.tcpMux = false`。
- 开启「验证心跳（HeartBeats）」或「验证新工作连接（NewWorkConns）」时，在 frpc 的 `auth.additionalScopes` 中分别加入 `"HeartBeats"` 或 `"NewWorkConns"`。 [frpc v0.72.0 配置示例](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## HTTP、HTTPS 和 TCPMUX 入口

在「FRP」标签页设置「HTTP 监听地址」提供 HTTP 域名路由，设置「HTTPS 监听地址」提供 HTTPS SNI 透传，设置「TCPMUX 监听地址」提供基于 HTTP CONNECT 的 TCPMUX。各业务端口均须在端口池登记并按前述规则授权，监听 IP 须与原生业务绑定地址一致。使用独立监听时，首个代理注册后绑定该端口，最后一个关闭后释放。

在原生业务绑定地址为 `0.0.0.0` 时，可将控制、HTTP 和 HTTPS 监听地址都设为 `0.0.0.0:9657`，让它们共用一个 TCP 套接字。将 TCPMUX 设为独立地址，例如 `0.0.0.0:15002`。为业务路由授权 `9657` 和 `15002`。

HTTPS 与控制入口共用地址时，TCP/TLS 客户端需设置 `transport.tls.disableCustomTLSFirstByte = false`。共享套接字将带 FRP 标记（`0x17`）的 TLS 握手分配给 FRP 控制连接，将标准 TLS 握手分配给 HTTPS 业务。WebSocket 可在升级后使用内层 TLS。WSS 使用标准 TLS 握手，须将控制地址与 HTTPS 业务地址分开。 [FRP 端口复用](https://gofrp.org/en/docs/features/common/server-manage/#port-reuse)

在 frpc 中设置相应的代理 `type`。HTTP 和 HTTPS 可配置 `customDomains`，也可设置 `subdomain`，与管理台的「HTTP / HTTPS 子域名后缀」组合。将业务域名指向 Tunnel 服务端。HTTPS 透传由目标服务完成 TLS 握手。TCPMUX 须设置 `multiplexer = "httpconnect"`，并将 CONNECT 目标主机名填入 `customDomains`。打开「TCPMUX 转发 CONNECT 请求」时，Tunnel 会将 CONNECT 请求传给目标服务。 [frpc v0.72.0 配置示例](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## OIDC 认证

在「客户端认证」中填入「OIDC 策略（JSON）」。其中 `issuer` 为令牌发行方的 HTTPS 地址，`audience` 为预期受众，`jwks.keys` 为发行方的公开签名密钥数组。`algorithms` 可限定签名算法，缺省为 `["RS256"]`。「OIDC 主体（sub）」可将登录限定为指定的 JWT `sub`。

启用 OIDC 时打开「强制控制连接使用 TLS」。在 frpc 中设置 `auth.method = "oidc"`，并按令牌提供方配置 `auth.oidc`。两端均省略 token 时，OIDC 模式使用空 FRP 协议密钥。需要显式协议密钥时，在「FRP Token」和 frpc 的 `auth.token` 中填入同一个值。 [frpc v0.72.0 OIDC 配置](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml#L37)
