# 接入 FRP 客户端

[文档首页](README.md) · [English](../en/frp.md)

本页使用官方 frpc v0.72.0。Tunnel 由 `--frp-enabled` 启用 FRP 入口，默认控制地址为 `0.0.0.0:9657`（TCP）。修改入口时使用 `--frp-control`，客户端的 `serverPort` 随之调整。 [frp v0.72.0](https://github.com/fatedier/frp/releases/tag/v0.72.0)

## 配置 Tunnel

1. 按常规步骤初始化并启动 Tunnel。在管理台登记一个提供端，确认其设备和所属账号均已启用，记录设备 ID。 [安装与上手](setup.md)
2. 在「资源 → 端口资源」登记并启用 `16022`，将端口组授权给该提供端或其账号。对 frpc 放行 `9657/TCP`，对访问者放行 `16022/TCP`。 [端口池](reference.md#服务端配置)
3. 准备 FRP token 文件，文件只包含一行 token。在 Tunnel 和 frpc 两端部署相同内容，限制文件读取权限。为 Tunnel 的 FRP 入口准备域名匹配的 TLS PEM 证书链和私钥，给 frpc 部署签发该证书的 CA。
4. 将 `TUNNEL_FRP_PROVIDER` 设为第 1 步的设备 ID，再启动服务端。此命令沿用已有 `server.yml` 和数据库。

```sh
server --config ./server.yml run \
  --frp-enabled \
  --frp-provider "$TUNNEL_FRP_PROVIDER" \
  --frp-auth-token-file ./frp.token \
  --frp-tls-force \
  --frp-tls-cert-file ./frp-server.pem \
  --frp-tls-key-file ./frp-server.key
```

FRP 请求使用已配置设备及其所属账号的端口权限。frpc 的 `user` 用于 FRP 代理名称命名空间。TCP 和 UDP 业务监听均使用 Tunnel 的业务绑定地址（可用 `--native-bind` 修改），与原生映射使用同一个端口池。填写非零 `remotePort` 时，Tunnel 只尝试绑定指定的端口。端口未登记、未授权或不可用时，代理注册失败。设为 `0` 时，Tunnel 从有权使用的可用端口中分配，实际端口见 frpc 收到的注册响应。

## 配置 frpc

在运行 SSH 服务的设备上保存 `frpc.toml`。示例中的 SSH 服务监听在该设备的 `127.0.0.1:22`。

```toml
serverAddr = "tunnel.example.com"
serverPort = 9657

auth.method = "token"
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "./frp.token"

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

在 frpc 工作目录执行以下命令。代理注册成功后，从可访问网关业务端口的主机连接 SSH，使用目标 SSH 服务的账号。

```sh
frpc verify -c ./frpc.toml
frpc -c ./frpc.toml
```

```sh
ssh -p 16022 user@tunnel.example.com
```

发布 UDP 服务时，将代理 `type` 改为 `"udp"`，选择已授权的可用业务 UDP 端口并放行该端口。frpc 到 FRP 控制入口的传输与业务端口协议分别配置。 [frpc v0.72.0 配置示例](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## TCP 负载均衡

多个 TCP 代理可共享同一个监听端口。为每个代理填写不同的 `name`，并设置相同的 `loadBalancer.group`、`loadBalancer.groupKey` 和 `remotePort`。全组使用 `remotePort = 0` 时，第一个成员从端口池分配获授权的端口，其余成员使用同一端口。请求端口或组密钥不一致时，代理加入失败。最后一个成员关闭后释放端口。 [FRP v0.72.0 TCP 负载均衡实现](https://github.com/fatedier/frp/blob/v0.72.0/server/group/tcp.go)

## 连接选项

- frpc 默认使用 FRP v1。要使用 v2，在 frpc 设置 `transport.wireProtocol = "v2"`。Tunnel 的 `--frp-wire-protocol auto` 接收两种帧格式，可改为 `v1` 或 `v2` 仅接收指定格式。
- frpc 使用 `transport.protocol = "websocket"` 时，以 `transport.tls.enable = true` 在 WebSocket 内运行 TLS。使用 `"wss"` 时，先完成 TLS 握手，再升级为 WebSocket。二者使用同一 TCP 控制地址和 FRP 固定路径 `/~!frp`。
- 使用 KCP 或 QUIC 时，以 `--frp-kcp` 或 `--frp-quic` 配置 UDP 地址，将 frpc 的 `transport.protocol` 设为 `"kcp"` 或 `"quic"`，并将 `serverPort` 设为对应的 UDP 端口。防火墙需放行该 UDP 端口。`transport.tls.enable = true` 在 KCP 内运行 TLS，并为 QUIC 的 TLS 握手加载客户端的证书和信任根设置。
- 启用 TLS 时，五种传输共用 `--frp-tls-cert-file` 和 `--frp-tls-key-file` 指定的服务端证书。frpc 通过示例中的 `transport.tls.trustedCaFile` 校验服务端证书。若 Tunnel 配置 `--frp-tls-trusted-ca-file`，还须在 frpc 设置 `transport.tls.certFile` 和 `transport.tls.keyFile`，供 Tunnel 校验客户端证书。
- 若关闭 TCP、WebSocket、WSS 或 KCP 的 Yamux 复用，将 frpc 的 `transport.tcpMux` 和 Tunnel 的 `--frp-tcp-mux` 同时设为 `false`。
- 若启用 `--frp-auth-heartbeats` 或 `--frp-auth-new-work-conns`，在 frpc 的 `auth.additionalScopes` 中分别加入 `"HeartBeats"` 或 `"NewWorkConns"`。 [frpc v0.72.0 配置示例](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## 专用代理入口

使用 `--frp-http` 提供 HTTP 域名路由，使用 `--frp-https` 提供 HTTPS SNI 透传，使用 `--frp-tcpmux` 提供基于 HTTP CONNECT 的 TCPMUX。为每个启用的入口指定非零 TCP 端口，在「资源 → 端口资源」登记并授权指定端口。入口 IP 须与 `--native-bind` 一致。例如 `--native-bind 0.0.0.0 --frp-http 0.0.0.0:18080` 使用已授权的 TCP 端口 `18080`。同类首个代理注册时，Tunnel 绑定该端口。最后一个同类代理关闭后，Tunnel 将端口归还端口池。

在 frpc 中设置相应代理 `type`。HTTP 和 HTTPS 可设置 `customDomains`，或在服务端用 `--frp-subdomain-host` 设置域名后缀，再在代理中设置 `subdomain`。将域名指向 Tunnel 服务端。HTTPS 透传由目标服务完成 TLS 握手。TCPMUX 须设置 `multiplexer = "httpconnect"`，并将 CONNECT 请求的目标主机名填入 `customDomains`。启用 `--frp-tcpmux-passthrough` 时，TCPMUX 将 CONNECT 请求传给目标服务。 [frpc v0.72.0 配置示例](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## OIDC 认证

用 `--frp-auth-oidc-file` 指定 JSON 策略文件，其中 `issuer` 为令牌发行方的 HTTPS 地址，`audience` 为预期受众，`jwks` 对象的 `keys` 数组保存发行方的公开签名密钥。可用 `algorithms` 数组限定签名算法，缺省为 `["RS256"]`。将 `--frp-auth-oidc-subject` 设为获准使用 `--frp-provider` 所指定设备的 JWT `sub` 声明值。Tunnel 在启动时载入策略和签名密钥。

启用 OIDC 时保留示例中的强制 TLS 设置。在 frpc 中设置 `auth.method = "oidc"`，并按令牌提供方配置 `auth.oidc`。省略服务端 `--frp-auth-token-file` 和客户端 `auth.token` 时，OIDC 模式使用默认的空 FRP 协议密钥。若要设置协议密钥，在 Tunnel 配置 `--frp-auth-token-file`，并把相同的值填入 frpc 的 `auth.token`。 [frpc v0.72.0 OIDC 配置](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml#L41)
