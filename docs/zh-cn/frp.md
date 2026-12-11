# 接入 FRP 客户端

[文档首页](README.md) · [English](../en/frp.md)

本页使用官方 frpc v0.72.0。Tunnel 由 `--frp-enabled` 启用 FRP 入口，默认控制地址为 `0.0.0.0:9657`（TCP）。修改入口时使用 `--frp-control`，客户端的 `serverPort` 随之调整。 [frp v0.72.0](https://github.com/fatedier/frp/releases/tag/v0.72.0)

## 配置 Tunnel

1. 按常规步骤初始化 Tunnel。在「资源 → 端口资源」把业务端口 `16022` 登记到启用的端口组。对 frpc 放行 `9657/TCP`，对访问者放行 `16022/TCP`。 [安装与上手](setup.md) · [端口池](reference.md#服务端配置)
2. 把以下顶层配置加入现有 `server.yml`。将示例 token 替换为实际值，在 frpc 端使用相同 token，并限制配置文件的读取权限。准备与 FRP 入口域名匹配的 PEM 证书链和私钥，给 frpc 部署签发该证书的 CA。

```yaml
frp_enabled: true
frp_auth_token: "REPLACE_WITH_FRP_TOKEN"
frp_tls_force: true
frp_tls_cert_file: ./frp-server.pem
frp_tls_key_file: ./frp-server.key
```

```sh
server run --config ./server.yml
```

FRP 的业务端口必须在端口池登记并启用，所属端口组也须启用。端口组标识命中 `frp_allow_port_groups`，或端口号命中 `frp_allow_ports`，即可通过 FRP 授权。两项都为空时，FRP 不分配业务端口。frpc 的 `user` 区分 FRP 代理名称。TCP 和 UDP 业务监听使用 `native_bind`，与原生映射共用端口池。非零 `remotePort` 指定准确的端口，未登记、未授权或不可用时代理注册失败。`remotePort = 0` 时，Tunnel 从有权使用的可用端口中分配，并在注册响应中返回实际端口。也可以用 `frp_auth_token_file` 引用单行 token 文件。同时设置两项时，以 `frp_auth_token` 为准。

两项均支持多条。端口组 ID 对应管理 API `GET /api/v1/port-resources/groups` 返回的 `id`。端口号可填写单个值或包含两端的范围。

```yaml
frp_allow_port_groups: ["PORT_GROUP_ID_1", "PORT_GROUP_ID_2"]
frp_allow_ports: [16022, "18080-18099", "18443-18449"]
```

## 配置 frpc

在运行 SSH 服务的设备上保存 `frpc.toml`。示例中的 SSH 服务监听在该设备的 `127.0.0.1:22`。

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

## HTTP、HTTPS 和 TCPMUX 入口

在 `server.yml` 中用 `frp_http` 提供 HTTP 域名路由，用 `frp_https` 提供 HTTPS SNI 透传，用 `frp_tcpmux` 提供基于 HTTP CONNECT 的 TCPMUX。按前面的端口组或范围规则授权业务端口。监听 IP 与 `native_bind` 保持一致。使用独立监听时，同类首个代理注册后绑定端口，最后一个关闭后释放。

HTTP 和 HTTPS 的监听地址可与 `frp_control` 完全相同。共用时，控制监听与业务路由共享一个 TCP 套接字，端口池授权控制业务路由。TCPMUX 使用独立监听地址。下面的配置让三种流量共用 `9657`，TCPMUX 使用 `15002`。

```yaml
native_bind: "0.0.0.0"
frp_control: "0.0.0.0:9657"
frp_http: "0.0.0.0:9657"
frp_https: "0.0.0.0:9657"
frp_tcpmux: "0.0.0.0:15002"
frp_allow_ports: [9657, 15002]
```

HTTPS 与控制入口共用时，使用 TCP/TLS 的 frpc 需设 `transport.tls.disableCustomTLSFirstByte = false`。共享端口将标准 TLS 握手分配给 HTTPS 业务，将带 FRP 标记的握手分配给控制连接。使用 WebSocket 时，可在 WebSocket 内启用 TLS。外层 WSS 使用与 HTTPS 业务分开的控制地址。 [FRP v0.72.0 端口复用](https://gofrp.org/en/docs/features/common/server-manage/#port-reuse)

在 frpc 中设置相应代理 `type`。HTTP 和 HTTPS 可配置 `customDomains`，或使用服务端配置 `frp_subdomain_host` 与代理的 `subdomain`。将域名指向 Tunnel 服务端。HTTPS 透传由目标服务完成 TLS 握手。TCPMUX 须设置 `multiplexer = "httpconnect"`，并将 CONNECT 请求的目标主机名填入 `customDomains`。启用 `frp_tcpmux_passthrough` 时，TCPMUX 将 CONNECT 请求传给目标服务。 [frpc v0.72.0 配置示例](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## OIDC 认证

用 `--frp-auth-oidc-file` 指定 JSON 策略文件，其中 `issuer` 为令牌发行方的 HTTPS 地址，`audience` 为预期受众，`jwks` 对象的 `keys` 数组保存发行方的公开签名密钥。可用 `algorithms` 数组限定签名算法，缺省为 `["RS256"]`。可以用 `--frp-auth-oidc-subject` 将登录限定为指定的 JWT `sub`。Tunnel 在启动时载入策略和签名密钥。

启用 OIDC 时保留示例中的强制 TLS 设置。在 frpc 中设置 `auth.method = "oidc"`，并按令牌提供方配置 `auth.oidc`。省略两端的 token 时，OIDC 模式使用默认的空 FRP 协议密钥。若要设置协议密钥，在 Tunnel 配置 `frp_auth_token`，并把相同的值填入 frpc 的 `auth.token`。 [frpc v0.72.0 OIDC 配置](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml#L41)
