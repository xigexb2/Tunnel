# Connect an FRP client

[Documentation](README.md) · [简体中文](../zh-cn/frp.md)

This guide uses the official frpc v0.72.0. Sign in as an administrator and open the **FRP** tab under **System → Compatibility Clients** (系统 → 兼容客户端). FRP starts disabled. The default control address is `0.0.0.0:9657` over TCP. [frp v0.72.0](https://github.com/fatedier/frp/releases/tag/v0.72.0)

## Configure Tunnel

1. Under **Resources → Port Resources**, register and enable `16022` in an enabled port group. Allow frpc to reach `9657/TCP` and visitors to reach `16022/TCP`. [Setup](setup.md) · [Port pool](reference.md#server-configuration)
2. On the **FRP** tab, enable FRP and set the **FRP Token**. Under business port authorization, select the port group from step 1 or add `16022` to the allowed ports and ranges. Use individual ports and inclusive ranges such as `16022, 18080-18099`. Separate entries with newlines, spaces, or commas.
3. Require TLS for control connections. To generate a self-signed certificate, enter the DNS name or IP address frpc uses as a subject alternative name (SAN). Generation immediately saves the new certificate and private key. To use an existing certificate, import its PEM certificate chain and matching PEM private key. When you save FRP settings, Tunnel stores them in the database and applies them to the listener.
4. For a generated certificate, select **View → Download PEM** (查看 → 下载 PEM) on the server certificate chain to get `frp-ca.pem` for frpc. For an imported certificate, give frpc the issuing CA certificate. The certificate download contains public material. Tunnel retains the server private key.

A business port must be registered and enabled in the port pool, its group must be enabled, and it must match an allowed group or an allowed port or range. With both lists empty, clients can log in but cannot register business proxies. All FRP clients share this policy. TCP and UDP business listeners use the native business bind address and share the port pool with native mappings.

## Configure frpc

On the **FRP** tab, open **Client configuration preview** (客户端配置预览). Select a transport, enter the server address and port reachable by the client, and add the local target and business port. Copy the configuration or download `frpc.toml`. Deploy the configuration and public trust certificate to the machine running frpc. For OIDC, enter the client ID, client secret, audience, and token endpoint in the preview. Restrict access to the configuration file because it contains credentials.

Save `frpc.toml` on the machine running SSH. Use the address and control port reachable from frpc and enter the token from the console. Save the public trust certificate as `frp-ca.pem`. This example connects to SSH on the client's `127.0.0.1:22`.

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

Run these commands from the frpc working directory.

```sh
frpc verify -c ./frpc.toml
frpc -c ./frpc.toml
```

After the proxy registers, connect from a host that can reach the gateway's business port. Use an account on the target SSH server.

```sh
ssh -p 16022 user@tunnel.example.com
```

A nonzero `remotePort` requests a specific business port. Registration fails if the port is unregistered, unauthorized, or unavailable to bind. With `remotePort = 0`, Tunnel allocates an authorized available port and returns it in the registration response. To publish a UDP service, set the proxy `type` to `"udp"` and allow access to the business UDP port. Set frpc's `user` to add a prefix to its proxy names. [frpc v0.72.0 example configuration](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## TCP load balancing

To share a TCP listener, give each FRP proxy a unique `name` and set the same `loadBalancer.group`, `loadBalancer.groupKey`, and `remotePort` on every member. If all members set `remotePort = 0`, the first member obtains an authorized port from the pool and the others use that same port. A different requested port or group key causes registration to fail. The listener releases its port when the last member closes. [FRP v0.72.0 TCP group implementation](https://github.com/fatedier/frp/blob/v0.72.0/server/group/tcp.go)

## Connection options

- frpc defaults to FRP v1. Set `transport.wireProtocol = "v2"` on frpc to use v2. The **FRP protocol version** setting accepts both formats in automatic mode. You can restrict it to v1 or v2.
- With `transport.protocol = "websocket"`, `transport.tls.enable = true` runs TLS inside WebSocket. With `"wss"`, TLS runs before the WebSocket upgrade. Both use the TCP control address and FRP's fixed path `/~!frp`.
- For KCP or QUIC, set the corresponding UDP listener in the console. On frpc, choose `"kcp"` or `"quic"` as `transport.protocol`, set `serverPort` to the reachable UDP port, and allow it through the firewall. `transport.tls.enable = true` enables TLS inside KCP. QUIC uses a TLS handshake.
- FRP transports use the server certificate under **TLS** when TLS is enabled. If you configure a client certificate CA, set frpc's `transport.tls.certFile` to a client certificate from that CA and `transport.tls.keyFile` to its matching key.
- TCP, WebSocket, WSS, and KCP require matching multiplexing settings. To turn it off, disable **Yamux** in the console and set frpc's `transport.tcpMux = false`.
- If you enable heartbeat or new work connection authentication, add `"HeartBeats"` or `"NewWorkConns"` to frpc's `auth.additionalScopes` respectively. [frpc v0.72.0 example configuration](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## HTTP, HTTPS, and TCPMUX listeners

On the **FRP** tab, set the HTTP listener address for host routing, the HTTPS listener address for SNI passthrough, and the TCPMUX listener address for HTTP CONNECT. Register and authorize each business port as described above. The listen IP must match the native business bind address. With a dedicated listener, Tunnel binds its port when the first proxy registers and releases it when the last proxy closes.

With a native business bind address of `0.0.0.0`, set the control, HTTP, and HTTPS listener addresses to `0.0.0.0:9657` to share one TCP socket. Set TCPMUX to a dedicated address such as `0.0.0.0:15002`. Authorize `9657` and `15002` for business routes.

When HTTPS and the control listener share an address, set `transport.tls.disableCustomTLSFirstByte = false` for frpc over TCP/TLS. The listener routes handshakes with the FRP marker (`0x17`) to the control service and standard TLS handshakes to HTTPS routes. WebSocket can use TLS after the upgrade. WSS starts with a standard TLS handshake and requires separate control and HTTPS addresses. [FRP port reuse](https://gofrp.org/en/docs/features/common/server-manage/#port-reuse)

Set the matching proxy `type` on frpc. For HTTP and HTTPS, set `customDomains` or combine frpc's `subdomain` with the HTTP/HTTPS subdomain suffix in the console. Point the business domain to Tunnel. With HTTPS passthrough, the target completes the TLS handshake. For TCPMUX, set `multiplexer = "httpconnect"` and put the CONNECT target hostname in `customDomains`. Enable TCPMUX CONNECT forwarding to pass the CONNECT request to the target. [frpc v0.72.0 example configuration](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## OIDC authentication

Under client authentication, enter an OIDC policy as JSON. Specify the HTTPS issuer URL in `issuer`, the expected audience in `audience`, and the issuer's public signing key array in `jwks.keys`. The optional `algorithms` array restricts accepted signature algorithms and defaults to `["RS256"]`. Set the OIDC subject to restrict logins to an exact JWT `sub`.

Require TLS for control connections when using OIDC. In frpc, use `auth.method = "oidc"` and configure `auth.oidc` for your token provider. Leave the token unset on both sides to use the empty FRP protocol key. To use an explicit protocol key, set the console's **FRP Token** to the same value as frpc's `auth.token`. [frpc v0.72.0 OIDC settings](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml#L37)
