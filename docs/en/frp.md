# Connect an FRP client

[Documentation](README.md) · [简体中文](../zh-cn/frp.md)

This guide uses the official frpc v0.72.0. Start Tunnel with `--frp-enabled` to enable FRP. The control address defaults to `0.0.0.0:9657` over TCP. If you set another `--frp-control` address, update the client's `serverPort`. [frp v0.72.0](https://github.com/fatedier/frp/releases/tag/v0.72.0)

## Configure Tunnel

1. Initialize Tunnel. Under **Resources → Port Resources**, register business port `16022` in an enabled port group. Allow frpc to reach `9657/TCP` and visitors to reach `16022/TCP`. [Setup](setup.md) · [Port pool](reference.md#server-configuration)
2. Add these top-level settings to the existing `server.yml`. Replace the example token, use the same token on frpc, and restrict read access to the file. Supply a PEM certificate chain for the FRP hostname and its private key. Give frpc the issuing CA certificate.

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

FRP business ports need enabled port-pool entries in enabled groups. A port passes FRP authorization if its group ID matches `frp_allow_port_groups` or its number matches `frp_allow_ports`. An empty policy grants access to zero business ports. The frpc `user` field namespaces FRP proxy names. TCP and UDP listeners use `native_bind` and share the port pool with native mappings. A nonzero `remotePort` specifies the exact port. Registration fails if the port is unregistered, unauthorized, or unavailable. With `remotePort = 0`, Tunnel allocates an authorized available port and returns it in the registration response. You can also set `frp_auth_token_file` to a file containing one line. If both settings are present, `frp_auth_token` takes precedence.

Both lists accept multiple items. Use the `id` values from the management API at `GET /api/v1/port-resources/groups` and individual port numbers or inclusive ranges.

```yaml
frp_allow_port_groups: ["PORT_GROUP_ID_1", "PORT_GROUP_ID_2"]
frp_allow_ports: [16022, "18080-18099", "18443-18449"]
```

## Configure frpc

Save `frpc.toml` on the machine running SSH. This example uses an SSH service at `127.0.0.1:22` on that machine.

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

Run these commands from the frpc working directory. After the proxy registers, connect from a host that can reach the gateway's business port. Use an account on the target SSH server.

```sh
frpc verify -c ./frpc.toml
frpc -c ./frpc.toml
```

```sh
ssh -p 16022 user@tunnel.example.com
```

To publish a UDP service, set the proxy `type` to `"udp"` and allow access to an available authorized UDP port. Set the frpc control transport independently of the proxy type. [frpc v0.72.0 example configuration](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## TCP load balancing

To share a TCP listener, give each FRP proxy a unique `name` and set the same `loadBalancer.group`, `loadBalancer.groupKey`, and `remotePort` on every member. If all members set `remotePort = 0`, the first member obtains an authorized port from the pool and the others use that same port. Clients with a different requested port or group key cannot join. The listener releases its port when the last member closes. [FRP v0.72.0 TCP group implementation](https://github.com/fatedier/frp/blob/v0.72.0/server/group/tcp.go)

## Connection options

- frpc defaults to FRP v1. Set `transport.wireProtocol = "v2"` on frpc to use v2. Tunnel's `--frp-wire-protocol auto` accepts either format. Set it to `v1` or `v2` to accept only that format.
- With `transport.protocol = "websocket"`, `transport.tls.enable = true` runs TLS inside WebSocket. With `"wss"`, TLS runs before the WebSocket upgrade. Both use the TCP control address and FRP's fixed path `/~!frp`.
- For KCP or QUIC, set the UDP address with `--frp-kcp` or `--frp-quic`. On frpc, set `transport.protocol` to `"kcp"` or `"quic"`, set `serverPort` to that UDP port, and allow it through the firewall. `transport.tls.enable = true` enables TLS inside KCP and loads the configured certificates and trust root for QUIC's TLS handshake.
- With TLS enabled, all five transports use the FRP server certificate supplied via `--frp-tls-cert-file` and `--frp-tls-key-file`. The example's `transport.tls.trustedCaFile` checks the server's certificate. If you set `--frp-tls-trusted-ca-file`, set `transport.tls.certFile` and `transport.tls.keyFile` on frpc to authenticate the client certificate.
- To turn off Yamux on TCP, WebSocket, WSS, or KCP, set both frpc's `transport.tcpMux` and Tunnel's `--frp-tcp-mux` to `false`.
- If you set `--frp-auth-heartbeats` or `--frp-auth-new-work-conns`, add `"HeartBeats"` or `"NewWorkConns"` to frpc's `auth.additionalScopes` respectively. [frpc v0.72.0 example configuration](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## HTTP, HTTPS, and TCPMUX listeners

Use `frp_http` in `server.yml` for HTTP host routing, `frp_https` for HTTPS SNI passthrough, and `frp_tcpmux` for TCPMUX with HTTP CONNECT. Register each business port in an enabled port group. Its IP must match `native_bind`. With a dedicated listener, Tunnel binds its port on first proxy registration and releases it when the last proxy closes.

HTTP and HTTPS can use the exact same socket address as `frp_control`. The control listener and business routes share one TCP socket, with port-pool authorization applied to business routes. TCPMUX uses a dedicated listener address. This configuration shares `9657` and exposes TCPMUX on `15002`.

```yaml
native_bind: "0.0.0.0"
frp_control: "0.0.0.0:9657"
frp_http: "0.0.0.0:9657"
frp_https: "0.0.0.0:9657"
frp_tcpmux: "0.0.0.0:15002"
frp_allow_ports: [9657, 15002]
```

When HTTPS and the control listener share an address, set `transport.tls.disableCustomTLSFirstByte = false` for frpc over TCP/TLS. The listener routes standard TLS handshakes to HTTPS and marked FRP handshakes to the control service. TLS inside WebSocket also works on the shared address. Outer WSS uses a control address separate from the HTTPS listener. [FRP v0.72.0 port reuse](https://gofrp.org/en/docs/features/common/server-manage/#port-reuse)

Set the matching proxy `type` on frpc. For HTTP and HTTPS, set `customDomains` or combine the server's `frp_subdomain_host` with the proxy's `subdomain`. Point the domain to Tunnel. The target handles TLS on HTTPS passthrough. For TCPMUX, set `multiplexer = "httpconnect"` and list the CONNECT target host in `customDomains`. With `frp_tcpmux_passthrough` enabled, the target receives the CONNECT request. [frpc v0.72.0 example configuration](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## OIDC authentication

Set `--frp-auth-oidc-file` to a JSON file with the token issuer (`issuer`, an HTTPS URL), expected `audience`, and a `jwks` object containing the issuer's public signing keys in its `keys` array. The optional `algorithms` array restricts accepted signature algorithms and defaults to `["RS256"]`. Use `--frp-auth-oidc-subject` to limit logins to an exact JWT `sub`. Tunnel loads the policy and signing keys at startup.

Keep TLS required on Tunnel when using OIDC. On frpc, use `auth.method = "oidc"` and configure `auth.oidc` for your token provider. Leave the token unset on both sides to use the default empty FRP protocol key with OIDC. To use an explicit protocol key, set `frp_auth_token` on Tunnel and match its value in `auth.token` on frpc. [frpc v0.72.0 OIDC settings](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml#L41)
