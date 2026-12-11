# Connect an FRP client

[Documentation](README.md) · [简体中文](../zh-cn/frp.md)

This guide uses the official frpc v0.72.0. Start Tunnel with `--frp-enabled` to enable FRP. The control address defaults to `0.0.0.0:9657` over TCP. If you set another `--frp-control` address, update the client's `serverPort`. [frp v0.72.0](https://github.com/fatedier/frp/releases/tag/v0.72.0)

## Configure Tunnel

1. Initialize and start Tunnel. Register a provider device in the console, make sure the device and its owner account are active, and record the device ID. [Setup](setup.md)
2. Under **Resources → Port Resources**, register and enable `16022`. Authorize its port group for the provider or its account. Allow frpc to reach `9657/TCP` and visitors to reach `16022/TCP`. [Port pool](reference.md#server-configuration)
3. Create an FRP token file containing one line. Deploy the same contents on Tunnel and frpc and restrict read access. Set up a TLS PEM certificate chain for the FRP hostname and its matching private key. Deploy the issuing CA to frpc.
4. Set `TUNNEL_FRP_PROVIDER` to the device ID from step 1 and start Tunnel. This command uses the existing `server.yml` and database.

```sh
server --config ./server.yml run \
  --frp-enabled \
  --frp-provider "$TUNNEL_FRP_PROVIDER" \
  --frp-auth-token-file ./frp.token \
  --frp-tls-force \
  --frp-tls-cert-file ./frp-server.pem \
  --frp-tls-key-file ./frp-server.key
```

FRP requests use the port permissions of the configured device and its owner. The frpc `user` field sets the FRP proxy name namespace. TCP and UDP proxy listeners use the Tunnel business bind address, which `--native-bind` can override, and share the port pool with native mappings. With a nonzero `remotePort`, Tunnel binds the requested port or rejects registration if the port is unregistered, unauthorized, or unavailable. With `remotePort = 0`, Tunnel allocates an available authorized port and returns it in the registration response.

## Configure frpc

Save `frpc.toml` on the machine running SSH. This example uses an SSH service at `127.0.0.1:22` on that machine.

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

## Dedicated proxy listeners

Use `--frp-http` for HTTP host routing, `--frp-https` for HTTPS SNI passthrough, and `--frp-tcpmux` for TCPMUX with HTTP CONNECT. For every listener you enable, register and authorize its exact, nonzero TCP port in **Resources → Port Resources**. Its IP must match `--native-bind`. For example, `--native-bind 0.0.0.0 --frp-http 0.0.0.0:18080` uses the authorized TCP port `18080`. Tunnel binds the port when the first proxy of that type registers and returns it to the pool when the last such proxy closes.

Set the matching proxy `type` on frpc. For HTTP and HTTPS, set `customDomains` or configure a server suffix with `--frp-subdomain-host` and set the proxy's `subdomain`. Point the domain to the Tunnel server. The target handles TLS on HTTPS passthrough. For TCPMUX, set `multiplexer = "httpconnect"` and list the CONNECT target host in `customDomains`. With `--frp-tcpmux-passthrough`, the target receives the CONNECT request. [frpc v0.72.0 example configuration](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## OIDC authentication

Set `--frp-auth-oidc-file` to a JSON file with the token issuer (`issuer`, an HTTPS URL), expected `audience`, and a `jwks` object containing the issuer's public signing keys in its `keys` array. The optional `algorithms` array restricts accepted signature algorithms and defaults to `["RS256"]`. Set `--frp-auth-oidc-subject` to the exact JWT `sub` allowed to use the device in `--frp-provider`. Tunnel loads the policy and signing keys at startup.

Keep TLS required on Tunnel when using OIDC. On frpc, use `auth.method = "oidc"` and configure `auth.oidc` for your token provider. Leave `--frp-auth-token-file` and `auth.token` unset to use the default empty FRP protocol key with OIDC. To use an explicit protocol key, set `--frp-auth-token-file` on Tunnel and match its contents in `auth.token` on frpc. [frpc v0.72.0 OIDC settings](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml#L41)
