# Connect an FRP client

[Documentation](README.md) · [简体中文](../zh-cn/frp.md)

This guide uses official frpc v0.72.0. Add a record under **Clients → List** for each frpc instance. Two frpc processes on the same host each have their own client ID, key, certificate and private key. [frp v0.72.0](https://github.com/fatedier/frp/releases/tag/v0.72.0)

## Enable FRP and add an instance

1. As an administrator, enable FRP under **System → Compatibility Clients → FRP**. Generate a gateway certificate with the public hostname or IP in its SAN, or upload a certificate chain and matching private key. FRP manages its own trust material. Native clients use their Tunnel PQC certificates and Neutrino has its own JKS truststore.
2. Register and enable a business port under **Resources → Port Resources**. This example uses `16022/TCP`. Authorize the port or its group in the FRP business port policy. Allow frpc to reach the control endpoint and visitors to reach the business port. [Port pool](reference.md#server-configuration)
3. Add an FRP client under **Clients → List** and enter a name. In the instance details, issue its client certificate or import a certificate signed by a trusted CA and the matching private key. Issue, rotate and revoke certificates per client record.
4. Open **Configuration and certificates** for the instance. The export uses the Tunnel client ID as `clientID` and its client key as `auth.token`. Choose the transport, check the public hostname and port that frpc can reach, and add any proxies to publish. Use the external port when Docker or NAT remaps the gateway port.
5. Preview or copy `frpc.toml`, or download the deployment bundle. Place `frpc.toml`, the gateway trust certificate `frp-ca.pem`, this instance's certificate `frpc-cert.pem`, and its private key `frpc-key.pem` in the same working directory. Restrict read access to the configuration and private key. For an imported gateway certificate, check that the trust file includes the actual issuing CA.

## Configure frpc

This example forwards the gateway's `16022/TCP` to `127.0.0.1:22` on the frpc host. The shared TCP endpoint uses the gateway's `control` port, which defaults to `9651`. Keep the exported TLS first-byte marker so the gateway can identify FRP connections. Use the ID, key and certificate from the same client record.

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
- With `transport.protocol = "websocket"`, frpc opens TLS inside the connection after upgrading on `/~!frp`. With `"wss"`, frpc opens outer TLS before the upgrade. Use a dedicated FRP endpoint that supports WSS for that mode.
- KCP uses the native `kcp_relay` port (default `9654/UDP`) and authenticates the instance certificate with inner TLS. An existing dedicated FRP KCP listener can coexist with the shared one.
- QUIC uses the dedicated UDP listener configured on the system FRP tab and its TLS handshake. For NAT, enter the external FRP QUIC port in the export form. A UDP **business proxy** uses its own `[[proxies]]` entry and business port, and can run over a TCP control connection.
- For instance authentication, frpc presents its own certificate and matching private key and uses its instance token.

- TCP, WebSocket, WSS, and KCP require matching multiplexing settings. To turn it off, disable **Yamux** in the console and set frpc's `transport.tcpMux = false`.
- If you enable heartbeat or new work connection authentication, add `"HeartBeats"` or `"NewWorkConns"` to frpc's `auth.additionalScopes` respectively. [frpc v0.72.0 example configuration](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## HTTP, HTTPS, and TCPMUX listeners

On the **FRP** tab, set the HTTP listener address for host routing, the HTTPS listener address for SNI passthrough, and the TCPMUX listener address for HTTP CONNECT. Register and authorize each business port as described above. The listen IP must match the native business bind address. With a dedicated listener, Tunnel binds its port when the first proxy registers and releases it when the last proxy closes.

When retaining a dedicated legacy FRP control listener, with a native business bind address of `0.0.0.0`, set the control, HTTP, and HTTPS listener addresses to `0.0.0.0:9657` to share one TCP socket. Set TCPMUX to a dedicated address such as `0.0.0.0:15002`. Authorize `9657` and `15002` for business routes.

When HTTPS and the control listener share an address, set `transport.tls.disableCustomTLSFirstByte = false` for frpc over TCP/TLS. The listener routes handshakes with the FRP marker (`0x17`) to the control service and standard TLS handshakes to HTTPS routes. WebSocket can use TLS after the upgrade. WSS starts with a standard TLS handshake and requires separate control and HTTPS addresses. [FRP port reuse](https://gofrp.org/en/docs/features/common/server-manage/#port-reuse)

Set the matching proxy `type` on frpc. For HTTP and HTTPS, set `customDomains` or combine frpc's `subdomain` with the HTTP/HTTPS subdomain suffix in the console. Point the business domain to Tunnel. With HTTPS passthrough, the target completes the TLS handshake. For TCPMUX, set `multiplexer = "httpconnect"` and put the CONNECT target hostname in `customDomains`. Enable TCPMUX CONNECT forwarding to pass the CONNECT request to the target. [frpc v0.72.0 example configuration](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml)

## Move an existing frpc deployment

After upgrading, retain the existing listener and shared token or OIDC settings while moving instances one at a time. Create an FRP record for one frpc, issue its certificate and export its configuration. Restart that frpc, confirm it appears online in the console, and connect to its business port from a visitor host. Once every instance has moved, turn off the legacy listener in FRP settings.

## Legacy OIDC authentication

For an existing OIDC deployment, maintain its saved policy under client authentication. Specify the HTTPS issuer URL in `issuer`, the expected audience in `audience`, and the issuer's public signing key array in `jwks.keys`. The optional `algorithms` array restricts accepted signature algorithms and defaults to `["RS256"]`. Set the OIDC subject to restrict logins to an exact JWT `sub`.

Require TLS for control connections when using OIDC. In frpc, use `auth.method = "oidc"` and configure `auth.oidc` for your token provider. Leave the token unset on both sides to use the empty FRP protocol key. To use an explicit protocol key, set the console's **FRP Token** to the same value as frpc's `auth.token`. [frpc v0.72.0 OIDC settings](https://github.com/fatedier/frp/blob/v0.72.0/conf/frpc_full_example.toml#L37)
