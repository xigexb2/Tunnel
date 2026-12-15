# Concepts

[Documentation](README.md) · [简体中文](../zh-cn/concepts.md)

| Concept | Meaning |
| --- | --- |
| Gateway | Runs `server`, accepts device connections, and provides service ingress and the web console. |
| Client | A device added in the console and running `client`. |
| Provider | The client that connects to the target. With **Server direct** (服务器直连), the gateway connects to the target itself. |
| Visitor | A client authorized to use a private mapping through its own local listener. |
| Mapping | Defines the entry point, provider, and private target. Native mappings use gateway TCP or UDP ports. Routed mappings use domains and paths. Visitor mappings open local listeners on authorized clients. |
| Account | The built-in administrator `admin` and users the administrator creates as needed. Users manage devices and mappings according to role grants and resource ownership. |

A client can provide a service through one mapping and access another device's service through a different mapping. For visitor mappings, grant access per device under **Details → Access Authorization**.

## Management ingress and device identity

Public browsers use the HTTPS site on Nginx. Nginx uses a publicly trusted certificate and forwards management requests over HTTP to the server's `9650/TCP` listener. Direct clients use PQC HTTP/3 on `9650/UDP` to obtain a device certificate or transport token, then establish a mutual TLS control connection on `9651/TCP`. [HTTPS management access](../../deploy/README.en.md#https-management-access) · [Binary tunnel protocols](reference.md#binary-tunnel-protocols)

On first startup, the server uses the root certificate and private key to issue the Tunnel CA and saves it in the database. The Tunnel CA issues gateway and client certificates. These certificates use ML-DSA-87. Tunnel device connections use `MLKEM1024` key exchange and the `TLS_AES_256_GCM_SHA384` cipher suite over TLS 1.3 and QUIC. XTCP direct-connect leases also use ML-DSA-87 signatures. A native client can use the public root certificate and enrollment key to generate its private key locally and submit a CSR. It can also use a pre-issued certificate ZIP from the console. Keep the identity directory, enrollment key, trust material, and connection settings across restarts. [Add and start a client](setup.md#add-and-start-a-client)

## Hooks, plugins, and virtual networking

Server hooks call loopback HTTP services for admission decisions or notifications alongside the built-in identity and permission checks. Client plugins and virtual-network providers bind local TCP listeners from their configuration. `listen` may use a concrete unicast address on the current host, `0.0.0.0`, or `[::]`. The port must be nonzero, and the client namespace and operating system determine whether the address can actually be bound. The default examples use `127.0.0.1` to limit exposure, and mappings target the configured listener address. A regular SOCKS5 listener follows the same rule, while a dynamic target created by a SOCKS5 `BIND` request must still be a loopback address. On Linux and macOS, managed virtual networking connects the two TUN interfaces over authorized STCP. [Server hooks](../../crates/tunnel-gateway/src/server_hooks.rs) · [Virtual network example](examples.md#connect-two-devices-over-a-virtual-network)

[Setup](setup.md) · [Examples](examples.md)
