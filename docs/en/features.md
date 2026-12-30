# Features

[Documentation](README.md) · [简体中文](../zh-cn/features.md)

## Ingress and transports

| Ingress | Use |
| --- | --- |
| Native tunnels | Publish a TCP or UDP port on the gateway. For TCP to TCP or UDP to UDP, either the client or the gateway can connect to the target. |
| Route tunnels · Web Reverse Proxy | Publish pages, APIs, and WebSockets by domain and path. Use HTTP, HTTPS, or HTTP/3 at the gateway and HTTP, HTTPS, WS, or WSS upstreams. [Import and export Nginx and Pingora YAML routes](examples.md#import-and-export-web-routes). |
| Route tunnels · WebSocket to TCP/UDP | Match WS or WSS messages by domain and exact path. Each path can forward to up to eight TCP or UDP targets. |
| Route tunnels · HTTPS passthrough and TCPMUX | Both select a port from the pool and can [share a TCP listener with Web Reverse Proxy and WS/WSS](examples.md#share-one-port-across-protocols). HTTPS passthrough routes by SNI and the target handles TLS. TCPMUX routes by HTTP CONNECT target name and optional username. |
| Visitor mapping | Authorized clients provide a local entry point. STCP carries TCP, SUDP carries UDP, and XTCP tries a direct connection and can keep a second path ready. New connections try the standby path if the primary fails, then fall back to the gateway relay. |

Device control, native work relays, and visitor sessions use mutual TLS 1.3 with ML-DSA-87 certificates, `MLKEM1024` key exchange, and the `TLS_AES_256_GCM_SHA384` cipher suite. The management Web UI uses HTTP on `9650/TCP`, and native device enrollment uses PQC HTTP/3 on `9650/UDP`.

Work relays default to TCP/TLS, QUIC, WS with inner TLS, and WSS on `9652`, and KCP on `9654/UDP`. Each mapping can select a relay protocol or inherit the provider default. For IPv4 deployments, XTCP probes use `9653/UDP` by default. When direct negotiation succeeds, traffic travels between the clients. Otherwise the visitor connects to `9653` and the gateway forwards traffic through the provider’s work relay. While using the relay, the client keeps retrying direct connections at least 15 seconds apart by default. New connections use the direct path once it recovers. MQTT 5 relay connections to the broker support `plain`, `tls`, and `pqc` (default). Control and work streams always use an independent inner layer with mutual PQC authentication. [Configuration reference](reference.md#geox-data-download-proxies-and-mqtt-relays)

## Mappings and access control

Public business HTTPS, WSS, and HTTP/3 use only conventional [ECDSA P-256, P-384, or RSA](acme.md#key-sources-and-algorithms) site certificates. Administrators can [upload a certificate or configure automatic issuance](examples.md#deploy-business-certificates), set renewal and expiry alerts, and download chains and private keys separately for the current certificate and up to five previous versions.

- Assign devices, mappings, and public domains in the console. Control access through account roles and resource ownership.
- Native connections authenticate with client certificates and a transport token. Download each client's certificate ZIP after adding it in the console. Grant private mapping access per device and use security groups to filter source CIDRs, protocols, and ports.
- With [Server direct](reference.md#server-direct), the gateway connects to reachable targets without a registered client. Regular users need the corresponding configuration permissions and resource grants.
- Mappings that use a client take effect after that client acknowledges them. View the active revision, listener status, and revision history in the mapping details.
- Set up [periodic health checks and alerts](operations.md#target-health-checks-and-alerts) for native TCP/UDP mappings, business routes, and WebSocket to TCP/UDP paths. Choose TCP, UDP, TLS, HTTP, HTTPS, WS, or WSS and view the results for each target.
- Configure multiple backends for native-port mappings or public routes. Use mapping-wide and per-connection limits to control bandwidth.

## Managed extensions and virtual networking

From **Clients → List** (客户端 → 列表), open a client's details and select **Plugins and Virtual Networking** (插件与虚拟网络) to apply its configuration. The `listen` value controls the TCP listener for a plugin or virtual-network provider. It may use a concrete unicast address on the current host, `0.0.0.0`, or `[::]`. A link-local IPv6 address may include a numeric interface scope, such as `[fe80::1%3]:18090`, and that interface must exist in the client network namespace. The port must be nonzero, and the client network namespace must be able to bind the address. The default examples use `127.0.0.1` to limit exposure, and mappings target that configured address on the provider. A regular SOCKS5 listener follows the same rule. A dynamic target created by a SOCKS5 `BIND` request must still be a loopback address. Built-in types cover static files, Unix domain sockets, HTTP and SOCKS5 proxies with target allowlists, HTTP and HTTPS reverse proxying, and TLS-to-raw TCP. Files live under `plugin-assets/files`, credentials and TLS material under `plugin-assets/secrets`, and Unix sockets under `plugin-assets/sockets`. Plugin TLS termination uses the same TLS configuration. On Linux and macOS, virtual networking connects two devices' TUN interfaces over STCP and installs a host route to the specified peer. [Examples](examples.md)

## Monitoring

Under **Clients → List**, check CPU, memory, and disk usage for each native client. Select a name to see the report time, CPU core count, and capacities. For containers, CPU and memory each indicate whether the reading uses a container limit or the visible host. [Configure per-client resource alerts](operations.md#client-resource-monitoring-and-alerts).

Under **Tunnel Mappings → Active Links**, filter current connections by type, mapping path, or address. Inspect the source, devices, transport, duration, and traffic in both directions. With the relevant mapping permission, you can disconnect one link, apply extra inbound or outbound rate limits, or restore the default. Mapping and device limits still apply. An XTCP direct link represents the QUIC connection between two devices.

Under **Tunnel Mappings → Activity Logs**, inspect business connections that are still being established, active, or already closed. Each record includes the source IP and port, source address, start, establishment, and disconnect times, duration, bytes in both directions, and UDP datagram counts. It also identifies the mapping, ingress protocol, provider and visitor, whether the target is a client or a server-direct connection, the final status, and the close reason. When a security group evaluated the request, the record includes the allow or deny decision, matched rule index, and rule content.

Activity logs support an exact source-IP filter and CIDR matching such as `192.168.0.0/16`. Combine it with a time range, mapping, protocol, connection status, security action, or client filter. Open a record to view its complete connection timeline and transfer counters. Denied requests are retained with no establishment time or transfer bytes.

Under **Security Groups → Activity**, inspect every connection evaluated by a selected security group, including allowed and denied requests. The list shows the matched rule, source IP, tunnel mapping, client or server-direct target, and connection timeline. The security-group IP filter also accepts CIDR ranges. Activity logs follow mapping and security-group permissions. Country, region, operator, and ASN fields are filled asynchronously when the configured GeoX data contains a match.

In **Clients → List**, select **Edit** in the client's row to change its name. To replace the enrollment key, open **Client Key** in the client details, enter or generate a new key, and confirm with your current password or authenticator code. After saving, update `client_key` on the client for its next enrollment.

**Replacing the enrollment key disconnects this client's current sessions.** The old key, native device certificates and previous certificate ZIPs become invalid. Pending enrollment and certificate rotations are cancelled. The client ID, mappings and security groups remain in place. Direct native clients can enroll again with the new key and `root.pem`. Clients that use a certificate ZIP, including MQTT clients, must download and deploy a fresh certificate and private key. Update the corresponding access credentials for FRP and Neutrino clients.

Open **Management** (管理) in the client details to view its access state. Confirm a pause or resume with your authenticator code or your current password if two-factor authentication is off. Select an event in **Client Logs** (客户端日志) to view its full details and original record, or download retained logs as JSONL. Open **Details** (详情) in **Configuration records** (配置记录) to view the selected record and the operation timeline.

**Resources → MQTT Relays** (资源 → 中继 MQTT) shows each relay's configuration state and live device counts for online, waiting, connecting, and retrying devices, along with recent connection and failure times. [MQTT relays](reference.md#geox-data-download-proxies-and-mqtt-relays)

Operations monitoring, proxy diagnostics, and traffic history are under **Status** (运行状态). The server can expose Prometheus metrics and health endpoints. Alert rules can notify DingTalk, WeCom, Lark, webhooks, or SMTP recipients of events such as device disconnects and upcoming certificate expiry. [Configuration reference](reference.md)

Select **Test** in the notification channel list to send a test notification with the saved channel configuration and view its delivery record.

In **IP Bans → Ban Rules**, a system administrator can select **Test**, enter an IP address, and see the matching active rules and their expiration times. The check is read-only.

## System settings

Open **System → System Settings** (系统 → 系统设置) and choose a tab.

- **General** (常用) sets the theme to system, light, or dark. The browser saves this preference.
- **Appearance** (外观) previews and edits the site name, light and dark logos, and favicon. You can also restore the defaults. Saved changes apply to the console and sign-in page.
- **System Information** (系统信息) shows the site name and running version.
- **Activity Logs** sets the activity-log retention period in days. The default is `30` days. The server periodically removes connection records older than the configured period based on their disconnect time. Reducing the period takes effect at the next cleanup run and does not terminate active connections.
- **Backup** (备份) lets system administrators configure S3-compatible object storage and schedule online backups. Administrators can download or delete archives and use them to restore the complete database. The gateway temporarily closes its listeners during an in-place restore. [Operations and recovery](operations.md#backup-and-restore)
