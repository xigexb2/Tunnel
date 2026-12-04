# Configuration and CLI reference

[Documentation](README.md) · [简体中文](../zh-cn/reference.md) · [Installation and startup](setup.md)

## Server configuration

`server run` reads `app.yml` or `server.yml` from the current directory, in that order. Set `--config` or `TUNNEL_SERVER_CONFIG` to select the file. YAML keys use underscores, so `--native-bind` becomes `native_bind`. CLI arguments and the corresponding environment variables override file settings. Relative paths resolve from the directory containing the file. [Server template](../../deploy/server.yml)

| Key | Purpose and default |
| --- | --- |
| `host` | Required gateway hostname or IP address that clients connect to. The gateway certificate includes it as a subject alternative name (SAN). The server reads `--host` first, then `TUNNEL_HOST`, then `host` from the configuration file. Startup fails if none supplies a value. |
| `database` | Defaults to `sqlite`. Select `postgres` or `mysql` and set the connection string through `TUNNEL_DATABASE_URL`. |
| `data_path`, `log_path` | [Data and log directories](#data-and-log-directories), shared by both binaries. |
| `flow_journal` | Persist pending traffic statistics batches. Defaults to `false`. When enabled, pending batches are saved in `flow-journal/` under the data directory. Enable it with `--flow-journal` or `TUNNEL_FLOW_JOURNAL=true`. |
| `managed_pki_seed` | PQC material to import on first installation. The directory contains `root.pem`, `issuer.pem`, and `issuer.key`. Set it with `--managed-pki-seed` or `TUNNEL_MANAGED_PKI_SEED`. [Offline issuance](setup.md#generate-a-root-ca) |
| `admin_password` | Initial administrator password. Also available as `--admin-password` or `TUNNEL_INIT_ADMIN_PASSWORD`. |
| `admin_password_file` | Optional initial administrator password file, read during administrator initialization. |
| `admin` | Defaults to `0.0.0.0:9650`. TCP serves the console and management API over cleartext HTTP. UDP serves device enrollment over PQC HTTP/3 with the gateway certificate. |
| `gateway` | Visitor ingress at `0.0.0.0:9653`. TCP carries WSS or TCP/TLS. UDP carries QUIC and XTCP probes. |
| `control` | Device control at `0.0.0.0:9651`. Uses mutual TLS over TCP and verifies the device transport token. |
| `relay` | Work relay at `0.0.0.0:9652`. TCP carries TCP/TLS, WS with inner TLS, or WSS. UDP carries QUIC. |
| `kcp_relay` | KCP work relay on `0.0.0.0:9654` (UDP) by default. Set this key to override the listen address or port. |
| `p2p_probe` | Optional dedicated XTCP probe listener. XTCP shares the gateway UDP listener by default. Clients use the address resolved from the gateway hostname and the probe listener's port. |
| `acme_lego`, `acme_staging` | Accepted for existing configurations. Tunnel's built-in Let's Encrypt DNS-01 issuance is disabled. Import externally issued ML-DSA-65 certificates for Tunnel TLS listeners, or manage public browser certificates in Nginx. |
| `ssh_gateway_listen` | When the separate SSH gateway runs on the same host, set the same `TUNNEL_SSH_GATEWAY_LISTEN` for both processes. The main server reserves that port number. SSH clients must support `mlkem768x25519-sha256`. Check with `ssh -Q kex`. The gateway uses OpenSSH Ed25519 keys for host and user authentication. |

The initial password is read in this order of precedence. Command-line options override environment variables, which override YAML or TOML. The direct settings are `--admin-password`, `TUNNEL_INIT_ADMIN_PASSWORD`, and `admin_password`. The optional file settings are `--admin-password-file`, `TUNNEL_ADMIN_PASSWORD_FILE`, and `admin_password_file`. A direct value takes precedence over a file at the same level. Remove the temporary password setting after administrator initialization.

The table lists binary defaults. With Docker bridge networking, publish listeners as needed for your deployment. [Nginx example](../../deploy/nginx-console.conf)

New installations start with an empty port pool and no port groups. Under **Resources → Port Resources**, create a port group and register an external port from `1–65535` before creating a native TCP or UDP mapping on that port. Tunnel reserves its own listener port numbers for both protocols. TCP and UDP can use the same business port number independently. The server starts listening when an enabled mapping takes effect. Binding a port depends on host availability and operating system permissions. Before deleting a group, move its ports to another group or remove them from the pool.

The server probes port binding in the pool every 45 seconds. Select **Test** on a row in **Port Resources** to check that port immediately.

On a new installation, **Resources → Common Targets → Service Ports** starts with presets for common open-source services in the administrator's personal workspace, such as PostgreSQL `5432`, Redis / Valkey `6379`, and MQTT `1883`. New accounts also receive presets in their personal workspaces. Upgrades preserve saved presets and keep the previous service port list for existing accounts.

Source address forwarding defaults to off for new native mappings and business routes. When enabled, Tunnel uses the HAProxy PROXY protocol v2 to send the original source IP address and port. Enable it only if the target service can parse the binary header.

TCP/UDP mappings to an HTTP, HTTPS, WS, or WSS target can set custom request headers to fixed values or the actual source IP address or port. Web reverse-proxy routes can also copy headers from the original incoming request into the forwarded request or response. If the referenced header is absent, the destination header keeps its existing value.

To create a visitor tunnel, select source client A and its listen address and port, then select destination client B and the target address and port. The source client must bind the socket before the mapping is saved. Select the ingress and target protocols separately. XTCP direct connections use TCP at both ends.

Nginx terminates public HTTPS. It can forward management requests over HTTP to `9650/TCP` or through `/run/xigexb-tunnel/admin.sock` on the same host. The TCP listener uses the actual peer IP. In socket mode, Nginx overwrites `X-Real-IP` with `$remote_addr`. Tunnel validates the header and uses `X-Forwarded-Proto: https` to set secure session cookies. Device enrollment uses the separate PQC HTTP/3 listener on `9650/UDP`. [Nginx example](../../deploy/nginx-console.conf) · [Deployment configuration](../../deploy/README.en.md#https-management-access)

### Web Reverse Proxy

Set the route's `listen_port` to an enabled and assigned port from the pool. Multiple domains and paths can share the TCP listener. Enable `web_tls` for HTTPS/WSS and configure the business certificate under **Domains and Certificates**. Set `web_http3` to listen on UDP on the same port. HTTP/3 requires TLS and the UDP port must be available for routing. When Nginx terminates TLS, forward requests to the business TCP listener and retain the `Host` and WebSocket upgrade headers. [Routing examples](examples.md)

### Fixed business listeners

Under **Mappings → Route Tunnels → Business Routes** (穿透映射 → 路由穿透 → 业务路由), select TCPMUX and choose an enabled, assigned TCP port from the pool. Multiple TCPMUX routes on the same port match by CONNECT target name and optional username. After upgrading, edit existing TCPMUX routes without a port and choose one before enabling them. Remove the former `tcpmux_proxy` startup setting before upgrading. [TCPMUX example](examples.md#share-a-tcp-entry-point-with-tcpmux)

Existing web routes without a selected port use `http_proxy` (HTTP/WS), `https_terminate` (HTTPS/WSS), and `https_http3` (HTTP/3) from the startup configuration. When Tunnel terminates TLS, upload each business domain's ML-DSA-65 certificate chain and private key under **Domains and Certificates**. Peers need support for `X25519MLKEM768`. HTTPS passthrough uses `https_proxy`. The gateway selects a route by SNI and the target service completes the TLS handshake. Dedicated WebSocket TCP/UDP routes also require the listener port to be registered. Fixed listeners bind when a corresponding route is enabled. Set `public_listen_always` to bind them at startup.

By default, the management listener bans a client IP for 30 days on its eleventh consecutive failed password verification and keeps up to 10,000 active bans. These limits can be changed under **Security → Security Management**. Bans are saved in the local data directory and survive a restart. When the list fills up, the listener evicts the oldest ban. It blocks requests from banned addresses before routing console pages, static assets, or management API calls. Active event streams end on their next update. Direct requests receive an empty HTTP 444 response and the HTTP/1.x connection closes. The Nginx deployment example closes the client connection immediately when the upstream returns 444.

## Binary tunnel protocols

Tunnel servers and clients automatically use binary protocol `v1`.

| Default port | Role and structured messages | Native ALPN | WSS subprotocol |
| --- | --- | --- | --- |
| `9651/TCP` | Business control. Device authentication, heartbeats, configuration, and acknowledgments | `xigexb-control/msgpack/1` and its control feature variants | `xigexb-tunnel.control.msgpack.v1` |
| `9652/TCP`, `9652/UDP`, and `9654/UDP` | Work relay. Relay authentication, work tickets, and stream negotiation | `xigexb-relay/msgpack/1` (TLS), `xigexb-relay/quic-msgpack/1` (QUIC) | `xigexb-tunnel.relay.msgpack.v1` |
| `9653/TCP` and `9653/UDP` | Visitor access. Visitor authentication, authorized mapping selection, and session negotiation | `xigexb-visitor/msgpack/1` (TLS and QUIC) | `xigexb-tunnel.visitor.msgpack.v1` |

WebSocket carriers with inner TLS use the role-specific subprotocols `xigexb-tunnel.control-inner-tls.msgpack.v1`, `xigexb-tunnel.relay-inner-tls.msgpack.v1`, or `xigexb-tunnel.visit-inner-tls.msgpack.v1`. The inner TLS session negotiates the corresponding native ALPN.

Control, work relay, and visitor sessions use separate v1 protocols and MessagePack for structured messages. Business payloads are forwarded as bytes or datagrams. The management API exchanges JSON over cleartext HTTP. Device enrollment exchanges JSON over direct PQC HTTP/3.

- **Version and capabilities.** Verify the role and protocol generation at connection setup. Enable optional capabilities after negotiation. Send future optional fields or messages only to peers that advertise the corresponding capability. Changes that break the wire contract require a new protocol generation.
- **Authentication and compression.** Device sessions use TLS 1.3 with mutual ML-DSA-65 certificate authentication and `X25519MLKEM768` key exchange. Work relays negotiate DEFLATE separately for business frames. Compression is used on frames where it reduces the payload size, and decoding enforces a decompressed-size limit. Control and authentication frames are sent directly after protocol encoding.

### Release compatibility

Starting with binary protocol v1, verify connections between older and newer servers and clients in the same application major when they share the same certificate and handshake policy. Features supported by both peers continue to work. New features depend on the negotiated capabilities.

Application and wire protocol versions are independent. Peers negotiate the application protocol after the TLS handshake. For upgrades within the same trust policy, upgrade the server first and confirm that existing clients reconnect and their mappings work before upgrading clients in batches.

The cutover from classical certificates to strict PQC changes both the trust material and available handshake algorithms. Strict PQC endpoints reject classical certificates and peers that only support classical key exchange during TLS negotiation. Provision the new identities before switching both peers in the same maintenance window. To roll back, restore matching previous versions of both peers and their pre-cutover backups. [Generate PQC deployment material](setup.md#generate-a-root-ca) · [Release checks](../../deploy/compat/README.md#严格-pqc)

Client details show the last successful protocol generation and handshake time. When a server supports multiple generations, check clients and connections on each node before retiring the older generation. Confirm the status of offline clients without a recorded handshake. [Release checks](../../deploy/compat/README.md)

### Structured message frames

| Field | Bytes | Encoding |
| --- | ---: | --- |
| Start marker | 2 | `A9 B8` |
| Version and role | 1 | High 4 bits are version `1`. Low 4 bits are the role. Control `1`, work relay `2`, visitor `3` |
| Control word | 1 | `0` in v1 |
| Sequence | 2 | Big-endian `u16`. Each direction of each logical stream starts at `0` and wraps after `65535` |
| Command | 1 | `u8`. Handshakes use `0x01`–`0x06`. Request codes start at `0x10` and response codes at `0x40` |
| Payload length | 3 | Big-endian `u24`, the length of the MessagePack payload in bytes |
| Payload | Variable | Structured MessagePack message |
| Checksum | 4 | Big-endian IEEE CRC32, covering the version and role byte through the end of the payload |
| End marker | 2 | `C3 D7` |

Structured frames have 16 bytes of fixed overhead and a maximum total length of 71,680 bytes. Command numbers stay stable within a protocol generation. Application streams and datagrams use business data frames. CRC32 detects frame corruption. TLS provides authentication and tamper protection. [Command definitions](../../crates/tunnel-protocol/src/binary/message.rs)

## Client configuration

The native client reads `app.yml` or `client.yml` from the current directory, in that order. Set `--config` or `TUNNEL_CLIENT_CONFIG` to select the file. The container starts with the bundled `/app/app.yml`. Use `includes` to load separate files. Each relative path resolves from the file that declares it. Declare each key once across all files. [Native client template](../../deploy/client.yml) · [Container deployment](../../deploy/README.en.md#client)

| Key | Purpose |
| --- | --- |
| `endpoint` | Device control endpoint, for example `tls://api.tunnel.example.com:9651`. The hostname or IP address must match the server's `host` setting for TLS certificate verification. |
| `certificate` | Client certificate chain extracted from the ZIP downloaded in the console. The template uses `cert/client.pem`. |
| `certificate_key` | Client PEM private key. The template uses `cert/client.key`. |
| `tunnel_ca` | Tunnel CA certificate. The template uses `cert/tunnel-ca.pem`. |
| `root` | Path to the public ML-DSA-65 root certificate for a native client. You can also set `--root`. Use the registration key to enroll over direct HTTP/3. Omit the three client PEM options. |
| `data_path`, `log_path` | The data directory holds the client's local state and identity. See [Data and log directories](#data-and-log-directories). |
| `client_key` | Client key from the console. Set it directly in YAML or use the `TUNNEL_CLIENT_KEY` environment variable. Newly issued keys use 64 lowercase hexadecimal characters. |
| `web_endpoint` | Gateway HTTPS origin for direct HTTP/3, such as `https://api.tunnel.example.com:9650`. Use the scheme, hostname, and optional port. The implicit port is `9650/UDP`. The client uses this origin to obtain the transport token and update certificate trust. You can also set it with `--web-endpoint` or `TUNNEL_CLIENT_WEB_ENDPOINT`. |
| `web_ca` | Optional PEM file for the CA used to verify the gateway certificate. When set, this file determines trust for enrollment. Otherwise, the client trusts both its stored Tunnel CA and the certificate at its configured `tunnel_ca` path. On first launch, the client uses `tunnel-ca.pem` from the ZIP. You can also set `--web-ca`. |
| `relay_endpoint` / `relay_endpoints` | Primary and additional provider work relay addresses. With neither set, the client prefers KCP on the control host at `9654/UDP`. If KCP is unavailable, it can switch to an authenticated relay on `9652/TCP`. A different primary relay adds the default KCP address on its own host. Explicit addresses take precedence. |
| `control_heartbeat_secs` | Client control heartbeat interval. Defaults to 10 seconds and accepts 1–300 seconds. |
| `source_ip`, `dns_server` | Optional outbound source IP or DNS server. |
| `log_level` | Log level. Both binaries also accept `TUNNEL_LOG_LEVEL`. |

The client also accepts these environment variables. Docker Compose uses them to pass connection addresses and credentials.

| Environment variable | Purpose |
| --- | --- |
| `TUNNEL_CLIENT_ENDPOINT` | Control address, corresponding to `endpoint`. Its hostname or IP address must match the configured gateway address. |
| `TUNNEL_CLIENT_KEY` | Console-issued client key. |
| `TUNNEL_CLIENT_CERTIFICATE` | Path to the client PEM certificate chain, corresponding to `certificate`. Use a container path when running in Docker. |
| `TUNNEL_CLIENT_CERTIFICATE_KEY` | Path to the client PEM private key, corresponding to `certificate_key`. |
| `TUNNEL_CLIENT_TUNNEL_CA` | Path to the Tunnel CA certificate, corresponding to `tunnel_ca`. |
| `TUNNEL_CLIENT_WEB_CA` | Gateway CA PEM path used for certificate verification, corresponding to `web_ca`. |
| `TUNNEL_CLIENT_RELAY_ENDPOINT` | Optional work relay address, corresponding to `relay_endpoint`. |
| `TUNNEL_CLIENT_RELAY_ENDPOINTS` | Comma-separated additional work relay URLs, corresponding to `relay_endpoints`. |
| `TUNNEL_CLIENT_WEB_ENDPOINT` | Gateway HTTPS origin for direct HTTP/3, corresponding to `web_endpoint`. |

The server and client use explicit CLI flags first, then environment variables, the configuration file, and built-in defaults. Environment variables generally use `TUNNEL_<KEY>` for the server and `TUNNEL_CLIENT_<KEY>` for the client, with the key in uppercase. Both binaries use the directory variables below. Configure mappings and access in the console. The client receives its authorized configuration after connecting.

## Data and log directories

| Configuration key | CLI flag | Environment variable | Default location |
| --- | --- | --- | --- |
| `data_path` | `--data-path` | `TUNNEL_DATA_PATH` | `data/` beside the executable, or `/app/data` in Docker. |
| `log_path` | `--log-path` | `TUNNEL_LOG_PATH` | `logs/` beside the data directory, or `/app/logs` in Docker with the default data path. |

The program creates missing directories on startup. With only `data_path` set to `/srv/tunnel/state`, logs go to `/srv/tunnel/logs`. If you use custom paths inside a container, mount writable directories at those paths. The program reads startup configuration and external certificates from their respective configured paths.

## Common commands

| Command | Purpose |
| --- | --- |
| `server run --config server.yml` | Start the gateway, console, and configured listeners. |
| `server inspect-database` / `server backup-sqlite` | Inspect database version and migration status or create a SQLite snapshot during downtime. |
| `client --config client.yml verify` | Check the client key, relay configuration, and certificate offline. If the client already has a local certificate, verify it and report its expiry time. |
| `client --config client.yml run` | Connect to the gateway and run authorized mappings. |
| `client --config client.yml status` / `reload` / `stop` | Query, reload, or stop the local instance for this data directory. |

Run `server run --help`, `server --help`, or `client --help` for the full options supported by your binary.

## GeoX data, download proxies, and MQTT relays

Under **Security → GeoX Data**, configure geolocation lookups and automatic updates. The default interval is 24 hours and the minimum is 30 minutes. The GeoIP, GeoSite, Country MMDB, and ASN URLs default to the upstream HTTPS assets from MetaCubeX. Each source can be customized or reset.

Security groups and login ban rules accept an IP address, CIDR range, `GEOIP,CN` (mainland China), `GEOIP,!CN` (known locations outside mainland China), `GEOIP,LAN` (local network), or `IP-ASN,13335` (autonomous system number). For the United States or Japan, use `GEOIP,US` or `GEOIP,JP`. The GeoSite file can be updated, and source rules match the source IP address. A ban rule can be permanent or expire at a configured time.

Under **System → Proxy Configuration**, register an HTTP, HTTPS, SOCKS5, or SOCKS5H proxy. Downloads try the configured backup chain in order after a failure. The system rejects circular backup chains.

Under **Resources → MQTT Relays**, register each broker with its address, authentication, topic namespace, and TLS configuration. Bind an MQTT relay when enrolling an MQTT client, then apply the new client configuration. Supply a client certificate and private key when the broker requires mutual TLS. Mappings can select MQTT as the work relay for that target. The mapping editor also provides access to the relay configuration.

## Management API

Management endpoints use the `/api/v1` prefix. `GET /api/v1/openapi.json` serves the OpenAPI definition. `server export-openapi` exports the same contract offline. Browser session cookies expire after 24 hours by default. Automation can use a project service account with `Authorization: Bearer <token>`. Browser write requests require `X-Xigexb-Request: 1`. Use `X-Xigexb-Project` to choose a project in the browser.

The browser uses a single-use encryption challenge to encrypt console account passwords before submission. Use HTTPS to access the console over the network. On the server itself, you can use a loopback address. The server stores password hashes using Argon2id with independently generated random salts. By default, sign-in requires a CAPTCHA after five consecutive password verification failures.

Administrators can use Security → Security Management to set password rules, failure and CAPTCHA thresholds, and ban duration and capacity. They can review or clear login failures and add, edit, or remove IP bans. Password rules apply when a new password is set.

Administrators can use System → Accounts and Permissions to assign page and action permissions to platform roles. The console uses the effective grants to display menus and controls, and the management API checks authorization on each operation. In a project, the project role and resource ownership also apply.

Run `server admin --token-file project.token status` locally to query project status. Use `devices` and `mappings` to list those resources.
