# Configuration and CLI reference

[Documentation](README.md) · [简体中文](../zh-cn/reference.md) · [Installation and startup](setup.md)

This reference describes strict PQC configuration at `b880c5f`. For historical `v0.0.1` deployments, use the documentation for that tag. When migrating from classical certificates, switch the binaries and CA material on both peers in the same maintenance window. [Current server parameters](https://github.com/xigexb2/Tunnel/blob/b880c5f/apps/server/src/run.rs) · [Historical v0.0.1](https://github.com/xigexb2/Tunnel/tree/v0.0.1)

Tunnel-managed TLS listeners use ML-DSA-65 chains and `X25519MLKEM768`. Front-end Nginx holds the public certificate for the management web interface. With business HTTPS passthrough, the target service completes the handshake. MQTT brokers, business HTTPS upstreams, and metrics scrapers have their own trust and algorithm requirements. [TLS implementation](https://github.com/xigexb2/Tunnel/blob/b880c5f/crates/tunnel-pki/src/tls.rs)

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

### Other server configuration keys

| Key | Default | Purpose |
| --- | --- | --- |
| `database_url` | — | PostgreSQL or MySQL connection string. You can also provide it through `TUNNEL_DATABASE_URL`. |
| `gateway_node_id` | — | Wait for a lease as an HA candidate with PostgreSQL or MySQL. Use 1–64 ASCII letters, digits, dots, underscores or hyphens. Environment variable `TUNNEL_GATEWAY_NODE_ID`. |
| `pki` | — | External PKI directory. Supply either a fixed transport token or a token ring. |
| `root_ca_pem_path` / `root_ca_key_path` | `cert/root.pem` / `cert/root.key` | Managed startup or rotation with a directly configured signing root. Set `ROOT_CA_PEM_PATH` and `ROOT_CA_KEY_PATH`. For offline signing import `managed_pki_seed` and use `TUNNEL_PKI_SUCCESSOR_DIR` for successors. |
| `device_key_secret_file` | — | Server-side secret file used to protect client key records. The default is `data/secrets/device-key.secret`. Environment variable `TUNNEL_DEVICE_KEY_SECRET_FILE`. |
| `transport_token_file` | — | Fixed transport token file for external PKI. |
| `transport_token_ring_file` | — | Rotatable transport token ring for external PKI. Mutually exclusive with the fixed token. |
| `flow_batch_devices` | `256` | Number of device, credential and mapping combinations scanned per batch, 1–1024. |
| `mqtt_profiles` | — | Optional deployment file for MQTT broker profiles. Set with `--mqtt-profiles` or `TUNNEL_MQTT_PROFILES`. Restart the server after editing the file. You can also manage relays under **Resources → MQTT Relays**. [Server MQTT settings](#geox-data-download-proxies-and-mqtt-relays) |
| `device_web` / `device_web_host` | — | Shared mutual-TLS web listener for control, relay and access, paired with its one allowed DNS name or IP. Set both fields together. |
| `quic_relay` | Same as `relay` | Override the QUIC relay UDP address. |
| `tcp_relay` / `ws_tls_relay` | — | Dedicated TCP/TLS work relay, or WebSocket work relay with mutual TLS inside. |
| `public_trusted_proxy_ip` / `native_trusted_proxy_ip` | `[]` | Lists of trusted upstream proxy IPs for public and native TCP ingress respectively. |
| `native_max_ports_per_provider` | `0` | Maximum active native mappings per provider. Use `0` for no per-provider limit. |
| `relay_handshake_timeout_ms` / `relay_ticket_timeout_ms` | `5000` / `8000` | Dedicated relay handshake and work-ticket binding deadlines, each 100–30,000 ms. |
| `relay_tcp_keepalive_secs` | `0` | TCP idle seconds before keepalive. `0` disables it or set 5–600. |
| `relay_quic_idle_timeout_secs` | `300` | QUIC idle timeout, 10–900 seconds. |
| `relay_quic_keepalive_secs` | `0` | Disabled by default on the server. A nonzero value must be below the local QUIC idle timeout. |
| `relay_quic_max_streams` | `256` | Maximum incoming bidirectional streams per QUIC work connection, 1–256. |
| `relay_kcp_mtu` | `1200` | KCP MTU, 576–1,400 bytes. |
| `relay_kcp_idle_timeout_secs` | `300` | KCP idle timeout, 10–900 seconds. |
| `metrics` | — | Dedicated Prometheus listener. Requires a token file and TLS for non-loopback addresses. |
| `metrics_token_file` | — | Bearer token for metrics. Use 32 random bytes encoded as unpadded Base64URL. |
| `metrics_tls_cert` / `metrics_tls_key` | — | ML-DSA-65 PEM chain and matching private key. Configure both and enable `metrics`. A TLS scraper needs a trusted chain and `X25519MLKEM768`. |
| `oidc_server_file` | — | OIDC policy for control and access listeners. Environment variable `TUNNEL_OIDC_SERVER_FILE`. |
| `device_login_hook` / `control_heartbeat_hook` / `work_connection_hook` | `[]` | Lists of hook addresses for device login, control heartbeats and work connections. |
| `new_proxy_hook` / `close_proxy_hook` / `new_user_connection_hook` | `[]` | Lists of hook addresses for creating or changing mappings, closing mappings and admitting new application connections. |
| `<hook>_timeout_ms` / `<hook>_max_inflight` | `1000` / `32` | Append these suffixes to any full hook key above. The corresponding hook is required. Each chain allows 25–5,000 ms and 1–256 in-flight calls. |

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
| `root` | Public ML-DSA-65 root CA PEM file for initial enrollment. Use `--root` or `TUNNEL_CLIENT_ROOT`. This mode uses `client_key` and the root CA with a locally generated private key. |
| `data_path`, `log_path` | The data directory holds the client's local state and identity. See [Data and log directories](#data-and-log-directories). |
| `client_key` | Client key from the console. Set it directly in YAML or use the `TUNNEL_CLIENT_KEY` environment variable. Newly issued keys use 64 lowercase hexadecimal characters. |
| `web_endpoint` | Gateway HTTPS origin for direct HTTP/3, such as `https://api.tunnel.example.com:9650`. Use the scheme, hostname, and optional port. The implicit port is `9650/UDP`. The client uses this origin to obtain the transport token and update certificate trust. You can also set it with `--web-endpoint` or `TUNNEL_CLIENT_WEB_ENDPOINT`. |
| `web_ca` | Optional PEM file for the CA used to verify the gateway certificate. When set, this file determines trust for enrollment. Otherwise, the client trusts both its stored Tunnel CA and the certificate at its configured `tunnel_ca` path. On first launch, the client uses `tunnel-ca.pem` from the ZIP. You can also set `--web-ca`. |
| `relay_endpoint` / `relay_endpoints` | Primary and additional provider work relay addresses. With neither set, the client prefers KCP on the control host at `9654/UDP`. If KCP is unavailable, it can switch to an authenticated relay on `9652/TCP`. A different primary relay adds the default KCP address on its own host. Explicit addresses take precedence. |
| `control_heartbeat_secs` | Client control heartbeat interval. Defaults to 10 seconds and accepts 1–300 seconds. |
| `source_ip`, `dns_server` | Optional outbound source IP or DNS server. |
| `log_level` | Log level. Both binaries also accept `TUNNEL_LOG_LEVEL`. |

### Other client configuration keys

| Key | Default | Purpose |
| --- | --- | --- |
| `upstream_proxy` | — | HTTP CONNECT or SOCKS5 proxy URL without credentials. Mutually exclusive with `upstream_proxy_file`. |
| `upstream_proxy_file` | — | Regular UTF-8 file containing the proxy URL, up to 2,050 bytes. Use this field for credentials. |
| `use_environment_proxy` | `false` | Allow the dialer to consult proxy environment variables when no explicit proxy is configured. |
| `relay_pool_size` | `0` | Prebuilt work connections, 0–8. A nonzero value requires a default relay. |
| `relay_multiplex` / `relay_compression` | `false` / `false` | Enable multiplexing or compression. Both require a default relay. |
| `relay_dial_timeout_ms` | `10000` | Overall dial budget for an authenticated work relay, 100–30,000 ms. |
| `relay_pool_idle_ms` | `3000` | Retention for idle pooled connections, 1,000–30,000 ms. |
| `relay_pool_refill_ms` | `500` | Refill interval and retry delay, 100–10,000 ms and below the pool idle time. |
| `relay_yamux_max_streams` | `32` | Total streams opened per Yamux carrier, 1–32. |

The client also accepts these environment variables. Docker Compose uses them to pass connection addresses and credentials.

| Environment variable | Purpose |
| --- | --- |
| `TUNNEL_CLIENT_ENDPOINT` | Control address, corresponding to `endpoint`. Its hostname or IP address must match the configured gateway address. |
| `TUNNEL_CLIENT_ROOT` | Published root CA PEM path for native enrollment, corresponding to `root`. |
| `TUNNEL_CLIENT_KEY` | Console-issued client key. |
| `TUNNEL_CLIENT_CERTIFICATE` | Path to the client PEM certificate chain, corresponding to `certificate`. Use a container path when running in Docker. |
| `TUNNEL_CLIENT_CERTIFICATE_KEY` | Path to the client PEM private key, corresponding to `certificate_key`. |
| `TUNNEL_CLIENT_TUNNEL_CA` | Path to the Tunnel CA certificate, corresponding to `tunnel_ca`. |
| `TUNNEL_CLIENT_WEB_CA` | Gateway CA PEM path used for certificate verification, corresponding to `web_ca`. |
| `TUNNEL_CLIENT_RELAY_ENDPOINT` | Optional work relay address, corresponding to `relay_endpoint`. |
| `TUNNEL_CLIENT_RELAY_ENDPOINTS` | Comma-separated additional work relay URLs, corresponding to `relay_endpoints`. |
| `TUNNEL_CLIENT_WEB_ENDPOINT` | Gateway HTTPS origin for direct HTTP/3, corresponding to `web_endpoint`. |

The server and client use explicit CLI flags first, then environment variables, the configuration file, and built-in defaults. Environment variables generally use `TUNNEL_<KEY>` for the server and `TUNNEL_CLIENT_<KEY>` for the client, with the key in uppercase. Both binaries use the directory variables below. Configure mappings and access in the console. The client receives its authorized configuration after connecting.

Use `server run --help`, `client --help`, and `client run --help` from the same build to inspect its options. The client file parser handles `includes` and `mqtt`. The file key `relay_endpoints` maps to the repeatable `--relay-alternate-endpoint` option.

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
| `server init-pki-root --output DIR` | Generate the ML-DSA-65 root certificate and private key in the offline directory. |
| `server init-pki --pki DIR --offline-root OFFLINE_DIR` | Sign the initial online Tunnel CA from an offline root. |
| `server issue-pki-successor --offline-root DIR --output NEXT_DIR` / `server stage-pki --help` | Issue a successor CA offline and prepare staged root rotation material. |
| `server migrate-managed-pki --candidate DIR --host HOST` | Import a prepared PQC CA into the existing managed deployment while the service is stopped. |
| `server init-admin` / `server export-openapi` / `server admin --help` | Initialize the local administrator, export the API schema, or inspect supported management commands. |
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

Supply a dedicated ML-DSA-65 CA for the broker. The broker must support TLS 1.3 and `X25519MLKEM768`. When the broker requires client authentication, provide the ML-DSA-65 certificate and private key together. The inner MQTT tunnel uses the device certificate and Tunnel CA from the ZIP.

### MQTT file fields

| Key | Purpose |
| --- | --- |
| `mqtt.server_name` | DNS name or IP matching the tunnel gateway certificate SAN. |
| `mqtt.topics.namespace` / `mqtt.topics.device` | Topic namespace and device identifier, each 1–80 ASCII letters, digits, hyphens, or underscores. |
| `mqtt.broker.host` / `mqtt.broker.port` / `mqtt.broker.client_id` | Broker hostname or IP, nonzero TLS port, and MQTT Client ID. The deployment archive sets these required file fields. |
| `mqtt.broker.ca_pem` | Required ML-DSA-65 CA file for the broker. Relative paths resolve from the file containing the `mqtt` block. |
| `mqtt.broker.username` / `mqtt.broker.password_file` / `mqtt.broker.password` | For password authentication, set the username and choose either a password file or an inline password. |
| `mqtt.broker.client_cert_pem` / `mqtt.broker.client_key_pem` | Matching ML-DSA-65 certificate chain and private key when the broker requires mutual TLS. |

## Management API

See the [management API guide](management-api.md) for exporting the contract, authenticating requests, and working with project scope.

Management endpoints use the `/api/v1` prefix. `GET /api/v1/openapi.json` serves the OpenAPI definition. `server export-openapi` exports the same contract offline. Browser session cookies expire after 24 hours by default. Automation can use a project service account with `Authorization: Bearer <token>`. Browser write requests require `X-Xigexb-Request: 1`. Use `X-Xigexb-Project` to choose a project in the browser.

The browser uses a single-use encryption challenge to encrypt console account passwords before submission. Use HTTPS to access the console over the network. On the server itself, you can use a loopback address. The server stores password hashes using Argon2id with independently generated random salts. By default, sign-in requires a CAPTCHA after five consecutive password verification failures.

Administrators can use Security → Security Management to set password rules, failure and CAPTCHA thresholds, and ban duration and capacity. They can review or clear login failures and add, edit, or remove IP bans. Password rules apply when a new password is set.

Administrators can use System → Accounts and Permissions to assign page and action permissions to platform roles. The console uses the effective grants to display menus and controls, and the management API checks authorization on each operation. In a project, the project role and resource ownership also apply.

Run `server admin --token-file project.token status` locally to query project status. Use `devices` and `mappings` to list those resources.
