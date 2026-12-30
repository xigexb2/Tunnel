# Configuration and CLI reference

[Documentation](README.md) · [简体中文](../zh-cn/reference.md) · [Installation and startup](setup.md)

Native Tunnel device TLS listeners negotiate TLS 1.3 with ML-DSA-87 certificate authentication, `MLKEM1024` key exchange, and the `TLS_AES_256_GCM_SHA384` cipher suite. QUIC uses AES-128-GCM for Initial packets as specified by RFC 9001 and the negotiated cipher suite for handshake and application data. Front-end Nginx holds the public certificate for the management web interface. With business HTTPS passthrough, the target service completes the handshake. MQTT brokers, business HTTPS upstreams, and metrics scrapers have their own trust and algorithm requirements. [TLS implementation](../../crates/tunnel-pki/src/tls.rs) · [RFC 9001 §5.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.2)

## Server configuration

`server run` reads `app.yml` or `server.yml` from the current directory, in that order. Set `--config` or `TUNNEL_SERVER_CONFIG` to select the file. YAML keys use underscores, so `--native-bind` becomes `native_bind`. CLI arguments and the corresponding environment variables override file settings. Relative paths resolve from the directory containing the file. [Server template](../../deploy/server.yml)

| Key | Purpose and default |
| --- | --- |
| `host` | Required gateway hostname or IP address that clients connect to. The gateway certificate includes it as a subject alternative name (SAN). The server reads `--host` first, then `TUNNEL_HOST`, then `host` from the configuration file. Startup fails if none supplies a value. |
| `database` | Defaults to `sqlite` without a connection URL. For `postgres` or `mysql`, select the engine with `TUNNEL_DATABASE` or `--database` and supply `TUNNEL_DATABASE_URL`. Startup creates tables in an empty database. Changing databases does not migrate existing data. [Database examples](../../deploy/README.en.md#optional-databases) |
| `data_path`, `log_path` | [Data and log directories](#data-and-log-directories), shared by both binaries. |
| `tunnel_cert_path` | Root CA directory. Defaults to `cert/` under the working directory or `/app/cert` in the image. Run `server init-ca` to generate the root certificate and private key. To use another directory, set `TUNNEL_CERT_PATH` or `--tunnel-cert-path`. [Generate a root CA](setup.md#generate-a-root-ca) |
| `root_ca_pem_path` | Root certificate file, default `cert/root.pem`. Use `ROOT_CA_PEM_PATH` or `--root-ca-pem-path`. |
| `root_ca_key_path` | Root private key file, default `cert/root.key`. Use `ROOT_CA_KEY_PATH` or `--root-ca-key-path`. |
| `native_bind` | Local IP address for native TCP/UDP mappings and dynamic route listeners. Defaults to `0.0.0.0`. Each mapping or route selects its port from the pool. |
| `advertised_control_port`, `advertised_web_port` | External control and HTTP/3 enrollment ports for client configuration exports. For NAT or Docker port mappings, use the public port numbers. The hostname comes from `host`. |
| `advertised_relay_port`, `advertised_quic_port`, `advertised_kcp_port` | Public TLS, QUIC, and KCP ports in exported client configurations. FRP QUIC requires an enabled dedicated listener. The export form can override the public port. |
| `admin` | Defaults to `0.0.0.0:9650`. TCP serves the console and management API over cleartext HTTP. UDP serves device enrollment at the same address and port over PQC HTTP/3 with the gateway certificate. When Nginx proxies the TCP endpoint, Tunnel directly uses `X-Real-IP`, then the first value in `X-Forwarded-For`. |
| `gateway` | Visitor ingress at `0.0.0.0:9653`. TCP carries WSS or TCP/TLS. UDP carries QUIC and XTCP probes. |
| `control` | Device control at `0.0.0.0:9651`. Uses mutual TLS over TCP and verifies the device transport token. |
| `relay` | Work relay at `0.0.0.0:9652`. TCP carries TCP/TLS, WS with inner TLS, or WSS. UDP carries QUIC. |
| `kcp_relay` | KCP work relay on `0.0.0.0:9654` (UDP) by default. Set this key to override the listen address or port. |
| `p2p_probe` | Optional dedicated XTCP probe listener. XTCP shares the gateway UDP listener by default. Clients use the address resolved from the gateway hostname and the probe listener's port. |
| `ssh_gateway_listen` | When the separate SSH gateway runs on the same host, set the same `TUNNEL_SSH_GATEWAY_LISTEN` for both processes. The main server reserves that port number. SSH clients must support `mlkem768x25519-sha256`. Check with `ssh -Q kex`. The gateway uses OpenSSH Ed25519 keys for host and user authentication. This listener negotiates algorithms through SSH. |

### Other server configuration keys

| Key | Default | Purpose |
| --- | --- | --- |
| `database_url` | — | PostgreSQL or MySQL connection string. You can also provide it through `TUNNEL_DATABASE_URL`. |
| `pki` | — | External PKI directory to import at first installation. Supply an initial transport token or token ring. Subsequent starts use database materials. |
| `device_key_secret_file` | — | Optional device wrapping key file for first installation. The server generates the key if omitted and uses the database copy thereafter. Environment variable `TUNNEL_DEVICE_KEY_SECRET_FILE`. |
| `transport_token_file` | — | Initial fixed transport token file for importing external PKI. |
| `transport_token_ring_file` | — | Initial transport token ring for importing external PKI. Mutually exclusive with the fixed token. |
| `flow_batch_devices` | `256` | Number of device, credential and mapping combinations scanned per batch, 1–1024. |
| `mqtt_profiles` | — | Optional initial MQTT relay configuration file. Set with `--mqtt-profiles` or `TUNNEL_MQTT_PROFILES`. Tunnel imports the file when it initializes MQTT settings and loads the database on later starts. Each relay sets `security` for the broker connection. It defaults to `pqc`. Create or manage console-controlled relays under **Resources → MQTT Relays**. [Server MQTT settings](#geox-data-download-proxies-and-mqtt-relays) |
| `device_web` / `device_web_host` | — | Shared mutual-TLS web listener for control, relay and access, paired with its one allowed DNS name or IP. Set both fields together. |
| `quic_relay` | Same as `relay` | Override the QUIC relay UDP address. |
| `tcp_relay` / `ws_tls_relay` | — | Dedicated TCP/TLS work relay, or WebSocket work relay with mutual TLS inside. |
| `public_trusted_proxy_ip` / `native_trusted_proxy_ip` | `[]` | Lists of trusted upstream proxy IPs for public and native TCP ingress respectively. |
| `TUNNEL_SERVER_P2P_ASSISTED_FILE` | — | Server gateway JSON policy file for authorized XTCP assisted addresses. The old `TUNNEL_P2P_ASSISTED_FILE` name remains a compatibility alias, and both names cannot be set together. |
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
| `metrics_tls_cert` / `metrics_tls_key` | — | ML-DSA-87 PEM chain and matching private key. Configure both and enable `metrics`. A TLS scraper needs a trusted chain and support for `MLKEM1024` and `TLS_AES_256_GCM_SHA384`. |
| `oidc_server_file` | — | OIDC policy for control and access listeners. Environment variable `TUNNEL_OIDC_SERVER_FILE`. |
| `device_login_hook` / `control_heartbeat_hook` / `work_connection_hook` | `[]` | Lists of hook addresses for device login, control heartbeats and work connections. |
| `new_proxy_hook` / `close_proxy_hook` / `new_user_connection_hook` | `[]` | Lists of hook addresses for creating or changing mappings, closing mappings and admitting new application connections. |
| `<hook>_timeout_ms` / `<hook>_max_inflight` | `1000` / `32` | Append these suffixes to any full hook key above. The corresponding hook is required. Each chain allows 25–5,000 ms and 1–256 in-flight calls. |

On first startup with an empty database, the server uses the root certificate and key to issue the Tunnel CA and stores the online signing material in the database. The default directory requires no configuration. Set either a custom directory or individual file paths. File options take paths readable by the server. Never paste PEM contents into these options.

When initializing `admin`, supply a password of 12–256 bytes through `TUNNEL_INIT_ADMIN_PASSWORD` or `--admin-password`. The command-line option takes precedence. The server configuration file does not accept an initial password. Remove the setting after initialization. Subsequent sign-ins use the password hash stored in the database.

The table lists binary defaults. With Docker bridge networking, publish listeners as needed for your deployment. [Nginx example](../../deploy/nginx-console.conf)

New installations start with an empty port pool and no port groups. Under **Resources → Port Resources**, create a port group and register an external port from `1–65535` before creating a native TCP or UDP mapping on that port. The port pool accepts Tunnel service port numbers. The gateway reserves those numbers when checking native mappings. TCP and UDP can use the same business port number independently. The server starts listening when an enabled mapping takes effect. Binding a port depends on host availability and operating system permissions. Before deleting a group, move its ports to another group or remove them from the pool.

The server probes port binding in the pool every 45 seconds. Select **Test** on a row in **Port Resources** to check that port immediately.

On a new installation, **Resources → Common Targets → Service Ports** starts with presets for common open-source services for the administrator account, such as PostgreSQL `5432`, Redis / Valkey `6379`, and MQTT `1883`. New accounts also receive these presets.

Source address forwarding defaults to off for new native mappings and business routes. When enabled, Tunnel uses the HAProxy PROXY protocol v2 to send the original source IP address and port. Enable it only if the target service can parse the binary header.

TCP/UDP mappings to an HTTP, HTTPS, WS, or WSS target can set custom request headers to fixed values or the actual source IP address or port. Web reverse proxies use `request_header_rules` and `response_header_rules`. Rules can reference the original request headers received by the gateway. If a referenced header is absent, the destination header retains its value. To set a fixed upstream Host, provide `name: host`, `source: fixed`, and the desired value.

To create a visitor tunnel, select source client A and its listen address and port, then select destination client B and the target address and port. The source client must bind the socket before the mapping is saved. Select the ingress and target protocols separately. XTCP direct connections use TCP at both ends.

On macOS, new TCP listeners for visitors, FRP and Neutrino reject ports held by an overlapping wildcard or specific address. If the operating system still holds the port in `TIME_WAIT`, retry after it is released.

Nginx terminates public HTTPS and proxies HTTP to the server's `9650/TCP` listener. Tunnel directly uses `X-Real-IP`, then the first value in `X-Forwarded-For`, and falls back to the actual TCP peer when neither header is present. No Unix socket or runtime-directory mount is required. Device enrollment connects directly to the PQC HTTP/3 listener, which defaults to `9650/UDP`. Changing `admin` changes the address and port for both TCP management and UDP enrollment. [Nginx example](../../deploy/nginx-console.conf) · [Deployment configuration](../../deploy/README.en.md#https-management-access)

### Compatibility clients

Enable FRP or Neutrino under **System → Compatibility Clients** and configure the gateway certificate for each enabled protocol. Both protocols support generating a certificate or uploading a certificate chain and matching private key. Create and manage individual instances, mappings and deployment files under **Clients → List**. Disabling a protocol preserves existing records and removes that type from the new-client form. [FRP setup](frp.md) · [Neutrino Proxy setup](neutrino.md)

| Type | Instance authentication | Deployment files |
| --- | --- | --- |
| Native | `client_key` enrollment and PQC device certificate issued by the native Tunnel CA | `client.yml` and `cert/root.pem` for initial enrollment and automatic recovery |
| FRP | The instance's `clientID`, `auth.token` and matching client certificate | `frpc.toml`, `frp-ca.pem`, `frpc-cert.pem`, `frpc-key.pem` |
| Neutrino | New instances use the Tunnel ID as `client-id` and client key as `license-key` | `app.yml`, plus the protocol-wide `neutrino-trust.jks` for TLS |

The shared TCP endpoint follows `control` and defaults to `9651/TCP`. The compatibility protocols have their own TLS policies. Native peers negotiate their PQC handshake. Register and authorize business ports separately for each mapping or proxy. Changing an advertised port updates the address used by exported configurations while the server continues to bind its configured listener.

### Server direct

Select **Server direct** (服务器直连, `provider: "server"`) if the gateway can reach the target over IPv4. The server resolves the target name and connects without a registered client. Here `127.0.0.1` refers to the server’s network environment. Regular users with an enabled role and the relevant configuration permissions can use global ports or ports granted to their account. Client-specific port grants do not apply. Domain grants still apply.

Supported routes include native TCP to TCP and UDP to UDP, Web Reverse Proxy, HTTPS passthrough, TCPMUX, and WebSocket to TCP/UDP. Use either direct connections or clients throughout a backend group. Omit work relay protocol and compression settings for direct connections.

### Web Reverse Proxy

Set the route's `listen_port` to an enabled and assigned port from the pool. Multiple domains and paths can share the TCP listener. Enable `web_tls` for HTTPS/WSS and configure the business certificate under **Domains and Certificates**. Set `web_http3` to listen on UDP on the same port. HTTP/3 requires TLS and the UDP port must be available for routing. Using `force_https` requires `web_tls` on that port. When Nginx terminates TLS, forward requests to the business TCP listener and retain the `Host` and WebSocket upgrade headers. [Routing examples](examples.md)

Choose the public protocol and upstream protocol independently. For Web routes (`kind: "http"`), the rules below apply to both `target` and `backends[].target`. A route can mix HTTP with HTTPS or WS with WSS. Keep the two groups on separate routes.

| Upstream | Default ports | Accepted requests |
| --- | --- | --- |
| `http://`, `https://` | 80, 443 | HTTP requests and WebSocket upgrades |
| `ws://`, `wss://` | 80, 443 | WebSocket upgrades only |
| `host:port` | Explicit port required | HTTP with the incoming `Host` preserved by default |

- Targets may contain up to 512 bytes. Use an IPv4 address or ASCII domain name. URLs can include a path prefix of up to 128 bytes. Omit credentials, query strings, and fragments.
- Omitting the upstream path preserves the request path. An explicit path replaces the matching prefix and keeps the incoming query string. For example, with route prefix `/api/` and target `https://origin.example.com/v2/`, the gateway forwards `/api/items?id=1` as `/v2/items?id=1`.
- URLs default to the upstream host and any non-default port for `Host`. Use `web_proxy.host_mode` to change this behavior. Explicit header rewrites take precedence. HTTPS/WSS verifies the upstream certificate against the target host by default. Set `web_proxy.ssl_name` to override the verification name and SNI. Rewriting `Host` leaves the verification name unchanged.

Hyper handles HTTP/1.1 and HTTP/2 on the shared TCP listener. The gateway manages domains and entry certificates centrally. Upstream requests, responses, and WebSocket upgrades use [Pingora’s HTTP/1 client session](../../crates/tunnel-gateway/src/public_ingress/http/upstream.rs) (`pingora-core` and `pingora-http` 0.9.1). [Import and export web routes](examples.md#import-and-export-web-routes)

### Dynamic listeners and port sharing

Register, enable, and assign ports under **Resources → Port Resources**. Select a port for each entry under **Mappings → Route Tunnels**. Several protocols can share one TCP listener. Business ports require no server startup options. [Shared port example](examples.md#share-one-port-across-protocols)

| Console entry | Required port field | How Tunnel chooses a route on the same TCP port |
| --- | --- | --- |
| Business Routes · TCPMUX | `listen_port` | Plain HTTP CONNECT requests match the target name and optional username. |
| Business Routes · HTTPS passthrough | `listen_port` | Tunnel reads the SNI in the TLS handshake. The target service holds the certificate and completes the handshake. |
| WebSocket to TCP/UDP · WS or WSS | `port` | WebSocket upgrades match the protocol, exact domain, and exact path before falling back to Web Reverse Proxy. |
| Web Reverse Proxy | `listen_port` | HTTP requests match by domain and path. Tunnel terminates TLS when `web_tls` is enabled. |

On a given port, HTTPS passthrough and TLS termination for HTTPS or WSS must use non-overlapping SNI names. The TLS handshake precedes the HTTP request, so different URL paths cannot distinguish the two modes. Use different domains or ports. When Tunnel terminates business TLS, [configure a business certificate](examples.md#deploy-business-certificates) for each domain under **Domains and Certificates**.

HTTP and HTTPS reverse proxies can serve the same host and path. An HTTPS route with forced redirects also handles plaintext requests, so it conflicts with an HTTP route with the same matching criteria.

During the [one-way upgrade from official v0.0.1-v0.0.8](setup.md#upgrade-from-official-v001-v008), HTTP and TCPMUX retain `listen_port`, WS/WSS retain `port`, and HTTPS passthrough uses the port from the old `--https-proxy` address. The gateway rebuilds matching keys for TLS Web and passthrough routes while preserving route IDs, authentication, targets, and security groups. Port grants follow existing ownership. Shared listeners retain access for the original accounts only. TCP and UDP are checked independently. Overlapping domains for TLS termination and passthrough on the same port block the upgrade.

Existing deployments may initially retain `--http-proxy`, `--https-proxy`, `--https-terminate`, `--public-listen-always`, and their YAML or environment equivalents. After upgrade, `native_bind` and enabled routes control dynamic listeners. Existing installations keep the original identities and administrator. The old `--managed-pki-seed`, `TUNNEL_MANAGED_PKI_SEED`, `--admin-password-file`, `TUNNEL_ADMIN_PASSWORD_FILE`, and YAML `admin_password` and `admin_password_file` settings do not reinitialize identities or read old password files. Remove old options and initial passwords after verification. Retain database settings, certificates, and volumes.

Tunnel binds the port when the first route is enabled and releases it when the last route is disabled or deleted. The listener stays active while a provider is offline. After a restart, the server restores listeners for enabled routes. Native TCP mappings require exclusive use of their TCP port. UDP uses a separate allocation on the same number. Native UDP mappings and HTTP/3 cannot share a UDP port.

### ACME validation and credentials

Public HTTPS, WSS, and HTTP/3 terminated by Tunnel accept conventional ECDSA P-256, P-384, and RSA site certificates only. These public endpoints do not use PQC. The in-process ACME issuer supports HTTP-01 and DNS-01 with generated ECDSA, RSA2048, RSA3072, RSA4096, and RSA8192 keys. Administrators can [select issuers, six key types, and advanced DNS settings](acme.md). For manual uploads, supply the [complete PEM chain and matching private key](examples.md#upload-and-download).

Control connections and traffic forwarding between the managed server and native clients always require PQC, including mutual ML-DSA-87 certificate authentication and `MLKEM1024` key exchange. Changing the public certificate leaves both requirements intact.

For HTTP-01, send `provider: "http01"` and omit DNS provider and credential fields. The challenge path must be reachable on public `80/TCP`. DNS-01 validates domains through TXT records and supports wildcard issuance.

The table lists providers that support DNS-01. Maintain authentication fields under **Resources → DNS credentials**. Select a credential when configuring issuance or renewal. API requests use `credential_id` and the [corresponding ACME provider name](management-api.md#business-certificates-and-renewal).

| Provider | Credential provider ID | Credential fields for DNS-01 |
| --- | --- | --- |
| Cloudflare | `cloudflare` | `api_token` |
| Alibaba Cloud DNS | `ali_dns` | `access_key_id`, `access_key_secret` |
| Tencent Cloud DNSPod | `tencentcloud` | `secret_id`, `secret_key` |
| Amazon Route 53 | `route53` | `access_key_id`, `secret_access_key` |
| Huawei Cloud DNS | `huaweicloud` | `access_key_id`, `access_key_secret`, `region` |
| Baidu Cloud DNS | `baiducloud` | `access_key_id`, `access_key_secret` |
| DNS.LA | `dnsla` | `access_key_id`, `access_key_secret` |
| Gname | `gname` | `access_key_id`, `access_key_secret` |
| DigitalOcean | `digitalocean` | `api_token` |
| GoDaddy v3 | `godaddyv3` | `access_key_id`, `access_key_secret` |
| Porkbun | `porkbun` | `access_key_id`, `access_key_secret` |
| Linode | `linode` | `api_token` |
| Vultr | `vultr` | `api_token` |
| Vercel | `vercel` | `api_token` |
| Netlify | `netlify` | `api_token` |
| Gandi LiveDNS | `gandiv5` | `api_token` |

Alibaba Cloud uses `ali_dns` for credential storage and `alidns` for issuance and renewal. Route 53 dynamic DNS tasks also need `hosted_zone_id`. DNS-01 finds the zone automatically. For Tencent Cloud DNSPod validation, use a Tencent Cloud SecretId and SecretKey (`tencentcloud`). Traditional DNSPod tokens (`dnspod`) and custom webhooks work only with dynamic DNS. The `tencentcloud`, `dnsla`, and `gname` credentials are for DNS-01 only.

Each credential must contain 1–256 visible ASCII characters without spaces. Huawei Cloud’s `region` uses 1–64 lowercase letters, digits, or hyphens, beginning and ending with a letter or digit, for example `cn-north-4`. Send only fields required by the selected provider. Limit permissions to the DNS zones and actions needed for validation. [Issue and download](examples.md#deploy-business-certificates) · [Management API](management-api.md#business-certificates-and-renewal)

### Target health checks

Set `health_check` per mapping, business route, or conversion path. Each member is checked at its configured address and port. The provider’s `online` flag describes its control connection. Check `health` for the target’s availability. [Console setup and alert example](operations.md#target-health-checks-and-alerts)

| `kind` | Success condition |
| --- | --- |
| `tcp` | Establish a TCP connection to the target before timeout. |
| `udp` | Send one datagram and verify the first reply from the same target. |
| `tls` | Complete the TLS handshake and verify the certificate. Useful for HTTPS passthrough. |
| `http` | Send GET or HEAD and verify the status and any configured body conditions. A Web Reverse Proxy upstream with an HTTPS or WSS URL retains its TLS settings. |
| `https` | Verify TLS, then apply the HTTP status and optional body checks. |
| `ws` | Receive HTTP 101 over a plain connection and validate the WebSocket upgrade headers and handshake response. |
| `wss` | Verify TLS and then validate the WebSocket upgrade. |

- Set integer values for `interval_seconds` (1–3600), `timeout_seconds` (1–30, up to the interval), and `failure_threshold` (1–20 consecutive failures).
- All seven modes support `recovery_threshold` (1–20 consecutive successes, default 1) and optional `max_latency_ms` (1 to `timeout_seconds × 1000` milliseconds). Both take integers. Latency covers the entire probe, including connection setup. A probe exceeding the latency limit counts as a failure even if it finishes before the timeout.
- UDP targets require `udp` and other targets cannot use it. Each of `udp_payload_hex` and `udp_expect_hex` takes an even number of hex digits up to 1024 decoded bytes. An empty payload sends a zero-length datagram. An empty expectation accepts any reply. Otherwise the entire reply must match. No reply leads to a timeout.
- For HTTP, HTTPS, WS, and WSS, `path` defaults to `/` and accepts up to 512 bytes. It points directly at the origin and bypasses route prefix replacement. Optional `headers` allow up to 24 names and values totaling 8192 bytes. WS/WSS checks only verify the upgrade handshake and do not exchange application messages.
- Only HTTP and HTTPS accept `expected_statuses`. An empty list accepts 200–399. A custom list allows up to 32 distinct codes from 100 to 599. For TLS, HTTPS, and WSS, set `server_name` to a DNS name to override SNI and certificate verification without changing the destination address.

#### HTTP and HTTPS body checks

`method` defaults to `GET`. Choose `HEAD` to check headers and status only. Body conditions are unavailable with `HEAD`. With `GET`, configure either or both of these conditions. The status and all configured conditions must pass.

| Field | Requirement |
| --- | --- |
| `body_contains` | The body must contain the specified text. The required text itself cannot contain the forbidden text. |
| `body_not_contains` | The body must exclude the specified text. |

Each value must occupy 1–256 UTF-8 bytes and cannot consist entirely of whitespace. When a body condition is present, the gateway sends `Accept-Encoding: identity` and rejects a custom `Accept-Encoding` in `headers`. It examines at most the first 64 KiB of the body. If a longer response leaves the result undecided, the check fails with `body_too_large`. Prefer a health endpoint with a short text response. [Detect application failures with HTTP 200](operations.md#detect-application-failures-with-http-200)

#### Success and recovery

The initial status is `pending`. Failures below the threshold give `degraded`, and one success restores `healthy`. Once consecutive failures reach `failure_threshold`, the target becomes `unhealthy`. Only then must consecutive successes reach `recovery_threshold`. While recovering, the status remains `unhealthy` with reason `recovering`. Another failure resets the success count and keeps the target unhealthy.

Each member snapshot shows the latest check time (`checked_at_ms`), duration (`latency_ms`), and consecutive failure and success counts (`consecutive_failures` and `consecutive_successes`). Use `http_status` with `reason` to distinguish unexpected statuses, excess latency (`response_too_slow`), missing required text (`body_mismatch`), and forbidden text (`body_forbidden`).

### Management access limits

By default, the management listener bans a client IP for 30 days on its eleventh consecutive failed password verification and keeps up to 10,000 active bans. These limits can be changed under **Security → Security Management**. Bans are saved in the database and survive a restart. When the list fills up, the listener evicts the oldest ban. It blocks requests from banned addresses before routing console pages, static assets, or management API calls. Active event streams end on their next update. Direct requests receive an empty HTTP 444 response and the HTTP/1.x connection closes. The Nginx deployment example closes the client connection immediately when the upstream returns 444.

## Binary tunnel protocols

Tunnel servers and clients use MessagePack `v1` frames. The current connection protocol generation is `1`. Builds within the same protocol generation remain bidirectionally compatible. An older client can connect to a newer server, and a newer client can connect to an older server, with basic connection and forwarding available. New capabilities must be negotiated before use, so older peers are not required to understand unknown capabilities. A protocol generation is advanced only for an unavoidable wire incompatibility and must be called out in the release notes. Database format upgrades are separate, and an upgraded database must not be reopened by an older binary. [Generation definition](../../crates/tunnel-protocol/src/lib.rs) · [Handshake validation](../../crates/tunnel-transport/src/protocol_version.rs)

| Default port | Role and structured messages | Native ALPN | WSS subprotocol |
| --- | --- | --- | --- |
| `9651/TCP` | Business control. Device authentication, heartbeats, configuration, and acknowledgments | `xigexb-control/msgpack/1` and its control feature variants | `xigexb-tunnel.control.msgpack.v1` |
| `9652/TCP`, `9652/UDP`, and `9654/UDP` | Work relay. Relay authentication, work tickets, and stream negotiation | `xigexb-relay/msgpack/1` (TLS), `xigexb-relay/quic-msgpack/1` (QUIC) | `xigexb-tunnel.relay.msgpack.v1` |
| `9653/TCP` and `9653/UDP` | Visitor access. Visitor authentication, authorized mapping selection, and session negotiation | `xigexb-visitor/msgpack/1` (TLS and QUIC) | `xigexb-tunnel.visitor.msgpack.v1` |

WebSocket carriers with inner TLS use the role-specific subprotocols `xigexb-tunnel.control-inner-tls.msgpack.v1`, `xigexb-tunnel.relay-inner-tls.msgpack.v1`, or `xigexb-tunnel.visit-inner-tls.msgpack.v1`. The inner TLS session negotiates the corresponding native ALPN.

Control, work relay, and visitor sessions use separate v1 protocols and MessagePack for structured messages. Business payloads are forwarded as bytes or datagrams. The management API exchanges JSON over cleartext HTTP. Device enrollment exchanges JSON over direct PQC HTTP/3.

- **Version and capabilities.** Verify the role and protocol generation at connection setup. Enable optional capabilities after negotiation. Send future optional fields or messages only to peers that advertise the corresponding capability. Changes that break the wire contract require a new protocol generation.
- **Authentication, encryption, and compression.** Device sessions use TLS 1.3 with mutual ML-DSA-87 certificate authentication and `MLKEM1024` key exchange. The peers derive session keys per connection and protect control and application traffic with `TLS_AES_256_GCM_SHA384`. Work relays negotiate DEFLATE separately for business frames. Compression is used on frames where it reduces the payload size, and decoding enforces a decompressed-size limit. Control and authentication frames use the established encrypted connection after protocol encoding.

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

### Client resource reports

Once both peers confirm resource reporting through ALPN `xigexb-control/msgpack/resources/1` or the WSS header `x-xigexb-device-resources: 1` on an authenticated, ready control connection, the native client sends `Request::DeviceResources { report }` to the gateway. This one-way message uses fixed command byte `0x27` and operation name `device_resources`. It requires no reply and uses the current MessagePack v1 framing, handshake generation, and control port. Native clients connecting over MQTT use the same message. FRP and Neutrino clients do not send it. [Report fields and validation](../../crates/tunnel-protocol/src/device_resources/mod.rs)

- Sampling starts automatically when the control connection is ready. The first CPU percentage needs a short measurement interval. Reports then arrive every 15 seconds. No extra listener or mount is required.
- The gateway identifies the client from its control connection. Reports omit device IDs, hostnames, and paths. The gateway accepts valid samples from the current connection generation at least 10 seconds apart. Stale generations, excessive reports, and invalid values are discarded without refreshing the last valid sample time.
- The gateway timestamps samples on receipt and keeps up to 120 consecutive samples per client in memory. A gap longer than 45 seconds starts a new series. The latest sample expires after more than 45 seconds. Disconnects and control session replacement clear the samples. Raw samples are never written to the database. The management API returns the [latest resource snapshot](management-api.md#client-resource-snapshots), and [alert rules](operations.md#client-resource-monitoring-and-alerts) use actual samples within the observation window.

## Client configuration

The native client reads `app.yml` or `client.yml` from the current directory, in that order. Set `--config` or `TUNNEL_CLIENT_CONFIG` to select the file. The container starts with the bundled `/app/app.yml`. Use `includes` to load separate files. Each relative path resolves from the file that declares it. Declare each key once across all files. [Native client template](../../deploy/client.yml) · [Container deployment](../../deploy/README.en.md#client)

Native client files, environment variables, and CLI options use the same port rules. Use the `tunnel_server_*` keys and `TUNNEL_SERVER_*` variables for remote server endpoints. The primary endpoint may be a bare hostname. The client adds `tls://` and `9651/TCP`, then derives the Web and relay defaults from that host. IPv6 addresses must use the `[2001:db8::1]` or `[2001:db8::1]:9651` form. An explicit port overrides the defaults below. For a reverse proxy on port 443, use `https://api.tunnel.example.com:443`.

| Key | Scheme | Default port |
| --- | --- | --- |
| `tunnel_server_endpoint` | `tls://`, `tcp://`, `ws://`, `wss://`, or a bare hostname | `9651/TCP` |
| `tunnel_server_web_endpoint` | `https://` (HTTP/3) | `9650/UDP` |
| `tunnel_server_relay_endpoint`, `tunnel_server_relay_endpoints` | `tls://`, `ws://`, `wss://`, or `quic://` | `9652/TCP` or `9652/UDP` |
| `tunnel_server_relay_endpoint`, `tunnel_server_relay_endpoints` | `kcp://` | `9654/UDP` |

| Key | Purpose |
| --- | --- |
| `tunnel_server_endpoint` | Server primary endpoint, for example `api.tunnel.example.com`. A bare hostname defaults to `tls://` on `9651/TCP`. The hostname or IP address must match the server's `host` setting for TLS certificate verification. The old `endpoint` key remains compatible. |
| `certificate` | Client certificate chain extracted from the ZIP downloaded in the console. The template uses `cert/client.pem`. |
| `certificate_key` | Client PEM private key. The template uses `cert/client.key`. |
| `tunnel_ca` | Tunnel CA certificate. The template uses `cert/tunnel-ca.pem`. |
| `root` | Public ML-DSA-87 root certificate PEM file. Also available as `--root` and `TUNNEL_CLIENT_ROOT`. This setting selects root-based enrollment for native connections. The client submits its registration key and generates its private key locally. If the certificate expires or the identity becomes unusable, the client [automatically enrolls again](operations.md#certificate-rotation) with the current registration key and public root. MQTT connections use the PEM files from the deployment bundle. |
| `data_path`, `log_path` | The data directory holds the client's local state and identity. See [Data and log directories](#data-and-log-directories). |
| `client_key` | Client key from the console. Set it directly in YAML or use the `TUNNEL_CLIENT_KEY` environment variable. Newly issued keys use 64 lowercase hexadecimal characters. |
| `tunnel_server_web_endpoint` | Gateway HTTPS origin for direct HTTP/3, such as `https://api.tunnel.example.com`. You can set it with `--web-endpoint` or `TUNNEL_SERVER_WEB_ENDPOINT`. When omitted, the client derives `9650/UDP` from the primary endpoint. The old `web_endpoint` key and environment variable remain compatible. |
| `web_ca` | Optional PEM file for the CA used to verify the gateway certificate. When set, this file determines trust for enrollment. Otherwise, the client trusts both its stored Tunnel CA and the certificate at its configured `tunnel_ca` path. On first launch, the client uses `tunnel-ca.pem` from the ZIP. You can also set `--web-ca`. |
| `tunnel_server_relay_endpoint` / `tunnel_server_relay_endpoints` | Primary and additional server work relay addresses. When only the primary endpoint is set, the client derives the Web and relay defaults from its host. An unqualified `tunnel_server_relay_endpoint` host uses TLS as the primary, adds a same-port QUIC candidate, and uses the default `9654` KCP candidate. The server's KCP listener is independent of TLS/QUIC, so provide an explicit `kcp://` address when its port is customized. When the primary relay includes a scheme or additional relay addresses are supplied, the client prefers the listed schemes and ports and does not add another candidate for a listed protocol. When no primary relay is supplied, it still selects the primary using the default rules. The old `relay_endpoint` and `relay_endpoints` keys remain compatible. |
| `control_heartbeat_secs` | Client control heartbeat interval. Defaults to 10 seconds and accepts 1–300 seconds. |
| `source_ip`, `dns_server` | Optional outbound source IP or DNS server. |
| `log_level` | Log level. Both binaries also accept `TUNNEL_LOG_LEVEL`. |

### Other client configuration keys

| Key | Default | Purpose |
| --- | --- | --- |
| `upstream_proxy` | — | HTTP CONNECT or SOCKS5 proxy URL without credentials. Mutually exclusive with `upstream_proxy_file`. |
| `upstream_proxy_file` | — | Regular UTF-8 file containing the proxy URL, up to 2,050 bytes. Use this field for credentials. |
| `use_environment_proxy` | `false` | Allow the dialer to consult proxy environment variables when no explicit proxy is configured. |
| `relay_pool_size` | `0` | On-demand pool limit, 0–8. Zero disables spare connections. Values 0 and 1 use one multiplexing slot. Values 2–8 allow QUIC or Yamux to scale with load. A nonzero value requires a default relay. |
| `relay_multiplex` / `relay_compression` | `false` / `false` | Enable multiplexing or compression. Both require a default relay. |
| `relay_dial_timeout_ms` | `10000` | Overall dial budget for an authenticated work relay, 100–30,000 ms. |
| `relay_pool_idle_ms` | `3000` | Retention for multiplexed connections without live streams and unused spares, 1,000–30,000 ms. |
| `relay_pool_refill_ms` | `500` | Multiplexing cooldown, demand sampling window and initial retry delay, 100–10,000 ms and below the idle time. |
| `relay_yamux_max_streams` | `32` | Total streams opened per Yamux carrier, 1–32. |

The client also accepts these environment variables. Docker Compose uses them to pass connection addresses and credentials.

| Environment variable | Purpose |
| --- | --- |
| `TUNNEL_SERVER_ENDPOINT` | Server control address, corresponding to `tunnel_server_endpoint`. A bare host defaults to `tls://HOST:9651`. |
| `TUNNEL_CLIENT_ROOT` | Published root CA PEM path for initial native enrollment and automatic re-enrollment, corresponding to `root`. |
| `TUNNEL_CLIENT_KEY` | Console-issued client key. |
| `TUNNEL_CLIENT_CERTIFICATE` | Path to the client PEM certificate chain, corresponding to `certificate`. Use a container path when running in Docker. |
| `TUNNEL_CLIENT_CERTIFICATE_KEY` | Path to the client PEM private key, corresponding to `certificate_key`. |
| `TUNNEL_CLIENT_TUNNEL_CA` | Path to the Tunnel CA certificate, corresponding to `tunnel_ca`. |
| `TUNNEL_CLIENT_WEB_CA` | Gateway CA PEM path used for certificate verification, corresponding to `web_ca`. |
| `TUNNEL_SERVER_RELAY_ENDPOINT` | Optional server work relay address, corresponding to `tunnel_server_relay_endpoint`. |
| `TUNNEL_SERVER_RELAY_ENDPOINTS` | Comma-separated additional server work relay URLs, corresponding to `tunnel_server_relay_endpoints`. |
| `TUNNEL_SERVER_WEB_ENDPOINT` | Gateway HTTPS origin for direct HTTP/3, corresponding to `tunnel_server_web_endpoint`. |
| `TUNNEL_CLIENT_P2P_STUN_SERVER` | Client XTCP STUN candidates as a comma-separated list of `host:port` values, up to four entries. |
| `TUNNEL_CLIENT_P2P_ASSISTED_ADDRESS` | Authorized assisted IPv4 or IPv6 address used by client XTCP. |
| `TUNNEL_CLIENT_XTCP_PREWARM` | Enables client XTCP prewarming after authorization when set to `1`. |
| `TUNNEL_P2P_STUN_SERVER`, `TUNNEL_P2P_ASSISTED_ADDRESS`, `TUNNEL_XTCP_PREWARM` | Legacy client-local policy variables kept as compatibility aliases. Do not set them together with their `TUNNEL_CLIENT_*` counterparts. |
| `TUNNEL_CLIENT_ENDPOINT`, `TUNNEL_CLIENT_WEB_ENDPOINT`, `TUNNEL_CLIENT_RELAY_ENDPOINT(S)` | Compatibility aliases for v0.0.6 deployments. Use `TUNNEL_SERVER_*` for new deployments. |

The server and client use explicit CLI flags first, then environment variables, the configuration file, and built-in defaults. If a canonical endpoint key or environment variable appears together with its v0.0.6 compatibility alias, startup rejects the ambiguity instead of hiding it behind precedence. Remote server endpoints use `TUNNEL_SERVER_*`. Client identity, keys, certificates, and local policies remain under `TUNNEL_CLIENT_*`. Both binaries use the directory variables below. Configure mappings and access in the console. The client receives its authorized configuration after connecting.

Use `server run --help`, `client --help`, and `client run --help` from the same build to inspect its options. The client file parser handles `includes` and `mqtt`. The file key `tunnel_server_relay_endpoints` maps to the repeatable `--relay-alternate-endpoint` option. The old `relay_endpoints` key remains compatible.

## Data and log directories

| Configuration key | CLI flag | Environment variable | Default location |
| --- | --- | --- | --- |
| `data_path` | `--data-path` | `TUNNEL_DATA_PATH` | `data/` beside the executable, or `/app/data` in Docker. |
| `log_path` | `--log-path` | `TUNNEL_LOG_PATH` | `logs/` beside the data directory for SQLite servers and clients. MySQL and PostgreSQL servers default to `logs/` beside the executable. The container default is `/app/logs`. |

For a SQLite server, `data_path` holds only `state.db` and its WAL, SHM, and lock files. Place file logs outside the SQLite data directory. If `log_path` resolves to the SQLite data directory or a subdirectory, the server logs to the console only. The database stores runtime settings, accounts and permissions, managed certificates and keys, traffic data, and state snapshots. MySQL and PostgreSQL deployments use a dedicated database. Clients keep their identity and local state in their own data directory. Files in `logs/` are disposable operational logs. Startup configuration and explicitly referenced external inputs use their configured paths.

## Backup and restore

A system administrator can open **System → System Settings → Backup**. Full backup and restore require a single gateway with exclusive use of its database. Ordinary backups run online. An in-place restore temporarily closes gateway listeners.

- **Storage and schedule.** Store archives in S3-compatible object storage. Configure the endpoint, region, bucket, and credentials. Prefix and path-style addressing are optional. Use an HTTPS endpoint. A loopback IP can use path-style HTTP. Test upload, read, and cleanup access before saving. After configuring storage, scheduled backups run daily at midnight in `Asia/Shanghai` by default. Expiration is checked after each successful backup, with a default retention period of seven days.
- **Scheduled delays.** If a backup or restore is active at the scheduled time, the backup runs when the gateway becomes idle that same day. A service start or schedule change applies from the next scheduled time. If daylight saving time skips the scheduled time, the backup is due at the first valid time that day. When clocks turn back, the first occurrence of the scheduled time applies.
- **Archive contents.** Each `.tar.gz` contains `database.sql`, a complete logical dump of the dedicated database, and an integrity manifest. SQLite storage files, logs, and the backup directory are separate from the archive. Restrict read access because the database contains managed certificates and keys. Keep separate backups of startup configuration and explicitly referenced external inputs. Store the root private key offline.
- **Backup catalog.** The database holds the backup settings and archive catalog. An in-place restore reverts the settings and retains the current archive records. Set `TUNNEL_BACKUP_DIR` to customize the location of temporary job files and restore checkpoints. [Restore from S3 on a new host](operations.md#restore-from-s3-on-a-new-host)
- **Create, download, and restore.** Select **Manual Backup** to submit a job and download the archive when the record completes. The server checks the size and SHA-256 digest of downloads and verifies the archive again before restoration. Select a completed record and review the overwrite scope. Confirm with the administrator's two-factor code, or with the current password if two-factor authentication is off. Restore requires an archive from the same database engine and with the current schema. It replaces the database and removes application records created after the backup. Restoring a backup cannot downgrade the system. Never connect older programs to an upgraded database or volume. When the gateway returns, check the restore result, client connections, and mappings.
- **Delete an archive.** The gateway sends an S3 single-object delete request to the original bucket before removing the database record. If remote deletion fails, you can retry from that record. [Delete a backup](operations.md#delete-a-backup)

For native installations, make the tools for the selected database engine available on the server process's `PATH`. The repository's server images include SQLite, PostgreSQL, and MariaDB command-line tools. Include tools for your database engine when building a custom image.

| Database | Backup and restore tools |
| --- | --- |
| SQLite | `sqlite3` |
| MySQL | `mysqldump` and `mysql`, with `mariadb-dump` and `mariadb` as fallbacks. |
| PostgreSQL | `pg_dump` and `psql`. |

With MariaDB native tools, the MySQL `REQUIRED`, `VERIFY_CA`, and `VERIFY_IDENTITY` modes all verify the server certificate. Configure a trusted database certificate and connect using a hostname it covers.

Restoring an archive returns accounts, two-factor authentication settings, devices, and grants to the backup point. Review and reapply any suspensions and revocations made after that point before reopening the network endpoints. For recovery after a security incident, use controlled recovery in isolation. [Controlled recovery](operations.md#controlled-recovery)

## Choosing a time zone

Scheduled backups, job schedules, and daily notification quiet hours use the same searchable dropdown. It includes a fixed catalog of 419 IANA time zone identifiers. Search for an identifier such as `Asia/Singapore` or `America/New_York`, or use the Chinese display name for commonly selected cities. Search filters the list, and the form saves the selected item. [Time zone catalog](../../web/console/src/display/time-zone-ids.ts)

## Runtime status and metrics

Configure `metrics` and `metrics_token_file` to enable these endpoints on a dedicated listener. A non-loopback listener requires a PQC-capable TLS certificate chain and private key.

| Path | Check |
| --- | --- |
| `/healthz` | Returns `200` when the metrics listener is up. |
| `/readyz` | Checks the gateway's database connection. Returns `200` when the connection is available and `503` when the database is unavailable. |
| `/metrics` | Returns Prometheus text metrics after verifying the dedicated Bearer token. |

All three endpoints support GET and HEAD. Health and readiness queries are available directly. An in-place restore or other offline maintenance can temporarily close the metrics listener. [Metrics implementation](../../apps/server/src/metrics.rs) · [Backup and forwarding alerts](../../deploy/monitor/)

## Common commands

| Command | Purpose |
| --- | --- |
| `server --config server.yml run` | Start the gateway, console, and configured listeners. |
| `server init-ca` | Generate an ML-DSA-87 root certificate valid for 36,500 days and its private key in the certificate directory. Refuses to overwrite existing files. [Generate a root CA](setup.md#generate-a-root-ca) |
| `server init-pki --pki DIR --offline-root OFFLINE_DIR` | Optional offline signing utility. A standard installation issues the Tunnel CA automatically on first startup. |
| `server issue-pki-successor --offline-root DIR --output NEXT_DIR` / `server stage-pki --help` | Issue a successor CA offline and prepare staged root rotation material. |
| `server init-admin` | Initialize the local administrator with `TUNNEL_INIT_ADMIN_PASSWORD` or `--admin-password`. |
| `server export-openapi` | Export the API schema. |
| `server inspect-database` | Inspect the database format and schema. `schema_ready` is `null` for an empty database, `false` during initialization, and `true` when the current schema is ready. |
| `server restore-from-s3` | Restore an object storage archive into an empty database of the same engine and enter controlled recovery. |
| `server secure-recovery --help` / `server rewrap-notification-keys --help` | See the commands for controlled recovery and re-encrypting notification channel credentials. |
| `client --config client.yml verify` | Check the client key, relay configuration, and certificate offline. If the client already has a local certificate, verify it and report its expiry time. |
| `client --config client.yml run` | Connect to the gateway and run authorized mappings. |
| `client --config client.yml status` / `reload` / `stop` | Query, reload, or stop the local instance for this data directory. |

Run `server run --help`, `server --help`, or `client --help` for the full options supported by your binary.

## GeoX data, download proxies, and MQTT relays

Under **Security → GeoX Data**, configure geolocation lookups and automatic updates. The default interval is 24 hours and the minimum is 30 minutes. The GeoIP, GeoSite, Country MMDB, and ASN URLs default to the upstream HTTPS assets from MetaCubeX. Each source can be customized or reset.

Security groups and login ban rules accept an IP address, CIDR range, `GEOIP,CN` (mainland China), `GEOIP,!CN` (known locations outside mainland China), `GEOIP,LAN` (local network), or `IP-ASN,13335` (autonomous system number). For the United States or Japan, use `GEOIP,US` or `GEOIP,JP`. The GeoSite file can be updated, and source rules match the source IP address. A ban rule can be permanent or expire at a configured time.

Under **System → Proxy Configuration**, register an HTTP, HTTPS, SOCKS5, or SOCKS5H proxy. Downloads try the configured backup chain in order after a failure. The system rejects circular backup chains.

Under **Resources → MQTT Relays**, register each broker with its address, authentication, topic namespace, and connection mode. Bind an MQTT relay when enrolling an MQTT client, then apply the new client configuration. Supply a client certificate and private key when the broker requires mutual TLS. Mappings can select MQTT as the work relay for that target. The mapping editor also provides access to the relay configuration.

Select the broker mode with `security` in a server relay profile and `mqtt.broker.security` on the client. Omitting it selects `pqc`. In all three modes, inner control and work streams require mutual PQC authentication using the device certificate and Tunnel CA from the deployment bundle.

| `security` | Broker connection | Broker certificates |
| --- | --- | --- |
| `plain` | Plain MQTT 5 | Omit the CA, client certificate, and private key. |
| `tls` | Conventional TLS 1.2 or 1.3 | Omitting `ca_pem` uses built-in public roots. Setting it trusts only the supplied CA, including a private CA. |
| `pqc` | TLS 1.3 with `MLKEM1024` and `TLS_AES_256_GCM_SHA384` | An enabled relay requires an ML-DSA-87 broker CA. |

Check the configuration and runtime columns in the relay list. An enabled relay shows device counts for online, waiting, connecting, and retrying devices and timestamps for the latest successful connection, failure, and observation. When a device keeps retrying, use the last failure stage to check the broker connection, topic subscription, device TLS, authorization, or control stream. [MQTT activity endpoint](management-api.md#mqtt-relay-activity)

### MQTT file fields

| Key | Purpose |
| --- | --- |
| `mqtt.server_name` | DNS name or IP matching the tunnel gateway certificate SAN. |
| `mqtt.topics.namespace` / `mqtt.topics.device` | Topic namespace and device identifier, each 1–80 ASCII letters, digits, hyphens, or underscores. |
| `mqtt.broker.host` / `mqtt.broker.port` / `mqtt.broker.client_id` | Broker hostname or IP, nonzero port matching the selected mode, and MQTT Client ID. The deployment archive sets these required file fields. |
| `mqtt.broker.security` | `plain`, `tls`, or `pqc` (default). |
| `mqtt.broker.ca_pem` | Broker CA file. Required with `pqc`, optional with `tls`, omitted with `plain`. Relative paths resolve from the file containing the `mqtt` block. |
| `mqtt.broker.username` / `mqtt.broker.password_file` / `mqtt.broker.password` | For password authentication, set the username and choose either a password file or an inline password. |
| `mqtt.broker.client_cert_pem` / `mqtt.broker.client_key_pem` | For broker mutual authentication, supply a matching certificate chain and private key for the selected TLS mode. Omit both in `plain` mode. |

## Management API

See the [management API guide](management-api.md) for exporting the contract, using login sessions, and checking endpoint permissions.

Management endpoints use the `/api/v1` prefix. `GET /api/v1/openapi.json` serves the OpenAPI definition. `server export-openapi` exports the same contract offline. Session cookies expire after 24 hours by default. Write requests with a request guard require `X-Xigexb-Request: 1`.

The browser uses a single-use encryption challenge to encrypt console account passwords before submission. Use HTTPS to access the console over the network. On the server itself, you can use a loopback address. The server stores password hashes using Argon2id with independently generated random salts. By default, sign-in requires a CAPTCHA after five consecutive password verification failures.

Administrators can use Security → Security Management to set password rules, failure and CAPTCHA thresholds, and ban duration and capacity. They can review or clear login failures and add, edit, or remove IP bans. Password rules apply when a new password is set.

The built-in roles are Administrator (`admin`) and User (`user`). The first installation creates only the administrator account `admin`. The User role is disabled by default and starts with no grants. The administrator can open **System → Accounts and Permissions** to create users, grant page and action permissions, and enable the User role. The role switch and each account switch are independent. A user can sign in or use a session only while both are enabled. The management API authorizes each operation and enforces resource ownership for devices, mappings, and other account resources.

After signing in, open **Two-Factor Authentication** from the account menu. Verify your current password, add the displayed secret to your authenticator, and enter the generated code to finish enrollment. Enter a code to turn two-factor authentication off. Codes follow RFC 6238, use six ASCII digits, and change every 30 seconds.

Once enabled, sign-in requires both the account password and a two-factor code. Confirm sensitive operations such as password changes, user account changes, device access changes, device identity revocation, device certificate downloads, and backup restore with a two-factor code. Accounts without two-factor authentication use the current password. A successful verification consumes the code for that time step.

Enrollment generates 10 single-use recovery codes and displays them at that point for offline storage. The server stores only digests. If your authenticator is unavailable, submit your password, then use one recovery code to sign in. If you choose to reset two-factor authentication, this consumes the code and removes the old enrollment, including its remaining recovery codes. Sign in to enroll a replacement authenticator. Recovery codes are for sign-in and emergency reset. An authenticator code is required for normal sensitive confirmations and to turn off an active enrollment. [Management API](management-api.md#two-factor-authentication)
