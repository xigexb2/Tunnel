# Configuration and CLI reference

[Documentation](README.md) · [简体中文](../zh-cn/reference.md) · [Installation and startup](setup.md)

## Server configuration

`server run` reads `app.yml` or `server.yml` from the current directory, in that order. Set `--config` or `TUNNEL_SERVER_CONFIG` to select the file. YAML keys use underscores, so `--admin-secure-cookie` becomes `admin_secure_cookie`. CLI arguments and the corresponding environment variables override file settings. Relative paths resolve from the directory containing the file. [Server template](../../deploy/server.yml)

| Key | Purpose and default |
| --- | --- |
| `host` | Gateway DNS name or IP that clients connect to. Defaults to `127.0.0.1`. The gateway certificate uses this address. |
| `database` | Defaults to `sqlite`. Select `postgres` or `mysql` and set the connection string through `TUNNEL_DATABASE_URL`. |
| `data` | Data and managed identity directory. Defaults to `data`. The Compose example binds `./data` to the server's data directory. |
| `root_ca_pem_path`, `root_ca_key_path` | The initial root CA paths default to `cert/root.pem` and `cert/root.key`. Set `ROOT_CA_PEM_PATH` or `ROOT_CA_KEY_PATH` in the environment. |
| `managed_pki_seed` | Directory containing `root.pem`, `issuer.pem`, and `issuer.key` for first-time setup. |
| `admin_password_file` | Initial administrator password file. The server reads it when it initializes the administrator account. |
| `admin` | Defaults to `0.0.0.0:9650` on TCP and UDP. TCP serves HTTP/1.1 and cleartext HTTP/2 for the console and API. UDP serves HTTP/3 with the Tunnel gateway certificate. Enable `admin_secure_cookie` behind an HTTPS reverse proxy. |
| `admin_trusted_proxies` | Trusted reverse proxy IPs or CIDRs for the management API. Defaults to an empty list. Repeat `--admin-trusted-proxies` or set the comma-separated `TUNNEL_ADMIN_TRUSTED_PROXIES` environment variable. |
| `gateway` | Visitor ingress at `0.0.0.0:9653`. TCP carries WSS or TCP/TLS. UDP carries QUIC and XTCP probes. |
| `control` | Device control at `0.0.0.0:9651`. Uses mutual TLS over TCP and verifies the device transport token. |
| `relay` | Work relay at `0.0.0.0:9652`. TCP carries TCP/TLS, WS with inner TLS, or WSS. UDP carries QUIC. |
| `p2p_probe`, `p2p_advertise` | XTCP probes share the gateway UDP port by default. Set `p2p_advertise` to the client-reachable UDP address if its external mapping differs. `p2p_probe` can select a dedicated listener. |
| `http_proxy`, `https_proxy`, `https_terminate`, `tcpmux_proxy` | Enable HTTP domain routing, HTTPS passthrough, HTTPS termination, or an HTTP CONNECT listener. |
| `https_http3` | UDP address for HTTP/3 termination over QUIC. It can use the same port number as TCP `https_terminate`. Configure `https_identity_pem` or the pair `https_identity_chain_pem` and `https_identity_key_pem`. |
| `acme_lego` | Path to the lego executable for DNS-01 issuance. You can also set `TUNNEL_ACME_LEGO`. The server image includes lego. |
| `acme_staging` | Use the Let's Encrypt staging environment. Defaults to `false` and requires `acme_lego` or `TUNNEL_ACME_LEGO`. Enable it on a test instance with a separate database and data directory. Public browsers do not trust staging certificates. |
| `ssh_gateway_listen` | When the separate SSH gateway runs on the same host, set the same `TUNNEL_SSH_GATEWAY_LISTEN` for both processes. The main server reserves that port number. |
| `web` | Console static assets directory. Defaults to `web/console/dist`. |

The deployment template uses the `TUNNEL_INIT_ADMIN_PASSWORD` environment variable for the initial administrator password. If `admin_password_file` is configured, the server reads the file first. After the administrator account is initialized, subsequent starts can omit the variable.

The table lists binary defaults. Configure any host-to-container port mappings in Docker. Set `admin_secure_cookie` to `true` when you access the console through an HTTPS endpoint on Nginx. [Nginx example](../../deploy/nginx-console.conf)

New installations start with an empty port pool and no port groups. Under **Resources → Port Resources**, create a port group and register an external port from `1–65535` before creating a native TCP or UDP mapping on that port. Tunnel reserves its own listener port numbers for both protocols. TCP and UDP can use the same business port number independently. The server starts listening when an enabled mapping takes effect. Binding a port depends on host availability and operating system permissions. Before deleting a group, move its ports to another group or remove them from the pool.

The management API uses the TCP peer address for direct connections. Device enrollment uses `POST /_xigexb/device-key` on this listener through a trusted HTTPS reverse proxy. When deploying behind Nginx, set `admin_trusted_proxies` to the proxy source IP that Tunnel sees. The public Nginx endpoint overwrites `X-Forwarded-For` with the client IP it observes. In a proxy chain, start the forwarding list at the public endpoint and append each downstream proxy's peer address. Tunnel reads the list from right to left, skips trusted proxy addresses, and uses the first address outside that list.

By default, the management listener bans a client IP for 30 days on its eleventh consecutive failed password verification and keeps up to 10,000 active bans. These limits can be changed under **Security → Security Management**. Bans are saved in the local data directory and survive a restart. When the list fills up, the listener evicts the oldest ban. It blocks requests from banned addresses before routing console pages, static assets, or management API calls. Active event streams end on their next update. Direct requests receive an empty HTTP 444 response and the HTTP/1.x connection closes. The Nginx deployment example closes the client connection immediately when the upstream returns 444.

## Client configuration

The native client reads `app.yml` or `client.yml` from the current directory, in that order. Set `--config` or `TUNNEL_CLIENT_CONFIG` to select the file. The container starts with the bundled `/app/app.yml`. Use `includes` to load separate files. Each relative path resolves from the file that declares it. Declare each key once across all files. [Native client template](../../deploy/client.yml) · [Container deployment](../../deploy/README.en.md#client)

| Key | Purpose |
| --- | --- |
| `endpoint` | Device control endpoint, for example `tls://api.tunnel.example.com:9651`. |
| `root` | Public root CA certificate file that matches the server. |
| `identity` | Identity directory for this device. Defaults to `identity/` beside the configuration file. The bundled container configuration uses `/app/data/`. |
| `client_key` | Client key from the console. Set `TUNNEL_CLIENT_KEY` in the environment. Newly issued keys use 64 lowercase hexadecimal characters. |
| `client_key_endpoint` | HTTPS origin for initial certificate enrollment through Nginx, such as `https://tunnel.example.com`. |
| `relay_endpoint` / `relay_endpoints` | One or more work relay endpoints for providers. |
| `control_heartbeat_secs` | Client control heartbeat interval. Defaults to 10 seconds and accepts 1–300 seconds. |
| `source_ip`, `dns_server` | Optional outbound source IP or DNS server. |
| `log_level`, `log_dir` | Log level and optional directory for log files. |

The client also accepts these environment variables. Docker Compose uses them to pass connection addresses and credentials.

| Environment variable | Purpose |
| --- | --- |
| `TUNNEL_CLIENT_ENDPOINT` | Control address, corresponding to `endpoint`. |
| `TUNNEL_CLIENT_KEY` | Console-issued client key. |
| `TUNNEL_CLIENT_RELAY_ENDPOINT` | Optional work relay address, corresponding to `relay_endpoint`. |
| `TUNNEL_CLIENT_RELAY_ENDPOINTS` | Comma-separated additional work relay URLs, corresponding to `relay_endpoints`. |
| `TUNNEL_CLIENT_KEY_ENDPOINT` | HTTPS enrollment origin, corresponding to `client_key_endpoint`. |

The server and client use explicit CLI flags first, then environment variables, the configuration file, and built-in defaults. Corresponding variables use `TUNNEL_<KEY>` for the server and `TUNNEL_CLIENT_<KEY>` for the client, with the key in uppercase. Log settings share `TUNNEL_LOG_DIR` and `TUNNEL_LOG_LEVEL`. Configure mappings and access in the console. The client receives its authorized configuration after connecting.

## Common commands

| Command | Purpose |
| --- | --- |
| `server run --config server.yml` | Start the gateway, console, and configured listeners. |
| `server init-pki --offline-root offline-root --pki pki` | Use an offline root CA to sign an online intermediate CA. |
| `server inspect-database` / `server backup-sqlite` | Inspect database version and migration status or create a SQLite snapshot during downtime. |
| `client --config client.yml verify` | Check the enrollment key, public root CA, and relay configuration offline. If the client already has an identity, verify it and report its expiry time. |
| `client --config client.yml run` | Connect to the gateway and run authorized mappings. |
| `client --config client.yml status` / `reload` / `stop` | Query, reload, or stop the local instance for this identity directory. |

Run `server run --help`, `server --help`, or `client --help` for the full options supported by your binary.

## Management API

Management endpoints use the `/api/v1` prefix. `GET /api/v1/openapi.json` serves the OpenAPI definition. `server export-openapi` exports the same contract offline. Browser session cookies expire after 24 hours by default. Automation can use a project service account with `Authorization: Bearer <token>`. Browser write requests require `X-Xigexb-Request: 1`. Use `X-Xigexb-Project` to choose a project in the browser.

The browser uses a single-use encryption challenge to encrypt console account passwords before submission. Use HTTPS to access the console over the network. On the server itself, you can use a loopback address. The server stores password hashes using Argon2id with independently generated random salts. By default, sign-in requires a CAPTCHA after five consecutive password verification failures.

Administrators can use Security → Security Management to set password rules, failure and CAPTCHA thresholds, and ban duration and capacity. They can review or clear login failures and add, edit, or remove IP bans. Password rules apply when a new password is set.

Administrators can use System → Accounts and Permissions to assign page and action permissions to platform roles. The console uses the effective grants to display menus and controls, and the management API checks authorization on each operation. In a project, the project role and resource ownership also apply.

Run `server admin --token-file project.token status` locally to query project status. Use `devices` and `mappings` to list those resources.
