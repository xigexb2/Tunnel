# Configuration and CLI reference

[Documentation](README.md) · [简体中文](../zh-cn/reference.md) · [Installation and startup](setup.md)

## Server configuration

`server run` reads `server.yml` in the current directory by default. Use `--config` to select a file. YAML keys use underscores, so `--admin-secure-cookie` becomes `admin_secure_cookie`. CLI arguments and the corresponding environment variables override file settings. Relative paths resolve from the directory containing the file. [Server template](../../deploy/server.yml)

| Key | Purpose and default |
| --- | --- |
| `host` | Gateway DNS name or IP that clients connect to. Defaults to `127.0.0.1`. The gateway certificate uses this address. |
| `database` | Defaults to `sqlite`. Select `postgres` or `mysql` and set the connection string through `TUNNEL_DATABASE_URL`. |
| `data` | Data and managed identity directory. Defaults to `data`. The Compose example binds `./data` to the server's data directory. |
| `managed_root_ca` | Deployment root directory used to issue the intermediate CA on first boot. Supply `root.pem` and its matching PKCS #8 `root.key`. Subsequent starts use the original data volume. |
| `managed_pki_seed` | Directory containing `root.pem`, `issuer.pem`, and `issuer.key` for first-time setup. |
| `admin_password_file` | Initial administrator password file. The server reads it when it initializes the administrator account. |
| `admin` | HTTP listener for the console and management API. Defaults to `127.0.0.1:8443`. Set a local interface IP or `0.0.0.0` as needed. Enable `admin_secure_cookie` behind an HTTPS reverse proxy. |
| `admin_trusted_proxies` | Trusted reverse proxy IPs or CIDRs for the management API. Defaults to an empty list. Repeat `--admin-trusted-proxies` or set the comma-separated `TUNNEL_ADMIN_TRUSTED_PROXIES` environment variable. |
| `gateway` | Visitor data listener. Defaults to `127.0.0.1:8989`. |
| `control` | Device control listener. Defaults to `127.0.0.1:8990`. |
| `relay` | Provider WSS work relay listener. Defaults to `127.0.0.1:8991`. |
| `device_key_listen` | Dedicated TLS listener that issues client certificates after verifying a device key. |
| `p2p_probe`, `p2p_advertise` | XTCP UDP probe listener and the address advertised to clients. To listen on `0.0.0.0` or `[::]`, set `p2p_advertise` to an address that clients can reach in the same IP address family. |
| `http_proxy`, `https_proxy`, `https_terminate`, `tcpmux_proxy` | Enable HTTP domain routing, HTTPS passthrough, HTTPS termination, or an HTTP CONNECT listener. |
| `https_http3` | UDP address for HTTP/3 termination over QUIC. It can use the same port number as TCP `https_terminate`. Configure `https_identity_pem` or the pair `https_identity_chain_pem` and `https_identity_key_pem`. |
| `acme_lego` | Path to the lego executable for DNS-01 issuance. You can also set `TUNNEL_ACME_LEGO`. The server image includes lego. |
| `acme_staging` | Use the Let's Encrypt staging environment. Defaults to `false` and requires `acme_lego` or `TUNNEL_ACME_LEGO`. Enable it on a test instance with a separate database and data directory. Public browsers do not trust staging certificates. |
| `ssh_gateway_listen` | When the separate SSH gateway runs on the same host, set the same `TUNNEL_SSH_GATEWAY_LISTEN` for both processes. The main server reserves that port number. |
| `web` | Console static assets directory. Defaults to `web/console/dist`. |

The deployment template uses the `TUNNEL_ADMIN_PASSWORD` environment variable for the initial administrator password. If `admin_password_file` is configured, the server reads the file first. After the administrator account is initialized, subsequent starts can omit the variable.

The table lists binary defaults. The deployment template binds `gateway`, `control`, and `relay` to `0.0.0.0`. Set `admin_secure_cookie` to `true` when you access the console through an HTTPS endpoint on Nginx. [Nginx example](../../deploy/nginx-console.conf)

New installations start with an empty port pool and no port groups. Under **Resources → Port Resources**, create a port group and register an external port from `1–65535` before creating a native TCP or UDP mapping on that port. Tunnel reserves its own listener port numbers for both protocols. TCP and UDP can use the same business port number independently. The server starts listening when an enabled mapping takes effect. Binding a port depends on host availability and operating system permissions. Before deleting a group, move its ports to another group or remove them from the pool.

The management API uses the TCP peer address for direct connections. When deploying behind Nginx, set `admin_trusted_proxies` to the proxy source IP that Tunnel sees. The public Nginx endpoint overwrites `X-Forwarded-For` with the client IP it observes. In a proxy chain, start the forwarding list at the public endpoint and append each downstream proxy's peer address. Tunnel reads the list from right to left, skips trusted proxy addresses, and uses the first address outside that list.

By default, the management listener bans a client IP for 30 days on its eleventh consecutive failed password verification and keeps up to 10,000 active bans. These limits can be changed under **Security → Security Management**. Bans are saved in the local data directory and survive a restart. When the list fills up, the listener evicts the oldest ban. It blocks requests from banned addresses before routing console pages, static assets, or management API calls. Active event streams end on their next update. Direct requests receive an empty HTTP 444 response and the HTTP/1.x connection closes. The Nginx deployment example closes the client connection immediately when the upstream returns 444.

## Client configuration

The native client reads `client.yml` in the current directory by default. Use `--config` to select a file. The container starts with the bundled `/app/app.yml`. Use `includes` to load separate files. Each relative path resolves from the file that declares it. Declare each key once across all files. [Native client template](../../deploy/client.yml) · [Container deployment](../../deploy/README.en.md#client)

| Key | Purpose |
| --- | --- |
| `endpoint` | Device control endpoint, for example `wss://tunnel.example.com:8990`. |
| `root` | Public root CA certificate file that matches the server. |
| `identity` | Identity directory for this device. Defaults to `identity/` beside the configuration file. The bundled container configuration uses `/app/device/`. |
| `client_key_file` | File containing the client key from the console. Newly issued keys use 64 lowercase hexadecimal characters. |
| `client_key_endpoint` | Optional certificate issuance endpoint using `wss://`. Defaults to `endpoint`. |
| `relay_endpoint` / `relay_endpoints` | One or more work relay endpoints for providers. |
| `control_heartbeat_secs` | Client control heartbeat interval. Defaults to 10 seconds and accepts 1–300 seconds. |
| `source_ip`, `dns_server` | Optional outbound source IP or DNS server. |
| `log_level`, `log_dir` | Log level and optional directory for log files. |

The client also accepts these environment variables. Docker Compose uses them to pass connection addresses and credentials.

| Environment variable | Purpose |
| --- | --- |
| `TUNNEL_CLIENT_ENDPOINT` | Control address, corresponding to `endpoint`. |
| `TUNNEL_CLIENT_KEY` | Console-issued client key. Takes precedence over `client_key_file`. |
| `TUNNEL_CLIENT_RELAY_ENDPOINT` | Optional work relay address, corresponding to `relay_endpoint`. |
| `TUNNEL_CLIENT_KEY_ENDPOINT` | Optional certificate issuance address, corresponding to `client_key_endpoint`. |

For connection addresses, the client reads explicit CLI flags first, then nonempty environment variables, then the configuration file. Configure mappings and access in the console. The client receives its authorized configuration after connecting.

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
