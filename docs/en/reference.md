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
| `admin_trusted_proxies` | Trusted reverse proxy IPs or CIDRs for the management API. Defaults to an empty list. Repeat `--admin-trusted-proxies` or set the comma-separated `XIGEXB_ADMIN_TRUSTED_PROXIES` environment variable. |
| `gateway` | Visitor data listener. Defaults to `127.0.0.1:8989`. |
| `control` | Device control listener. Defaults to `127.0.0.1:8990`. |
| `relay` | Provider WSS work relay listener. Defaults to `127.0.0.1:8991`. |
| `device_key_listen` | Dedicated TLS listener that issues client certificates after verifying a device key. |
| `native_bind`, `native_ports` | Enable native TCP/UDP mappings and restrict their listening ports. Disabled by default. |
| `http_proxy`, `https_proxy`, `https_terminate`, `tcpmux_proxy` | Enable HTTP domain routing, HTTPS passthrough, HTTPS termination, or an HTTP CONNECT listener. |
| `web` | Console static assets directory. Defaults to `web/console/dist`. |

The table lists binary defaults. The deployment template binds `gateway`, `control`, and `relay` to `0.0.0.0`. Set `admin_secure_cookie` to `true` when you access the console through an HTTPS endpoint on Nginx. [Nginx example](../../deploy/nginx-console.conf)

New installations start with an empty port pool and no port groups. Configure the allowed ports on the server, then create a group and add ports to it in the console. Before deleting a group, move its ports to another group or remove them from the pool.

The management API uses the TCP peer address for direct connections. When deploying behind Nginx, set `admin_trusted_proxies` to the proxy source IP that Tunnel sees. The public Nginx endpoint overwrites `X-Forwarded-For` with the client IP it observes. In a proxy chain, start the forwarding list at the public endpoint and append each downstream proxy's peer address. Tunnel reads the list from right to left, skips trusted proxy addresses, and uses the first address outside that list.

The management listener bans a client IP for 30 days on its eleventh consecutive failed password verification. Bans are saved in the local data directory and survive a restart. The listener keeps up to 10,000 active bans and evicts the oldest when the list fills up. It blocks requests from banned addresses before routing console pages, static assets, or management API calls. Active event streams end on their next update. Direct requests receive an empty HTTP 444 response and the HTTP/1.x connection closes. The Nginx deployment example closes the client connection immediately when the upstream returns 444.

## Client configuration

The client reads `client.yml` in the current directory by default. Use `--config` to select a file. Use `includes` to load separate files. Each relative path resolves from the file that declares it. Declare each key once across all files. [Client template](../../deploy/client.yml)

| Key | Purpose |
| --- | --- |
| `endpoint` | Device control endpoint, for example `wss://tunnel.example.com:8990`. |
| `root` | Public root CA certificate file that matches the server. |
| `identity` | Identity directory for this device. |
| `client_key_file` | File containing the client key from the console. Newly issued keys use 64 lowercase hexadecimal characters. |
| `client_key_endpoint` | Optional certificate issuance endpoint using `wss://`. Defaults to `endpoint`. |
| `relay_endpoint` / `relay_endpoints` | One or more work relay endpoints for providers. |
| `control_heartbeat_secs` | Client control heartbeat interval. Defaults to 10 seconds and accepts 1–300 seconds. |
| `source_ip`, `dns_server` | Optional outbound source IP or DNS server. |
| `log_level`, `log_dir` | Log level and optional directory for log files. |

Configure mappings and access in the console. The client receives its authorized configuration after connecting.

## Common commands

| Command | Purpose |
| --- | --- |
| `server run --config server.yml` | Start the gateway, console, and configured listeners. |
| `server init-pki --offline-root offline-root --pki pki` | Use an offline root CA to sign an online intermediate CA. |
| `server inspect-database` / `server backup-sqlite` | Inspect database version and migration status or create a SQLite snapshot during downtime. |
| `client --config client.yml verify` | Check the device identity and relay configuration offline. |
| `client --config client.yml run` | Connect to the gateway and run authorized mappings. |
| `client --config client.yml status` / `reload` / `stop` | Query, reload, or stop the local instance for this identity directory. |

Run `server run --help`, `server --help`, or `client --help` for the full options supported by your binary.

## Management API

Management endpoints use the `/api/v1` prefix. `GET /api/v1/openapi.json` serves the OpenAPI definition. `server export-openapi` exports the same contract offline. Browser session cookies expire after 24 hours by default. Automation can use a project service account with `Authorization: Bearer <token>`. Browser write requests require `X-Xigexb-Request: 1`. Use `X-Xigexb-Project` to choose a project in the browser.

The browser uses a single-use encryption challenge to encrypt console account passwords before submission. Use HTTPS to access the console over the network. On the server itself, you can use a loopback address. The server stores password hashes using Argon2id with independently generated random salts. Sign-in requires a CAPTCHA after five consecutive password verification failures.

Administrators can use Security → Security Management to set password rules, failure and CAPTCHA thresholds, and ban duration and capacity. They can review or clear login failures and add, edit, or remove IP bans. Password rules apply when a new password is set.

Administrators can use System → Accounts and Permissions to assign page and action permissions to platform roles. The console uses the effective grants to display menus and controls, and the management API checks authorization on each operation. In a project, the project role and resource ownership also apply.

Run `server admin --token-file project.token status` locally to query project status. Use `devices` and `mappings` to list those resources.
