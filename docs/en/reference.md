# Configuration and CLI reference

[Documentation](README.md) · [简体中文](../zh-cn/reference.md) · [Installation and startup](setup.md)

## Server configuration

`server run` reads `server.yml` in the current directory by default. Use `--config` to select a file. YAML keys use underscores, so `--admin-secure-cookie` becomes `admin_secure_cookie`. CLI arguments and the corresponding environment variables override file settings. Relative paths resolve from the directory containing the file. [Server template](../../deploy/server.yml)

| Key | Purpose and default |
| --- | --- |
| `host` | Gateway DNS name or IP that clients connect to. Defaults to `127.0.0.1`. The gateway certificate uses this address. |
| `database` | Defaults to `sqlite`. Select `postgres` or `mysql` and set the connection string through `TUNNEL_DATABASE_URL`. |
| `data` | Data and managed identity directory. Defaults to `data`. The Compose example binds `./data` to the server's data directory. |
| `managed_pki_seed` | Directory containing `root.pem`, `issuer.pem`, and `issuer.key` for first-time setup. |
| `admin_password_file` | Initial administrator password file. The server reads it when it initializes the administrator account. |
| `admin` | HTTP listener for the console and management API. Defaults to `127.0.0.1:8443`. Set a local interface IP or `0.0.0.0` as needed. Enable `admin_secure_cookie` behind an HTTPS reverse proxy. |
| `gateway` | Visitor data listener. Defaults to `127.0.0.1:8989`. |
| `control` | Device control listener. Defaults to `127.0.0.1:8990`. |
| `relay` | Provider WSS work relay listener. Defaults to `127.0.0.1:8991`. |
| `enroll`, `enrollment_client_ca` | Optional dedicated enrollment listener and public enrollment root. You can also import the enrollment root during first-time setup as `enrollment-root.pem`. |
| `native_bind`, `native_ports` | Enable native TCP/UDP mappings and restrict their listening ports. |
| `http_proxy`, `https_proxy`, `https_terminate`, `tcpmux_proxy` | Enable HTTP domain routing, HTTPS passthrough, HTTPS termination, or an HTTP CONNECT listener. |
| `web` | Console static assets directory. Defaults to `web/console/dist`. |

The table lists binary defaults. The deployment template binds `gateway`, `control`, and `relay` to `0.0.0.0`. Set `admin_secure_cookie` to `true` when you access the console through an HTTPS endpoint on Nginx. [Nginx example](../../deploy/nginx-console.conf)

## Client configuration

The client reads `client.yml` in the current directory by default. Use `--config` to select a file. Use `includes` to load separate files. Each relative path resolves from the file that declares it. Declare each key once across all files. [Client template](../../deploy/client.yml)

| Key | Purpose |
| --- | --- |
| `endpoint` | Device control endpoint, for example `wss://tunnel.example.com:8990`. |
| `root` | Public root CA certificate file that matches the server. |
| `identity` | Identity directory for this device. |
| `transport_token_file` | Device transport token file. |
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
| `client --config client.yml enroll --help` | Show enrollment options for a short-lived enrollment identity and a one-time invitation. |
| `client --config client.yml verify` | Check the device identity and relay configuration offline. |
| `client --config client.yml run` | Connect to the gateway and run authorized mappings. |
| `client --config client.yml status` / `reload` / `stop` | Query, reload, or stop the local instance for this identity directory. |

Run `server run --help`, `server --help`, or `client --help` for the full options supported by your binary.

## Management API

`GET /api/v1/openapi.json` serves the OpenAPI definition. `server export-openapi` exports the same contract offline. Browsers use a session cookie. Automation can use a project service account with `Authorization: Bearer <token>`. Browser write requests require `X-Xigexb-Request: 1`. Use `X-Xigexb-Project` to choose a project in the browser.

Run `server admin --token-file project.token status` locally to query project status. Use `devices` and `mappings` to list those resources.
