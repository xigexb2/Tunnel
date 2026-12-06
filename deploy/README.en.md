# Deploy Tunnel

[简体中文](README.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases)

The server binary includes the web console. Use binaries or images built from the same source commit and the matching templates. [Build both images](#deploy-from-source)

## Data and log directories

The server database holds runtime state, including accounts, roles, managed certificates and keys, and state snapshots. SQLite keeps `state.db` and auxiliary files in `data/`, or `/app/data` in a container. MySQL and PostgreSQL servers use a dedicated database. Clients keep their identities locally in `data/`.

Set `--data-path` and `--log-path` to change the directories, or use `TUNNEL_DATA_PATH` and `TUNNEL_LOG_PATH` or the corresponding configuration keys. Files in `logs/` are disposable operational logs. Place SQLite server file logs outside the data directory. If the log path resolves to that directory or a subdirectory, the server logs to the console only. The separate `backups/` directory holds temporary job files and restore checkpoints. The container uses `/app/backups`, which `TUNNEL_BACKUP_DIR` overrides. Completed database archives live in S3-compatible object storage. The binaries read certificate and configuration files from their respective paths. [Configuration reference](../docs/en/reference.md#data-and-log-directories)

## Start with Docker Compose

Run one gateway instance on Linux. Use separate deployment directories for the gateway and each client, then copy the corresponding Compose files. Both images include `/app/app.yml`. Replace `RELEASE_TAG` in both templates with the tag for the same release. Run `docker compose pull server` or `docker compose pull client` in the respective deployment directory, or load the matching images from a local build. The files use relative bind mounts, and containers run as UID/GID `10001:10001` with `restart: always`. [Server files](server/) · [Client files](client/)

When switching to the current cryptographic policy, use a dedicated empty database and new CA material for the gateway. Enroll each client again with an empty identity directory. [Fresh installation](../docs/en/setup.md)

Prepare the bind sources for each service. For a MySQL or PostgreSQL server, create `cert/` and `backups/`. A SQLite server also needs a separate `data/` directory mounted at `/app/data`. For a client, create `cert/`, `data/`, and `logs/` and grant the container user access.

```sh
mkdir -p cert
# 服务端部署目录。
sudo install -d -m 0700 -o 10001 -g 10001 backups
# SQLite 服务端另外创建 data 并启用模板中的对应挂载。
sudo install -d -m 0700 -o 10001 -g 10001 data
# 客户端部署目录。
sudo install -d -m 0700 -o 10001 -g 10001 data logs
```

Both roles set container privileges using block lists in their Compose service definitions.

```yaml
cap_drop:
  - ALL
security_opt:
  - "no-new-privileges:true"
```

### Server

This example uses `network_mode: host`. With bridge networking, the deployer maps the required TCP and UDP ports through Docker’s `ports` setting.

1. The Compose template requires `TUNNEL_HOST`. Set it to the gateway hostname or IP address clients connect to. The gateway certificate includes this value in its SAN. The server also accepts `--host` or `host` in the configuration file and refuses to start without a value. MySQL is the default and reads its connection string from `TUNNEL_DATABASE_URL`. To use PostgreSQL or SQLite, set `TUNNEL_DATABASE` to `postgres` or `sqlite`. For MySQL or PostgreSQL, create a dedicated database and grant its account schema and write permissions. Startup creates the current schema in an empty database and rejects unsupported database formats.
2. Generate the ML-DSA-87 root CA and issue the Tunnel CA in the offline environment. Place the resulting `root.pem`, `issuer.pem`, and `issuer.key` in `cert/` under the server deployment directory. Give `issuer.key` mode `0600` and assign it to the container's UID `10001`. Give UID/GID `10001:10001` read access to the three files and write access to the backup directory. SQLite deployments also need a writable database directory. The server imports the files on first startup using `TUNNEL_MANAGED_PKI_SEED`. Keep the root private key offline. [Generate a root CA](../docs/en/setup.md#generate-a-root-ca)
3. Export the 12–256 byte `TUNNEL_INIT_ADMIN_PASSWORD` for the first launch and run `docker compose up -d --pull never server`. A fresh installation creates only `admin`. Use `http://127.0.0.1:9650/` on the server host or the configured Nginx HTTPS site from a remote browser. Sign in as `admin` with the initial password. After initialization, you can remove the environment variable. Later starts use the stored password hash.

Tunnel uses the following default listeners.

| Tunnel listener | Purpose |
| --- | --- |
| `9650/TCP` | Web console and management API over HTTP/1.1 and cleartext HTTP/2. |
| `9650/UDP` | Client enrollment and transport token retrieval over PQC HTTP/3. |
| `9651/TCP` | Business control protocol (MessagePack). Mutual TLS control connection with device-certificate and transport-token verification. |
| `9652/TCP`, `9652/UDP` | Work relay protocol (MessagePack). TCP carries TCP/TLS, WS with inner TLS, and WSS. UDP carries QUIC. Work connections use a device certificate, transport token, and work ticket. |
| `9653/TCP`, `9653/UDP` | Visitor protocol (MessagePack). TCP carries WSS and TCP/TLS. UDP carries QUIC and XTCP probing. Application traffic requires a device certificate, transport token, and mapping grant. |
| `9654/UDP` | KCP work relay, bound to `0.0.0.0:9654` by default. Allow UDP from other hosts. |

Control, work relay, and visitor sessions use separate v1 protocols and MessagePack for structured messages. Business payloads are forwarded as bytes or datagrams. Tunnel-controlled TLS 1.3 and QUIC listeners use ML-DSA-87 certificates, `MLKEM1024` key exchange, and the `TLS_AES_256_GCM_SHA384` cipher suite. The management API and device enrollment exchange HTTP JSON. [Protocol identifiers](../docs/en/reference.md#binary-tunnel-protocols)

### HTTPS management access

Run Nginx and Tunnel on the same Linux host. Configure the site hostname and certificate, and listen on `443/TCP`. Enable `443/UDP` if you use HTTP/3. With the runtime directory in place, Tunnel creates `/run/xigexb-tunnel/admin.sock` at startup. Use the `tunnel_admin` upstream from the Nginx example. Use the site hostname as `Host`, set `X-Forwarded-Proto` to `https`, and overwrite `X-Real-IP` with `$remote_addr`. Tunnel sets secure session cookies automatically for HTTPS sign-ins on this endpoint. [Nginx configuration](nginx-console.conf)

For TCP proxying, set the backend in `tunnel_admin` to Tunnel's `9650/TCP` listener. Tunnel uses the actual TCP peer as the client IP and applies the cleartext HTTP session cookie policy. Use the management socket to preserve browser source addresses and let Tunnel issue cookies with the `Secure` attribute.

For native deployments, create `/run/xigexb-tunnel` owned by the Tunnel service user, with a dedicated shared group the Nginx worker belongs to. Set the directory mode to `2750` so the `0660` socket inherits the directory's group. With Compose, create a `run/` directory with the same permissions in the deployment directory, owned by the container's UID `10001`. Mount `./run:/run/xigexb-tunnel:rw` in Tunnel. Mount the same host directory read-only at `/run/xigexb-tunnel` in an Nginx container on the same host. Make sure the socket group matches the Nginx worker's effective or supplementary group. [Server template](server/docker-compose.yml) · [Configuration reference](../docs/en/reference.md#server-configuration)

Browsers can reach `9650/TCP` directly over HTTP. Nginx terminates public HTTPS with a site certificate such as one issued by Let’s Encrypt. Restrict the management TCP port to the host, reverse proxy, or trusted management network at the firewall. Allow the UDP port needed by devices.

Device enrollment uses the gateway's PQC HTTP/3 listener. Set `web_endpoint` to `https://GATEWAY_HOST:9650` and make the corresponding UDP port reachable from clients. The implicit port is `9650/UDP`. The server's `admin` setting determines both the TCP management and UDP enrollment listeners. Specify the reachable UDP port in the client for a custom listener. Clients first verify the gateway certificate. Initial root-based enrollment requires a registration key and proof of possession via the CSR. Later requests use the device identity to obtain a transport token and applicable Tunnel CA certificate.

Business domains use a Web Reverse Proxy port selected from the pool. A port can serve several pages, APIs, and WebSocket services by domain and path. With Nginx, forward the business site to the selected business port and the management site to the management socket. [Business routing example](../docs/en/examples.md#publish-an-internal-application-with-web-reverse-proxy)

Create TCPMUX routes under **Mappings → Route Tunnels → Business Routes** (穿透映射 → 路由穿透 → 业务路由) and select a listener port from the pool. [TCPMUX example](../docs/en/examples.md#share-a-tcp-entry-point-with-tcpmux)

If XTCP establishes a direct peer QUIC session, application traffic travels between the clients. When direct negotiation times out, the visitor connects to `9653`, and the gateway bridges traffic through the provider’s work relay. The probe address is derived from the gateway hostname. With bridge networking, expose the same UDP port as the probe listener to clients.

Register a port from `1–65535` under **Resources → Port Resources** before creating a native TCP or UDP mapping. Tunnel reserves its listener port numbers for both protocols. TCP and UDP can use the same business port number independently. The gateway starts listening as each enabled mapping takes effect. Port pools and groups start empty.

Configure object storage under **System → System Settings → Backup** to create archives online. On a new host, use `server restore-from-s3` to import an archive into an empty database of the same engine. Keep separate backups of the offline root CA, startup configuration, and explicitly configured external inputs. For a client, back up its local identity, registration key, and connection settings. [Backup and restore](../docs/en/operations.md#backup-and-restore)

### Client

Set `TUNNEL_CLIENT_ENDPOINT` to the control address using the configured gateway hostname or IP address. Set the gateway's direct HTTP/3 HTTPS address with `TUNNEL_CLIENT_WEB_ENDPOINT` and the console-issued key with `TUNNEL_CLIENT_KEY`. To configure these in YAML, set `endpoint`, `web_endpoint`, and `client_key` in `app.yml` and enable the `./app.yml:/app/app.yml:ro` mount in Compose.

For direct enrollment, obtain the public root certificate through a trusted channel, place it in `./cert/root.pem`, and set `TUNNEL_CLIENT_ROOT=/app/cert/root.pem`. With a custom `app.yml`, you can set `root: /app/cert/root.pem`. The client generates its private key locally. Initial enrollment applies to clients that have yet to come online. [Client setup](../docs/en/setup.md#add-and-start-a-client)

The client defaults to KCP on the control host at `9654/UDP`. Use `relay_endpoint` and `relay_endpoints`, or the corresponding `TUNNEL_CLIENT_RELAY_ENDPOINT` and `TUNNEL_CLIENT_RELAY_ENDPOINTS`, to configure other relays. A configured primary relay supplies the host for the automatic KCP address. An explicit KCP address overrides the automatic KCP address.

For pre-issued certificates, extract the ZIP from the console into `cert/` to obtain `client.pem`, `client.key`, and `tunnel-ca.pem`. Compose mounts `./cert` read-only at `/app/cert`, where the image loads all three files. Assign `client.key` to UID `10001` with mode `0600`. Give the container user read access to the other certificates and write access to `data/` and `logs/`. On first launch, the client verifies the gateway certificate with `tunnel-ca.pem` from the ZIP. To receive a new Tunnel CA issued by the same root automatically, place the deployment root CA's public certificate in the client's `cert/` and set `TUNNEL_CLIENT_WEB_CA` to its PEM path inside the container. With default trust, update the client's `tunnel-ca.pem` after rotation. MQTT connections use the PEM files and broker configuration from their own deployment bundle. [Tunnel CA rotation](../docs/en/setup.md#start-the-server-for-the-first-time)

To use different paths, set `certificate`, `certificate_key`, and `tunnel_ca` in `app.yml` or use `TUNNEL_CLIENT_CERTIFICATE`, `TUNNEL_CLIENT_CERTIFICATE_KEY`, and `TUNNEL_CLIENT_TUNNEL_CA`. Use paths inside the container.

Run `docker compose up -d --pull never client`. The container starts with its default command and reads `/app/app.yml`. Check the connection with `docker compose exec -T client /app/xtc status --config /app/app.yml`. [Client setup](../docs/en/setup.md#add-and-start-a-client)

### Redeploy and verify

1. Record the deployed images and startup configuration. Confirm that object storage contains a readable archive of the current database. Keep a separate copy of explicitly configured external inputs and retain each client's local identity and connection settings. [Backup and restore](../docs/en/reference.md#backup-and-restore)
2. Prepare images built from the same source commit for the target host architectures, then run `docker compose config --quiet` in the respective deployment directories. Let active backup or restore jobs finish. Run `docker compose up -d --pull never --force-recreate server` first, then `docker compose up -d --pull never --force-recreate client` for each client. Connections are interrupted while services are recreated.
3. Request `http://127.0.0.1:9650/api/v1/openapi.json` on the server host to verify the management listener. With Nginx, validate its configuration, request the same path through the deployed HTTPS host, and sign in to verify devices and mappings. The console and local client status should agree, with the client reporting `phase` as `online`. Test forwarding through an enabled mapping.

If a dedicated metrics listener is configured, use `/healthz` to confirm the listener is up and `/readyz` to check database reachability. An in-place restore or other offline maintenance can temporarily close the listener. [Monitoring endpoints](../docs/en/reference.md#runtime-status-and-metrics) · [Prometheus and forwarding alerts](monitor/)

Reuse the existing database instance when its format matches. If the server reports an unsupported format, preserve the original database and check the image version. When a rollback spans database formats, use a recovery point that matches the earlier server, clients, and startup configuration. For a fresh installation, use a dedicated empty database. [Setup](../docs/en/setup.md) · [Restore workflow](../docs/en/operations.md#backup-and-restore)

## Start with Docker

Prepare the same server and client directories and bind sources. Before starting the server, export `TUNNEL_HOST` and `TUNNEL_DATABASE_URL` in the current shell. For first startup, export `TUNNEL_INIT_ADMIN_PASSWORD` as well. This example uses an external database. For SQLite, mount `./data` at `/app/data`.

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_HOST -e TUNNEL_DATABASE -e TUNNEL_DATABASE_URL \
  -e TUNNEL_DATA_PATH -e TUNNEL_LOG_PATH \
  -e TUNNEL_BACKUP_DIR=/app/backups \
  -e TUNNEL_INIT_ADMIN_PASSWORD \
  -e TUNNEL_MANAGED_PKI_SEED=/app/cert \
  --mount "type=bind,src=$PWD/cert,dst=/app/cert,readonly" \
  --mount "type=bind,src=$PWD/backups,dst=/app/backups" \
  tunnel-local/server:dev
```

Export `TUNNEL_CLIENT_ENDPOINT`, `TUNNEL_CLIENT_WEB_ENDPOINT`, `TUNNEL_CLIENT_KEY`, and any optional relay variables needed for your deployment in the shell running the command below.

```sh
docker run -d --restart always --name tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_CLIENT_ENDPOINT -e TUNNEL_CLIENT_WEB_ENDPOINT -e TUNNEL_CLIENT_KEY \
  -e TUNNEL_DATA_PATH -e TUNNEL_LOG_PATH \
  -e TUNNEL_CLIENT_CERTIFICATE -e TUNNEL_CLIENT_CERTIFICATE_KEY -e TUNNEL_CLIENT_TUNNEL_CA \
  -e TUNNEL_CLIENT_ROOT -e TUNNEL_CLIENT_WEB_CA \
  -e TUNNEL_CLIENT_RELAY_ENDPOINT -e TUNNEL_CLIENT_RELAY_ENDPOINTS \
  --mount "type=bind,src=$PWD/cert,dst=/app/cert,readonly" \
  --mount "type=bind,src=$PWD/data,dst=/app/data" \
  --mount "type=bind,src=$PWD/logs,dst=/app/logs" \
  tunnel-local/client:dev
```

## Start native binaries

Before starting the server, set `host`, `TUNNEL_HOST`, or `--host` to the gateway hostname or IP address that clients will use. On a fresh database, set the initial password for `admin` with `admin_password`, `--admin-password`, `TUNNEL_INIT_ADMIN_PASSWORD`, or `admin_password_file`. Later starts use the stored password hash. Use `http://127.0.0.1:9650/` locally or the HTTPS management site remotely. Sign in to add clients and obtain registration keys. Clients can enroll directly with the trusted public root certificate or use a pre-issued certificate ZIP. On Windows, use `.\server.exe` or `.\client.exe`. [Server template](server.yml) · [Client template](client.yml)

```sh
./server --config ./server.yml run --managed-pki-seed ./pki
./client --config ./client.yml run
```

## Deploy from source

Build both images at the root of the same source checkout and use the corresponding tag in each Compose file.

```sh
docker build -f deploy/Dockerfile --target server -t tunnel-local/server:dev .
docker build -f deploy/Dockerfile --target client -t tunnel-local/client:dev .
```

When packaging a prebuilt `client` binary with `deploy/Dockerfile.runtime`, include `deploy/client/app.yml` at that relative path in the build context. Include `deploy/server/app.yml` at that path when packaging the server. Each image includes its role’s template as `/app/app.yml`.

If you build on another host, transfer matching architecture images with `docker image save` and `docker image load`. For native binaries, build from source and use the native startup commands. [Build instructions](../docs/en/build.md)

The protocol workflow runs on pushes to `dev`, pushes of `v*` tags, pull requests targeting `dev`, and manual dispatch. It builds the console and both binaries, then runs the `v1_wire` format test and end-to-end protocol checks. Run the same checks locally using binaries from the same version, then use the SHA-256 hashes in the report to identify the artifacts. [CI workflow](../.github/workflows/protocol-smoke.yml) · [Protocol checks](smoke/README.md)
