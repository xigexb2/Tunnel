# Deploy Tunnel

[简体中文](README.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases)

The server binary includes the web console. Use binaries or images built from the same source commit and the matching templates. [Build both images](#deploy-from-source)

## Data and log directories

The server database holds runtime state, including accounts, roles, managed certificates and keys, and state snapshots. SQLite keeps `state.db` and auxiliary files in `data/`, or `/app/data` in a container. MySQL and PostgreSQL servers use a dedicated database. Clients keep their identities locally in `data/`.

The `logs/` directory holds operational logs. Mount `./logs:/app/logs` to retain them across container recreation. Place SQLite server file logs outside its data directory. The server stages backups and writes restore checkpoints in `/app/backups` by default. Completed `.tar.gz` archives live in S3-compatible object storage. [Directory settings](../docs/en/reference.md#data-and-log-directories) · [Backup settings](../docs/en/reference.md#backup-and-restore)

## Start with Docker Compose

Run one gateway instance on Linux. Use separate deployment directories for the gateway and each client, then copy the corresponding Compose files. Both images include `/app/app.yml`. The release archive already contains the image tags. When using the source templates, replace `RELEASE_TAG` with the same release tag in both files. Run `docker compose pull server` or `docker compose pull client` in the respective deployment directory, or load the matching images from a local build. The files use relative bind mounts, and containers run as UID/GID `10001:10001` with `restart: always`. [Server files](server/) · [Client files](client/)

For a fresh installation, prepare a dedicated empty database, a root certificate, and its private key for the gateway. Use a separate identity directory and registration key for each client. [Fresh installation](../docs/en/setup.md)

### Server

1. Create a dedicated empty MySQL database and grant its account schema and write permissions. Put the gateway hostname or IP address that clients connect to, the database URL, and a 12–256 byte initial admin password in `.env` alongside the Compose file. Replace the example values and set the file mode to `0600`.

   ```dotenv
   TUNNEL_HOST=api.tunnel.example.com
   TUNNEL_DATABASE_URL='mysql://tunnel:REPLACE_ME@127.0.0.1:3306/tunnel'
   TUNNEL_INIT_ADMIN_PASSWORD='REPLACE_WITH_ADMIN_PASSWORD'
   ```

2. Follow [Generate a root CA](../docs/en/setup.md#generate-a-root-ca) to create `cert/root.pem` and `cert/root.key` in the server deployment directory. The template mounts `./cert:/app/cert:ro` read-only at the default location. Give container user `10001` read access and restrict the private key to its owner. Keep a separate encrypted backup of the root key offline.

   ```sh
   sudo install -d -m 0700 -o 10001 -g 10001 backups
   sudo chown 10001:10001 cert cert/root.pem cert/root.key
   sudo chmod 0700 cert
   sudo chmod 0644 cert/root.pem
   sudo chmod 0600 cert/root.key
   ```

   For custom locations, set either `TUNNEL_CERT_PATH` for the directory or `ROOT_CA_PEM_PATH` and `ROOT_CA_KEY_PATH` for individual files. Use paths inside the container. Both images supply their startup commands.

3. Run `docker compose up -d server`. On first startup the server issues the Tunnel CA automatically and saves the signing material in the database. Open `http://127.0.0.1:9650/` on the server host and sign in as `admin` using the initial password. Use Nginx for HTTPS access from remote browsers. After initialization, you can remove the initial password from `.env`. Later starts use the stored password hash. [Configure HTTPS](#https-management-access)

The template uses Linux host networking. For SQLite, add `TUNNEL_DATABASE: sqlite` under `environment`, remove `TUNNEL_DATABASE_URL`, create a `data/` directory writable by UID `10001`, and add `./data:/app/data`. For PostgreSQL, add `TUNNEL_DATABASE: postgres` and use a PostgreSQL database URL. [Database settings](../docs/en/reference.md#server-configuration)

Tunnel uses the following default listeners.

| Tunnel listener | Purpose |
| --- | --- |
| `9650/TCP` | Web console and management API over HTTP/1.1 and cleartext HTTP/2. |
| `9650/UDP` | Client enrollment and transport token retrieval over PQC HTTP/3. |
| `9651/TCP` | Native clients establish a MessagePack control session over mutual TLS. FRP and Neutrino clients can share this port when their protocols are enabled. |
| `9652/TCP`, `9652/UDP` | Work relay protocol (MessagePack). TCP carries TCP/TLS, WS with inner TLS, and WSS. UDP carries QUIC. Work connections use a device certificate, transport token, and work ticket. |
| `9653/TCP`, `9653/UDP` | Visitor protocol (MessagePack). TCP carries WSS and TCP/TLS. UDP carries QUIC and XTCP probing. Application traffic requires a device certificate, transport token, and mapping grant. |
| `9654/UDP` | Native KCP work relay and FRP KCP share this listener. Allow UDP from other hosts. |

FRP and Neutrino Proxy are disabled by default. Enable the protocol and configure its gateway certificate under **System → Compatibility Clients**. Create each instance under **Clients → List** and open its details to obtain its configuration and certificate files. FRP uses the instance's client ID, key, and individual certificate. Neutrino uses the instance's key and the protocol's shared JKS truststore. FRP QUIC requires a dedicated UDP listener. [FRP setup](../docs/en/frp.md) · [Neutrino Proxy setup](../docs/en/neutrino.md)

Allow access to the control and business ports in use. With bridge networking, publish those ports. If NAT translates port numbers, set the corresponding `TUNNEL_ADVERTISED_CONTROL_PORT`, `TUNNEL_ADVERTISED_WEB_PORT`, `TUNNEL_ADVERTISED_QUIC_PORT`, and `TUNNEL_ADVERTISED_KCP_PORT` variables in the server's `.env` so exported client configurations use the reachable ports. [Server settings](../docs/en/reference.md#server-configuration)

Control, work relay, and visitor sessions use separate v1 protocols and MessagePack for structured messages. Business payloads are forwarded as bytes or datagrams. Tunnel-controlled TLS 1.3 and QUIC listeners use ML-DSA-87 certificates, `MLKEM1024` key exchange, and the `TLS_AES_256_GCM_SHA384` cipher suite. The management API and device enrollment exchange HTTP JSON. [Protocol identifiers](../docs/en/reference.md#binary-tunnel-protocols)

### HTTPS management access

Run Nginx and Tunnel on the same Linux host. Configure the site hostname and certificate, and listen on `443/TCP`. Enable `443/UDP` if you use HTTP/3. With the runtime directory in place, Tunnel creates `/run/xigexb-tunnel/admin.sock` at startup. Use the `tunnel_admin` upstream from the Nginx example. Use the site hostname as `Host`, set `X-Forwarded-Proto` to `https`, and overwrite `X-Real-IP` with `$remote_addr`. Tunnel sets secure session cookies automatically for HTTPS sign-ins on this endpoint. [Nginx configuration](nginx-console.conf)

For TCP proxying, set the backend in `tunnel_admin` to Tunnel's `9650/TCP` listener. Tunnel uses the actual TCP peer as the client IP and applies the cleartext HTTP session cookie policy. Use the management socket to preserve browser source addresses and let Tunnel issue cookies with the `Secure` attribute.

For native deployments, create `/run/xigexb-tunnel` owned by the Tunnel service user, with a dedicated shared group the Nginx worker belongs to. Set the directory mode to `2750` so the `0660` socket inherits the directory's group. With Compose, create a `run/` directory with the same permissions in the deployment directory, owned by the container's UID `10001`. Mount `./run:/run/xigexb-tunnel` in Tunnel. Mount the same host directory read-only at `/run/xigexb-tunnel` in an Nginx container on the same host. Make sure the socket group matches the Nginx worker's effective or supplementary group. [Server template](server/docker-compose.yml) · [Configuration reference](../docs/en/reference.md#server-configuration)

Browsers can reach `9650/TCP` directly over HTTP. Nginx terminates public HTTPS with a site certificate such as one issued by Let’s Encrypt. Restrict the management TCP port to the host, reverse proxy, or trusted management network at the firewall. Allow the UDP port needed by devices.

Device enrollment uses the gateway's PQC HTTP/3 listener. Set `web_endpoint` to `https://GATEWAY_HOST:9650` and make the corresponding UDP port reachable from clients. The implicit port is `9650/UDP`. The server's `admin` setting determines both the TCP management and UDP enrollment listeners. Specify the reachable UDP port in the client for a custom listener. Clients first verify the gateway certificate. Initial root-based enrollment requires a registration key and proof of possession via the CSR. Later requests use the device identity to obtain a transport token and applicable Tunnel CA certificate.

Business domains use a Web Reverse Proxy port selected from the pool. A port can serve several pages, APIs, and WebSocket services by domain and path. With Nginx, forward the business site to the selected business port and the management site to the management socket. [Business routing example](../docs/en/examples.md#publish-an-internal-application-with-web-reverse-proxy)

Under **Mappings → Route Tunnels**, choose an authorized port from the pool without changing the server startup command. HTTPS passthrough, TCPMUX, WS, WSS, and Web Reverse Proxy can share one TCP listener. The gateway binds the port when you enable the first route and releases it when you disable or delete the last one. With bridge networking, publish the selected ports in advance. [Shared port example](../docs/en/examples.md#share-one-port-across-protocols) · [TCPMUX example](../docs/en/examples.md#share-a-tcp-entry-point-with-tcpmux)

If XTCP establishes a direct peer QUIC session, application traffic travels between the clients. When direct negotiation times out, the visitor connects to `9653`, and the gateway bridges traffic through the provider’s work relay. The probe address is derived from the gateway hostname. With bridge networking, expose the same UDP port as the probe listener to clients.

Register a port from `1–65535` under **Resources → Port Resources** before creating a native TCP or UDP mapping. The port pool accepts Tunnel service port numbers. The gateway reserves them when checking native mappings. TCP and UDP can use the same business port number independently. The gateway starts listening as each enabled mapping takes effect. Port pools and groups start empty.

Configure object storage under **System → System Settings → Backup** to create archives online. On a new host, use `server restore-from-s3` to import an archive into an empty database of the same engine. Back up the root certificate, startup configuration, and external inputs separately. Keep an encrypted copy of the root key offline. For a client, back up its local identity, registration key, and connection settings. [Backup and restore](../docs/en/operations.md#backup-and-restore)

### Client

1. Add a client in the console and obtain its registration key. Download the certificate ZIP. Run `mkdir -p cert` in the client deployment directory, then extract `client.pem`, `client.key`, and `tunnel-ca.pem` into it.

   ```sh
   sudo install -d -m 0700 -o 10001 -g 10001 data
   chmod 0644 cert/client.pem cert/tunnel-ca.pem
   sudo chown 10001:10001 cert/client.key
   sudo chmod 0600 cert/client.key
   ```

2. Put the control address, direct HTTP/3 enrollment address, and registration key in the client deployment directory's `.env`. Replace the example values and set file mode to `0600`. The address hostnames must match the server's `TUNNEL_HOST`.

   ```dotenv
   TUNNEL_CLIENT_ENDPOINT=tls://api.tunnel.example.com:9651
   TUNNEL_CLIENT_WEB_ENDPOINT=https://api.tunnel.example.com:9650
   TUNNEL_CLIENT_KEY='REPLACE_WITH_CLIENT_KEY'
   ```

3. Run `docker compose up -d client`. Run `docker compose exec -T client /app/xtc status` and confirm the client is online in the console. The default KCP work relay connects to the gateway over `9654/UDP`.

For direct enrollment, place only the public root certificate at `./cert/root.pem` and add `TUNNEL_CLIENT_ROOT: /app/cert/root.pem` under the client service's `environment`. Never distribute the root key or mount the server certificate directory on a client. To use custom YAML, add `./app.yml:/app/app.yml:ro` and use paths from inside the container. [Client settings](../docs/en/reference.md#client-configuration) · [MQTT deployment](../docs/en/examples.md#connect-an-internal-client-through-an-mqtt-broker) · [Certificate rotation](../docs/en/operations.md#certificate-rotation)

### Redeploy and verify

1. Record the deployed images and startup configuration. Confirm that object storage contains a readable archive of the current database. Keep a separate copy of explicitly configured external inputs and retain each client's local identity and connection settings. [Backup and restore](../docs/en/reference.md#backup-and-restore)
2. Prepare images built from the same source commit for the target host architectures, then run `docker compose config --quiet` in the respective deployment directories. Let active backup or restore jobs finish. Run `docker compose up -d --pull never --force-recreate server` first, then `docker compose up -d --pull never --force-recreate client` for each client. Connections are interrupted while services are recreated.
3. Request `http://127.0.0.1:9650/api/v1/openapi.json` on the server host to verify the management listener. With Nginx, validate its configuration, request the same path through the deployed HTTPS host, and sign in to verify devices and mappings. The console and local client status should agree, with the client reporting `phase` as `online`. Test forwarding through an enabled mapping.

If a dedicated metrics listener is configured, use `/healthz` to confirm the listener is up and `/readyz` to check database reachability. An in-place restore or other offline maintenance can temporarily close the listener. [Monitoring endpoints](../docs/en/reference.md#runtime-status-and-metrics) · [Prometheus and forwarding alerts](monitor/)

Reuse the existing database instance when its format matches. If the server reports an unsupported format, preserve the original database and check the image version. When a rollback spans database formats, use a recovery point that matches the earlier server, clients, and startup configuration. For a fresh installation, use a dedicated empty database. [Setup](../docs/en/setup.md) · [Restore workflow](../docs/en/operations.md#backup-and-restore)

## Start with Docker

Use the MySQL deployment directory and certificate files from the Compose steps and build the local images from source. In the server deployment directory, export `TUNNEL_HOST`, `TUNNEL_DATABASE_URL`, and the initial `TUNNEL_INIT_ADMIN_PASSWORD` before the first start.

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_HOST -e TUNNEL_DATABASE_URL -e TUNNEL_INIT_ADMIN_PASSWORD \
  -v "$PWD/cert:/app/cert:ro" -v "$PWD/backups:/app/backups" \
  tunnel-local/server:dev
```

In the client deployment directory, prepare the PEM files from the certificate ZIP and the data directory. Export `TUNNEL_CLIENT_ENDPOINT`, `TUNNEL_CLIENT_WEB_ENDPOINT`, and `TUNNEL_CLIENT_KEY`.

```sh
docker run -d --restart always --name tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_CLIENT_ENDPOINT -e TUNNEL_CLIENT_WEB_ENDPOINT -e TUNNEL_CLIENT_KEY \
  -v "$PWD/cert:/app/cert:ro" -v "$PWD/data:/app/data" \
  tunnel-local/client:dev
```

## Start native binaries

Before starting the server, set `host`, `TUNNEL_HOST`, or `--host` to the gateway hostname or IP address that clients will use. For a fresh database, prepare `cert/root.pem` and `cert/root.key` under the working directory and supply the initial administrator password through `TUNNEL_INIT_ADMIN_PASSWORD` or `--admin-password`. The server automatically issues the Tunnel CA. Later starts load signing material and the password hash from the database. To use another certificate directory, set `tunnel_cert_path`, `TUNNEL_CERT_PATH`, or `--tunnel-cert-path`.

Use `http://127.0.0.1:9650/` locally or the HTTPS management site remotely. Sign in to add clients and obtain registration keys. Clients can enroll directly with the trusted public root certificate or use a pre-issued certificate ZIP. On Windows, use `.\server.exe` or `.\client.exe`. [Server template](server.yml) · [Client template](client.yml)

```sh
./server --config ./server.yml run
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

Build the console and both binaries from the same commit on a local or self-hosted machine. Run the `v1_wire` format test and end-to-end protocol checks. Use the SHA-256 hashes in the report to identify the artifacts. [Protocol smoke commands](smoke/README.md)
