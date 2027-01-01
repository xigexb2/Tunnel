# Deploy Tunnel

[简体中文](README.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases)

The server includes the web console. Docker deployments use `xigexb/xigexb-tunnels:latest`, `xigexb/xigexb-tunnelc:latest`, and `xigexb/xigexb-tunnela:latest`. Before first installation, run `docker run --rm xigexb/xigexb-tunnels:latest init-ca --help` to check that the server image supports `init-ca`.

## Data and log directories

SQLite is the default. The server creates `data/state.db` on first startup. Compose mounts `./data` at `/app/data` for accounts, mappings, managed certificates, and keys. Retain this directory when recreating the container. Each client uses its own `data/` directory for its identity.

The `logs/` directory holds operational logs. Mount `./logs:/app/logs` to retain them across container recreation. Place SQLite server file logs outside its data directory. Completed `.tar.gz` archives live in S3-compatible object storage. [Directory settings](../docs/en/reference.md#data-and-log-directories) · [Backup settings](../docs/en/reference.md#backup-and-restore)

Connection activity logs are stored in the server database. They include tunnel connection timelines, source IPs, security-group decisions, and byte counters in both directions. The console exposes them under **Tunnel Mappings → Activity Logs** and **Security Groups → Activity**. Source filters accept an exact IP or CIDR. System administrators can open **System → System Settings → Activity Logs** and set the retention period, which defaults to 30 days. This policy removes activity records only. It does not remove container stdout or runtime files under `logs/`. See [Connection activity logs](../docs/en/activity-logs.md) for fields, permissions, and cleanup behavior.

## Upgrade from official v0.0.1-v0.0.9

Official `v0.0.1`, `v0.0.2`, `v0.0.3`, `v0.0.4`, `v0.0.5`, `v0.0.6`, `v0.0.7`, `v0.0.8`, and `v0.0.9` deployments support automatic one-way upgrade to v0.0.10 by replacing images or binaries. Back up and stop the old server first. Preserve the database, volumes, certificates, and identities. Keep launch arguments for the initial startup, especially `--https-proxy` for HTTPS passthrough. Skip `init-ca`. Upgrade and verify the server before replacing clients individually. Replace old public PQC certificates with trusted conventional site certificates. Downgrades are prohibited. Keep older programs away from upgraded databases and volumes. Future versions continue this migration-plan mechanism, matching the recorded database format signature and applying the registered path directly to the current format. [Steps and limits](../docs/en/setup.md#upgrade-from-official-v001-v009) · [Launch options and port conversion](../docs/en/reference.md#dynamic-listeners-and-port-sharing)

## Start with Docker Compose

On Linux, create separate deployment directories for the server, each client, and each Endpoint. Copy the [server template](server/docker-compose.yml), [client template](client/docker-compose.yml), and [Endpoint template](endpoint/docker-compose.yml).

### Server

1. Create `.env` next to the server Compose file and set its mode to `0600`. Supply a reachable gateway hostname or IP address and an initial password of 12–256 bytes. SQLite is the default. For an existing external database, retain [its settings](#optional-databases).

   ```dotenv
   TUNNEL_HOST=api.tunnel.example.com
   TUNNEL_DATABASE=sqlite
   TUNNEL_INIT_ADMIN_PASSWORD='REPLACE_WITH_ADMIN_PASSWORD'
   ```

2. Give container user `10001` write access to the certificate and data directories, then generate the root CA on the first installation.

   ```sh
   sudo install -d -m 0700 -o 10001 -g 10001 cert data
   docker compose run --rm init-ca
   ```

   `init-ca` creates `./cert/root.pem` and `./cert/root.key` on the host and refuses to overwrite existing files. Keep an encrypted backup of the root key offline. The running server mounts `./cert:/app/cert:ro` read-only. [Custom certificate paths](../docs/en/setup.md#start-the-server-for-the-first-time)

3. Run `docker compose up -d server`. On first startup the server issues the Tunnel CA automatically and saves the signing material in the database. Open `http://127.0.0.1:9650/` on the server host and sign in as `admin` using the initial password. Use Nginx for HTTPS access from remote browsers. After initialization, you can remove the initial password from `.env`. Later starts use the stored password hash. [Configure HTTPS](#https-management-access)

#### Optional databases

For PostgreSQL or MySQL, create a dedicated empty database with schema, read, and write permissions before the first start. Select the engine in `.env` and supply its connection URL.

| Database | `TUNNEL_DATABASE` | Example `TUNNEL_DATABASE_URL` |
| --- | --- | --- |
| SQLite (default) | `sqlite` | Leave unset |
| PostgreSQL | `postgres` | `postgres://tunnel:REPLACE_ME@127.0.0.1:5432/tunnel` |
| MySQL | `mysql` | `mysql://tunnel:REPLACE_ME@127.0.0.1:3306/tunnel` |

Changing databases does not migrate existing data. On redeployment, keep the original database engine and connection settings or the original SQLite data directory. [Database settings](../docs/en/reference.md#server-configuration)

#### Default listeners

| Tunnel listener | Purpose |
| --- | --- |
| `9650/TCP` | Web console and management API over HTTP/1.1 and cleartext HTTP/2. |
| `9650/UDP` | Client enrollment and transport token retrieval over PQC HTTP/3. |
| `9651/TCP` | Native clients establish a MessagePack control session over mutual TLS. FRP and Neutrino clients can share this port when their protocols are enabled. |
| `9652/TCP`, `9652/UDP` | Work relay protocol (MessagePack). TCP carries TCP/TLS, WS with inner TLS, and WSS. UDP carries QUIC. Work connections use a device certificate, transport token, and work ticket. |
| `9653/TCP`, `9653/UDP` | Visitor protocol (MessagePack). TCP carries WSS and TCP/TLS. UDP carries QUIC and XTCP probing. Application traffic requires a device certificate, transport token, and mapping grant. |
| `9654/UDP` | Native KCP work relay and FRP KCP share this listener. Allow UDP from other hosts. |

FRP and Neutrino Proxy are disabled by default. Enable the protocol and configure its gateway certificate under **System → Compatibility Clients**. Create each instance under **Clients → List** and open its details to obtain its configuration and certificate files. FRP uses the instance's client ID, key, and individual certificate. Neutrino uses the instance's key and the protocol's shared JKS truststore. FRP QUIC requires a dedicated UDP listener. [FRP setup](../docs/en/frp.md) · [Neutrino Proxy setup](../docs/en/neutrino.md)

Allow access to the control and business ports in use. With bridge networking, publish those ports. If NAT translates port numbers, set the corresponding `TUNNEL_ADVERTISED_CONTROL_PORT`, `TUNNEL_ADVERTISED_WEB_PORT`, `TUNNEL_ADVERTISED_RELAY_PORT`, `TUNNEL_ADVERTISED_QUIC_PORT`, and `TUNNEL_ADVERTISED_KCP_PORT` variables in the server service’s Compose `environment` so exported client configurations use the reachable ports. [Server settings](../docs/en/reference.md#server-configuration)

Control, work relay, and visitor sessions use separate v1 protocols and MessagePack for structured messages. Business payloads are forwarded as bytes or datagrams. Native device TLS 1.3 and QUIC listeners use ML-DSA-87 certificates, `MLKEM1024` key exchange, and the `TLS_AES_256_GCM_SHA384` cipher suite. The management API and device enrollment exchange HTTP JSON. [Protocol identifiers](../docs/en/reference.md#binary-tunnel-protocols)

### HTTPS management access

Run Nginx and Tunnel on the same Linux host. Configure the site hostname and certificate, and listen on `443/TCP`. Enable `443/UDP` if you use HTTP/3. Tunnel serves the console and management API on `9650/TCP`. Use the `tunnel_admin` upstream from the Nginx example to proxy HTTP. Use the site hostname as `Host`. Nginx terminates public TLS, while the session follows Tunnel's TCP management policy. [Nginx configuration](nginx-console.conf)

When Nginx proxies the management endpoint, Tunnel uses `X-Real-IP` directly, then the first value in `X-Forwarded-For`, and falls back to the actual TCP peer when neither header is present.

The WAF is embedded in the Tunnel server process. Policies are compiled and atomically replaced in server memory, persisted in the database runtime state, and restored on restart. Corrupt or un-compilable policies stop startup instead of silently disabling the WAF. Requests and responses are inspected in-process. Unix sockets, named pipes, and a separate worker are not required. `PUT /api/v1/waf/policy` accepts full SecLang rules, the mode, resource budgets, and entry switches, which are disabled by default. `PUT /api/v1/waf/catalog` manages the independent rule catalog and associates rules with the global server, a client, an individual public route, or the management Web. Client WAF is disabled by default, and a route without `waf_enabled` inherits its client switch. Rule catalog writes are restricted to administrators. Management WAF covers the management TCP Web only, and initial device enrollment over HTTP/3 is excluded. HTTPS passthrough, TCPMUX, WS/WSS, and native TCP/UDP do not enter the HTTP WAF. When persistent collections are used, the server creates a controlled `waf/` subdirectory under its data directory automatically, so no separate WAF process is needed. With bridge networking, publish `9650/TCP` to the host and proxy Nginx to the host address. With `network_mode: host`, Nginx can proxy to `127.0.0.1:9650`. [Server template](server/docker-compose.yml) · [Configuration reference](../docs/en/reference.md#server-configuration)

Browsers can reach `9650/TCP` directly over HTTP. Nginx terminates public HTTPS with a site certificate such as one issued by Let’s Encrypt. Restrict the management TCP port to the host, reverse proxy, or trusted management network at the firewall. Allow the UDP port needed by devices.

Device enrollment uses the gateway's PQC HTTP/3 listener. Set only `tunnel_server_endpoint` or `TUNNEL_SERVER_ENDPOINT` and the client derives `https://GATEWAY_HOST:9650`. Set `tunnel_server_web_endpoint` or `TUNNEL_SERVER_WEB_ENDPOINT` when a reverse proxy or custom enrollment port is used. The server's `admin` setting determines both the TCP management and UDP enrollment listeners. Specify the reachable UDP port in the client for a custom listener. Clients first verify the gateway certificate. Initial root-based enrollment requires a registration key and proof of possession via the CSR. Later requests use the device identity to obtain a transport token and applicable Tunnel CA certificate.

Business domains use a Web Reverse Proxy port selected from the pool. A port can serve several pages, APIs, and WebSocket services by domain and path. With Nginx, forward the business site to the selected business port and the management site to Tunnel's `9650/TCP` listener. [Business routing example](../docs/en/examples.md#publish-an-internal-application-with-web-reverse-proxy)

Under **Mappings → Route Tunnels**, choose an authorized port from the pool without changing the server startup command. HTTPS passthrough, TCPMUX, WS, WSS, and Web Reverse Proxy can share one TCP listener. The gateway binds the port when you enable the first route and releases it when you disable or delete the last one. With bridge networking, publish the selected ports in advance. [Shared port example](../docs/en/examples.md#share-one-port-across-protocols) · [TCPMUX example](../docs/en/examples.md#share-a-tcp-entry-point-with-tcpmux)

If XTCP establishes a direct peer QUIC session, application traffic travels between the clients. When direct negotiation times out, the visitor connects to `9653`, and the gateway bridges traffic through the provider’s work relay. The probe address is derived from the gateway hostname. With bridge networking, expose the same UDP port as the probe listener to clients.

Register a port from `1–65535` under **Resources → Port Resources** before creating a native TCP or UDP mapping. The port pool accepts Tunnel service port numbers. The gateway reserves them when checking native mappings. TCP and UDP can use the same business port number independently. The gateway starts listening as each enabled mapping takes effect. Port pools and groups start empty.

Configure object storage under **System → System Settings → Backup** to create archives online. On a new host, use `server restore-from-s3` to import an archive into an empty database of the same engine. Back up the root certificate, startup configuration, and external inputs separately. Keep an encrypted copy of the root key offline. For a client, back up its local identity, registration key, and connection settings. [Backup and restore](../docs/en/operations.md#backup-and-restore)

### Automatic business certificates

Public business HTTPS, WSS, and HTTP/3 accept conventional ECDSA P-256, P-384, or RSA site certificates only. The in-process ACME issuer supports HTTP-01 and DNS-01 with generated ECDSA, RSA2048, RSA3072, RSA4096, and RSA8192 keys. DNS-01 supports Cloudflare, AliDNS, DNSPod, DigitalOcean, Linode, Vultr, Route 53, Huawei Cloud, Baidu Cloud, DNS.LA, Gname, GoDaddy, Porkbun, Vercel, Netlify, and Gandi. Administrators can [configure a global issuer, domain overrides, and advanced options](../docs/en/acme.md). Control connections and traffic forwarding between the managed server and native clients still require PQC.

The server includes a pure-Rust ACME issuer that runs in the same process. No external ACME executable is installed or started. Native deployments leave automatic issuance disabled by default. Set `TUNNEL_ACME_STAGING=true` to use the isolated staging directory, and keep the default for production. The server account needs permission to write its data and temporary directories and to reach the selected ACME authority.

- **DNS-01** Save provider secrets under **Resources → DNS credentials** and select the credential in issuance settings. The server creates and cleans TXT validation records with bounded exponential retry and propagation waits. When a proxy is configured without a DoH resolver, AliDNS DoH and Cloudflare DoH are used as fallbacks. Wildcard issuance uses DNS-01.
- **HTTP-01** requires a specific domain and public access to `/.well-known/acme-challenge/` on `80/TCP` during issuance and renewal. Tunnel attempts a temporary listener on `0.0.0.0:80`. If port 80 is busy or the server account cannot bind it, an existing plain HTTP business listener can serve the challenge. A frontend proxy must preserve the original `Host` and complete request path. Use DNS-01 or a manually uploaded certificate if no suitable HTTP listener exists.

If Nginx already serves port 80 for the domain, add the following location to its `server` block. This example assumes Nginx can reach an enabled Tunnel HTTP business listener at `127.0.0.1:62500`. Replace the address as needed. Keep the challenge path free of redirects and away from the management port.

```nginx
location ^~ /.well-known/acme-challenge/ {
    proxy_set_header Host $http_host;
    proxy_pass http://127.0.0.1:62500;
}
```

Use `--acme-staging` or `TUNNEL_ACME_STAGING=true` in an isolated test deployment. Normal browsers do not trust staging certificates. These settings apply to [business domain certificates](../docs/en/examples.md#deploy-business-certificates). Configure HTTPS for the management site and PQC device credentials separately.

### Client

1. Add a client in the console and obtain its registration key. The native deployment bundle from **Configuration and certificates** uses root-based enrollment and contains only the public `cert/root.pem` plus the configuration file. After startup, the client uses the registration key from `.env` to request its device certificate over HTTP/3 and stores the identity in `data/`. For pre-issued PEM credentials, download the certificate ZIP from **Native certificate rotation**, then extract `client.pem`, `client.key`, and `tunnel-ca.pem` into `cert/`.

   ```sh
   sudo install -d -m 0700 -o 10001 -g 10001 data logs
   chmod 0644 cert/client.pem cert/tunnel-ca.pem
   sudo chown 10001:10001 cert/client.key
   sudo chmod 0600 cert/client.key
   ```

2. Put the control address, direct HTTP/3 enrollment address, and registration key in the client deployment directory's `.env`. Replace the example values and set file mode to `0600`. The address hostnames must match the server's `TUNNEL_HOST`.

   ```dotenv
   TUNNEL_SERVER_ENDPOINT=api.tunnel.example.com
   TUNNEL_CLIENT_KEY='REPLACE_WITH_CLIENT_KEY'
   ```

   A single server endpoint is enough. A bare host derives `tls://api.tunnel.example.com:9651` for control, `https://api.tunnel.example.com:9650` for enrollment, and automatic TLS, QUIC, and KCP relay candidates. Set `TUNNEL_SERVER_WEB_ENDPOINT`, `TUNNEL_SERVER_RELAY_ENDPOINT`, or `TUNNEL_SERVER_RELAY_ENDPOINTS` for a reverse proxy or custom ports. An unqualified relay host still adds QUIC and KCP candidates, while a schemed primary relay or an additional relay list takes precedence by its explicit schemes and ports. Client registration keys, roots, and certificate materials remain under `TUNNEL_CLIENT_*`. The old `TUNNEL_CLIENT_ENDPOINT`, `TUNNEL_CLIENT_WEB_ENDPOINT`, and `TUNNEL_CLIENT_RELAY_ENDPOINT(S)` names remain compatibility aliases only.

3. Run `docker compose up -d client`. Run `docker compose exec -T client /app/xtc status` and confirm the client is online in the console. The client automatically tries the server's TLS, QUIC, and KCP work relay candidates.

For direct enrollment, place only the public root certificate at `./cert/root.pem` and add `TUNNEL_CLIENT_ROOT: /app/cert/root.pem` under the client service's `environment`. Never distribute the root key or mount the server certificate directory on a client. To use custom YAML, add `./app.yml:/app/app.yml:ro` and use paths from inside the container. [Client settings](../docs/en/reference.md#client-configuration) · [MQTT deployment](../docs/en/examples.md#connect-an-internal-client-through-an-mqtt-broker) · [Certificate rotation](../docs/en/operations.md#certificate-rotation)

Keep `TUNNEL_CLIENT_KEY` and `TUNNEL_CLIENT_ROOT` configured for direct enrollment. The client automatically enrolls again if its certificate expires or its identity becomes unusable. After replacing the registration key, update `.env` and run `docker compose up -d client` with the existing `./data` mount. Enrollment with a new public key retires the old identity and disconnects old sessions. Stop any other instance using that registration key first.

### Redeploy and verify

1. Record the deployed images and startup configuration. Confirm that object storage contains a readable archive of the current database. Keep a separate copy of explicitly configured external inputs and retain each client's local identity and connection settings. [Backup and restore](../docs/en/reference.md#backup-and-restore)
2. Run `docker compose config --quiet` and `docker compose pull` in the respective deployment directories. Let active backup or restore jobs finish. Run `docker compose up -d server` first, then `docker compose up -d client` for each client. Connections are interrupted while containers are recreated.
3. Request `http://127.0.0.1:9650/api/v1/openapi.json` on the server host to verify the management listener. With Nginx, validate its configuration, request the same path through the deployed HTTPS host, and sign in to verify devices and mappings. The console and local client status should agree, with the client reporting `phase` as `online`. Test forwarding through an enabled mapping.

If a dedicated metrics listener is configured, use `/healthz` to confirm the listener is up and `/readyz` to check database reachability. An in-place restore or other offline maintenance can temporarily close the listener. [Monitoring endpoints](../docs/en/reference.md#runtime-status-and-metrics) · [Prometheus and forwarding alerts](monitor/)

If the server reports an unsupported database format, preserve the original database and check the image version. A backup restore requires a matching database engine and schema and cannot be used for downgrade. [Restore procedure](../docs/en/operations.md#backup-and-restore)

## Start with Docker

In the deployment directory, set permissions and generate the root CA. Skip the generation command if you already have the root certificate and key.

```sh
sudo install -d -m 0700 -o 10001 -g 10001 cert data
docker run --rm --network none -v "$PWD/cert:/app/cert" xigexb/xigexb-tunnels:latest init-ca
```

Export `TUNNEL_HOST` and `TUNNEL_INIT_ADMIN_PASSWORD`, then start the server with a read-only certificate mount.

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_HOST -e TUNNEL_DATABASE=sqlite -e TUNNEL_INIT_ADMIN_PASSWORD \
  -v "$PWD/cert:/app/cert:ro" -v "$PWD/data:/app/data" \
  xigexb/xigexb-tunnels:latest
```

In the client deployment directory, prepare the PEM files from the certificate ZIP and the data directory. Export `TUNNEL_SERVER_ENDPOINT` and `TUNNEL_CLIENT_KEY`. Export the `TUNNEL_SERVER_WEB_ENDPOINT` or `TUNNEL_SERVER_RELAY_ENDPOINT` overrides only when required.

```sh
docker run -d --restart always --name tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_SERVER_ENDPOINT -e TUNNEL_SERVER_WEB_ENDPOINT \
  -e TUNNEL_SERVER_RELAY_ENDPOINT -e TUNNEL_SERVER_RELAY_ENDPOINTS -e TUNNEL_CLIENT_KEY \
  -v "$PWD/cert:/app/cert:ro" -v "$PWD/data:/app/data" \
  xigexb/xigexb-tunnelc:latest
```

## Start native binaries

Choose an archive using the [release requirements](../docs/en/release.md). Linux, Windows, and macOS each require separate server, client, and Endpoint archives for both `amd64` and `arm64`. For older versions, check the assets on the release page.

On first installation, run `./server init-ca` in the working directory to generate `cert/root.pem` and `cert/root.key`. Set `TUNNEL_HOST` and `TUNNEL_INIT_ADMIN_PASSWORD`, then start the server. It issues the Tunnel CA and stores it in the database. [Custom paths and options](../docs/en/setup.md#start-the-server-for-the-first-time)

Use `http://127.0.0.1:9650/` locally or the HTTPS management site remotely. Sign in to add clients or Endpoints and obtain the corresponding registration keys. Clients and Endpoints can enroll directly with the trusted public root certificate or use a pre-issued certificate ZIP. On Windows, use ` .\server.exe`, `.\client.exe`, or `.\endpoint.exe`. [Server template](server.yml) · [Client template](client.yml) · [Endpoint template](endpoint/app.yml)

```sh
./server --config ./server.yml run
./client --config ./client.yml run
./endpoint --server-endpoint tls://edge.example.com:9651 --endpoint-key "$TUNNEL_ENDPOINT_KEY" --root /etc/xigexb/root.pem
```

## Deploy from source

The `--load` commands below are for local, single-platform checks. All official builds run in prebuilt containers. The server, client, and Endpoint runtime images must each cover `linux/amd64` and `linux/arm64`. For each image, `latest` and the version tag must have the same multi-platform index digest.

Runtime builds use the console, client, and server builder digests pinned in `deploy/Dockerfile`. Endpoint reuses the client builder. When the build environment changes, follow the [build instructions](../docs/en/build.md) to verify the builder images, lock the new digests, and update the Dockerfile. The native build script's `--local-images` option uses local builders, keeps verification output separate, and leaves the official lockfile unchanged.

Linux, Windows, and macOS server builders include libxml2 2.15.4. Windows and macOS servers statically link the XML library for their target architecture. Windows client and server builders include the SDK, MSVC CRT, and runtime DLLs. The macOS client builder includes [macOS SDK 27.3](../docs/en/build.md#macos-sdk-and-target-architectures). The matching server builder inherits it. Both applications compile without a host SDK. All builder images allow anonymous read-only access. Uploads require write credentials. SDK use and distribution are subject to the applicable license.

An offline container compresses and verifies native and Compose archives. See the [release requirements](../docs/en/release.md).

Once the required builder images are available, run these commands from the repository root. They use the same image names as the Compose templates.

```sh
DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target server \
  --tag xigexb/xigexb-tunnels:latest --load .

DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target client \
  --tag xigexb/xigexb-tunnelc:latest --load .

DOCKER_BUILDKIT=1 docker buildx build --file deploy/Dockerfile --target endpoint \
  --tag xigexb/xigexb-tunnela:latest --load .
```

Limit BuildKit parallelism on shared builders and remove unused intermediate caches after validation. The server runtime keeps the shared library for externally built server binaries. The client runtime uses scratch and contains no Rust, Node.js, pnpm, or libxml2.

When packaging a prebuilt `client` or `endpoint` binary with `deploy/Dockerfile.runtime`, include the matching `deploy/client/app.yml` or `deploy/endpoint/app.yml` at that relative path in the build context. A server package must provide the `server` binary and include `deploy/server/app.yml` at that path. Each image includes its role’s template as `/app/app.yml`, with WAF functionality embedded in the server process.

When transferring single-platform images with `docker image save` and `docker image load`, ensure the target architecture matches. For native deployments, extract the archive for the target platform and follow the native startup instructions.

Use prebuilt containers to build the console and both binaries from the same commit. Run the `v1_wire` format test and end-to-end protocol checks. Use the SHA-256 hashes in the report to identify the artifacts. [Protocol smoke commands](smoke/README.md)
