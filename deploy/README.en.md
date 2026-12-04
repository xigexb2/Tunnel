# Deploy Tunnel

[简体中文](README.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases)

Build the server, clients, and console from the same source revision. Use the deployment files from that revision. [Build both images](#deploy-from-source)

## Start with Docker Compose

Use independent deployment directories on the Linux server and each client. Copy the corresponding Compose files. Both images include `/app/app.yml`. Set `image` to the tag of the matching local build or loaded image. The files use relative bind mounts, and containers run as UID/GID `10001:10001` with `restart: always`. [Server files](server/) · [Client files](client/)

Both roles set container privileges using block lists in their Compose service definitions.

```yaml
cap_drop:
  - ALL
security_opt:
  - "no-new-privileges:true"
```

### Server

This example uses `network_mode: host`. With bridge networking, the deployer maps the required TCP and UDP ports through Docker’s `ports` setting. Keep the existing database, data volumes, and client identity directories when upgrading both roles to this port layout.

1. The Compose template requires `TUNNEL_HOST`. Set it to the gateway hostname or IP address clients connect to. The gateway certificate includes this value in its SAN. The server also accepts `--host` or `host` in the configuration file and refuses to start without a value. MySQL is the default and reads its connection string from `TUNNEL_DATABASE_URL`. To use PostgreSQL or SQLite, set `TUNNEL_DATABASE` to `postgres` or `sqlite`. For MySQL or PostgreSQL, create a dedicated database and grant its account schema and write permissions.
2. Create `cert/`, `data/`, and `logs/` in the deployment directory. Use OpenSSL 3 to generate `cert/root.pem` and `cert/root.key`. If you use custom filenames, set `ROOT_CA_PEM_PATH` and `ROOT_CA_KEY_PATH` to paths inside the container, such as `/app/cert/company.pem` and `/app/cert/company.key`. Set the root key owner to the container's UID `10001` and its mode to `0600`. Give UID/GID `10001:10001` read access to the root certificate and write access to the data and log directories. On its first start, the server issues the Tunnel CA certificate and saves it with its private key under `data/secrets/managed/`. Keep the root certificate and private key available for rotation. [Generate a root CA](../docs/en/setup.md#generate-a-root-ca)
3. Export the 12–256 byte `TUNNEL_INIT_ADMIN_PASSWORD` for the first launch and run `docker compose up -d --pull never server`. Remove the temporary password after initialization. Configure the console domain and HTTPS certificate in Nginx and point `proxy-ip` to the Tunnel host. Nginx terminates TLS and forwards to `9650/TCP`. The console records the peer address. [Nginx configuration](nginx-console.conf)

Tunnel uses the following default listeners. Nginx provides public HTTPS on `443/TCP` and `443/UDP` for HTTP/1.1, HTTP/2, and HTTP/3. Use an Nginx build with the HTTP/3 module and allow public UDP 443 to reach Nginx.

| Tunnel listener | Purpose |
| --- | --- |
| `9650/TCP`, `9650/UDP` | Management console, API, and device enrollment. TCP serves HTTP/1.1 and cleartext HTTP/2 and is the Nginx upstream. UDP serves HTTP/3 directly inside the deployment network. |
| `9651/TCP` | Business control protocol (MessagePack). Mutual TLS control connection with device-certificate and transport-token verification. |
| `9652/TCP`, `9652/UDP` | Work relay protocol (MessagePack). TCP carries TCP/TLS, WS with inner TLS, and WSS. UDP carries QUIC. Work connections use a device certificate, transport token, and work ticket. |
| `9653/TCP`, `9653/UDP` | Visitor protocol (MessagePack). TCP carries WSS and TCP/TLS. UDP carries QUIC and XTCP probing. Application traffic requires a device certificate, transport token, and mapping grant. |
| `9654/UDP` | KCP work relay, bound to `0.0.0.0:9654` by default. Allow UDP from other hosts. |

Control, work relay, and visitor sessions use separate v1 protocols and MessagePack for structured messages. Business payloads are forwarded as bytes or datagrams. The web console, management API, and HTTPS enrollment on port `9650` continue to use HTTP. The management API and enrollment exchange JSON. Upgrade the server and every client to the same source revision. [Protocol identifiers](../docs/en/reference.md#binary-tunnel-protocols)

Direct HTTP/3 on `9650/UDP` uses the Tunnel gateway name and its deployment CA. Trust the public root certificate from `cert/root.pem` and use the configured gateway name in the HTTPS URL. Management authentication uses the usual HTTP credentials or session. Public browsers connect to Nginx on `443/TCP` or `443/UDP` and verify the Web site certificate.

Business domains use a Web Reverse Proxy port selected from the pool. A port can serve several pages, APIs, and WebSocket services by domain and path. With Nginx, forward the business site to the selected business port and the management site to `9650/TCP`. [Business routing example](../docs/en/examples.md#publish-an-internal-application-with-web-reverse-proxy)

Nginx proxies requests for `/_xigexb/device-key` to `9650/TCP`. The client uses its client key and extracted PEM files to obtain the transport token and current Tunnel CA certificate. If XTCP establishes a direct peer QUIC session, application traffic travels between the clients. When direct negotiation times out, the visitor connects to `9653`, and the gateway bridges traffic through the provider’s work relay. The probe advertises an address resolved from the gateway hostname in the listener’s address family, using the visitor port. Set `p2p_advertise` to a reachable external UDP address when your mapping uses a different address or port.

Register a port from `1–65535` under **Resources → Port Resources** before creating a native TCP or UDP mapping. Tunnel reserves its listener port numbers for both protocols. TCP and UDP can use the same business port number independently. The gateway starts listening as each enabled mapping takes effect. Port pools and groups start empty.

To back up or move an installation, stop the server and copy `data/` and its matching database. SQLite is copied with `data/`. Back up MySQL or PostgreSQL using its database tools. Keep the original root certificate and private key separately when they reside in `cert/` or a custom location. Restore ownership and permissions for the service account before starting it. When moving a client, keep its identity directory, key, and connection settings.

### Client

Set `TUNNEL_CLIENT_ENDPOINT` to the control address using the configured gateway hostname or IP address. Set the server HTTPS address with `TUNNEL_CLIENT_KEY_ENDPOINT` and the console-issued key with `TUNNEL_CLIENT_KEY`. To configure these in YAML, set `endpoint`, `client_key_endpoint`, and `client_key` in `app.yml` and enable the `./app.yml:/app/app.yml:ro` mount in Compose.

The client defaults to KCP on the control host at `9654/UDP`. Use `relay_endpoint` and `relay_endpoints`, or the corresponding `TUNNEL_CLIENT_RELAY_ENDPOINT` and `TUNNEL_CLIENT_RELAY_ENDPOINTS`, to configure other relays. A configured primary relay supplies the host for the automatic KCP address. An explicit KCP address overrides the automatic KCP address.

Extract the ZIP from the console into `cert/` to obtain `client.pem`, `client.key`, and `tunnel-ca.pem`. Compose mounts `./cert` read-only at `/app/cert`, where the image loads all three files. Assign `client.key` to UID `10001` with mode `0600`. Give the container user read access to the other certificates and write access to `data/` and `logs/`. For a private Web CA, set `TUNNEL_CLIENT_WEB_CA` to its certificate path inside the container.

To use different paths, set `certificate`, `certificate_key`, and `tunnel_ca` in `app.yml` or use `TUNNEL_CLIENT_CERTIFICATE`, `TUNNEL_CLIENT_CERTIFICATE_KEY`, and `TUNNEL_CLIENT_TUNNEL_CA`. Use paths inside the container.

When upgrading an existing client that uses `root`, keep its identity directory and root certificate, and bind-mount its existing startup configuration read-only at `/app/app.yml`. Keep its existing paths inside the container.

Run `docker compose up -d --pull never client`. The container starts with its default command and reads `/app/app.yml`. Check the connection with `docker compose exec -T client /app/xtc status --config /app/app.yml`. [Client setup](../docs/en/setup.md#add-and-start-a-client)

## Start with Docker

Prepare the same server and client directories and bind-mounted files. The commands below use the local images built on this page. Export `TUNNEL_HOST` and `TUNNEL_DATABASE_URL` as described above before starting the server. On first boot, also export `TUNNEL_INIT_ADMIN_PASSWORD`.

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_HOST -e TUNNEL_DATABASE -e TUNNEL_DATABASE_URL \
  -e TUNNEL_P2P_ADVERTISE -e TUNNEL_INIT_ADMIN_PASSWORD \
  -e ROOT_CA_PEM_PATH -e ROOT_CA_KEY_PATH \
  -v "$PWD/cert:/app/cert:ro" \
  -v "$PWD/data:/app/data" -v "$PWD/logs:/app/logs" \
  tunnel-local/server:dev
```

Export `TUNNEL_CLIENT_ENDPOINT`, `TUNNEL_CLIENT_KEY_ENDPOINT`, `TUNNEL_CLIENT_KEY`, and any optional relay variables needed for your deployment in the shell running the command below.

```sh
docker run -d --restart always --name tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_CLIENT_ENDPOINT -e TUNNEL_CLIENT_KEY_ENDPOINT -e TUNNEL_CLIENT_KEY \
  -e TUNNEL_CLIENT_CERTIFICATE -e TUNNEL_CLIENT_CERTIFICATE_KEY -e TUNNEL_CLIENT_TUNNEL_CA \
  -e TUNNEL_CLIENT_WEB_CA \
  -e TUNNEL_CLIENT_RELAY_ENDPOINT -e TUNNEL_CLIENT_RELAY_ENDPOINTS \
  -v "$PWD/cert:/app/cert:ro" -v "$PWD/data:/app/data" -v "$PWD/logs:/app/logs" \
  tunnel-local/client:dev
```

## Start native binaries

Use native binaries and console assets built from the same revision. Before starting the server, set `host`, `TUNNEL_HOST`, or `--host` to the gateway hostname or IP address that clients will use. Before the first start, also set `admin_password`, `--admin-password`, `TUNNEL_INIT_ADMIN_PASSWORD`, or `admin_password_file`. Open the console using the Nginx HTTPS hostname to add clients and download their certificate ZIPs. On Windows, use `.\server.exe` or `.\client.exe`. [Server template](server.yml) · [Client template](client.yml)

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
