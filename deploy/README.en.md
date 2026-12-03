# Deploy Tunnel

[简体中文](README.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases)

The deployment files and commands on this page follow the current source. The latest public release is `v0.0.1`. Use its own tagged docs and configuration when installing its archives. Build the server, client, and console from the same current revision for the unified enrollment and mapping access controls described here. [v0.0.1 deployment files](https://github.com/xigexb2/Tunnel/tree/v0.0.1/deploy) · [Build both images](#deploy-from-source)

## Start with Docker Compose

Use independent deployment directories on the Linux server and each client. Copy the corresponding Compose files and copy `app.yml` to the server directory. Set `image` to the tag of the matching local build or loaded image. The files use relative bind mounts, and containers run as UID/GID `10001:10001` with `restart: always`. [Server files](server/) · [Client files](client/)

Both roles set container privileges using block lists in their Compose service definitions.

```yaml
cap_drop:
  - ALL
security_opt:
  - "no-new-privileges:true"
```

### Server

This example uses `network_mode: host`. Choose the network mode for your deployment. With bridge networking, publish the required ports through Docker’s `ports` setting.

1. Set the device-facing hostname in `app.yml`. Set the existing host MySQL connection in `TUNNEL_DATABASE_URL` under `environment` in `docker-compose.yml`. The example connects to host port `39036`. Create a dedicated database and grant its account schema and write permissions. Protect the Compose file with mode `600`.
2. Create `bootstrap-ca/`, `data/`, and `logs/`. Ensure UID/GID `10001:10001` can read the first-boot material and write to the data and log directories. Put the deployment root certificate and its matching PKCS #8 private key at `bootstrap-ca/root.pem` and `bootstrap-ca/root.key`, and set the private key mode to `0600`. Remove the root CA bind mount after successful initialization. Keep the database and its matching `data/` directory for subsequent starts. [Initial server setup](../docs/en/setup.md#start-the-server-for-the-first-time)
3. Set `admin_trusted_proxies` in `app.yml` to the Nginx connection source IP that Tunnel sees. Export a 12–256 byte initial password as `TUNNEL_ADMIN_PASSWORD` and run `docker compose up -d --pull never server`. To use a password file, mount it read-only, set `admin_password_file`, and make sure the container user can read it. Remove the temporary password setting after initialization. Set the console domain and certificate in Nginx, point `proxy-ip` to the host IP from inside Nginx, and use HTTPS. Restrict direct access to port `9650` to the reverse proxy or trusted networks. [Nginx configuration](nginx-console.conf)

The production example uses `9650` for the console, `9651` for control, `9652` for WSS relay, `9653` for visitor traffic, and `9654` for device key requests. Register a port from `1–65535` under **Resources → Port Resources** before creating a native TCP or UDP mapping. Tunnel reserves its own listener port numbers for both protocols. TCP and UDP can use the same business port number independently. The gateway starts listening as each enabled mapping takes effect. Port pools and groups start empty.

When moving from a version that assigns provider or visitor roles at enrollment, provision an empty database, a fresh data directory, and matching clients. Enroll the clients and configure their mappings again.

### Client

Set `TUNNEL_CLIENT_ENDPOINT` and the console-issued `TUNNEL_CLIENT_KEY` in the startup environment. For a dedicated work relay or a separate certificate issuance endpoint, set `TUNNEL_CLIENT_RELAY_ENDPOINT` or `TUNNEL_CLIENT_KEY_ENDPOINT`, respectively. Save the public server root CA as `pki/root.pem`. Give the container user read access to the root certificate and write access to `device/` and `logs/`.

Run `docker compose up -d --pull never client`. The container starts with the command and `/app/app.yml` bundled in the image. Check the connection with `docker compose exec -T client /app/xtc status --config /app/app.yml`. [Client setup](../docs/en/setup.md#enroll-and-start-a-client)

## Start with Docker

Prepare the same server and client directories and bind-mounted files. The commands below use the local images built on this page. Export `TUNNEL_DATABASE_URL` before starting the server. On first boot, also export `TUNNEL_ADMIN_PASSWORD`.

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_DATABASE_URL -e TUNNEL_ADMIN_PASSWORD \
  -v "$PWD/app.yml:/app/app.yml:ro" -v "$PWD/bootstrap-ca:/app/bootstrap-ca:ro" \
  -v "$PWD/data:/app/data" -v "$PWD/logs:/app/logs" \
  tunnel-local/server:dev run --config /app/app.yml
```

Export `TUNNEL_CLIENT_ENDPOINT`, `TUNNEL_CLIENT_KEY`, and any optional client variables needed for your deployment in the shell running the command below.

```sh
docker run -d --restart always --name tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_CLIENT_ENDPOINT -e TUNNEL_CLIENT_KEY \
  -e TUNNEL_CLIENT_RELAY_ENDPOINT -e TUNNEL_CLIENT_KEY_ENDPOINT \
  -v "$PWD/pki:/app/pki:ro" -v "$PWD/device:/app/device" -v "$PWD/logs:/app/logs" \
  tunnel-local/client:dev
```

## Start native binaries

Use native binaries and console assets built from the same revision, with this directory's templates. Set `TUNNEL_ADMIN_PASSWORD` or `admin_password_file` before the first server start. To sign in from the server, open `http://127.0.0.1:8443`. On Windows, use `.\server.exe` or `.\client.exe`. [Server template](server.yml) · [Client template](client.yml)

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

When packaging a prebuilt `client` binary with `deploy/Dockerfile.runtime`, include `deploy/client/app.yml` at that relative path in the build context. Both Dockerfiles package it as `/app/app.yml`.

If you build on another host, transfer matching architecture images with `docker image save` and `docker image load`. For native binaries, build from source and use the native startup commands. [Build instructions](../docs/en/build.md)
