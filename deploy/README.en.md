# Deploy Tunnel

[简体中文](README.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases/latest)

## Start with Docker Compose

Use independent deployment directories on the Linux server and each client. Copy the files for the corresponding role, set an image tag, and retain the relative bind mounts. The containers run as UID/GID `10001:10001` and use `restart: always`. [Server files](server/) · [Client files](client/)

Both roles set container privileges using block lists in their Compose service definitions.

```yaml
cap_drop:
  - ALL
security_opt:
  - "no-new-privileges:true"
```

### Server

1. Set the device-facing hostname in `app.yml`. Set the existing host MySQL connection in `TUNNEL_DATABASE_URL` under `environment` in `docker-compose.yml`. The example connects to host port `39036`. Create a dedicated database and grant its account schema and write permissions. Protect the Compose file with mode `600`.
2. Create `bootstrap-ca/`, `data/`, and `logs/`. Put the deployment's root certificate and its matching PKCS #8 private key at `bootstrap-ca/root.pem` and `bootstrap-ca/root.key`. Set the root private key's owner to container UID `10001` and its mode to `0600`. You can remove the root CA bind mount after first boot. Retain the database and `data/` for subsequent starts. [Initial server setup](../docs/en/setup.md#start-the-server-for-the-first-time)
3. Set `admin_trusted_proxies` in `app.yml` to the Nginx connection source IP that Tunnel sees. Export `TUNNEL_ADMIN_PASSWORD` with a 12–256 byte initial password in the shell that runs Compose, then run `docker compose up -d server`. After the administrator account is initialized, subsequent starts can omit the variable. Set the public console domain in the Nginx configuration, point `proxy-ip` to the host IP from inside Nginx, and use HTTPS. Restrict direct access to port `9650` to the reverse proxy or trusted networks. [Nginx configuration](nginx-console.conf)

The production example uses `9650` for the console, `9651` for control, `9652` for WSS relay, `9653` for visitor traffic, and `9654` for device key requests. Register a port from `1–65535` under **Resources → Port Resources** before creating a native TCP or UDP mapping. Tunnel reserves its own listener port numbers for both protocols. TCP and UDP can use the same business port number independently. The gateway starts listening as each enabled mapping takes effect. Port pools and groups start empty.

`v0.0.1` is retired. Install this version with an empty database, a fresh data directory, and matching clients.

### Client

Set the control, relay, and device key URLs in `app.yml`. Save the device key as `secrets/device.key` and the server CA as `pki/root.pem`. Create writable `device/` and `logs/` directories, then run `docker compose up -d client`. [Client setup](../docs/en/setup.md#enroll-and-start-a-client)

## Start with Docker

Use the same role directories and prepare the same files. Replace `RELEASE_TAG` with a compatible image tag. Export `TUNNEL_DATABASE_URL` from the shell before starting the server. On first boot, also export `TUNNEL_ADMIN_PASSWORD`.

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_PORT_PUBLICATION=host -e TUNNEL_DATABASE_URL -e TUNNEL_ADMIN_PASSWORD \
  -v "$PWD/app.yml:/app/app.yml:ro" -v "$PWD/bootstrap-ca:/app/bootstrap-ca:ro" \
  -v "$PWD/data:/app/data" -v "$PWD/logs:/app/logs" \
  xigexb/xigexb-tunnels:RELEASE_TAG run --config /app/app.yml
```

```sh
docker run -d --restart always --name tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$PWD/app.yml:/app/app.yml:ro" -v "$PWD/pki:/app/pki:ro" \
  -v "$PWD/secrets:/app/secrets:ro" -v "$PWD/device:/app/device" -v "$PWD/logs:/app/logs" \
  xigexb/xigexb-tunnelc:RELEASE_TAG run --config /app/app.yml
```

## Start native binaries

Download and verify the archive for your platform from GitHub Releases. Use the root-level [server.yml](server.yml) and [client.yml](client.yml) as local templates. Keep the bundled Web console files. Set `TUNNEL_ADMIN_PASSWORD` before starting the server for the first time. Sign in locally at `http://127.0.0.1:8443`. On Windows, use `.\server.exe` or `.\client.exe`.

```sh
./server --config ./server.yml run
./client --config ./client.yml run
```

## Deploy from source

Build the server image at the repository root and set its tag in the server Compose file.

```sh
docker build -f deploy/Dockerfile --target server -t tunnel-server:local .
```

For native binaries, build from source and use the native startup commands. [Build instructions](../docs/en/build.md)
