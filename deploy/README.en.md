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
2. Create `pki/`, `secrets/`, `data/`, and `logs/`. Prepare the signing materials, [enrollment CA](../docs/en/setup.md#enroll-and-start-a-client), and initial administrator password. Grant the container read access to configuration and secrets and write access to `data/` and `logs/`. [Initial server setup](../docs/en/setup.md#start-the-server-for-the-first-time)
3. Set `admin_trusted_proxies` in `app.yml` to the Nginx connection source IP that Tunnel sees, then run `docker compose up -d server`. Set the public console domain in the Nginx configuration, point `proxy-ip` to the host IP from inside Nginx, and use HTTPS. Restrict direct access to port `9650` to the reverse proxy or trusted networks. [Nginx configuration](nginx-console.conf)

The production example uses `9650` for the console, `9651` for control, `9652` for WSS relay, `9653` for visitor traffic, and `9654` for enrollment. Native mappings can use `9655–9659`.

An `admin` listener of `0.0.0.0:9650` requires a server build containing commit `561ef5c` or an equivalent change. The `v0.0.1` server image requires a loopback listener. Build a server image from compatible source if your release image lacks support. [Source deployment](#deploy-from-source)

### Client

Set the control and relay URLs in `app.yml` to the API domain on ports `9651` and `9652`. Add the public root to `pki/`, the transport token to `secrets/`, and create writable `device/` and `logs/` directories. Enroll once through port `9654`, then run `docker compose up -d client`. Retain `device/` on upgrades. [Enrollment instructions](../docs/en/setup.md#enroll-and-start-a-client)

## Start with Docker

Use the same role directories and prepare the same files. Replace `RELEASE_TAG` with a compatible image tag. Export `TUNNEL_DATABASE_URL` from the shell before starting the server.

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e XIGEXB_PORT_PUBLICATION=host -e TUNNEL_DATABASE_URL \
  -v "$PWD/app.yml:/app/app.yml:ro" -v "$PWD/pki:/app/pki:ro" \
  -v "$PWD/secrets:/app/secrets:ro" -v "$PWD/data:/app/data" -v "$PWD/logs:/app/logs" \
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

Download and verify the archive for your platform from GitHub Releases. Use the root-level [server.yml](server.yml) and [client.yml](client.yml) as local templates. Keep the bundled Web console files. Sign in locally at `http://127.0.0.1:8443`. On Windows, use `.\server.exe` or `.\client.exe`.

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
