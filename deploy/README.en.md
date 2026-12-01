# Deploy Tunnel

[简体中文](README.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases/latest)

- **Server**. Set `host` in [server.yml](server.yml). For the first start, add `pki/{root.pem,issuer.pem,issuer.key}` and `secrets/admin-password`. SQLite is the default. [Prepare the CA](../docs/en/setup.md#start-the-server-for-the-first-time)
- **Client**. Set `endpoint` and, for providers, `relay_endpoint` in [client.yml](client.yml). Add `pki/root.pem` and `secrets/transport.token`. [Enroll the device once](../docs/en/setup.md#enroll-and-start-a-client)

## Start native binaries

Download and extract the matching release archive. Keep the bundled Web console files. Run the command for your role from its extracted directory. On Windows, use `.\server.exe` or `.\client.exe`.

```sh
./server --config ./server.yml run
./client --config ./client.yml run
```

## Docker

Use Linux host networking. Place the files in `server/` and `client/` respectively. UID/GID `10001:10001` needs read access and write access to `client/device/`. Replace `RELEASE_TAG` with your release tag and run the command for your role.

```sh
docker run -d --pull always --name tunnel-server --network host --cap-drop ALL --security-opt no-new-privileges:true \
  -e XIGEXB_PORT_PUBLICATION=host -e TUNNEL_DATABASE_URL \
  -v "$PWD/server:/run/xigexb:ro" -v xigexb-tunnel-state:/opt/xigexb/data \
  xigexb/xigexb-tunnels:RELEASE_TAG run --config /run/xigexb/server.yml \
  --data /opt/xigexb/data --web /opt/xigexb/web/console/dist

docker run -d --pull always --name tunnel-client --network host --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$PWD/client:/run/xigexb" \
  xigexb/xigexb-tunnelc:RELEASE_TAG run --config /run/xigexb/client.yml
```

## Start with Docker Compose

Extract the Compose release archive. Copy `.env.example` to `.env`, set the matching image tags, and use the same `server/` and `client/` layout. Run the command for your role.

```sh
docker compose up -d --pull always server
docker compose up -d --pull always client
```

Sign in as `admin` at `http://127.0.0.1:8443` on the server. Keep the server data directory or volume and `client/device/` when upgrading. For PostgreSQL or MySQL, set `TUNNEL_DATABASE_URL` and select the engine in `server.yml`.

## Deploy from source

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --locked -p server -p client
```

Build from the repository root. Use the binaries from `target/release/` and follow the native startup steps. [Build output layout](../docs/en/build.md)
