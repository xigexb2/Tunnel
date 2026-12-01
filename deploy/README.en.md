# Deployment guide

[简体中文](README.md) · [Documentation](../docs/en/README.md)

| Deployment method | Artifact source |
| --- | --- |
| Native binaries | Download the server or client for your operating system and architecture from [GitHub Releases](https://github.com/xigexb2/Tunnel/releases/latest) |
| Docker / Docker Compose | Pull the [server image](https://hub.docker.com/r/xigexb/xigexb-tunnels) or [client image](https://hub.docker.com/r/xigexb/xigexb-tunnelc) from Docker Hub |
| Source builds | See [Deploy from source](#deploy-from-source) below |

## Prepare the configuration

- **Server**. Set the gateway hostname or IP address in `server.yml`. SQLite is the default. For PostgreSQL or MySQL, set `database: postgres` or `database: mysql` and create a dedicated database, grant its service account privileges to create tables and indexes, write data, and apply upgrades, then set `TUNNEL_DATABASE_URL`.
- **Initial server startup**. Prepare the public root certificate `pki/root.pem`, online intermediate CA certificate `pki/issuer.pem`, and its private key `pki/issuer.key`. With an existing offline root, run `./server init-pki --offline-root ./offline-root --pki ./pki` and use a new output directory for `pki/`. Write an initial password of 12–256 bytes to the UTF-8 file `secrets/admin-password`. [Material requirements and first sign-in](../docs/en/setup.md#start-the-server-for-the-first-time)
- **Client**. Set `endpoint` in `client.yml` and set `relay_endpoint` for a provider. Point `root`, `identity`, and `transport_token_file` at the public root certificate, operational device identity, and transport token. Enroll new devices with a one-time invitation. [Device enrollment](../docs/en/setup.md#enroll-and-start-a-client)

Relative paths resolve from the directory containing each configuration file. After the first start, open `http://127.0.0.1:8443` from the server host and sign in as `admin` with the initial password. Keep the original database and server data directory or volume across restarts and upgrades. [server.yml](server.yml) · [client.yml](client.yml) · [Remote console access](../docs/en/faq.md)

## Start native binaries

Download the archive for your role from GitHub Releases and check it against the same release's `SHA256SUMS` before extracting it. Fill in the bundled configuration. Keep the server console assets at `web/console/dist/` next to `server.yml`. Run the appropriate command from that role's extracted directory. [GitHub Releases](https://github.com/xigexb2/Tunnel/releases/latest)

```sh
./server --config ./server.yml run
./client --config ./client.yml run
```

On Windows PowerShell, use `.\server.exe` or `.\client.exe` with the same arguments.

## Start with Docker

Run the commands from the deployment directory on Linux with host networking. Put the server files in `server/` and the client files in `client/`. The images run as UID/GID `10001:10001`. Grant read access to the configuration and credentials and write access to the client identity directory. Replace `RELEASE_TAG` with the tag of your chosen release.

```sh
docker pull docker.io/xigexb/xigexb-tunnels:RELEASE_TAG
docker run -d --name xigexb-tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --env XIGEXB_PORT_PUBLICATION=host --env TUNNEL_DATABASE_URL \
  --mount "type=bind,src=$PWD/server,dst=/run/xigexb,readonly" \
  --mount type=volume,src=xigexb-tunnel-state,dst=/opt/xigexb/data \
  docker.io/xigexb/xigexb-tunnels:RELEASE_TAG \
  run --config /run/xigexb/server.yml --data /opt/xigexb/data --web /opt/xigexb/web/console/dist
```

```sh
docker pull docker.io/xigexb/xigexb-tunnelc:RELEASE_TAG
docker run -d --name xigexb-tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --mount "type=bind,src=$PWD/client,dst=/run/xigexb" \
  docker.io/xigexb/xigexb-tunnelc:RELEASE_TAG \
  run --config /run/xigexb/client.yml
```

## Start with Docker Compose

Download the matching Compose archive from GitHub Releases. After extracting it, copy `.env.example` to `.env` and set the Docker Hub image and version for the role you need. Set `TUNNEL_DATABASE_URL` if you use an external database. Put the server files in `server/` and the client files in `client/`. Start the appropriate service from the directory containing `compose.yaml`. [Compose template](compose.yaml) · [Environment template](.env.example)

```sh
docker compose pull server
docker compose up -d server
```

```sh
docker compose pull client
docker compose up -d client
```

When moving an existing Compose deployment, keep the original project name with `-p` or `COMPOSE_PROJECT_NAME` to reuse its `state` volume.

## Deploy from source

From the repository root, use the pinned Rust toolchain, Node.js 24, and the pnpm version specified by the project. [Rust toolchain](../rust-toolchain.toml) · [Console dependencies](../web/console/package.json)

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --locked -p server -p client
```

Copy the binaries from `target/release/` into their deployment directories, together with `deploy/server.yml`, `deploy/client.yml`, and the server's `web/console/dist/` assets. Fill in the configurations and start the native binaries. For a client-only build, run `cargo build --release --locked -p client` from the repository root. [Build output layout](../docs/en/build.md) · [Native startup](#start-native-binaries)
