# Deployment guide

[简体中文](README.md) · [Documentation](../docs/en/README.md)

Native deployment uses prebuilt binaries for the target operating system and architecture. Docker Compose uses existing images. Both use the same configuration templates, with paths resolved relative to each file. [server.yml](server.yml) · [client.yml](client.yml) · [Build from source](../docs/en/build.md)

## Server

- Set `host` to the gateway hostname or IP address used by clients.
- `database` defaults to `sqlite`. For PostgreSQL or MySQL, create a dedicated database and give its service account the privileges needed to create tables and indexes and apply upgrades. Set `database` to `postgres` or `mysql` in `server.yml` and set `TUNNEL_DATABASE_URL`.
- Put `root.pem`, `issuer.pem`, and `issuer.key` in `pki/`. If you already have an offline root CA, use the command below to sign an online intermediate. The offline root must be a self-signed CA permitted to issue an intermediate. Keep its public certificate and unencrypted PKCS #8 private key in the offline directory as `root.pem` and `root.key`. The output directory `pki/` must not exist yet.
- Write an initial administrator password of 12–256 bytes to the UTF-8 file `secrets/admin-password`.

```sh
./server init-pki --offline-root ./offline-root --pki ./pki
```

On first start, the server initializes the database and `admin` account, imports the CA, and generates the gateway certificate and transport token. Sign in at `http://127.0.0.1:8443` with the initial password. After initialization, you can move the imported seed and initial password out of the deployment directory. Keep the database and server data directory or Compose `state` volume across restarts and upgrades. [Remote console access](../docs/en/faq.md)

## Client

Set `endpoint` in `client.yml` and set `relay_endpoint` for a provider. Install the gateway root CA certificate, operational device identity, and transport token, then set `root`, `identity`, and `transport_token_file`. [Device enrollment](../docs/en/setup.md#enroll-and-start-a-client)

## Start native binaries

Run the command for the role you want from its configuration directory. Place the server's console assets under `web/console/dist/` alongside `server.yml`. On Windows, use the corresponding `.exe`.

| Server deployment directory | Client deployment directory |
| --- | --- |
| `server`, `server.yml`, `web/console/dist/` | `client`, `client.yml` |
| `pki/`, `secrets/admin-password` | `pki/root.pem`, `device/`, `secrets/transport.token` |

```sh
./server --config ./server.yml run
./client --config ./client.yml run
```

## Start with Docker Compose

Copy [compose.yaml](compose.yaml) and [.env.example](.env.example) to the Linux deployment directory. Put the server configuration and startup materials in `server/`. Put the client configuration, root certificate, token, and identity in `client/`. The container user `10001:10001` needs read access to the configuration and credentials and write access to the client identity directory.

Copy `.env.example` to `.env` and set `TUNNEL_SERVER_IMAGE` or `TUNNEL_CLIENT_IMAGE` to the Docker Hub image and version. Set `TUNNEL_DATABASE_URL` when using an external database. Run the commands for the role you want to deploy.

```sh
docker compose pull server
docker compose up -d server
docker compose pull client
docker compose up -d client
```

If the image is already on the deployment host, set the local image name and tag in `.env`, then run `docker compose up -d --pull never server` or `docker compose up -d --pull never client`.

When moving an existing deployment to a new directory or template, find the original project name with `docker compose ls --all` and keep it using `-p` or `COMPOSE_PROJECT_NAME`.
