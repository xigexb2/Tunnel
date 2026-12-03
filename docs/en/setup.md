# Installation and startup

[Documentation](README.md) · [简体中文](../zh-cn/setup.md)

## Prepare matching binaries or images

- **Native binaries.** Build `server`, `client`, and the matching web console assets from the current source for the target operating system and architecture. Copy the configuration templates into the deployment directories. The commands below assume `server` and `client` are on your `PATH`. To run them from the current directory, use `./server` and `./client`, or `.\server.exe` and `.\client.exe` in Windows PowerShell. [Build from source](build.md)
- **Docker images.** Build both images from the same source revision and use their Linux host-network Compose files. Enter the local image tags and set `TUNNEL_DATABASE_URL` under `environment` in the server file for the existing MySQL instance. [Compose deployment layout](../../deploy/README.en.md#start-with-docker-compose) · [Build both images](../../deploy/README.en.md#deploy-from-source)

Use the binaries, images, and configuration from the same tag when installing a public release. [Public releases](https://github.com/xigexb2/Tunnel/releases)

## Start the server for the first time

When moving from a version that sets the provider or visitor role at enrollment, provision a fresh database and `data/` directory for the unified-client version. Enroll the clients and configure their mappings again.

Set the gateway address and database configuration. Store the deployment's valid self-signed root certificate in `cert/root.pem` and its matching PKCS #8 private key in `cert/root.key`. Protect the key with permission mode `0600` on Linux. The root CA must allow at least one level of intermediate CAs. Set `ROOT_CA_PEM_PATH` and `ROOT_CA_KEY_PATH` to override these paths. Supply the 12–256 byte initial password through a protected `admin_password_file` or the `TUNNEL_INIT_ADMIN_PASSWORD` environment variable. For Compose, mount the password file into the container. If both options are configured, the server reads the file first. Remove the temporary password setting and mount after initialization.

On first boot, the server initializes the schema and administrator account, issues the intermediate CA, and persists the public root certificate plus the intermediate CA certificate and key under `data/secrets/managed/`. You can remove the root key mount after this. For MySQL or PostgreSQL, provision a dedicated database and an account with schema permissions before first boot.

If the root must stay offline, run the following command, set `managed_pki_seed` to the output directory. [Server configuration template](../../deploy/server.yml)

```sh
server init-pki --offline-root ./offline-root --pki ./pki
```

For native deployment, run `server --config ./server.yml run`. With Compose, build or load the local image, then run `docker compose up -d --pull never server` from the server deployment directory.

Sign in as `admin` with the initial password. Use the HTTPS domain configured in Nginx. Nginx forwards requests to `9650/TCP`. Keep the existing database and `data/` directory for subsequent starts.

## Enroll and start a client

1. Open **Clients → List** (客户端 → 列表), select **Add Client** (添加客户端), and enter a name. With the required permission, reveal and copy the key from **Client Key** (客户端密钥) in the client details. Copy the server CA certificate to `cert/root.pem`.
2. For native deployment, set `endpoint`, `client_key_endpoint`, and `root` in `client.yml`, supply the key via `TUNNEL_CLIENT_KEY`, and run `client --config ./client.yml run`. For Compose, set `TUNNEL_CLIENT_ENDPOINT`, `TUNNEL_CLIENT_KEY_ENDPOINT`, and `TUNNEL_CLIENT_KEY`, then run `docker compose up -d --pull never client`. [Container deployment](../../deploy/README.en.md#client) · [Configuration reference](reference.md#client-configuration)
3. On first launch, the client generates its private key locally and enrolls at the configured HTTPS origin through Nginx. It then connects to the mutual TLS control listener on `9651/TCP`. Check that the client is online in the console.

To move a client to a new machine, configure the same device key, server CA, and connection addresses, then start it with a fresh local identity directory. The device ID and its mapping associations carry over. [Client configuration template](../../deploy/client.yml) · [Examples](examples.md)

Register the external port under **Resources → Port Resources** before creating a native TCP or UDP mapping. You can register ports `1–65535` except for Tunnel service listeners. TCP and UDP can use the same business port number independently. [Native port mapping example](examples.md#reach-an-internal-ssh-server-over-tcp)
