# Installation and startup

[Documentation](README.md) · [简体中文](../zh-cn/setup.md)

## Prepare matching binaries or images

- **Native binaries.** Build `server`, `client`, and the matching web console assets from the current source for the target operating system and architecture. Copy the configuration templates into the deployment directories. The commands below assume `server` and `client` are on your `PATH`. To run them from the current directory, use `./server` and `./client`, or `.\server.exe` and `.\client.exe` in Windows PowerShell. [Build from source](build.md)
- **Docker images.** Build both images from the same source revision and use their Linux host-network Compose files. Enter the local image tags and set `TUNNEL_DATABASE_URL` under `environment` in the server file for the existing MySQL instance. [Compose deployment layout](../../deploy/README.en.md#start-with-docker-compose) · [Build both images](../../deploy/README.en.md#deploy-from-source)

Use the binaries, images, and configuration from the same tag when installing a public release. [Public releases](https://github.com/xigexb2/Tunnel/releases)

## Start the server for the first time

When moving from a version that sets the provider or visitor role at enrollment, provision a fresh database and `data/` directory for the unified-client version. Enroll the clients and configure their mappings again.

Set the gateway address and database configuration. Store the deployment's valid self-signed root certificate in `bootstrap-ca/root.pem` and its matching PKCS #8 private key in `bootstrap-ca/root.key`. Protect the key with permission mode `0600` on Linux. The root CA must allow at least one level of intermediate CAs. Point `managed_root_ca` to this directory. Supply the 12–256 byte initial password through a protected `admin_password_file` or the `TUNNEL_ADMIN_PASSWORD` environment variable. For Compose, mount the password file into the container. If both options are configured, the server reads the file first. Remove the temporary password setting and mount after initialization.

On first boot, the server initializes the schema and administrator account, issues the intermediate CA, and persists the public root certificate plus the intermediate CA certificate and key under `data/`. You can remove the root key mount after this. For MySQL or PostgreSQL, provision a dedicated database and an account with schema permissions before first boot.

If the root must stay offline, run the following command, set `managed_pki_seed` to the output directory, and remove `managed_root_ca`. [Server configuration template](../../deploy/server.yml)

```sh
server init-pki --offline-root ./offline-root --pki ./pki
```

For native deployment, run `server --config ./server.yml run`. With Compose, build or load the local image, then run `docker compose up -d --pull never server` from the server deployment directory.

Sign in as `admin` with the initial password. For native setup, open `http://127.0.0.1:8443` on the server. For Compose, use the HTTPS domain configured in Nginx. Keep the existing database and `data/` directory for subsequent starts.

## Enroll and start a client

1. Open **Clients → List** (客户端 → 列表), select **Add Client** (添加客户端), and enter a name. With the required permission, reveal and copy the key from **Client Key** (客户端 key) in the client details. Save it at the path specified by `client_key_file`. The native template uses `secrets/client.key`, and the Compose template uses `secrets/device.key`. Copy the server CA certificate to `pki/root.pem`.
2. Set `endpoint`, `root`, and `client_key_file` in the client configuration. On first launch, the client uses the WSS control address to request a certificate by default. Set `client_key_endpoint` when operating a separate enrollment listener. For dedicated work relays, set `relay_endpoint` or `relay_endpoints`.
3. Run `client --config ./client.yml run` or `docker compose up -d --pull never client`. Check that the client is online. It generates its private key locally, requests a certificate, and connects to the control listener.

To move a client to a new machine, configure the same device key, server CA, and connection addresses, then start it with a fresh local identity directory. The device ID and its mapping associations carry over. [Client configuration template](../../deploy/client.yml) · [Examples](examples.md)

Register the external port under **Resources → Port Resources** before creating a native TCP or UDP mapping. You can register ports `1–65535` except for Tunnel service listeners. TCP and UDP can use the same business port number independently. [Native port mapping example](examples.md#reach-an-internal-ssh-server-over-tcp)
