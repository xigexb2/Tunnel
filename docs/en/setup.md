# Installation and startup

[Documentation](README.md) · [简体中文](../zh-cn/setup.md)

## Prepare the binaries or images

- **Native binaries.** Use prebuilt `server` and `client` binaries for the target operating system and architecture. Include the matching web console assets with the server. Copy the configuration templates to the respective deployment directories. The commands below assume `server` and `client` are on your `PATH`. To run them from the current directory, use `./server` and `./client`, or `.\server.exe` and `.\client.exe` in Windows PowerShell. [Native deployment layout](../../deploy/README.en.md#start-native-binaries)
- **Docker images.** Use the Linux host-network Compose file for each role. Set the image tag in that file, and set `TUNNEL_DATABASE_URL` under `environment` in the server file for the existing MySQL instance. [Compose deployment layout](../../deploy/README.en.md#start-with-docker-compose)

To produce the binaries yourself, see [Build from source](build.md).

## Start the server for the first time

When moving from a version that sets the provider or visitor role at enrollment, provision a fresh database and `data/` directory for the unified-client version. Enroll the clients and configure their mappings again.

Set the gateway address and database configuration. Store the deployment's valid self-signed root certificate in `bootstrap-ca/root.pem` and its matching PKCS #8 private key in `bootstrap-ca/root.key`. Protect the key with permission mode `0600` on Linux. The root CA must allow at least one level of intermediate CAs. Point `managed_root_ca` to this directory. Set the `TUNNEL_ADMIN_PASSWORD` environment variable to a 12–256 byte initial password in the shell that starts the server or runs Compose. After the administrator account is initialized, subsequent starts can omit the variable.

On first boot, the server initializes the schema and administrator account, issues the intermediate CA, and persists the public root certificate plus the intermediate CA certificate and key under `data/`. You can remove the root key mount after this. For MySQL or PostgreSQL, provision a dedicated database and an account with schema permissions before first boot.

If the root must stay offline, run the following command, set `managed_pki_seed` to the output directory, and remove `managed_root_ca`. [Server configuration template](../../deploy/server.yml)

```sh
server init-pki --offline-root ./offline-root --pki ./pki
```

For native deployment, run `server --config ./server.yml run`. For Compose, run `docker compose pull server` and `docker compose up -d server` from the server deployment directory. If the image is already on the host, run `docker compose up -d --pull never server`.

Sign in as `admin` with the initial password. For native setup, open `http://127.0.0.1:8443` on the server. For Compose, use the HTTPS domain configured in Nginx. Keep the existing database and `data/` directory for subsequent starts.

## Enroll and start a client

1. Register the device from Device Management. With permission to view its device key, save the key to `secrets/device.key` on the client and copy the server CA certificate to `pki/root.pem`.
2. Set `endpoint`, `root`, and `client_key_file` in the client configuration. On first launch, the client requests its certificate through the WSS control address. A provider can configure `relay_endpoint` for work connections. Set `client_key_endpoint` when operating a separate enrollment listener.
3. Run `client --config ./client.yml run` or `docker compose up -d client`. Check that the device is online. The client generates its private key locally, requests a certificate, and connects to the control listener.

To move a client to a new machine, configure the same device key, server CA, and connection addresses, then start it with a fresh local identity directory. The device ID and its mapping associations carry over. [Client configuration template](../../deploy/client.yml) · [Examples](examples.md)

Register the external port under **Resources → Port Resources** before creating a native TCP or UDP mapping. You can register ports `1–65535` except for Tunnel service listeners. TCP and UDP can use the same business port number independently. [Native port mapping example](examples.md#reach-an-internal-ssh-server-over-tcp)
