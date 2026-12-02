# Installation and startup

[Documentation](README.md) · [简体中文](../zh-cn/setup.md)

## Prepare the binaries or images

- **Native binaries.** Use prebuilt `server` and `client` binaries for the target operating system and architecture. Include the matching web console assets with the server. Copy the configuration templates to the respective deployment directories. The commands below assume `server` and `client` are on your `PATH`. To run them from the current directory, use `./server` and `./client`, or `.\server.exe` and `.\client.exe` in Windows PowerShell. [Native deployment layout](../../deploy/README.en.md#start-native-binaries)
- **Docker images.** Use the Linux host-network Compose file for each role. Set the image tag in that file, and set `TUNNEL_DATABASE_URL` under `environment` in the server file for the existing MySQL instance. [Compose deployment layout](../../deploy/README.en.md#start-with-docker-compose)

To produce the binaries yourself, see [Build from source](build.md).

## Start the server for the first time

Prepare an offline root CA. Put the root certificate `root.pem` and its unencrypted PKCS #8 private key `root.key` in `offline-root/` for signing. Use a valid self-signed CA that allows at least one level of intermediate CAs. Sign the online intermediate CA with the offline root and use a new output path for `pki/`.

```sh
server init-pki --offline-root ./offline-root --pki ./pki
```

Set the gateway address and database type in `server.yml`. Point `managed_pki_seed` to `pki/` and `admin_password_file` to a file containing a 12–256 byte initial password. Keep the root private key offline. [Server configuration template](../../deploy/server.yml)

For native deployment, run `server --config ./server.yml run`. For Compose, run `docker compose pull server` and `docker compose up -d server` from the server deployment directory. If the image is already on the host, run `docker compose up -d --pull never server`.

Sign in as `admin` with the initial password. For native setup, open `http://127.0.0.1:8443` on the server. For Compose, use the HTTPS domain configured in Nginx. Keep the existing database and `data/` directory for subsequent starts.

## Enroll and start a client

1. Register the device from Device Management. With permission to view its device key, save the key to `secrets/device.key` on the client and copy the server CA certificate to `pki/root.pem`.
2. Set `endpoint`, `device_key_endpoint`, `root`, and `device_key_file` in the client configuration. Provider devices also need `relay_endpoint`. The native example uses port `8992` for device key requests. The Compose example uses port `9654`.
3. Run `client --config ./client.yml run` or `docker compose up -d client`. Check that the device is online. The client generates its private key locally, requests a certificate, and connects to the control listener.

To move a client to a new machine, configure the same device key, server CA, and connection addresses, then start it with a fresh local identity directory. The device ID and its mapping associations carry over. [Client configuration template](../../deploy/client.yml) · [Examples](examples.md)
