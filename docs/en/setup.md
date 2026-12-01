# Installation and startup

[Documentation](README.md) · [简体中文](../zh-cn/setup.md)

## Prepare the binaries or images

- **Native binaries.** Use prebuilt `server` and `client` binaries for the target operating system and architecture. Include the matching web console assets with the server. Copy the configuration templates to the respective deployment directories. The commands below assume `server` and `client` are on your `PATH`. To run them from the current directory, use `./server` and `./client`, or `.\server.exe` and `.\client.exe` in Windows PowerShell. [Native deployment layout](../../deploy/README.en.md#start-native-binaries)
- **Docker images.** Use Compose on Linux. Set `TUNNEL_SERVER_IMAGE` and `TUNNEL_CLIENT_IMAGE` in `.env` to the image names and tags you have, and place the configuration files in the directory for each role. [Compose deployment layout](../../deploy/README.en.md#start-with-docker-compose)

To produce the binaries yourself, see [Build from source](build.md).

## Start the server for the first time

Prepare an offline root CA. Put the root certificate `root.pem` and its unencrypted PKCS #8 private key `root.key` in `offline-root/` for signing. Use a valid self-signed CA that allows at least one level of intermediate CAs. Sign the online intermediate CA with the offline root and use a new output path for `pki/`.

```sh
server init-pki --offline-root ./offline-root --pki ./pki
```

Set the gateway address and database type in `server.yml`. Point `managed_pki_seed` to `pki/` and `admin_password_file` to a file containing a 12–256 byte initial password. Keep the root private key offline. [Server configuration template](../../deploy/server.yml)

For native deployment, run `server --config ./server.yml run`. For Compose, run `docker compose pull server` and `docker compose up -d server` from the directory containing `docker-compose.yml`. If the image is already on the host, run `docker compose up -d --pull never server`.

On the server host, open `http://127.0.0.1:8443` and sign in as `admin` with the initial password. Keep the original database and data directory or Compose `state` volume for subsequent starts.

## Enroll and start a client

If the device already has an enrolled identity, set `endpoint`, `root`, `identity`, and `transport_token_file` in `client.yml`, then start the client as described in the deployment guide. Provider devices also need `relay_endpoint`. [Client configuration template](../../deploy/client.yml)

Enroll each new device once.

1. Prepare an offline enrollment CA separate from the device root CA. In `server.yml`, set `enroll: "0.0.0.0:8992"` and `enrollment_client_ca: pki/enrollment-root.pem`. Put the public enrollment CA certificate at that path and restart the server. The device connects to the enrollment port using the hostname from the gateway certificate.
2. Create a device invitation in the console and save its one-time token as `invite.token`. The client also needs the public device root certificate and the transport token provided by the administrator. Configure their paths and the device identity directory in `client.yml`.
3. On the device, use OpenSSL 3 to generate a key and CSR for enrollment. Send the CSR to the offline signer.

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
  -subj '/CN=device-enrollment' -keyout bootstrap.key -out bootstrap.csr
```

On the offline machine, sign the short-lived enrollment certificate and return it to the device. `offline-root/enrollment` contains the enrollment root certificate and its private key.

```sh
server issue-enrollment-certificate --offline-root ./offline-root/enrollment \
  --csr ./bootstrap.csr --output ./bootstrap.pem
```

Run enrollment on the device. The client generates the device private key and stores it in the configured identity directory.

```sh
client --config ./client.yml --endpoint wss://tunnel.example.com:8992 enroll \
  --token-file ./invite.token --bootstrap-cert ./bootstrap.pem --bootstrap-key ./bootstrap.key
```

For Compose enrollment, put the three enrollment files in the host's client configuration directory. Replace the leading `client` in the command above with `docker compose run --rm client` and replace the `./` path prefixes with `/run/xigexb/` inside the container.

For native deployment, run `client --config ./client.yml run`. For Compose, run `docker compose pull client` and `docker compose up -d client`. If the image is already on the host, run `docker compose up -d --pull never client`. Check that the device is online in the console. [Usage examples](examples.md)
