# Installation and startup

[Documentation](README.md) · [简体中文](../zh-cn/setup.md)

## Install

For native deployment, use `server` and `client` binaries that match your operating system and architecture. For Docker Compose, use a Linux host with the corresponding server and client images. [Deployment guide](../../deploy/README.en.md)

To build from source, install the pinned Rust toolchain, Node.js 24, and pnpm 12.23.0. Run these commands from the repository root. [Rust toolchain](../../rust-toolchain.toml) · [Console dependencies](../../web/console/package.json)

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --workspace --locked
```

The binaries are in `target/release/`, and the console assets are in `web/console/dist/`. Windows binaries have an `.exe` extension. The commands below assume `server` and `client` are on your `PATH`.

## Start the server for the first time

Prepare an offline root CA. Put the root certificate `root.pem` and its unencrypted PKCS #8 private key `root.key` in `offline-root/` for signing. Use a valid self-signed CA that allows at least one level of intermediate CAs. Sign the online intermediate CA with the offline root and use a new output path for `pki/`.

```sh
server init-pki --offline-root ./offline-root --pki ./pki
```

Set the gateway address and database type in `server.yml`. Point `managed_pki_seed` to `pki/` and `admin_password_file` to a file containing a 12–256 byte initial password. Keep the root private key offline. [Server configuration template](../../deploy/server.yml)

After building from source, put the completed `server.yml` in the repository root and run `./target/release/server --config ./server.yml run`. On Windows, use `target/release/server.exe`. For other deployment methods, use the commands in the deployment guide. The first startup initializes the database, the `admin` account, and the gateway identity. On the server host, open `http://127.0.0.1:8443` and sign in as `admin` with the initial password. Keep the original database and data directory or Compose `state` volume for subsequent starts.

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

Start the client using the configured control address and check that the device is online in the console. [Usage examples](examples.md)
