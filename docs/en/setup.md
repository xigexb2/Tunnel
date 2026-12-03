# Installation and startup

[Documentation](README.md) · [简体中文](../zh-cn/setup.md)

## Prepare matching binaries or images

- **Native binaries.** Build `server`, `client`, and the matching web console assets from the current source for the target operating system and architecture. Copy the configuration templates into the deployment directories. The commands below assume `server` and `client` are on your `PATH`. To run them from the current directory, use `./server` and `./client`, or `.\server.exe` and `.\client.exe` in Windows PowerShell. [Build from source](build.md)
- **Docker images.** Build both images from the same source revision and use their Linux host-network Compose files. Enter the local image tags and set `TUNNEL_DATABASE_URL` under `environment` in the server file for the existing MySQL instance. [Compose deployment layout](../../deploy/README.en.md#start-with-docker-compose) · [Build both images](../../deploy/README.en.md#deploy-from-source)

Use the binaries, images, and configuration from the same tag when installing a public release. [Public releases](https://github.com/xigexb2/Tunnel/releases)

## Generate a root CA

Run these OpenSSL 3 commands from a new server deployment directory. They create the root certificate at `cert/root.pem` and its private key at `cert/root.key`.

```sh
mkdir -p cert
openssl req -x509 -newkey ec -noenc -days 3650 \
  -pkeyopt ec_paramgen_curve:prime256v1 \
  -subj "/CN=Tunnel Root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout cert/root.key -out cert/root.pem
chmod 600 cert/root.key
```

You can use an existing root CA that can sign a Tunnel CA. Use the matching unencrypted PKCS #8 private key. To use custom filenames, point `ROOT_CA_PEM_PATH` to the root certificate and `ROOT_CA_KEY_PATH` to its private key at startup. With Docker, use paths inside the container, such as `/app/cert/company.pem` and `/app/cert/company.key`.

## Start the server for the first time

Set the gateway address and database configuration. For MySQL or PostgreSQL, first create a dedicated database and an account with schema permissions. Set the 12–256 byte initial administrator password through `TUNNEL_INIT_ADMIN_PASSWORD` or `admin_password_file`. If both are set, the server reads the file first. Mount the file into the container when using Compose. You can remove the temporary password setting once the administrator account is initialized. [Server configuration template](../../deploy/server.yml)

On the first start, the server uses the root CA to issue the **Tunnel CA certificate** and saves it with its private key under `data/secrets/managed/`. The Tunnel CA signs gateway and client certificates. Keep the root certificate and its private key available for Tunnel CA rotation. By default, the server uses the same root CA to issue a new Tunnel CA certificate seven days before expiry. The gateway certificate rotates every six hours by default.

To rotate the Tunnel CA from the console, use an administrator account with the `pki_trust` permission. Open **Resources → Certificate Rotation → Gateway and Keys**, select **Rotate Tunnel CA Certificate**, and enter your current password and authenticator code. Set `TUNNEL_ROTATION_AUTH_FILE` or `--rotation-auth-file` to load the rotation authorization file.

For native deployment, run `server --config ./server.yml run`. With Compose, build or load the local image, then run `docker compose up -d --pull never server` from the server deployment directory.

Sign in as `admin` with the initial password. Use the HTTPS domain configured in Nginx. Nginx forwards requests to `9650/TCP`. Keep the existing database and `data/` directory for subsequent starts.

## Add and start a client

1. Open **Clients → List** (客户端 → 列表), select **Add Client** (添加客户端), and enter a name. The server issues a certificate for that client. Use **Download Client Certificate** (下载客户端证书) in the **Connect Client** window or the client's **Certificate** tab. Enter your current account password on the first download. The same login session can download again for five minutes after verification. Copy that client's key from **Client Key** (客户端密钥).
2. Save the certificate bundle to `cert/client-certificate.json` under the client deployment directory. The bundle contains the client certificate, client private key, and Tunnel CA certificate. The certificate is valid for up to 24 hours from issuance. Start the client before it expires. On Linux, give the bundle file mode `0600` and assign it to UID `10001` for a container deployment.
3. For native deployment, set `endpoint`, `client_key_endpoint`, and `certificate` in `client.yml`. Supply the key through `TUNNEL_CLIENT_KEY` and run `client --config ./client.yml run`. For Compose, set `TUNNEL_CLIENT_ENDPOINT`, `TUNNEL_CLIENT_KEY_ENDPOINT`, and `TUNNEL_CLIENT_KEY`, then run `docker compose up -d --pull never client`. For a custom certificate bundle path, set `--certificate` or `TUNNEL_CLIENT_CERTIFICATE`. [Container deployment](../../deploy/README.en.md#client) · [Configuration reference](reference.md#client-configuration)
4. On first launch, the client loads its identity from the bundle, obtains the transport token and current Tunnel CA certificate over HTTPS through Nginx, and connects to the mutual TLS control listener on `9651/TCP`. Check that the client is online in the console.

By default, client certificates rotate every six hours when the client is online. A saved client policy rotates before expiry at the configured lead time. Keep the `identity` directory, client key, and connection settings when upgrading or moving a client. Existing clients configured with `root` can continue using their configuration and root certificate. [Client configuration template](../../deploy/client.yml) · [Examples](examples.md)

Register the external port under **Resources → Port Resources** before creating a native TCP or UDP mapping. You can register ports `1–65535` except for Tunnel service listeners. TCP and UDP can use the same business port number independently. [Native port mapping example](examples.md#reach-an-internal-ssh-server-over-tcp)
