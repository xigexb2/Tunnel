# Installation and startup

[Documentation](README.md) · [简体中文](../zh-cn/setup.md)

## Prepare binaries or images

- **Native binaries.** Select `server` and `client` binaries for the target operating system and architecture. The server binary includes the web console. Copy the configuration templates into the deployment directories. The commands below assume `server` and `client` are on your `PATH`. To run them from the current directory, use `./server` and `./client`, or `.\server.exe` and `.\client.exe` in Windows PowerShell. [Build from source](build.md)
- **Docker images.** Use the Linux host-network Compose files. Enter the local image tags and set `TUNNEL_DATABASE_URL` under `environment` in the server file for the existing MySQL instance. [Compose deployment layout](../../deploy/README.en.md#start-with-docker-compose) · [Build both images](../../deploy/README.en.md#deploy-from-source)

Use the configuration from each component's own tag when installing a public release. Upgrade the server first, then upgrade clients in the same application major version in batches. [Public releases](https://github.com/xigexb2/Tunnel/releases) · [Release compatibility](reference.md#release-compatibility)

Both binaries create `data/` and `logs/` beside the executable by default. In containers, the defaults are `/app/data` and `/app/logs`. Set `data_path` or `log_path` to use custom locations. [Data and log directories](reference.md#data-and-log-directories)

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

Set the required gateway hostname or IP address that clients will connect to. Use `--host`, `TUNNEL_HOST`, or `host` in the configuration file. The server requires this value at startup and includes it in the gateway certificate's SAN. The Compose template requires `TUNNEL_HOST`. [Server configuration](reference.md#server-configuration) · [Server configuration template](../../deploy/server.yml)

For MySQL or PostgreSQL, first create a dedicated database and an account with schema permissions. Supply a 12–256 byte initial administrator password with `--admin-password`, `TUNNEL_INIT_ADMIN_PASSWORD`, or `admin_password`. Command-line options take precedence over the environment and configuration file. You can also specify a password file. Remove the temporary setting after initialization. [Password settings](reference.md#server-configuration)

On the first start, the server uses the root CA to issue the **Tunnel CA certificate** and saves it with its private key in `secrets/managed/` under the data directory. The Tunnel CA signs gateway and client certificates. Keep the root certificate and its private key available for Tunnel CA rotation. By default, the server uses the same root CA to issue a new Tunnel CA certificate seven days before expiry. The gateway certificate rotates every six hours by default.

Sign in to the console as a system administrator. Open **Resources → Certificate Rotation → Gateway and Keys**, select **Rotate Tunnel CA Certificate**, and confirm the rotation.

Direct clients can use the deployment root CA's public certificate as `web_ca` to receive a new Tunnel CA issued by the same root over HTTP/3 automatically. With the default Tunnel CA trust, distribute the new Tunnel CA public certificate through a trusted channel and replace `tunnel-ca.pem` on deployed clients. Keep the existing data directory, device certificate, and private key. When changing the deployment root CA, provision the new trust certificate on clients through a trusted channel after the administrator verifies it.

For native deployment, run `server --config ./server.yml run`. With Compose, build or load the local image, then run `docker compose up -d --pull never server` from the server deployment directory.

Open `http://SERVER_ADDRESS:9650/` in a browser and sign in as `admin` with the initial password. Keep the existing database and data directory for subsequent starts. [HTTPS access](../../deploy/README.en.md#https-management-access)

## Add and start a client

Clients use direct HTTP/3 on the gateway to enroll and retrieve transport tokens. Allow access to the management UDP port, `9650/UDP` by default, and use the gateway hostname in `web_endpoint`, for example `https://api.tunnel.example.com:9650`. [HTTPS access](../../deploy/README.en.md#https-management-access)

1. Open **Clients → List** (客户端 → 列表), select **Add Client** (添加客户端), and enter a name. The server issues a certificate for that client. Use **Download Client Certificate** (下载客户端证书) in the **Connect Client** window or the client's **Certificate** tab. Enter your current account password on the first download. The same login session can download again for five minutes after verification. Copy that client's key from **Client Key** (客户端密钥).
2. Extract the downloaded ZIP into `cert/` under the client deployment directory. It contains `client.pem`, `client.key`, and `tunnel-ca.pem`. Start the client within the certificate validity period of up to 24 hours from issuance. On Linux, give `client.key` mode `0600`. In containers, assign the key to UID `10001` and give that user read access to the other PEM files.
3. For native deployment, set `endpoint` in `client.yml` using the hostname or IP address configured on the server. Set `web_endpoint` to the gateway's direct HTTP/3 HTTPS address, set `client_key` to the key displayed in the console, and point `certificate`, `certificate_key`, and `tunnel_ca` to the three extracted files. Run `client --config ./client.yml run`. For Compose, set `TUNNEL_CLIENT_ENDPOINT`, `TUNNEL_CLIENT_WEB_ENDPOINT`, and `TUNNEL_CLIENT_KEY`, then run `docker compose up -d --pull never client`. [Container deployment](../../deploy/README.en.md#client) · [Configuration reference](reference.md#client-configuration)
4. On first launch, the client loads the PEM files and proves possession of its private key over the gateway's direct HTTP/3 listener to obtain the transport token. It then connects to the mutual TLS control listener on `9651/TCP`. Check that the client is online in the console.

By default, client certificates rotate every six hours when the client is online. A saved client policy rotates before expiry at the configured lead time. Keep the client's data directory, key, and connection settings when upgrading or moving it. Existing clients configured with `root` can continue using their root certificate. [Client configuration template](../../deploy/client.yml) · [Examples](examples.md)

The default KCP relay uses the control host at `9654/UDP`. Allow access to that UDP port from client hosts. [Work relay settings](reference.md#client-configuration)

Register the external port under **Resources → Port Resources** before creating a native TCP or UDP mapping. You can register ports `1–65535` except for Tunnel service listeners. TCP and UDP can use the same business port number independently. [Native port mapping example](examples.md#reach-an-internal-ssh-server-over-tcp)

Configure TCPMUX under **Mappings → Route Tunnels → Business Routes** (穿透映射 → 路由穿透 → 业务路由). Select an assigned TCP port from the pool before enabling the route. [TCPMUX example](examples.md#share-a-tcp-entry-point-with-tcpmux)
