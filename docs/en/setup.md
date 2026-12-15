# Installation and startup

[Documentation](README.md) · [简体中文](../zh-cn/setup.md)

## Prepare binaries or images

- **Native binaries.** Select `server` and `client` binaries for the target operating system and architecture. The server binary includes the web console. Copy the configuration templates into the deployment directories. The commands below assume `server` and `client` are on your `PATH`. To run them from the current directory, use `./server` and `./client`, or `.\server.exe` and `.\client.exe` in Windows PowerShell. [Build from source](build.md)
- **Docker images.** Use the Linux host-network Compose templates. Set the dedicated MySQL database URL in the server `.env` and prepare its certificate and backup working directories. Set connection parameters in the client `.env` and prepare its certificate and identity directories. Give container UID `10001` the required read and write access. [Compose deployment](../../deploy/README.en.md#start-with-docker-compose) · [Build both images](../../deploy/README.en.md#deploy-from-source)

Build the server and client from the same source commit and use the matching deployment templates. [Build from source](build.md)

The server defaults to `data/state.db` for SQLite, or `/app/data/state.db` in Docker. MySQL and PostgreSQL store server runtime state in the configured database. The client keeps its identity locally in `data/`. [Data and log directories](reference.md#data-and-log-directories)

For the first installation with this cryptographic policy, prepare a dedicated empty database or SQLite data directory and issue a new CA. Enroll each client with an empty identity directory and a new registration key. For PEM-based access, download newly issued deployment bundles. Earlier databases, backups, and certificates belong to the previous deployment.

## Generate a root CA

The deployment root, Tunnel CA, gateway, and device certificates use ML-DSA-87. In an offline signing environment, use OpenSSL 3.5 or later to generate the root certificate and its PKCS#8 private key. Then use the Tunnel server binary to issue the initial Tunnel CA. Use new directories for `offline-root` and `pki`.

```sh
(
  umask 077
  mkdir ./offline-root &&
  openssl req -x509 -newkey ML-DSA-87 -noenc -days 3650 \
    -subj '/CN=Tunnel Root CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash' \
    -keyout ./offline-root/root.key -out ./offline-root/root.pem &&
  server init-pki --pki ./pki --offline-root ./offline-root
)
```

Deploy the public root certificate `root.pem`, Tunnel CA certificate `issuer.pem`, and Tunnel CA private key `issuer.key` from `pki/` to the server. Keep `offline-root/root.key` in the offline environment. Distribute the public root certificate to clients through a trusted channel. [ML-DSA in X.509](https://www.rfc-editor.org/rfc/rfc9881.html)

## Start the server for the first time

Set the required gateway hostname or IP address that clients will connect to. Use `--host`, `TUNNEL_HOST`, or `host` in the configuration file. The server requires this value at startup and includes it in the gateway certificate's SAN. The Compose template requires `TUNNEL_HOST`. [Server configuration](reference.md#server-configuration) · [Server configuration template](../../deploy/server.yml)

For MySQL or PostgreSQL, create a dedicated empty database and an account with schema permissions. The server creates the complete current schema on first startup and rejects unsupported database formats.

The two built-in roles are Administrator (`admin`) and User (`user`). A fresh installation creates only the administrator account `admin`. Before first startup, supply a password of 12–256 bytes through `TUNNEL_INIT_ADMIN_PASSWORD` or `--admin-password`. After initialization, you can remove this setting. Later starts use the stored password hash. [Server settings](reference.md#server-configuration)

On the first start, the server imports the offline-issued Tunnel CA into the database and uses it to sign gateway and client certificates. The gateway certificate rotates every six hours by default.

Copy the three files from the offline `pki/` directory into `cert/` under the server’s working directory. After importing them, the server loads active signing material from the database on subsequent starts. To use a different directory, set `TUNNEL_CERT_PATH`, `--cert-path`, or the `cert_path` configuration key.

For native deployment, run `server --config ./server.yml run`. With Compose, prepare `.env` as described in the deployment guide and mount `./cert` read-only at `/app/cert`. The image supplies its startup command and uses this directory by default. [Compose server](../../deploy/README.en.md#server)

Open `http://SERVER_ADDRESS:9650/` on a trusted network and use the frontend Nginx HTTPS address for public access. Sign in as `admin` with the initial password. Reuse the existing database and startup configuration on subsequent starts. [HTTPS access](../../deploy/README.en.md#https-management-access) · [Certificate rotation](operations.md#certificate-rotation)

To give other users access, open **System → Accounts and Permissions**, create their accounts, and configure and enable the `user` role. The role is disabled by default and starts with no grants. [Accounts and permissions](reference.md#management-api)

Configure object storage under **System → System Settings → Backup** before creating the first archive. By default, online backups run at midnight in `Asia/Shanghai` and archives remain in object storage for seven days. An in-place restore interrupts console and client connections. [Backup and restore](operations.md#backup-and-restore)

## Add and start a client

Create one record per running instance under **Clients → List**. Register two clients on the same host separately and choose a name for each one. Native clients are always available. FRP and Neutrino appear in the creation form when an administrator enables each protocol. In the client details, open **Configuration and certificates** to preview or copy the configuration and download individual files or a deployment bundle. [FRP clients](frp.md) · [Neutrino clients](neutrino.md)

Native clients use direct HTTP/3 on the gateway to enroll and retrieve transport tokens. This listener uses an ML-DSA-87 server certificate, `MLKEM1024` key exchange, and the `TLS_AES_256_GCM_SHA384` cipher suite. Allow access to the gateway's `9650/UDP` and set `web_endpoint`, for example to `https://api.tunnel.example.com:9650`. [Listener configuration](../../deploy/README.en.md#https-management-access) · [ML-KEM standard](https://csrc.nist.gov/pubs/fips/203/final)

1. Open **Clients → List**, select **Add Client**, choose the native type and enter a name. Copy the registration key shown under **Client Key**.
2. Use a trusted channel to place the public deployment root certificate `root.pem` in the client's `cert/` directory. Set `root: cert/root.pem` in `client.yml`. Remove `certificate`, `certificate_key`, and `tunnel_ca` when using this method. With the Compose template, add `TUNNEL_CLIENT_ROOT: /app/cert/root.pem` to the client service's `environment`.
3. Set the control `endpoint`, HTTP/3 `web_endpoint`, and registration `client_key` in `client.yml`. You can also provide the key through `TUNNEL_CLIENT_KEY`. Run `client --config ./client.yml run`.
4. The client verifies the gateway with the provisioned root and generates its own ML-DSA-87 private key and CSR. It obtains its certificate and transport token over direct HTTP/3, then connects to the mutual TLS control listener on `9651/TCP`. Check that the client is online in the console. [Configuration reference](reference.md#client-configuration)

You can also download the pre-issued certificate ZIP from the client's **Certificate** tab and extract `client.pem`, `client.key`, and `tunnel-ca.pem` into `cert/` for PEM deployment. The certificate is valid for up to 24 hours from issuance. Give `client.key` mode `0600` on Linux and make it readable by UID `10001` in containers. MQTT clients use this PEM deployment method. [Container deployment](../../deploy/README.en.md#client)

By default, client certificates rotate every six hours when the client is online. A saved client policy rotates before expiry at the configured lead time.

The default KCP relay uses the control host at `9654/UDP`. Allow access to that UDP port from client hosts. [Work relay settings](reference.md#client-configuration)

Register the external port under **Resources → Port Resources** before creating a native TCP or UDP mapping. You can register ports `1–65535`. TCP and UDP can use the same business port number independently. Tunnel checks whether a port is usable when creating a mapping. [Native port mapping example](examples.md#reach-an-internal-ssh-server-over-tcp)

Under **Mappings → Route Tunnels**, select an assigned TCP port from the pool. HTTPS passthrough and TCPMUX under **Business Routes** can share a port with Web Reverse Proxy, WS, and WSS. The gateway listens on ports with enabled routes. [Shared port example](examples.md#share-one-port-across-protocols) · [TCPMUX example](examples.md#share-a-tcp-entry-point-with-tcpmux)
