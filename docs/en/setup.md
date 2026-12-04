# Installation and startup

[Documentation](README.md) · [简体中文](../zh-cn/setup.md)

## Prepare binaries or images

- **Native binaries.** Select `server` and `client` binaries for the target operating system and architecture. The server binary includes the web console. Copy the configuration templates into the deployment directories. The commands below assume `server` and `client` are on your `PATH`. To run them from the current directory, use `./server` and `./client`, or `.\server.exe` and `.\client.exe` in Windows PowerShell. [Build from source](build.md)
- **Docker images.** Use the Linux host-network Compose files. Enter the local image tags and set `TUNNEL_DATABASE_URL` under `environment` in the server file for the existing MySQL instance. [Compose deployment layout](../../deploy/README.en.md#start-with-docker-compose) · [Build both images](../../deploy/README.en.md#deploy-from-source)

Use the configuration from each component's own tag when installing a public release. When migrating from classical certificates to PQC, prepare the server and client releases and their PQC certificates before switching them in the same maintenance window. [Public releases](https://github.com/xigexb2/Tunnel/releases) · [Release compatibility](reference.md#release-compatibility)

Both binaries create `data/` and `logs/` beside the executable by default. In containers, the defaults are `/app/data` and `/app/logs`. Set `data_path` or `log_path` to use custom locations. [Data and log directories](reference.md#data-and-log-directories)

## Generate a root CA

The deployment root, Tunnel CA, gateway, and device certificates use ML-DSA-65. In the offline signing environment, create the root certificate and key, then issue the initial Tunnel CA.

```sh
server init-pki-root --output ./offline-root
server init-pki --pki ./pki --offline-root ./offline-root
```

You can also generate the offline root with OpenSSL 3.5 or later and then run `server init-pki` as shown above.

```sh
umask 077
mkdir offline-root
openssl req -x509 -newkey ML-DSA-65 -noenc -days 3650 \
  -subj "/CN=Tunnel Root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout offline-root/root.key -out offline-root/root.pem
```

Deploy the public root certificate `root.pem`, Tunnel CA certificate `issuer.pem`, and Tunnel CA private key `issuer.key` from `pki/` to the server. Keep `offline-root/root.key` in the offline environment. Distribute the public root certificate to clients through a trusted channel. [ML-DSA in X.509](https://www.rfc-editor.org/rfc/rfc9881.html)

## Start the server for the first time

Set the required gateway hostname or IP address that clients will connect to. Use `--host`, `TUNNEL_HOST`, or `host` in the configuration file. The server requires this value at startup and includes it in the gateway certificate's SAN. The Compose template requires `TUNNEL_HOST`. [Server configuration](reference.md#server-configuration) · [Server configuration template](../../deploy/server.yml)

For MySQL or PostgreSQL, first create a dedicated database and an account with schema permissions. Supply a 12–256 byte initial administrator password with `--admin-password`, `TUNNEL_INIT_ADMIN_PASSWORD`, or `admin_password`. Command-line options take precedence over the environment and configuration file. You can also specify a password file. Remove the temporary setting after initialization. [Password settings](reference.md#server-configuration)

On the first start, the server imports the offline-issued Tunnel CA into `secrets/managed/` under the data directory and uses it to sign gateway and client certificates. The gateway certificate rotates every six hours by default.

`managed_pki_seed` applies to first-time installations. For an existing managed deployment, stop the service and back up the original data directory and database. With the new binary, run `server migrate-managed-pki --data-path <existing-data> --candidate <offline-issued-online-material> --host <gateway-hostname>`. For MySQL and PostgreSQL, also supply the existing database type and connection settings. The command verifies the database and volume binding, retains the transport and notification keys, and publishes a new PQC material generation. Deployments using explicit `--pki` configure the new online PKI directory during the maintenance window.

To rotate the Tunnel CA, run `server issue-pki-successor --offline-root ./offline-root --output ./pki-successor` in the offline environment. Deploy the prepared directory, point `TUNNEL_PKI_SUCCESSOR_DIR` to it, and activate the successor under **Resources → Certificate Rotation → Gateway and Keys**. [Compose template](../../deploy/server/docker-compose.yml)

Direct clients can use the deployment root CA's public certificate as `web_ca` to receive a new Tunnel CA issued by the same root over HTTP/3 automatically. With the default Tunnel CA trust, distribute the new Tunnel CA public certificate through a trusted channel and replace `tunnel-ca.pem` on deployed clients. Keep the existing data directory, device certificate, and private key. When changing the deployment root CA, provision the new trust certificate on clients through a trusted channel after the administrator verifies it.

For native deployment, run `server --config ./server.yml run --managed-pki-seed ./pki`. With Compose, place the three files from `pki/` in the deployment directory's `cert/`, then run `docker compose up -d --pull never server`.

Open `http://SERVER_ADDRESS:9650/` in a browser and sign in as `admin` with the initial password. Keep the existing database and data directory for subsequent starts. [HTTPS access](../../deploy/README.en.md#https-management-access)

## Add and start a client

Clients use direct HTTP/3 on the gateway to enroll and retrieve transport tokens. This listener uses an ML-DSA-65 server certificate and `X25519MLKEM768` hybrid key exchange. Allow access to the gateway's `9650/UDP` and set `web_endpoint`, for example to `https://api.tunnel.example.com:9650`. [Listener configuration](../../deploy/README.en.md#https-management-access) · [TLS 1.3 hybrid key exchange](https://www.rfc-editor.org/rfc/rfc10024.html)

1. Open **Clients → List**, select **Add Client**, and enter a name. Copy the registration key shown under **Client Key**.
2. Use a trusted channel to place the public deployment root certificate `root.pem` in the client's `cert/` directory. Set `root: cert/root.pem` in `client.yml`. Remove `certificate`, `certificate_key`, and `tunnel_ca` when using this method.
3. Set the control `endpoint`, HTTP/3 `web_endpoint`, and registration `client_key` in `client.yml`. You can also provide the key through `TUNNEL_CLIENT_KEY`. Run `client --config ./client.yml run`.
4. The client verifies the gateway with the provisioned root and generates its own ML-DSA-65 private key and CSR. It obtains its certificate and transport token over direct HTTP/3, then connects to the mutual TLS control listener on `9651/TCP`. Check that the client is online in the console. [Configuration reference](reference.md#client-configuration)

You can also download the pre-issued certificate ZIP from the client's **Certificate** tab and extract `client.pem`, `client.key`, and `tunnel-ca.pem` into `cert/` for PEM deployment. The certificate is valid for up to 24 hours from issuance. Give `client.key` mode `0600` on Linux and make it readable by UID `10001` in containers. MQTT clients use this PEM deployment method. [Container deployment](../../deploy/README.en.md#client)

By default, client certificates rotate every six hours when the client is online. A saved client policy rotates before expiry at the configured lead time. Keep the client's data directory, key, and connection settings for upgrades or moves within the same PQC trust domain.

For an active client with a classical certificate, its owner authorizes migration through `POST /api/v1/clients/{id}/rotate`. The request includes `pqc_migration: true` and the current `expected_generation`. For a native client, provision the new PQC root through a trusted channel, then enroll it over HTTP/3 with its existing registration key and a separate data directory. For an MQTT client, reauthenticate in the console to download the new certificate ZIP, and configure the PQC CA for its Broker. After the new certificate authenticates on the connection, the server switches the active certificate and keeps the client ID and mappings. [Client configuration template](../../deploy/client.yml) · [Examples](examples.md)

The default KCP relay uses the control host at `9654/UDP`. Allow access to that UDP port from client hosts. [Work relay settings](reference.md#client-configuration)

Register the external port under **Resources → Port Resources** before creating a native TCP or UDP mapping. You can register ports `1–65535` except for Tunnel service listeners. TCP and UDP can use the same business port number independently. [Native port mapping example](examples.md#reach-an-internal-ssh-server-over-tcp)

Configure TCPMUX under **Mappings → Route Tunnels → Business Routes** (穿透映射 → 路由穿透 → 业务路由). Select an assigned TCP port from the pool before enabling the route. [TCPMUX example](examples.md#share-a-tcp-entry-point-with-tcpmux)
