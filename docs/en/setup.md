# Installation and startup

[Documentation](README.md) · [简体中文](../zh-cn/setup.md)

## Upgrade from official v0.0.1-v0.0.9

**Original databases from official `v0.0.1`, `v0.0.2`, `v0.0.3`, `v0.0.4`, `v0.0.5`, `v0.0.6`, `v0.0.7`, `v0.0.8`, and `v0.0.9` installations support direct one-way upgrade to `v0.0.10`.** Their database signatures are registered separately. During normal gateway startup, `v0.0.10` matches the recorded historical signature and runs the corresponding controlled migration. No manual SQL, database recreation, device reenrollment, or `init-ca` is needed. Downgrades are prohibited. Never point an old image or program at an upgraded database or volume.

Future releases use the same migration mechanism. When a release changes persistent storage, it keeps the source signature, current target signature, and idempotent migration steps, then registers every officially supported historical signature in the migration plan. Startup selects a plan only from the signature recorded in the database and migrates a supported historical format directly to the current format. After completion, the database accepts only the current format. Unknown formats, newer formats, and older programs are rejected. Each MySQL resume marker binds both the source signature and the current target signature, so a restart can continue only the same target and cannot switch versions or downgrade.

1. Confirm the original server completed installation. Back up the database, volumes, configuration, certificates, and identity files. Let maintenance tasks finish and stop the old server to avoid concurrent writes. Keep the same database engine and connection or SQLite directory. For older Compose files that only set `TUNNEL_DATABASE_URL`, the gateway infers the driver from `mysql://`, `postgres://`, or `postgresql://`. A conflicting explicit driver is rejected.
2. Replace the server image or binary first. Keep the original configuration, launch arguments, and mounts and start normally with `server run`. **Keep the old `--https-proxy` address if you have HTTPS passthrough routes.** The initial upgrade needs its port. Only normal gateway startup performs the upgrade. Read-only checks, backup, and restore commands do not.
3. Check console access, domains, routes, port grants, and actual traffic. For public TLS terminated by Tunnel, replace any old ML-DSA-87 site certificates with [trusted conventional site certificates](examples.md#deploy-business-certificates) before checking HTTPS, WSS, and HTTP/3. Keep the original Tunnel CA and device identities. Managed links still require PQC.
4. After verifying the server, replace each client image or binary in turn while retaining its identity directory, certificates, enrollment key, and connection settings. Verify registration and application traffic. Remove [old launch options](reference.md#dynamic-listeners-and-port-sharing) after successful verification. On `run`, the new client validates the old `current.json` and upgrades its local identity format, preserving certificates, keys, tokens, and pending requests. Offline `check` leaves identity files unchanged. Never attach an older client to an upgraded identity volume.

The gateway rejects unregistered source formats, unknown or inconsistent older schemas, and installations with unfinished controlled recovery. Preserve the original data and investigate startup errors. Avoid substituting an empty database. SQLite and PostgreSQL upgrades run in transactions. After an interrupted MySQL schema update, restart the same target version with the original configuration. It verifies the recorded upgrade state before continuing. Future releases retain published migration plans and select the path from the source format signature recorded in the database, so supported historical versions can upgrade directly to v0.0.10. Restoring a backup requires matching database engine and schema and cannot downgrade the software.

## Prepare binaries or images

The [release requirements](release.md) specify separate client, server, and Endpoint archives for both `amd64` and `arm64` on Linux, Windows, and macOS. All three container images support `linux/amd64` and `linux/arm64`. For historical versions, check the assets on the corresponding GitHub Release.

- **Native binaries.** Select the `server`, `client`, and `endpoint` binaries required by the target operating system and architecture. The server binary includes the web console. Copy the configuration templates into the deployment directories. The commands below assume the required binaries are on your `PATH`. To run them from the current directory, use `./server`, `./client`, and `./endpoint`, or `.\server.exe`, `.\client.exe`, and `.\endpoint.exe` in Windows PowerShell. [Build from source](build.md)
- **Docker images.** Use the Linux host-network templates for the server, client, and Endpoint roles. Follow the [Compose steps](../../deploy/README.en.md#server) to set up `.env`, `cert/`, and `data/`. [Build the images](../../deploy/README.en.md#deploy-from-source)

The server defaults to SQLite and creates `data/state.db` beside the executable. Compose mounts `./data` at `/app/data` to preserve the database when recreating the container. Give each client a separate identity directory and registration key. [Data and log directories](reference.md#data-and-log-directories)

## Generate a root CA

Check that the `xigexb/xigexb-tunnels:latest` image or your server binary supports `init-ca`. From the server deployment directory, run one command to generate an ML-DSA-87 root certificate valid for 36,500 days at `cert/root.pem` and its private key at `cert/root.key`. The command refuses to overwrite existing files. Skip this step if you already have both files.

| Deployment | Command |
| --- | --- |
| Native binary | `./server init-ca` |
| [Current Compose template](../../deploy/README.en.md#server) | `docker compose run --rm init-ca` |

Container user `10001` needs write access to `cert/` for generation. The running server mounts this directory read-only. For Docker without Compose, see [Start with Docker](../../deploy/README.en.md#start-with-docker).

<details>
<summary>Optional generation with OpenSSL 3.5 or later</summary>

```sh
(
  set -e
  umask 077
  mkdir -p cert
  cd cert
  test ! -e root.key
  test ! -e root.pem
  openssl req -x509 -newkey ML-DSA-87 -noenc -days 36500 \
    -subj '/CN=Tunnel Root CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash' \
    -keyout root.key -out root.pem
)
```

</details>

`root.key` is an unencrypted private key. Restrict access to the server account, set mode `0600` on Linux, and keep a separate encrypted backup offline. For root-based enrollment, distribute only the public certificate `root.pem` to clients. Never send clients `root.key` or mount the server certificate directory on a client. [ML-DSA in X.509](https://www.rfc-editor.org/rfc/rfc9881.html)

## Start the server for the first time

Set the required gateway hostname or IP address that clients will connect to. Use `--host`, `TUNNEL_HOST`, or `host` in the configuration file. The server requires this value at startup and includes it in the gateway certificate's SAN. The Compose template requires `TUNNEL_HOST`. [Server configuration](reference.md#server-configuration) · [Server configuration template](../../deploy/server.yml)

SQLite needs no connection URL. For [PostgreSQL or MySQL](../../deploy/README.en.md#optional-databases), create a dedicated empty database and configure its connection URL. Changing databases does not migrate existing data.

On a fresh installation the server creates the current schema in an empty database. For existing deployments, see [Upgrade from official v0.0.1-v0.0.9](#upgrade-from-official-v001-v009).

The two built-in roles are Administrator (`admin`) and User (`user`). A fresh installation creates only the administrator account `admin`. Before first startup, supply a password of 12–256 bytes through `TUNNEL_INIT_ADMIN_PASSWORD` or `--admin-password`. After initialization, you can remove this setting. Later starts use the stored password hash. [Server settings](reference.md#server-configuration)

On first startup, the server uses the root certificate and private key to issue the Tunnel CA automatically. It saves the signing material in the database and reloads it on subsequent starts. The gateway certificate rotates every six hours by default.

For a native installation, run `./server --config ./server.yml run`. With Compose, run `docker compose up -d server`. The template mounts `./cert` read-only at `/app/cert`.

If the files have their default names and share a directory, set `TUNNEL_CERT_PATH=/srv/ca` or `--tunnel-cert-path /srv/ca`. To specify individual files, use either example below. Supply paths readable by the server and omit the directory option. [Certificate paths](reference.md#server-configuration)

```sh
ROOT_CA_PEM_PATH=/srv/ca/root.pem ROOT_CA_KEY_PATH=/srv/keys/root.key server run
server run --root-ca-pem-path /srv/ca/root.pem --root-ca-key-path /srv/keys/root.key
```

Open `http://SERVER_ADDRESS:9650/` on a trusted network and use the frontend Nginx HTTPS address for public access. Sign in as `admin` with the initial password. Reuse the existing database and startup configuration on subsequent starts. [HTTPS access](../../deploy/README.en.md#https-management-access) · [Certificate rotation](operations.md#certificate-rotation)

To give other users access, open **System → Accounts and Permissions**, create their accounts, and configure and enable the `user` role. The role is disabled by default and starts with no grants. [Accounts and permissions](reference.md#management-api)

Configure object storage under **System → System Settings → Backup** before creating the first archive. By default, online backups run at midnight in `Asia/Shanghai` and archives remain in object storage for seven days. An in-place restore interrupts console and client connections. [Backup and restore](operations.md#backup-and-restore)

## Add and start a client

If the gateway connects directly to every target, skip this section and assign ports and domains as described under [Server direct](reference.md#server-direct).

Create one record per running instance under **Clients → List**. Register two clients on the same host separately and choose a name for each one. Native clients are always available. FRP and Neutrino appear in the creation form when an administrator enables each protocol. In the client details, open **Configuration and certificates** to preview or copy the configuration and download individual files or a deployment bundle. [FRP clients](frp.md) · [Neutrino clients](neutrino.md)

Native clients use direct HTTP/3 on the gateway to enroll and retrieve transport tokens. This listener uses an ML-DSA-87 server certificate, `MLKEM1024` key exchange, and the `TLS_AES_256_GCM_SHA384` cipher suite. Allow access to the gateway's `9650/UDP` and set `tunnel_server_endpoint`. The client derives the Web and relay defaults automatically. Set `tunnel_server_web_endpoint`, for example `https://api.tunnel.example.com:443`, when a custom enrollment endpoint is required. Set `tunnel_server_relay_endpoint` or `tunnel_server_relay_endpoints` when explicit relay candidates are required. [Listener configuration](../../deploy/README.en.md#https-management-access) · [ML-KEM standard](https://csrc.nist.gov/pubs/fips/203/final)

1. Open **Clients → List**, select **Add Client**, choose the native type and enter a name. Copy the registration key shown under **Client Key**.
2. Use a trusted channel to place the public deployment root certificate `root.pem` in the client's `cert/` directory. Set `root: cert/root.pem` in `client.yml`. Remove `certificate`, `certificate_key`, and `tunnel_ca` when using this method. With the Compose template, add `TUNNEL_CLIENT_ROOT: /app/cert/root.pem` to the client service's `environment`.
3. In `client.yml`, set `tunnel_server_endpoint: api.tunnel.example.com` and your registration key `client_key`. With only the primary endpoint set, the client derives the Web and relay endpoints from that host. Set `tunnel_server_web_endpoint`, `tunnel_server_relay_endpoint`, or `tunnel_server_relay_endpoints` only to customize enrollment or explicitly override relay candidates. You can also provide the key through `TUNNEL_CLIENT_KEY`. Run `client --config ./client.yml run`.
4. The client verifies the gateway with the provisioned root and generates its own ML-DSA-87 private key and CSR. It obtains its certificate and transport token over direct HTTP/3, then connects to the mutual TLS control listener on `9651/TCP`. Check that the client is online in the console. [Configuration reference](reference.md#client-configuration)

The native deployment bundle in the client's **Configuration and certificates** tab uses root-based enrollment and normally contains only the public `cert/root.pem` and the configuration file. After startup, the client uses its registration key to request a device certificate over HTTP/3 and stores the identity in `data/`. You can also download the pre-issued certificate ZIP from **Native certificate rotation** and extract `client.pem`, `client.key`, and `tunnel-ca.pem` into `cert/` for PEM deployment. The certificate is valid for up to 24 hours from issuance. Give `client.key` mode `0600` on Linux and make it readable by UID `10001` in containers. MQTT clients use this PEM deployment method. [Container deployment](../../deploy/README.en.md#client)

By default, client certificates rotate every six hours when the client is online. A saved client policy rotates before expiry at the configured lead time.

**Keep `client_key` and `root.pem` available.** Direct native clients reuse valid local identities. If the device certificate expires or the identity is missing or can no longer authenticate, the client automatically generates a new device key and [enrolls again](operations.md#certificate-rotation). After replacing the registration key in the console, update `client_key` and restart the client. Reuse the existing `data/` directory.

Anyone with the registration key can replace the existing device identity. Restrict read access to configuration files and deployment bundles containing the key. Stop the old instance before moving to another host so the two instances cannot repeatedly enroll and disconnect each other.

The default KCP relay uses the control host at `9654/UDP`. Allow access to that UDP port from client hosts. [Work relay settings](reference.md#client-configuration)

Register the external port under **Resources → Port Resources** before creating a native TCP or UDP mapping. You can register ports `1–65535`. TCP and UDP can use the same business port number independently. Tunnel checks whether a port is usable when creating a mapping. [Native port mapping example](examples.md#reach-an-internal-ssh-server-over-tcp)

Under **Mappings → Route Tunnels**, select an assigned TCP port from the pool. HTTPS passthrough and TCPMUX under **Business Routes** can share a port with Web Reverse Proxy, WS, and WSS. The gateway listens on ports with enabled routes. [Shared port example](examples.md#share-one-port-across-protocols) · [TCPMUX example](examples.md#share-a-tcp-entry-point-with-tcpmux)

When Tunnel terminates HTTPS, WSS, or HTTP/3, [deploy a business certificate](examples.md#deploy-business-certificates) for the domain first. For automatic ACME issuance, [enable the built-in issuer and prepare domain validation](../../deploy/README.en.md#automatic-business-certificates) for your deployment.
