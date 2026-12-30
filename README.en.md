<h1 align="center">
  <a href="https://tunnel-projects.xigexb.top/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="web/console/src/brand/logo-dark.svg">
      <img src="web/console/src/brand/logo.svg" width="420" alt="xigexb-tunnel">
    </picture>
  </a>
</h1>

<p align="center">A reverse proxy for private networks, written in Rust</p>

<p align="center">
  <a href="https://tunnel-projects.xigexb.top/en/">Website</a> ·
  <a href="https://tunnel-projects.xigexb.top/en/docs/">Official documentation</a> ·
  <a href="https://tunnel-projects.xigexb.top/en/docs/quick-start.html">Quick start</a> ·
  <a href="README.md">简体中文</a>
</p>

## What is xigexb-tunnel?

xigexb-tunnel connects private services such as SSH and web applications to a reachable gateway. It also supports private access between authorized devices. It consists of a `server`, a `client`, and a web console.

## How it works

Run `server` on a reachable host. For targets the gateway can reach directly, select **Server direct** (服务器直连) without installing a client. Run `client` on devices that provide or access private services through the tunnel. A client can provide a service for one mapping and access a service through another. Native tunnels use gateway TCP or UDP ports. Route tunnels use gateway domains and paths. Visitor tunnels open a local listener on each authorized client.

## Default service protocols

| Port | Protocol |
| --- | --- |
| `9650/TCP` | Plain HTTP for the web console and management API. Frontend Nginx terminates public browser HTTPS. |
| `9650/UDP` | Strict PQC HTTP/3 for native client enrollment, transport tokens, and trust updates. |
| `9651/TCP` | Control channel for authentication, configuration, and status. |
| `9652/TCP+UDP` | Work relay for application traffic. |
| `9653/TCP+UDP` | Visitor channel for authorized mappings. |
| `9654/UDP` | KCP work relay, bound to `0.0.0.0:9654` by default. |

Device control, work relays, and visitor sessions use mutual ML-DSA-87 certificate authentication, TLS 1.3, `MLKEM1024` key exchange, and the `TLS_AES_256_GCM_SHA384` cipher suite. Direct native clients enroll with a registration key, public `root.pem`, and proof of possession in a CSR over PQC HTTP/3. They automatically enroll again if their certificate expires or their identity becomes unusable. Use a separate registration key for each instance. [Configuration reference](docs/en/reference.md) · [Certificate rotation](docs/en/operations.md#certificate-rotation)

## Quick start

**Existing official `v0.0.1`, `v0.0.2`, `v0.0.3`, `v0.0.4`, `v0.0.5`, `v0.0.6`, `v0.0.7`, `v0.0.8`, or `v0.0.9` deployments should follow the [one-way upgrade procedure](docs/en/setup.md#upgrade-from-official-v001-v009).** Preserve the database, volumes, certificates, and device identities. Replace and start the server first, then update clients one at a time. Skip first-time initialization. Downgrades are prohibited. Never attach older programs to upgraded databases or volumes.

For native deployments, use the [release contents](docs/en/release.md#release-contents) to select `server` and `client` for Linux, Windows, or macOS. Future official releases cover both `amd64` and `arm64`. For older versions, check the assets on the release page.

For macOS client and server builds, use builder images with [macOS SDK 27.3](docs/en/build.md#macos-sdk-and-target-architectures) built in. The host needs no separate SDK installation. Images support anonymous pulls. SDK use and distribution are subject to the applicable license.

The server defaults to SQLite and creates `data/state.db` on first startup. [PostgreSQL and MySQL](deploy/README.en.md#optional-databases) are also available. Use matching server and client builds.

1. Set the gateway address and initial administrator password. Check that `xigexb/xigexb-tunnels:latest` or your server binary supports `init-ca`. On first installation, follow the [Compose guide](deploy/README.en.md#server) and run `docker compose run --rm init-ca`, or run `./server init-ca` for a native deployment. Start the server to issue the Tunnel CA. [Generate a root CA](docs/en/setup.md#generate-a-root-ca) · [Build from source](docs/en/build.md)
2. The first installation creates only `admin`. Sign in with the initial password at `http://SERVER_ADDRESS:9650/` from a trusted network or through the frontend Nginx HTTPS address. If you need a client, add one under **Clients → List**. Native access can enroll with the public root certificate `root.pem`, client key, and HTTP/3 enrollment address, or use a deployment ZIP. MQTT access uses its own deployment ZIP. [Setup](https://tunnel-projects.xigexb.top/en/docs/quick-start.html)
3. Create a mapping under **Resources → Mappings** (资源 → 穿透映射) and reach the private service through the configured entry point. [Examples](https://tunnel-projects.xigexb.top/en/docs/examples.html)

For a native client, use `tls://api.tunnel.example.com` for control and `https://api.tunnel.example.com` for enrollment. Keep the scheme and specify `:443` if a reverse proxy uses port 443. [Client port defaults](docs/en/reference.md#client-configuration)

Keep `./data:/app/data` mounted on the server to preserve SQLite data across container recreation. Each client stores its identity in its own `data/` directory. [Directory settings](deploy/README.en.md#data-and-log-directories)

## Use cases

| Scenario | Feature |
| --- | --- |
| Reach a private SSH server or forward a UDP service | TCP / UDP port mapping |
| Reach an internal web application through your own domain | [Web Reverse Proxy](docs/en/examples.md#publish-an-internal-application-with-web-reverse-proxy) supports HTTP, HTTPS, WS, and WSS upstreams and optional HTTP/3 at the gateway. |
| Enable HTTPS, WSS, and HTTP/3 for public domains | [Upload business certificates](docs/en/examples.md#deploy-business-certificates) or [configure ACME issuers, keys, validation, and retries](docs/en/acme.md). Let’s Encrypt is the default for automated issuance and renewal via DNS-01 or HTTP-01. |
| Reuse an existing reverse proxy configuration | [Import and export Nginx and Pingora YAML routes](docs/en/examples.md#import-and-export-web-routes) in the console. |
| Give only authorized devices access to a private service | STCP / SUDP, or XTCP for direct connection attempts |
| Reach several services through one TCP entry point | Select a port from the pool in the console and [share it across Web Reverse Proxy, WS/WSS, HTTPS passthrough, and TCPMUX](docs/en/examples.md#share-one-port-across-protocols) |
| Forward IP traffic between authorized devices | Virtual networking |

## Features

Public business endpoints use conventional TLS. Both control connections and traffic forwarding between the managed server and native clients require post-quantum cryptography (PQC).

- Authenticate devices with certificates and transport tokens. Manage devices, mappings, and account permissions in the web console.
- Use WSS path mappings. The default work relay provides TCP/TLS, QUIC, WS with inner TLS, and WSS on `9652`, plus KCP on `9654/UDP`.
- [MQTT 5 access](docs/en/examples.md#connect-an-internal-client-through-an-mqtt-broker) supports `plain`, `tls`, and `pqc` broker connections, defaulting to `pqc`. Inner control and work streams always use mutually authenticated PQC.
- Native clients report CPU, memory, and usage of the filesystem containing the working directory every 15 seconds. [View resources and configure per-client alerts](docs/en/operations.md#client-resource-monitoring-and-alerts).
- View device status, traffic, and logs in the console and configure Prometheus metrics. Set up [target health checks and alerts](docs/en/operations.md#target-health-checks-and-alerts) per mapping to detect failed TCP connections, missing UDP replies, and HTTP 502/503 responses.
- On a single gateway, create manual or scheduled database archives in S3-compatible object storage and restore the complete database to a backup point. [Operations and recovery](docs/en/operations.md#backup-and-restore)

[Repository documentation](docs/en/README.md) · [Configuration reference](docs/en/reference.md) · [Management API](docs/en/management-api.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0 license](LICENSE)

## Acknowledgments

Thanks to frp and Neutrino Proxy for inspiring the design of the tunneling features in this project. [frp](https://github.com/fatedier/frp) · [Neutrino Proxy](https://github.com/dromara/neutrino-proxy)
