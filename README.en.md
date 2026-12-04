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

Run `server` on a reachable host and `client` on hosts that provide or access private services. Enroll each client once. A client can provide a service for one mapping and access a service through another. Native tunnels use gateway TCP or UDP ports. Route tunnels use gateway domains and paths. Visitor tunnels open a local listener on each authorized client.

## Default service protocols

| Port | Protocol |
| --- | --- |
| `9650/TCP` | Plain HTTP for the web console and management API. Frontend Nginx terminates public browser HTTPS. |
| `9650/UDP` | Strict PQC HTTP/3 for native client enrollment, transport tokens, and trust updates. |
| `9651/TCP` | Control channel for authentication, configuration, and status. |
| `9652/TCP+UDP` | Work relay for application traffic. |
| `9653/TCP+UDP` | Visitor channel for authorized mappings. |
| `9654/UDP` | KCP work relay, bound to `0.0.0.0:9654` by default. |

The current source uses ML-DSA-65 to sign internal certificates. Controlled TLS 1.3 and QUIC connections require `X25519MLKEM768`. When upgrading from a classical PKI, check server and client certificates and trust configuration against the migration guide. [Configuration and compatibility](docs/en/reference.md) · [Certificate operations](https://tunnel-projects.xigexb.top/en/docs/operations.html#certificate-rotation)

## Quick start

These steps follow the current `dev` source. For the public `v0.0.1` release, use the deployment guide and examples at the release tag. [v0.0.1 deployment guide](https://github.com/xigexb2/Tunnel/blob/v0.0.1/deploy/README.en.md) · [Public releases](https://github.com/xigexb2/Tunnel/releases)

1. Get the server and client binaries or images. The server binary includes the web console. Before starting the server, set the gateway hostname or IP address that clients will use, and prepare the CA material and initial administrator password. [Deployment guide](deploy/README.en.md) · [Build from source](docs/en/build.md)
2. From a trusted network, open `http://SERVER_ADDRESS:9650/`, or use the frontend Nginx HTTPS address. Add a client under **Clients → List**. Native access can enroll with the root CA, client key, and HTTP/3 enrollment address, or use a deployment ZIP. MQTT access uses its own deployment ZIP. [Setup](https://tunnel-projects.xigexb.top/en/docs/quick-start.html)
3. Create a mapping under **Resources → Mappings** (资源 → 穿透映射) and reach the private service through the configured entry point. [Examples](https://tunnel-projects.xigexb.top/en/docs/examples.html)

Both binaries create `data/` and `logs/` beside the executable by default. Containers use `/app/data` and `/app/logs`. [Directory settings](deploy/README.en.md#data-and-log-directories)

## Use cases

| Scenario | Feature |
| --- | --- |
| Reach a private SSH server or forward a UDP service | TCP / UDP port mapping |
| Reach an internal web application through your own domain | Web Reverse Proxy for HTTP, HTTPS, WebSocket, and HTTP/3 |
| Give only authorized devices access to a private service | STCP / SUDP, or XTCP for direct connection attempts |
| Reach several services through one TCP entry point | TCPMUX with a port selected in the console and routing by CONNECT target name and optional username |
| Forward IP traffic between authorized devices | Virtual networking |

## Features

- Authenticate devices with certificates and transport tokens. Manage devices, mappings, and project permissions in the web console.
- Use WSS path mappings. The default work relay provides TCP/TLS, QUIC, WS with inner TLS, and WSS on `9652`, plus KCP on `9654/UDP`.
- Carry client control and work streams over a managed MQTT broker. [MQTT access](https://tunnel-projects.xigexb.top/en/docs/examples.html#native-mqtt)
- View device status, traffic, and logs in the console. Configure alerts and Prometheus metrics. The server supports SQLite, PostgreSQL, and MySQL. [Features](docs/en/features.md)

[Repository documentation](docs/en/README.md) · [Configuration reference](docs/en/reference.md) · [Management API](docs/en/management-api.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0 license](LICENSE)
