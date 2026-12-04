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
| `9650/TCP`, `9650/UDP` | Web console and management API. Device enrollment uses direct HTTP/3 (UDP) on the gateway. |
| `9651` | Business control for authentication, configuration, and state |
| `9652` | Work relay for application traffic |
| `9653` | Visitor access for authorized mappings |
| `9654/UDP` | KCP work relay, bound to `0.0.0.0:9654` by default |

Structured messages on ports `9651`–`9654` use the MessagePack v1 protocols. Upgrade the server first, then upgrade clients in the same application major version in batches. [Release compatibility](docs/en/reference.md#release-compatibility)

## Quick start

These steps follow the current source. For a public release, use the documentation and configuration at the same tag as the release archives. [Public releases](https://github.com/xigexb2/Tunnel/releases)

1. Get the server and client binaries or images. The server binary includes the web console. Before starting the server, set the gateway hostname or IP address that clients will use, and prepare the CA material and initial administrator password. [Deployment guide](deploy/README.en.md) · [Build from source](docs/en/build.md)
2. Open `http://SERVER_ADDRESS:9650/` and sign in. Add a client under **Clients → List** (客户端 → 列表) and extract its certificate ZIP. Set the control address, enrollment address, and client key, then start the client. [Setup](https://tunnel-projects.xigexb.top/en/docs/quick-start.html)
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
- View device status, traffic, and logs in the console. Configure alerts and Prometheus metrics. The server supports SQLite, PostgreSQL, and MySQL. [Features](docs/en/features.md)

[Repository documentation](docs/en/README.md) · [Configuration reference](docs/en/reference.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0 license](LICENSE)
