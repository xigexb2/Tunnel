# xigexb-tunnel

[简体中文](README.md) · **English**

xigexb-tunnel is a reverse proxy written in Rust. It exposes private services such as SSH and web applications through a reachable gateway and supports private mappings for authorized devices.

## How it works

Run `server` on a reachable host and `client` near the private service. Once the device connects, use the web console to create a mapping, set its target, and manage access. For private mappings, a visitor device provides a local entry point.

## Quick start

1. Deploy the server with a prebuilt binary or Docker image. [Deployment guide](deploy/README.en.md) · [Build from source](docs/en/build.md)
2. Enroll a client device and connect it. [Setup](docs/en/setup.md)
3. Create a mapping in the console. [Examples](docs/en/examples.md)

## Features

- Forward private services with TCP, UDP, or WSS path mappings.
- Publish HTTP and HTTPS services by domain, with HTTPS passthrough, TLS termination, and TCPMUX.
- Connect authorized devices through STCP, SUDP, XTCP, or virtual networks.
- Manage devices, mappings, access, and alerts in the web console. [Features](docs/en/features.md)

[Documentation](docs/en/README.md) · [Configuration reference](docs/en/reference.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0 license](LICENSE)
