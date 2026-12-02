# Features

[Documentation](README.md) · [简体中文](../zh-cn/features.md)

## Ingress and transports

| Ingress | Use |
| --- | --- |
| Native TCP / UDP | Publish a port on the gateway. The client forwards traffic to the selected internal target. |
| Public HTTP / HTTPS | Publish web services by domain and path. Supports header rewriting, Basic authentication, HTTPS termination, and HTTP/3. With HTTPS passthrough, the gateway routes by SNI and the target handles TLS. |
| TCPMUX | Share a TCP listener and route by the target name in HTTP CONNECT. |
| Visitor mapping | Authorized clients provide a local entry point. STCP carries TCP, SUDP carries UDP, and XTCP attempts a direct connection with gateway relay fallback. |

Work relays support TCP/TLS, KCP, QUIC, WS with inner TLS, and WSS. Each mapping can select a relay protocol or inherit the provider default. XTCP requires both devices to reach the gateway's advertised UDP probe address for direct connections. If negotiation fails, it uses the authorized relay. [Configuration reference](reference.md)

## Mappings and access control

- Assign devices, mappings, and public domains in the console. Use personal or team project spaces to manage resources and member permissions.
- Native connections authenticate with device certificates and a transport token. Grant private mapping access per device and use security groups to filter source CIDRs, protocols, and ports.
- The mapping takes effect after the provider acknowledges it. View the active revision, listener status, and revision history in the mapping details.
- Configure multiple backends for native-port mappings or public routes. Native TCP mappings and public routes support health checks. Use mapping-wide and per-connection limits to control bandwidth.

## Managed extensions and virtual networking

Use **Devices → Managed Extensions** (设备 → 托管扩展) to apply plugin and virtual network configurations. A plugin listens on loopback, and the mapping targets that address on the provider. On Linux and macOS, virtual networking connects two devices' TUN interfaces over STCP and installs a host route to the specified peer. [Examples](examples.md)

## Monitoring

Use the console to inspect device status, traffic, and client logs. The server can expose Prometheus metrics and health endpoints. Alert rules can notify DingTalk, WeCom, Lark, webhooks, or SMTP recipients of events such as device disconnects and upcoming certificate expiry. [Configuration reference](reference.md)
