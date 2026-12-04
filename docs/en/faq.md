# FAQ

[Documentation](README.md) · [简体中文](../zh-cn/faq.md)

## Why can't I reach the console remotely?

Port `9650/TCP` provides direct console and management API access over HTTP/1.1 and cleartext HTTP/2. Public browsers use the Nginx HTTPS site. Tunnel clients use `9650/UDP` for device enrollment over PQC HTTP/3. Business applications use a separate Web Reverse Proxy listener. [HTTPS management access](../../deploy/README.en.md#https-management-access) · [Business routing example](examples.md#publish-an-internal-application-with-web-reverse-proxy)

## What should I check when a client won't connect?

For first enrollment, check the provisioned `root`, the device enrollment key, and `web_endpoint`. The enrollment endpoint must reach the gateway's UDP listener directly, `9650/UDP` by default, and its hostname or IP must match the gateway certificate SAN. For a certificate ZIP deployment, check the three PEM files, certificate validity, and the trust configured by `web_ca` or the default Tunnel CA. For an existing identity, check the `9651/TCP` control endpoint and then the work relay address. Use `client --config client.yml verify` to check the local identity and configuration, and `client --config client.yml status` to query a running client. [Configuration reference](reference.md)

## Why can't I reach a mapping when the client is online?

Test the target from the provider host, then check that the mapping is enabled and assigned to the correct provider. For public mappings, check the gateway listener and firewall. For private mappings, check visitor authorization and local port conflicts. [Examples](examples.md)

## Why was a mapping denied or a plugin update left pending?

If server hooks are configured, check registration or access decisions in the gateway's operation history. An explicit denial from the Access hook returns 403 on a public HTTP route. Hook timeouts, unreachable loopback services, exhausted concurrency limits, and invalid responses return 503. For managed client plugins, compare the desired and applied revisions in device details, then check client logs, the loopback listener, and the mapping target. For a virtual network, also check TUN permissions, the STCP grant, and routing. [Hook source](../../crates/tunnel-gateway/src/server_hooks.rs) · [Virtual network example](examples.md#connect-two-devices-over-a-virtual-network)

## What should I keep when restarting or upgrading?

Stop the gateway and back up the full data directory, database at the same recovery point, configuration, and online PKI material. Keep the root certificate and root private key offline. Restore file ownership and permissions before starting the gateway. For upgrades within the same PQC trust domain, keep the client's data directory, enrollment key, trust material, and connection settings. Move both peers and their trust material to strict PQC in the same maintenance window. To retain a registered device, request its certificate migration first and verify its mappings after it signs in with the new identity. [PQC setup and migration](setup.md) · [Release compatibility](reference.md#release-compatibility)
