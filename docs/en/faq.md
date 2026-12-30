# FAQ

[Documentation](README.md) · [简体中文](../zh-cn/faq.md)

## Why can't I reach the console remotely?

Port `9650/TCP` provides direct console and management API access over HTTP/1.1 and cleartext HTTP/2. Public browsers use the Nginx HTTPS site. Tunnel clients use `9650/UDP` for device enrollment over PQC HTTP/3. Business applications use a separate Web Reverse Proxy listener. [HTTPS management access](../../deploy/README.en.md#https-management-access) · [Business routing example](examples.md#publish-an-internal-application-with-web-reverse-proxy)

## What should I check when a client won't connect?

For first enrollment, check the provisioned `root`, the device enrollment key, and the Web endpoint derived from `tunnel_server_endpoint`. The enrollment endpoint must reach the gateway's UDP listener directly, `9650/UDP` by default, and its hostname or IP must match the gateway certificate SAN. For a certificate ZIP deployment, check the three PEM files, certificate validity, and the trust configured by `web_ca` or the default Tunnel CA. For an existing identity, check the `9651/TCP` control endpoint and then the work relay address. Use `client --config client.yml verify` to check the local identity and configuration, and `client --config client.yml status` to query a running client. [Configuration reference](reference.md)

## What if the server rejects first enrollment with the key and root.pem?

Direct native clients automatically enroll again with the current `client_key` and `root.pem`. This works even after activation, certificate expiry, or loss of a pending request. Keep `data/` and the current registration key. The client handles identity replacement automatically.

1. Run only one instance per client record. Stop the old instance before moving to another device. Instances sharing a key can replace each other's identities and cause repeated disconnects.
2. In the console, verify the client type, check that the client and owner are enabled, and confirm the device has not been revoked. Check the running process or container for the current registration key, the gateway's public root certificate, and the correct HTTP/3 endpoint.
3. If you changed Compose environment variables, run `docker compose up -d client` in the client directory to apply them. Verify both ends support automatic re-enrollment and check the client's online status in the console.
4. If you suspect key exposure, [replace the registration key](features.md) immediately and distribute the new key only to the trusted device. For pre-issued certificates or MQTT, follow [Certificate rotation](operations.md#certificate-rotation).

## Why can't I reach a mapping when the client is online?

Test the target from the provider host, then check that the mapping is enabled and assigned to the correct provider. For public mappings, check the gateway listener and firewall. For private mappings, check visitor authorization and local port conflicts. [Examples](examples.md)

## Why was a mapping denied or a plugin update left pending?

If server hooks are configured, check registration or access decisions in the gateway's operation history. An explicit denial from the Access hook returns 403 on a public HTTP route. Hook timeouts, unreachable loopback services, exhausted concurrency limits, and invalid responses return 503. For managed client plugins, compare the desired and applied revisions in device details, then check client logs, the configured listener address, and the mapping target. The address must be bindable in the client's network namespace. With Compose bridge networking, `127.0.0.1` refers only to the container. With `network_mode: host`, it refers to the host network namespace. For a virtual network, also check TUN permissions, the STCP grant, and routing. [Hook source](../../crates/tunnel-gateway/src/server_hooks.rs) · [Virtual network example](examples.md#connect-two-devices-over-a-virtual-network)

## How do I back up and restore a deployment?

On a single gateway, system administrators can open **System → System Settings → Backup**. Routine restore replaces the entire database with its state at the backup point. After a security incident, invalidate old credentials in an isolated environment and reverify devices and access before reopening endpoints. [Backup and restore](operations.md#backup-and-restore) · [Controlled recovery](operations.md#controlled-recovery)
