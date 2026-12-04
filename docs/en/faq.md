# FAQ

[Documentation](README.md) · [简体中文](../zh-cn/faq.md)

## Why can't I reach the console remotely?

Port `9650/TCP` provides direct console and management API access over HTTP/1.1 and cleartext HTTP/2. Port `9650/UDP` serves management HTTP/3 with the gateway certificate and handles device enrollment. Nginx on the same host accepts HTTPS on `443/TCP` and can serve HTTP/3 on `443/UDP`. It forwards management requests over `/run/xigexb-tunnel/admin.sock`. Business applications use a separate Web Reverse Proxy listener. [Nginx example](../../deploy/nginx-console.conf) · [Business routing example](examples.md#publish-an-internal-application-with-web-reverse-proxy)

## What should I check when a client won't connect?

Check that the control port is reachable and its hostname or IP matches the gateway certificate. Check the three extracted PEM files and certificate validity. Verify that `client_key` or `TUNNEL_CLIENT_KEY` belongs to this client and that `web_endpoint` uses the hostname or IP in the gateway certificate and reaches the direct UDP management listener, `9650/UDP` by default. For a provider, check the work relay address. Use `client --config client.yml verify` to check the certificate and relay configuration offline, and `client --config client.yml status` to check a running client's control connection. [Configuration reference](reference.md)

## Why can't I reach a mapping when the client is online?

Test the target from the provider host, then check that the mapping is enabled and assigned to the correct provider. For public mappings, check the gateway listener and firewall. For private mappings, check visitor authorization and local port conflicts. [Examples](examples.md)

## What should I keep when restarting or upgrading?

Stop the server and copy its data directory and the matching database. Keep the server's root certificate and private key in `cert/` as well. Restore file ownership and permissions before restarting. On the client, keep its data directory, client key, and connection settings. If the client was deployed with `root`, keep its root certificate as well. Upgrade the server first, then upgrade clients in the same application major version in batches. [Deployment guide](../../deploy/README.en.md) · [Release compatibility](reference.md#release-compatibility)
