# FAQ

[Documentation](README.md) · [简体中文](../zh-cn/faq.md)

## Why can't I reach the console remotely?

Port `9650/TCP` provides direct console and management API access over HTTP/1.1 and cleartext HTTP/2. Public browsers use the Nginx HTTPS site. Tunnel clients use `9650/UDP` for device enrollment over PQC HTTP/3. Business applications use a separate Web Reverse Proxy listener. [HTTPS management access](../../deploy/README.en.md#https-management-access) · [Business routing example](examples.md#publish-an-internal-application-with-web-reverse-proxy)

## What should I check when a client won't connect?

Check that the control port is reachable and its hostname or IP matches the gateway certificate. Check the three extracted PEM files and certificate validity. Verify that `client_key` or `TUNNEL_CLIENT_KEY` belongs to this client and that `web_endpoint` uses the hostname or IP in the gateway certificate and reaches the direct UDP management listener, `9650/UDP` by default. For a provider, check the work relay address. Use `client --config client.yml verify` to check the certificate and relay configuration offline, and `client --config client.yml status` to check a running client's control connection. [Configuration reference](reference.md)

## Why can't I reach a mapping when the client is online?

Test the target from the provider host, then check that the mapping is enabled and assigned to the correct provider. For public mappings, check the gateway listener and firewall. For private mappings, check visitor authorization and local port conflicts. [Examples](examples.md)

## What should I keep when restarting or upgrading?

Stop the server and copy its data directory and the matching database. Keep an offline backup of the root certificate and private key. Restore file ownership and permissions before restarting. For upgrades within the same PQC trust domain, keep the client's data directory, client key, trust material, and connection settings. For a classical-to-PQC cutover, prepare and deploy new certificates on both peers. [Deployment guide](../../deploy/README.en.md) · [Release compatibility](reference.md#release-compatibility)
