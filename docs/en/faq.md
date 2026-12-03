# FAQ

[Documentation](README.md) · [简体中文](../zh-cn/faq.md)

## Why can't I reach the console remotely?

The server console uses `0.0.0.0:9650` on TCP for HTTP/1.1 and cleartext HTTP/2 and on UDP for private-network HTTP/3 with the gateway certificate. The public Nginx endpoint accepts HTTPS on `443/TCP` and `443/UDP` and proxies to `9650/TCP`. Clients use the same HTTPS origin to obtain their transport token and current Tunnel CA certificate. [Nginx example](../../deploy/nginx-console.conf)

## What should I check when a client won't connect?

Check that the control port is reachable and its hostname or IP matches the gateway certificate. Check that the certificate bundle is valid and `TUNNEL_CLIENT_KEY` belongs to the client for which you downloaded it. Verify that `TUNNEL_CLIENT_KEY_ENDPOINT` reaches Nginx over HTTPS. For a provider, check the work relay address. Use `client --config client.yml verify` to check the certificate and relay configuration offline, and `client --config client.yml status` to check a running client's control connection. [Configuration reference](reference.md)

## Why can't I reach a mapping when the client is online?

Test the target from the provider host, then check that the mapping is enabled and assigned to the correct provider. For public mappings, check the gateway listener and firewall. For private mappings, check visitor authorization and local port conflicts. [Examples](examples.md)

## What should I keep when restarting or upgrading?

For restarts or upgrades of a current installation, keep the server database and its matching `data/` directory. On the client, keep the `identity` directory, client key, and connection settings. If the client was deployed with `root`, keep its root certificate as well. Upgrade the server and clients together using the same revision. [Deployment guide](../../deploy/README.en.md)
