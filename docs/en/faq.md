# FAQ

[Documentation](README.md) · [简体中文](../zh-cn/faq.md)

## Why can't I reach the console remotely?

The server console uses `0.0.0.0:9650` on TCP for HTTP/1.1 and cleartext HTTP/2 and on UDP for private-network HTTP/3 with the gateway certificate. The public Nginx endpoint accepts HTTPS on `443/TCP` and `443/UDP` and proxies to `9650/TCP`. The same HTTPS origin handles initial device enrollment. [Nginx example](../../deploy/nginx-console.conf)

## What should I check when a device won't connect?

Check that the control hostname or IP matches the gateway certificate and that the port is reachable. Check the public root CA and the client key supplied via `TUNNEL_CLIENT_KEY`. Check that the HTTPS origin in `TUNNEL_CLIENT_KEY_ENDPOINT` reaches Nginx and its device enrollment route. For a provider, check the work relay address. After enrollment, run `client --config client.yml verify` to check the local identity and relay configuration offline. For a running client, use `client --config client.yml status` to check the control connection. [Configuration reference](reference.md)

## Why can't I reach a mapping when the device is online?

Test the target from the provider host, then check that the mapping is enabled and assigned to the correct provider. For public mappings, check the gateway listener and firewall. For private mappings, check visitor authorization and local port conflicts. [Examples](examples.md)

## What should I keep when restarting or upgrading?

For restarts or upgrades of a current installation, keep the server database and its matching `data/` directory. On the client, keep the directory configured in `identity` and continue supplying the same client key and public root CA. If you are running the original `v0.0.1` release, start the current version with a fresh database and data directory, then enroll your clients again. [Deployment guide](../../deploy/README.en.md)
