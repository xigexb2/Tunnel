# FAQ

[Documentation](README.md) · [简体中文](../zh-cn/faq.md)

## Why can't I reach the console remotely?

The server binary defaults to `127.0.0.1:8443`, which is reachable only from the server itself. The native template sets `admin` to `0.0.0.0:8443`. The Compose template uses `0.0.0.0:9650` and enables `admin_secure_cookie`. For remote access, use an HTTPS reverse proxy and verify that its upstream port matches `admin`. [Nginx example](../../deploy/nginx-console.conf)

## What should I check when a device won't connect?

Check that the control hostname or IP matches the gateway certificate and that the port is reachable. Check the public root CA and the client key supplied via `TUNNEL_CLIENT_KEY` or the native `client_key_file` setting. If you configured a separate certificate issuance endpoint, check its address and port as well. For a provider, check the work relay address. After enrollment, run `client --config client.yml verify` to check the local identity and relay configuration offline. For a running client, use `client --config client.yml status` to check the control connection. [Configuration reference](reference.md)

## Why can't I reach a mapping when the device is online?

Test the target from the provider host, then check that the mapping is enabled and assigned to the correct provider. For public mappings, check the gateway listener and firewall. For private mappings, check visitor authorization and local port conflicts. [Examples](examples.md)

## What should I keep when restarting or upgrading?

For restarts or upgrades of a current installation, keep the server database and its matching `data/` directory. On the client, keep the directory configured in `identity` and continue supplying the same client key and public root CA. If you are running the original `v0.0.1` release, start the current version with a fresh database and data directory, then enroll your clients again. [Deployment guide](../../deploy/README.en.md)
