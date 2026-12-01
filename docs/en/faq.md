# FAQ

[Documentation](README.md) · [简体中文](../zh-cn/faq.md)

## Why can't I reach the console remotely?

The console defaults to `127.0.0.1:8443` on the server. Open it locally, or use Nginx on the same host to serve the console over HTTPS and set `admin_secure_cookie: true` in `server.yml`. [Nginx example](../../deploy/nginx-console.conf)

## What should I check when a device won't connect?

Check the `endpoint` address and port, the hostname or IP in the gateway certificate, the CA configured in `root`, the device identity, and the transport token. On a provider, also check `relay_endpoint`. Run `client --config client.yml verify` to check the local configuration and identity. [Configuration reference](reference.md)

## Why can't I reach a mapping when the device is online?

Test the target from the provider host, then check that the mapping is enabled and assigned to the correct provider. For public mappings, check the gateway listener and firewall. For private mappings, check visitor authorization and local port conflicts. [Examples](examples.md)

## What should I keep when restarting or upgrading?

Keep the server's existing database and data directory or Compose `state` volume. With an external database, back up the database and server data directory together. Keep the original Compose project name when switching directories or templates. On the client, keep the device identity directory and transport token. [Deployment guide](../../deploy/README.en.md)
