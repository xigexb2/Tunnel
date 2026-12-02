# FAQ

[Documentation](README.md) · [简体中文](../zh-cn/faq.md)

## Why can't I reach the console remotely?

The console defaults to `127.0.0.1:8443` on the server. Open it locally for native use. The Compose example binds port `9650` and uses `proxy-ip:9650` as the Nginx upstream, with `admin_secure_cookie: true`. [Nginx example](../../deploy/nginx-console.conf)

## What should I check when a device won't connect?

Check the `endpoint` address and port, the hostname or IP in the gateway certificate, the CA configured in `root`, the device identity, and the transport token. On a provider, also check `relay_endpoint`. Run `client --config client.yml verify` to check the local configuration and identity. [Configuration reference](reference.md)

## Why can't I reach a mapping when the device is online?

Test the target from the provider host, then check that the mapping is enabled and assigned to the correct provider. For public mappings, check the gateway listener and firewall. For private mappings, check visitor authorization and local port conflicts. [Examples](examples.md)

## What should I keep when restarting or upgrading?

Keep the existing database and server `data/` directory. For Compose, the server data and logs use bind mounts from the deployment directory. On the client, keep `device/` and the transport token. [Deployment guide](../../deploy/README.en.md)
