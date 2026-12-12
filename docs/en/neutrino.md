# Connect a Neutrino Proxy client

[Documentation](README.md) · [简体中文](../zh-cn/neutrino.md)

This guide uses the official Neutrino Proxy 2.0.3 client. Sign in as an administrator and open the **Neutrino Proxy** tab (中微子穿透) under **System → Compatibility Clients** (系统 → 兼容客户端). The Neutrino listener starts disabled. [Neutrino Proxy 2.0.3](https://github.com/dromara/neutrino-proxy/releases/tag/2.0.3)

## Configure Tunnel

1. Register a Tunnel provider and confirm that its device and owning account are enabled. Record its device ID. Under **Resources → Port Resources**, register and enable `16022` and grant its port group to the provider or the owning account. Allow visitors to reach `16022/TCP`. [Setup](setup.md) · [Port pool](reference.md#server-configuration)
2. On the **Neutrino Proxy** tab, enable the listener. Add a client credential with the client's License Key and Tunnel provider ID, then apply the credential changes. You can require a specific client ID or leave it blank so the official client can generate one on first launch. Multiple rows can use different client IDs with the same License Key, provided they all reference the same provider. A blank client ID matches any ID authenticated with that License Key.
3. Add a port mapping with the same provider ID, protocol TCP, and business port `16022`. Set the target host to `127.0.0.1` and target port to `22`, then apply the mapping. The client connects to this target from its own machine, which runs the SSH service in this example.
4. Set the plaintext listener to `127.0.0.1:9655` and the TLS listener to `0.0.0.0:9656`. With a certificate configured, leaving the TLS address blank also uses `0.0.0.0:9656`. Allow the client to reach `9656/TCP`.
5. Under **TLS certificate**, generate a self-signed certificate with the client-facing DNS name or IP address as a subject alternative name (SAN). Generation immediately saves the new certificate and private key. To use an existing certificate, import its PEM certificate chain and matching PEM private key, then apply each change. Save the settings. Tunnel stores them in the database and applies them to the listener.

Each License Key allows one client ID online at a time. Reconnecting with the same client ID can replace the previous control connection. Authorized mappings accept traffic while the provider is authenticated and online. For UDP, select UDP and allow access to the business UDP port. The UDP response count and timeout default to `1` and `5000` milliseconds respectively. Set either value to zero or a negative integer for one-way UDP delivery. The client sets its local UDP puppet port range through `neutrino.proxy.client.udp.puppet-port-range`. [Official client configuration](https://github.com/dromara/neutrino-proxy/blob/2.0.3/neutrino-proxy-client/src/main/resources/app.yml)

## Export the truststore and client configuration

1. Select **Download JKS truststore** (下载 JKS 信任库). Set and record the JKS password. The truststore contains public certificates only. Tunnel retains the server private key. Save the truststore as `neutrino-trust.jks`.
2. Open **Client configuration preview** (客户端配置预览). Select the saved credential for this client and the TLS listener. Enter the DNS name or IP address reachable by the client. If the external port differs from the listener port, use the external port.
3. Copy the configuration or download `app.yml`. This file contains the selected License Key and client ID. Restrict who can read it. Place `app.yml` and `neutrino-trust.jks` in the client working directory. With the default configuration, set the client's `STORE_PASS` environment variable to the password you chose when downloading the truststore. You can also enter the same password in the preview to write it into `app.yml`.
4. Start the client from that working directory. The official client reads `app.yml` from the working directory. [Official client configuration](https://github.com/dromara/neutrino-proxy/blob/2.0.3/neutrino-proxy-client/src/main/resources/app.yml)

```sh
java -jar ./neutrino-proxy-client.jar
```

Once the mapping takes effect, connect from a host that can reach the gateway's business port. Use an account on the target SSH server.

```sh
ssh -p 16022 user@tunnel.example.com
```

To use plaintext on a trusted network, set the plaintext listener to an address reachable by the client. The default port is `9655/TCP`. Select the plaintext listener in the client configuration preview and download the corresponding `app.yml`.
