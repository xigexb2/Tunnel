# Connect a Neutrino Proxy client

[Documentation](README.md) · [简体中文](../zh-cn/neutrino.md)

This guide uses official Neutrino Proxy 2.0.3. Each instance signs in with its own Tunnel client ID and key. TLS clients of this protocol trust the gateway through the JKS truststore managed in Neutrino settings. [Neutrino Proxy 2.0.3](https://github.com/dromara/neutrino-proxy/releases/tag/2.0.3)

## Enable Neutrino and add an instance

1. As an administrator, enable the protocol under **System → Compatibility Clients → Neutrino Proxy**. Generate a gateway certificate with the public hostname or IP address in its SAN, or upload the server PEM certificate chain and matching private key. Save the settings.
2. Add a Neutrino client under **Clients → List** and enter a name. Open the instance details to preview its deployment configuration. In `app.yml`, `client-id` defaults to the instance's Tunnel client ID and `license-key` uses its client key. Renaming the instance preserves both values.
3. Register and enable a business port under **Resources → Port Resources**, such as `16022/TCP`, and grant its port group to the instance or its account. In the client details, add a Neutrino TCP mapping with business port `16022` and target `127.0.0.1:22`. The current client supplies the provider identity. This example requires an SSH service running on the client host. [Port pool](reference.md#server-configuration)
4. Allow clients to reach the gateway's shared TCP control endpoint, which defaults to `9651/TCP`. Visitors connect to the business port specified by the mapping, which is `16022/TCP` in this example. Behind NAT or Docker, use the hostname and external port reachable from the client in the exported configuration.

## Export the truststore and client configuration

Under **Configuration and certificates** for the instance, preview, copy or download `app.yml`. For TLS, download `app.yml` and `neutrino-trust.jks` to the same working directory, or unpack the instance's deployment bundle. Choose a password when exporting the truststore and set the `STORE_PASS` environment variable to that password before starting the client. The truststore contains the public gateway certificates. The client key authenticates the instance and the JKS password opens the truststore.

```yaml
neutrino:
  proxy:
    tunnel:
      server-ip: "tunnel.example.com"
      server-port: 9651
      ssl-enable: true
      license-key: "REPLACE_WITH_THIS_CLIENT_KEY"
      client-id: "REPLACE_WITH_TUNNEL_CLIENT_ID"
      jks-path: "./neutrino-trust.jks"
      key-store-password: "${STORE_PASS}"
```

Run the client JAR from that directory. This example assumes the release JAR has been named `neutrino-proxy-client.jar`. [Official client configuration](https://github.com/dromara/neutrino-proxy/blob/2.0.3/neutrino-proxy-client/src/main/resources/app.yml)

```sh
java -jar ./neutrino-proxy-client.jar
```

Once the console shows the instance online, connect from a host that can reach the gateway's business port and sign in with an account on the target SSH server.

```sh
ssh -p 16022 user@tunnel.example.com
```

## Plaintext connections, UDP mappings and existing deployments

- To use plaintext on a trusted network, explicitly enable it on the shared endpoint, then export the instance's plaintext `app.yml`. Check the bind address and firewall reachability before enabling plaintext on a shared listener, especially when the old listener was bound to loopback.
- UDP mappings carry datagrams in the client's TCP or TCP/TLS work connection. Allow visitors to reach the business UDP port. The default UDP response count is `1` and the default timeout is `5000` milliseconds. Set either to zero or a negative value for one-way delivery. The client can set its local UDP puppet port range with `neutrino.proxy.client.udp.puppet-port-range`.
- After the [one-way upgrade from official v0.0.1-v0.0.8](setup.md#upgrade-from-official-v001-v008), retain the old endpoint, License Keys, client ID matching rules and mappings during the transition. Move one instance at a time and verify its mapping from a visitor host. Turn off the dedicated listener after all clients using it have moved.
