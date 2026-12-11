# Connect a Neutrino Proxy client

[Documentation](README.md) · [简体中文](../zh-cn/neutrino.md)

This guide uses the official Neutrino Proxy 2.0.3 client. Start Tunnel with `--neutrino-enabled` to enable Neutrino. The plaintext listener defaults to `0.0.0.0:9655` over TCP. Providing a TLS certificate and private key starts an additional TCP listener at `0.0.0.0:9656`. Override these addresses with `--neutrino-plain-listen` and `--neutrino-tls-listen`. [Neutrino Proxy 2.0.3](https://github.com/dromara/neutrino-proxy/releases/tag/2.0.3)

## Configure Tunnel

1. Initialize and start Tunnel. Register a provider device in the console, make sure the device and its owner account are active, and record the device ID. [Setup](setup.md)
2. Under **Resources → Port Resources**, register and enable `16022`. Authorize its port group for the provider or its account. Keep `16022/TCP` available for the Neutrino mapping. Allow clients to reach `9656/TCP` and visitors to reach `16022/TCP`. [Port pool](reference.md#server-configuration)
3. Create `neutrino-auth.csv`. Each row has three fields in this order, `license_key,client_id,provider_id`. Enter the client credential, its client ID, and the device ID from step 1. Restrict file read access. Leave the middle field empty to allow the official client's generated ID, as in `LICENSE_KEY,,TUNNEL_DEVICE_ID`. Each license allows one client ID online at a time. Reconnecting with the same ID can replace its previous control connection. If separate rows pin several IDs for one license, all rows must name the same Tunnel provider.
4. Create `neutrino-mappings.json` with the following mapping and replace `TUNNEL_DEVICE_ID`. `listen_port` is the public business port on the gateway. The Neutrino client connects to `target_host` and `target_port` from its own machine. This example uses an SSH service at `127.0.0.1:22` on that machine.

```json
[
  {
    "provider_id": "TUNNEL_DEVICE_ID",
    "protocol": "tcp",
    "listen_port": 16022,
    "target_host": "127.0.0.1",
    "target_port": 22
  }
]
```

Start the Neutrino TLS listener with a dedicated PEM certificate chain and its matching private key. This example limits the plaintext listener to loopback and uses the existing `server.yml` and database.

```sh
server --config ./server.yml run \
  --neutrino-enabled \
  --neutrino-plain-listen 127.0.0.1:9655 \
  --neutrino-auth-file ./neutrino-auth.csv \
  --neutrino-mappings-file ./neutrino-mappings.json \
  --neutrino-tls-cert ./neutrino-server.pem \
  --neutrino-tls-key ./neutrino-server.key
```

Mappings bind the specified port from Tunnel's registered and authorized port pool. Authorized mappings accept traffic while the provider is authenticated and online. For UDP, set `protocol` to `"udp"` and allow access to the UDP business port. `udp_responses` and `udp_timeout_ms` default to `1` and `5000` respectively. Set either to `0` for requests that expect no UDP reply. The client sets its local UDP puppet port range through `neutrino.proxy.client.udp.puppet-port-range`. [Official client configuration](https://github.com/dromara/neutrino-proxy/blob/2.0.3/neutrino-proxy-client/src/main/resources/app.yml)

## Configure the client

Create a dedicated JKS truststore on the client. Import the Neutrino listener certificate or its dedicated issuing CA from a trusted source. The command prompts for the truststore password.

```sh
keytool -importcert -storetype JKS -alias tunnel-neutrino \
  -file ./neutrino-trust.pem -keystore ./neutrino-trust.jks
```

Set `LICENSE_KEY` and `STORE_PASS` in the environment to the client credential and truststore password. If the credential file pins a client ID, set `CLIENT_ID` to the matching value. Start `neutrino-proxy-client.jar` from the directory containing the JKS truststore.

```sh
SERVER_IP=tunnel.example.com SERVER_PORT=9656 SSL_ENABLE=true \
  JKS_PATH="$PWD/neutrino-trust.jks" java -jar ./neutrino-proxy-client.jar
```

After the mapping takes effect, connect from a host that can reach the business port. Use an account on the target SSH server.

```sh
ssh -p 16022 user@tunnel.example.com
```

To use the plaintext listener on a trusted network, set the bind address as needed, use `SSL_ENABLE=false`, and set `SERVER_PORT` to the plaintext port, `9655` by default. [Official client configuration](https://github.com/dromara/neutrino-proxy/blob/2.0.3/neutrino-proxy-client/src/main/resources/app.yml)
