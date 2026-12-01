# Examples

[Documentation](README.md) · [简体中文](../zh-cn/examples.md)

Start the server and enroll a provider. For private services and virtual networking, enroll a visitor as well. [Setup](setup.md)

## Reach an internal SSH server over TCP

1. Add the following settings to the gateway's `server.yml` and restart it. Use the address that should accept connections.

   ```yaml
   native_bind: 0.0.0.0
   native_ports: "16022"
   ```

2. Under **Mappings** (穿透映射), create and enable a TCP mapping. Select the native-port ingress, enter external port `16022`, select the device running SSH, and set target `127.0.0.1:22`.
3. Once the mapping takes effect, connect from an allowed host. Use an account on the target SSH server.

   ```sh
   ssh -p 16022 user@tunnel.example.com
   ```

UDP uses the same native-port ingress. Select UDP in the mapping and allow the corresponding UDP port through the firewall.

## Publish an internal HTTP service on a domain

1. Set `http_proxy: "0.0.0.0:8080"` in `server.yml` and restart the server. Point `app.example.com` at the gateway.
2. Under **Public Domains and Routes** (公网域名与路由), register and assign the domain, then add an HTTP route. Set the path as needed, select the device running the web service, and set target `127.0.0.1:3000`.
3. Enable the route and open `http://app.example.com:8080/`. For TLS, configure a certificate and listener for the chosen ingress. [Ingress and transports](features.md)

## Allow access from a specific device

1. Under **Mappings** (穿透映射), create a device-ingress mapping of type STCP. Set its path to `/internal-web` and its target to `127.0.0.1:3000` on the provider.
2. Under **Visitors** (访问者), choose the mapping and visitor device. Enter `wss://tunnel.example.com:8989` as the gateway ingress, set the local listener to `127.0.0.1:13000`, and enable access.
3. Open `http://127.0.0.1:13000/` on the visitor. For a private UDP service, use SUDP and connect the visitor application to its local UDP listener.

## Connect two devices over a virtual network

On Linux or macOS, run the client with permission to create TUN interfaces and routes. Follow the private access steps to create an STCP mapping with path `/site-link` and provider target `127.0.0.1:17080`, then authorize the visitor.

Store the same 64-character hexadecimal key at `plugin-assets/secrets/site.key` under each device's identity directory. Save the configurations below under **Devices → Managed Extensions** (设备 → 托管扩展). On a device with existing extensions, add the example entry to its `virtual_networks` list. Wait for both devices to acknowledge the configuration, then run `ping 10.27.0.1` on the visitor.

Provider configuration

```json
{
  "plugins": [],
  "virtual_networks": [
    {
      "role": "provider",
      "local_ip": "10.27.0.1",
      "destination_ip": "10.27.0.2",
      "listen": "127.0.0.1:17080",
      "key_file": "site.key"
    }
  ]
}
```

Visitor configuration

```json
{
  "plugins": [],
  "virtual_networks": [
    {
      "role": "visitor",
      "local_ip": "10.27.0.2",
      "destination_ip": "10.27.0.1",
      "path": "/site-link",
      "key_file": "site.key"
    }
  ]
}
```
