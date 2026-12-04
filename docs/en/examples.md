# Examples

[Documentation](README.md) · [简体中文](../zh-cn/examples.md)

Start the server and add the clients that will provide services or need access to private mappings. [Setup](setup.md)

## Save common targets

Open **Resources → Common Targets** (资源 → 常用目标). Use **Destination Addresses** or **Service Ports** to save internal addresses and ports. The lists are saved per account. When filling out a tunnel target, select a saved value or enter your own.

The default service ports are HTTP `80`, HTTPS `443`, MySQL `3306`, PostgreSQL `5432`, Redis `6379`, Kibana `5601`, Elasticsearch `9200`, and MinIO API `9000`.

## Reach an internal SSH server over TCP

1. Under **Resources → Port Resources** (资源 → 端口资源), create a port group and add `16022` to it.

2. Under **Resources → Mappings** (资源 → 穿透映射), choose **New Mapping** (新建映射) and **Native Tunnel** (原生穿透). Choose TCP and external port `16022`. Select the client running SSH, set the internal host to `127.0.0.1` and port to `22`, then save and enable the mapping.
3. Once the mapping takes effect, connect from an allowed host. Use an account on the target SSH server.

   ```sh
   ssh -p 16022 user@tunnel.example.com
   ```

To publish a UDP service, register its external port, create a UDP mapping, and allow the corresponding UDP port through the firewall. A port number used by a TCP mapping can also be used by a UDP mapping.

## Use a KCP work relay

The server listens on `0.0.0.0:9654` by default. Allow `9654/UDP` from the client. A client with the control address `tls://api.tunnel.example.com:9651` defaults to `kcp://api.tunnel.example.com:9654`. Keep the mapping's default relay. If you configure another primary relay, choose KCP when editing the mapping. [Work relay settings](reference.md#client-configuration)

## Connect an internal client through an MQTT broker

The tunnel server and client both connect to the same MQTT 5 broker over TLS. They use their tunnel certificates to establish end-to-end mutual TLS 1.3. Bootstrap uses fixed topics. The session topics carry control and business traffic and rotate every hour.

1. Set `mqtt_profiles` in the server configuration to the path of the MQTT profile catalogue. Set the broker address, TLS trust, tunnel server certificate name, workspace owner, and broker credentials in the catalogue. Restart the server after editing the catalogue. [Profile example](../zh-cn/examples.md#通过-mqtt-broker-接入内网客户端)
2. Add the client in the console, select **MQTT Bridge**, and choose the broker profile and authentication mode. With independent authentication, enter the client's credential reference from the catalogue. Shared authentication gives both endpoints the broker topic permissions granted to the shared account.
3. Download the client certificate ZIP and use its `mqtt-topics.txt` to configure the broker ACL. Extract the ZIP on the internal device, restrict access to the private key and password, and run `xtc --config app.yml run` from the extracted directory.
4. Create a native mapping and set the ingress protocol, target protocol, and internal address. You can use a single MQTT client for multiple TCP, UDP, and cross-protocol mappings.

After rotating the Tunnel CA, securely copy `issuer.pem` from the server's active PKI directory to the deployed MQTT client as `tunnel-ca.pem`. Reload or restart the client and keep its device certificate, private key, and data directory.

For Docker Compose, mount the server catalogue and its supporting files read-only and point `TUNNEL_MQTT_PROFILES` at the catalogue inside the server container. Mount the extracted ZIP read-only in the client container and pass its `app.yml` to `xtc` with `--config`. Mount writable directories at `/app/data` and `/app/logs` in the client container. The image runs as UID 10001. [Compose example](../zh-cn/examples.md#通过-mqtt-broker-接入内网客户端)

## Forward a WebSocket path to TCP and UDP targets

Register the domain under **Resources → Domains and Certificates** (资源 → 域名与证书). For WSS, upload a valid certificate or configure DNS-01 issuance. Register the WS or WSS listener port under **Port Resources** (端口资源). Create an entry under **Mappings → Route Tunnels → WebSocket TCP/UDP**, then open its details to add exact URL paths starting with `/` and choose their client, protocol, and target address.

Each path can have up to eight TCP or UDP targets. Every WebSocket message goes to all targets. UDP preserves message boundaries, and TCP receives the payload as a byte stream. Raw replies reach the caller as binary WebSocket messages and may interleave.

## Issue and renew a certificate with DNS-01

In the domain's certificate drawer, open **DNS-01 Auto Renewal**, select Cloudflare, Alibaba Cloud DNS, Tencent Cloud DNSPod, or AWS Route 53, and enter an ACME contact email and credentials with access to the domain's challenge TXT records. Enable the policy and save it. The same tab shows the last result and next scheduled attempt and allows manual scheduling.

Issuance and renewal use the `_acme-challenge` TXT record. After successful validation, new TLS connections use the issued certificate. The server container image includes lego. Native installations enable issuance by configuring the local lego executable. [Server configuration](reference.md#server-configuration)

## Publish an internal application with Web Reverse Proxy

1. In **Resources → Port Resources**, register and enable port `62500` and assign it to your workspace. Allow public access to `62500/TCP`.
2. Under **Resources → Domains and Certificates**, register and assign `app.example.com` and point DNS at the application ingress. Configure its certificate for HTTPS.
3. Create a route under **Mappings → Route Tunnels → Web Reverse Proxy**. Select `62500` from the port pool, choose the domain, and set path `/`. Select the target client, set the internal destination address to `127.0.0.1` and the port to `3000`. Turn on HTTPS, enable the route, and open `https://app.example.com:62500/`.

Multiple web routes can share a port and route by domain and path. HTTP, HTTPS, and standard WebSockets share the TCP listener. To enable HTTP/3, turn on HTTPS first and ensure that `62500/UDP` is available and reachable. Tunnel management uses port `9650`. [Listener reference](reference.md#server-configuration)

## Share a TCP entry point with TCPMUX

1. Under **Resources → Port Resources**, enable port `62510`, assign it to your workspace, and allow access to `62510/TCP` on the gateway.
2. Under **Mappings → Route Tunnels → Business Routes** (穿透映射 → 路由穿透 → 业务路由), create a TCPMUX route and choose port `62510`. Set the CONNECT target name to `ssh.example.com`. Select the client that can reach the internal service, set its destination to `192.168.1.10:22`, and enable the route.
3. Configure an HTTP CONNECT client to request `ssh.example.com:22` through `api.tunnel.example.com:62510`. To reach more services on the same port, add TCPMUX routes with other target names or route usernames.

## Allow access from a specific device

1. Under **Mappings** (穿透映射), create a **Visitor Mapping** (访问者穿透). Set the path to `/internal-web`, choose a TCP ingress, and select private relay (STCP).
2. Set the listener on source client A to `127.0.0.1:13000`. Choose target client B and set the destination to `127.0.0.1:3000` over TCP. Saving reserves the listener on A.
3. Open `http://127.0.0.1:13000/` on A. To allow access from its LAN, use A's LAN address as the listener IP. To add more source clients, open **Details → Access Grants** (详情 → 访问授权).

For private UDP, choose a UDP ingress and private relay (SUDP). TCP and UDP relays can also convert connected traffic to HTTP, HTTPS, WS, or WSS. Use the optional target request headers to forward the source IP and port observed by A. XTCP direct connections use TCP ingress and a TCP target.

## Connect two devices over a virtual network

On Linux or macOS, run the client with permission to create TUN interfaces and routes. Follow the private access steps to create an STCP mapping with path `/site-link` and provider target `127.0.0.1:17080`, then authorize the visitor.

Store the same 64-character hexadecimal key at `plugin-assets/secrets/site.key` under each device's data directory. From **Clients → List** (客户端 → 列表), open each client's **Details → Plugins and Virtual Networking** (详情 → 插件与虚拟网络) and save the corresponding configuration below. For existing extensions, add the example to the `virtual_networks` list. The `role` field applies to the virtual network endpoint. Wait for both clients to acknowledge the configuration, then run `ping 10.27.0.1` on the visitor.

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
