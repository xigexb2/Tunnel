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

## Filter application protocols on a native port

Edit a native mapping with matching TCP or UDP ingress and target transports. Select any combination of the supported application protocols. A match on any selection admits the connection. An empty list disables protocol filtering. The gateway waits for admission before it requests a client work stream or dials a direct target. Cross-protocol adapters and per-request UDP response budgets do not support filtering.

The native TCP deadline runs from accept. It defaults to 10 seconds and accepts integers from 1 to 120. With no protocols selected, the gateway waits for one application byte from the caller. With filters enabled, it must identify a protocol within the same deadline. Fragments never reset the timer. The gateway buffers up to 64 KiB and forwards all bytes in order, including any subsequent messages already received.

For plaintext services that greet the caller first, such as MySQL, SMTP, FTP, POP3, IMAP and VNC, clear the protocol list and enable server-first mode. This opens the target early and can expose the greeting to silent callers. Callers must still send a byte before the deadline.

### Protocol options and API values

The management API uses the `business_protocols` array, `first_data_timeout_secs` and `server_speaks_first`. Reordering the same protocols keeps the current revision and sessions. Adding or removing protocols, changing the timeout or toggling server-first mode closes existing sessions when the change takes effect. Use per-source sessions for UDP.

| Transport | Category | Accepted values |
| --- | --- | --- |
| TCP | Web and encryption | `http` `http2` `websocket` `tls` `https` `mqtts` `dot` |
| TCP | Databases and caches | `redis` `postgresql` `mongodb` `mssql` `memcached` `cassandra` |
| TCP | Messaging and coordination | `mqtt` `amqp` `kafka` `zookeeper` `stomp` `xmpp` |
| TCP | Remote access and proxies | `ssh` `rdp` `smb` `socks4` `socks5` |
| TCP | Industrial | `modbus_tcp` `s7` `iec104` `opcua` `dnp3` |
| TCP | Networking and media | `bgp` `ldap` `rtmp` `rtsp` |
| TCP | HTTP applications | `webdav` `ipp` `http_connect` `doh` `grpc_web` `soap` `upnp` |
| TCP | Development and gateways | `git` `irc` `rsync` `ajp` `fastcgi` `java_rmi` `jdwp` |
| TCP | Databases and middleware | `clickhouse` `oracle_tns` `bolt` `dubbo` `thrift` `hazelcast` `pulsar` `rocketmq` `drda` `nsq` |
| TCP | Peers, private networks and storage | `bittorrent` `bitcoin` `monero` `openvpn_tcp` `pptp` `iscsi` `nfs` |
| TCP | Devices and messaging | `adb` `ethernet_ip` `fins_tcp` `mc_protocol` `smpp` |
| TCP / UDP | Network services and signaling | `dns` `sip` `stun` `turn` `syslog` |
| UDP | Web, security and authentication | `quic` `http3` `wireguard` `dtls` `ikev2` `radius` |
| UDP | Discovery and infrastructure | `ntp` `dhcp` `tftp` `ssdp` `mdns` `llmnr` |
| UDP | Monitoring | `snmp` `ipfix` `netflow` |
| UDP | QUIC applications | `doq` `smb_quic` `mqtt_quic` `libp2p_quic` `moq` `rtp_quic` |
| UDP | Tunnels and mobile networks | `openvpn_udp` `l2tp` `vxlan` `geneve` `gtpu` `gtpc` `pfcp` |
| UDP | Addressing, routing and monitoring | `dhcpv6` `nbns` `nat_pmp` `pcp` `sflow` `rip` `bfd` `hsrp` `ptp` |
| UDP | Industrial and automation | `mqtt_sn` `knx_ip` `fins_udp` `artnet` `sacn` `osc` |
| UDP | Streaming, peers and games | `srt` `udt` `rtp_midi` `bittorrent_dht` `utp` `source_query` `bedrock` |
| UDP | Media and IoT | `rtp` `rtcp` `coap` `bacnet` |

- HTTP accepts HTTP/1.0 and 1.1 request heads and the HTTP/2 cleartext preface. HTTP/2 alone accepts only the cleartext preface. WebSocket checks an HTTP/1.1 upgrade request. MQTT accepts plaintext 3.1, 3.1.1 and 5.0 CONNECT packets.
- HTTPS, MQTTS and DoT require the corresponding ALPN offer in a TLS ClientHello. Some clients omit ALPN. Selecting TLS also admits other valid TLS handshakes. Encrypted application data remains opaque.
- QUIC accepts v1/v2 Initial packets. HTTP/3 alone requires an offer of `h3`. Selecting QUIC as well admits other QUIC applications. Reassembly handles out-of-order handshake fragments per source and local address, with limits of 3 seconds, 16 datagrams, 32 KiB total and 16 KiB per ClientHello. Other UDP filters inspect the first datagram.
- The QUIC application filters match ClientHello ALPN offers. DNS, SMB, MQTT, libp2p and RTP over QUIC use `doq`, `smb`, `mqtt`, `libp2p` and `roq` respectively. MoQ recognizes `moqt`, `moqt-XX` (two digits) and `moq-00` through `moq-02`. Applications carried inside HTTP/3 are only identifiable as HTTP/3.
- WebDAV, DoH, gRPC-Web and SOAP require visible HTTP/1 request heads. Terminate TLS upstream to distinguish these applications on HTTPS. Selecting HTTP permits other HTTP requests too. SRT and UDT handshakes can overlap. A NAT-PMP address query has just two zero bytes. Select only the protocols you need.
- Database, middleware and device filters cover common initial messages such as PostgreSQL startup, Kafka ApiVersions and ADB CNXN. Extensions, encrypted traffic and nonstandard first messages may be rejected. Restrict source addresses for management and debugging services.
- Filters cover common initial handshakes and requests. SSH requires the caller to send its identification line proactively. RTMP and RTP use structural hints. DNS variants can overlap. Filtering cannot hide open ports or authenticate callers. Keep security groups and application authentication in place.

## Scale and reclaim relay connections

This client configuration allows up to three assignable multiplexed connections per relay protocol and compression profile. Restart the client after saving it.

```yaml
relay_pool_size: 3
relay_multiplex: true
relay_pool_idle_ms: 3000
relay_pool_refill_ms: 500
```

QUIC multiplexes natively. Other supported relays use Yamux when enabled. The first work stream opens a connection. A pending stream can trigger one additional connection if all available connections are busy and the cooldown has elapsed. Busy means at least 64 KiB of combined reads and writes in each of four consecutive 125 ms windows and at least 512 KiB in total, or a blocked write or QUIC stream opening for at least 150 ms. Each stream stays on one connection.

When a QUIC connection runs out of stream credit, the request keeps its place in the queue and rechecks available connections and capacity after the cooldown. Waiting and opening a connection share the same dial timeout. If expansion fails, the client tries to reuse an existing connection. The pool waits one cooldown before retrying and doubles that delay after each consecutive failure, up to 30 seconds. A successful connection resets the delay.

An unused connection is reclaimed after three idle seconds. Quiet streams retain their connections. A Yamux connection that reaches its cumulative stream limit stops accepting new streams. While it drains, the total physical connection count per profile is capped at eight.

Unmultiplexed relays dial per stream. The default relay estimates spare capacity only after two consecutive sampling windows with at least two successful acquisitions each. It uses the lower request rate and smoothed dial time, with one background dial at a time. Expiry alone never triggers a refill. Automatic relay selection may still probe endpoints briefly. These settings do not apply to MQTT bridging.

## Use a KCP work relay

The server listens on `0.0.0.0:9654` by default. Allow `9654/UDP` from the client. A client with the control address `tls://api.tunnel.example.com` defaults to `kcp://api.tunnel.example.com`. Keep the mapping's default relay. If you configure another primary relay, choose KCP when editing the mapping. Native work carriers use mutual TLS 1.3 with ML-DSA-87 certificates, `MLKEM1024` key exchange, and the `TLS_AES_256_GCM_SHA384` cipher suite. To use QUIC, add `quic://api.tunnel.example.com` to the provider's `relay_endpoints`, allow `9652/UDP`, restart the provider, and select QUIC in the mapping editor. [Work relay settings](reference.md#client-configuration)

## Forward between different protocols

Create a **Native Tunnel**, select TCP or UDP ingress, and choose an available port from **Port Resources**. Select a target device, internal address, and target protocol. The device resolves internal hostnames.

- TCP to TCP forwards a byte stream. When a TCP ingress sends messages to UDP, HTTP(S), or WS(S), each message has a two-byte unsigned big-endian length followed by up to 65,507 payload bytes. Replies use the same format.
- UDP to TCP keeps a TCP connection for each UDP source until its idle timeout. A later datagram can open a new connection. Returned bytes are split into UDP datagrams.
- HTTP(S) targets accept a path, method, and request format. Options include raw bytes, a URL query field, a URL-encoded form, a JSON field with unpadded Base64URL, and a multipart field. The response body is returned as a message. WS(S) sends each message as a binary WebSocket frame on the configured path.
- HTTPS and WSS targets are verified against their hostname and public trust roots. When a custom target header uses the original source IP or port, those values come from the ingress that receives the external connection or datagram.

## Connect an internal client through an MQTT broker

The server and internal client each connect to the same MQTT 5 broker. The relay’s `security` setting controls their connections to the broker. In all three modes, Tunnel protects control messages, heartbeats, mappings, and application traffic with a separate end-to-end TLS 1.3 session using mutually authenticated PQC device certificates. Bootstrap uses fixed topics. The session topics rotate every hour.

This example uses the default `pqc` mode. For Mosquitto built with OpenSSL, use the broker process's `OPENSSL_CONF` to set `Groups = MLKEM1024`, `Ciphersuites = TLS_AES_256_GCM_SHA384`, and `SignatureAlgorithms = mldsa87`. [OpenSSL configuration in the MQTT smoke test](../../deploy/smoke/mqtt.mjs#L90)

1. Create a relay under **Resources → MQTT Relays**. To import a relay when starting with an empty database, set `mqtt_profiles: mqtt-profiles.yml` in `server.yml` and create the following file beside it. Replace the example addresses and accounts. Write a randomly generated password of at least 20 bytes to each broker credential file.

   ```yaml
   production:
     label: Production MQTT
     owner: admin
     namespace: prod-a
     host: broker.example.com
     security: pqc
     port: 8883
     server_name: tunnel.example.com
     ca_pem: broker-ca.pem
     server:
       username: tunnel-server
       password_file: secrets/mqtt-server
     allow_shared: false
     clients:
       device-a:
         username: tunnel-device-a
         password_file: secrets/mqtt-device-a
   ```

   Set `owner` to the account that owns the relay. Match `host` to the broker certificate SAN and `server_name` to the Tunnel certificate SAN. Resolve `ca_pem` and password paths relative to `mqtt-profiles.yml`. Once the database is initialized, edit the relay under **Resources → MQTT Relays**. In this example, if the broker requires mutual TLS, enter the ML-DSA-87 client certificate chain and matching unencrypted PKCS #8 private key for the relevant credentials.

   For conventional TLS, set `security: tls`. Omit `ca_pem` for a publicly trusted certificate or supply the private CA’s PEM file. For plain MQTT, set `security: plain`, use the broker’s plaintext port (for example `1883`), and remove the broker CA, client certificate, and private key fields. Keep the Tunnel device certificate and Tunnel CA in all three modes. [Relay fields](reference.md#mqtt-file-fields)

2. Add the client in the console, select **MQTT Bridge**, and choose the broker profile and authentication mode. With independent authentication, enter the client's credential reference from the catalogue. Shared authentication gives both endpoints the broker topic permissions granted to the shared account.
3. Download the client certificate ZIP and use its `mqtt-topics.txt` to configure the broker ACL. Extract the ZIP on the internal device and restrict access to the private key and password. Put the matching `client` binary on your `PATH` and run `client --config app.yml run` from the extracted directory. [Get the client binary](setup.md#prepare-binaries-or-images)
4. Create a native mapping and set the ingress protocol, target protocol, and internal address. You can use a single MQTT client for multiple TCP, UDP, and cross-protocol mappings.

After rotating the Tunnel CA, distribute the new public `issuer.pem` from the activated signing material over a trusted channel and replace `tunnel-ca.pem` on the deployed MQTT client. Reload or restart the client and keep its device certificate, private key, and data directory. [Certificate rotation](operations.md#certificate-rotation)

To import MQTT settings on the first Compose startup with an empty database, put the server catalogue, broker CA, and password files in `./mqtt`. Add `./mqtt:/app/mqtt:ro` to the server template and set `TUNNEL_MQTT_PROFILES: /app/mqtt/mqtt-profiles.yml`. Relays created in the console use the base server template.

Extract the deployment ZIP to `./mqtt-client` in the client deployment directory. Set the bind mount ownership and permissions. When the broker uses mutual TLS, also set `mqtt-client/mqtt-client.key` to mode `0600`.

```sh
sudo install -d -m 0700 -o 10001 -g 10001 data
sudo chown -R 10001:10001 ./mqtt-client
sudo chmod 0700 ./mqtt-client
sudo chmod 0600 ./mqtt-client/client.key ./mqtt-client/mqtt-password
```

```yaml
services:
  client:
    image: xigexb/xigexb-tunnelc:latest
    environment:
      TUNNEL_CLIENT_CONFIG: /app/mqtt-client/app.yml
    network_mode: host
    restart: always
    cap_drop:
      - ALL
    security_opt:
      - "no-new-privileges:true"
    volumes:
      - ./mqtt-client:/app/mqtt-client:ro
      - ./data:/app/data
```

Save the file as `docker-compose.yml`. The client uses the image’s default startup command and loads the bundle’s `app.yml` through `TUNNEL_CLIENT_CONFIG`. Run `docker compose up -d client`, then use `docker compose exec -T client /app/xtc status` to confirm the client is online.

## Forward a WebSocket path to TCP and UDP targets

Register the domain under **Resources → Domain Management** (资源 → 域名管理). For WSS terminated by Tunnel, [configure a business certificate](#deploy-business-certificates) for the domain. Create an entry under **Mappings → Route Tunnels → WebSocket to TCP/UDP**. Select WS or WSS and an authorized port from the pool. In the entry details, add exact URL paths starting with `/`, select a client or **Server direct**, enter the target protocol and address, and enable the paths.

Each path can have up to eight TCP or UDP targets. Every WebSocket message goes to all targets. UDP preserves message boundaries, and TCP receives the payload as a byte stream. Raw replies reach the caller as binary WebSocket messages and may interleave.

## Deploy business certificates

For business HTTPS, WSS, or HTTP/3 terminated by Tunnel, create a certificate under **Resources → SSL Certificates**. Enter the name, choose the account, and select **Manual upload** or **Automatic issuance (ACME)**. The type is fixed at creation. Different SNI names on a shared port can use different certificates. Each domain uses only its current valid certificate. [Deploy the ACME component](../../deploy/README.en.md#automatic-business-certificates)

When adding or editing a domain under **Resources → Domain Management**, you may leave the certificate unassigned. Once upload or issuance succeeds, assign a valid certificate from the same account to each domain that needs HTTPS. On save, the server checks the actual certificate for domain coverage. If the association fails, [check name coverage](acme.md#verify-certificate-domains).

### Issue and renew

1. Save a new **Automatic issuance (ACME)** certificate or open **Issuance Settings** for an existing one. On the first tab, enable issuance, enter the ACME contact email, set the renewal lead time (2–60 days, default 10), and choose a validation method. Configure the [default issuer](acme.md#issuers) under **Resources → SSL Certificates → Global Issuance Settings**.

   | Method | Requirements |
   | --- | --- |
   | DNS-01 | Choose a credential from **Resources → DNS credentials** that can create and remove TXT records. Supports specific and wildcard names. |
   | HTTP-01 | For a specific domain like `app.example.com`. Requests to the challenge path on public `80/TCP` must reach Tunnel. No DNS credentials are needed. |

2. On **Issuance domains**, enter 1–100 names in order, primary first. For an existing certificate, use **Coverage query** to check a single name without changing the list.
3. Select **Save**, review the saved settings, then select **Issue now** and confirm. After issuance succeeds, check expiration and scheduled renewal times. The server schedules subsequent renewals automatically.
4. Under **Notifications → Notification Channels → Alert Rules**, configure a domain certificate expiry warning (1–90 days, default 14). This warning operates independently of renewal. With the defaults, the warning window opens 4 days before the renewal window. Set the warning to 7 days to allow time for the scheduled renewal first.

For existing per-domain policies, open **Resources → SSL Certificates → Domain renewal and history**. Choose a domain to view issuance logs, review [automatic retries](acme.md#automatic-retries), or edit the policy. Avoid duplicate orders for the same names.

### Upload and download

Save a new **Manual upload** certificate or select **Upload certificate** on an existing manual certificate. Choose the full PEM chain (up to 48 KiB) and matching unencrypted PEM private key (up to 16 KiB) as separate files, then select **Save**. Public business endpoints accept only [ECDSA P-256, P-384, or RSA](acme.md#key-sources-and-algorithms) site certificates. The leaf certificate’s SAN must include a valid DNS name. Uploads are allowed before assigning domains.

- **CA-issued certificates** must start with the site certificate, followed by its direct issuer and then the remaining intermediates in order. Use `fullchain.pem` when available. A CA-issued leaf alone is rejected. Normally omit the root certificate unless the root issued the leaf directly, in which case include that root.
- **Self-signed site certificates** may be uploaded alone if the certificate is a non-CA leaf with a valid self-signature. For a private CA or self-signed site, visitors must trust the corresponding root or leaf. Uploading a certificate leaves the system trust store unchanged.

Before a manual certificate expires, select **Upload certificate** to replace the certificate and key. The replacement must cover all associated domains. To switch to automatic issuance, create a separate ACME certificate and reassign the domains after successful issuance.

Under **Resources → SSL Certificates**, select **Download certificate** for a certificate with available material. Check its fingerprint and confirm with your current password or authenticator code. The archive uses the issued certificate’s primary domain. For example, `app.example.com.tar.gz` contains the following files.

| File | Purpose |
| --- | --- |
| `app.example.com-full.pem` | Full chain including the site certificate and intermediates. |
| `app.example.com-single.pem` | Site certificate only. |
| `app.example.com.key` | Matching private key. Restrict read access to the key and the archive. |

For a primary name of `*.example.com`, both the archive name and its files start with `wildcard.example.com`. The certificate name is a console label only.

Under **Resources → SSL Certificates → Domain renewal and history**, choose a domain and its current or historical certificate. Select **Download full certificate chain** or **Download private key**. Each domain retains up to 5 historical certificates in addition to the current one. Expired entries remain downloadable while retained. The gateway does not automatically serve historical entries. Each private key download requires the administrator’s current password or authenticator code when two-factor authentication is enabled. Use a trusted HTTPS management endpoint and restrict access to key files. [Certificate management API](management-api.md#business-certificates-and-renewal)

If the internal service holds the site certificate, select HTTPS passthrough under **Business Routes** so the service completes the handshake. Frontend Nginx manages the public HTTPS certificate for the web console. Business certificates leave the Tunnel root CA, device identities, and PQC enrollment on `9650/UDP` unchanged. [Listener reference](reference.md#dynamic-listeners-and-port-sharing)

## Share one port across protocols

Enable and assign port `62500` under **Resources → Port Resources** and allow access to `62500/TCP` on the gateway. Register the names below, assign them to the account, and point the web and WebSocket domains at the gateway. Under **Mappings → Route Tunnels**, create these entries and select port `62500` for each.

| Entry | Request | Target and certificate |
| --- | --- | --- |
| Business Routes · HTTPS passthrough | `https://git.example.com:62500/` | The Git service at `192.168.1.10:443` holds its site certificate. |
| Web Reverse Proxy · HTTPS | `https://app.example.com:62500/` | Forward to `192.168.1.20:3000`. Configure the certificate for `app.example.com` in Tunnel. |
| WebSocket to TCP/UDP · WSS | `wss://app.example.com:62500/device` | Match upgrades on the exact path `/device`, use the application’s certificate, and forward messages to TCP `192.168.1.30:8080`. |
| Business Routes · TCPMUX | Send HTTP CONNECT for `ssh.example.com:22` to the gateway on `62500`. | Forward to `192.168.1.40:22`. |

Once these routes are enabled, Tunnel uses SNI to pass Git connections through and terminate TLS for the application. Disable the Git route and the other three services keep using `62500/TCP`. Tunnel releases the listener only when the last route is disabled or removed.

## Publish an internal application with Web Reverse Proxy

1. In **Resources → Port Resources**, register and enable port `62500` and grant access to the corresponding account or provider if needed. Allow public access to `62500/TCP`.
2. Under **Resources → Domain Management**, register and assign `app.example.com` and point DNS at the application ingress. [Configure a business certificate](#deploy-business-certificates) when Tunnel terminates HTTPS.
3. Open **Mappings → Route Tunnels → Business Routes**, select **New Route**, and choose **Web Reverse Proxy**. Select HTTPS/WSS, port `62500`, domain `app.example.com`, and path prefix `/`.
4. Choose a client that can reach the application, or select [Server direct](reference.md#server-direct) if the gateway can reach it. Set the upstream to `http://127.0.0.1:3000`. Here `127.0.0.1` refers to the host or container making the connection. For an application on another machine, use its reachable address.
5. Save and enable the route, then open `https://app.example.com:62500/`. You can also route `/chat` on the same port to `wss://chat.example.net`. Use Web Reverse Proxy to preserve the WebSocket protocol. Use **WebSocket to TCP/UDP** only when forwarding message payloads to a TCP or UDP service.

Multiple web routes can share a port and route by domain and path. HTTP, HTTPS, and standard WebSockets share the TCP listener. To enable HTTP/3, turn on HTTPS first and ensure that `62500/UDP` is available and reachable. For browser access, use a trusted certificate covering the site’s domain. Tunnel serves its management Web UI over HTTP on `9650/TCP` and device enrollment over PQC HTTP/3 on `9650/UDP`. [Listener reference](reference.md#server-configuration)

## Import and export web routes

Both examples route HTTP requests for `app.example.com:62500` to `http://127.0.0.1:3000`. Choose either format to populate the same route.

```nginx
server {
    listen 62500;
    server_name app.example.com;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
```

The Pingora YAML example uses Tunnel’s `tunnel.routes` extension. Pingora’s `ServerConf` alone describes process settings and does not define application routes.

```yaml
tunnel:
  routes:
    - label: App
      host: app.example.com
      listen: 62500
      path: /
      upstream: http://127.0.0.1:3000
```

1. Expand **Import configuration** in the Web Reverse Proxy editor. Paste text or select a local file up to 256 KiB. The browser parses the configuration locally. Keep private keys out of the input.
2. Select **Parse and preview** and choose one route at a time. Review warnings and unsupported directives by line. Correct any errors and select **Apply to form**. The changes remain in the form until saved.
3. Check the domain, listener port, provider, upstream address, and access permissions. For HTTPS, associate a valid uploaded or issued certificate under **Domain Management**. Save and enable the route when ready.

Select **Export** in the Business Routes list or **Export configuration** in the editor. Choose Nginx `.conf` or Pingora YAML `.yaml`, review the preview, then copy or download the result. Conversion covers supported route fields only. Configure certificates and private keys, client bindings, authentication, security groups, relays, and health checks separately in the destination environment.

Place the exported Nginx snippet in the `http` block. Check that Nginx can reach the upstreams directly and replace the example certificate paths before deployment. Split upstreams that use different protocols or paths into separate groups before exporting to Nginx.

## Share a TCP entry point with TCPMUX

1. Under **Resources → Port Resources**, enable port `62510`, grant access to the corresponding account or provider if needed, and allow access to `62510/TCP` on the gateway.
2. Register and assign `ssh.example.com` under **Domain Management**. Under **Mappings → Route Tunnels → Business Routes** (穿透映射 → 路由穿透 → 业务路由), create a TCPMUX route on `62510`. Select the registered name as the CONNECT target, choose the provider, and set its destination to `192.168.1.10:22`. For a raw SSH target, leave CONNECT forwarding off so the gateway handles the handshake.
3. Enable the route. Configure an HTTP CONNECT client to request `ssh.example.com:22` through `api.tunnel.example.com:62510`. Additional routes can match a different target name or Basic username from `Proxy-Authorization`. The username selects the route. Enable route Basic authentication when you need to verify a password.

## Allow access from a specific device

1. Under **Mappings** (穿透映射), create a **Visitor Mapping** (访问者穿透). Set the path to `/internal-web`, choose a TCP ingress, and select private relay (STCP).
2. Set the listener on source client A to `127.0.0.1:13000`. Choose target client B and set the destination to `127.0.0.1:3000` over TCP. Saving reserves the listener on A.
3. Open `http://127.0.0.1:13000/` on A. To allow access from its LAN, use A's LAN address as the listener IP. To add more source clients, open **Details → Access Grants** (详情 → 访问授权).

For private UDP, choose a UDP ingress and private relay (SUDP). TCP and UDP relays can also convert connected traffic to HTTP, HTTPS, WS, or WSS. Use the optional target request headers to forward the source IP and port observed by A. XTCP direct connections use TCP ingress and a TCP target.

## Prefer a direct XTCP path for private TCP

Create the TCP visitor mapping described above and select XTCP. For the IPv4 example, resolve server `host` to the gateway's IPv4 address and allow `9653/UDP` for probes. If you configure `p2p_probe`, allow that UDP port. The clients probe for a direct path and establish a mutually authenticated PQC QUIC session. They use the gateway relay if direct negotiation fails, if the gateway endpoint is HTTP(S), or if the visitor uses an upstream proxy.

For additional candidates, set `TUNNEL_CLIENT_P2P_STUN_SERVER` on both clients to a comma-separated list of up to four reachable STUN `host:port` addresses. Deployments using the old name `TUNNEL_P2P_STUN_SERVER` remain compatible, but both names cannot be set in one process. Set `TUNNEL_CLIENT_XTCP_PREWARM=1` on the visitor to start negotiating once the grant takes effect. The old `TUNNEL_XTCP_PREWARM` name remains compatible. When NAT changes the source port, XTCP can retry against the gateway-validated IPv4 address and still requires QUIC Retry and exact peer-certificate fingerprint verification. New connections prefer the direct path when it returns. Applications reconnect any TCP connection that already dropped. [Client configuration](reference.md#client-configuration)

## Publish a local directory with the static-file plugin

Put `index.html` in `plugin-assets/files/site` under the provider's data directory. Open **Details → Plugins and Virtual Networking** and add this entry to `plugins`. The `local_path` is relative to `plugin-assets/files`. Once the device applies the configuration, point a native TCP mapping or Web Reverse Proxy route at the provider's `127.0.0.1:18090`.

```json
{
  "plugins": [
    {
      "type": "static_file",
      "listen": "127.0.0.1:18090",
      "local_path": "site",
      "directory_listing": false
    }
  ]
}
```

Plugin listeners must use a nonzero port and may use a concrete unicast address on the current host, `0.0.0.0`, or `[::]`. The client network namespace and operating system determine whether the address can be bound. Multicast and IPv4 broadcast addresses do not support TCP listeners. This example uses `127.0.0.1` to limit exposure. Password, TLS CA, certificate, and private-key paths are relative to `plugin-assets/secrets`. TLS termination plugins use an ML-DSA-87 certificate chain and matching private key. When connecting to an HTTPS upstream, the plugin checks the TLS server name and ML-DSA-87 trust root. The upstream must provide an ML-DSA-87 certificate and enable TLS 1.3 with `MLKEM1024` and `TLS_AES_256_GCM_SHA384`. [Built-in plugin types](features.md#managed-extensions-and-virtual-networking)

The Compose network mode determines the network namespace for the listener. With `network_mode: host`, the container shares the host network namespace, so listeners on `127.0.0.1`, a host address, or a wildcard address behave like listeners from a native host client. Binding `0.0.0.0` or `[::]` can expose the plugin directly on host interfaces. With the default bridge network, the listener belongs to the container namespace. `127.0.0.1` is reachable only inside that container, while `0.0.0.0` and `[::]` bind container interfaces. Host or external access still requires published ports or another container-network path. The mapping target must use an address reachable in that namespace.

## Connect two devices over a virtual network

On Linux or macOS, run the client with permission to create TUN interfaces and routes. Follow the private access steps to create an STCP mapping with path `/site-link` and provider target `127.0.0.1:17080`, then authorize the visitor. A virtual-network provider's `listen` may also use a concrete unicast address on the current host, `0.0.0.0`, or `[::]`. This example uses loopback to limit local exposure. The mapping form can use `127.0.0.1:17081` as its visitor listener. The virtual networking plugin opens the carrier using the mapping path. Choose distinct, unused private addresses of the same family. The system installs a `/32` or `/128` host route to the peer.

Generate one key with `openssl rand -hex 32`. Store it at `plugin-assets/secrets/site.key` under each device's data directory and restrict read access to the client account. From **Clients → List** (客户端 → 列表), open each client's **Details → Plugins and Virtual Networking** (详情 → 插件与虚拟网络) and save the corresponding configuration below. For existing extensions, add the example to the `virtual_networks` list. The `role` field applies to the virtual network endpoint. Wait for both clients to acknowledge the configuration, then run `ping 10.27.0.1` on the visitor.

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
