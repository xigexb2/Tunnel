# 使用示例

[文档首页](README.md) · [English](../en/examples.md)

先启动服务端，添加提供服务和访问服务所需的客户端。 [安装与接入](setup.md)

## 保存常用目标

在「资源 → 常用目标」打开「目的地址」或「服务端口」，保存常用的内网地址与端口。列表按账号保存。填写穿透目标时，可直接选择已保存的目标，也可手动输入。

默认服务端口为 HTTP `80`、HTTPS `443`、MySQL `3306`、PostgreSQL `5432`、Redis `6379`、Kibana `5601`、Elasticsearch `9200`、MinIO API `9000`。

## 通过 TCP 端口访问内网 SSH

1. 在管理台「资源 → 端口资源」创建端口组，将 `16022` 加入该组。

2. 在「资源 → 穿透映射」点击「新建映射」，选择「原生穿透」和 TCP。外部端口选择 `16022`，目标客户端选择运行 SSH 的设备，内网主机填写 `127.0.0.1`，内网端口填写 `22`，然后保存并启用。
3. 等待映射生效，从允许访问的主机连接网关。用户名使用目标 SSH 服务上的账号。

   ```sh
   ssh -p 16022 user@tunnel.example.com
   ```

发布 UDP 服务时，先登记外部端口，再创建 UDP 映射并在防火墙放行对应的 UDP 端口。已用于 TCP 映射的端口号可以同时用于 UDP 映射。

## 在穿透端口筛选业务协议

在「穿透映射」新建或编辑原生映射。入口与目标同为 TCP 或同为 UDP 时，可在「业务协议」勾选多个选项。任一匹配即可放行，留空不筛选。服务端在确认首包后才为该访问请求连接目标或申请客户端工作连接。跨协议转换和按请求限制响应的 UDP 映射不支持筛选。

原生 TCP 首包超时从服务端接受连接起算，默认 10 秒，允许 1 至 120 秒的整数。留空时只等待访问方的第一个业务字节。选了协议时，必须在同一时限内完成识别，收到片段不会重新计时。TCP 最多暂存 64 KiB，放行后按原顺序转发，包括同批到达的后续消息。

MySQL、SMTP、FTP、POP3、IMAP、VNC 等依赖服务端先发问候语的明文服务，请清空协议并开启「允许目标先发数据」。该模式会提前连接目标，静默访问也可能收到问候语，但访问方仍须在首包超时前发送数据。

### 协议选项与 API 值

管理 API 使用 `business_protocols` 数组、`first_data_timeout_secs` 和 `server_speaks_first`。只调整勾选顺序不会创建新版本或断开会话。增删协议、改变首包超时或切换目标先发模式后，新条件生效时会断开原有会话。UDP 请选择「按来源复用会话」。

| 入口 | 分类 | 可填写的值 |
| --- | --- | --- |
| TCP | Web 与加密 | `http` `http2` `websocket` `tls` `https` `mqtts` `dot` |
| TCP | 数据库与缓存 | `redis` `postgresql` `mongodb` `mssql` `memcached` `cassandra` |
| TCP | 消息与协调 | `mqtt` `amqp` `kafka` `zookeeper` `stomp` `xmpp` |
| TCP | 远程访问与代理 | `ssh` `rdp` `smb` `socks4` `socks5` |
| TCP | 工业控制 | `modbus_tcp` `s7` `iec104` `opcua` `dnp3` |
| TCP | 网络与音视频 | `bgp` `ldap` `rtmp` `rtsp` |
| TCP | HTTP 应用 | `webdav` `ipp` `http_connect` `doh` `grpc_web` `soap` `upnp` |
| TCP | 开发与网关 | `git` `irc` `rsync` `ajp` `fastcgi` `java_rmi` `jdwp` |
| TCP | 数据库和中间件 | `clickhouse` `oracle_tns` `bolt` `dubbo` `thrift` `hazelcast` `pulsar` `rocketmq` `drda` `nsq` |
| TCP | 对等连接、专网和存储 | `bittorrent` `bitcoin` `monero` `openvpn_tcp` `pptp` `iscsi` `nfs` |
| TCP | 设备与通信 | `adb` `ethernet_ip` `fins_tcp` `mc_protocol` `smpp` |
| TCP / UDP | 网络与通信 | `dns` `sip` `stun` `turn` `syslog` |
| UDP | Web、安全与认证 | `quic` `http3` `wireguard` `dtls` `ikev2` `radius` |
| UDP | 网络服务与发现 | `ntp` `dhcp` `tftp` `ssdp` `mdns` `llmnr` |
| UDP | 运维与监控 | `snmp` `ipfix` `netflow` |
| UDP | QUIC 应用 | `doq` `smb_quic` `mqtt_quic` `libp2p_quic` `moq` `rtp_quic` |
| UDP | 隧道与移动网络 | `openvpn_udp` `l2tp` `vxlan` `geneve` `gtpu` `gtpc` `pfcp` |
| UDP | 地址、路由与监控 | `dhcpv6` `nbns` `nat_pmp` `pcp` `sflow` `rip` `bfd` `hsrp` `ptp` |
| UDP | 工业与智能控制 | `mqtt_sn` `knx_ip` `fins_udp` `artnet` `sacn` `osc` |
| UDP | 流媒体、对等网络与游戏 | `srt` `udt` `rtp_midi` `bittorrent_dht` `utp` `source_query` `bedrock` |
| UDP | 音视频和物联网 | `rtp` `rtcp` `coap` `bacnet` |

- HTTP 支持 HTTP/1.0、1.1 请求头及 HTTP/2 明文前言。只选 HTTP/2 时仅接受明文前言。WebSocket 检查 HTTP/1.1 升级请求。MQTT 支持明文 3.1、3.1.1、5.0 CONNECT。
- HTTPS、MQTTS 和 DoT 要求 TLS ClientHello 的 ALPN 声明对应协议。部分客户端不会声明 ALPN。选择 TLS 会放行其他合法 TLS 握手，无法判断加密后的应用内容。
- QUIC 接受 v1/v2 Initial。仅选择 HTTP/3 时须声明 `h3`，同时选择 QUIC 会允许其他 QUIC 应用。按来源和本地地址重组乱序握手片段，上限为 3 秒、16 个数据报、32 KiB，ClientHello 上限为 16 KiB。其他 UDP 协议按单个首报文检查。
- QUIC 应用按 ClientHello 中的 ALPN 匹配。DNS、SMB、MQTT、libp2p 和 RTP over QUIC 分别使用 `doq`、`smb`、`mqtt`、`libp2p` 和 `roq`。MoQ 支持 `moqt`、`moqt-XX`（两位数字）及 `moq-00` 至 `moq-02`。使用 HTTP/3 承载的应用只能按 HTTP/3 识别。
- WebDAV、DoH、gRPC-Web、SOAP 等按可见的 HTTP/1 请求头判断。使用 HTTPS 时须先卸载 TLS 才能区分。通用 HTTP 会放行其他 HTTP 请求。SRT 和 UDT 的部分握手相同，NAT-PMP 的地址查询仅两个零字节。仅勾选实际需要的协议。
- 数据库、中间件和设备协议覆盖常用初始消息，例如 PostgreSQL 启动请求、Kafka ApiVersions、ADB CNXN。部分扩展、加密或非标准首帧可能被拒绝。请限制管理与调试服务的来源地址。
- 首包筛选仅覆盖常见握手或请求。SSH 要求访问方主动发版本行，RTMP、RTP 等依据结构判断，DNS 家族的报文可能重合。协议匹配无法隐藏端口或验证身份，仍需配置安全组和业务认证。

## 按负载增加并回收数据连接

以下客户端配置允许每个中继协议与压缩组合按需使用最多 3 条可分配的复用连接。保存后重启客户端。

```yaml
relay_pool_size: 3
relay_multiplex: true
relay_pool_idle_ms: 3000
relay_pool_refill_ms: 500
```

QUIC 原生复用，其他支持复用的中继启用 Yamux。首个业务到来才建立数据连接。只有新业务等待分配、当前可用连接全部繁忙且冷却结束时，才尝试增加一条连接。繁忙指连续四个 125 毫秒窗口内每个窗口双向合计至少 64 KiB、四个窗口总计至少 512 KiB，或持续写阻塞、QUIC 开流等待达到 150 毫秒。单流不拆分或迁移。

QUIC 流额度用尽时，请求保留原有排队位置，并在冷却结束后重新检查可用连接和扩容条件。等待和扩容共用本次拨号超时。扩容失败时优先复用现有连接，连续失败时同一连接池按冷却时间逐次加倍退避，最长 30 秒，成功后重置。

最后一条业务流释放后，连接连续空闲 3 秒即回收。仍有业务流的连接不会因暂时无流量而被池回收。Yamux 达到累计流数上限后停止分配，旧连接等待已交付的流结束，排空期间每个组合的物理连接总数最多 8 条。

未复用的默认中继按业务独立建立连接。只有连续两个采样窗口各至少两次成功取用时，才根据较低请求速率与平滑拨号时间估算备用数量。后台同时最多拨一条，空闲过期后不会自动补满。自动选路仍可能短暂探测中继。此配置不适用于 MQTT 桥接。

## 使用 KCP 工作中继

服务端默认监听 `0.0.0.0:9654`。放行 `9654/UDP` 后，控制地址为 `tls://api.tunnel.example.com` 的客户端默认使用 `kcp://api.tunnel.example.com`。映射沿用默认中继即可。使用其他主中继时，可在映射编辑页选择 KCP。原生工作中继使用双向 TLS 1.3、ML-DSA-87 证书、`MLKEM1024` 密钥交换和 `TLS_AES_256_GCM_SHA384` 套件，证书信任沿用设备部署配置。选择 QUIC 中继时，将 `quic://api.tunnel.example.com` 加入提供端 `relay_endpoints`，放行 `9652/UDP`，重启提供端后在映射编辑页选择 QUIC。 [工作中继设置](reference.md#客户端配置)

## 原生跨协议穿透

在「穿透映射」选择「原生穿透」，选 TCP 或 UDP 作为外部协议，从端口资源中选择可用端口，再填写目标客户端、内网主机、端口和目标协议。内网域名由目标客户端解析。

- TCP 转 TCP 按字节流转发。TCP 转 UDP、HTTP(S) 或 WS(S) 时，每条消息在外部 TCP 连接上用 2 字节无符号大端长度开头，随后是原始消息，最大 65507 字节。返回消息使用同样的封装。
- UDP 转 TCP 时，同一外部来源可连续发送多个数据报。目标 TCP 连接在设定时间内没有收到外部数据时关闭，下次数据报重新建立连接。TCP 响应按字节流分段，经 UDP 返回。
- HTTP(S) 目标可设置方法、请求路径和格式。原始正文直接发送字节，查询参数和表单使用指定字段名并对字节作百分号编码，JSON 使用指定字段名及无填充 Base64URL，multipart 将字节放入指定字段。响应正文作为消息返回。
- WS(S) 以配置的路径建立 WebSocket 连接，每条入口消息作为一条二进制消息发送。HTTPS 与 WSS 目标使用目标主机名和公共根证书库做服务端 TLS 校验。设置 `X-Real-IP` 或 `X-Real-Port` 为原始来源时，所用地址由接收外部流量的入口采集。

## 通过 MQTT Broker 接入内网客户端

服务端和内网客户端分别连接同一个 MQTT 5 Broker。中继的 `security` 只控制两端到 Broker 的连接。三种模式下，Tunnel 的控制、心跳、映射和业务数据都经过独立的端到端双向 PQC TLS 1.3 会话，使用 Tunnel 设备证书认证。

以下示例使用默认的 `pqc` 模式。OpenSSL 版 Mosquitto 可通过 Broker 进程的 `OPENSSL_CONF` 指定 `Groups = MLKEM1024`、`Ciphersuites = TLS_AES_256_GCM_SHA384` 和 `SignatureAlgorithms = mldsa87`。 [MQTT 验收中的 OpenSSL 配置](../../deploy/smoke/mqtt.mjs#L90)

1. 在「资源 → 中继 MQTT」创建中继。若要在空库首次启动时导入中继，也可以在服务端的 `server.yml` 设置 `mqtt_profiles: mqtt-profiles.yml`，在同一目录保存以下示例配置，并将账号和地址替换为实际值。

   ```yaml
   production:
     label: "生产 MQTT"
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

   `owner` 是中继所属的管理账号，`server_name` 匹配 Tunnel 服务端证书的 SAN，`host` 匹配 Broker 证书的 SAN。`ca_pem` 指向 ML-DSA-87 Broker CA 的 PEM 文件。在 Broker 创建账号，将至少 20 字节的随机密码分别写入对应密码文件。Broker CA 和密码路径以 `mqtt-profiles.yml` 所在目录为基准。数据库初始化后，请在「资源 → 中继 MQTT」修改中继。在本例中，如果 Broker 要求双向 TLS，为对应凭据填写 ML-DSA-87 客户端证书链和匹配的未加密 PKCS #8 私钥。

   如使用常规 TLS，将 `security` 改为 `tls`。公信证书可省略 `ca_pem`，私有 CA 则填写对应的 PEM 文件。明文 MQTT 使用 `security: plain`，端口改为 Broker 的明文端口（例如 `1883`），移除 Broker CA、客户端证书和私钥字段。三种模式都保留 Tunnel 设备证书和 Tunnel CA。[中继字段](reference.md#mqtt-文件字段)

2. 在管理台添加客户端，接入方式选择「MQTT 桥接」，选择「生产 MQTT」及认证方式。独立认证时填入已配置的凭据引用，例如 `device-a`。两端需要共用账号时，将 `allow_shared` 设为 `true`，创建客户端时选择「共用认证」。共用账号时，两端共享 Broker 为该账号授予的主题权限。
3. 下载客户端证书 ZIP。在 Broker 上按其中的 `mqtt-topics.txt` 给两端账号配置主题 ACL。固定主题用于建立会话。认证后使用会话主题，控制和业务主题每小时轮换。解压到内网设备，限制私钥和口令文件的读取权限。将同一版本的 `client` 放入 `PATH`，在解压目录执行 `client --config app.yml run`。 [获取客户端](setup.md#准备安装包或镜像)
4. 新建原生穿透映射。分别填写入口协议和目标协议，选择该客户端及内网目标地址。比如 `8989/TCP` 转发到 `192.168.1.10:22/TCP`。同一客户端可同时启用多条 TCP、UDP 和跨协议映射。

轮换 Tunnel CA 后，从已启用的签发链材料获取新公开证书 `issuer.pem`，通过可信渠道分发给已部署的 MQTT 客户端，替换其 `tunnel-ca.pem`，然后重新加载客户端配置或重启客户端。保留客户端的证书、私钥和数据目录。 [证书轮换](operations.md#证书轮换)

用 Docker Compose 在空库首次导入 MQTT 配置时，将接入配置、Broker CA 和密码文件放在服务端部署目录的 `./mqtt`。在服务端模板增加 `./mqtt:/app/mqtt:ro` 和 `TUNNEL_MQTT_PROFILES: /app/mqtt/mqtt-profiles.yml`。通过管理台配置中继时，可直接使用原服务端模板。

将证书 ZIP 解压到客户端部署目录的 `./mqtt-client`，设置挂载目录的所有权和权限。启用了 Broker 双向 TLS 时，另将 `mqtt-client/mqtt-client.key` 的权限设为 `0600`。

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

保存为 `docker-compose.yml`。`TUNNEL_CLIENT_CONFIG` 指向部署包中的 `app.yml`，客户端沿用镜像的启动命令。运行 `docker compose up -d client`，再用 `docker compose exec -T client /app/xtc status` 确认客户端上线。

## 用 TCPMUX 共享 TCP 入口

1. 在「资源 → 端口资源」启用 `62510`，按需授权给账号或提供端，并放行网关的 `62510/TCP`。
2. 在「域名管理」登记并分配 `ssh.example.com`。在「穿透映射 → 路由穿透 → 业务路由」新建路由，选择 TCPMUX 和端口 `62510`。选中该 CONNECT 目标名称，选择能访问内网服务的客户端，填写目标地址 `192.168.1.10:22`，再启用路由。目标是 SSH 服务时，保持「向目标转发 CONNECT 握手」关闭，由网关完成 CONNECT 握手。
3. 让支持 HTTP CONNECT 的访问端经 `api.tunnel.example.com:62510` 请求 `ssh.example.com:22`。要在同一端口接入更多服务，可按目标名称或 `Proxy-Authorization` 的 Basic 用户名分流。用户名匹配用于选路，需要鉴权时另外启用路由 Basic 认证。

## 将 WebSocket 消息转发到 TCP 或 UDP

在「资源 → 域名管理」登记域名。使用 Tunnel 的 WSS 监听时，为域名[配置业务证书](#部署业务证书)。在「穿透映射 → 路由穿透 → WebSocket 转 TCP/UDP」创建入口，选择 WS 或 WSS 和端口池中已授权的端口。打开「详情 → URL 路径」，添加以 `/` 开头的精确路径，选择客户端或「服务器直连」，填写目标协议和地址，再启用路径。每条路径最多配置八个目标。

到达路径的 WebSocket 消息会投递给其全部目标。TCP 目标收到原始字节流，UDP 目标每条消息收到一个数据报。各目标收到的原始响应会以 WebSocket 二进制消息返回。不同目标的回复可能交错，TCP 回包的分段取决于目标输出及网络读取。

## 部署业务证书

由 Tunnel 终止业务 HTTPS、WSS 或 HTTP/3 时，管理员在「资源 → SSL证书」新建证书，填写名称和使用账号，选择「手动上传」或「自动签发（ACME）」。创建后类型不可更改。同一个端口可按 SNI 为不同域名使用不同证书。每个域名只使用当前有效的一套证书。[部署 ACME 组件](../../deploy/README.md#业务证书自动签发)

在「资源 → 域名管理」新增或编辑域名时，可以留空「关联证书」。上传或签发成功后，为需要 HTTPS 的域名选择同一账号下的有效证书。保存时，服务端检查实际证书能否覆盖该域名。若无法关联，先用[覆盖查询](acme.md#校验证书域名)核对域名。

### 申请和续签

1. 选择「自动签发（ACME）」并保存，或点击已有自动签发证书的「签发配置」。在「签发设置」启用签发，填写 ACME 联系邮箱，设置「提前续签天数」（2–60 天，默认 10 天），再选择验证方式。可在「资源 → SSL证书 → 全局签发设置」配置[默认签发机构](acme.md#签发机构)。

   | 方式 | 适用条件 |
   | --- | --- |
   | DNS-01 | 从「资源 → DNS 凭据」选择可写入和清理 TXT 记录的凭据。适用于普通域名及 `*.example.com` 等通配域名。 |
   | HTTP-01 | 适用于 `app.example.com` 等明确的域名。确保公网 `80/TCP` 上该域名的验证路径能到达 Tunnel，无需 DNS 凭据。 |

2. 在「签发域名」按顺序添加 1–100 个域名，首项为主域名。已有证书时，可在「覆盖查询」单独查询域名，不影响签发清单。
3. 点击「保存」，核对已保存的配置后点击「立即签发」并确认。等状态变为「签发成功」后，核对证书有效期和续签时间。服务端会自动安排后续续签。
4. 在「通知 → 通知渠道 → 告警规则」选择「业务域名证书即将到期」，配置提醒时间（1–90 天，默认 14 天）。提醒和自动续签独立。例如按默认值，提醒时间比计划续签窗口早 4 天。若希望只在预计续签后仍未换证时提醒，可将告警阈值设为 7 天。

已有域名的独立续签策略在「资源 → SSL证书 → 域名续签与历史」中管理。选择域名后可查看签发日志、处理[自动重试](acme.md#自动重试)或调整策略。避免为同一组域名重复下单。

### 上传和下载

选择「手动上传」并保存，或在已有手动证书旁点击「上传证书」。分别选择完整 PEM 证书链（最多 48 KiB）和匹配的未加密 PEM 私钥（最多 16 KiB），点击「保存」。公网业务入口仅接受 [ECDSA P-256、P-384 或 RSA](acme.md#私钥来源和算法) 站点证书，叶证书的 SAN 须包含可用的 DNS 名称。尚未关联域名时也可上传。

- **CA 签发的证书**按站点证书、直接签发它的中间 CA、其余中间 CA 的顺序排列。通常使用 `fullchain.pem`，只上传站点证书会被拒绝。通常无需附加根证书。如果根 CA 直接签发站点证书，则须附上该根证书。
- **自签名站点证书**可单独上传一张，须为非 CA 证书且自签名校验通过。使用私有 CA 或自签名时，访问端须自行信任相应根证书或站点证书。上传不会修改系统信任库。

手动证书到期前，点击「上传证书」替换证书和私钥。新证书须覆盖所有已关联域名。要改用自动签发，请另建 ACME 证书，确认签发成功后再更换关联。

在「资源 → SSL证书」找到有可下载材料的证书，点击「下载证书」，核对指纹，用当前密码或双因素动态码确认。下载包以已签发的主域名命名。例如 `app.example.com.tar.gz` 包含以下文件。

| 文件 | 用途 |
| --- | --- |
| `app.example.com-full.pem` | 完整证书链，包含站点证书和中间证书。 |
| `app.example.com-single.pem` | 单张站点证书。 |
| `app.example.com.key` | 对应私钥。限制文件和压缩包的读取权限。 |

主域名为 `*.example.com` 时，压缩包名和包内文件名均以 `wildcard.example.com` 开头。证书名称只是管理台标签。

在「资源 → SSL证书 → 域名续签与历史」选择域名后，可在当前证书或历史记录中分别选择「下载完整证书链」和「下载私钥」。每个域名最多保留最近 5 份历史证书，另有 1 份当前证书。已过期的留存记录仍可下载。历史记录不会自动用于新连接。每次下载私钥均需管理员用当前密码或已启用的双因素动态码复验。请使用可信的 HTTPS 管理入口，并限制私钥文件的访问权限。[证书管理 API](management-api.md#业务证书与续签)

若内网服务已有站点证书，可在「业务路由」选择 HTTPS 透传，由内网服务完成握手。公网管理 Web 的证书由前置 Nginx 管理。业务证书不影响 Tunnel 根 CA、设备身份和 `9650/UDP` 上的 PQC 领证流程。[业务监听说明](reference.md#动态监听与端口复用)

## 在同一端口接入多种协议

在「资源 → 端口资源」启用并授权 `62500`，放行网关的 `62500/TCP`。登记下表的域名并分配给账号，将 Web 和 WebSocket 域名解析到网关。在「穿透映射 → 路由穿透」分别创建下列业务，监听端口都选 `62500`。

| 入口 | 访问方式 | 目标与证书 |
| --- | --- | --- |
| 业务路由 · HTTPS 透传 | `https://git.example.com:62500/` | `192.168.1.10:443` 持有 Git 站点证书 |
| Web 反向代理 · HTTPS | `https://app.example.com:62500/` | 转到 `192.168.1.20:3000`，在 Tunnel 为 `app.example.com` 配置证书 |
| WebSocket 转 TCP/UDP · WSS | `wss://app.example.com:62500/device` | 匹配升级请求的精确路径 `/device`，沿用应用域名证书，将消息转到 TCP `192.168.1.30:8080` |
| 业务路由 · TCPMUX | 经网关 `62500` 发送 HTTP CONNECT 请求，目标为 `ssh.example.com:22` | 转到 `192.168.1.40:22` |

启用路由后，网关按 SNI 区分 Git 站点的透传连接与应用的 TLS 终止连接。禁用 Git 站点的路由，其他三项仍可使用 `62500/TCP`。只有最后一条路由停用或删除后，网关才会释放该监听。

## 用 Web 反向代理发布内网应用

1. 在「资源 → 端口资源」登记并启用业务端口 `62500`，按需授权给账号或提供端。公网客户端需能访问 `62500/TCP`。
2. 在「资源 → 域名管理」登记并分配 `app.example.com`，将 DNS 指向业务入口。由 Tunnel 终止 HTTPS 时，为该域名[配置业务证书](#部署业务证书)。
3. 打开「穿透映射 → 路由穿透 → 业务路由」，点击「新建路由」，选择「Web 反向代理」。入口选 HTTPS/WSS、端口 `62500`、域名 `app.example.com`，路径前缀填 `/`。
4. 选择能访问应用的客户端，或在网关能直接访问应用时选[服务器直连](reference.md#服务器直连)。回源地址填 `http://127.0.0.1:3000`。`127.0.0.1` 指发起连接的主机或容器，应用在另一台主机时请改用它的可达地址。
5. 保存并启用路由，访问 `https://app.example.com:62500/`。同一个端口还可以为 `/chat` 新建路由，回源到 `wss://chat.example.net`。代理现有 WebSocket 服务时保留 WebSocket 协议，只有将消息内容转发到 TCP 或 UDP 服务时才使用「WebSocket 转 TCP/UDP」。

多条 Web 路由可共用同一个业务端口，按域名和路径分流。HTTP、HTTPS 和普通 WebSocket 共用 TCP 入口。启用 HTTP/3 需要先开启 HTTPS，还要让同号的 `62500/UDP` 可达并空闲。浏览器访问时，选择受信任且覆盖站点域名的业务证书。Tunnel 管理 Web 使用 `9650/TCP` HTTP，设备领证使用 `9650/UDP` PQC HTTP/3。 [入口配置参考](reference.md#服务端配置)

## 导入和导出 Web 路由

以下两份配置都将 `app.example.com:62500` 的 HTTP 请求转到 `http://127.0.0.1:3000`。任选一种格式试填同一条路由。

```nginx
server {
    listen 62500;
    server_name app.example.com;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
```

Pingora YAML 示例使用 Tunnel 的 `tunnel.routes` 扩展。单独的 Pingora `ServerConf` 只包含进程设置，无法推断业务路由。

```yaml
tunnel:
  routes:
    - label: App
      host: app.example.com
      listen: 62500
      path: /
      upstream: http://127.0.0.1:3000
```

1. 打开「Web 反向代理」编辑表单，展开「导入配置」。粘贴文本或选择本地文件，最大 256 KiB。管理台在浏览器中解析，请勿粘贴私钥。
2. 点击「解析并预览」，每次选择一条路由。按行核对警告和未支持的配置，修正错误后点击「应用到表单」。此时只更新表单。
3. 检查域名、监听端口、提供端、回源地址和访问权限。若启用 HTTPS，在「域名管理」关联已上传或签发的有效证书。确认后再保存并启用。

在业务路由列表点击「导出」，或在编辑器点击「导出配置」，选择 Nginx `.conf` 或 Pingora YAML `.yaml`，核对预览后复制或下载。转换仅覆盖支持的路由字段。证书与私钥、客户端绑定、认证、安全组、中继和健康检查需在目标环境另行配置。

导出的 Nginx 片段放在 `http` 块中。部署前确认 Nginx 能直接访问上游，替换示例证书路径。同一 Nginx 上游组须使用相同的回源协议和路径，协议或路径不同的成员请拆分后导出。

## 仅向指定设备开放服务

1. 在「穿透映射」新建「访问者穿透」。映射路径填 `/internal-web`，入口协议选 TCP，访问方式选「私有中继（STCP）」。
2. 选择来源客户端 A，监听填 `127.0.0.1:13000`。选择能访问服务的目标客户端 B，目的地址填 `127.0.0.1:3000`，目标协议选 TCP。保存时 A 会实际预留监听端口。
3. 在 A 上打开 `http://127.0.0.1:13000/`。要在局域网访问，监听 IP 填 A 的内网地址。可以在映射的「详情 → 访问授权」逐台添加其他来源客户端。

私有 UDP 服务选 UDP 入口和「私有中继（SUDP）」。TCP 和 UDP 中继也可使用原生跨协议穿透的目标协议和请求格式。目标请求头规则可以传递 A 实际收到的来源 IP 和端口。XTCP 直连使用 TCP 入口和 TCP 目标。 [跨协议配置](#原生跨协议穿透)

## 让私有 TCP 优先走 XTCP 直连

按上一节创建 TCP 到 TCP 的访问者映射，访问方式选择「优先直连（XTCP）」。以 IPv4 部署为例，服务端 `host` 解析到网关 IPv4，放行 `9653/UDP` 探测。若另设 `p2p_probe`，放行所设的 UDP 端口。两端打洞后用 PQC 证书建立 QUIC 双向认证，直连失败时业务走网关中继。路由使用 HTTP(S) 网关地址或访问端使用上游代理时走中继。

如需辅助候选，在两端客户端设置 `TUNNEL_CLIENT_P2P_STUN_SERVER`，填写最多四个用逗号分隔的可达 STUN `主机:端口`。旧部署仍兼容 `TUNNEL_P2P_STUN_SERVER`，同一进程不能同时设置两种名称。访问端设置 `TUNNEL_CLIENT_XTCP_PREWARM=1` 可在授权生效后提前协商，旧部署仍兼容 `TUNNEL_XTCP_PREWARM`。NAT 改变源端口时，仅对网关已验证的 IPv4 地址尝试重新匹配，QUIC Retry 和对端证书指纹检查仍适用。由中继恢复到直连后，新连接优先使用直连，已断开的连接由应用重建。 [客户端配置](reference.md#客户端配置)

## 通过静态文件插件发布本地目录

在提供端数据目录的 `plugin-assets/files/site` 放入 `index.html`。打开客户端的「详情 → 插件与虚拟网络」，将以下条目加入 `plugins`。`local_path` 相对于 `plugin-assets/files`。等待配置生效后，将原生 TCP 映射或 Web 反向代理的提供端目标设为 `127.0.0.1:18090`。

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

插件监听地址必须使用非零端口，可填写当前主机的具体单播地址、`0.0.0.0` 或 `[::]`。实际绑定由客户端所在的网络命名空间和操作系统决定，多播与 IPv4 广播地址不支持 TCP 监听。示例使用 `127.0.0.1` 以限制暴露范围。口令、TLS CA、证书和私钥通过相对于 `plugin-assets/secrets` 的文件名读取。TLS 终止插件使用 ML-DSA-87 证书链及匹配私钥。连接 HTTPS 上游时，插件校验 TLS 服务名和 ML-DSA-87 信任根，上游须提供 ML-DSA-87 证书并启用 TLS 1.3、`MLKEM1024` 和 `TLS_AES_256_GCM_SHA384`。 [内置插件类型](features.md#托管扩展和虚拟网络)

Compose 的网络模式决定监听地址属于哪个网络命名空间。`network_mode: host` 与宿主机共享网络命名空间，插件监听 `127.0.0.1`、宿主机具体地址或通配地址时，效果接近宿主机原生客户端。监听 `0.0.0.0` 或 `[::]` 可能直接暴露到宿主机接口。默认 bridge 网络下，监听地址属于容器网络命名空间，`127.0.0.1` 只对容器内部可达，`0.0.0.0` 或 `[::]` 只绑定容器接口，从宿主机或外部访问仍需发布端口或通过其他容器网络访问。映射目标应填写该网络命名空间内可达的地址。

## 连接两端虚拟网络

在 Linux 或 macOS 上运行具备 TUN 与路由权限的客户端。按上述私有访问步骤创建 STCP 映射，使用路径 `/site-link` 和提供端目标 `127.0.0.1:17080`，并授权访问设备。虚拟网络提供端的 `listen` 同样可以填写当前主机的具体单播地址、`0.0.0.0` 或 `[::]`，本例使用回环地址以限制本机暴露。映射表单可用 `127.0.0.1:17081` 作为访问端监听，虚拟网络插件凭映射路径建立承载。两端填写不同且未占用的同族私有地址，系统只为对端安装 `/32` 或 `/128` 主机路由。

使用 `openssl rand -hex 32` 生成同一份密钥，分别保存到两台设备数据目录下的 `plugin-assets/secrets/site.key`，限制为运行客户端的账号读取。在「客户端 → 列表」打开对应客户端的「详情 → 插件与虚拟网络」并分别保存以下配置。若设备已有托管扩展，将示例条目加入原有的 `virtual_networks`。这里的 `role` 指虚拟网络端点。等待设备确认后，从访问端执行 `ping 10.27.0.1`。

提供端配置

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

访问端配置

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
