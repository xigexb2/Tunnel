# 使用示例

[文档首页](README.md) · [English](../en/examples.md)

先启动服务端，添加提供服务和访问服务所需的客户端。 [安装与接入](setup.md)

## 保存常用目标

在「资源 → 常用目标」打开「目的地址」或「服务端口」，保存常用的内网地址与端口。列表按账号保存。填写穿透目标时，可直接选择已保存的项目，也可手动输入。

默认服务端口为 HTTP `80`、HTTPS `443`、MySQL `3306`、PostgreSQL `5432`、Redis `6379`、Kibana `5601`、Elasticsearch `9200`、MinIO API `9000`。

## 通过 TCP 端口访问内网 SSH

1. 在管理台「资源 → 端口资源」创建端口组，将 `16022` 加入该组。

2. 在「资源 → 穿透映射」点击「新建映射」，选择「原生穿透」和 TCP。外部端口选择 `16022`，目标客户端选择运行 SSH 的设备，内网主机填写 `127.0.0.1`，内网端口填写 `22`，然后保存并启用。
3. 等待映射生效，从允许访问的主机连接网关。用户名使用目标 SSH 服务上的账号。

   ```sh
   ssh -p 16022 user@tunnel.example.com
   ```

发布 UDP 服务时，先登记外部端口，再创建 UDP 映射并在防火墙放行对应的 UDP 端口。已用于 TCP 映射的端口号可以同时用于 UDP 映射。

## 使用 KCP 工作中继

服务端默认监听 `0.0.0.0:9654`。放行 `9654/UDP` 后，控制地址为 `tls://api.tunnel.example.com:9651` 的客户端默认使用 `kcp://api.tunnel.example.com:9654`。映射沿用默认中继即可。使用其他主中继时，可在映射编辑页选择 KCP。 [工作中继设置](reference.md#客户端配置)

## 原生跨协议穿透

在「穿透映射」选择「原生穿透」，选 TCP 或 UDP 作为外部协议，从端口资源中选择可用端口，再填写目标客户端、内网主机、端口和目标协议。内网域名由目标客户端解析。

- TCP 转 TCP 按字节流转发。TCP 转 UDP、HTTP(S) 或 WS(S) 时，每条消息在外部 TCP 连接上用 2 字节无符号大端长度开头，随后是原始消息，最大 65507 字节。返回消息使用同样的封装。
- UDP 转 TCP 时，同一外部来源可连续发送多个数据报。目标 TCP 连接在设定时间内没有收到外部数据时关闭，下次数据报重新建立连接。TCP 响应按字节流分段，经 UDP 返回。
- HTTP(S) 目标可设置方法、请求路径和格式。原始正文直接发送字节，查询参数和表单使用指定字段名并对字节作百分号编码，JSON 使用指定字段名及无填充 Base64URL，multipart 将字节放入指定字段。响应正文作为消息返回。

## 通过 MQTT Broker 接入内网客户端

服务端和内网客户端分别连接同一个支持 MQTT 5 的 TLS Broker。内网客户端用 Broker 完成注册、心跳、接收映射和转发业务。服务端与客户端的隧道证书用于建立端到端双向 TLS 1.3。

1. 在隧道服务端的 `server.yml` 设置 `mqtt_profiles: mqtt-profiles.yml`。在同一目录保存以下示例配置，并将账号和地址替换为实际值。

   ```yaml
   production:
     label: "生产 MQTT"
     owner: admin
     namespace: prod-a
     host: broker.example.com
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

   `owner` 是管理空间账号，`server_name` 是隧道服务端证书的主机名，`host` 是 Broker 证书的主机名。Broker 使用系统信任的 CA 时可省略 `ca_pem`。在 Broker 创建账号，将至少 20 字节的随机密码分别写入对应密码文件。Broker CA 和密码路径以 `mqtt-profiles.yml` 所在目录为基准。服务端启动时读取接入配置，修改后需重启服务端。

2. 在管理台添加客户端，接入方式选择「MQTT 桥接」，选择「生产 MQTT」及认证方式。独立认证时填入已配置的凭据引用，例如 `device-a`。两端需要共用账号时，将 `allow_shared` 设为 `true`，创建客户端时选择「共用认证」。共用账号时，两端共享 Broker 为该账号授予的主题权限。
3. 下载客户端证书 ZIP。在 Broker 上按其中的 `mqtt-topics.txt` 给两端账号配置主题 ACL。固定主题用于建立会话。认证后使用会话主题，控制和业务主题每小时轮换。解压到内网设备，限制私钥和口令文件的读取权限，进入解压目录执行 `xtc --config app.yml run`。
4. 新建原生穿透映射。分别填写入口协议和目标协议，选择该客户端及内网目标地址。比如 `8989/TCP` 转发到 `192.168.1.10:22/TCP`。同一客户端可同时启用多条 TCP、UDP 和跨协议映射。

轮换 Tunnel CA 后，将服务端当前签发目录中的公开证书 `issuer.pem` 安全复制到已部署的 MQTT 客户端，替换其 `tunnel-ca.pem`，然后重新加载客户端配置或重启客户端。保留客户端的证书、私钥和数据目录。

用 Docker Compose 部署时，将服务端接入配置、Broker CA 和密码文件放在 `./mqtt`，在现有服务端模板增加只读挂载 `./mqtt:/app/mqtt:ro`，并增加环境变量 `TUNNEL_MQTT_PROFILES: /app/mqtt/mqtt-profiles.yml`。

在客户端侧使用以下独立的 Compose 服务。将证书 ZIP 解压到 `./mqtt-client`，将 `RELEASE_TAG` 换成实际版本。让容器的 UID 10001 读取该目录中的文件，并写入 `./data` 和 `./logs`。

```yaml
services:
  client:
    image: xigexb/xigexb-tunnelc:RELEASE_TAG
    command: ["--config", "/app/mqtt-client/app.yml", "run"]
    network_mode: host
    restart: always
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    volumes:
      - ./mqtt-client:/app/mqtt-client:ro
      - ./data:/app/data
      - ./logs:/app/logs
```

## 用 TCPMUX 共享 TCP 入口

1. 在「资源 → 端口资源」启用 `62510`，将其分配给当前空间，并放行网关的 `62510/TCP`。
2. 在「穿透映射 → 路由穿透 → 业务路由」新建路由，选择 TCPMUX 和端口 `62510`。填写 CONNECT 目标名称 `ssh.example.com`，选择能访问内网服务的客户端，填写目标地址 `192.168.1.10:22`，再启用路由。
3. 让支持 HTTP CONNECT 的访问端经 `api.tunnel.example.com:62510` 请求 `ssh.example.com:22`。要在同一端口接入更多服务，可添加使用其他目标名称或不同路由用户名的 TCPMUX 路由。

## 将 WebSocket 消息转发到 TCP 或 UDP

在「资源 → 域名与证书」登记域名。使用 WSS 时，上传有效业务证书或配置 DNS-01 签发。在端口资源中登记可用的 WS 或 WSS 监听端口。在「穿透映射 → 路由穿透 → WebSocket TCP/UDP」创建入口，打开「详情 → URL 路径」，添加以 `/` 开头的精确路径，选择目标客户端、协议和内网地址。每条路径最多配置八个目标。

到达路径的 WebSocket 消息会投递给其全部目标。TCP 目标收到原始字节流，UDP 目标每条消息收到一个数据报。各目标收到的原始响应会以 WebSocket 二进制消息返回。不同目标的回复可能交错，TCP 回包的分段取决于目标输出及网络读取。

## 通过 DNS-01 签发与续签业务证书

在「资源 → 域名与证书」打开域名详情，进入「自动续签」。选择权威 DNS 服务商，填写 ACME 联系邮箱与有权修改该域名验证 TXT 记录的凭据，启用并保存。可在同一标签页查看最近执行结果及下次计划时间，并手动提交签发请求。

| 服务商 | 凭据 |
| --- | --- |
| Cloudflare | 可读取目标区域并编辑 DNS 记录的 API Token |
| 阿里云 DNS | 授权目标区域 DNS 记录管理的 AccessKey ID 与 AccessKey Secret |
| 腾讯云 DNSPod | 授权目标 DNSPod 域名记录管理的 SecretId 与 SecretKey |
| AWS Route 53 | 授权目标 Hosted Zone DNS 记录管理的 Access Key ID 与 Secret Access Key |

签发和续签仅使用 DNS-01。服务端访问 DNS 服务商与 ACME API，并等待 `_acme-challenge` TXT 记录生效。签发成功后，服务端校验证书并更新业务 TLS，后续连接使用新证书。服务端镜像内置 lego，原生服务端启用时需要配置本机 lego 路径。 [启动配置](reference.md#服务端配置)

手动上传证书会按新证书的到期时间重算下次续签时间。删除当前证书会暂停自动续签，并保留已保存的 DNS 服务商设置。

## 用 Web 反向代理发布内网应用

1. 在「资源 → 端口资源」登记并启用业务端口 `62500`，分配给当前空间。公网客户端需能访问 `62500/TCP`。
2. 在「资源 → 域名与证书」登记并分配 `app.example.com`，将 DNS 指向业务入口。使用 HTTPS 时，为该域名配置证书。
3. 在「穿透映射 → 路由穿透 → Web 反向代理」新建路由。从端口池选择 `62500`，选择域名，路径填 `/`，再选择目标客户端，填写内网目的地址 `127.0.0.1`、端口 `3000`。开启 HTTPS 并启用路由后，访问 `https://app.example.com:62500/`。

多条 Web 路由可共用同一个业务端口，按域名和路径分流。HTTP、HTTPS 和普通 WebSocket 共用 TCP 入口。启用 HTTP/3 需要先开启 HTTPS，还要让同号的 `62500/UDP` 可达并空闲。Tunnel 管理台使用 `9650`。 [入口配置参考](reference.md#服务端配置)

## 仅向指定设备开放服务

1. 在「穿透映射」新建「访问者穿透」。映射路径填 `/internal-web`，入口协议选 TCP，访问方式选「私有中继（STCP）」。
2. 选择来源客户端 A，监听填 `127.0.0.1:13000`。选择能访问服务的目标客户端 B，目的地址填 `127.0.0.1:3000`，目标协议选 TCP。保存时 A 会实际预留监听端口。
3. 在 A 上打开 `http://127.0.0.1:13000/`。要在局域网访问，监听 IP 填 A 的内网地址。可以在映射的「详情 → 访问授权」逐台添加其他来源客户端。

私有 UDP 服务选 UDP 入口和「私有中继（SUDP）」。TCP 和 UDP 中继也可使用原生跨协议穿透的目标协议和请求格式。目标请求头规则可以传递 A 实际收到的来源 IP 和端口。XTCP 直连使用 TCP 入口和 TCP 目标。 [跨协议配置](#原生跨协议穿透)

## 连接两端虚拟网络

在 Linux 或 macOS 上运行具备 TUN 与路由权限的客户端。按上述私有访问步骤创建 STCP 映射，使用路径 `/site-link` 和提供端目标 `127.0.0.1:17080`，并授权访问设备。

将相同的 64 字符十六进制密钥保存到两台设备各自数据目录下的 `plugin-assets/secrets/site.key`。在「客户端 → 列表」打开对应客户端的「详情 → 插件与虚拟网络」并分别保存以下配置。若设备已有托管扩展，将示例条目加入原有的 `virtual_networks`。这里的 `role` 指虚拟网络端点。等待设备确认后，从访问端执行 `ping 10.27.0.1`。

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
