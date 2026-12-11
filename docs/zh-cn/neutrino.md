# 接入中微子 Proxy 客户端

[文档首页](README.md) · [English](../en/neutrino.md)

本页使用官方中微子 Proxy 2.0.3 客户端。Tunnel 由 `--neutrino-enabled` 启用中微子入口。默认明文地址为 `0.0.0.0:9655`（TCP）。提供 TLS 证书和私钥后，同时启用 `0.0.0.0:9656`（TCP）。可用 `--neutrino-plain-listen` 和 `--neutrino-tls-listen` 修改对应的监听地址。 [中微子 Proxy 2.0.3](https://github.com/dromara/neutrino-proxy/releases/tag/2.0.3)

## 配置 Tunnel

1. 按常规步骤初始化并启动 Tunnel。在管理台登记一个提供端，确认其设备和所属账号均已启用，记录设备 ID。 [安装与上手](setup.md)
2. 在「资源 → 端口资源」登记并启用 `16022`，将端口组授权给该提供端或其账号。留出 `16022/TCP` 给中微子映射使用。对客户端放行 `9656/TCP`，对访问者放行业务端口 `16022/TCP`。 [端口池](reference.md#服务端配置)
3. 创建凭据文件 `neutrino-auth.csv`。每行包含 `license_key,client_id,provider_id`，按顺序填写客户端凭据、客户端 ID 和第 1 步的 Tunnel 设备 ID。限制文件读取权限。中间字段留空可让官方客户端使用自动生成的 ID，例如 `LICENSE_KEY,,TUNNEL_DEVICE_ID`。同一 license 同时允许一个客户端 ID 在线，同一 ID 重新连接可替换旧控制连接。同一 license 可分行登记多个指定 ID，各行须使用同一个 Tunnel 提供端。
4. 创建 `neutrino-mappings.json`，填入以下映射并替换 `TUNNEL_DEVICE_ID`。`listen_port` 是网关上的业务端口。`target_host` 和 `target_port` 是从中微子客户端所在主机访问的地址和端口，示例要求其本地 `127.0.0.1:22` 运行 SSH 服务。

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

用独立的 PEM 证书链和私钥启动中微子 TLS 入口。示例将明文入口限制在本机，并沿用已有的 `server.yml` 和数据库。

```sh
server --config ./server.yml run \
  --neutrino-enabled \
  --neutrino-plain-listen 127.0.0.1:9655 \
  --neutrino-auth-file ./neutrino-auth.csv \
  --neutrino-mappings-file ./neutrino-mappings.json \
  --neutrino-tls-cert ./neutrino-server.pem \
  --neutrino-tls-key ./neutrino-server.key
```

映射使用 Tunnel 已登记且授权的端口池，绑定指定的业务端口。提供端通过认证且在线时，授权映射可接收连接。使用 UDP 时将 `protocol` 改为 `"udp"` 并放行对应 UDP 业务端口。可设置 `udp_responses` 和 `udp_timeout_ms`，默认分别为 `1` 和 `5000`。将任一项设为 `0` 表示无需 UDP 响应。客户端使用 `neutrino.proxy.client.udp.puppet-port-range` 配置本地 UDP 傀儡端口范围。 [官方客户端配置](https://github.com/dromara/neutrino-proxy/blob/2.0.3/neutrino-proxy-client/src/main/resources/app.yml)

## 配置客户端

在客户端创建专用 JKS 信任库，导入受信渠道获得的中微子入口证书或该入口专用的签发 CA。以下命令交互读取信任库密码。

```sh
keytool -importcert -storetype JKS -alias tunnel-neutrino \
  -file ./neutrino-trust.pem -keystore ./neutrino-trust.jks
```

在环境变量 `LICENSE_KEY` 和 `STORE_PASS` 分别设置客户端凭据和信任库密码。凭据文件指定了客户端 ID 时，将 `CLIENT_ID` 设为相同值。在 JKS 信任库所在目录启动 `neutrino-proxy-client.jar`。

```sh
SERVER_IP=tunnel.example.com SERVER_PORT=9656 SSL_ENABLE=true \
  JKS_PATH="$PWD/neutrino-trust.jks" java -jar ./neutrino-proxy-client.jar
```

映射生效后，从允许访问网关业务端口的主机连接 SSH，使用目标 SSH 服务的账号。

```sh
ssh -p 16022 user@tunnel.example.com
```

在可信网络使用明文入口时，按需修改明文绑定地址，设置 `SSL_ENABLE=false`，并将 `SERVER_PORT` 设为明文端口，默认 `9655`。 [官方客户端配置](https://github.com/dromara/neutrino-proxy/blob/2.0.3/neutrino-proxy-client/src/main/resources/app.yml)
