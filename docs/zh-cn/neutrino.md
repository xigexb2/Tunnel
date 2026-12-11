# 接入中微子 Proxy 客户端

[文档首页](README.md) · [English](../en/neutrino.md)

本页使用官方中微子 Proxy 2.0.3 客户端。以管理员身份登录后，在「系统 → 兼容客户端」的「中微子穿透」标签页管理服务端设置。中微子穿透默认关闭。 [中微子 Proxy 2.0.3](https://github.com/dromara/neutrino-proxy/releases/tag/2.0.3)

## 配置 Tunnel

1. 登记一个 Tunnel 提供端，确认其设备和所属账号均已启用，记录设备 ID。在「资源 → 端口资源」登记并启用 `16022`，将其所属端口组授权给该提供端或其账号。对访问者放行 `16022/TCP`。 [安装与上手](setup.md) · [端口池](reference.md#服务端配置)
2. 在「中微子穿透」标签页打开「启用中微子穿透」。在「客户端凭据」中添加一行，填写该客户端的 License Key 和 Tunnel 提供端 ID，再点击「应用修改」。可指定客户端 ID，或留空让官方客户端首次运行时自动生成。同一个 License Key 可配置多行不同的客户端 ID，但必须关联同一个提供端。留空的客户端 ID 会匹配持有该 License Key 的任意 ID。
3. 在「端口映射」中添加映射，填写同一提供端 ID，选择 TCP，将业务端口设为 `16022`。目标主机填 `127.0.0.1`，目标端口填 `22`，然后点击「应用映射」。客户端从自己所在的主机访问目标，本例要求该主机运行 SSH 服务。
4. 将「明文监听地址」设为 `127.0.0.1:9655`，将「TLS 监听地址」设为 `0.0.0.0:9656`。配置证书后，TLS 地址留空也会使用 `0.0.0.0:9656`。对客户端放行 `9656/TCP`。
5. 在「TLS 证书」中点击「生成 TLS 证书」，将客户端实际访问的域名或 IP 填为证书备用名称（SAN）。生成操作会立即保存新的自签证书和私钥。已有证书时，用「添加证书链」和「添加私钥」分别导入配套的 PEM 材料，并在各自编辑框中点击「应用修改」。点击「保存设置」，Tunnel 将设置写入数据库并应用到入口。

同一 License Key 同时允许一个客户端 ID 在线。同一 ID 重新连接时可替换旧控制连接。提供端通过认证且在线时，获授权的映射可接收连接。使用 UDP 时，选择 UDP 并放行对应的业务 UDP 端口。UDP 响应数和超时默认分别为 `1` 和 `5000` 毫秒，任一项为 `0` 时无需 UDP 响应。客户端可用 `neutrino.proxy.client.udp.puppet-port-range` 设置本地 UDP 傀儡端口范围。 [官方客户端配置](https://github.com/dromara/neutrino-proxy/blob/2.0.3/neutrino-proxy-client/src/main/resources/app.yml)

## 导出信任库和客户端配置

1. 点击「下载 JKS 信任库」，设置并记下 JKS 密码。信任库只含公开证书，服务端私钥留在 Tunnel。将信任库保存为 `neutrino-trust.jks`。
2. 打开「客户端配置预览」，选择该客户端已保存的凭据和 TLS 入口。填写客户端实际可达的域名或 IP。若外部端口与监听端口不同，将端口改为外部端口。
3. 点击「复制配置」或「下载 app.yml」。配置包含选中的 License Key 和客户端 ID。限制配置文件的读取权限。将 `app.yml` 和 `neutrino-trust.jks` 放在客户端的工作目录。使用默认配置时，在运行环境中将 `STORE_PASS` 设为下载信任库时设置的密码。也可以在预览中填写同一密码写入 `app.yml`。
4. 从该工作目录启动客户端。官方客户端会读取该目录下的 `app.yml`。 [官方客户端配置](https://github.com/dromara/neutrino-proxy/blob/2.0.3/neutrino-proxy-client/src/main/resources/app.yml)

```sh
java -jar ./neutrino-proxy-client.jar
```

映射生效后，从允许访问网关业务端口的主机连接 SSH，使用目标 SSH 服务的账号。

```sh
ssh -p 16022 user@tunnel.example.com
```

在可信网络使用明文入口时，将「明文监听地址」设为客户端可达的地址，默认端口为 `9655/TCP`。在「客户端配置预览」选择明文入口，下载对应的 `app.yml`。
