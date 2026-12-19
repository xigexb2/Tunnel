# 接入中微子 Proxy 客户端

[文档首页](README.md) · [English](../en/neutrino.md)

本页使用官方中微子 Proxy 2.0.3。每个客户端实例使用自己的 Tunnel 客户端 ID 和密钥登录。该协议的所有 TLS 客户端通过系统维护的 JKS 信任中微子入口。 [中微子 Proxy 2.0.3](https://github.com/dromara/neutrino-proxy/releases/tag/2.0.3)

## 开启协议并添加实例

1. 管理员在「系统 → 兼容客户端 → 中微子穿透」开启协议。为网关生成证书，SAN 填客户端实际访问的域名或 IP。也可上传已有的服务端 PEM 证书链及其匹配的私钥。保存配置。
2. 在「客户端 → 列表」添加中微子穿透客户端，填写名称。在该实例详情中预览部署配置。`app.yml` 中的 `client-id` 默认是本实例的 Tunnel 客户端 ID，`license-key` 是本实例的客户端密钥。改显示名称不会改变这两个值。
3. 在「资源 → 端口资源」登记并启用业务端口，例如 `16022/TCP`，并将端口组授权给本实例或其账号。在客户端详情中添加中微子映射，选择 TCP，业务端口填 `16022`，目标主机和端口填 `127.0.0.1:22`。详情页使用当前客户端作为提供端。示例要求客户端所在机器上运行 SSH 服务。 [端口池](reference.md#服务端配置)
4. 放行客户端到网关共享 TCP 控制端口的连接，默认 `9651/TCP`。访问者使用映射指定的业务端口，本例为 `16022/TCP`。对外端口经 NAT 或 Docker 转发时，配置中的服务端地址、端口填写客户端实际能访问的值。

## 导出信任库和客户端配置

在客户端详情的「配置与证书」预览、复制或下载 `app.yml`。选择 TLS 时，将 `app.yml` 和 `neutrino-trust.jks` 下载到同一工作目录，也可以解压该客户端的部署包。导出 JKS 时设置密码，启动官方程序前，将环境变量 `STORE_PASS` 设为同一密码。JKS 含该协议网关的公开证书。客户端密钥用于登录，JKS 密码用于打开信任库。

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

在上述文件的目录执行客户端 JAR。示例假设已将发行包中的 JAR 命名为 `neutrino-proxy-client.jar`。 [官方客户端配置](https://github.com/dromara/neutrino-proxy/blob/2.0.3/neutrino-proxy-client/src/main/resources/app.yml)

```sh
java -jar ./neutrino-proxy-client.jar
```

在管理台确认该实例在线后，从能访问网关业务端口的主机连接映射，并使用目标机器的 SSH 账号验证。

```sh
ssh -p 16022 user@tunnel.example.com
```

## 明文、UDP 业务与旧版部署

- 在可信网络中需要明文接入时，管理员显式启用共享明文接入，再导出该实例的明文配置。明文部署只需 `app.yml`。发布共享明文入口前，核对其实际绑定地址和防火墙范围，特别是原先只绑定回环地址的部署。
- UDP 映射继续通过客户端与网关之间的 TCP 或 TCP/TLS 工作连接传送数据报，对访问者放行映射的业务 UDP 端口。UDP 响应数和超时默认分别为 `1` 和 `5000` 毫秒，任一值为零或负数时仅向目标投递数据报。客户端可通过 `neutrino.proxy.client.udp.puppet-port-range` 设置本地 UDP 傀儡端口范围。
- [正式版 v0.0.1-v0.0.5 单向升级](setup.md#从正式版-v001-v005-升级)后，已有中微子设备继续使用原入口、License Key、客户端 ID 匹配规则和现有映射。切换前逐个核对身份，使用新配置启动客户端并从访问者侧验证映射。全部客户端切换后再关闭独立入口。
