# 使用示例

[文档首页](README.md) · [English](../en/examples.md)

先启动服务端并注册提供端。私有访问和虚拟网络还需要注册访问端。 [安装与接入](setup.md)

## 通过 TCP 端口访问内网 SSH

1. 在网关的 `server.yml` 设置以下配置并重启。将示例监听地址换成需要接收连接的地址。

   ```yaml
   native_bind: 0.0.0.0
   native_ports: "16022"
   ```

2. 在「穿透映射」创建并启用 TCP 映射。入口选择「原生端口」，外部端口填 `16022`，提供端选运行 SSH 的设备，目标填 `127.0.0.1:22`。
3. 等待映射生效，从允许访问的主机连接网关。用户名使用目标 SSH 服务上的账号。

   ```sh
   ssh -p 16022 user@tunnel.example.com
   ```

UDP 使用同一个原生端口入口。在映射中选择 UDP，并在防火墙放行对应 UDP 端口。

## 用域名发布内网 HTTP

1. 在 `server.yml` 设置 `http_proxy: "0.0.0.0:8080"` 并重启服务端。让业务域名 `app.example.com` 解析到网关。
2. 在「公网域名与路由」登记并分配域名，再添加 HTTP 路由。路径按需设置，提供端选运行 Web 服务的设备，目标填 `127.0.0.1:3000`。
3. 启用路由后，用浏览器访问 `http://app.example.com:8080/`。业务需要 TLS 时，按入口类型配置证书和监听。 [入口与传输](features.md)

## 仅向指定设备开放服务

1. 在「穿透映射」新建设备业务入口，类型选 STCP，路径填 `/internal-web`，目标填提供端的 `127.0.0.1:3000`。
2. 在「访问者」选择映射和访问设备，将网关业务入口填为 `wss://tunnel.example.com:8989`，访问端监听填 `127.0.0.1:13000`，启用「允许访问」。
3. 使用访问设备打开 `http://127.0.0.1:13000/`。私有 UDP 服务使用 SUDP，访问端应用连接本地 UDP 监听。

## 连接两端虚拟网络

在 Linux 或 macOS 上运行具备 TUN 与路由权限的客户端。按上述私有访问步骤创建 STCP 映射，使用路径 `/site-link` 和提供端目标 `127.0.0.1:17080`，并授权访问设备。

将相同的 64 字符十六进制密钥保存到两台设备各自身份目录下的 `plugin-assets/secrets/site.key`。在「设备 → 托管扩展」分别保存以下配置。若设备已有托管扩展，将示例条目加入原有的 `virtual_networks`。等待设备确认后，从访问端执行 `ping 10.27.0.1`。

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
