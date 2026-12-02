# 常见问题

[文档首页](README.md) · [English](../en/faq.md)

## 为什么远程打不开管理台？

管理台默认在服务端的 `127.0.0.1:8443`。原生部署可从服务端本机访问。Compose 示例监听 `9650`，Nginx 通过 `proxy-ip:9650` 转发，并在 `server.yml` 启用 `admin_secure_cookie: true`。 [Nginx 示例](../../deploy/nginx-console.conf)

## 设备连接失败查什么？

核对 `endpoint` 的地址和端口、网关证书上的域名或 IP、`root` 指定的 CA、设备身份和通信口令。提供端还要检查 `relay_endpoint`。可先运行 `client --config client.yml verify` 校验本机配置和身份。 [配置参考](reference.md)

## 设备在线，映射为什么连不上？

先从提供端所在主机访问映射目标，再检查映射是否启用、使用的提供端是否正确。公网映射还要检查网关监听和防火墙。私有映射检查访问端授权及本机端口是否被占用。 [使用示例](examples.md)

## 重启或升级要保留哪些文件？

服务端保留原数据库和 `data/`。Compose 将服务端数据和日志绑定到部署目录下。客户端保留 `device/` 和通信口令。 [部署指南](../../deploy/README.md)
