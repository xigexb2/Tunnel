# 常见问题

[文档首页](README.md) · [English](../en/faq.md)

## 为什么远程打不开管理台？

服务端程序默认监听 `127.0.0.1:8443`，此时只能在服务端本机访问。原生模板将 `admin` 设为 `0.0.0.0:8443`。Compose 模板使用 `0.0.0.0:9650`，并启用 `admin_secure_cookie`。远程访问时使用 HTTPS 反代，核对上游地址与配置中的 `admin` 端口。 [Nginx 示例](../../deploy/nginx-console.conf)

## 设备连接失败查什么？

核对 `endpoint` 的域名或 IP 与网关证书是否匹配，确认端口可达，并检查 `root` 指定的公开根 CA 和 `client_key_file` 中的登记密钥。若配置了独立的 `client_key_endpoint`，也要检查其地址和端口。提供端还需检查 `relay_endpoint`。完成首次领证后，可运行 `client --config client.yml verify` 离线检查本机身份和中继配置。客户端运行时用 `client --config client.yml status` 查看控制连接状态。 [配置参考](reference.md)

## 设备在线，映射为什么连不上？

先从提供端所在主机访问映射目标，再检查映射是否启用、使用的提供端是否正确。公网映射还要检查网关监听和防火墙。私有映射检查访问端授权及本机端口是否被占用。 [使用示例](examples.md)

## 重启或升级要保留哪些文件？

当前部署重启或升级时，服务端保留原数据库和与之配套的 `data/`。客户端保留 `identity` 指向的目录、`client_key_file` 指向的密钥和公开根 CA。对于首次公开版 `v0.0.1` 的旧部署，在新数据库和新数据目录中启动当前版本，然后重新登记客户端。 [部署指南](../../deploy/README.md)
