# 常见问题

[文档首页](README.md) · [English](../en/faq.md)

## 为什么远程打不开管理台？

服务端管理台默认监听 `0.0.0.0:9650`。公网 Nginx 在 `443/TCP` 和 `443/UDP` 接收 HTTPS，再转发至 `9650/TCP`。客户端首次领证使用同一 HTTPS 入口。公网 `443/UDP` 不可用时，可把 `9650/UDP` 映射到 Nginx 的 QUIC 监听并通过 Alt-Svc 公布。 [Nginx 示例](../../deploy/nginx-console.conf)

## 设备连接失败查什么？

核对控制地址的域名或 IP 与网关证书是否匹配，确认端口可达，并检查公开根 CA 和客户端密钥。密钥可以通过 `TUNNEL_CLIENT_KEY` 提供。核对 `TUNNEL_CLIENT_KEY_ENDPOINT` 的 HTTPS 源地址能访问 Nginx 的领证路由。提供端还需检查工作中继地址。完成首次领证后，可运行 `client --config client.yml verify` 离线检查本机身份和中继配置。客户端运行时用 `client --config client.yml status` 查看控制连接状态。 [配置参考](reference.md)

## 设备在线，映射为什么连不上？

先从提供端所在主机访问映射目标，再检查映射是否启用、使用的提供端是否正确。公网映射还要检查网关监听和防火墙。私有映射检查访问端授权及本机端口是否被占用。 [使用示例](examples.md)

## 重启或升级要保留哪些文件？

当前部署重启或升级时，服务端保留原数据库和与之配套的 `data/`。客户端保留 `identity` 指向的目录，继续提供原客户端密钥和公开根 CA。对于首次公开版 `v0.0.1` 的旧部署，在新数据库和新数据目录中启动当前版本，然后重新登记客户端。 [部署指南](../../deploy/README.md)
