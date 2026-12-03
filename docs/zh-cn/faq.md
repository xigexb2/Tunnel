# 常见问题

[文档首页](README.md) · [English](../en/faq.md)

## 为什么远程打不开管理台？

服务端管理台默认监听 `0.0.0.0:9650`。TCP 提供 HTTP/1.1 和明文 HTTP/2，UDP 使用网关证书提供部署网络内的 HTTP/3。公网 Nginx 在 `443/TCP` 和 `443/UDP` 接收 HTTPS，再转发至 `9650/TCP`。客户端使用同一 HTTPS 入口获取传输口令和当前 Tunnel CA 证书。 [Nginx 示例](../../deploy/nginx-console.conf)

## 客户端连不上怎么排查？

确认控制端口可达，控制地址的域名或 IP 与网关证书匹配。检查证书包是否在有效期内，`TUNNEL_CLIENT_KEY` 是否属于下载证书的客户端。检查 `TUNNEL_CLIENT_KEY_ENDPOINT` 能否通过 HTTPS 访问 Nginx。提供端还需检查工作中继地址。运行 `client --config client.yml verify` 离线检查证书和中继配置，运行中用 `client --config client.yml status` 查看连接状态。 [配置参考](reference.md)

## 客户端在线，映射为什么连不上？

先从提供端所在主机访问映射目标，再检查映射是否启用、使用的提供端是否正确。公网映射还要检查网关监听和防火墙。私有映射检查访问端授权及本机端口是否被占用。 [使用示例](examples.md)

## 重启或升级要保留哪些文件？

当前部署重启或升级时，服务端保留原数据库和与之配套的 `data/`。客户端保留 `identity` 指向的目录、客户端密钥和连接配置。先前用 `root` 部署的客户端一并保留原根证书。服务端与客户端使用同一源码版本同步升级。 [部署指南](../../deploy/README.md)
