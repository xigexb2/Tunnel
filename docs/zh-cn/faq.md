# 常见问题

[文档首页](README.md) · [English](../en/faq.md)

## 为什么远程打不开管理台？

`9650/TCP` 提供直连管理台和管理 API，支持 HTTP/1.1 和明文 HTTP/2。`9650/UDP` 使用网关证书提供管理端 HTTP/3，是设备领证入口。同机 Nginx 在 `443/TCP` 接收 HTTPS，可在 `443/UDP` 开启 HTTP/3，并通过 `/run/xigexb-tunnel/admin.sock` 转发管理请求。业务应用使用独立的 Web 反向代理监听。 [Nginx 示例](../../deploy/nginx-console.conf) · [业务配置示例](examples.md#用-web-反向代理发布内网应用)

## 客户端连不上怎么排查？

确认控制端口可达，控制地址的域名或 IP 与网关证书匹配。检查从 ZIP 解压的三份 PEM 文件和证书有效期，确认 `client_key` 或 `TUNNEL_CLIENT_KEY` 属于该客户端。检查 `web_endpoint` 是否使用网关的证书域名或 IP，以及客户端是否能直连该地址的管理 UDP 端口，默认为 `9650/UDP`。提供端还需检查工作中继地址。运行 `client --config client.yml verify` 离线检查证书和中继配置，运行中用 `client --config client.yml status` 查看连接状态。 [配置参考](reference.md)

## 客户端在线，映射为什么连不上？

先从提供端所在主机访问映射目标，再检查映射是否启用、使用的提供端是否正确。公网映射还要检查网关监听和防火墙。私有映射检查访问端授权及本机端口是否被占用。 [使用示例](examples.md)

## 重启或升级要保留哪些文件？

服务端停机后，复制数据目录和数据库，另行保留 `cert/` 中的根证书及私钥。恢复属主和权限后启动。客户端保留数据目录、客户端密钥和连接配置。先前用 `root` 部署的客户端一并保留原根证书。升级时先更新服务端，再分批更新同一应用大版本的客户端。 [部署指南](../../deploy/README.md) · [发布兼容约定](reference.md#发布兼容约定)
