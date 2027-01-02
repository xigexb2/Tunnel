# Endpoint 入口节点

Endpoint 是独立运行的流量入口程序。它使用自己的登记密钥和 PQC 根 CA 向服务端领取设备证书，之后通过与客户端相同的双向 PQC 控制连接接收托管访问租约。

## 部署材料

Endpoint 目录只需要以下材料

- 服务端提供的 PQC 根 CA PEM 文件
- Endpoint 专用登记密钥
- Endpoint 自己的数据目录

登记密钥只用于首次领证和身份恢复。证书、传输口令和轮换候选密钥由 Endpoint 保存在数据目录中，根 CA 和登记密钥不会上传到管理台。

## 启动

```bash
xigexb-endpoint \
  --server-endpoint edge.example.com \
  --endpoint-key "$TUNNEL_ENDPOINT_KEY" \
  --root /etc/xigexb/root.pem \
  --data-path /var/lib/xigexb/endpoint
```

`server-endpoint` 只填写裸域名时，Endpoint 会按客户端规则推导 `tls://edge.example.com:9651` 控制入口、`https://edge.example.com:9650` HTTP/3 领证入口和 `tls://edge.example.com:9652` 工作中继入口。主入口带有 `ws`、`wss`、`http` 或 `https` 方案时，Endpoint 会将其归一化为对应的控制和中继方案。显式端口会优先保留在 Web 方案上。

可以显式覆盖中继入口。显式配置优先于自动推断，多个备用入口使用逗号分隔。

```bash
xigexb-endpoint \
  --server-endpoint edge.example.com \
  --relay-endpoint wss://edge.example.com:443 \
  --relay-alternate-endpoint tls://edge.example.com:9652 \
  --endpoint-key "$TUNNEL_ENDPOINT_KEY" \
  --root /etc/xigexb/root.pem
```

Endpoint 只按显式方案做确定性推断，不对同一地址盲目尝试明文 HTTP、WS 或 TLS 降级。首次领证始终使用受 PQC 根 CA 保护的 HTTPS/HTTP3 入口。

Endpoint 也可以使用与客户端相同的 MQTT 中继配置。`mqtt-config` 指向一个只包含 `broker`、`topics` 和 `server_name` 的 YAML 或 TOML 文件。启用 MQTT 后，控制心跳、设备证书轮换、托管访问配置同步和工作流都复用客户端运行时，直连工作中继参数会自动停用。

```bash
xigexb-endpoint \
  --server-endpoint edge.example.com \
  --mqtt-config /etc/xigexb/endpoint-mqtt.yml \
  --endpoint-key "$TUNNEL_ENDPOINT_KEY" \
  --root /etc/xigexb/root.pem
```

首次启动会通过服务端 HTTP/3 领证入口完成设备证书申请。控制连接断开时，Endpoint 使用有界退避重连。证书轮换沿用客户端的候选密钥、原子切换和过期恢复流程。

## 选择入口和端口

在端口组中勾选要承载入口的端点。创建公网业务时先勾选端点，再选择所有已选端点共同可用的端口。不选端点时使用服务端端口组。一个端点的同一端口只能绑定一个同类传输监听，HTTPS 与 HTTP/3 可以共用端口号，分别占用 TCP 和 UDP。

服务端按当前账号、端点归属和业务修订生成入口快照，每 3 秒检查配置变化。快照携带 30 秒租约、授权编号、序号、摘要、业务证书和安全策略。大快照在同一认证控制连接中分段传递，接收完整并验证后才应用。端点只在内存中保留业务配置。控制连接断开后，未能续租的监听在到期时关闭。重连会重新获取当前快照。

端点从控制地址取主机，从认证快照取服务端实际业务访问端口，默认部署为 9653。外部网关使用不同主机或端口映射时，用 `--gateway-endpoint wss://gateway.example.com:443` 显式覆盖。工作中继入口仍由 `--relay-endpoint` 配置。

## 入口配置和转发

| 管理台选择 | 端点监听及处理 | 客户端回源 |
| --- | --- | --- |
| TCP | TCP 字节流 | TCP |
| TLS | 校验 SNI 并用业务域名证书终止 TLS | TCP 明文 |
| Web 反向代理 | HTTP 或 HTTPS，按域名、路径和每次请求执行规则，支持 WS 和 WSS 升级 | HTTP/1.1 |
| Web 反向代理启用 HTTP/3 | 另开同号 UDP 监听，使用 h3 协商 | HTTP/1.1 |
| QUIC | 使用业务证书和 `tunnel-quic` 协商，每条双向流对应一条连接 | TCP |
| UDP | 按访问者地址和端口维护独立数据报会话 | UDP，优先直连，协商失败时经服务端中继 |

端点对新业务流按需向服务端申请客户端直连。直连协商成功后，业务数据经两台设备间的 QUIC 通道传输。协商失败时，仍保留原连接和首包，通过服务端中继访问原目标。已开始传输的会话断开后不会自动重放请求。连接活动中的 `endpoint_direct` 和 `server_relay` 区分两种路径。

原生 UDP 直连通过独立的 QUIC 双向流传输带长度的数据报，保留空数据报和报文边界。每个来源最多排队 16 个数据报，每个监听最多接纳 256 个并发来源。直连空闲 60 秒后释放，单个会话最长 300 秒。历史流量只统计数据报的业务负载。使用域名目标、硬流量配额或需要服务端处理的代理配置时走中继。

更新一条业务时，服务端给新连接签发当前授权。控制代次相同且配置未变化的其他业务继续续租，保留已有连接。业务撤销、证书或安全策略变化、控制代次更换、租约失效时，旧会话会结束。

## 安全和状态核对

- 公网 TLS、HTTPS、WSS、HTTP/3 和 QUIC 使用账号的业务域名证书。设备控制、授权与直连认证使用设备 PQC 身份。
- 端点本地执行安全组，服务端按当前授权和真实访问来源复核。地理位置等依赖服务端数据的条件由服务端裁决。
- WAF 在端点对 HTTP 请求和响应执行检查。业务显式关闭优先，继承模式下客户端或端点均可启用。WebSocket 升级后传输双向消息，HTTP WAF 检查升级握手。
- 端口列表中，已分配表示业务已引用，已使用表示端点已成功监听，已占用表示操作系统返回地址已被占用。释放后端点会退避重试。旧代次、错误摘要和非授权端口的报告不会写入状态。
- 部署前同步三台设备的时钟。排查时先确认端点在线，再核对端口协议、业务证书、监听状态和连接活动中的实际路径。

## 角色隔离

控制握手的设备公开资料带有 `xigexb.role=endpoint`。服务端收到该角色后会

- 保留托管访问端租约和监听预留
- 禁止映射快照、工作修订和提供端工作票据
- 在后端候选选择时只使用 `managed=true` 的客户端控制会话

角色字段是能力提示，真正的生产授权仍由设备登记记录、账号权限和映射访问端配置共同决定。普通客户端不应手工伪造该字段。

## 当前协议边界

端点入口只允许一个目标客户端。Web 回源使用主机和端口，或不含路径的 HTTP 地址。服务端专有的多后端、认证、头改写、强制跳转、健康检查、透传和高级代理配置不可与端点入口混用。每份快照上限为 64 个监听和 8 MiB，单个监听的 WAF 规则上限为 128 KiB。HTTP/3 请求体上限为 8 MiB，开启 WAF 后同时受规则预算约束。
