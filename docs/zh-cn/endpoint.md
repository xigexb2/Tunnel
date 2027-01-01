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

托管访问配置通过控制心跳持续续租。用户修改客户端、监听端口或访问路径后，服务端会在下一次控制配置周期下发新修订，Endpoint 先预留并校验监听，再原子替换旧配置。Endpoint 长时间离线后重新上线，会重新认证并从服务端取得当前配置，不依赖本地保存的业务快照。

## 入口配置和转发

管理端将入口映射的托管访问配置下发到 Endpoint。Endpoint 本地按租约绑定 TCP 或 UDP 监听，收到连接后通过已认证访问通道送回服务端。服务端继续执行入口协议识别、访问控制、TLS 证书选择、HTTP/HTTPS、WebSocket 和 QUIC 处理，再按映射选择客户端或服务端中继。

因此同一条业务映射可以把服务端或多个 Endpoint 作为访问端，入口鉴权、证书和路由规则保持一致。Endpoint 不接受本地静态目标配置，也不自行决定客户端路由。

Endpoint 公网入口快照的控制帧已经具备租约、修订、证书材料、WAF 策略和安全组快照校验。Endpoint 当前对这类公网入口快照明确回报未支持状态，完整的本地 TLS、HTTP、HTTPS、HTTP/3、QUIC、WAF 和安全组执行器仍需接入后才能启用，避免配置被静默接受后形成错误入口。

## 角色隔离

控制握手的设备公开资料带有 `xigexb.role=endpoint`。服务端收到该角色后会

- 保留托管访问端租约和监听预留
- 禁止映射快照、工作修订和提供端工作票据
- 在后端候选选择时只使用 `managed=true` 的客户端控制会话

角色字段是能力提示，真正的生产授权仍由设备登记记录、账号权限和映射访问端配置共同决定。普通客户端不应手工伪造该字段。

## 当前协议边界

Endpoint 本地监听复用客户端 `ManagedVisitors`，实际绑定能力为 TCP、UDP、STCP、SUDP 和 XTCP。HTTP、HTTPS、TLS、WebSocket、HTTP/3 和 QUIC 的协议处理仍在服务端入口完成，入口连接通过安全访问通道回传。这样可以保持外部业务体验一致，同时避免在 Endpoint 节点复制服务端的证书、WAF 和 HTTP 路由状态。
