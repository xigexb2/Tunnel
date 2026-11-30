# 虚拟网络

同一条 STCP 映射可以连接两台客户端的 TUN 接口。提供端和访问端分别使用设备证书、通信口令和各自角色。映射授权沿用管理台的设备选择与 STCP 专用密钥，虚拟网络再用独立的共享密钥校验对端与地址对。

每个端点配置一个本地地址和一个对端地址。客户端创建对端的 `/32` 或 `/128` 主机路由。两端可使用 IPv4 私网地址、IPv4 共享地址或 IPv6 ULA，且地址族必须相同。每个客户端配置最多包含 16 个端点，一个端点同一时间只处理一条已认证会话。接口 MTU 为 1420 字节，转发指定地址之间未分片的 TCP、UDP 和 ICMP 数据包。

## 创建映射

1. 用提供端和访问端的设备身份登录。两端分别配置 `relay_endpoint` 和 `gateway_endpoint`。
2. 在管理台创建 STCP 映射 `/workstation`，授权指定访问设备，目标设为提供端的 `127.0.0.1:35071`。将创建时返回的映射密钥保存到访问端 `workstation.stcp`。
3. 生成独立的 32 字节随机密钥，用 64 个十六进制字符保存到两端的 `workstation.vnet`。例如，可在信任的本机执行 `umask 077`，再执行 `openssl rand -hex 32 > workstation.vnet`。按设备凭据的分发方式把同一文件交给访问端。
4. 在各自现有的客户端 TOML 配置中加入对应角色，再运行 `client run -c client.toml`。相对文件路径以该配置所在目录为基准。运行中的地址、路径和密钥文件内容调整需要重启客户端。

### 提供端

```toml
[[virtual_networks]]
role = "provider"
local_ip = "100.117.42.1"
destination_ip = "100.117.42.2"
listen = "127.0.0.1:35071"
key_file = "workstation.vnet"
```

提供端会把 `listen` 加入本地目标许可列表，须与 STCP 映射目标相同。应用服务可以监听虚拟地址 `100.117.42.1`，访问端直接向该地址和应用端口发起连接。

### 访问端

```toml
[[virtual_networks]]
role = "visitor"
local_ip = "100.117.42.2"
destination_ip = "100.117.42.1"
path = "/workstation"
secret_file = "workstation.stcp"
key_file = "workstation.vnet"
```

## 平台和运行权限

- Linux 使用非持久 TUN。运行身份需要访问 `/dev/net/tun`，并在所在的网络命名空间持有 `CAP_NET_ADMIN`。容器需要把设备显式传入并授予该能力。
- macOS 使用 `utun`，由具备创建接口和主机路由权限的进程运行。
- 启动时先预留所有 TUN 和提供端回环端口。任一预留失败，已预留的接口随本次启动释放。正常停机或关闭程序时，系统释放该实例的接口和主机路由。
- 停用映射会撤销存量会话。访问端在授权恢复后重新连接，重连间隔随失败次数增长至最多 30 秒。
