# 部署 Tunnel

[English](README.en.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases/latest)

## Docker Compose 启动

在 Linux 服务端和各客户端分别建部署目录，复制对应角色的文件并填写镜像标签。文件通过相对路径挂载，容器以 `10001:10001` 运行，重启策略为 `always`。 [服务端文件](server/) · [客户端文件](client/)

两个角色在 Compose 的服务定义中使用逐行列表设置容器权限。

```yaml
cap_drop:
  - ALL
security_opt:
  - "no-new-privileges:true"
```

### 服务端

1. 在 `app.yml` 填写设备使用的网关域名。在 `docker-compose.yml` 的 `environment` 中设置 `TUNNEL_DATABASE_URL`，连接宿主机已有的 MySQL。示例使用宿主机端口 `39036`。创建专用数据库，给账号授予建表和写入权限，将 Compose 文件权限设为 `600`。
2. 创建 `bootstrap-ca/`、`data/` 和 `logs/`。把部署根证书和相符的 PKCS #8 根私钥分别放在 `bootstrap-ca/root.pem` 和 `bootstrap-ca/root.key`。将根私钥文件属主设为容器账号 `10001`，权限设为 `0600`。首次启动后可移除根材料的绑定挂载，后续启动保留原数据库和 `data/`。 [首次启动](../docs/zh-cn/setup.md#首次启动服务端)
3. 在 `app.yml` 的 `admin_trusted_proxies` 填入 Tunnel 实际收到的 Nginx 连接源 IP。在运行 Compose 的 shell 中导出含 12–256 字节初始密码的 `TUNNEL_ADMIN_PASSWORD`，再执行 `docker compose up -d server`。管理员初始化完成后，后续启动可省略该变量。填写 Nginx 的管理台域名和 HTTPS 证书，让容器内的 `proxy-ip` 指向宿主机 IP。通过 HTTPS 登录，将 `9650` 的直连访问限制在反代或受信网络。 [Nginx 配置](nginx-console.conf)

示例端口为管理台 `9650`、控制 `9651`、WSS 中继 `9652`、业务访问 `9653`、设备 key 签发 `9654`。在「资源 → 端口资源」登记 `1–65535` 范围内的业务端口后，才能创建原生 TCP 或 UDP 映射。TCP 和 UDP 可分别使用同一端口号，网关在各映射启用并生效后按需监听。服务端自身的监听端口按端口号保留，TCP 和 UDP 均不可用于穿透。端口池和端口组初始为空。

`v0.0.1` 已废弃。当前版本使用空数据库、全新数据目录和同版本客户端安装。

### 客户端

在 `app.yml` 填写控制、中继和设备 key 签发地址，将设备 key 保存为 `secrets/device.key`，将服务端 CA 保存为 `pki/root.pem`。准备可写的 `device/` 和 `logs/`，再执行 `docker compose up -d client`。 [注册并启动客户端](../docs/zh-cn/setup.md#注册并启动客户端)

## Docker 启动

使用相同的角色目录并准备所需文件。将 `RELEASE_TAG` 替换为支持对应功能的镜像标签，启动服务端前在当前 shell 中导出 `TUNNEL_DATABASE_URL`。首次启动还需导出 `TUNNEL_ADMIN_PASSWORD`。

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_PORT_PUBLICATION=host -e TUNNEL_DATABASE_URL -e TUNNEL_ADMIN_PASSWORD \
  -v "$PWD/app.yml:/app/app.yml:ro" -v "$PWD/bootstrap-ca:/app/bootstrap-ca:ro" \
  -v "$PWD/data:/app/data" -v "$PWD/logs:/app/logs" \
  xigexb/xigexb-tunnels:RELEASE_TAG run --config /app/app.yml
```

```sh
docker run -d --restart always --name tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$PWD/app.yml:/app/app.yml:ro" -v "$PWD/pki:/app/pki:ro" \
  -v "$PWD/secrets:/app/secrets:ro" -v "$PWD/device:/app/device" -v "$PWD/logs:/app/logs" \
  xigexb/xigexb-tunnelc:RELEASE_TAG run --config /app/app.yml
```

## 原生启动

从 GitHub Releases 下载并校验对应平台的发行包，使用根目录的 [server.yml](server.yml) 和 [client.yml](client.yml) 作为本机模板，服务端保留随包的管理台文件。服务端首次启动前设置 `TUNNEL_ADMIN_PASSWORD`。从本机访问 `http://127.0.0.1:8443`。Windows 使用 `.\server.exe` 或 `.\client.exe`。

```sh
./server --config ./server.yml run
./client --config ./client.yml run
```

## 从源码部署

在仓库根目录构建服务端镜像，然后把镜像标签填入服务端 Compose 文件。

```sh
docker build -f deploy/Dockerfile --target server -t tunnel-server:local .
```

需要原生程序时，编译后按原生命令启动。 [构建说明](../docs/zh-cn/build.md)
