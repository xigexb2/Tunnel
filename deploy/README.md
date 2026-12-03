# 部署 Tunnel

[English](README.en.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases)

本页的部署文件和命令跟随当前源码。最新版公开发行资产为 `v0.0.1`，用该发行包部署时请配套使用同一标签下的文档和配置。要使用本页所述的统一客户端和映射授权界面，请从当前源码构建同一版本的服务端、客户端和管理台。 [v0.0.1 标签文档](https://github.com/xigexb2/Tunnel/tree/v0.0.1/deploy) · [从源码部署](#从源码部署)

## Docker Compose 启动

在 Linux 服务端和各客户端分别建部署目录，复制各自的 Compose 文件。服务端同时复制 `app.yml`。将 `image` 改为已构建或已加载的同版本镜像标签。绑定挂载使用相对路径，容器以 `10001:10001` 运行，重启策略为 `always`。 [服务端文件](server/) · [客户端文件](client/)

两个角色在 Compose 的服务定义中使用逐行列表设置容器权限。

```yaml
cap_drop:
  - ALL
security_opt:
  - "no-new-privileges:true"
```

### 服务端

本示例使用 `network_mode: host`。部署方可根据环境选择网络模式。使用桥接网络时，通过 Docker 的 `ports` 配置需要对外开放的端口。

1. 在 `app.yml` 填写设备使用的网关域名。在 `docker-compose.yml` 的 `environment` 中设置 `TUNNEL_DATABASE_URL`，连接宿主机已有的 MySQL。示例使用宿主机端口 `39036`。创建专用数据库，给账号授予建表和写入权限，将 Compose 文件权限设为 `600`。
2. 创建 `bootstrap-ca/`、`data/` 和 `logs/`，确保 UID/GID `10001:10001` 可读首次启动材料并可写数据及日志。把部署根证书和相符的 PKCS #8 根私钥分别放在 `bootstrap-ca/root.pem` 和 `bootstrap-ca/root.key`，根私钥权限设为 `0600`。初始化成功后可移除根材料的绑定挂载，之后启动需使用同一数据库及其配套的 `data/`。 [首次启动](../docs/zh-cn/setup.md#首次启动服务端)
3. 在 `app.yml` 的 `admin_trusted_proxies` 填入 Tunnel 实际收到的 Nginx 连接源 IP。在运行 Compose 的 shell 中导出含 12–256 字节初始密码的 `TUNNEL_ADMIN_PASSWORD`，再执行 `docker compose up -d --pull never server`。使用密码文件时，挂载只读文件并设置 `admin_password_file`，确保容器用户可读。初始化完成后可移除临时密码配置。为 Nginx 设置管理台域名和 HTTPS 证书，让容器内的 `proxy-ip` 指向宿主机 IP。通过 HTTPS 登录，将 `9650` 的直连访问限制在反代或受信网络。 [Nginx 配置](nginx-console.conf)

示例端口为管理台 `9650`、控制 `9651`、WSS 中继 `9652`、业务访问 `9653`、设备 key 签发 `9654`。在「资源 → 端口资源」登记 `1–65535` 范围内的业务端口后，才能创建原生 TCP 或 UDP 映射。TCP 和 UDP 可分别使用同一端口号，网关在各映射启用并生效后按需监听。服务端自身的监听端口按端口号保留，TCP 和 UDP 均不可用于穿透。端口池和端口组初始为空。

从按提供端、访问端分别注册设备的版本切换到统一客户端版本时，用新数据库、全新数据目录和同版本客户端安装，再重新注册客户端和配置映射。

### 客户端

在启动环境中设置 `TUNNEL_CLIENT_ENDPOINT` 和管理台签发的 `TUNNEL_CLIENT_KEY`。使用专用工作中继或独立的证书签发入口时，分别设置 `TUNNEL_CLIENT_RELAY_ENDPOINT` 或 `TUNNEL_CLIENT_KEY_ENDPOINT`。将服务端公开根 CA 保存为 `pki/root.pem`，并确保容器用户可读取根证书、可写入 `device/` 和 `logs/`。

执行 `docker compose up -d --pull never client`。容器以镜像内置的启动命令读取 `/app/app.yml`。使用 `docker compose exec -T client /app/xtc status --config /app/app.yml` 查看连接状态。 [注册并启动客户端](../docs/zh-cn/setup.md#注册并启动客户端)

## Docker 启动

使用相同的服务端和客户端目录并准备挂载文件。下列命令使用本页构建的两个本地镜像。启动服务端前在当前 shell 中导出 `TUNNEL_DATABASE_URL`，首次启动还需导出 `TUNNEL_ADMIN_PASSWORD`。

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_DATABASE_URL -e TUNNEL_ADMIN_PASSWORD \
  -v "$PWD/app.yml:/app/app.yml:ro" -v "$PWD/bootstrap-ca:/app/bootstrap-ca:ro" \
  -v "$PWD/data:/app/data" -v "$PWD/logs:/app/logs" \
  tunnel-local/server:dev run --config /app/app.yml
```

在运行下方客户端命令的 shell 中导出 `TUNNEL_CLIENT_ENDPOINT`、`TUNNEL_CLIENT_KEY` 以及部署需要的可选客户端环境变量。

```sh
docker run -d --restart always --name tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e TUNNEL_CLIENT_ENDPOINT -e TUNNEL_CLIENT_KEY \
  -e TUNNEL_CLIENT_RELAY_ENDPOINT -e TUNNEL_CLIENT_KEY_ENDPOINT \
  -v "$PWD/pki:/app/pki:ro" -v "$PWD/device:/app/device" -v "$PWD/logs:/app/logs" \
  tunnel-local/client:dev
```

## 原生启动

使用同一源码构建出的两端二进制及管理台资源，以本目录的 [server.yml](server.yml) 和 [client.yml](client.yml) 为模板。服务端首次启动前设置 `TUNNEL_ADMIN_PASSWORD` 或 `admin_password_file`。从本机访问 `http://127.0.0.1:8443`。Windows 使用 `.\server.exe` 或 `.\client.exe`。

```sh
./server --config ./server.yml run
./client --config ./client.yml run
```

## 从源码部署

在同一源码检出目录的仓库根目录构建两端镜像，然后把对应镜像标签分别填入服务端和客户端 Compose 文件。

```sh
docker build -f deploy/Dockerfile --target server -t tunnel-local/server:dev .
docker build -f deploy/Dockerfile --target client -t tunnel-local/client:dev .
```

使用已编译的 `client` 二进制和 `deploy/Dockerfile.runtime` 打包时，将 `deploy/client/app.yml` 一同放入构建上下文，保留其相对路径。两种构建方式都会将此文件打包到 `/app/app.yml`。

如果在其他主机构建，可用 `docker image save` 和 `docker image load` 传输镜像，并确保目标架构匹配。需要原生程序时，编译后按原生命令启动。 [构建说明](../docs/zh-cn/build.md)
