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
2. 创建 `pki/`、`secrets/`、`data/` 和 `logs/`，准备在线签发材料、[报名 CA](../docs/zh-cn/setup.md#注册并启动客户端)与初始管理员密码。容器需要读取配置和凭据，并能写入 `data/`、`logs/`。 [首次启动](../docs/zh-cn/setup.md#首次启动服务端)
3. 在 `app.yml` 的 `admin_trusted_proxies` 填入 Tunnel 实际收到的 Nginx 连接源 IP，再执行 `docker compose up -d server`。填写 Nginx 的管理台域名和 HTTPS 证书，让容器内的 `proxy-ip` 指向宿主机 IP。通过 HTTPS 登录，将 `9650` 的直连访问限制在反代或受信网络。 [Nginx 配置](nginx-console.conf)

示例端口为管理台 `9650`、控制 `9651`、WSS 中继 `9652`、业务访问 `9653`、报名 `9654`。原生映射使用 `9655–9659`。

监听 `0.0.0.0:9650` 需要包含提交 `561ef5c` 或等效修改的服务端。`v0.0.1` 服务端仅支持回环监听。若所选发行镜像未包含该功能，可构建服务端镜像。 [从源码部署](#从源码部署)

### 客户端

在 `app.yml` 填写 API 域名及控制端口 `9651`、中继端口 `9652`。将公开根证书放入 `pki/`，通信口令放入 `secrets/`，并准备可写的 `device/` 和 `logs/`。通过 `9654` 报名一次，然后执行 `docker compose up -d client`。升级时保留 `device/`。 [设备报名](../docs/zh-cn/setup.md#注册并启动客户端)

## Docker 启动

使用相同的角色目录并准备所需文件。将 `RELEASE_TAG` 替换为支持对应功能的镜像标签，启动服务端前在当前 shell 中设置 `TUNNEL_DATABASE_URL`。

```sh
docker run -d --restart always --name tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e XIGEXB_PORT_PUBLICATION=host -e TUNNEL_DATABASE_URL \
  -v "$PWD/app.yml:/app/app.yml:ro" -v "$PWD/pki:/app/pki:ro" \
  -v "$PWD/secrets:/app/secrets:ro" -v "$PWD/data:/app/data" -v "$PWD/logs:/app/logs" \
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

从 GitHub Releases 下载并校验对应平台的发行包，使用根目录的 [server.yml](server.yml) 和 [client.yml](client.yml) 作为本机模板，服务端保留随包的管理台文件。从本机访问 `http://127.0.0.1:8443`。Windows 使用 `.\server.exe` 或 `.\client.exe`。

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
