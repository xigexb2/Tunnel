# 安装与上手

[文档首页](README.md) · [English](../en/setup.md)

## 准备已有制品

- **原生程序**使用与目标系统和架构匹配的 `server`、`client`。服务端还需要同版本的 Web 管理台资源。将配置模板复制到各自的部署目录。下文以 `server`、`client` 表示已在 `PATH` 中的命令，直接从当前目录运行时用 `./server`、`./client`，Windows PowerShell 用 `.\server.exe`、`.\client.exe`。 [原生部署布局](../../deploy/README.md#原生启动)
- **Docker 镜像**在 Linux 上使用对应角色的宿主机网络 Compose 文件。在文件内填写镜像标签，服务端还需在 `environment` 设置 `TUNNEL_DATABASE_URL`，连接已有的 MySQL。 [Compose 部署布局](../../deploy/README.md#docker-compose-启动)

需要自行生成程序时，参见 [从源码编译](build.md)。

## 首次启动服务端

准备离线根 CA。签发时，`offline-root/` 存放根证书 `root.pem` 和对应的无口令 PKCS #8 `root.key`。根证书须为有效自签名 CA，允许签发至少一层中间 CA。用离线根签发在线中间 CA，输出目录 `pki/` 须为新路径。

```sh
server init-pki --offline-root ./offline-root --pki ./pki
```

按模板填写 `server.yml` 中的网关地址和数据库类型。`managed_pki_seed` 指向 `pki/`，`admin_password_file` 指向含 12–256 字节初始密码的文件。根私钥留在离线环境。 [服务端配置模板](../../deploy/server.yml)

原生部署执行 `server --config ./server.yml run`。Compose 部署在服务端部署目录执行 `docker compose pull server` 和 `docker compose up -d server`。镜像已在本机时，执行 `docker compose up -d --pull never server`。

用 `admin` 和初始密码登录。原生部署可在服务端打开 `http://127.0.0.1:8443`，Compose 部署使用 Nginx 配置的 HTTPS 域名。后续启动需保留原数据库及 `data/` 目录。

## 注册并启动客户端

已有正式设备身份时，填写 `client.yml` 中的 `endpoint`、`root`、`identity` 和 `transport_token_file`，按部署指南启动客户端。提供端还需填写 `relay_endpoint`。 [客户端配置模板](../../deploy/client.yml)

新设备按以下步骤注册一次。

1. 准备与正式设备根 CA 独立的离线报名 CA。在 `server.yml` 中设置 `enroll: "0.0.0.0:8992"` 和 `enrollment_client_ca: pki/enrollment-root.pem`，在该路径放置报名 CA 的公开证书后重启服务端。设备通过网关证书上的域名连接报名端口。
2. 从控制台创建该设备的邀请，将一次性令牌保存为 `invite.token`。客户端还需持有正式根公开证书和管理员分发的通信口令，并在 `client.yml` 中配置这两个文件及身份目录。
3. 在设备上用 OpenSSL 3 生成独立的报名私钥和 CSR，将 CSR 交给离线签发方。

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
  -subj '/CN=device-enrollment' -keyout bootstrap.key -out bootstrap.csr
```

在离线设备签发短期报名证书，并把证书传回原设备。`offline-root/enrollment` 存放报名根证书及对应私钥。

```sh
server issue-enrollment-certificate --offline-root ./offline-root/enrollment \
  --csr ./bootstrap.csr --output ./bootstrap.pem
```

在设备上执行报名。正式私钥由客户端生成，并写入配置指定的身份目录。

```sh
client --config ./client.yml --endpoint wss://tunnel.example.com:8992 enroll \
  --token-file ./invite.token --bootstrap-cert ./bootstrap.pem --bootstrap-key ./bootstrap.key
```

Compose 部署将三个报名文件放入客户端部署目录下的 `secrets/`。报名地址使用设备可达的 API 域名与实际报名端口，服务端 Compose 模板使用 `9654`。

```sh
docker compose run --rm client --config /srv/tunnel/client.yml \
  --endpoint wss://api.tunnel.example.com:9654 enroll \
  --token-file /srv/tunnel/secrets/invite.token \
  --bootstrap-cert /srv/tunnel/secrets/bootstrap.pem \
  --bootstrap-key /srv/tunnel/secrets/bootstrap.key
```

原生部署执行 `client --config ./client.yml run`。Compose 部署执行 `docker compose pull client` 和 `docker compose up -d client`。镜像已在本机时，执行 `docker compose up -d --pull never client`。在控制台的设备列表确认上线。 [使用示例](examples.md)
