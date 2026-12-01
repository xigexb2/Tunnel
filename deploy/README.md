# 部署指南

[English](README.en.md) · [文档](../docs/zh-cn/README.md)

原生部署使用与目标系统和架构匹配的已有二进制。Docker Compose 使用已有镜像。两种方式共用配置模板，文件内的相对路径以该文件所在目录为基准。 [server.yml](server.yml) · [client.yml](client.yml) · [从源码编译](../docs/zh-cn/build.md)

## 服务端

- 将 `host` 设为客户端访问的网关域名或 IP。
- `database` 默认为 `sqlite`。使用 PostgreSQL 或 MySQL 时，创建专用数据库并授予服务账号建表、建索引和升级所需权限，在 `server.yml` 选择 `postgres` 或 `mysql`，设置 `TUNNEL_DATABASE_URL`。
- 在 `pki/` 放入 `root.pem`、`issuer.pem` 和 `issuer.key`。已有离线根 CA 时，可用下方命令为其签发在线中间 CA。离线根须为允许签发中间 CA 的自签名 CA。将公开根证书和无口令 PKCS #8 根私钥分别保存在离线目录的 `root.pem` 和 `root.key`。输出目录 `pki/` 须尚未创建。
- 将 12–256 字节的初始管理员密码写入 UTF-8 文件 `secrets/admin-password`。

```sh
./server init-pki --offline-root ./offline-root --pki ./pki
```

首次启动会初始化数据库和 `admin` 账号，导入 CA 并生成网关证书和通信口令。用初始密码登录 `http://127.0.0.1:8443`。初始化后可移出导入材料与初始密码文件。重启和升级时保留数据库及服务端数据目录或 Compose 的 `state` 卷。 [远程访问管理台](../docs/zh-cn/faq.md)

## 客户端

在 `client.yml` 填写 `endpoint`，提供端还需填写 `relay_endpoint`。安装网关的根 CA 证书、设备正式身份和通信口令，分别配置 `root`、`identity` 和 `transport_token_file`。 [设备注册](../docs/zh-cn/setup.md#注册并启动客户端)

## 原生启动

在对应配置目录执行所需角色的命令。服务端管理台资源放在 `server.yml` 同级目录下的 `web/console/dist/`。Windows 使用相应的 `.exe`。

| 服务端部署目录 | 客户端部署目录 |
| --- | --- |
| `server`、`server.yml`、`web/console/dist/` | `client`、`client.yml` |
| `pki/`、`secrets/admin-password` | `pki/root.pem`、`device/`、`secrets/transport.token` |

```sh
./server --config ./server.yml run
./client --config ./client.yml run
```

## Docker Compose 启动

将 [compose.yaml](compose.yaml) 和 [.env.example](.env.example) 复制到 Linux 部署目录。服务端配置及启动材料放在 `server/`，客户端配置、根证书、口令和身份放在 `client/`。确保容器用户 `10001:10001` 可读取配置和凭据，并可写入客户端身份目录。

复制 `.env.example` 为 `.env`，在 `TUNNEL_SERVER_IMAGE` 或 `TUNNEL_CLIENT_IMAGE` 填写 Docker Hub 镜像及版本。外部数据库还需设置 `TUNNEL_DATABASE_URL`。根据要部署的角色执行相应命令。

```sh
docker compose pull server
docker compose up -d server
docker compose pull client
docker compose up -d client
```

如果镜像已在部署主机上，将 `.env` 设置为本地镜像的名称和标签，执行 `docker compose up -d --pull never server` 或 `docker compose up -d --pull never client`。

已有部署换目录或模板时，通过 `docker compose ls --all` 查找原项目名，使用 `-p` 或 `COMPOSE_PROJECT_NAME` 沿用该名称。
