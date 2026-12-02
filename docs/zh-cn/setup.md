# 安装与上手

[文档首页](README.md) · [English](../en/setup.md)

## 准备已有制品

- **原生程序**使用与目标系统和架构匹配的 `server`、`client`。服务端还需要同版本的 Web 管理台资源。将配置模板复制到各自的部署目录。下文以 `server`、`client` 表示已在 `PATH` 中的命令，直接从当前目录运行时用 `./server`、`./client`，Windows PowerShell 用 `.\server.exe`、`.\client.exe`。 [原生部署布局](../../deploy/README.md#原生启动)
- **Docker 镜像**在 Linux 上使用对应角色的宿主机网络 Compose 文件。在文件内填写镜像标签，服务端还需在 `environment` 设置 `TUNNEL_DATABASE_URL`，连接已有的 MySQL。 [Compose 部署布局](../../deploy/README.md#docker-compose-启动)

需要自行生成程序时，参见 [从源码编译](build.md)。

## 首次启动服务端

从按提供端、访问端分别注册设备的版本切换到统一客户端版本时，使用新数据库和新的 `data/` 目录，并重新注册客户端和配置映射。

按模板配置网关地址和数据库。将部署方的有效自签名根 CA 存为 `bootstrap-ca/root.pem`，将相符的 PKCS #8 根私钥存为 `bootstrap-ca/root.key`，并在 Linux 上将私钥权限设为 `0600`。这个根 CA 需要允许签发至少一层中间 CA。设置 `managed_root_ca` 指向该目录，并在启动服务端或运行 Compose 的 shell 中设置 `TUNNEL_ADMIN_PASSWORD` 环境变量，值为 12–256 字节的初始密码。管理员初始化完成后，后续启动可省略该变量。

首次启动自动初始化表结构和管理员，并签发在线中间 CA。服务端将公开根证书、中间 CA 证书和中间 CA 私钥保存到 `data/`。首次启动结束后即可卸载根私钥。使用 MySQL 或 PostgreSQL 时，先创建专用数据库并配置可建表的账号。

如需在离线环境签发中间 CA，运行以下命令，将 `managed_pki_seed` 指向输出目录并移除 `managed_root_ca`。 [服务端配置模板](../../deploy/server.yml)

```sh
server init-pki --offline-root ./offline-root --pki ./pki
```

原生部署执行 `server --config ./server.yml run`。Compose 部署在服务端部署目录执行 `docker compose pull server` 和 `docker compose up -d server`。镜像已在本机时，执行 `docker compose up -d --pull never server`。

用 `admin` 和初始密码登录。原生部署可在服务端打开 `http://127.0.0.1:8443`，Compose 部署使用 Nginx 配置的 HTTPS 域名。后续启动需保留原数据库及 `data/` 目录。

## 注册并启动客户端

1. 在管理台「设备管理」注册设备，按权限查看设备 key。把设备 key 保存到客户端的 `secrets/device.key`，把服务端公开根证书复制到 `pki/root.pem`。
2. 在客户端设置 `endpoint`、`root` 和 `client_key_file`。首次启动通过 WSS 控制地址自动申请客户端证书。提供端可另设 `relay_endpoint`。需要独立签发监听时，设置 `client_key_endpoint`。
3. 执行 `client --config ./client.yml run` 或 `docker compose up -d client`，并在设备列表确认上线。客户端会在本机生成正式私钥，申请证书，然后连接控制入口。

迁移时，在新机器配置同一设备的 key、服务端 CA 和连接地址，使用新的本机身份目录启动。新客户端使用原设备 ID，已有映射继续关联该设备。 [客户端配置模板](../../deploy/client.yml) · [使用示例](examples.md)

创建原生 TCP 或 UDP 映射前，先在「资源 → 端口资源」登记外部端口。可登记的范围为 `1–65535`，服务端自身的监听端口除外。同一业务端口号可分别用于 TCP 和 UDP。 [原生端口映射示例](examples.md#通过-tcp-端口访问内网-ssh)
