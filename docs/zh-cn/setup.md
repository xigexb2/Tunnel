# 安装与上手

[文档首页](README.md) · [English](../en/setup.md)

## 准备同一版本的制品

- **原生程序**从当前源码构建与目标系统和架构匹配的 `server`、`client` 和 Web 管理台资源。将配置模板复制到各自的部署目录。下文以 `server`、`client` 表示已在 `PATH` 中的命令，直接从当前目录运行时用 `./server`、`./client`，Windows PowerShell 用 `.\server.exe`、`.\client.exe`。 [从源码编译](build.md)
- **Docker 镜像**从同一源码版本构建两端镜像，并在 Linux 上使用对应的宿主机网络 Compose 文件。在文件内填写本地镜像标签，服务端还需在 `environment` 设置 `TUNNEL_DATABASE_URL`，连接已有的 MySQL。 [Compose 部署布局](../../deploy/README.md#docker-compose-启动) · [构建两端镜像](../../deploy/README.md#从源码部署)

公开发行的二进制、容器镜像和配置按版本标签配套使用。 [公开发行列表](https://github.com/xigexb2/Tunnel/releases)

## 首次启动服务端

从按提供端、访问端分别注册设备的版本切换到统一客户端版本时，使用新数据库和新的 `data/` 目录，并重新注册客户端和配置映射。

按模板配置网关地址和数据库。将部署方的有效自签名根 CA 存为 `cert/root.pem`，将相符的 PKCS #8 根私钥存为 `cert/root.key`，并在 Linux 上将私钥权限设为 `0600`。这个根 CA 需要允许签发至少一层中间 CA。可通过 `ROOT_CA_PEM_PATH` 和 `ROOT_CA_KEY_PATH` 覆盖根 CA 路径。首次启动的管理员密码为 12–256 字节，通过 `admin_password_file` 指定的受保护文件或启动环境中的 `TUNNEL_INIT_ADMIN_PASSWORD` 提供。Compose 的密码文件须挂载到容器内。若两种方式均配置，服务端优先读取文件。初始化后可移除临时密码配置和文件挂载。

首次启动自动初始化表结构和管理员，并签发在线中间 CA。服务端将公开根证书、中间 CA 证书和中间 CA 私钥保存到 `data/secrets/managed/`。首次启动结束后即可卸载根私钥。使用 MySQL 或 PostgreSQL 时，先创建专用数据库并配置可建表的账号。

如需在离线环境签发中间 CA，运行以下命令，将 `managed_pki_seed` 指向输出目录。 [服务端配置模板](../../deploy/server.yml)

```sh
server init-pki --offline-root ./offline-root --pki ./pki
```

原生部署执行 `server --config ./server.yml run`。构建或加载本地镜像后，在服务端部署目录执行 `docker compose up -d --pull never server`。

用 `admin` 和初始密码登录。通过 Nginx 配置的 HTTPS 域名登录，Nginx 将请求转发至 `9650/TCP`。后续启动需保留原数据库及 `data/` 目录。

## 注册并启动客户端

1. 在管理台「客户端 → 列表」点击「添加客户端」并填写名称。具有查看权限时，可在客户端详情的「客户端密钥」中显示和复制凭据。将服务端公开根证书复制到 `cert/root.pem`。
2. 原生部署在 `client.yml` 中设置 `endpoint`、`client_key_endpoint` 和 `root`，通过 `TUNNEL_CLIENT_KEY` 提供密钥，再执行 `client --config ./client.yml run`。Compose 部署设置 `TUNNEL_CLIENT_ENDPOINT`、`TUNNEL_CLIENT_KEY_ENDPOINT` 和 `TUNNEL_CLIENT_KEY`，再执行 `docker compose up -d --pull never client`。 [容器部署说明](../../deploy/README.md#客户端) · [配置参考](reference.md#客户端配置)
3. 首次启动时，客户端在本地生成私钥，通过配置的 Nginx HTTPS 入口领证，然后连接 `9651/TCP` 的双向 TLS 控制入口。在管理台确认客户端上线。

迁移时，在新机器配置同一设备的 key、服务端 CA 和连接地址，使用新的本机身份目录启动。新客户端使用原设备 ID，已有映射继续关联该设备。 [客户端配置模板](../../deploy/client.yml) · [使用示例](examples.md)

创建原生 TCP 或 UDP 映射前，先在「资源 → 端口资源」登记外部端口。可登记的范围为 `1–65535`，服务端自身的监听端口除外。同一业务端口号可分别用于 TCP 和 UDP。 [原生端口映射示例](examples.md#通过-tcp-端口访问内网-ssh)
