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

1. 在管理台「设备管理」注册设备，按权限查看设备 key。把设备 key 保存到客户端的 `secrets/device.key`，把服务端公开根证书复制到 `pki/root.pem`。
2. 在客户端配置 `endpoint`、`device_key_endpoint`、`root` 和 `device_key_file`。提供端还需要设置 `relay_endpoint`。原生示例的设备 key 入口使用 `8992`，Compose 示例使用 `9654`。
3. 执行 `client --config ./client.yml run` 或 `docker compose up -d client`，并在设备列表确认上线。客户端会在本机生成正式私钥，申请证书，然后连接控制入口。

迁移时，在新机器配置同一设备的 key、服务端 CA 和连接地址，使用新的本机身份目录启动。新客户端使用原设备 ID，已有映射继续关联该设备。 [客户端配置模板](../../deploy/client.yml) · [使用示例](examples.md)
