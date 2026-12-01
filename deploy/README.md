# 部署指南

原生部署从 GitHub Releases 下载预编译程序。Docker Compose 部署从 Docker Hub 拉取服务端或客户端镜像。每个角色使用同一份启动配置，部署时选择一种启动方式即可。请使用与所选版本匹配的配置模板。 [GitHub Releases](https://github.com/xigexb2/Tunnel/releases) · [server.yml](server.yml) · [client.yml](client.yml) · [compose.yaml](compose.yaml)

## 服务端配置

将 `server.yml` 放入服务端配置目录。配置内的相对路径均从该文件所在目录解析。

| 配置 | 要填写的内容 |
| --- | --- |
| `host` | 客户端连接所用的网关域名或 IP。网关证书将使用此地址。 |
| `database` | 默认 `sqlite`，程序会在数据目录创建数据库文件。PostgreSQL 或 MySQL 填 `postgres` 或 `mysql`，创建专用空数据库，给服务账号授予建表、建索引及后续升级所需权限，并设置 `TUNNEL_DATABASE_URL`。 |
| `managed_pki_seed` | 示例指向 `pki/`。将公开根证书 `root.pem`、根签发的在线中间 CA 证书 `issuer.pem` 及对应私钥 `issuer.key` 放入该目录。根私钥由部署方在离线环境保管。 |
| `admin_password_file` | 示例指向 `secrets/admin-password`。写入自行设定的初始管理员密码，UTF-8 编码，长度为 12–256 字节。 |

已有离线根 CA 时，可在离线设备用服务端程序签发在线中间 CA。`offline-root/` 提供 `root.pem` 和对应的 PKCS #8 `root.key`，输出目录 `pki/` 需要是新路径。 [根与中间 CA 的约束](https://github.com/xigexb2/Tunnel/blob/HEAD/docs/08-certificates-and-security.md)

```sh
./server init-pki --offline-root ./offline-root --pki ./pki
```

首次启动会在所选数据库初始化表结构、系统数据和 `admin` 账号，并导入 CA 材料、生成网关证书和设备通信口令。完成后在服务端所在主机访问 `http://127.0.0.1:8443`，以 `admin` 和初始密码登录。远程访问可在同机用 Nginx 配置 HTTPS 代理。 [Nginx 管理入口](https://github.com/xigexb2/Tunnel/blob/HEAD/docs/12-running.md#nginx-管理入口)

初始化完成后可移出初始密码文件和签发种子目录。重启或升级时保留原数据库及原服务端数据目录或 `state` 卷，继续使用现有账号、证书和口令。

## 客户端配置

将 `client.yml` 放入客户端配置目录。把 `endpoint` 改为服务端设备控制地址，例如 `wss://tunnel.example.com:8990`。提供端还需填写对应的 `relay_endpoint`，例如 `wss://tunnel.example.com:8991`。地址使用服务端网关证书上的实际域名或 IP。

- `root` 指向服务器使用的正式根公开证书，示例路径为 `pki/root.pem`。
- `identity` 指向本设备正式身份目录，示例路径为 `device/`。保留其中的证书和私钥，设备之间各自使用独立身份。新设备先使用控制台邀请完成一次注册。 [设备注册步骤](https://github.com/xigexb2/Tunnel/blob/HEAD/docs/12-running.md#设备注册与第一条映射)
- `transport_token_file` 指向管理员提供的通信口令文件，示例路径为 `secrets/transport.token`。

启动后在管理台的设备列表检查连接状态。映射、访问权限和工作中继配置按设备角色由管理台管理。 [运行指南](https://github.com/xigexb2/Tunnel/blob/HEAD/docs/12-running.md)

## 原生部署

在版本的 GitHub Release 页面选择对应平台的归档，核对该版本的 `SHA256SUMS`，解压后先按上文填写配置。服务端发布目标为 Linux x64、ARM64，归档包含 `server`、`server.yml` 和 Web 管理台资源。保持 `web/console/dist` 与 `server.yml` 的相对位置。客户端发布目标为 Windows x64、Linux x64 与 ARM64、macOS Intel 与 Apple Silicon。 [GitHub Releases](https://github.com/xigexb2/Tunnel/releases)

在服务端归档的解压目录启动服务端。

```sh
./server --config ./server.yml run
```

在客户端归档的解压目录启动客户端。

```sh
./client --config ./client.yml run
```

Windows 客户端在 PowerShell 中运行 `.\client.exe --config .\client.yml run`。

## Docker Compose 部署

在 Linux 主机下载并解压 GitHub Release 的 `xigexb-tunnel-compose.tar.gz`，归档包含 `compose.yaml`、`.env.example`、`server.yml` 和 `client.yml`。以下命令从 `compose.yaml` 所在目录执行。服务端配置和首次安装材料放入 `server/`，客户端配置和接入材料放入 `client/`。Compose 使用宿主机网络，服务端 Web 通过宿主机回环地址访问。 [.env.example](.env.example)

```text
compose.yaml
server/server.yml
server/pki/root.pem
server/pki/issuer.pem
server/pki/issuer.key
server/secrets/admin-password
client/client.yml
client/pki/root.pem
client/device/
client/secrets/transport.token
```

镜像以 UID/GID `10001:10001` 运行。服务端配置目录以只读方式挂载，容器需要能读取配置和启动材料。客户端配置目录需要允许容器读取配置、证书和口令，并写入设备身份目录以保存身份及轮换结果。服务端数据库及托管材料保存在 Compose 的 `state` 命名卷。

复制 `.env.example` 为 `.env`，填写所部署角色的 Docker Hub 完整镜像引用，保留发布的版本标签或摘要。服务端设置 `TUNNEL_SERVER_IMAGE` 指向发布的 `xigexb-tunnels` 镜像，客户端设置 `TUNNEL_CLIENT_IMAGE` 指向发布的 `xigexb-tunnelc` 镜像。使用 PostgreSQL 或 MySQL 时同时为服务端设置 `TUNNEL_DATABASE_URL`。

部署服务端时，拉取并启动 `server` 服务。

```sh
docker compose pull server
docker compose up -d server
```

部署客户端时，拉取并启动 `client` 服务。

```sh
docker compose pull client
docker compose up -d client
```

旧 Compose 部署切换到新模板时，通过 `docker compose ls --all` 查找原项目名，并通过 `-p` 或 `COMPOSE_PROJECT_NAME` 在新命令中沿用该名称，以引用原有 `state` 卷。将原命令行或环境中的数据库类型、网关域名和监听地址迁入 `server.yml`。
