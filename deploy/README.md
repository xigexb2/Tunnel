# 部署指南

[English](README.en.md) · [文档](../docs/zh-cn/README.md)

| 部署方式 | 制品来源 |
| --- | --- |
| 原生启动 | 从 [GitHub Releases](https://github.com/xigexb2/Tunnel/releases/latest) 下载匹配系统与架构的服务端或客户端 |
| Docker / Docker Compose | 从 Docker Hub 拉取 [服务端镜像](https://hub.docker.com/r/xigexb/xigexb-tunnels) 或 [客户端镜像](https://hub.docker.com/r/xigexb/xigexb-tunnelc) |
| 源码构建 | 见本页的[从源码部署](#从源码部署) |

## 准备配置

- **服务端**填写 `server.yml` 的网关域名或 IP。默认使用 SQLite。改用 PostgreSQL 或 MySQL 时，分别设置 `database: postgres` 或 `database: mysql`，创建专用数据库，授予服务账号建表、建索引、写入和升级所需权限，并设置 `TUNNEL_DATABASE_URL`。
- **首次启动服务端**准备公开根证书 `pki/root.pem`、在线中间 CA 证书 `pki/issuer.pem` 和对应私钥 `pki/issuer.key`。已有离线根时可运行 `./server init-pki --offline-root ./offline-root --pki ./pki`，其中 `pki/` 须尚未创建。把 12–256 字节的初始密码写入 UTF-8 文件 `secrets/admin-password`。 [材料要求与首次登录](../docs/zh-cn/setup.md#首次启动服务端)
- **客户端**填写 `client.yml` 的 `endpoint`，提供端另填 `relay_endpoint`。把公开根证书、正式设备身份和通信口令配置到 `root`、`identity`、`transport_token_file`。新设备先使用一次性邀请完成报名。 [设备注册](../docs/zh-cn/setup.md#注册并启动客户端)

配置文件内相对路径从该文件所在目录解析。首次启动后，从服务端宿主机访问 `http://127.0.0.1:8443`，用 `admin` 和初始密码登录。重启与升级时保留原数据库和服务端数据目录或容器数据卷。 [server.yml](server.yml) · [client.yml](client.yml) · [远程管理](../docs/zh-cn/faq.md)

## 原生启动

从 GitHub Release 下载所需角色的归档，用同一发行的 `SHA256SUMS` 核对后解压。按上文填写归档中的配置。服务端保留 `server.yml` 旁的 `web/console/dist/`。在各自解压目录执行对应命令。 [GitHub Releases](https://github.com/xigexb2/Tunnel/releases/latest)

```sh
./server --config ./server.yml run
./client --config ./client.yml run
```

Windows 在 PowerShell 中使用 `.\server.exe` 或 `.\client.exe`，其余参数相同。

## Docker 启动

以下命令在 Linux 部署目录执行，使用宿主机网络。服务端文件放在 `server/`，客户端文件放在 `client/`。镜像以 `10001:10001` 运行，配置与凭据须可读取，客户端身份目录须可写。将 `RELEASE_TAG` 替换为所选发行版的标签。

```sh
docker pull docker.io/xigexb/xigexb-tunnels:RELEASE_TAG
docker run -d --name xigexb-tunnel-server --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --env XIGEXB_PORT_PUBLICATION=host --env TUNNEL_DATABASE_URL \
  --mount "type=bind,src=$PWD/server,dst=/run/xigexb,readonly" \
  --mount type=volume,src=xigexb-tunnel-state,dst=/opt/xigexb/data \
  docker.io/xigexb/xigexb-tunnels:RELEASE_TAG \
  run --config /run/xigexb/server.yml --data /opt/xigexb/data --web /opt/xigexb/web/console/dist
```

```sh
docker pull docker.io/xigexb/xigexb-tunnelc:RELEASE_TAG
docker run -d --name xigexb-tunnel-client --network host \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --mount "type=bind,src=$PWD/client,dst=/run/xigexb" \
  docker.io/xigexb/xigexb-tunnelc:RELEASE_TAG \
  run --config /run/xigexb/client.yml
```

## Docker Compose 启动

从同版本的 GitHub Release 下载 Compose 归档，解压后将 `.env.example` 复制为 `.env`，填写所需的 Docker Hub 镜像和版本。外部数据库需设置 `TUNNEL_DATABASE_URL`。同样将服务端和客户端文件分别放在 `server/` 与 `client/`。从 `compose.yaml` 所在目录启动所需角色。 [Compose 模板](compose.yaml) · [环境变量模板](.env.example)

```sh
docker compose pull server
docker compose up -d server
```

```sh
docker compose pull client
docker compose up -d client
```

迁移已有 Compose 部署时，使用 `-p` 或 `COMPOSE_PROJECT_NAME` 沿用原项目名，以继续使用原 `state` 卷。

## 从源码部署

在仓库根目录使用仓库锁定的 Rust 工具链、Node.js 24 和项目指定的 pnpm 版本执行以下命令。 [Rust 工具链](../rust-toolchain.toml) · [前端依赖](../web/console/package.json)

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --locked -p server -p client
```

将 `target/release/` 的程序复制到各自部署目录。复制同仓库下的 `deploy/server.yml`、`deploy/client.yml`，以及服务端所需的 `web/console/dist/`。填好配置后按原生方式启动。只编译客户端时可从仓库根目录执行 `cargo build --release --locked -p client`。 [构建产物布局](../docs/zh-cn/build.md) · [原生启动](#原生启动)
