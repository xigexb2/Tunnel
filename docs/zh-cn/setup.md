# 安装与上手

[文档首页](README.md) · [English](../en/setup.md)

## 安装

原生部署使用与系统架构匹配的 `server` 和 `client`。Docker Compose 部署使用 Linux 主机和对应的服务端、客户端镜像。 [部署指南](../../deploy/README.md)

从源码构建需要锁定的 Rust 工具链、Node.js 24 和 pnpm 12.23.0。在仓库根目录执行以下命令。 [Rust 工具链](../../rust-toolchain.toml) · [前端依赖](../../web/console/package.json)

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --workspace --locked
```

程序生成到 `target/release/`，控制台资源生成到 `web/console/dist/`。Windows 的可执行文件带 `.exe`。下文命令假定 `server` 和 `client` 已加入 `PATH`。

## 首次启动服务端

准备离线根 CA。签发时，`offline-root/` 存放根证书 `root.pem` 和对应的无口令 PKCS #8 `root.key`。根证书须为有效自签名 CA，允许签发至少一层中间 CA。用离线根签发在线中间 CA，输出目录 `pki/` 须为新路径。

```sh
server init-pki --offline-root ./offline-root --pki ./pki
```

按模板填写 `server.yml` 中的网关地址和数据库类型。`managed_pki_seed` 指向 `pki/`，`admin_password_file` 指向含 12–256 字节初始密码的文件。根私钥留在离线环境。 [服务端配置模板](../../deploy/server.yml)

源码构建后可将填写好的 `server.yml` 放在仓库根目录，执行 `./target/release/server --config ./server.yml run`。Windows 使用 `target/release/server.exe`。其他部署方式使用部署指南中的启动命令。首次启动初始化数据库、`admin` 账号和网关身份。服务端主机上打开 `http://127.0.0.1:8443`，用 `admin` 和初始密码登录。后续启动需保留原数据库及数据目录或 Compose 的 `state` 卷。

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

在 Compose 部署中，可将三个报名文件放入宿主机的客户端配置目录，用 `docker compose run --rm client` 替换上述命令开头的 `client`，并将文件路径从 `./` 改为容器内的 `/run/xigexb/`。

使用配置中的控制地址启动客户端，在控制台的设备列表确认上线。 [使用示例](examples.md)
