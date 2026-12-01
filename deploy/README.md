# 部署 Tunnel

[English](README.en.md) · [GitHub Releases](https://github.com/xigexb2/Tunnel/releases/latest)

- **服务端**修改 [server.yml](server.yml) 的 `host`。首次启动准备 `pki/` 下的 `root.pem`、`issuer.pem`、`issuer.key`，以及 `secrets/admin-password`。默认 SQLite。 [准备 CA](../docs/zh-cn/setup.md#首次启动服务端)
- **客户端**修改 [client.yml](client.yml) 的 `endpoint`，提供端另填 `relay_endpoint`。放入 `pki/root.pem` 和 `secrets/transport.token`。 [首次设备报名](../docs/zh-cn/setup.md#注册并启动客户端)

## 原生启动

下载并解压对应发行包，保留随包提供的管理台文件。在各自解压目录执行。Windows 使用 `.\server.exe` 或 `.\client.exe`。

```sh
./server --config ./server.yml run
./client --config ./client.yml run
```

## Docker 启动

使用 Linux 宿主机网络。将文件分别放入 `server/` 和 `client/`。容器用户 `10001:10001` 须能读取文件并写入 `client/device/`。将 `RELEASE_TAG` 换成所选发行标签，执行对应命令。

```sh
docker run -d --pull always --name tunnel-server --network host --cap-drop ALL --security-opt no-new-privileges:true \
  -e XIGEXB_PORT_PUBLICATION=host -e TUNNEL_DATABASE_URL \
  -v "$PWD/server:/run/xigexb:ro" -v xigexb-tunnel-state:/opt/xigexb/data \
  xigexb/xigexb-tunnels:RELEASE_TAG run --config /run/xigexb/server.yml \
  --data /opt/xigexb/data --web /opt/xigexb/web/console/dist

docker run -d --pull always --name tunnel-client --network host --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$PWD/client:/run/xigexb" \
  xigexb/xigexb-tunnelc:RELEASE_TAG run --config /run/xigexb/client.yml
```

## Docker Compose 启动

解压 Compose 发行包，将 `.env.example` 复制为 `.env`，填写同版本镜像标签。文件同样放入 `server/` 或 `client/`，执行对应命令。

```sh
docker compose up -d --pull always server
docker compose up -d --pull always client
```

从服务端主机打开 `http://127.0.0.1:8443`，以 `admin` 登录。升级时保留服务端数据和客户端 `device/`。使用外部数据库时，在 `server.yml` 选择引擎并设置 `TUNNEL_DATABASE_URL`。

## 从源码部署

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --locked -p server -p client
```

在仓库根目录构建，使用 `target/release/` 下的程序，按原生方式启动。 [构建产物布局](../docs/zh-cn/build.md)
