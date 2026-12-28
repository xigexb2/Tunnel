# 正式发布规范

[文档首页](README.md) · [English](../en/release.md) · [构建环境](build.md) · [打包与校验脚本](../../deploy/release/package.py)

以下要求适用于后续正式发布。历史版本的可用平台和文件以对应 GitHub Release 的附件为准。

## 发布清单

每个系统、架构和角色独立打包，共 **6 个客户端包和 4 个服务端包**。macOS 仅发布客户端。

| `RELEASE_OS` | `RELEASE_ARCH` | `client` | `server` | 格式 |
| --- | --- | --- | --- | --- |
| `linux` | `amd64` | 必需 | 必需 | `.tar.gz` |
| `linux` | `arm64` | 必需 | 必需 | `.tar.gz` |
| `windows` | `amd64` | 必需 | 必需 | `.zip` |
| `windows` | `arm64` | 必需 | 必需 | `.zip` |
| `macos` | `amd64` | 必需 | 不发布 | `.tar.gz` |
| `macos` | `arm64` | 必需 | 不发布 | `.tar.gz` |

原生包按 `xigexb-tunnel-vX.Y.Z-<系统>-<架构>-<角色>` 命名，追加表中的扩展名。每包包含对应的可执行文件、同名 YAML 配置和 `LICENSE`。另发布 `xigexb-tunnel-vX.Y.Z-compose.tar.gz`，其中的 Compose 模板跟随 `latest`。

Docker Hub 的客户端仓库 `xigexb/xigexb-tunnelc` 和服务端仓库 `xigexb/xigexb-tunnels` 均须提供 `linux/amd64` 与 `linux/arm64`。在每个仓库内，`latest` 和本次 `vX.Y.Z` 必须指向同一多架构镜像索引。

## 固定版本与构建环境

1. 在 `dev` 核对 `Cargo.toml`、`Cargo.lock`、`web/console/package.json` 的版本，更新中英文发布说明和官网文档。通过构建与功能复验后将 `dev` 合入 `main`，在该提交上创建 `vX.Y.Z` 标签。
2. 从干净检出的同一提交构建全部制品。将该提交的 40 位小写 SHA 设为 `RELEASE_REVISION`。宿主机使用 Python 3.11 或更新版本、Git 和 Docker 调度构建与打包。检出目录须保留 `.git` 和本次标签。汇总目录默认为 `.ignore/release-output`，可用 `RELEASE_OUTPUT` 指定本次发布的独立可写目录。
3. 管理台、原生程序和运行镜像均使用[预制容器](build.md)构建。本机工具链仅供开发辅助。管理台使用 `pnpm install --frozen-lockfile`，Rust 使用 `--locked`。按角色、目标平台、工具链和锁文件隔离缓存。交叉编译前确认目标 SDK、编译器、链接器和原生库匹配，禁止将 Linux 库链接到 Windows 或 macOS 程序中。

## 容器构建与打包

在宿主机的仓库根目录调用[原生包构建脚本](../../deploy/release/build_native.py)。Linux 目标使用相同架构的 Linux 容器，Windows 和 macOS 使用 `linux/amd64` 容器交叉编译。

- Windows 构建前设置 `XWIN_CACHE_DIR`，指向按授权准备好的 Windows SDK 和 MSVC CRT 缓存，供预装的 `cargo-xwin` 使用。
- macOS 构建前设置 `MACOS_SDK_DIR`，指向按授权准备好的 SDK 根目录。脚本将该目录只读挂载到 `/opt/macos-sdk`。
- 要先查看计划，可在单条命令后追加 `--dry-run`。预览不检查 SDK 或缓存是否可用。`--jobs` 限制单个容器的 CPU 和编译并发数，默认 8。可用 `TUNNEL_BUILD_JOB_LIMIT` 降低单次上限。并行执行时应按所有任务的总占用分配资源。

```sh
python deploy/release/build_native.py --os linux --arch amd64
python deploy/release/build_native.py --os linux --arch arm64
python deploy/release/build_native.py --os windows --arch amd64
python deploy/release/build_native.py --os windows --arch arm64
python deploy/release/build_native.py --os macos --arch amd64
python deploy/release/build_native.py --os macos --arch arm64
```

Linux 和 Windows 构建先准备管理台，再编译服务端与客户端。同一提交和构建镜像生成的管理台资源可在多个目标间复用。macOS 只构建客户端。脚本自动设置 `RELEASE_OS`、`RELEASE_ARCH` 和 Rust 目标三元组 `RELEASE_TARGET`，再调用 `package.py native --cross-compiled` 打包。此步骤检查可执行文件架构，跳过执行。目标平台的运行验证应单独记录。

## 发布前验收

汇总六个平台的产物和来源记录后，生成部署包并校验完整清单。

```sh
python deploy/release/package.py compose
python deploy/release/package.py verify-packages
```

校验会比对当前提交、版本标签、锁文件、归档成员、可执行文件架构和来源记录。通过后生成 `SHA256SUMS`，覆盖 11 个归档和 7 份 `provenance-*.json`。将这 18 个文件和校验文件共 **19 个附件** 上传至 GitHub Release 草稿。

参考[部署文档](../../deploy/README.md#从源码部署)中两个角色的构建参数。正式构建时将单平台示例的 `--load` 换成 `--platform linux/amd64,linux/arm64 --output type=oci,dest=<文件路径>`，各角色使用独立输出路径和本次版本标签。使用专用镜像工具将两份完整的多架构索引及其子镜像推送到对应仓库。以下命令使用 `regctl` 读取远端索引，可用 `REGCTL` 指定其路径。

```sh
python deploy/release/package.py verify-images
```

确认两个版本索引均包含所需架构后，将各自的 `latest` 指向已验证的版本索引。然后联合复核归档、已有的 `SHA256SUMS`、版本镜像和 `latest` 摘要。

```sh
python deploy/release/package.py verify-release
```

可用 `verify-images --with-latest` 单独复查镜像。若缺包、缺平台或校验失败，暂停发布。联合复核通过后，核对 GitHub 草稿附件的文件名和摘要，再公开发布说明与附件，最后清理本次构建的临时文件。
