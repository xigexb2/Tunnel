# 正式发布规范

[文档首页](README.md) · [English](../en/release.md) · [构建环境](build.md) · [打包与校验脚本](../../deploy/release/package.py)

以下要求适用于后续正式发布。历史版本的可用平台和文件以对应 GitHub Release 的附件为准。

## 发布清单

Linux、Windows 和 macOS 均须发布 `amd64` 和 `arm64` 的客户端、服务端及 Endpoint。每个系统、架构和角色独立打包，共 **6 个客户端包、6 个服务端包和 6 个 Endpoint 包**。任一组合缺失时暂停正式发布。

| `RELEASE_OS` | `RELEASE_ARCH` | `client` | `server` | `endpoint` | 格式 |
| --- | --- | --- | --- | --- | --- |
| `linux` | `amd64` | 必需 | 必需 | 必需 | `.tar.gz` |
| `linux` | `arm64` | 必需 | 必需 | 必需 | `.tar.gz` |
| `windows` | `amd64` | 必需 | 必需 | 必需 | `.zip` |
| `windows` | `arm64` | 必需 | 必需 | 必需 | `.zip` |
| `macos` | `amd64` | 必需 | 必需 | 必需 | `.tar.gz` |
| `macos` | `arm64` | 必需 | 必需 | 必需 | `.tar.gz` |

原生包按 `xigexb-tunnel-vX.Y.Z-<系统>-<架构>-<角色>` 命名，追加表中的扩展名。每包包含对应的可执行文件、同名 YAML 配置和 `LICENSE`。另发布 `xigexb-tunnel-vX.Y.Z-compose.tar.gz`，其中的 Compose 模板跟随 `latest`。

Docker Hub 的客户端仓库 `xigexb/xigexb-tunnelc`、服务端仓库 `xigexb/xigexb-tunnels` 和 Endpoint 仓库 `xigexb/xigexb-tunnela` 均须提供 `linux/amd64` 与 `linux/arm64`。在每个仓库内，`latest` 和本次 `vX.Y.Z` 必须指向同一多架构镜像索引。

## 固定版本与构建环境

1. 在 `dev` 核对 `Cargo.toml`、`Cargo.lock`、`web/console/package.json` 的版本，更新中英文发布说明和官网文档。通过构建与功能复验后将 `dev` 合入 `main`，在该提交上创建 `vX.Y.Z` 标签。
2. 从干净检出的同一提交构建全部制品。将该提交的 40 位小写 SHA 设为 `RELEASE_REVISION`。宿主机使用 Python 3.11 或更新版本、Git 和 Docker 调度构建与打包。检出目录须保留 `.git` 和本次标签。汇总目录默认为 `.ignore/release-output`，可用 `RELEASE_OUTPUT` 指定本次发布的独立可写目录。
3. 管理台、原生程序和运行镜像均使用[预制容器](build.md)构建，压缩与归档校验在独立的断网打包容器内完成。管理台使用 `pnpm install --frozen-lockfile`，Rust 使用 `--locked`。按角色、目标平台、工具链和锁文件隔离缓存。交叉编译前确认目标 SDK、编译器、链接器和原生库匹配，禁止将 Linux 库链接到 Windows 或 macOS 程序中。
4. 确认所需构建镜像和 `packager` 镜像的版本与[镜像锁文件](../../deploy/build/images.lock.json)中的摘要匹配。缺少摘要时暂停正式构建。可用 `--local-images` 在本地验证原生构建、打包和归档检查，输出固定写入 `.ignore/local-build-output`。正式发布须使用已锁定的镜像重新构建。

## 容器构建与打包

在宿主机的仓库根目录调用[原生包构建脚本](../../deploy/release/build_native.py)。Linux 目标使用相同架构的 Linux 容器，Windows 和 macOS 使用 `linux/amd64` 容器交叉编译。

- Windows 两端的构建镜像内置 Windows SDK 10.0.26100.9457、MSVC CRT 14.52.37029 及运行时 DLL，直接使用 `cargo-xwin` 和 `clang-cl` 交叉编译，无需挂载 Windows 工具链。Linux 和 Windows 服务端都使用 libxml2 2.15.4，Windows 版本静态链接该库。
- macOS 两种架构均须提供独立的客户端和服务端构建镜像。制备客户端构建镜像时，通过 `MACOS_SDK_DIR` 提供授权的 [macOS SDK 27.3](build.md#macos-sdk-与目标架构)。同架构的服务端构建镜像继承该 SDK，并预置 libxml2 2.15.4 静态库。制备服务端镜像和编译两端程序均无需挂载宿主机 SDK。所有构建镜像均支持匿名只读访问，上传需提供写入凭据。分发含 SDK 的镜像前须核对实际分发授权。
- 要先查看计划，可在单条命令后追加 `--dry-run`。预览不检查 SDK 或缓存是否可用。`--jobs` 限制单个容器的 CPU 和编译并发数，默认 8。可用 `TUNNEL_BUILD_JOB_LIMIT` 降低单次上限。并行执行时应按所有任务的总占用分配资源。

```sh
python deploy/release/build_native.py --os linux --arch amd64
python deploy/release/build_native.py --os linux --arch arm64
python deploy/release/build_native.py --os windows --arch amd64
python deploy/release/build_native.py --os windows --arch arm64
python deploy/release/build_native.py --os macos --arch amd64
python deploy/release/build_native.py --os macos --arch arm64
```

每个目标先准备管理台，再编译服务端、客户端和 Endpoint。同一提交和构建镜像生成的管理台资源可在多个目标间复用。脚本设置 `RELEASE_OS`、`RELEASE_ARCH` 和 Rust 目标三元组 `RELEASE_TARGET`，再由[打包脚本](../../deploy/release/packager.py)将程序目录只读挂载到断网容器。容器执行 `package.py native --cross-compiled`，检查可执行文件架构并压缩归档。此步骤跳过程序执行，目标平台的运行验证应单独记录。

## 发布前验收

汇总六个平台的产物和来源记录后，在仓库根目录调用以下命令。脚本会启动断网容器生成 Compose 包并校验完整清单。

```sh
python deploy/release/package.py compose
python deploy/release/package.py verify-packages
python deploy/release/package.py verify-archives
```

`verify-packages` 比对当前提交、版本标签、锁文件、归档成员、可执行文件架构和来源记录。macOS 程序还须通过 Mach-O 文件类型和 `LC_BUILD_VERSION` 检查，确认目标平台为 macOS 且 SDK 版本为 27.3。通过后生成 `SHA256SUMS`，覆盖 19 个归档（18 个原生程序包、1 个 Compose 包）及 7 份 `provenance-*.json`。`verify-archives` 以只读方式复核归档和已有的校验文件。将这 26 个文件和校验文件共 **27 个附件** 上传至 GitHub Release 草稿。

参考[部署文档](../../deploy/README.md#从源码部署)中三个角色的构建参数。正式构建时将单平台示例的 `--load` 换成 `--platform linux/amd64,linux/arm64 --output type=oci,dest=<文件路径>`，各角色使用独立输出路径和本次版本标签。使用专用镜像工具将三份完整的多架构索引及其子镜像推送到对应仓库。以下命令使用 `regctl` 读取远端索引，可用 `REGCTL` 指定其路径。

```sh
python deploy/release/package.py verify-images
```

确认两个版本索引均包含所需架构后，将各自的 `latest` 指向已验证的版本索引。联合复核时，断网容器检查归档和已有的 `SHA256SUMS`，宿主机使用 `regctl` 检查远端版本镜像及 `latest` 的摘要。镜像仓库凭据留在宿主机。

```sh
python deploy/release/package.py verify-release
```

可用 `verify-images --with-latest` 单独复查镜像。若缺包、缺平台或校验失败，暂停发布。联合复核通过后，核对 GitHub 草稿附件的文件名和摘要，再公开发布说明与附件，最后清理本次构建的临时文件。
