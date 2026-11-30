# 多平台制品构建与核验

发布候选工作流在同一次 GitHub Actions 运行中，以同一 Git 提交构建五个平台的客户端和两种 Linux 架构的镜像。手动运行使用所选提交。版本标签须与工作区版本一致，例如工作区版本为 0.1.0 时使用 v0.1.0。 [工作流](../../workflows/release-candidate.yml)

客户端归档保留运行权限。每个组件包含构建或运行证据、许可证、依赖锁文件、SPDX 清单、来源和 SHA-256 校验和。镜像组件还记录 OCI 来源标签、镜像 ID 和构建器提供的摘要。汇总核验各组件的来源和文件，生成 release.json、版本说明及全量校验和。SPDX 清单按随组件交付的工作区锁文件生成。

## Linux 集成环境

在构建机上准备 Docker Buildx、Compose、Git、GNU tar、gzip、readelf、Python 3.8 及 Syft 1.57.2。将集成验收用的 Git 归档和校验和一起传到隔离目录。使用锁定的 Git 提交生成归档。

```bash
git archive --format=tar --output=source.tar "$candidate_revision"
sha256sum source.tar > source.tar.sha256
```

在构建机的独立目录核验输入，并运行同一镜像构建和打包脚本。已有隔离安装的 Syft 可通过 TUNNEL_RELEASE_SYFT 选择。

```bash
sha256sum -c source.tar.sha256
mkdir source
tar -xf source.tar -C source
TUNNEL_RELEASE_EXPECTED_REVISION="$candidate_revision" \
  bash source/.github/scripts/release/linux.sh source.tar components amd64
python3 source/.github/scripts/release/assemble.py components assembled \
  --revision "$candidate_revision" --platform-check partial
(cd assembled && sha256sum -c SHA256SUMS)
```

原生 arm64 构建机使用 arm64 参数。x86_64 上构建和验证 arm64 时，构建器须支持执行 arm64 基础镜像，容器验收可按命令参数提供已验证的 QEMU 路径。汇总记录该架构使用仿真执行。完整汇总需要两个原生架构的镜像实测和五个平台的客户端制品。

镜像流程验证实际 ELF 架构、链接方式、运行权限、命令入口，以及 Compose 空卷首次登录和重建后的数据与 CA 保留。macOS 客户端流程额外验证虚拟接口和路由回收。容量、长稳、故障恢复和业务组合的结果随对应制品另存于验收报告。
