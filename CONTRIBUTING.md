# 参与贡献

日常开发使用 `dev`。明确要求单独分支时，从 `dev` 创建功能或修复分支。每个提交完成一个可独立审查的改动，提交说明采用 `type(scope): 摘要`，摘要可用简体中文或英文。

源码、配置和文档使用 UTF-8 与 LF。代码注释使用简体中文。Rust 沿用仓库锁定的工具链，管理台以 `package.json` 声明的 pnpm 版本和冻结锁文件构建。

调整用户可见功能、CLI、API 或默认值时，同步更新对应的中文与英文文档。 按改动涉及的实际 CLI 帮助、OpenAPI 输出、部署模板或运行行为核对对应的官网页面。涉及已发行版本时，以发行标签的源码与配置为准。 [文档首页](docs/README.md)

Rust 改动运行 `cargo fmt --all --check` 与 `cargo clippy --workspace --all-targets --locked -- -D warnings`，管理台改动运行 `pnpm --dir web/console build`，官网改动构建并检查双语导航和链接。行为改动用本机真实进程复验。临时脚本、日志和执行结果放在 `.ignore/`，设备密钥与部署凭据保存在本机受控目录。
