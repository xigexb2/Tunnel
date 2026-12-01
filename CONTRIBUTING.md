# 参与贡献

开发基于 `main`。每个提交完成一个可独立审查的功能或修复。提交说明采用 `type(scope): 简体中文摘要`。

源码、配置和文档使用 UTF-8 与 LF。代码注释使用简体中文。Rust 沿用仓库锁定的工具链，管理台以 `package.json` 声明的 pnpm 版本和冻结锁文件构建。

调整用户可见功能、CLI、API 或默认值时，同步更新对应的中文与英文文档。 [文档首页](docs/README.md)

提交前运行 `cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings` 和 `pnpm --dir web/console build`。行为改动用本机真实进程复验。临时脚本、日志和执行结果放在 `.ignore/`，设备密钥与部署凭据保存在本机受控目录。
