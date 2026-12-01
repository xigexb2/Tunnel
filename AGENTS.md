# xigexb-tunnel 工程指引

按当前任务加载本机安装的 xigexb-coding、rust-engineer 或 vue-expert 技能。项目本地技能可放在 `.ignore/agents/skills/`。选择中文入口，按需阅读相关参考文档。

| 任务范围 | 技能与项目约定 |
| --- | --- |
| `apps/` 与 `crates/` 的 Rust 开发 | 使用 rust-engineer。沿用 `rust-toolchain.toml` 锁定的工具链和 Tokio。管理 API 沿用 Axum 与 Tower HTTP，传输改动核对任务取消、资源释放和队列上限。 |
| `web/console/` 管理台 | 使用 vue-expert 及 xigexb-coding 的 Web 交互参考。沿用 Vue 3、TypeScript、Pinia、Vite 和 pnpm，优先复用 Ant Design Vue 与 VXE Table。 |
| 隧道协议、WSS、TLS、会话与存储 | 按需读取 xigexb-coding 的协议、安全和数据库参考，核对 `docs/` 中对应的设计约束。 |

代码、脚本和配置采用 UTF-8、LF，代码注释使用简体中文。按改动范围运行格式检查、编译检查、前端构建或实际功能复验，不新增单元测试。

基于 `main` 开发。功能复验通过后按独立改动提交和累计这一批功能完成后统一推送git，采用 `type(scope): 简体中文摘要`。本机验证脚本、日志和过程记录保存在 `.ignore/`。

尽量开多个子agent去并行开发，主agent作为分配任务，监督和汇总以及任务派发