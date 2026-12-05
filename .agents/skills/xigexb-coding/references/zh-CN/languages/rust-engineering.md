# Rust 工程实践

[English](../../languages/rust-engineering.md) | **简体中文** | [规范索引](../translations.md)

按变更选择相关章节，并遵循项目工具链、源码限制和中文注释要求。基础约定和 Cargo 产物清理见 [Rust 规范](rust.md)。

## RE01 Cargo 工作区、特性与 lint

- 查看工作区清单、成员 crate、Cargo 配置、工具链、CI 和声明的 `rust-version`。工作区共用 lint 策略时，在 `[workspace.lints]` 定义，通过成员的 `[lints] workspace = true` 继承。例外尽量放在最小范围并说明原因。受支持的编译器识别 `#[expect(...)]` 且需要在 lint 不再触发时收到提示，可优先采用它。
- 按实际目标与工具链验证默认配置和受支持的特性组合。在相关配置上验证声明的最低 Rust 版本。只有特性可以共存时才使用 `--all-features`。若关闭默认特性是受支持的用法，也要纳入 `--no-default-features` 检查。

## RE02 设计与审查 Rust 改动

- 新增类型或 trait 前，明确所有权、生命周期、允许的状态转换及错误语义。状态转换稳定且调用方能从编译期约束获益时，考虑类型状态模式。状态由运行时决定或类型状态会增加使用难度时，使用运行时枚举。
- 公共 API 使用 `iter`、`iter_mut` 和 `into_iter` 表达对应的迭代方式。按契约命名转换方法，包括借用转换 `as_*`、转换 `to_*` 和消耗所有权的转换 `into_*`。在文档中写明示例、可恢复错误和调用方需要知道的 panic 条件。
- 同时核对需求是否满足与 Rust 专项风险。追踪受影响的调用方，检查所有权转移、克隆和分配、API 兼容性及安全不变量。涉及性能结论时，按变更风险提供发布配置下的代表性负载与测量结果。

## RE03 异步所有权与关闭

- 延用项目选择的运行时。Tokio 项目为任务指定负责人，限制并发和队列容量，明确取消如何传播。使用取消令牌时，明确由谁触发、哪些任务监听、在哪等待任务退出。
- 多阶段 I/O 要检查 future 在阶段之间被丢弃时的行为，并按协议保留或恢复部分状态。关闭时停止接收新任务，按队列约定排空或丢弃，检查任务错误与截止时间。另行限制阻塞工作，并处理已启动工作的退出边界。

## RE04 按风险选择验证方式

| 变更 | 验证方式 |
| --- | --- |
| 公开 API 或文档用法 | 用集成测试验证调用方可观察行为，用 doctest 验证可运行示例。测试运行器跳过 doctest 时单独执行。 |
| 解析器、编解码或迁移 | 用表驱动用例检查边界，用属性测试检查不变量。迁移时对同一输入集比较新旧实现。处理不可信输入时，按需进行资源有界的模糊测试，保留能复现问题的回归样本。 |
| unsafe、FFI 或同步 | 在支持的路径使用 Miri，原生集成使用适合目标的 Sanitizer，同步逻辑使用 Loom 原语建模后可用 Loom 验证。记录实际运行的目标、配置和范围。 |
| 热路径 | 用发布配置测量代表性输入，按需记录分配和竞争。 |

用可控的输入、时钟和同步条件复现失败。按可观察行为选择能发现回归的断言。在审查记录中注明命令、特性、目标和实测结果。

## RE05 审查依赖与构建期代码

- 对照 `Cargo.toml` 的声明、`Cargo.lock` 的解析结果以及实际特性与目标。用 `cargo tree -i <crate>` 追踪传递依赖，用 `cargo tree -d` 检查重复项。合并重复版本前核对兼容性和实际构建影响。
- 按项目策略检查公告、许可、来源和维护状态。RustSec 公告可用 `cargo audit` 检查，需要更广泛的依赖策略时可用 `cargo deny`。确认受影响依赖出现在哪些构建中，记录修复措施或接受风险的依据。新依赖的构建脚本和过程宏按构建期可执行代码审查。

## 审阅来源

- [Apollo · Clippy](https://github.com/apollographql/skills/blob/02e1fc572a830921a7109d34b566289d05117389/skills/rust-best-practices/references/chapter_02.md)
- [Apollo · Typestate](https://github.com/apollographql/skills/blob/02e1fc572a830921a7109d34b566289d05117389/skills/rust-best-practices/references/chapter_07.md)
- [rewrite-rs · Testing](https://github.com/rewrite-rs/skills/blob/3401e9684565e101c8da6c196f66c01160f77c9a/skills/workflow/rust-testing/SKILL.md)
- [rewrite-rs · Review](https://github.com/rewrite-rs/skills/blob/3401e9684565e101c8da6c196f66c01160f77c9a/skills/workflow/rust-code-review/SKILL.md)
- [rewrite-rs · Supply chain](https://github.com/rewrite-rs/skills/blob/3401e9684565e101c8da6c196f66c01160f77c9a/skills/misc/rust-supply-chain/SKILL.md)
- [Jeffallan · Rust Engineer](https://github.com/Jeffallan/claude-skills/blob/e03fbee5ab93d4172dedad0019211b9ca9af5ed2/plugin/skills/rust-engineer/SKILL.md)
- [wshobson · Rust Async Patterns](https://github.com/wshobson/agents/blob/e66c24f24d475dff3d34cc3042038b4003ced44e/plugins/systems-programming/skills/rust-async-patterns/SKILL.md)
- [Actionbook · Coding Guidelines](https://github.com/actionbook/rust-skills/blob/5c40d3ad785193231b7d0dbfb8e1eb447e5edd94/skills/coding-guidelines/SKILL.md)
