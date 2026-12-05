# Rust 注释与 API 文档

[English](../../languages/rust-comments.md) | **简体中文** | [规范索引](../translations.md)

手写代码注释及文档正文使用简体中文。Rust 标识符、工具标记和 `# Safety` 等惯用章节标题保留原名。

## RC01 文件头与条目的必备注释

每个新建的 `.rs` 文件都必须在文件顶部使用 `//!` 写文件头。用一两句简体中文说明文件职责和主要功能，同时记录实际创建时间、创建时适用的版本以及当前主机登录用户名。版本按项目约定填写，没有单独的文件版本时取所属 crate 在 Cargo 中的实际包版本。注意事项仅在确有约束时填写。创建时间使用带时区偏移的时间戳。

```text
//! <文件职责和主要功能>
//!
//! 创建时间：<实际创建时间，含时区偏移>
//! 版本：<实际版本>
//! 作者：<当前主机登录用户名>
//! 注意事项：<适用时填写具体约束，否则省略此行>
```

- **每个函数都必须写 `///` 文档**，包括私有函数、辅助函数、trait 方法、方法实现和测试函数。首句写清用途。参数单位、有效范围、返回值语义、所有权和副作用影响契约时应写明。实现 trait 方法时，可引用 trait 契约，并补充本实现特有的行为。
- **每个静态项都必须写 `///` 文档**，包括私有静态项和函数内的静态项。说明其用途和含义，按需写清单位、初始化、可变性和同步约束。常量和关联常量也按此要求说明。字段和枚举变体按需说明业务含义与不变量。
- **函数关键逻辑必须紧邻写 `//` 注释**，说明这一步的原因、维护的不变量或产生的影响。常见场景包括协议分支、状态转换、边界判断和资源回收。
- 注释完整程度参照 Javadoc，使用 Rust 原生 rustdoc 语法。简单条目用一句话写清楚，复杂契约按调用方和维护者实际需要展开。行为变化时同步更新注释并移除过时说明和注释掉的旧代码。

## RC02 写清可观察契约

| 章节 | 内容 |
| --- | --- |
| `# Errors` | 触发错误的条件，以及公开的可匹配错误变体 |
| `# Panics` | 哪些输入或前置条件被违反时会触发 panic |
| `# Safety` | unsafe API 的调用方义务，或 unsafe trait 的实现方义务 |
| `# Cancel safety` | 对取消敏感的异步操作，说明 future 被丢弃后的行为、保留的进度及重试或续作方式 |
| `# Examples` | 展示受支持的调用方式和可观察结果 |

按契约需要增加章节。调用方依赖顺序、阻塞、分配或复杂度时，明确这些性质。关联条目使用 rustdoc 项内链接。约束来自外部协议时，注明规范出处。

## RC03 为每处 unsafe 写明安全依据

每个 unsafe 块或 unsafe 实现前紧邻写简体中文 `// SAFETY:`，说明具体前提以及由哪段代码或调用方契约保证。按操作核对对齐、初始化、边界、别名、生命周期与并发条件，包括长度为零时仍然成立的约束。公开契约或实现发生变化时，同步复核两处说明。

## RC04 复验文档与示例

普通示例使用可运行的 doctest，无法保证具备运行条件时使用 `no_run`。需要演示编译期拒绝时使用 `compile_fail`，并核对失败原因。用 `# ` 隐藏准备代码时，保留理解示例所需的信息。按受影响库、特性与目标运行 `cargo test --doc` 和 `cargo doc --no-deps`，检查链接和实际渲染的契约。

## RC05 写清协议与 I/O 边界

| 契约 | 注释在适用时必须写清的内容 |
| --- | --- |
| 接入与校验 | 模块文档列出支持的传输方式及身份校验适用范围。公开入口说明接受哪些输入、如何选择分支、由哪一层执行限制。注释声称各分支遵循同一限制时，逐条核对实现。 |
| 提交与成功 | 写明成功返回对应的完成点，例如本地入队、刷新、写入完成、对端确认或业务处理完成。说明帧序号等可观察状态何时推进。 |
| 超时、取消与重试 | 写明期限覆盖哪些阶段、由哪一层负责。在 `# Cancel safety` 中说明取消后是否可能留下已入队帧、已推进序号、已消费数据或部分写入。说明超时或取消后调用方如何处理，以及复用连接或重试依赖的状态与去重条件。 |
| EOF、半关闭与关闭 | 说明 `Ok(None)`、布尔值等返回值各自代表什么。按接口可观察行为区分关闭帧、底层流结束、单方向 EOF 和错误。写明半关闭后哪一侧继续转发、一侧失败时另一侧如何退出，以及资源在哪个动作后释放。 |
| 计量与回调 | 写明字节单位、上传下载以哪一端为参照、是否包含帧头等开销，以及回调在哪个阶段触发。部分写入或失败会影响计量时，明确它们如何计入。 |
| 配置与平台效果 | 写明函数设置了什么选项、实际效果何时发生、依赖哪些平台条件，以及设置失败是返回错误还是在函数内处理。 |

审查示例

- 若发送接口在入队后推进序号，刷新期间超时可能留下已推进的序号，交付结果也可能未知。文档应说明这个状态和经调用方验证的恢复方式。需要对端确认时，单独说明确认契约。
- 若接收接口把关闭帧和底层流结束都映射为 `Ok(None)`，应列出两种情形。若套接字选项在后续关闭时生效，应说明触发时机及设置选项可能返回的错误。

逐项用实际分支、调用方和依赖库契约核对注释里的保证。文档与实现不一致时，先确认限制实际在哪一层执行，或定位实现缺口，再落笔写保证。

## 示例

````rust
/// 读取指针指向的字节。
///
/// # Safety
///
/// 调用方必须保证 `ptr` 指向一个已初始化且可读取的字节，
/// 并保证读取期间没有并发写入。
///
/// # Examples
///
/// ```
/// # use rust_comments_example::read_byte;
/// let byte = 7_u8;
/// // SAFETY: 指针来自有效的局部变量，且读取期间没有写入。
/// let actual = unsafe { read_byte(&raw const byte) };
/// assert_eq!(actual, 7);
/// ```
pub unsafe fn read_byte(ptr: *const u8) -> u8 {
    // SAFETY: 调用方保证指针指向可读取的已初始化字节，且读取期间没有并发写入。
    unsafe { ptr.read() }
}
````

## 审阅来源

- [Rustdoc · Writing documentation](https://github.com/rust-lang/rust/blob/3f08767596ead75d75e774dc6427ebaae2ece8a4/src/doc/rustdoc/src/how-to-write-documentation.md)
- [Rustdoc · Doctests](https://github.com/rust-lang/rust/blob/3f08767596ead75d75e774dc6427ebaae2ece8a4/src/doc/rustdoc/src/write-documentation/documentation-tests.md)
- [Rust standard library · Slice safety contracts](https://github.com/rust-lang/rust/blob/3f08767596ead75d75e774dc6427ebaae2ece8a4/library/core/src/slice/raw.rs)
- [Rust API Guidelines · Documentation](https://github.com/rust-lang/api-guidelines/blob/97a0969cb07fe4cabb0eed8a56234053f47d83dc/src/documentation.md)
- [Tokio · AsyncReadExt cancellation](https://github.com/tokio-rs/tokio/blob/d64421a1fcd56d17b6a6347935246fbd22052b74/tokio/src/io/util/async_read_ext.rs)
- [Apollo · Comments vs Documentation](https://github.com/apollographql/skills/blob/02e1fc572a830921a7109d34b566289d05117389/skills/rust-best-practices/references/chapter_08.md)
