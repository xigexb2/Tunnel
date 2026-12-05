# Rust comments and API documentation

**English** | [简体中文](../zh-CN/languages/rust-comments.md) | [Standards index](../translations.md)

Write handwritten code comments and documentation prose in Simplified Chinese. Preserve Rust identifiers, tool markers, and conventional section headings such as `# Safety`.

## RC01 Required file and item comments

Every newly created `.rs` file must begin with an inner rustdoc header using `//!`. State the file's responsibility and main functionality in one or two concise sentences. Include the actual creation time, the version applicable to the file at creation, and the current host login username as the author. Use the project's version convention, or the owning crate's effective Cargo package version when there is no separate file version. Add notes only when a real constraint warrants one. Use a timestamp with a time-zone offset to make the creation time unambiguous.

```text
//! <文件职责和主要功能>
//!
//! 创建时间：<实际创建时间，含时区偏移>
//! 版本：<实际版本>
//! 作者：<当前主机登录用户名>
//! 注意事项：<适用时填写具体约束，否则省略此行>
```

- **Every function must have `///` documentation**, including private functions, helper functions, trait methods, implementations, and test functions. Start with a concise standalone summary. Add parameters, units, valid ranges, return semantics, ownership, and side effects when they matter to the contract. For a trait method implementation, refer to the trait contract and document any implementation-specific behavior.
- **Every static item must have `///` documentation**, including private statics and statics scoped inside functions. State its purpose and meaning. Include relevant units, initialization, mutability, or synchronization constraints. Apply the same rule to constants and associated constants. Document the domain meaning and invariants of fields and variants where applicable.
- **Comment key logic with `//` immediately beside the code it explains.** Explain the reason, invariant, or consequence of the step. Typical cases include protocol branches, state transitions, boundary checks, and resource release.
- Use the completeness of Javadoc with native rustdoc syntax. A straightforward item can take one sentence. Expand only where the caller or maintainer needs the detail. Keep comments synchronized with behavior and remove stale explanations or commented-out code.

## RC02 Document observable behavior

| Heading | Content |
| --- | --- |
| `# Errors` | Conditions that produce errors and matchable variants where exposed |
| `# Panics` | Inputs or violated preconditions that can cause a panic |
| `# Safety` | Caller obligations for unsafe APIs or implementor obligations for unsafe traits |
| `# Cancel safety` | For cancellation-sensitive async operations, what happens when the future is dropped, what progress is retained and how to retry or resume |
| `# Examples` | Supported usage and its observable result |

Add sections where applicable. Document ordering, blocking, allocation and complexity when callers depend on them. Link related items using rustdoc intra-doc links. Cite the protocol or specification behind externally defined constraints.

## RC03 Justify unsafe locally

Place a Simplified Chinese `// SAFETY:` explanation immediately before each unsafe block or unsafe implementation. Name the relevant preconditions and how code or the caller contract establishes them. Account for applicable alignment, initialization, bounds, aliasing, lifetimes and concurrency, including constraints that still apply at zero length. Review the public contract and local justification together when either changes.

## RC04 Verify docs and examples

Use runnable doctests for normal examples, `no_run` when runtime prerequisites cannot be assumed, and `compile_fail` for intentional compile-time rejection. Check that a compile-fail example fails for the documented reason. Hide setup with `# ` where the rendered example remains understandable. Run `cargo test --doc` and `cargo doc --no-deps` for affected libraries as applicable. Check links and rendered contracts using the relevant features and target.

## RC05 Document protocol and I/O boundaries

| Contract | What the comment must make clear when applicable |
| --- | --- |
| Entry points and validation | In module docs, name the supported transports and where identity checks apply. For a public entry point, document accepted input, how branches are selected, and which layer enforces each restriction. Verify that all branches covered by a shared claim behave accordingly. |
| Submission and success | Name the completion point represented by success, such as local enqueue, flush, local write completion, peer acknowledgment, or business completion. Identify when sequence numbers or other observable state advance. |
| Deadline, cancellation, and retry | State which stages the deadline covers and which layer owns it. In `# Cancel safety`, explain whether queued work, sequence changes, consumed bytes, or partial writes can survive cancellation. State how callers should proceed after timeout or cancellation, including when reuse or retry depends on the connection state or deduplication. |
| EOF, half-close, and shutdown | Explain the meaning of each return value, including `Ok(None)` or a boolean. Distinguish a close frame, end of stream, one-direction EOF, and an error where the API exposes them. State which direction continues after a half-close, what happens to the sibling future on error, and when ownership or resource release takes effect. |
| Metering and callbacks | State byte units, direction relative to a named endpoint, whether framing overhead is included, and when the callback fires. Describe how partial writes or failures are counted where they affect the result. |
| Configuration and platform effects | Distinguish applying an option from the operation it affects. Document when the effect occurs, relevant platform conditions, and whether a configuration error is returned or handled locally. |

Examples for code review

- For a send API that advances its sequence after enqueue, a timeout while flushing may leave the sequence advanced and delivery unknown. Document that state and the verified recovery behavior in the caller. A protocol acknowledgment needs its own contract.
- If a receive API maps both a close frame and stream termination to `Ok(None)`, name both cases. If a socket option affects a later close, describe the effect at close and the error that setting the option can return.

Check each documented guarantee against the relevant branches, call sites and dependency contracts. When behavior and docs disagree, identify the actual enforcement point or the implementation gap before documenting a guarantee.

## Example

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

## Reviewed sources

- [Rustdoc · Writing documentation](https://github.com/rust-lang/rust/blob/3f08767596ead75d75e774dc6427ebaae2ece8a4/src/doc/rustdoc/src/how-to-write-documentation.md)
- [Rustdoc · Doctests](https://github.com/rust-lang/rust/blob/3f08767596ead75d75e774dc6427ebaae2ece8a4/src/doc/rustdoc/src/write-documentation/documentation-tests.md)
- [Rust standard library · Slice safety contracts](https://github.com/rust-lang/rust/blob/3f08767596ead75d75e774dc6427ebaae2ece8a4/library/core/src/slice/raw.rs)
- [Rust API Guidelines · Documentation](https://github.com/rust-lang/api-guidelines/blob/97a0969cb07fe4cabb0eed8a56234053f47d83dc/src/documentation.md)
- [Tokio · AsyncReadExt cancellation](https://github.com/tokio-rs/tokio/blob/d64421a1fcd56d17b6a6347935246fbd22052b74/tokio/src/io/util/async_read_ext.rs)
- [Apollo · Comments vs Documentation](https://github.com/apollographql/skills/blob/02e1fc572a830921a7109d34b566289d05117389/skills/rust-best-practices/references/chapter_08.md)
