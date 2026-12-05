# Language documentation and ecosystems

**English** | [简体中文](../zh-CN/languages/documentation.md) | [Standards index](../translations.md)

## Shared source documentation rules

- Every new handwritten source file, header, or template records its responsibility, main functionality, actual creation time, version, and author. Use the login username on the host creating the file. Include the time-zone offset and the project-defined or actual package version. Preserve existing attribution. Include notes when constraints apply.
- Write in Simplified Chinese using native comment syntax. Preserve required placement of shebangs, encoding declarations, build constraints, and parser directives.
- Explain every handwritten function, method, and static item, including public, private, and test items. Put public contracts at the declarations callers use. Explain parameters, results, errors, units, ranges, ownership, side effects, concurrency, and lifecycle as applicable.
- Explain key decisions, invariants, or effects near the relevant code. Use one sentence when sufficient and expand complex contracts as needed. For declarative files such as HTML, explain significant structure, rendering conditions, and accessibility constraints. Review comments when behavior changes.

## Languages and ecosystems

Use the project's pinned language, SDK, and dependency versions. Each entry covers comment syntax, contracts for common frameworks or libraries, and relevant verification.

- [Java](java.md)
- [Go](go.md)
- [C](c.md)
- [C++](cpp.md)
- [Rust](rust.md)
- [JavaScript](javascript.md)
- [TypeScript](typescript.md)
- [Vue](vue.md)
- [HTML/CSS](html-css.md)
- [Python](python.md)
- [Kotlin](kotlin.md)
- [Swift](swift.md)
- [SQL](sql.md)
- [C#](csharp.md)
- [PHP](php.md)
- [Ruby](ruby.md)
- [Shell / Bash](shell.md)
- [PowerShell](powershell.md)
- [Dart](dart.md)
- [Scala](scala.md)
- [Lua](lua.md)
- [Zig](zig.md)

## Comment examples

Go uses the exported name, C documents buffer ownership and units, JavaScript documents the async contract, and HTML explains the accessibility constraint. The wording must match the actual implementation.

```text
// ParseTimeout 将毫秒转换为时长，超出允许范围时返回错误
```

```text
/**
 * 读取最多 capacity 字节到调用方提供的缓冲区
 * @param[out] buffer 可写缓冲区
 * @param[in] capacity 缓冲区容量，单位为字节
 * @return 已读取的字节数，失败时返回负错误码
 */
```

```text
/**
 * 提交筛选请求，返回当前筛选条件对应的结果
 * @param {AbortSignal} signal 用于取消尚未完成的请求
 * @returns {Promise<Array<object>>} 响应解析完成后的列表
 */
```

```text
<!-- 保留此状态区，使加载完成后的文本更新可由辅助技术读取 -->
```
