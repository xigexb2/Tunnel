# Frontend comments and API documentation

**English** | [简体中文](../zh-CN/languages/frontend-comments.md) | [Standards index](../translations.md)

Write handwritten comments in Simplified Chinese. Match the completeness of Java and Rust API documentation using native frontend syntax. Use one sentence for a straightforward item and explain complex contracts to the extent callers and maintainers need.

## FC01 New source file headers

Every new frontend source file must state its responsibility, main functionality, actual creation time, version, and author. Use the current host login username as the author and include the time-zone offset in the timestamp. Follow the project's version convention, or use the actual version of the owning frontend package or application when there is no separate file version. Add notes for applicable constraints.

- Use a top-of-file documentation comment in JavaScript, TypeScript, JSX, and TSX. Preserve required shebang or tool directive placement.
- Use `<!-- … -->` in Vue single-file components and HTML. Put one header before the Vue top-level blocks. Follow the project's placement rules for HTML doctypes and tool directives.
- Use the applicable stylesheet syntax for CSS, SCSS, and Less. The portable form is `/* … */`. Preserve required encoding statement or tool directive placement.

## FC02 Functions and static members

- Document the purpose of every handwritten function or method, including public APIs, private helpers, component methods, business callbacks, composables, hooks, and test functions. Use `/** … */` for reusable functions, methods, and named callbacks. An inline callback can have its purpose documented next to the identifiable binding or call.
- Document static members, module-level domain constants, and configuration constants. Include defaults, units, ranges, sources, mutability, and ownership of shared state where relevant.
- Use project-supported JSDoc tags in JavaScript. In TypeScript, keep types in signatures and use JSDoc or project-supported TSDoc for semantics the signatures do not express. Use `@param`, `@returns`, and `@throws` where needed and match the actual inputs, results, and errors. For async functions, clarify Promise completion, cancellation, and observable failures.

## FC03 Components, templates, and key logic

- Document a component's responsibility and the caller-facing contracts of its props, emits, slots, and exposed methods. State relevant defaults, units, trigger timing, and interaction constraints. Use the syntax of the script, template, or style block in a Vue SFC.
- Comment key logic close to the implementation. Explain the reason, invariant, or observable consequence for request races, cancellation and retries, state transitions, authorization branches, conversion boundaries, and resource cleanup.
- Document important template rendering conditions or accessibility constraints. Explain the rationale for stylesheet tokens, breakpoints, cascade order, or compatibility handling. Keep debugging details and sensitive information in appropriate internal records.

## File header example

```text
/**
 * <文件职责和主要功能>
 *
 * 创建时间：<实际创建时间，含时区偏移>
 * 版本：<实际版本>
 * 作者：<当前主机登录用户名>
 * 注意事项：<确有约束时填写>
 */
```
