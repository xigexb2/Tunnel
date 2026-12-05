# 跨语言注释与生态入口

[English](../../languages/documentation.md) | **简体中文** | [规范索引](../translations.md)

## 源码注释的共同要求

- 每个新建的手写源码、头文件和模板记录职责、主要功能、实际创建时间、版本、作者。作者取创建文件的主机登录用户名。时间带时区偏移，版本取项目约定或实际包版本。已有文件保留原始归属。确有约束时写注意事项。
- 正文使用简体中文和语言原生注释语法。保留 shebang、编码声明、构建约束和解析指令所需的位置。
- 每个手写函数、方法和静态项说明用途，覆盖公开、私有及测试条目。公开契约写在调用方使用的声明处。按需补齐参数、返回、错误、单位、范围、所有权、副作用、并发和生命周期。
- 关键逻辑就近说明原因、不变量或后果。简单条目一句话，复杂契约按需展开。HTML 等声明式源码说明关键结构、渲染条件和无障碍约定。行为变化时同步核对注释。

## 语言与生态

按项目锁定的语言、SDK 和依赖版本选择参考。各条目包含注释写法、常见框架或库的使用边界，以及相应的验证方式。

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

## 注释示例

Go 保留导出标识符，C 写清缓冲区与单位，JavaScript 说明异步契约，HTML 说明无障碍约束。具体措辞须与实际实现一致。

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
