# PowerShell

[English](../../languages/powershell.md) | **简体中文** | [规范索引](../translations.md)

## 注释与生态库

- 脚本与函数使用基于注释的帮助，写 `.SYNOPSIS`，按需补齐参数、输出、错误与副作用。保留 `#requires` 与脚本参数块位置。 [共同注释要求](documentation.md)
- 区分 Windows PowerShell 5.1 与 PowerShell 7，核对模块可用性。沿用项目的 PSScriptAnalyzer 和 Pester。支持管道输入或 `ShouldProcess` 的命令写清相应行为。 [PowerShell](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_comment_based_help)
