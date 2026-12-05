# PowerShell

**English** | [简体中文](../zh-CN/languages/powershell.md) | [Standards index](../translations.md)

## Comments and ecosystem libraries

- Use comment-based help for functions and scripts. Include `.SYNOPSIS` and document parameters, output, errors and side effects when relevant. Preserve `#requires` and script parameter placement. [Shared documentation rules](documentation.md)
- Distinguish Windows PowerShell 5.1 from PowerShell 7 and check module availability. Use PSScriptAnalyzer and Pester as configured. Document pipeline input and `ShouldProcess` behavior for commands that support it. [PowerShell](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_comment_based_help)
