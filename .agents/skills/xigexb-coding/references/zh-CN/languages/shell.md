# Shell / Bash

[English](../../languages/shell.md) | **简体中文** | [规范索引](../translations.md)

## 注释与生态库

- 文件头 `#` 注释放在 shebang 之后。函数及共享常量写明用途，并按需说明参数、标准输出与错误输出、退出状态、影响范围和清理。 [共同注释要求](documentation.md)
- 按实际解释器区分 POSIX sh 和 Bash，保留引用和管道错误语义。用对应 Shell 和项目配置的 ShellCheck、Bats 检查。 [bash-defensive-patterns](https://github.com/wshobson/agents/blob/e66c24f24d475dff3d34cc3042038b4003ced44e/plugins/shell-scripting/skills/bash-defensive-patterns/SKILL.md)
