# Shell / Bash

**English** | [简体中文](../zh-CN/languages/shell.md) | [Standards index](../translations.md)

## Comments and ecosystem libraries

- Place `#` header comments after the shebang. Document functions and shared constants, including argument conventions, stdout vs stderr, exit status, affected paths and cleanup. [Shared documentation rules](documentation.md)
- Match POSIX sh or Bash to the actual interpreter. Preserve quoting and pipeline error semantics. Check with the matching shell, ShellCheck and Bats where configured. [bash-defensive-patterns](https://github.com/wshobson/agents/blob/e66c24f24d475dff3d34cc3042038b4003ced44e/plugins/shell-scripting/skills/bash-defensive-patterns/SKILL.md)
