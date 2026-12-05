# Lua

**English** | [简体中文](../zh-CN/languages/lua.md) | [Standards index](../translations.md)

## Comments and ecosystem libraries

- Use `--` or the project's LuaLS annotations. Document functions, module-level values and metatable contracts, including nil behavior and multiple return values when relevant. [Shared documentation rules](documentation.md)
- Check the actual Lua, LuaJIT or embedded host version. For OpenResty or Neovim, document legal calling phases and callback context. Use the project's analyzer and host smoke checks. [Lua](https://www.lua.org/manual/5.4/manual.html)
