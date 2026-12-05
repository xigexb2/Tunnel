# C++

[English](../../languages/cpp.md) | **简体中文** | [规范索引](../translations.md)

所有包/目录直接同类源码最多 20 个，测试、声明与第一方生成文件合并计数；设计时按职责划分子包，遵守 [统一目录规范](../directory-structure.md)

## CXX01 标准与模型

- 明确 C++ 标准、标准库实现、ABI、异常/RTTI 策略和最低编译器，单文件最多 360 行
- 按领域划分命名空间与模块，头文件自包含；不在公共头文件使用 `using namespace`
- 优先值语义和 Rule of Zero；资源拥有类需要时一致定义或删除复制与移动操作
- 以 RAII 管理内存、句柄、锁、映射和事务保护；析构通常不能抛异常
- 类继承表达可替换的多态契约；通过基类删除时析构契约必须正确
- 接口准确表达可空性、借用、所有权和错误，避免原始指针隐式转移所有权

## CXX02 内存与生命周期

- 独占所有权优先 `unique_ptr`；确需共享时使用 `shared_ptr`，处理循环引用
- 原始指针、引用、`span`、`string_view` 可以表达借用，但不延长底层生命周期
- 禁止返回悬挂引用或视图，异步 lambda 不捕获已离开作用域对象的引用
- 记录容器扩容、删除、移动造成的迭代器、指针和视图失效
- 非平凡对象不通过 `memset`、字节复制或随意类型重解释管理生命周期
- 移动后的对象只依赖其保证的有效状态，不能假定容器必然为空
- 自定义分配器、placement new、union 和内存序列化必须检查对齐与对象生命周期
- 资源池与 arena 明确线程归属、失效时刻和逃逸对象约束

## CXX03 错误与类型

- 采用项目一致的异常或显式结果策略；支持时可评估 `std::expected`，不能假定旧工具链可用
- 异常路径提供基本或强保证，禁止析构展开期间再次抛出；`noexcept` 反映真实契约
- 使用 `enum class`、显式转换和范围校验；避免窄化与有符号/无符号混算
- 模板和 concept 表达真实约束，减少难以诊断的过度元编程
- 不为了减少几次复制引入无法验证的生命周期关系；先测量再采用复杂表达式模板

## CXX04 并发

- 线程和异步任务有所有者，优先可自动加入的封装；停止令牌需要业务代码协作响应
- 互斥量使用作用域锁，多个锁采用已定义顺序或适用的无死锁获取机制
- 条件变量等待有谓词，处理虚假唤醒；通知不能代替受保护状态
- 原子变量的内存序依据数据发布关系证明，不能仅因 x86 上可运行而使用 relaxed
- 无锁不等于无等待，也不等于低延迟；内存回收、ABA、饥饿与平台进展保证需说明
- `shared_ptr` 控制块安全不意味着被指向对象并发访问安全

## CXX05 验证

- 使用项目 `clang-format`、`clang-tidy` 与编译数据库，不无差别重排全仓库
- CMake presets、构建类型和工具链明确；支持环境执行 ASan/UBSan 与独立 TSan
- 测试真实行为与资源回收，解析器使用 fuzz，复杂算法与朴素实现差分验证
- 基准避免死代码消除、错误计时和 Debug 构建，记录分配、缓存与锁竞争
- C++ Core Guidelines 是工程指南，不能冒充 ISO C++ 语言标准

权威依据见 [来源索引](../sources.md)：ISO C++、C++ Core Guidelines、SEI CERT C++、编译器文档。

## 注释与生态库

- 文件头、函数、方法、静态成员和常量使用项目的 Doxygen 或原生文档约定。公开契约写在声明处。按需说明所有权转移、引用或视图失效、模板约束、异常和线程安全。 [共同注释要求](documentation.md)
- 使用 STL 或 Boost 时核对迭代器、视图和分配器的生命周期。Qt 注明对象归属与线程亲和性。沿用项目的 CMake 预设或构建系统，目标支持时按需运行 Sanitizer。 [cpp-pro](https://github.com/Jeffallan/claude-skills/blob/e03fbee5ab93d4172dedad0019211b9ca9af5ed2/plugin/skills/cpp-pro/SKILL.md) · [memory-safety-patterns](https://github.com/wshobson/agents/blob/e66c24f24d475dff3d34cc3042038b4003ced44e/plugins/systems-programming/skills/memory-safety-patterns/SKILL.md)
