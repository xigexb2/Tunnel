# SQL 与数据库方言

[English](../../languages/sql.md) | **简体中文** | [规范索引](../translations.md)

所有包/目录直接同类源码最多 20 个，测试、声明与第一方生成文件合并计数；设计时按职责划分子包，遵守 [统一目录规范](../directory-structure.md)

SQL 是声明式语言，正确性取决于数据模型、NULL、事务和方言。持久化整体设计另见 [数据库](../engineering/database.md)。

- 明确 PostgreSQL、MySQL、SQL Server、Oracle 或 SQLite 及其具体版本，不混用方言与隔离语义
- 输入数据使用驱动参数绑定；MyBatis 值用 `#{}`，不得将用户值放入 `${}`
- 表名、列名和排序方向不能作为普通值绑定，必须由服务端映射到允许的标识符集合
- 查询列明确，避免意外扩大数据暴露与传输；小型受控诊断查询按实际场景判断
- NULL 用其三值逻辑推理，检查 `NOT IN`、比较、聚合和 outer join 的空值行为
- JOIN、WHERE 与 HAVING 的过滤位置影响结果，不能只为了执行计划随意移动
- 分页必须具有稳定且足够唯一的排序，深分页评估 keyset，明确并发变更下的可见性
- 批量写入控制事务时长、绑定参数数、报文大小和锁范围
- 更新和删除有租户与业务范围条件，检查影响行数并处理乐观锁冲突
- 唯一、外键和 CHECK 等约束用于数据库可表达的不变量，不能只依赖应用先查后写
- 时间、金额、ID 与 JSON 使用适合业务的类型，字符集与排序规则要核对
- `EXPLAIN ANALYZE` 可能实际执行 SQL，写操作和高成本查询必须按环境及授权选择安全验证方式
- 索引与统计信息根据真实查询和写入成本评估，不因出现顺序扫描就认定有错误
- 迁移、存储过程和触发器必须说明执行与回滚边界；不留下 SQL 留底文件
- 对 DDL 的事务能力、隐式提交、在线建索引和锁行为以具体数据库文档为准

本 Skill 不自动生成 `.sql` 文件；正式迁移如需此类文件，遵守个人约定中的明确例外流程。

## 注释与生态库

- 维护的 SQL 文件、例程和关键语句使用方言支持的 `-- ` 或块注释。说明范围、输入输出、事务边界及锁或索引假设的依据。适用时写清迁移恢复方式。 [共同注释要求](documentation.md)
- 按实际 PostgreSQL、MySQL、SQL Server 或 SQLite 引擎核对语义，在获准环境用代表性数据检查执行计划、参数和影响行数。 [sql-pro](https://github.com/Jeffallan/claude-skills/blob/e03fbee5ab93d4172dedad0019211b9ca9af5ed2/plugin/skills/sql-pro/SKILL.md) · [sql-optimization-patterns](https://github.com/wshobson/agents/blob/e66c24f24d475dff3d34cc3042038b4003ced44e/plugins/developer-essentials/skills/sql-optimization-patterns/SKILL.md)
