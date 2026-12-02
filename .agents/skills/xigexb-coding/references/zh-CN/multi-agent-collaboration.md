# 多 Agent 协作

[English](../multi-agent-collaboration.md) | **简体中文** | [规范索引](translations.md)

由主 Agent 维护任务依赖、共享契约和集成结果。仅在当前任务允许委派且客户端提供子 Agent 能力时派发。

## MA01 拆分任务与依赖

- 把目标拆成可独立验收的任务。为每项记录负责人、依赖和验收证据。可并行执行独立模块或只读调查。共享接口先明确契约，依赖其实现结果的任务按顺序交接。
- 按任务分配实现者、调查者或评审者。重复工作可用客户端支持的专用子 Agent 配置固化角色、工具范围和预期产出。简短任务可直接使用一次性的角色说明。

## MA02 委派与隔离

- 委派时写明目标、基线提交、相关路径、可写范围、共享契约、验收命令和预期交付。按职责提供必要上下文，约定发现依赖或需要越过范围时向主 Agent 报告。
- 只读任务可共用检出。多项写入任务在共享检出中按互不重叠的路径分配，或按需使用独立 Git worktree。对必须修改同一文件的工作明确单一写入者或顺序交接。开始前核对现有改动，集成时保留其他人的工作。
- 对共享数据库、端口、硬件设备和其他可变资源分配独立实例或串行使用。分支隔离只覆盖工作区文件，仍需明确这些外部资源的所有者。

## MA03 交接与集成

- 子 Agent 交付改动路径、适用的提交引用、实际运行的命令与结果、未验证项和阻塞。主 Agent 检查差异和验证证据，再按依赖顺序集成。
- 在集成后的代码上复验共享接口、关键路径与跨模块回归。需要独立评审时，给评审者同一验收标准、基线与待审差异。提交、推送和发布依据任务授权执行。

## MA04 选择执行方式

- 当前客户端已有子 Agent 能力时，可用它委派和回收小任务。多客户端 CLI 流程可参考 AWS Labs 的外部编排，核对各 CLI 的安装与身份配置，以及运行环境是否提供 `tmux`。两种方式都按同一交接与复验标准执行。
- 示例场景是协议编解码与 Web 参数表单并行开发。先由主 Agent 定好字段与错误契约，分别委派两项实现，最后用同一组协议向量和表单输入复验端到端行为。

## MA05 异常恢复与接管

- 委派时约定检查点和超时后的联系方法。到达检查点时，核对任务状态、进程和工作区差异。若子 Agent 仍在写入或持有共享资源，先停止写入并核对资源归还情况，再把同一范围交给新负责人。
- 保留部分改动、日志和最近一次检查结果。按基线审查这些改动，判断是恢复原任务、重新委派剩余工作，还是由主 Agent 接管。新负责人从已确认的状态继续，明确哪些检查要重跑。
- 发现文件重叠或结论冲突时，先核对双方基线、复现条件和实际差异，再由主 Agent 指定唯一写入者。集成后失败时复现整合版本，定位出错的边界，修复后重跑跨模块检查。
- 任务无法继续时，交接已完成事项、残留改动、资源状态和剩余风险。关闭任务前核对工作区与外部资源的最终状态。

## MA06 委派与交接模板

```text
委派
目标与验收项：
基线提交与依赖：
参考路径与允许写入路径：
共享契约与资源归属：
验收命令和观察项：
检查点与预期交付：

交接
任务状态与实际交付：
变更路径及提交或差异位置：
执行的命令、退出码及观察结果：
部分改动、未验证项或阻塞：
共享资源状态与下一步接手人：
```

以协议编解码和 Web 参数表单为例。主 Agent 先确认 `retries` 为整数且取值为 0 到 3，定义越界时的错误码并准备共用样例。编解码子任务只写协议模块，表单子任务只写 Web 模块，共同读取契约。两项交付各自的检查结果，主 Agent 在整合版本上用 0、3、4 跑通合法边界和错误反馈。若测试发现双方都需修改契约文件，主 Agent 集中处理契约变更，再通知两个任务同步。

重复执行的多 Agent 场景及工程验收用例见[复验规范](verification.md)。

## 上游参考

- [Superpowers · Dispatching Parallel Agents](https://github.com/obra/superpowers/blob/22f0b463e7a5e579904dd6211a520321035526f7/skills/dispatching-parallel-agents/SKILL.md)
- [Superpowers · Subagent-Driven Development](https://github.com/obra/superpowers/blob/22f0b463e7a5e579904dd6211a520321035526f7/skills/subagent-driven-development/SKILL.md)
- [Superpowers · Using Git Worktrees](https://github.com/obra/superpowers/blob/22f0b463e7a5e579904dd6211a520321035526f7/skills/using-git-worktrees/SKILL.md)
- [metaswarm](https://github.com/dsifry/metaswarm/blob/1ca18ad49e9c056e44694ff7570a2f6baded26bc/README.md)
- [AWS Labs · CLI Agent Orchestrator for Codex](https://github.com/awslabs/cli-agent-orchestrator/blob/13a73beb7b3f5372f98ede3bacc5da4730b44aba/docs/codex-cli.md)
