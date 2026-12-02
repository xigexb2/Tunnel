# Multi-agent collaboration

**English** | [简体中文](zh-CN/multi-agent-collaboration.md) | [Standards index](translations.md)

The coordinating agent owns task dependencies, shared contracts, and the integrated result. Delegate when the active task permits it and the client provides subagent support.

## MA01 Split tasks and identify dependencies

- Split the objective into independently verifiable tasks. Record each owner, dependencies, and acceptance evidence. Run independent modules or read-only investigations in parallel. Define shared contracts first and sequence tasks that depend on finished implementation.
- Assign implementation, investigation, or review by task. For recurring responsibilities, use client-supported custom subagent definitions to record the role, tool scope, and expected output. A one-time role description works for short tasks.

## MA02 Delegate and isolate work

- Specify the objective, baseline commit, relevant paths, write scope, shared contracts, verification commands, and deliverable. Provide the context needed for the role and ask the subagent to report new dependencies or changes outside scope.
- Read-only tasks can share a checkout. Assign non-overlapping write paths in a shared checkout or use independent Git worktrees as needed. Assign a single writer or sequence handoffs for overlapping files. Inspect preexisting edits before starting and preserve them during integration.
- Give tasks separate instances of shared databases, ports, devices, or other mutable resources when available, or coordinate access in sequence. Worktree isolation covers checkout files. Assign ownership of external resources separately.

## MA03 Hand off and integrate

- Each subagent reports changed paths, applicable commit references, commands actually run and their results, remaining verification gaps, and blockers. The coordinating agent reviews the diff and evidence before integrating in dependency order.
- Verify shared interfaces, critical paths, and cross-module regressions on the integrated result. For independent review, give the reviewer the same acceptance criteria, baseline, and diff. Commit, push, and release under the task's authorization.

## MA04 Choose the execution environment

- Use native subagents for task dispatch and result collection when available. For workflows across multiple CLI clients, AWS Labs documents external orchestration. Check CLI installation, identity configuration, and availability of `tmux` in the runtime. Apply the same handoff and verification rules in either environment.
- For a protocol codec and a Web parameter form, define fields and error contracts first, delegate the two implementations, then verify end-to-end behavior with matching protocol vectors and form inputs.

## MA05 Recover and take over interrupted work

- Include a checkpoint and a way to contact the subagent if it times out. At the checkpoint, inspect task status, processes, and the workspace diff. If the subagent is still writing or holds a shared resource, stop writes and verify resource handoff before assigning the same scope to a new owner.
- Preserve partial changes, logs, and the latest check results. Review the changes against the baseline, then resume, reassign the remaining work, or take over. Give the new owner the confirmed state and identify checks to rerun.
- For overlapping edits or conflicting findings, compare the baselines, reproduction conditions, and diffs. Assign one owner to resolve the conflict. If verification fails after integration, reproduce on the integrated revision, locate the failing boundary, and rerun cross-module checks after the fix.
- For blocked tasks, report completed work, partial diffs, resource state, and remaining risks. Check the final state of the workspace and external resources before closing the task.

## MA06 Delegation and handoff template

```text
Delegation
Objective and acceptance criteria:
Baseline commit and dependencies:
Reference paths and allowed write paths:
Shared contracts and resource owners:
Verification commands and observations:
Checkpoint and expected deliverable:

Handoff
Status and actual deliverable:
Changed paths and commit or diff location:
Commands run, exit codes, and observations:
Partial changes, verification gaps, or blockers:
Shared resource state and next owner:
```

For a protocol codec and Web parameter form, agree that `retries` is an integer from 0 to 3 and define the out-of-range error before dispatch. Give the codec task write access to the protocol module and the form task write access to the Web module. Both read the same contract. Each task reports its checks. The coordinating agent uses 0, 3, and 4 on the integrated revision to verify valid boundaries and error feedback. If both tasks need to edit the contract, the coordinating agent owns that change and coordinates the update.

See [verification](verification.md) for repeatable multi-agent and engineering acceptance scenarios.

## Upstream references

- [Superpowers · Dispatching Parallel Agents](https://github.com/obra/superpowers/blob/22f0b463e7a5e579904dd6211a520321035526f7/skills/dispatching-parallel-agents/SKILL.md)
- [Superpowers · Subagent-Driven Development](https://github.com/obra/superpowers/blob/22f0b463e7a5e579904dd6211a520321035526f7/skills/subagent-driven-development/SKILL.md)
- [Superpowers · Using Git Worktrees](https://github.com/obra/superpowers/blob/22f0b463e7a5e579904dd6211a520321035526f7/skills/using-git-worktrees/SKILL.md)
- [metaswarm](https://github.com/dsifry/metaswarm/blob/1ca18ad49e9c056e44694ff7570a2f6baded26bc/README.md)
- [AWS Labs · CLI Agent Orchestrator for Codex](https://github.com/awslabs/cli-agent-orchestrator/blob/13a73beb7b3f5372f98ede3bacc5da4730b44aba/docs/codex-cli.md)
