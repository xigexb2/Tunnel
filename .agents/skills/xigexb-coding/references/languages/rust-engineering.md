# Rust engineering practices

**English** | [简体中文](../zh-CN/languages/rust-engineering.md) | [Standards index](../translations.md)

Select the sections relevant to the change and follow the project's toolchain, source limits, and Chinese code-comment convention. See the [Rust standard](rust.md) for core conventions and Cargo artifact cleanup.

## RE01 Cargo workspaces, features, and lints

- Inspect the workspace manifest, member crates, Cargo configuration, toolchain, CI, and declared `rust-version`. When a workspace shares lint policy, define it in `[workspace.lints]` and opt in per member with `[lints] workspace = true`. Keep exceptions as local as practical and record their reasons. Prefer `#[expect(...)]` when the supported compiler recognizes it and a future disappearance of the lint should be reported.
- Validate the default configuration and supported feature combinations with their actual target and toolchain. Verify the declared MSRV on the relevant configuration. Use `--all-features` only when the features can coexist, and add `--no-default-features` when that mode is a supported contract.

## RE02 Design and review Rust changes

- Before adding a type or trait, establish ownership, lifetime, allowed state transitions, and error semantics. Consider typestate when callers benefit from compile-time enforcement and the transitions are stable. Use a runtime enum when state is determined dynamically or the API would otherwise become harder to use.
- In public APIs, use `iter`, `iter_mut`, and `into_iter` for the corresponding iteration modes. Match conversion names to their contracts, including borrowing with `as_*`, conversion with `to_*`, and consuming conversion with `into_*`. Document examples, recoverable errors, and any panic conditions relevant to callers.
- Review both requirement compliance and Rust-specific risks. Follow changed call sites and examine ownership transfer, clones and allocations, API compatibility, and safety invariants. Support performance findings with a release-mode workload and measurements where the change warrants them.

## RE03 Async ownership and shutdown

- Follow the chosen runtime. In Tokio projects, make the owner of each task explicit, cap concurrency and queue capacity, and define how cancellation propagates. When using a cancellation token, establish which task signals it, which tasks observe it, and where they are joined.
- For multi-stage I/O, check what happens if a future is dropped between stages. Preserve or recover partial state as required by the protocol. During shutdown, stop admitting work, apply the queue's drain or discard policy, and observe task errors and deadline expiry. Bound blocking work separately and account for work already started.

## RE04 Select verification by risk

| Change | Verification |
| --- | --- |
| Public API or documented usage | Use integration tests for caller-visible behavior and doctests for runnable examples. Run doctests separately if the chosen runner omits them. |
| Parser, codec, or migration | Use table-driven boundary cases and property checks for invariants. For a port, compare the old and new implementations on the same corpus. For untrusted input, use bounded fuzzing where appropriate and retain regression cases. |
| Unsafe, FFI, or synchronization | Use Miri on supported paths, target-appropriate sanitizers for native integration, and Loom for synchronization modeled with Loom primitives. Record the target, configuration and limits of what ran. |
| Hot path | Benchmark representative input in release mode, including any relevant allocations or contention. |

Use controlled inputs, clocks, and synchronization to reproduce failures. Select assertions that would catch observable regressions. Record the command, features, target, and result in the review.

## RE05 Inspect dependencies and build-time code

- Compare `Cargo.toml` intent with the resolved `Cargo.lock`, selected features, and target. Use `cargo tree -i <crate>` to trace a transitive dependency and `cargo tree -d` to inspect duplicates. For duplicate versions, assess compatibility and actual build impact before consolidating.
- Follow the project's policy for advisories, licenses, sources, and maintenance. Use `cargo audit` for RustSec advisory checks or `cargo deny` when the project needs broader policy checks. Assess which builds use a flagged dependency and record the remediation or rationale for accepting it. Review new dependency build scripts and procedural macros as executable build-time code.

## Reviewed sources

- [Apollo · Clippy](https://github.com/apollographql/skills/blob/02e1fc572a830921a7109d34b566289d05117389/skills/rust-best-practices/references/chapter_02.md)
- [Apollo · Typestate](https://github.com/apollographql/skills/blob/02e1fc572a830921a7109d34b566289d05117389/skills/rust-best-practices/references/chapter_07.md)
- [rewrite-rs · Testing](https://github.com/rewrite-rs/skills/blob/3401e9684565e101c8da6c196f66c01160f77c9a/skills/workflow/rust-testing/SKILL.md)
- [rewrite-rs · Review](https://github.com/rewrite-rs/skills/blob/3401e9684565e101c8da6c196f66c01160f77c9a/skills/workflow/rust-code-review/SKILL.md)
- [rewrite-rs · Supply chain](https://github.com/rewrite-rs/skills/blob/3401e9684565e101c8da6c196f66c01160f77c9a/skills/misc/rust-supply-chain/SKILL.md)
- [Jeffallan · Rust Engineer](https://github.com/Jeffallan/claude-skills/blob/e03fbee5ab93d4172dedad0019211b9ca9af5ed2/plugin/skills/rust-engineer/SKILL.md)
- [wshobson · Rust Async Patterns](https://github.com/wshobson/agents/blob/e66c24f24d475dff3d34cc3042038b4003ced44e/plugins/systems-programming/skills/rust-async-patterns/SKILL.md)
- [Actionbook · Coding Guidelines](https://github.com/actionbook/rust-skills/blob/5c40d3ad785193231b7d0dbfb8e1eb447e5edd94/skills/coding-guidelines/SKILL.md)
