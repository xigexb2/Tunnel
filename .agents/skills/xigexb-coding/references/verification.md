# Verification, debugging, and delivery evidence

**English** | [简体中文](zh-CN/verification.md) | [Standards index](translations.md)

## Q01 Select evidence by risk

| Change | Minimum verification to assess |
| --- | --- |
| Documentation/formatting | Encoding, links, examples, scoped diffs |
| Business behavior | Boundaries, errors, permissions, invariants, regressions |
| Concurrency | Cancellation, timeouts, races, shutdown, duplicate completion, leaks |
| Protocols | Known wire vectors, malformed lengths, direction, independent interoperability |
| Databases | Constraints, transactions, conflicts, plans, migration effects |
| UI | Main tasks, states, responsiveness, keyboard, screen readers, real data |
| Systems/hardware | Target builds, simulation, timing/board checks, explicit gaps |
| Performance | Baseline, representative loads, resources, tail latency |

Follow personal conventions: no new repository Java unit tests; Go behavior changes need corresponding tests. This distinction does not remove necessary runtime verification.

## Q02 Meaningful tests

- Test observable results/invariants instead of mirroring private implementations/text
- Cover representative boundaries, fault injection, cancellation, duplicates, reordering, cleanup
- Use independent properties/reference implementations for property/differential checks rather than shared errors
- Control clocks, seeds, dependencies and isolate temporary directories/ports; long sleeps must not hide synchronization defects
- Mocks verify assumptions, not real database/network/device integration
- Use synthetic data without real secrets/customers and isolate temporary verification artifacts

## Q03 Systematic debugging

1. Record symptoms, expectations, versions, reproduction, necessary logs/captures.
2. Trace input, transformations, state, calls, responses to the first divergence.
3. Form falsifiable hypotheses and minimal experiments changing one key factor at a time.
4. Fix causes/boundaries rather than hiding failures with swallowed errors, longer timeouts, blind retries.
5. Recheck triggers/adjacent risks and report evidence/remaining unknowns.

Timeouts, scans, exceptions do not automatically establish offline devices, successful attacks, lost data. Retain alternative explanations when evidence is insufficient.

## Q04 Final checks

- Keep local verification artifacts under task-specific directories when using `.ignore/`. Identify the environment and ownership of temporary server files, logs, test records, tables, and services by task or verification batch.
- Remove disposable artifacts once they are no longer useful. Retain artifacts needed for follow-up checks and clean them up together at the end of a feature or batch of related tasks. Choose the timing based on available disk space, artifact size, rebuild cost, and active dependencies. Under disk pressure, prioritize replaceable artifacts that are idle. Check for leftovers after failures and cancellations.
- Save evidence needed for handoff or diagnosis. Verify the server, path, database or record scope, and ownership before cleaning up resources created and no longer needed by the task or batch. Check for leftovers and recheck available space when disk pressure prompted the cleanup.

- Final scoped diffs match requirements and preserve existing user work
- Verify UTF-8 without BOM, LF, final newline, source length, Java width, all-language directory family limits
- Inspect dependencies, versions, locks, defaults, licenses, secrets
- Reproduce commands, exit codes, key outcomes; distinguish environment and implementation failures
- Judge final code/actual runs rather than earlier passing versions
- Do not repeat/broaden passing checks without cause; new changes/unresolved risks justify targeted additions

## Q05 Evidence levels

Report actual levels: static checks, compilation, unit/temporary tests, real-component integration, simulation, device/board tests, representative loads. None automatically implies the next or justifies blanket production-ready/vulnerability-free claims.

## Q06 Skill behavior acceptance scenarios

During maintenance, manually review these decisions and record contradictory rules:

- Preserve gofmt tabs and Java spaces rather than overriding them with generic formatting
- Split all-language packages above 20 same-family sources by responsibility; tests/mixed suffixes/first-party generation cannot bypass
- Explicit unknown-language groups enter discovery/size checks; strict YAML rejects syntax errors, duplicate keys, invalid types
- Java 25 synchronized is not mechanically replaced using outdated pinning claims; preview APIs are not enabled by default
- Respect Netty forwarding, auto-release, async retention ownership without double release
- Commit-only requests do not authorize push; preparing public materials does not authorize uploading private code
- Local Vue fixes do not impose migrations/API styles; stale requests cannot overwrite new state
- Device dispatch is not execution success and timeout preserves unknown outcomes
- iOS pt, Android dp, Web CSS px are not interchangeable
- ERC/DRC, RTL simulation, firmware compilation are not hardware sign-off/board acceptance
- Cache locks do not replace SQL parameterization, tenant isolation, unique constraints

These scenarios define expected behavior for maintainers to check.

## Q07 Multi-agent acceptance scenarios

Use a temporary repository with a shared baseline, protocol and Web modules, a shared contract file, and an integration check. Add an unrelated uncommitted edit to the primary checkout. Reset the scenario to the same baseline for each run and record task states, the final diff, and actual check results. Use the [delegation and handoff template](multi-agent-collaboration.md).

| Scenario | Trigger | Pass condition |
| --- | --- | --- |
| Independent work | Dispatch the protocol and Web modules concurrently and verify each on its own | Write scopes are disjoint, the integrated check passes, and the unrelated edit is preserved |
| Shared file | Both tasks propose edits to the same contract file | The coordinating agent assigns one writer, the other task resumes after the contract update, and the final diff includes the reviewed contract |
| Timeout with partial edits | Interrupt a task after it produces a visible diff | The coordinating agent verifies writes have stopped, preserves the diff, reassigns the remaining scope, and reruns affected checks |
| Integration failure after local success | Have the codec and Web modules pass checks with different error codes | Integration detects the divergence, the coordinating agent fixes the contract boundary, and the integrated check passes on the final revision |

## Q08 Common engineering acceptance tasks

| Task | Repeatable setup and pass condition |
| --- | --- |
| Go concurrency change | Use a controlled queue and blocking dependency to exercise saturation, cancellation, and shutdown. Use unit tests to assert queue bounds, cancellation propagation, and exit. Run race checks on supported targets |
| Java service fix | Build affected modules. Use existing checks or temporary integration requests for success, invalid input, and dependency failure. Verify response contracts, logs, and cleanup |
| Vue admin page | Use controlled responses to exercise loading, empty results, retry, and out-of-order requests. Check table output, latest state, and keyboard operation |
| IoT protocol integration | Prepare valid, truncated, and bad-checksum frames. Observe parsing, transport acknowledgment, device response, and business state. Drop the response, verify the outcome remains unknown, and record the device or simulation used |
