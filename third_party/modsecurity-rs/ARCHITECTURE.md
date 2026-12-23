# Architecture

How the code is organised today and what happens to a configuration and
to a request. For why it has this shape, see `DESIGN.md`; for what differs
from the C++ library, `MIGRATION.md`; for the rules of working on it,
`CLAUDE.md`.

## The workspace

| Crate | Path | What it is |
|---|---|---|
| `modsecurity` | `crates/modsecurity` | The engine and its Rust API. No `unsafe` code. |
| `modsecurity-seclang` | `crates/modsecurity-seclang` | The SecLang syntax: a pest grammar and the syntax tree it gives. Knows nothing of the engine. |
| `modsecurity-operators` | `crates/modsecurity-operators` | The operators that only match (`@rx`, `@pm`, `@ipMatch`, `@detectSQLi`, ...), written against a small `Context` trait. |
| `modsecurity-transformations` | `crates/modsecurity-transformations` | The `t:` transformations, as functions on bytes. |
| `modsecurity-codec` | `crates/modsecurity-codec` | Byte helpers shared by the engine, the body processors, the operators and the transformations: hexadecimal digits, URL (`%XX`) decoding, base64, the loop of the in-place decoders, substring search, C's byte classes (`chars`) and C's number parsing (`cnum`). |
| `modsecurity-body` | `crates/modsecurity-body` | The request body processors: multipart, JSON, XML. Each is written against its own `Context` trait. The JSON reader, which accepts what yajl does and reports its errors (`json::reader`), is here. |
| `modsecurity-collections` | `crates/modsecurity-collections` | The persistent collections (`IP`, `SESSION`, `USER`, `GLOBAL`, `RESOURCE`) with an in-memory, an LMDB and a redb backend, a transaction's `TX` variables, and the key exclusions of a variable (`!ARGS:name`, `!ARGS:/regex/`). |
| `modsecurity-types` | `crates/modsecurity-types` | What the crates above share with the engine: `VariableValue`, `VariableOrigin`, the debug log interface (`DebugSink`, `ms_dbg!`). It links no C library. |
| `modsecurity-native` | `crates/modsecurity-native` | Safe wrappers of the C libraries: PCRE2, libxml2, LMDB, Lua helpers, libc. Its `testing` module has the C functions the tests compare with (libfuzzy too, with its `libfuzzy` feature). With `modsecurity-capi` and the nginx modules, the only places with `unsafe`. |
| `modsecurity-capi` | `crates/modsecurity-capi` | The C API (`msc_*`) over the engine: builds `libmodsecurity.so.3`. |
| `modsecurity-nginx` | `connectors/nginx` | The nginx module. It uses the engine's Rust API directly, not the C API. |
| `libinjection` | `crates/libinjection` | SQL injection and XSS detection, in Rust, used by `@detectSQLi` and `@detectXSS`. |
| `modsecurity-openapi` | `crates/modsecurity-openapi` | Validation of a request against an OpenAPI 3.0 or 3.1 document, for `SecOpenApiSpec` (the engine's `openapi` feature). Knows nothing of the engine. |
| `client-fingerprint` | `crates/client-fingerprint` | JA3 and JA4 of a TLS ClientHello, and the fingerprint of how a client opens an HTTP/2 connection, from the bytes it sends. |
| `nginx-common` | `connectors/nginx-common` | What the two nginx modules share: the log, panics in a function nginx calls, strings, Rust values in an nginx pool. |
| `nginx-fingerprint` | `connectors/nginx-fingerprint` | An nginx module that gives the fingerprints of `client-fingerprint` as nginx variables, without patches to nginx or OpenSSL. It does not use the engine. |
| example | `examples/axum` | An axum server behind the tower middleware. |

Dependencies point one way. `native`, `codec` and `types` are at the
bottom, on nothing, and so are `seclang`, `openapi`, `libinjection` and
`client-fingerprint`. `transformations`, `operators`, `body` and
`collections` are on the first three (`operators` on `libinjection`
too); the engine is on all of these but `libinjection` and
`client-fingerprint` (on `openapi` with its `openapi` feature only);
`capi`, the nginx connector and the axum example are on the engine.
`nginx-common` is on nothing; the nginx connector is on it, and
`nginx-fingerprint` is on it and on `client-fingerprint`.
`crates/modsecurity/tests/dependency_graph.rs` holds this graph and fails
when a crate gains or loses a dependency on another crate of the
workspace.

The root `Cargo.toml` is the workspace only. Below, a path that starts
with `src/` is in the engine, `crates/modsecurity/src/`.

The crates that hold rule logic (`operators`, `transformations`, `body`)
do not see a transaction. Each asks for what it needs through a small
trait, and the engine implements it (`operators::operator::MatchContext`
for operators, for instance). That is what lets them be tested alone.

## From configuration text to a rule set

1. **Syntax.** `modsecurity-seclang` parses the text into a tree of
   directives (`SecRule`, `SecAction`, settings, `Include`, ...). Syntax
   errors come from here.
2. **Building.** `src/parser/build.rs` turns each directive into engine
   objects: variables (`src/variables/`), an operator
   (`src/operators/`), actions (`src/actions/seclang.rs`).
   `src/parser/settings.rs` holds one entry per configuration directive
   and what it sets. One load is a `Driver` (`src/parser/driver.rs`): it
   builds a `RulesBuilder` of its own (the rules of each phase and the
   properties) and keeps what only parsing needs (the file names, the rule
   a `chain` continues). A file named `*.json` holds a configuration
   written in JSON (`docs/json-configuration.md`): `src/parser/json.rs`
   reads it with serde and applies its directives with the same functions.
3. **The rule set.** A `RulesBuilder` (`src/rules_set/`) appends what
   each load that succeeded parsed, and merges `Rules` built elsewhere
   (`RulesBuilder::merge`, a parent level of a connector's
   configuration); `RulesBuilder::build` makes the `Rules` transactions
   run, which do not change. Their parts:
   - `phases.rs`: the rules, one list per phase. An entry is a rule or a
     `SecMarker`.
   - `properties.rs`: every setting (`SecRuleEngine`, body limits, audit
     log, debug log, unicode map, ...).
   - `exceptions.rs`: what `SecRuleRemoveBy*` and `SecRuleUpdate*`
     directives say about rules.
4. **The plan.** A rule alone does not say what runs: default actions,
   updates and removals are separate directives. `plan.rs` works that out
   once per rule set, when it is built. For each phase it gives the steps (rule,
   removed rule, marker), and for each rule of a chain a `Link`: its
   effective transformations, its targets, and the actions the rule set
   adds to it.

A rule (`src/rule/`) is a `Rule` with a `RuleKind`: `SecRule` (targets
and an operator), `SecAction`, or `SecRuleScript` (Lua, `src/lua/`). A
chained rule owns its child. What its actions say about the rule (`id`,
`phase`, `rev`, `ver`, `accuracy`, `maturity`, `chain`) is set when it is
built (`src/rule/property.rs`); its run time actions are a `rule::Actions`
(`src/rule/actions.rs`), kept in the order they run.

## A request

One HTTP exchange is one `Transaction` (`src/transaction.rs`). It borrows
the `ModSecurity` instance and the `Rules`, and holds:

- `http`: the exchange as reported (addresses, URI, bodies, status);
- `vars`: the variables rules inspect, one field per variable
  (`ARGS`, `REQUEST_HEADERS`, `MATCHED_VAR`, the `MULTIPART_*` flags, ...),
  declared once in `src/variables/table.rs` with the names rules and Lua
  find them by;
- `collections`: `TX` and the persistent collections;
- `ctl`: what `ctl:` actions changed for this transaction;
- `eval`: the state of the rule evaluation (skips, markers, the chain
  being evaluated);
- `outcome`: the intervention and the rule messages.

Callers drive it in one of three ways:

- `modsecurity::inspection` (`src/inspection.rs`): stages as types
  (`Inspection` → `RequestHead` → `RequestBody` → `ResponseHead` →
  `ResponseBody`). Each step gives the next stage or `Blocked`. This is
  the API for Rust callers.
- `modsecurity::middleware` (`src/middleware.rs`, the `tower` feature): a
  tower layer written with `inspection`.
- `Transaction`'s own methods (`process_uri`, `add_request_header`,
  `process_request_headers`, ...): what the C API and the nginx connector
  call.

### Phases

A phase is a point in the exchange where rules run: request headers (1),
request body (2), response headers (3), response body (4), logging (5).
Before phase 2 the body is parsed by the processor that the content type
or a `ctl:` action selects (`src/transaction/body.rs`, using
`modsecurity-body`); its results become variables.

Rules are run by `src/eval/`, apart from the rule set, which is only
what was loaded. For a phase, `eval::phase::run` walks the
plan's steps and handles what is not a rule's business: `skip`,
`skipAfter` and markers, `allow`, removed rules, and stopping after a
disruptive intervention.

### One rule

A `RuleRun` (`src/eval/rule.rs`) is one rule being evaluated: the rule,
its `Link`, the transaction and the rule message. For a `SecRule`
(`src/eval/sec_rule.rs`) it:

1. Takes the targets from the rule's `Link`, minus what `ctl:` actions
   removed for this transaction.
2. Resolves each target to values (`Variable::evaluate`,
   `src/variables/variable.rs`).
3. Applies the `Link`'s transformations to each value.
4. Runs the operator on the result.
5. On a match: records it in the rule message and in `MATCHED_VAR*`, and
   runs the `setvar`s.
6. If the rule matched and has a chained rule, evaluates that one; the
   chain matches when every rule of it does.
7. For a matched chain: runs the actions (default actions of the phase,
   tags, updates, `severity`/`logdata`/`msg`, the others, the disruptive
   action; `src/eval/actions.rs`) and decides whether the message is
   logged.

A disruptive action writes the `Intervention` in the transaction's
outcome; the caller reads it after the phase.

## What comes out

- **The intervention** (`src/intervention.rs`): a status or a redirect.
- **Rule messages** (`src/rule/message/`): one per reported match, as
  data (rule id, message, severity, tags, the variable that matched).
  `Transaction::rule_messages` has all of them; the server log callback
  receives the ones that do not interrupt. `text.rs` and `json.rs` render
  a message for the logs.
- **The audit log** (`src/audit_log/`): written in the logging phase.
  `format.rs` produces the native and JSON entries; `writer/` has the
  serial, parallel (one file per transaction plus an index) and HTTPS
  writers.
- **The debug log** (`src/debug_log.rs`): what `ms_dbg!` writes, by level.

## Where the boundaries are

- **`unsafe`** is only in `modsecurity-native` (calls into C libraries),
  `modsecurity-capi` (pointers from C callers) and the nginx modules
  (`connectors/nginx`, `connectors/nginx-common` and
  `connectors/nginx-fingerprint`: the C structures of nginx, and of
  OpenSSL for the fingerprints; the connector's handlers are safe code on
  top of `nginx.rs`). The libraries of the other crates, the engine's
  included, forbid it.
- **The C API** is a thin layer: `crates/modsecurity-capi/src/` has one
  file per C object (`modsecurity.rs`, `rules_set.rs`, `transaction.rs`,
  `intervention.rs`), each converting arguments and calling the engine.
- **The nginx connector** (`connectors/nginx/src/`): `nginx.rs` is a safe
  layer over nginx's types; `module.rs` is configuration; `access.rs`,
  `header_filter.rs`, `body_filter.rs` and `log.rs` are the handlers, one
  per point where nginx calls the module.

## Tests and tools

| What | Where | Run by |
|---|---|---|
| Unit tests | next to the code, and `crates/*/tests/` | `cargo test` |
| The original ModSecurity's regression and unit suites | cases in `test/test-cases/`, runners `src/bin/regression_tests.rs` and `src/bin/unit_tests.rs`, entry point `crates/modsecurity/tests/suites.rs` | `cargo test` |
| Comparison with the C++ library on CRS traffic (a report, not a gate) | `test/differential/` | `test/differential/run.sh` |
| OWASP CRS regression suite through nginx | `test/crs/` | `test/crs/run.sh` |
| Benchmarks | `test/benchmark/` | `run_library.sh`, `run_nginx.sh` |
| Fuzz targets (`seclang`, `seclang_syntax`, `json_config`, `transaction`, `body`, `openapi`, `libinjection`, `fingerprint`, `transformations`) | `fuzz/` | `cargo +nightly fuzz run` (`fuzz/README.md`) |
| A configuration checker | `src/bin/modsec-rules-check.rs` | `modsec-rules-check` |
| The encrypted parts of a JSON audit log, decrypted | `src/bin/modsec-audit-decrypt.rs` (the `audit-log-encryption` feature) | `modsec-audit-decrypt` |

## Where to look

| To change | Start at |
|---|---|
| The syntax of a directive | `crates/modsecurity-seclang/src/` (grammar), `src/parser/settings.rs` (what a setting does) |
| An operator | `crates/modsecurity-operators/src/<name>.rs` |
| A transformation | `crates/modsecurity-transformations/src/<name>.rs` |
| An action | `src/actions/<name>.rs`; the table of actions is in `src/actions/seclang.rs` |
| A variable | `src/variables/` (`table.rs` declares the transaction's variables, `mod.rs` maps names to variables) |
| How rules of a phase are walked | `src/eval/phase.rs`, `src/rules_set/plan.rs` |
| How one rule is evaluated | `src/eval/rule.rs`, `src/eval/sec_rule.rs`, `src/eval/actions.rs` |
| Body parsing | `crates/modsecurity-body/src/`, `src/transaction/body.rs` |
| Log output | `src/rule/message/`, `src/audit_log/` |
| The C API | `crates/modsecurity-capi/src/` |
| The nginx module | `connectors/nginx/src/` |
