# Plan

What is planned or decided against, and what was learned
verifying changes. `ARCHITECTURE.md` describes the code as it is;
`DESIGN.md` has the decisions that shape it; `MIGRATION.md` lists the
intentional behavior changes.

When a step here is done, remove it from this file: its record is its
commit message, and a decision that will keep shaping the code gets an
entry in `DESIGN.md` (a behavior change, one in `MIGRATION.md`).

## Open questions

These are behavior questions, not refactors: each needs a decision first,
then a commit of its own with a test and an entry in `MIGRATION.md`.

- **`ctl:auditLogParts` accepts `|` as a sign.** Only `+` and `-` mean
  anything (add or remove parts), but `crates/modsecurity/src/actions/ctl.rs`
  also lets `|` through, and the action treats it as `-`: it removes the
  parts.
- **Multipart header lines made of line ends.** `chomp` in
  `crates/modsecurity-body/src/multipart/part.rs` removes the trailing
  `\r` and `\n` of a header line, except when the line has nothing else
  (as C++'s `chomp` does). So a header `Name:\r\n` keeps the `\r\n` in
  its value.
- **A backslash before a quote stays.** `setvar:'tx.a=it\'s'` stores
  `it\'s`, and `"ARGS:foo\"bar"` is the key `foo\"bar`, as in C++. The
  regression tests need the backslash kept in `msg` and `logdata`
  (`misc-escaped-quote-after-macro-expansion.json`), so removing it in
  `setvar` and keys alone would make them disagree.
- **Values that cannot be written.** A comma in a quoted `setvar` value
  (`setvar:'tx.a=x,y'`), a double quote in an unquoted one
  (`setvar:tx.a=a\"b`) and a space in a `ctl:ruleRemoveTarget*` key are
  refused, as in C++.
- **`capture` and `multiMatch` added by `SecRuleUpdateActionById` or
  `SecDefaultAction`** are accepted and have no effect (as in C++): the
  rule's flags are set from its own actions only. Applying them would
  make such rules capture or match each value; refusing them would refuse
  configurations that load today.
- **`FULL_REQUEST` is built for every request** (the request line, the
  request headers and a copy of the body; without body access, the first
  two), though CRS does not read it. Building it when it is
  read would save a copy of the body per request; it means taking it out
  of the variable table (which Lua resolves through) for a computed
  variable that remembers its offset.

## Decided against

- **Actions in a crate.** The actions that use only `ActionContext` could
  move to a crate, as the operators did. What it would take: the macro
  strings of 11 actions (`RunTimeString`, which resolves engine variables)
  behind an opaque type the context expands, and the engine enums they
  use (`Phase`, `Persistent`, `RequestBodyType`, `AuditLogStatus`, ...)
  in `modsecurity-types`. `setvar` and `exec` (which use
  `ActionContext::engine()`) stay in the engine regardless. Most actions
  are a few lines, so the gain is small next to the work.
- **Typed errors everywhere.** Many signatures return `Result<_, String>`
  where no caller looks inside the string: every one is printed as it is
  (the parser's error message, the C API's error string), and the
  regression tests compare the text. Enums would add types nobody
  matches on and a risk of changing the messages. The one place a
  string carried a signal (an empty error meaning "fails without a
  report", in the audit log setup) is typed now: `audit_log::SetupError`.
  Errors that callers do tell apart are enums (`StorageError`,
  `Utf8Error`, `UrlEncodingError`, ...).
  Raised again by the architecture review (2026-12-15: a `Diagnostic`
  with a location and a kind for every error, and a load that reports
  all of them); the owner kept this decision, and a load still stops at
  its first error.

## Other open items

- **PCRE2 reads one byte past the subject.** Fixed on our side (commit
  `9b84875`: a padded copy when the subject ends near a page boundary;
  `crates/modsecurity-native/tests/guard_page.rs` reproduces it). It may
  be worth reporting to PCRE2 with that test.
- **`modsecurity::internal`** is a hidden facade for the in-tree test
  tools (`modsec-rules-check`, the regression and unit runners: `crates/modsecurity/src/bin/`). Shrink it
  when a change makes one of its items public or unnecessary.

## How a module was moved to a crate

The crate split used the same three steps every time; a later move
should too.

1. **Narrow the interface in place.** Replace "takes the transaction"
   with a small context that offers only what the code needs: the
   `Context` trait of `modsecurity-operators` (implemented by the
   engine's `MatchContext`), `multipart::Context` and `xml::Context` of
   `modsecurity-body`. The statements and their order do not change, so
   the debug log stays identical.
2. **Verify and commit that step alone.**
3. **Move the files** to the new crate, with the context as its trait and
   the engine implementing it. Tests that need a whole transaction stay
   in the engine; the crate gets tests against a small fake context.

Code that genuinely needs the engine stays there and says so:
`@inspectFile` (it runs Lua with the transaction) is an engine operator
(`crates/modsecurity/src/operators/inspect_file.rs`).

## Verification, and what was learned doing it

The rules are in `CLAUDE.md`. These points cost time to find out:

- **The release profile is `lto = "fat"`, `codegen-units = 1`.** Without
  LTO each crate split cost about 1% of throughput; with thin LTO some
  still did. With fat LTO crate boundaries are free. A release build of
  the C library takes about 30 seconds.
- **Benchmark with an A/A control.** Run the baseline library under two
  names next to the candidate (`build_variant.sh control HEAD~1`). On the
  machine used so far, the control agreed with itself to about 0.5% on an
  idle machine; under other load, gaps of 2% appeared and disappeared.
  Compare only runs from the same interleaved session.
- **Instruction counts (callgrind) are the steadier benchmark here**, but
  builds of identical code differ by up to about 0.7% (`corpus_pl4`), so
  treat smaller differences as noise. A first 10-round wall-clock run
  beyond 3% was noise every time on 2026-11-16: rerun that scenario
  alone with 20 rounds before concluding.
- **The differential also compares the audit logs** (native, JSON,
  concurrent) with C++. Before it did, nothing checked that output
  format beyond a few substrings in the regression suite.
- **The debug log is compared line by line** by the differential. When a
  step rewrites logging calls, keep the statements in order; the
  differential is the check that matters most for these refactors.
- **Run the fuzz targets after touching operators or body processors.**
  The transaction target found the PCRE2 over-read; it had looked like a
  non-reproducing artifact twice before.
- **Compare the C library after every structural change:** exported
  symbols (`nm -D --defined-only`), `SONAME` and `NEEDED` (`readelf -d`)
  against the parent's build.
- **CI runs clippy from the latest stable toolchain**, which can be newer
  than the local one: run `cargo +<that version> clippy` before pushing.
- **Paths on the first machine** (set your own): the C++ tree for
  `CPP_TREE`, a CRS checkout for `CRS_DIR`, an nginx source tree, `go-ftw`
  and `albedo` for `test/crs/run.sh`. `CLAUDE.md` and the scripts' headers
  say what each needs.
