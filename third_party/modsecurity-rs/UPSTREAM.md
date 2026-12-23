# How far the original projects have been read

This code started from C and C++ projects that keep getting fixes. This
file records the last commit of each that was read and checked against
this code, so the next check knows where to start.

| Project | Branch | Started from | Commits checked through | Checked on | Issues read on |
|---|---|---|---|---|---|
| [owasp-modsecurity/ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) | `v3/master` | v3.0.17 (`1ebdc390`) | `3e7c72a5da28805b9b39b1f08da86eebe4b48aa1` (v3.0.19, 2026-12-21) | 2026-12-22 | 2026-12-01 |
| [owasp-modsecurity/ModSecurity-nginx](https://github.com/owasp-modsecurity/ModSecurity-nginx) | `master` | v1.0.4 (`28bfa42`) | `a09a58221eff802d6afd61665fa248cc20a74152` (v1.0.6, 2026-12-21) | 2026-12-22 | 2026-12-01 |
| [libinjection/libinjection](https://github.com/libinjection/libinjection) | `main` | v4.0.3 (data and tests) | `40946c5c6a0800a6d6c77d829635e66a6353a934` (v4.0.3, 2026-11-23) | 2026-12-15 | not read |
| [owasp-modsecurity/secrules-language-tests](https://github.com/owasp-modsecurity/secrules-language-tests) | `master` | `f73c730` | `f73c73027ef49ccf99c7911744929a71d15ff419` (2026-09-29) | 2026-12-15 | not read |

What each row covers:

- **ModSecurity** (`crates/`, except `crates/libinjection`). The
  commits after v3.0.17 were checked: 37 up to 2026-12-10, the 67 of
  3.0.18, with its 18 security advisories, and the 155 of 3.0.19, with
  its 45. `test/test-cases/regression` and
  `test/test-cases/data` are the library's of the commit in the table,
  plus this project's own files (`diff -rq` against a checkout shows
  them); `modsecurity.conf-recommended` is the library's. One case
  differs on purpose: the last of
  `collection-regular_expression_key_escape.json` ("a malformed pattern
  in the rule must not crash") expects the rule `SecRule IP:/x(/` to
  load and match nothing; here it expects the configuration to be
  refused, as every selector whose regular expression does not compile
  is (`MIGRATION.md`, "Invalid regular expressions in selectors"). One
  file of 3.0.19 is not here,
  `request-body-parser-multipart-arguments-limit.json`: one of its 16
  cases expects `ARGS_COMBINED_SIZE` as `22.0...` in the debug log, and
  this engine has `22` (`MIGRATION.md`, "Two sizes are whole numbers");
  its cases are in two tests of the engine. Three things of 3.0.19 are
  not taken, each for the owner to decide: the warnings a load returns
  without an error (a `skipAfter` without its `SecMarker`, a setting a
  later load changes), which the C API here has no way to give; an outer
  blocking `SecDefaultAction` kept on a merge under an inner `pass`; and
  the version the library reports. Two C++ tests of the library itself
  (`test/rules_set`, `test/shared_files`) are not run: their cases are
  unit tests here. What the checks changed here is in `MIGRATION.md`,
  "Changes of the C++ library after 3.0.17 that are here too", "The
  advisories of 3.0.18" and "The advisories of 3.0.19".
- **ModSecurity-nginx** (`connectors/nginx`). Every commit after v1.0.4
  was checked: the seven before 2026-11-20 change `README.md` and
  `SECURITY.md` only; the 102 of 1.0.5, with its 12 security
  advisories, and the 17 of 1.0.6 (nine fixes) were each tried against
  this module through nginx. The
  module's own tests (`tests/*.t`, Perl) are read for their cases and
  not run: the cases are in `test/nginx/bypass.sh`. What the checks
  changed here is in `connectors/nginx/MIGRATION.md`, "Fixes of the C
  module after 1.0.4 that are here too", "The advisories of
  ModSecurity-nginx 1.0.5" and "The fixes of ModSecurity-nginx 1.0.6",
  which also says what of 1.0.6 is left for the owner to decide. One
  thing of 1.0.5 is not here: its new
  directive `modsecurity_early_hints` (a new directive needs the
  owner's approval).
- **libinjection** (`crates/libinjection`). The SQL injection detector is
  a reimplementation that keeps libinjection's tokenizer, folding and
  data: its keyword table and fingerprints, the test suites in
  `testdata/sqli-suite` and `testdata/html5`, and the corpora in
  `testdata/*/positive` and `negative` are those of the commit in the
  table (two sqlmap corpora and the shazzer corpus are sampled; one HTML5
  case differs on purpose, see the crate's `README.md`). The XSS detector
  is this project's own algorithm, so a fix of libinjection's XSS code is
  checked by its test inputs, not by its diff: the cases of 4.0.2 and
  4.0.3 (TAB, LF and CR inside a URL scheme, `&Tab;` and `&NewLine;`,
  character references above 255) give the same verdict here. On
  2026-12-15 the verdicts of both detectors were compared with the C
  library of that commit on the corpora and on 1.5 million generated
  values; `MIGRATION.md` lists every difference (`@detectXSS`,
  `@detectSQLi`).
- **secrules-language-tests** (`test/test-cases/secrules-language-tests`,
  the unit tests of operators and transformations). The files here are
  identical to the commit in the table, which is the one the C++ library
  pins.

## Doing a check

1. List the commits after the one in the table:
   `git log --no-merges <commit>..origin/<branch>` in a clone of the project.
2. Bring in the tests first. For ModSecurity, copy the files of
   `test/test-cases` that changed since the commit in the table and run
   `cargo test`: a test that fails is a difference to explain. For
   libinjection, compare its `tests/` and `data/` with
   `crates/libinjection/testdata`.
3. For each bug fix without a test, decide whether this code has the bug.
   Reproduce it with a test where a test can tell; a bug that both
   projects share does not show in a comparison with the C/C++ code.
4. Fix what is real here, each fix with a regression test and an entry in
   `MIGRATION.md` (or `connectors/nginx/MIGRATION.md`).
5. Update the table in the same series of commits: the new commit, its
   date, and the day of the check.

A check is worth doing before every release and at least once a month.
