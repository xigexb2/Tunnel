//! `cargo test` entry point for the test suites of the original ModSecurity
//! (the equivalent of its `make check`): runs the `regression_tests` and
//! `unit_tests` utilities from the `test/` directory, which their default
//! test paths are relative to.

use std::process::Command;

fn run(bin: &str, envs: &[(&str, &str)]) -> (i32, String) {
    let out = Command::new(bin)
        .envs(envs.iter().copied())
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../test"))
        .output()
        .expect("run test utility");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    (out.status.code().unwrap_or(-1), stdout)
}

/// The regression suite must pass completely (skips are fine: they are the
/// tests needing optional features that are not compiled in). Then again
/// without the debug log of the rules, as in production (see
/// `crates/modsecurity/src/bin/regression_tests.rs`): one run after the
/// other, as the tests write their audit logs to the same files.
#[test]
fn regression_suite() {
    for envs in [&[][..], &[("REGRESSION_QUIET", "1")]] {
        let (code, out) = run(env!("CARGO_BIN_EXE_regression_tests"), envs);
        let summary = out.lines().rev().find(|l| l.contains("Ran a total of")).unwrap_or("").to_string();
        assert_eq!(code, 0, "regression failures ({:?}): {}\n{}", envs, summary, out);
    }
}

/// Operator and transformation unit tests. The C++ reference build fails
/// 11 of them, the tests of `phpArgsNames.json` that expect a change (a
/// transformation that does not exist in libmodsecurity, so the value is
/// returned unchanged); the runner expects exactly those to fail, and
/// exits with the number of other results.
#[test]
fn unit_suite() {
    let (code, out) = run(env!("CARGO_BIN_EXE_unit_tests"), &[]);
    let summary = out.lines().rev().find(|l| l.contains("Unexpected results")).unwrap_or("").to_string();
    assert_eq!(code, 0, "{}\n{}", summary, out);
}
