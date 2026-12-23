//! The ABI other software links against, as a gate: the shared library
//! exports exactly the `msc_*` functions of `tests/symbols.txt`, and its
//! SONAME is the one of the C++ library. A function added to the C API is
//! added to that file; one that disappears from it breaks every connector
//! built against the library, and needs the owner's approval.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;

/// The shared library, built here: `cargo test` builds no `cdylib`. It
/// goes to the target directory of the test binary
/// (`target/debug/deps/abi-*`), where the engine is already compiled.
fn library() -> PathBuf {
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BUILT
        .get_or_init(|| {
            let exe = std::env::current_exe().expect("the test binary");
            let target = exe.ancestors().nth(3).expect("the target directory");
            let status = Command::new(env!("CARGO"))
                .args(["build", "--quiet", "--package", "modsecurity-capi", "--target-dir"])
                .arg(target)
                .status()
                .expect("cargo build");
            assert!(status.success(), "building the C library");
            target.join("debug/libmodsecurity.so")
        })
        .clone()
}

fn output(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).arg(library()).output().unwrap_or_else(|e| panic!("{program}: {e}"));
    assert!(out.status.success(), "{program} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("text")
}

#[test]
fn the_library_exports_the_c_api() {
    let nm = output("nm", &["-D", "--defined-only"]);
    let mut exported: Vec<&str> =
        nm.lines().filter_map(|line| line.split_whitespace().last()).filter(|name| name.starts_with("msc_")).collect();
    exported.sort_unstable();
    let expected: Vec<&str> = include_str!("symbols.txt").lines().collect();
    assert_eq!(exported, expected);
}

#[test]
fn the_soname_is_the_one_of_the_cpp_library() {
    let dynamic = output("readelf", &["-d"]);
    assert!(dynamic.contains("Library soname: [libmodsecurity.so.3]"), "{dynamic}");
}
