//! Replays the inputs with which the fuzzers found bugs
//! (`fuzz/regressions/<target>/`) through the code of their targets. The
//! `transaction` target takes structured input and is replayed with
//! `cargo fuzz` only (`fuzz/README.md`).

use std::fs;
use std::path::Path;

#[path = "../../../fuzz/src/body.rs"]
mod body;
#[path = "../../../fuzz/src/json_config.rs"]
mod json_config;
#[path = "../../../fuzz/src/seclang.rs"]
mod seclang;

/// Runs `target` on every file of `fuzz/regressions/NAME`, if there is one.
fn replay(name: &str, target: fn(&[u8])) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/regressions").join(name);
    let Ok(entries) = fs::read_dir(&dir) else { return };
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        target(&fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())));
    }
}

#[test]
fn body() {
    replay("body", body::run);
}

#[test]
fn seclang() {
    replay("seclang", seclang::run);
}

#[test]
fn json_config() {
    replay("json_config", json_config::run);
}
