//! Replays the inputs with which the `libinjection` fuzzer found bugs
//! (`fuzz/regressions/libinjection/`) through the code of the target, and
//! a few values that reach each of its checks.

use std::fs;
use std::path::Path;

#[path = "../../../fuzz/src/libinjection.rs"]
mod target;

#[test]
fn libinjection() {
    for value in [&b""[..], b"abc", b"1union", b"1' OR '1'='1", b"<script>alert(1)</script>", b"<%<svg onload=x>\0"] {
        target::run(value);
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/regressions/libinjection");
    let Ok(entries) = fs::read_dir(&dir) else { return };
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        target::run(&fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())));
    }
}
