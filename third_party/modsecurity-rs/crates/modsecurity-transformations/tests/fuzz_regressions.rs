//! Replays the inputs with which the `transformations` fuzzer found bugs
//! (`fuzz/regressions/transformations/`) through the code of the target,
//! and a few values that reach each of its checks.

use std::fs;
use std::path::Path;

#[path = "../../../fuzz/src/transformations.rs"]
mod transformations;

#[test]
fn transformations() {
    for value in [&b""[..], b"abc", b"Ab9", b"a%41+", b"%u0391&amp;\\x41", b"\xc3\xa9 /*x*/ \0"] {
        transformations::run(value);
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/regressions/transformations");
    let Ok(entries) = fs::read_dir(&dir) else { return };
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        transformations::run(&fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())));
    }
}
