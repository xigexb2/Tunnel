//! Replays the inputs with which the `fingerprint` fuzzer found bugs
//! (`fuzz/regressions/fingerprint/`) through the code of the target, and a
//! few inputs that reach each of its checks.

use std::fs;
use std::path::Path;

#[path = "../../../fuzz/src/fingerprint.rs"]
mod target;

#[test]
fn fingerprint() {
    let frames = b"\x03\0\0\x06\x04\0\0\0\0\0\0\x03\0\0\0\x64\0\0\x03\x01\x05\0\0\0\x01\x82\x87\x84";
    let hello = b"\x01\0\x04\x13\x01\x13\x02\x01\0\0\x0b\0\x10\0\x05\0\x03\x02h2\0\0\0\0";
    for input in [&b""[..], b"\0", b"\x01PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", b"\x05PROXY x\r\nPRI *", frames, hello] {
        target::run(input);
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/regressions/fingerprint");
    let Ok(entries) = fs::read_dir(&dir) else { return };
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        target::run(&fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())));
    }
}
