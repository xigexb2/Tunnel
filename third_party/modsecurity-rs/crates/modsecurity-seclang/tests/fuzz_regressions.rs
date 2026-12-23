//! Replays the inputs with which the `seclang_syntax` fuzzer found bugs
//! (`fuzz/regressions/seclang_syntax/`) through the code of the target, and
//! a few configurations that reach each of its checks.

use std::fs;
use std::path::Path;

#[path = "../../../fuzz/src/seclang_syntax.rs"]
mod seclang_syntax;

#[test]
fn seclang_syntax() {
    for config in [
        &b""[..],
        b"SecRuleEngine On\n",
        b"SecRule ARGS \"@rx a\" \"id:1,msg:'%{TX.a}',setvar:tx.b=+1\"\n",
        b"SecAction \"id:1\"\nSecRule ARGS \n",
        b"SecRule ARGS \"@rx \xe9\" \"id:1\"\n",
    ] {
        seclang_syntax::run(config);
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/regressions/seclang_syntax");
    let Ok(entries) = fs::read_dir(&dir) else { return };
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        seclang_syntax::run(&fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())));
    }
}
