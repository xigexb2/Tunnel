//! Links the system C libraries the optional features bind to directly (no
//! `-sys` crate links them).

use std::process::Command;

/// The oldest libxml2 with everything `src/libxml2.rs` declares
/// (`xmlCtxtSetOptions`).
const LIBXML2_MINIMUM: &str = "2.14";

fn main() {
    // Windows 构建不假定存在未随工程分发的 xml2.lib。调用方会使用
    // 上游已经提供的无 libxml2 实现，Linux 和 macOS 继续链接系统库。
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").expect("Cargo 未提供目标操作系统");
    if std::env::var_os("CARGO_FEATURE_LIBXML2").is_some() && target_os != "windows" {
        check_libxml2();
        println!("cargo:rustc-link-lib=xml2");
    }
    if std::env::var_os("CARGO_FEATURE_LIBFUZZY").is_some() {
        println!("cargo:rustc-link-lib=fuzzy");
    }
}

/// Stops the build when pkg-config knows a libxml2 that is too old: the
/// link would fail later, on a symbol name. Without pkg-config, or without
/// its file for libxml2, nothing is known and the link decides.
fn check_libxml2() {
    let pkg_config = |args: &[&str]| Command::new("pkg-config").args(args).arg("libxml-2.0").output().ok();
    let Some(found) = pkg_config(&["--modversion"]).filter(|out| out.status.success()) else {
        return;
    };
    let recent = pkg_config(&["--atleast-version", LIBXML2_MINIMUM]).is_some_and(|out| out.status.success());
    assert!(
        recent,
        "the `libxml2` feature needs libxml2 {LIBXML2_MINIMUM} or newer; pkg-config found {}",
        String::from_utf8_lossy(&found.stdout).trim()
    );
}
