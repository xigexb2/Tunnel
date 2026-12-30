//! 根据目标平台和启用功能链接原生库，交叉构建不得探测宿主机的 XML 库。

use std::{env, path::PathBuf, process::Command};

/// 原生接口使用了从此版本开始提供的 `xmlCtxtSetOptions`。
const LIBXML2_MINIMUM: &str = "2.14";

/// 按 Cargo 目标平台选择库，交叉编译时不依赖构建机的操作系统。
fn main() {
    if env::var_os("CARGO_FEATURE_LIBXML2").is_some() {
        let target = env::var("CARGO_CFG_TARGET_OS").expect("Cargo 未提供目标操作系统");
        match target.as_str() {
            "windows" => link_windows_xml(),
            "macos" => {
                // SDK 中的系统动态库不保证提供所需接口，必须显式指定目标静态库。
                println!("cargo:rerun-if-env-changed=TUNNEL_LIBXML2_LIB_DIR");
                let dir = env::var_os("TUNNEL_LIBXML2_LIB_DIR")
                    .filter(|path| !path.is_empty())
                    .expect("请通过 TUNNEL_LIBXML2_LIB_DIR 指定 macOS 目标架构静态库 libxml2.a 所在目录");
                link_static_xml(PathBuf::from(dir), "libxml2.a");
            }
            _ => {
                println!("cargo:rerun-if-env-changed=TUNNEL_LIBXML2_LIB_DIR");
                if let Some(dir) = env::var_os("TUNNEL_LIBXML2_LIB_DIR").filter(|path| !path.is_empty()) {
                    // 交叉构建必须显式使用目标架构库，不能让链接器回退到构建机的系统库。
                    link_static_xml(PathBuf::from(dir), "libxml2.a");
                } else {
                    check_libxml2();
                    println!("cargo:rustc-link-lib=xml2");
                }
            }
        }
    }
    if env::var_os("CARGO_FEATURE_LIBFUZZY").is_some() {
        println!("cargo:rustc-link-lib=fuzzy");
    }
}

/// 显式目录优先，本机开发也能沿用 MSVC 开发环境的库目录。
fn link_windows_xml() {
    println!("cargo:rerun-if-env-changed=TUNNEL_LIBXML2_LIB_DIR");
    println!("cargo:rerun-if-env-changed=LIB");
    let dir = env::var_os("TUNNEL_LIBXML2_LIB_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            let paths = env::var_os("LIB")?;
            env::split_paths(&paths).find(|dir| !dir.as_os_str().is_empty() && dir.join("xml2.lib").is_file())
        })
        .expect("请通过 TUNNEL_LIBXML2_LIB_DIR 或 LIB 指定目标架构静态库 xml2.lib 所在目录");
    link_static_xml(dir, "xml2.lib");
    // libxml2 在 Windows 使用系统随机数接口。
    println!("cargo:rustc-link-lib=bcrypt");
}

/// 校验目标静态库并在目录或库文件变化后重新链接。
fn link_static_xml(dir: PathBuf, archive: &str) {
    let path = dir.to_str().expect("libxml2 库目录必须为 UTF-8 路径");
    assert!(!path.is_empty() && !path.contains(['\r', '\n']), "libxml2 库目录无效");
    assert!(dir.join(archive).is_file(), "目录 {path} 缺少目标架构的 {archive}");
    println!("cargo:rerun-if-changed={path}/{archive}");
    println!("cargo:rustc-link-search=native={path}");
    println!("cargo:rustc-link-lib=static=xml2");
}

/// 系统提供版本信息时尽早拒绝过旧的库，否则由链接器检查符号。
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
