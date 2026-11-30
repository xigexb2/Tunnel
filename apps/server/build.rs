use std::env;

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("PROFILE").as_deref() != Ok("debug")
    {
        return;
    }

    // 调试构建会保留网关异步状态的临时副本，主线程需要更大的栈预留。
    match env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => println!("cargo::rustc-link-arg-bin=server=/STACK:16777216"),
        Ok("gnu") => println!("cargo::rustc-link-arg-bin=server=-Wl,--stack,16777216"),
        _ => {}
    }
}
