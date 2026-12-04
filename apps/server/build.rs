use std::env;

#[path = "build/console.rs"]
mod console;

fn main() -> std::io::Result<()> {
    console::embed()?;
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return Ok(());
    }

    match (
        env::var("PROFILE").as_deref(),
        env::var("CARGO_CFG_TARGET_ENV").as_deref(),
    ) {
        // 调试构建保留网关异步状态的临时副本，主线程需要更大的栈预留。
        (Ok("debug"), Ok("msvc")) => println!("cargo::rustc-link-arg-bin=server=/STACK:16777216"),
        (Ok("debug"), Ok("gnu")) => {
            println!("cargo::rustc-link-arg-bin=server=-Wl,--stack,16777216")
        }
        (Ok("release"), Ok("msvc")) => {
            // 关闭 PDB 及链接器写入 PE 调试目录的 COFF 分组记录。
            println!("cargo::rustc-link-arg-bin=server=/DEBUG:NONE");
            println!("cargo::rustc-link-arg-bin=server=/NOCOFFGRPINFO");
        }
        _ => {}
    }
    Ok(())
}
