//! 配置 Windows MSVC 客户端发布版的链接选项

use std::env;

/// 仅在 Windows MSVC 发布版中向链接器传递相应参数
fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
        && env::var("PROFILE").as_deref() == Ok("release")
    {
        // 关闭 PDB 及链接器写入 PE 调试目录的 COFF 分组记录。
        println!("cargo::rustc-link-arg-bin=client=/DEBUG:NONE");
        println!("cargo::rustc-link-arg-bin=client=/NOCOFFGRPINFO");
    }
}
