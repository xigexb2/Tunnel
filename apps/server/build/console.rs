//! 将前端发布的完整资源包转成服务端的只读资源表。

use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
};

/// 验证构建所需的控制台资源清单，并输出供运行时静态读取的构建产物
pub(super) fn embed() -> io::Result<()> {
    // Cargo 在当前包目录执行构建脚本。相对路径也让增量检查跟踪当前工作树。
    let bundle = Path::new("../../web/console/dist-embed/console.json");
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=build/console.rs");
    println!("cargo::rerun-if-changed={}", bundle.display());
    let file = File::open(bundle).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            io::Error::new(
                error.kind(),
                "缺少管理台资源包，请在仓库根目录执行 pnpm --dir web/console build",
            )
        } else {
            error
        }
    })?;
    let mut assets: BTreeMap<String, String> = serde_json::from_reader(io::BufReader::new(file))?;
    if !assets.contains_key("/index.html") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "管理台资源包缺少入口页面",
        ));
    }
    // 构建时拒绝不完整的资源包，避免只打包了页面却遗漏直达入口。
    let routes = assets.remove("consoleRoutes").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "管理台资源包缺少导航清单，请重新构建管理台",
        )
    })?;
    let paths: Vec<String> =
        serde_json::from_slice(&STANDARD.decode(routes).map_err(io::Error::other)?)?;
    let mut unique = std::collections::BTreeSet::new();
    if paths.is_empty()
        || paths.iter().any(|path| {
            !unique.insert(path)
                || !path.strip_prefix("/console/").is_some_and(|slug| {
                    !slug.is_empty()
                        && slug
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "管理台导航路径无效或重复",
        ));
    }
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo 未提供 OUT_DIR"));
    let snapshot = output.join("console-assets");
    fs::create_dir_all(&snapshot)?;
    let mut output = BufWriter::new(File::create(output.join("console_assets.rs"))?);
    writeln!(output, "pub(crate) static PATHS: &[&str] = &{paths:?};")?;
    writeln!(
        output,
        "pub(crate) static ASSETS: &[tunnel_management::ConsoleAsset] = &["
    )?;
    for (index, (url, encoded)) in assets.into_iter().enumerate() {
        let mime = mime_type(Path::new(&url));
        let path_in_snapshot = snapshot.join(index.to_string());
        let bytes = STANDARD.decode(encoded).map_err(io::Error::other)?;
        fs::write(&path_in_snapshot, bytes)?;
        writeln!(
            output,
            "    tunnel_management::ConsoleAsset::new({url:?}, {mime:?}, include_bytes!({path_in_snapshot:?})),"
        )?;
    }
    writeln!(output, "];")?;
    output.flush()
}

fn mime_type(path: &Path) -> &'static str {
    match path.extension().and_then(|value| value.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("txt") => "text/plain; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("gif") => "image/gif",
        Some("ico") => "image/x-icon",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("ttf") => "font/ttf",
        Some("json" | "map") => "application/json",
        Some("webmanifest") => "application/manifest+json",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}
