//! 将构建好的管理台静态文件转成服务端的只读资源表。

use std::{
    env,
    fs::{self, File},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
};

pub(super) fn embed() -> io::Result<()> {
    let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/console/dist");
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=build/console.rs");
    println!("cargo::rerun-if-changed={}", dist.display());
    if !dist.join("index.html").is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "缺少管理台构建产物，请在仓库根目录执行 pnpm --dir web/console build",
        ));
    }
    let mut assets = Vec::new();
    collect(&dist, &dist, &mut assets)?;
    assets.sort_unstable_by(|left, right| left.0.cmp(&right.0));

    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo 未提供 OUT_DIR"));
    let snapshot = output.join("console-assets");
    fs::create_dir_all(&snapshot)?;
    let mut output = BufWriter::new(File::create(output.join("console_assets.rs"))?);
    writeln!(
        output,
        "pub(crate) static ASSETS: &[tunnel_management::ConsoleAsset] = &["
    )?;
    for (index, (url, path)) in assets.into_iter().enumerate() {
        let mime = mime_type(&path);
        // 编译器读取本次构建的副本，前端重新生成 dist 时不会移除这些文件。
        let path_in_snapshot = snapshot.join(index.to_string());
        fs::copy(path, &path_in_snapshot)?;
        writeln!(
            output,
            "    tunnel_management::ConsoleAsset::new({url:?}, {mime:?}, include_bytes!({path_in_snapshot:?})),"
        )?;
    }
    writeln!(output, "];")?;
    output.flush()
}

fn collect(root: &Path, directory: &Path, assets: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(root, &path, assets)?;
        } else if kind.is_file() {
            let mut url = String::new();
            for part in path.strip_prefix(root).expect("资源应位于构建目录").iter() {
                let part = part
                    .to_str()
                    .ok_or_else(|| io::Error::other("管理台静态资源文件名必须使用 UTF-8"))?;
                url.push('/');
                url.push_str(part);
            }
            assets.push((url, path));
        } else {
            return Err(io::Error::other(format!(
                "管理台静态资源必须是普通文件或目录：{}",
                path.display()
            )));
        }
    }
    Ok(())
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
