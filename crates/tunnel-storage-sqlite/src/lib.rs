#![forbid(unsafe_code)]

//! 建立数据库连接并初始化对应后端

use anyhow::{Context, Result};
use tunnel_storage::Database;

pub async fn open(dir: &std::path::Path) -> Result<Database> {
    let (url, dir) = location(dir).await?;
    sqlx::any::install_default_drivers();
    Database::open_sqlite(&url, &dir).await
}

/// 生成 SQLite 文件的规范目录和连接地址
pub async fn location(dir: &std::path::Path) -> Result<(String, std::path::PathBuf)> {
    tokio::fs::create_dir_all(dir).await?;
    let dir = tokio::fs::canonicalize(dir).await?;
    let file = dir.join("state.db");
    let path = file.to_str().context("SQLite 路径必须是 UTF-8")?;
    let path = path
        .strip_prefix(r"\\?\")
        .unwrap_or(path)
        .replace('\\', "/");
    const PATH_ESCAPE: percent_encoding::AsciiSet = percent_encoding::CONTROLS
        .add(b' ')
        .add(b'?')
        .add(b'#')
        .add(b'%');
    let encoded = percent_encoding::utf8_percent_encode(&path, &PATH_ESCAPE);
    // 盘符必须进入数据库路径，不能被 URL 解析器识别为主机。
    let url = format!("sqlite:{encoded}?mode=rwc");
    Ok((url, dir))
}
