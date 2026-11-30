#![forbid(unsafe_code)]

//! 建立数据库连接并初始化对应后端

use anyhow::{Context, Result};
use std::{fs, path::Path};
use tunnel_storage::Database;

pub async fn open(dir: &Path) -> Result<Database> {
    let (url, dir) = location(dir).await?;
    sqlx::any::install_default_drivers();
    Database::open_sqlite(&url, &dir).await
}

/// 单个 SQLite 数据卷只允许一个网关监听，其他兼容管理命令仍可连接。
pub async fn lock_gateway(dir: &Path) -> Result<fs::File> {
    tokio::fs::create_dir_all(dir).await?;
    let path = dir.join("state.db.gateway.lock");
    tokio::task::spawn_blocking(move || {
        let guard = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .context("打开 SQLite 网关运行锁失败")?;
        guard
            .try_lock()
            .map_err(std::io::Error::from)
            .context("获取 SQLite 网关运行权失败，请检查是否已有网关使用该数据卷")?;
        Ok(guard)
    })
    .await?
}

/// 生成 SQLite 文件的规范目录和连接地址
pub async fn location(dir: &std::path::Path) -> Result<(String, std::path::PathBuf)> {
    tokio::fs::create_dir_all(dir).await?;
    database_location(dir, "rwc").await
}

/// 检查或备份已有数据库时使用只读连接，缺少数据文件直接返回错误。
pub async fn existing_location(dir: &std::path::Path) -> Result<(String, std::path::PathBuf)> {
    existing_database_location(dir, "ro").await
}

/// 受控恢复只允许写入已存在的 SQLite 数据库。
pub async fn recovery_location(dir: &Path) -> Result<(String, std::path::PathBuf)> {
    existing_database_location(dir, "rw").await
}

async fn existing_database_location(
    dir: &Path,
    mode: &str,
) -> Result<(String, std::path::PathBuf)> {
    anyhow::ensure!(
        tokio::fs::metadata(dir.join("state.db"))
            .await
            .is_ok_and(|metadata| metadata.is_file()),
        "SQLite 数据目录缺少现有数据库"
    );
    database_location(dir, mode).await
}

async fn database_location(
    dir: &std::path::Path,
    mode: &str,
) -> Result<(String, std::path::PathBuf)> {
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
    let url = format!("sqlite:{encoded}?mode={mode}");
    Ok((url, dir))
}
