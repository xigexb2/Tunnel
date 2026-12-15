#![forbid(unsafe_code)]

//! 提供 SQLite 数据卷路径、业务连接和网关进程互斥入口

use anyhow::{Context, Result};
use std::{fs, path::Path};
use tunnel_storage::Database;

/// 打开数据卷中的 `state.db`，按需创建目录和当前格式的空数据库
pub async fn open(dir: &Path) -> Result<Database> {
    let (url, dir) = location(dir).await?;
    Database::open_sqlite(&url, &dir).await
}

/// 单个 SQLite 数据卷只允许一个网关监听，管理命令可独立连接数据库
/// 调用方须在网关运行期间持有返回的文件句柄，释放句柄即释放锁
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

/// 返回读写创建模式的连接地址和规范数据目录，缺少目录时创建目录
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
    // 仅本地 Windows 盘符可移除扩展路径前缀，UNC 及 Unix 文件名保持原样。
    #[cfg(windows)]
    let path = path
        .strip_prefix(r"\\?\")
        .filter(|value| value.as_bytes().get(1) == Some(&b':'))
        .unwrap_or(path);
    const PATH_ESCAPE: percent_encoding::AsciiSet = percent_encoding::CONTROLS
        .add(b' ')
        .add(b'?')
        .add(b'#')
        .add(b'\\')
        .add(b'%');
    let encoded = percent_encoding::utf8_percent_encode(path, &PATH_ESCAPE);
    // 盘符必须进入数据库路径，不能被 URL 解析器识别为主机。
    let url = format!("sqlite:{encoded}?mode={mode}");
    Ok((url, dir))
}
