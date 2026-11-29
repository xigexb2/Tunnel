#![forbid(unsafe_code)]

//! 建立数据库连接并初始化对应后端

use anyhow::{Context, Result};
use std::time::Duration;
use tunnel_storage::{Backend, Database};

pub async fn open(dir: &std::path::Path) -> Result<Database> {
    tokio::fs::create_dir_all(dir).await?;
    sqlx::any::install_default_drivers();
    let file = dir.canonicalize()?.join("state.db");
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
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .after_connect(|connection, _| {
            Box::pin(async move {
                for statement in [
                    "PRAGMA journal_mode=WAL",
                    "PRAGMA synchronous=FULL",
                    "PRAGMA foreign_keys=ON",
                    "PRAGMA busy_timeout=5000",
                ] {
                    sqlx::query(statement).execute(&mut *connection).await?;
                }
                Ok(())
            })
        })
        .connect(&url)
        .await?;
    Database::initialize(pool, Backend::Sqlite).await
}
