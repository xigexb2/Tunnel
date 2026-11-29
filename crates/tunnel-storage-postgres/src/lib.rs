#![forbid(unsafe_code)]

//! 建立数据库连接并初始化对应后端

use anyhow::{Context, Result};
use std::time::Duration;
use tunnel_storage::{Backend, Database};

pub async fn open(url: &str) -> Result<Database> {
    anyhow::ensure!(url.starts_with("postgres://"), "数据库连接字符串协议不匹配");
    sqlx::any::install_default_drivers();
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(5))
        .connect(url)
        .await
        .context("外部数据库连接失败")?;
    Database::initialize(pool, Backend::Postgres).await
}
