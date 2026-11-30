#![forbid(unsafe_code)]

//! 建立数据库连接并初始化对应后端

use anyhow::{Context, Result};
use tunnel_storage::{Backend, Database};

pub async fn open(url: &str) -> Result<Database> {
    anyhow::ensure!(url.starts_with("postgres://"), "数据库连接字符串协议不匹配");
    sqlx::any::install_default_drivers();
    Database::open_external(url, Backend::Postgres)
        .await
        .context("PostgreSQL 数据库打开失败")
}
