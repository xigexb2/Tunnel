#![forbid(unsafe_code)]

//! 提供 PostgreSQL 存储入口，将当前数据库格式检查和业务连接管理委托给公共存储层

use anyhow::{Context, Result};
use tunnel_storage::{Backend, Database};

/// 接受 `postgres://` 连接串，初始化空库或打开已登记的当前格式
/// 连接、格式校验和初始化失败均返回错误
pub async fn open(url: &str) -> Result<Database> {
    anyhow::ensure!(url.starts_with("postgres://"), "数据库连接字符串协议不匹配");
    Database::open_external(url, Backend::Postgres)
        .await
        .context("PostgreSQL 数据库打开失败")
}
