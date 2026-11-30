//! 数据库恢复预检与 SQLite 快照命令。

use crate::{DatabaseArgs, Driver};
use anyhow::{Context, Result, ensure};
use std::{env, path::PathBuf};
use tunnel_storage::{Backend, maintenance, transfer::Endpoint};

#[derive(clap::Args)]
pub(crate) struct BackupArgs {
    /// 已停止服务的 SQLite 数据目录
    #[arg(long, default_value = "data")]
    data: PathBuf,
    /// 尚不存在的快照文件路径
    #[arg(long)]
    output: PathBuf,
}

pub(crate) async fn inspect(args: DatabaseArgs) -> Result<()> {
    let report = match args.database {
        Driver::Sqlite => {
            let (url, dir) = tunnel_storage_sqlite::existing_location(&args.data).await?;
            maintenance::inspect(sqlite_endpoint(&url, &dir)).await?
        }
        driver => {
            let (backend, scheme) = match driver {
                Driver::Postgres => (Backend::Postgres, "postgres://"),
                Driver::Mysql => (Backend::Mysql, "mysql://"),
                Driver::Sqlite => unreachable!("SQLite 目录已单独处理"),
            };
            let url = env::var("XIGEXB_DATABASE_URL").context("请配置数据库连接字符串")?;
            ensure!(url.starts_with(scheme), "数据库连接字符串协议不匹配");
            maintenance::inspect(Endpoint {
                url: &url,
                backend,
                sqlite_dir: None,
            })
            .await?
        }
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub(crate) async fn backup(args: BackupArgs) -> Result<()> {
    let (url, dir) = tunnel_storage_sqlite::existing_location(&args.data).await?;
    let report = maintenance::backup_sqlite(sqlite_endpoint(&url, &dir), &args.output).await?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn sqlite_endpoint<'a>(url: &'a str, dir: &'a std::path::Path) -> Endpoint<'a> {
    Endpoint {
        url,
        backend: Backend::Sqlite,
        sqlite_dir: Some(dir),
    }
}
