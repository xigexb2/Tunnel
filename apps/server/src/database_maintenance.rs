//! 数据库恢复预检与 SQLite 快照命令。

mod recovery;
pub(crate) use recovery::{RecoveryArgs, recover};

use crate::{DataPath, DatabaseArgs, Driver};
use anyhow::{Result, ensure};
use std::path::PathBuf;
use tunnel_storage::{
    Backend,
    maintenance::{self, Endpoint},
};

/// 从已有 SQLite 数据目录生成独立快照的命令参数
#[derive(clap::Args)]
pub(crate) struct BackupArgs {
    #[command(flatten)]
    data: DataPath,
    /// 尚不存在的快照文件路径
    #[arg(long)]
    output: PathBuf,
}

/// 在启动检查锁下生成数据库和安全恢复状态报告
pub(crate) async fn inspect(args: DatabaseArgs) -> Result<()> {
    let location = Location::resolve(args, false).await?;
    let report = maintenance::inspect(location.endpoint()).await?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

struct Location {
    url: String,
    backend: Backend,
    sqlite_dir: Option<PathBuf>,
}

impl Location {
    async fn resolve(args: DatabaseArgs, writable: bool) -> Result<Self> {
        let location = match &args.database {
            Driver::Sqlite => {
                let data = args.data.resolve()?;
                let (url, dir) = if writable {
                    tunnel_storage_sqlite::recovery_location(&data).await?
                } else {
                    tunnel_storage_sqlite::existing_location(&data).await?
                };
                Self {
                    url,
                    backend: Backend::Sqlite,
                    sqlite_dir: Some(dir),
                }
            }
            driver => {
                let (backend, scheme) = match driver {
                    Driver::Postgres => (Backend::Postgres, "postgres://"),
                    Driver::Mysql => (Backend::Mysql, "mysql://"),
                    Driver::Sqlite => unreachable!("SQLite 目录已单独处理"),
                };
                let url = args.connection_url()?;
                ensure!(url.starts_with(scheme), "数据库连接字符串协议不匹配");
                Self {
                    url: url.to_owned(),
                    backend,
                    sqlite_dir: None,
                }
            }
        };
        Ok(location)
    }

    fn endpoint(&self) -> Endpoint<'_> {
        Endpoint {
            url: &self.url,
            backend: self.backend,
            sqlite_dir: self.sqlite_dir.as_deref(),
        }
    }
}

/// 从已初始化的本地数据库创建一致快照并打印报告
pub(crate) async fn backup(args: BackupArgs) -> Result<()> {
    let (url, dir) = tunnel_storage_sqlite::existing_location(&args.data.resolve()?).await?;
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
