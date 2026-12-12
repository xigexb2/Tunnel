//! 数据库恢复预检与受控恢复命令。

mod recovery;
pub(crate) use recovery::{RecoveryArgs, recover};

use crate::{DatabaseArgs, Driver};
use anyhow::{Result, ensure};
use std::path::PathBuf;
use tunnel_storage::{
    Backend,
    maintenance::{self, Endpoint},
};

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
                let url = args.connection_url()?;
                let scheme = url::Url::parse(url)?;
                let (backend, valid) = match driver {
                    Driver::Postgres => (
                        Backend::Postgres,
                        matches!(scheme.scheme(), "postgres" | "postgresql"),
                    ),
                    Driver::Mysql => (
                        Backend::Mysql,
                        matches!(scheme.scheme(), "mysql" | "mariadb"),
                    ),
                    Driver::Sqlite => unreachable!("SQLite 目录已单独处理"),
                };
                ensure!(valid, "数据库连接字符串协议不匹配");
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
