//! 跨库停写迁移命令，数据库凭据通过进程环境传入

use crate::Driver;
use anyhow::{Context, Result, ensure};
use std::{env, path::PathBuf};
use tunnel_storage::{Backend, transfer};

#[derive(clap::Args)]
pub(crate) struct Args {
    /// 已停止并完成升级的源库类型
    #[arg(long, value_enum)]
    source_database: Driver,
    /// SQLite 源库的现有数据目录
    #[arg(long, value_name = "DIR")]
    source_data: Option<PathBuf>,
    /// 不同引擎的空目标库类型
    #[arg(long, value_enum)]
    target_database: Driver,
    /// SQLite 目标库的数据目录
    #[arg(long, value_name = "DIR")]
    target_data: Option<PathBuf>,
    /// 使用原目标中止尚未提交的迁移并解冻源库
    #[arg(long)]
    abort: bool,
}

struct Location {
    url: String,
    backend: Backend,
    sqlite_dir: Option<PathBuf>,
}

pub(crate) async fn run(args: Args) -> Result<()> {
    let source = Location::resolve(args.source_database, args.source_data, true).await?;
    let target = Location::resolve(args.target_database, args.target_data, false).await?;
    let result = transfer::cutover(source.endpoint(), target.endpoint(), args.abort).await?;
    if args.abort {
        println!("迁移 [{}] 已中止，源数据库已解冻", result.transfer_id);
    } else if result.already_completed {
        println!("迁移 [{}] 已提交，目标数据库可接管", result.transfer_id);
    } else {
        println!(
            "迁移 [{}] 已提交，已校验表 [{}]、行 [{}]，源数据库保持冻结",
            result.transfer_id, result.copied_tables, result.copied_rows,
        );
    }
    Ok(())
}

impl Location {
    async fn resolve(driver: Driver, data: Option<PathBuf>, source: bool) -> Result<Self> {
        let endpoint = if source { "source" } else { "target" };
        if matches!(driver, Driver::Sqlite) {
            let data = data.with_context(|| format!("SQLite 需提供 --{endpoint}-data"))?;
            if source {
                ensure!(
                    tokio::fs::metadata(data.join("state.db"))
                        .await
                        .is_ok_and(|metadata| metadata.is_file()),
                    "SQLite 源目录缺少现有数据库"
                );
            }
            let (url, directory) = tunnel_storage_sqlite::location(&data).await?;
            return Ok(Self {
                url,
                backend: Backend::Sqlite,
                sqlite_dir: Some(directory),
            });
        }
        ensure!(data.is_none(), "--{endpoint}-data 仅供 SQLite 使用");
        let (backend, protocol) = match driver {
            Driver::Postgres => (Backend::Postgres, "postgres://"),
            Driver::Mysql => (Backend::Mysql, "mysql://"),
            Driver::Sqlite => unreachable!("SQLite 目录已单独处理"),
        };
        let name = if source {
            "TUNNEL_SOURCE_DATABASE_URL"
        } else {
            "TUNNEL_TARGET_DATABASE_URL"
        };
        let url = env::var(name).with_context(|| format!("请配置 {name}"))?;
        ensure!(url.starts_with(protocol), "数据库连接字符串协议不匹配");
        Ok(Self {
            url,
            backend,
            sqlite_dir: None,
        })
    }

    fn endpoint(&self) -> transfer::Endpoint<'_> {
        transfer::Endpoint {
            url: &self.url,
            backend: self.backend,
            sqlite_dir: self.sqlite_dir.as_deref(),
        }
    }
}
