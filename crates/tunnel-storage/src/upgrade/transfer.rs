//! 在停写窗口内事务性复制不同数据库引擎的业务状态

pub(super) mod ownership;
mod rows;

use super::{
    CONNECTION_TIMEOUT, catalog::Catalog, configure_migration, configure_session, fence, ledger,
    sqlite_journal_mode,
};
use crate::Backend;
use anyhow::{Context, Result, ensure};
use sqlx::{AnyConnection, Connection, any::AnyConnectOptions};
use std::path::Path;

pub(crate) use ownership::{SCHEMA, ensure_startable};
pub(super) const SCHEMA_VERSION: usize = 7;

/// 迁移连接参数。SQLite 目录与连接地址由适配层一起生成
pub struct Endpoint<'a> {
    pub url: &'a str,
    pub backend: Backend,
    pub sqlite_dir: Option<&'a Path>,
}

/// 双端已确认的迁移结果
pub struct Outcome {
    pub transfer_id: String,
    pub copied_rows: u64,
    pub copied_tables: usize,
    pub already_completed: bool,
}

struct LockedDatabase {
    connection: AnyConnection,
    backend: Backend,
    _sqlite_locks: Option<fence::SqliteLocks>,
}

/// 复制源库到不同引擎的空库。成功后源库保持冻结，目标库可接受启动
pub async fn cutover(
    source: Endpoint<'_>,
    destination: Endpoint<'_>,
    abort: bool,
) -> Result<Outcome> {
    ensure!(
        std::mem::discriminant(&source.backend) != std::mem::discriminant(&destination.backend),
        "跨库迁移需要不同的数据库引擎"
    );
    sqlx::any::install_default_drivers();
    let mut source = LockedDatabase::open(source, false)
        .await
        .context("锁定源库失败")?;
    let mut target = LockedDatabase::open(destination, !abort)
        .await
        .context("锁定目标库失败")?;
    let source_state = ownership::load(&mut source.connection, source.backend).await?;
    let target_state = ownership::load(&mut target.connection, target.backend).await?;
    let tables = rows::plan(&mut source.connection, source.backend).await?;
    if !target_state.incoming_complete {
        // 中断后目标数据应已一起回滚。预检仍防止覆盖越过应用围栏写入的数据
        rows::require_empty(&mut target.connection, target.backend, &tables).await?;
    }
    if abort {
        let id = ownership::abort(&mut source, &source_state, &mut target, &target_state).await?;
        return Ok(Outcome {
            transfer_id: id,
            copied_rows: 0,
            copied_tables: 0,
            already_completed: false,
        });
    }
    let prepared =
        ownership::prepare(&mut source, &source_state, &mut target, &target_state).await?;
    if target_state.incoming_complete {
        return Ok(Outcome {
            transfer_id: prepared,
            copied_rows: 0,
            copied_tables: tables.len(),
            already_completed: true,
        });
    }

    let source_backend = source.backend;
    let target_backend = target.backend;
    if matches!(source_backend, Backend::Mysql) {
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut source.connection)
            .await?;
    }
    let mut read = source.connection.begin().await?;
    if matches!(source_backend, Backend::Postgres) {
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *read)
            .await?;
    }
    let mut write = target.connection.begin().await?;
    let mut copied_rows = 0_u64;
    for table in &tables {
        let count = rows::copy(table, source_backend, &mut read, target_backend, &mut write)
            .await
            .with_context(|| format!("迁移表 [{}] 失败", table.name()))?;
        copied_rows = copied_rows.checked_add(count).context("迁移行数超出范围")?;
    }
    read.commit().await.context("结束源库一致性快照失败")?;
    ownership::finish(&mut write, target_backend, &prepared).await?;
    write
        .commit()
        .await
        .context("目标库提交结果未知，请使用原参数确认迁移回执")?;
    Ok(Outcome {
        transfer_id: prepared,
        copied_rows,
        copied_tables: tables.len(),
        already_completed: false,
    })
}

impl LockedDatabase {
    async fn open(endpoint: Endpoint<'_>, initialize: bool) -> Result<Self> {
        let options: AnyConnectOptions = endpoint.url.parse().context("数据库连接参数无效")?;
        let sqlite = match (endpoint.sqlite_dir, endpoint.backend) {
            (Some(dir), Backend::Sqlite) => Some(fence::SqliteLocks::open(dir).await?),
            (None, Backend::Postgres | Backend::Mysql) => None,
            _ => anyhow::bail!("数据库类型与本地数据目录不匹配"),
        };
        let mut connection =
            tokio::time::timeout(CONNECTION_TIMEOUT, AnyConnection::connect_with(&options))
                .await
                .context("连接数据库超时")?
                .context("连接数据库失败")?;
        configure_session(&mut connection, endpoint.backend).await?;
        fence::lock_migration_gate(&mut connection, endpoint.backend).await?;
        let version = ledger::inspect(&mut connection, endpoint.backend).await?;
        if !version.complete() {
            ensure!(initialize, "请先将数据库升级到当前版本并完成停机");
            let catalog = Catalog::read(&mut connection, endpoint.backend).await?;
            let known = ledger::installed_statements()
                .map(|statement| super::catalog::table_definition(statement).map(|(name, _)| name))
                .collect::<Result<std::collections::BTreeSet<_>>>()?;
            for table in catalog
                .tables()
                .filter(|name| !ledger::is_internal_table(name))
            {
                ensure!(known.contains(table), "目标数据库含未登记的表 [{table}]");
                rows::require_table_empty(&mut connection, endpoint.backend, table).await?;
            }
        }
        configure_migration(&mut connection, endpoint.backend).await?;
        fence::lock_schema(&mut connection, endpoint.backend, sqlite.as_ref()).await?;
        if sqlite.is_some() {
            ensure!(
                sqlite_journal_mode(&mut connection, true).await? == "wal",
                "SQLite 未能启用 WAL"
            );
        }
        if !version.complete() {
            ledger::upgrade(&mut connection, endpoint.backend, version).await?;
        }
        super::maintenance::recovery::ensure_inactive(&mut connection).await?;
        Ok(Self {
            connection,
            backend: endpoint.backend,
            _sqlite_locks: sqlite,
        })
    }
}
