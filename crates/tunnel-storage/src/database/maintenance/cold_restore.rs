//! 冷恢复只接触空库，完成后一次提交备份目录状态、就绪标记与受控恢复围栏。

use super::{MaintenanceConnection, MaintenanceGuard, format, recovery};
use crate::{Backend, database::connection::Bind};
use anyhow::{Context, Result, ensure};

/// 获取当前库结构签名，供本地冷恢复导入前识别旧格式。
pub fn cold_restore_signature() -> &'static str {
    format::cold_signature()
}

impl MaintenanceGuard {
    /// 持有维护排他权时检查目标不存在业务表、视图或可执行对象。
    pub async fn require_empty_for_cold_restore(&mut self, backend: Backend) -> Result<()> {
        let mut sqlite = self.connect_sqlite().await?;
        let connection = self
            .connection
            .as_mut()
            .or(sqlite.as_mut())
            .context("缺少冷恢复维护连接")?;
        let statement = match backend {
            Backend::Sqlite => "SELECT count(*) FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'",
            Backend::Postgres => {
                "SELECT (current_schema() IS DISTINCT FROM 'public')::integer::bigint \
                + (SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspname NOT IN ('public','information_schema') AND left(nspname,3)<>'pg_') \
                + (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public') \
                + (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public') \
                + (SELECT count(*) FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname='public') \
                + (SELECT count(*) FROM pg_catalog.pg_extension WHERE extname<>'plpgsql')"
            }
            Backend::Mysql => {
                "SELECT CAST( \
                (SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()) \
                + (SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=DATABASE()) \
                + (SELECT COUNT(*) FROM information_schema.EVENTS WHERE EVENT_SCHEMA=DATABASE()) AS SIGNED)"
            }
        };
        let count = connection
            .session()
            .fetch_one(statement, &[])
            .await?
            .required_number(0)?;
        ensure!(
            count == 0,
            "冷恢复要求目标为同引擎的空数据库，请换用新的空库"
        );
        Ok(())
    }

    /// 核对已导入的结构，然后以单一事务隔离来源凭据与归档记录并登记当前格式。
    pub async fn finalize_cold_restore(
        &mut self,
        backend: Backend,
        catalog: &[u8],
    ) -> Result<recovery::RecoveryState> {
        ensure!(catalog.len() <= 16 * 1024 * 1024, "备份索引超出单值上限");
        let mut sqlite = self.connect_sqlite().await?;
        let connection = self
            .connection
            .as_mut()
            .or(sqlite.as_mut())
            .context("缺少冷恢复维护连接")?;
        format::validate_cold_import(connection, backend).await?;
        if let MaintenanceConnection::Sqlite(_) = connection {
            super::sqlite_quick_check(connection).await?;
        }
        let mut transaction = connection.begin(false).await?;
        let session = &mut transaction.session();
        let state = recovery::seal_cold_import(session, backend).await?;
        let (remove, insert, ready) = match backend {
            Backend::Postgres => (
                "DELETE FROM runtime_state WHERE namespace=$1 AND state_key=$2",
                "INSERT INTO runtime_state(namespace,state_key,state_value) VALUES($1,$2,$3)",
                "INSERT INTO tunnel_schema(id,signature,ready) VALUES(1,$1,1)",
            ),
            _ => (
                "DELETE FROM runtime_state WHERE namespace=? AND state_key=?",
                "INSERT INTO runtime_state(namespace,state_key,state_value) VALUES(?,?,?)",
                "INSERT INTO tunnel_schema(id,signature,ready) VALUES(1,?,1)",
            ),
        };
        let namespace = Bind::Binary(b"backup");
        let key = Bind::Binary(b"catalog");
        session.execute(remove, &[namespace, key]).await?;
        session
            .execute(insert, &[namespace, key, Bind::Binary(catalog)])
            .await?;
        session
            .execute(ready, &[format::cold_signature().into()])
            .await?;
        transaction.commit().await?;
        Ok(state)
    }
}
