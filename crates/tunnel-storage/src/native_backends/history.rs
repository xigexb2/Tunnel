//! 按映射分配网关负载组版本，并恢复缺失的运行结果。

use crate::{
    Database,
    configuration_history::{ConfigurationEvent, Operation, Phase},
};
use anyhow::{Context, Result};
use sqlx::{Any, Transaction};

const PENDING: &str = "e.kind='native_group' AND e.phase='persisted' AND NOT EXISTS (
    SELECT 1 FROM configuration_events finished
    WHERE finished.operation_id=e.operation_id AND finished.owner=e.owner
    AND finished.phase IN ('platform_applied','failed','superseded')
)";

impl Database {
    pub async fn next_native_group_revision(&self, owner: &str, resource: &str) -> Result<i64> {
        let revision: i64 = sqlx::query_scalar(&self.sql(
            "SELECT COALESCE(MAX(revision),0) FROM configuration_events
             WHERE owner=? AND kind='native_group' AND resource=?",
        ))
        .bind(owner)
        .bind(resource)
        .fetch_one(self.read_pool())
        .await?;
        revision.checked_add(1).context("原生负载组配置版本耗尽")
    }

    pub async fn pending_native_groups(&self) -> Result<Vec<ConfigurationEvent>> {
        let query = format!(
            "SELECT e.* FROM configuration_events e WHERE {PENDING}
             ORDER BY e.happened_at,e.operation_id LIMIT 128",
        );
        Ok(sqlx::query_as(&self.adapt_sql(&query))
            .fetch_all(self.read_pool())
            .await?)
    }

    pub(super) async fn supersede_pending_native_group(
        &self,
        tx: &mut Transaction<'_, Any>,
        operation: &Operation<'_>,
    ) -> Result<()> {
        let query = format!(
            "SELECT e.* FROM configuration_events e WHERE {PENDING}
             AND e.owner=? AND e.resource=?",
        );
        let pending: Vec<ConfigurationEvent> = sqlx::query_as(&self.adapt_sql(&query))
            .bind(operation.owner)
            .bind(operation.resource)
            .fetch_all(&mut **tx)
            .await?;
        for previous in pending {
            self.append_configuration_event(
                tx,
                &previous.operation(),
                Phase::Superseded,
                "",
                "group_replaced",
            )
            .await?;
        }
        Ok(())
    }
}
