//! 映射生命周期与公共配置回执之间的事务接口。

use super::{Database, MappingChange};
use crate::configuration_history::{Operation, Phase, ResourceKind};
use anyhow::Result;
use sqlx::{Any, Transaction};

impl Database {
    /// 重启后的监听集合为空，补写崩溃窗口中已持久撤销但缺失的运行回执。
    pub async fn recover_released_mapping_receipts(&self) -> Result<()> {
        let mut after = String::new();
        loop {
            let changes: Vec<MappingChange> = sqlx::query_as(&self.sql(
                "SELECT c.* FROM mapping_config_changes c WHERE c.phase='applied' \
                 AND c.operation_id>? AND NOT EXISTS (SELECT 1 FROM native_routes r \
                 WHERE r.owner=c.owner AND r.path=c.path AND r.enabled=1) AND EXISTS \
                 (SELECT 1 FROM configuration_events e WHERE e.operation_id=c.operation_id \
                 AND e.kind='mapping' AND e.phase='committed' AND e.session='') AND NOT EXISTS \
                 (SELECT 1 FROM configuration_events e WHERE e.operation_id=c.operation_id \
                 AND e.kind='mapping' AND e.phase='platform_applied') ORDER BY c.operation_id LIMIT 64",
            ))
            .bind(&after)
            .fetch_all(&self.pool)
            .await?;
            if changes.is_empty() {
                return Ok(());
            }
            for change in changes {
                after = change.version.operation_id.to_string();
                if change.desired.port.is_some() {
                    self.finish_native_mapping_receipt(
                        &change.owner,
                        &change.desired.path,
                        Some(change.applied_revision),
                        true,
                    )
                    .await?;
                }
            }
        }
    }

    pub(super) async fn append_mapping_receipt(
        &self,
        tx: &mut Transaction<'_, Any>,
        change: &MappingChange,
        action: &str,
        phase: Phase,
        session: &str,
        result: &str,
    ) -> Result<()> {
        let id = change.version.operation_id.to_string();
        self.append_configuration_event(
            tx,
            &Operation {
                id: &id,
                owner: &change.owner,
                kind: ResourceKind::Mapping,
                resource: &change.desired.path,
                device: &change.desired.provider,
                action,
                revision: change.version.revision,
            },
            phase,
            session,
            result,
        )
        .await
    }

    pub(super) async fn mapping_operation_action(
        &self,
        tx: &mut Transaction<'_, Any>,
        change: &MappingChange,
    ) -> Result<String> {
        Ok(sqlx::query_scalar(&self.sql(
            "SELECT action FROM configuration_events WHERE operation_id=? AND device=? \
             AND kind='mapping' AND phase='persisted' AND session=''",
        ))
        .bind(change.version.operation_id.to_string())
        .bind(&change.desired.provider)
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or_else(|| "update".into()))
    }

    pub(super) async fn append_mapping_progress(
        &self,
        tx: &mut Transaction<'_, Any>,
        change: &MappingChange,
        phase: Phase,
        session: &str,
        result: &str,
    ) -> Result<()> {
        let action = self.mapping_operation_action(tx, change).await?;
        self.append_mapping_receipt(tx, change, &action, Phase::Persisted, "", "resumed")
            .await?;
        self.append_mapping_receipt(tx, change, &action, phase, session, result)
            .await
    }

    /// 每次准备命令与确认固定在当前操作及会话代次，过期操作不再追加阶段。
    pub async fn mapping_attempt_receipt(
        &self,
        change: &MappingChange,
        phase: Phase,
        session: &str,
        result: &str,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let current = self
            .mapping_change_in(&mut tx, &change.owner, &change.desired.path)
            .await?;
        if !current.is_some_and(|current| {
            current.version == change.version && current.phase == change.phase
        }) {
            return Ok(false);
        }
        self.append_mapping_progress(&mut tx, change, phase, session, result)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// 监听建立或释放后记录平台结果。恢复发布沿用原操作的动作和设备。
    pub async fn finish_native_mapping_receipt(
        &self,
        owner: &str,
        path: &str,
        revision: Option<i64>,
        applied: bool,
    ) -> Result<()> {
        let Some(change) = self.mapping_change(owner, path).await? else {
            return Ok(());
        };
        if change.phase != super::ChangePhase::Applied
            || revision.is_some_and(|revision| revision != change.applied_revision)
        {
            return Ok(());
        }
        let id = change.version.operation_id.to_string();
        let Some(header) = self.configuration_operation(owner, &id).await? else {
            return Ok(());
        };
        let (phase, result) = if applied {
            (Phase::PlatformApplied, "")
        } else {
            (Phase::Failed, "listener_activation_failed")
        };
        self.record_configuration_event(
            &Operation {
                id: &id,
                owner,
                kind: ResourceKind::Mapping,
                resource: path,
                device: &header.device,
                action: &header.action,
                revision: header.revision,
            },
            phase,
            "",
            result,
        )
        .await
    }
}
