//! 同步映射写入与删除共用业务事务、单调版本和设备下发。

use super::{ChangePhase, Database, Mapping, MappingChange};
use crate::configuration_history::Phase;
use anyhow::Result;
use sqlx::{Any, Transaction};
use tunnel_protocol::snapshot::Version;
use uuid::Uuid;

impl Database {
    /// 兼容立即生效的接口。隐式创建前使用版本 0，实际改写递增版本。
    pub(crate) async fn record_mapping_write(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        desired: &Mapping,
        action: &str,
    ) -> Result<i64> {
        let previous = self.mapping_change_in(tx, owner, &desired.path).await?;
        if let Some(previous) = previous.as_ref().filter(|previous| previous.phase.active()) {
            self.append_mapping_receipt(tx, previous, "update", Phase::Persisted, "", "resumed")
                .await?;
            self.append_mapping_receipt(
                tx,
                previous,
                "update",
                Phase::Superseded,
                "",
                "newer_operation",
            )
            .await?;
        }
        let revision = previous
            .as_ref()
            .map_or(0, |entry| entry.version.revision)
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("映射版本耗尽"))?;
        let change = MappingChange {
            owner: owner.to_owned(),
            version: Version {
                operation_id: Uuid::new_v4(),
                revision,
            },
            applied_revision: revision,
            phase: ChangePhase::Applied,
            desired: desired.clone(),
            detail: String::new(),
        };
        self.write_mapping_change(tx, &change).await?;
        self.append_mapping_receipt(tx, &change, action, Phase::Persisted, "", "")
            .await?;
        if let Some(previous) =
            previous.filter(|previous| previous.desired.provider != desired.provider)
        {
            self.write_mapping_assignment(tx, &change, &previous.desired.provider, action, false)
                .await?;
        }
        self.write_mapping_assignment(
            tx,
            &change,
            &desired.provider,
            action,
            desired.enabled && action != "delete",
        )
        .await?;
        let stage = if desired.port.is_some() {
            Phase::Committed
        } else {
            Phase::PlatformApplied
        };
        self.append_mapping_receipt(tx, &change, action, stage, "", "")
            .await?;
        Ok(revision)
    }

    /// 删除保留单调版本，重新使用原路径时旧表单仍不能写入新映射。
    pub(crate) async fn record_mapping_delete(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        previous: &Mapping,
    ) -> Result<()> {
        self.record_mapping_write(tx, owner, previous, "delete")
            .await?;
        Ok(())
    }
}
