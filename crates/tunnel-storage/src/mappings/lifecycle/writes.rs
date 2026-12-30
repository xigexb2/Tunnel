//! 同步映射写入与删除共用业务事务、单调版本和设备下发。

use super::{ChangePhase, Database, Mapping, MappingChange};
use crate::repository::NativeTransaction;
use crate::{VisitorInput, configuration_history::Phase};
use anyhow::Result;
use tunnel_protocol::snapshot::Version;
use uuid::Uuid;

impl Database {
    /// 直连写入后由平台发布，设备映射保留旧监听并等待提供端确认。
    pub(crate) async fn queue_mapping_change_in(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        expected: Option<i64>,
        desired: &Mapping,
        action: &str,
    ) -> Result<Option<MappingChange>> {
        // 直接激活、重试与版本回滚也必须先验证入口策略，避免写入无效期望配置。
        crate::validate_mapping(desired)?;
        if desired.provider != crate::SERVER_PROVIDER {
            self.ensure_native_provider_in(tx, &desired.provider)
                .await?;
        }
        if desired.port.is_none() {
            self.lock_visitor_mapping(tx, owner, &desired.path).await?;
            self.ensure_visitor_provider(tx, owner, desired).await?;
        } else if desired.provider != crate::SERVER_PROVIDER {
            self.check_native_health_in(tx, owner, desired).await?;
        }
        let previous = self.mapping_change_in(tx, owner, &desired.path).await?;
        let revision = previous.as_ref().map_or(0, |entry| entry.version.revision);
        if expected.is_some_and(|expected| expected != revision)
            || previous.as_ref().is_some_and(|entry| entry.phase.active())
        {
            return Ok(None);
        }
        if desired.provider == crate::SERVER_PROVIDER {
            // 直连的应用与持久化同事务完成，监听发布时间由平台回执独立记录。
            self.replace_native_mapping(tx, owner, desired).await?;
            self.record_mapping_write(tx, owner, desired, action)
                .await?;
            return self.mapping_change_in(tx, owner, &desired.path).await;
        }
        if desired.port.is_none() {
            self.ensure_visitor_transport_change(tx, owner, desired)
                .await?;
        }
        let version = Version {
            operation_id: Uuid::new_v4(),
            revision: revision
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("映射版本耗尽"))?,
        };
        let applied_revision = match action {
            "create" | "batch_create" => 0,
            _ => previous.as_ref().map_or(0, |entry| entry.applied_revision),
        };
        let change = MappingChange {
            owner: owner.to_owned(),
            version,
            applied_revision,
            phase: ChangePhase::Pending,
            desired: desired.clone(),
            detail: String::new(),
        };
        self.write_mapping_change(tx, &change).await?;
        self.append_mapping_receipt(tx, &change, action, Phase::Persisted, "", "")
            .await?;
        Ok(Some(change))
    }

    /// 新建时保留一条停用记录，私有密钥和映射归属与期望版本同事务提交。
    pub async fn create_managed_mapping(
        &self,
        owner: &str,
        desired: &Mapping,
    ) -> Result<Option<String>> {
        self.create_managed_mapping_with_visitor(owner, desired, None)
            .await
    }

    /// 将映射、指定访问设备的授权和相应配置操作在同一事务创建
    pub async fn create_managed_mapping_with_visitor(
        &self,
        owner: &str,
        desired: &Mapping,
        visitor: Option<(&str, &VisitorInput)>,
    ) -> Result<Option<String>> {
        crate::validate_mapping(desired)?;
        if let Some((_, input)) = visitor {
            anyhow::ensure!(desired.port.is_none(), "原生映射不能配置访问者入口");
            input.validate(&desired.path)?;
        }
        let mut tx = self.begin_native_write().await?;
        let secret = if desired.enabled {
            let secret = self
                .insert_unpublished_mapping(&mut tx, owner, desired)
                .await?;
            self.queue_mapping_change_in(&mut tx, owner, None, desired, "create")
                .await?
                .ok_or_else(|| anyhow::anyhow!("映射配置正在应用"))?;
            secret
        } else {
            let secret = self
                .insert_unpublished_mapping(&mut tx, owner, desired)
                .await?;
            self.record_mapping_write(&mut tx, owner, desired, "create")
                .await?;
            secret
        };
        if let Some((device, input)) = visitor {
            self.save_visitor_access_in(&mut tx, owner, &desired.path, device, input)
                .await?
                .ok_or_else(|| anyhow::anyhow!("访问者映射不存在"))?;
        }
        tx.commit().await?;
        Ok(secret)
    }

    /// 先保存待发布的映射和关联设置，等待后续确认后开放入口
    pub(in crate::mappings) async fn insert_unpublished_mapping(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        desired: &Mapping,
    ) -> Result<Option<String>> {
        let mut row = desired.clone();
        row.enabled = false;
        if row.port.is_some() {
            self.insert_native_mapping(tx, owner, &row).await?;
            Ok(None)
        } else {
            self.insert_mapping(tx, owner, &row).await
        }
    }

    /// 登记映射启用配置，直连由平台发布，客户端模式由下发任务推进
    pub async fn queue_mapping_activation(
        &self,
        owner: &str,
        desired: &Mapping,
        action: &str,
    ) -> Result<Option<MappingChange>> {
        let mut tx = self.begin_native_write().await?;
        let change = self
            .queue_mapping_change_in(&mut tx, owner, None, desired, action)
            .await?;
        tx.commit().await?;
        Ok(change)
    }

    /// 已无实际入口时，取消待启用版本仍须持久化设备撤销指令。
    pub async fn cancel_mapping_activation(&self, owner: &str, row: &Mapping) -> Result<()> {
        anyhow::ensure!(!row.enabled, "仅可取消尚未启用的映射");
        let mut tx = self.begin_native_write().await?;
        self.record_mapping_write(&mut tx, owner, row, "disable")
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// 停用与删除在网关立即生效，设备撤销使用独立回执。
    pub(crate) async fn record_mapping_write(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        desired: &Mapping,
        action: &str,
    ) -> Result<i64> {
        let previous = self.mapping_change_in(tx, owner, &desired.path).await?;
        if let Some(previous) = previous.as_ref().filter(|previous| previous.phase.active()) {
            self.append_mapping_progress(tx, previous, Phase::Superseded, "", "newer_operation")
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
        if desired.port.is_none() || action == "delete" {
            self.save_applied_mapping_version(tx, &change, action)
                .await?;
        }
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
}
