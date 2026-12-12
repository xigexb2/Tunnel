//! 记录原生负载组在网关监听侧的实际配置状态。

use super::{NativeIngress, PortError};
use anyhow::Result;
use std::sync::Arc;
use tunnel_session::State;
use tunnel_storage::{
    Mapping,
    configuration_history::{Operation, Phase},
};

impl NativeIngress {
    pub async fn restore(&self, state: &Arc<State>) -> Result<()> {
        self.reconcile_ports(state).await?;
        state.db.recover_released_mapping_receipts().await?;
        self.recover_group_history(state).await
    }

    /// 调用方持有映射写锁，先撤下失去端口授权的监听，再恢复可用映射。
    pub async fn reconcile_ports(&self, state: &Arc<State>) -> Result<()> {
        let Some(_) = self.config else { return Ok(()) };
        self.reconcile_compat_ports(state).await?;
        let active: Vec<_> = {
            let listeners = self.listeners.lock().await;
            listeners
                .values()
                .map(|entry| entry.route.borrow().clone())
                .collect()
        };
        for route in active {
            let owner = &route.owner;
            let path = &route.mapping.path;
            if !state
                .db
                .native_port_permitted_for(owner, &route.mapping, route.backends.extra())
                .await?
            {
                state.stop_route(owner, path).await;
                self.remove(owner, path.clone()).await;
            }
        }
        let mut offset = 0;
        loop {
            let batch = state.db.enabled_native_mappings(offset).await?;
            if batch.is_empty() {
                return Ok(());
            }
            offset += batch.len() as i64;
            for (row, owner) in batch {
                if self.listening(&owner, &row.path).await {
                    continue;
                }
                match self.prepare_managed(state, &owner, &row).await {
                    Ok(change) => self.publish(state, &owner, row, change).await,
                    Err(PortError::PoolDenied) => {}
                    Err(error) => {
                        tracing::warn!(%owner, path = %row.path, ?error, "原生入口恢复失败")
                    }
                }
            }
        }
    }

    pub async fn record_group_configuration(
        &self,
        state: &State,
        operation: &Operation<'_>,
        mapping: &Mapping,
    ) -> Result<bool> {
        let listening = self.listening(operation.owner, operation.resource).await;
        let (phase, code) = match (mapping.enabled, listening) {
            (true, true) => (Phase::PlatformApplied, "gateway_listening"),
            (false, false) => (Phase::PlatformApplied, "gateway_disabled"),
            _ => (Phase::Failed, "gateway_snapshot_unavailable"),
        };
        state
            .db
            .record_configuration_event(operation, phase, "", code)
            .await?;
        Ok(mapping.enabled == listening)
    }

    pub(super) async fn recover_group_history(&self, state: &State) -> Result<()> {
        loop {
            let pending = state.db.pending_native_groups().await?;
            if pending.is_empty() {
                return Ok(());
            }
            for event in pending {
                let operation = event.operation();
                match state
                    .db
                    .mapping(operation.owner, operation.resource)
                    .await?
                {
                    Some(mapping) if mapping.port.is_some() => {
                        self.record_group_configuration(state, &operation, &mapping)
                            .await?;
                    }
                    _ => {
                        state
                            .db
                            .record_configuration_event(
                                &operation,
                                Phase::Superseded,
                                "",
                                "group_mapping_removed",
                            )
                            .await?;
                    }
                }
            }
        }
    }
}
