//! 记录原生负载组在网关监听侧的实际配置状态。

use super::NativeIngress;
use anyhow::Result;
use tunnel_session::State;
use tunnel_storage::{
    Mapping,
    configuration_history::{Operation, Phase},
};

impl NativeIngress {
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
