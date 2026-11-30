//! 托管通信口令只有在运行时核对已选数据库代次后才显示为生效。

use super::{
    MaterialRotation, TRANSPORT_TOKEN,
    managed::{self, ManagedReplacement},
};
use anyhow::Result;
use serde::Serialize;
use std::sync::Arc;
use tunnel_storage::{Database, material_rotation::Progress};

#[derive(Serialize)]
pub(super) struct Status {
    pub generation: String,
    pub managed: bool,
    pub previous_expires_at: Option<i64>,
    pub accepts_previous: bool,
}

impl MaterialRotation {
    pub(super) fn transport_token_status(&self) -> Status {
        let (generation, previous_expires_at, accepts_previous) = self.transport_token.generation();
        Status {
            generation: generation.to_string(),
            managed: self.managed.is_some(),
            previous_expires_at,
            accepts_previous,
        }
    }

    pub(super) async fn advance_transport_token(&self, db: &Database) -> Result<()> {
        let Some(operation) = db.current_material_rotation(TRANSPORT_TOKEN).await? else {
            return Ok(());
        };
        let Some(publisher) = &self.managed else {
            db.record_material_progress(
                &operation,
                Progress::state("failed", Some("managed_material_unavailable")),
            )
            .await?;
            return Ok(());
        };
        if operation.status == "waiting_external" {
            let result = if operation.action == "retire" {
                "transport_token_retired"
            } else {
                "runtime_transport_token_verified"
            };
            return managed::record_loaded(db, &operation, publisher.as_ref(), result)
                .await
                .map(drop);
        }
        let status = self.transport_token_status();
        let retire = operation.action == "retire";
        let error = if status.generation != operation.expected_generation {
            Some("transport_token_generation_changed")
        } else if (retire && status.previous_expires_at.is_none())
            || (!retire && status.accepts_previous)
        {
            Some("transport_token_state_changed")
        } else {
            None
        };
        if let Some(code) = error {
            db.record_material_progress(&operation, Progress::state("failed", Some(code)))
                .await?;
            return Ok(());
        }
        if managed::recover_candidate(db, &operation, publisher).await? {
            return Ok(());
        }
        let staged = Arc::clone(publisher);
        let id = operation.id.clone();
        let result = tokio::task::spawn_blocking(move || {
            staged.stage(&id, ManagedReplacement::TransportToken { retire })
        })
        .await?;
        let Ok(digest) = result else {
            db.record_material_progress(
                &operation,
                Progress::state("failed", Some("transport_token_stage_failed")),
            )
            .await?;
            return Ok(());
        };
        managed::publish_candidate(db, &operation, publisher.as_ref(), &digest, false).await
    }
}
