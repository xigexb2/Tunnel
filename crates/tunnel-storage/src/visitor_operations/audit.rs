//! 访问者配置的当前修订、下发及确认与审计台账在同一事务写入。

use crate::{
    Database,
    configuration_history::{Operation, Phase, ResourceKind},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sqlx::{Any, Transaction};
use uuid::Uuid;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS visitor_config_head (
    owner VARCHAR(40) NOT NULL,
    path VARCHAR(128) NOT NULL,
    visitor VARCHAR(36) NOT NULL,
    operation_id VARCHAR(36) NOT NULL,
    revision BIGINT NOT NULL,
    action VARCHAR(16) NOT NULL,
    dispatch_session VARCHAR(36) NOT NULL,
    applied BIGINT NOT NULL CHECK(applied IN (0,1)),
    PRIMARY KEY(owner,visitor,path)
);
"#;

#[derive(Serialize)]
pub struct VisitorConfigWrite {
    pub operation_id: String,
    pub revision: i64,
}

#[derive(sqlx::FromRow)]
pub struct VisitorConfigOperation {
    pub operation_id: String,
    pub path: String,
    pub revision: i64,
    action: String,
    dispatch_session: String,
    applied: i64,
}

impl VisitorConfigOperation {
    pub fn needs_dispatch(&self, session: &str) -> bool {
        self.dispatch_session != session
    }

    /// 启用操作只能由实际包含该监听的设备快照确认。
    pub fn matches_listener(&self, listening: bool) -> bool {
        (self.action == "enable") == listening
    }

    fn operation<'a>(&'a self, owner: &'a str, device: &'a str) -> Operation<'a> {
        Operation {
            id: &self.operation_id,
            owner,
            resource: &self.path,
            device,
            action: &self.action,
            kind: ResourceKind::Visitor,
            revision: self.revision,
        }
    }
}

impl Database {
    pub(super) async fn save_visitor_operation(
        &self,
        tx: &mut Transaction<'_, Any>,
        (owner, path, device): (&str, &str, &str),
        action: &'static str,
    ) -> Result<VisitorConfigWrite> {
        let previous: Option<VisitorConfigOperation> = sqlx::query_as(&self.sql(
            "SELECT operation_id,path,revision,action,dispatch_session,applied \
              FROM visitor_config_head WHERE owner=? AND visitor=? AND path=?",
        ))
        .bind(owner)
        .bind(device)
        .bind(path)
        .fetch_optional(&mut **tx)
        .await?;
        let revision = previous
            .as_ref()
            .map_or(0, |previous| previous.revision)
            .checked_add(1)
            .context("访问配置版本已达上限")?;
        let operation_id = Uuid::new_v4().to_string();
        if let Some(previous) = &previous {
            let updated = sqlx::query(&self.sql(
                "UPDATE visitor_config_head SET operation_id=?,revision=?,action=?,dispatch_session='',applied=0 \
                  WHERE owner=? AND visitor=? AND path=? AND revision=?",
            ))
            .bind(&operation_id)
            .bind(revision)
            .bind(action)
            .bind(owner)
            .bind(device)
            .bind(path)
            .bind(previous.revision)
            .execute(&mut **tx)
            .await?;
            ensure!(updated.rows_affected() == 1, "访问配置版本已变更");
            if previous.applied == 0 {
                self.append_configuration_event(
                    tx,
                    &previous.operation(owner, device),
                    Phase::Superseded,
                    "",
                    "newer_revision",
                )
                .await?;
            }
        } else {
            sqlx::query(&self.sql(
                "INSERT INTO visitor_config_head(owner,visitor,path,operation_id,revision,action,dispatch_session,applied) \
                  VALUES(?,?,?,?,?,?,'',0)",
            ))
            .bind(owner)
            .bind(device)
            .bind(path)
            .bind(&operation_id)
            .bind(revision)
            .bind(action)
            .execute(&mut **tx)
            .await?;
        }
        let op = Operation {
            id: &operation_id,
            owner,
            resource: path,
            device,
            action,
            kind: ResourceKind::Visitor,
            revision,
        };
        self.append_configuration_event(tx, &op, Phase::Persisted, "", "saved")
            .await?;
        Ok(VisitorConfigWrite {
            operation_id,
            revision,
        })
    }

    /// 读取有待确认的操作，控制会话锁只覆盖实际写入。
    pub async fn visitor_dispatch_candidates(
        &self,
        owner: &str,
        device: &str,
        session: &str,
    ) -> Result<Vec<VisitorConfigOperation>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT h.operation_id,h.path,h.revision,h.action,h.dispatch_session,h.applied \
              FROM visitor_config_head h WHERE h.owner=? AND h.visitor=? AND (h.applied=0 OR \
                 (h.dispatch_session<>? AND h.action='enable' AND EXISTS( \
                  SELECT 1 FROM visitor_access a JOIN account_routes r ON r.owner=a.owner AND r.path=a.path \
                  WHERE a.owner=h.owner AND a.visitor=h.visitor AND a.path=h.path AND a.enabled=1 AND r.enabled=1))) \
              ORDER BY h.path LIMIT 256",
        ))
        .bind(owner)
        .bind(device)
        .bind(session)
        .fetch_all(self.read_pool())
        .await?)
    }

    /// 每代会话只登记一次下发，重传租约时可继续等候确认。
    pub async fn begin_visitor_dispatch(
        &self,
        (owner, device, session): (&str, &str, &str),
        operations: &[VisitorConfigOperation],
    ) -> Result<()> {
        let mut tx = self.begin_write().await?;
        for operation in operations {
            if operation.dispatch_session == session {
                continue;
            }
            let updated = sqlx::query(&self.sql(
                "UPDATE visitor_config_head SET dispatch_session=?,applied=0 \
                  WHERE owner=? AND visitor=? AND path=? AND operation_id=? AND revision=?",
            ))
            .bind(session)
            .bind(owner)
            .bind(device)
            .bind(&operation.path)
            .bind(&operation.operation_id)
            .bind(operation.revision)
            .execute(&mut **tx)
            .await?;
            ensure!(updated.rows_affected() == 1, "访问配置版本已变更");
            self.append_configuration_event(
                &mut tx,
                &operation.operation(owner, device),
                Phase::Dispatched,
                session,
                "sent",
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// 核对控制代次和原始操作后，确认和审计同时提交。
    pub async fn finish_visitor_dispatch(
        &self,
        (owner, device, session): (&str, &str, &str),
        operations: &[VisitorConfigOperation],
        outcome: VisitorDispatchOutcome,
    ) -> Result<()> {
        if operations.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin_write().await?;
        for operation in operations {
            let current = sqlx::query_scalar::<_, i64>(&self.sql(
                "SELECT applied FROM visitor_config_head WHERE owner=? AND visitor=? AND path=? \
                  AND operation_id=? AND revision=? AND dispatch_session=?",
            ))
            .bind(owner)
            .bind(device)
            .bind(&operation.path)
            .bind(&operation.operation_id)
            .bind(operation.revision)
            .bind(session)
            .fetch_optional(&mut **tx)
            .await?;
            if current != Some(0) {
                continue;
            }
            let op = operation.operation(owner, device);
            match outcome {
                VisitorDispatchOutcome::Applied => {
                    sqlx::query(&self.sql(
                        "UPDATE visitor_config_head SET applied=1 WHERE owner=? AND visitor=? AND path=? \
                          AND operation_id=? AND revision=? AND dispatch_session=?",
                    ))
                    .bind(owner)
                    .bind(device)
                    .bind(&operation.path)
                    .bind(&operation.operation_id)
                    .bind(operation.revision)
                    .bind(session)
                    .execute(&mut **tx)
                    .await?;
                    self.append_configuration_event(
                        &mut tx,
                        &op,
                        Phase::Applied,
                        session,
                        "listener_applied",
                    )
                    .await?;
                    self.append_configuration_event(
                        &mut tx,
                        &op,
                        Phase::PlatformApplied,
                        session,
                        "lease_active",
                    )
                    .await?;
                }
                failure => {
                    self.append_configuration_event(
                        &mut tx,
                        &op,
                        Phase::Failed,
                        session,
                        failure.result(),
                    )
                    .await?;
                }
            }
        }
        tx.commit().await?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum VisitorDispatchOutcome {
    Applied,
    Rejected,
    SendFailed,
    AckFailed,
    AckTimeout,
}

impl VisitorDispatchOutcome {
    fn result(self) -> &'static str {
        match self {
            Self::Applied => "listener_applied",
            Self::Rejected => "listener_rejected",
            Self::SendFailed => "send_failed",
            Self::AckFailed => "ack_failed",
            Self::AckTimeout => "ack_timeout",
        }
    }
}
