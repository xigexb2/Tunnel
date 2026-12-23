//! DDNS 任务持久化，任务配置和运行态使用版本化 JSON 保存。

use crate::write_queue::Lane;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use tunnel_ddns::{
    DdnsMode, DdnsState, DdnsTask, DdnsTaskState, ObservedAddress, ProbeObservation,
    UpdateDecision, decide_update,
};
use uuid::Uuid;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS ddns_tasks (
    id VARCHAR(36) PRIMARY KEY,
    owner VARCHAR(40) NOT NULL,
    client_id VARCHAR(36) NOT NULL,
    config TEXT NOT NULL,
    state TEXT NOT NULL,
    enabled BIGINT NOT NULL DEFAULT 1,
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at BIGINT NOT NULL,
    FOREIGN KEY(owner) REFERENCES accounts(username) ON DELETE CASCADE,
    FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE CASCADE
);
"#;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DdnsTaskRow {
    pub task: DdnsTask,
    pub state: DdnsTaskState,
    pub updated_at: i64,
}

struct StoredDdnsTask {
    id: String,
    config: String,
    state: String,
    updated_at: i64,
}

macro_rules! rows {
    ($ty:ty) => {
        impl<'r> FromRow<'r, $ty> for StoredDdnsTask {
            fn from_row(row: &'r $ty) -> sqlx::Result<Self> {
                Ok(Self {
                    id: row.try_get("id")?,
                    config: row.try_get("config")?,
                    state: row.try_get("state")?,
                    updated_at: row.try_get("updated_at")?,
                })
            }
        }
    };
}

rows!(SqliteRow);
rows!(PgRow);
rows!(MySqlRow);

impl StoredDdnsTask {
    fn decode(self) -> Result<DdnsTaskRow> {
        let task: DdnsTask = serde_json::from_str(&self.config)?;
        ensure!(task.id == Uuid::parse_str(&self.id)?, "DDNS 任务标识不一致");
        let state = serde_json::from_str(&self.state)?;
        Ok(DdnsTaskRow {
            task,
            state,
            updated_at: self.updated_at,
        })
    }
}

impl crate::Database {
    /// 读取某个设备当前启用的 DDNS 探测任务，供控制连接生成租约配置。
    pub async fn ddns_tasks_for_client(
        &self,
        owner: &str,
        client_id: Uuid,
    ) -> Result<Vec<DdnsTaskRow>> {
        Ok(self
            .ddns_tasks(owner)
            .await?
            .into_iter()
            .filter(|row| row.task.client_id == client_id && row.task.enabled)
            .collect())
    }

    pub async fn ddns_tasks(&self, owner: &str) -> Result<Vec<DdnsTaskRow>> {
        let sql = self.sql("SELECT id,config,state,updated_at FROM ddns_tasks WHERE owner=? ORDER BY updated_at DESC");
        let rows: Vec<StoredDdnsTask> = crate::repository::native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .fetch_all(pool)
                .await?
        });
        rows.into_iter().map(StoredDdnsTask::decode).collect()
    }

    /// 后台调度器读取所有账号的任务，返回内容仍只包含任务配置和运行态。
    pub async fn ddns_tasks_all(&self) -> Result<Vec<DdnsTaskRow>> {
        let sql =
            self.sql("SELECT id,config,state,updated_at FROM ddns_tasks ORDER BY updated_at DESC");
        let rows: Vec<StoredDdnsTask> = crate::repository::native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .fetch_all(pool)
                .await?
        });
        rows.into_iter().map(StoredDdnsTask::decode).collect()
    }

    pub async fn ddns_task(&self, owner: &str, id: Uuid) -> Result<Option<DdnsTaskRow>> {
        let sql =
            self.sql("SELECT id,config,state,updated_at FROM ddns_tasks WHERE owner=? AND id=?");
        let row: Option<StoredDdnsTask> = crate::repository::native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(id.to_string())
                .fetch_optional(pool)
                .await?
        });
        row.map(StoredDdnsTask::decode).transpose()
    }

    /// 由控制连接提交客户端观测，并在同一写入流程更新确认状态。
    pub async fn observe_ddns(
        &self,
        owner: &str,
        observation: &ProbeObservation,
        now: i64,
    ) -> Result<UpdateDecision> {
        let row = self
            .ddns_task(owner, observation.task_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("DDNS 任务不存在"))?;
        let decision = decide_update(&row.task, &row.state, observation, now)?;
        let mut next = row.state;
        // 只允许序列号单调前进。重复或延迟到达的旧观测不能把状态回退，
        // 否则同一帧重放后，后续旧序列仍会被当成新观测处理。
        if observation.sequence > next.last_sequence {
            next.last_sequence = observation.sequence;
        }
        next.last_observed = Some(observation.observed.clone());
        match &decision {
            UpdateDecision::WaitForConfirmation { .. } => {
                next.state = DdnsState::WaitingConfirmation;
                next.pending_samples.push(observation.observed.clone());
                next.pending_samples.truncate(10);
            }
            UpdateDecision::Conflict { .. } => {
                next.state = DdnsState::Conflict;
                next.failure_code = Some("remote_record_conflict".into());
            }
            UpdateDecision::Update { address } => {
                next.state = DdnsState::Updating;
                next.last_confirmed = Some(address.clone());
                next.pending_samples.clear();
            }
            UpdateDecision::IgnoreDuplicate | UpdateDecision::IgnoreUnchanged => {}
        }
        self.update_ddns_state(owner, observation.task_id, &next, now)
            .await?;
        Ok(decision)
    }

    /// 保存客户端直接更新 DNS 的结果，并校验任务归属和地址族。
    pub async fn record_ddns_client_result(
        &self,
        owner: &str,
        client_id: Uuid,
        task_id: Uuid,
        address: ObservedAddress,
        record_id: Option<String>,
        success: bool,
        now: i64,
    ) -> Result<()> {
        let row = self
            .ddns_task(owner, task_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("DDNS 任务不存在"))?;
        ensure!(row.task.client_id == client_id, "DDNS 客户端归属不匹配");
        ensure!(
            row.task.mode != DdnsMode::ServerManaged,
            "服务端托管任务禁止客户端写入"
        );
        ensure!(address.family == row.task.record_type, "DDNS 地址族不匹配");
        let mut next = row.state;
        next.last_observed = Some(address.clone());
        if success {
            next.state = DdnsState::Healthy;
            next.last_confirmed = Some(address.clone());
            next.pending_samples.clear();
            next.server_record = Some(address.address);
            next.last_written = Some(address.address);
            next.last_provider_record_id = record_id;
            next.last_success_at = Some(now);
            next.next_attempt_at = None;
            next.failure_code = None;
        } else {
            next.state = DdnsState::Backoff;
            next.failure_code = Some("client_update_failed".into());
            next.next_attempt_at = Some(now.saturating_add(30));
        }
        self.update_ddns_state(owner, task_id, &next, now).await?;
        Ok(())
    }

    pub async fn save_ddns_task(
        &self,
        owner: &str,
        task: &DdnsTask,
        state: &DdnsTaskState,
        updated_at: i64,
    ) -> Result<()> {
        task.validate()?;
        ensure!(task.owner == owner, "DDNS 任务归属不一致");
        let config = serde_json::to_string(task)?;
        let state = serde_json::to_string(state)?;
        let sql = self.sql("INSERT INTO ddns_tasks(id,owner,client_id,config,state,enabled,revision,updated_at) VALUES(?,?,?,?,?,?,?,?)");
        crate::repository::native_write!(self, Lane::Management, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(task.id.to_string())
                .bind(owner)
                .bind(task.client_id.to_string())
                .bind(config)
                .bind(state)
                .bind(i64::from(task.enabled))
                .bind(task.revision)
                .bind(updated_at)
                .execute(connection)
                .await?;
            Ok(())
        })
    }

    pub async fn update_ddns_state(
        &self,
        owner: &str,
        id: Uuid,
        state: &DdnsTaskState,
        updated_at: i64,
    ) -> Result<bool> {
        let state = serde_json::to_string(state)?;
        let sql = self.sql("UPDATE ddns_tasks SET state=?,updated_at=? WHERE owner=? AND id=?");
        crate::repository::native_write!(self, Lane::Traffic, connection, {
            let result = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(state)
                .bind(updated_at)
                .bind(owner)
                .bind(id.to_string())
                .execute(connection)
                .await?;
            Ok(result.rows_affected() == 1)
        })
    }

    pub async fn delete_ddns_task(&self, owner: &str, id: Uuid) -> Result<bool> {
        let sql = self.sql("DELETE FROM ddns_tasks WHERE owner=? AND id=?");
        crate::repository::native_write!(self, Lane::Management, connection, {
            let result = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(id.to_string())
                .execute(connection)
                .await?;
            Ok(result.rows_affected() == 1)
        })
    }
}
