//! 共享安全材料按资源串行轮换，批次与外部阶段可在重启后继续

use crate::{
    Database,
    repository::{NativeTransaction, native_read, native_transaction, native_write},
    write_queue::Lane,
};
use anyhow::Result;
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

pub const MANAGED_CA_RELOAD_REQUIRED: &str = "managed_ca_reload_required";

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS material_rotations (
    id VARCHAR(36) PRIMARY KEY, resource VARCHAR(24) NOT NULL, action VARCHAR(16) NOT NULL,
    actor VARCHAR(40) NOT NULL, request_key VARCHAR(80) NOT NULL, source VARCHAR(12) NOT NULL,
    expected_generation VARCHAR(64) NOT NULL, target_generation VARCHAR(64),
    status VARCHAR(24) NOT NULL, revision BIGINT NOT NULL, updated_at BIGINT NOT NULL,
    cursor_id VARCHAR(64), scanned BIGINT NOT NULL, changed BIGINT NOT NULL,
    result_code VARCHAR(64), UNIQUE(resource,actor,request_key)
);
"#;

pub(crate) const REQUEST_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS material_rotation_requests (
    resource VARCHAR(24) NOT NULL, actor VARCHAR(40) NOT NULL,
    request_key VARCHAR(80) NOT NULL, operation_id VARCHAR(36) NOT NULL,
    PRIMARY KEY(resource,actor,request_key),
    FOREIGN KEY(operation_id) REFERENCES material_rotations(id) ON DELETE CASCADE
);
"#;

#[derive(Serialize)]
pub struct Operation {
    pub id: String,
    pub resource: String,
    pub action: String,
    pub actor: String,
    pub source: String,
    pub expected_generation: String,
    pub target_generation: Option<String>,
    pub status: String,
    pub revision: i64,
    pub updated_at: i64,
    pub cursor_id: Option<String>,
    pub scanned: i64,
    pub changed: i64,
    pub result_code: Option<String>,
}

pub struct Request<'a> {
    pub resource: &'static str,
    pub action: &'static str,
    pub actor: &'a str,
    pub request_key: &'a str,
    pub source: &'static str,
    pub expected_generation: &'a str,
}

pub struct Progress<'a> {
    pub status: &'static str,
    pub target: Option<&'a str>,
    pub cursor: Option<&'a str>,
    pub scanned: i64,
    pub changed: i64,
    pub code: Option<&'static str>,
}

impl Progress<'_> {
    pub fn state(status: &'static str, code: Option<&'static str>) -> Self {
        Self {
            status,
            target: None,
            cursor: None,
            scanned: 0,
            changed: 0,
            code,
        }
    }
}

impl Database {
    /// 同一事务提交指针和操作状态，失败时目录只是尚未选中的候选
    pub async fn publish_managed_rotation(
        &self,
        operation: &Operation,
        installation: &str,
        nonce: &str,
        current_digest: &str,
        candidate_digest: &str,
        reopen: bool,
    ) -> Result<bool> {
        let mut tx = self.lock_native_notifications().await?;
        let selected = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE managed_bootstrap SET material_digest=? WHERE id=1 AND installation_id=? \
             AND database_nonce=? AND material_digest=?",
            )))
            .bind(candidate_digest)
            .bind(installation)
            .bind(nonce)
            .bind(current_digest)
            .execute(connection)
            .await?
            .rows_affected()
        });
        if selected != 1 {
            return Ok(false);
        }
        let recorded = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
            "UPDATE material_rotations SET status='waiting_external',target_generation=?,cursor_id=NULL, \
             result_code=?,revision=revision+1,updated_at=? \
             WHERE id=? AND revision=? AND status IN ('queued','preparing','verifying')",
        )))
        .bind(candidate_digest)
        .bind(if reopen { MANAGED_CA_RELOAD_REQUIRED } else { "managed_restart_required" })
        .bind(tunnel_pki::now()).bind(&operation.id).bind(operation.revision)
        .execute(connection).await?.rows_affected()
        });
        if recorded != 1 {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// 同一个幂等键不能提交不同的目标，同资源活跃操作拥有唯一执行权
    pub async fn queue_material_rotation(
        &self,
        request: Request<'_>,
        active_generation: &str,
    ) -> Result<Option<String>> {
        let mut tx = self.lock_native_notifications().await?;
        if let Some(existing) = self
            .material_operation_by_request(&mut tx, &request)
            .await?
        {
            let id = (existing.action == request.action
                && existing.expected_generation == request.expected_generation)
                .then_some(existing.id);
            tx.commit().await?;
            return Ok(id);
        }
        if request.expected_generation != active_generation {
            return Ok(None);
        }
        let active: Option<Operation> = native_transaction!(&mut tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT * FROM material_rotations WHERE resource=? AND status IN \
             ('queued','preparing','verifying','waiting_external') ORDER BY updated_at,id LIMIT 1",
            )))
            .bind(request.resource)
            .fetch_optional(connection)
            .await?
        });
        if let Some(existing) = active {
            if existing.action != request.action
                || existing.expected_generation != request.expected_generation
            {
                return Ok(None);
            }
            self.bind_material_request(&mut tx, &request, &existing.id)
                .await?;
            tx.commit().await?;
            return Ok(Some(existing.id));
        }
        let id = Uuid::new_v4().to_string();
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
            "INSERT INTO material_rotations \
             (id,resource,action,actor,request_key,source,expected_generation,status,revision,updated_at,scanned,changed) \
             VALUES(?,?,?,?,?,?,?,'queued',1,?,0,0)",
        )))
        .bind(&id).bind(request.resource).bind(request.action).bind(request.actor)
        .bind(request.request_key).bind(request.source).bind(request.expected_generation)
        .bind(tunnel_pki::now()).execute(connection).await?;
        });
        self.bind_material_request(&mut tx, &request, &id).await?;
        tx.commit().await?;
        Ok(Some(id))
    }

    async fn material_operation_by_request(
        &self,
        tx: &mut NativeTransaction,
        request: &Request<'_>,
    ) -> Result<Option<Operation>> {
        let operation = native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT o.* FROM material_rotation_requests r JOIN material_rotations o \
             ON o.id=r.operation_id WHERE r.resource=? AND r.actor=? AND r.request_key=?",
            )))
            .bind(request.resource)
            .bind(request.actor)
            .bind(request.request_key)
            .fetch_optional(connection)
            .await?
        });
        if operation.is_some() {
            return Ok(operation);
        }
        // 升级前的原始请求键仍绑定历史操作，兼容恢复的旧记录。
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT * FROM material_rotations WHERE resource=? AND actor=? AND request_key=?",
            )))
            .bind(request.resource)
            .bind(request.actor)
            .bind(request.request_key)
            .fetch_optional(connection)
            .await?
        }))
    }

    async fn bind_material_request(
        &self,
        tx: &mut NativeTransaction,
        request: &Request<'_>,
        id: &str,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO material_rotation_requests(resource,actor,request_key,operation_id) \
             VALUES(?,?,?,?)",
            )))
            .bind(request.resource)
            .bind(request.actor)
            .bind(request.request_key)
            .bind(id)
            .execute(connection)
            .await?;
        });
        Ok(())
    }

    pub async fn material_rotations(&self) -> Result<Vec<Operation>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(
                "SELECT * FROM material_rotations ORDER BY updated_at DESC,id DESC LIMIT 32",
            )
            .fetch_all(pool)
            .await?
        }))
    }

    pub async fn material_rotation(&self, id: &str) -> Result<Option<Operation>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(
                self.sql("SELECT * FROM material_rotations WHERE id=?"),
            ))
            .bind(id)
            .fetch_optional(pool)
            .await?
        }))
    }

    /// 用同一版本条件协调后台开始准备和管理员取消，避免取消后发布候选。
    pub async fn transition_queued_material(
        &self,
        operation: &Operation,
        next: &str,
    ) -> Result<bool> {
        let changed = native_write!(self, Lane::Management, connection, {
            Ok(sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE material_rotations SET status=?,revision=revision+1,updated_at=? \
             WHERE id=? AND revision=? AND status='queued'",
            )))
            .bind(next)
            .bind(tunnel_pki::now())
            .bind(&operation.id)
            .bind(operation.revision)
            .execute(connection)
            .await?
            .rows_affected())
        })?;
        Ok(changed == 1)
    }

    pub async fn current_material_rotation(&self, resource: &str) -> Result<Option<Operation>> {
        let operation: Option<Operation> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT * FROM material_rotations WHERE resource=? AND status IN \
             ('queued','preparing','verifying','waiting_external') ORDER BY updated_at,id LIMIT 1",
            )))
            .bind(resource)
            .fetch_optional(pool)
            .await?
        });
        let Some(mut operation) = operation else {
            return Ok(None);
        };
        if operation.status == "queued" {
            if !self
                .transition_queued_material(&operation, "preparing")
                .await?
            {
                return Ok(None);
            }
            operation.status = "preparing".to_owned();
            operation.revision += 1;
        }
        Ok(Some(operation))
    }

    /// 撤旧检查覆盖仍有效的活动证书与可用于持钥确认的证书，包括离线设备
    pub async fn active_certificate_chains(&self, after: &str) -> Result<Vec<(String, String)>> {
        let statement = self.sql(
            "SELECT c.fingerprint,c.chain FROM certificates c LEFT JOIN device_identities i ON i.device=c.device \
             WHERE c.fingerprint>? AND c.expires>? AND (i.fingerprint=c.fingerprint \
             OR EXISTS(SELECT 1 FROM device_rotation_operations o WHERE o.device=c.device \
             AND o.candidate_fingerprint=c.fingerprint AND o.expected_generation=COALESCE(i.generation,0) \
             AND o.status IN ('verifying','needs_attention') AND (o.source<>'device_key' OR o.deadline>?))) \
             AND NOT EXISTS (SELECT 1 FROM device_revocations r WHERE r.device=c.device) \
             ORDER BY c.fingerprint LIMIT 64",
        );
        let now = tunnel_pki::now();
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(after)
                .bind(now)
                .bind(now)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    Ok((
                        row.try_get_unchecked("fingerprint")?,
                        row.try_get_unchecked("chain")?,
                    ))
                })
                .collect::<sqlx::Result<_>>()?
        }))
    }

    /// 过期视图无法覆盖新的执行阶段
    pub async fn record_material_progress(
        &self,
        operation: &Operation,
        progress: Progress<'_>,
    ) -> Result<bool> {
        let changed = native_write!(self, Lane::Management, connection, {
            Ok(sqlx::query(sqlx::AssertSqlSafe(self.sql(
            "UPDATE material_rotations SET status=?,target_generation=COALESCE(?,target_generation), \
             cursor_id=?,scanned=scanned+?,changed=changed+?,result_code=?,revision=revision+1,updated_at=? \
             WHERE id=? AND revision=?",
        )))
        .bind(progress.status).bind(progress.target).bind(progress.cursor)
        .bind(progress.scanned).bind(progress.changed).bind(progress.code)
        .bind(tunnel_pki::now()).bind(&operation.id).bind(operation.revision)
        .execute(connection).await?.rows_affected())
        })?;
        Ok(changed == 1)
    }
}
