//! 负责安全组维护、停用确认及事务内审计。

use super::{MAX_SECURITY_GROUPS, SecurityGroup, SecurityGroupInput, validate_and_encode};
use crate::{Database, write_queue::WriteTransaction};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::{Any, Transaction};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Serialize)]
pub struct SecurityGroupImpact {
    pub paths: Vec<String>,
    /// 安全组配置和有序绑定路径共同生成确认版本。
    pub revision: String,
}

pub enum SecurityChange<T = Vec<String>> {
    Missing,
    Conflict(SecurityGroupImpact),
    Applied(T),
}

pub(super) fn impact(group: &SecurityGroup, paths: Vec<String>) -> Result<SecurityGroupImpact> {
    let state = serde_json::to_vec(&(group, &paths))?;
    Ok(SecurityGroupImpact {
        paths,
        revision: tunnel_pki::fingerprint(&state),
    })
}

impl Database {
    pub async fn security_groups(&self, owner: &str) -> Result<Vec<SecurityGroup>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT id,name,description,enabled,default_action,rules
             FROM ingress_security_groups WHERE owner=? ORDER BY name,id LIMIT 256",
        ))
        .bind(owner)
        .fetch_all(self.read_pool())
        .await?)
    }

    pub async fn security_group(&self, owner: &str, id: &str) -> Result<Option<SecurityGroup>> {
        self.read_security_group(self.read_pool(), owner, id).await
    }

    pub(super) async fn read_security_group<'a>(
        &self,
        executor: impl sqlx::Executor<'a, Database = Any>,
        owner: &str,
        id: &str,
    ) -> Result<Option<SecurityGroup>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT id,name,description,enabled,default_action,rules
             FROM ingress_security_groups WHERE owner=? AND id=?",
        ))
        .bind(owner)
        .bind(id)
        .fetch_optional(executor)
        .await?)
    }

    pub async fn security_group_impact(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<Option<SecurityGroupImpact>> {
        let Some(group) = self.security_group(owner, id).await? else {
            return Ok(None);
        };
        let paths = self
            .security_group_paths(self.read_pool(), owner, id)
            .await?;
        Ok(Some(impact(&group, paths)?))
    }

    pub(super) async fn security_group_paths<'a>(
        &self,
        executor: impl sqlx::Executor<'a, Database = Any>,
        owner: &str,
        id: &str,
    ) -> Result<Vec<String>> {
        Ok(sqlx::query_scalar(&self.sql(
            "SELECT path FROM ingress_security_bindings WHERE owner=? AND group_id=? ORDER BY path",
        ))
        .bind(owner)
        .bind(id)
        .fetch_all(executor)
        .await?)
    }

    pub async fn create_security_group(
        &self,
        owner: &str,
        mut config: SecurityGroupInput,
    ) -> Result<SecurityGroup> {
        let rules = validate_and_encode(&config)?;
        config.name = config.name.trim().to_owned();
        let mut tx = self.begin_security_write(owner).await?;
        let count: i64 = sqlx::query_scalar(
            &self.sql("SELECT COUNT(*) FROM ingress_security_groups WHERE owner=?"),
        )
        .bind(owner)
        .fetch_one(&mut **tx)
        .await?;
        ensure!(count < MAX_SECURITY_GROUPS, "安全组数量已达上限");
        let id = Uuid::new_v4().to_string();
        sqlx::query(&self.sql(
            "INSERT INTO ingress_security_groups(owner,id,name,description,enabled,default_action,rules)
             VALUES(?,?,?,?,?,?,?)",
        ))
        .bind(owner)
        .bind(&id)
        .bind(&config.name)
        .bind(&config.description)
        .bind(i64::from(config.enabled))
        .bind(config.default_action.name())
        .bind(rules)
        .execute(&mut **tx)
        .await?;
        self.audit_security(&mut tx, owner, &id, "security_group_add", "")
            .await?;
        tx.commit().await?;
        Ok(SecurityGroup { id, config })
    }

    pub async fn update_security_group(
        &self,
        owner: &str,
        id: &str,
        config: &SecurityGroupInput,
        expected_revision: Option<&str>,
        previous_enabled: Option<bool>,
    ) -> Result<SecurityChange> {
        let rules = validate_and_encode(config)?;
        let mut tx = self.begin_security_write(owner).await?;
        let Some(group) = self.read_security_group(&mut **tx, owner, id).await? else {
            return Ok(SecurityChange::Missing);
        };
        let paths = self.security_group_paths(&mut **tx, owner, id).await?;
        let stale = previous_enabled.is_some_and(|enabled| enabled != group.config.enabled);
        let revision = group.revision()?;
        if stale
            || expected_revision != Some(revision.as_str())
            || (!config.enabled && !paths.is_empty())
        {
            return Ok(SecurityChange::Conflict(impact(&group, paths)?));
        }
        sqlx::query(&self.sql(
            "UPDATE ingress_security_groups SET name=?,description=?,enabled=?,default_action=?,rules=?
             WHERE owner=? AND id=?",
        ))
        .bind(config.name.trim())
        .bind(&config.description)
        .bind(i64::from(config.enabled))
        .bind(config.default_action.name())
        .bind(rules)
        .bind(owner)
        .bind(id)
        .execute(&mut **tx)
        .await?;
        let reason = if config.enabled {
            "enabled"
        } else {
            "disabled"
        };
        self.audit_security(&mut tx, owner, id, "security_group_edit", reason)
            .await?;
        tx.commit().await?;
        Ok(SecurityChange::Applied(paths))
    }

    pub async fn disable_security_group(
        &self,
        owner: &str,
        id: &str,
        revision: &str,
    ) -> Result<SecurityChange> {
        let mut tx = self.begin_security_write(owner).await?;
        let Some(group) = self.read_security_group(&mut **tx, owner, id).await? else {
            return Ok(SecurityChange::Missing);
        };
        let paths = self.security_group_paths(&mut **tx, owner, id).await?;
        let current = impact(&group, paths)?;
        if current.revision != revision {
            return Ok(SecurityChange::Conflict(current));
        }
        if group.config.enabled {
            sqlx::query(
                &self.sql("UPDATE ingress_security_groups SET enabled=0 WHERE owner=? AND id=?"),
            )
            .bind(owner)
            .bind(id)
            .execute(&mut **tx)
            .await?;
            let reason = format!("bindings={}", current.paths.len());
            self.audit_security(&mut tx, owner, id, "security_group_stop", &reason)
                .await?;
        }
        tx.commit().await?;
        Ok(SecurityChange::Applied(current.paths))
    }

    pub async fn delete_security_group(&self, owner: &str, id: &str) -> Result<SecurityChange> {
        let mut tx = self.begin_security_write(owner).await?;
        let Some(group) = self.read_security_group(&mut **tx, owner, id).await? else {
            return Ok(SecurityChange::Missing);
        };
        let paths = self.security_group_paths(&mut **tx, owner, id).await?;
        if !paths.is_empty() {
            return Ok(SecurityChange::Conflict(impact(&group, paths)?));
        }
        sqlx::query(&self.sql("DELETE FROM ingress_security_groups WHERE owner=? AND id=?"))
            .bind(owner)
            .bind(id)
            .execute(&mut **tx)
            .await?;
        self.audit_security(&mut tx, owner, id, "security_group_del", "")
            .await?;
        tx.commit().await?;
        Ok(SecurityChange::Applied(paths))
    }

    /// 通用写语句在三种数据库中都能串行化同一账号的组与绑定变更。
    pub(crate) async fn begin_security_write(&self, owner: &str) -> Result<WriteTransaction> {
        let mut tx = self.begin_write().await?;
        sqlx::query(&self.sql("UPDATE accounts SET must_change=must_change WHERE username=?"))
            .bind(owner)
            .execute(&mut **tx)
            .await?;
        Ok(tx)
    }

    pub(super) async fn audit_security(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        subject: &str,
        action: &str,
        reason: &str,
    ) -> Result<()> {
        let subject: String = subject.chars().take(96).collect();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(i64::MAX as u128) as i64;
        sqlx::query(&self.sql(
            "INSERT INTO operation_audit(happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version)
             VALUES(?,?,'operation',?,?,'',?,?,'','')",
        ))
        .bind(now_ms)
        .bind(Uuid::new_v4().to_string())
        .bind(owner)
        .bind(subject)
        .bind(action)
        .bind(reason)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}
