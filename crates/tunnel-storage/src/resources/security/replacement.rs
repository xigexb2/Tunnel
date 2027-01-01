//! 在同一事务内将源安全组的全部绑定切换到目标组。

use super::{AccessPolicy, SecurityChange, catalog::impact};
use crate::{Database, repository::native_transaction};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use uuid::Uuid;

impl Database {
    /// 在同一事务替换指定安全组的绑定集合并生成相应变更记录
    pub async fn replace_security_bindings(
        &self,
        owner: &str,
        source_id: &str,
        source_revision: &str,
        target_id: &str,
        target_revision: &str,
    ) -> Result<SecurityChange<(Vec<String>, AccessPolicy)>> {
        ensure!(source_id != target_id, "源安全组与目标安全组相同");
        // 组编辑、停用、单条换绑与入口删除共享账号行锁。
        let mut tx = self.begin_native_security_write(owner).await?;
        let Some(source) = self.read_security_group(&mut tx, owner, source_id).await? else {
            return Ok(SecurityChange::Missing);
        };
        let paths = self.security_group_paths(&mut tx, owner, source_id).await?;
        let clients = self
            .security_group_clients(&mut tx, owner, source_id)
            .await?;
        let endpoints = self
            .security_group_endpoints(&mut tx, owner, source_id)
            .await?;
        let current = impact(&source, paths.clone(), clients, endpoints)?;
        let source_client_paths = self
            .security_group_client_paths(&mut tx, owner, source_id)
            .await?;
        if current.revision != source_revision
            || (current.paths.is_empty()
                && current.clients.is_empty()
                && current.endpoints.is_empty())
        {
            return Ok(SecurityChange::Conflict(current));
        }
        let Some(target) = self.read_security_group(&mut tx, owner, target_id).await? else {
            return Ok(SecurityChange::Missing);
        };
        if !target.config.enabled || target.revision()? != target_revision {
            return Ok(SecurityChange::Conflict(current));
        }
        // 共享目录的影响范围可能包含其他账号，或同一资源已经绑定目标组。
        // 两者均不能直接替换，避免越权、重复主键及部分换绑。
        let conflict = self.sql(
            "SELECT 1 FROM ingress_security_bindings s
             WHERE s.group_id=? AND (s.owner<>? OR EXISTS (
                 SELECT 1 FROM ingress_security_bindings t
                 WHERE t.owner=s.owner AND t.path=s.path AND t.group_id=?))
             UNION ALL SELECT 1 FROM ingress_security_client_bindings s
             WHERE s.group_id=? AND (s.owner<>? OR EXISTS (
                 SELECT 1 FROM ingress_security_client_bindings t
                 WHERE t.owner=s.owner AND t.client_id=s.client_id AND t.group_id=?))
             UNION ALL SELECT 1 FROM ingress_security_endpoint_bindings s
             WHERE s.group_id=? AND (s.owner<>? OR EXISTS (
                 SELECT 1 FROM ingress_security_endpoint_bindings t
                 WHERE t.owner=s.owner AND t.endpoint_id=s.endpoint_id AND t.group_id=?))
             LIMIT 1",
        );
        let blocked = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*conflict))
                .bind(source_id)
                .bind(owner)
                .bind(target_id)
                .bind(source_id)
                .bind(owner)
                .bind(target_id)
                .bind(source_id)
                .bind(owner)
                .bind(target_id)
                .fetch_optional(connection)
                .await?
                .is_some()
        });
        if blocked {
            return Ok(SecurityChange::Conflict(current));
        }
        let access = AccessPolicy::compile(&target.config)?;
        let statement = self
            .sql("UPDATE ingress_security_bindings SET group_id=? WHERE owner=? AND group_id=?");
        let changed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(target_id)
                .bind(owner)
                .bind(source_id)
                .execute(connection)
                .await?
                .rows_affected()
        });
        ensure!(
            changed == current.paths.len() as u64,
            "安全组换绑数量与已确认的入口数量不同"
        );
        let client_changed = native_transaction!(&mut tx, connection, {
            let statement = self.sql("UPDATE ingress_security_client_bindings SET group_id=? WHERE owner=? AND group_id=?");
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(target_id)
                .bind(owner)
                .bind(source_id)
                .execute(connection)
                .await?
                .rows_affected()
        });
        ensure!(
            client_changed == current.clients.len() as u64,
            "安全组换绑数量与已确认的客户端数量不同"
        );
        let endpoint_changed = native_transaction!(&mut tx, connection, {
            let statement = self.sql("UPDATE ingress_security_endpoint_bindings SET group_id=? WHERE owner=? AND group_id=?");
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(target_id)
                .bind(owner)
                .bind(source_id)
                .execute(connection)
                .await?
                .rows_affected()
        });
        ensure!(
            endpoint_changed == current.endpoints.len() as u64,
            "安全组换绑数量与已确认的 Endpoint 数量不同"
        );
        let mut refresh_paths = current.paths.clone();
        refresh_paths.extend(source_client_paths);
        refresh_paths.sort_unstable();
        refresh_paths.dedup();
        // 保留完整目标 UUID 和入口数，摘要在 64 位平台最多占用 48 字节。
        let target_code = URL_SAFE_NO_PAD.encode(Uuid::parse_str(target_id)?.as_bytes());
        let detail = format!(
            "to={target_code},n={}",
            current.paths.len() + current.clients.len() + current.endpoints.len()
        );
        self.audit_security(&mut tx, owner, source_id, "security_group_replace", &detail)
            .await?;
        tx.commit().await?;
        Ok(SecurityChange::Applied((refresh_paths, access)))
    }
}
