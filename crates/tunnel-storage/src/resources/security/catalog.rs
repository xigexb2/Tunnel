//! 负责安全组维护、停用确认及事务内审计。

use super::{MAX_SECURITY_GROUPS, SecurityGroup, SecurityGroupInput, validate_and_encode};
use crate::{
    Database,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::Row;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const SELECT_GROUP: &str = "SELECT id,name,description,enabled,global_enabled,global_order,global_forced,default_action,rules
    FROM ingress_security_groups WHERE id=?";
const SELECT_PATHS: &str = "SELECT path FROM ingress_security_bindings
    WHERE group_id=? ORDER BY owner,path";
const LOCK_OWNER: &str = "UPDATE accounts SET must_change=must_change WHERE username=?";

/// 安全组变更所涉及的绑定范围及相关配置回执
#[derive(Serialize)]
pub struct SecurityGroupImpact {
    pub paths: Vec<String>,
    pub clients: Vec<String>,
    pub endpoints: Vec<String>,
    /// 安全组配置和有序绑定路径共同生成确认版本。
    pub revision: String,
}

/// 安全组写入结果及影响信息，供运行层更新对应入口
pub enum SecurityChange<T = Vec<String>> {
    Missing,
    Conflict(SecurityGroupImpact),
    Applied(T),
}

pub(super) fn impact(
    group: &SecurityGroup,
    paths: Vec<String>,
    clients: Vec<String>,
    endpoints: Vec<String>,
) -> Result<SecurityGroupImpact> {
    let state = serde_json::to_vec(&(group, &paths, &clients, &endpoints))?;
    Ok(SecurityGroupImpact {
        paths,
        clients,
        endpoints,
        revision: tunnel_pki::fingerprint(&state),
    })
}

impl Database {
    /// 读取系统可见的安全组。安全组属于系统目录，所有账号共享查看和绑定能力。
    pub async fn security_groups(&self, _owner: &str) -> Result<Vec<SecurityGroup>> {
        let statement = self.sql(
            "SELECT id,name,description,enabled,global_enabled,global_order,global_forced,default_action,rules
             FROM ingress_security_groups ORDER BY name,id LIMIT 256",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .fetch_all(pool)
                .await?
        }))
    }

    /// 按安全组编号读取系统目录中的记录
    pub async fn security_group(&self, _owner: &str, id: &str) -> Result<Option<SecurityGroup>> {
        let statement = self.sql(SELECT_GROUP);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(id)
                .fetch_optional(pool)
                .await?
        }))
    }

    pub(super) async fn read_security_group(
        &self,
        tx: &mut NativeTransaction,
        _owner: &str,
        id: &str,
    ) -> Result<Option<SecurityGroup>> {
        let statement = self.sql(SELECT_GROUP);
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(id)
                .fetch_optional(connection)
                .await?
        }))
    }

    /// 读取安全组及它影响的入口，供提交前确认
    pub async fn security_group_impact(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<Option<SecurityGroupImpact>> {
        let Some(group) = self.security_group(owner, id).await? else {
            return Ok(None);
        };
        let statement = self.sql(SELECT_PATHS);
        let paths = native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(id)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("path"))
                .collect::<sqlx::Result<_>>()?
        });
        let clients = native_read!(self, pool, {
            let statement = self.sql("SELECT client_id FROM ingress_security_client_bindings WHERE group_id=? ORDER BY owner,client_id");
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(id)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("client_id"))
                .collect::<sqlx::Result<Vec<String>>>()?
        });
        let endpoints = native_read!(self, pool, {
            let statement = self.sql("SELECT endpoint_id FROM ingress_security_endpoint_bindings WHERE group_id=? ORDER BY owner,endpoint_id");
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(id)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("endpoint_id"))
                .collect::<sqlx::Result<Vec<String>>>()?
        });
        Ok(Some(impact(&group, paths, clients, endpoints)?))
    }

    pub(super) async fn security_group_paths(
        &self,
        tx: &mut NativeTransaction,
        _owner: &str,
        id: &str,
    ) -> Result<Vec<String>> {
        let statement = self.sql(SELECT_PATHS);
        Ok(native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(id)
                .fetch_all(connection)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("path"))
                .collect::<sqlx::Result<_>>()?
        }))
    }

    pub(super) async fn security_group_clients(
        &self,
        tx: &mut NativeTransaction,
        _owner: &str,
        id: &str,
    ) -> Result<Vec<String>> {
        let statement = self.sql("SELECT client_id FROM ingress_security_client_bindings WHERE group_id=? ORDER BY owner,client_id");
        Ok(native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(id)
                .fetch_all(connection)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("client_id"))
                .collect::<sqlx::Result<_>>()?
        }))
    }

    pub(super) async fn security_group_endpoints(
        &self,
        tx: &mut NativeTransaction,
        _owner: &str,
        id: &str,
    ) -> Result<Vec<String>> {
        let statement = self.sql("SELECT endpoint_id FROM ingress_security_endpoint_bindings WHERE group_id=? ORDER BY owner,endpoint_id");
        Ok(native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(id)
                .fetch_all(connection)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("endpoint_id"))
                .collect::<sqlx::Result<_>>()?
        }))
    }

    /// 返回客户端绑定影响的业务路径，供停用或编辑后立即撤销现有监听。
    pub(super) async fn security_group_client_paths(
        &self,
        tx: &mut NativeTransaction,
        _owner: &str,
        id: &str,
    ) -> Result<Vec<String>> {
        let statement = self.sql("SELECT path FROM native_routes WHERE provider IN (SELECT client_id FROM ingress_security_client_bindings WHERE group_id=?) UNION SELECT path FROM account_routes WHERE provider IN (SELECT client_id FROM ingress_security_client_bindings WHERE group_id=?) ORDER BY path");
        Ok(native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(id)
                .bind(id)
                .fetch_all(connection)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("path"))
                .collect::<sqlx::Result<_>>()?
        }))
    }

    /// 校验规则和默认动作后创建账号所属安全组
    pub async fn create_security_group(
        &self,
        owner: &str,
        mut config: SecurityGroupInput,
    ) -> Result<SecurityGroup> {
        let rules = validate_and_encode(&config)?;
        config.name = config.name.trim().to_owned();
        let mut tx = self.begin_native_security_write(owner).await?;
        let statement = self.native_count_sql("FROM ingress_security_groups");
        let count: i64 = native_transaction!(&mut tx, connection, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(&*statement))
                .fetch_one(connection)
                .await?
        });
        ensure!(count < MAX_SECURITY_GROUPS, "安全组数量已达上限");
        let id = Uuid::new_v4().to_string();
        let statement = self.sql(
            "INSERT INTO ingress_security_groups(owner,id,name,description,enabled,global_enabled,global_order,global_forced,default_action,rules)
             VALUES(?,?,?,?,?,?,?,?,?,?)",
        );
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(&id)
                .bind(&config.name)
                .bind(&config.description)
                .bind(i64::from(config.enabled))
                .bind(i64::from(config.global_enabled))
                .bind(config.global_order)
                .bind(i64::from(config.global_forced))
                .bind(config.default_action.name())
                .bind(rules)
                .execute(connection)
                .await?;
        });
        self.audit_security(&mut tx, owner, &id, "security_group_add", "")
            .await?;
        tx.commit().await?;
        Ok(SecurityGroup { id, config })
    }

    /// 修改规则并返回需要同步运行态的绑定范围
    pub async fn update_security_group(
        &self,
        owner: &str,
        id: &str,
        config: &SecurityGroupInput,
        expected_revision: Option<&str>,
        previous_enabled: Option<bool>,
    ) -> Result<SecurityChange> {
        let rules = validate_and_encode(config)?;
        let mut tx = self.begin_native_security_write(owner).await?;
        let Some(group) = self.read_security_group(&mut tx, owner, id).await? else {
            return Ok(SecurityChange::Missing);
        };
        let paths = self.security_group_paths(&mut tx, owner, id).await?;
        let clients = self.security_group_clients(&mut tx, owner, id).await?;
        let endpoints = self.security_group_endpoints(&mut tx, owner, id).await?;
        let mut refresh_paths = paths.clone();
        refresh_paths.extend(self.security_group_client_paths(&mut tx, owner, id).await?);
        // 全局安全组优先级覆盖所有映射。切换或编辑全局策略时必须刷新全部运行监听，
        // 否则已建立的监听会继续沿用旧的局部策略直到下一次配置变更。
        if group.config.global_enabled || config.global_enabled {
            refresh_paths.extend(self.all_mapping_paths(&mut tx, owner).await?);
        }
        refresh_paths.sort_unstable();
        refresh_paths.dedup();
        let stale = previous_enabled.is_some_and(|enabled| enabled != group.config.enabled);
        let revision = group.revision()?;
        if stale || expected_revision != Some(revision.as_str()) {
            return Ok(SecurityChange::Conflict(impact(
                &group, paths, clients, endpoints,
            )?));
        }
        let statement = self.sql(
            "UPDATE ingress_security_groups SET name=?,description=?,enabled=?,global_enabled=?,global_order=?,global_forced=?,default_action=?,rules=?
             WHERE id=?",
        );
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(config.name.trim())
                .bind(&config.description)
                .bind(i64::from(config.enabled))
                .bind(i64::from(config.global_enabled))
                .bind(config.global_order)
                .bind(i64::from(config.global_forced))
                .bind(config.default_action.name())
                .bind(rules)
                .bind(id)
                .execute(connection)
                .await?;
        });
        let reason = if config.enabled {
            "enabled"
        } else {
            "disabled"
        };
        self.audit_security(&mut tx, owner, id, "security_group_edit", reason)
            .await?;
        tx.commit().await?;
        Ok(SecurityChange::Applied(refresh_paths))
    }

    /// 停用该账号的安全组并返回受影响入口
    pub async fn disable_security_group(
        &self,
        owner: &str,
        id: &str,
        revision: &str,
    ) -> Result<SecurityChange> {
        let mut tx = self.begin_native_security_write(owner).await?;
        let Some(group) = self.read_security_group(&mut tx, owner, id).await? else {
            return Ok(SecurityChange::Missing);
        };
        let paths = self.security_group_paths(&mut tx, owner, id).await?;
        let clients = self.security_group_clients(&mut tx, owner, id).await?;
        let endpoints = self.security_group_endpoints(&mut tx, owner, id).await?;
        let mut refresh_paths = paths.clone();
        refresh_paths.extend(self.security_group_client_paths(&mut tx, owner, id).await?);
        if group.config.global_enabled {
            refresh_paths.extend(self.all_mapping_paths(&mut tx, owner).await?);
        }
        refresh_paths.sort_unstable();
        refresh_paths.dedup();
        let current = impact(&group, paths, clients, endpoints)?;
        if current.revision != revision {
            return Ok(SecurityChange::Conflict(current));
        }
        if group.config.enabled {
            let statement = self.sql("UPDATE ingress_security_groups SET enabled=0 WHERE id=?");
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*statement))
                    .bind(id)
                    .execute(connection)
                    .await?;
            });
            let reason = format!("bindings={}", current.paths.len());
            self.audit_security(&mut tx, owner, id, "security_group_stop", &reason)
                .await?;
        }
        tx.commit().await?;
        Ok(SecurityChange::Applied(refresh_paths))
    }

    /// 按当前版本启用安全组并返回需要立即刷新运行态的入口。
    /// 版本同时覆盖规则、启用状态和绑定集合，避免旧页面覆盖并发修改。
    pub async fn enable_security_group(
        &self,
        owner: &str,
        id: &str,
        revision: &str,
    ) -> Result<SecurityChange> {
        let mut tx = self.begin_native_security_write(owner).await?;
        let Some(group) = self.read_security_group(&mut tx, owner, id).await? else {
            return Ok(SecurityChange::Missing);
        };
        let paths = self.security_group_paths(&mut tx, owner, id).await?;
        let clients = self.security_group_clients(&mut tx, owner, id).await?;
        let endpoints = self.security_group_endpoints(&mut tx, owner, id).await?;
        let mut refresh_paths = paths.clone();
        refresh_paths.extend(self.security_group_client_paths(&mut tx, owner, id).await?);
        if group.config.global_enabled {
            refresh_paths.extend(self.all_mapping_paths(&mut tx, owner).await?);
        }
        refresh_paths.sort_unstable();
        refresh_paths.dedup();
        let current = impact(&group, paths, clients, endpoints)?;
        if current.revision != revision {
            return Ok(SecurityChange::Conflict(current));
        }
        if !group.config.enabled {
            let statement = self.sql("UPDATE ingress_security_groups SET enabled=1 WHERE id=?");
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*statement))
                    .bind(id)
                    .execute(connection)
                    .await?;
            });
            self.audit_security(&mut tx, owner, id, "security_group_start", "enabled")
                .await?;
        }
        tx.commit().await?;
        Ok(SecurityChange::Applied(refresh_paths))
    }

    /// 删除账号对应的安全组，按绑定约束决定是否允许
    pub async fn delete_security_group(&self, owner: &str, id: &str) -> Result<SecurityChange> {
        let mut tx = self.begin_native_security_write(owner).await?;
        let Some(group) = self.read_security_group(&mut tx, owner, id).await? else {
            return Ok(SecurityChange::Missing);
        };
        let paths = self.security_group_paths(&mut tx, owner, id).await?;
        let clients = self.security_group_clients(&mut tx, owner, id).await?;
        let endpoints = self.security_group_endpoints(&mut tx, owner, id).await?;
        if !paths.is_empty() || !clients.is_empty() || !endpoints.is_empty() {
            return Ok(SecurityChange::Conflict(impact(
                &group, paths, clients, endpoints,
            )?));
        }
        let statement = self.sql("DELETE FROM ingress_security_groups WHERE id=?");
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(id)
                .execute(connection)
                .await?;
        });
        self.audit_security(&mut tx, owner, id, "security_group_del", "")
            .await?;
        tx.commit().await?;
        Ok(SecurityChange::Applied(paths))
    }

    /// 同一账号的安全组编辑、绑定变更和入口删除都先锁定账号。
    pub(crate) async fn begin_native_security_write(
        &self,
        owner: &str,
    ) -> Result<NativeTransaction> {
        let mut tx = self.begin_native_write().await?;
        let statement = self.sql(LOCK_OWNER);
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .execute(connection)
                .await?;
        });
        Ok(tx)
    }

    /// 返回账号下所有原生和账号映射路径，用于全局策略切换后的运行时刷新。
    async fn all_mapping_paths(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
    ) -> Result<Vec<String>> {
        let statement = self.sql(
            "SELECT path FROM native_routes WHERE owner=?
             UNION SELECT path FROM account_routes WHERE owner=? ORDER BY path",
        );
        Ok(native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(owner)
                .fetch_all(connection)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("path"))
                .collect::<sqlx::Result<_>>()?
        }))
    }

    pub(super) async fn audit_security(
        &self,
        tx: &mut NativeTransaction,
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
        let statement = self.sql(
            "INSERT INTO operation_audit(happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version)
             VALUES(?,?,'operation',?,?,'',?,?,'','')",
        );
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(now_ms)
                .bind(Uuid::new_v4().to_string())
                .bind(owner)
                .bind(subject)
                .bind(action)
                .bind(reason)
                .execute(connection)
                .await?;
        });
        Ok(())
    }
}
