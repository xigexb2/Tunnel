//! 以穿透映射和客户端为授权边界，持久化监听配置与生效回执。

use crate::{
    Database, Mapping,
    repository::{NativeTransaction, native_transaction},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::net::SocketAddr;
use tunnel_protocol::{managed_visitors::XtcpRetryPolicy, validate_path};

pub(crate) mod audit;
mod fallback;
mod listeners;
pub(crate) mod managed;
mod read;
pub(crate) mod xtcp_retry;
pub use audit::{VisitorConfigOperation, VisitorConfigWrite, VisitorDispatchOutcome};
pub(crate) use fallback::SCHEMA as MANAGED_VISITOR_XTCP_FALLBACK_SCHEMA;

pub(super) const VISITOR_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS visitor_access (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, visitor VARCHAR(36) NOT NULL,
    enabled BIGINT NOT NULL CHECK(enabled IN (0,1)),
    listen_addr VARCHAR(80) NOT NULL DEFAULT '',
    PRIMARY KEY(owner,path,visitor),
    FOREIGN KEY(owner,path) REFERENCES account_routes(owner,path) ON DELETE CASCADE,
    FOREIGN KEY(visitor) REFERENCES clients(id)
);
"#;

/// 一台访问设备在指定映射下的授权、监听和可选重试配置
#[derive(Serialize)]
pub struct VisitorAccess {
    pub path: String,
    pub label: String,
    pub kind: String,
    pub device: String,
    pub enabled: bool,
    pub mapping_enabled: bool,
    pub listen: Option<SocketAddr>,
    pub gateway_endpoint: Option<String>,
    pub xtcp_retry: Option<XtcpRetryPolicy>,
    pub xtcp_fallback: Option<String>,
}

/// 访问端授权更新输入，监听地址和网关入口必须成对提供
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisitorInput {
    pub enabled: bool,
    pub listen: Option<SocketAddr>,
    #[serde(default)]
    pub gateway_endpoint: Option<String>,
    pub xtcp_retry: Option<XtcpRetryPolicy>,
    #[serde(default)]
    pub xtcp_fallback: Option<String>,
}

impl VisitorInput {
    /// 校验监听、入口、重试策略和回退路径的组合，失败时拒绝写入
    pub fn validate(&self, path: &str) -> Result<()> {
        validate_path(path)?;
        ensure!(
            self.listen
                .is_none_or(tunnel_protocol::managed_visitors::valid_listener),
            "访问者监听须使用有效的 IP 地址和非零端口"
        );
        ensure!(
            self.listen.is_some() == self.gateway_endpoint.is_some()
                && self
                    .gateway_endpoint
                    .as_deref()
                    .is_none_or(managed::valid_endpoint),
            "监听地址和合法业务入口必须同时设置"
        );
        ensure!(
            self.xtcp_retry
                .is_none_or(|policy| self.listen.is_some() && policy.valid()),
            "XTCP 重试需要配置监听，且参数须在允许范围内"
        );
        if let Some(fallback) = &self.xtcp_fallback {
            validate_path(fallback)?;
            ensure!(
                self.listen.is_some() && fallback != path,
                "XTCP 备用路径须使用另一个 STCP 映射"
            );
        }
        Ok(())
    }
}

impl Database {
    /// 映射提供端变更与访问授权同时锁定映射行，避免两端身份在并发写入时冲突。
    pub(crate) async fn lock_visitor_mapping(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        path: &str,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE account_routes SET enabled=enabled WHERE owner=? AND path=?",
            )))
            .bind(owner)
            .bind(path)
            .execute(connection)
            .await?;
        });
        Ok(())
    }

    /// 在调用方持有的事务内校验访问设备和映射提供端相互独立
    pub(crate) async fn ensure_visitor_provider(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        mapping: &Mapping,
    ) -> Result<()> {
        let conflict = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT 1 FROM visitor_access WHERE owner=? AND path=? AND visitor=?",
            )))
            .bind(owner)
            .bind(&mapping.path)
            .bind(&mapping.provider)
            .fetch_optional(connection)
            .await?
            .is_some()
        });
        ensure!(!conflict, "请选择其他提供端，或先移除该客户端的访问授权");
        Ok(())
    }

    /// 调用方持有映射写锁，在同一事务内提交授权和访问配置操作。
    pub async fn save_visitor_access(
        &self,
        owner: &str,
        path: &str,
        device: &str,
        input: &VisitorInput,
    ) -> Result<Option<VisitorConfigWrite>> {
        input.validate(path)?;
        let mut tx = self.begin_native_write().await?;
        let operation = self
            .save_visitor_access_in(&mut tx, owner, path, device, input)
            .await?;
        tx.commit().await?;
        Ok(operation)
    }

    /// 在调用方事务内更新授权与监听并登记对应访问配置操作
    pub(crate) async fn save_visitor_access_in(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        path: &str,
        device: &str,
        input: &VisitorInput,
    ) -> Result<Option<VisitorConfigWrite>> {
        self.lock_visitor_mapping(tx, owner, path).await?;
        // 同一客户端的各条映射共享本地端口空间，串行处理其监听分配。
        self.lock_device(tx, device).await?;
        let route: Option<(String, String)> = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT provider,kind FROM account_routes WHERE owner=? AND path=?",
            )))
            .bind(owner)
            .bind(path)
            .fetch_optional(connection)
            .await?
            .map(|row| -> sqlx::Result<_> {
                Ok((row.try_get_unchecked(0)?, row.try_get_unchecked(1)?))
            })
            .transpose()?
        });
        let Some((provider, kind)) = route else {
            return Ok(None);
        };
        let owned = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("SELECT 1 FROM client_owners WHERE owner=? AND client_id=?"),
            ))
            .bind(owner)
            .bind(device)
            .fetch_optional(connection)
            .await?
            .is_some()
        });
        ensure!(
            owned && self.client_type_in(tx, device).await? == crate::ClientType::Native,
            "请选择当前账号的原生客户端"
        );
        let pending = self
            .mapping_change_in(tx, owner, path)
            .await?
            .filter(|change| change.phase.active());
        ensure!(
            provider != device
                && pending
                    .as_ref()
                    .is_none_or(|change| change.desired.provider != device),
            "同一客户端不能同时作为这条映射的提供端和访问端"
        );
        ensure!(
            (input.xtcp_retry.is_none() && input.xtcp_fallback.is_none()) || kind == "xtcp",
            "仅 XTCP 映射允许设置重试策略或备用路径"
        );
        let listen = input
            .listen
            .map_or_else(String::new, |addr| addr.to_string());
        if input.enabled && !listen.is_empty() {
            self.ensure_visitor_listener(
                tx,
                (owner, path, device),
                &listen,
                (
                    &kind,
                    pending.as_ref().map(|change| change.desired.kind.as_str()),
                ),
            )
            .await?;
        }
        let exists = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT 1 FROM visitor_access WHERE owner=? AND path=? AND visitor=?",
            )))
            .bind(owner)
            .bind(path)
            .bind(device)
            .fetch_optional(connection)
            .await?
            .is_some()
        });
        let enabled = i64::from(input.enabled);
        native_transaction!(tx, connection, {
            if exists {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "UPDATE visitor_access SET enabled=?,listen_addr=? WHERE owner=? AND path=? AND visitor=?",
                )))
                .bind(enabled)
                .bind(&listen)
                .bind(owner)
                .bind(path)
                .bind(device)
                .execute(&mut *connection)
                .await?;
            } else {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "INSERT INTO visitor_access(owner,path,visitor,enabled,listen_addr) VALUES (?,?,?,?,?)",
                )))
                .bind(owner)
                .bind(path)
                .bind(device)
                .bind(enabled)
                .bind(&listen)
                .execute(&mut *connection)
                .await?;
            }
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "DELETE FROM managed_visitor_endpoints WHERE owner=? AND path=? AND visitor=?",
            )))
            .bind(owner)
            .bind(path)
            .bind(device)
            .execute(&mut *connection)
            .await?;
            if let Some(endpoint) = &input.gateway_endpoint {
                let count = self
                    .native_count_sql("FROM managed_visitor_endpoints WHERE owner=? AND visitor=?");
                let saved = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*count))
                    .bind(owner)
                    .bind(device)
                    .fetch_one(&mut *connection)
                    .await?;
                ensure!(
                    saved < tunnel_protocol::managed_visitors::MAX_ROUTES as i64,
                    "设备访问者监听超过配置上限"
                );
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "INSERT INTO managed_visitor_endpoints(owner,path,visitor,endpoint) VALUES(?,?,?,?)",
                )))
                .bind(owner)
                .bind(path)
                .bind(device)
                .bind(endpoint)
                .execute(connection)
                .await?;
            }
        });
        self.save_xtcp_retry(tx, (owner, path, device), input.xtcp_retry)
            .await?;
        self.save_xtcp_fallback(tx, (owner, path, device), input.xtcp_fallback.as_deref())
            .await?;
        let action = if !input.enabled {
            "disable"
        } else if input.listen.is_none() {
            "clear"
        } else {
            "enable"
        };
        let operation = self
            .save_visitor_operation(tx, (owner, path, device), action)
            .await?;
        Ok(Some(operation))
    }

    /// 删除访问授权及其定时限制，后续重新授权可以独立配置。
    pub async fn remove_visitor_access(
        &self,
        owner: &str,
        path: &str,
        device: &str,
    ) -> Result<Option<VisitorConfigWrite>> {
        validate_path(path)?;
        let mut tx = self.begin_native_write().await?;
        self.lock_visitor_mapping(&mut tx, owner, path).await?;
        native_transaction!(&mut tx, connection, {
            let deleted = sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM visitor_access WHERE owner=? AND path=? AND visitor=?"),
            ))
            .bind(owner)
            .bind(path)
            .bind(device)
            .execute(&mut *connection)
            .await?
            .rows_affected();
            if deleted == 0 {
                return Ok(None);
            }
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "DELETE FROM private_access_grants WHERE owner=? AND path=? AND visitor=?",
            )))
            .bind(owner)
            .bind(path)
            .bind(device)
            .execute(connection)
            .await?;
        });
        let operation = self
            .save_visitor_operation(&mut tx, (owner, path, device), "delete")
            .await?;
        tx.commit().await?;
        Ok(Some(operation))
    }
}
