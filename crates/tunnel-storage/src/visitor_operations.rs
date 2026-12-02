//! 以穿透映射和客户端为授权边界，持久化监听配置与生效回执。

use crate::{
    Database, Mapping,
    repository::{NativeTransaction, native_transaction},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::net::SocketAddr;
use tunnel_protocol::{PrivateKind, managed_visitors::XtcpRetryPolicy, validate_path};

pub(crate) mod audit;
mod fallback;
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
    FOREIGN KEY(visitor) REFERENCES devices(id)
);
"#;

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
    pub fn validate(&self, path: &str) -> Result<()> {
        validate_path(path)?;
        ensure!(
            self.listen
                .is_none_or(|addr| addr.ip().is_loopback() && addr.port() != 0),
            "访问者监听地址必须是非零回环端口"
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
        self.lock_visitor_mapping(&mut tx, owner, path).await?;
        // 同一客户端的各条映射共享本地端口空间，串行处理其监听分配。
        self.lock_device(&mut tx, device).await?;
        let route: Option<(String, String)> = native_transaction!(&mut tx, connection, {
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
        let owned = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("SELECT 1 FROM client_owners WHERE owner=? AND client_id=?"),
            ))
            .bind(owner)
            .bind(device)
            .fetch_optional(connection)
            .await?
            .is_some()
        });
        ensure!(owned, "请选择当前工作区的客户端");
        let pending = self.mapping_change_in(&mut tx, owner, path).await?;
        ensure!(
            provider != device
                && pending.is_none_or(
                    |change| !change.phase.active() || change.desired.provider != device
                ),
            "同一客户端不能同时作为这条映射的提供端和访问端"
        );
        ensure!(
            (input.xtcp_retry.is_none() && input.xtcp_fallback.is_none()) || kind == "xtcp",
            "仅 XTCP 映射允许设置重试策略或备用路径"
        );
        let transport =
            PrivateKind::from_name(&kind).map_or(kind.as_str(), |kind| kind.transport().name());
        let listen = input
            .listen
            .map_or_else(String::new, |addr| addr.to_string());
        if input.enabled && !listen.is_empty() {
            let conflict = native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "SELECT 1 FROM visitor_access a JOIN account_routes r ON a.owner=r.owner AND a.path=r.path \
                     WHERE a.owner=? AND a.visitor=? AND a.listen_addr=? AND a.path<>? AND a.enabled=1 \
                       AND (CASE WHEN r.kind IN ('stcp','xtcp') THEN 'tcp' WHEN r.kind='sudp' THEN 'udp' ELSE r.kind END)=? LIMIT 1",
                )))
                .bind(owner)
                .bind(device)
                .bind(&listen)
                .bind(path)
                .bind(transport)
                .fetch_optional(connection)
                .await?
                .is_some()
            });
            ensure!(!conflict, "该设备的同协议监听地址已使用");
        }
        let exists = native_transaction!(&mut tx, connection, {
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
        native_transaction!(&mut tx, connection, {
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
        self.save_xtcp_retry(&mut tx, (owner, path, device), input.xtcp_retry)
            .await?;
        self.save_xtcp_fallback(
            &mut tx,
            (owner, path, device),
            input.xtcp_fallback.as_deref(),
        )
        .await?;
        let action = if !input.enabled {
            "disable"
        } else if input.listen.is_none() {
            "clear"
        } else {
            "enable"
        };
        let operation = self
            .save_visitor_operation(&mut tx, (owner, path, device), action)
            .await?;
        tx.commit().await?;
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
