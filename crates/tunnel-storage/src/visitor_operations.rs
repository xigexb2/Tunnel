//! 访问者授权与业务映射分开保存，默认访问者兼容既有配置。

use crate::{
    Database,
    repository::{native_read, native_transaction},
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
    enabled BIGINT NOT NULL CHECK(enabled IN (0,1)), additional BIGINT NOT NULL CHECK(additional IN (0,1)),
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
    pub primary: bool,
    pub mapping_enabled: bool,
    pub listen: Option<SocketAddr>,
    pub gateway_endpoint: Option<String>,
    pub xtcp_retry: Option<XtcpRetryPolicy>,
    pub xtcp_fallback: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisitorInput {
    pub path: String,
    pub device: String,
    pub enabled: bool,
    pub listen: Option<SocketAddr>,
    #[serde(default)]
    pub gateway_endpoint: Option<String>,
    pub xtcp_retry: Option<XtcpRetryPolicy>,
    #[serde(default)]
    pub xtcp_fallback: Option<String>,
}

impl VisitorInput {
    pub fn validate(&self) -> Result<()> {
        validate_path(&self.path)?;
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
        if let Some(path) = &self.xtcp_fallback {
            validate_path(path)?;
            ensure!(
                self.listen.is_some() && path != &self.path,
                "XTCP 备用路径须使用另一个 STCP 映射"
            );
        }
        Ok(())
    }
}

impl Database {
    /// 调用方串行化映射和授权更新。
    pub async fn save_visitor_access(
        &self,
        owner: &str,
        input: &VisitorInput,
    ) -> Result<Option<VisitorConfigWrite>> {
        input.validate()?;
        let sql = self.sql(
            "SELECT 1 FROM clients d INNER JOIN client_owners o ON o.client_id=d.id \
             WHERE o.owner=? AND d.id=? AND d.role='visitor'",
        );
        let device_exists = native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(&input.device)
                .fetch_optional(pool)
                .await?
                .is_some()
        });
        ensure!(device_exists, "请选择本账号的访问设备");

        let mut tx = self.begin_native_write().await?;
        let route: Option<(String, String)> = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT visitor,kind FROM account_routes WHERE owner=? AND path=?",
            )))
            .bind(owner)
            .bind(&input.path)
            .fetch_optional(connection)
            .await?
            .map(|row| -> sqlx::Result<_> {
                Ok((row.try_get_unchecked(0)?, row.try_get_unchecked(1)?))
            })
            .transpose()?
        });
        let Some((visitor, kind)) = route else {
            return Ok(None);
        };
        ensure!(
            (input.xtcp_retry.is_none() && input.xtcp_fallback.is_none()) || kind == "xtcp",
            "仅 XTCP 映射允许设置重试策略或备用路径"
        );
        let transport =
            PrivateKind::from_name(&kind).map_or(kind.as_str(), |kind| kind.transport().name());
        let primary = visitor == input.device;
        let listen = input
            .listen
            .map_or_else(String::new, |addr| addr.to_string());
        if input.enabled && !listen.is_empty() {
            let conflict = native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "SELECT 1 FROM visitor_access a JOIN account_routes r ON a.owner=r.owner AND a.path=r.path \
                     WHERE a.owner=? AND a.visitor=? AND a.listen_addr=? AND a.path<>? AND a.enabled=1 \
                       AND (a.additional=1 OR r.visitor=a.visitor) \
                       AND (CASE WHEN r.kind IN ('stcp','xtcp') THEN 'tcp' WHEN r.kind='sudp' THEN 'udp' ELSE r.kind END)=? LIMIT 1",
                )))
                .bind(owner)
                .bind(&input.device)
                .bind(&listen)
                .bind(&input.path)
                .bind(transport)
                .fetch_optional(connection)
                .await?
                .is_some()
            });
            ensure!(!conflict, "该设备的同协议监听地址已使用");
        }
        let exists: Option<i64> = native_transaction!(&mut tx, connection, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(self.sql(
                "SELECT additional FROM visitor_access WHERE owner=? AND path=? AND visitor=?",
            )))
            .bind(owner)
            .bind(&input.path)
            .bind(&input.device)
            .fetch_optional(connection)
            .await?
        });
        let enabled = i64::from(input.enabled);
        let additional = i64::from(!primary || exists == Some(1));
        native_transaction!(&mut tx, connection, {
            if exists.is_some() {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "UPDATE visitor_access SET enabled=?,additional=?,listen_addr=? WHERE owner=? AND path=? AND visitor=?",
                )))
                .bind(enabled)
                .bind(additional)
                .bind(&listen)
                .bind(owner)
                .bind(&input.path)
                .bind(&input.device)
                .execute(&mut *connection)
                .await?;
            } else {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "INSERT INTO visitor_access(owner,path,visitor,enabled,additional,listen_addr) VALUES (?,?,?,?,?,?)",
                )))
                .bind(owner)
                .bind(&input.path)
                .bind(&input.device)
                .bind(enabled)
                .bind(additional)
                .bind(&listen)
                .execute(&mut *connection)
                .await?;
            }
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "DELETE FROM managed_visitor_endpoints WHERE owner=? AND path=? AND visitor=?",
            )))
            .bind(owner)
            .bind(&input.path)
            .bind(&input.device)
            .execute(&mut *connection)
            .await?;
            if let Some(endpoint) = &input.gateway_endpoint {
                let count = self
                    .native_count_sql("FROM managed_visitor_endpoints WHERE owner=? AND visitor=?");
                let saved = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*count))
                    .bind(owner)
                    .bind(&input.device)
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
                .bind(&input.path)
                .bind(&input.device)
                .bind(endpoint)
                .execute(connection)
                .await?;
            }
        });
        self.save_xtcp_retry(
            &mut tx,
            (owner, &input.path, &input.device),
            input.xtcp_retry,
        )
        .await?;
        self.save_xtcp_fallback(
            &mut tx,
            (owner, &input.path, &input.device),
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
            .save_visitor_operation(&mut tx, (owner, &input.path, &input.device), action)
            .await?;
        tx.commit().await?;
        Ok(Some(operation))
    }

    /// 仅删除额外授权；默认访问者经停用保留明确拒绝记录。
    pub async fn remove_visitor_access(
        &self,
        owner: &str,
        path: &str,
        device: &str,
    ) -> Result<Option<VisitorConfigWrite>> {
        validate_path(path)?;
        let mut tx = self.begin_native_write().await?;
        native_transaction!(&mut tx, connection, {
            let deleted = sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "DELETE FROM visitor_access WHERE owner=? AND path=? AND visitor=? AND additional=1 \
                 AND EXISTS(SELECT 1 FROM account_routes r WHERE r.owner=? AND r.path=? AND r.visitor<>?)",
            )))
            .bind(owner)
            .bind(path)
            .bind(device)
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
                "UPDATE private_access_grants SET revoked=1 WHERE owner=? AND path=? AND visitor=?",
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
