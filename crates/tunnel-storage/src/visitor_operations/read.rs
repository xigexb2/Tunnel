//! 读取访问授权、诊断访客和设备监听配置。

use super::{VisitorAccess, xtcp_retry};
use crate::{Backend, Database, repository::native_read};
use anyhow::Result;
use sqlx::{ColumnIndex, Decode, Row, Type};
use std::collections::HashMap;
use tunnel_protocol::validate_path;

fn decode_visitor<R: Row>(row: &R) -> sqlx::Result<VisitorAccess>
where
    for<'r> &'r str: ColumnIndex<R>,
    for<'r> String: Decode<'r, R::Database>,
    for<'r> Option<String>: Decode<'r, R::Database>,
    for<'r> i64: Decode<'r, R::Database> + Type<R::Database>,
    for<'r> Option<i64>: Decode<'r, R::Database> + Type<R::Database>,
{
    let listen: String = row.try_get_unchecked("listen_addr")?;
    let listen = if listen.is_empty() {
        None
    } else {
        Some(listen.parse().map_err(|error| sqlx::Error::ColumnDecode {
            index: "listen_addr".into(),
            source: Box::new(error),
        })?)
    };
    Ok(VisitorAccess {
        path: row.try_get_unchecked("path")?,
        label: row.try_get_unchecked("label")?,
        kind: row.try_get_unchecked("kind")?,
        device: row.try_get_unchecked("device")?,
        enabled: row.try_get::<i64, _>("access_enabled")? != 0,
        mapping_enabled: row.try_get::<i64, _>("enabled")? != 0,
        listen,
        gateway_endpoint: row.try_get_unchecked("gateway_endpoint")?,
        xtcp_retry: xtcp_retry::read_policy(row)?,
        xtcp_fallback: row.try_get_unchecked("fallback_path")?,
    })
}

impl Database {
    /// 为诊断选择未吊销的授权访问设备，用于监听配置与设备授权变更。
    pub async fn diagnostic_visitor(
        &self,
        owner: &str,
        path: &str,
        now: i64,
    ) -> Result<Option<(String, i64)>> {
        let sql = self.sql(
            "SELECT a.visitor,COALESCE(g.expires_at,0) \
             FROM visitor_access a JOIN account_routes r ON r.owner=a.owner AND r.path=a.path \
             LEFT JOIN private_access_grants g ON g.owner=a.owner AND g.path=a.path AND g.visitor=a.visitor \
                 AND r.kind IN ('stcp','sudp','xtcp') \
             WHERE a.owner=? AND a.path=? AND a.enabled=1 AND r.provider<>a.visitor \
               AND (g.visitor IS NULL OR (g.revoked=0 AND g.starts_at<=? AND g.expires_at>?)) \
               AND NOT EXISTS(SELECT 1 FROM device_revocations v WHERE v.device=a.visitor) \
             ORDER BY a.visitor LIMIT 1",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(path)
                .bind(now)
                .bind(now)
                .fetch_optional(pool)
                .await?
                .map(|row| -> sqlx::Result<_> { Ok((row.try_get_unchecked(0)?, row.try_get(1)?)) })
                .transpose()?
        }))
    }

    /// 列出指定账号和映射允许管理的访问设备
    pub async fn visitor_access_list(&self, owner: &str, path: &str) -> Result<Vec<VisitorAccess>> {
        validate_path(path)?;
        let sql = self.sql(
            "SELECT r.path,r.label,r.kind,a.visitor AS device,r.enabled,a.enabled AS access_enabled, \
                    a.listen_addr,e.endpoint AS gateway_endpoint,x.direct_timeout_ms, \
                    x.min_retry_interval_seconds,x.max_retries_per_hour,f.fallback_path \
             FROM visitor_access a JOIN account_routes r ON r.owner=a.owner AND r.path=a.path \
             LEFT JOIN managed_visitor_endpoints e ON e.owner=a.owner AND e.path=a.path AND e.visitor=a.visitor \
             LEFT JOIN managed_visitor_xtcp_retry x ON x.owner=a.owner AND x.path=a.path AND x.visitor=a.visitor \
             LEFT JOIN managed_visitor_xtcp_fallback f ON f.owner=a.owner AND f.path=a.path AND f.visitor=a.visitor \
             WHERE a.owner=? AND a.path=? ORDER BY a.visitor",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(path)
                .try_map(|row| decode_visitor(&row))
                .fetch_all(pool)
                .await?
        }))
    }

    /// 读取指定账号的映射访问端授权数
    pub async fn visitor_access_counts(&self, owner: &str) -> Result<HashMap<String, usize>> {
        let statement = self.sql(match self.backend {
            Backend::Mysql => {
                "SELECT path,CAST(COUNT(*) AS SIGNED) FROM visitor_access \
                 WHERE owner=? AND enabled=1 GROUP BY path"
            }
            Backend::Sqlite | Backend::Postgres => {
                "SELECT path,COUNT(*) FROM visitor_access WHERE owner=? AND enabled=1 GROUP BY path"
            }
        });
        let counts: Vec<(String, i64)> = native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .try_map(|row| Ok((Row::try_get_unchecked(&row, 0)?, Row::try_get(&row, 1)?)))
                .fetch_all(pool)
                .await?
        });
        counts
            .into_iter()
            .map(|(path, count)| Ok((path, usize::try_from(count)?)))
            .collect()
    }
}
