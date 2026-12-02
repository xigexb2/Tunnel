//! 读取访问授权、诊断访客和设备监听配置。

use super::{VisitorAccess, xtcp_retry};
use crate::{Database, repository::native_read};
use anyhow::Result;
use sqlx::{ColumnIndex, Decode, Row, Type};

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
        primary: row.try_get::<i64, _>("main_device")? != 0,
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
            "SELECT d.id,COALESCE(g.expires_at,0) FROM account_routes r JOIN client_owners o ON o.owner=r.owner \
             JOIN clients d ON d.id=o.client_id AND d.role='visitor' \
             LEFT JOIN visitor_access a ON a.owner=r.owner AND a.path=r.path AND a.visitor=d.id \
             LEFT JOIN private_access_grants g ON g.owner=r.owner AND g.path=r.path AND g.visitor=d.id \
                 AND r.kind IN ('stcp','sudp','xtcp') \
             WHERE r.owner=? AND r.path=? AND COALESCE(a.enabled,1)=1 AND ( \
                 (g.visitor IS NULL AND (r.visitor=d.id OR a.additional=1)) OR \
                 (g.revoked=0 AND g.starts_at<=? AND g.expires_at>?)) \
             AND NOT EXISTS(SELECT 1 FROM device_revocations v WHERE v.device=d.id) ORDER BY d.id LIMIT 1",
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

    pub async fn visitor_access_list(&self, owner: &str) -> Result<Vec<VisitorAccess>> {
        // 两段查询各自使用所属账号索引，组合后保留既有默认访问者。
        let primary_sql = self.sql(
            "SELECT r.path,r.label,r.kind,r.visitor AS device,r.enabled, \
                    COALESCE(a.enabled,1 + (r.enabled-r.enabled)) AS access_enabled, \
                    1 + (r.enabled-r.enabled) AS main_device,COALESCE(a.listen_addr,'') AS listen_addr, \
                    e.endpoint AS gateway_endpoint,x.direct_timeout_ms,x.min_retry_interval_seconds,x.max_retries_per_hour,f.fallback_path \
             FROM account_routes r LEFT JOIN visitor_access a \
               ON a.owner=r.owner AND a.path=r.path AND a.visitor=r.visitor \
             LEFT JOIN managed_visitor_endpoints e ON e.owner=a.owner AND e.path=a.path AND e.visitor=a.visitor \
             LEFT JOIN managed_visitor_xtcp_retry x ON x.owner=a.owner AND x.path=a.path AND x.visitor=a.visitor \
             LEFT JOIN managed_visitor_xtcp_fallback f ON f.owner=a.owner AND f.path=a.path AND f.visitor=a.visitor \
             WHERE r.owner=? ORDER BY r.path LIMIT 500",
        );
        let additional_sql = self.sql(
            "SELECT r.path,r.label,r.kind,a.visitor AS device,r.enabled,a.enabled AS access_enabled, \
                    (r.enabled-r.enabled) AS main_device,a.listen_addr,e.endpoint AS gateway_endpoint, \
                    x.direct_timeout_ms,x.min_retry_interval_seconds,x.max_retries_per_hour,f.fallback_path \
             FROM visitor_access a INNER JOIN account_routes r ON r.owner=a.owner AND r.path=a.path \
             LEFT JOIN managed_visitor_endpoints e ON e.owner=a.owner AND e.path=a.path AND e.visitor=a.visitor \
             LEFT JOIN managed_visitor_xtcp_retry x ON x.owner=a.owner AND x.path=a.path AND x.visitor=a.visitor \
             LEFT JOIN managed_visitor_xtcp_fallback f ON f.owner=a.owner AND f.path=a.path AND f.visitor=a.visitor \
             WHERE a.owner=? AND a.additional=1 AND a.visitor<>r.visitor \
             ORDER BY r.path,a.visitor LIMIT 500",
        );
        Ok(native_read!(self, pool, {
            let mut entries = sqlx::query(sqlx::AssertSqlSafe(&*primary_sql))
                .bind(owner)
                .try_map(|row| decode_visitor(&row))
                .fetch_all(pool)
                .await?;
            entries.extend(
                sqlx::query(sqlx::AssertSqlSafe(&*additional_sql))
                    .bind(owner)
                    .try_map(|row| decode_visitor(&row))
                    .fetch_all(pool)
                    .await?,
            );
            entries
        }))
    }
}
