//! 设备目录、网关启动与访问请求从原生数据库读取映射。

use super::{relay_compression, relay_protocol};
use crate::{
    Client, Database, Mapping, UdpPolicy,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::Result;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use std::collections::HashMap;
use tunnel_protocol::proxy_protocol::Version;

const MAPPING_FILTER: &str = " WHERE r.owner=? AND r.path=?";
const PROVIDER_FILTER: &str = "SELECT 1 FROM clients d JOIN client_owners o ON o.client_id=d.id
    WHERE o.owner=? AND d.id=? AND d.role='provider'";
const DEVICES: &str = "SELECT d.id,d.label,d.role,
    COALESCE(NULLIF(d.rotate,0),(SELECT r.updated_at FROM device_rotation_operations r
        WHERE r.device=d.id AND r.status IN ('waiting_client','verifying','needs_attention') LIMIT 1),0) AS rotate
    FROM clients d JOIN client_owners o ON o.client_id=d.id WHERE o.owner=?";
const VISITOR_MAPPING: &str =
    "SELECT r.*,g.expires_at AS grant_expiry,COALESCE(t.protocol,'') AS relay_protocol,
    COALESCE(c.enabled,-1) AS relay_compression,COALESCE(m.applied_revision,0) AS runtime_revision
    FROM client_owners o
    INNER JOIN account_routes r ON r.owner=o.owner
    LEFT JOIN account_route_relay_protocols t ON t.owner=r.owner AND t.path=r.path
    LEFT JOIN account_route_relay_compression c ON c.owner=r.owner AND c.path=r.path
    LEFT JOIN mapping_config_changes m ON m.owner=r.owner AND m.path=r.path
    LEFT JOIN visitor_access a ON a.owner=r.owner AND a.path=r.path AND a.visitor=o.client_id
    LEFT JOIN private_access_grants g ON g.owner=r.owner AND g.path=r.path AND g.visitor=o.client_id
        AND r.kind IN ('stcp','sudp','xtcp')
    WHERE o.client_id=? AND r.path=? AND r.kind=? AND r.enabled=1
        AND COALESCE(a.enabled,1)=1 AND (
            (g.visitor IS NULL AND (r.visitor=o.client_id OR a.additional=1)) OR
            (g.revoked=0 AND g.starts_at<=? AND g.expires_at>?))";

struct NativeMapping(Mapping, String);
struct VisitorMapping(Mapping, String, Option<i64>);
struct BackendRow(String, String);

fn unsigned<T: TryFrom<i64, Error = std::num::TryFromIntError>>(
    value: i64,
    column: &str,
) -> Result<T, sqlx::Error> {
    T::try_from(value).map_err(|source| sqlx::Error::ColumnDecode {
        index: column.to_owned(),
        source: Box::new(source),
    })
}

macro_rules! mapping_fields {
    ($row:ident, $text:expr, $visitor:expr, $port:expr, $udp:expr, $proxy:expr) => {
        Mapping {
            path: $text($row, "path")?,
            label: $text($row, "label")?,
            kind: $text($row, "kind")?,
            provider: $text($row, "provider")?,
            visitor: $visitor,
            port: $port,
            udp_policy: $udp,
            proxy_protocol: $proxy,
            relay_protocol: relay_protocol::decode(&$text($row, "relay_protocol")?)?,
            relay_compression: relay_compression::decode($row.try_get("relay_compression")?)?,
            applied_revision: Some($row.try_get("runtime_revision")?),
            target: $text($row, "target")?,
            enabled: $row.try_get::<i64, _>("enabled")? != 0,
        }
    };
}

macro_rules! account_mapping_row {
    ($driver_row:ty, $text:expr) => {
        impl FromRow<'_, $driver_row> for Mapping {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                Ok(mapping_fields!(
                    row,
                    $text,
                    Some($text(row, "visitor")?),
                    None,
                    None,
                    None
                ))
            }
        }
    };
}

macro_rules! native_mapping_rows {
    ($driver_row:ty, $text:expr) => {
        account_mapping_row!($driver_row, $text);

        impl FromRow<'_, $driver_row> for Client {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                Ok(Self {
                    id: $text(row, "id")?,
                    label: $text(row, "label")?,
                    role: $text(row, "role")?,
                    rotate: row.try_get("rotate")?,
                })
            }
        }

        impl FromRow<'_, $driver_row> for NativeMapping {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                let port = unsigned(row.try_get("port")?, "port")?;
                let responses: i64 = row.try_get("udp_responses")?;
                let timeout_ms: i64 = row.try_get("udp_timeout_ms")?;
                let udp_policy = if responses == -1 && timeout_ms == -1 {
                    None
                } else {
                    Some(UdpPolicy {
                        responses: unsigned(responses, "udp_responses")?,
                        timeout_ms: unsigned(timeout_ms, "udp_timeout_ms")?,
                    })
                };
                let proxy_protocol = match row.try_get("proxy_version")? {
                    0_i64 => None,
                    1 => Some(Version::V1),
                    2 => Some(Version::V2),
                    _ => {
                        return Err(sqlx::Error::Protocol(
                            "原生映射的 PROXY 协议版本无效".into(),
                        ));
                    }
                };
                Ok(Self(
                    mapping_fields!(row, $text, None, Some(port), udp_policy, proxy_protocol),
                    $text(row, "owner")?,
                ))
            }
        }

        impl FromRow<'_, $driver_row> for VisitorMapping {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                Ok(Self(
                    Mapping::from_row(row)?,
                    $text(row, "owner")?,
                    row.try_get("grant_expiry")?,
                ))
            }
        }

        impl FromRow<'_, $driver_row> for BackendRow {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                Ok(Self($text(row, "path")?, $text(row, "provider")?))
            }
        }
    };
}

native_mapping_rows!(SqliteRow, SqliteRow::try_get::<String, _>);
native_mapping_rows!(PgRow, PgRow::try_get::<String, _>);
// MySQL 对二进制排序规则的列单独按 UTF-8 解码。
native_mapping_rows!(MySqlRow, MySqlRow::try_get_unchecked::<String, _>);

impl Database {
    pub(super) async fn native_mapping_in(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        path: &str,
    ) -> Result<Option<Mapping>> {
        let query = format!("{}{MAPPING_FILTER}", relay_protocol::NATIVE_SELECT);
        let statement = self.adapt_sql(&query);
        let row = native_transaction!(tx, connection, {
            sqlx::query_as::<_, NativeMapping>(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(connection)
                .await?
        });
        Ok(row.map(|NativeMapping(mapping, _)| mapping))
    }

    pub(crate) async fn account_mapping_in(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        path: &str,
    ) -> Result<Option<Mapping>> {
        let query = format!("{}{MAPPING_FILTER}", relay_protocol::ACCOUNT_SELECT);
        let statement = self.adapt_sql(&query);
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(connection)
                .await?
        }))
    }

    pub async fn clients(&self, owner: &str) -> Result<Vec<Client>> {
        let query = format!("{DEVICES} ORDER BY d.label,d.id LIMIT 500");
        let statement = self.adapt_sql(&query);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_all(pool)
                .await?
        }))
    }

    pub async fn client_batch(
        &self,
        owner: &str,
        cursor: &(String, String),
        limit: i64,
    ) -> Result<Vec<Client>> {
        let query = format!(
            "{DEVICES} AND (d.label>? OR (d.label=? AND d.id>?)) ORDER BY d.label,d.id LIMIT ?"
        );
        let statement = self.adapt_sql(&query);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(&cursor.0)
                .bind(&cursor.0)
                .bind(&cursor.1)
                .bind(limit)
                .fetch_all(pool)
                .await?
        }))
    }

    pub async fn mapping(&self, owner: &str, path: &str) -> Result<Option<Mapping>> {
        let query = format!("{}{MAPPING_FILTER}", relay_protocol::NATIVE_SELECT);
        let statement = self.adapt_sql(&query);
        let native = native_read!(self, pool, {
            sqlx::query_as::<_, NativeMapping>(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(pool)
                .await?
        });
        match native {
            Some(NativeMapping(row, _)) => Ok(Some(row)),
            None => self.account_mapping(owner, path).await,
        }
    }

    pub(crate) async fn account_mapping(&self, owner: &str, path: &str) -> Result<Option<Mapping>> {
        let query = format!("{}{MAPPING_FILTER}", relay_protocol::ACCOUNT_SELECT);
        let statement = self.adapt_sql(&query);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(pool)
                .await?
        }))
    }

    pub async fn mappings(&self, owner: &str) -> Result<Vec<Mapping>> {
        let query = format!(
            "{} WHERE r.owner=? ORDER BY r.path LIMIT 500",
            relay_protocol::ACCOUNT_SELECT,
        );
        let statement = self.adapt_sql(&query);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_all(pool)
                .await?
        }))
    }

    pub async fn native_mappings(&self, owner: &str) -> Result<Vec<Mapping>> {
        let query = format!(
            "{} WHERE r.owner=? ORDER BY r.path LIMIT 500",
            relay_protocol::NATIVE_SELECT,
        );
        let statement = self.adapt_sql(&query);
        let rows: Vec<NativeMapping> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_all(pool)
                .await?
        });
        Ok(rows.into_iter().map(|NativeMapping(row, _)| row).collect())
    }

    pub async fn enabled_native_mappings(&self, offset: i64) -> Result<Vec<(Mapping, String)>> {
        let query = format!(
            "{} WHERE r.enabled=1 ORDER BY r.kind,r.port LIMIT 256 OFFSET ?",
            relay_protocol::NATIVE_SELECT,
        );
        let statement = self.adapt_sql(&query);
        let rows: Vec<NativeMapping> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(offset)
                .fetch_all(pool)
                .await?
        });
        Ok(rows
            .into_iter()
            .map(|NativeMapping(row, owner)| (row, owner))
            .collect())
    }

    pub async fn find_mapping(
        &self,
        path: &str,
        visitor: &str,
        kind: &str,
        now: i64,
    ) -> Result<Option<(Mapping, String, Option<i64>)>> {
        let statement = self.sql(VISITOR_MAPPING);
        let row: Option<VisitorMapping> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(visitor)
                .bind(path)
                .bind(kind)
                .bind(now)
                .bind(now)
                .fetch_optional(pool)
                .await?
        });
        Ok(row.map(|VisitorMapping(mapping, owner, expiry)| (mapping, owner, expiry)))
    }

    pub async fn owns_provider(&self, owner: &str, provider: &str) -> Result<bool> {
        let statement = self.sql(PROVIDER_FILTER);
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(provider)
                .fetch_optional(pool)
                .await?
                .is_some()
        }))
    }

    pub async fn native_port_available(&self, owner: &str, row: &Mapping) -> Result<bool> {
        if !row.enabled {
            return Ok(true);
        }
        let statement = self.sql(
            "SELECT 1 FROM native_port_claims WHERE kind=? AND port=? AND (owner<>? OR path<>?)",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&row.kind)
                .bind(row.port.map(i64::from))
                .bind(owner)
                .bind(&row.path)
                .fetch_optional(pool)
                .await?
                .is_none()
        }))
    }

    /// 批量读取当前映射列表的附加提供端，单批最多 3500 项。
    pub async fn native_mapping_providers(
        &self,
        owner: &str,
    ) -> Result<HashMap<String, Vec<String>>> {
        let statement = self.sql(
            "SELECT b.path,b.provider FROM native_route_backends b
             JOIN (SELECT owner,path FROM native_routes WHERE owner=? ORDER BY path LIMIT 500) r
             ON b.owner=r.owner AND b.path=r.path",
        );
        let rows: Vec<BackendRow> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_all(pool)
                .await?
        });
        let mut providers: HashMap<String, Vec<String>> = HashMap::new();
        for BackendRow(path, provider) in rows {
            providers.entry(path).or_default().push(provider);
        }
        Ok(providers)
    }
}
