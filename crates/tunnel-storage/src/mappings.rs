//! 映射编辑与删除始终限定账号，并重新校验映射两端的设备关系。

use crate::{Database, Mapping, UdpPolicy, validate_mapping};
use anyhow::{Result, ensure};
use sqlx::{Any, FromRow, Row, Transaction, any::AnyRow};
use tunnel_protocol::proxy_protocol::Version;

mod declarative;
pub(crate) mod lifecycle;
pub(crate) mod native_ports;
pub(crate) mod ownership;
pub(crate) mod relay_compression;
pub(crate) mod relay_protocol;
pub(crate) mod route_quota;

struct NativeRow(Mapping, String);

fn unsigned<T: TryFrom<i64, Error = std::num::TryFromIntError>>(
    value: i64,
    column: &str,
) -> Result<T, sqlx::Error> {
    T::try_from(value).map_err(|source| sqlx::Error::ColumnDecode {
        index: column.to_owned(),
        source: Box::new(source),
    })
}

impl FromRow<'_, AnyRow> for NativeRow {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        let port = unsigned(row.try_get("port")?, "port")?;
        let responses = row.try_get::<i64, _>("udp_responses")?;
        let timeout_ms = row.try_get::<i64, _>("udp_timeout_ms")?;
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
            Mapping {
                path: row.try_get("path")?,
                label: row.try_get("label")?,
                kind: row.try_get("kind")?,
                provider: row.try_get("provider")?,
                visitor: None,
                port: Some(port),
                udp_policy,
                proxy_protocol,
                relay_protocol: relay_protocol::decode(row)?,
                relay_compression: relay_compression::decode(row)?,
                applied_revision: Some(row.try_get("runtime_revision")?),
                target: row.try_get("target")?,
                enabled: row.try_get::<i64, _>("enabled")? != 0,
            },
            row.try_get("owner")?,
        ))
    }
}

impl Database {
    pub async fn mapping(&self, owner: &str, path: &str) -> Result<Option<Mapping>> {
        if let Some(NativeRow(row, _)) = sqlx::query_as(&self.adapt_sql(&format!(
            "{} WHERE r.owner=? AND r.path=?",
            relay_protocol::NATIVE_SELECT
        )))
        .bind(owner)
        .bind(path)
        .fetch_optional(self.read_pool())
        .await?
        {
            return Ok(Some(row));
        }
        self.account_mapping(owner, path).await
    }

    pub(crate) async fn account_mapping(&self, owner: &str, path: &str) -> Result<Option<Mapping>> {
        Ok(sqlx::query_as(&self.adapt_sql(&format!(
            "{} WHERE r.owner=? AND r.path=?",
            relay_protocol::ACCOUNT_SELECT
        )))
        .bind(owner)
        .bind(path)
        .fetch_optional(self.read_pool())
        .await?)
    }

    pub async fn native_mappings(&self, owner: &str) -> Result<Vec<Mapping>> {
        let rows: Vec<NativeRow> = sqlx::query_as(&self.adapt_sql(&format!(
            "{} WHERE r.owner=? ORDER BY r.path LIMIT 500",
            relay_protocol::NATIVE_SELECT
        )))
        .bind(owner)
        .fetch_all(self.read_pool())
        .await?;
        Ok(rows.into_iter().map(|NativeRow(row, _)| row).collect())
    }

    pub async fn enabled_native_mappings(&self, offset: i64) -> Result<Vec<(Mapping, String)>> {
        let rows: Vec<NativeRow> = sqlx::query_as(&self.adapt_sql(&format!(
            "{} WHERE r.enabled=1 ORDER BY r.kind,r.port LIMIT 256 OFFSET ?",
            relay_protocol::NATIVE_SELECT
        )))
        .bind(offset)
        .fetch_all(self.read_pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|NativeRow(row, owner)| (row, owner))
            .collect())
    }

    pub async fn owns_provider(&self, owner: &str, provider: &str) -> Result<bool> {
        let owned = sqlx::query_scalar::<_, String>(&self.sql(
            "SELECT d.id FROM devices d JOIN device_owners o ON o.device=d.id \
             WHERE o.owner=? AND d.id=? AND d.role='provider'",
        ))
        .bind(owner)
        .bind(provider)
        .fetch_optional(self.read_pool())
        .await?;
        Ok(owned.is_some())
    }

    pub async fn native_port_available(&self, owner: &str, row: &Mapping) -> Result<bool> {
        if !row.enabled {
            return Ok(true);
        }
        let used = sqlx::query_scalar::<_, i64>(&self.sql(
            "SELECT port FROM native_port_claims WHERE kind=? AND port=? AND (owner<>? OR path<>?)",
        ))
        .bind(&row.kind)
        .bind(row.port.map(i64::from))
        .bind(owner)
        .bind(&row.path)
        .fetch_optional(self.read_pool())
        .await?;
        Ok(used.is_none())
    }

    pub async fn create_native_mapping(&self, owner: &str, row: &Mapping) -> Result<()> {
        validate_mapping(row)?;
        let mut tx = self.begin_write().await?;
        self.insert_native_mapping(&mut tx, owner, row).await?;
        self.record_mapping_write(&mut tx, owner, row, "create")
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn insert_native_mapping(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        row: &Mapping,
    ) -> Result<()> {
        let port = row.port.ok_or_else(|| anyhow::anyhow!("缺少原生端口"))?;
        let result = sqlx::query(&self.sql(
            "INSERT INTO native_routes(owner,path,label,kind,provider,target,enabled,port,udp_responses,udp_timeout_ms) \
             SELECT ?,?,?,?,?,?,?,?,?,? FROM devices d JOIN device_owners o ON o.device=d.id \
             WHERE d.id=? AND d.role='provider' AND o.owner=?",
        ))
        .bind(owner)
        .bind(&row.path)
        .bind(&row.label)
        .bind(&row.kind)
        .bind(&row.provider)
        .bind(&row.target)
        .bind(i64::from(row.enabled))
        .bind(i64::from(port))
        .bind(row.udp_policy.map_or(-1, |policy| i64::from(policy.responses)))
        .bind(row.udp_policy.map_or(-1, |policy| i64::from(policy.timeout_ms)))
        .bind(&row.provider)
        .bind(owner)
        .execute(&mut **tx)
        .await?;
        ensure!(result.rows_affected() == 1, "设备不存在或角色不匹配");
        self.sync_native_port_claim(tx, owner, row).await?;
        if let Some(version) = row.proxy_protocol {
            self.insert_proxy_version(tx, owner, &row.path, version)
                .await?;
        }
        self.store_relay_protocol(tx, owner, row).await?;
        Ok(())
    }

    pub async fn update_native_mapping(
        &self,
        owner: &str,
        row: &Mapping,
        action: &str,
    ) -> Result<()> {
        validate_mapping(row)?;
        let mut tx = self.begin_write().await?;
        self.replace_native_mapping(&mut tx, owner, row).await?;
        self.record_mapping_write(&mut tx, owner, row, action)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn replace_native_mapping(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        row: &Mapping,
    ) -> Result<()> {
        let port = row.port.ok_or_else(|| anyhow::anyhow!("缺少原生端口"))?;
        let result = sqlx::query(&self.sql(
            "UPDATE native_routes SET label=?,kind=?,provider=?,target=?,enabled=?,port=?,udp_responses=?,udp_timeout_ms=? \
             WHERE owner=? AND path=? \
             AND EXISTS(SELECT 1 FROM devices d JOIN device_owners o ON o.device=d.id \
                        WHERE d.id=? AND d.role='provider' AND o.owner=?)",
        ))
        .bind(&row.label)
        .bind(&row.kind)
        .bind(&row.provider)
        .bind(&row.target)
        .bind(i64::from(row.enabled))
        .bind(i64::from(port))
        .bind(row.udp_policy.map_or(-1, |policy| i64::from(policy.responses)))
        .bind(row.udp_policy.map_or(-1, |policy| i64::from(policy.timeout_ms)))
        .bind(owner)
        .bind(&row.path)
        .bind(&row.provider)
        .bind(owner)
        .execute(&mut **tx)
        .await?;
        ensure!(
            result.rows_affected() == 1,
            "映射已变化或设备归属和角色无效"
        );
        self.sync_native_port_claim(tx, owner, row).await?;
        sqlx::query(&self.sql("DELETE FROM native_route_proxy_protocol WHERE owner=? AND path=?"))
            .bind(owner)
            .bind(&row.path)
            .execute(&mut **tx)
            .await?;
        if let Some(version) = row.proxy_protocol {
            self.insert_proxy_version(tx, owner, &row.path, version)
                .await?;
        }
        if row.kind == "udp" {
            sqlx::query(&self.sql("DELETE FROM native_route_health WHERE owner=? AND path=?"))
                .bind(owner)
                .bind(&row.path)
                .execute(&mut **tx)
                .await?;
        }
        self.store_relay_protocol(tx, owner, row).await?;
        Ok(())
    }

    async fn insert_proxy_version(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        path: &str,
        version: Version,
    ) -> Result<()> {
        let code = match version {
            Version::V1 => 1_i64,
            Version::V2 => 2,
        };
        sqlx::query(
            &self.sql("INSERT INTO native_route_proxy_protocol(owner,path,version) VALUES(?,?,?)"),
        )
        .bind(owner)
        .bind(path)
        .bind(code)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    pub async fn delete_native_mapping(&self, owner: &str, path: &str) -> Result<bool> {
        self.delete_route_with_binding(
            "DELETE FROM native_routes WHERE owner=? AND path=?",
            owner,
            path,
        )
        .await
    }

    pub async fn update_mapping(
        &self,
        owner: &str,
        row: &Mapping,
        action: &str,
    ) -> Result<Option<Mapping>> {
        validate_mapping(row)?;
        let previous = self.account_mapping(owner, &row.path).await?;
        let Some(previous) = previous else {
            return Ok(None);
        };
        if previous == *row {
            return Ok(Some(previous));
        }
        let mut tx = self.begin_write().await?;
        self.replace_mapping(&mut tx, owner, row).await?;
        self.record_mapping_write(&mut tx, owner, row, action)
            .await?;
        tx.commit().await?;
        Ok(Some(previous))
    }

    async fn replace_mapping(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        row: &Mapping,
    ) -> Result<()> {
        let result = sqlx::query(&self.sql(
            "UPDATE account_routes SET label=?,kind=?,provider=?,visitor=?,target=?,enabled=? \
             WHERE owner=? AND path=? \
             AND EXISTS(SELECT 1 FROM devices d JOIN device_owners o ON o.device=d.id \
                        WHERE d.id=? AND d.role='provider' AND o.owner=?) \
             AND EXISTS(SELECT 1 FROM devices d JOIN device_owners o ON o.device=d.id \
                        WHERE d.id=? AND d.role='visitor' AND o.owner=?)",
        ))
        .bind(&row.label)
        .bind(&row.kind)
        .bind(&row.provider)
        .bind(&row.visitor)
        .bind(&row.target)
        .bind(i64::from(row.enabled))
        .bind(owner)
        .bind(&row.path)
        .bind(&row.provider)
        .bind(owner)
        .bind(&row.visitor)
        .bind(owner)
        .execute(&mut **tx)
        .await?;
        ensure!(
            result.rows_affected() == 1,
            "映射已变化或设备归属和角色无效"
        );
        self.store_relay_protocol(tx, owner, row).await?;
        Ok(())
    }

    pub async fn delete_mapping(&self, owner: &str, path: &str) -> Result<bool> {
        self.delete_route_with_binding(
            "DELETE FROM account_routes WHERE owner=? AND path=?",
            owner,
            path,
        )
        .await
    }
}
