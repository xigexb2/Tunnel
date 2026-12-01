//! 映射编辑与删除始终限定账号，并重新校验映射两端的设备关系。

use crate::{Database, Mapping, validate_mapping};
use anyhow::{Result, ensure};
use sqlx::{Any, Transaction};
use tunnel_protocol::proxy_protocol::Version;

mod declarative;
pub(crate) mod lifecycle;
pub(crate) mod native_ports;
pub(crate) mod ownership;
mod read;
pub(crate) mod relay_compression;
pub(crate) mod relay_protocol;
pub(crate) mod route_quota;

impl Database {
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
