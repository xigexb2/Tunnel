//! 仅显式选定的中继协议需要持久化，历史记录沿用提供端配置。

use crate::{Database, Mapping};
use anyhow::Result;
use sqlx::{Any, Transaction, any::AnyRow};
use std::collections::HashMap;
use tunnel_protocol::relay_protocol::RelayProtocol;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS account_route_relay_protocols (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, protocol VARCHAR(9) NOT NULL,
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES account_routes(owner,path) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS native_route_relay_protocols (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, protocol VARCHAR(9) NOT NULL,
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES native_routes(owner,path) ON DELETE CASCADE
);";

pub(crate) const ACCOUNT_SELECT: &str = "SELECT r.*,COALESCE(p.protocol,'') AS relay_protocol, \
    COALESCE(c.enabled,-1) AS relay_compression, COALESCE(m.applied_revision,0) AS runtime_revision FROM account_routes r \
    LEFT JOIN account_route_relay_protocols p ON p.owner=r.owner AND p.path=r.path \
    LEFT JOIN account_route_relay_compression c ON c.owner=r.owner AND c.path=r.path \
    LEFT JOIN mapping_config_changes m ON m.owner=r.owner AND m.path=r.path";

pub(crate) const NATIVE_SELECT: &str = "SELECT r.*,COALESCE(p.version,0) AS proxy_version, \
    COALESCE(t.protocol,'') AS relay_protocol, COALESCE(c.enabled,-1) AS relay_compression \
    ,COALESCE(m.applied_revision,0) AS runtime_revision \
    FROM native_routes r \
    LEFT JOIN native_route_proxy_protocol p ON p.owner=r.owner AND p.path=r.path \
    LEFT JOIN native_route_relay_protocols t ON t.owner=r.owner AND t.path=r.path \
    LEFT JOIN native_route_relay_compression c ON c.owner=r.owner AND c.path=r.path \
    LEFT JOIN mapping_config_changes m ON m.owner=r.owner AND m.path=r.path";

pub(crate) fn decode(row: &AnyRow) -> Result<Option<RelayProtocol>, sqlx::Error> {
    let protocol = crate::row::utf8(row, "relay_protocol")?;
    if protocol.is_empty() {
        return Ok(None);
    }
    protocol
        .parse()
        .map(Some)
        .map_err(|source| sqlx::Error::ColumnDecode {
            index: "relay_protocol".to_owned(),
            source: Box::new(source),
        })
}

impl Database {
    /// 批量读取当前映射列表的附加提供端，单批最多 3500 项。
    pub async fn native_mapping_providers(
        &self,
        owner: &str,
    ) -> Result<HashMap<String, Vec<String>>> {
        let rows = sqlx::query_as::<_, (String, String)>(&self.sql(
            "SELECT b.path,b.provider FROM native_route_backends b \
             JOIN (SELECT owner,path FROM native_routes WHERE owner=? ORDER BY path LIMIT 500) r \
             ON b.owner=r.owner AND b.path=r.path",
        ))
        .bind(owner)
        .fetch_all(self.read_pool())
        .await?;
        let mut providers: HashMap<String, Vec<String>> = HashMap::new();
        for (path, provider) in rows {
            providers.entry(path).or_default().push(provider);
        }
        Ok(providers)
    }

    pub(crate) async fn store_relay_protocol(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        mapping: &Mapping,
    ) -> Result<()> {
        let table = if mapping.port.is_some() {
            "native_route_relay_protocols"
        } else {
            "account_route_relay_protocols"
        };
        let delete = format!("DELETE FROM {table} WHERE owner=? AND path=?");
        sqlx::query(&self.adapt_sql(&delete))
            .bind(owner)
            .bind(&mapping.path)
            .execute(&mut **tx)
            .await?;
        if let Some(protocol) = mapping.relay_protocol {
            let insert = format!("INSERT INTO {table}(owner,path,protocol) VALUES(?,?,?)");
            sqlx::query(&self.adapt_sql(&insert))
                .bind(owner)
                .bind(&mapping.path)
                .bind(protocol.name())
                .execute(&mut **tx)
                .await?;
        }
        self.store_relay_compression(tx, owner, mapping).await
    }
}
