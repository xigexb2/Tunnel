//! 仅显式选定的中继协议需要持久化，历史记录沿用提供端配置。

use crate::repository::{NativeTransaction, native_transaction};
use crate::{Database, Mapping};
use anyhow::Result;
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
    COALESCE(c.enabled,-1) AS relay_compression, COALESCE(m.applied_revision,0) AS runtime_revision, \
    COALESCE(x.settings,'{}') AS target_settings FROM account_routes r \
    LEFT JOIN account_route_targets x ON x.owner=r.owner AND x.path=r.path \
    LEFT JOIN account_route_relay_protocols p ON p.owner=r.owner AND p.path=r.path \
    LEFT JOIN account_route_relay_compression c ON c.owner=r.owner AND c.path=r.path \
    LEFT JOIN mapping_config_changes m ON m.owner=r.owner AND m.path=r.path";

pub(crate) const NATIVE_SELECT: &str = "SELECT r.owner,r.path,r.label,r.note,r.kind,COALESCE(r.provider,'server') AS provider, \
    r.target,r.enabled,r.apply_global_security_group,r.apply_client_security_group,r.port,r.udp_responses,r.udp_timeout_ms,COALESCE(p.version,0) AS proxy_version, \
    COALESCE(t.protocol,'') AS relay_protocol, COALESCE(c.enabled,-1) AS relay_compression \
    ,COALESCE(m.applied_revision,0) AS runtime_revision, \
    COALESCE(x.settings,'{}') AS target_settings \
    FROM native_routes r \
    LEFT JOIN native_route_targets x ON x.owner=r.owner AND x.path=r.path \
    LEFT JOIN native_route_proxy_protocol p ON p.owner=r.owner AND p.path=r.path \
    LEFT JOIN native_route_relay_protocols t ON t.owner=r.owner AND t.path=r.path \
    LEFT JOIN native_route_relay_compression c ON c.owner=r.owner AND c.path=r.path \
    LEFT JOIN mapping_config_changes m ON m.owner=r.owner AND m.path=r.path";

pub(super) fn decode(protocol: &str) -> Result<Option<RelayProtocol>, sqlx::Error> {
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
    pub(crate) async fn store_relay_protocol(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        mapping: &Mapping,
    ) -> Result<()> {
        let table = if mapping.port.is_some() {
            "native_route_relay_protocols"
        } else {
            "account_route_relay_protocols"
        };
        let delete = format!("DELETE FROM {table} WHERE owner=? AND path=?");
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*self.adapt_sql(&delete)))
                .bind(owner)
                .bind(&mapping.path)
                .execute(connection)
                .await?;
        });
        if let Some(protocol) = mapping.relay_protocol {
            let insert = format!("INSERT INTO {table}(owner,path,protocol) VALUES(?,?,?)");
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*self.adapt_sql(&insert)))
                    .bind(owner)
                    .bind(&mapping.path)
                    .bind(protocol.name())
                    .execute(connection)
                    .await?;
            });
        }
        self.store_relay_compression(tx, owner, mapping).await
    }
}
