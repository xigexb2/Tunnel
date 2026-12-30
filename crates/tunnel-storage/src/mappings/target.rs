//! 穿透映射的扩展目标、入口策略与主记录在同一事务中保存。

use super::model::default_first_data_timeout_secs;
use crate::{
    DEFAULT_FIRST_DATA_TIMEOUT_SECS, Database, Mapping,
    repository::{NativeTransaction, native_transaction},
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use tunnel_protocol::target::TargetSettings;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS native_route_targets (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL,
    settings TEXT NOT NULL,
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES native_routes(owner,path) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS account_route_targets (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL,
    settings TEXT NOT NULL,
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES account_routes(owner,path) ON DELETE CASCADE
);";

/// 入口策略仅保存在映射扩展配置中，不进入发往客户端的目标设置。
#[derive(Deserialize, Serialize)]
pub(super) struct RouteSettings {
    #[serde(flatten)]
    pub(super) target: TargetSettings,
    #[serde(default)]
    pub(super) business_protocols: Vec<String>,
    #[serde(default = "default_first_data_timeout_secs")]
    pub(super) first_data_timeout_secs: u16,
    #[serde(default)]
    pub(super) server_speaks_first: bool,
}

/// 只保存显式覆盖项，恢复默认策略时同事务清除原入口约束。
fn encode(mapping: &Mapping) -> Result<Option<String>> {
    let target = mapping.target_settings();
    if mapping.business_protocols.is_empty()
        && mapping.first_data_timeout_secs == DEFAULT_FIRST_DATA_TIMEOUT_SECS
        && !mapping.server_speaks_first
    {
        return Ok(if target.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&target)?)
        });
    }
    Ok(Some(serde_json::to_string(&RouteSettings {
        target,
        business_protocols: mapping.business_protocols.clone(),
        first_data_timeout_secs: mapping.first_data_timeout_secs,
        server_speaks_first: mapping.server_speaks_first,
    })?))
}

/// 访问端只需要用于目标适配的设置。
pub(crate) fn decode(value: &str) -> Result<TargetSettings, sqlx::Error> {
    Ok(decode_route(value)?.target)
}

/// 三种数据库使用同一份映射扩展配置。
pub(super) fn decode_route(value: &str) -> Result<RouteSettings, sqlx::Error> {
    serde_json::from_str(value).map_err(|source| sqlx::Error::ColumnDecode {
        index: "target_settings".to_owned(),
        source: Box::new(source),
    })
}

impl Database {
    pub(crate) async fn save_mapping_target(
        &self,
        transaction: &mut NativeTransaction,
        owner: &str,
        mapping: &Mapping,
    ) -> Result<()> {
        let table = if mapping.port.is_some() {
            "native_route_targets"
        } else {
            "account_route_targets"
        };
        let delete = format!("DELETE FROM {table} WHERE owner=? AND path=?");
        let delete = self.adapt_sql(&delete);
        native_transaction!(transaction, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*delete))
                .bind(owner)
                .bind(&mapping.path)
                .execute(connection)
                .await?;
        });
        let Some(settings) = encode(mapping)? else {
            return Ok(());
        };
        let insert = format!("INSERT INTO {table}(owner,path,settings) VALUES(?,?,?)");
        let insert = self.adapt_sql(&insert);
        native_transaction!(transaction, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*insert))
                .bind(owner)
                .bind(&mapping.path)
                .bind(&settings)
                .execute(connection)
                .await?;
        });
        Ok(())
    }
}
