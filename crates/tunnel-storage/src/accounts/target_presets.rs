//! 按账号保存穿透目标预设，通过版本号防止多端编辑覆盖

use crate::{
    Database,
    accounts::ACCESS_AUDIT,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr};
use tunnel_protocol::validate_target_endpoint;
use uuid::Uuid;

mod service_ports;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS account_target_presets (
    owner VARCHAR(40) PRIMARY KEY, revision BIGINT NOT NULL CHECK(revision > 0),
    addresses TEXT NOT NULL, ports TEXT NOT NULL,
    FOREIGN KEY(owner) REFERENCES accounts(username) ON DELETE CASCADE
);";
pub const MAX_PRESET_ENTRIES: usize = 100;
pub const MAX_PRESET_LABEL: usize = 60;

/// 按账号保存的目标地址和端口集合，以修订号检测并发覆盖
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetPresets {
    pub revision: u32,
    pub addresses: Vec<TargetAddressPreset>,
    pub ports: Vec<TargetPortPreset>,
}

/// 带显示名称的目标主机名或 IP 地址
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetAddressPreset {
    pub label: String,
    pub host: String,
}

/// 带显示名称的目标端口，端口必须非零
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetPortPreset {
    pub label: String,
    pub port: u16,
}

impl Default for TargetPresets {
    fn default() -> Self {
        let ports = [
            ("HTTP", 80),
            ("HTTPS", 443),
            ("MySQL", 3306),
            ("PostgreSQL", 5432),
            ("Redis", 6379),
            ("Kibana", 5601),
            ("Elasticsearch", 9200),
            ("MinIO API", 9000),
        ]
        .into_iter()
        .map(|(label, port)| TargetPortPreset {
            label: label.to_owned(),
            port,
        })
        .collect();
        Self {
            revision: 0,
            addresses: Vec::new(),
            ports,
        }
    }
}

impl TargetPresets {
    /// 校验并规范化名称、地址及端口，失败时不能保存该集合
    pub fn normalize(mut self) -> Result<Self, &'static str> {
        if self.addresses.len() > MAX_PRESET_ENTRIES || self.ports.len() > MAX_PRESET_ENTRIES {
            return Err("目的地址和服务端口各最多保存 100 条");
        }
        let mut hosts = HashSet::with_capacity(self.addresses.len());
        for item in &mut self.addresses {
            item.label = normalize_label(&item.label)?;
            item.host = normalize_host(&item.host)?;
            if !hosts.insert(item.host.as_str()) {
                return Err("目的地址不能重复");
            }
        }
        let mut ports = HashSet::with_capacity(self.ports.len());
        for item in &mut self.ports {
            item.label = normalize_label(&item.label)?;
            if item.port == 0 {
                return Err("服务端口须在 1–65535");
            }
            if !ports.insert(item.port) {
                return Err("服务端口不能重复");
            }
        }
        Ok(self)
    }
}

fn normalize_label(label: &str) -> Result<String, &'static str> {
    let trimmed = label.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_PRESET_LABEL
        || label.chars().any(char::is_control)
    {
        return Err("名称须包含 1 至 60 个字符且不能包含控制字符");
    }
    Ok(trimmed.to_owned())
}

fn normalize_host(host: &str) -> Result<String, &'static str> {
    const INVALID: &str = "目的地址须为 IPv4、IPv6 或主机名，不能包含端口";
    let host = host.trim();
    let address = if let Some(bracketed) = host.strip_prefix('[') {
        let Some(bracketed) = bracketed.strip_suffix(']') else {
            return Err(INVALID);
        };
        match bracketed.parse::<IpAddr>() {
            Ok(IpAddr::V6(address)) => Some(IpAddr::V6(address)),
            _ => return Err(INVALID),
        }
    } else {
        host.parse::<IpAddr>().ok()
    };
    if let Some(address) = address {
        validate_target_endpoint(&std::net::SocketAddr::new(address, 1).to_string())
            .map_err(|_| INVALID)?;
        return Ok(address.to_string());
    }
    validate_target_endpoint(&format!("{host}:1")).map_err(|_| INVALID)?;
    Ok(host.to_ascii_lowercase())
}

impl Database {
    /// 为新建账号写入初始预设，随账号事务一并提交。
    pub(super) async fn seed_target_presets(
        &self,
        transaction: &mut NativeTransaction,
        owner: &str,
    ) -> Result<()> {
        let ports = serde_json::to_string(&service_ports::default_ports())?;
        native_transaction!(transaction, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO account_target_presets(owner,revision,addresses,ports) VALUES(?,1,'[]',?)",
            )))
            .bind(owner)
            .bind(&ports)
            .execute(connection)
            .await?;
        });
        Ok(())
    }

    /// 读取账号目标预设，无个人记录时返回服务内置值
    pub async fn target_presets(&self, owner: &str) -> Result<TargetPresets> {
        let row: Option<(i64, String, String)> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT revision,addresses,ports FROM account_target_presets WHERE owner=?",
            )))
            .bind(owner)
            .fetch_optional(pool)
            .await?
        });
        match row {
            Some((revision, addresses, ports)) => Ok(TargetPresets {
                revision: revision.try_into()?,
                addresses: serde_json::from_str(&addresses)?,
                ports: serde_json::from_str(&ports)?,
            }),
            None => Ok(TargetPresets::default()),
        }
    }

    /// 保存完整预设，并把审计记录与同一版本的更新一起提交
    pub async fn save_target_presets(
        &self,
        owner: &str,
        mut input: TargetPresets,
        now_ms: i64,
    ) -> Result<Option<TargetPresets>> {
        let Some(next) = input.revision.checked_add(1) else {
            return Ok(None);
        };
        let addresses = serde_json::to_string(&input.addresses)?;
        let ports = serde_json::to_string(&input.ports)?;
        let mut transaction = self.begin_native_write().await?;
        let changed = native_transaction!(&mut transaction, connection, {
            if input.revision == 0 {
                let inserted = sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "INSERT INTO account_target_presets(owner,revision,addresses,ports) VALUES(?,?,?,?)",
                )))
                .bind(owner)
                .bind(i64::from(next))
                .bind(&addresses)
                .bind(&ports)
                .execute(connection)
                .await;
                match inserted {
                    Ok(_) => true,
                    Err(sqlx::Error::Database(error)) if error.is_unique_violation() => false,
                    Err(error) => return Err(error.into()),
                }
            } else {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "UPDATE account_target_presets SET revision=?,addresses=?,ports=? WHERE owner=? AND revision=?",
                )))
                .bind(i64::from(next))
                .bind(&addresses)
                .bind(&ports)
                .bind(owner)
                .bind(i64::from(input.revision))
                .execute(connection)
                .await?
                .rows_affected()
                    == 1
            }
        });
        if !changed {
            return Ok(None);
        }
        native_transaction!(&mut transaction, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(ACCESS_AUDIT)))
                .bind(now_ms)
                .bind(Uuid::new_v4().to_string())
                .bind(owner)
                .bind(owner)
                .bind("target_presets_updated")
                .execute(connection)
                .await?;
        });
        transaction.commit().await?;
        input.revision = next;
        Ok(Some(input))
    }
}
