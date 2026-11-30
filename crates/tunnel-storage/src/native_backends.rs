//! 持久化原生映射的有序后端和主动探测策略。

use crate::configuration_history::{Operation, Phase};
use crate::{Database, Mapping, PublicHealthCheck, PublicKind, row};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::{collections::HashSet, net::SocketAddr};
use uuid::Uuid;

mod history;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS native_route_backends (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL,
    member_order BIGINT NOT NULL CHECK(member_order BETWEEN 1 AND 7),
    provider VARCHAR(36) NOT NULL, target VARCHAR(80) NOT NULL,
    PRIMARY KEY(owner,path,member_order), UNIQUE(owner,path,provider,target),
    FOREIGN KEY(owner,path) REFERENCES native_routes(owner,path) ON DELETE CASCADE,
    FOREIGN KEY(provider) REFERENCES devices(id)
);
"#;

const MAX_EXTRA_BACKENDS: usize = 7;

pub(super) const HEALTH_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS native_route_health (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, config TEXT NOT NULL,
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES native_routes(owner,path) ON DELETE CASCADE
);
"#;

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeBackend {
    pub provider: String,
    pub target: SocketAddr,
}

impl NativeBackend {
    pub fn normalize(&mut self) -> Result<()> {
        self.provider = Uuid::parse_str(&self.provider)?.to_string();
        tunnel_protocol::validate_target(self.target)
    }
}

/// 校验主目标与附加目标的组合，配置变更和恢复监听共用此约束。
pub fn validate_native_backends(mapping: &Mapping, backends: &[NativeBackend]) -> Result<()> {
    if backends.is_empty() {
        return Ok(());
    }
    ensure!(
        mapping.port.is_some() && matches!(mapping.kind.as_str(), "tcp" | "udp"),
        "仅原生 TCP 和 UDP 映射支持多个目标"
    );
    ensure!(
        backends.len() <= MAX_EXTRA_BACKENDS,
        "原生映射最多配置 8 个目标"
    );
    let mut seen = HashSet::with_capacity(backends.len() + 1);
    seen.insert((Uuid::parse_str(&mapping.provider)?, mapping.target.parse()?));
    for backend in backends {
        tunnel_protocol::validate_target(backend.target)?;
        ensure!(
            seen.insert((Uuid::parse_str(&backend.provider)?, backend.target)),
            "原生映射目标重复"
        );
    }
    Ok(())
}

pub fn normalize_native_health(mapping: &Mapping, health: &mut PublicHealthCheck) -> Result<()> {
    ensure!(
        mapping.port.is_some() && mapping.kind == "tcp",
        "原生健康检查需要 TCP 映射"
    );
    health.normalize(PublicKind::Http)
}

impl Database {
    pub async fn native_route_backends(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<Vec<NativeBackend>> {
        let rows = sqlx::query(&self.sql(
            "SELECT provider,target FROM native_route_backends WHERE owner=? AND path=? \
             ORDER BY member_order",
        ))
        .bind(owner)
        .bind(path)
        .fetch_all(self.read_pool())
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(NativeBackend {
                    provider: row.try_get("provider")?,
                    target: row::utf8(&row, "target")?.parse()?,
                })
            })
            .collect()
    }

    pub async fn native_route_health(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<Option<PublicHealthCheck>> {
        let row = sqlx::query(
            &self.sql("SELECT config FROM native_route_health WHERE owner=? AND path=?"),
        )
        .bind(owner)
        .bind(path)
        .fetch_optional(self.read_pool())
        .await?;
        row.map(|row| Ok(serde_json::from_str(&row::utf8(&row, "config")?)?))
            .transpose()
    }

    /// 在同一事务内替换成员，并在写入时核对设备归属和角色。
    pub async fn save_native_route_backends(
        &self,
        operation: &Operation<'_>,
        mapping: &Mapping,
        backends: &[NativeBackend],
        health: Option<&PublicHealthCheck>,
    ) -> Result<()> {
        let owner = operation.owner;
        validate_native_backends(mapping, backends)?;
        let health = health
            .cloned()
            .map(|mut health| {
                normalize_native_health(mapping, &mut health)?;
                serde_json::to_string(&health).map_err(anyhow::Error::from)
            })
            .transpose()?;
        let mut tx = self.begin_write().await?;
        sqlx::query(&self.sql("DELETE FROM native_route_backends WHERE owner=? AND path=?"))
            .bind(owner)
            .bind(&mapping.path)
            .execute(&mut **tx)
            .await?;
        let add = self.sql(
            "INSERT INTO native_route_backends(owner,path,member_order,provider,target) \
             SELECT r.owner,r.path,?,d.id,? FROM native_routes r \
             JOIN device_owners o ON o.owner=r.owner AND o.device=? \
             JOIN devices d ON d.id=o.device AND d.role='provider' \
             WHERE r.owner=? AND r.path=? AND r.kind=?",
        );
        for (index, backend) in backends.iter().enumerate() {
            let inserted = sqlx::query(&add)
                .bind((index + 1) as i64)
                .bind(backend.target.to_string())
                .bind(&backend.provider)
                .bind(owner)
                .bind(&mapping.path)
                .bind(&mapping.kind)
                .execute(&mut **tx)
                .await?;
            ensure!(inserted.rows_affected() == 1, "请选择本账号的提供端");
        }
        sqlx::query(&self.sql("DELETE FROM native_route_health WHERE owner=? AND path=?"))
            .bind(owner)
            .bind(&mapping.path)
            .execute(&mut **tx)
            .await?;
        if let Some(health) = health {
            let inserted = sqlx::query(&self.sql(
                "INSERT INTO native_route_health(owner,path,config) \
                 SELECT owner,path,? FROM native_routes WHERE owner=? AND path=? AND kind='tcp'",
            ))
            .bind(health)
            .bind(owner)
            .bind(&mapping.path)
            .execute(&mut **tx)
            .await?;
            ensure!(inserted.rows_affected() == 1, "原生 TCP 映射已变化");
        }
        self.supersede_pending_native_group(&mut tx, operation)
            .await?;
        self.append_configuration_event(&mut tx, operation, Phase::Persisted, "", "group_saved")
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
