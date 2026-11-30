//! 平台分配映射的写入来源，设备发布与版本回执在同一事务内落库。

use crate::{Database, Mapping, row, validate_mapping};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::{Any, FromRow, Transaction, any::AnyRow};
use std::net::SocketAddr;
use tunnel_protocol::mapping_source::Publish;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS account_route_ownership (
    owner VARCHAR(40) NOT NULL,
    path VARCHAR(128) NOT NULL,
    provider VARCHAR(36) NOT NULL,
    allowed_targets TEXT NOT NULL,
    receipt VARCHAR(64) NOT NULL,
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES account_routes(owner,path) ON DELETE CASCADE,
    FOREIGN KEY(provider) REFERENCES devices(id)
);
"#;

pub const MAX_ALLOWED_TARGETS: usize = 32;

#[derive(Serialize)]
pub struct MappingOwnership {
    pub path: String,
    pub provider: String,
    pub allowed_targets: Vec<SocketAddr>,
    #[serde(skip)]
    receipt: String,
}

impl MappingOwnership {
    pub fn confirms(&self, publication: &Publish) -> Result<bool> {
        Ok(self.receipt == receipt(publication)?)
    }
}

pub struct PublicationAuthority<'a> {
    pub owner: &'a str,
    pub provider: &'a str,
    pub fingerprint: &'a str,
    pub expires: i64,
}

impl FromRow<'_, AnyRow> for MappingOwnership {
    fn from_row(value: &AnyRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            path: row::utf8(value, "path")?,
            provider: row::utf8(value, "provider")?,
            allowed_targets: serde_json::from_str(&row::utf8(value, "allowed_targets")?)
                .map_err(|error| sqlx::Error::Decode(Box::new(error)))?,
            receipt: row::utf8(value, "receipt")?,
        })
    }
}

pub enum PublishOutcome {
    Applied(i64),
    Conflict,
    Forbidden,
}

const GET: &str = "SELECT * FROM account_route_ownership WHERE owner=? AND path=?";

impl Database {
    pub async fn mapping_ownership(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<Option<MappingOwnership>> {
        Ok(sqlx::query_as(&self.sql(GET))
            .bind(owner)
            .bind(path)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn mapping_ownerships(&self, owner: &str) -> Result<Vec<MappingOwnership>> {
        Ok(sqlx::query_as(
            &self.sql("SELECT * FROM account_route_ownership WHERE owner=? ORDER BY path"),
        )
        .bind(owner)
        .fetch_all(&self.pool)
        .await?)
    }

    /// 平台持有映射写锁。交接改变写入来源和版本，现行路由继续使用原配置。
    pub async fn change_mapping_ownership(
        &self,
        owner: &str,
        row: &Mapping,
        expected: i64,
        targets: Option<&[SocketAddr]>,
    ) -> Result<Option<i64>> {
        let mut tx = self.pool.begin().await?;
        let (current_revision, busy) = self.ownership_revision(&mut tx, owner, &row.path).await?;
        if current_revision != expected || busy {
            return Ok(None);
        }
        sqlx::query(&self.sql("DELETE FROM account_route_ownership WHERE owner=? AND path=?"))
            .bind(owner)
            .bind(&row.path)
            .execute(&mut *tx)
            .await?;
        if let Some(targets) = targets {
            ensure!(
                row.port.is_none()
                    && matches!(row.kind.as_str(), "tcp" | "udp")
                    && !targets.is_empty()
                    && targets.len() <= MAX_ALLOWED_TARGETS,
                "映射超出委托范围"
            );
            sqlx::query(&self.sql(
                "INSERT INTO account_route_ownership(owner,path,provider,allowed_targets,receipt) \
                 VALUES(?,?,?,?,?)",
            ))
            .bind(owner)
            .bind(&row.path)
            .bind(&row.provider)
            .bind(serde_json::to_string(targets)?)
            .bind("")
            .execute(&mut *tx)
            .await?;
        }
        let revision = self.record_mapping_write(&mut tx, owner, row).await?;
        tx.commit().await?;
        Ok(Some(revision))
    }

    /// 设备发布只改变已委托映射的名称和目标，版本与业务快照一次提交。
    pub async fn publish_owned_mapping(
        &self,
        authority: PublicationAuthority<'_>,
        row: &Mapping,
        desired: &Mapping,
        publication: &Publish,
    ) -> Result<PublishOutcome> {
        validate_mapping(desired)?;
        let PublicationAuthority {
            owner,
            provider,
            fingerprint,
            expires,
        } = authority;
        let digest = receipt(publication)?;
        let mut tx = self.pool.begin().await?;
        // 与设备吊销和身份换代共用同一设备的事务围栏。
        self.lock_device(&mut tx, provider).await?;
        let now = tunnel_pki::now();
        let authorized = sqlx::query_scalar::<_, String>(&self.sql(
            "SELECT d.id FROM devices d JOIN device_owners o ON o.device=d.id \
             JOIN certificates c ON c.device=d.id LEFT JOIN device_identities i ON i.device=d.id \
             WHERE d.id=? AND o.owner=? AND d.role='provider' AND c.fingerprint=? AND c.expires>? \
             AND (i.device IS NULL OR i.fingerprint=c.fingerprint) \
             AND NOT EXISTS(SELECT 1 FROM device_revocations r WHERE r.device=d.id)",
        ))
        .bind(provider)
        .bind(owner)
        .bind(fingerprint)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
        if expires <= now || authorized.is_none() {
            return Ok(PublishOutcome::Forbidden);
        }
        let source = sqlx::query_as::<_, MappingOwnership>(&self.sql(GET))
            .bind(owner)
            .bind(&publication.path)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(source) = source.filter(|source| {
            source.provider == provider && source.allowed_targets.contains(&publication.edit.target)
        }) else {
            return Ok(PublishOutcome::Forbidden);
        };
        let previous = self.mapping_change_in(&mut tx, owner, &row.path).await?;
        if let Some(previous) = &previous
            && previous.version.operation_id == publication.request_id
        {
            return if source.receipt == digest {
                Ok(PublishOutcome::Applied(previous.applied_revision))
            } else {
                Ok(PublishOutcome::Conflict)
            };
        }
        let revision = previous
            .as_ref()
            .map_or(0, |change| change.version.revision);
        if revision != publication.expected_revision
            || previous.is_some_and(|change| change.phase.active())
        {
            return Ok(PublishOutcome::Conflict);
        }
        if row != desired {
            self.replace_mapping(&mut tx, owner, desired).await?;
        }
        let revision = self
            .record_mapping_write_id(&mut tx, owner, desired, publication.request_id)
            .await?;
        sqlx::query(
            &self.sql("UPDATE account_route_ownership SET receipt=? WHERE owner=? AND path=?"),
        )
        .bind(digest)
        .bind(owner)
        .bind(&publication.path)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(PublishOutcome::Applied(revision))
    }

    async fn ownership_revision(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        path: &str,
    ) -> Result<(i64, bool)> {
        Ok(self
            .mapping_change_in(tx, owner, path)
            .await?
            .map_or((0, false), |change| {
                (change.version.revision, change.phase.active())
            }))
    }
}

fn receipt(publication: &Publish) -> Result<String> {
    Ok(tunnel_pki::fingerprint(&serde_json::to_vec(publication)?))
}
