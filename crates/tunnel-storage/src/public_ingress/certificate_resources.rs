//! 独立SSL证书与域名绑定。
use crate::{
    Database,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
mod binding;
mod deletion;
mod issuance;
mod jobs;
mod material;
mod queue;
mod schema;
pub use issuance::CertificateIssuance;
pub use jobs::CertificateAcmeJob;
pub use material::CertificateAcmeMaterial;
pub(crate) use schema::SCHEMA;
#[derive(Clone, Serialize)]
pub struct CertificateResource {
    pub id: String,
    pub owner: String,
    pub name: String,
    pub source: String,
    pub enabled: bool,
    pub fingerprint: Option<String>,
    pub expires_at: Option<i64>,
    pub uploaded_at: Option<i64>,
    pub algorithm: Option<String>,
    pub status: String,
    pub domain_count: i64,
    pub domain_hosts: Vec<String>,
    pub revision: i64,
}

#[derive(Clone, Serialize)]
pub struct CertificateDeleteBlocker {
    pub certificate_id: String,
    pub kind: String,
    pub resource: String,
}
#[derive(Clone, Serialize)]
pub struct DomainDeleteBlocker {
    pub host: String,
    pub kind: String,
    pub resource: String,
}
macro_rules! resource_row {
    ($row:ty, $text:ident) => {
        impl FromRow<'_, $row> for CertificateResource {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                Ok(Self {
                    id: row.$text("id")?,
                    owner: row.$text("owner")?,
                    name: row.$text("name")?,
                    source: row.$text("source")?,
                    enabled: row.try_get::<i64, _>("enabled")? != 0,
                    fingerprint: row.$text("fingerprint")?,
                    expires_at: row.try_get("expires_at")?,
                    uploaded_at: row.try_get("uploaded_at")?,
                    algorithm: row.$text("algorithm")?,
                    status: row.$text("status")?,
                    domain_count: row.try_get("domain_count")?,
                    domain_hosts: Vec::new(),
                    revision: row.try_get("revision")?,
                })
            }
        }
    };
}
resource_row!(SqliteRow, try_get);
resource_row!(PgRow, try_get);
resource_row!(MySqlRow, try_get_unchecked);

impl Database {
    /// 查询独立SSL证书及其当前域名绑定数量。
    pub async fn public_certificate_resources(
        &self,
        owner: Option<&str>,
    ) -> Result<Vec<CertificateResource>> {
        let sql = if owner.is_some() {
            self.sql("SELECT c.id,c.owner,c.name,c.source,c.enabled,c.fingerprint,c.expires_at,c.uploaded_at,c.algorithm,c.status,c.revision,
             (SELECT COUNT(*) FROM public_certificate_domains d WHERE d.certificate_id=c.id) AS domain_count
             FROM public_certificates c WHERE c.owner=? ORDER BY c.name,c.id")
        } else {
            self.sql("SELECT c.id,c.owner,c.name,c.source,c.enabled,c.fingerprint,c.expires_at,c.uploaded_at,c.algorithm,c.status,c.revision,
             (SELECT COUNT(*) FROM public_certificate_domains d WHERE d.certificate_id=c.id) AS domain_count
             FROM public_certificates c ORDER BY c.name,c.id")
        };
        let mut resources: Vec<CertificateResource> = native_read!(self, pool, {
            let mut query = sqlx::query_as(sqlx::AssertSqlSafe(&*sql));
            if let Some(owner) = owner {
                query = query.bind(owner);
            }
            query.fetch_all(pool).await?
        });
        for resource in &mut resources {
            let domains = self.sql("SELECT host FROM public_certificate_domains WHERE certificate_id=? ORDER BY is_primary DESC,host");
            resource.domain_hosts = native_read!(self, pool, {
                sqlx::query_scalar(sqlx::AssertSqlSafe(&*domains))
                    .bind(&resource.id)
                    .fetch_all(pool)
                    .await?
            });
        }
        Ok(resources)
    }

    /// 新建没有证书材料的资源，材料可由后续手动上传或 ACME 流程填充。
    pub async fn create_public_certificate(
        &self,
        id: &str,
        owner: &str,
        name: &str,
        source: &str,
        enabled: bool,
    ) -> Result<bool> {
        ensure!(
            (1..=128).contains(&name.len()) && !name.trim().is_empty(),
            "证书名称无效"
        );
        ensure!(matches!(source, "manual" | "acme"), "证书来源无效");
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_owner(&mut tx, owner).await? {
            return Ok(false);
        }
        let insert = self.sql(
            "INSERT INTO public_certificates(id,owner,name,source,enabled,status,revision) VALUES(?,?,?,?,?,?,1)",
        );
        let inserted = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*insert))
                .bind(id)
                .bind(owner)
                .bind(name)
                .bind(source)
                .bind(i64::from(enabled))
                .bind("missing")
                .execute(&mut *connection)
                .await?
                .rows_affected()
                == 1
        });
        if !inserted {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// 按资源版本修改名称、来源和是否允许新关联。
    pub async fn update_public_certificate(
        &self,
        id: &str,
        owner: &str,
        name: &str,
        source: &str,
        enabled: bool,
        expected_revision: i64,
    ) -> Result<bool> {
        ensure!(
            (1..=128).contains(&name.len()) && !name.trim().is_empty(),
            "证书名称无效"
        );
        ensure!(matches!(source, "manual" | "acme"), "证书来源无效");
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_owner(&mut tx, owner).await? {
            return Ok(false);
        }
        let update = self.sql(
            "UPDATE public_certificates SET name=?,source=?,enabled=?,revision=revision+1 WHERE id=? AND owner=? AND revision=?",
        );
        let changed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*update))
                .bind(name)
                .bind(source)
                .bind(i64::from(enabled))
                .bind(id)
                .bind(owner)
                .bind(expected_revision)
                .execute(&mut *connection)
                .await?
                .rows_affected()
                == 1
        });
        if !changed {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// 查询证书是否存在且属于指定账号。
    pub async fn public_certificate_owner(&self, id: &str, owner: &str) -> Result<bool> {
        let sql = self.sql("SELECT 1 FROM public_certificates WHERE id=? AND owner=?");
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(id)
                .bind(owner)
                .fetch_optional(pool)
                .await?
                .is_some()
        }))
    }

    /// 删除没有绑定域名和历史版本的独立SSL证书。
    pub async fn delete_public_certificate(&self, id: &str, owner: &str) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_owner(&mut tx, owner).await?
            || !self.public_certificate_owner_tx(&mut tx, id, owner).await?
        {
            return Ok(false);
        }
        let sql = self.sql(
            "DELETE FROM public_certificates WHERE id=? AND owner=?
             AND NOT EXISTS(SELECT 1 FROM public_certificate_domains
                            WHERE certificate_id=? AND owner=?)
             AND NOT EXISTS(SELECT 1 FROM public_certificate_history
                            WHERE certificate_id=?)",
        );
        let changed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(id)
                .bind(owner)
                .bind(id)
                .bind(owner)
                .bind(id)
                .execute(connection)
                .await?
                .rows_affected()
                == 1
        });
        if changed {
            self.clear_issuance_state(&mut tx, id).await?;
        }
        tx.commit().await?;
        Ok(changed)
    }
}
