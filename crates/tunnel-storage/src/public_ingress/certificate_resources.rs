//! 独立SSL证书与域名绑定。
use crate::{
    Database,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::Row;

mod binding;
mod deletion;
mod issuance;
mod jobs;
mod listing;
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
    pub renewal_at: Option<i64>,
    pub uploaded_at: Option<i64>,
    pub algorithm: Option<String>,
    pub status: String,
    pub downloadable: bool,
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

impl Database {
    /// 创建时确定证书来源，后续只能通过该来源写入材料。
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

    /// 仅修改名称和是否允许新关联，来源及版本必须与创建的资源一致。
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
            "UPDATE public_certificates SET name=?,enabled=?,revision=revision+1
             WHERE id=? AND owner=? AND source=? AND revision=?",
        );
        let changed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*update))
                .bind(name)
                .bind(i64::from(enabled))
                .bind(id)
                .bind(owner)
                .bind(source)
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

    /// 按账号查询创建时选定的来源，不加载证书材料或签发凭据。
    pub async fn public_certificate_source(&self, id: &str, owner: &str) -> Result<Option<String>> {
        let sql = self.sql("SELECT source FROM public_certificates WHERE id=? AND owner=?");
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(id)
                .bind(owner)
                .fetch_optional(pool)
                .await?
                .map(|row| row.try_get_unchecked::<String, _>("source"))
                .transpose()?
        }))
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
    pub async fn delete_public_certificate(
        &self,
        id: &str,
        owner: &str,
        revision: i64,
    ) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        // 与任务领取共用账号锁，提交删除前再次核对版本和租约，避免删除正在签发的证书。
        let Some(config) = self.lock_certificate_config(&mut tx, id, owner).await? else {
            return Ok(false);
        };
        if config.resource_revision != revision
            || matches!(
                self.certificate_schedule(&mut tx, id)
                    .await?
                    .status(tunnel_pki::now()),
                "running" | "scheduled"
            )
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
