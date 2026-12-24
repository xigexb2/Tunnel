//! 独立公网证书资源与域名绑定。
use crate::{
    Database,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
mod deletion;
mod material;
mod schema;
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
pub struct CertificateIssuance {
    pub provider: String,
    pub enabled: bool,
    pub email: String,
    pub dns_provider: Option<String>,
    pub credentials_configured: bool,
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
    /// 查询独立证书资源及其当前域名绑定数量。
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

    /// 读取独立证书的签发配置，密文只返回是否已配置。
    pub async fn public_certificate_issuance(
        &self,
        id: &str,
        owner: &str,
    ) -> Result<Option<CertificateIssuance>> {
        let sql = self.sql(
            "SELECT issuance_provider,issuance_enabled,issuance_email,issuance_dns_provider,
                    issuance_sealed_credentials,issuance_revision
             FROM public_certificates WHERE id=? AND owner=?",
        );
        native_read!(self, pool, {
            let Some(row) = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(id)
                .bind(owner)
                .fetch_optional(pool)
                .await?
            else {
                return Ok(None);
            };
            let provider: Option<String> = row.try_get("issuance_provider")?;
            let Some(provider) = provider else {
                return Ok(None);
            };
            Ok(Some(CertificateIssuance {
                provider,
                enabled: row
                    .try_get::<i64, _>("issuance_enabled")
                    .unwrap_or_default()
                    != 0,
                email: row.try_get("issuance_email").unwrap_or_default(),
                dns_provider: row.try_get("issuance_dns_provider")?,
                credentials_configured: row
                    .try_get::<Option<String>, _>("issuance_sealed_credentials")?
                    .is_some_and(|value| !value.is_empty()),
                revision: row.try_get("issuance_revision")?,
            }))
        })
    }

    /// 保存独立证书签发配置。凭据参数为 None 时保留原密文，Some(None) 时清除。
    pub async fn save_public_certificate_issuance(
        &self,
        id: &str,
        owner: &str,
        provider: &str,
        enabled: bool,
        email: &str,
        dns_provider: Option<&str>,
        sealed_credentials: Option<Option<&str>>,
        expected_revision: i64,
    ) -> Result<bool> {
        ensure!(matches!(provider, "dns01" | "http01"), "签发验证方式无效");
        ensure!(
            (1..=254).contains(&email.len()) && email.contains('@'),
            "签发联系邮箱无效"
        );
        if provider == "dns01" {
            ensure!(
                dns_provider.is_some_and(|value| !value.trim().is_empty()),
                "DNS-01 需要指定 DNS 服务商"
            );
        } else {
            ensure!(dns_provider.is_none(), "HTTP-01 不需要 DNS 服务商");
        }
        let mut tx = self.begin_native_write().await?;
        let changed = if let Some(credentials) = sealed_credentials {
            let sql = self.sql(
                "UPDATE public_certificates SET issuance_provider=?,issuance_enabled=?,issuance_email=?,
                 issuance_dns_provider=?,issuance_sealed_credentials=?,issuance_revision=issuance_revision+1
                 WHERE id=? AND owner=? AND issuance_revision=?",
            );
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*sql))
                    .bind(provider)
                    .bind(i64::from(enabled))
                    .bind(email)
                    .bind(dns_provider)
                    .bind(credentials)
                    .bind(id)
                    .bind(owner)
                    .bind(expected_revision)
                    .execute(connection)
                    .await?
                    .rows_affected()
                    == 1
            })
        } else {
            let sql = self.sql(
                "UPDATE public_certificates SET issuance_provider=?,issuance_enabled=?,issuance_email=?,
                 issuance_dns_provider=?,issuance_revision=issuance_revision+1
                 WHERE id=? AND owner=? AND issuance_revision=?",
            );
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*sql))
                    .bind(provider)
                    .bind(i64::from(enabled))
                    .bind(email)
                    .bind(dns_provider)
                    .bind(id)
                    .bind(owner)
                    .bind(expected_revision)
                    .execute(connection)
                    .await?
                    .rows_affected()
                    == 1
            })
        };
        if changed {
            tx.commit().await?;
        }
        Ok(changed)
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

    /// 更新证书资源名称、来源和域名集合，并用 revision 防止并发覆盖。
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

    /// 将域名绑定到证书。一个域名只能有一个当前证书。
    pub async fn bind_public_certificate_domain(
        &self,
        id: &str,
        host: &str,
        owner: &str,
        primary: bool,
    ) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_domain(&mut tx, host, owner).await? {
            return Ok(false);
        }
        let current_sql = self
            .sql("SELECT certificate_id FROM public_certificate_domains WHERE host=? AND owner=?");
        let current = native_transaction!(&mut tx, connection, {
            sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(&*current_sql))
                .bind(host)
                .bind(owner)
                .fetch_optional(&mut *connection)
                .await?
        });
        let allowed = if current.as_deref() == Some(id) {
            self.public_certificate_owner_tx(&mut tx, id, owner).await?
        } else {
            self.public_certificate_enabled_tx(&mut tx, id, owner)
                .await?
        };
        if !allowed {
            return Ok(false);
        }
        let changed = native_transaction!(&mut tx, connection, {
            let delete =
                self.sql("DELETE FROM public_certificate_domains WHERE host=? AND owner=?");
            sqlx::query(sqlx::AssertSqlSafe(&*delete))
                .bind(host)
                .bind(owner)
                .execute(&mut *connection)
                .await?;
            let insert = self.sql(
                "INSERT INTO public_certificate_domains(certificate_id,host,owner,is_primary) VALUES(?,?,?,?)",
            );
            sqlx::query(sqlx::AssertSqlSafe(&*insert))
                .bind(id)
                .bind(host)
                .bind(owner)
                .bind(i64::from(primary))
                .execute(connection)
                .await?
                .rows_affected()
                == 1
        });
        tx.commit().await?;
        Ok(changed)
    }

    pub(crate) async fn public_certificate_owner_tx(
        &self,
        tx: &mut crate::NativeTransaction,
        id: &str,
        owner: &str,
    ) -> Result<bool> {
        let sql = self.sql("SELECT 1 FROM public_certificates WHERE id=? AND owner=?");
        Ok(native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(id)
                .bind(owner)
                .fetch_optional(connection)
                .await?
                .is_some()
        }))
    }

    pub(crate) async fn public_certificate_enabled_tx(
        &self,
        tx: &mut crate::NativeTransaction,
        id: &str,
        owner: &str,
    ) -> Result<bool> {
        let sql =
            self.sql("SELECT 1 FROM public_certificates WHERE id=? AND owner=? AND enabled=1");
        Ok(native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(id)
                .bind(owner)
                .fetch_optional(connection)
                .await?
                .is_some()
        }))
    }

    /// 解除域名与证书关系，保留证书资源供其他域名继续使用。
    pub async fn unbind_public_certificate_domain(&self, host: &str, owner: &str) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_domain(&mut tx, host, owner).await? {
            return Ok(false);
        }
        let sql = self.sql("DELETE FROM public_certificate_domains WHERE host=? AND owner=?");
        let changed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(host)
                .bind(owner)
                .execute(connection)
                .await?
                .rows_affected()
                == 1
        });
        tx.commit().await?;
        Ok(changed)
    }

    /// 删除没有绑定域名和历史版本的独立证书资源。
    pub async fn delete_public_certificate(&self, id: &str, owner: &str) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        if !self.public_certificate_owner_tx(&mut tx, id, owner).await? {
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
        tx.commit().await?;
        Ok(changed)
    }
}
