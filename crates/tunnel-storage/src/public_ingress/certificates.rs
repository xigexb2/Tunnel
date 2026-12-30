//! 保存经过校验的公网证书，并将私钥密文绑定到域名及其归属。

mod history;

use crate::{
    Database, NativeTransaction,
    notifications::AlertRule,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};

pub(crate) const CERTIFICATE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS public_domain_certificates (
    host VARCHAR(253) PRIMARY KEY, owner VARCHAR(40) NOT NULL,
    resource_id VARCHAR(64) NOT NULL, fingerprint VARCHAR(64) NOT NULL,
    expires_at BIGINT NOT NULL, uploaded_at BIGINT NOT NULL,
    certificate_pem TEXT NOT NULL, sealed_key TEXT NOT NULL,
    UNIQUE(owner,resource_id),
    FOREIGN KEY(host,owner) REFERENCES public_domains(host,owner) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS public_domain_certificate_history (
    host VARCHAR(253) NOT NULL, owner VARCHAR(40) NOT NULL,
    replacement_order BIGINT NOT NULL CHECK(replacement_order>0),
    resource_id VARCHAR(64) NOT NULL, fingerprint VARCHAR(64) NOT NULL,
    expires_at BIGINT NOT NULL, uploaded_at BIGINT NOT NULL,
    certificate_pem TEXT NOT NULL, sealed_key TEXT NOT NULL,
    PRIMARY KEY(host,owner,replacement_order),
    UNIQUE(host,owner,fingerprint),
    FOREIGN KEY(host,owner) REFERENCES public_domains(host,owner) ON DELETE CASCADE
);
"#;

/// 公网域名的 TLS 证书摘要和有效期
#[derive(Clone, Serialize)]
pub struct DomainCertificate {
    pub resource_id: String,
    pub fingerprint: String,
    pub expires_at: i64,
    pub uploaded_at: i64,
}

impl DomainCertificate {
    /// 返回SSL证书的稳定管理标识
    pub fn resource_id(host: &str) -> String {
        tunnel_pki::fingerprint(host.as_bytes())
    }
}

/// 提供给已授权操作的证书链与关联私钥
pub struct DomainCertificateMaterial {
    pub certificate_pem: String,
    pub sealed_key: String,
}

/// 用于评估公网证书健康状态的域名及有效期信息
pub struct DomainCertificateObservation {
    pub resource_id: String,
    pub host: Option<String>,
    pub expires_at: Option<i64>,
}

macro_rules! rows {
    ($row:ty, $text:ident) => {
        impl FromRow<'_, $row> for DomainCertificate {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                Ok(Self {
                    resource_id: row.$text("resource_id")?,
                    fingerprint: row.$text("fingerprint")?,
                    expires_at: row.try_get("expires_at")?,
                    uploaded_at: row.try_get("uploaded_at")?,
                })
            }
        }

        impl FromRow<'_, $row> for DomainCertificateMaterial {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                Ok(Self {
                    certificate_pem: row.$text("certificate_pem")?,
                    sealed_key: row.$text("sealed_key")?,
                })
            }
        }

        impl FromRow<'_, $row> for DomainCertificateObservation {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                Ok(Self {
                    resource_id: row.$text("resource_id")?,
                    host: row.$text("host")?,
                    expires_at: row.try_get("expires_at")?,
                })
            }
        }
    };
}

rows!(SqliteRow, try_get);
rows!(PgRow, try_get);
rows!(MySqlRow, try_get_unchecked);

impl Database {
    /// 域名上传只允许未绑定域名或手动证书，不能覆盖自动签发的资源。
    pub async fn put_domain_certificates(
        &self,
        owner: &str,
        certificate_id: Option<&str>,
        members: &[(String, DomainCertificate, DomainCertificateMaterial)],
        resource: Option<&DomainCertificateMaterial>,
    ) -> Result<bool> {
        if members.is_empty() {
            return Ok(false);
        }
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_owner(&mut tx, owner).await? {
            return Ok(false);
        }
        if let Some(id) = certificate_id {
            let count = self.native_count_sql(
                "FROM public_certificate_domains b JOIN public_certificates c
                 ON c.id=b.certificate_id AND c.owner=b.owner
                 WHERE b.owner=? AND b.certificate_id=? AND c.source='manual'",
            );
            let total = native_transaction!(&mut tx, connection, {
                sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*count))
                    .bind(owner)
                    .bind(id)
                    .fetch_one(connection)
                    .await?
            });
            if total != members.len() as i64 {
                return Ok(false);
            }
        }
        for (host, certificate, material) in members {
            if !self.lock_acme_domain(&mut tx, host, owner).await?
                || !self
                    .certificate_binding_matches(&mut tx, host, owner, certificate_id)
                    .await?
                || !self
                    .replace_domain_certificate(&mut tx, host, owner, certificate, material)
                    .await?
            {
                return Ok(false);
            }
            if let Some(id) = certificate_id {
                self.record_deployment(&mut tx, id, host, owner, material)
                    .await?;
            } else {
                self.update_acme_after_manual_certificate(&mut tx, host, owner, Some(certificate))
                    .await?;
            }
        }
        let (host, certificate, _) = &members[0];
        if let Some(id) = certificate_id {
            let Some(resource) = resource else {
                return Ok(false);
            };
            self.store_public_certificate_material(&mut tx, id, &certificate.fingerprint, resource)
                .await?;
        }
        self.sync_public_certificate_metadata_tx(
            &mut tx,
            host,
            owner,
            &certificate.fingerprint,
            certificate.expires_at,
            certificate.uploaded_at,
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    pub(super) async fn certificate_binding_matches(
        &self,
        tx: &mut NativeTransaction,
        host: &str,
        owner: &str,
        certificate_id: Option<&str>,
    ) -> Result<bool> {
        let sql = match certificate_id {
            Some(_) => self.sql(
                "SELECT 1 FROM public_certificate_domains
                 WHERE certificate_id=? AND host=? AND owner=?",
            ),
            None => self.sql(
                "SELECT 1 FROM public_certificate_domains
                 WHERE host=? AND owner=?",
            ),
        };
        Ok(native_transaction!(tx, connection, {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(&*sql));
            if let Some(certificate_id) = certificate_id {
                query = query.bind(certificate_id).bind(host).bind(owner);
            } else {
                query = query.bind(host).bind(owner);
            }
            query.fetch_optional(connection).await?.is_some() == certificate_id.is_some()
        }))
    }

    /// 单域名写入仅限未绑定域名，独立证书须按整个绑定集合更新。
    pub async fn put_domain_certificate(
        &self,
        host: &str,
        owner: &str,
        certificate: &DomainCertificate,
        material: &DomainCertificateMaterial,
    ) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_owner(&mut tx, owner).await?
            || !self.lock_acme_domain(&mut tx, host, owner).await?
            || !self
                .certificate_binding_matches(&mut tx, host, owner, None)
                .await?
        {
            return Ok(false);
        }
        let changed = self
            .replace_domain_certificate(&mut tx, host, owner, certificate, material)
            .await?;
        if changed {
            self.update_acme_after_manual_certificate(&mut tx, host, owner, Some(certificate))
                .await?;
            tx.commit().await?;
        }
        Ok(changed)
    }

    /// 按预期状态替换公网证书，避免并发覆盖
    pub(super) async fn replace_domain_certificate(
        &self,
        tx: &mut NativeTransaction,
        host: &str,
        owner: &str,
        certificate: &DomainCertificate,
        material: &DomainCertificateMaterial,
    ) -> Result<bool> {
        self.archive_domain_certificate(tx, host, owner, &certificate.fingerprint)
            .await?;
        let delete = self.sql("DELETE FROM public_domain_certificates WHERE host=? AND owner=?");
        let insert = self.sql(
            "INSERT INTO public_domain_certificates
                (host,owner,resource_id,fingerprint,expires_at,uploaded_at,certificate_pem,sealed_key)
             SELECT host,owner,?,?,?,?,?,? FROM public_domains WHERE host=? AND owner=?",
        );
        let changed = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*delete))
                .bind(host)
                .bind(owner)
                .execute(&mut *connection)
                .await?;
            let result = sqlx::query(sqlx::AssertSqlSafe(&*insert))
                .bind(&certificate.resource_id)
                .bind(&certificate.fingerprint)
                .bind(certificate.expires_at)
                .bind(certificate.uploaded_at)
                .bind(&material.certificate_pem)
                .bind(&material.sealed_key)
                .bind(host)
                .bind(owner)
                .execute(connection)
                .await?;
            result.rows_affected() == 1
        });
        Ok(changed)
    }

    /// 移除域名绑定的证书材料
    pub async fn delete_domain_certificate(&self, host: &str, owner: &str) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_owner(&mut tx, owner).await?
            || !self.lock_acme_domain(&mut tx, host, owner).await?
        {
            return Ok(false);
        }
        let sql = self.sql("DELETE FROM public_domain_certificates WHERE host=? AND owner=?");
        let changed = native_transaction!(&mut tx, connection, {
            let result = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(host)
                .bind(owner)
                .execute(connection)
                .await?;
            result.rows_affected() == 1
        });
        // 空解绑不应停用尚未完成首签的订单，也不能释放其他域名的签发权。
        if changed {
            self.clear_domain_certificate_history(&mut tx, host, owner)
                .await?;
            self.update_acme_after_manual_certificate(&mut tx, host, owner, None)
                .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    /// 用完整证书链的指纹读取同一代材料，包含叶证书未变化的续签链。
    pub async fn domain_certificate_material(
        &self,
        host: &str,
        owner: &str,
        fingerprint: &str,
    ) -> Result<Option<DomainCertificateMaterial>> {
        let sql = self.sql(
            "SELECT certificate_pem,sealed_key FROM public_domain_certificates
             WHERE host=? AND owner=? AND fingerprint=?",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(host)
                .bind(owner)
                .bind(fingerprint)
                .fetch_optional(pool)
                .await?
        }))
    }

    /// 续期和解绑后仍采样未恢复的告警，直到恢复等待期结束。
    pub async fn observe_domain_certificates(
        &self,
        rule: &AlertRule,
        after: Option<&str>,
        warning_at: i64,
        limit: i64,
    ) -> Result<Vec<DomainCertificateObservation>> {
        ensure!((1..=500).contains(&limit), "域名证书查询数量无效");
        let sql = self.sql(
            "SELECT resource_id,host,expires_at FROM (
                 SELECT c.resource_id,c.host,c.expires_at FROM public_domain_certificates c
                 WHERE c.owner=? AND c.resource_id>? AND c.expires_at<=?
                 UNION ALL
                 SELECT a.resource,c.host,c.expires_at FROM notification_alerts a
                 LEFT JOIN public_domain_certificates c ON c.owner=a.owner AND c.resource_id=a.resource
                 WHERE a.rule_id=? AND a.owner=? AND a.resource>? AND a.status IN ('pending','firing')
                   AND a.event_type=? AND (c.expires_at IS NULL OR c.expires_at>?)
             ) certificate_observations
             WHERE (?='' OR resource_id=?) ORDER BY resource_id LIMIT ?",
        );
        let after = after.unwrap_or("");
        let resource = rule.resource.as_deref().unwrap_or("");
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(&rule.owner)
                .bind(after)
                .bind(warning_at)
                .bind(&rule.id)
                .bind(&rule.owner)
                .bind(after)
                .bind(&rule.event_type)
                .bind(warning_at)
                .bind(resource)
                .bind(resource)
                .bind(limit)
                .fetch_all(pool)
                .await?
        }))
    }
}
