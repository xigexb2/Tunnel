//! 独立证书材料按资源封存，发布时只替换同一账号明确绑定的域名材料。

use super::CertificateAcmeJob;
use crate::{
    Database, DomainCertificate, DomainCertificateMaterial, NativeTransaction,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::Row;

pub(super) const MATERIAL: &str = "public_certificate_material";

/// 签发器已经校验整张订单和各绑定域名，私钥分别按资源和域名密封。
pub struct CertificateAcmeMaterial {
    pub certificate: DomainCertificate,
    pub material: DomainCertificateMaterial,
    pub algorithm: String,
    pub members: Vec<(String, DomainCertificate, DomainCertificateMaterial)>,
}

#[derive(Serialize, Deserialize)]
struct StoredMaterial {
    fingerprint: String,
    certificate_pem: String,
    sealed_key: String,
}

impl Database {
    /// 调用方已锁定账号和资源，绑定集合或资源版本发生变化时整笔事务回滚。
    pub(super) async fn publish_certificate_acme_material(
        &self,
        tx: &mut NativeTransaction,
        job: &CertificateAcmeJob,
        material: &CertificateAcmeMaterial,
    ) -> Result<bool> {
        let summary = &material.certificate;
        let owner = &job.owner;
        let id = &job.certificate_id;
        ensure!(
            summary.resource_id == *id && summary.expires_at > tunnel_pki::now(),
            "签发资源或有效期无效"
        );
        let query = self.sql(
            "SELECT host FROM public_certificate_domains
                            WHERE certificate_id=? AND owner=? ORDER BY is_primary DESC,host",
        );
        let hosts = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*query))
                .bind(id)
                .bind(owner)
                .fetch_all(connection)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked::<String, _>("host"))
                .collect::<sqlx::Result<Vec<_>>>()?
        });
        if !hosts
            .iter()
            .eq(material.members.iter().map(|member| &member.0))
        {
            return Ok(false);
        }
        for (host, certificate, member) in &material.members {
            ensure!(
                certificate.resource_id == DomainCertificate::resource_id(host)
                    && certificate.fingerprint == summary.fingerprint
                    && certificate.expires_at == summary.expires_at
                    && member.certificate_pem == material.material.certificate_pem,
                "域名证书与签发资源不一致"
            );
            if !self.lock_acme_domain(tx, host, owner).await?
                || !self
                    .replace_domain_certificate(tx, host, owner, certificate, member)
                    .await?
            {
                return Ok(false);
            }
            self.record_deployment(tx, id, host, owner, member).await?;
        }
        let update = self.sql(
            "UPDATE public_certificates SET source='acme',fingerprint=?,expires_at=?,uploaded_at=?,
             algorithm=?,status='valid',revision=revision+1
             WHERE id=? AND owner=? AND revision=? AND issuance_revision=?",
        );
        let updated = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*update))
                .bind(&summary.fingerprint)
                .bind(summary.expires_at)
                .bind(summary.uploaded_at)
                .bind(&material.algorithm)
                .bind(id)
                .bind(owner)
                .bind(job.resource_revision)
                .bind(job.revision)
                .execute(connection)
                .await?
                .rows_affected()
        });
        if updated != 1 {
            return Ok(false);
        }
        self.store_public_certificate_material(tx, id, &summary.fingerprint, &material.material)
            .await?;
        Ok(true)
    }

    /// 独立资源持有一份可重新部署的密文，后续绑定不依赖原有域名继续存在。
    pub(in crate::public_ingress) async fn store_public_certificate_material(
        &self,
        tx: &mut NativeTransaction,
        id: &str,
        fingerprint: &str,
        material: &DomainCertificateMaterial,
    ) -> Result<()> {
        let bytes = serde_json::to_vec(&StoredMaterial {
            fingerprint: fingerprint.to_owned(),
            certificate_pem: material.certificate_pem.clone(),
            sealed_key: material.sealed_key.clone(),
        })?;
        self.set_runtime_value_in(tx, MATERIAL, id, &bytes).await
    }

    /// 返回当前证书的指纹、密钥作用域和材料，绝不跨账号寻找同名证书。
    pub async fn public_certificate_material(
        &self,
        id: &str,
        owner: &str,
    ) -> Result<Option<(String, String, DomainCertificateMaterial)>> {
        // 元数据、独立密文和域名副本取自同一快照，避免下载时与续签提交交错。
        // 旧域名材料只接受同一账号、关联关系和证书指纹均匹配的副本。
        let query = self.sql(
            "SELECT c.fingerprint,m.state_value,p.host,p.certificate_pem,p.sealed_key
             FROM public_certificates c
             LEFT JOIN runtime_state m ON m.namespace=? AND m.state_key=?
             LEFT JOIN public_certificate_domains b ON b.certificate_id=c.id AND b.owner=c.owner
             LEFT JOIN public_domain_certificates p ON p.host=b.host AND p.owner=b.owner
                  AND p.fingerprint=c.fingerprint
             WHERE c.id=? AND c.owner=? AND c.fingerprint IS NOT NULL
             ORDER BY p.host IS NULL,b.is_primary DESC,p.host LIMIT 1",
        );
        native_read!(self, pool, {
            let Some(row) = sqlx::query(sqlx::AssertSqlSafe(&*query))
                .bind(MATERIAL.as_bytes())
                .bind(id.as_bytes())
                .bind(id)
                .bind(owner)
                .fetch_optional(pool)
                .await?
            else {
                return Ok(None);
            };
            let fingerprint: String = row.try_get_unchecked("fingerprint")?;
            if let Some(bytes) = row.try_get_unchecked::<Option<&[u8]>, _>("state_value")? {
                let stored: StoredMaterial = serde_json::from_slice(bytes)?;
                if stored.fingerprint == fingerprint {
                    return Ok(Some((
                        fingerprint,
                        format!("resource:{id}"),
                        DomainCertificateMaterial {
                            certificate_pem: stored.certificate_pem,
                            sealed_key: stored.sealed_key,
                        },
                    )));
                }
            }
            let Some(host) = row.try_get_unchecked::<Option<String>, _>("host")? else {
                return Ok(None);
            };
            Ok(Some((
                fingerprint,
                host,
                DomainCertificateMaterial {
                    certificate_pem: row.try_get_unchecked("certificate_pem")?,
                    sealed_key: row.try_get_unchecked("sealed_key")?,
                },
            )))
        })
    }

    /// 返回同一独立SSL证书下的全部域名，结果按绑定主域名顺序稳定排列。
    pub async fn public_certificate_domain_hosts(
        &self,
        certificate_id: &str,
        owner: &str,
    ) -> Result<Vec<String>> {
        let sql = self.sql(
            "SELECT host FROM public_certificate_domains
             WHERE certificate_id=? AND owner=? ORDER BY is_primary DESC,host",
        );
        Ok(crate::repository::native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(certificate_id)
                .bind(owner)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked::<String, _>("host"))
                .collect::<sqlx::Result<Vec<_>>>()?
        }))
    }

    /// 域名上传新材料后更新其关联SSL证书，私钥和证书链仍由域名材料表保护。
    pub async fn sync_public_certificate_metadata(
        &self,
        host: &str,
        owner: &str,
        fingerprint: &str,
        expires_at: i64,
        uploaded_at: i64,
    ) -> Result<()> {
        let mut tx = self.begin_native_write().await?;
        self.sync_public_certificate_metadata_tx(
            &mut tx,
            host,
            owner,
            fingerprint,
            expires_at,
            uploaded_at,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// 在已有证书材料事务中同步公开元数据，确保两张表原子提交。
    pub(crate) async fn sync_public_certificate_metadata_tx(
        &self,
        tx: &mut NativeTransaction,
        host: &str,
        owner: &str,
        fingerprint: &str,
        expires_at: i64,
        uploaded_at: i64,
    ) -> Result<()> {
        let sql = self.sql(
            "UPDATE public_certificates SET fingerprint=?,expires_at=?,uploaded_at=?,
             status='valid',revision=revision+1
             WHERE owner=? AND id=(SELECT certificate_id FROM public_certificate_domains
             WHERE host=? AND owner=?)",
        );
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(fingerprint)
                .bind(expires_at)
                .bind(uploaded_at)
                .bind(owner)
                .bind(host)
                .bind(owner)
                .execute(&mut *connection)
                .await?;
        });
        Ok(())
    }
}
