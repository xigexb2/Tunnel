//! 在域名关联事务中同步已签发的证书，按资源版本和账号检查提交条件。

use crate::{
    Database, DomainCertificate, DomainCertificateMaterial, NativeTransaction,
    repository::native_transaction,
};
use anyhow::Result;
use sqlx::Row;

const DEPLOYMENT: &str = "public_certificate_deployment";

fn deployment(id: &str, owner: &str, sealed_key: &str) -> String {
    tunnel_pki::fingerprint(format!("{id}\0{owner}\0{sealed_key}").as_bytes())
}

impl Database {
    /// 将域名绑定到证书。一个域名只能有一个当前证书。
    pub async fn bind_public_certificate_domain(
        &self,
        id: &str,
        host: &str,
        owner: &str,
        material: Option<&(DomainCertificate, DomainCertificateMaterial)>,
    ) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_owner(&mut tx, owner).await?
            || !self.lock_acme_domain(&mut tx, host, owner).await?
        {
            return Ok(false);
        }
        if !self
            .install_certificate_binding(&mut tx, id, host, owner, material)
            .await?
        {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// 已锁定账号和域名后，确保资源版本与刚才解封校验的证书一致。
    pub(in crate::public_ingress) async fn install_certificate_binding(
        &self,
        tx: &mut NativeTransaction,
        id: &str,
        host: &str,
        owner: &str,
        material: Option<&(DomainCertificate, DomainCertificateMaterial)>,
    ) -> Result<bool> {
        let current_sql = self
            .sql("SELECT certificate_id FROM public_certificate_domains WHERE host=? AND owner=?");
        let current = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*current_sql))
                .bind(host)
                .bind(owner)
                .fetch_optional(connection)
                .await?
                .map(|row| row.try_get_unchecked::<String, _>("certificate_id"))
                .transpose()?
        });
        let existing = current.as_deref() == Some(id);
        let sql = self.sql(match self.backend {
            crate::Backend::Sqlite => "SELECT enabled,fingerprint FROM public_certificates WHERE id=? AND owner=?",
            _ => "SELECT enabled,fingerprint FROM public_certificates WHERE id=? AND owner=? FOR UPDATE",
        });
        let resource = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(id)
                .bind(owner)
                .fetch_optional(connection)
                .await?
                .map(|row| {
                    Ok::<_, sqlx::Error>((
                        row.try_get::<i64, _>("enabled")?,
                        row.try_get_unchecked::<Option<String>, _>("fingerprint")?,
                    ))
                })
                .transpose()?
        });
        let Some((enabled, fingerprint)) = resource else {
            return Ok(false);
        };
        if (!existing && enabled == 0)
            || fingerprint.as_ref() != material.map(|(summary, _)| &summary.fingerprint)
        {
            return Ok(false);
        }
        if !existing && material.is_none() && current.is_some() {
            self.retire_deployment(tx, host, owner).await?;
        }
        if !existing {
            let delete =
                self.sql("DELETE FROM public_certificate_domains WHERE host=? AND owner=?");
            let insert = self.sql(
                "INSERT INTO public_certificate_domains(certificate_id,host,owner,is_primary) VALUES(?,?,?,0)",
            );
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*delete))
                    .bind(host)
                    .bind(owner)
                    .execute(&mut *connection)
                    .await?;
                sqlx::query(sqlx::AssertSqlSafe(&*insert))
                    .bind(id)
                    .bind(host)
                    .bind(owner)
                    .execute(connection)
                    .await?;
            });
        }
        if let Some((summary, sealed)) = material {
            if summary.resource_id != DomainCertificate::resource_id(host)
                || summary.expires_at <= tunnel_pki::now()
                || !self
                    .replace_domain_certificate(tx, host, owner, summary, sealed)
                    .await?
            {
                return Ok(false);
            }
            self.record_deployment(tx, id, host, owner, sealed).await?;
        }
        Ok(true)
    }

    /// 记录本次下发密文的摘要。另行上传或换证时，即使证书指纹相同，重新密封后也不会误判。
    pub(super) async fn record_deployment(
        &self,
        tx: &mut NativeTransaction,
        id: &str,
        host: &str,
        owner: &str,
        material: &DomainCertificateMaterial,
    ) -> Result<()> {
        let digest = deployment(id, owner, &material.sealed_key);
        self.set_runtime_value_in(tx, DEPLOYMENT, host, digest.as_bytes())
            .await
    }

    /// 只停用本资源明确发布的在线副本，独立上传的证书和其他域名不受影响。
    async fn retire_deployment(
        &self,
        tx: &mut NativeTransaction,
        host: &str,
        owner: &str,
    ) -> Result<()> {
        let Some(expected) = self.runtime_value_in(tx, DEPLOYMENT, host).await? else {
            return Ok(());
        };
        let select = self.sql(
            "SELECT b.certificate_id,c.sealed_key FROM public_certificate_domains b
            JOIN public_domain_certificates c ON c.host=b.host AND c.owner=b.owner
            WHERE b.host=? AND b.owner=?",
        );
        let installed = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*select))
                .bind(host)
                .bind(owner)
                .fetch_optional(connection)
                .await?
                .map(|row| {
                    Ok::<_, sqlx::Error>((
                        row.try_get_unchecked::<String, _>("certificate_id")?,
                        row.try_get_unchecked::<String, _>("sealed_key")?,
                    ))
                })
                .transpose()?
        });
        if let Some((id, key)) = installed
            && expected.as_slice() == deployment(&id, owner, &key).as_bytes()
        {
            self.archive_domain_certificate(tx, host, owner, "").await?;
            let remove =
                self.sql("DELETE FROM public_domain_certificates WHERE host=? AND owner=?");
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*remove))
                    .bind(host)
                    .bind(owner)
                    .execute(connection)
                    .await?;
            });
        }
        self.delete_certificate_state(tx, DEPLOYMENT, host).await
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

    /// 解除域名与证书关系，保留SSL证书供其他域名继续使用。
    pub async fn unbind_public_certificate_domain(&self, host: &str, owner: &str) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_owner(&mut tx, owner).await?
            || !self.lock_acme_domain(&mut tx, host, owner).await?
        {
            return Ok(false);
        }
        self.retire_deployment(&mut tx, host, owner).await?;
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
}
