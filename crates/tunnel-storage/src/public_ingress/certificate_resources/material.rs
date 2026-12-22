//! 同步域名上传材料到独立证书资源的公开元数据。

use crate::{Database, NativeTransaction, repository::native_transaction};
use anyhow::Result;

impl Database {
    /// 返回同一独立证书资源下的全部域名，结果按绑定主域名顺序稳定排列。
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
            sqlx::query_scalar(sqlx::AssertSqlSafe(&*sql))
                .bind(certificate_id)
                .bind(owner)
                .fetch_all(pool)
                .await?
        }))
    }

    /// 域名上传新材料后更新其关联证书资源，私钥和证书链仍由域名材料表保护。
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
