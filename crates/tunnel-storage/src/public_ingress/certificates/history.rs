//! 域名证书历史按替换次序保留，当前证书单独存放。

use super::{DomainCertificate, DomainCertificateMaterial};
use crate::{
    Database, NativeTransaction,
    repository::{native_read, native_transaction},
};
use anyhow::{Context, Result};

const HISTORY_LIMIT: i64 = 5;

impl Database {
    /// 调用方已锁定域名行，手动上传和续签共用这一事务。
    pub(in crate::public_ingress) async fn archive_domain_certificate(
        &self,
        tx: &mut NativeTransaction,
        host: &str,
        owner: &str,
        incoming: &str,
    ) -> Result<()> {
        // 重新启用某份历史证书时，先移除它的历史副本，避免挤掉其他有效记录。
        let promote = self.sql(
            "DELETE FROM public_domain_certificate_history WHERE host=? AND owner=? AND fingerprint=?",
        );
        let orders = self.sql(
            "SELECT replacement_order FROM public_domain_certificate_history
             WHERE host=? AND owner=? ORDER BY replacement_order DESC LIMIT ?",
        );
        // 直接复制原密文，账号、域名及完整证书链指纹均保持不变。
        let archive = self.sql(
            "INSERT INTO public_domain_certificate_history
                (host,owner,replacement_order,resource_id,fingerprint,expires_at,uploaded_at,certificate_pem,sealed_key)
             SELECT host,owner,?,resource_id,fingerprint,expires_at,uploaded_at,certificate_pem,sealed_key
             FROM public_domain_certificates WHERE host=? AND owner=? AND fingerprint<>?",
        );
        let prune = self.sql(
            "DELETE FROM public_domain_certificate_history
             WHERE host=? AND owner=? AND replacement_order<=?",
        );
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*promote))
                .bind(host)
                .bind(owner)
                .bind(incoming)
                .execute(&mut *connection)
                .await?;
            let existing: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(&*orders))
                .bind(host)
                .bind(owner)
                .bind(HISTORY_LIMIT)
                .fetch_all(&mut *connection)
                .await?;
            let next = existing
                .first()
                .copied()
                .unwrap_or_default()
                .checked_add(1)
                .context("域名证书历史序号已耗尽")?;
            let archived = sqlx::query(sqlx::AssertSqlSafe(&*archive))
                .bind(next)
                .bind(host)
                .bind(owner)
                .bind(incoming)
                .execute(&mut *connection)
                .await?
                .rows_affected();
            // 首次签发和重复上传同一证书不会触发淘汰。
            if archived == 1
                && let Some(cutoff) = existing.get(HISTORY_LIMIT as usize - 1)
            {
                sqlx::query(sqlx::AssertSqlSafe(&*prune))
                    .bind(host)
                    .bind(owner)
                    .bind(*cutoff)
                    .execute(connection)
                    .await?;
            }
        });
        Ok(())
    }

    /// 主动解绑证书时同步清空历史，删除域名时则由外键级联清除。
    pub(super) async fn clear_domain_certificate_history(
        &self,
        tx: &mut NativeTransaction,
        host: &str,
        owner: &str,
    ) -> Result<()> {
        let sql =
            self.sql("DELETE FROM public_domain_certificate_history WHERE host=? AND owner=?");
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(host)
                .bind(owner)
                .execute(connection)
                .await?;
        });
        Ok(())
    }

    /// 仅在没有在线证书且历史列表与操作者确认内容完全一致时清理历史。
    pub async fn delete_detached_certificate_history(
        &self,
        host: &str,
        owner: &str,
        expected: &[String],
    ) -> Result<bool> {
        if expected.is_empty() || expected.len() > HISTORY_LIMIT as usize {
            return Ok(false);
        }
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_owner(&mut tx, owner).await?
            || !self.lock_acme_domain(&mut tx, host, owner).await?
        {
            return Ok(false);
        }
        let query = self.sql(
            "SELECT fingerprint FROM public_domain_certificate_history h
            WHERE h.host=? AND h.owner=? AND NOT EXISTS(
                SELECT 1 FROM public_domain_certificates c WHERE c.host=h.host AND c.owner=h.owner
            ) ORDER BY replacement_order DESC LIMIT ?",
        );
        let rows = native_transaction!(&mut tx, connection, {
            sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(&*query))
                .bind(host)
                .bind(owner)
                .bind(HISTORY_LIMIT + 1)
                .fetch_all(connection)
                .await?
        });
        if rows.as_slice() != expected {
            return Ok(false);
        }
        self.clear_domain_certificate_history(&mut tx, host, owner)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// 仅返回指定账号与域名的历史摘要，最近被替换的证书在前。
    pub async fn domain_certificate_history(
        &self,
        host: &str,
        owner: &str,
    ) -> Result<Vec<DomainCertificate>> {
        let sql = self.sql(
            "SELECT resource_id,fingerprint,expires_at,uploaded_at
             FROM public_domain_certificate_history
             WHERE host=? AND owner=? ORDER BY replacement_order DESC LIMIT ?",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(host)
                .bind(owner)
                .bind(HISTORY_LIMIT)
                .fetch_all(pool)
                .await?
        }))
    }

    /// 历史下载只匹配指定指纹，不能回退到当前证书。
    pub async fn historical_domain_certificate_material(
        &self,
        host: &str,
        owner: &str,
        fingerprint: &str,
    ) -> Result<Option<DomainCertificateMaterial>> {
        let sql = self.sql(
            "SELECT certificate_pem,sealed_key FROM public_domain_certificate_history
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
}
