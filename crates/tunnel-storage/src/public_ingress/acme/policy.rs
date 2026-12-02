//! 管理域名续签策略、手动调度及证书操作的并发约束。

use super::{
    CERTIFICATE_RENEWAL_LEAD, DomainAcmePolicy, DomainAcmePolicyInput, MANUAL_RETRY_COOLDOWN,
    MAX_SEALED_CREDENTIALS, POLICY_COLUMNS, require_dns_name,
};
use crate::{
    Database, NativeTransaction,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use tunnel_pki::now;

impl Database {
    pub async fn domain_acme_policy(
        &self,
        host: &str,
        owner: &str,
    ) -> Result<Option<DomainAcmePolicy>> {
        require_dns_name(host)?;
        let statement = format!(
            "SELECT {POLICY_COLUMNS} FROM public_domain_acme_policies WHERE host=? AND owner=?"
        );
        let sql = self.adapt_sql(&statement);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(host)
                .bind(owner)
                .fetch_optional(pool)
                .await?
        }))
    }

    pub async fn save_domain_acme_policy(
        &self,
        host: &str,
        owner: &str,
        expected_revision: Option<i64>,
        input: &DomainAcmePolicyInput,
        sealed_credentials: Option<&str>,
        next_attempt_at: i64,
    ) -> Result<Option<DomainAcmePolicy>> {
        require_dns_name(host)?;
        ensure!(
            !input.email.is_empty() && input.email.len() <= 254,
            "ACME 联系地址长度无效"
        );
        ensure!(
            sealed_credentials
                .is_none_or(|value| !value.is_empty() && value.len() <= MAX_SEALED_CREDENTIALS),
            "DNS 服务商凭据密文长度无效"
        );
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_domain(&mut tx, host, owner).await? {
            tx.commit().await?;
            return Ok(None);
        }
        let statement = format!(
            "SELECT {POLICY_COLUMNS} FROM public_domain_acme_policies WHERE host=? AND owner=?"
        );
        let select = self.adapt_sql(&statement);
        let update = self.sql(
            "UPDATE public_domain_acme_policies SET enabled=?,provider=?,email=?,revision=?,
             next_attempt_at=?,last_error=NULL,failure_count=0,
             sealed_credentials=COALESCE(?,sealed_credentials) WHERE host=? AND owner=? AND revision=?",
        );
        let insert = self.sql(
            "INSERT INTO public_domain_acme_policies
             (host,owner,enabled,provider,email,sealed_credentials,revision,next_attempt_at,failure_count)
             VALUES(?,?,?,?,?,?,1,?,0)",
        );
        let policy = native_transaction!(&mut tx, connection, {
            let current: Option<DomainAcmePolicy> = sqlx::query_as(sqlx::AssertSqlSafe(&*select))
                .bind(host)
                .bind(owner)
                .fetch_optional(&mut *connection)
                .await?;
            let changed = match (current, expected_revision) {
                (Some(current), Some(expected)) if current.revision == expected => {
                    ensure!(
                        current.provider == input.provider || sealed_credentials.is_some(),
                        "切换 DNS 服务商时须填写对应凭据"
                    );
                    let next_revision = current
                        .revision
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("续签策略版本号已达上限"))?;
                    let next_attempt_at = current.last_attempt_at.map_or(next_attempt_at, |last| {
                        next_attempt_at.max(last.saturating_add(MANUAL_RETRY_COOLDOWN))
                    });
                    sqlx::query(sqlx::AssertSqlSafe(&*update))
                        .bind(i64::from(input.enabled))
                        .bind(input.provider.as_str())
                        .bind(&input.email)
                        .bind(next_revision)
                        .bind(next_attempt_at)
                        .bind(sealed_credentials)
                        .bind(host)
                        .bind(owner)
                        .bind(expected)
                        .execute(&mut *connection)
                        .await?
                        .rows_affected()
                        == 1
                }
                (None, None) => {
                    let sealed = sealed_credentials
                        .ok_or_else(|| anyhow::anyhow!("请填写 DNS 服务商凭据"))?;
                    sqlx::query(sqlx::AssertSqlSafe(&*insert))
                        .bind(host)
                        .bind(owner)
                        .bind(i64::from(input.enabled))
                        .bind(input.provider.as_str())
                        .bind(&input.email)
                        .bind(sealed)
                        .bind(next_attempt_at)
                        .execute(&mut *connection)
                        .await?
                        .rows_affected()
                        == 1
                }
                _ => false,
            };

            if changed {
                sqlx::query_as(sqlx::AssertSqlSafe(&*select))
                    .bind(host)
                    .bind(owner)
                    .fetch_optional(connection)
                    .await?
            } else {
                None
            }
        });
        tx.commit().await?;
        Ok(policy)
    }

    pub async fn schedule_domain_acme_policy(
        &self,
        host: &str,
        owner: &str,
        revision: i64,
        now: i64,
    ) -> Result<bool> {
        require_dns_name(host)?;
        let mut tx = self.begin_native_write().await?;
        let statement = self.sql(
            "UPDATE public_domain_acme_policies SET next_attempt_at=? WHERE host=? AND owner=?
             AND revision=? AND enabled=1 AND next_attempt_at>?
             AND (running_until IS NULL OR running_until<=?)
             AND (last_attempt_at IS NULL OR last_attempt_at<=?)",
        );
        let changed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(now)
                .bind(host)
                .bind(owner)
                .bind(revision)
                .bind(now)
                .bind(now)
                .bind(now.saturating_sub(MANUAL_RETRY_COOLDOWN))
                .execute(connection)
                .await?
                .rows_affected()
                == 1
        });
        tx.commit().await?;
        Ok(changed)
    }

    pub async fn delete_domain_acme_policy(
        &self,
        host: &str,
        owner: &str,
        revision: i64,
    ) -> Result<bool> {
        require_dns_name(host)?;
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_domain(&mut tx, host, owner).await? {
            tx.commit().await?;
            return Ok(false);
        }
        let statement = self.sql(
            "DELETE FROM public_domain_acme_policies WHERE host=? AND owner=? AND revision=?
             AND (running_until IS NULL OR running_until<=?)",
        );
        let changed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(host)
                .bind(owner)
                .bind(revision)
                .bind(now())
                .execute(connection)
                .await?
                .rows_affected()
                == 1
        });
        tx.commit().await?;
        Ok(changed)
    }

    /// 域名迁移或删除前移除已停止的策略，阻止在途挑战与新归属同时写入 DNS。
    pub(in crate::public_ingress) async fn clear_acme_for_domain_change(
        &self,
        tx: &mut NativeTransaction,
        host: &str,
        owner: &str,
    ) -> Result<bool> {
        let busy = self.sql(
            "SELECT 1 FROM public_domain_acme_policies WHERE host=? AND owner=? AND running_until>?",
        );
        let clear = self.sql("DELETE FROM public_domain_acme_policies WHERE host=? AND owner=?");
        Ok(native_transaction!(tx, connection, {
            let running = sqlx::query(sqlx::AssertSqlSafe(&*busy))
                .bind(host)
                .bind(owner)
                .bind(now())
                .fetch_optional(&mut *connection)
                .await?
                .is_some();
            if !running {
                sqlx::query(sqlx::AssertSqlSafe(&*clear))
                    .bind(host)
                    .bind(owner)
                    .execute(connection)
                    .await?;
            }
            !running
        }))
    }

    /// 证书手动变更使在途结果失效，保留租约以防止挑战记录并发写入。
    pub(in crate::public_ingress) async fn update_acme_after_manual_certificate(
        &self,
        tx: &mut NativeTransaction,
        host: &str,
        owner: &str,
        expiration: Option<i64>,
    ) -> Result<()> {
        let statement = if expiration.is_some() {
            "UPDATE public_domain_acme_policies SET revision=revision+1,next_attempt_at=?,
             failure_count=0,last_error=NULL WHERE host=? AND owner=?"
        } else {
            "UPDATE public_domain_acme_policies SET revision=revision+1,next_attempt_at=?,
             enabled=0,failure_count=0,last_error=NULL WHERE host=? AND owner=? AND enabled=1"
        };
        let sql = self.sql(statement);
        let now = now();
        let next_attempt_at = expiration.map_or(now, |expiry| {
            let half_lifetime = expiry.saturating_sub(now) / 2;
            expiry
                .saturating_sub(CERTIFICATE_RENEWAL_LEAD)
                .max(now.saturating_add(half_lifetime.max(MANUAL_RETRY_COOLDOWN)))
        });
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(next_attempt_at)
                .bind(host)
                .bind(owner)
                .execute(connection)
                .await?;
        });
        Ok(())
    }
}
