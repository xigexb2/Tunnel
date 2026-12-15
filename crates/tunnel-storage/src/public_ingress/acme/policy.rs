//! 管理域名续签策略、手动调度及证书操作的并发约束。

use super::{
    DomainAcmePolicy, DomainAcmePolicyInput, DomainAcmeProvider, MANUAL_RETRY_COOLDOWN,
    MAX_SEALED_CREDENTIALS, POLICY_COLUMNS, renewal_days, require_dns_name,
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
        stamp: i64,
        sealed_secrets: &str,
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
        ensure!(
            (1..=60).contains(&input.renew_before_days),
            "提前续签天数须在 1–60 天内"
        );
        let mut issue = input.options.clone();
        issue.normalize_domains(host, input.provider)?;
        issue.validate(input.provider)?;
        ensure!(
            input.options.omit_common_name || host.len() <= 64,
            "域名超过 64 个字符时请省略证书通用名称"
        );
        ensure!(
            sealed_secrets.len() <= 44_000,
            "签发机构与私钥凭据密文长度无效"
        );
        ensure!(
            input.options.key_source != "custom" || !sealed_secrets.is_empty(),
            "自定义私钥不能为空"
        );
        let options = serde_json::to_string(&issue)?;
        // HTTP-01 不依赖服务商。显式写入空串才能清除先前 DNS-01 的密文。
        let sealed_credentials = if input.provider == DomainAcmeProvider::Http01 {
            ensure!(!host.starts_with("*."), "HTTP-01 不支持通配域名");
            ensure!(sealed_credentials.is_none(), "HTTP-01 不需要 DNS 凭据");
            Some("")
        } else {
            sealed_credentials
        };
        let mut tx = self.begin_native_write().await?;
        if !self.lock_acme_group(&mut tx, owner, host, &issue).await? {
            tx.commit().await?;
            return Ok(None);
        }
        let statement = format!(
            "SELECT {POLICY_COLUMNS} FROM public_domain_acme_policies WHERE host=? AND owner=?"
        );
        let select = self.adapt_sql(&statement);
        let (mut next_attempt_at, installed) = self
            .group_renewal_at(&mut tx, owner, host, &issue, input.renew_before_days, stamp)
            .await?;
        ensure!(
            installed || input.options.key_source != "reuse",
            "复用私钥要求当前域名已有证书"
        );
        let update = self.sql(
            "UPDATE public_domain_acme_policies SET enabled=?,provider=?,email=?,renew_before_days=?,issue_options=?,sealed_secrets=?,revision=?,
             next_attempt_at=?,last_error=NULL,failure_count=0,
             sealed_credentials=COALESCE(?,sealed_credentials) WHERE host=? AND owner=? AND revision=?",
        );
        let insert = self.sql(
            "INSERT INTO public_domain_acme_policies
             (host,owner,enabled,provider,email,renew_before_days,issue_options,sealed_secrets,sealed_credentials,revision,next_attempt_at,failure_count)
             VALUES(?,?,?,?,?,?,?,?,?,1,?,0)",
        );
        let policy = native_transaction!(&mut tx, connection, {
            let current: Option<DomainAcmePolicy> = sqlx::query_as(sqlx::AssertSqlSafe(&*select))
                .bind(host)
                .bind(owner)
                .fetch_optional(&mut *connection)
                .await?;
            let regrouped = current
                .as_ref()
                .is_none_or(|old| old.options.additional_domains != issue.additional_domains);
            // 新增或替换证书成员后不能按主域名旧证书的到期时间等待。
            if regrouped && !issue.additional_domains.is_empty() {
                next_attempt_at = stamp;
            }
            if current.as_ref().is_some_and(|old| {
                old.running_until.is_some_and(|until| until > stamp)
                    && (regrouped || !input.enabled)
            }) {
                return Ok(None);
            }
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
                        .bind(i64::from(input.renew_before_days))
                        .bind(&options)
                        .bind(sealed_secrets)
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
                        .bind(i64::from(input.renew_before_days))
                        .bind(&options)
                        .bind(sealed_secrets)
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
        if policy.is_some()
            && !self
                .save_acme_members(&mut tx, owner, host, input.enabled.then_some(&issue))
                .await?
        {
            // 事务离开作用域自动回滚策略与成员占用。
            return Ok(None);
        }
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
        if !self.lock_acme_domain(&mut tx, host, owner).await? {
            tx.commit().await?;
            return Ok(false);
        }
        // 手动申请开启新一轮。仅清理过期租约，已排队或仍在执行的任务不会重复重置。
        let statement = self.sql(
            "UPDATE public_domain_acme_policies SET next_attempt_at=?,failure_count=0,
             last_error=NULL,claim_id=NULL,running_until=NULL WHERE host=? AND owner=?
             AND revision=? AND enabled=1 AND (next_attempt_at>? OR failure_count>0)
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
        if self
            .acme_group_host(tx, owner, host)
            .await?
            .is_some_and(|primary| primary != host)
        {
            return Ok(false);
        }
        let busy = self.sql(
            "SELECT 1 FROM public_domain_acme_policies WHERE host=? AND owner=? AND running_until>?",
        );
        let clear = self.sql("DELETE FROM public_domain_acme_policies WHERE host=? AND owner=?");
        let logs = self.sql("DELETE FROM public_domain_acme_logs WHERE host=? AND owner=?");
        Ok(native_transaction!(tx, connection, {
            let running = sqlx::query(sqlx::AssertSqlSafe(&*busy))
                .bind(host)
                .bind(owner)
                .bind(now())
                .fetch_optional(&mut *connection)
                .await?
                .is_some();
            if !running {
                // 域名转移或更名不继承先前账号的签发历史。
                sqlx::query(sqlx::AssertSqlSafe(&*logs))
                    .bind(host)
                    .bind(owner)
                    .execute(&mut *connection)
                    .await?;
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
        certificate: Option<&super::DomainCertificate>,
    ) -> Result<()> {
        let primary = self.acme_group_host(tx, owner, host).await?;
        let host = primary.as_deref().unwrap_or(host);
        let select = self.sql(
            "SELECT renew_before_days,last_attempt_at,issue_options FROM public_domain_acme_policies WHERE host=? AND owner=?",
        );
        let policy: Option<(i64, Option<i64>, String)> = native_transaction!(tx, connection, {
            use sqlx::Row;
            sqlx::query(sqlx::AssertSqlSafe(&*select))
                .bind(host)
                .bind(owner)
                .fetch_optional(connection)
                .await?
                .map(|row| -> sqlx::Result<_> {
                    Ok((row.try_get(0)?, row.try_get(1)?, row.try_get_unchecked(2)?))
                })
                .transpose()?
        });
        let Some((days, last_attempt, options)) = policy else {
            return Ok(());
        };
        let days = renewal_days(days)?;
        let statement = if certificate.is_some() {
            "UPDATE public_domain_acme_policies SET revision=revision+1,next_attempt_at=?,
             failure_count=0,last_error=NULL WHERE host=? AND owner=?"
        } else {
            "UPDATE public_domain_acme_policies SET revision=revision+1,next_attempt_at=?,
             enabled=0,failure_count=0,last_error=NULL WHERE host=? AND owner=? AND enabled=1"
        };
        let sql = self.sql(statement);
        let now = now();
        let next_attempt_at = if certificate.is_some() {
            let options = serde_json::from_str(&options)?;
            let (next, _) = self
                .group_renewal_at(tx, owner, host, &options, days, now)
                .await?;
            last_attempt.map_or(next, |last| {
                next.max(last.saturating_add(MANUAL_RETRY_COOLDOWN))
            })
        } else {
            now
        };
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(next_attempt_at)
                .bind(host)
                .bind(owner)
                .execute(connection)
                .await?;
        });
        if certificate.is_none() {
            self.save_acme_members(tx, owner, host, None).await?;
        }
        Ok(())
    }
}
