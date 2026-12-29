//! 独立证书签发配置和有序域名清单按同一个版本保存，保存操作不排队。

use super::queue::{CONFIG, Schedule};
use crate::{
    AcmeOptions, Backend, Database, DomainAcmeProvider, NativeTransaction, next_renewal_at,
    public_ingress::acme::MANUAL_RETRY_COOLDOWN,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::Row;

#[derive(Clone, Serialize)]
pub struct CertificateIssuance {
    pub provider: String,
    pub enabled: bool,
    pub renew_before_days: u16,
    pub renewal_at: Option<i64>,
    pub email: String,
    pub dns_provider: Option<String>,
    pub credential_id: Option<String>,
    pub credentials_configured: bool,
    pub revision: i64,
    pub domains: Vec<String>,
    pub status: String,
    pub last_error: Option<String>,
    pub last_attempt_at: Option<i64>,
    pub manual_retry_at: Option<i64>,
    pub next_attempt_at: Option<i64>,
}

pub(super) struct LockedConfig {
    pub source: String,
    pub revision: i64,
    pub resource_revision: i64,
    pub uploaded_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub enabled: bool,
    pub provider: Option<String>,
    pub dns_provider: Option<String>,
    pub email: Option<String>,
    pub credentials: Option<String>,
}

pub(super) fn challenge(provider: &str, dns: Option<&str>) -> Result<DomainAcmeProvider> {
    match (provider, dns) {
        ("http01", None) => Ok(DomainAcmeProvider::Http01),
        ("dns01", Some(name)) if name != "http01" => Ok(DomainAcmeProvider::parse(name)?),
        _ => anyhow::bail!("签发验证方式无效"),
    }
}

impl Database {
    /// 查询单个资源归属，不加载域名绑定及其他证书。
    pub async fn public_certificate_owner_by_id(&self, id: &str) -> Result<Option<String>> {
        let sql = self.sql("SELECT owner FROM public_certificates WHERE id=?");
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(id)
                .fetch_optional(pool)
                .await?
                .map(|row| row.try_get_unchecked::<String, _>("owner"))
                .transpose()?
        }))
    }

    /// 配置和运行状态使用同一份快照，只返回共享凭据编号和配置状态。
    pub async fn public_certificate_issuance(
        &self,
        id: &str,
        owner: &str,
    ) -> Result<Option<CertificateIssuance>> {
        let sql = self.sql(
            "SELECT c.issuance_provider,c.issuance_enabled,c.issuance_email,c.issuance_dns_provider,
                    c.issuance_sealed_credentials,
                    c.issuance_revision,c.expires_at,s.state_value
             FROM public_certificates c LEFT JOIN runtime_state s ON s.namespace=? AND s.state_key=?
             WHERE c.id=? AND c.owner=? AND c.source='acme' AND c.issuance_provider IS NOT NULL",
        );
        native_read!(self, pool, {
            let Some(row) = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(CONFIG.as_bytes())
                .bind(id.as_bytes())
                .bind(id)
                .bind(owner)
                .fetch_optional(pool)
                .await?
            else {
                return Ok(None);
            };
            let bytes: Option<Vec<u8>> = row.try_get("state_value")?;
            let schedule: Schedule = bytes
                .as_deref()
                .map(serde_json::from_slice)
                .transpose()?
                .unwrap_or_default();
            let now = tunnel_pki::now();
            let status = schedule.status(now).to_owned();
            let enabled = row.try_get::<i64, _>("issuance_enabled")? != 0;
            let expires_at: Option<i64> = row.try_get("expires_at")?;
            let credentials: Option<String> =
                row.try_get_unchecked("issuance_sealed_credentials")?;
            Ok(Some(CertificateIssuance {
                provider: row.try_get_unchecked("issuance_provider")?,
                enabled,
                renew_before_days: schedule.renew_before_days,
                renewal_at: schedule
                    .renewal_at(now)
                    .filter(|_| enabled && expires_at.is_some()),
                email: row.try_get_unchecked("issuance_email")?,
                dns_provider: row.try_get_unchecked("issuance_dns_provider")?,
                credential_id: credentials
                    .as_deref()
                    .and_then(crate::acme_credential_id)
                    .map(str::to_owned),
                credentials_configured: credentials.is_some(),
                revision: row.try_get("issuance_revision")?,
                last_attempt_at: schedule.attempted,
                manual_retry_at: schedule.manual_retry_at(now),
                domains: schedule.domains,
                status,
                last_error: schedule.last_error,
                next_attempt_at: schedule.next,
            }))
        })
    }

    /// 先锁账号再锁资源，所有签发状态写入遵循相同的顺序。
    pub(super) async fn lock_certificate_config(
        &self,
        tx: &mut NativeTransaction,
        id: &str,
        owner: &str,
    ) -> Result<Option<LockedConfig>> {
        if !self.lock_acme_owner(tx, owner).await? {
            return Ok(None);
        }
        let lock = if matches!(self.backend, Backend::Sqlite) {
            ""
        } else {
            " FOR UPDATE"
        };
        let query = format!(
            "SELECT source,revision,uploaded_at,expires_at,issuance_revision,issuance_enabled,issuance_provider,issuance_email,
                    issuance_dns_provider,issuance_sealed_credentials
             FROM public_certificates WHERE id=? AND owner=?{lock}",
        );
        let sql = self.adapt_sql(&query);
        native_transaction!(tx, connection, {
            let Some(row) = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(id)
                .bind(owner)
                .fetch_optional(connection)
                .await?
            else {
                return Ok(None);
            };
            Ok(Some(LockedConfig {
                source: row.try_get_unchecked("source")?,
                revision: row.try_get("issuance_revision")?,
                resource_revision: row.try_get("revision")?,
                uploaded_at: row.try_get("uploaded_at")?,
                expires_at: row.try_get("expires_at")?,
                enabled: row.try_get::<i64, _>("issuance_enabled")? != 0,
                provider: row.try_get_unchecked("issuance_provider")?,
                email: row.try_get_unchecked("issuance_email")?,
                dns_provider: row.try_get_unchecked("issuance_dns_provider")?,
                credentials: row.try_get_unchecked("issuance_sealed_credentials")?,
            }))
        })
    }

    /// 未登记域名可由管理员签发，不允许使用另一个账号已登记的域名。
    pub(super) async fn certificate_names_allowed(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        domains: &[String],
    ) -> Result<bool> {
        ensure!(
            (1..=100).contains(&domains.len()),
            "证书须包含 1 到 100 个域名"
        );
        let slots = vec!["?"; domains.len()].join(",");
        let select =
            format!("SELECT 1 FROM public_domains WHERE owner<>? AND host IN ({slots}) LIMIT 1");
        let sql = self.adapt_sql(&select);
        Ok(native_transaction!(tx, connection, {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(&*sql)).bind(owner);
            for domain in domains {
                query = query.bind(domain);
            }
            query.fetch_optional(connection).await?.is_none()
        }))
    }

    /// DNS-01 只存同账号下的凭据引用，改用 HTTP-01 时清除原引用。
    pub async fn save_public_certificate_issuance(
        &self,
        id: &str,
        owner: &str,
        provider: &str,
        enabled: bool,
        email: &str,
        dns_provider: Option<&str>,
        credential_id: Option<&str>,
        domains: &[String],
        expected_revision: i64,
        renew_before_days: u16,
    ) -> Result<bool> {
        ensure!(
            (2..=60).contains(&renew_before_days),
            "提前续签天数须在 2–60 天内"
        );
        ensure!(
            (1..=254).contains(&email.len()) && email.contains('@'),
            "签发联系邮箱无效"
        );
        let method = challenge(provider, dns_provider)?;
        let domains = AcmeOptions::normalize_certificate_domains(domains, method)?;
        let mut tx = self.begin_native_write().await?;
        let Some(config) = self.lock_certificate_config(&mut tx, id, owner).await? else {
            return Ok(false);
        };
        if config.source != "acme"
            || config.revision != expected_revision
            || !self
                .certificate_names_allowed(&mut tx, owner, &domains)
                .await?
        {
            return Ok(false);
        }
        let previous = self.certificate_schedule(&mut tx, id).await?;
        let now = tunnel_pki::now();
        if matches!(previous.status(now), "running" | "scheduled") {
            return Ok(false);
        }
        let credentials = match (method, credential_id) {
            (DomainAcmeProvider::Http01, None) => None,
            (provider, Some(key)) => {
                let Some(reference) = self.dns_reference(&mut tx, owner, key, provider).await?
                else {
                    return Ok(false);
                };
                Some(reference)
            }
            _ => return Ok(false),
        };
        // 相同订单即使重新保存也保留失败记录和重试计划，防止误删已提交的任务。
        let same_order = config.enabled == enabled
            && config.provider.as_deref() == Some(provider)
            && config.dns_provider.as_deref() == dns_provider
            && config.email.as_deref() == Some(email)
            && config.credentials == credentials
            && previous.domains == domains;
        let mut schedule = if same_order {
            previous.clone()
        } else {
            Schedule {
                domains,
                attempted: previous.attempted,
                ..Schedule::default()
            }
        };
        if enabled
            && same_order
            && previous.renew_before_days != renew_before_days
            && previous.renewal_at(now).is_some()
            && let (Some(uploaded), Some(expires)) = (config.uploaded_at, config.expires_at)
        {
            schedule.next = Some(
                next_renewal_at(uploaded, expires, renew_before_days)
                    .max(now.saturating_add(MANUAL_RETRY_COOLDOWN)),
            );
        }
        schedule.renew_before_days = renew_before_days;
        let sql = self.sql(
            "UPDATE public_certificates SET issuance_provider=?,issuance_enabled=?,issuance_email=?,
             issuance_dns_provider=?,issuance_sealed_credentials=?,issuance_revision=issuance_revision+1
             WHERE id=? AND owner=? AND source='acme' AND issuance_revision=?",
        );
        let changed = native_transaction!(&mut tx, connection, {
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
        });
        if changed {
            self.save_certificate_schedule(&mut tx, id, owner, previous.next, &schedule)
                .await?;
            tx.commit().await?;
        }
        Ok(changed)
    }
}
