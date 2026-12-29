//! 独立证书签发配置和有序域名清单按同一个版本保存，保存操作不排队。

use super::queue::{CONFIG, Schedule};
use crate::{
    AcmeOptions, Backend, Database, DomainAcmeProvider, NativeTransaction,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::Row;

#[derive(Clone, Serialize)]
pub struct CertificateIssuance {
    pub provider: String,
    pub enabled: bool,
    pub email: String,
    pub dns_provider: Option<String>,
    pub credentials_configured: bool,
    pub revision: i64,
    pub domains: Vec<String>,
    pub status: String,
    pub last_error: Option<String>,
    pub next_attempt_at: Option<i64>,
}

pub(super) struct LockedConfig {
    pub revision: i64,
    pub resource_revision: i64,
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

    /// 配置和运行状态使用同一份快照，只返回凭据是否存在。
    pub async fn public_certificate_issuance(
        &self,
        id: &str,
        owner: &str,
    ) -> Result<Option<CertificateIssuance>> {
        let sql = self.sql(
            "SELECT c.issuance_provider,c.issuance_enabled,c.issuance_email,c.issuance_dns_provider,
                    (c.issuance_sealed_credentials IS NOT NULL) AS configured,
                    c.issuance_revision,s.state_value
             FROM public_certificates c LEFT JOIN runtime_state s ON s.namespace=? AND s.state_key=?
             WHERE c.id=? AND c.owner=? AND c.issuance_provider IS NOT NULL",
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
            let status = schedule.status(tunnel_pki::now()).to_owned();
            Ok(Some(CertificateIssuance {
                provider: row.try_get_unchecked("issuance_provider")?,
                enabled: row.try_get::<i64, _>("issuance_enabled")? != 0,
                email: row.try_get_unchecked("issuance_email")?,
                dns_provider: row.try_get_unchecked("issuance_dns_provider")?,
                credentials_configured: row.try_get_unchecked::<bool, _>("configured")?,
                revision: row.try_get("issuance_revision")?,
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
            "SELECT revision,issuance_revision,issuance_enabled,issuance_provider,issuance_email,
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
                revision: row.try_get("issuance_revision")?,
                resource_revision: row.try_get("revision")?,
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

    /// 凭据参数为空时仅允许复用相同服务商的已加密凭据。
    pub async fn save_public_certificate_issuance(
        &self,
        id: &str,
        owner: &str,
        provider: &str,
        enabled: bool,
        email: &str,
        dns_provider: Option<&str>,
        sealed_credentials: Option<Option<&str>>,
        domains: &[String],
        expected_revision: i64,
    ) -> Result<bool> {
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
        if config.revision != expected_revision
            || !self
                .certificate_names_allowed(&mut tx, owner, &domains)
                .await?
        {
            return Ok(false);
        }
        let previous = self.certificate_schedule(&mut tx, id).await?;
        if previous.running(tunnel_pki::now()) {
            return Ok(false);
        }
        let credentials = match (method, sealed_credentials) {
            (DomainAcmeProvider::Http01, _) => None,
            (_, Some(Some(value))) if !value.is_empty() => Some(value),
            (_, None)
                if config.provider.as_deref() == Some(provider)
                    && config.dns_provider.as_deref() == dns_provider
                    && config.credentials.is_some() =>
            {
                config.credentials.as_deref()
            }
            _ => return Ok(false),
        };
        let sql = self.sql(
            "UPDATE public_certificates SET issuance_provider=?,issuance_enabled=?,issuance_email=?,
             issuance_dns_provider=?,issuance_sealed_credentials=?,issuance_revision=issuance_revision+1
             WHERE id=? AND owner=? AND issuance_revision=?",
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
            let schedule = Schedule {
                domains,
                attempted: previous.attempted,
                ..Schedule::default()
            };
            self.save_certificate_schedule(&mut tx, id, owner, previous.next, &schedule)
                .await?;
            tx.commit().await?;
        }
        Ok(changed)
    }
}
