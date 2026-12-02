//! 公网域名的 ACME DNS-01 续签策略。

mod jobs;
mod policy;

use super::{DomainCertificate, DomainCertificateMaterial, normalize_public_domain};
use crate::{Backend, Database, NativeTransaction, repository::native_transaction};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use std::net::Ipv4Addr;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS public_domain_acme_policies (
    host VARCHAR(253) PRIMARY KEY, owner VARCHAR(40) NOT NULL,
    enabled BIGINT NOT NULL, provider VARCHAR(24) NOT NULL, email VARCHAR(254) NOT NULL,
    sealed_credentials TEXT NOT NULL, revision BIGINT NOT NULL,
    next_attempt_at BIGINT NOT NULL, last_attempt_at BIGINT, last_success_at BIGINT,
    failure_count BIGINT NOT NULL, last_error VARCHAR(24),
    claim_id VARCHAR(36), running_until BIGINT,
    FOREIGN KEY(host,owner) REFERENCES public_domains(host,owner) ON DELETE CASCADE
);
CREATE INDEX public_domain_acme_due ON public_domain_acme_policies(enabled,next_attempt_at,host);
"#;

const MANUAL_RETRY_COOLDOWN: i64 = 300;
const CERTIFICATE_RENEWAL_LEAD: i64 = 30 * 86_400;
const MAX_SEALED_CREDENTIALS: usize = 5_600;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DomainAcmeProvider {
    Cloudflare,
    Alidns,
    Tencentcloud,
    Route53,
}

impl DomainAcmeProvider {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Alidns => "alidns",
            Self::Tencentcloud => "tencentcloud",
            Self::Route53 => "route53",
        }
    }

    fn parse(value: &str) -> sqlx::Result<Self> {
        match value {
            "cloudflare" => Ok(Self::Cloudflare),
            "alidns" => Ok(Self::Alidns),
            "tencentcloud" => Ok(Self::Tencentcloud),
            "route53" => Ok(Self::Route53),
            _ => Err(sqlx::Error::Protocol("域名的 DNS 服务商数据无效".into())),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DomainAcmeFailure {
    Credential,
    Provider,
    Timeout,
    Certificate,
    Unavailable,
}

impl DomainAcmeFailure {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Credential => "credential",
            Self::Provider => "provider",
            Self::Timeout => "timeout",
            Self::Certificate => "certificate",
            Self::Unavailable => "unavailable",
        }
    }

    fn parse(value: &str) -> sqlx::Result<Self> {
        match value {
            "credential" => Ok(Self::Credential),
            "provider" => Ok(Self::Provider),
            "timeout" => Ok(Self::Timeout),
            "certificate" => Ok(Self::Certificate),
            "unavailable" => Ok(Self::Unavailable),
            _ => Err(sqlx::Error::Protocol("域名的续签结果数据无效".into())),
        }
    }
}

pub struct DomainAcmePolicyInput {
    pub enabled: bool,
    pub provider: DomainAcmeProvider,
    pub email: String,
}

#[derive(Clone, Serialize)]
pub struct DomainAcmePolicy {
    pub enabled: bool,
    pub provider: DomainAcmeProvider,
    pub email: String,
    pub revision: i64,
    pub next_attempt_at: i64,
    pub last_attempt_at: Option<i64>,
    pub last_success_at: Option<i64>,
    pub failure_count: i64,
    pub last_error: Option<DomainAcmeFailure>,
    pub running_until: Option<i64>,
}

pub struct DomainAcmeJob {
    pub host: String,
    pub owner: String,
    pub policy: DomainAcmePolicy,
    pub sealed_credentials: String,
    claim_id: String,
}

pub enum DomainAcmeOutcome<'a> {
    Issued(&'a DomainCertificate, &'a DomainCertificateMaterial),
    Failed(DomainAcmeFailure),
}

const POLICY_COLUMNS: &str = "enabled,provider,email,revision,next_attempt_at,last_attempt_at,\
    last_success_at,failure_count,last_error,running_until";
const DUE: &str =
    "enabled=1 AND next_attempt_at<=? AND (running_until IS NULL OR running_until<=?)";

struct DomainAcmeScope {
    host: String,
    owner: String,
}

macro_rules! rows {
    ($row:ty, $text:ident) => {
        impl FromRow<'_, $row> for DomainAcmePolicy {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                let provider: String = row.$text("provider")?;
                let last_error: Option<String> = row.$text("last_error")?;
                Ok(Self {
                    enabled: row.try_get::<i64, _>("enabled")? == 1,
                    provider: DomainAcmeProvider::parse(&provider)?,
                    email: row.$text("email")?,
                    revision: row.try_get("revision")?,
                    next_attempt_at: row.try_get("next_attempt_at")?,
                    last_attempt_at: row.try_get("last_attempt_at")?,
                    last_success_at: row.try_get("last_success_at")?,
                    failure_count: row.try_get("failure_count")?,
                    last_error: last_error
                        .as_deref()
                        .map(DomainAcmeFailure::parse)
                        .transpose()?,
                    running_until: row.try_get("running_until")?,
                })
            }
        }

        impl FromRow<'_, $row> for DomainAcmeScope {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                Ok(Self {
                    host: row.$text("host")?,
                    owner: row.$text("owner")?,
                })
            }
        }

        impl FromRow<'_, $row> for DomainAcmeJob {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                Ok(Self {
                    host: row.$text("host")?,
                    owner: row.$text("owner")?,
                    policy: DomainAcmePolicy::from_row(row)?,
                    sealed_credentials: row.$text("sealed_credentials")?,
                    claim_id: row.$text("claim_id")?,
                })
            }
        }
    };
}

rows!(SqliteRow, try_get);
rows!(PgRow, try_get);
rows!(MySqlRow, try_get_unchecked);

fn require_dns_name(host: &str) -> Result<()> {
    ensure!(
        normalize_public_domain(host)? == host
            && host.contains('.')
            && host.parse::<Ipv4Addr>().is_err(),
        "ACME 续签要求已规范化的 DNS 域名"
    );
    Ok(())
}

impl Database {
    /// 用域名行约束策略、证书与任务的写入顺序。
    pub(super) async fn lock_acme_domain(
        &self,
        tx: &mut NativeTransaction,
        host: &str,
        owner: &str,
    ) -> Result<bool> {
        let select = match self.backend {
            Backend::Sqlite => "SELECT 1 FROM public_domains WHERE host=? AND owner=?",
            _ => "SELECT 1 FROM public_domains WHERE host=? AND owner=? FOR UPDATE",
        };
        let sql = self.sql(select);
        Ok(native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(host)
                .bind(owner)
                .fetch_optional(connection)
                .await?
                .is_some()
        }))
    }
}
