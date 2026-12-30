//! 公网域名的 ACME HTTP-01 与 DNS-01 续签策略。

mod authority;
pub(crate) mod global;
mod group;
mod jobs;
mod logs;
pub use logs::DomainAcmeLog;
mod options;
pub use options::{AcmeAuthority, AcmeOptions};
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
    renew_before_days BIGINT NOT NULL DEFAULT 10 CHECK(renew_before_days BETWEEN 1 AND 60),
    issue_options TEXT NOT NULL, sealed_secrets TEXT NOT NULL,
    FOREIGN KEY(host,owner) REFERENCES public_domains(host,owner) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS public_domain_acme_members (
    host VARCHAR(253) PRIMARY KEY, owner VARCHAR(40) NOT NULL, policy_host VARCHAR(253) NOT NULL,
    FOREIGN KEY(host,owner) REFERENCES public_domains(host,owner),
    FOREIGN KEY(policy_host) REFERENCES public_domain_acme_policies(host) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS public_domain_acme_logs (
    claim_id VARCHAR(36) PRIMARY KEY, host VARCHAR(253) NOT NULL, owner VARCHAR(40) NOT NULL,
    started_at BIGINT NOT NULL, finished_at BIGINT, entry_json TEXT NOT NULL,
    FOREIGN KEY(host,owner) REFERENCES public_domains(host,owner) ON DELETE CASCADE
);
CREATE INDEX public_domain_acme_logs_recent ON public_domain_acme_logs(host,owner,started_at,claim_id);
CREATE INDEX public_domain_acme_members_policy ON public_domain_acme_members(policy_host);
CREATE INDEX public_domain_acme_due ON public_domain_acme_policies(enabled,next_attempt_at,host);
"#;

pub(super) const MANUAL_RETRY_COOLDOWN: i64 = 300;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DomainAcmeProvider {
    Http01,
    Cloudflare,
    Alidns,
    Tencentcloud,
    Route53,
    Huaweicloud,
    Baiducloud,
    Dnsla,
    Gname,
    Digitalocean,
    Godaddyv3,
    Porkbun,
    Linode,
    Vultr,
    Vercel,
    Netlify,
    Gandiv5,
}

impl DomainAcmeProvider {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http01 => "http01",
            Self::Cloudflare => "cloudflare",
            Self::Alidns => "alidns",
            Self::Tencentcloud => "tencentcloud",
            Self::Route53 => "route53",
            Self::Huaweicloud => "huaweicloud",
            Self::Baiducloud => "baiducloud",
            Self::Dnsla => "dnsla",
            Self::Gname => "gname",
            Self::Digitalocean => "digitalocean",
            Self::Godaddyv3 => "godaddyv3",
            Self::Porkbun => "porkbun",
            Self::Linode => "linode",
            Self::Vultr => "vultr",
            Self::Vercel => "vercel",
            Self::Netlify => "netlify",
            Self::Gandiv5 => "gandiv5",
        }
    }

    pub(super) fn parse(value: &str) -> sqlx::Result<Self> {
        match value {
            "http01" => Ok(Self::Http01),
            "cloudflare" => Ok(Self::Cloudflare),
            "alidns" => Ok(Self::Alidns),
            "tencentcloud" => Ok(Self::Tencentcloud),
            "route53" => Ok(Self::Route53),
            "huaweicloud" => Ok(Self::Huaweicloud),
            "baiducloud" => Ok(Self::Baiducloud),
            "dnsla" => Ok(Self::Dnsla),
            "gname" => Ok(Self::Gname),
            "digitalocean" => Ok(Self::Digitalocean),
            "godaddyv3" => Ok(Self::Godaddyv3),
            "porkbun" => Ok(Self::Porkbun),
            "linode" => Ok(Self::Linode),
            "vultr" => Ok(Self::Vultr),
            "vercel" => Ok(Self::Vercel),
            "netlify" => Ok(Self::Netlify),
            "gandiv5" => Ok(Self::Gandiv5),
            _ => Err(sqlx::Error::Protocol("域名续签验证方式无效".into())),
        }
    }
}

/// 普通证书按指定提前天数续签。有效期短于提前窗口时，保留最后三分之一用于重试。
/// 以本次证书的写入时间为基准，重复编辑策略不会把续签时间逐次推迟。
pub fn next_renewal_at(stamp: i64, expires_at: i64, days: u16) -> i64 {
    let lead = i64::from(days) * 86_400;
    let remaining = expires_at.saturating_sub(stamp).max(0);
    let delay = if remaining <= lead {
        remaining - remaining / 3
    } else {
        remaining - lead
    };
    stamp.saturating_add(delay)
}

fn renewal_days(value: i64) -> sqlx::Result<u16> {
    match value {
        1..=60 => Ok(value as u16),
        _ => Err(sqlx::Error::Protocol("证书提前续签天数应为 1–60 天".into())),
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
    pub renew_before_days: u16,
    pub options: AcmeOptions,
}

#[derive(Clone, Serialize)]
pub struct DomainAcmePolicy {
    pub credential_id: Option<String>,
    pub enabled: bool,
    pub provider: DomainAcmeProvider,
    pub email: String,
    pub renew_before_days: u16,
    pub options: AcmeOptions,
    #[serde(skip)]
    pub sealed_secrets: String,
    pub revision: i64,
    pub next_attempt_at: i64,
    pub last_attempt_at: Option<i64>,
    pub last_success_at: Option<i64>,
    pub failure_count: i64,
    pub last_error: Option<DomainAcmeFailure>,
    pub running_until: Option<i64>,
}

impl DomainAcmePolicy {
    /// 连续失败计数包含首次申请，因此达到重试次数时仍有最后一次尝试。
    pub fn retries_exhausted(&self) -> bool {
        self.failure_count > i64::from(self.options.max_retries)
    }
}

pub struct DomainAcmeJob {
    pub host: String,
    pub owner: String,
    pub policy: DomainAcmePolicy,
    pub sealed_credentials: String,
    claim_id: String,
}

pub enum DomainAcmeOutcome<'a> {
    Issued(&'a [(String, DomainCertificate, DomainCertificateMaterial)]),
    Failed(DomainAcmeFailure),
}

const POLICY_COLUMNS: &str = "sealed_credentials,enabled,provider,email,renew_before_days,issue_options,sealed_secrets,revision,next_attempt_at,last_attempt_at,\
    last_success_at,failure_count,last_error,running_until";
const DUE: &str = "enabled=1 AND next_attempt_at<=? AND next_attempt_at<9223372036854775807
    AND (running_until IS NULL OR running_until<=?)";

// 独立证书的域名只接受该资源统一发布。整组任一成员已绑定时，域名策略不得抢占签发。
const UNBOUND_GROUP: &str = "NOT EXISTS (
    SELECT 1 FROM public_domain_acme_members m JOIN public_certificate_domains b
      ON b.host=m.host AND b.owner=m.owner
    WHERE m.policy_host=public_domain_acme_policies.host AND m.owner=public_domain_acme_policies.owner
)";

struct DomainAcmeScope {
    host: String,
    owner: String,
    revision: i64,
    failure_count: i64,
    issue_options: String,
}

macro_rules! rows {
    ($row:ty, $text:ident) => {
        impl FromRow<'_, $row> for DomainAcmePolicy {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                let provider: String = row.$text("provider")?;
                let credentials: String = row.$text("sealed_credentials")?;
                let last_error: Option<String> = row.$text("last_error")?;
                let options: String = row.$text("issue_options")?;
                let options =
                    serde_json::from_str(&options).map_err(|source| sqlx::Error::ColumnDecode {
                        index: "issue_options".into(),
                        source: Box::new(source),
                    })?;
                Ok(Self {
                    enabled: row.try_get::<i64, _>("enabled")? == 1,
                    provider: DomainAcmeProvider::parse(&provider)?,
                    credential_id: crate::acme_credential_id(&credentials).map(str::to_owned),
                    email: row.$text("email")?,
                    options,
                    sealed_secrets: row.$text("sealed_secrets")?,
                    renew_before_days: renewal_days(row.try_get("renew_before_days")?)?,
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
                    revision: row.try_get("revision")?,
                    failure_count: row.try_get("failure_count")?,
                    issue_options: row.$text("issue_options")?,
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
