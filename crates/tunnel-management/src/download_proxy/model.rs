//! 定义代理配置、检测结果及脱敏视图，规范化外部输入后再交给存储层

use anyhow::{Context, Result, ensure};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};
use url::{Host, Url};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(super) const MAX_PROXIES: usize = 256;
pub(super) const MAX_IMPORT: usize = 20;
pub(super) const MAX_EXPIRY: u64 = 253_402_300_799;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Protocol {
    Http,
    Https,
    Socks5,
    Socks5h,
}

impl Protocol {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5",
            Self::Socks5h => "socks5h",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
            Self::Socks5 | Self::Socks5h => 1080,
        }
    }
}

fn enabled() -> bool {
    true
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct Config {
    pub(super) name: String,
    pub(super) protocol: Protocol,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) username: Option<String>,
    pub(super) fallback_id: Option<Uuid>,
    pub(super) expires_at: Option<u64>,
    #[serde(default = "enabled")]
    pub(super) enabled: bool,
}

#[derive(Deserialize)]
pub(super) struct Input {
    pub(super) id: Option<Uuid>,
    #[serde(flatten)]
    pub(super) config: Config,
    #[serde(default, deserialize_with = "password_input")]
    pub(super) password: Option<Option<Zeroizing<String>>>,
}

fn password_input<'de, D: Deserializer<'de>>(
    source: D,
) -> Result<Option<Option<Zeroizing<String>>>, D::Error> {
    Ok(Some(Option::<Zeroizing<String>>::deserialize(source)?))
}

impl Input {
    pub(super) fn from_url(value: &str) -> Result<Self> {
        ensure!((1..=2048).contains(&value.len()), "代理地址过长");
        ensure!(
            !value
                .chars()
                .any(|value| value.is_control() || value.is_whitespace())
                && !value.contains('\\'),
            "代理链接不能包含空白或反斜线"
        );
        let url = Url::parse(value).map_err(|_| anyhow::anyhow!("代理链接格式无效"))?;
        let protocol = match url.scheme() {
            "http" => Protocol::Http,
            "https" => Protocol::Https,
            "socks5" => Protocol::Socks5,
            "socks5h" => Protocol::Socks5h,
            _ => anyhow::bail!("不支持此代理协议"),
        };
        ensure!(
            matches!(url.path(), "" | "/") && url.query().is_none() && url.fragment().is_none(),
            "代理链接只接受协议、认证和地址"
        );
        let host = url.host_str().context("代理链接缺少主机")?;
        let port = url.port().unwrap_or_else(|| protocol.default_port());
        let username = if url.username().is_empty() {
            None
        } else {
            Some(
                percent_decode_str(url.username())
                    .decode_utf8()?
                    .into_owned(),
            )
        };
        let password = url
            .password()
            .map(|value| percent_decode_str(value).decode_utf8())
            .transpose()?
            .map(|value| Zeroizing::new(value.into_owned()));
        Ok(Self {
            id: None,
            config: Config {
                name: format!("{host}:{port}"),
                protocol,
                host: host.to_owned(),
                port,
                username,
                fallback_id: None,
                expires_at: None,
                enabled: true,
            },
            password: Some(password),
        })
    }
}

impl Config {
    pub(super) fn validate(&mut self) -> Result<()> {
        self.name = self.name.trim().to_owned();
        ensure!(
            !self.name.is_empty()
                && self.name.chars().count() <= 120
                && !self.name.chars().any(char::is_control),
            "代理名称须为 1 至 120 个字符"
        );
        self.host = parse_host(&self.host)?;
        ensure!(self.port != 0, "代理端口须在 1 至 65535 范围内");
        if let Some(username) = &self.username {
            ensure!(
                (1..=255).contains(&username.len())
                    && !username.contains(':')
                    && !username.chars().any(char::is_control),
                "代理用户名格式无效"
            );
        }
        ensure!(
            self.expires_at
                .is_none_or(|time| (1..=MAX_EXPIRY).contains(&time)),
            "代理到期时间无效"
        );
        Ok(())
    }

    pub(super) fn active(&self, now: u64) -> bool {
        self.enabled && self.expires_at.is_none_or(|time| time > now)
    }
}

fn parse_host(value: &str) -> Result<String> {
    let host = value.trim();
    ensure!((1..=253).contains(&host.len()), "代理主机长度无效");
    if let Ok(address) = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        return Ok(address.to_string());
    }
    ensure!(
        host.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
            && host.split('.').all(|label| {
                (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
            }),
        "代理主机格式无效"
    );
    match Host::parse(host).map_err(|_| anyhow::anyhow!("代理主机格式无效"))? {
        Host::Domain(value) => Ok(value),
        Host::Ipv4(value) => Ok(value.to_string()),
        Host::Ipv6(value) => Ok(value.to_string()),
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Row {
    pub(super) id: Uuid,
    #[serde(flatten)]
    pub(super) config: Config,
    pub(super) sealed_password: Option<String>,
    pub(super) created_at: u64,
    pub(super) updated_at: u64,
    pub(super) report: Option<Report>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Report {
    pub(super) tested_at: u64,
    pub(super) checks: Vec<Check>,
    pub(super) exit_ip: Option<IpAddr>,
    pub(super) country_code: Option<String>,
    pub(super) quality: Option<Quality>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Quality {
    Excellent,
    Good,
    Fair,
    Poor,
    Unavailable,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Check {
    pub(super) name: String,
    pub(super) ok: bool,
    pub(super) latency_ms: Option<u64>,
    pub(super) message: String,
}

impl Row {
    pub(super) fn latency_ms(&self) -> Option<u64> {
        self.report.as_ref()?.checks.first()?.latency_ms
    }

    /// 当前时间使用 Unix 秒。启用且未过期时才采用最近一次检测结果
    pub(super) fn status(&self, now: u64) -> &'static str {
        if !self.config.enabled {
            "disabled"
        } else if self.config.expires_at.is_some_and(|time| time <= now) {
            "expired"
        } else if let Some(check) = self
            .report
            .as_ref()
            .and_then(|report| report.checks.first())
        {
            if check.ok { "available" } else { "unavailable" }
        } else {
            "unknown"
        }
    }

    pub(super) fn view(&self, now: u64) -> Value {
        let config = &self.config;
        let report = self.report.as_ref();
        json!({
            "id": self.id, "name": config.name, "protocol": config.protocol,
            "host": config.host, "port": config.port, "username": config.username,
            "fallback_id": config.fallback_id, "expires_at": config.expires_at,
            "enabled": config.enabled, "has_password": self.sealed_password.is_some(),
            "created_at": self.created_at, "updated_at": self.updated_at,
            "status": self.status(now), "tested_at": report.map(|report| report.tested_at),
            "latency_ms": self.latency_ms(),
            "exit_ip": report.and_then(|report| report.exit_ip),
            "country_code": report.and_then(|report| report.country_code.as_deref()),
            "quality": report.and_then(|report| report.quality),
            "report": report,
        })
    }

    /// 导出重建代理所需的配置，省略密码及临时检测结果
    pub(super) fn export(&self) -> Value {
        let config = &self.config;
        json!({
            "id": self.id, "name": config.name, "protocol": config.protocol,
            "host": config.host, "port": config.port, "username": config.username,
            "fallback_id": config.fallback_id, "expires_at": config.expires_at,
            "enabled": config.enabled,
        })
    }
}

#[derive(Default, Deserialize, Serialize, Clone)]
pub(super) struct Document {
    pub(super) rows: Vec<Row>,
}

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
