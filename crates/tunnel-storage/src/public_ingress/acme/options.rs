//! 公网证书续签时可公开的签发参数，凭据、EAB 和自定义私钥单独加密保存。

use super::DomainAcmeProvider;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddrV4};
use uuid::Uuid;

/// 机构可配置在全局或单域名级别，目录与外部账号绑定由机构决定。
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AcmeAuthority {
    pub issuer: String,
    pub directory_url: Option<String>,
    pub order_timeout_seconds: u32,
    /// 可选的系统代理标识。未设置时由 ACME 客户端直接连接机构。
    #[serde(default)]
    pub proxy_id: Option<Uuid>,
}

impl Default for AcmeAuthority {
    fn default() -> Self {
        Self {
            issuer: "letsencrypt".into(),
            directory_url: None,
            order_timeout_seconds: 420,
            proxy_id: None,
        }
    }
}

/// 每个域名独立的签发参数，省略机构表示执行时继承全局配置。
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AcmeOptions {
    /// 首次申请不占用重试次数，零表示失败后仅允许手动重新发起。
    pub max_retries: u8,
    pub additional_domains: Vec<String>,
    pub key_source: String,
    pub key_algorithm: String,
    pub authority: Option<AcmeAuthority>,
    pub validity_hours: Option<u32>,
    pub preferred_chain: Option<String>,
    pub profile: Option<String>,
    pub omit_common_name: bool,
    pub dns_resolvers: Vec<String>,
    pub dns_wait_seconds: Option<u32>,
    pub dns_timeout_seconds: Option<u32>,
    pub dns_ttl_seconds: Option<u32>,
    pub disable_cname: bool,
    pub disable_ari: bool,
}

impl Default for AcmeOptions {
    fn default() -> Self {
        Self {
            max_retries: 5,
            additional_domains: Vec::new(),
            key_source: "random".into(),
            key_algorithm: "EC384".into(),
            authority: None,
            validity_hours: None,
            preferred_chain: None,
            profile: None,
            omit_common_name: true,
            dns_resolvers: Vec::new(),
            dns_wait_seconds: None,
            dns_timeout_seconds: None,
            dns_ttl_seconds: None,
            disable_cname: false,
            disable_ari: true,
        }
    }
}

impl AcmeOptions {
    /// 独立证书按输入顺序申请不同注册域，首项为主域名，规范化后禁止重复。
    pub fn normalize_certificate_domains(
        domains: &[String],
        provider: DomainAcmeProvider,
    ) -> Result<Vec<String>> {
        ensure!(
            (1..=100).contains(&domains.len()),
            "证书须包含 1 到 100 个域名"
        );
        let mut names = Vec::with_capacity(domains.len());
        for value in domains {
            let name = crate::normalize_public_domain(value.trim())?;
            let (_, tld) = name.rsplit_once('.').context("请填写完整域名")?;
            ensure!(tld.bytes().any(|b| b.is_ascii_alphabetic()), "顶级域无效");
            ensure!(
                provider != DomainAcmeProvider::Http01 || !name.starts_with("*."),
                "HTTP-01 不支持通配域名"
            );
            ensure!(!names.contains(&name), "证书域名不能重复");
            names.push(name);
        }
        Ok(names)
    }

    /// 主域名始终排在首位，附加名称按输入顺序去重，避免重复挑战和私钥写入。
    pub fn normalize_domains(&mut self, host: &str, provider: DomainAcmeProvider) -> Result<()> {
        super::require_dns_name(host)?;
        let primary_scope = domain_scope(host)?;
        let mut names = Vec::with_capacity(self.additional_domains.len().min(99));
        for value in &self.additional_domains {
            let name = crate::normalize_public_domain(value)?;
            super::require_dns_name(&name)?;
            ensure!(
                domain_scope(&name)? == primary_scope,
                "附加域名必须与主域名属于同一注册域名"
            );
            if name != host && !names.contains(&name) {
                ensure!(names.len() < 99, "同一张证书最多包含 100 个域名");
                names.push(name);
            }
        }
        ensure!(
            provider != DomainAcmeProvider::Http01
                || (!host.starts_with("*.") && names.iter().all(|name| !name.starts_with("*."))),
            "HTTP-01 不支持通配域名"
        );
        self.additional_domains = names;
        Ok(())
    }

    /// 写入配置和执行签发前均校验，禁止透传未知选项或无效的服务商参数。
    pub fn validate(&self, provider: DomainAcmeProvider) -> Result<()> {
        ensure!(self.max_retries <= 10, "自动重试次数须为 0–10 次");
        ensure!(
            self.additional_domains.len() < 100,
            "同一张证书最多包含 100 个域名"
        );
        for name in &self.additional_domains {
            super::require_dns_name(name)?;
            ensure!(
                provider != DomainAcmeProvider::Http01 || !name.starts_with("*."),
                "HTTP-01 不支持通配域名"
            );
        }
        ensure!(
            matches!(self.key_source.as_str(), "random" | "reuse" | "custom"),
            "证书私钥来源无效"
        );
        ensure!(
            matches!(
                self.key_algorithm.as_str(),
                "EC256" | "EC384" | "RSA2048" | "RSA3072" | "RSA4096" | "RSA8192"
            ),
            "证书私钥算法或位数无效"
        );
        if let Some(authority) = &self.authority {
            authority.validate()?;
        }
        ensure!(
            self.validity_hours
                .is_none_or(|hours| (1..=8760).contains(&hours)),
            "申请有效期须为 1–8760 小时"
        );
        if let Some(chain) = &self.preferred_chain {
            ensure!(
                (1..=128).contains(&chain.len())
                    && chain.trim() == chain
                    && chain.bytes().all(|b| b == b' ' || b.is_ascii_graphic()),
                "首选证书链名称须为 1–128 个可见 ASCII 字符且不能以空格开头或结尾"
            );
        }
        if let Some(profile) = &self.profile {
            ensure!(
                (1..=64).contains(&profile.len())
                    && profile
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')),
                "证书配置名称仅接受 1–64 个字母、数字、下划线、点或短横线"
            );
        }
        self.validate_dns(provider)
    }

    fn validate_dns(&self, provider: DomainAcmeProvider) -> Result<()> {
        let Some(minimum) = provider.min_ttl() else {
            ensure!(
                self.dns_resolvers.is_empty()
                    && self.dns_wait_seconds.is_none()
                    && self.dns_timeout_seconds.is_none()
                    && self.dns_ttl_seconds.is_none()
                    && !self.disable_cname,
                "HTTP-01 不接受 DNS 验证参数"
            );
            return Ok(());
        };
        ensure!(
            self.dns_resolvers.len() <= 10
                && self.dns_resolvers.iter().all(|value| valid_resolver(value)),
            "最多填写 10 个 DNS 解析器，支持 IPv4 直连或受控 DNS URL"
        );
        ensure!(
            [self.dns_wait_seconds, self.dns_timeout_seconds]
                .into_iter()
                .flatten()
                .all(|value| (1..=300).contains(&value)),
            "DNS 等待和超时须为 1–300 秒"
        );
        ensure!(
            self.dns_ttl_seconds
                .is_none_or(|ttl| (minimum..=86_400).contains(&ttl)),
            "所选 DNS 服务商的 TTL 须为 {minimum}–86400 秒"
        );
        Ok(())
    }
}

fn domain_scope(host: &str) -> Result<String> {
    let name = host.strip_prefix("*.").unwrap_or(host);
    let mut labels = name.rsplit('.');
    let tld = labels.next().context("域名缺少顶级域")?;
    let registrable = labels.next().context("域名缺少可注册部分")?;
    ensure!(!tld.is_empty() && !registrable.is_empty(), "域名层级无效");
    Ok(format!("{registrable}.{tld}"))
}

fn valid_resolver(value: &str) -> bool {
    if let Some((scheme, rest)) = value.split_once("://") {
        if !matches!(
            scheme.to_ascii_lowercase().as_str(),
            "udp" | "tcp" | "tls" | "dot" | "https" | "doh" | "quic" | "doq"
        ) {
            return false;
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() || authority.contains('@') {
            return false;
        }
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let Some((host, suffix)) = stripped.split_once(']') else {
                return false;
            };
            let port = suffix.strip_prefix(':').unwrap_or_default();
            (host, port)
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            if host.contains(':') {
                return false;
            }
            (host, port)
        } else {
            (authority, "")
        };
        if host.is_empty() || host.chars().any(char::is_whitespace) {
            return false;
        }
        let default_port = match scheme.to_ascii_lowercase().as_str() {
            "tls" | "dot" | "quic" | "doq" => 853,
            "https" | "doh" => 443,
            _ => 53,
        };
        let port = if port.is_empty() {
            default_port
        } else if let Ok(port) = port.parse::<u16>() {
            port
        } else {
            return false;
        };
        return port != 0;
    }
    let address = if let Ok(address) = value.parse::<Ipv4Addr>() {
        address
    } else if let Ok(socket) = value.parse::<SocketAddrV4>() {
        if socket.port() == 0 {
            return false;
        }
        *socket.ip()
    } else {
        return false;
    };
    // 排除当前网络、组播及保留网段，允许内网和本地解析器。
    (1..224).contains(&address.octets()[0])
}

impl DomainAcmeProvider {
    /// 服务商的 TXT 记录最短生存时间，以秒为单位。HTTP-01 无需 TXT 记录。
    pub const fn min_ttl(self) -> Option<u32> {
        match self {
            Self::Http01 => None,
            Self::Cloudflare => Some(120),
            Self::Godaddyv3 => Some(600),
            Self::Porkbun | Self::Linode | Self::Gandiv5 => Some(300),
            _ => Some(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AcmeOptions, DomainAcmeProvider};

    #[test]
    fn additional_domains_must_share_primary_domain() {
        let mut options = AcmeOptions {
            additional_domains: vec!["api.xigexb.top".into()],
            ..Default::default()
        };
        assert!(
            options
                .normalize_domains("xigexb.top", DomainAcmeProvider::Cloudflare)
                .is_ok()
        );

        options.additional_domains = vec!["xigexb.xyz".into()];
        assert!(
            options
                .normalize_domains("xigexb.top", DomainAcmeProvider::Cloudflare)
                .is_err()
        );
    }

    #[test]
    fn dns_resolver_schemes_are_accepted() {
        let options = AcmeOptions {
            dns_resolvers: vec![
                "1.1.1.1:53".into(),
                "tcp://8.8.8.8:53".into(),
                "tls://dns.google:853".into(),
                "https://cloudflare-dns.com/dns-query".into(),
            ],
            ..Default::default()
        };
        assert!(options.validate(DomainAcmeProvider::Cloudflare).is_ok());

        let options = AcmeOptions {
            dns_resolvers: vec!["ftp://dns.google:53".into()],
            ..Default::default()
        };
        assert!(options.validate(DomainAcmeProvider::Cloudflare).is_err());
    }

    #[test]
    fn dns_resolvers_are_limited_to_ten() {
        let mut options = AcmeOptions {
            dns_resolvers: (1..=10).map(|octet| format!("1.1.1.{octet}")).collect(),
            ..Default::default()
        };
        assert!(options.validate(DomainAcmeProvider::Cloudflare).is_ok());
        options.dns_resolvers.push("1.1.1.11".into());
        assert!(options.validate(DomainAcmeProvider::Cloudflare).is_err());
    }

    #[test]
    fn wildcard_and_base_domain_share_scope() {
        let mut options = AcmeOptions {
            additional_domains: vec!["*.api.xigexb.top".into(), "xigexb.top".into()],
            ..Default::default()
        };
        assert!(
            options
                .normalize_domains("*.xigexb.top", DomainAcmeProvider::Cloudflare)
                .is_ok()
        );
    }
}
