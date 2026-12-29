//! 统一 DNS 凭据到 ACME 的适配。签发器只接收本服务商所需的字段。

use super::Credentials;
use anyhow::{Context, Result, anyhow, ensure};
use std::collections::BTreeMap;
use tunnel_storage::DomainAcmeProvider;
use zeroize::Zeroizing;

/// DNSPod 传统令牌与腾讯云 SecretId、SecretKey 不互通。
pub(crate) fn acme_provider(name: &str) -> Option<DomainAcmeProvider> {
    use DomainAcmeProvider::*;
    Some(match name {
        "cloudflare" => Cloudflare,
        "ali_dns" => Alidns,
        "tencentcloud" => Tencentcloud,
        "route53" => Route53,
        "huaweicloud" => Huaweicloud,
        "baiducloud" => Baiducloud,
        "dnsla" => Dnsla,
        "gname" => Gname,
        "digitalocean" => Digitalocean,
        "godaddyv3" => Godaddyv3,
        "porkbun" => Porkbun,
        "linode" => Linode,
        "vultr" => Vultr,
        "vercel" => Vercel,
        "netlify" => Netlify,
        "gandiv5" => Gandiv5,
        _ => return None,
    })
}

/// 兼容统一凭据中动态 DNS 使用的专属字段，避免把区域限定或自定义端点传给签发器。
pub(crate) fn acme_credentials(name: &str, plaintext: &str) -> Result<Credentials> {
    let provider = acme_provider(name).context("该 DNS 凭据不支持自动签发")?;
    let mut fields: BTreeMap<String, Zeroizing<String>> =
        serde_json::from_str(plaintext).map_err(|_| anyhow!("DNS 凭据格式无效"))?;
    let mut credentials = Credentials {
        api_token: fields.remove("api_token"),
        access_key_id: fields.remove("access_key_id"),
        access_key_secret: fields.remove(if provider == DomainAcmeProvider::Route53 {
            "secret_access_key"
        } else {
            "access_key_secret"
        }),
        secret_id: fields.remove("secret_id"),
        secret_key: fields.remove("secret_key"),
        region: fields.remove("region"),
    };
    match provider {
        DomainAcmeProvider::Route53 => {
            credentials.region = None;
            fields.remove("hosted_zone_id");
            fields.remove("endpoint");
        }
        DomainAcmeProvider::Alidns => {
            fields.remove("endpoint");
        }
        DomainAcmeProvider::Cloudflare => {
            fields.remove("zone_id");
            fields.remove("base_url");
        }
        DomainAcmeProvider::Digitalocean
        | DomainAcmeProvider::Linode
        | DomainAcmeProvider::Vultr
        | DomainAcmeProvider::Godaddyv3 => {
            fields.remove("base_url");
        }
        _ => {}
    }
    credentials.normalize();
    ensure!(
        fields.is_empty() && credentials.valid_for(provider),
        "DNS 凭据与服务商不匹配"
    );
    Ok(credentials)
}
