//! DNS 服务商适配器。凭据由服务端密文存储层解密后短时传入。

mod alidns;
mod route53;
mod webhook;

pub use alidns::{AliDnsProvider, AliDnsSettings};
pub use route53::{Route53Provider, Route53Settings};
pub use webhook::{WebhookProvider, WebhookSettings};

use anyhow::Result;
use reqwest::Url;

/// 服务端解密后的服务商配置。该枚举不实现 Debug，避免凭据意外进入日志。
pub enum ProviderCredentials {
    AliDns {
        endpoint: String,
        access_key_id: String,
        access_key_secret: String,
    },
    Route53 {
        endpoint: String,
        hosted_zone_id: String,
        access_key_id: String,
        secret_access_key: String,
        region: String,
    },
    Webhook {
        endpoint: String,
        bearer_token: Option<String>,
    },
}

/// 从服务端密文存储层的明文视图构造适配器。
pub fn build_provider(credentials: ProviderCredentials) -> Result<Box<dyn crate::DdnsProvider>> {
    let timeout = std::time::Duration::from_secs(10);
    match credentials {
        ProviderCredentials::AliDns {
            endpoint,
            access_key_id,
            access_key_secret,
        } => Ok(Box::new(AliDnsProvider::new(AliDnsSettings {
            endpoint: Url::parse(&endpoint)?,
            access_key_id,
            access_key_secret,
            timeout,
        })?)),
        ProviderCredentials::Route53 {
            endpoint,
            hosted_zone_id,
            access_key_id,
            secret_access_key,
            region,
        } => Ok(Box::new(Route53Provider::new(Route53Settings {
            endpoint: Url::parse(&endpoint)?,
            hosted_zone_id,
            access_key_id,
            secret_access_key,
            region,
            timeout,
        })?)),
        ProviderCredentials::Webhook {
            endpoint,
            bearer_token,
        } => Ok(Box::new(WebhookProvider::new(WebhookSettings {
            endpoint: Url::parse(&endpoint)?,
            bearer_token,
            timeout,
        })?)),
    }
}
