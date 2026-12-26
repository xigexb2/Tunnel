//! DDNS 服务商凭据到纯 Rust 适配器的工厂。

use anyhow::{Context, Result};
use serde_json::Value;
use tunnel_ddns::{DdnsProvider, DdnsProviderKind, ProviderCredentials, build_provider};

pub(super) fn build_specialized(
    kind: DdnsProviderKind,
    credentials: &Value,
) -> Result<Option<Box<dyn DdnsProvider>>> {
    let provider = match kind {
        DdnsProviderKind::AliDns => Some(build_provider(ProviderCredentials::AliDns {
            endpoint: optional_string(credentials, "endpoint")
                .unwrap_or_else(|| "https://alidns.aliyuncs.com/".to_owned()),
            access_key_id: required_string(credentials, "access_key_id")?,
            access_key_secret: required_string(credentials, "access_key_secret")?,
        })?),
        DdnsProviderKind::Route53 => Some(build_provider(ProviderCredentials::Route53 {
            endpoint: optional_string(credentials, "endpoint")
                .unwrap_or_else(|| "https://route53.amazonaws.com".to_owned()),
            hosted_zone_id: required_string(credentials, "hosted_zone_id")?,
            access_key_id: required_string(credentials, "access_key_id")?,
            secret_access_key: required_string(credentials, "secret_access_key")?,
            region: optional_string(credentials, "region")
                .unwrap_or_else(|| "us-east-1".to_owned()),
        })?),
        DdnsProviderKind::CustomWebhook => Some(build_provider(ProviderCredentials::Webhook {
            endpoint: required_string(credentials, "endpoint")?,
            bearer_token: optional_string(credentials, "bearer_token"),
        })?),
        _ => None,
    };
    Ok(provider)
}

fn required_string(credentials: &Value, key: &str) -> Result<String> {
    credentials
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .with_context(|| format!("DNS 服务商凭据缺少 {key}"))
}

fn optional_string(credentials: &Value, key: &str) -> Option<String> {
    credentials
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}
