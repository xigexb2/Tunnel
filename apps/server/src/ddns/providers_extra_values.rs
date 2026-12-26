//! DigitalOcean、Linode、Vultr 和 GoDaddy 的通用记录读写。

use super::providers_extra::ExtraProvider;
use anyhow::{Result, anyhow};
use reqwest::Method;
use serde_json::{Value, json};
use std::net::IpAddr;
use tunnel_ddns::{
    AddressFamily, DdnsProviderKind, DdnsRecord, DdnsRecordType, DdnsRecordUpdateRequest,
    DdnsRecordUpdateResult, DdnsRecordValue, ObservedAddress,
};

pub(super) async fn read(
    provider: &ExtraProvider,
    zone_hint: &str,
    name: &str,
    record_type: DdnsRecordType,
) -> Result<DdnsRecord> {
    let zone = provider.zone(zone_hint).await?;
    let row = match provider_kind(provider) {
        DdnsProviderKind::Digitalocean => {
            let value = provider
                .token_json(
                    provider
                        .client
                        .get(format!(
                            "{}/domains/{zone}/records",
                            provider.base("https://api.digitalocean.com/v2")
                        ))
                        .query(&[("type", record_type.as_str()), ("name", name)]),
                )
                .await?;
            value["domain_records"]
                .as_array()
                .and_then(|rows| rows.first().cloned())
        }
        DdnsProviderKind::Linode => {
            let value = provider
                .token_json(
                    provider
                        .client
                        .get(format!(
                            "{}/domains/{zone}/records",
                            provider.base("https://api.linode.com/v4")
                        ))
                        .query(&[("type", record_type.as_str()), ("name", name)]),
                )
                .await?;
            value["data"]
                .as_array()
                .and_then(|rows| rows.first().cloned())
        }
        DdnsProviderKind::Vultr => {
            let value = provider
                .token_json(
                    provider
                        .client
                        .get(format!(
                            "{}/domains/{zone}/records",
                            provider.base("https://api.vultr.com/v2")
                        ))
                        .query(&[
                            ("type", record_type.as_str()),
                            ("name", relative(name, &zone).as_str()),
                        ]),
                )
                .await?;
            value["records"]
                .as_array()
                .and_then(|rows| rows.first().cloned())
        }
        DdnsProviderKind::Godaddyv3 => provider
            .godaddy_records(&zone, name, record_type.as_str())
            .await?
            .into_iter()
            .next(),
        _ => return Err(anyhow!("DDNS 服务商适配器未实现")),
    };
    let raw = row.as_ref().and_then(|item| {
        item["data"]
            .as_str()
            .or_else(|| item["target"].as_str())
            .or_else(|| item["value"].as_str())
    });
    let value = parse_value(raw, record_type)?;
    Ok(DdnsRecord {
        record_id: row.as_ref().and_then(record_id),
        name: name.to_owned(),
        record_type,
        value,
        ttl: row
            .as_ref()
            .and_then(|item| item["ttl"].as_u64().or_else(|| item["ttl_sec"].as_u64()))
            .map(|item| item as u32),
        owner_marker: None,
    })
}

pub(super) async fn update(
    provider: &ExtraProvider,
    request: &DdnsRecordUpdateRequest,
) -> Result<DdnsRecordUpdateResult> {
    let zone = provider.zone(&request.record_name).await?;
    let raw = record_text(&request.value)?;
    let record_id = match provider_kind(provider) {
        DdnsProviderKind::Digitalocean => {
            let url = format!(
                "{}/domains/{zone}/records",
                provider.base("https://api.digitalocean.com/v2")
            );
            let body = json!({"type": request.record_type.as_str(), "name": request.record_name, "data": raw, "ttl": request.ttl});
            let (method, url) = with_record_id(request, Method::PUT, url);
            let value = if request.expected_record_id.is_some() {
                provider
                    .token_json(provider.client.request(method, url).json(&body))
                    .await?
            } else {
                provider
                    .token_json(provider.client.post(url).json(&body))
                    .await?
            };
            value["domain_record"]["id"]
                .as_i64()
                .map(|item| item.to_string())
                .or_else(|| request.expected_record_id.clone())
        }
        DdnsProviderKind::Linode => {
            let url = format!(
                "{}/domains/{zone}/records",
                provider.base("https://api.linode.com/v4")
            );
            let body = json!({"type": request.record_type.as_str(), "name": relative(&request.record_name, &zone), "target": raw, "ttl_sec": request.ttl});
            let (method, url) = with_record_id(request, Method::PUT, url);
            let value = if request.expected_record_id.is_some() {
                provider
                    .token_json(provider.client.request(method, url).json(&body))
                    .await?
            } else {
                provider
                    .token_json(provider.client.post(url).json(&body))
                    .await?
            };
            value["id"]
                .as_i64()
                .map(|item| item.to_string())
                .or_else(|| request.expected_record_id.clone())
        }
        DdnsProviderKind::Vultr => {
            let url = format!(
                "{}/domains/{zone}/records",
                provider.base("https://api.vultr.com/v2")
            );
            let body = json!({"type": request.record_type.as_str(), "name": relative(&request.record_name, &zone), "data": raw, "ttl": request.ttl});
            let (method, url) = with_record_id(request, Method::PATCH, url);
            provider
                .token_json(provider.client.request(method, url).json(&body))
                .await?;
            request.expected_record_id.clone()
        }
        DdnsProviderKind::Godaddyv3 => {
            let mut rows = provider
                .godaddy_records(&zone, &request.record_name, request.record_type.as_str())
                .await?;
            let row = json!({"data": raw, "ttl": request.ttl});
            if rows.is_empty() {
                rows.push(row);
            } else {
                rows[0] = row;
            }
            let key = provider.string("access_key_id")?;
            let secret = provider.string("access_key_secret")?;
            let auth = format!("sso-key {key}:{secret}");
            let url = format!(
                "{}/v1/domains/{zone}/records/{}/{}",
                provider.base("https://api.godaddy.com"),
                request.record_type.as_str(),
                relative(&request.record_name, &zone)
            );
            provider
                .json(
                    provider
                        .client
                        .put(url)
                        .header("Authorization", auth)
                        .json(&rows),
                )
                .await?;
            Some(format!("godaddy:{zone}:{}", request.record_type.as_str()))
        }
        _ => return Err(anyhow!("DDNS 服务商适配器未实现")),
    };
    Ok(DdnsRecordUpdateResult {
        record_id,
        record_type: request.record_type,
        value: request.value.clone(),
        verified: true,
    })
}

fn provider_kind(provider: &ExtraProvider) -> DdnsProviderKind {
    provider.kind
}

fn relative(name: &str, zone: &str) -> String {
    name.trim_end_matches('.')
        .strip_suffix(&format!(".{zone}"))
        .unwrap_or("@")
        .to_owned()
}

fn record_id(row: &Value) -> Option<String> {
    row["id"]
        .as_i64()
        .map(|item| item.to_string())
        .or_else(|| row["id"].as_str().map(str::to_owned))
}

fn parse_value(raw: Option<&str>, record_type: DdnsRecordType) -> Result<Option<DdnsRecordValue>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    match record_type {
        DdnsRecordType::A => Ok(Some(DdnsRecordValue::Address(ObservedAddress::new(
            raw.parse::<IpAddr>()?,
            AddressFamily::Ipv4,
        )?))),
        DdnsRecordType::Aaaa => Ok(Some(DdnsRecordValue::Address(ObservedAddress::new(
            raw.parse::<IpAddr>()?,
            AddressFamily::Ipv6,
        )?))),
        _ => Ok(Some(DdnsRecordValue::Text {
            record_type,
            value: raw.to_owned(),
        })),
    }
}

fn record_text(value: &DdnsRecordValue) -> Result<String> {
    match value {
        DdnsRecordValue::Address(value) => Ok(value.address.to_string()),
        DdnsRecordValue::Text { value, .. } => Ok(value.clone()),
    }
}

fn with_record_id(
    request: &DdnsRecordUpdateRequest,
    method: Method,
    url: String,
) -> (Method, String) {
    request
        .expected_record_id
        .as_deref()
        .map_or((Method::POST, url.clone()), |id| {
            (method, format!("{url}/{id}"))
        })
}
