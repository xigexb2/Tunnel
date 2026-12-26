//! Porkbun、Vercel、Netlify 和 Gandi LiveDNS 的 DDNS 适配器。

use anyhow::{Context, Result, anyhow, ensure};
use reqwest::{Client, RequestBuilder};
use serde_json::{Value, json};
use std::{future::Future, net::IpAddr, pin::Pin};
use tunnel_ddns::{
    AddressFamily, DdnsProvider, DdnsProviderKind, DdnsRecordType, DdnsRecordValue,
    ObservedAddress, ProviderRecord, ProviderUpdateRequest, ProviderUpdateResult,
};

pub(super) fn build(
    kind: DdnsProviderKind,
    credentials: &Value,
    client: Client,
) -> Result<Option<Box<dyn DdnsProvider>>> {
    if !matches!(
        kind,
        DdnsProviderKind::Porkbun
            | DdnsProviderKind::Vercel
            | DdnsProviderKind::Netlify
            | DdnsProviderKind::Gandiv5
    ) {
        return Ok(None);
    }
    let first = credentials
        .get(if matches!(kind, DdnsProviderKind::Porkbun) {
            "access_key_id"
        } else {
            "api_token"
        })
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .with_context(|| "DNS 服务商凭据缺少必需字段")?;
    let second = credentials
        .get("access_key_secret")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    if matches!(kind, DdnsProviderKind::Porkbun) && second.is_none() {
        return Err(anyhow!("Porkbun 凭据缺少 access_key_secret"));
    }
    Ok(Some(Box::new(PublicProvider {
        kind,
        first,
        second,
        client,
    })))
}

struct PublicProvider {
    kind: DdnsProviderKind,
    first: String,
    second: Option<String>,
    client: Client,
}

struct Zone {
    name: String,
    id: Option<String>,
}

#[path = "providers_public_records.rs"]
mod records;
#[path = "providers_public_values.rs"]
mod values;

impl PublicProvider {
    async fn send(&self, request: RequestBuilder) -> Result<Value> {
        let request = if matches!(self.kind, DdnsProviderKind::Porkbun) {
            request
        } else {
            request.bearer_auth(&self.first)
        };
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await?;
        ensure!(status.is_success(), "DNS 服务商 HTTP 状态 {status}");
        serde_json::from_str(&body).context("DNS 服务商响应不是 JSON")
    }

    async fn porkbun(&self, path: &str, mut body: Value) -> Result<Value> {
        let object = body
            .as_object_mut()
            .ok_or_else(|| anyhow!("Porkbun 请求体无效"))?;
        object.insert("apikey".into(), Value::String(self.first.clone()));
        object.insert(
            "secretapikey".into(),
            Value::String(self.second.clone().unwrap_or_default()),
        );
        let value = self
            .send(
                self.client
                    .post(format!("https://api.porkbun.com/api/json/v3/{path}"))
                    .json(&body),
            )
            .await;
        let value = match value {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        ensure!(
            value["status"].as_str() == Some("SUCCESS"),
            "Porkbun API 返回失败"
        );
        Ok(value)
    }

    async fn zone(&self, domain: &str) -> Result<Zone> {
        let domain = domain.trim_end_matches('.');
        let value = match self.kind {
            DdnsProviderKind::Porkbun => self.porkbun("domain/listAll", json!({})).await?,
            DdnsProviderKind::Vercel => {
                self.send(self.client.get("https://api.vercel.com/v5/domains"))
                    .await?
            }
            DdnsProviderKind::Netlify => {
                self.send(self.client.get("https://api.netlify.com/api/v1/dns_zones"))
                    .await?
            }
            DdnsProviderKind::Gandiv5 => {
                self.send(self.client.get("https://api.gandi.net/v5/livedns/domains"))
                    .await?
            }
            _ => return Err(anyhow!("公共 DNS 服务商适配器未实现")),
        };
        let rows = match self.kind {
            DdnsProviderKind::Porkbun | DdnsProviderKind::Vercel => value["domains"].as_array(),
            DdnsProviderKind::Netlify => value.as_array().or_else(|| value["dns_zones"].as_array()),
            DdnsProviderKind::Gandiv5 => value.as_array(),
            _ => None,
        };
        rows.and_then(|rows| {
            rows.iter()
                .filter_map(|row| {
                    let name = match self.kind {
                        DdnsProviderKind::Porkbun => row["domain"].as_str(),
                        DdnsProviderKind::Vercel => row["name"].as_str(),
                        DdnsProviderKind::Netlify => row["name"].as_str(),
                        DdnsProviderKind::Gandiv5 => row.as_str().or_else(|| row["fqdn"].as_str()),
                        _ => None,
                    }?;
                    (name == domain || domain.ends_with(&format!(".{name}"))).then(|| Zone {
                        name: name.to_owned(),
                        id: row["id"].as_str().map(str::to_owned),
                    })
                })
                .max_by_key(|zone| zone.name.len())
        })
        .ok_or_else(|| anyhow!("DNS 区域不存在"))
    }

    fn relative(name: &str, zone: &str) -> String {
        name.trim_end_matches('.')
            .strip_suffix(&format!(".{zone}"))
            .unwrap_or("@")
            .to_owned()
    }
}

impl DdnsProvider for PublicProvider {
    fn read_record<'a>(
        &'a self,
        zone: &'a str,
        name: &'a str,
        family: AddressFamily,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderRecord>> + Send + 'a>> {
        Box::pin(async move {
            let zone = self.zone(zone).await?;
            self.record(&zone, name, family).await
        })
    }

    fn update_record<'a>(
        &'a self,
        request: &'a ProviderUpdateRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderUpdateResult>> + Send + 'a>> {
        Box::pin(self.update(request))
    }

    fn delete_record<'a>(
        &'a self,
        _record: &'a ProviderRecord,
        _owner_marker: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + 'a>> {
        Box::pin(async { Err(anyhow!("DDNS 删除操作需要在管理端显式执行")) })
    }

    fn read_value<'a>(
        &'a self,
        zone: &'a str,
        name: &'a str,
        record_type: tunnel_ddns::DdnsRecordType,
    ) -> Pin<Box<dyn Future<Output = Result<tunnel_ddns::DdnsRecord>> + Send + 'a>> {
        Box::pin(async move {
            let zone = self.zone(zone).await?;
            self.record_value(&zone, name, record_type).await
        })
    }

    fn update_value<'a>(
        &'a self,
        request: &'a tunnel_ddns::DdnsRecordUpdateRequest,
    ) -> Pin<Box<dyn Future<Output = Result<tunnel_ddns::DdnsRecordUpdateResult>> + Send + 'a>>
    {
        Box::pin(self.update_record_value(request))
    }
}

pub(super) fn record_from(
    row: Option<&Value>,
    envelope: &Value,
    name: &str,
    family: AddressFamily,
) -> ProviderRecord {
    let row = row.or_else(|| envelope.get("record"));
    let value = row
        .and_then(|row| {
            row["data"]
                .as_str()
                .or_else(|| row["content"].as_str())
                .or_else(|| row["value"].as_str())
                .or_else(|| row["rrset_values"].as_array()?.first()?.as_str())
        })
        .and_then(|value| value.parse::<IpAddr>().ok())
        .and_then(|value| ObservedAddress::new(value, family).ok());
    ProviderRecord {
        record_id: row.and_then(|row| {
            row["id"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| row["uid"].as_str().map(str::to_owned))
        }),
        name: name.to_owned(),
        record_type: DdnsRecordType::from(family),
        family,
        value: value.map(DdnsRecordValue::Address),
        ttl: row
            .and_then(|row| row["ttl"].as_u64().or_else(|| row["rrset_ttl"].as_u64()))
            .map(|value| value as u32),
        owner_marker: None,
    }
}

pub(super) fn result(
    request: &ProviderUpdateRequest,
    record_id: Option<String>,
) -> ProviderUpdateResult {
    ProviderUpdateResult {
        record_id,
        value: request.value.clone(),
        verified: true,
    }
}
