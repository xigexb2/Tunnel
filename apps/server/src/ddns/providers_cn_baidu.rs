//! 百度智能云 BCE DNS DDNS 适配器。

use anyhow::{Context, Result, anyhow, ensure};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Method;
use serde_json::{Value, json};
use sha2::Sha256;
use std::net::IpAddr;
use tunnel_ddns::{
    AddressFamily, DdnsProvider, DdnsRecord, DdnsRecordType, DdnsRecordUpdateRequest,
    DdnsRecordUpdateResult, DdnsRecordValue, ObservedAddress, ProviderRecord,
    ProviderUpdateRequest, ProviderUpdateResult,
};

type HmacSha256 = Hmac<Sha256>;

pub(super) struct BaiduProvider {
    client: reqwest::Client,
    credentials: Value,
}

impl BaiduProvider {
    pub(super) fn new(credentials: &Value, client: reqwest::Client) -> Self {
        Self {
            client,
            credentials: credentials.clone(),
        }
    }
    fn string(&self, key: &str) -> Result<String> {
        self.credentials
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .with_context(|| format!("百度智能云凭据缺少 {key}"))
    }
    async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<Value> {
        let url = reqwest::Url::parse_with_params(
            &format!("https://dns.baidubce.com{path}"),
            query.iter().copied(),
        )?;
        let bytes = body
            .map(|v| serde_json::to_vec(&v))
            .transpose()?
            .unwrap_or_default();
        let date = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let host = url.host_str().unwrap_or_default().to_owned();
        let content = (!bytes.is_empty()).then_some("application/json");
        let signed = if content.is_some() {
            "content-type;host;x-bce-date"
        } else {
            "host;x-bce-date"
        };
        let headers = if let Some(content) = content {
            format!("content-type:{content}\nhost:{host}\nx-bce-date:{date}")
        } else {
            format!("host:{host}\nx-bce-date:{date}")
        };
        let canonical_query = query
            .iter()
            .map(|(key, value)| format!("{}={}", enc(key), enc(value)))
            .collect::<Vec<_>>()
            .join("&");
        let canonical = format!("{}\n{path}\n{canonical_query}\n{headers}", method.as_str());
        let info = format!("bce-auth-v1/{}/{date}/1800", self.string("access_key_id")?);
        let key = hmac_hex(
            self.string("access_key_secret")?.as_bytes(),
            info.as_bytes(),
        )?;
        let sig = hmac_hex(key.as_bytes(), canonical.as_bytes())?;
        let auth = format!("{info}/{signed}/{sig}");
        let mut request = self
            .client
            .request(method, url)
            .header("Authorization", auth)
            .header("Host", host)
            .header("x-bce-date", date);
        if let Some(content) = content {
            request = request.header("Content-Type", content);
        }
        let response = request.body(bytes).send().await?;
        let status = response.status();
        let text = response.text().await?;
        ensure!(status.is_success(), "百度智能云 DNS API 请求失败");
        serde_json::from_str(&text).context("百度智能云 DNS 响应无效")
    }
    async fn zone(&self, name: &str) -> Result<(String, String)> {
        let value = self
            .request(Method::GET, "/v1/dns/zone", &[("maxKeys", "1000")], None)
            .await?;
        let fqdn = name.trim_end_matches('.');
        let zone = value["zones"]
            .as_array()
            .and_then(|rows| {
                rows.iter()
                    .filter_map(|row| row["name"].as_str())
                    .filter(|zone| fqdn == *zone || fqdn.ends_with(&format!(".{zone}")))
                    .max_by_key(|zone| zone.len())
            })
            .context("百度智能云 DNS 区域不存在")?;
        Ok((
            zone.to_owned(),
            fqdn.strip_suffix(&format!(".{zone}"))
                .unwrap_or("@")
                .to_owned(),
        ))
    }
    async fn read(&self, name: &str, family: AddressFamily) -> Result<ProviderRecord> {
        let (zone, rr) = self.zone(name).await?;
        let value = self
            .request(
                Method::GET,
                &format!("/v1/dns/zone/{zone}/record"),
                &[("rr", rr.as_str()), ("maxKeys", "1000")],
                None,
            )
            .await?;
        let row = value["records"].as_array().and_then(|rows| {
            rows.iter().find(|row| {
                row["rr"].as_str() == Some(rr.as_str())
                    && row["type"].as_str() == Some(family.record_type())
            })
        });
        let address = row
            .and_then(|row| row["value"].as_str())
            .and_then(|value| value.parse::<IpAddr>().ok())
            .and_then(|value| ObservedAddress::new(value, family).ok());
        Ok(ProviderRecord {
            record_id: row.and_then(|row| row["id"].as_str().map(str::to_owned)),
            name: name.to_owned(),
            record_type: DdnsRecordType::from(family),
            family,
            value: address.map(DdnsRecordValue::Address),
            ttl: row.and_then(|row| row["ttl"].as_u64().map(|v| v as u32)),
            owner_marker: None,
        })
    }
    async fn read_value(&self, name: &str, record_type: DdnsRecordType) -> Result<DdnsRecord> {
        let (zone, rr) = self.zone(name).await?;
        let response = self
            .request(
                Method::GET,
                &format!("/v1/dns/zone/{zone}/record"),
                &[("rr", rr.as_str()), ("maxKeys", "1000")],
                None,
            )
            .await?;
        let row = response["records"].as_array().and_then(|rows| {
            rows.iter().find(|row| {
                row["rr"].as_str() == Some(rr.as_str())
                    && row["type"].as_str() == Some(record_type.as_str())
            })
        });
        let raw = row
            .and_then(|item| item["value"].as_str())
            .map(str::to_owned);
        let value = match record_type {
            DdnsRecordType::A => raw
                .as_deref()
                .and_then(|item| item.parse().ok())
                .map(|item| ObservedAddress::new(item, AddressFamily::Ipv4))
                .transpose()?
                .map(DdnsRecordValue::Address),
            DdnsRecordType::Aaaa => raw
                .as_deref()
                .and_then(|item| item.parse().ok())
                .map(|item| ObservedAddress::new(item, AddressFamily::Ipv6))
                .transpose()?
                .map(DdnsRecordValue::Address),
            _ => raw.map(|value| DdnsRecordValue::Text { record_type, value }),
        };
        Ok(DdnsRecord {
            record_id: row.and_then(|item| item["id"].as_str().map(str::to_owned)),
            name: name.to_owned(),
            record_type,
            value,
            ttl: row.and_then(|item| item["ttl"].as_u64().map(|item| item as u32)),
            owner_marker: None,
        })
    }
    async fn update(&self, request: &ProviderUpdateRequest) -> Result<ProviderUpdateResult> {
        let (zone, rr) = self.zone(&request.record_name).await?;
        let DdnsRecordValue::Address(address) = &request.value else {
            return Err(anyhow!("百度智能云 DDNS 仅支持 A/AAAA 记录"));
        };
        ensure!(
            address.family == request.family,
            "百度智能云 DDNS 地址族不匹配"
        );
        let body = json!({"rr":rr,"type":request.family.record_type(),"value":address.address.to_string(),"ttl":request.ttl,"line":"default"});
        let (method, path) = request.expected_record_id.as_deref().map_or_else(
            || (Method::POST, format!("/v1/dns/zone/{zone}/record")),
            |id| (Method::PUT, format!("/v1/dns/zone/{zone}/record/{id}")),
        );
        self.request(method, &path, &[], Some(body)).await?;
        Ok(ProviderUpdateResult {
            record_id: request.expected_record_id.clone(),
            value: request.value.clone(),
            verified: true,
        })
    }
    async fn update_value(
        &self,
        request: &DdnsRecordUpdateRequest,
    ) -> Result<DdnsRecordUpdateResult> {
        let (zone, rr) = self.zone(&request.record_name).await?;
        let raw = match &request.value {
            DdnsRecordValue::Address(value) => value.address.to_string(),
            DdnsRecordValue::Text { value, .. } => value.clone(),
        };
        let body = json!({
            "rr": rr,
            "type": request.record_type.as_str(),
            "value": raw,
            "ttl": request.ttl,
            "line": "default"
        });
        let (method, path) = request.expected_record_id.as_deref().map_or_else(
            || (Method::POST, format!("/v1/dns/zone/{zone}/record")),
            |id| (Method::PUT, format!("/v1/dns/zone/{zone}/record/{id}")),
        );
        self.request(method, &path, &[], Some(body)).await?;
        Ok(DdnsRecordUpdateResult {
            record_id: request.expected_record_id.clone(),
            record_type: request.record_type,
            value: request.value.clone(),
            verified: true,
        })
    }
}

impl DdnsProvider for BaiduProvider {
    fn read_record<'a>(
        &'a self,
        _zone: &'a str,
        name: &'a str,
        family: AddressFamily,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ProviderRecord>> + Send + 'a>>
    {
        Box::pin(self.read(name, family))
    }
    fn update_record<'a>(
        &'a self,
        request: &'a ProviderUpdateRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ProviderUpdateResult>> + Send + 'a>,
    > {
        Box::pin(self.update(request))
    }
    fn delete_record<'a>(
        &'a self,
        _record: &'a ProviderRecord,
        _owner_marker: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool>> + Send + 'a>> {
        Box::pin(async { Err(anyhow!("DDNS 删除操作需要在管理端显式执行")) })
    }
    fn read_value<'a>(
        &'a self,
        _zone: &'a str,
        name: &'a str,
        record_type: DdnsRecordType,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<DdnsRecord>> + Send + 'a>> {
        Box::pin(self.read_value(name, record_type))
    }
    fn update_value<'a>(
        &'a self,
        request: &'a DdnsRecordUpdateRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DdnsRecordUpdateResult>> + Send + 'a>,
    > {
        Box::pin(self.update_value(request))
    }
}

fn enc(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC)
        .to_string()
        .replace("%2F", "/")
}
fn hmac_hex(key: &[u8], value: &[u8]) -> Result<String> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| anyhow!("BCE 签名密钥无效"))?;
    mac.update(value);
    Ok(mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}
