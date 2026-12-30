//! 华为云 DNS v2 DDNS 适配器。

use anyhow::{Context, Result, anyhow, ensure};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use tunnel_ddns::{
    AddressFamily, DdnsProvider, DdnsRecord, DdnsRecordType, DdnsRecordUpdateRequest,
    DdnsRecordUpdateResult, DdnsRecordValue, ObservedAddress, ProviderRecord,
    ProviderUpdateRequest, ProviderUpdateResult,
};

type HmacSha256 = Hmac<Sha256>;

pub(super) struct HuaweiProvider {
    client: Client,
    credentials: Value,
}

impl HuaweiProvider {
    pub(super) fn new(credentials: &Value, client: Client) -> Self {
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
            .with_context(|| format!("华为云凭据缺少 {key}"))
    }
    fn base(&self) -> Result<String> {
        Ok(format!(
            "https://dns.{}.myhuaweicloud.com",
            self.string("region")?
        ))
    }
    async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Value,
    ) -> Result<Value> {
        let base = self.base()?;
        let url_base = format!("{base}{path}");
        // 华为云签名要求查询参数按名称和值排序，网络请求也使用同一顺序。
        let mut sorted_query = query.to_vec();
        sorted_query.sort_unstable();
        let url = reqwest::Url::parse_with_params(&url_base, sorted_query)?;
        let query = url.query().unwrap_or_default();
        let bytes = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body)?
        };
        let date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let host = url.host_str().context("华为云主机无效")?;
        let canonical = format!(
            "{}\n{}\n{}\nhost:{host}\nx-sdk-date:{date}\n\nhost;x-sdk-date\n{}",
            method.as_str(),
            canonical_uri(path),
            query,
            hex(&Sha256::digest(&bytes))
        );
        let to_sign = format!(
            "SDK-HMAC-SHA256\n{date}\n{}",
            hex(&Sha256::digest(canonical.as_bytes()))
        );
        let mut mac = HmacSha256::new_from_slice(self.string("access_key_secret")?.as_bytes())
            .map_err(|_| anyhow!("华为云签名密钥无效"))?;
        mac.update(to_sign.as_bytes());
        let auth = format!(
            "SDK-HMAC-SHA256 Access={}, SignedHeaders=host;x-sdk-date, Signature={}",
            self.string("access_key_id")?,
            hex(&mac.finalize().into_bytes())
        );
        let mut request = self
            .client
            .request(method, url)
            .header("X-Sdk-Date", date)
            .header("Authorization", auth);
        if !bytes.is_empty() {
            request = request
                .header("Content-Type", "application/json")
                .body(bytes);
        }
        let response = request.send().await?;
        let status = response.status();
        let text = response.text().await?;
        ensure!(status.is_success(), "华为云 DNS API 请求失败");
        if text.trim().is_empty() {
            Ok(Value::Null)
        } else {
            serde_json::from_str(&text).context("华为云 DNS 响应无效")
        }
    }
    async fn zone(&self, name: &str) -> Result<String> {
        let labels = name.trim_end_matches('.').split('.').collect::<Vec<_>>();
        for start in 0..labels.len().saturating_sub(1) {
            let candidate = format!("{}.", labels[start..].join("."));
            let value = self
                .request(
                    Method::GET,
                    "/v2/zones",
                    &[
                        ("name", candidate.as_str()),
                        ("type", "public"),
                        ("limit", "100"),
                    ],
                    Value::Null,
                )
                .await?;
            if let Some(id) = value["zones"]
                .as_array()
                .and_then(|rows| rows.first())
                .and_then(|row| row["id"].as_str())
            {
                return Ok(id.to_owned());
            }
        }
        Err(anyhow!("华为云 DNS 区域不存在"))
    }
    async fn record(&self, zone: &str, name: &str, record_type: &str) -> Result<Option<Value>> {
        let fqdn = format!("{}.", name.trim_end_matches('.'));
        let value = self
            .request(
                Method::GET,
                &format!("/v2/zones/{zone}/recordsets"),
                &[
                    ("type", record_type),
                    ("name", fqdn.as_str()),
                    ("limit", "100"),
                ],
                Value::Null,
            )
            .await?;
        Ok(value["recordsets"]
            .as_array()
            .and_then(|rows| rows.first())
            .cloned())
    }
    async fn read(&self, name: &str, family: AddressFamily) -> Result<ProviderRecord> {
        let zone = self.zone(name).await?;
        let row = self.record(&zone, name, family.record_type()).await?;
        let value = row
            .as_ref()
            .and_then(|r| r["records"].as_array())
            .and_then(|r| r.first())
            .and_then(Value::as_str)
            .and_then(|v| v.parse::<IpAddr>().ok())
            .and_then(|v| ObservedAddress::new(v, family).ok());
        Ok(ProviderRecord {
            record_id: row
                .as_ref()
                .and_then(|r| r["id"].as_str().map(str::to_owned)),
            name: name.to_owned(),
            record_type: DdnsRecordType::from(family),
            family,
            value: value.map(DdnsRecordValue::Address),
            ttl: row
                .as_ref()
                .and_then(|r| r["ttl"].as_u64().map(|v| v as u32)),
            owner_marker: None,
        })
    }
    async fn read_value(&self, name: &str, record_type: DdnsRecordType) -> Result<DdnsRecord> {
        let zone = self.zone(name).await?;
        let row = self.record(&zone, name, record_type.as_str()).await?;
        let raw = row
            .as_ref()
            .and_then(|item| item["records"].as_array())
            .and_then(|items| items.first())
            .and_then(Value::as_str)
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
            record_id: row
                .as_ref()
                .and_then(|item| item["id"].as_str().map(str::to_owned)),
            name: name.to_owned(),
            record_type,
            value,
            ttl: row
                .as_ref()
                .and_then(|item| item["ttl"].as_u64().map(|item| item as u32)),
            owner_marker: None,
        })
    }
    async fn update(&self, request: &ProviderUpdateRequest) -> Result<ProviderUpdateResult> {
        let zone = self.zone(&request.record_name).await?;
        let fqdn = format!("{}.", request.record_name.trim_end_matches('.'));
        let DdnsRecordValue::Address(address) = &request.value else {
            return Err(anyhow!("华为云 DDNS 仅支持 A/AAAA 记录"));
        };
        ensure!(address.family == request.family, "华为云 DDNS 地址族不匹配");
        let body = json!({"name":fqdn,"type":request.family.record_type(),"ttl":request.ttl,"records":[address.address.to_string()]});
        let (method, path) = request.expected_record_id.as_deref().map_or_else(
            || (Method::POST, format!("/v2/zones/{zone}/recordsets")),
            |id| (Method::PUT, format!("/v2/zones/{zone}/recordsets/{id}")),
        );
        let value = self.request(method, &path, &[], body).await?;
        Ok(ProviderUpdateResult {
            record_id: value["id"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| request.expected_record_id.clone()),
            value: request.value.clone(),
            verified: true,
        })
    }
    async fn update_value(
        &self,
        request: &DdnsRecordUpdateRequest,
    ) -> Result<DdnsRecordUpdateResult> {
        let zone = self.zone(&request.record_name).await?;
        let fqdn = format!("{}.", request.record_name.trim_end_matches('.'));
        let raw = match &request.value {
            DdnsRecordValue::Address(value) => value.address.to_string(),
            DdnsRecordValue::Text { value, .. } => value.clone(),
        };
        let body = json!({
            "name": fqdn,
            "type": request.record_type.as_str(),
            "ttl": request.ttl,
            "records": [raw]
        });
        let (method, path) = request.expected_record_id.as_deref().map_or_else(
            || (Method::POST, format!("/v2/zones/{zone}/recordsets")),
            |id| (Method::PUT, format!("/v2/zones/{zone}/recordsets/{id}")),
        );
        let response = self.request(method, &path, &[], body).await?;
        Ok(DdnsRecordUpdateResult {
            record_id: response["id"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| request.expected_record_id.clone()),
            record_type: request.record_type,
            value: request.value.clone(),
            verified: true,
        })
    }
}

impl DdnsProvider for HuaweiProvider {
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

fn canonical_uri(path: &str) -> String {
    path.split('/')
        .map(|part| {
            percent_encoding::utf8_percent_encode(part, percent_encoding::NON_ALPHANUMERIC)
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("/")
        + "/"
}
fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}
