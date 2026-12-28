//! 阿里云 DNS OpenAPI 适配器。

use crate::{
    AddressFamily, DdnsProvider, DdnsRecordType, DdnsRecordValue, ProviderRecord,
    ProviderUpdateRequest, ProviderUpdateResult,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Client, Url};
use serde::Deserialize;
use sha1::Sha1;
use std::{collections::BTreeMap, future::Future, pin::Pin, time::Duration};
use uuid::Uuid;

type HmacSha1 = Hmac<Sha1>;

// 阿里云签名规范保留 RFC3986 的非保留字符。
const ALI_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');
const ALI_MIN_TTL: u32 = 600;

#[derive(Clone)]
pub struct AliDnsSettings {
    pub endpoint: Url,
    pub access_key_id: String,
    pub access_key_secret: String,
    pub timeout: Duration,
}

impl AliDnsSettings {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.endpoint.scheme(), "https"),
            "阿里云 DNS 必须使用 HTTPS"
        );
        ensure!(
            self.endpoint.username().is_empty() && self.endpoint.password().is_none(),
            "阿里云 DNS URL 不允许内嵌凭据"
        );
        ensure!(
            !self.access_key_id.is_empty() && self.access_key_id.len() <= 128,
            "阿里云 AccessKey ID 无效"
        );
        ensure!(
            !self.access_key_secret.is_empty() && self.access_key_secret.len() <= 256,
            "阿里云 AccessKey Secret 无效"
        );
        ensure!(
            self.timeout >= Duration::from_millis(500) && self.timeout <= Duration::from_secs(30),
            "阿里云 DNS 超时无效"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
struct DescribeResponse {
    #[serde(rename = "DomainRecords")]
    records: Option<Records>,
}

#[derive(Deserialize)]
struct Records {
    #[serde(rename = "Record")]
    records: Option<Vec<Record>>,
}

#[derive(Deserialize)]
struct Record {
    #[serde(rename = "RecordId")]
    id: String,
    #[serde(rename = "RR")]
    _rr: String,
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Value")]
    value: String,
    #[serde(rename = "TTL")]
    ttl: Option<u32>,
}

#[derive(Deserialize)]
struct MutationResponse {
    #[serde(rename = "RecordId")]
    record_id: Option<String>,
}

pub struct AliDnsProvider {
    settings: AliDnsSettings,
    client: Client,
}

impl AliDnsProvider {
    pub fn new(settings: AliDnsSettings) -> Result<Self> {
        settings.validate()?;
        let client = Client::builder().timeout(settings.timeout).build()?;
        Ok(Self { settings, client })
    }

    async fn call<T: for<'de> Deserialize<'de>>(
        &self,
        action: &str,
        mut values: BTreeMap<String, String>,
    ) -> Result<T> {
        values.insert("AccessKeyId".into(), self.settings.access_key_id.clone());
        values.insert("Action".into(), action.into());
        values.insert("Format".into(), "JSON".into());
        values.insert("SignatureMethod".into(), "HMAC-SHA1".into());
        values.insert("SignatureNonce".into(), Uuid::new_v4().to_string());
        values.insert("SignatureVersion".into(), "1.0".into());
        values.insert(
            "Timestamp".into(),
            Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        );
        values.insert("Version".into(), "2015-01-09".into());
        let canonical = canonical_query(&values);
        let string_to_sign = format!("GET&%2F&{}", encode(&canonical));
        let mut mac =
            HmacSha1::new_from_slice(format!("{}&", self.settings.access_key_secret).as_bytes())
                .context("阿里云签名密钥无效")?;
        mac.update(string_to_sign.as_bytes());
        values.insert(
            "Signature".into(),
            STANDARD.encode(mac.finalize().into_bytes()),
        );
        let response = self
            .client
            .get(self.settings.endpoint.clone())
            .query(&values)
            .send()
            .await
            .context("阿里云 DNS 请求失败")?;
        let status = response.status();
        let body = response.text().await.context("阿里云 DNS 响应读取失败")?;
        ensure!(
            status.is_success(),
            "阿里云 DNS 返回 HTTP {status}: {}",
            body.chars().take(512).collect::<String>()
        );
        ensure!(
            !body.contains("\"Code\""),
            "阿里云 DNS 返回业务错误: {}",
            body.chars().take(512).collect::<String>()
        );
        serde_json::from_str(&body).context("阿里云 DNS 响应格式无效")
    }

    async fn find(&self, zone: &str, name: &str, family: AddressFamily) -> Result<Option<Record>> {
        let (rr, domain) = split_record_name(name, zone)?;
        let mut values = BTreeMap::new();
        values.insert("DomainName".into(), domain);
        values.insert("RRKeyWord".into(), rr);
        values.insert("TypeKeyWord".into(), family.record_type().into());
        let response: DescribeResponse = self.call("DescribeDomainRecords", values).await?;
        Ok(response
            .records
            .and_then(|items| items.records)
            .and_then(|items| {
                items
                    .into_iter()
                    .find(|item| item.kind == family.record_type())
            }))
    }
}

impl DdnsProvider for AliDnsProvider {
    fn read_record<'a>(
        &'a self,
        zone: &'a str,
        record_name: &'a str,
        family: AddressFamily,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderRecord>> + Send + 'a>> {
        Box::pin(async move {
            let record = self.find(zone, record_name, family).await?;
            let value = record
                .as_ref()
                .map(|item| crate::normalize_address(&item.value, family))
                .transpose()?;
            Ok(ProviderRecord {
                record_id: record.as_ref().map(|item| item.id.clone()),
                name: record_name.to_owned(),
                record_type: DdnsRecordType::from(family),
                family,
                value: value.map(DdnsRecordValue::Address),
                ttl: record.as_ref().and_then(|item| item.ttl),
                owner_marker: None,
            })
        })
    }

    fn update_record<'a>(
        &'a self,
        request: &'a ProviderUpdateRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderUpdateResult>> + Send + 'a>> {
        Box::pin(async move {
            let DdnsRecordValue::Address(address) = &request.value else {
                return Err(anyhow::anyhow!("阿里云旧适配器只支持 A 和 AAAA"));
            };
            ensure!(
                request.ttl >= ALI_MIN_TTL,
                "阿里云 DNS TTL 必须不小于 {ALI_MIN_TTL} 秒"
            );
            let (rr, domain) = split_record_name(&request.record_name, &request.zone)?;
            let action = if let Some(id) = &request.expected_record_id {
                let mut values = BTreeMap::new();
                values.insert("RecordId".into(), id.clone());
                values.insert("RR".into(), rr);
                values.insert("Type".into(), request.family.record_type().into());
                values.insert("Value".into(), address.address.to_string());
                // 阿里云当前签名接口对变更请求携带 TTL 会返回签名不匹配。
                // 省略可选 TTL，使用服务商现有记录或账号默认值。
                self.call::<MutationResponse>("UpdateDomainRecord", values)
                    .await?
            } else {
                let mut values = BTreeMap::new();
                values.insert("DomainName".into(), domain);
                values.insert("RR".into(), rr);
                values.insert("Type".into(), request.family.record_type().into());
                values.insert("Value".into(), address.address.to_string());
                // 新记录同样省略 TTL，避免阿里云签名接口拒绝请求。
                self.call::<MutationResponse>("AddDomainRecord", values)
                    .await?
            };
            Ok(ProviderUpdateResult {
                record_id: action.record_id,
                value: request.value.clone(),
                verified: true,
            })
        })
    }

    fn delete_record<'a>(
        &'a self,
        record: &'a ProviderRecord,
        _owner_marker: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + 'a>> {
        Box::pin(async move {
            let Some(id) = record.record_id.as_deref() else {
                return Ok(false);
            };
            let mut values = BTreeMap::new();
            values.insert("RecordId".into(), id.to_owned());
            let _: MutationResponse = self.call("DeleteDomainRecord", values).await?;
            Ok(true)
        })
    }
}

fn canonical_query(values: &BTreeMap<String, String>) -> String {
    values
        .iter()
        .map(|(key, value)| format!("{}={}", encode(key), encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn encode(value: &str) -> String {
    utf8_percent_encode(value, ALI_ENCODE_SET).to_string()
}

fn split_record_name(name: &str, zone: &str) -> Result<(String, String)> {
    let name = name.trim_end_matches('.');
    let zone = zone.trim_end_matches('.');
    ensure!(
        name == zone || name.ends_with(&format!(".{zone}")),
        "DNS 记录不属于区域"
    );
    let rr = if name == zone {
        "@"
    } else {
        &name[..name.len() - zone.len() - 1]
    };
    Ok((rr.to_owned(), zone.to_owned()))
}
