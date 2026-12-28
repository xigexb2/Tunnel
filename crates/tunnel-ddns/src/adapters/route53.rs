//! Amazon Route 53 XML API 适配器，使用 AWS Signature V4。

use crate::{
    AddressFamily, DdnsProvider, DdnsRecordType, DdnsRecordValue, ProviderRecord,
    ProviderUpdateRequest, ProviderUpdateResult,
};
use anyhow::{Context, Result, ensure};
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Client, Url};
use sha2::{Digest, Sha256};
use std::{future::Future, pin::Pin, time::Duration};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct Route53Settings {
    pub endpoint: Url,
    pub hosted_zone_id: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub region: String,
    pub timeout: Duration,
}

impl Route53Settings {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.endpoint.scheme() == "https", "Route 53 必须使用 HTTPS");
        ensure!(
            self.endpoint.username().is_empty() && self.endpoint.password().is_none(),
            "Route 53 URL 不允许内嵌凭据"
        );
        ensure!(
            !self.hosted_zone_id.is_empty() && self.hosted_zone_id.len() <= 128,
            "Route 53 Hosted Zone 无效"
        );
        ensure!(
            !self.access_key_id.is_empty() && self.access_key_id.len() <= 128,
            "Route 53 Access Key 无效"
        );
        ensure!(
            !self.secret_access_key.is_empty() && self.secret_access_key.len() <= 256,
            "Route 53 Secret Key 无效"
        );
        ensure!(
            self.region.len() <= 32
                && self
                    .region
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "Route 53 区域无效"
        );
        ensure!(
            self.timeout >= Duration::from_millis(500) && self.timeout <= Duration::from_secs(30),
            "Route 53 超时无效"
        );
        Ok(())
    }
}

pub struct Route53Provider {
    settings: Route53Settings,
    client: Client,
}

impl Route53Provider {
    pub fn new(settings: Route53Settings) -> Result<Self> {
        settings.validate()?;
        let client = Client::builder().timeout(settings.timeout).build()?;
        Ok(Self { settings, client })
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        query: &str,
        body: Option<String>,
    ) -> Result<String> {
        let host = self
            .settings
            .endpoint
            .host_str()
            .context("Route 53 地址缺少主机")?;
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date = now.format("%Y%m%d").to_string();
        let payload = body.unwrap_or_default();
        let payload_hash = hex(&Sha256::digest(payload.as_bytes()));
        let canonical_headers = format!("host:{host}\nx-amz-date:{amz_date}\n");
        let signed_headers = "host;x-amz-date";
        let canonical_request = format!(
            "{method}\n{path}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date}/{}/{}/aws4_request", self.settings.region, "route53");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex(&Sha256::digest(canonical_request.as_bytes()))
        );
        let k_date = hmac(
            format!("AWS4{}", self.settings.secret_access_key).as_bytes(),
            date.as_bytes(),
        )?;
        let k_region = hmac(&k_date, self.settings.region.as_bytes())?;
        let k_service = hmac(&k_region, b"route53")?;
        let k_signing = hmac(&k_service, b"aws4_request")?;
        let signature = hex(&hmac(&k_signing, string_to_sign.as_bytes())?);
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.settings.access_key_id
        );
        let url = format!(
            "{}{}{}",
            self.settings.endpoint.as_str().trim_end_matches('/'),
            path,
            if query.is_empty() {
                String::new()
            } else {
                format!("?{query}")
            }
        );
        let mut request = self
            .client
            .request(method.parse()?, url)
            .header("Host", host)
            .header("x-amz-date", amz_date)
            .header("Authorization", authorization);
        if !payload.is_empty() {
            request = request
                .header("Content-Type", "application/xml")
                .body(payload);
        }
        let response = request.send().await.context("Route 53 请求失败")?;
        let status = response.status();
        let text = response.text().await.context("Route 53 响应读取失败")?;
        ensure!(status.is_success(), "Route 53 返回 HTTP {status}");
        Ok(text)
    }

    fn path(&self) -> String {
        format!(
            "/2013-04-01/hostedzone/{}/rrset",
            self.settings.hosted_zone_id.trim_start_matches('/')
        )
    }

    async fn find(
        &self,
        name: &str,
        family: AddressFamily,
    ) -> Result<Option<(String, String, u32)>> {
        let query = format!("name={}&type={}", encode(name), family.record_type());
        let body = self.request("GET", &self.path(), &query, None).await?;
        let start = format!(
            "<ResourceRecordSet><Name>{}</Name><Type>{}</Type>",
            xml_escape(name),
            family.record_type()
        );
        let Some(begin) = body.find(&start) else {
            return Ok(None);
        };
        let rest = &body[begin..];
        let id = extract(rest, "<SetIdentifier>", "</SetIdentifier>").unwrap_or_default();
        let ttl = extract(rest, "<TTL>", "</TTL>")
            .and_then(|value| value.parse().ok())
            .unwrap_or(60);
        let value = extract(rest, "<Value>", "</Value>");
        Ok(value.map(|value| (id, value, ttl)))
    }
}

impl DdnsProvider for Route53Provider {
    fn read_record<'a>(
        &'a self,
        zone: &'a str,
        record_name: &'a str,
        family: AddressFamily,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderRecord>> + Send + 'a>> {
        Box::pin(async move {
            ensure!(
                zone.trim_start_matches('/').trim_end_matches('/')
                    == self.settings.hosted_zone_id.trim_start_matches('/'),
                "Route 53 区域标识不匹配"
            );
            let record = self.find(record_name, family).await?;
            let value = record
                .as_ref()
                .map(|item| crate::normalize_address(&item.1, family))
                .transpose()?;
            Ok(ProviderRecord {
                record_id: record.as_ref().map(|item| item.0.clone()),
                name: record_name.to_owned(),
                record_type: DdnsRecordType::from(family),
                family,
                value: value.map(DdnsRecordValue::Address),
                ttl: record.as_ref().map(|item| item.2),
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
                return Err(anyhow::anyhow!("Route 53 旧适配器只支持 A 和 AAAA"));
            };
            let name = if request.record_name.ends_with('.') {
                request.record_name.clone()
            } else {
                format!("{}.", request.record_name)
            };
            let body = format!(
                "<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes><Change><Action>UPSERT</Action><ResourceRecordSet><Name>{}</Name><Type>{}</Type><TTL>{}</TTL><ResourceRecords><ResourceRecord><Value>{}</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>",
                xml_escape(&name),
                request.family.record_type(),
                request.ttl,
                xml_escape(&address.address.to_string())
            );
            let _ = self.request("POST", &self.path(), "", Some(body)).await?;
            Ok(ProviderUpdateResult {
                record_id: request.expected_record_id.clone(),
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
            let Some(DdnsRecordValue::Address(value)) = &record.value else {
                return Ok(false);
            };
            let name = if record.name.ends_with('.') {
                record.name.clone()
            } else {
                format!("{}.", record.name)
            };
            let body = format!(
                "<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes><Change><Action>DELETE</Action><ResourceRecordSet><Name>{}</Name><Type>{}</Type><TTL>{}</TTL><ResourceRecords><ResourceRecord><Value>{}</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>",
                xml_escape(&name),
                record.family.record_type(),
                record.ttl.unwrap_or(60),
                xml_escape(&value.address.to_string())
            );
            let _ = self.request("POST", &self.path(), "", Some(body)).await?;
            Ok(true)
        })
    }
}

fn hmac(key: &[u8], value: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).context("Route 53 签名密钥无效")?;
    mac.update(value);
    Ok(mac.finalize().into_bytes().to_vec())
}
fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn extract(value: &str, start: &str, end: &str) -> Option<String> {
    let begin = value.find(start)? + start.len();
    value[begin..]
        .find(end)
        .map(|offset| value[begin..begin + offset].to_owned())
}
