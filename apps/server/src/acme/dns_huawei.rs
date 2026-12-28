//! 华为云 DNS API v2 的纯 Rust ACME DNS-01 适配器。

use super::dns::{DnsFuture, DnsProvider, TxtLease};
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tunnel_management::acme::Credentials;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// 华为云 DNS v2 使用区域级 API 端点和 SDK-HMAC-SHA256 签名。
pub(crate) struct HuaweiCloudProvider {
    client: Client,
    access_key: Zeroizing<String>,
    secret_key: Zeroizing<String>,
    base: String,
}

impl HuaweiCloudProvider {
    pub(crate) fn new(credentials: &Credentials, client: Client) -> Result<Self> {
        let access_key = credential(&credentials.access_key_id, "access_key_id")?;
        let secret_key = credential(&credentials.access_key_secret, "access_key_secret")?;
        let region = credential(&credentials.region, "region")?;
        Ok(Self {
            client,
            access_key,
            secret_key,
            base: format!("https://dns.{}.myhuaweicloud.com", region.as_str()),
        })
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<Value> {
        let query = canonical_query(query);
        let url = if query.is_empty() {
            format!("{}{}", self.base, path)
        } else {
            format!("{}{}?{query}", self.base, path)
        };
        let date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let authorization = self.authorization(method.as_str(), path, &query, &body, &date)?;
        let mut request = self
            .client
            .request(method, &url)
            .header("X-Sdk-Date", &date)
            .header("Authorization", authorization);
        if !body.is_empty() {
            request = request
                .header("Content-Type", "application/json")
                .body(body);
        }
        let response = request.send().await?;
        let status = response.status();
        let text = response.text().await?;
        ensure!(status.is_success(), "华为云 DNS API 请求失败");
        if text.trim().is_empty() {
            Ok(Value::Null)
        } else {
            serde_json::from_str(&text).context("华为云 DNS API 响应无效")
        }
    }

    fn authorization(
        &self,
        method: &str,
        path: &str,
        query: &str,
        body: &[u8],
        date: &str,
    ) -> Result<String> {
        let endpoint = url::Url::parse(&self.base)?;
        let host = endpoint
            .host_str()
            .ok_or_else(|| anyhow!("华为云 DNS API 主机无效"))?;
        let content_hash = hex(&Sha256::digest(body));
        let canonical_request = format!(
            "{method}\n{}\n{query}\nhost:{host}\nx-sdk-date:{date}\n\nhost;x-sdk-date\n{content_hash}",
            canonical_uri(path)
        );
        let request_hash = hex(&Sha256::digest(canonical_request.as_bytes()));
        let string_to_sign = format!("SDK-HMAC-SHA256\n{date}\n{request_hash}");
        let mut mac = HmacSha256::new_from_slice(self.secret_key.as_bytes())
            .map_err(|_| anyhow!("华为云签名密钥无效"))?;
        mac.update(string_to_sign.as_bytes());
        let signature = hex(&mac.finalize().into_bytes());
        Ok(format!(
            "SDK-HMAC-SHA256 Access={}, SignedHeaders=host;x-sdk-date, Signature={signature}",
            self.access_key.as_str()
        ))
    }

    async fn zone(&self, name: &str) -> Result<(String, String)> {
        let labels: Vec<_> = name.trim_end_matches('.').split('.').collect();
        ensure!(labels.len() >= 2, "DNS 名称缺少可注册域");
        for start in 0..labels.len() - 1 {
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
                    Vec::new(),
                )
                .await?;
            if let Some(zone) = value["zones"].as_array().and_then(|zones| {
                zones.iter().find(|zone| {
                    zone["name"].as_str().is_some_and(|zone_name| {
                        zone_name.trim_end_matches('.') == candidate.trim_end_matches('.')
                    })
                })
            }) {
                let id = zone["id"]
                    .as_str()
                    .ok_or_else(|| anyhow!("华为云区域 ID 缺失"))?;
                return Ok((id.to_owned(), candidate));
            }
        }
        Err(anyhow!("华为云 DNS 区域不存在"))
    }

    async fn records(&self, zone_id: &str, name: &str) -> Result<Vec<Value>> {
        let value = self
            .request(
                Method::GET,
                &format!("/v2/zones/{zone_id}/recordsets"),
                &[("type", "TXT"), ("name", name), ("limit", "100")],
                Vec::new(),
            )
            .await?;
        Ok(value["recordsets"].as_array().cloned().unwrap_or_default())
    }

    async fn update(
        &self,
        zone_id: &str,
        record_id: &str,
        name: &str,
        records: &[String],
    ) -> Result<()> {
        let body = serde_json::to_vec(&json!({
            "name": name,
            "type": "TXT",
            "records": records,
        }))?;
        self.request(
            Method::PUT,
            &format!("/v2/zones/{zone_id}/recordsets/{record_id}"),
            &[],
            body,
        )
        .await?;
        Ok(())
    }
}

impl DnsProvider for HuaweiCloudProvider {
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
        ttl: u32,
    ) -> DnsFuture<'a, TxtLease> {
        Box::pin(async move {
            let (zone_id, _) = self.zone(name).await?;
            let fqdn = format!("{}.", name.trim_end_matches('.'));
            let txt = format!("\"{value}\"");
            let existing = self.records(&zone_id, &fqdn).await?;
            if let Some(record) = existing.iter().find(|record| {
                record["type"].as_str() == Some("TXT")
                    && record["name"].as_str().is_some_and(|record_name| {
                        record_name.trim_end_matches('.') == fqdn.trim_end_matches('.')
                    })
            }) {
                let id = record["id"]
                    .as_str()
                    .ok_or_else(|| anyhow!("华为云 TXT 记录 ID 缺失"))?;
                let records = record["records"].as_array().cloned().unwrap_or_default();
                let records: Vec<String> = records
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                if records
                    .iter()
                    .any(|record| record == &txt || record.trim_matches('"') == value)
                {
                    return Ok(TxtLease {
                        name: name.into(),
                        value: value.into(),
                        record_id: Some(id.to_owned()),
                        owned: false,
                    });
                }
                let mut updated = records.clone();
                updated.push(txt);
                self.update(&zone_id, id, &fqdn, &updated).await?;
                let saved = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&records)?);
                return Ok(TxtLease {
                    name: name.into(),
                    value: value.into(),
                    record_id: Some(format!("append:{id}:{saved}")),
                    owned: true,
                });
            }
            let body = serde_json::to_vec(&json!({
                "name": fqdn,
                "type": "TXT",
                "ttl": ttl.max(1),
                "records": [txt],
            }))?;
            let created = self
                .request(
                    Method::POST,
                    &format!("/v2/zones/{zone_id}/recordsets"),
                    &[],
                    body,
                )
                .await?;
            let id = created["id"]
                .as_str()
                .ok_or_else(|| anyhow!("华为云 TXT 记录 ID 缺失"))?;
            Ok(TxtLease {
                name: name.into(),
                value: value.into(),
                record_id: Some(format!("create:{id}")),
                owned: true,
            })
        })
    }

    fn remove_txt<'a>(&'a self, lease: &'a TxtLease) -> DnsFuture<'a, ()> {
        Box::pin(async move {
            if !lease.owned {
                return Ok(());
            }
            let Some(record_id) = lease.record_id.as_deref() else {
                return Ok(());
            };
            let (zone_id, _) = self.zone(&lease.name).await?;
            if let Some(encoded) = record_id
                .strip_prefix("append:")
                .and_then(|value| value.split_once(':'))
            {
                let records: Vec<String> = serde_json::from_slice(
                    &URL_SAFE_NO_PAD
                        .decode(encoded.1)
                        .context("华为云 TXT 记录恢复数据无效")?,
                )?;
                self.update(
                    &zone_id,
                    encoded.0,
                    &format!("{}.", lease.name.trim_end_matches('.')),
                    &records,
                )
                .await?;
            } else if let Some(id) = record_id.strip_prefix("create:") {
                self.request(
                    Method::DELETE,
                    &format!("/v2/zones/{zone_id}/recordsets/{id}"),
                    &[],
                    Vec::new(),
                )
                .await?;
            }
            Ok(())
        })
    }
}

fn credential(value: &Option<Zeroizing<String>>, field: &str) -> Result<Zeroizing<String>> {
    value
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(|value| Zeroizing::new(value.to_owned()))
        .with_context(|| format!("华为云凭据缺少 {field}"))
}

fn canonical_uri(path: &str) -> String {
    let mut result = path.split('/').map(encode).collect::<Vec<_>>().join("/");
    if !result.ends_with('/') {
        result.push('/');
    }
    result
}

fn canonical_query(query: &[(&str, &str)]) -> String {
    let mut pairs: Vec<_> = query
        .iter()
        .map(|(key, value)| (encode(key), encode(value)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'~' => {
                (byte as char).to_string()
            }
            byte => format!("%{:02X}", byte),
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| {
            [
                DIGITS[(byte >> 4) as usize] as char,
                DIGITS[(byte & 0x0f) as usize] as char,
            ]
        })
        .collect()
}
