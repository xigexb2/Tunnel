//! AliDNS 和 Route 53 的纯 Rust DNS-01 TXT 适配器。

use super::dns::{DnsFuture, DnsProvider, TxtLease};
use anyhow::{Context, Result, ensure};
use aws_lc_rs::hmac;
use base64::Engine;
use chrono::Utc;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::Client;
use serde_json::Value;
use std::collections::BTreeMap;
use tunnel_management::acme::Credentials;

const ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// AliDNS API 适配器。
pub(crate) struct AliDnsProvider {
    client: Client,
    endpoint: String,
    access_key_id: String,
    access_key_secret: String,
}

impl AliDnsProvider {
    pub(crate) fn with_client(credentials: &Credentials, client: Client) -> Result<Self> {
        Ok(Self {
            client,
            endpoint: "https://alidns.aliyuncs.com/".into(),
            access_key_id: required(&credentials.access_key_id, "access_key_id")?,
            access_key_secret: required(&credentials.access_key_secret, "access_key_secret")?,
        })
    }

    async fn call(&self, action: &str, mut values: BTreeMap<String, String>) -> Result<Value> {
        values.insert("AccessKeyId".into(), self.access_key_id.clone());
        values.insert("Action".into(), action.into());
        values.insert("Format".into(), "JSON".into());
        values.insert("SignatureMethod".into(), "HMAC-SHA1".into());
        values.insert("SignatureNonce".into(), uuid::Uuid::new_v4().to_string());
        values.insert("SignatureVersion".into(), "1.0".into());
        values.insert(
            "Timestamp".into(),
            Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        );
        values.insert("Version".into(), "2015-01-09".into());
        let canonical = canonical(&values);
        let sign_text = format!("GET&%2F&{}", encode(&canonical));
        let key = hmac::Key::new(
            hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            format!("{}&", self.access_key_secret).as_bytes(),
        );
        values.insert(
            "Signature".into(),
            base64::engine::general_purpose::STANDARD
                .encode(hmac::sign(&key, sign_text.as_bytes()).as_ref()),
        );
        let response = self
            .client
            .get(&self.endpoint)
            .query(&values)
            .send()
            .await?;
        let status = response.status();
        let body: Value = response.json().await.context("AliDNS 响应格式无效")?;
        if !status.is_success() || body.get("Code").is_some() {
            // 服务商错误正文可能带有签名串或密钥标识，仅输出固定分类。
            let code = match body["Code"].as_str().unwrap_or_default() {
                value if value.starts_with("Forbidden") || value.contains("Permission") => {
                    "permission"
                }
                value if value.contains("AccessKey") || value.contains("Signature") => "credential",
                value if value.starts_with("Throttling") => "rate_limit",
                _ => "provider",
            };
            tracing::warn!(target: "tunnel_console::server",
                runtime_event = "acme.step",
                provider = "alidns",
                stage = action,
                code,
                status = status.as_u16(),
                "阿里云 DNS 接口执行失败"
            );
            anyhow::bail!("AliDNS API 请求失败");
        }
        Ok(body)
    }

    async fn zone(&self, name: &str) -> Result<(String, String)> {
        let labels = name.trim_end_matches('.').split('.').collect::<Vec<_>>();
        ensure!(labels.len() >= 3, "AliDNS 域名层级不足");
        // 首个标签是挑战记录名。按最长后缀精确查询，避免只匹配账号下的第一个区域。
        for start in 1..labels.len().saturating_sub(1) {
            let candidate = labels[start..].join(".");
            let mut values = BTreeMap::new();
            values.insert("KeyWord".into(), candidate.clone());
            values.insert("SearchMode".into(), "EXACT".into());
            let listed = self.call("DescribeDomains", values).await?;
            if listed["Domains"]["Domain"].as_array().is_some_and(|rows| {
                rows.iter().any(|row| {
                    row["DomainName"]
                        .as_str()
                        .is_some_and(|domain| domain.eq_ignore_ascii_case(&candidate))
                })
            }) {
                let suffix = format!(".{candidate}");
                let record = name
                    .trim_end_matches('.')
                    .strip_suffix(&suffix)
                    .unwrap_or("@");
                tracing::info!(target: "tunnel_console::server", runtime_event = "acme.step", provider = "alidns", domain = %candidate, "已定位阿里云 DNS 验证区域");
                return Ok((candidate, record.to_owned()));
            }
        }
        tracing::warn!(target: "tunnel_console::server", runtime_event = "acme.step", provider = "alidns", domain = %name, "阿里云 DNS 未找到可管理的验证区域");
        Err(anyhow::anyhow!("AliDNS 区域不存在"))
    }
}

impl DnsProvider for AliDnsProvider {
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
        _ttl: u32,
    ) -> DnsFuture<'a, TxtLease> {
        Box::pin(async move {
            let (zone, rr) = self.zone(name).await?;
            let mut values = BTreeMap::new();
            values.insert("DomainName".into(), zone.clone());
            values.insert("RRKeyWord".into(), rr.clone());
            values.insert("TypeKeyWord".into(), "TXT".into());
            let listed = self.call("DescribeDomainRecords", values).await?;
            if let Some(row) = listed["DomainRecords"]["Record"]
                .as_array()
                .and_then(|rows| {
                    rows.iter().find(|row| {
                        row["RR"].as_str() == Some(rr.as_str())
                            && row["Type"].as_str() == Some("TXT")
                            && row["Value"].as_str() == Some(value)
                    })
                })
            {
                return Ok(TxtLease {
                    name: name.into(),
                    value: value.into(),
                    record_id: row["RecordId"].as_str().map(str::to_owned),
                    owned: false,
                });
            }
            let mut values = BTreeMap::new();
            values.insert("DomainName".into(), zone);
            values.insert("RR".into(), rr);
            values.insert("Type".into(), "TXT".into());
            values.insert("Value".into(), value.into());
            // 阿里云当前签名接口对 TXT 创建请求携带 TTL 会返回签名不匹配。
            // 省略可选 TTL，由服务商使用账号默认值，确保签名和创建流程稳定。
            let created = self.call("AddDomainRecord", values).await?;
            Ok(TxtLease {
                name: name.into(),
                value: value.into(),
                record_id: created["RecordId"].as_str().map(str::to_owned),
                owned: true,
            })
        })
    }

    fn remove_txt<'a>(&'a self, lease: &'a TxtLease) -> DnsFuture<'a, ()> {
        Box::pin(async move {
            if !lease.owned {
                return Ok(());
            }
            let id = lease
                .record_id
                .as_ref()
                .context("AliDNS 缺少验证记录编号")?;
            let mut values = BTreeMap::new();
            values.insert("RecordId".into(), id.clone());
            self.call("DeleteDomainRecord", values).await?;
            Ok(())
        })
    }
}

fn required(value: &Option<zeroize::Zeroizing<String>>, name: &str) -> Result<String> {
    value
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(|value| value.to_owned())
        .with_context(|| format!("DNS 凭据缺少 {name}"))
}
fn canonical(values: &BTreeMap<String, String>) -> String {
    values
        .iter()
        .map(|(key, value)| format!("{}={}", encode(key), encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}
fn encode(value: &str) -> String {
    utf8_percent_encode(value, ENCODE).to_string()
}
