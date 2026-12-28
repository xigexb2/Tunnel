//! 百度智能云 DNS 的纯 Rust BCE v1 TXT 适配器。

use super::dns::{DnsFuture, DnsProvider, TxtLease};
use anyhow::{Context, Result, anyhow, ensure};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use tunnel_management::acme::Credentials;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;
const BASE_URL: &str = "https://dns.baidubce.com";

pub(crate) struct BaiduCloudProvider {
    client: Client,
    access_key: Zeroizing<String>,
    secret_key: Zeroizing<String>,
}

#[derive(Deserialize)]
struct ZoneList {
    zones: Vec<Zone>,
}

#[derive(Deserialize)]
struct Zone {
    name: String,
}

#[derive(Deserialize)]
struct RecordList {
    records: Vec<Record>,
}

#[derive(Deserialize)]
struct Record {
    id: String,
    rr: String,
    #[serde(rename = "type")]
    record_type: String,
    value: String,
}

#[derive(Serialize)]
struct CreateRecord<'a> {
    rr: &'a str,
    #[serde(rename = "type")]
    record_type: &'a str,
    value: &'a str,
    ttl: u32,
    line: &'static str,
}

impl BaiduCloudProvider {
    pub(crate) fn new(credentials: &Credentials, client: Client) -> Result<Self> {
        Ok(Self {
            client,
            access_key: required(&credentials.access_key_id, "access_key_id")?,
            secret_key: required(&credentials.access_key_secret, "access_key_secret")?,
        })
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Vec<u8>>,
    ) -> Result<Value> {
        let query_pairs = query
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect::<Vec<_>>();
        let url = reqwest::Url::parse_with_params(&format!("{BASE_URL}{path}"), &query_pairs)?;
        let host = url.host_str().unwrap_or_default().to_owned();
        let body = body.unwrap_or_default();
        let content_type = (!body.is_empty()).then_some("application/json");
        let date = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let signed_headers = if content_type.is_some() {
            "content-type;host;x-bce-date"
        } else {
            "host;x-bce-date"
        };
        let canonical_headers = if let Some(content_type) = content_type {
            format!(
                "content-type:{}\nhost:{}\nx-bce-date:{}",
                encode(content_type),
                encode(&host),
                encode(&date)
            )
        } else {
            format!("host:{}\nx-bce-date:{}", encode(&host), encode(&date))
        };
        let canonical_query = canonical_query(query);
        let canonical_request = format!(
            "{}\n{}\n{}\n{}",
            method.as_str(),
            path,
            canonical_query,
            canonical_headers
        );
        let sign_key_info = format!("bce-auth-v1/{}/{date}/1800", self.access_key.as_str());
        let sign_key = hmac_hex(self.secret_key.as_bytes(), sign_key_info.as_bytes())?;
        let signature = hmac_hex(sign_key.as_bytes(), canonical_request.as_bytes())?;
        let authorization = format!("{sign_key_info}/{signed_headers}/{signature}");
        let mut request = self
            .client
            .request(method, url)
            .header("Authorization", authorization)
            .header("Host", host);
        request = request.header("x-bce-date", &date);
        if let Some(content_type) = content_type {
            request = request.header(reqwest::header::CONTENT_TYPE, content_type);
        }
        let response = request.body(body).send().await?;
        let status = response.status();
        let text = response.text().await?;
        ensure!(status.is_success(), "百度智能云 DNS API 请求失败");
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).context("百度智能云 DNS 响应格式无效")
    }

    async fn zone(&self, name: &str) -> Result<(String, String)> {
        let list: ZoneList = serde_json::from_value(
            self.request(
                reqwest::Method::GET,
                "/v1/dns/zone",
                &[("maxKeys", "1000")],
                None,
            )
            .await?,
        )?;
        let fqdn = name.trim_end_matches('.');
        let zone = list
            .zones
            .iter()
            .filter(|zone| fqdn == zone.name || fqdn.ends_with(&format!(".{}", zone.name)))
            .max_by_key(|zone| zone.name.len())
            .context("百度智能云 DNS 区域不存在")?;
        let rr = fqdn.strip_suffix(&format!(".{}", zone.name)).unwrap_or("@");
        Ok((zone.name.clone(), rr.to_owned()))
    }

    async fn records(&self, zone: &str, rr: &str) -> Result<Vec<Record>> {
        let value = self
            .request(
                reqwest::Method::GET,
                &format!("/v1/dns/zone/{zone}/record"),
                &[("rr", rr), ("maxKeys", "1000")],
                None,
            )
            .await?;
        Ok(serde_json::from_value::<RecordList>(value)?.records)
    }
}

impl DnsProvider for BaiduCloudProvider {
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
        ttl: u32,
    ) -> DnsFuture<'a, TxtLease> {
        Box::pin(async move {
            let (zone, rr) = self.zone(name).await?;
            if let Some(record) = self.records(&zone, &rr).await?.into_iter().find(|record| {
                record.rr == rr && record.record_type == "TXT" && record.value == value
            }) {
                return Ok(TxtLease {
                    name: name.into(),
                    value: value.into(),
                    record_id: Some(record.id),
                    owned: false,
                });
            }
            let body = serde_json::to_vec(&CreateRecord {
                rr: &rr,
                record_type: "TXT",
                value,
                ttl,
                line: "default",
            })?;
            self.request(
                reqwest::Method::POST,
                &format!("/v1/dns/zone/{zone}/record"),
                &[],
                Some(body),
            )
            .await?;
            let record = self
                .records(&zone, &rr)
                .await?
                .into_iter()
                .find(|record| {
                    record.rr == rr && record.record_type == "TXT" && record.value == value
                })
                .context("百度智能云 DNS 未返回新 TXT 记录")?;
            Ok(TxtLease {
                name: name.into(),
                value: value.into(),
                record_id: Some(record.id),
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
                .as_deref()
                .context("百度智能云 DNS 记录编号缺失")?;
            let (zone, _) = self.zone(&lease.name).await?;
            self.request(
                reqwest::Method::DELETE,
                &format!("/v1/dns/zone/{zone}/record/{id}"),
                &[],
                None,
            )
            .await?;
            Ok(())
        })
    }
}

fn canonical_query(values: &[(&str, &str)]) -> String {
    let mut values = values
        .iter()
        .map(|(key, value)| (encode(key), encode(value)))
        .collect::<Vec<_>>();
    values.sort();
    values
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn encode(value: &str) -> String {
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

fn required(value: &Option<Zeroizing<String>>, name: &str) -> Result<Zeroizing<String>> {
    value
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(|value| Zeroizing::new(value.to_owned()))
        .ok_or_else(|| anyhow!("百度智能云凭据缺少 {name}"))
}
