//! DNS.LA 与 Gname 的纯 Rust DNS-01 TXT 适配器。

use super::dns::{DnsFuture, DnsProvider, TxtLease};
use anyhow::{Context, Result, anyhow, ensure};
use md5::{Digest, Md5};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use tunnel_management::acme::Credentials;
use zeroize::Zeroizing;

/// DNS.LA API 的 TXT 记录适配器。
pub(crate) struct DnsLaProvider {
    client: Client,
    api_id: Zeroizing<String>,
    api_secret: Zeroizing<String>,
    base: String,
}

#[derive(Deserialize)]
struct DnsLaEnvelope<T> {
    code: i32,
    msg: String,
    data: T,
}

#[derive(Deserialize)]
struct DnsLaDomains {
    results: Vec<DnsLaDomain>,
}

#[derive(Deserialize)]
struct DnsLaDomain {
    id: String,
    domain: String,
}

#[derive(Deserialize)]
struct DnsLaRecordId {
    id: String,
}

#[derive(Serialize)]
struct DnsLaRecord<'a> {
    #[serde(rename = "domainId")]
    domain_id: &'a str,
    #[serde(rename = "type")]
    record_type: i32,
    host: &'a str,
    data: &'a str,
    ttl: u32,
}

impl DnsLaProvider {
    pub(crate) fn new(credentials: &Credentials, client: Client) -> Result<Self> {
        Ok(Self {
            client,
            api_id: required(&credentials.access_key_id, "access_key_id")?,
            api_secret: required(&credentials.access_key_secret, "access_key_secret")?,
            base: "https://api.dns.la".into(),
        })
    }

    async fn json<T: for<'de> Deserialize<'de>>(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<T> {
        let response = request
            .basic_auth(self.api_id.as_str(), Some(self.api_secret.as_str()))
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        ensure!(status.is_success(), "DNS.LA API 请求失败");
        let value: DnsLaEnvelope<T> = serde_json::from_str(&body).context("DNS.LA 响应格式无效")?;
        ensure!(value.code == 200, "DNS.LA API 返回失败: {}", value.msg);
        Ok(value.data)
    }

    async fn zone(&self, name: &str) -> Result<(String, String)> {
        let listed: DnsLaDomains = self
            .json(
                self.client
                    .get(format!("{}/api/domainList", self.base))
                    .query(&[("pageIndex", "1"), ("pageSize", "100")]),
            )
            .await?;
        let fqdn = name.trim_end_matches('.');
        let zone = listed
            .results
            .iter()
            .filter(|item| fqdn == item.domain || fqdn.ends_with(&format!(".{}", item.domain)))
            .max_by_key(|item| item.domain.len())
            .context("DNS.LA 区域不存在")?;
        let prefix = fqdn
            .strip_suffix(&format!(".{}", zone.domain))
            .unwrap_or("@");
        Ok((zone.id.clone(), prefix.to_owned()))
    }
}

impl DnsProvider for DnsLaProvider {
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
        ttl: u32,
    ) -> DnsFuture<'a, TxtLease> {
        Box::pin(async move {
            let (domain_id, host) = self.zone(name).await?;
            let data = DnsLaRecord {
                domain_id: &domain_id,
                record_type: 16,
                host: &host,
                data: value,
                ttl,
            };
            let record: DnsLaRecordId = self
                .json(
                    self.client
                        .post(format!("{}/api/record", self.base))
                        .json(&data),
                )
                .await?;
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
            let id = lease.record_id.as_deref().context("DNS.LA 记录编号缺失")?;
            self.json::<Value>(
                self.client
                    .delete(format!("{}/api/record", self.base))
                    .query(&[("id", id)]),
            )
            .await?;
            Ok(())
        })
    }
}

/// Gname API 的 TXT 记录适配器。
pub(crate) struct GnameProvider {
    client: Client,
    app_id: Zeroizing<String>,
    app_key: Zeroizing<String>,
    base: String,
}

impl GnameProvider {
    pub(crate) fn new(credentials: &Credentials, client: Client) -> Result<Self> {
        Ok(Self {
            client,
            app_id: required(&credentials.access_key_id, "access_key_id")?,
            app_key: required(&credentials.access_key_secret, "access_key_secret")?,
            base: "https://api.gname.com".into(),
        })
    }

    async fn form(&self, path: &str, mut values: BTreeMap<String, String>) -> Result<Value> {
        values.insert("appid".into(), self.app_id.to_string());
        values.insert("gntime".into(), chrono::Utc::now().timestamp().to_string());
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(values.iter())
            .finish();
        let mut digest = Md5::new();
        digest.update(encoded.as_bytes());
        digest.update(self.app_key.as_bytes());
        let signature = data_encoding::HEXUPPER.encode(&digest.finalize());
        let body = format!("{encoded}&gntoken={signature}");
        let response = self
            .client
            .post(format!("{}{path}", self.base))
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        ensure!(status.is_success(), "Gname API 请求失败");
        let value: Value = serde_json::from_str(&body).context("Gname 响应格式无效")?;
        ensure!(value["code"].as_i64() == Some(1), "Gname API 返回失败");
        Ok(value["data"].clone())
    }
}

impl DnsProvider for GnameProvider {
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
        ttl: u32,
    ) -> DnsFuture<'a, TxtLease> {
        Box::pin(async move {
            let (zone, host) = gname_zone(name)?;
            let mut values = BTreeMap::new();
            values.insert("ym".into(), zone);
            values.insert("lx".into(), "TXT".into());
            values.insert("zj".into(), host);
            values.insert("jlz".into(), value.into());
            values.insert("ttl".into(), ttl.to_string());
            let id = self.form("/api/resolution/add", values).await?;
            let id = id
                .as_i64()
                .map(|value| value.to_string())
                .or_else(|| id.as_str().map(str::to_owned))
                .context("Gname 记录编号缺失")?;
            Ok(TxtLease {
                name: name.into(),
                value: value.into(),
                record_id: Some(id),
                owned: true,
            })
        })
    }

    fn remove_txt<'a>(&'a self, lease: &'a TxtLease) -> DnsFuture<'a, ()> {
        Box::pin(async move {
            if !lease.owned {
                return Ok(());
            }
            let id = lease.record_id.as_deref().context("Gname 记录编号缺失")?;
            let (zone, _) = gname_zone(&lease.name)?;
            let mut values = BTreeMap::new();
            values.insert("ym".into(), zone);
            values.insert("jxid".into(), id.into());
            self.form("/api/resolution/delete", values).await?;
            Ok(())
        })
    }
}

fn gname_zone(name: &str) -> Result<(String, String)> {
    let fqdn = name.trim_end_matches('.');
    let mut labels = fqdn.rsplitn(3, '.');
    let tld = labels.next().context("Gname 域名无效")?;
    let registrable = labels.next().context("Gname 域名无效")?;
    let suffix = format!("{registrable}.{tld}");
    let host = fqdn.strip_suffix(&format!(".{suffix}")).unwrap_or("@");
    Ok((suffix, host.to_owned()))
}

fn required(value: &Option<Zeroizing<String>>, name: &str) -> Result<Zeroizing<String>> {
    value
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(|value| Zeroizing::new(value.to_owned()))
        .ok_or_else(|| anyhow!("DNS 凭据缺少 {name}"))
}
