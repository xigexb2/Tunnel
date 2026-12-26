//! DigitalOcean 的纯 Rust ACME TXT 记录适配器。

use super::dns::{DnsFuture, DnsProvider, TxtLease};
use anyhow::{Context, Result, anyhow, ensure};
use reqwest::Client;
use serde_json::{Value, json};
use tunnel_management::acme::Credentials;
use tunnel_storage::DomainAcmeProvider;
use zeroize::Zeroizing;

pub(crate) struct DigitalOcean {
    client: Client,
    token: Zeroizing<String>,
    base: String,
}

/// Linode 与 Vultr 的 REST TXT 记录适配器。
pub(crate) struct TokenDns {
    client: Client,
    token: Zeroizing<String>,
    base: &'static str,
    provider: DomainAcmeProvider,
}

impl TokenDns {
    pub(crate) fn new(
        provider: DomainAcmeProvider,
        credentials: &Credentials,
        client: Client,
    ) -> Result<Self> {
        let token = credentials
            .api_token
            .as_deref()
            .filter(|value| !value.is_empty())
            .map(|value| Zeroizing::new(value.to_owned()))
            .context("DNS 服务商缺少 api_token")?;
        let base = match provider {
            DomainAcmeProvider::Linode => "https://api.linode.com/v4",
            DomainAcmeProvider::Vultr => "https://api.vultr.com/v2",
            _ => return Err(anyhow!("不支持的令牌 DNS 服务商")),
        };
        Ok(Self {
            client,
            token,
            base,
            provider,
        })
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> Result<Value> {
        let response = request.bearer_auth(self.token.as_str()).send().await?;
        let status = response.status();
        let body = response.text().await?;
        ensure!(status.is_success(), "DNS 服务商 API 请求失败");
        serde_json::from_str(&body).context("DNS 服务商 API 响应无效")
    }

    async fn zone(&self, name: &str) -> Result<String> {
        let listed = self
            .send(self.client.get(format!("{}/domains", self.base)))
            .await?;
        let rows = if self.provider == DomainAcmeProvider::Linode {
            listed["data"].as_array()
        } else {
            listed["domains"].as_array()
        };
        let fqdn = name.trim_end_matches('.');
        rows.and_then(|rows| {
            rows.iter()
                .filter_map(|row| row["domain"].as_str())
                .filter(|zone| *zone == fqdn || fqdn.ends_with(&format!(".{zone}")))
                .max_by_key(|zone| zone.len())
        })
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("DNS 区域不存在"))
    }
}

impl DnsProvider for TokenDns {
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
        ttl: u32,
    ) -> DnsFuture<'a, TxtLease> {
        Box::pin(async move {
            let zone = self.zone(name).await?;
            let sub = name
                .trim_end_matches('.')
                .strip_suffix(&format!(".{zone}"))
                .unwrap_or("@");
            let endpoint = format!("{}/domains/{zone}/records", self.base);
            let listed = self.send(self.client.get(&endpoint)).await?;
            let rows = if self.provider == DomainAcmeProvider::Linode {
                listed["data"].as_array()
            } else {
                listed["records"].as_array()
            };
            if let Some(row) = rows.and_then(|rows| {
                rows.iter().find(|row| {
                    row["type"].as_str() == Some("TXT")
                        && row["name"].as_str() == Some(sub)
                        && row
                            .get("target")
                            .or_else(|| row.get("data"))
                            .and_then(Value::as_str)
                            == Some(value)
                })
            }) {
                return Ok(TxtLease {
                    name: name.into(),
                    value: value.into(),
                    record_id: row["id"]
                        .as_i64()
                        .map(|id| id.to_string())
                        .or_else(|| row["id"].as_str().map(str::to_owned)),
                    owned: false,
                });
            }
            let body = if self.provider == DomainAcmeProvider::Linode {
                json!({"type":"TXT","name":sub,"target":value,"ttl_sec":ttl})
            } else {
                json!({"type":"TXT","name":sub,"data":value,"ttl":ttl})
            };
            let created = self.send(self.client.post(&endpoint).json(&body)).await?;
            let id = created["id"]
                .as_i64()
                .map(|id| id.to_string())
                .or_else(|| created["id"].as_str().map(str::to_owned));
            Ok(TxtLease {
                name: name.into(),
                value: value.into(),
                record_id: id,
                owned: true,
            })
        })
    }

    fn remove_txt<'a>(&'a self, lease: &'a TxtLease) -> DnsFuture<'a, ()> {
        Box::pin(async move {
            if !lease.owned {
                return Ok(());
            }
            let Some(id) = lease.record_id.as_deref() else {
                return Ok(());
            };
            let zone = self.zone(&lease.name).await?;
            let response = self
                .client
                .delete(format!("{}/domains/{zone}/records/{id}", self.base))
                .bearer_auth(self.token.as_str())
                .send()
                .await?;
            ensure!(response.status().is_success(), "DNS TXT 清理失败");
            Ok(())
        })
    }
}

impl DigitalOcean {
    pub(crate) fn with_client(credentials: &Credentials, client: Client) -> Result<Self> {
        let token = credentials
            .api_token
            .as_deref()
            .filter(|value| !value.is_empty())
            .map(|value| Zeroizing::new(value.to_owned()))
            .context("DigitalOcean 缺少 api_token")?;
        Ok(Self {
            client,
            token,
            base: "https://api.digitalocean.com/v2".into(),
        })
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> Result<Value> {
        let response = request.bearer_auth(self.token.as_str()).send().await?;
        let status = response.status();
        let body = response.text().await?;
        ensure!(status.is_success(), "DigitalOcean API 请求失败");
        serde_json::from_str(&body).context("DigitalOcean API 响应无效")
    }

    async fn zone(&self, name: &str) -> Result<String> {
        let fqdn = name.trim_end_matches('.');
        let listed = self
            .send(
                self.client
                    .get(format!("{}/domains", self.base))
                    .query(&[("per_page", "200")]),
            )
            .await?;
        listed["domains"]
            .as_array()
            .and_then(|domains| {
                domains
                    .iter()
                    .filter_map(|domain| domain["name"].as_str())
                    .filter(|zone| *zone == fqdn || fqdn.ends_with(&format!(".{zone}")))
                    .max_by_key(|zone| zone.len())
            })
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("DigitalOcean 区域不存在"))
    }
}

impl DnsProvider for DigitalOcean {
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
        ttl: u32,
    ) -> DnsFuture<'a, TxtLease> {
        Box::pin(async move {
            let zone = self.zone(name).await?;
            let url = format!("{}/domains/{zone}/records", self.base);
            let listed = self
                .send(
                    self.client
                        .get(&url)
                        .query(&[("type", "TXT"), ("name", name)]),
                )
                .await?;
            if let Some(record) = listed["domain_records"]
                .as_array()
                .and_then(|rows| rows.iter().find(|row| row["data"].as_str() == Some(value)))
            {
                return Ok(TxtLease {
                    name: name.into(),
                    value: value.into(),
                    record_id: record["id"].as_i64().map(|id| id.to_string()),
                    owned: false,
                });
            }
            let created = self
                .send(self.client.post(&url).json(&json!({
                    "type": "TXT", "name": name, "data": value, "ttl": ttl
                })))
                .await?;
            Ok(TxtLease {
                name: name.into(),
                value: value.into(),
                record_id: created["domain_record"]["id"]
                    .as_i64()
                    .map(|id| id.to_string()),
                owned: true,
            })
        })
    }

    fn remove_txt<'a>(&'a self, lease: &'a TxtLease) -> DnsFuture<'a, ()> {
        Box::pin(async move {
            if !lease.owned {
                return Ok(());
            }
            let Some(id) = lease.record_id.as_deref() else {
                return Ok(());
            };
            let zone = self.zone(&lease.name).await?;
            let response = self
                .client
                .delete(format!("{}/domains/{zone}/records/{id}", self.base))
                .bearer_auth(self.token.as_str())
                .send()
                .await?;
            ensure!(response.status().is_success(), "DigitalOcean TXT 清理失败");
            Ok(())
        })
    }
}
