//! 其余公共 DNS 服务商的纯 Rust ACME TXT 适配器。

use super::dns::{DnsProvider, TxtLease};
use anyhow::{Context, Result, anyhow, ensure};
use reqwest::{Client, RequestBuilder, header};
use serde_json::{Value, json};
use tunnel_management::acme::Credentials;
use tunnel_storage::DomainAcmeProvider;
use zeroize::Zeroizing;

pub(crate) fn build(
    provider: DomainAcmeProvider,
    credentials: &Credentials,
    client: Client,
) -> Result<Box<dyn DnsProvider>> {
    Ok(Box::new(ExtraDns::new(provider, credentials, client)?))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Kind {
    Godaddy,
    Porkbun,
    Vercel,
    Netlify,
    Gandi,
}

struct ExtraDns {
    client: Client,
    kind: Kind,
    first: Zeroizing<String>,
    second: Option<Zeroizing<String>>,
}

struct Zone {
    name: String,
    id: Option<String>,
}

impl ExtraDns {
    fn new(
        provider: DomainAcmeProvider,
        credentials: &Credentials,
        client: Client,
    ) -> Result<Self> {
        let kind = match provider {
            DomainAcmeProvider::Godaddyv3 => Kind::Godaddy,
            DomainAcmeProvider::Porkbun => Kind::Porkbun,
            DomainAcmeProvider::Vercel => Kind::Vercel,
            DomainAcmeProvider::Netlify => Kind::Netlify,
            DomainAcmeProvider::Gandiv5 => Kind::Gandi,
            _ => return Err(anyhow!("不支持的公共 DNS 服务商")),
        };
        let (first, second) = match kind {
            Kind::Godaddy | Kind::Porkbun => (
                credential(&credentials.access_key_id, "access_key_id")?,
                Some(credential(
                    &credentials.access_key_secret,
                    "access_key_secret",
                )?),
            ),
            _ => (credential(&credentials.api_token, "api_token")?, None),
        };
        Ok(Self {
            client,
            kind,
            first,
            second,
        })
    }

    async fn send(&self, request: RequestBuilder) -> Result<Value> {
        let request = match self.kind {
            Kind::Godaddy => request.header(
                header::AUTHORIZATION,
                format!(
                    "sso-key {}:{}",
                    self.first.as_str(),
                    self.second
                        .as_ref()
                        .map(|value| value.as_str())
                        .unwrap_or("")
                ),
            ),
            Kind::Porkbun => request,
            Kind::Vercel | Kind::Netlify | Kind::Gandi => request.bearer_auth(self.first.as_str()),
        };
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await?;
        ensure!(status.is_success(), "DNS 服务商 API 请求失败");
        serde_json::from_str(&body).context("DNS 服务商 API 响应无效")
    }

    async fn porkbun(&self, path: &str, mut body: Value) -> Result<Value> {
        let object = body
            .as_object_mut()
            .ok_or_else(|| anyhow!("Porkbun 请求体无效"))?;
        object.insert("apikey".into(), json!(self.first.as_str()));
        object.insert(
            "secretapikey".into(),
            json!(
                self.second
                    .as_ref()
                    .map(|value| value.as_str())
                    .unwrap_or("")
            ),
        );
        let value = self
            .client
            .post(format!("https://api.porkbun.com/api/json/v3/{path}"))
            .json(&body)
            .send()
            .await?;
        let status = value.status();
        let body = value.text().await?;
        ensure!(status.is_success(), "Porkbun API 请求失败");
        let value: Value = serde_json::from_str(&body).context("Porkbun API 响应无效")?;
        ensure!(
            value["status"].as_str() == Some("SUCCESS"),
            "Porkbun API 返回失败"
        );
        Ok(value)
    }

    async fn zone(&self, name: &str) -> Result<Zone> {
        let fqdn = name.trim_end_matches('.');
        let zones = match self.kind {
            Kind::Godaddy => {
                self.send(self.client.get("https://api.godaddy.com/v1/domains"))
                    .await?
            }
            Kind::Porkbun => self.porkbun("domain/listAll", json!({})).await?,
            Kind::Vercel => {
                self.send(self.client.get("https://api.vercel.com/v5/domains"))
                    .await?
            }
            Kind::Netlify => {
                self.send(self.client.get("https://api.netlify.com/api/v1/dns_zones"))
                    .await?
            }
            Kind::Gandi => {
                self.send(self.client.get("https://api.gandi.net/v5/livedns/domains"))
                    .await?
            }
        };
        let rows = match self.kind {
            Kind::Godaddy => zones.as_array(),
            Kind::Porkbun => zones["domains"].as_array(),
            Kind::Vercel => zones["domains"].as_array(),
            Kind::Netlify => zones.as_array().or_else(|| zones["dns_zones"].as_array()),
            Kind::Gandi => zones.as_array(),
        };
        rows.and_then(|rows| {
            rows.iter()
                .filter_map(|row| {
                    let zone = match self.kind {
                        Kind::Godaddy => row.as_str(),
                        Kind::Porkbun => row["domain"].as_str(),
                        Kind::Vercel => row["name"].as_str(),
                        Kind::Netlify => row["name"].as_str(),
                        Kind::Gandi => row.as_str().or_else(|| row["fqdn"].as_str()),
                    }?;
                    (zone == fqdn || fqdn.ends_with(&format!(".{zone}"))).then(|| Zone {
                        name: zone.to_owned(),
                        id: row["id"].as_str().map(str::to_owned),
                    })
                })
                .max_by_key(|zone| zone.name.len())
        })
        .ok_or_else(|| anyhow!("DNS 区域不存在"))
    }

    fn record_name(name: &str, zone: &str) -> String {
        name.trim_end_matches('.')
            .strip_suffix(&format!(".{zone}"))
            .unwrap_or("@")
            .to_owned()
    }
}

#[path = "dns_extra_records.rs"]
mod records;

fn credential(value: &Option<Zeroizing<String>>, field: &str) -> Result<Zeroizing<String>> {
    value
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(|value| Zeroizing::new(value.to_owned()))
        .with_context(|| format!("DNS 凭据缺少 {field}"))
}

fn lease(name: &str, value: &str, record_id: Option<String>, owned: bool) -> TxtLease {
    TxtLease {
        name: name.into(),
        value: value.into(),
        record_id,
        owned,
    }
}
