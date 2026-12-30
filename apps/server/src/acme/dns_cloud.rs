//! Cloudflare 与 DNSPod 的纯 Rust ACME TXT 记录适配器。

use super::dns::{DnsFuture, DnsProvider, TxtLease};
use anyhow::{Context, Result, anyhow, ensure};
use reqwest::{Client, RequestBuilder};
use serde_json::{Value, json};
use std::time::Duration;
use tunnel_management::{AcmeProxy, acme::Credentials};
use tunnel_storage::DomainAcmeProvider;
use zeroize::Zeroizing;

pub(crate) fn build(
    provider: DomainAcmeProvider,
    credentials: &Credentials,
    client: Client,
) -> Result<Box<dyn DnsProvider>> {
    match provider {
        DomainAcmeProvider::Cloudflare => Ok(Box::new(Cloudflare::new(credentials, client)?)),
        DomainAcmeProvider::Tencentcloud => Ok(Box::new(DnsPod::new(credentials, client)?)),
        DomainAcmeProvider::Digitalocean => Ok(Box::new(
            super::dns_public::DigitalOcean::with_client(credentials, client)?,
        )),
        DomainAcmeProvider::Alidns => Ok(Box::new(super::dns_signed::AliDnsProvider::with_client(
            credentials,
            client,
        )?)),
        DomainAcmeProvider::Linode | DomainAcmeProvider::Vultr => Ok(Box::new(
            super::dns_public::TokenDns::new(provider, credentials, client)?,
        )),
        DomainAcmeProvider::Dnsla => Ok(Box::new(super::dns_cn::DnsLaProvider::new(
            credentials,
            client,
        )?)),
        DomainAcmeProvider::Gname => Ok(Box::new(super::dns_cn::GnameProvider::new(
            credentials,
            client,
        )?)),
        DomainAcmeProvider::Baiducloud => Ok(Box::new(super::dns_baidu::BaiduCloudProvider::new(
            credentials,
            client,
        )?)),
        DomainAcmeProvider::Huaweicloud => Ok(Box::new(
            super::dns_huawei::HuaweiCloudProvider::new(credentials, client)?,
        )),
        DomainAcmeProvider::Godaddyv3
        | DomainAcmeProvider::Porkbun
        | DomainAcmeProvider::Vercel
        | DomainAcmeProvider::Netlify
        | DomainAcmeProvider::Gandiv5 => super::dns_extra::build(provider, credentials, client),
        DomainAcmeProvider::Route53 => Ok(Box::new(
            super::dns_route53::Route53Provider::with_client(credentials, client)?,
        )),
        _ => Err(anyhow!("当前 DNS TXT 适配器未实现")),
    }
}

struct Cloudflare {
    token: Zeroizing<String>,
    client: Client,
    base: String,
}

impl Cloudflare {
    fn new(credentials: &Credentials, client: Client) -> Result<Self> {
        Ok(Self {
            token: secret(&credentials.api_token, "api_token")?,
            client,
            base: "https://api.cloudflare.com/client/v4".into(),
        })
    }

    async fn json(&self, request: RequestBuilder) -> Result<Value> {
        let response = request.bearer_auth(self.token.as_str()).send().await?;
        let status = response.status();
        let body = response.text().await?;
        ensure!(status.is_success(), "Cloudflare API 请求失败");
        let value: Value = serde_json::from_str(&body).context("Cloudflare API 响应无效")?;
        ensure!(
            value["success"].as_bool().unwrap_or(false),
            "Cloudflare API 返回失败"
        );
        Ok(value)
    }

    async fn zone(&self, name: &str) -> Result<String> {
        let labels = name.trim_end_matches('.').split('.').collect::<Vec<_>>();
        ensure!(labels.len() >= 2, "DNS 名称缺少可注册域");
        // 逐级尝试区域后缀，避免把 co.uk 等公共后缀误判为可注册区域。
        for start in 0..labels.len().saturating_sub(1) {
            let candidate = labels[start..].join(".");
            let value = self
                .json(
                    self.client
                        .get(format!("{}/zones", self.base))
                        .query(&[("name", candidate.as_str()), ("per_page", "1")]),
                )
                .await?;
            if let Some(row) = value["result"].as_array().and_then(|rows| rows.first()) {
                if let Some(id) = row["id"].as_str() {
                    return Ok(id.to_owned());
                }
            }
        }
        Err(anyhow!("Cloudflare 区域不存在"))
    }
}

impl DnsProvider for Cloudflare {
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
        ttl: u32,
    ) -> DnsFuture<'a, TxtLease> {
        Box::pin(async move {
            let zone = self.zone(name).await?;
            let endpoint = format!("{}/zones/{zone}/dns_records", self.base);
            let records = self
                .json(
                    self.client
                        .get(&endpoint)
                        .query(&[("type", "TXT"), ("name", name)]),
                )
                .await?;
            if let Some(record) = records["result"].as_array().and_then(|rows| {
                rows.iter()
                    .find(|row| row["content"].as_str() == Some(value))
            }) {
                return Ok(TxtLease {
                    name: name.into(),
                    value: value.into(),
                    record_id: record["id"].as_str().map(str::to_owned),
                    owned: false,
                });
            }
            let created = self
                .json(self.client.post(&endpoint).json(&json!({
                    "type": "TXT", "name": name, "content": value, "ttl": ttl,
                    "proxied": false
                })))
                .await?;
            Ok(TxtLease {
                name: name.into(),
                value: value.into(),
                record_id: created["result"]["id"].as_str().map(str::to_owned),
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
                .delete(format!("{}/zones/{zone}/dns_records/{id}", self.base))
                .bearer_auth(self.token.as_str())
                .send()
                .await?;
            ensure!(response.status().is_success(), "Cloudflare TXT 清理失败");
            Ok(())
        })
    }
}

struct DnsPod {
    id: Zeroizing<String>,
    token: Zeroizing<String>,
    client: Client,
    base: String,
}

impl DnsPod {
    fn new(credentials: &Credentials, client: Client) -> Result<Self> {
        Ok(Self {
            id: secret(&credentials.secret_id, "secret_id")?,
            token: secret(&credentials.secret_key, "secret_key")?,
            client,
            base: "https://dnsapi.cn".into(),
        })
    }

    async fn call(&self, action: &str, mut fields: Vec<(&str, String)>) -> Result<Value> {
        fields.push((
            "login_token",
            format!("{},{}", self.id.as_str(), self.token.as_str()),
        ));
        fields.push(("format", "json".into()));
        let response = self
            .client
            .post(format!("{}/{action}", self.base))
            .form(&fields)
            .send()
            .await?;
        ensure!(response.status().is_success(), "DNSPod API 请求失败");
        let value: Value = response.json().await.context("DNSPod API 响应无效")?;
        ensure!(
            value["status"]["code"].as_str() == Some("1"),
            "DNSPod API 返回失败"
        );
        Ok(value)
    }

    async fn zone(&self, name: &str) -> Result<String> {
        let fqdn = name.trim_end_matches('.');
        let listed = self
            .call(
                "Domain.List",
                vec![("offset", "0".into()), ("length", "300".into())],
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
            .ok_or_else(|| anyhow!("DNSPod 区域不存在"))
    }
}

impl DnsProvider for DnsPod {
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
        ttl: u32,
    ) -> DnsFuture<'a, TxtLease> {
        Box::pin(async move {
            let zone = self.zone(name).await?;
            let sub = subdomain(name, &zone);
            let listed = self
                .call(
                    "Record.List",
                    vec![
                        ("domain", zone.clone()),
                        ("sub_domain", sub.clone()),
                        ("record_type", "TXT".into()),
                    ],
                )
                .await?;
            if let Some(record) = listed["records"]
                .as_array()
                .and_then(|rows| rows.iter().find(|row| row["value"].as_str() == Some(value)))
            {
                return Ok(TxtLease {
                    name: name.into(),
                    value: value.into(),
                    record_id: record["id"].as_str().map(str::to_owned),
                    owned: false,
                });
            }
            let created = self
                .call(
                    "Record.Create",
                    vec![
                        ("domain", zone),
                        ("sub_domain", sub),
                        ("record_type", "TXT".into()),
                        ("record_line", "默认".into()),
                        ("value", value.into()),
                        ("ttl", ttl.to_string()),
                        ("remark", "xigexb-acme".into()),
                    ],
                )
                .await?;
            Ok(TxtLease {
                name: name.into(),
                value: value.into(),
                record_id: created["record"]["id"].as_str().map(str::to_owned),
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
            self.call(
                "Record.Remove",
                vec![("domain", zone), ("record_id", id.into())],
            )
            .await?;
            Ok(())
        })
    }
}

fn secret(value: &Option<Zeroizing<String>>, field: &str) -> Result<Zeroizing<String>> {
    value
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(|value| Zeroizing::new(value.to_owned()))
        .with_context(|| format!("DNS 凭据缺少 {field}"))
}

fn subdomain(name: &str, zone: &str) -> String {
    name.trim_end_matches('.')
        .strip_suffix(&format!(".{zone}"))
        .unwrap_or("@")
        .to_owned()
}

pub(crate) fn client(proxy: Option<&AcmeProxy>) -> Result<Client> {
    let mut builder = Client::builder().no_proxy();
    if let Some(proxy) = proxy {
        let host = if proxy.host.contains(':') && !proxy.host.starts_with('[') {
            format!("[{}]", proxy.host)
        } else {
            proxy.host.clone()
        };
        let mut endpoint =
            url::Url::parse(&format!("{}://{}:{}", proxy.protocol, host, proxy.port))?;
        if let Some(username) = &proxy.username {
            endpoint
                .set_username(username)
                .map_err(|_| anyhow!("代理用户名无效"))?;
        }
        if let Some(password) = &proxy.password {
            endpoint
                .set_password(Some(password.as_str()))
                .map_err(|_| anyhow!("代理密码无效"))?;
        }
        builder = builder.proxy(reqwest::Proxy::all(endpoint.as_str())?);
    }
    builder
        .timeout(Duration::from_secs(20))
        .user_agent("xigexb-tunnel-acme/0.0.10")
        .build()
        .context("创建 DNS HTTP 客户端失败")
}
