//! 具备官方 REST API 的 DDNS 服务商适配器。

use super::providers_extra_records::{
    longest_suffix, longest_zone, record_from, result, subdomain,
};
use anyhow::{Context, Result, anyhow, ensure};
use reqwest::{Client, Method, RequestBuilder};
use serde_json::{Value, json};
use tunnel_ddns::{
    AddressFamily, DdnsProvider, DdnsProviderKind, ProviderRecord, ProviderUpdateRequest,
    ProviderUpdateResult,
};

pub(super) fn build(
    kind: DdnsProviderKind,
    credentials: &Value,
    client: Client,
) -> Result<Option<Box<dyn DdnsProvider>>> {
    if !matches!(
        kind,
        DdnsProviderKind::Digitalocean
            | DdnsProviderKind::Linode
            | DdnsProviderKind::Vultr
            | DdnsProviderKind::Godaddyv3
    ) {
        return Ok(None);
    }
    let provider = ExtraProvider {
        kind,
        credentials: credentials.clone(),
        client,
    };
    Ok(Some(Box::new(provider)))
}

pub(super) struct ExtraProvider {
    pub(super) kind: DdnsProviderKind,
    pub(super) credentials: Value,
    pub(super) client: Client,
}

impl ExtraProvider {
    pub(super) fn string(&self, key: &str) -> Result<String> {
        self.credentials
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .with_context(|| format!("DNS 服务商凭据缺少 {key}"))
    }

    fn token(&self) -> Result<String> {
        self.string("api_token")
    }

    pub(super) fn base(&self, default: &str) -> String {
        self.credentials
            .get("base_url")
            .and_then(Value::as_str)
            .filter(|value| value.starts_with("https://"))
            .unwrap_or(default)
            .trim_end_matches('/')
            .to_owned()
    }

    pub(super) async fn json(&self, request: RequestBuilder) -> Result<Value> {
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await?;
        ensure!(status.is_success(), "DNS 服务商 HTTP 状态 {status}");
        serde_json::from_str(&body).context("DNS 服务商响应不是 JSON")
    }

    pub(super) async fn token_json(&self, request: RequestBuilder) -> Result<Value> {
        self.json(request.bearer_auth(self.token()?)).await
    }

    pub(super) async fn zone(&self, name: &str) -> Result<String> {
        let labels = name.trim_end_matches('.').split('.').collect::<Vec<_>>();
        ensure!(labels.len() >= 2, "DNS 名称缺少可注册域");
        match self.kind {
            DdnsProviderKind::Digitalocean => {
                let value = self
                    .token_json(self.client.get(format!(
                        "{}/domains",
                        self.base("https://api.digitalocean.com/v2")
                    )))
                    .await?;
                longest_zone(&value["domains"], name)
            }
            DdnsProviderKind::Linode => {
                let value = self
                    .token_json(self.client.get(format!(
                        "{}/domains",
                        self.base("https://api.linode.com/v4")
                    )))
                    .await?;
                longest_zone(&value["data"], name)
            }
            DdnsProviderKind::Vultr => {
                let value = self
                    .token_json(
                        self.client
                            .get(format!("{}/domains", self.base("https://api.vultr.com/v2"))),
                    )
                    .await?;
                longest_zone(&value["domains"], name)
            }
            DdnsProviderKind::Godaddyv3 => Ok(longest_suffix(name)),
            _ => Err(anyhow!("DDNS 服务商适配器未实现")),
        }
    }

    pub(super) async fn read_digitalocean(
        &self,
        zone: &str,
        name: &str,
        family: AddressFamily,
    ) -> Result<ProviderRecord> {
        let value = self
            .token_json(
                self.client
                    .get(format!(
                        "{}/domains/{zone}/records",
                        self.base("https://api.digitalocean.com/v2")
                    ))
                    .query(&[("type", family.record_type()), ("name", name)]),
            )
            .await?;
        let record = value["domain_records"]
            .as_array()
            .and_then(|rows| rows.first());
        Ok(record_from(record, name, family, "data", "ttl"))
    }

    pub(super) async fn update_digitalocean(
        &self,
        request: &ProviderUpdateRequest,
    ) -> Result<ProviderUpdateResult> {
        let zone = self.zone(&request.record_name).await?;
        let url = format!(
            "{}/domains/{zone}/records",
            self.base("https://api.digitalocean.com/v2")
        );
        let body = json!({ "type": request.family.record_type(), "name": request.record_name, "data": request.address.address.to_string(), "ttl": request.ttl });
        let url = request
            .expected_record_id
            .as_ref()
            .map_or_else(|| url.clone(), |id| format!("{url}/{id}"));
        let method = if request.expected_record_id.is_some() {
            Method::PUT
        } else {
            Method::POST
        };
        let value = self
            .token_json(self.client.request(method, url).json(&body))
            .await?;
        let id = value["domain_record"]["id"]
            .as_i64()
            .map(|id| id.to_string())
            .or_else(|| request.expected_record_id.clone());
        Ok(result(request, id))
    }

    pub(super) async fn read_linode(
        &self,
        zone: &str,
        name: &str,
        family: AddressFamily,
    ) -> Result<ProviderRecord> {
        let value = self
            .token_json(
                self.client
                    .get(format!(
                        "{}/domains/{zone}/records",
                        self.base("https://api.linode.com/v4")
                    ))
                    .query(&[("type", family.record_type()), ("name", name)]),
            )
            .await?;
        let record = value["data"].as_array().and_then(|rows| rows.first());
        Ok(record_from(record, name, family, "target", "ttl_sec"))
    }

    pub(super) async fn update_linode(
        &self,
        request: &ProviderUpdateRequest,
    ) -> Result<ProviderUpdateResult> {
        let zone = self.zone(&request.record_name).await?;
        let url = format!(
            "{}/domains/{zone}/records",
            self.base("https://api.linode.com/v4")
        );
        let body = json!({ "type": request.family.record_type(), "name": subdomain(&request.record_name, &zone), "target": request.address.address.to_string(), "ttl_sec": request.ttl });
        let url = request
            .expected_record_id
            .as_ref()
            .map_or_else(|| url.clone(), |id| format!("{url}/{id}"));
        let method = if request.expected_record_id.is_some() {
            Method::PUT
        } else {
            Method::POST
        };
        let value = self
            .token_json(self.client.request(method, url).json(&body))
            .await?;
        let id = value["id"]
            .as_i64()
            .map(|id| id.to_string())
            .or_else(|| request.expected_record_id.clone());
        Ok(result(request, id))
    }

    pub(super) async fn read_vultr(
        &self,
        zone: &str,
        name: &str,
        family: AddressFamily,
    ) -> Result<ProviderRecord> {
        let value = self
            .token_json(
                self.client
                    .get(format!(
                        "{}/domains/{zone}/records",
                        self.base("https://api.vultr.com/v2")
                    ))
                    .query(&[
                        ("type", family.record_type()),
                        ("name", subdomain(name, zone).as_str()),
                    ]),
            )
            .await?;
        let record = value["records"].as_array().and_then(|rows| rows.first());
        Ok(record_from(record, name, family, "data", "ttl"))
    }

    pub(super) async fn update_vultr(
        &self,
        request: &ProviderUpdateRequest,
    ) -> Result<ProviderUpdateResult> {
        let zone = self.zone(&request.record_name).await?;
        let base = format!(
            "{}/domains/{zone}/records",
            self.base("https://api.vultr.com/v2")
        );
        let body = json!({ "type": request.family.record_type(), "name": subdomain(&request.record_name, &zone), "data": request.address.address.to_string(), "ttl": request.ttl });
        let url = request
            .expected_record_id
            .as_ref()
            .map_or_else(|| base.clone(), |id| format!("{base}/{id}"));
        let method = if request.expected_record_id.is_some() {
            Method::PATCH
        } else {
            Method::POST
        };
        self.token_json(self.client.request(method, url).json(&body))
            .await?;
        Ok(result(request, request.expected_record_id.clone()))
    }

    pub(super) async fn godaddy_records(
        &self,
        zone: &str,
        name: &str,
        record_type: &str,
    ) -> Result<Vec<Value>> {
        let key = self.string("access_key_id")?;
        let secret = self.string("access_key_secret")?;
        let auth = format!("sso-key {key}:{secret}");
        let url = format!(
            "{}/v1/domains/{zone}/records/{}/{}",
            self.base("https://api.godaddy.com"),
            record_type,
            subdomain(name, zone)
        );
        let value = self
            .json(self.client.get(url).header("Authorization", auth))
            .await?;
        value
            .as_array()
            .cloned()
            .ok_or_else(|| anyhow!("GoDaddy 记录响应无效"))
    }

    pub(super) async fn read_godaddy(
        &self,
        zone: &str,
        name: &str,
        family: AddressFamily,
    ) -> Result<ProviderRecord> {
        let records = self
            .godaddy_records(zone, name, family.record_type())
            .await?;
        Ok(record_from(records.first(), name, family, "data", "ttl"))
    }

    pub(super) async fn update_godaddy(
        &self,
        request: &ProviderUpdateRequest,
    ) -> Result<ProviderUpdateResult> {
        let zone = self.zone(&request.record_name).await?;
        let mut records = self
            .godaddy_records(&zone, &request.record_name, request.family.record_type())
            .await?;
        if records.is_empty() {
            records
                .push(json!({ "data": request.address.address.to_string(), "ttl": request.ttl }));
        } else {
            records[0]["data"] = Value::String(request.address.address.to_string());
            records[0]["ttl"] = Value::from(request.ttl);
        }
        let key = self.string("access_key_id")?;
        let secret = self.string("access_key_secret")?;
        let auth = format!("sso-key {key}:{secret}");
        let url = format!(
            "{}/v1/domains/{zone}/records/{}/{}",
            self.base("https://api.godaddy.com"),
            request.family.record_type(),
            subdomain(&request.record_name, &zone)
        );
        self.json(
            self.client
                .put(url)
                .header("Authorization", auth)
                .json(&records),
        )
        .await?;
        Ok(result(
            request,
            Some(format!("godaddy:{zone}:{}", request.family.record_type())),
        ))
    }
}
