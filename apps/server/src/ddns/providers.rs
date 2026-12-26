//! DNS 服务商 HTTP 适配器。凭据只在本次请求的异步栈帧中短暂存在。

use anyhow::{Context, Result, ensure};
use reqwest::{Client, RequestBuilder};
use serde_json::{Value, json};
use std::{net::IpAddr, time::Duration};
use tunnel_ddns::{
    AddressFamily, DdnsProvider, DdnsProviderKind, DdnsRecordType, DdnsRecordValue,
    ObservedAddress, ProviderRecord, ProviderUpdateRequest, ProviderUpdateResult,
};

pub(super) fn build(kind: DdnsProviderKind, plaintext: &str) -> Result<Box<dyn DdnsProvider>> {
    let credentials: Value = serde_json::from_str(plaintext).context("DNS 服务商凭据 JSON 无效")?;
    ensure!(credentials.is_object(), "DNS 服务商凭据必须是 JSON 对象");
    if let Some(provider) = super::providers_factory::build_specialized(kind, &credentials)? {
        return Ok(provider);
    }
    if let Some(provider) = super::providers_extra::build(
        kind,
        &credentials,
        Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("xigexb-tunnel-ddns/0.0.8")
            .build()?,
    )? {
        return Ok(provider);
    }
    if let Some(provider) = super::providers_public::build(
        kind,
        &credentials,
        Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("xigexb-tunnel-ddns/0.0.8")
            .build()?,
    )? {
        return Ok(provider);
    }
    if let Some(provider) = super::providers_cn::build(
        kind,
        &credentials,
        Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("xigexb-tunnel-ddns/0.0.8")
            .build()?,
    )? {
        return Ok(provider);
    }
    let provider = HttpProvider {
        kind,
        credentials,
        client: Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("xigexb-tunnel-ddns/0.0.8")
            .build()?,
    };
    Ok(Box::new(provider))
}

struct HttpProvider {
    kind: DdnsProviderKind,
    credentials: Value,
    client: Client,
}

impl HttpProvider {
    fn string(&self, key: &str) -> Result<String> {
        self.credentials
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .with_context(|| format!("DNS 服务商凭据缺少 {key}"))
    }

    fn base_url(&self, default: &str) -> String {
        self.credentials
            .get("base_url")
            .and_then(Value::as_str)
            .filter(|value| value.starts_with("https://"))
            .unwrap_or(default)
            .trim_end_matches('/')
            .to_owned()
    }

    async fn send_json(&self, request: RequestBuilder) -> Result<Value> {
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await?;
        ensure!(status.is_success(), "DNS 服务商 HTTP 状态 {status}: {body}");
        serde_json::from_str(&body).context("DNS 服务商响应不是 JSON")
    }

    async fn cloudflare_zone(&self, zone: &str) -> Result<String> {
        if let Some(id) = self.credentials.get("zone_id").and_then(Value::as_str) {
            return Ok(id.to_owned());
        }
        let url = format!(
            "{}/zones",
            self.base_url("https://api.cloudflare.com/client/v4")
        );
        let response = self
            .send_json(
                self.client
                    .get(url)
                    .query(&[("name", zone), ("status", "active")])
                    .bearer_auth(self.string("api_token")?),
            )
            .await?;
        response["result"][0]["id"]
            .as_str()
            .map(str::to_owned)
            .context("Cloudflare 区域不存在")
    }

    async fn cloudflare_read(
        &self,
        zone: &str,
        name: &str,
        family: AddressFamily,
    ) -> Result<ProviderRecord> {
        let zone_id = self.cloudflare_zone(zone).await?;
        let record_type = family.record_type();
        let url = format!(
            "{}/zones/{zone_id}/dns_records",
            self.base_url("https://api.cloudflare.com/client/v4")
        );
        let response = self
            .send_json(
                self.client
                    .get(url)
                    .query(&[("type", record_type), ("name", name)])
                    .bearer_auth(self.string("api_token")?),
            )
            .await?;
        let record = response["result"].as_array().and_then(|rows| rows.first());
        Ok(record.map_or(
            ProviderRecord {
                record_id: None,
                name: name.to_owned(),
                record_type: DdnsRecordType::from(family),
                family,
                value: None,
                ttl: None,
                owner_marker: None,
            },
            |record| ProviderRecord {
                record_id: record["id"].as_str().map(str::to_owned),
                name: record["name"].as_str().unwrap_or(name).to_owned(),
                record_type: DdnsRecordType::from(family),
                family,
                value: record["content"]
                    .as_str()
                    .and_then(|value| parse_address(value, family).ok())
                    .map(DdnsRecordValue::Address),
                ttl: record["ttl"].as_u64().map(|value| value as u32),
                owner_marker: record["comment"].as_str().map(str::to_owned),
            },
        ))
    }

    async fn cloudflare_update(
        &self,
        request: &ProviderUpdateRequest,
    ) -> Result<ProviderUpdateResult> {
        let zone_id = self.cloudflare_zone(&request.zone).await?;
        let url = format!(
            "{}/zones/{zone_id}/dns_records",
            self.base_url("https://api.cloudflare.com/client/v4")
        );
        let body = json!({
            "type": request.family.record_type(),
            "name": request.record_name,
            "content": request.address.address.to_string(),
            "ttl": request.ttl,
            "proxied": false,
            "comment": request.owner_marker,
        });
        let request_builder = self
            .client
            .request(
                if request.expected_record_id.is_some() {
                    reqwest::Method::PUT
                } else {
                    reqwest::Method::POST
                },
                request
                    .expected_record_id
                    .as_ref()
                    .map_or(url.clone(), |id| format!("{url}/{id}")),
            )
            .bearer_auth(self.string("api_token")?)
            .json(&body);
        let response = self.send_json(request_builder).await?;
        let record = &response["result"];
        Ok(ProviderUpdateResult {
            record_id: record["id"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| request.expected_record_id.clone()),
            value: request.value.clone(),
            verified: record["content"]
                .as_str()
                .is_some_and(|value| value == request.address.address.to_string()),
        })
    }

    async fn dnspod(&self, action: &str, form: &[(&str, String)]) -> Result<Value> {
        let endpoint = format!("{}/{}", self.base_url("https://dnsapi.cn"), action);
        let token = format!("{},{}", self.string("id")?, self.string("token")?);
        let mut fields = vec![("login_token", token), ("format", "json".into())];
        fields.extend(form.iter().map(|(key, value)| (*key, value.clone())));
        let response = self
            .send_json(self.client.post(endpoint).form(&fields))
            .await?;
        ensure!(
            response["status"]["code"].as_str() == Some("1"),
            "DNSPod API 调用失败"
        );
        Ok(response)
    }

    async fn dnspod_read(
        &self,
        zone: &str,
        name: &str,
        family: AddressFamily,
    ) -> Result<ProviderRecord> {
        let sub = subdomain(name, zone);
        let response = self
            .dnspod(
                "Record.List",
                &[
                    ("domain", zone.to_owned()),
                    ("sub_domain", sub),
                    ("record_type", family.record_type().to_owned()),
                ],
            )
            .await?;
        let record = response["records"].as_array().and_then(|rows| rows.first());
        Ok(record.map_or(
            ProviderRecord {
                record_id: None,
                name: name.to_owned(),
                record_type: DdnsRecordType::from(family),
                family,
                value: None,
                ttl: None,
                owner_marker: None,
            },
            |record| ProviderRecord {
                record_id: record["id"].as_str().map(str::to_owned),
                name: name.to_owned(),
                record_type: DdnsRecordType::from(family),
                family,
                value: record["value"]
                    .as_str()
                    .and_then(|value| parse_address(value, family).ok())
                    .map(DdnsRecordValue::Address),
                ttl: record["ttl"].as_str().and_then(|value| value.parse().ok()),
                owner_marker: record["remark"].as_str().map(str::to_owned),
            },
        ))
    }

    async fn dnspod_update(&self, request: &ProviderUpdateRequest) -> Result<ProviderUpdateResult> {
        let sub = subdomain(&request.record_name, &request.zone);
        let action = if request.expected_record_id.is_some() {
            "Record.Modify"
        } else {
            "Record.Create"
        };
        let mut form = vec![
            ("domain", request.zone.clone()),
            ("sub_domain", sub),
            ("record_type", request.family.record_type().to_owned()),
            ("record_line", "默认".to_owned()),
            ("value", request.address.address.to_string()),
            ("ttl", request.ttl.to_string()),
            ("remark", request.owner_marker.clone()),
        ];
        if let Some(id) = &request.expected_record_id {
            form.push(("record_id", id.clone()));
        }
        let response = self.dnspod(action, &form).await?;
        let id = response["record"]["id"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| request.expected_record_id.clone());
        Ok(ProviderUpdateResult {
            record_id: id,
            value: request.value.clone(),
            verified: true,
        })
    }
}

impl DdnsProvider for HttpProvider {
    fn read_record<'a>(
        &'a self,
        zone: &'a str,
        record_name: &'a str,
        family: AddressFamily,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ProviderRecord>> + Send + 'a>>
    {
        Box::pin(async move {
            match self.kind {
                DdnsProviderKind::Cloudflare => {
                    self.cloudflare_read(zone, record_name, family).await
                }
                DdnsProviderKind::DnsPod => self.dnspod_read(zone, record_name, family).await,
                DdnsProviderKind::AliDns
                | DdnsProviderKind::Route53
                | DdnsProviderKind::Digitalocean
                | DdnsProviderKind::Linode
                | DdnsProviderKind::Vultr
                | DdnsProviderKind::Godaddyv3
                | DdnsProviderKind::Huaweicloud
                | DdnsProviderKind::Baiducloud
                | DdnsProviderKind::Dnsla
                | DdnsProviderKind::Gname
                | DdnsProviderKind::Porkbun
                | DdnsProviderKind::Vercel
                | DdnsProviderKind::Netlify
                | DdnsProviderKind::Gandiv5
                | DdnsProviderKind::CustomWebhook => {
                    anyhow::bail!("当前部署未启用该 DNS 服务商 HTTP 适配器")
                }
            }
        })
    }

    fn update_record<'a>(
        &'a self,
        request: &'a ProviderUpdateRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ProviderUpdateResult>> + Send + 'a>,
    > {
        Box::pin(async move {
            match self.kind {
                DdnsProviderKind::Cloudflare => self.cloudflare_update(request).await,
                DdnsProviderKind::DnsPod => self.dnspod_update(request).await,
                DdnsProviderKind::AliDns
                | DdnsProviderKind::Route53
                | DdnsProviderKind::Digitalocean
                | DdnsProviderKind::Linode
                | DdnsProviderKind::Vultr
                | DdnsProviderKind::Godaddyv3
                | DdnsProviderKind::Huaweicloud
                | DdnsProviderKind::Baiducloud
                | DdnsProviderKind::Dnsla
                | DdnsProviderKind::Gname
                | DdnsProviderKind::Porkbun
                | DdnsProviderKind::Vercel
                | DdnsProviderKind::Netlify
                | DdnsProviderKind::Gandiv5
                | DdnsProviderKind::CustomWebhook => {
                    anyhow::bail!("当前部署未启用该 DNS 服务商 HTTP 适配器")
                }
            }
        })
    }

    fn delete_record<'a>(
        &'a self,
        _record: &'a ProviderRecord,
        _owner_marker: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool>> + Send + 'a>> {
        Box::pin(async move { anyhow::bail!("DDNS 删除操作需要在管理端显式执行") })
    }
}

fn parse_address(value: &str, family: AddressFamily) -> Result<ObservedAddress> {
    let address: IpAddr = value.parse().context("DNS 记录地址无效")?;
    ObservedAddress::new(address, family)
}

fn subdomain(name: &str, zone: &str) -> String {
    let suffix = format!(".{zone}");
    name.strip_suffix(&suffix).unwrap_or("@").to_owned()
}
