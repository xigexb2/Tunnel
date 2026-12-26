//! 自定义 HTTPS Webhook 适配器。

use crate::{
    AddressFamily, DdnsProvider, DdnsRecordType, DdnsRecordValue, ProviderRecord,
    ProviderUpdateRequest, ProviderUpdateResult,
};
use anyhow::{Context, Result, ensure};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use std::{future::Future, pin::Pin, time::Duration};

#[derive(Clone)]
pub struct WebhookSettings {
    pub endpoint: Url,
    pub bearer_token: Option<String>,
    pub timeout: Duration,
}

impl WebhookSettings {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.endpoint.scheme() == "https",
            "DDNS Webhook 必须使用 HTTPS"
        );
        ensure!(
            self.endpoint.username().is_empty() && self.endpoint.password().is_none(),
            "DDNS Webhook 不允许 URL 内嵌凭据"
        );
        ensure!(
            self.timeout >= Duration::from_millis(500) && self.timeout <= Duration::from_secs(30),
            "DDNS Webhook 超时无效"
        );
        if let Some(token) = &self.bearer_token {
            ensure!(
                !token.is_empty() && token.len() <= 4096,
                "DDNS Webhook 令牌无效"
            );
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct Request<'a> {
    action: &'a str,
    zone: &'a str,
    record_name: &'a str,
    record_type: &'a str,
    address: Option<&'a str>,
    expected_record_id: Option<&'a str>,
    expected_value: Option<&'a str>,
    owner_marker: &'a str,
    ttl: Option<u32>,
}

#[derive(Deserialize)]
struct Response {
    record_id: Option<String>,
    name: Option<String>,
    value: Option<String>,
    _record_type: Option<String>,
    ttl: Option<u32>,
    owner_marker: Option<String>,
    verified: Option<bool>,
}

pub struct WebhookProvider {
    settings: WebhookSettings,
    client: Client,
}

impl WebhookProvider {
    pub fn new(settings: WebhookSettings) -> Result<Self> {
        settings.validate()?;
        let client = Client::builder().timeout(settings.timeout).build()?;
        Ok(Self { settings, client })
    }

    async fn send(&self, request: &Request<'_>) -> Result<Response> {
        let mut call = self
            .client
            .post(self.settings.endpoint.clone())
            .json(request);
        if let Some(token) = &self.settings.bearer_token {
            call = call.bearer_auth(token);
        }
        let response = call.send().await.context("DDNS Webhook 请求失败")?;
        let status = response.status();
        ensure!(status.is_success(), "DDNS Webhook 返回 HTTP {status}");
        response.json().await.context("DDNS Webhook 响应格式无效")
    }
}

impl DdnsProvider for WebhookProvider {
    fn read_record<'a>(
        &'a self,
        zone: &'a str,
        record_name: &'a str,
        family: AddressFamily,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderRecord>> + Send + 'a>> {
        Box::pin(async move {
            let response = self
                .send(&Request {
                    action: "read",
                    zone,
                    record_name,
                    record_type: family.record_type(),
                    address: None,
                    expected_record_id: None,
                    expected_value: None,
                    owner_marker: "",
                    ttl: None,
                })
                .await?;
            let value = response
                .value
                .as_deref()
                .map(|raw| crate::normalize_address(raw, family))
                .transpose()?;
            Ok(ProviderRecord {
                record_id: response.record_id,
                name: response.name.unwrap_or_else(|| record_name.to_owned()),
                record_type: DdnsRecordType::from(family),
                family,
                value: value.map(DdnsRecordValue::Address),
                ttl: response.ttl,
                owner_marker: response.owner_marker,
            })
        })
    }

    fn update_record<'a>(
        &'a self,
        request: &'a ProviderUpdateRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderUpdateResult>> + Send + 'a>> {
        Box::pin(async move {
            let DdnsRecordValue::Address(address) = &request.value else {
                return Err(anyhow::anyhow!("Webhook 旧适配器只支持 A 和 AAAA"));
            };
            let response = self
                .send(&Request {
                    action: "upsert",
                    zone: &request.zone,
                    record_name: &request.record_name,
                    record_type: request.family.record_type(),
                    address: Some(&address.address.to_string()),
                    expected_record_id: request.expected_record_id.as_deref(),
                    expected_value: request
                        .expected_value
                        .as_ref()
                        .and_then(|value| match value {
                            DdnsRecordValue::Address(value) => Some(value.address.to_string()),
                            DdnsRecordValue::Text { .. } => None,
                        })
                        .as_deref(),
                    owner_marker: &request.owner_marker,
                    ttl: Some(request.ttl),
                })
                .await?;
            let value = response
                .value
                .as_deref()
                .map(|raw| crate::normalize_address(raw, request.family))
                .transpose()?
                .context("DDNS Webhook 未返回地址")?;
            ensure!(value == *address, "DDNS Webhook 返回地址与请求不一致");
            Ok(ProviderUpdateResult {
                record_id: response.record_id,
                value: DdnsRecordValue::Address(value),
                verified: response.verified.unwrap_or(false),
            })
        })
    }

    fn delete_record<'a>(
        &'a self,
        record: &'a ProviderRecord,
        owner_marker: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + 'a>> {
        Box::pin(async move {
            let response = self
                .send(&Request {
                    action: "delete",
                    zone: "",
                    record_name: &record.name,
                    record_type: record.family.record_type(),
                    address: None,
                    expected_record_id: record.record_id.as_deref(),
                    expected_value: record
                        .value
                        .as_ref()
                        .and_then(|value| match value {
                            DdnsRecordValue::Address(value) => Some(value.address.to_string()),
                            DdnsRecordValue::Text { .. } => None,
                        })
                        .as_deref(),
                    owner_marker,
                    ttl: None,
                })
                .await?;
            Ok(response.verified.unwrap_or(true))
        })
    }
}
