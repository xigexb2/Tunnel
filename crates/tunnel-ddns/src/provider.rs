//! DNS 服务商适配器的稳定接口。具体 HTTP 请求由服务端适配器实现。

use crate::{AddressFamily, ObservedAddress};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{future::Future, pin::Pin};

/// 服务商类型的受控枚举。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DdnsProviderKind {
    Cloudflare,
    AliDns,
    DnsPod,
    Route53,
    CustomWebhook,
}

impl DdnsProviderKind {
    /// 将管理 API 的服务商名称转换为受控枚举。
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "cloudflare" => Ok(Self::Cloudflare),
            "ali_dns" | "alidns" | "aliyun" => Ok(Self::AliDns),
            "dnspod" | "dns_pod" => Ok(Self::DnsPod),
            "route53" | "route_53" => Ok(Self::Route53),
            "custom_webhook" | "webhook" => Ok(Self::CustomWebhook),
            _ => anyhow::bail!("不支持的 DNS 服务商"),
        }
    }
}

/// 读取 DNS 记录后的当前状态。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderRecord {
    pub record_id: Option<String>,
    pub name: String,
    pub family: AddressFamily,
    pub value: Option<ObservedAddress>,
    pub ttl: Option<u32>,
    pub owner_marker: Option<String>,
}

/// 发送给服务商的更新请求。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProviderUpdateRequest {
    pub zone: String,
    pub record_name: String,
    pub family: AddressFamily,
    pub expected_record_id: Option<String>,
    pub expected_value: Option<ObservedAddress>,
    pub address: ObservedAddress,
    pub ttl: u32,
    pub owner_marker: String,
}

/// 服务商更新完成后的结果。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderUpdateResult {
    pub record_id: Option<String>,
    pub value: ObservedAddress,
    pub verified: bool,
}

/// 异步 DNS 服务商适配器。
pub trait DdnsProvider: Send + Sync {
    fn read_record<'a>(
        &'a self,
        zone: &'a str,
        record_name: &'a str,
        family: AddressFamily,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderRecord>> + Send + 'a>>;

    fn update_record<'a>(
        &'a self,
        request: &'a ProviderUpdateRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderUpdateResult>> + Send + 'a>>;

    fn delete_record<'a>(
        &'a self,
        record: &'a ProviderRecord,
        owner_marker: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + 'a>>;
}

/// 在更新前读取远端记录并执行所有权和乐观并发检查。
pub async fn apply_update(
    provider: &dyn DdnsProvider,
    task: &crate::DdnsTask,
    state: &crate::DdnsTaskState,
    address: ObservedAddress,
    owner_marker: &str,
) -> Result<ProviderUpdateResult> {
    let current = provider
        .read_record(&task.zone, &task.record_name, task.record_type)
        .await?;
    if let Some(expected_id) = state.last_provider_record_id.as_deref()
        && current.record_id.as_deref() != Some(expected_id)
    {
        anyhow::bail!("DNS 记录标识已被外部修改");
    }
    if let Some(last_written) = state.last_written
        && current.value.as_ref().map(|item| item.address) != Some(last_written)
    {
        anyhow::bail!("DNS 记录值已被外部修改");
    }
    // 已存在的远端记录必须通过所有权标记、记录标识或上次写入值之一确认归属。
    // 新任务遇到人工创建的记录时禁止自动覆盖，避免 DDNS 误删业务记录。
    if current.value.is_some() || current.record_id.is_some() {
        let marker_owned = current.owner_marker.as_deref() == Some(owner_marker);
        let id_owned = state.last_provider_record_id.is_some()
            && state.last_provider_record_id == current.record_id;
        let value_owned = state.last_written.is_some()
            && current.value.as_ref().map(|item| item.address) == state.last_written;
        anyhow::ensure!(
            marker_owned || id_owned || value_owned,
            "DNS 记录所有权校验失败"
        );
    }
    if current.value.as_ref() == Some(&address) {
        return Ok(ProviderUpdateResult {
            record_id: current.record_id,
            value: address,
            verified: true,
        });
    }
    provider
        .update_record(&ProviderUpdateRequest {
            zone: task.zone.clone(),
            record_name: task.record_name.clone(),
            family: task.record_type,
            expected_record_id: current.record_id,
            expected_value: current.value,
            address,
            ttl: task.ttl,
            owner_marker: owner_marker.to_owned(),
        })
        .await
}
