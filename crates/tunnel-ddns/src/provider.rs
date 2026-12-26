//! DNS 服务商适配器的稳定接口。具体 HTTP 请求由服务端适配器实现。

use crate::{AddressFamily, DdnsRecordType, DdnsRecordValue, ObservedAddress};
use anyhow::{Result, anyhow};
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
    Digitalocean,
    Linode,
    Vultr,
    Godaddyv3,
    Huaweicloud,
    Baiducloud,
    Dnsla,
    Gname,
    Porkbun,
    Vercel,
    Netlify,
    Gandiv5,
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
            "digitalocean" => Ok(Self::Digitalocean),
            "linode" => Ok(Self::Linode),
            "vultr" => Ok(Self::Vultr),
            "godaddyv3" | "godaddy" => Ok(Self::Godaddyv3),
            "huaweicloud" => Ok(Self::Huaweicloud),
            "baiducloud" => Ok(Self::Baiducloud),
            "dnsla" => Ok(Self::Dnsla),
            "gname" => Ok(Self::Gname),
            "porkbun" => Ok(Self::Porkbun),
            "vercel" => Ok(Self::Vercel),
            "netlify" => Ok(Self::Netlify),
            "gandiv5" | "gandi" => Ok(Self::Gandiv5),
            _ => anyhow::bail!("不支持的 DNS 服务商"),
        }
    }
}

/// 读取 DNS 记录后的当前状态。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderRecord {
    pub record_id: Option<String>,
    pub name: String,
    /// 通用记录类型。旧地址适配器仍通过 `family` 读取地址族。
    #[serde(default)]
    pub record_type: DdnsRecordType,
    /// 记录当前值。地址记录使用 `DdnsRecordValue::Address`。
    pub value: Option<DdnsRecordValue>,
    /// 旧协议地址族字段，保留给仅支持 A/AAAA 的适配器。
    pub family: AddressFamily,
    pub ttl: Option<u32>,
    pub owner_marker: Option<String>,
}

/// 发送给服务商的更新请求。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProviderUpdateRequest {
    pub zone: String,
    pub record_name: String,
    /// 通用记录类型。
    #[serde(default)]
    pub record_type: DdnsRecordType,
    /// 旧地址适配器使用的地址族。
    pub family: AddressFamily,
    pub expected_record_id: Option<String>,
    pub expected_value: Option<DdnsRecordValue>,
    pub value: DdnsRecordValue,
    /// 旧地址适配器的兼容字段，与 `value` 中的地址保持一致。
    pub address: ObservedAddress,
    pub ttl: u32,
    pub owner_marker: String,
}

/// 服务商更新完成后的结果。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderUpdateResult {
    pub record_id: Option<String>,
    pub value: DdnsRecordValue,
    pub verified: bool,
}

/// 通用 DNS 记录读取结果，供文本记录和地址记录共用。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DdnsRecord {
    pub record_id: Option<String>,
    pub name: String,
    pub record_type: DdnsRecordType,
    pub value: Option<DdnsRecordValue>,
    pub ttl: Option<u32>,
    pub owner_marker: Option<String>,
}

/// 通用 DNS 记录更新请求。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DdnsRecordUpdateRequest {
    pub zone: String,
    pub record_name: String,
    pub record_type: DdnsRecordType,
    pub expected_record_id: Option<String>,
    pub expected_value: Option<DdnsRecordValue>,
    pub value: DdnsRecordValue,
    pub ttl: u32,
    pub owner_marker: String,
}

/// 通用 DNS 记录更新结果。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DdnsRecordUpdateResult {
    pub record_id: Option<String>,
    pub record_type: DdnsRecordType,
    pub value: DdnsRecordValue,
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

    /// 读取任意受控记录类型。旧适配器默认支持 A 和 AAAA，其他类型由服务商实现覆盖。
    fn read_value<'a>(
        &'a self,
        zone: &'a str,
        record_name: &'a str,
        record_type: DdnsRecordType,
    ) -> Pin<Box<dyn Future<Output = Result<DdnsRecord>> + Send + 'a>> {
        Box::pin(async move {
            let family = match record_type {
                DdnsRecordType::A => AddressFamily::Ipv4,
                DdnsRecordType::Aaaa => AddressFamily::Ipv6,
                _ => return Err(anyhow!("当前 DNS 服务商未实现该记录类型")),
            };
            let record = self.read_record(zone, record_name, family).await?;
            Ok(DdnsRecord {
                record_id: record.record_id,
                name: record.name,
                record_type,
                value: record.value,
                ttl: record.ttl,
                owner_marker: record.owner_marker,
            })
        })
    }

    /// 更新任意受控记录类型。旧适配器默认支持 A 和 AAAA，其他类型由服务商实现覆盖。
    fn update_value<'a>(
        &'a self,
        request: &'a DdnsRecordUpdateRequest,
    ) -> Pin<Box<dyn Future<Output = Result<DdnsRecordUpdateResult>> + Send + 'a>> {
        Box::pin(async move {
            let family = match request.record_type {
                DdnsRecordType::A => AddressFamily::Ipv4,
                DdnsRecordType::Aaaa => AddressFamily::Ipv6,
                _ => return Err(anyhow!("当前 DNS 服务商未实现该记录类型")),
            };
            let DdnsRecordValue::Address(address) = &request.value else {
                return Err(anyhow!("地址记录必须使用公网 IP"));
            };
            let result = self
                .update_record(&ProviderUpdateRequest {
                    zone: request.zone.clone(),
                    record_name: request.record_name.clone(),
                    record_type: request.record_type,
                    family,
                    expected_record_id: request.expected_record_id.clone(),
                    expected_value: request.expected_value.clone(),
                    value: DdnsRecordValue::Address(address.clone()),
                    address: address.clone(),
                    ttl: request.ttl,
                    owner_marker: request.owner_marker.clone(),
                })
                .await?;
            Ok(DdnsRecordUpdateResult {
                record_id: result.record_id,
                record_type: request.record_type,
                value: result.value,
                verified: result.verified,
            })
        })
    }
}

/// 在更新前读取远端记录并执行所有权和乐观并发检查。
pub async fn apply_update(
    provider: &dyn DdnsProvider,
    task: &crate::DdnsTask,
    state: &crate::DdnsTaskState,
    value: DdnsRecordValue,
    owner_marker: &str,
) -> Result<ProviderUpdateResult> {
    value.validate(task.record_kind)?;
    let current = provider
        .read_value(&task.zone, &task.record_name, task.record_kind)
        .await?;
    if let Some(expected_id) = state.last_provider_record_id.as_deref()
        && current.record_id.as_deref() != Some(expected_id)
    {
        anyhow::bail!("DNS 记录标识已被外部修改");
    }
    // 已成功写入的文本记录也需要检查远端值，避免覆盖外部修改。
    // 手动改值会清空记录标识，表示这是一次明确的接管操作。
    if state.last_provider_record_id.is_some()
        && state.manual_value.is_some()
        && current.value.is_some()
        && current.value.as_ref() != state.manual_value.as_ref()
    {
        anyhow::bail!("DNS 记录值已被外部修改");
    }
    if let Some(last_written) = state.last_written
        && current
            .value
            .as_ref()
            .and_then(address_from_value)
            .map(|item| item.address)
            != Some(last_written)
    {
        anyhow::bail!("DNS 记录值已被外部修改");
    }
    // 新任务允许接管同名同类型的已有记录。调用方已经通过任务所有者、区域和
    // 地址族校验，服务商更新只会修改该条记录，不会删除其它记录。任务第一次
    // 成功写入后会持久化记录标识和上次值，后续仍由上面的乐观并发检查阻止外部
    // 修改覆盖。
    if current.value.as_ref() == Some(&value) {
        return Ok(ProviderUpdateResult {
            record_id: current.record_id,
            value,
            verified: true,
        });
    }
    let result = provider
        .update_value(&DdnsRecordUpdateRequest {
            zone: task.zone.clone(),
            record_name: task.record_name.clone(),
            record_type: task.record_kind,
            expected_record_id: current.record_id,
            expected_value: current.value,
            value,
            ttl: task.ttl,
            owner_marker: owner_marker.to_owned(),
        })
        .await?;
    Ok(ProviderUpdateResult {
        record_id: result.record_id,
        value: result.value,
        verified: result.verified,
    })
}

/// 通用记录更新的乐观并发检查。
pub async fn apply_value_update(
    provider: &dyn DdnsProvider,
    task: &crate::DdnsTask,
    state: &crate::DdnsTaskState,
    value: DdnsRecordValue,
    owner_marker: &str,
) -> Result<DdnsRecordUpdateResult> {
    value.validate(task.record_kind)?;
    let current = provider
        .read_value(&task.zone, &task.record_name, task.record_kind)
        .await?;
    if let Some(expected_id) = state.last_provider_record_id.as_deref()
        && current.record_id.as_deref() != Some(expected_id)
    {
        return Err(anyhow!("DNS 记录标识已被外部修改"));
    }
    if current.value.as_ref() == Some(&value) {
        return Ok(DdnsRecordUpdateResult {
            record_id: current.record_id,
            record_type: task.record_kind,
            value,
            verified: true,
        });
    }
    provider
        .update_value(&DdnsRecordUpdateRequest {
            zone: task.zone.clone(),
            record_name: task.record_name.clone(),
            record_type: task.record_kind,
            expected_record_id: current.record_id,
            expected_value: current.value,
            value,
            ttl: task.ttl,
            owner_marker: owner_marker.to_owned(),
        })
        .await
}

fn address_from_value(value: &DdnsRecordValue) -> Option<&ObservedAddress> {
    match value {
        DdnsRecordValue::Address(address) => Some(address),
        DdnsRecordValue::Text { .. } => None,
    }
}
